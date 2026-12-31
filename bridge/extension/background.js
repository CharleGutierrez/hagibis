"use strict";

const NATIVE_HOST = "hagibis_firefox_bridge";
const KEEPALIVE_ALARM = "hagibis_native_keepalive";
const PROTOCOL_VERSION = "hgb-ff-mv3-v1";
const MAX_PENDING_EVENTS = 128;
const MAX_UI_EVENTS = 60;
const SETTINGS_STORAGE_KEY = "hagibis_bridge_settings_v1";
const IDE_TOKEN_STORAGE_KEY = "hagibis_bridge_ide_token_v1";
const ALLOWED_CONTENT_EVENTS = new Set([
  "dom_mutation",
  "ws_frame",
  "layout_thrash",
  "ajax_activity",
  "console",
  "runtime_error",
  "element_picked",
  "hmr_reloaded",
  "web_vitals",
  "macro_step",
]);
const AI_CHAT_STORAGE_KEY = "hagibis_ai_chat_v1";
const DEV_SNAPSHOTS_STORAGE_KEY = "hagibis_dev_snapshots_v1";
const MAX_DEV_SNAPSHOTS = 12;
const MAX_AI_HISTORY = 12;
const MAX_AI_CONTEXT_CHARS = 2200;
const MAX_AI_ANSWER_CHARS = 32768;
const MAX_AGENT_STEPS = 25;
const ALLOWED_AGENT_STEP_KINDS = new Set([
  "click",
  "input",
  "scroll",
  "highlight",
  "extract_intelligence",
  "semantic_dom",
]);

const DEFAULT_SETTINGS = {
  modelUrl: "http://127.0.0.1:11434",
  selectedModel: "qwen2.5-coder:1.5b",
  aiBackend: "ollama",
  autoRamGuard: false,
  cockpitUrl: "http://127.0.0.1:8998/cockpit",
  ideUrl: "http://127.0.0.1:4173",
  ideToken: "",
  hmrEnabled: true,
  domainRules: [],
  deniedDomains: [],
  promptSnippets: [],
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
let aiHistoryReadyPromise = null;
let activeAiAbortController = null;
let activeAiCancelReason = "";

function cancelActiveAiRequest(reason) {
  const hadActive = Boolean(activeAiAbortController);
  const hadStream = Boolean(typeof bridgeState !== "undefined" && bridgeState.aiStream && bridgeState.aiStream.active);
  if (activeAiAbortController) {
    const ctrl = activeAiAbortController;
    const r = String(reason || "cancelled_by_user");
    activeAiCancelReason = r;
    try { ctrl._hgbCancelReason = r; } catch (_) {}
    activeAiAbortController = null;
    try { ctrl.abort(); } catch (_) {}
  }
  if ((hadActive || hadStream) && typeof bridgeState !== "undefined") {
    bridgeState.aiStream = { active: false, model: "", prompt: "", text: "", chars: 0, thinking_chars: 0, started_ms: 0 };
    broadcastAiStreamThrottled(true);
  }
  return hadActive;
}

function isSlowOrThinkingModel(name) {
  return /qwen3|3b|3\.8b|7b|8b|hermes|phi3|2b/i.test(String(name || ""));
}

function isUltraHeavyCpuModel(name) {
  return /\bphi3(?::|\b)|3\.8b|4b|7b|8b/i.test(String(name || ""));
}

function buildOllamaModelOptions(modelName, params, forWarm = false) {
  const ultra = isUltraHeavyCpuModel(modelName);
  const heavy = isSlowOrThinkingModel(modelName);
  const p = params && typeof params === "object" ? params : {};
  const rawCtx = (p.num_ctx !== undefined && p.num_ctx !== null && p.num_ctx !== "") ? Number(p.num_ctx) : NaN;
  const defaultCtx = ultra ? 512 : (heavy ? 1024 : 2048);
  const num_ctx = Number.isFinite(rawCtx) ? Math.max(512, Math.min(8192, Math.round(rawCtx))) : defaultCtx;
  const rawBatch = (p.num_batch !== undefined && p.num_batch !== null && p.num_batch !== "") ? Number(p.num_batch) : NaN;
  const defaultBatch = ultra ? 32 : (heavy ? 64 : 128);
  const num_batch = Number.isFinite(rawBatch) ? Math.max(16, Math.min(512, Math.round(rawBatch))) : defaultBatch;
  const use_mmap = p.use_mmap !== false;
  if (forWarm) {
    return { use_mmap, num_ctx, num_batch };
  }
  const rawPred = (p.num_predict !== undefined && p.num_predict !== null && p.num_predict !== "") ? Number(p.num_predict) : NaN;
  const defaultPred = ultra ? 256 : 1024;
  const num_predict = Number.isFinite(rawPred) ? Math.max(16, Math.min(4096, Math.round(rawPred))) : defaultPred;
  return { use_mmap, num_ctx, num_batch, num_predict, temperature: 0.2 };
}

function joinAiContinuation(prev, next) {
  const a = String(prev || "");
  const b = String(next || "");
  if (!a) return b;
  if (!b) return a;
  return /\s$/.test(a) || /^[\s.,;:!?)]/.test(b) ? (a + b) : `${a} ${b}`;
}

async function readOllamaChatBody(resp, onProgress, partialOut, prefixText = "") {
  if (resp && resp.body && typeof resp.body.getReader === "function" && typeof TextDecoder === "function") {
    const reader = resp.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    let assembled = "";
    let thinkingChars = 0;
    let lastObj = null;
    const processLine = (line) => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let obj;
      try { obj = JSON.parse(trimmed); } catch (_) { return; }
      if (!obj || typeof obj !== "object") return;
      lastObj = obj;
      if (obj.message && typeof obj.message === "object") {
        if (typeof obj.message.content === "string") assembled += obj.message.content;
        if (typeof obj.message.thinking === "string") thinkingChars += obj.message.thinking.length;
      } else if (typeof obj.response === "string") {
        assembled += obj.response;
      }
      const combined = assembled ? joinAiContinuation(prefixText, assembled) : prefixText;
      if (partialOut && typeof partialOut === "object") {
        partialOut.text = combined;
        partialOut.thinkingChars = thinkingChars;
      }
      if (bridgeState.aiStream && bridgeState.aiStream.active) {
        bridgeState.aiStream.text = combined.slice(0, MAX_AI_ANSWER_CHARS);
        bridgeState.aiStream.chars = combined.length;
        bridgeState.aiStream.thinking_chars = thinkingChars;
        broadcastAiStreamThrottled();
      }
      if (typeof onProgress === "function") onProgress();
    };
    try {
      while (true) {
        const chunk = await reader.read();
        if (!chunk || chunk.done) break;
        if (chunk.value) {
          buffer += decoder.decode(chunk.value, { stream: true });
          const lines = buffer.split("\n");
          buffer = lines.pop() || "";
          for (const line of lines) processLine(line);
        }
      }
      buffer += decoder.decode();
      if (buffer.trim()) processLine(buffer);
    } finally {
      try { if (typeof reader.releaseLock === "function") reader.releaseLock(); } catch (_) {}
    }
    if (lastObj) {
      return {
        ...lastObj,
        message: {
          ...((lastObj.message && typeof lastObj.message === "object") ? lastObj.message : {}),
          role: (lastObj.message && lastObj.message.role) || "assistant",
          content: assembled || (lastObj.message && typeof lastObj.message.content === "string" ? lastObj.message.content : ""),
        },
      };
    }
    return {};
  }
  return resp.json().catch(() => ({}));
}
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
const appliedCssByTab = new Map();
const MAX_FAILED_REQUESTS = 30;
const DEV_SCAN_PORTS = [3000, 4173, 5173, 8000, 8080, 8765, 8998, 11434];
const inlineUserScripts = [];
let inlineScriptIdSeq = 0;
const MAX_INLINE_USER_SCRIPTS = 32;
const baselineShotsByTab = new Map();
const lastDomainRuleApplyByTab = new Map();
const DENIED_TAB_ACTIONS = new Set([
  "semantic_dom", "dom_query", "computed_style", "extract_intelligence",
  "send_page_context", "capture_screenshot", "exec_script", "dispatch_event",
  "macro_start", "macro_stop", "macro_get", "macro_replay", "run_agent_steps", "export_state",
  "import_state_json", "clear_site_storage", "bookmark_save", "css_insert",
  "css_remove", "highlight_selector", "start_picker", "stop_picker", "hmr_reload",
  "apply_domain_rules", "trigger_self_heal", "storage_inspect",
  "web_vitals", "layout_overflow_check",
  "set_network_mock", "clear_network_mocks", "tab_save_pdf",
]);
const TAB_INDEPENDENT_ACTIONS = new Set([
  "ai_chat_history", "ai_chat_clear", "ask_hagibis_cancel", "ide_models", "ide_select_model",
  "ide_status", "ide_kill_switch", "ide_search", "ide_rca", "ide_run_tests",
  "ide_checkpoints", "ide_hitl_pending", "ide_hitl_decide", "ollama_ps", "ollama_warm_model",
  "cockpit_status", "firefox_proc_list", "firefox_proc_nice", "firefox_proc_terminate",
  "firefox_mem_pressure", "browser_inbox_list", "heal_proposals_list", "heal_patch_approve",
  "heal_patch_rollback", "scan_dev_servers", "dev_snapshot_list", "dev_snapshot_delete",
  "failed_requests_list", "clear_failed_requests", "net_rule_add", "net_rule_list", "net_rule_clear",
  "proxy_rule_add", "proxy_rule_list", "proxy_rule_clear", "script_list", "script_unregister",
  "addon_list", "privacy_get", "dns_resolve", "history_search", "sessions_recent",
  "sessions_restore", "browsing_data_clear", "container_list", "container_create",
  "container_remove", "tab_list", "download_list", "clear_picked_element", "pipeline_step",
]);

async function fetchWithTimeout(url, opts, timeoutMs = 12000) {
  const o = opts && typeof opts === "object" ? { ...opts } : {};
  if (o.signal || typeof AbortController !== "function") {
    return fetch(url, o);
  }
  const ctrl = new AbortController();
  const timer = setTimeout(() => { try { ctrl.abort(); } catch (_) {} }, timeoutMs);
  o.signal = ctrl.signal;
  try {
    return await fetch(url, o);
  } finally {
    clearTimeout(timer);
  }
}

function matchGlobPattern(pattern, url) {
  const p = String(pattern || "").trim();
  const u = String(url || "");
  if (!p) return false;
  if (p === "<all_urls>" || p === "*") return true;
  const escaped = p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*");
  try {
    return new RegExp(`^${escaped}$`, "i").test(u);
  } catch (_) {
    return false;
  }
}

function sanitizeDeniedDomains(list) {
  if (!Array.isArray(list)) return [];
  return list
    .map((x) => String(x || "").trim().toLowerCase().replace(/^https?:\/\//i, "").split(/[/?#:]/)[0])
    .filter(Boolean)
    .slice(0, 64);
}

function sanitizePromptSnippets(list) {
  if (!Array.isArray(list)) return [];
  return list
    .filter((x) => x && typeof x === "object" && typeof x.name === "string" && typeof x.prompt === "string")
    .map((x) => ({ name: x.name.trim().slice(0, 40), prompt: x.prompt.trim().slice(0, 600) }))
    .filter((x) => x.name && x.prompt)
    .slice(0, 20);
}

function isDeniedUrl(rawUrl) {
  const denied = bridgeState.settings && Array.isArray(bridgeState.settings.deniedDomains)
    ? bridgeState.settings.deniedDomains
    : [];
  if (!denied.length || !rawUrl) return false;
  let host = "";
  try {
    host = new URL(String(rawUrl)).hostname.toLowerCase();
  } catch (_) {
    const m = String(rawUrl).match(/^https?:\/\/([^/:?#]+)/i);
    host = m ? m[1].toLowerCase() : "";
  }
  if (!host) return false;
  return denied.some((d) => {
    const rule = String(d || "").trim().toLowerCase();
    if (!rule) return false;
    if (rule.startsWith(".")) return host.endsWith(rule) || host === rule.slice(1);
    return host === rule || host.endsWith(`.${rule}`);
  });
}

function recordFailedRequest(entry) {
  if (!entry || typeof entry !== "object") return;
  if (entry.url && isDeniedUrl(entry.url)) return;
  const item = {
    url: redactSecrets(String(entry.url || "").slice(0, 400)),
    method: String(entry.method || "GET").toUpperCase(),
    status: Number(entry.status || 0),
    error: redactSecrets(String(entry.error || "").slice(0, 160)),
    preview: redactSecrets(String(entry.preview || "").slice(0, 240)),
    tab_id: entry.tab_id !== undefined ? entry.tab_id : null,
    ts_ms: Number(entry.ts_ms || Date.now()),
  };
  bridgeState.failedRequests.unshift(item);
  if (bridgeState.failedRequests.length > MAX_FAILED_REQUESTS) {
    bridgeState.failedRequests.length = MAX_FAILED_REQUESTS;
  }
  broadcastUiEvent({ type: "failed_request", item, count: bridgeState.failedRequests.length });
}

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

const uiStreamPorts = new Set();
let lastAiStreamBroadcastMs = 0;

function broadcastUiEvent(payload) {
  if (!uiStreamPorts.size) return;
  for (const port of Array.from(uiStreamPorts)) {
    try {
      port.postMessage(payload);
    } catch (_) {
      uiStreamPorts.delete(port);
    }
  }
}

function broadcastAiStreamThrottled(force = false) {
  const now = Date.now();
  if (!force && now - lastAiStreamBroadcastMs < 120) return;
  lastAiStreamBroadcastMs = now;
  broadcastUiEvent({ type: "ai_stream", stream: { ...bridgeState.aiStream } });
}

if (browser.runtime && browser.runtime.onConnect && typeof browser.runtime.onConnect.addListener === "function") {
  browser.runtime.onConnect.addListener((port) => {
    if (!port || port.name !== "hagibis_ui_stream") return;
    if (!isExtensionUiSender(port.sender)) {
      try { if (typeof port.disconnect === "function") port.disconnect(); } catch (_) {}
      return;
    }
    uiStreamPorts.add(port);
    if (port.onDisconnect && typeof port.onDisconnect.addListener === "function") {
      port.onDisconnect.addListener(() => { uiStreamPorts.delete(port); });
    }
    try {
      port.postMessage({
        type: "snapshot",
        connected: Boolean(nativePort) && bridgeState.connected,
        ai_stream: { ...bridgeState.aiStream },
        ai_history_version: bridgeState.aiHistoryVersion,
        last_picked_element: bridgeState.lastPickedElement,
        ram_pressure: bridgeState.ramPressure,
      });
    } catch (_) {}
  });
}

const bridgeState = {
  connected: false,
  hostPid: null,
  lastPongMs: null,
  lastRttMs: null,
  recentEvents: [],
  aiHistory: [],
  aiHistoryVersion: 0,
  aiLastError: null,
  lastPickedElement: null,
  ramPressure: null,
  killSwitchEngaged: false,
  macroRecording: { active: false, tabId: null },
  failedRequests: [],
  aiStream: { active: false, model: "", prompt: "", text: "", chars: 0, thinking_chars: 0, started_ms: 0 },
  settings: {
    modelUrl: DEFAULT_SETTINGS.modelUrl,
    selectedModel: DEFAULT_SETTINGS.selectedModel,
    aiBackend: DEFAULT_SETTINGS.aiBackend,
    autoRamGuard: DEFAULT_SETTINGS.autoRamGuard,
    cockpitUrl: DEFAULT_SETTINGS.cockpitUrl,
    ideUrl: DEFAULT_SETTINGS.ideUrl,
    ideToken: DEFAULT_SETTINGS.ideToken,
    hmrEnabled: DEFAULT_SETTINGS.hmrEnabled,
    domainRules: [],
    deniedDomains: [],
    promptSnippets: [],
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
      url: envelope && envelope.url ? redactSecrets(String(envelope.url).slice(0, 140)) : "",
      tab_id: envelope && envelope.tab_id !== undefined ? envelope.tab_id : null,
      detail: "",
    };
    if (envelope && envelope.error) summary.detail = redactSecrets(String(envelope.error).slice(0, 160));
    else if (envelope && envelope.status_code) summary.detail = `HTTP ${envelope.status_code}`;
    else if (envelope && envelope.data && typeof envelope.data === "object") {
      if (envelope.data.message) summary.detail = redactSecrets(String(envelope.data.message).slice(0, 160));
      else if (envelope.data.selector) summary.detail = String(envelope.data.selector).slice(0, 160);
      else if (envelope.data.text) summary.detail = redactSecrets(String(envelope.data.text).slice(0, 160));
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
  if (m[2] !== undefined) {
    const port = Number(m[2]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("ide_url_must_be_loopback");
    }
  }
  return s;
}

function extractLoopbackOrigin(rawUrl) {
  const s = String(rawUrl || "").trim();
  const m = s.match(/^(http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?)(?:[/?#]|$)/i);
  if (!m) {
    throw new Error("url_must_be_loopback");
  }
  if (m[2] !== undefined) {
    const port = Number(m[2]);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("url_must_be_loopback");
    }
  }
  return m[1];
}

function redactSecrets(raw) {
  let s = String(raw ?? "");
  if (!s) return s;
  s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]");
  s = s.replace(/([?&](?:token|access_token|id_token|refresh_token|api[_-]?key|apikey|secret|password|passwd|code|session[_-]?id)=)[^&#\s"']+/gi, "$1[REDACTED]");
  s = s.replace(/("(?:password|passwd|secret|token|access_token|refresh_token|id_token|api_key|apiKey|authorization)"\s*:\s*")[^"]*(")/gi, "$1[REDACTED]$2");
  return s;
}

function sanitizeNodeListForRelay(nodes) {
  if (!Array.isArray(nodes)) return nodes;
  return nodes.map((n) => {
    if (!n || typeof n !== "object") return n;
    const copy = { ...n };
    delete copy.value;
    return copy;
  });
}

let lastActiveWebTabId = null;

function isOwnExtensionUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  if (!browser.runtime || typeof browser.runtime.getURL !== "function") return false;
  try {
    const base = browser.runtime.getURL("");
    return Boolean(base) && rawUrl.startsWith(base);
  } catch (_) {
    return false;
  }
}

function isOwnExtensionTab(tab) {
  return Boolean(tab && typeof tab.url === "string" && isOwnExtensionUrl(tab.url));
}

function isPreferredWebTab(tab) {
  if (!tab || isOwnExtensionTab(tab)) return false;
  const url = String(tab.url || "");
  if (/^(about|chrome|moz-extension|view-source|resource):/i.test(url)) return false;
  return true;
}

function pickBestWebTab(tabs, preferredOnly = false) {
  if (!Array.isArray(tabs) || tabs.length === 0) return null;
  const candidates = tabs.filter((t) => t && !isOwnExtensionTab(t));
  if (candidates.length === 0) return null;
  const preferred = candidates.filter(isPreferredWebTab);
  if (preferredOnly && preferred.length === 0) return null;
  const pool = preferred.length > 0 ? preferred : candidates;
  pool.sort((a, b) => {
    const actDiff = (b.active ? 1 : 0) - (a.active ? 1 : 0);
    if (actDiff !== 0) return actDiff;
    return Number(b.lastAccessed || 0) - Number(a.lastAccessed || 0);
  });
  return pool[0] || null;
}

function isExtensionUiSender(sender) {
  if (sender && sender.id && browser.runtime && browser.runtime.id && sender.id !== browser.runtime.id) {
    return false;
  }
  if (sender && sender.frameId !== undefined && sender.frameId !== 0) {
    return false;
  }
  if (sender && sender.tab) {
    const senderUrlOk = isOwnExtensionUrl(sender.url);
    const tabUrlOk = !sender.tab.url || isOwnExtensionUrl(sender.tab.url);
    return senderUrlOk && tabUrlOk;
  }
  if (sender && typeof sender.url === "string" && sender.url && browser.runtime && typeof browser.runtime.getURL === "function") {
    return isOwnExtensionUrl(sender.url);
  }
  return true;
}

function loadAiHistory() {
  if (aiHistoryReadyPromise) return aiHistoryReadyPromise;
  if (!browser.storage || !browser.storage.local || typeof browser.storage.local.get !== "function") {
    aiHistoryReadyPromise = Promise.resolve(bridgeState.aiHistory);
    return aiHistoryReadyPromise;
  }
  aiHistoryReadyPromise = Promise.resolve(browser.storage.local.get(AI_CHAT_STORAGE_KEY))
    .then((res) => {
      const saved = res && res[AI_CHAT_STORAGE_KEY];
      if (Array.isArray(saved)) {
        bridgeState.aiHistory = saved
          .filter((m) => m && typeof m === "object" && (m.role === "user" || m.role === "assistant") && typeof m.content === "string")
          .slice(-MAX_AI_HISTORY)
          .map((m) => ({
            role: m.role,
            content: m.content.slice(0, MAX_AI_ANSWER_CHARS),
            model: m.model ? String(m.model).slice(0, 80) : undefined,
            ts_ms: Number(m.ts_ms || Date.now()),
          }));
        if (bridgeState.aiHistory.length > 0) {
          bridgeState.aiHistoryVersion += 1;
        }
      }
      return bridgeState.aiHistory;
    })
    .catch(() => bridgeState.aiHistory);
  return aiHistoryReadyPromise;
}

function saveAiHistory() {
  if (bridgeState.aiHistory.length > MAX_AI_HISTORY) {
    bridgeState.aiHistory = bridgeState.aiHistory.slice(-MAX_AI_HISTORY);
  }
  if (browser.storage && browser.storage.local && typeof browser.storage.local.set === "function") {
    return Promise.resolve(
      browser.storage.local.set({ [AI_CHAT_STORAGE_KEY]: bridgeState.aiHistory })
    ).catch(() => {});
  }
  return Promise.resolve();
}

function extractSafeAiAnswer(data) {
  if (!data || typeof data !== "object") return "";
  if (data.message && typeof data.message === "object" && typeof data.message.content === "string") {
    return data.message.content.trim();
  }
  for (const key of ["response", "reply", "answer", "content"]) {
    if (typeof data[key] === "string" && data[key].trim()) {
      return data[key].trim();
    }
  }
  return "";
}

function pickSmallestOllamaModel(models) {
  if (!Array.isArray(models) || models.length === 0) return "";
  const scored = models
    .map((m) => {
      const id = typeof m === "string" ? m : String((m && (m.name || m.model || m.id)) || "").trim();
      const size = typeof m === "object" && m && Number.isFinite(Number(m.size)) && Number(m.size) > 0
        ? Number(m.size)
        : Number.MAX_SAFE_INTEGER;
      const lower = id.toLowerCase();
      const preferBonus = /qwen2\.5-coder:1\.5b|1\.5b|1b|qwen|coder/.test(lower) ? 0 : 1;
      return { id, size, preferBonus };
    })
    .filter((x) => x.id);
  if (!scored.length) return "";
  scored.sort((a, b) => (a.size - b.size) || (a.preferBonus - b.preferBonus) || a.id.localeCompare(b.id));
  return scored[0].id;
}

function pickFastFallbackModel(models) {
  if (!Array.isArray(models) || models.length === 0) return "";
  const fast = models
    .map((m) => {
      const id = typeof m === "string" ? m : String((m && (m.name || m.model || m.id)) || "").trim();
      const size = typeof m === "object" && m && Number.isFinite(Number(m.size)) && Number(m.size) > 0
        ? Number(m.size)
        : 0;
      const lower = id.toLowerCase();
      const rank = lower === "qwen2.5-coder:1.5b" ? 0 : (/coder/.test(lower) ? 1 : 2);
      return { id, size, rank };
    })
    .filter((x) => x.id && x.size > 0 && x.size <= 1250000000);
  if (!fast.length) return pickSmallestOllamaModel(models);
  fast.sort((a, b) => (a.rank - b.rank) || (a.size - b.size) || a.id.localeCompare(b.id));
  return fast[0].id;
}

async function buildSafeAiPageContext(tab, tabId) {
  const sections = [];
  if (tab && (tab.title || tab.url)) {
    sections.push(`Page: ${redactSecrets(String(tab.title || "").slice(0, 160))}\nURL: ${redactSecrets(String(tab.url || "").slice(0, 300))}`);
  }
  if (tabId !== null) {
    try {
      const intel = await sendTabMessageSafe(tabId, { type: "hagibis_extract_intelligence" });
      if (intel && typeof intel === "object") {
        if (typeof intel.markdown === "string" && intel.markdown.trim()) {
          sections.push(`Content (Markdown excerpt):\n${intel.markdown.slice(0, 1200)}`);
        }
        if (intel.a11y && typeof intel.a11y === "object") {
          sections.push(`A11y Audit: score=${intel.a11y.score ?? "?"}, missing_alt=${intel.a11y.missing_alt ?? 0}, unlabeled_controls=${intel.a11y.unlabeled_controls ?? 0}, duplicate_ids=${intel.a11y.duplicate_ids ?? 0}, heading_skips=${intel.a11y.heading_skips ?? 0}`);
        }
        if (Array.isArray(intel.tables) && intel.tables.length > 0) {
          sections.push(`Tables: ${intel.tables.length} detected (first headers: ${JSON.stringify(intel.tables[0].headers || []).slice(0, 200)})`);
        }
      }
    } catch (_) {}
    try {
      const sem = await sendTabMessageSafe(tabId, { type: "hagibis_get_semantic_dom", max_nodes: 15 });
      if (sem && Array.isArray(sem.nodes) && sem.nodes.length > 0) {
        const lines = sem.nodes.slice(0, 15).map((n) => {
          const roleOrTag = n.role || n.tag || "el";
          const label = String(n.ariaLabel || n.text || n.placeholder || n.id || "").slice(0, 60);
          return `- ${roleOrTag} ${n.selector || ""}${label ? ` "${label}"` : ""}`;
        });
        sections.push(`Interactive Semantic DOM (${sem.nodes.length} nodes):\n${lines.join("\n")}`);
      }
    } catch (_) {}
  }
  const relevantEvents = bridgeState.recentEvents
    .filter((ev) => ev && /error|fail|console/i.test(String(ev.type || "")))
    .slice(0, 6);
  if (relevantEvents.length > 0) {
    const evLines = relevantEvents.map((ev) => `- [${ev.type}] ${redactSecrets(String(ev.detail || ev.url || "").slice(0, 140))}`);
    sections.push(`Recent Errors/Warnings:\n${evLines.join("\n")}`);
  }
  const picked = bridgeState.lastPickedElement;
  if (picked && picked.selector && (Date.now() - Number(picked.ts_ms || 0) < 300000)) {
    const pParts = [`Picked Element: <${picked.tag || "el"}> ${picked.selector}`];
    if (picked.framework_hints && picked.framework_hints.length) pParts.push(`Stack: ${picked.framework_hints.join(", ")}`);
    if (picked.outer_html_excerpt) pParts.push(`HTML: ${picked.outer_html_excerpt.slice(0, 320)}`);
    sections.push(pParts.join("\n"));
  }
  const recentFailed = bridgeState.failedRequests.slice(0, 4);
  if (recentFailed.length > 0) {
    const fLines = recentFailed.map((f) => `- ${f.method} ${f.status || "ERR"} ${f.url}${f.preview ? ` :: ${f.preview.slice(0, 100)}` : ""}`);
    sections.push(`Failed Requests (4xx/5xx):\n${fLines.join("\n")}`);
  }
  if (tabId !== null) {
    try {
      const vit = await sendTabMessageSafe(tabId, { type: "hagibis_get_web_vitals" });
      if (vit && vit.ok) {
        sections.push(`Web Vitals: LCP=${vit.lcp_ms ?? "?"}ms, CLS=${vit.cls ?? 0}, INP=${vit.inp_ms ?? "?"}ms, LongTasks=${vit.long_task_count ?? 0}`);
      }
    } catch (_) {}
  }
  return sections.join("\n\n").slice(0, MAX_AI_CONTEXT_CHARS);
}

function loadSettings() {
  if (settingsReadyPromise) return settingsReadyPromise;
  if (!browser.storage || !browser.storage.local || typeof browser.storage.local.get !== "function") {
    settingsReadyPromise = Promise.resolve(bridgeState.settings);
    return settingsReadyPromise;
  }
  settingsReadyPromise = Promise.all([
    Promise.resolve(browser.storage.local.get(SETTINGS_STORAGE_KEY)).catch(() => ({})),
    Promise.resolve(browser.storage.local.get(IDE_TOKEN_STORAGE_KEY)).catch(() => ({})),
  ])
    .then(([res, tokRes]) => {
      const saved = res && res[SETTINGS_STORAGE_KEY];
      const savedTok = tokRes && typeof tokRes[IDE_TOKEN_STORAGE_KEY] === "string"
        ? tokRes[IDE_TOKEN_STORAGE_KEY].trim()
        : "";
      if (!saved || typeof saved !== "object") {
        if (savedTok) bridgeState.settings.ideToken = savedTok;
        return bridgeState.settings;
      }
      let modelUrl = DEFAULT_SETTINGS.modelUrl;
      if (typeof saved.modelUrl === "string" && saved.modelUrl.trim()) {
        try { modelUrl = assertLoopbackIdeUrl(saved.modelUrl); } catch (_) { modelUrl = DEFAULT_SETTINGS.modelUrl; }
      }
      let cockpitUrl = DEFAULT_SETTINGS.cockpitUrl;
      if (typeof saved.cockpitUrl === "string" && saved.cockpitUrl.trim()) {
        try { extractLoopbackOrigin(saved.cockpitUrl); cockpitUrl = saved.cockpitUrl.trim(); } catch (_) { cockpitUrl = DEFAULT_SETTINGS.cockpitUrl; }
      }
      let ideUrl = DEFAULT_SETTINGS.ideUrl;
      if (typeof saved.ideUrl === "string" && saved.ideUrl.trim()) {
        try { ideUrl = assertLoopbackIdeUrl(saved.ideUrl); } catch (_) { ideUrl = DEFAULT_SETTINGS.ideUrl; }
      }
      const legacyTok = (typeof saved.ideToken === "string" && saved.ideToken.trim()) ? saved.ideToken.trim() : "";
      bridgeState.settings = {
        modelUrl,
        selectedModel: typeof saved.selectedModel === "string" && saved.selectedModel.trim() ? saved.selectedModel.trim() : DEFAULT_SETTINGS.selectedModel,
        aiBackend: saved.aiBackend === "workspace_agent" ? "workspace_agent" : "ollama",
        autoRamGuard: Boolean(saved.autoRamGuard),
        cockpitUrl,
        ideUrl,
        ideToken: savedTok || legacyTok || bridgeState.settings.ideToken,
        hmrEnabled: saved.hmrEnabled !== false,
        domainRules: sanitizeDomainRules(saved.domainRules),
        deniedDomains: sanitizeDeniedDomains(saved.deniedDomains),
        promptSnippets: sanitizePromptSnippets(saved.promptSnippets),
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

async function executeUserScriptSafe(tabId, _world, code, args) {
  if (!browser.scripting || typeof browser.scripting.executeScript !== "function") {
    return { ok: false, error: "scripting_api_unavailable", results: [] };
  }
  // MV3 forbids eval / new Function in ISOLATED world; execute dynamic user code in MAIN world
  // and explicitly report requested_world / world_downgraded so callers know the actual realm.
  const requestedWorld = String(_world || "MAIN").toUpperCase();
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
    return {
      ok: true,
      tab_id: tabId,
      world: "MAIN",
      requested_world: requestedWorld,
      world_downgraded: requestedWorld !== "MAIN",
      results,
    };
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
  if (type === "console" || type === "runtime_error" || type === "element_picked" || type === "hmr_reloaded" || type === "web_vitals" || type === "macro_step") {
    return true;
  }
  if (type === "webnav_committed" || type === "webnav_completed" || type === "webnav_error") {
    return s.web_navigation !== false;
  }
  if (type === "tab_created" || type === "tab_removed" || type === "tab_activated" || type === "tab_updated") {
    return s.tabs !== false;
  }
  return false;
}

function saveSettings(next) {
  return loadSettings().then(() => {
    const merged = {
      modelUrl: (next && typeof next.modelUrl === "string" && next.modelUrl.trim())
        ? next.modelUrl.trim().replace(/\/+$/, "")
        : (bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl),
      selectedModel: (next && typeof next.selectedModel === "string" && next.selectedModel.trim())
        ? next.selectedModel.trim()
        : (bridgeState.settings.selectedModel || DEFAULT_SETTINGS.selectedModel),
      aiBackend: (next && (next.aiBackend === "workspace_agent" || next.aiBackend === "ollama"))
        ? next.aiBackend
        : (bridgeState.settings.aiBackend || "ollama"),
      autoRamGuard: (next && typeof next.autoRamGuard === "boolean")
        ? next.autoRamGuard
        : Boolean(bridgeState.settings.autoRamGuard),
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
      deniedDomains: next && Array.isArray(next.deniedDomains)
        ? sanitizeDeniedDomains(next.deniedDomains)
        : bridgeState.settings.deniedDomains,
      promptSnippets: next && Array.isArray(next.promptSnippets)
        ? sanitizePromptSnippets(next.promptSnippets)
        : bridgeState.settings.promptSnippets,
      streams: { ...DEFAULT_SETTINGS.streams, ...bridgeState.settings.streams, ...((next && next.streams) || {}) },
    };
    bridgeState.settings = merged;
    const { ideToken: _secret, ...publicSettings } = merged;
    broadcastUiEvent({ type: "settings_updated", settings: { ...publicSettings, ideTokenConfigured: Boolean(merged.ideToken) } });
    if (browser.storage && browser.storage.local && typeof browser.storage.local.set === "function") {
      return browser.storage.local
        .set({
          [SETTINGS_STORAGE_KEY]: publicSettings,
          [IDE_TOKEN_STORAGE_KEY]: merged.ideToken || "",
        })
        .then(() => merged);
    }
    return merged;
  });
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
        await sendTabMessageSafe(tabId, {
          type: "hagibis_hmr_apply",
          hmr_id: `rule-${rule.host}`,
          css: rule.css,
        });
        applied += 1;
      } catch (_) {}
    }
    if (rule.mock_url) {
      try {
        await sendTabMessageSafe(tabId, {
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
    pinned: Boolean(t.pinned),
    mutedInfo: t.mutedInfo && typeof t.mutedInfo === "object"
      ? { muted: Boolean(t.mutedInfo.muted) }
      : { muted: false },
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
    broadcastUiEvent({ type: "connection_status", connected: false });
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
      broadcastUiEvent({ type: "connection_status", connected: true, pid: msg.pid || null });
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
    if (msg.type === "bridge_error") {
      const id = msg.request_id;
      if (id && pendingHostRpcs.has(id)) {
        const entry = pendingHostRpcs.get(id);
        clearTimeout(entry.timer);
        pendingHostRpcs.delete(id);
        entry.resolve({ ok: false, error: msg.error || "bridge_error", byte_len: msg.byte_len, max_bytes: msg.max_bytes });
      }
      recordUiEvent({ type: "bridge_error", error: msg.error || "bridge_error", ts_ms: Date.now() });
      return;
    }
    if (msg.type === "ipc_command") {
      recordUiEvent({ type: `cmd:${msg.topic || ""}`, ts_ms: Date.now() });
      handleIpcCommand(msg.topic || "", msg.payload || {}).catch((err) => {
        postNative({
          type: "command_error",
          topic: msg.topic,
          request_id: (msg.payload && msg.payload.request_id) || null,
          error: String(err),
        });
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

function parseNumericId(raw) {
  if (raw === undefined || raw === null || raw === "" || typeof raw === "boolean") return null;
  const n = Number(raw);
  return Number.isFinite(n) && Number.isInteger(n) && n >= 0 ? n : null;
}

async function handleIpcCommand(topic, payload) {
  const cmd = payload.command || topic.split(".").pop();
  const reqId = payload.request_id || null;

  async function resolveTargetTabId() {
    if (payload && payload.tab_id !== undefined && payload.tab_id !== null && payload.tab_id !== "") {
      return parseNumericId(payload.tab_id);
    }
    const tab = await getActiveTabSafe();
    return tab && typeof tab.id === "number" ? tab.id : null;
  }

  if (DENIED_TAB_ACTIONS.has(cmd) || cmd === "import_state") {
    const checkTid = await resolveTargetTabId();
    if (checkTid !== null && browser.tabs && typeof browser.tabs.get === "function") {
      let checkTab = null;
      try { checkTab = await browser.tabs.get(checkTid); } catch (_) {}
      if (checkTab && checkTab.url && isDeniedUrl(checkTab.url)) {
        postNative({
          type: "command_error",
          topic,
          command: cmd,
          request_id: reqId,
          error: "domain_denied_by_user_policy",
          ts_ms: Date.now(),
        });
        return;
      }
    }
  }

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
    const tabId = parseNumericId(payload.tab_id);
    if (tabId === null) {
      postNative({
        type: "tab_activate_result",
        request_id: reqId,
        tab: null,
        error: "invalid_tab_id",
        ts_ms: Date.now(),
      });
      return;
    }
    const tab = await browser.tabs.update(tabId, { active: true });
    postNative({
      type: "tab_activate_result",
      request_id: reqId,
      tab: serializeTab(tab),
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "tab_close") {
    const tabId = parseNumericId(payload.tab_id);
    if (tabId === null) {
      postNative({
        type: "tab_close_result",
        request_id: reqId,
        tab_id: null,
        closed: false,
        error: "invalid_tab_id",
        ts_ms: Date.now(),
      });
      return;
    }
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
    const tabId = parseNumericId(payload.tab_id);
    if (tabId === null) {
      postNative({
        type: "tab_navigate_result",
        request_id: reqId,
        tab: null,
        error: "invalid_tab_id",
        ts_ms: Date.now(),
      });
      return;
    }
    const tab = await browser.tabs.update(tabId, { url: String(payload.url) });
    postNative({
      type: "tab_navigate_result",
      request_id: reqId,
      tab: serializeTab(tab),
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "export_state") {
    const tab = await getActiveTabSafe();
    const cookies = tab && tab.url ? await browser.cookies.getAll({ url: tab.url }) : [];
    let domState = null;
    if (tab && tab.id) {
      try {
        domState = await sendTabMessageSafe(tab.id, { type: "hagibis_export_dom_state" });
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
    const tab = await getActiveTabSafe();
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
    const tabId = await resolveTargetTabId();
    if (tabId === null) {
      postNative({
        type: "dom_query_result",
        request_id: reqId,
        tab_id: null,
        result: null,
        error: "no_target_tab",
        ts_ms: Date.now(),
      });
      return;
    }
    const res = await sendTabMessageSafe(tabId, {
      type: "hagibis_dom_query",
      selector: payload.selector || "*",
    });
    postNative({ type: "dom_query_result", request_id: reqId, tab_id: tabId, result: res, ts_ms: Date.now() });
    return;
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
      requested_world: world,
      world: execRes.world || world,
      world_downgraded: Boolean(execRes.world_downgraded),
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
    const windowId = parseNumericId(payload.window_id);
    if (windowId === null) {
      postNative({
        type: "window_focus_result",
        request_id: reqId,
        window: null,
        error: "invalid_window_id",
        ts_ms: Date.now(),
      });
      return;
    }
    const win = await browser.windows.update(windowId, { focused: true });
    postNative({
      type: "window_focus_result",
      request_id: reqId,
      window: win,
      ts_ms: Date.now(),
    });
    return;
  }

  if (cmd === "window_close") {
    const windowId = parseNumericId(payload.window_id);
    if (windowId === null) {
      postNative({
        type: "window_close_result",
        request_id: reqId,
        window_id: null,
        closed: false,
        error: "invalid_window_id",
        ts_ms: Date.now(),
      });
      return;
    }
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
    const result = await sendTabMessageSafe(tabId, {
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
    const result = await sendTabMessageSafe(tabId, {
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
    const result = await sendTabMessageSafe(tabId, {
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
    const result = await sendTabMessageSafe(tabId, {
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
    const result = await sendTabMessageSafe(tabId, {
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
    const hasExplicitTab = payload && payload.tab_id !== undefined && payload.tab_id !== null && payload.tab_id !== "";
    const explicitTabId = hasExplicitTab ? parseNumericId(payload.tab_id) : null;
    if (hasExplicitTab && explicitTabId === null) {
      postNative({
        type: "kernel_cmd_result",
        command: cmd,
        request_id: reqId,
        result: { ok: false, error: "invalid_tab_id" },
        ts_ms: Date.now(),
      });
      return;
    }
    const activeTab = await getActiveTabSafe();
    const tId = explicitTabId !== null ? explicitTabId : (activeTab ? activeTab.id : null);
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

  postNative({
    type: "command_error",
    topic,
    command: cmd,
    request_id: reqId,
    error: `unknown_command:${cmd}`,
    ts_ms: Date.now(),
  });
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

function attachResponseBodyRewrite(requestId, rewriteOps) {
  if (!browser.webRequest || typeof browser.webRequest.filterResponseData !== "function") return;
  const ops = Array.isArray(rewriteOps) ? rewriteOps.filter((o) => o && o.find) : [];
  if (!ops.length) return;
  let filter;
  try {
    filter = browser.webRequest.filterResponseData(requestId);
  } catch (err) {
    console.warn("[Hagibis] filterResponseData failed:", err);
    return;
  }
  const dec = typeof TextDecoder === "function" ? new TextDecoder("utf-8") : null;
  const enc = typeof TextEncoder === "function" ? new TextEncoder() : null;
  if (!dec || !enc) {
    try { filter.disconnect(); } catch (_) {}
    return;
  }
  let totalBytes = 0;
  let overflow = false;
  const chunks = [];
  filter.ondata = (ev) => {
    const bytes = new Uint8Array(ev.data);
    totalBytes += bytes.byteLength;
    if (overflow) {
      filter.write(bytes);
      return;
    }
    if (totalBytes > MAX_RESPONSE_FILTER_BYTES) {
      overflow = true;
      for (const c of chunks) {
        filter.write(c);
      }
      chunks.length = 0;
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
      let txt = dec.decode(merged);
      for (const op of ops) {
        txt = txt.split(op.find).join(op.replace || "");
      }
      filter.write(enc.encode(txt));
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
        .filter((t) => t && !t.active && !t.audible && !t.pinned && !t.discarded && !isOwnExtensionUrl(t.url || "") && typeof t.id === "number")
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
    const targetEnabled = Boolean(params.enabled);
    if (id === selfId && !targetEnabled && !params.allow_self) {
      return { ok: false, error: "refused_self_disable" };
    }
    await browser.management.setEnabled(id, targetEnabled);
    return { ok: true, id, enabled: targetEnabled };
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
    let ruleType = "direct";
    let ruleHost = params.host ? String(params.host) : "";
    let rulePort = Number(params.port || 0);
    if (params.proxy_url !== undefined && params.proxy_url !== null && String(params.proxy_url).trim()) {
      let parsedUrl;
      try {
        parsedUrl = new URL(String(params.proxy_url).trim());
      } catch (_) {
        return { ok: false, error: "invalid_proxy_url" };
      }
      const schemeMap = {
        "http:": "http",
        "https:": "https",
        "socks:": "socks",
        "socks5:": "socks",
        "socks4:": "socks4",
      };
      const mapped = schemeMap[String(parsedUrl.protocol || "").toLowerCase()];
      if (!mapped || !parsedUrl.hostname) {
        return { ok: false, error: "invalid_proxy_url" };
      }
      ruleType = mapped;
      ruleHost = parsedUrl.hostname;
      rulePort = parsedUrl.port ? Number(parsedUrl.port) : (mapped === "https" ? 443 : (mapped === "http" ? 80 : 1080));
    } else {
      const rawType = String(params.type || "direct").toLowerCase();
      const normType = rawType === "socks5" ? "socks" : rawType;
      ruleType = ["http", "https", "socks", "socks4", "direct"].includes(normType) ? normType : "direct";
    }
    const rule = {
      id: `pr-${++proxyRuleIdSeq}`,
      host_pattern: hostPat,
      type: ruleType,
      host: ruleHost,
      port: Number.isFinite(rulePort) ? rulePort : 0,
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
    const rawSpec = params.script && typeof params.script === "object" ? params.script : params;
    const inlineCode = typeof rawSpec.code === "string" && rawSpec.code.trim()
      ? rawSpec.code
      : (Array.isArray(rawSpec.js) && rawSpec.js.length > 0 && rawSpec.js[0] && typeof rawSpec.js[0] === "object" && typeof rawSpec.js[0].code === "string"
        ? rawSpec.js.map((j) => (j && typeof j.code === "string" ? j.code : "")).join("\n")
        : "");
    if (inlineCode) {
      const matches = Array.isArray(rawSpec.matches) && rawSpec.matches.length > 0
        ? rawSpec.matches.map((m) => String(m || "").trim()).filter(Boolean)
        : [];
      if (!matches.length) return { ok: false, error: "matches_required" };
      const id = String(rawSpec.id || `hgb-us-${++inlineScriptIdSeq}`).trim();
      const idx = inlineUserScripts.findIndex((s) => s.id === id);
      const entry = { id, matches, code: inlineCode.slice(0, 65536), world: "MAIN", mode: "inline" };
      if (idx >= 0) inlineUserScripts[idx] = entry;
      else {
        if (inlineUserScripts.length >= MAX_INLINE_USER_SCRIPTS) inlineUserScripts.shift();
        inlineUserScripts.push(entry);
      }
      return { ok: true, id, mode: "inline", matches };
    }
    if (!browser.scripting || typeof browser.scripting.registerContentScripts !== "function") {
      return { ok: false, error: "scripting_register_unavailable" };
    }
    const allowedKeys = [
      "id",
      "matches",
      "excludeMatches",
      "js",
      "css",
      "allFrames",
      "runAt",
      "world",
      "persistAcrossSessions",
    ];
    const spec = {};
    for (const k of allowedKeys) {
      if (rawSpec[k] !== undefined) spec[k] = rawSpec[k];
    }
    if (!spec.id) spec.id = `hgb-cs-${++inlineScriptIdSeq}`;
    await browser.scripting.registerContentScripts([spec]);
    return { ok: true, id: spec.id };
  }
  if (cmd === "script_list") {
    let scripts = [];
    if (browser.scripting && typeof browser.scripting.getRegisteredContentScripts === "function") {
      try { scripts = await browser.scripting.getRegisteredContentScripts(); } catch (_) {}
    }
    const combined = scripts.concat(inlineUserScripts.map((s) => ({ id: s.id, matches: s.matches, mode: "inline" })));
    return { ok: true, count: combined.length, scripts: combined };
  }
  if (cmd === "script_unregister") {
    const ids = Array.isArray(params.ids) ? params.ids.map(String) : (params.id ? [String(params.id)] : null);
    if (!ids) {
      inlineUserScripts.length = 0;
    } else {
      for (let i = inlineUserScripts.length - 1; i >= 0; i--) {
        if (ids.includes(inlineUserScripts[i].id)) inlineUserScripts.splice(i, 1);
      }
    }
    if (browser.scripting && typeof browser.scripting.unregisterContentScripts === "function") {
      try {
        await browser.scripting.unregisterContentScripts(ids ? { ids } : undefined);
      } catch (_) {}
    }
    return { ok: true, ids: ids || "all" };
  }
  if (cmd === "css_insert" || cmd === "css_remove") {
    if (tabId === null || !browser.scripting) return { ok: false, error: "scripting_css_unavailable" };
    const css = String(params.css || "");
    if (!css) return { ok: false, error: "css_required" };
    if (cmd === "css_insert") {
      await browser.scripting.insertCSS({ target: { tabId }, css });
      if (!appliedCssByTab.has(tabId)) appliedCssByTab.set(tabId, new Set());
      appliedCssByTab.get(tabId).add(css);
    } else {
      await browser.scripting.removeCSS({ target: { tabId }, css });
      const set = appliedCssByTab.get(tabId);
      if (set) set.delete(css);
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
  let currentTab = null;
  try {
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    currentTab = tab || null;
  } catch (_) {}
  if (currentTab && isPreferredWebTab(currentTab)) {
    if (typeof currentTab.id === "number") {
      lastActiveWebTabId = currentTab.id;
    }
    return currentTab;
  }
  if (lastActiveWebTabId !== null && typeof browser.tabs.get === "function") {
    try {
      const remembered = await browser.tabs.get(lastActiveWebTabId);
      if (remembered && !isOwnExtensionTab(remembered)) {
        return remembered;
      }
      lastActiveWebTabId = null;
    } catch (_) {
      lastActiveWebTabId = null;
    }
  }
  let activeAcrossWindows = [];
  try {
    activeAcrossWindows = await browser.tabs.query({ active: true });
    const bestActivePref = pickBestWebTab(activeAcrossWindows, true);
    if (bestActivePref) {
      if (typeof bestActivePref.id === "number") {
        lastActiveWebTabId = bestActivePref.id;
      }
      return bestActivePref;
    }
  } catch (_) {}
  try {
    const allTabs = await browser.tabs.query({});
    const bestAnyPref = pickBestWebTab(allTabs, true);
    if (bestAnyPref) {
      if (typeof bestAnyPref.id === "number") {
        lastActiveWebTabId = bestAnyPref.id;
      }
      return bestAnyPref;
    }
    const bestAny = pickBestWebTab(activeAcrossWindows, false) || pickBestWebTab(allTabs, false);
    if (bestAny) return bestAny;
  } catch (_) {}
  return currentTab;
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
  const hasExplicitTab = p.tab_id !== undefined && p.tab_id !== null && p.tab_id !== "";
  const explicitTabId = hasExplicitTab ? parseNumericId(p.tab_id) : null;
  if (hasExplicitTab && explicitTabId === null) {
    return { ok: false, error: "invalid_tab_id" };
  }
  let tab = null;
  const hasTabsGet = Boolean(browser.tabs && typeof browser.tabs.get === "function");
  if (explicitTabId !== null && hasTabsGet) {
    try { tab = await browser.tabs.get(explicitTabId); } catch (_) { tab = null; }
    if (!tab && !TAB_INDEPENDENT_ACTIONS.has(action) && action !== "ask_hagibis") {
      return { ok: false, error: "tab_not_found", tab_id: explicitTabId };
    }
  }
  if (!tab) tab = await getActiveTabSafe();
  const tabId = tab && typeof tab.id === "number"
    ? tab.id
    : (explicitTabId !== null && !hasTabsGet ? explicitTabId : null);

  if (DENIED_TAB_ACTIONS.has(action) && tab && tab.url && isDeniedUrl(tab.url)) {
    let host = "";
    try { host = new URL(tab.url).hostname; } catch (_) {}
    return { ok: false, error: "domain_denied_by_user_policy", host };
  }

  if (action === "failed_requests_list") {
    const items = (explicitTabId !== null && !p.all_tabs)
      ? bridgeState.failedRequests.filter((f) => f && f.tab_id === explicitTabId)
      : bridgeState.failedRequests.slice();
    return { ok: true, count: items.length, items };
  }
  if (action === "visual_diff_set_baseline") {
    const key = tabId !== null ? String(tabId) : "global";
    const dataUrl = typeof p.data_url === "string" ? p.data_url : "";
    if (!dataUrl) return { ok: false, error: "empty_baseline" };
    if (baselineShotsByTab.size >= 8 && !baselineShotsByTab.has(key)) {
      const oldest = baselineShotsByTab.keys().next().value;
      baselineShotsByTab.delete(oldest);
    }
    baselineShotsByTab.set(key, dataUrl);
    return { ok: true, key, byte_len: dataUrl.length };
  }
  if (action === "visual_diff_get_baseline") {
    const key = tabId !== null ? String(tabId) : "global";
    const dataUrl = baselineShotsByTab.get(key) || null;
    return { ok: Boolean(dataUrl), key, data_url: dataUrl };
  }
  if (action === "clear_failed_requests") {
    bridgeState.failedRequests.length = 0;
    return { ok: true, cleared: true };
  }
  if (action === "web_vitals") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    return await sendTabMessageSafe(tabId, { type: "hagibis_get_web_vitals" });
  }
  if (action === "layout_overflow_check") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    return await sendTabMessageSafe(tabId, { type: "hagibis_check_layout_overflow" });
  }
  if (action === "viewport_preset") {
    const preset = String(p.preset || "desktop").toLowerCase();
    const dims = preset === "mobile"
      ? { width: 390, height: 844 }
      : (preset === "tablet" ? { width: 768, height: 1024 } : { width: 1440, height: 900 });
    let resized = false;
    if (tab && typeof tab.windowId === "number" && browser.windows && typeof browser.windows.update === "function") {
      try {
        await browser.windows.update(tab.windowId, dims);
        resized = true;
      } catch (_) {}
    }
    let overflow = null;
    if (tabId !== null && (!tab || !isDeniedUrl(tab.url || ""))) {
      try { overflow = await sendTabMessageSafe(tabId, { type: "hagibis_check_layout_overflow" }); } catch (_) {}
    }
    return { ok: true, preset, ...dims, resized, overflow };
  }
  if (action === "undo_page_changes") {
    let cssRemoved = 0;
    if (tabId !== null && browser.scripting && typeof browser.scripting.removeCSS === "function") {
      const set = appliedCssByTab.get(tabId);
      if (set) {
        for (const css of set) {
          try { await browser.scripting.removeCSS({ target: { tabId }, css }); cssRemoved += 1; } catch (_) {}
        }
        appliedCssByTab.delete(tabId);
      }
    }
    const neckoCleared = neckoRules.length;
    neckoRules.length = 0;
    let mocksCleared = false;
    let highlightsCleared = false;
    if (tabId !== null) {
      try { await sendTabMessageSafe(tabId, { type: "hagibis_clear_network_mocks" }); mocksCleared = true; } catch (_) {}
      try { await sendTabMessageSafe(tabId, { type: "hagibis_clear_highlights" }); highlightsCleared = true; } catch (_) {}
    }
    return { ok: true, css_removed: cssRemoved, necko_cleared: neckoCleared, mocks_cleared: mocksCleared, highlights_cleared: highlightsCleared };
  }
  if (action === "scan_dev_servers") {
    if (typeof fetch !== "function") return { ok: false, error: "fetch_unavailable", servers: [] };
    const checks = DEV_SCAN_PORTS.map(async (port) => {
      const url = `http://127.0.0.1:${port}/`;
      const ctrl = typeof AbortController === "function" ? new AbortController() : null;
      const t = ctrl ? setTimeout(() => { try { ctrl.abort(); } catch (_) {} }, 700) : null;
      try {
        const opts = { method: "GET", redirect: "error" };
        if (ctrl) opts.signal = ctrl.signal;
        const resp = await fetch(url, opts);
        return { port, url, up: true, status: resp.status };
      } catch (_) {
        return { port, url, up: false, status: 0 };
      } finally {
        if (t !== null) clearTimeout(t);
      }
    });
    const servers = await Promise.all(checks);
    return { ok: true, servers };
  }
  if (action === "ollama_ps") {
    const modelBase = assertLoopbackIdeUrl(bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl);
    if (typeof fetch !== "function") return { ok: false, error: "fetch_unavailable", models: [] };
    const resp = await fetchWithTimeout(`${modelBase}/api/ps`, { method: "GET", redirect: "error" }, 8000);
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, models: Array.isArray(data.models) ? data.models : [] };
  }
  if (action === "ollama_warm_model") {
    const modelBase = assertLoopbackIdeUrl(bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl);
    const model = String(p.model || bridgeState.settings.selectedModel || DEFAULT_SETTINGS.selectedModel).trim();
    if (typeof fetch !== "function") return { ok: false, error: "fetch_unavailable" };
    const t0 = Date.now();
    const warmOptions = buildOllamaModelOptions(model, p, true);
    const warmCtrl = typeof AbortController === "function" ? new AbortController() : null;
    const warmTimer = warmCtrl ? setTimeout(() => { try { warmCtrl.abort(); } catch (_) {} }, 180000) : null;
    try {
      const fetchOpts = {
        method: "POST",
        redirect: "error",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ model, messages: [], keep_alive: "5m", stream: false, options: warmOptions }),
      };
      if (warmCtrl) fetchOpts.signal = warmCtrl.signal;
      const resp = await fetch(`${modelBase}/api/chat`, fetchOpts);
      return { ok: resp.ok, status: resp.status, model, duration_ms: Date.now() - t0 };
    } catch (err) {
      const isAbort = Boolean((warmCtrl && warmCtrl.signal && warmCtrl.signal.aborted) || (err && err.name === "AbortError"));
      return {
        ok: false,
        status: 0,
        model,
        duration_ms: Date.now() - t0,
        error: isAbort ? "warm_timeout" : String((err && err.message) || err),
      };
    } finally {
      if (warmTimer !== null) clearTimeout(warmTimer);
    }
  }
  if (action === "export_bug_report") {
    const lines = [
      `# Hagibis Bug Report`,
      `- **Generated**: ${new Date().toISOString()}`,
      `- **Title**: ${redactSecrets(String((tab && tab.title) || "Untitled").slice(0, 160))}`,
      `- **URL**: ${redactSecrets(String((tab && tab.url) || "unknown").slice(0, 300))}`,
    ];
    if (tabId !== null && (!tab || !isDeniedUrl(tab.url || ""))) {
      try {
        const intel = await sendTabMessageSafe(tabId, { type: "hagibis_extract_intelligence" });
        if (intel && intel.a11y) {
          lines.push(`- **A11y Score**: ${intel.a11y.score ?? "?"} (missing_alt=${intel.a11y.missing_alt ?? 0}, unlabeled=${intel.a11y.unlabeled_controls ?? 0})`);
        }
        if (intel && Array.isArray(intel.detected_stack) && intel.detected_stack.length) {
          lines.push(`- **Detected Stack**: ${intel.detected_stack.join(", ")}`);
        }
      } catch (_) {}
      try {
        const vit = await sendTabMessageSafe(tabId, { type: "hagibis_get_web_vitals" });
        if (vit && vit.ok) {
          lines.push(`- **Web Vitals**: LCP=${vit.lcp_ms ?? "?"}ms, CLS=${vit.cls ?? 0}, INP=${vit.inp_ms ?? "?"}ms, LongTasks=${vit.long_task_count ?? 0}, DOM=${vit.dom_nodes ?? 0}`);
        }
      } catch (_) {}
    }
    const errs = bridgeState.recentEvents.filter((e) => e && /error|fail|console/i.test(String(e.type || ""))).slice(0, 10);
    if (errs.length) {
      lines.push("", "## Recent Errors/Warnings", ...errs.map((e) => `- [${e.type}] ${redactSecrets(String(e.detail || e.url || "").slice(0, 200))}`));
    }
    if (bridgeState.failedRequests.length) {
      lines.push("", "## Failed Requests", ...bridgeState.failedRequests.slice(0, 10).map((f) => `- \`${f.method} ${f.status}\` ${f.url}${f.error ? ` (${f.error})` : ""}`));
    }
    const lastAsst = bridgeState.aiHistory.filter((m) => m && m.role === "assistant").slice(-1)[0];
    if (lastAsst && lastAsst.content) {
      lines.push("", "## Latest Ask Hagibis AI Diagnosis", String(lastAsst.content).slice(0, 4000));
    }
    return { ok: true, report_md: lines.join("\n") };
  }
  if (action === "heal_proposals_list" || action === "heal_patch_approve" || action === "heal_patch_rollback") {
    if (!nativePort) {
      return { ok: true, offline: true, proposals: [], snapshots: [] };
    }
    try {
      return await sendHostRpc(action, p);
    } catch (err) {
      return { ok: false, offline: true, error: String((err && err.message) || err), proposals: [], snapshots: [] };
    }
  }

  if (action === "tab_list") {
    const tabs = await browser.tabs.query({});
    return { ok: true, tabs: tabs.map(serializeTab) };
  }
  if (action === "tab_activate") {
    const targetId = parseNumericId(p.tab_id);
    if (targetId === null) return { ok: false, error: "invalid_tab_id" };
    const updated = await browser.tabs.update(targetId, { active: true });
    return { ok: true, tab: serializeTab(updated) };
  }
  if (action === "semantic_dom") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await sendTabMessageSafe(tabId, {
      type: "hagibis_get_semantic_dom",
      max_nodes: Number(p.max_nodes || 120),
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "dom_query") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await sendTabMessageSafe(tabId, {
      type: "hagibis_dom_query",
      selector: String(p.selector || "button, a, input"),
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "computed_style") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await sendTabMessageSafe(tabId, {
      type: "hagibis_get_computed_style",
      selector: String(p.selector || "body"),
      properties: Array.isArray(p.properties) ? p.properties : undefined,
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "dispatch_event") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await sendTabMessageSafe(tabId, {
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
    let cookies = [];
    if (browser.cookies && typeof browser.cookies.getAll === "function") {
      try { cookies = await browser.cookies.getAll({ url: tab.url }); } catch (_) { cookies = []; }
    }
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
    const result = await sendTabMessageSafe(tabId, {
      type: "hagibis_hmr_apply",
      hmr_id: "manual",
      event_type: "js_reload",
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "set_network_mock") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await sendTabMessageSafe(tabId, {
      type: "hagibis_set_network_mock",
      mock: p.mock || p,
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "clear_network_mocks") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const result = await sendTabMessageSafe(tabId, {
      type: "hagibis_clear_network_mocks",
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "send_page_context") {
    if (!tab || tabId === null) return { ok: false, error: "no_active_tab" };
    let sem = null;
    try {
      sem = await sendTabMessageSafe(tabId, { type: "hagibis_get_semantic_dom", max_nodes: 80 });
    } catch (err) {
      return { ok: false, sent: false, error: String((err && err.message) || err || "content_script_unavailable") };
    }
    if (!sem || typeof sem !== "object" || sem.ok === false) {
      return { ok: false, sent: false, error: (sem && sem.error) || "content_script_unavailable" };
    }
    const safeSem = { ...sem, nodes: sanitizeNodeListForRelay(sem.nodes) };
    postNative({
      type: "page_context",
      tab_id: tabId,
      url: tab.url || "",
      title: tab.title || "",
      semantic_dom: safeSem,
      ts_ms: Date.now(),
    });
    return {
      ok: true,
      sent: true,
      node_count: Array.isArray(sem.nodes) ? sem.nodes.length : 0,
    };
  }
  if (action === "capture_screenshot") {
    if (!browser.tabs || typeof browser.tabs.captureVisibleTab !== "function") {
      return { ok: false, error: "capture_api_unavailable" };
    }
    const targetWinId = tab && typeof tab.windowId === "number" ? tab.windowId : null;
    if (targetWinId !== null && typeof browser.tabs.query === "function") {
      try {
        const [visTab] = await browser.tabs.query({ active: true, windowId: targetWinId });
        if (visTab && visTab.url && isDeniedUrl(visTab.url)) {
          let host = "";
          try { host = new URL(visTab.url).hostname; } catch (_) {}
          return { ok: false, error: "domain_denied_by_user_policy", host };
        }
      } catch (_) {}
    }
    const dataUrl = await browser.tabs.captureVisibleTab(targetWinId, { format: "png" });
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
    const result = await sendTabMessageSafe(tabId, {
      type: msgType,
      selector: p.selector,
      duration_ms: p.duration_ms,
    });
    return { ok: true, tab_id: tabId, result };
  }
  if (action === "macro_start" || action === "macro_stop" || action === "macro_get" || action === "macro_replay") {
    const effectiveTid = (action === "macro_stop" && bridgeState.macroRecording && bridgeState.macroRecording.active && typeof bridgeState.macroRecording.tabId === "number")
      ? bridgeState.macroRecording.tabId
      : tabId;
    if (effectiveTid === null) return { ok: false, error: "no_active_tab" };
    const msgType = `hagibis_${action}`;
    const result = await sendTabMessageSafe(effectiveTid, {
      type: msgType,
      steps: p.steps,
    });
    if (action === "macro_start" && (!result || result.ok !== false)) {
      bridgeState.macroRecording = { active: true, tabId: effectiveTid };
    } else if (action === "macro_stop") {
      if (!result || result.ok !== false) {
        bridgeState.macroRecording = { active: false, tabId: null };
      }
      if (result && Array.isArray(result.steps) && result.steps.length > 0) {
        postNative({
          type: "macro_recorded",
          tab_id: effectiveTid,
          url: tab ? tab.url || "" : "",
          steps: result.steps,
          ts_ms: Date.now(),
        });
      }
    }
    return { ok: true, tab_id: effectiveTid, result };
  }
  if (action === "extract_intelligence") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const intelligence = await sendTabMessageSafe(tabId, {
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
    let cookies = [];
    if (browser.cookies && typeof browser.cookies.getAll === "function") {
      try { cookies = await browser.cookies.getAll({ url: tab.url }); } catch (_) { cookies = []; }
    }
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
      domState = await sendTabMessageSafe(tab.id, { type: "hagibis_export_dom_state" });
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
      let cookies = [];
      try { cookies = await browser.cookies.getAll({ url: tab.url }); } catch (_) { cookies = []; }
      for (const c of cookies) {
        try {
          await browser.cookies.remove({ url: tab.url, name: c.name });
          removedCookies += 1;
        } catch (_) {}
      }
    }
    let domRes = null;
    try {
      domRes = await sendTabMessageSafe(tab.id, { type: "hagibis_clear_site_storage" });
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
      const resp = await fetchWithTimeout(`${baseUrl}/api/cognitive/status`, { method: "GET", headers }, 8000);
      const body = await resp.json().catch(() => ({}));
      if (resp.ok && body && typeof body === "object") {
        const engaged = Boolean(
          (body.alignment && body.alignment.kill_switch_engaged !== undefined)
            ? body.alignment.kill_switch_engaged
            : body.kill_switch_engaged
        );
        const changed = bridgeState.killSwitchEngaged !== engaged;
        bridgeState.killSwitchEngaged = engaged;
        if (changed) broadcastUiEvent({ type: "kill_switch", engaged });
      }
      return { ok: resp.ok, status: resp.status, kill_switch_engaged: bridgeState.killSwitchEngaged, data: body };
    }
    const resp = await fetchWithTimeout(`${baseUrl}/api/cognitive/kill_switch`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        engaged: Boolean(p.engaged),
        reason: String(p.reason || "firefox_extension"),
      }),
    }, 8000);
    const body = await resp.json().catch(() => ({}));
    if (resp.ok) {
      bridgeState.killSwitchEngaged = Boolean(p.engaged);
      broadcastUiEvent({ type: "kill_switch", engaged: bridgeState.killSwitchEngaged });
    }
    return { ok: resp.ok, status: resp.status, kill_switch_engaged: bridgeState.killSwitchEngaged, data: body };
  }
  if (action === "ide_models") {
    const modelBase = assertLoopbackIdeUrl(bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl);
    const isOllamaPort = /:11434$/i.test(modelBase);
    if (isOllamaPort) {
      const resp = await fetchWithTimeout(`${modelBase}/api/tags`, { method: "GET" }, 8000);
      const raw = await resp.json().catch(() => ({}));
      const list = Array.isArray(raw.models)
        ? raw.models.map((m) => {
            const rawSize = Number(m && m.size);
            const hasSize = Number.isFinite(rawSize) && rawSize > 0;
            return {
              id: m.name || m.model || "",
              provider: "ollama",
              size: hasSize ? rawSize : 0,
              size_gb: hasSize ? Number((rawSize / 1e9).toFixed(2)) : null,
              heavy: hasSize && rawSize > 1500000000,
            };
          }).filter((m) => m.id)
        : [];
      list.sort((a, b) => {
        const sa = a.size > 0 ? a.size : Number.MAX_SAFE_INTEGER;
        const sb = b.size > 0 ? b.size : Number.MAX_SAFE_INTEGER;
        if (sa !== sb) return sa - sb;
        const pa = /qwen2\.5-coder:1\.5b|1\.5b|1b|qwen|coder/i.test(a.id) ? 0 : 1;
        const pb = /qwen2\.5-coder:1\.5b|1\.5b|1b|qwen|coder/i.test(b.id) ? 0 : 1;
        if (pa !== pb) return pa - pb;
        return a.id.localeCompare(b.id);
      });
      const savedModel = bridgeState.settings.selectedModel || "";
      const active = (savedModel && (list.length === 0 || list.some((m) => m.id === savedModel)))
        ? savedModel
        : (pickSmallestOllamaModel(raw.models) || (list[0] ? list[0].id : ""));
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
    const resp = await fetchWithTimeout(`${modelBase}/api/models`, { method: "GET", headers }, 8000);
    const rawData = await resp.json().catch(() => ({}));
    const data = Array.isArray(rawData)
      ? {
          active_model: bridgeState.settings.selectedModel || (rawData[0] ? (typeof rawData[0] === "string" ? rawData[0] : (rawData[0].id || rawData[0].name || rawData[0].model || "")) : ""),
          models: rawData,
        }
      : rawData;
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
        await fetchWithTimeout(`${ideBase}/api/model/select`, {
          method: "POST",
          headers,
          body: JSON.stringify({ model: chosen, provider: p.provider || "ollama" }),
        }, 4000);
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
    const resp = await fetchWithTimeout(`${modelBase}/api/model/select`, {
      method: "POST",
      headers,
      body: JSON.stringify({ model: chosen, provider: p.provider ? String(p.provider).trim() : undefined }),
    }, 8000);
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
    const resp = await fetchWithTimeout(`${baseUrl}/api/cognitive/pipeline/step`, {
      method: "POST",
      headers,
      body: JSON.stringify({ layer: stage, stage }),
    }, 10000);
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, stage, data };
  }
  if (action === "ai_chat_history") {
    await loadAiHistory();
    return { ok: true, history: bridgeState.aiHistory.slice() };
  }
  if (action === "ai_chat_clear") {
    await loadAiHistory();
    bridgeState.aiHistory = [];
    bridgeState.aiLastError = null;
    bridgeState.aiHistoryVersion += 1;
    await saveAiHistory();
    return { ok: true, cleared: true, ai_history_version: bridgeState.aiHistoryVersion };
  }
  if (action === "ask_hagibis_cancel") {
    const hadActive = cancelActiveAiRequest("cancelled_by_user");
    return { ok: true, cancelled: hadActive, reason: hadActive ? "cancelled_by_user" : "none" };
  }
  if (action === "clear_picked_element") {
    bridgeState.lastPickedElement = null;
    broadcastUiEvent({ type: "picked_element", element: null });
    return { ok: true, cleared: true };
  }
  if (action === "browser_inbox_list") {
    const rpc = await sendHostRpc("browser_inbox_list", {});
    if (rpc && rpc.ok) {
      return { ok: true, count: Number(rpc.count || 0), items: Array.isArray(rpc.items) ? rpc.items : [] };
    }
    return { ok: false, error: (rpc && rpc.error) || "bridge_offline", items: [] };
  }
  if (action === "ide_search") {
    const ideBase = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
    const query = String(p.query || "").trim();
    if (!query) return { ok: false, error: "empty_query" };
    const headers = { "Content-Type": "application/json" };
    if (bridgeState.settings.ideToken) headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    const resp = await fetchWithTimeout(`${ideBase}/api/global_search`, {
      method: "POST",
      redirect: "error",
      headers,
      body: JSON.stringify({ query }),
    }, 12000);
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, data };
  }
  if (action === "ide_rca") {
    const ideBase = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
    const headers = { "Content-Type": "application/json" };
    if (bridgeState.settings.ideToken) headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    const latestErr = bridgeState.recentEvents.find((ev) => ev && /error|fail|console/i.test(String(ev.type || "")));
    const denied = Boolean(tab && tab.url && isDeniedUrl(tab.url));
    const errText = String(p.error || (latestErr ? `${latestErr.type}: ${latestErr.detail || ""}` : "")).slice(0, 600);
    const pageUrl = denied ? "" : (tab ? tab.url || "" : "");
    const failedList = denied ? [] : bridgeState.failedRequests.slice(0, 6);
    const pickedEl = denied ? null : bridgeState.lastPickedElement;
    const symptomParts = [];
    if (errText) symptomParts.push(errText);
    if (pageUrl) symptomParts.push(`url=${pageUrl}`);
    if (failedList.length) symptomParts.push(`failed=${failedList.map((f) => `${f.method} ${f.status} ${f.url}`).join("; ").slice(0, 240)}`);
    if (pickedEl && pickedEl.selector) symptomParts.push(`el=${pickedEl.selector}`);
    const body = {
      symptom: symptomParts.join(" | ") || "browser_runtime_diagnostics",
      url: pageUrl,
      error: errText,
      failed_requests: failedList,
      picked_element: pickedEl,
    };
    const resp = await fetchWithTimeout(`${ideBase}/api/ide/rca`, {
      method: "POST",
      redirect: "error",
      headers,
      body: JSON.stringify(body),
    }, 15000);
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, data };
  }
  if (action === "ide_run_tests") {
    const ideBase = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
    const headers = { "Content-Type": "application/json" };
    if (bridgeState.settings.ideToken) headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    const resp = await fetchWithTimeout(`${ideBase}/api/tests/run`, {
      method: "POST",
      redirect: "error",
      headers,
      body: JSON.stringify({ filter: p.filter ? String(p.filter).trim() : undefined }),
    }, 60000);
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, data };
  }
  if (action === "ide_checkpoints") {
    const ideBase = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
    const headers = { "Content-Type": "application/json" };
    if (bridgeState.settings.ideToken) headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    const op = String(p.op || "list").toLowerCase();
    let resp;
    if (op === "create") {
      resp = await fetchWithTimeout(`${ideBase}/api/checkpoints/create`, {
        method: "POST",
        redirect: "error",
        headers,
        body: JSON.stringify({ label: String(p.label || "browser-checkpoint").slice(0, 80) }),
      }, 12000);
    } else if (op === "restore") {
      const ckptId = String(p.id || p.checkpoint_id || "").trim();
      if (p.path) {
        resp = await fetchWithTimeout(`${ideBase}/api/checkpoints/restore_file`, {
          method: "POST",
          redirect: "error",
          headers,
          body: JSON.stringify({ checkpoint_id: ckptId, path: String(p.path) }),
        }, 12000);
      } else {
        resp = await fetchWithTimeout(`${ideBase}/api/rollback`, {
          method: "POST",
          redirect: "error",
          headers,
          body: JSON.stringify({ checkpoint_id: ckptId }),
        }, 12000);
      }
    } else {
      resp = await fetchWithTimeout(`${ideBase}/api/checkpoints`, { method: "GET", redirect: "error", headers }, 10000);
    }
    const data = await resp.json().catch(() => ({}));
    return { ok: resp.ok, status: resp.status, op, data };
  }
  if (action === "ide_hitl_pending") {
    const ideBase = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
    const cockpitOrigin = extractLoopbackOrigin(bridgeState.settings.cockpitUrl || DEFAULT_SETTINGS.cockpitUrl);
    const headers = {};
    if (bridgeState.settings.ideToken) headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    let ideHitl = null;
    let cockpitState = null;
    try {
      const r1 = await fetchWithTimeout(`${ideBase}/api/cognitive/hitl`, { method: "GET", redirect: "error", headers }, 8000);
      if (r1.ok) ideHitl = await r1.json().catch(() => null);
    } catch (_) {}
    try {
      const r2 = await fetchWithTimeout(`${cockpitOrigin}/api/cockpit/state`, { method: "GET", redirect: "error", headers }, 8000);
      if (r2.ok) cockpitState = await r2.json().catch(() => null);
    } catch (_) {}
    if (!cockpitState) {
      try {
        const r3 = await fetchWithTimeout(`${ideBase}/api/cockpit/state`, { method: "GET", redirect: "error", headers }, 8000);
        if (r3.ok) cockpitState = await r3.json().catch(() => null);
      } catch (_) {}
    }
    const normPending = (ideHitl && Array.isArray(ideHitl.pending))
      ? ideHitl.pending
      : (cockpitState && Array.isArray(cockpitState.pending_approvals)
        ? cockpitState.pending_approvals
        : (cockpitState && Array.isArray(cockpitState.pending_tools)
          ? cockpitState.pending_tools
          : (cockpitState && Array.isArray(cockpitState.pending) ? cockpitState.pending : [])));
    const normalizedIdeHitl = ideHitl && typeof ideHitl === "object"
      ? { ...ideHitl, pending: normPending }
      : { pending: normPending };
    return { ok: Boolean(ideHitl || cockpitState), ide_hitl: normalizedIdeHitl, cockpit_state: cockpitState };
  }
  if (action === "ide_hitl_decide") {
    const decision = String(p.decision || "").toLowerCase() === "approve" ? "approve" : "deny";
    const id = String(p.id || "").trim();
    const ideBase = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
    const headers = { "Content-Type": "application/json" };
    if (bridgeState.settings.ideToken) headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    let ideRes = null;
    const hitlPayload = decision === "approve"
      ? { id, challenge_id: p.challenge_id || id, approved: true, signature_hex: p.signature_hex || "" }
      : { id, approved: false };
    try {
      const r1 = await fetchWithTimeout(`${ideBase}/api/cognitive/hitl/${decision}`, {
        method: "POST",
        redirect: "error",
        headers,
        body: JSON.stringify(hitlPayload),
      }, 8000);
      ideRes = { ok: r1.ok, status: r1.status, data: await r1.json().catch(() => ({})) };
    } catch (err) {
      ideRes = { ok: false, error: String((err && err.message) || err) };
    }
    if (!ideRes.ok) {
      try {
        const cockpitOrigin = extractLoopbackOrigin(bridgeState.settings.cockpitUrl || DEFAULT_SETTINGS.cockpitUrl);
        const r2 = await fetchWithTimeout(`${cockpitOrigin}/api/agent/approve_tool`, {
          method: "POST",
          redirect: "error",
          headers,
          body: JSON.stringify({ id, approved: decision === "approve" }),
        }, 8000);
        if (r2.ok) {
          return { ok: true, status: r2.status, decision, source: "cockpit", data: await r2.json().catch(() => ({})) };
        }
      } catch (_) {}
      try {
        const r3 = await fetchWithTimeout(`${ideBase}/api/agent/approve_tool`, {
          method: "POST",
          redirect: "error",
          headers,
          body: JSON.stringify({ id, approved: decision === "approve" }),
        }, 8000);
        if (r3.ok) {
          return { ok: true, status: r3.status, decision, source: "web_ide_tool", data: await r3.json().catch(() => ({})) };
        }
      } catch (_) {}
    }
    return { ok: Boolean(ideRes && ideRes.ok), decision, source: "web_ide", data: ideRes };
  }
  if (action === "dev_snapshot_list") {
    if (!browser.storage || !browser.storage.local) return { ok: true, snapshots: [] };
    const res = await browser.storage.local.get(DEV_SNAPSHOTS_STORAGE_KEY).catch(() => ({}));
    const list = Array.isArray(res[DEV_SNAPSHOTS_STORAGE_KEY]) ? res[DEV_SNAPSHOTS_STORAGE_KEY] : [];
    return {
      ok: true,
      snapshots: list.map((s) => ({ name: s.name, url: s.url, tab_count: Array.isArray(s.tabs) ? s.tabs.length : 0, ts_ms: s.ts_ms })),
    };
  }
  if (action === "dev_snapshot_save") {
    const name = String(p.name || "").trim().slice(0, 64);
    if (!name) return { ok: false, error: "empty_snapshot_name" };
    if (!tab || !tab.url) return { ok: false, error: "no_active_tab" };
    if (isDeniedUrl(tab.url)) return { ok: false, error: "domain_denied_by_user_policy" };
    let cookies = [];
    try { cookies = await browser.cookies.getAll({ url: tab.url }); } catch (_) {}
    let domState = null;
    if (tabId !== null) {
      try { domState = await sendTabMessageSafe(tabId, { type: "hagibis_export_dom_state" }); } catch (_) {}
    }
    let openUrls = [];
    try {
      const all = await browser.tabs.query({});
      openUrls = all.filter((t) => t && isPreferredWebTab(t) && !isDeniedUrl(t.url || "")).slice(0, 12).map((t) => ({ url: t.url, title: t.title || "" }));
    } catch (_) {}
    const entry = { name, url: tab.url, cookies, dom_state: domState, tabs: openUrls, ts_ms: Date.now() };
    const res = (browser.storage && browser.storage.local)
      ? await browser.storage.local.get(DEV_SNAPSHOTS_STORAGE_KEY).catch(() => ({}))
      : {};
    const list = (Array.isArray(res[DEV_SNAPSHOTS_STORAGE_KEY]) ? res[DEV_SNAPSHOTS_STORAGE_KEY] : []).filter((s) => s && s.name !== name);
    list.unshift(entry);
    if (list.length > MAX_DEV_SNAPSHOTS) list.length = MAX_DEV_SNAPSHOTS;
    if (browser.storage && browser.storage.local) {
      await browser.storage.local.set({ [DEV_SNAPSHOTS_STORAGE_KEY]: list }).catch(() => {});
    }
    return { ok: true, saved: true, name, url: tab.url, cookie_count: cookies.length, tab_count: openUrls.length };
  }
  if (action === "dev_snapshot_load") {
    const name = String(p.name || "").trim();
    if (!name) return { ok: false, error: "empty_snapshot_name" };
    const res = (browser.storage && browser.storage.local)
      ? await browser.storage.local.get(DEV_SNAPSHOTS_STORAGE_KEY).catch(() => ({}))
      : {};
    const list = Array.isArray(res[DEV_SNAPSHOTS_STORAGE_KEY]) ? res[DEV_SNAPSHOTS_STORAGE_KEY] : [];
    const snap = list.find((s) => s && s.name === name);
    if (!snap) return { ok: false, error: "snapshot_not_found", name };
    if (snap.url && isDeniedUrl(snap.url)) return { ok: false, error: "domain_denied_by_user_policy" };
    let imported = 0;
    for (const c of (Array.isArray(snap.cookies) ? snap.cookies : [])) {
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
    if (tabId !== null && snap.dom_state) {
      try { await sendTabMessageSafe(tabId, { type: "hagibis_import_dom_state", dom_state: snap.dom_state }); } catch (_) {}
    }
    return { ok: true, loaded: true, name, url: snap.url, cookie_count: imported };
  }
  if (action === "dev_snapshot_delete") {
    const name = String(p.name || "").trim();
    if (!name) return { ok: false, error: "empty_snapshot_name" };
    const res = (browser.storage && browser.storage.local)
      ? await browser.storage.local.get(DEV_SNAPSHOTS_STORAGE_KEY).catch(() => ({}))
      : {};
    const list = Array.isArray(res[DEV_SNAPSHOTS_STORAGE_KEY]) ? res[DEV_SNAPSHOTS_STORAGE_KEY] : [];
    const next = list.filter((s) => s && s.name !== name);
    if (browser.storage && browser.storage.local) {
      await browser.storage.local.set({ [DEV_SNAPSHOTS_STORAGE_KEY]: next }).catch(() => {});
    }
    return { ok: true, deleted: list.length !== next.length, name, remaining: next.length };
  }
  if (action === "cockpit_status") {
    const origin = extractLoopbackOrigin(bridgeState.settings.cockpitUrl || DEFAULT_SETTINGS.cockpitUrl);
    if (typeof fetch !== "function") return { ok: false, error: "fetch_unavailable" };
    const t0 = Date.now();
    const headers = {};
    if (bridgeState.settings.ideToken) headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
    let resp = await fetchWithTimeout(`${origin}/health`, { method: "GET", redirect: "error" }, 8000);
    if (resp.status === 404) {
      resp = await fetchWithTimeout(`${origin}/api/health`, { method: "GET", redirect: "error" }, 8000);
    }
    const text = await resp.text().catch(() => "");
    let healthData = {};
    try { healthData = text ? JSON.parse(text) : {}; } catch (_) { healthData = { raw: text.slice(0, 400) }; }
    let cockpitData = null;
    for (const cPath of ["/api/cockpit/state", "/api/cockpit/status"]) {
      try {
        const cResp = await fetchWithTimeout(`${origin}${cPath}`, { method: "GET", redirect: "error", headers }, 8000);
        if (cResp.ok) {
          cockpitData = await cResp.json().catch(() => null);
          if (cockpitData) break;
        }
      } catch (_) {}
    }
    return {
      ok: resp.ok,
      status: resp.status,
      endpoint: origin,
      duration_ms: Date.now() - t0,
      data: cockpitData ? { health: healthData, cockpit: cockpitData } : healthData,
    };
  }
  if (action === "trigger_self_heal") {
    const url = tab ? tab.url || "" : "";
    const latestErr = bridgeState.recentEvents.find((ev) => ev && /error|fail|console/i.test(String(ev.type || "")));
    let semExcerpt = null;
    if (tabId !== null) {
      try {
        const sem = await sendTabMessageSafe(tabId, { type: "hagibis_get_semantic_dom", max_nodes: 30 });
        if (sem && Array.isArray(sem.nodes)) {
          semExcerpt = sanitizeNodeListForRelay(sem.nodes.slice(0, 20));
        }
      } catch (_) {}
    }
    const errMsg = latestErr
      ? `${latestErr.type}: ${latestErr.detail || latestErr.url || "error"}`
      : "Operator-triggered self-heal check";
    postNative({
      type: "runtime_error",
      error_type: "healing_trigger",
      message: errMsg.slice(0, 500),
      source_url: url,
      url,
      line: 1,
      col: 1,
      tab_id: tabId,
      semantic_excerpt: semExcerpt,
      ts_ms: Date.now(),
    });
    return {
      ok: true,
      dispatched: true,
      tab_id: tabId,
      url,
      error_preview: errMsg.slice(0, 200),
      node_count: semExcerpt ? semExcerpt.length : 0,
    };
  }
  if (action === "run_agent_steps") {
    if (tabId === null) return { ok: false, error: "no_active_tab" };
    const rawSteps = Array.isArray(p.steps) ? p.steps : [];
    if (rawSteps.length === 0) return { ok: false, error: "empty_steps" };
    const steps = rawSteps.slice(0, MAX_AGENT_STEPS);
    const dryRun = Boolean(p.dry_run);
    const results = [];
    let executed = 0;
    let failed = 0;
    for (let i = 0; i < steps.length; i++) {
      const step = steps[i];
      const kind = step && typeof step === "object" ? String(step.action || step.kind || "").toLowerCase() : "";
      if (!ALLOWED_AGENT_STEP_KINDS.has(kind)) {
        failed += 1;
        results.push({ index: i, action: kind, ok: false, error: `unsupported_agent_step:${kind}` });
        continue;
      }
      try {
        let r = null;
        if (dryRun && (kind === "click" || kind === "input" || kind === "scroll")) {
          r = await sendTabMessageSafe(tabId, {
            type: "hagibis_highlight_selector",
            selector: step.selector,
            duration_ms: Number(step.duration_ms || 2000),
          });
          if (r && typeof r === "object") r.dry_run = true;
        } else if (kind === "click" || kind === "input" || kind === "scroll") {
          r = await sendTabMessageSafe(tabId, {
            ...step,
            type: "hagibis_dispatch_synthetic_event",
            event_kind: kind,
          });
        } else if (kind === "highlight") {
          r = await sendTabMessageSafe(tabId, {
            type: "hagibis_highlight_selector",
            selector: step.selector,
            duration_ms: step.duration_ms,
          });
        } else if (kind === "extract_intelligence") {
          r = await sendTabMessageSafe(tabId, { type: "hagibis_extract_intelligence" });
        } else if (kind === "semantic_dom") {
          r = await sendTabMessageSafe(tabId, {
            type: "hagibis_get_semantic_dom",
            max_nodes: Number(step.max_nodes || 60),
          });
        }
        const ok = Boolean(r && r.ok !== false && !r.error);
        if (ok) executed += 1;
        else failed += 1;
        results.push({ index: i, action: kind, ok, result: r });
      } catch (err) {
        failed += 1;
        results.push({ index: i, action: kind, ok: false, error: String(err && err.message ? err.message : err) });
      }
    }
    return { ok: failed === 0, executed, failed, total: steps.length, results };
  }
  if (action === "ask_hagibis") {
    const prompt = String(p.prompt || "").trim();
    if (!prompt) return { ok: false, error: "empty_prompt" };
    const isTabDenied = Boolean(tab && tab.url && isDeniedUrl(tab.url));
    const url = (!isTabDenied && tab) ? (tab.url || "") : "";
    const title = (!isTabDenied && tab) ? (tab.title || "") : "";
    postNative({ type: "ai_prompt", prompt, url, title, ts_ms: Date.now() });
    if (p.use_ide === false) {
      return { ok: true, mode: "native_relay", queued: true };
    }
    if (typeof fetch !== "function") {
      return { ok: false, error: "fetch_unavailable", attempts: [] };
    }
    await loadAiHistory();
    bridgeState.aiLastError = null;

    if (activeAiAbortController) {
      cancelActiveAiRequest("superseded");
    }
    const hasExplicitTimeout = p.timeout_ms !== undefined && p.timeout_ms !== null;
    const requestedModelName = String(p.model || bridgeState.settings.selectedModel || DEFAULT_SETTINGS.selectedModel).trim();
    const initialTimeoutMs = Math.max(200, Math.min(900000, Number(hasExplicitTimeout ? p.timeout_ms : 420000)));
    const effectiveInitialTimeoutMs = (!hasExplicitTimeout && isUltraHeavyCpuModel(requestedModelName))
      ? 60000
      : initialTimeoutMs;
    const streamIdleMs = hasExplicitTimeout ? initialTimeoutMs : 180000;
    const ceilingTimeoutMs = 900000;
    let usedModel = requestedModelName;
    let activePartial = { text: "", thinkingChars: 0 };
    let controller = typeof AbortController === "function" ? new AbortController() : null;
    activeAiAbortController = controller;
    activeAiCancelReason = "";
    let timedOut = false;
    let requestFinished = false;
    let ollamaBaseForProbe = "";
    let timeoutHandle = null;
    let ceilingHandle = null;
    let busyExtensions = 0;
    const MAX_BUSY_EXTENSIONS = 2;
    const totalStart = Date.now();
    const probeOllamaBusy = async () => {
      if (!ollamaBaseForProbe || typeof fetch !== "function") return false;
      const probeCtrl = typeof AbortController === "function" ? new AbortController() : null;
      const probeTimer = probeCtrl ? setTimeout(() => { try { probeCtrl.abort(); } catch (_) {} }, 3000) : null;
      try {
        const opts = { method: "GET", redirect: "error" };
        if (probeCtrl) opts.signal = probeCtrl.signal;
        const psResp = await fetch(`${ollamaBaseForProbe}/api/ps`, opts);
        if (!psResp.ok) return false;
        const psJson = await psResp.json().catch(() => ({}));
        return Boolean(Array.isArray(psJson.models) && psJson.models.length > 0);
      } catch (_) {
        return false;
      } finally {
        if (probeTimer !== null) clearTimeout(probeTimer);
      }
    };
    const scheduleAbortTimeout = (ms) => {
      if (!controller || requestFinished) return;
      if (timeoutHandle !== null) clearTimeout(timeoutHandle);
      const thisCtrl = controller;
      timeoutHandle = setTimeout(() => {
        if (requestFinished || thisCtrl !== controller || (thisCtrl.signal && thisCtrl.signal.aborted)) return;
        const isUltraStalled = isUltraHeavyCpuModel(usedModel) && activePartial.text.length === 0 && activePartial.thinkingChars === 0;
        if (!hasExplicitTimeout && !isUltraStalled && busyExtensions < MAX_BUSY_EXTENSIONS && (Date.now() - totalStart < ceilingTimeoutMs - 10000)) {
          probeOllamaBusy().then((busy) => {
            if (requestFinished || thisCtrl !== controller || (thisCtrl.signal && thisCtrl.signal.aborted)) return;
            if (busy && busyExtensions < MAX_BUSY_EXTENSIONS && (Date.now() - totalStart < ceilingTimeoutMs - 10000)) {
              busyExtensions += 1;
              scheduleAbortTimeout(streamIdleMs);
              return;
            }
            timedOut = true;
            try { thisCtrl.abort(); } catch (_) {}
          }).catch(() => {
            if (requestFinished || thisCtrl !== controller || (thisCtrl.signal && thisCtrl.signal.aborted)) return;
            timedOut = true;
            try { thisCtrl.abort(); } catch (_) {}
          });
          return;
        }
        timedOut = true;
        try { thisCtrl.abort(); } catch (_) {}
      }, ms);
    };
    const clearAllTimers = () => {
      if (timeoutHandle !== null) { clearTimeout(timeoutHandle); timeoutHandle = null; }
      if (ceilingHandle !== null) { clearTimeout(ceilingHandle); ceilingHandle = null; }
    };
    if (controller) {
      scheduleAbortTimeout(effectiveInitialTimeoutMs);
      ceilingHandle = setTimeout(() => {
        if (requestFinished) return;
        timedOut = true;
        try { if (controller) controller.abort(); } catch (_) {}
      }, ceilingTimeoutMs);
    }

    let pageContext = "";
    let contextSkippedDenied = false;
    const isHeavyModel = isSlowOrThinkingModel(requestedModelName);
    const contextMode = String(p.context_mode || (p.include_context === false ? "off" : "balanced")).toLowerCase();
    const ctxCharCap = contextMode === "full"
      ? 3200
      : (isHeavyModel ? 900 : (contextMode === "compact" ? 1400 : MAX_AI_CONTEXT_CHARS));
    const wasAborted = (err) => Boolean(
      (controller && controller.signal && controller.signal.aborted) ||
      (err && err.name === "AbortError")
    );
    const attempts = [];
    const buildAbortResult = (modelUsed) => {
      const elapsedMs = Date.now() - totalStart;
      const elapsedSec = (elapsedMs / 1000).toFixed(1);
      const localCancelReason = timedOut
        ? "timeout"
        : String((controller && controller._hgbCancelReason) || activeAiCancelReason || "cancelled_by_user");
      if (!timedOut && activeAiAbortController === controller) {
        activeAiCancelReason = "";
      }
      let hint;
      if (timedOut) {
        const modelLabel = modelUsed || String(p.model || bridgeState.settings.selectedModel || DEFAULT_SETTINGS.selectedModel);
        hint = `Request timed out after ${elapsedSec}s on ${modelLabel}. On CPU-limited Ollama (MemoryHigh=2.5G / CPUQuota=60%), try qwen2.5-coder:1.5b or uncheck page context.`;
      } else if (localCancelReason === "superseded") {
        hint = "Cancelled because a newer Ask Hagibis request started.";
      } else {
        hint = "Request cancelled by user.";
      }
      return {
        ok: false,
        error: "ai_request_cancelled_or_timed_out",
        timed_out: timedOut,
        cancelled: !timedOut,
        reason: localCancelReason,
        model: modelUsed || null,
        attempts,
        duration_ms: elapsedMs,
        hint,
      };
    };
    try {
      if (contextMode !== "off" && p.include_context !== false) {
        if (typeof p.context === "string" && p.context.trim()) {
          pageContext = redactSecrets(p.context.trim()).slice(0, ctxCharCap);
        } else if (tab && tab.url && isDeniedUrl(tab.url)) {
          contextSkippedDenied = true;
          pageContext = "";
        } else {
          pageContext = (await buildSafeAiPageContext(tab, tabId)).slice(0, ctxCharCap);
        }
        if (p.compare_tab_id !== undefined && p.compare_tab_id !== null && p.compare_tab_id !== "") {
          const cmpId = parseNumericId(p.compare_tab_id);
          if (cmpId !== null && browser.tabs && typeof browser.tabs.get === "function") {
            try {
              const cmpTab = await browser.tabs.get(cmpId);
              if (cmpTab && cmpTab.url && !isDeniedUrl(cmpTab.url)) {
                const cmpCtx = (await buildSafeAiPageContext(cmpTab, cmpId)).slice(0, Math.floor(ctxCharCap / 2));
                pageContext = `[Primary Tab Context]\n${pageContext.slice(0, Math.floor(ctxCharCap / 2))}\n\n[Comparison Tab Context]\n${cmpCtx}`;
              }
            } catch (_) {}
          }
        }
      }
      if (wasAborted(null)) {
        clearAllTimers();
        if (activeAiAbortController === controller) activeAiAbortController = null;
        return buildAbortResult(p.model || bridgeState.settings.selectedModel);
      }
    } catch (ctxErr) {
      clearAllTimers();
      if (activeAiAbortController === controller) activeAiAbortController = null;
      if (wasAborted(ctxErr)) {
        return buildAbortResult(p.model || bridgeState.settings.selectedModel);
      }
    }

    const systemPrompt =
      "You are Hagibis AI, an expert Firefox browser, web, and systems engineering assistant. " +
      "Provide complete, well-structured, meaningful, and actionable answers grounded in the attached page context, DOM, and errors. " +
      "Use clear headings, bullet points, or code blocks when helpful, and always complete every sentence and section cleanly without cutting off.";
    const userContent = pageContext ? `[Active Page Context]\n${pageContext}\n\n[User Question]\n${prompt}` : prompt;
    const histSliceCount = isHeavyModel ? -2 : -4;
    const histAsstCap = isHeavyModel ? 250 : 500;
    const histUserCap = isHeavyModel ? 200 : 300;
    const baseMessages = [
      { role: "system", content: systemPrompt },
      ...bridgeState.aiHistory.slice(histSliceCount).map((m) => ({
        role: m.role,
        content: m.role === "assistant" ? m.content.slice(0, histAsstCap) : m.content.slice(0, histUserCap),
      })),
      { role: "user", content: userContent },
    ];

    const recordTurn = async (answer, modelUsed) => {
      bridgeState.aiHistory.push({ role: "user", content: prompt.slice(0, 2000), ts_ms: Date.now() });
      bridgeState.aiHistory.push({ role: "assistant", content: String(answer || "").slice(0, MAX_AI_ANSWER_CHARS), model: modelUsed || undefined, ts_ms: Date.now() });
      bridgeState.aiHistoryVersion += 1;
      await saveAiHistory();
    };
    const recordAiError = (resObj) => {
      if (resObj && resObj.reason === "superseded" && activeAiAbortController && activeAiAbortController !== controller) {
        return resObj;
      }
      bridgeState.aiLastError = {
        error: String((resObj && resObj.error) || "request_failed"),
        hint: String((resObj && resObj.hint) || ""),
        timed_out: Boolean(resObj && resObj.timed_out),
        cancelled: Boolean(resObj && resObj.cancelled),
        model: (resObj && resObj.model) || null,
        ts_ms: Date.now(),
      };
      return resObj;
    };

    try {
      let modelBase = "";
      try {
        modelBase = assertLoopbackIdeUrl(bridgeState.settings.modelUrl || DEFAULT_SETTINGS.modelUrl);
      } catch (err) {
        attempts.push({ backend: "ollama", endpoint: String(bridgeState.settings.modelUrl || ""), status: 0, error: String(err && err.message || err), duration_ms: 0 });
      }

      const requestedBackend = String(p.backend || bridgeState.settings.aiBackend || "ollama").toLowerCase();
      const tryWebIde = async () => {
        let ideBase = "";
        try {
          ideBase = assertLoopbackIdeUrl(bridgeState.settings.ideUrl);
        } catch (err) {
          attempts.push({ backend: "web_ide", endpoint: String(bridgeState.settings.ideUrl || ""), status: 0, error: String(err && err.message || err), duration_ms: 0 });
          return null;
        }
        if (!ideBase) return null;
        const headers = { "Content-Type": "application/json" };
        if (bridgeState.settings.ideToken) {
          headers.Authorization = `Bearer ${bridgeState.settings.ideToken}`;
        }
        const chatBody = {
          prompt,
          context_url: url,
          history: bridgeState.aiHistory.slice(-MAX_AI_HISTORY),
        };
        if (pageContext) chatBody.context = pageContext;
        if (p.model) chatBody.model = String(p.model).trim();
        if (requestedBackend === "workspace_agent") {
          const tStream = Date.now();
          try {
            const sOpts = { method: "POST", redirect: "error", headers, body: JSON.stringify({ ...chatBody, stream: true }) };
            if (controller) sOpts.signal = controller.signal;
            const sResp = await fetch(`${ideBase}/api/chat_stream`, sOpts);
            if (sResp.ok && sResp.body && typeof sResp.body.getReader === "function" && typeof TextDecoder === "function") {
              bridgeState.aiStream = { active: true, model: "workspace_agent", prompt: prompt.slice(0, 500), text: "", chars: 0, thinking_chars: 0, started_ms: totalStart };
              broadcastAiStreamThrottled(true);
              const reader = sResp.body.getReader();
              const dec = new TextDecoder("utf-8");
              let buf = "";
              let full = "";
              let streamErr = "";
              let sawStructured = false;
              const processStreamLine = (rawLine) => {
                if (!rawLine) {
                  if (full && !sawStructured) full += "\n";
                  return;
                }
                const trimmed = rawLine.trim();
                if (!trimmed || trimmed === "[DONE]" || trimmed === "data: [DONE]") return;
                const isSseData = trimmed.startsWith("data:");
                const payloadStr = isSseData ? trimmed.slice(5).trim() : rawLine;
                try {
                  const obj = JSON.parse(payloadStr);
                  sawStructured = true;
                  if (obj && (obj.status === "error" || (typeof obj.error === "string" && obj.error))) {
                    streamErr = String(obj.error || "workspace_agent_error");
                    return;
                  }
                  const tok = obj.delta || obj.token || (obj.message && obj.message.content) || obj.content || obj.reply || obj.response || "";
                  if (typeof tok === "string") full += tok;
                } catch (_) {
                  if (isSseData) sawStructured = true;
                  full += (isSseData ? payloadStr : rawLine);
                }
                bridgeState.aiStream.text = full.slice(0, MAX_AI_ANSWER_CHARS);
                bridgeState.aiStream.chars = full.length;
                broadcastAiStreamThrottled();
              };
              while (true) {
                const ch = await reader.read();
                if (!ch || ch.done) break;
                buf += dec.decode(ch.value, { stream: true });
                const lines = buf.split("\n");
                buf = lines.pop() || "";
                for (const rawLine of lines) processStreamLine(rawLine);
              }
              if (buf) processStreamLine(buf);
              if (streamErr && !full.trim()) {
                attempts.push({ backend: "web_ide_stream", endpoint: `${ideBase}/api/chat_stream`, status: sResp.status, error: streamErr, duration_ms: Date.now() - tStream });
              } else if (full.trim()) {
                attempts.push({ backend: "web_ide_stream", endpoint: `${ideBase}/api/chat_stream`, status: sResp.status, error: null, duration_ms: Date.now() - tStream });
                await recordTurn(full.trim(), "workspace_agent");
                return {
                  ok: true,
                  mode: "workspace_agent",
                  model: p.model || "workspace_agent",
                  answer: full.trim(),
                  duration_ms: Date.now() - totalStart,
                  context_attached: Boolean(pageContext),
                  context_skipped_denied_domain: contextSkippedDenied,
                  history_len: bridgeState.aiHistory.length,
                  attempts,
                };
              }
            }
          } catch (err) {
            if (wasAborted(err)) {
              const res = buildAbortResult("workspace_agent");
              attempts.push({ backend: "web_ide_stream", endpoint: `${ideBase}/api/chat_stream`, status: 0, error: res.reason, duration_ms: Date.now() - tStream });
              return recordAiError(res);
            }
            attempts.push({ backend: "web_ide_stream", endpoint: `${ideBase}/api/chat_stream`, status: 0, error: String((err && err.message) || err), duration_ms: Date.now() - tStream });
          }
        }
        const t0 = Date.now();
        try {
          bridgeState.aiStream = {
            active: true,
            model: requestedBackend === "workspace_agent" ? "workspace_agent" : (p.model || "web_ide"),
            prompt: prompt.slice(0, 500),
            text: "",
            chars: 0,
            thinking_chars: 0,
            started_ms: totalStart,
          };
          broadcastAiStreamThrottled(true);
          const fetchOpts = { method: "POST", redirect: "error", headers, body: JSON.stringify(chatBody) };
          if (controller) fetchOpts.signal = controller.signal;
          const resp = await fetch(`${ideBase}/api/chat`, fetchOpts);
          let data = null;
          let parseFailed = false;
          if (typeof resp.text === "function") {
            const rawText = await resp.text().catch(() => "");
            if (rawText) {
              try {
                data = JSON.parse(rawText);
              } catch (_) {
                parseFailed = true;
              }
            }
          } else {
            data = await resp.json().catch(() => null);
          }
          if (wasAborted(null)) {
            const abortErr = new Error(timedOut ? "timeout" : "cancelled");
            abortErr.name = "AbortError";
            throw abortErr;
          }
          if (resp.ok && parseFailed) {
            attempts.push({
              backend: "web_ide",
              endpoint: `${ideBase}/api/chat`,
              status: resp.status,
              error: "invalid_non_json_response",
              duration_ms: Date.now() - t0,
            });
            return null;
          }
          attempts.push({
            backend: "web_ide",
            endpoint: `${ideBase}/api/chat`,
            status: resp.status,
            error: resp.ok ? null : String((data && data.error) || `HTTP ${resp.status}`),
            duration_ms: Date.now() - t0,
          });
          if (resp.ok && data) {
            const answer = String(extractSafeAiAnswer(data) || "").trim();
            if (!answer) {
              attempts.push({
                backend: "web_ide",
                endpoint: `${ideBase}/api/chat`,
                status: resp.status,
                error: "empty_ide_response",
                duration_ms: Date.now() - t0,
              });
              return null;
            }
            await recordTurn(answer, requestedBackend === "workspace_agent" ? "workspace_agent" : (p.model || "web_ide"));
            return {
              ok: true,
              mode: requestedBackend === "workspace_agent" ? "workspace_agent" : "web_ide",
              model: p.model || null,
              answer,
              duration_ms: Date.now() - totalStart,
              context_attached: Boolean(pageContext),
              context_skipped_denied_domain: contextSkippedDenied,
              history_len: bridgeState.aiHistory.length,
              attempts,
              data,
            };
          }
        } catch (err) {
          if (wasAborted(err)) {
            const res = buildAbortResult(p.model || "web_ide");
            attempts.push({ backend: "web_ide", endpoint: `${ideBase}/api/chat`, status: 0, error: res.reason, duration_ms: Date.now() - t0 });
            return recordAiError(res);
          }
          attempts.push({ backend: "web_ide", endpoint: `${ideBase}/api/chat`, status: 0, error: String((err && err.message) || err), duration_ms: Date.now() - t0 });
        }
        return null;
      };

      if (requestedBackend === "workspace_agent") {
        const ideOutcome = await tryWebIde();
        if (ideOutcome) return ideOutcome;
      }

      if (modelBase && /:11434$/i.test(modelBase)) {
        ollamaBaseForProbe = modelBase;
        usedModel = requestedModelName;
        let resolvedModel = null;
        let fallbackReason = null;
        let useThinkFlag = true;
        activePartial = { text: "", thinkingChars: 0 };
        bridgeState.aiStream = {
          active: true,
          model: usedModel,
          prompt: prompt.slice(0, 500),
          text: "",
          chars: 0,
          thinking_chars: 0,
          started_ms: totalStart,
        };
        const finalizeOllamaSuccess = async (resObj) => {
          let fullAnswer = extractSafeAiAnswer(resObj.body);
          let doneReason = (resObj.body && resObj.body.done_reason) ? String(resObj.body.done_reason) : "stop";
          let continuations = 0;
          const maxContinuations = isSlowOrThinkingModel(usedModel) ? 1 : 2;
          while (
            doneReason === "length" &&
            continuations < maxContinuations &&
            fullAnswer.length > 0 &&
            fullAnswer.length < MAX_AI_ANSWER_CHARS &&
            !wasAborted(null)
          ) {
            const contMessages = [
              ...baseMessages,
              { role: "assistant", content: fullAnswer },
              {
                role: "user",
                content: "Continue seamlessly from the exact point where you stopped to finish your complete answer. Do not repeat anything already written.",
              },
            ];
            const contRes = await callOllama(usedModel, useThinkFlag, contMessages, fullAnswer);
            attempts.push({
              backend: "ollama_continue",
              endpoint: `${modelBase}/api/chat`,
              model: usedModel,
              status: contRes.resp.status,
              error: contRes.resp.ok ? null : String((contRes.body && contRes.body.error) || `HTTP ${contRes.resp.status}`),
              duration_ms: contRes.duration_ms,
            });
            if (!contRes.resp.ok) break;
            const nextChunk = extractSafeAiAnswer(contRes.body);
            if (!nextChunk || fullAnswer.endsWith(nextChunk.trim())) break;
            fullAnswer = joinAiContinuation(fullAnswer, nextChunk).slice(0, MAX_AI_ANSWER_CHARS);
            continuations += 1;
            doneReason = (contRes.body && contRes.body.done_reason) ? String(contRes.body.done_reason) : "stop";
          }
          await recordTurn(fullAnswer, usedModel);
          const evalCount = Number(resObj.body && resObj.body.eval_count);
          const evalDurNs = Number(resObj.body && resObj.body.eval_duration);
          const tokPerSec = (Number.isFinite(evalCount) && Number.isFinite(evalDurNs) && evalDurNs > 0)
            ? Number((evalCount / (evalDurNs / 1e9)).toFixed(2))
            : null;
          const out = {
            ok: true,
            mode: "ollama",
            model: usedModel,
            resolved_model: resolvedModel,
            endpoint: modelBase,
            answer: fullAnswer,
            done_reason: doneReason,
            complete: doneReason !== "length",
            continuations,
            tok_per_sec: tokPerSec,
            duration_ms: Date.now() - totalStart,
            context_attached: Boolean(pageContext),
            context_skipped_denied_domain: contextSkippedDenied,
            history_len: bridgeState.aiHistory.length,
            attempts,
            data: resObj.body,
          };
          if (fallbackReason) out.fallback_reason = fallbackReason;
          return out;
        };
        const callOllama = async (modelName, includeThinkFlag = true, msgs = baseMessages, prefixText = "") => {
          const t0 = Date.now();
          activePartial = { text: prefixText, thinkingChars: 0 };
          bridgeState.aiStream = {
            active: true,
            model: modelName,
            prompt: prompt.slice(0, 500),
            text: prefixText.slice(0, MAX_AI_ANSWER_CHARS),
            chars: prefixText.length,
            thinking_chars: 0,
            started_ms: totalStart,
          };
          const modelOptions = buildOllamaModelOptions(modelName, p, false);
          const payload = {
            model: modelName,
            messages: msgs,
            stream: true,
            keep_alive: "5m",
            options: modelOptions,
          };
          if (includeThinkFlag) {
            payload.think = p.think === true;
          }
          const fetchOpts = {
            method: "POST",
            redirect: "error",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify(payload),
          };
          if (controller) fetchOpts.signal = controller.signal;
          const resp = await fetch(`${modelBase}/api/chat`, fetchOpts);
          const body = await readOllamaChatBody(
            resp,
            () => { if (!hasExplicitTimeout) scheduleAbortTimeout(streamIdleMs); },
            activePartial,
            prefixText
          );
          if (wasAborted(null)) {
            const abortErr = new Error(timedOut ? "timeout" : "cancelled");
            abortErr.name = "AbortError";
            throw abortErr;
          }
          return { resp, body, duration_ms: Date.now() - t0 };
        };

        try {
          let r = await callOllama(usedModel, useThinkFlag, baseMessages, "");
          attempts.push({
            backend: "ollama",
            endpoint: `${modelBase}/api/chat`,
            model: usedModel,
            status: r.resp.status,
            error: r.resp.ok ? null : String((r.body && r.body.error) || `HTTP ${r.resp.status}`),
            duration_ms: r.duration_ms,
          });
          if (r.resp.status === 400 && /think/i.test(String((r.body && r.body.error) || ""))) {
            useThinkFlag = false;
            r = await callOllama(usedModel, useThinkFlag, baseMessages, "");
            attempts.push({
              backend: "ollama_no_think_retry",
              endpoint: `${modelBase}/api/chat`,
              model: usedModel,
              status: r.resp.status,
              error: r.resp.ok ? null : String((r.body && r.body.error) || `HTTP ${r.resp.status}`),
              duration_ms: r.duration_ms,
            });
          }
          if (r.resp.status === 404) {
            const tagsOpts = { method: "GET" };
            if (controller) tagsOpts.signal = controller.signal;
            const tagsResp = await fetch(`${modelBase}/api/tags`, tagsOpts);
            if (tagsResp.ok) {
              const tagsJson = await tagsResp.json().catch(() => ({}));
              const fallbackModel = pickSmallestOllamaModel(tagsJson.models || []);
              if (fallbackModel && fallbackModel !== usedModel) {
                usedModel = fallbackModel;
                resolvedModel = fallbackModel;
                r = await callOllama(usedModel, useThinkFlag, baseMessages, "");
                attempts.push({
                  backend: "ollama_autoresolve",
                  endpoint: `${modelBase}/api/chat`,
                  model: usedModel,
                  status: r.resp.status,
                  error: r.resp.ok ? null : String((r.body && r.body.error) || `HTTP ${r.resp.status}`),
                  duration_ms: r.duration_ms,
                });
              }
            }
          }
          if (r.resp.ok) {
            return await finalizeOllamaSuccess(r);
          }
        } catch (err) {
          if (wasAborted(err)) {
            if (timedOut && activePartial && activePartial.text && activePartial.text.trim().length > 0) {
              const partialAnswer = `${activePartial.text.trim()}\n\n[Truncated: generation time limit reached]`;
              attempts.push({
                backend: "ollama",
                endpoint: `${modelBase}/api/chat`,
                model: usedModel,
                status: 200,
                error: "truncated_by_timeout",
                duration_ms: Date.now() - totalStart,
              });
              await recordTurn(partialAnswer, usedModel);
              return {
                ok: true,
                mode: "ollama",
                model: usedModel,
                resolved_model: resolvedModel,
                endpoint: modelBase,
                partial: true,
                truncated_by_timeout: true,
                answer: partialAnswer,
                duration_ms: Date.now() - totalStart,
                context_attached: Boolean(pageContext),
                context_skipped_denied_domain: contextSkippedDenied,
                history_len: bridgeState.aiHistory.length,
                attempts,
              };
            }
            if (timedOut && !activeAiCancelReason && (!hasExplicitTimeout || p.allow_timeout_fallback === true)) {
              const tagsCtrl = typeof AbortController === "function" ? new AbortController() : null;
              activeAiAbortController = tagsCtrl;
              const tagsTimer = tagsCtrl ? setTimeout(() => { try { tagsCtrl.abort(); } catch (_) {} }, 5000) : null;
              let fallbackModel = "";
              try {
                const tagsOpts = { method: "GET", redirect: "error" };
                if (tagsCtrl) tagsOpts.signal = tagsCtrl.signal;
                const tagsResp = await fetch(`${modelBase}/api/tags`, tagsOpts);
                if (tagsResp.ok) {
                  const tagsJson = await tagsResp.json().catch(() => ({}));
                  fallbackModel = pickFastFallbackModel(tagsJson.models || []);
                }
              } catch (_) {} finally {
                if (tagsTimer !== null) clearTimeout(tagsTimer);
              }
              if (activeAiCancelReason === "cancelled_by_user" || activeAiCancelReason === "superseded") {
                return recordAiError(buildAbortResult("ollama"));
              }
              if (fallbackModel && fallbackModel !== usedModel) {
                attempts.push({
                  backend: "ollama",
                  endpoint: `${modelBase}/api/chat`,
                  model: usedModel,
                  status: 0,
                  error: "timeout_fallback_triggered",
                  duration_ms: Date.now() - totalStart,
                });
                const retryCtrl = typeof AbortController === "function" ? new AbortController() : null;
                controller = retryCtrl;
                activeAiAbortController = retryCtrl;
                activeAiCancelReason = "";
                timedOut = false;
                usedModel = fallbackModel;
                resolvedModel = fallbackModel;
                fallbackReason = "timeout_switched_to_fast_model";
                scheduleAbortTimeout(initialTimeoutMs);
                try {
                  const fbRes = await callOllama(usedModel, useThinkFlag, baseMessages, "");
                  attempts.push({
                    backend: "ollama_timeout_fallback",
                    endpoint: `${modelBase}/api/chat`,
                    model: usedModel,
                    status: fbRes.resp.status,
                    error: fbRes.resp.ok ? null : String((fbRes.body && fbRes.body.error) || `HTTP ${fbRes.resp.status}`),
                    duration_ms: fbRes.duration_ms,
                  });
                  if (fbRes.resp.ok) {
                    return await finalizeOllamaSuccess(fbRes);
                  }
                } catch (fbErr) {
                  if (wasAborted(fbErr)) {
                    const res = buildAbortResult(usedModel);
                    attempts.push({
                      backend: "ollama_timeout_fallback",
                      endpoint: `${modelBase}/api/chat`,
                      model: usedModel,
                      status: 0,
                      error: res.reason,
                      duration_ms: Date.now() - totalStart,
                    });
                    return recordAiError(res);
                  }
                  attempts.push({
                    backend: "ollama_timeout_fallback",
                    endpoint: `${modelBase}/api/chat`,
                    model: usedModel,
                    status: 0,
                    error: String((fbErr && fbErr.message) || fbErr),
                    duration_ms: Date.now() - totalStart,
                  });
                }
              }
            }
            const res = buildAbortResult(usedModel);
            attempts.push({
              backend: "ollama",
              endpoint: `${modelBase}/api/chat`,
              model: usedModel,
              status: 0,
              error: res.reason,
              duration_ms: Date.now() - totalStart,
            });
            return recordAiError(res);
          }
          attempts.push({
            backend: "ollama",
            endpoint: `${modelBase}/api/chat`,
            model: usedModel,
            status: 0,
            error: String((err && err.message) || err),
            duration_ms: Date.now() - totalStart,
          });
        }
      }

      // Fallback to loopback Hagibis Web IDE /api/chat (when not already tried as primary workspace_agent)
      if (requestedBackend !== "workspace_agent") {
        const ideFallback = await tryWebIde();
        if (ideFallback) return ideFallback;
      }

      return recordAiError({
        ok: false,
        error: "all_ai_backends_failed",
        attempts,
        duration_ms: Date.now() - totalStart,
        hint: "Check Ollama (127.0.0.1:11434) RAM/load or start Hagibis Web IDE (127.0.0.1:4173).",
      });
    } finally {
      requestFinished = true;
      clearAllTimers();
      if (activeAiAbortController === controller || !activeAiAbortController) {
        bridgeState.aiStream = { active: false, model: "", prompt: "", text: "", chars: 0, thinking_chars: 0, started_ms: 0 };
        if (activeAiAbortController === controller) activeAiAbortController = null;
        activeAiCancelReason = "";
        broadcastAiStreamThrottled(true);
      }
    }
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

function getUiStatusSnapshot(includeToken = false) {
  const version = (browser.runtime && typeof browser.runtime.getManifest === "function")
    ? browser.runtime.getManifest().version
    : "0.2.0";
  const settingsOut = {
    ...bridgeState.settings,
    ideTokenConfigured: Boolean(bridgeState.settings.ideToken),
  };
  if (!includeToken) {
    delete settingsOut.ideToken;
  }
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
    ai_stream: bridgeState.aiStream,
    ai_history_version: bridgeState.aiHistoryVersion,
    ai_last_error: bridgeState.aiLastError,
    last_picked_element: bridgeState.lastPickedElement,
    ram_pressure: bridgeState.ramPressure,
    kill_switch_engaged: Boolean(bridgeState.killSwitchEngaged),
    macro_recording: bridgeState.macroRecording,
    failed_request_count: bridgeState.failedRequests.length,
    recent_events: bridgeState.recentEvents.slice(0, MAX_UI_EVENTS),
    settings: settingsOut,
  };
}

browser.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || typeof msg !== "object") return;
  if (msg.hagibis_event) {
    const evtType = String(msg.hagibis_event || "");
    if (!ALLOWED_CONTENT_EVENTS.has(evtType)) {
      return;
    }
    const srcUrl = sender.url || (sender.tab ? sender.tab.url : "");
    if (srcUrl && isDeniedUrl(srcUrl)) return;
    if (msg.hagibis_event === "element_picked" && msg.data && typeof msg.data === "object") {
      bridgeState.lastPickedElement = {
        selector: String(msg.data.selector || "").slice(0, 240),
        tag: String(msg.data.tag || "").slice(0, 40),
        id: String(msg.data.id || "").slice(0, 80),
        text: redactSecrets(String(msg.data.text || "").slice(0, 200)),
        outer_html_excerpt: redactSecrets(String(msg.data.outer_html_excerpt || "").slice(0, 600)),
        framework_hints: Array.isArray(msg.data.framework_hints) ? msg.data.framework_hints.slice(0, 8) : [],
        url: redactSecrets(String(srcUrl || "").slice(0, 300)),
        tab_id: sender.tab ? sender.tab.id : null,
        ts_ms: Date.now(),
      };
      broadcastUiEvent({ type: "picked_element", element: bridgeState.lastPickedElement });
    }
    if (msg.hagibis_event === "ajax_activity" && msg.data && Number(msg.data.status || 0) >= 400) {
      recordFailedRequest({
        url: msg.data.url || srcUrl,
        method: msg.data.method || "GET",
        status: msg.data.status,
        preview: msg.data.response_preview || msg.data.body_preview || "",
        tab_id: sender.tab ? sender.tab.id : null,
      });
    }
    if (!isStreamAllowedBySettings(msg.hagibis_event)) {
      return;
    }
    postNative({
      type: msg.hagibis_event,
      tab_id: sender.tab ? sender.tab.id : null,
      url: srcUrl,
      ts_ms: Date.now(),
      data: msg.data || {},
    });
    return;
  }
  if (typeof msg.type === "string" && msg.type.startsWith("hagibis_ui_")) {
    if (!isExtensionUiSender(sender)) {
      return Promise.resolve({ ok: false, error: "unauthorized_sender" });
    }
  }
  if (msg.type === "hagibis_ui_get_status") {
    const isOptionsPage = Boolean(
      sender && typeof sender.url === "string" &&
      browser.runtime && typeof browser.runtime.getURL === "function" &&
      sender.url.startsWith(browser.runtime.getURL("options.html"))
    );
    const hasSenderUrl = Boolean(sender && typeof sender.url === "string" && sender.url);
    const includeToken = Boolean(isOptionsPage || (!hasSenderUrl && msg.include_token === true));
    return loadSettings().then(() => getUiStatusSnapshot(includeToken));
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
    // Boot-time per-domain auto-mocks (intercepts initial SPA load requests before onCompleted)
    const rules = bridgeState.settings && Array.isArray(bridgeState.settings.domainRules) ? bridgeState.settings.domainRules : [];
    if (rules.length > 0 && details.url && !isDeniedUrl(details.url)) {
      const hostMatch = String(details.url).match(/^https?:\/\/([^/:?#]+)/i);
      const reqHost = hostMatch ? hostMatch[1].toLowerCase() : "";
      for (const rule of rules) {
        if (!rule || !rule.mock_url || !rule.mock_body) continue;
        const hostOk = rule.host === "*" || reqHost === rule.host || reqHost.endsWith(`.${rule.host}`);
        if (hostOk && String(details.url).includes(rule.mock_url) && typeof browser.webRequest.filterResponseData === "function") {
          try {
            const filter = browser.webRequest.filterResponseData(details.requestId);
            const enc = typeof TextEncoder === "function" ? new TextEncoder() : null;
            if (enc) {
              filter.onstart = () => {
                filter.write(enc.encode(String(rule.mock_body).slice(0, MAX_RESPONSE_FILTER_BYTES)));
                filter.close();
              };
            } else {
              filter.disconnect();
            }
          } catch (_) {}
          pendingRequests.set(`${details.requestId}:mockRule`, {
            status: Number(rule.mock_status || 200),
          });
          break;
        }
      }
    }
  },
  { urls: ["http://*/*", "https://*/*"] }
);

browser.webRequest.onCompleted.addListener(
  (details) => {
    const start = pendingRequests.get(details.requestId);
    pendingRequests.delete(details.requestId);
    if (details.url && isDeniedUrl(details.url)) return;
    if (details.statusCode >= 400) {
      recordFailedRequest({
        url: details.url,
        method: details.method,
        status: details.statusCode,
        tab_id: details.tabId,
      });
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
    if (details.url && isDeniedUrl(details.url)) return;
    recordFailedRequest({
      url: details.url,
      method: details.method,
      status: 0,
      error: details.error,
      tab_id: details.tabId,
    });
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
      const rewriteOps = [];
      for (const r of neckoRules) {
        if (!matchNeckoRule(details.url, r)) continue;
        if (r.block) {
          postNative({ type: "network_blocked", url: details.url, rule_id: r.id, tab_id: details.tabId, ts_ms: Date.now() });
          return { cancel: true };
        }
        if (r.rewrite_find) {
          rewriteOps.push({ find: r.rewrite_find, replace: r.rewrite_replace || "" });
        }
      }
      if (rewriteOps.length > 0) {
        attachResponseBodyRewrite(details.requestId, rewriteOps);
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
        const mockMeta = pendingRequests.get(`${details.requestId}:mockRule`);
        if (mockMeta) pendingRequests.delete(`${details.requestId}:mockRule`);
        if (!details.responseHeaders) return;
        let headers = details.responseHeaders;
        let changed = false;
        if (mockMeta) {
          headers = applyHeaderMutations(headers, { "Content-Type": "application/json" });
          changed = true;
        }
        if (neckoRules.length > 0) {
          for (const r of neckoRules) {
            if (r.resp_headers && matchNeckoRule(details.url, r)) {
              headers = applyHeaderMutations(headers, r.resp_headers);
              changed = true;
            }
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
    if (tabId === lastActiveWebTabId) {
      lastActiveWebTabId = null;
    }
    appliedCssByTab.delete(tabId);
    baselineShotsByTab.delete(String(tabId));
    lastDomainRuleApplyByTab.delete(tabId);
    if (bridgeState.macroRecording && bridgeState.macroRecording.tabId === tabId) {
      bridgeState.macroRecording = { active: false, tabId: null };
    }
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
    if (activeInfo && typeof activeInfo.tabId === "number" && browser.tabs && typeof browser.tabs.get === "function") {
      Promise.resolve(browser.tabs.get(activeInfo.tabId)).then((t) => {
        if (t && t.active && isPreferredWebTab(t)) lastActiveWebTabId = t.id;
      }).catch(() => {});
    }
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
    if (tab && tab.active && isPreferredWebTab(tab) && typeof tabId === "number") {
      lastActiveWebTabId = tabId;
    } else if (tab && tabId === lastActiveWebTabId && !isPreferredWebTab(tab)) {
      lastActiveWebTabId = null;
    }
    if (!isStreamAllowedBySettings("tab_updated")) return;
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
    if (details.frameId === 0 && details.url && !isDeniedUrl(details.url)) {
      lastDomainRuleApplyByTab.set(details.tabId, { url: details.url, ts: Date.now() });
      applyDomainRulesForTab(details.tabId, details.url).catch(() => {});
      for (const s of inlineUserScripts) {
        if (s.matches.some((pat) => matchGlobPattern(pat, details.url))) {
          executeUserScriptSafe(details.tabId, "MAIN", s.code, []).catch(() => {});
        }
      }
    }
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
    if (details.frameId === 0 && details.url && !isDeniedUrl(details.url) && bridgeState.settings.domainRules.length > 0) {
      const prev = lastDomainRuleApplyByTab.get(details.tabId);
      if (!prev || prev.url !== details.url || (Date.now() - prev.ts) > 1500) {
        lastDomainRuleApplyByTab.set(details.tabId, { url: details.url, ts: Date.now() });
        applyDomainRulesForTab(details.tabId, details.url).catch(() => {});
      }
    }
  });
}

if (browser.webNavigation && browser.webNavigation.onErrorOccurred) {
  browser.webNavigation.onErrorOccurred.addListener((details) => {
    if (!isStreamAllowedBySettings("webnav_error")) return;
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
    browser.contextMenus.create({
      id: "hagibis-ask-ai",
      parentId: "hagibis-root",
      title: "Ask Hagibis AI about Element / Selection",
      contexts: ["all"],
    });
  } catch (_) {}
}

if (browser.contextMenus && browser.contextMenus.onClicked) {
  browser.contextMenus.onClicked.addListener((info, tab) => {
    if (info.menuItemId === "hagibis-send-selection") {
      const selUrl = info.pageUrl || (tab ? tab.url : "");
      if (selUrl && isDeniedUrl(selUrl)) return;
      postNative({
        type: "selection_context",
        tab_id: tab ? tab.id : null,
        url: selUrl,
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
    } else if (info.menuItemId === "hagibis-ask-ai") {
      if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
        try { browser.sidebarAction.open().catch(() => {}); } catch (_) {}
      }
      const tid = tab ? tab.id : null;
      (async () => {
        let elInfo = null;
        if (tid !== null && (!tab || !isDeniedUrl(tab.url || ""))) {
          try {
            const res = await sendTabMessageSafe(tid, { type: "hagibis_get_context_target" });
            if (res && res.ok && res.target) elInfo = res.target;
          } catch (_) {}
        }
        const selText = String(info.selectionText || "").trim().slice(0, 1200);
        const parts = [];
        if (selText) parts.push(`Selected text:\n${selText}`);
        if (elInfo) {
          parts.push(`Target element: <${elInfo.tag}> ${elInfo.selector}`);
          if (elInfo.framework_hints && elInfo.framework_hints.length) parts.push(`Stack: ${elInfo.framework_hints.join(", ")}`);
          if (elInfo.html_excerpt) parts.push(`HTML:\n${elInfo.html_excerpt}`);
        }
        const prompt = selText
          ? `Explain and help improve this selection or element on the page.`
          : `Inspect this element for bugs, accessibility issues, and improvements.`;
        await runUiAction("ask_hagibis", {
          tab_id: tid,
          prompt,
          context: parts.join("\n\n") || undefined,
          context_mode: "compact",
          use_ide: true,
        });
      })().catch(() => {});
    }
  });
}

if (browser.commands && browser.commands.onCommand && typeof browser.commands.onCommand.addListener === "function") {
  browser.commands.onCommand.addListener((command) => {
    if (command === "hagibis_pick_element") {
      runUiAction("start_picker", {}).catch(() => {});
    } else if (command === "hagibis_hmr_reload") {
      runUiAction("hmr_reload", {}).catch(() => {});
    } else if (command === "hagibis_ask_selection") {
      if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
        try { browser.sidebarAction.open().catch(() => {}); } catch (_) {}
      }
      (async () => {
        const tab = await getActiveTabSafe();
        let selText = "";
        if (tab && typeof tab.id === "number" && !isDeniedUrl(tab.url || "")) {
          try {
            const selRes = await sendTabMessageSafe(tab.id, { type: "hagibis_get_selection" });
            if (selRes && selRes.ok && selRes.text) selText = String(selRes.text).trim();
          } catch (_) {}
        }
        const prompt = selText
          ? "Explain and help improve this selected text or code snippet."
          : "Summarize this page and highlight any errors or quick wins.";
        await runUiAction("ask_hagibis", {
          prompt,
          context: selText ? `Selected text:\n${selText}` : undefined,
          context_mode: "compact",
          use_ide: true,
        });
      })().catch(() => {});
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
    { content: "status", description: "hgb status — Probe Cockpit :8998 & Native Host" },
    { content: "ide", description: "hgb ide — Open Hagibis Web IDE" },
    { content: "dom", description: "hgb dom — Extract semantic viewport DOM" },
    { content: "md", description: "hgb md — Extract Markdown / tables / A11y" },
    { content: "pick", description: "hgb pick — Activate visual element picker" },
    { content: "shot", description: "hgb shot — Capture visible tab screenshot" },
    { content: "summary", description: "hgb summary — Summarize active page with AI" },
    { content: "heal", description: "hgb heal — Dispatch active tab to Self-Healer" },
    { content: "hmr", description: "hgb hmr — HMR reload active tab" },
    { content: "ram", description: "hgb ram — Check 8 GB RAM pressure & discard idle tabs" },
    { content: "ports", description: "hgb ports — Scan localhost dev-server ports" },
    { content: "vitals", description: "hgb vitals — Measure Core Web Vitals on active tab" },
    { content: "mock ", description: "hgb mock <pattern> — Add quick 200 OK mock on active tab" },
    { content: "snap save ", description: "hgb snap save <name> — Save named dev-session snapshot" },
    { content: "snap load ", description: "hgb snap load <name> — Restore named dev-session snapshot" },
    { content: "snap list", description: "hgb snap list — List saved dev-session snapshots" },
    { content: "inbox", description: "hgb inbox — Open Sidebar & view Context Inbox" },
    { content: "clear", description: "hgb clear — Clear Ask Hagibis AI chat history" },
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
    } else if (lower === "status") {
      sendUiPing().catch(() => {});
      runUiAction("cockpit_status", {}).catch(() => {});
    } else if (lower === "ide") {
      loadSettings().then(() => {
        try {
          const safeIdeUrl = assertLoopbackIdeUrl(bridgeState.settings.ideUrl || DEFAULT_SETTINGS.ideUrl);
          if (browser.tabs && browser.tabs.create) browser.tabs.create({ url: safeIdeUrl });
        } catch (_) {}
      }).catch(() => {});
    } else if (lower === "dom") {
      runUiAction("send_page_context", {}).catch(() => {});
    } else if (lower === "md") {
      runUiAction("extract_intelligence", { send_native: true }).catch(() => {});
    } else if (lower === "pick") {
      runUiAction("start_picker", {}).catch(() => {});
    } else if (lower === "shot") {
      runUiAction("capture_screenshot", { send_native: true }).catch(() => {});
    } else if (lower === "summary") {
      if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
        try { browser.sidebarAction.open().catch(() => {}); } catch (_) {}
      }
      runUiAction("ask_hagibis", { prompt: "Summarize this page concisely in bullet points.", include_context: true, use_ide: true }).catch(() => {});
    } else if (lower === "heal") {
      runUiAction("trigger_self_heal", {}).catch(() => {});
    } else if (lower === "hmr") {
      runUiAction("hmr_reload", {}).catch(() => {});
    } else if (lower === "ram") {
      runUiAction("firefox_mem_pressure", {}).then((res) => {
        const inner = (res && res.result) || res;
        const advice = inner ? String(inner.recommendation || inner.advice || "ok") : "ok";
        if (advice !== "ok") {
          return executeInternalKernelCommand("tab_discard", { all_background: true }, null, null);
        }
        return inner;
      }).catch(() => {});
    } else if (lower === "ports") {
      runUiAction("scan_dev_servers", {}).then((res) => {
        const up = (res && Array.isArray(res.servers)) ? res.servers.filter((s) => s.up).map((s) => `:${s.port}`).join(", ") : "";
        recordUiEvent({ type: "omnibox_ports", detail: up ? `UP: ${up}` : "No dev servers up", ts_ms: Date.now() });
      }).catch(() => {});
    } else if (lower === "vitals") {
      runUiAction("web_vitals", {}).then((res) => {
        recordUiEvent({ type: "omnibox_vitals", detail: res && res.ok ? JSON.stringify(res).slice(0, 140) : "vitals_failed", ts_ms: Date.now() });
      }).catch(() => {});
    } else if (lower.startsWith("mock ")) {
      const pat = raw.slice(5).trim();
      if (pat) {
        runUiAction("set_network_mock", { mock: { url_pattern: pat, status: 200, headers: { "Content-Type": "application/json" }, body: '{"ok":true,"mocked":true}' } })
          .then((res) => recordUiEvent({ type: "omnibox_mock", detail: `${pat} (${res && res.ok ? "ok" : "err"})`, ts_ms: Date.now() }))
          .catch(() => {});
      }
    } else if (lower.startsWith("snap save ")) {
      const nm = raw.slice(10).trim();
      runUiAction("dev_snapshot_save", { name: nm })
        .then((res) => recordUiEvent({ type: "omnibox_snap", detail: `save ${nm} (${res && res.ok ? "ok" : "err"})`, ts_ms: Date.now() }))
        .catch(() => {});
    } else if (lower.startsWith("snap load ")) {
      const nm = raw.slice(10).trim();
      runUiAction("dev_snapshot_load", { name: nm })
        .then((res) => recordUiEvent({ type: "omnibox_snap", detail: `load ${nm} (${res && res.ok ? "ok" : "err"})`, ts_ms: Date.now() }))
        .catch(() => {});
    } else if (lower === "snap list") {
      runUiAction("dev_snapshot_list", {})
        .then((res) => recordUiEvent({ type: "omnibox_snap", detail: `count=${res && Array.isArray(res.snapshots) ? res.snapshots.length : 0}`, ts_ms: Date.now() }))
        .catch(() => {});
    } else if (lower === "inbox") {
      if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
        try { browser.sidebarAction.open().catch(() => {}); } catch (_) {}
      }
      runUiAction("browser_inbox_list", {})
        .then((res) => recordUiEvent({ type: "omnibox_inbox", detail: `count=${res && res.count ? res.count : 0}`, ts_ms: Date.now() }))
        .catch(() => {});
    } else if (lower === "clear") {
      runUiAction("ai_chat_clear", {}).catch(() => {});
    } else if (lower.startsWith("ask ")) {
      if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
        try { browser.sidebarAction.open().catch(() => {}); } catch (_) {}
      }
      runUiAction("ask_hagibis", { prompt: raw.slice(4).trim(), use_ide: true }).catch(() => {});
    } else if (raw) {
      if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
        try { browser.sidebarAction.open().catch(() => {}); } catch (_) {}
      }
      runUiAction("ask_hagibis", { prompt: raw, use_ide: true }).catch(() => {});
    }
  });
}

browser.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
browser.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEPALIVE_ALARM) {
    if (!nativePort) connectNativeHost();
    else {
      postNative({ type: "ping" });
      sendHostRpc("host_mem_pressure", {}).then((res) => {
        const pressure = (res && res.result) || res;
        if (!pressure || typeof pressure !== "object" || pressure.ok === false) return;
        const advice = String(pressure.recommendation || pressure.advice || "ok");
        const normPressure = { ...pressure, advice, recommendation: advice };
        bridgeState.ramPressure = normPressure;
        broadcastUiEvent({ type: "ram_pressure", pressure: normPressure });
        if (advice === "discard_idle_tabs" || advice === "throttle_and_discard") {
          if (browser.action && typeof browser.action.setBadgeText === "function") {
            try {
              browser.action.setBadgeText({ text: "RAM!" });
              if (typeof browser.action.setBadgeBackgroundColor === "function") {
                browser.action.setBadgeBackgroundColor({ color: "#d97706" });
              }
            } catch (_) {}
          }
          if (bridgeState.settings && bridgeState.settings.autoRamGuard === true) {
            executeInternalKernelCommand("tab_discard", { all_background: true }, null, null).catch(() => {});
          }
        }
      }).catch(() => {});
    }
  }
});

loadSettings();
installContextMenus();
updateActionBadge(false);
connectNativeHost();
