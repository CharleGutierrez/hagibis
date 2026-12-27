"use strict";

const NATIVE_HOST = "hagibis_firefox_bridge";
const KEEPALIVE_ALARM = "hagibis_native_keepalive";
const PROTOCOL_VERSION = "hgb-ff-mv3-v1";
const MAX_PENDING_EVENTS = 128;

let nativePort = null;
let reconnectDelayMs = 1000;
const MAX_RECONNECT_MS = 30000;
const pendingRequests = new Map();
const pendingEvents = [];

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
  const wait = reconnectDelayMs;
  reconnectDelayMs = Math.min(reconnectDelayMs * 2, MAX_RECONNECT_MS);
  setTimeout(connectNativeHost, wait);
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
    scheduleReconnect();
  });

  nativePort.onMessage.addListener((msg) => {
    reconnectDelayMs = 1000;
    if (!msg || typeof msg !== "object") return;
    if (msg.type === "ipc_command") {
      handleIpcCommand(msg.topic || "", msg.payload || {}).catch((err) => {
        postNative({ type: "command_error", topic: msg.topic, error: String(err) });
      });
    }
  });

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
    for (const c of cookies) {
      if (!c.url || !c.name) continue;
      try {
        await browser.cookies.set({
          url: c.url,
          name: c.name,
          value: c.value || "",
          path: c.path || "/",
          secure: Boolean(c.secure),
          httpOnly: Boolean(c.httpOnly),
        });
      } catch (_) {}
    }
    const [tab] = await browser.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.id && payload.dom_state) {
      await browser.tabs.sendMessage(tab.id, {
        type: "hagibis_import_dom_state",
        dom_state: payload.dom_state,
      });
    }
    postNative({ type: "state_imported", request_id: reqId, cookie_count: cookies.length });
    return;
  }

  if (cmd === "hmr_apply" || topic.startsWith("firefox.hmr.") || topic.startsWith("hmr.")) {
    const tabs = await browser.tabs.query({ url: ["http://127.0.0.1/*", "http://localhost/*"] });
    let applied = 0;
    for (const tab of tabs) {
      if (!tab.id) continue;
      try {
        await browser.tabs.sendMessage(tab.id, {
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
    const results = await browser.scripting.executeScript({
      target: { tabId },
      world,
      func: (src, fnArgs) => (new Function("...args", src))(...fnArgs),
      args: [String(payload.code || ""), Array.isArray(payload.args) ? payload.args : []],
    });
    postNative({
      type: "exec_script_result",
      request_id: reqId,
      tab_id: tabId,
      world,
      results,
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
}

browser.runtime.onMessage.addListener((msg, sender) => {
  if (!msg || typeof msg !== "object" || !msg.hagibis_event) return;
  postNative({
    type: msg.hagibis_event,
    tab_id: sender.tab ? sender.tab.id : null,
    url: sender.url || (sender.tab ? sender.tab.url : ""),
    ts_ms: Date.now(),
    data: msg.data || {},
  });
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

if (browser.tabs && browser.tabs.onCreated) {
  browser.tabs.onCreated.addListener((tab) => {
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
    postNative({
      type: "webnav_completed",
      tab_id: details.tabId,
      frame_id: details.frameId,
      url: details.url || "",
      ts_ms: Date.now(),
    });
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

browser.alarms.create(KEEPALIVE_ALARM, { periodInMinutes: 0.5 });
browser.alarms.onAlarm.addListener((alarm) => {
  if (alarm.name === KEEPALIVE_ALARM) {
    if (!nativePort) connectNativeHost();
    else postNative({ type: "ping" });
  }
});

connectNativeHost();
