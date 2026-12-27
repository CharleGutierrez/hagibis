"use strict";
/**
 * Hagibis MAIN-world page hook (v0.3.1)
 * Runs in page JS context (`world: "MAIN"`) so wrappers on fetch, XHR, WebSocket,
 * console, and window errors observe real page calls and relay bounded telemetry
 * via window.postMessage to the ISOLATED content_bridge.js.
 */
(() => {
  if (window.__HGB_MAIN_HOOK_INSTALLED__) return;
  window.__HGB_MAIN_HOOK_INSTALLED__ = true;

  const MAX_PREVIEW_BYTES = 2048;
  const MAX_BODY_READ_BYTES = 262144; // 256 KiB cap prevents OOM on downloads/video
  const TEXT_CT_RE = /^(text\/|application\/(json|javascript|xml|x-www-form-urlencoded|problem\+json))/i;

  const pageMocks = [];
  window.__HGB_EXEC_STATE__ = window.__HGB_EXEC_STATE__ || {
    installed_at_ms: Date.now(),
    last_events: [],
    mock_count: 0,
  };

  function postTelemetry(eventType, data) {
    try {
      const payload = {
        __hgb_bridge__: "from_page",
        event: String(eventType || "event"),
        data: data && typeof data === "object" ? data : {},
        url: String(location.href || ""),
        ts_ms: Date.now(),
      };
      window.__HGB_EXEC_STATE__.last_events.push({ event: payload.event, ts_ms: payload.ts_ms });
      if (window.__HGB_EXEC_STATE__.last_events.length > 40) {
        window.__HGB_EXEC_STATE__.last_events.shift();
      }
      window.postMessage(payload, "*");
    } catch (_) {}
  }

  function findMock(url, method) {
    const u = String(url || "");
    const m = String(method || "GET").toUpperCase();
    for (let i = pageMocks.length - 1; i >= 0; i--) {
      const r = pageMocks[i];
      if (!r || !r.url_pattern) continue;
      if (r.method && String(r.method).toUpperCase() !== m && String(r.method).toUpperCase() !== "*") {
        continue;
      }
      try {
        if (r.is_regex) {
          if (new RegExp(r.url_pattern).test(u)) return r;
        } else if (u.includes(r.url_pattern)) {
          return r;
        }
      } catch (_) {}
    }
    return null;
  }

  function canSafelyPreviewResponse(resp) {
    try {
      const headers = resp && resp.headers;
      if (!headers || typeof headers.get !== "function") return false;
      const ct = String(headers.get("content-type") || "").trim();
      if (!TEXT_CT_RE.test(ct)) return false;
      const clRaw = headers.get("content-length");
      if (clRaw !== null && clRaw !== "") {
        const cl = Number(clRaw);
        if (Number.isFinite(cl) && cl > MAX_BODY_READ_BYTES) return false;
      }
      return true;
    } catch (_) {
      return false;
    }
  }

  // Receive mock rules & control commands from ISOLATED content_bridge.js
  window.addEventListener("message", (ev) => {
    if (ev.source !== window || !ev.data || ev.data.__hgb_bridge__ !== "to_page") return;
    const msg = ev.data;
    if (msg.type === "add_mock" && msg.rule && typeof msg.rule === "object") {
      pageMocks.push(msg.rule);
      if (pageMocks.length > 64) pageMocks.shift();
      window.__HGB_EXEC_STATE__.mock_count = pageMocks.length;
    } else if (msg.type === "clear_mocks") {
      pageMocks.length = 0;
      window.__HGB_EXEC_STATE__.mock_count = 0;
    } else if (msg.type === "set_mocks" && Array.isArray(msg.rules)) {
      pageMocks.length = 0;
      for (const r of msg.rules.slice(0, 64)) pageMocks.push(r);
      window.__HGB_EXEC_STATE__.mock_count = pageMocks.length;
    }
  });

  // Wrap fetch (bounded preview — never clones arbitrary binary/large streams)
  if (typeof window.fetch === "function") {
    const origFetch = window.fetch.bind(window);
    window.fetch = async function (input, init) {
      const reqUrl = typeof input === "string" ? input : (input && input.url) || "";
      const method = (init && init.method) || (input && input.method) || "GET";
      const started = Date.now();
      const mock = findMock(reqUrl, method);
      if (mock) {
        const bodyStr = typeof mock.body === "string" ? mock.body : String(mock.body || "");
        const status = Number(mock.status || 200);
        postTelemetry("ajax_activity", {
          kind: "fetch_mock",
          url: reqUrl,
          method: String(method).toUpperCase(),
          status,
          duration_ms: Date.now() - started,
        });
        return new Response(bodyStr, { status, headers: mock.headers || {} });
      }
      try {
        const resp = await origFetch(input, init);
        const entry = {
          kind: "fetch",
          url: reqUrl,
          method: String(method).toUpperCase(),
          status: resp.status,
          duration_ms: Date.now() - started,
        };
        if (canSafelyPreviewResponse(resp)) {
          try {
            const clone = resp.clone();
            clone.text().then((txt) => {
              entry.body_preview = String(txt || "").slice(0, MAX_PREVIEW_BYTES);
              postTelemetry("ajax_activity", entry);
            }).catch(() => postTelemetry("ajax_activity", entry));
          } catch (_) {
            postTelemetry("ajax_activity", entry);
          }
        } else {
          postTelemetry("ajax_activity", entry);
        }
        return resp;
      } catch (err) {
        postTelemetry("ajax_activity", {
          kind: "fetch_error",
          url: reqUrl,
          method: String(method).toUpperCase(),
          error: String((err && err.message) || err || "fetch_failed").slice(0, 200),
          duration_ms: Date.now() - started,
        });
        throw err;
      }
    };
  }

  // Wrap XMLHttpRequest
  if (typeof window.XMLHttpRequest === "function") {
    const OrigXHR = window.XMLHttpRequest;
    const origOpen = OrigXHR.prototype.open;
    const origSend = OrigXHR.prototype.send;
    OrigXHR.prototype.open = function (method, url) {
      this.__hgbMeta = { method: String(method || "GET").toUpperCase(), url: String(url || ""), ts: Date.now() };
      return origOpen.apply(this, arguments);
    };
    OrigXHR.prototype.send = function () {
      const meta = this.__hgbMeta;
      if (meta) {
        this.addEventListener("loadend", () => {
          postTelemetry("ajax_activity", {
            kind: "xhr",
            url: meta.url,
            method: meta.method,
            status: this.status,
            duration_ms: Date.now() - meta.ts,
          });
        }, { once: true });
      }
      return origSend.apply(this, arguments);
    };
  }

  // Wrap WebSocket metadata (never logs secrets or full binary frames)
  if (typeof window.WebSocket === "function") {
    const OrigWS = window.WebSocket;
    function WrappedWS(url, protocols) {
      const ws = protocols !== undefined ? new OrigWS(url, protocols) : new OrigWS(url);
      const safeUrl = String(url || "").slice(0, 240);
      ws.addEventListener("open", () => postTelemetry("ws_frame", { direction: "open", url: safeUrl, byte_length: 0 }));
      ws.addEventListener("message", (ev) => {
        const len = typeof ev.data === "string" ? ev.data.length : (ev.data && (ev.data.byteLength || ev.data.size)) || 0;
        postTelemetry("ws_frame", { direction: "in", url: safeUrl, byte_length: len });
      });
      const origSend = ws.send.bind(ws);
      ws.send = function (data) {
        const len = typeof data === "string" ? data.length : (data && (data.byteLength || data.size)) || 0;
        postTelemetry("ws_frame", { direction: "out", url: safeUrl, byte_length: len });
        return origSend(data);
      };
      return ws;
    }
    WrappedWS.prototype = OrigWS.prototype;
    WrappedWS.CONNECTING = OrigWS.CONNECTING;
    WrappedWS.OPEN = OrigWS.OPEN;
    WrappedWS.CLOSING = OrigWS.CLOSING;
    WrappedWS.CLOSED = OrigWS.CLOSED;
    window.WebSocket = WrappedWS;
  }

  // Capture page console.error / console.warn + uncaught exceptions
  for (const level of ["error", "warn"]) {
    const orig = console[level];
    if (typeof orig === "function") {
      console[level] = function (...args) {
        if (level === "error") {
          const msg = args.map((a) => (typeof a === "string" ? a : (a && a.message) || String(a))).join(" ").slice(0, 500);
          postTelemetry("console_error", { level, message: msg });
        }
        return orig.apply(console, args);
      };
    }
  }

  window.addEventListener("error", (ev) => {
    if (!ev || !ev.message) return;
    postTelemetry("runtime_error", {
      error_type: "runtime_error",
      message: String(ev.message).slice(0, 500),
      source_url: String(ev.filename || location.href || ""),
      line: Number(ev.lineno || 1),
      col: Number(ev.colno || 1),
      stack: ev.error && ev.error.stack ? String(ev.error.stack).slice(0, 1200) : "",
    });
  });

  window.addEventListener("unhandledrejection", (ev) => {
    const reason = ev && ev.reason;
    postTelemetry("runtime_error", {
      error_type: "unhandledrejection",
      message: String((reason && reason.message) || reason || "Unhandled promise rejection").slice(0, 500),
      source_url: String(location.href || ""),
      line: 1,
      col: 1,
      stack: reason && reason.stack ? String(reason.stack).slice(0, 1200) : "",
    });
  });
})();
