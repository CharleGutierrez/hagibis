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
  const WS_PREVIEW_MAX_CHARS = 256;
  const WS_MAX_FRAMES_PER_SEC = 30;
  const TEXT_CT_RE = /^(text\/|application\/(json|javascript|xml|x-www-form-urlencoded|problem\+json))/i;

  function redactSecrets(raw) {
    let s = String(raw ?? "");
    if (!s) return s;
    s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]");
    s = s.replace(/([?&](?:token|access_token|id_token|refresh_token|api[_-]?key|apikey|secret|password|passwd|code|session[_-]?id)=)[^&#\s"']+/gi, "$1[REDACTED]");
    s = s.replace(/("(?:password|passwd|secret|token|access_token|refresh_token|id_token|api_key|apiKey|authorization)"\s*:\s*")[^"]*(")/gi, "$1[REDACTED]$2");
    return s;
  }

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
        url: redactSecrets(String(location.href || "")),
        ts_ms: Date.now(),
      };
      window.__HGB_EXEC_STATE__.last_events.push({ event: payload.event, ts_ms: payload.ts_ms });
      if (window.__HGB_EXEC_STATE__.last_events.length > 40) {
        window.__HGB_EXEC_STATE__.last_events.shift();
      }
      const targetOrigin = (location && location.origin && location.origin !== "null") ? location.origin : "*";
      window.postMessage(payload, targetOrigin);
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

  function serializeMockBody(raw) {
    if (typeof raw === "string") return raw;
    if (raw === null || raw === undefined) return "";
    if (typeof raw === "object") {
      try { return JSON.stringify(raw); } catch (_) { return "{}"; }
    }
    return String(raw);
  }

  function normalizePageMock(r) {
    const pat = String((r && (r.url_pattern || r.pattern || r.url)) || "").trim();
    if (!pat) return null;
    return {
      ...r,
      url_pattern: pat,
      body: serializeMockBody(r.body),
      status: Number((r && r.status) || 200),
      headers: r && r.headers && typeof r.headers === "object" ? r.headers : {},
    };
  }

  // Receive mock rules & control commands from ISOLATED content_bridge.js
  window.addEventListener("message", (ev) => {
    if (ev.source !== window || !ev.data || ev.data.__hgb_bridge__ !== "to_page") return;
    const msg = ev.data;
    if (msg.type === "add_mock" && msg.rule && typeof msg.rule === "object") {
      const norm = normalizePageMock(msg.rule);
      if (norm) {
        pageMocks.push(norm);
        if (pageMocks.length > 64) pageMocks.shift();
        window.__HGB_EXEC_STATE__.mock_count = pageMocks.length;
      }
    } else if (msg.type === "clear_mocks") {
      pageMocks.length = 0;
      window.__HGB_EXEC_STATE__.mock_count = 0;
    } else if (msg.type === "set_mocks" && Array.isArray(msg.rules)) {
      pageMocks.length = 0;
      for (const r of msg.rules.slice(0, 64)) {
        const norm = normalizePageMock(r);
        if (norm) pageMocks.push(norm);
      }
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
        const bodyStr = serializeMockBody(mock.body);
        const status = Number(mock.status || 200);
        const safeReqUrl = redactSecrets(reqUrl);
        postTelemetry("ajax_activity", {
          kind: "fetch_mock",
          url: safeReqUrl,
          method: String(method).toUpperCase(),
          status,
          duration_ms: Date.now() - started,
          mocked: true,
        });
        const nullBody = status === 101 || status === 204 || status === 205 || status === 304;
        return new Response(nullBody ? null : bodyStr, { status, headers: mock.headers || {} });
      }
      try {
        const resp = await origFetch(input, init);
        const entry = {
          kind: "fetch",
          url: redactSecrets(reqUrl),
          method: String(method).toUpperCase(),
          status: resp.status,
          duration_ms: Date.now() - started,
          mocked: false,
        };
        if (canSafelyPreviewResponse(resp)) {
          try {
            const clone = resp.clone();
            clone.text().then((txt) => {
              entry.body_preview = redactSecrets(String(txt || "").slice(0, MAX_PREVIEW_BYTES));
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
          url: redactSecrets(reqUrl),
          method: String(method).toUpperCase(),
          error: redactSecrets(String((err && err.message) || err || "fetch_failed").slice(0, 200)),
          duration_ms: Date.now() - started,
          mocked: false,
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
        const mock = findMock(meta.url, meta.method);
        if (mock) {
          const self = this;
          const bodyStr = serializeMockBody(mock.body);
          const status = Number(mock.status || 200);
          const statusText = status >= 200 && status < 300 ? "OK" : "Mocked";
          const headersObj = mock.headers && typeof mock.headers === "object" ? mock.headers : {};
          let parsedResponse = bodyStr;
          if (self.responseType === "json") {
            try { parsedResponse = JSON.parse(bodyStr); } catch (_) { parsedResponse = null; }
          }
          let aborted = false;
          const origAbort = typeof self.abort === "function" ? self.abort.bind(self) : null;
          self.abort = function () {
            aborted = true;
            if (origAbort) return origAbort();
          };
          try {
            Object.defineProperty(self, "readyState", { value: 4, configurable: true });
            Object.defineProperty(self, "status", { value: status, configurable: true });
            Object.defineProperty(self, "statusText", { value: statusText, configurable: true });
            Object.defineProperty(self, "responseText", { value: bodyStr, configurable: true });
            Object.defineProperty(self, "response", { value: parsedResponse, configurable: true });
          } catch (_) {}
          self.getResponseHeader = function (name) {
            const lower = String(name || "").toLowerCase();
            for (const [k, v] of Object.entries(headersObj)) {
              if (k.toLowerCase() === lower) return String(v);
            }
            return null;
          };
          self.getAllResponseHeaders = function () {
            return Object.entries(headersObj).map(([k, v]) => `${k}: ${v}`).join("\r\n");
          };
          postTelemetry("ajax_activity", {
            kind: "xhr",
            method: meta.method,
            url: redactSecrets(meta.url),
            status,
            duration_ms: 0,
            mocked: true,
            body_preview: redactSecrets(bodyStr.slice(0, MAX_PREVIEW_BYTES)),
          });
          const fireMockEvents = () => {
            if (aborted) return;
            if (typeof self.dispatchEvent === "function") {
              try { self.dispatchEvent(new Event("readystatechange")); } catch (_) {}
              try { self.dispatchEvent(new Event("load")); } catch (_) {}
              try { self.dispatchEvent(new Event("loadend")); } catch (_) {}
            } else {
              try { if (typeof self.onreadystatechange === "function") self.onreadystatechange(); } catch (_) {}
              try { if (typeof self.onload === "function") self.onload(); } catch (_) {}
              try { if (typeof self.onloadend === "function") self.onloadend(); } catch (_) {}
            }
          };
          if (typeof Promise === "function") Promise.resolve().then(fireMockEvents);
          else setTimeout(fireMockEvents, 0);
          return;
        }
        this.addEventListener("loadend", () => {
          postTelemetry("ajax_activity", {
            kind: "xhr",
            url: redactSecrets(meta.url),
            method: meta.method,
            status: this.status,
            duration_ms: Date.now() - meta.ts,
            mocked: false,
          });
        }, { once: true });
      }
      return origSend.apply(this, arguments);
    };
  }

  // Wrap WebSocket metadata (never logs secrets or full binary frames)
  if (typeof window.WebSocket === "function" && !window.WebSocket.__hgb_wrapped__) {
    const OrigWS = window.WebSocket;
    let wsWindowStart = Date.now();
    let wsWindowCount = 0;

    function allowWsEmit() {
      const now = Date.now();
      if (now - wsWindowStart >= 1000) {
        wsWindowStart = now;
        wsWindowCount = 0;
      }
      if (wsWindowCount >= WS_MAX_FRAMES_PER_SEC) return false;
      wsWindowCount += 1;
      return true;
    }

    function summarizeWsData(data) {
      try {
        if (typeof data === "string") {
          return { byte_length: data.length, preview: redactSecrets(data.slice(0, WS_PREVIEW_MAX_CHARS)) };
        }
        if (data && typeof data.byteLength === "number") {
          return { byte_length: data.byteLength, preview: "[binary]" };
        }
        if (data && typeof data.size === "number") {
          return { byte_length: data.size, preview: "[Blob]" };
        }
        const s = String(data);
        return { byte_length: s.length, preview: redactSecrets(s.slice(0, WS_PREVIEW_MAX_CHARS)) };
      } catch (_) {
        return { byte_length: 0, preview: "[unserializable]" };
      }
    }

    function WrappedWS(url, protocols) {
      const ws = protocols !== undefined ? new OrigWS(url, protocols) : new OrigWS(url);
      const safeUrl = redactSecrets(String(url || "").slice(0, 240));
      ws.addEventListener("open", () => {
        if (allowWsEmit()) {
          postTelemetry("ws_frame", { direction: "open", url: safeUrl, byte_length: 0, preview: "" });
        }
      });
      ws.addEventListener("message", (ev) => {
        if (!allowWsEmit()) return;
        const info = summarizeWsData(ev ? ev.data : "");
        postTelemetry("ws_frame", { direction: "in", url: safeUrl, byte_length: info.byte_length, preview: info.preview });
      });
      const origSend = ws.send.bind(ws);
      ws.send = function (data) {
        if (allowWsEmit()) {
          const info = summarizeWsData(data);
          postTelemetry("ws_frame", { direction: "out", url: safeUrl, byte_length: info.byte_length, preview: info.preview });
        }
        return origSend(data);
      };
      return ws;
    }
    WrappedWS.prototype = OrigWS.prototype;
    WrappedWS.CONNECTING = OrigWS.CONNECTING;
    WrappedWS.OPEN = OrigWS.OPEN;
    WrappedWS.CLOSING = OrigWS.CLOSING;
    WrappedWS.CLOSED = OrigWS.CLOSED;
    WrappedWS.__hgb_wrapped__ = true;
    window.WebSocket = WrappedWS;
  }

  // Capture page console.error / console.warn + uncaught exceptions
  for (const level of ["error", "warn"]) {
    const orig = console[level];
    if (typeof orig === "function") {
      console[level] = function (...args) {
        const text = redactSecrets(args.map((a) => (typeof a === "string" ? a : (a && a.message) || String(a))).join(" ").slice(0, 1024));
        postTelemetry("console", { level, text, url: redactSecrets(String(location.href || "")) });
        return orig.apply(console, args);
      };
    }
  }

  window.addEventListener("error", (ev) => {
    if (!ev || !ev.message) return;
    postTelemetry("runtime_error", {
      error_type: "runtime_error",
      message: redactSecrets(String(ev.message).slice(0, 500)),
      source_url: redactSecrets(String(ev.filename || location.href || "")),
      line: Number(ev.lineno || 1),
      col: Number(ev.colno || 1),
      stack: ev.error && ev.error.stack ? redactSecrets(String(ev.error.stack).slice(0, 1200)) : "",
    });
  });

  window.addEventListener("unhandledrejection", (ev) => {
    const reason = ev && ev.reason;
    postTelemetry("runtime_error", {
      error_type: "unhandledrejection",
      message: redactSecrets(String((reason && reason.message) || reason || "Unhandled promise rejection").slice(0, 500)),
      source_url: redactSecrets(String(location.href || "")),
      line: 1,
      col: 1,
      stack: reason && reason.stack ? redactSecrets(String(reason.stack).slice(0, 1200)) : "",
    });
  });
})();
