"use strict";

(() => {
  if (window.__HAGIBIS_CONTENT_BRIDGE_INSTALLED__) return;
  window.__HAGIBIS_CONTENT_BRIDGE_INSTALLED__ = true;

  const MAX_MUTATION_BATCH = 64;
  const MUTATION_FLUSH_MS = 150;
  const MAX_DOM_SNAPSHOT_BYTES = 16 * 1024;
  const MAX_EXEC_STATE_BYTES = 16 * 1024;
  const WS_PREVIEW_MAX_CHARS = 256;
  const WS_MAX_FRAMES_PER_SEC = 30;
  const AJAX_PREVIEW_MAX_CHARS = 512;
  const SEMANTIC_SELECTOR = 'a, button, input, select, textarea, [role], [contenteditable="true"], h1, h2, h3, label, img[alt], [data-testid]';
  const DEFAULT_STYLE_PROPS = [
    "display",
    "visibility",
    "opacity",
    "position",
    "zIndex",
    "pointerEvents",
    "color",
    "backgroundColor",
    "fontSize",
  ];
  const SYNTHETIC_EVENT_KINDS = new Set([
    "click",
    "mousedown",
    "mouseup",
    "mouseover",
    "pointerdown",
    "pointerup",
    "keydown",
    "keyup",
    "input",
    "scroll",
  ]);
  const networkMocks = [];
  let inFlightAjax = 0;
  const LAYOUT_FLUSH_MS = 250;
  const FRAME_GAP_THRESHOLD_MS = 50;
  const mutationQueue = [];
  let flushTimer = null;
  let lastMutationTs = 0;

  // Settings gating for zero-idle-overhead on 8 GB / 2-core hosts
  let cbSettings = { dom_mutation: true, layout_thrash: true, deniedDomains: [] };
  let isTopFrame = true;
  try { isTopFrame = window.top ? (window.top === window) : true; } catch (_) { isTopFrame = false; }
  function isCurrentHostDenied(list) {
    if (!Array.isArray(list) || !list.length) return false;
    const host = String((window.location && window.location.hostname) || "").toLowerCase();
    if (!host) return false;
    return list.some((d) => {
      const rule = String(d || "").trim().toLowerCase();
      if (!rule) return false;
      if (rule.startsWith(".")) return host.endsWith(rule) || host === rule.slice(1);
      return host === rule || host.endsWith(`.${rule}`);
    });
  }
  let observerRunning = false;
  let layoutStartFn = null;
  let layoutStopFn = null;
  function applyCbStreamPolicy(rawSettings) {
    if (rawSettings && typeof rawSettings === "object") {
      const streams = rawSettings.streams && typeof rawSettings.streams === "object" ? rawSettings.streams : {};
      cbSettings = {
        dom_mutation: streams.dom_mutation !== false,
        layout_thrash: streams.layout_thrash !== false,
        deniedDomains: Array.isArray(rawSettings.deniedDomains) ? rawSettings.deniedDomains : [],
      };
    }
    const denied = isCurrentHostDenied(cbSettings.deniedDomains);
    if (denied || !cbSettings.dom_mutation) {
      stopObserver();
    } else {
      startObserver();
    }
    if (isTopFrame && !denied && cbSettings.layout_thrash) {
      if (layoutStartFn) layoutStartFn();
    } else if (layoutStopFn) {
      layoutStopFn();
    }
  }

  const recentRuntimeErrors = new Map();
  const recentConsoleEvents = new Map();
  const RUNTIME_ERROR_DEDUP_MS = 250;
  const CONSOLE_DEDUP_MS = 100;

  function shouldDedup(cache, key, windowMs) {
    const now = Date.now();
    const prev = cache.get(key);
    if (prev !== undefined && now - prev < windowMs) {
      return true;
    }
    cache.set(key, now);
    if (cache.size > 64) {
      for (const [k, ts] of cache.entries()) {
        if (now - ts >= windowMs) cache.delete(k);
      }
    }
    return false;
  }

  function emit(eventName, data) {
    if (eventName === "runtime_error" && data && typeof data === "object") {
      const key = `${data.message || ""}|${data.source_url || ""}|${data.line || ""}|${data.col || ""}`;
      if (shouldDedup(recentRuntimeErrors, key, RUNTIME_ERROR_DEDUP_MS)) return;
    } else if (eventName === "console" && data && typeof data === "object") {
      const key = `${data.level || ""}|${data.text || ""}`;
      if (shouldDedup(recentConsoleEvents, key, CONSOLE_DEDUP_MS)) return;
    }
    try {
      browser.runtime.sendMessage({ hagibis_event: eventName, data });
    } catch (_) {}
  }

  function cssPath(el) {
    if (!el || el.nodeType !== 1) return "";
    if (el.id) return `#${CSS.escape(el.id)}`;
    const parts = [];
    let cur = el;
    for (let depth = 0; cur && cur.nodeType === 1 && depth < 5; depth++) {
      let sel = cur.tagName.toLowerCase();
      if (cur.classList && cur.classList.length > 0) {
        sel += "." + Array.from(cur.classList).slice(0, 2).map((c) => CSS.escape(c)).join(".");
      }
      parts.unshift(sel);
      cur = cur.parentElement;
    }
    return parts.join(" > ");
  }

  function captureDomSnapshot() {
    if (!document.documentElement) return "";
    try {
      const clone = document.documentElement.cloneNode(true);
      if (clone && typeof clone.querySelectorAll === "function") {
        clone.querySelectorAll('input[type="password"], input[type="hidden"], input[type="file"]').forEach((el) => {
          el.setAttribute("value", "[REDACTED]");
          if ("value" in el) el.value = "[REDACTED]";
        });
      }
      return String(clone.outerHTML || "").slice(0, MAX_DOM_SNAPSHOT_BYTES);
    } catch (_) {
      return "";
    }
  }

  function isSensitiveElement(el) {
    if (!el || el.nodeType !== 1) return false;
    const tag = (el.tagName || "").toLowerCase();
    const type = ((el.getAttribute && el.getAttribute("type")) || el.type || "").toLowerCase();
    return tag === "input" && (type === "password" || type === "file" || type === "hidden");
  }

  function redactSecrets(raw) {
    let s = String(raw ?? "");
    if (!s) return s;
    s = s.replace(/\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi, "Bearer [REDACTED]");
    s = s.replace(/([?&](?:token|access_token|id_token|refresh_token|api[_-]?key|apikey|secret|password|passwd|code|session[_-]?id)=)[^&#\s"']+/gi, "$1[REDACTED]");
    s = s.replace(/("(?:password|passwd|secret|token|access_token|refresh_token|id_token|api_key|apiKey|authorization)"\s*:\s*")[^"]*(")/gi, "$1[REDACTED]$2");
    return s;
  }

  function safeCloneExecState() {
    if (typeof window.__HGB_EXEC_STATE__ === "undefined") return null;
    try {
      const raw = JSON.stringify(window.__HGB_EXEC_STATE__);
      if (typeof raw !== "string" || raw.length > MAX_EXEC_STATE_BYTES) return null;
      return JSON.parse(raw);
    } catch (_) {
      return null;
    }
  }

  function captureFormState() {
    const fields = [];
    const nodes = document.querySelectorAll("input, textarea, select");
    nodes.forEach((el, idx) => {
      if (isSensitiveElement(el)) return;
      const tag = el.tagName.toLowerCase();
      const type = (el.getAttribute("type") || "").toLowerCase();
      const key = el.id
        ? `#${el.id}`
        : (el.name ? `${tag}[name="${el.name}"]` : `${tag}:idx:${idx}`);
      fields.push({
        key,
        tag,
        type,
        value: el.value,
        checked: (type === "checkbox" || type === "radio") ? Boolean(el.checked) : null,
        selectedIndex: tag === "select" ? el.selectedIndex : null,
      });
    });

    let activeElementSelector = null;
    let selectionStart = null;
    let selectionEnd = null;
    const active = document.activeElement;
    if (
      active &&
      active.nodeType === 1 &&
      active !== document.body &&
      active !== document.documentElement &&
      !isSensitiveElement(active)
    ) {
      activeElementSelector = cssPath(active) || null;
      const activeTag = active.tagName.toLowerCase();
      if (activeTag === "input" || activeTag === "textarea") {
        try {
          if (typeof active.selectionStart === "number") selectionStart = active.selectionStart;
          if (typeof active.selectionEnd === "number") selectionEnd = active.selectionEnd;
        } catch (_) {}
      }
    }

    return {
      scrollX: window.scrollX || 0,
      scrollY: window.scrollY || 0,
      fields,
      activeElementSelector,
      selectionStart,
      selectionEnd,
      execState: safeCloneExecState(),
      ts: Date.now(),
    };
  }

  function restoreFormState(snap) {
    if (!snap || typeof snap !== "object") return false;
    const allNodes = document.querySelectorAll("input, textarea, select");
    (snap.fields || []).forEach((f) => {
      let el = null;
      if (f.key.startsWith("#")) {
        el = document.getElementById(f.key.slice(1));
      } else if (f.key.includes(":idx:")) {
        const idx = parseInt(f.key.split(":idx:")[1], 10);
        el = allNodes[idx] || null;
      } else {
        try { el = document.querySelector(f.key); } catch (_) { el = null; }
      }
      if (!el || isSensitiveElement(el)) return;
      if (f.checked !== null) el.checked = Boolean(f.checked);
      else if (f.selectedIndex !== null && f.tag === "select") el.selectedIndex = f.selectedIndex;
      else if (typeof f.value === "string") el.value = f.value;
    });
    if (snap.execState !== undefined && snap.execState !== null) {
      try { window.__HGB_EXEC_STATE__ = snap.execState; } catch (_) {}
    }
    if (typeof snap.activeElementSelector === "string" && snap.activeElementSelector) {
      try {
        const activeEl = document.querySelector(snap.activeElementSelector);
        if (activeEl && !isSensitiveElement(activeEl)) {
          if (typeof activeEl.focus === "function") activeEl.focus({ preventScroll: true });
          if (
            typeof snap.selectionStart === "number" &&
            typeof activeEl.setSelectionRange === "function"
          ) {
            const end = typeof snap.selectionEnd === "number" ? snap.selectionEnd : snap.selectionStart;
            activeEl.setSelectionRange(snap.selectionStart, end);
          }
        }
      } catch (_) {}
    }
    window.scrollTo(snap.scrollX || 0, snap.scrollY || 0);
    return true;
  }

  function queryShadowAndIframes(selector) {
    const hits = [];
    function walk(root, framePath) {
      if (!root) return;
      try {
        root.querySelectorAll(selector).forEach((el) => {
          if (hits.length >= 128) return;
          const r = el.getBoundingClientRect ? el.getBoundingClientRect() : { x: 0, y: 0, width: 0, height: 0 };
          hits.push({
            framePath,
            tag: el.tagName ? el.tagName.toLowerCase() : "",
            id: el.id || null,
            text: (el.innerText || el.textContent || "").trim().slice(0, 256),
            rect: { x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) },
          });
        });
        root.querySelectorAll("*").forEach((node) => {
          if (node.shadowRoot) walk(node.shadowRoot, `${framePath}::shadow`);
          if (node.tagName === "IFRAME" || node.tagName === "FRAME") {
            try {
              if (node.contentDocument) walk(node.contentDocument, `${framePath}>iframe`);
            } catch (_) {}
          }
        });
      } catch (_) {}
    }
    walk(document, "top");
    return hits;
  }

  function isPasswordInput(el) {
    if (!el || el.nodeType !== 1) return false;
    const tag = (el.tagName || "").toLowerCase();
    const type = ((el.getAttribute && el.getAttribute("type")) || el.type || "").toLowerCase();
    return tag === "input" && type === "password";
  }

  function computeElementGeometry(el) {
    const raw = el && typeof el.getBoundingClientRect === "function"
      ? el.getBoundingClientRect()
      : { x: 0, y: 0, left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 };
    const left = Number.isFinite(raw.left) ? raw.left : (Number.isFinite(raw.x) ? raw.x : 0);
    const top = Number.isFinite(raw.top) ? raw.top : (Number.isFinite(raw.y) ? raw.y : 0);
    const width = Number.isFinite(raw.width) ? raw.width : 0;
    const height = Number.isFinite(raw.height) ? raw.height : 0;
    const right = Number.isFinite(raw.right) ? raw.right : (left + width);
    const bottom = Number.isFinite(raw.bottom) ? raw.bottom : (top + height);
    return { left, top, right, bottom, width, height };
  }

  function inspectVisibility(el, geom, cs) {
    const display = cs ? cs.display : "";
    const visibility = cs ? cs.visibility : "";
    const opacityRaw = cs ? cs.opacity : "1";
    const opacity = opacityRaw === "" || opacityRaw === undefined ? 1 : parseFloat(opacityRaw);
    const pointerEvents = cs ? cs.pointerEvents : "";
    const hasArea = geom.width > 0 && geom.height > 0;
    const visible = Boolean(
      display !== "none" &&
      visibility !== "hidden" &&
      visibility !== "collapse" &&
      (Number.isNaN(opacity) || opacity > 0) &&
      hasArea
    );
    const disabled = Boolean(el && el.disabled) ||
      Boolean(el && el.getAttribute && el.getAttribute("aria-disabled") === "true");
    const interactable = Boolean(visible && pointerEvents !== "none" && !disabled);
    return { visible, interactable, disabled };
  }

  function findElementPiercingShadow(selector) {
    if (!selector || typeof selector !== "string") return null;
    function search(root) {
      if (!root) return null;
      try {
        if (typeof root.querySelector === "function") {
          const direct = root.querySelector(selector);
          if (direct) return direct;
        }
      } catch (_) {
        return null;
      }
      try {
        if (typeof root.querySelectorAll === "function") {
          const all = root.querySelectorAll("*");
          for (const node of all) {
            if (node && node.shadowRoot) {
              const hit = search(node.shadowRoot);
              if (hit) return hit;
            }
          }
        }
      } catch (_) {}
      return null;
    }
    return search(document);
  }

  function readStyleProperty(cs, prop) {
    if (!cs || !prop) return "";
    if (prop in cs && cs[prop] !== undefined && typeof cs[prop] !== "function") {
      return String(cs[prop]);
    }
    if (typeof cs.getPropertyValue === "function") {
      const kebab = prop.replace(/[A-Z]/g, (m) => `-${m.toLowerCase()}`);
      const val = cs.getPropertyValue(prop) || cs.getPropertyValue(kebab);
      if (val !== undefined && val !== null) return String(val);
    }
    return "";
  }

  function serializeSemanticViewport(maxNodes = 120) {
    const limit = (typeof maxNodes === "number" && Number.isFinite(maxNodes) && maxNodes > 0)
      ? Math.floor(maxNodes)
      : 120;
    const vpW = window.innerWidth || (document.documentElement ? document.documentElement.clientWidth : 0) || 0;
    const vpH = window.innerHeight || (document.documentElement ? document.documentElement.clientHeight : 0) || 0;
    const scrollX = window.scrollX || 0;
    const scrollY = window.scrollY || 0;
    const nodes = [];
    const seen = new Set();

    function walk(root, framePath) {
      if (!root || nodes.length >= limit) return;
      let matched = [];
      try {
        if (typeof root.querySelectorAll === "function") {
          matched = root.querySelectorAll(SEMANTIC_SELECTOR);
        }
      } catch (_) {}
      for (const el of matched) {
        if (nodes.length >= limit) return;
        if (!el || seen.has(el)) continue;
        seen.add(el);
        const geom = computeElementGeometry(el);
        const inViewport = (vpW > 0 && vpH > 0)
          ? (geom.right > 0 && geom.bottom > 0 && geom.left < vpW && geom.top < vpH)
          : true;
        let cs = null;
        try {
          if (typeof window.getComputedStyle === "function") cs = window.getComputedStyle(el);
        } catch (_) {}
        const vis = inspectVisibility(el, geom, cs);
        if (!inViewport || !vis.visible) continue;
        const tag = el.tagName ? el.tagName.toLowerCase() : "";
        const isSensitive = isSensitiveElement(el) || isPasswordInput(el);
        let value = null;
        if (isSensitive) {
          value = "[REDACTED]";
        } else if (tag === "input" || tag === "textarea" || tag === "select") {
          value = typeof el.value === "string"
            ? el.value.slice(0, 256)
            : (el.value !== undefined && el.value !== null ? String(el.value).slice(0, 256) : null);
        }
        nodes.push({
          selector: cssPath(el),
          tag,
          role: (el.getAttribute && el.getAttribute("role")) || null,
          id: el.id || null,
          name: (el.getAttribute && el.getAttribute("name")) ||
            (typeof el.name === "string" && el.name ? el.name : null),
          type: (el.getAttribute && el.getAttribute("type")) || null,
          text: isSensitive ? "" : (el.innerText || el.textContent || "").trim().slice(0, 120),
          value,
          ariaLabel: (el.getAttribute && el.getAttribute("aria-label")) || null,
          placeholder: (el.getAttribute && el.getAttribute("placeholder")) || null,
          href: (el.getAttribute && el.getAttribute("href")) || null,
          disabled: vis.disabled,
          visible: vis.visible,
          interactable: vis.interactable,
          rect: {
            x: Math.round(geom.left),
            y: Math.round(geom.top),
            w: Math.round(geom.width),
            h: Math.round(geom.height),
          },
          framePath,
        });
      }
      let all = [];
      try {
        if (typeof root.querySelectorAll === "function") {
          all = root.querySelectorAll("*");
        }
      } catch (_) {}
      for (const host of all) {
        if (nodes.length >= limit) return;
        if (host && host.shadowRoot) {
          walk(host.shadowRoot, `${framePath}::shadow`);
        }
      }
    }

    walk(document, "top");
    return {
      url: (window.location && window.location.href) || "",
      title: document.title || "",
      detected_stack: detectFrameworkHints(document.body || document.documentElement),
      viewport: { width: vpW, height: vpH, scrollX, scrollY },
      nodes,
    };
  }

  function getComputedStyleInfo(selector, properties) {
    const sel = String(selector || "");
    const el = findElementPiercingShadow(sel);
    if (!el) return { found: false, selector: sel };
    const geom = computeElementGeometry(el);
    let cs = null;
    try {
      if (typeof window.getComputedStyle === "function") cs = window.getComputedStyle(el);
    } catch (_) {}
    const vis = inspectVisibility(el, geom, cs);
    const props = (Array.isArray(properties) && properties.length > 0)
      ? properties.map((p) => String(p))
      : DEFAULT_STYLE_PROPS;
    const styles = {};
    for (const prop of props) {
      styles[prop] = readStyleProperty(cs, prop);
    }
    return {
      found: true,
      selector: sel,
      tag: el.tagName ? el.tagName.toLowerCase() : "",
      rect: {
        x: Math.round(geom.left),
        y: Math.round(geom.top),
        w: Math.round(geom.width),
        h: Math.round(geom.height),
      },
      visible: vis.visible,
      interactable: vis.interactable,
      styles,
    };
  }

  function dispatchSyntheticEvent(params) {
    const p = params && typeof params === "object" ? params : {};
    const eventKind = String(p.event_kind || p.kind || "").toLowerCase();
    const rawSelector = typeof p.selector === "string" && p.selector ? p.selector : null;
    if (!SYNTHETIC_EVENT_KINDS.has(eventKind)) {
      return {
        ok: false,
        error: `unsupported_event_kind:${eventKind}`,
        selector: rawSelector,
        event_kind: eventKind,
        ts_ms: Date.now(),
      };
    }

    let el = null;
    if (rawSelector) {
      el = findElementPiercingShadow(rawSelector);
    } else if (
      typeof p.x === "number" &&
      typeof p.y === "number" &&
      typeof document.elementFromPoint === "function"
    ) {
      el = document.elementFromPoint(p.x, p.y);
      while (el && el.shadowRoot && typeof el.shadowRoot.elementFromPoint === "function") {
        const inner = el.shadowRoot.elementFromPoint(p.x, p.y);
        if (!inner || inner === el) break;
        el = inner;
      }
    }

    if (!el && eventKind !== "scroll") {
      return {
        ok: false,
        error: "element_not_found",
        selector: rawSelector,
        event_kind: eventKind,
        ts_ms: Date.now(),
      };
    }
    if (!el && eventKind === "scroll" && rawSelector) {
      return {
        ok: false,
        error: "element_not_found",
        selector: rawSelector,
        event_kind: eventKind,
        ts_ms: Date.now(),
      };
    }

    const resolvedSelector = rawSelector || (el && el.nodeType === 1 ? cssPath(el) : null);
    try {
      if (eventKind === "scroll") {
        const dx = Number(p.delta_x ?? p.dx ?? 0);
        const dy = Number(p.delta_y ?? p.dy ?? 0);
        const hasAbsolute = typeof p.scroll_x === "number" || typeof p.scroll_y === "number";
        if (el && el.nodeType === 1) {
          if (hasAbsolute && typeof el.scrollTo === "function") {
            el.scrollTo(Number(p.scroll_x ?? el.scrollLeft ?? 0), Number(p.scroll_y ?? el.scrollTop ?? 0));
          } else if (typeof el.scrollBy === "function") {
            el.scrollBy(dx, dy);
          } else {
            el.scrollLeft = hasAbsolute
              ? Number(p.scroll_x ?? el.scrollLeft ?? 0)
              : ((el.scrollLeft || 0) + dx);
            el.scrollTop = hasAbsolute
              ? Number(p.scroll_y ?? el.scrollTop ?? 0)
              : ((el.scrollTop || 0) + dy);
          }
          if (typeof el.dispatchEvent === "function") {
            el.dispatchEvent(new Event("scroll", { bubbles: false }));
          }
        } else {
          if (hasAbsolute && typeof window.scrollTo === "function") {
            window.scrollTo(
              Number(p.scroll_x ?? window.scrollX ?? 0),
              Number(p.scroll_y ?? window.scrollY ?? 0)
            );
          } else if (typeof window.scrollBy === "function") {
            window.scrollBy(dx, dy);
          }
        }
        return { ok: true, selector: resolvedSelector, event_kind: eventKind, ts_ms: Date.now() };
      }

      if (eventKind === "input") {
        if (isSensitiveElement(el) || isPasswordInput(el)) {
          return {
            ok: false,
            error: isPasswordInput(el) ? "password_input_excluded" : "sensitive_input_excluded",
            selector: resolvedSelector,
            event_kind: eventKind,
            ts_ms: Date.now(),
          };
        }
        const newVal = typeof p.text === "string"
          ? p.text
          : (typeof p.value === "string" ? p.value : undefined);
        if (newVal !== undefined) {
          const tag = (el.tagName || "").toLowerCase();
          if (tag === "input" || tag === "textarea" || tag === "select") {
            el.value = newVal;
          } else if (
            el.isContentEditable ||
            (el.getAttribute && el.getAttribute("contenteditable") === "true")
          ) {
            el.textContent = newVal;
          }
        }
        if (typeof el.focus === "function") {
          try { el.focus(); } catch (_) {}
        }
        const inputEv = typeof InputEvent === "function"
          ? new InputEvent("input", {
              bubbles: true,
              cancelable: true,
              data: newVal !== undefined ? newVal : null,
              inputType: "insertText",
            })
          : new Event("input", { bubbles: true, cancelable: true });
        el.dispatchEvent(inputEv);
        el.dispatchEvent(new Event("change", { bubbles: true, cancelable: false }));
        return { ok: true, selector: resolvedSelector, event_kind: eventKind, ts_ms: Date.now() };
      }

      if (eventKind === "keydown" || eventKind === "keyup") {
        const keyInit = {
          bubbles: true,
          cancelable: true,
          key: typeof p.key === "string" ? p.key : "",
          code: typeof p.code === "string" ? p.code : "",
          ctrlKey: Boolean(p.ctrlKey),
          shiftKey: Boolean(p.shiftKey),
          altKey: Boolean(p.altKey),
          metaKey: Boolean(p.metaKey),
        };
        const ev = typeof KeyboardEvent === "function"
          ? new KeyboardEvent(eventKind, keyInit)
          : new Event(eventKind, { bubbles: true, cancelable: true });
        el.dispatchEvent(ev);
        return { ok: true, selector: resolvedSelector, event_kind: eventKind, ts_ms: Date.now() };
      }

      const geom = computeElementGeometry(el);
      const clientX = typeof p.x === "number" ? p.x : Math.round(geom.left + geom.width / 2);
      const clientY = typeof p.y === "number" ? p.y : Math.round(geom.top + geom.height / 2);
      const pointerInit = {
        bubbles: true,
        cancelable: true,
        view: window,
        clientX,
        clientY,
        button: Number(p.button || 0),
        ctrlKey: Boolean(p.ctrlKey),
        shiftKey: Boolean(p.shiftKey),
        altKey: Boolean(p.altKey),
        metaKey: Boolean(p.metaKey),
      };
      let ev;
      if (eventKind === "pointerdown" || eventKind === "pointerup") {
        ev = typeof PointerEvent === "function"
          ? new PointerEvent(eventKind, pointerInit)
          : (typeof MouseEvent === "function"
              ? new MouseEvent(eventKind, pointerInit)
              : new Event(eventKind, { bubbles: true, cancelable: true }));
      } else {
        ev = typeof MouseEvent === "function"
          ? new MouseEvent(eventKind, pointerInit)
          : new Event(eventKind, { bubbles: true, cancelable: true });
      }
      el.dispatchEvent(ev);
      return { ok: true, selector: resolvedSelector, event_kind: eventKind, ts_ms: Date.now() };
    } catch (err) {
      return {
        ok: false,
        error: String(err),
        selector: resolvedSelector,
        event_kind: eventKind,
        ts_ms: Date.now(),
      };
    }
  }

  function normalizeNetworkMock(raw) {
    const m = raw && typeof raw === "object" ? raw : {};
    const id = m.id !== undefined && m.id !== null && String(m.id) !== ""
      ? String(m.id)
      : `mock_${Date.now()}_${networkMocks.length}`;
    return {
      id,
      url_pattern: String(m.url_pattern || m.pattern || m.url || ""),
      status: typeof m.status === "number" ? m.status : 200,
      headers: (m.headers && typeof m.headers === "object")
        ? { ...m.headers }
        : { "content-type": "application/json" },
      body: typeof m.body === "string"
        ? m.body
        : (m.body !== undefined ? JSON.stringify(m.body) : ""),
      method: m.method ? String(m.method).toUpperCase() : null,
    };
  }

  function addNetworkMock(raw) {
    const entry = normalizeNetworkMock(raw);
    const existingIdx = networkMocks.findIndex((item) => item && item.id === entry.id);
    if (existingIdx >= 0) {
      networkMocks[existingIdx] = entry;
    } else {
      networkMocks.push(entry);
    }
    return { ok: true, count: networkMocks.length, mock: entry };
  }

  function clearNetworkMocks() {
    networkMocks.length = 0;
    return { ok: true, count: 0 };
  }

  function matchNetworkMock(url, method) {
    const u = String(url || "");
    const m = String(method || "GET").toUpperCase();
    for (let i = networkMocks.length - 1; i >= 0; i--) {
      const rule = networkMocks[i];
      if (!rule || !rule.url_pattern) continue;
      if (rule.method && rule.method !== "*" && rule.method !== m) continue;
      if (u.includes(rule.url_pattern)) return rule;
      try {
        if (new RegExp(rule.url_pattern).test(u)) return rule;
      } catch (_) {}
    }
    return null;
  }

  function buildMockResponse(mock) {
    const bodyStr = typeof mock.body === "string" ? mock.body : String(mock.body || "");
    const status = typeof mock.status === "number" ? mock.status : 200;
    const headersObj = mock.headers || {};
    if (typeof Response === "function") {
      try {
        return new Response(bodyStr, { status, headers: headersObj });
      } catch (_) {}
    }
    const ok = status >= 200 && status < 300;
    return {
      ok,
      status,
      statusText: ok ? "OK" : "Mocked",
      headers: {
        get: (name) => {
          const lower = String(name || "").toLowerCase();
          for (const [k, v] of Object.entries(headersObj)) {
            if (k.toLowerCase() === lower) return String(v);
          }
          return null;
        },
      },
      text: () => Promise.resolve(bodyStr),
      json: () => {
        try { return Promise.resolve(JSON.parse(bodyStr)); } catch (e) { return Promise.reject(e); }
      },
      clone() { return buildMockResponse(mock); },
    };
  }

  function flushMutations() {
    flushTimer = null;
    if (mutationQueue.length === 0) return;
    const batch = mutationQueue.splice(0, MAX_MUTATION_BATCH);
    mutationQueue.length = 0;
    // Do NOT run serializeSemanticViewport() here — it forces synchronous layout reflow on every mutation tick.
    emit("dom_mutation", {
      count: batch.length,
      diffs: batch,
    });
  }

  const observer = new MutationObserver((records) => {
    lastMutationTs = (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
    for (const rec of records) {
      if (mutationQueue.length >= MAX_MUTATION_BATCH) break;
      if (rec.type === "childList") {
        for (const node of rec.addedNodes) {
          if (node.nodeType === 1) {
            mutationQueue.push({
              kind: "nodeInserted",
              target: cssPath(rec.target),
              node: cssPath(node),
              tag: node.tagName.toLowerCase(),
            });
          }
        }
      } else if (rec.type === "attributes") {
        mutationQueue.push({
          kind: "attributeModified",
          target: cssPath(rec.target),
          attribute: rec.attributeName,
        });
      }
    }
    if (mutationQueue.length > 0 && !flushTimer) {
      flushTimer = setTimeout(flushMutations, MUTATION_FLUSH_MS);
    }
  });

  function startObserver() {
    if (observerRunning) return;
    const root = document.documentElement || document;
    try {
      observer.observe(root, { childList: true, subtree: true, attributes: true });
      observerRunning = true;
    } catch (_) {}
  }
  function stopObserver() {
    if (!observerRunning) return;
    try {
      if (typeof observer.disconnect === "function") observer.disconnect();
    } catch (_) {}
    observerRunning = false;
  }
  startObserver();

  // Zero-latency runtime error & unhandled promise rejection interception
  window.addEventListener("error", (ev) => {
    emit("runtime_error", {
      message: String(ev.message || "Uncaught error"),
      source_url: String(ev.filename || window.location.href),
      line: Number(ev.lineno || 1),
      col: Number(ev.colno || 1),
      stack: ev.error && ev.error.stack ? String(ev.error.stack).slice(0, 4096) : "",
      dom_snapshot: captureDomSnapshot(),
    });
  }, true);

  window.addEventListener("unhandledrejection", (ev) => {
    const reason = ev.reason;
    const message = reason && reason.message ? reason.message : String(reason || "Unhandled rejection");
    const stack = reason && reason.stack ? String(reason.stack).slice(0, 4096) : "";
    emit("runtime_error", {
      error_type: "unhandledrejection",
      message,
      source_url: window.location.href,
      line: 1,
      col: 1,
      stack,
      dom_snapshot: captureDomSnapshot(),
    });
  });

  // Console error/warn relay
  for (const level of ["error", "warn"]) {
    const orig = console[level].bind(console);
    console[level] = (...args) => {
      try {
        const text = args.map((a) => {
          if (typeof a === "string") return a;
          try { return JSON.stringify(a); } catch (_) { return String(a); }
        }).join(" ").slice(0, 1024);
        emit("console", { level, text, url: window.location.href });
      } catch (_) {}
      return orig(...args);
    };
  }

  // WebSocket frame inspector (bounded preview, per-second rate cap)
  (function installWsInspector() {
    if (typeof window.WebSocket !== "function" || window.WebSocket.__hgb_wrapped__) return;
    const OrigWS = window.WebSocket;
    let windowStart = Date.now();
    let windowCount = 0;

    function allowWsEmit() {
      const now = Date.now();
      if (now - windowStart >= 1000) {
        windowStart = now;
        windowCount = 0;
      }
      if (windowCount >= WS_MAX_FRAMES_PER_SEC) return false;
      windowCount += 1;
      return true;
    }

    function summarizeWsData(data) {
      try {
        if (typeof data === "string") {
          return { byte_length: data.length, preview: redactSecrets(data.slice(0, WS_PREVIEW_MAX_CHARS)) };
        }
        if (data && typeof data.byteLength === "number") {
          let preview = "[binary]";
          try {
            const bytes = data instanceof ArrayBuffer
              ? new Uint8Array(data, 0, Math.min(WS_PREVIEW_MAX_CHARS, data.byteLength))
              : new Uint8Array(data.buffer, data.byteOffset || 0, Math.min(WS_PREVIEW_MAX_CHARS, data.byteLength));
            preview = redactSecrets(new TextDecoder("utf-8", { fatal: false }).decode(bytes).slice(0, WS_PREVIEW_MAX_CHARS));
          } catch (_) {}
          return { byte_length: data.byteLength, preview };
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

    function WrappedWebSocket(url, protocols) {
      const ws = arguments.length >= 2 ? new OrigWS(url, protocols) : new OrigWS(url);
      const wsUrl = String(url || "");
      const origSend = ws.send;
      ws.send = function (data) {
        if (allowWsEmit()) {
          const info = summarizeWsData(data);
          emit("ws_frame", {
            direction: "out",
            url: wsUrl,
            byte_length: info.byte_length,
            preview: info.preview,
            ts_ms: Date.now(),
          });
        }
        return origSend.apply(this, arguments);
      };
      try {
        ws.addEventListener("message", (ev) => {
          if (!allowWsEmit()) return;
          const info = summarizeWsData(ev ? ev.data : "");
          emit("ws_frame", {
            direction: "in",
            url: wsUrl,
            byte_length: info.byte_length,
            preview: info.preview,
            ts_ms: Date.now(),
          });
        });
      } catch (_) {}
      return ws;
    }

    WrappedWebSocket.prototype = OrigWS.prototype;
    try { Object.setPrototypeOf(WrappedWebSocket, OrigWS); } catch (_) {}
    for (const k of ["CONNECTING", "OPEN", "CLOSING", "CLOSED"]) {
      try {
        Object.defineProperty(WrappedWebSocket, k, {
          value: OrigWS[k],
          enumerable: true,
          configurable: false,
          writable: false,
        });
      } catch (_) {}
    }
    WrappedWebSocket.__hgb_wrapped__ = true;
    window.WebSocket = WrappedWebSocket;
  })();

  // Fetch interceptor & mock registry (guarded against double-wrap)
  (function installFetchInterceptor() {
    if (typeof window.fetch !== "function" || window.fetch.__hgb_wrapped__) return;
    const origFetch = window.fetch;

    function wrappedFetch(input, init) {
      const url = typeof input === "string"
        ? input
        : (input && typeof input.url === "string" ? input.url : String(input || ""));
      const method = (
        (init && init.method) ||
        (input && typeof input.method === "string" && input.method) ||
        "GET"
      ).toUpperCase();

      const mock = matchNetworkMock(url, method);
      if (mock) {
        const mockResp = buildMockResponse(mock);
        emit("ajax_activity", {
          kind: "fetch",
          method,
          url,
          status: typeof mock.status === "number" ? mock.status : 200,
          duration_ms: 0,
          in_flight: inFlightAjax,
          mocked: true,
          response_preview: String(mock.body || "").slice(0, AJAX_PREVIEW_MAX_CHARS),
        });
        return Promise.resolve(mockResp);
      }

      inFlightAjax += 1;
      const t0 = Date.now();
      return origFetch.apply(this, arguments).then(
        (resp) => {
          inFlightAjax = Math.max(0, inFlightAjax - 1);
          const durationMs = Math.max(0, Date.now() - t0);
          const status = resp && typeof resp.status === "number" ? resp.status : 0;
          let contentType = "";
          try {
            if (resp && resp.headers && typeof resp.headers.get === "function") {
              contentType = String(resp.headers.get("content-type") || "").toLowerCase();
            }
          } catch (_) {}
          const textCapAllowed = (() => {
            if (!contentType) return false;
            const isText = contentType.includes("text/") || contentType.includes("json") || contentType.includes("javascript") || contentType.includes("xml");
            if (!isText || contentType.includes("text/event-stream")) return false;
            try {
              const cl = resp && resp.headers && typeof resp.headers.get === "function" ? resp.headers.get("content-length") : null;
              if (cl !== null && cl !== "" && Number.isFinite(Number(cl)) && Number(cl) > 262144) return false;
            } catch (_) {}
            return true;
          })();
          if (resp && typeof resp.clone === "function" && textCapAllowed) {
            try {
              resp.clone().text().then(
                (text) => {
                  emit("ajax_activity", {
                    kind: "fetch",
                    method,
                    url,
                    status,
                    duration_ms: durationMs,
                    in_flight: inFlightAjax,
                    mocked: false,
                    response_preview: redactSecrets(String(text || "").slice(0, AJAX_PREVIEW_MAX_CHARS)),
                  });
                },
                () => {
                  emit("ajax_activity", {
                    kind: "fetch",
                    method,
                    url,
                    status,
                    duration_ms: durationMs,
                    in_flight: inFlightAjax,
                    mocked: false,
                    response_preview: "",
                  });
                }
              );
            } catch (_) {
              emit("ajax_activity", {
                kind: "fetch",
                method,
                url,
                status,
                duration_ms: durationMs,
                in_flight: inFlightAjax,
                mocked: false,
                response_preview: "",
              });
            }
          } else {
            emit("ajax_activity", {
              kind: "fetch",
              method,
              url,
              status,
              duration_ms: durationMs,
              in_flight: inFlightAjax,
              mocked: false,
              response_preview: "",
            });
          }
          return resp;
        },
        (err) => {
          inFlightAjax = Math.max(0, inFlightAjax - 1);
          emit("ajax_activity", {
            kind: "fetch",
            method,
            url,
            status: 0,
            duration_ms: Math.max(0, Date.now() - t0),
            in_flight: inFlightAjax,
            mocked: false,
            response_preview: String((err && err.message) || err || "").slice(0, AJAX_PREVIEW_MAX_CHARS),
          });
          throw err;
        }
      );
    }

    wrappedFetch.__hgb_wrapped__ = true;
    window.fetch = wrappedFetch;
  })();

  // XMLHttpRequest interceptor & mock registry (preserves prototype & static constants)
  (function installXhrInterceptor() {
    if (typeof window.XMLHttpRequest !== "function" || window.XMLHttpRequest.__hgb_wrapped__) return;
    const OrigXHR = window.XMLHttpRequest;

    function WrappedXHR() {
      const xhr = new OrigXHR();
      let reqMethod = "GET";
      let reqUrl = "";
      let reqStartTs = 0;
      let tracked = false;
      const origOpen = xhr.open;
      const origSend = xhr.send;

      xhr.open = function (method, url) {
        reqMethod = String(method || "GET").toUpperCase();
        reqUrl = String(url || "");
        return origOpen.apply(this, arguments);
      };

      xhr.send = function () {
        const mock = matchNetworkMock(reqUrl, reqMethod);
        if (mock) {
          const bodyStr = typeof mock.body === "string" ? mock.body : String(mock.body || "");
          const status = typeof mock.status === "number" ? mock.status : 200;
          const headersObj = mock.headers || {};
          let aborted = false;
          const origAbort = typeof xhr.abort === "function" ? xhr.abort.bind(xhr) : null;
          xhr.abort = function () {
            aborted = true;
            if (origAbort) return origAbort();
          };
          try {
            Object.defineProperty(xhr, "readyState", { value: 4, configurable: true });
            Object.defineProperty(xhr, "status", { value: status, configurable: true });
            Object.defineProperty(xhr, "statusText", {
              value: status >= 200 && status < 300 ? "OK" : "Mocked",
              configurable: true,
            });
            Object.defineProperty(xhr, "responseText", { value: bodyStr, configurable: true });
            Object.defineProperty(xhr, "response", { value: bodyStr, configurable: true });
          } catch (_) {}
          xhr.getResponseHeader = function (name) {
            const lower = String(name || "").toLowerCase();
            for (const [k, v] of Object.entries(headersObj)) {
              if (k.toLowerCase() === lower) return String(v);
            }
            return null;
          };
          xhr.getAllResponseHeaders = function () {
            return Object.entries(headersObj).map(([k, v]) => `${k}: ${v}`).join("\r\n");
          };
          emit("ajax_activity", {
            kind: "xhr",
            method: reqMethod,
            url: reqUrl,
            status,
            duration_ms: 0,
            in_flight: inFlightAjax,
            mocked: true,
            response_preview: bodyStr.slice(0, AJAX_PREVIEW_MAX_CHARS),
          });
          const fireMockEvents = () => {
            if (aborted) return;
            if (typeof xhr.dispatchEvent === "function") {
              try { xhr.dispatchEvent(new Event("readystatechange")); } catch (_) {}
              try { xhr.dispatchEvent(new Event("load")); } catch (_) {}
              try { xhr.dispatchEvent(new Event("loadend")); } catch (_) {}
            } else {
              try { if (typeof xhr.onreadystatechange === "function") xhr.onreadystatechange(); } catch (_) {}
              try { if (typeof xhr.onload === "function") xhr.onload(); } catch (_) {}
              try { if (typeof xhr.onloadend === "function") xhr.onloadend(); } catch (_) {}
            }
          };
          if (typeof Promise === "function") Promise.resolve().then(fireMockEvents);
          else setTimeout(fireMockEvents, 0);
          return;
        }

        reqStartTs = Date.now();
        inFlightAjax += 1;
        tracked = true;
        const finish = () => {
          if (!tracked) return;
          tracked = false;
          inFlightAjax = Math.max(0, inFlightAjax - 1);
          let preview = "";
          try {
            if (typeof xhr.responseText === "string") {
              preview = xhr.responseText.slice(0, AJAX_PREVIEW_MAX_CHARS);
            } else if (xhr.response !== undefined && xhr.response !== null) {
              preview = String(xhr.response).slice(0, AJAX_PREVIEW_MAX_CHARS);
            }
          } catch (_) {}
          emit("ajax_activity", {
            kind: "xhr",
            method: reqMethod,
            url: reqUrl,
            status: Number(xhr.status || 0),
            duration_ms: Math.max(0, Date.now() - reqStartTs),
            in_flight: inFlightAjax,
            mocked: false,
            response_preview: redactSecrets(preview),
          });
        };
        try {
          if (typeof xhr.addEventListener === "function") {
            xhr.addEventListener("loadend", finish, { once: true });
          }
        } catch (_) {}
        return origSend.apply(this, arguments);
      };

      return xhr;
    }

    WrappedXHR.prototype = OrigXHR.prototype;
    try { Object.setPrototypeOf(WrappedXHR, OrigXHR); } catch (_) {}
    for (const k of ["UNSENT", "OPENED", "HEADERS_RECEIVED", "LOADING", "DONE"]) {
      try {
        Object.defineProperty(WrappedXHR, k, {
          value: OrigXHR[k],
          enumerable: true,
          configurable: false,
          writable: false,
        });
      } catch (_) {}
    }
    WrappedXHR.__hgb_wrapped__ = true;
    window.XMLHttpRequest = WrappedXHR;
  })();

  // Layout thrash metrics (CLS PerformanceObserver + rAF > 50ms frame-gap detector)
  (function installLayoutThrashMonitor() {
    let clsTotal = 0;
    let clsBurstCount = 0;
    let pendingCls = false;
    let lastShiftValue = 0;
    const pendingFrameGaps = [];
    let layoutTimer = null;

    function nowPerf() {
      return (typeof performance !== "undefined" && performance.now) ? performance.now() : Date.now();
    }

    function flushLayoutThrash() {
      layoutTimer = null;
      if (!pendingCls && pendingFrameGaps.length === 0) return;
      const gaps = pendingFrameGaps.splice(0, 16);
      const hadCls = pendingCls;
      const shiftVal = lastShiftValue;
      pendingCls = false;
      lastShiftValue = 0;
      const mutAge = lastMutationTs > 0 ? Math.max(0, Math.round(nowPerf() - lastMutationTs)) : null;
      emit("layout_thrash", {
        cls_total: clsTotal,
        cls_burst_count: clsBurstCount,
        has_layout_shift: hadCls,
        last_shift_value: shiftVal,
        frame_gaps: gaps,
        last_mutation_age_ms: mutAge,
        ts_ms: Date.now(),
      });
    }

    function scheduleLayoutFlush() {
      if (!layoutTimer) layoutTimer = setTimeout(flushLayoutThrash, LAYOUT_FLUSH_MS);
    }

    if (typeof PerformanceObserver === "function") {
      try {
        const po = new PerformanceObserver((list) => {
          for (const entry of list.getEntries()) {
            if (!entry.hadRecentInput && typeof entry.value === "number") {
              clsTotal += entry.value;
              clsBurstCount += 1;
              lastShiftValue = entry.value;
              pendingCls = true;
            }
          }
          if (pendingCls) scheduleLayoutFlush();
        });
        po.observe({ type: "layout-shift", buffered: true });
      } catch (_) {}
    }

    if (typeof requestAnimationFrame === "function" && isTopFrame) {
      let lastRaf = nowPerf();
      let rafActive = false;
      let layoutEnabled = true;
      const scheduleFrame = () => {
        if (!layoutEnabled || rafActive || (typeof document !== "undefined" && document.hidden)) return;
        rafActive = true;
        try { requestAnimationFrame(onFrame); } catch (_) { rafActive = false; }
      };
      const onFrame = (ts) => {
        rafActive = false;
        if (!layoutEnabled || (typeof document !== "undefined" && document.hidden)) return;
        const cur = typeof ts === "number" ? ts : nowPerf();
        const gap = cur - lastRaf;
        lastRaf = cur;
        if (gap > FRAME_GAP_THRESHOLD_MS) {
          if (pendingFrameGaps.length < 16) {
            pendingFrameGaps.push({
              gap_ms: Math.round(gap),
              mutation_age_ms: lastMutationTs > 0 ? Math.max(0, Math.round(cur - lastMutationTs)) : null,
            });
          }
          scheduleLayoutFlush();
        }
        scheduleFrame();
      };
      layoutStartFn = () => {
        layoutEnabled = true;
        lastRaf = nowPerf();
        scheduleFrame();
      };
      layoutStopFn = () => {
        layoutEnabled = false;
      };
      if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
        document.addEventListener("visibilitychange", () => {
          if (!document.hidden && layoutEnabled) {
            lastRaf = nowPerf();
            scheduleFrame();
          }
        });
      }
      scheduleFrame();
    }
  })();

  function openIdb(name, version, onUpgrade) {
    return new Promise((resolve, reject) => {
      let req;
      try {
        req = typeof version === "number" ? indexedDB.open(name, version) : indexedDB.open(name);
      } catch (err) {
        reject(err);
        return;
      }
      if (onUpgrade) {
        req.onupgradeneeded = () => {
          try { onUpgrade(req.result); } catch (_) {}
        };
      }
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error("indexedDB open failed"));
      req.onblocked = () => reject(new Error("indexedDB open blocked"));
    });
  }

  function readAllFromStore(db, storeName) {
    return new Promise((resolve) => {
      try {
        const tx = db.transaction(storeName, "readonly");
        const req = tx.objectStore(storeName).getAll();
        req.onsuccess = () => resolve(Array.isArray(req.result) ? req.result : []);
        req.onerror = () => resolve([]);
      } catch (_) {
        resolve([]);
      }
    });
  }

  async function exportIndexedDb() {
    if (typeof indexedDB === "undefined" || typeof indexedDB.databases !== "function") return {};
    const dump = {};
    try {
      const dbs = await indexedDB.databases();
      for (const meta of dbs || []) {
        if (!meta || !meta.name) continue;
        let db = null;
        try {
          db = await openIdb(meta.name);
          const stores = {};
          const names = Array.from(db.objectStoreNames || []);
          for (const storeName of names) {
            stores[storeName] = await readAllFromStore(db, storeName);
          }
          dump[meta.name] = { version: db.version, stores };
        } catch (_) {
        } finally {
          if (db) {
            try { db.close(); } catch (_) {}
          }
        }
      }
    } catch (_) {
      return {};
    }
    return dump;
  }

  async function importIndexedDb(idbSnapshot) {
    if (typeof indexedDB === "undefined" || !idbSnapshot || typeof idbSnapshot !== "object") return false;
    for (const [dbName, dbMeta] of Object.entries(idbSnapshot)) {
      const stores = (dbMeta && typeof dbMeta.stores === "object" && dbMeta.stores) || {};
      const storeNames = Object.keys(stores);
      if (storeNames.length === 0) continue;
      let db = null;
      try {
        db = await openIdb(dbName);
        const missing = storeNames.filter((s) => !db.objectStoreNames.contains(s));
        if (missing.length > 0) {
          const nextVersion = (db.version || 1) + 1;
          db.close();
          db = await openIdb(dbName, nextVersion, (upgradeDb) => {
            for (const s of missing) {
              if (!upgradeDb.objectStoreNames.contains(s)) {
                upgradeDb.createObjectStore(s, { autoIncrement: true });
              }
            }
          });
        }
        const writable = storeNames.filter((s) => db.objectStoreNames.contains(s));
        if (writable.length > 0) {
          await new Promise((resolve) => {
            try {
              const tx = db.transaction(writable, "readwrite");
              for (const s of writable) {
                const store = tx.objectStore(s);
                const records = Array.isArray(stores[s]) ? stores[s] : [];
                for (const rec of records) {
                  try { store.put(rec); } catch (_) {}
                }
              }
              tx.oncomplete = () => resolve();
              tx.onerror = () => resolve();
              tx.onabort = () => resolve();
            } catch (_) {
              resolve();
            }
          });
        }
      } catch (_) {
      } finally {
        if (db) {
          try { db.close(); } catch (_) {}
        }
      }
    }
    return true;
  }

  async function exportDomState() {
    const ls = {};
    try {
      for (let i = 0; i < localStorage.length; i++) {
        const k = localStorage.key(i);
        ls[k] = localStorage.getItem(k);
      }
    } catch (_) {}
    const ss = {};
    try {
      for (let i = 0; i < sessionStorage.length; i++) {
        const k = sessionStorage.key(i);
        ss[k] = sessionStorage.getItem(k);
      }
    } catch (_) {}
    const idb = await exportIndexedDb();
    return {
      origin: window.location.origin,
      localStorage: ls,
      sessionStorage: ss,
      indexedDB: idb,
      form: captureFormState(),
    };
  }

  async function importDomState(domState) {
    const st = domState || {};
    try {
      Object.entries(st.localStorage || {}).forEach(([k, v]) => localStorage.setItem(k, String(v)));
    } catch (_) {}
    try {
      Object.entries(st.sessionStorage || {}).forEach(([k, v]) => sessionStorage.setItem(k, String(v)));
    } catch (_) {}
    if (st.indexedDB) await importIndexedDb(st.indexedDB);
    if (st.form) restoreFormState(st.form);
    return { restored: true };
  }

  // =========================================================================
  // v0.3.0: Visual Element Picker, Macro Recorder, Page Intelligence, Storage
  // =========================================================================
  let pickerActive = false;
  let pickerOverlay = null;
  let pickerMoveHandler = null;
  let pickerClickHandler = null;
  let pickerKeyHandler = null;

  function ensurePickerOverlay() {
    if (pickerOverlay) return pickerOverlay;
    if (!document.createElement || !document.documentElement) return null;
    const el = document.createElement("div");
    el.id = "__hgb_picker_overlay__";
    if (el.style) {
      el.style.position = "fixed";
      el.style.pointerEvents = "none";
      el.style.zIndex = "2147483647";
      el.style.border = "2px solid #22d3ee";
      el.style.background = "rgba(34, 211, 238, 0.14)";
      el.style.boxSizing = "border-box";
      el.style.display = "none";
    }
    const parent = document.body || document.documentElement;
    if (parent && parent.appendChild) parent.appendChild(el);
    pickerOverlay = el;
    return el;
  }

  function stopElementPicker() {
    pickerActive = false;
    if (pickerMoveHandler && document.removeEventListener) {
      document.removeEventListener("mousemove", pickerMoveHandler, true);
    }
    if (pickerClickHandler && document.removeEventListener) {
      document.removeEventListener("click", pickerClickHandler, true);
    }
    if (pickerKeyHandler && document.removeEventListener) {
      document.removeEventListener("keydown", pickerKeyHandler, true);
    }
    pickerMoveHandler = null;
    pickerClickHandler = null;
    pickerKeyHandler = null;
    if (pickerOverlay && pickerOverlay.parentNode) {
      try { pickerOverlay.parentNode.removeChild(pickerOverlay); } catch (_) {}
    }
    pickerOverlay = null;
    return { ok: true, active: false };
  }

  function startElementPicker() {
    stopElementPicker();
    pickerActive = true;
    const overlay = ensurePickerOverlay();

    pickerMoveHandler = (ev) => {
      if (!pickerActive || !overlay || !overlay.style) return;
      const target = ev.target;
      if (!target || target === overlay || !target.getBoundingClientRect) return;
      const r = target.getBoundingClientRect();
      overlay.style.display = "block";
      overlay.style.left = `${Math.round(r.left)}px`;
      overlay.style.top = `${Math.round(r.top)}px`;
      overlay.style.width = `${Math.round(r.width)}px`;
      overlay.style.height = `${Math.round(r.height)}px`;
    };

    pickerClickHandler = (ev) => {
      if (!pickerActive) return;
      if (ev.preventDefault) ev.preventDefault();
      if (ev.stopPropagation) ev.stopPropagation();
      const target = ev.target;
      const sel = cssPath(target);
      const isSensitive = isSensitiveElement(target) || isPasswordInput(target);
      let excerpt = "";
      if (target && typeof target.outerHTML === "string") {
        if (isSensitive) {
          excerpt = `<input type="${String((target.getAttribute && target.getAttribute("type")) || "password")}" value="[REDACTED]">`;
        } else if (typeof target.cloneNode === "function") {
          try {
            const c = target.cloneNode(true);
            if (c && typeof c.querySelectorAll === "function") {
              c.querySelectorAll('input[type="password"], input[type="hidden"], input[type="file"]').forEach((n) => {
                n.setAttribute("value", "[REDACTED]");
                if ("value" in n) n.value = "[REDACTED]";
              });
            }
            excerpt = String(c.outerHTML || "").slice(0, 1024);
          } catch (_) {
            excerpt = "";
          }
        } else {
          excerpt = target.outerHTML.slice(0, 1024);
        }
      }
      const payload = {
        selector: sel,
        tag: target && target.tagName ? target.tagName.toLowerCase() : "",
        id: (target && target.id) || null,
        text: isSensitive ? "" : String((target && (target.innerText || target.textContent)) || "").trim().slice(0, 256),
        outer_html_excerpt: excerpt,
        rect: computeElementGeometry(target),
        styles: getComputedStyleInfo(sel, null).styles || {},
        framework_hints: detectFrameworkHints(target),
      };
      emit("element_picked", payload);
      stopElementPicker();
      highlightSelector(sel, 1200);
    };

    pickerKeyHandler = (ev) => {
      if (ev.key === "Escape") stopElementPicker();
    };

    if (document.addEventListener) {
      document.addEventListener("mousemove", pickerMoveHandler, true);
      document.addEventListener("click", pickerClickHandler, true);
      document.addEventListener("keydown", pickerKeyHandler, true);
    }
    return { ok: true, active: true };
  }

  let activeHighlightRestore = null;

  function detectFrameworkHints(el) {
    const hints = [];
    const seen = new Set();
    const add = (name) => { if (!seen.has(name)) { seen.add(name); hints.push(name); } };
    try {
      let cur = el || null;
      let depth = 0;
      while (cur && depth < 6) {
        try {
          const keys = Object.keys(cur);
          if (keys.some((k) => k.startsWith("__reactFiber") || k.startsWith("__reactProps") || k.startsWith("__reactInternalInstance"))) {
            add("React");
          }
          if (keys.some((k) => k.startsWith("__vueParentComponent") || k === "__vue__")) {
            add("Vue");
          }
        } catch (_) {}
        if (cur.attributes) {
          for (let i = 0; i < cur.attributes.length; i++) {
            const an = String(cur.attributes[i].name || "");
            if (an.startsWith("data-v-")) add("Vue");
            if (an === "data-reactroot") add("React");
            if (an.startsWith("data-astro-")) add("Astro");
          }
        }
        const cls = typeof cur.className === "string" ? cur.className : "";
        if (cls) {
          if (/\bsvelte-[a-z0-9_-]+/i.test(cls)) add("Svelte");
          const twMatches = cls.match(/(?:^|\s)(?:flex|grid|items-|justify-|gap-|px-|py-|pt-|pb-|pl-|pr-|mx-|my-|bg-|text-|rounded-|shadow-|border-|w-|h-|max-w-|min-h-|space-[xy]-|overflow-|font-)/g);
          if (twMatches && twMatches.length >= 2) add("Tailwind");
        }
        cur = cur.parentElement;
        depth += 1;
      }
      if (document && typeof document.getElementById === "function") {
        if (document.getElementById("__next")) add("Next.js");
        if (document.getElementById("__nuxt")) add("Nuxt");
      }
      if (document && typeof document.querySelector === "function") {
        if (document.querySelector("[data-reactroot]")) add("React");
        if (document.querySelector("[data-v-app]")) add("Vue");
      }
    } catch (_) {}
    return hints;
  }

  let lastContextTarget = null;
  if (document && typeof document.addEventListener === "function") {
    try {
      document.addEventListener("contextmenu", (ev) => {
        const target = ev && ev.target && ev.target.nodeType === 1 ? ev.target : null;
        if (!target) return;
        const isSensitive = isSensitiveElement(target) || isPasswordInput(target);
        const sel = cssPath(target);
        let excerpt = "";
        if (!isSensitive && typeof target.outerHTML === "string") {
          excerpt = redactSecrets(target.outerHTML.slice(0, 800));
        }
        lastContextTarget = {
          selector: sel,
          tag: target.tagName ? target.tagName.toLowerCase() : "",
          id: target.id || null,
          classes: typeof target.className === "string" ? target.className.slice(0, 200) : "",
          text: isSensitive ? "" : redactSecrets(String(target.innerText || target.textContent || "").trim().slice(0, 256)),
          rect: computeElementGeometry(target),
          styles: getComputedStyleInfo(sel, null).styles || {},
          framework_hints: detectFrameworkHints(target),
          html_excerpt: excerpt,
          ts_ms: Date.now(),
        };
      }, { capture: true, passive: true });
    } catch (_) {}
  }

  const webVitalsState = {
    lcp_ms: null,
    cls: 0,
    inp_ms: null,
    long_task_count: 0,
    max_long_task_ms: 0,
  };
  if (typeof PerformanceObserver === "function") {
    for (const entryType of ["largest-contentful-paint", "layout-shift", "event", "longtask"]) {
      try {
        const po = new PerformanceObserver((list) => {
          const entries = list && typeof list.getEntries === "function" ? list.getEntries() : [];
          for (const e of entries) {
            if (entryType === "largest-contentful-paint" && Number.isFinite(e.startTime)) {
              webVitalsState.lcp_ms = Math.round(e.startTime);
            } else if (entryType === "layout-shift" && !e.hadRecentInput && Number.isFinite(e.value)) {
              webVitalsState.cls = Number((webVitalsState.cls + e.value).toFixed(4));
            } else if (entryType === "event" && Number.isFinite(e.duration)) {
              if (webVitalsState.inp_ms === null || e.duration > webVitalsState.inp_ms) {
                webVitalsState.inp_ms = Math.round(e.duration);
              }
            } else if (entryType === "longtask" && Number.isFinite(e.duration)) {
              webVitalsState.long_task_count += 1;
              if (e.duration > webVitalsState.max_long_task_ms) {
                webVitalsState.max_long_task_ms = Math.round(e.duration);
              }
            }
          }
        });
        po.observe({ type: entryType, buffered: true });
      } catch (_) {}
    }
  }

  function getWebVitalsReport() {
    let domNodes = 0;
    try {
      if (document && typeof document.querySelectorAll === "function") {
        domNodes = document.querySelectorAll("*").length;
      }
    } catch (_) {}
    let ttfbMs = null;
    try {
      if (typeof performance !== "undefined" && performance && typeof performance.getEntriesByType === "function") {
        const navs = performance.getEntriesByType("navigation");
        if (navs && navs[0] && Number.isFinite(navs[0].responseStart)) {
          ttfbMs = Math.round(navs[0].responseStart);
        }
      }
    } catch (_) {}
    return {
      ok: true,
      lcp_ms: webVitalsState.lcp_ms,
      cls: webVitalsState.cls,
      inp_ms: webVitalsState.inp_ms,
      long_task_count: webVitalsState.long_task_count,
      max_long_task_ms: webVitalsState.max_long_task_ms,
      dom_nodes: domNodes,
      ttfb_ms: ttfbMs,
      url: (window.location && window.location.href) || "",
    };
  }

  function checkLayoutOverflow() {
    const vpW = Number(window.innerWidth || (document.documentElement && document.documentElement.clientWidth) || 0);
    const vpH = Number(window.innerHeight || (document.documentElement && document.documentElement.clientHeight) || 0);
    const scrollW = Number((document.documentElement && document.documentElement.scrollWidth) || vpW);
    const hOverflow = Math.max(0, Math.round(scrollW - vpW));
    const overflowing = [];
    const interactiveRects = [];
    let allEls = [];
    try {
      if (document && typeof document.querySelectorAll === "function") {
        allEls = Array.from(document.querySelectorAll("*")).slice(0, 200);
      }
    } catch (_) {}
    for (const el of allEls) {
      if (!el || el.nodeType !== 1) continue;
      const g = computeElementGeometry(el);
      if (g.width <= 0 || g.height <= 0) continue;
      if (vpW > 0 && (g.right > vpW + 1 || g.left < -1) && overflowing.length < 15) {
        overflowing.push({
          selector: cssPath(el),
          tag: el.tagName ? el.tagName.toLowerCase() : "",
          left: Math.round(g.left),
          right: Math.round(g.right),
          overflow_px: Math.round(Math.max(g.right - vpW, -g.left)),
        });
      }
      const tag = el.tagName ? el.tagName.toLowerCase() : "";
      if ((tag === "button" || tag === "a" || tag === "input" || tag === "select") && interactiveRects.length < 40) {
        interactiveRects.push({ sel: cssPath(el), g });
      }
    }
    const overlaps = [];
    for (let i = 0; i < interactiveRects.length && overlaps.length < 10; i++) {
      for (let j = i + 1; j < interactiveRects.length && overlaps.length < 10; j++) {
        const a = interactiveRects[i].g;
        const b = interactiveRects[j].g;
        const ox = Math.min(a.right, b.right) - Math.max(a.left, b.left);
        const oy = Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top);
        if (ox > 4 && oy > 4) {
          overlaps.push({ a: interactiveRects[i].sel, b: interactiveRects[j].sel, overlap_px: `${Math.round(ox)}x${Math.round(oy)}` });
        }
      }
    }
    return {
      ok: true,
      viewport: { width: vpW, height: vpH },
      scroll_width: Math.round(scrollW),
      horizontal_overflow_px: hOverflow,
      overflowing_elements: overflowing,
      overlaps,
    };
  }

  function clearActiveHighlights() {
    if (typeof activeHighlightRestore === "function") {
      try { activeHighlightRestore(); } catch (_) {}
      activeHighlightRestore = null;
      return { ok: true, cleared: true };
    }
    return { ok: true, cleared: false };
  }

  function highlightSelector(selector, durationMs) {
    const sel = String(selector || "").trim();
    const el = findElementPiercingShadow(sel);
    if (!el) return { ok: false, selector: sel, found: false };
    if (typeof el.scrollIntoView === "function") {
      try { el.scrollIntoView({ block: "center", inline: "center" }); } catch (_) {}
    }
    const prevOutline = el.style ? el.style.outline : "";
    const prevOffset = el.style ? el.style.outlineOffset : "";
    const restore = () => {
      try {
        if (el.style) {
          el.style.outline = prevOutline;
          el.style.outlineOffset = prevOffset;
        }
      } catch (_) {}
    };
    activeHighlightRestore = restore;
    if (el.style) {
      el.style.outline = "3px solid #22d3ee";
      el.style.outlineOffset = "2px";
      setTimeout(() => {
        restore();
        if (activeHighlightRestore === restore) activeHighlightRestore = null;
      }, Math.max(200, Math.min(10000, Number(durationMs || 2000))));
    }
    return { ok: true, selector: sel, found: true };
  }

  const MAX_MACRO_STEPS = 200;
  let macroRecording = false;
  let macroSteps = [];
  let macroClickHandler = null;
  let macroInputHandler = null;
  let macroChangeHandler = null;
  let macroSubmitHandler = null;

  function recordMacroStep(kind, target, extra) {
    if (!macroRecording || !target || macroSteps.length >= MAX_MACRO_STEPS) return;
    const isSensitive = isSensitiveElement(target) || isPasswordInput(target);
    const step = {
      kind,
      selector: cssPath(target),
      tag: target.tagName ? target.tagName.toLowerCase() : "",
      ts_ms: Date.now(),
      ...(extra || {}),
    };
    if (kind === "input" || kind === "change") {
      const inpType = target.getAttribute
        ? String(target.getAttribute("type") || target.type || "").toLowerCase()
        : String(target.type || "").toLowerCase();
      if (!isSensitive && (inpType === "checkbox" || inpType === "radio")) {
        step.checked = Boolean(target.checked);
      }
      step.value = isSensitive ? "[REDACTED]" : String(target.value !== undefined ? target.value : "").slice(0, 512);
      if (isSensitive) step.redacted = true;
    }
    macroSteps.push(step);
  }

  function startMacroRecording() {
    stopMacroRecording();
    macroSteps = [];
    macroRecording = true;
    macroClickHandler = (ev) => recordMacroStep("click", ev.target);
    macroInputHandler = (ev) => recordMacroStep("input", ev.target);
    macroChangeHandler = (ev) => recordMacroStep("change", ev.target);
    macroSubmitHandler = (ev) => recordMacroStep("submit", ev.target);
    if (document.addEventListener) {
      document.addEventListener("click", macroClickHandler, true);
      document.addEventListener("input", macroInputHandler, true);
      document.addEventListener("change", macroChangeHandler, true);
      document.addEventListener("submit", macroSubmitHandler, true);
    }
    return { ok: true, recording: true };
  }

  function stopMacroRecording() {
    macroRecording = false;
    if (document.removeEventListener) {
      if (macroClickHandler) document.removeEventListener("click", macroClickHandler, true);
      if (macroInputHandler) document.removeEventListener("input", macroInputHandler, true);
      if (macroChangeHandler) document.removeEventListener("change", macroChangeHandler, true);
      if (macroSubmitHandler) document.removeEventListener("submit", macroSubmitHandler, true);
    }
    macroClickHandler = macroInputHandler = macroChangeHandler = macroSubmitHandler = null;
    return { ok: true, recording: false, steps: macroSteps.slice() };
  }

  function getMacroSteps() {
    return { ok: true, recording: macroRecording, steps: macroSteps.slice() };
  }

  function replayMacroSteps(steps) {
    const list = Array.isArray(steps) ? steps.slice(0, MAX_MACRO_STEPS) : [];
    const results = [];
    let replayed = 0;
    let skipped = 0;
    let prevInputKey = "";
    for (const step of list) {
      const stepKind = step ? String(step.kind || step.type || "").toLowerCase() : "";
      if (!step || !step.selector || step.redacted || step.value === "[REDACTED]") {
        skipped += 1;
        results.push({ ok: false, skipped: true, reason: "redacted_or_invalid", selector: step && step.selector });
        continue;
      }
      if (stepKind === "click") {
        prevInputKey = "";
        results.push(dispatchSyntheticEvent({ selector: step.selector, event_kind: "click" }));
        replayed += 1;
      } else if (stepKind === "input" || stepKind === "change") {
        const checkedKey = step.checked === undefined ? "" : String(step.checked);
        const key = `${step.selector}\0${String(step.value ?? "")}\0${checkedKey}`;
        if (stepKind === "change" && key === prevInputKey) {
          skipped += 1;
          results.push({ ok: true, skipped: true, reason: "dedup_change_after_input", selector: step.selector });
          continue;
        }
        prevInputKey = key;
        const el = findElementPiercingShadow(step.selector);
        const inpType = el && el.getAttribute ? String(el.getAttribute("type") || "").toLowerCase() : "";
        if (el && (inpType === "checkbox" || inpType === "radio")) {
          const wantChecked = typeof step.checked === "boolean"
            ? step.checked
            : (step.value === "true" || step.value === "on");
          if (Boolean(el.checked) !== wantChecked) {
            el.checked = wantChecked;
            if (typeof Event === "function") el.dispatchEvent(new Event("change", { bubbles: true }));
          }
          results.push({ ok: true, selector: step.selector, checked: Boolean(el.checked) });
          replayed += 1;
        } else {
          results.push(dispatchSyntheticEvent({ selector: step.selector, event_kind: "input", text: step.value || "" }));
          replayed += 1;
        }
      } else if (stepKind === "submit") {
        prevInputKey = "";
        const form = findElementPiercingShadow(step.selector);
        if (form) {
          try {
            if (typeof form.requestSubmit === "function") form.requestSubmit();
            else if (typeof form.submit === "function") form.submit();
            else if (typeof Event === "function") form.dispatchEvent(new Event("submit", { bubbles: true, cancelable: true }));
            results.push({ ok: true, selector: step.selector, submitted: true });
            replayed += 1;
          } catch (err) {
            results.push({ ok: false, selector: step.selector, error: String(err && err.message || err) });
          }
        } else {
          skipped += 1;
          results.push({ ok: false, skipped: true, reason: "form_not_found", selector: step.selector });
        }
      } else {
        skipped += 1;
        results.push({ ok: false, skipped: true, reason: `unsupported_kind:${step.kind}` });
      }
    }
    return { ok: true, replayed, skipped, results };
  }

  function extractPageIntelligence() {
    const safeQsa = (sel) => {
      try { return Array.from(document.querySelectorAll(sel) || []); } catch (_) { return []; }
    };
    const metaDescEl = safeQsa('meta[name="description"]')[0];
    const metaKwEl = safeQsa('meta[name="keywords"]')[0];
    const canonEl = safeQsa('link[rel="canonical"]')[0];
    const meta = {
      description: metaDescEl && metaDescEl.getAttribute ? (metaDescEl.getAttribute("content") || "") : "",
      keywords: metaKwEl && metaKwEl.getAttribute ? (metaKwEl.getAttribute("content") || "") : "",
      canonical: canonEl && canonEl.getAttribute ? (canonEl.getAttribute("href") || "") : "",
      lang: document.documentElement && document.documentElement.getAttribute ? (document.documentElement.getAttribute("lang") || "") : "",
    };

    // Clean Markdown extraction from headings, paragraphs, list items, code, links
    const mdLines = [];
    if (document.title) mdLines.push(`# ${String(document.title).trim()}`);
    safeQsa("h1, h2, h3, h4, p, li, pre").forEach((el) => {
      if (mdLines.length >= 250) return;
      const tag = el.tagName ? el.tagName.toLowerCase() : "";
      const txt = String(el.innerText || el.textContent || "").trim().replace(/\s+/g, " ");
      if (!txt) return;
      if (tag === "h1") mdLines.push(`# ${txt}`);
      else if (tag === "h2") mdLines.push(`## ${txt}`);
      else if (tag === "h3") mdLines.push(`### ${txt}`);
      else if (tag === "h4") mdLines.push(`#### ${txt}`);
      else if (tag === "li") mdLines.push(`- ${txt}`);
      else if (tag === "pre") mdLines.push("```\n" + txt.slice(0, 600) + "\n```");
      else mdLines.push(txt);
    });
    const markdown = mdLines.join("\n\n").slice(0, 16384);

    // Table -> JSON extraction
    const tables = [];
    safeQsa("table").slice(0, 20).forEach((tbl, idx) => {
      const trs = tbl.querySelectorAll ? Array.from(tbl.querySelectorAll("tr") || []) : [];
      if (!trs.length) return;
      const readCells = (tr) => (tr.querySelectorAll
        ? Array.from(tr.querySelectorAll("th, td") || []).map((c) => String(c.innerText || c.textContent || "").trim())
        : []);
      const headers = readCells(trs[0]);
      const rows = trs.slice(1, 51).map(readCells);
      tables.push({ index: idx, headers, rows });
    });

    // Links inventory
    const allLinks = safeQsa("a[href]");
    let internal = 0;
    let external = 0;
    const sample = [];
    const curOrigin = (window.location && window.location.origin) || "";
    allLinks.forEach((a) => {
      const href = a.getAttribute ? (a.getAttribute("href") || "") : (a.href || "");
      const isExt = /^https?:\/\//i.test(href) && curOrigin && !href.startsWith(curOrigin);
      if (isExt) external += 1;
      else internal += 1;
      if (sample.length < 30) {
        sample.push({
          text: String(a.innerText || a.textContent || "").trim().slice(0, 80),
          href: String(href).slice(0, 256),
        });
      }
    });

    // A11y audit
    let missingAlt = 0;
    safeQsa("img").forEach((img) => {
      const alt = img.getAttribute ? img.getAttribute("alt") : null;
      if (alt === null || alt === undefined || String(alt).trim() === "") missingAlt += 1;
    });
    let unlabeledControls = 0;
    safeQsa("button, input, select, textarea").forEach((ctrl) => {
      const type = ctrl.getAttribute ? String(ctrl.getAttribute("type") || "").toLowerCase() : "";
      if (type === "hidden") return;
      const aria = ctrl.getAttribute ? ctrl.getAttribute("aria-label") : "";
      const txt = String(ctrl.innerText || ctrl.textContent || "").trim();
      const ph = ctrl.getAttribute ? ctrl.getAttribute("placeholder") : "";
      if (!aria && !txt && !ph) unlabeledControls += 1;
    });
    const idCounts = Object.create(null);
    safeQsa("[id]").forEach((el) => {
      if (el.id) idCounts[el.id] = (idCounts[el.id] || 0) + 1;
    });
    const duplicateIds = Object.keys(idCounts).filter((k) => idCounts[k] > 1).length;
    let headingSkips = 0;
    let lastLevel = 0;
    safeQsa("h1, h2, h3, h4, h5, h6").forEach((h) => {
      const lvl = parseInt(String(h.tagName || "H1").slice(1), 10) || 1;
      if (lastLevel > 0 && lvl > lastLevel + 1) headingSkips += 1;
      lastLevel = lvl;
    });
    const score = Math.max(0, 100 - missingAlt * 10 - unlabeledControls * 10 - duplicateIds * 8 - headingSkips * 5);

    return {
      url: (window.location && window.location.href) || "",
      title: document.title || "",
      detected_stack: detectFrameworkHints(document.body || document.documentElement),
      meta,
      markdown,
      tables,
      links: { total: allLinks.length, internal, external, sample },
      a11y: {
        missing_alt: missingAlt,
        unlabeled_controls: unlabeledControls,
        duplicate_ids: duplicateIds,
        heading_skips: headingSkips,
        score,
      },
    };
  }

  function clearSiteStorage() {
    try {
      if (typeof localStorage !== "undefined" && typeof localStorage.clear === "function") localStorage.clear();
    } catch (_) {}
    try {
      if (typeof sessionStorage !== "undefined" && typeof sessionStorage.clear === "function") sessionStorage.clear();
    } catch (_) {}
    return { ok: true, cleared: true };
  }

  // Commands from background.js
  browser.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
    if (!msg || typeof msg !== "object") return false;
    if (msg.type === "hagibis_export_dom_state") {
      return exportDomState();
    }
    if (msg.type === "hagibis_import_dom_state") {
      return importDomState(msg.dom_state);
    }
    if (msg.type === "hagibis_hmr_apply") {
      if (typeof msg.css === "string") {
        const id = `hgb-hmr-${String(msg.hmr_id || "default").replace(/[^a-zA-Z0-9_-]/g, "_")}`;
        let styleEl = document.getElementById(id);
        if (!styleEl) {
          styleEl = document.createElement("style");
          styleEl.id = id;
          (document.head || document.documentElement).appendChild(styleEl);
        }
        styleEl.textContent = msg.css;
        sendResponse({ ok: true, mode: "css_hot_swap", id });
        return true;
      }
      if (msg.event_type === "js_reload" || msg.event_type === "html_refresh") {
        const snap = captureFormState();
        try { sessionStorage.setItem("__hgb_hmr_state__", JSON.stringify(snap)); } catch (_) {}
        sendResponse({ ok: true, mode: "reload_with_state" });
        setTimeout(() => { try { window.location.reload(); } catch (_) {} }, 20);
        return true;
      }
      sendResponse({ ok: false, reason: "unsupported_hmr_payload" });
      return true;
    }
    if (msg.type === "hagibis_dom_query") {
      sendResponse({ matches: queryShadowAndIframes(String(msg.selector || "*")) });
      return true;
    }
    if (msg.type === "hagibis_get_computed_style") {
      sendResponse(
        getComputedStyleInfo(
          String(msg.selector || ""),
          Array.isArray(msg.properties) ? msg.properties : null
        )
      );
      return true;
    }
    if (msg.type === "hagibis_dispatch_synthetic_event") {
      sendResponse(dispatchSyntheticEvent(msg));
      return true;
    }
    if (msg.type === "hagibis_get_semantic_dom") {
      sendResponse(serializeSemanticViewport(msg.max_nodes));
      return true;
    }
    if (msg.type === "hagibis_set_network_mock") {
      const rule = msg.mock || msg;
      const added = addNetworkMock(rule);
      const normalized = added && added.mock ? added.mock : rule;
      const targetOrigin = (window.location && window.location.origin && window.location.origin !== "null") ? window.location.origin : "*";
      try {
        window.postMessage({ __hgb_bridge__: "to_page", type: "add_mock", rule: normalized }, targetOrigin);
      } catch (_) {}
      sendResponse(added);
      return true;
    }
    if (msg.type === "hagibis_clear_network_mocks") {
      const targetOrigin = (window.location && window.location.origin && window.location.origin !== "null") ? window.location.origin : "*";
      try {
        window.postMessage({ __hgb_bridge__: "to_page", type: "clear_mocks" }, targetOrigin);
      } catch (_) {}
      sendResponse(clearNetworkMocks());
      return true;
    }
    if (msg.type === "hagibis_start_picker") {
      sendResponse(startElementPicker());
      return true;
    }
    if (msg.type === "hagibis_stop_picker") {
      sendResponse(stopElementPicker());
      return true;
    }
    if (msg.type === "hagibis_highlight_selector") {
      sendResponse(highlightSelector(msg.selector, msg.duration_ms));
      return true;
    }
    if (msg.type === "hagibis_clear_highlights") {
      sendResponse(clearActiveHighlights());
      return true;
    }
    if (msg.type === "hagibis_get_context_target") {
      sendResponse({ ok: true, target: lastContextTarget });
      return true;
    }
    if (msg.type === "hagibis_get_selection") {
      let selText = "";
      try {
        if (typeof window.getSelection === "function") {
          const s = window.getSelection();
          selText = s ? String(s.toString() || "") : "";
        }
      } catch (_) {}
      sendResponse({
        ok: true,
        text: redactSecrets(selText.trim().slice(0, 1600)),
        url: String((window.location && window.location.href) || ""),
        title: String((document && document.title) || ""),
      });
      return true;
    }
    if (msg.type === "hagibis_get_web_vitals") {
      sendResponse(getWebVitalsReport());
      return true;
    }
    if (msg.type === "hagibis_check_layout_overflow") {
      sendResponse(checkLayoutOverflow());
      return true;
    }
    if (msg.type === "hagibis_macro_start") {
      sendResponse(startMacroRecording());
      return true;
    }
    if (msg.type === "hagibis_macro_stop") {
      sendResponse(stopMacroRecording());
      return true;
    }
    if (msg.type === "hagibis_macro_get") {
      sendResponse(getMacroSteps());
      return true;
    }
    if (msg.type === "hagibis_macro_replay") {
      sendResponse(replayMacroSteps(msg.steps));
      return true;
    }
    if (msg.type === "hagibis_extract_intelligence") {
      sendResponse(extractPageIntelligence());
      return true;
    }
    if (msg.type === "hagibis_clear_site_storage") {
      sendResponse(clearSiteStorage());
      return true;
    }
    return false;
  });

  // Relay bounded telemetry emitted by MAIN-world page_hook.js to background.js (strict allowlist)
  const ALLOWED_PAGE_TELEMETRY_EVENTS = new Set(["ajax_activity", "ws_frame", "console", "runtime_error"]);
  if (typeof window.addEventListener === "function") {
    window.addEventListener("message", (ev) => {
      if (ev.source !== window || !ev.data || ev.data.__hgb_bridge__ !== "from_page") return;
      const locOrigin = window.location && window.location.origin ? String(window.location.origin) : "";
      if (locOrigin && locOrigin !== "null" && ev.origin && ev.origin !== locOrigin) return;
      const evtName = String(ev.data.event || "");
      if (!ALLOWED_PAGE_TELEMETRY_EVENTS.has(evtName)) return;
      emit(evtName, ev.data.data && typeof ev.data.data === "object" ? ev.data.data : {});
    });
  }

  // Sync stream & denylist policy from browser.storage.local (when available)
  try {
    if (browser && browser.storage && browser.storage.local && typeof browser.storage.local.get === "function") {
      Promise.resolve(browser.storage.local.get("hagibis_bridge_settings_v1"))
        .then((res) => { if (res && res.hagibis_bridge_settings_v1) applyCbStreamPolicy(res.hagibis_bridge_settings_v1); })
        .catch(() => {});
    }
    if (browser && browser.storage && browser.storage.onChanged && typeof browser.storage.onChanged.addListener === "function") {
      browser.storage.onChanged.addListener((changes, area) => {
        if (area === "local" && changes && changes.hagibis_bridge_settings_v1) {
          applyCbStreamPolicy(changes.hagibis_bridge_settings_v1.newValue || {});
        }
      });
    }
  } catch (_) {}

  // Restore saved form state if we just reloaded via HMR
  try {
    const saved = sessionStorage.getItem("__hgb_hmr_state__");
    if (saved) {
      sessionStorage.removeItem("__hgb_hmr_state__");
      window.addEventListener("DOMContentLoaded", () => restoreFormState(JSON.parse(saved)), { once: true });
    }
  } catch (_) {}
})();
