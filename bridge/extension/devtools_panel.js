"use strict";

let lastEvalError = null;
let lastErrors = [];
let lastFailed = [];
let dtStreamPort = null;
let dtAiInFlight = false;
let dtLocalAiInFlight = false;
let dtRemoteAiActive = false;
let dtSettingsHydrated = false;
let dtActiveWaitBody = null;
let dtHasStreamed = false;
let dtFailedRefreshTimer = null;
const dtArmedButtons = new WeakMap();

function armDtConfirm(btn, label) {
  if (!btn) return true;
  const entry = dtArmedButtons.get(btn);
  if (entry) {
    clearTimeout(entry.timer);
    dtArmedButtons.delete(btn);
    btn.textContent = entry.orig;
    if (btn.classList && btn.classList.remove) btn.classList.remove("confirm-armed");
    return true;
  }
  const orig = btn.textContent;
  btn.textContent = label || "Confirm?";
  if (btn.classList && btn.classList.add) btn.classList.add("confirm-armed");
  announceDt(`Press again to confirm ${orig}`);
  const timer = setTimeout(() => {
    dtArmedButtons.delete(btn);
    btn.textContent = orig;
    if (btn.classList && btn.classList.remove) btn.classList.remove("confirm-armed");
  }, 3500);
  dtArmedButtons.set(btn, { orig, timer });
  return false;
}

function refreshDtAiBusyUi() {
  setDtAiBusy(dtLocalAiInFlight || dtRemoteAiActive);
}

function announceDt(msg) {
  const el = document.getElementById("dt-live-status");
  if (el) el.textContent = String(msg || "");
}

function setDtAiBusy(busy) {
  dtAiInFlight = Boolean(busy);
  const askBtn = document.getElementById("dt-ai-ask");
  if (askBtn) {
    askBtn.disabled = dtAiInFlight;
    askBtn.textContent = dtAiInFlight ? "..." : "Ask";
  }
  const stopBtn = document.getElementById("dt-ai-stop");
  if (stopBtn) {
    stopBtn.disabled = !dtAiInFlight;
    if (stopBtn.classList && stopBtn.classList.toggle) stopBtn.classList.toggle("danger", dtAiInFlight);
  }
}

function appendDtInline(parent, text) {
  const re = /(`[^`\n]+`|\*\*[^*\n]+\*\*)/g;
  let last = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (m.index > last) parent.appendChild(document.createTextNode(text.slice(last, m.index)));
    const tok = m[0];
    if (tok.startsWith("`")) {
      const code = document.createElement("code");
      code.className = "ai-inline-code";
      code.textContent = tok.slice(1, -1);
      parent.appendChild(code);
    } else {
      const strong = document.createElement("strong");
      strong.textContent = tok.slice(2, -2);
      parent.appendChild(strong);
    }
    last = re.lastIndex;
  }
  if (last < text.length) parent.appendChild(document.createTextNode(text.slice(last)));
}

function renderDtRichText(container, raw) {
  const parts = String(raw || "").split(/(```[^\n]*\n[\s\S]*?```)/g);
  parts.forEach((part) => {
    if (!part) return;
    if (part.startsWith("```") && part.endsWith("```")) {
      const nl = part.indexOf("\n");
      const lang = nl > 3 ? part.slice(3, nl).trim() : "code";
      const codeText = nl >= 0 ? part.slice(nl + 1, -3).replace(/\n$/, "") : part.slice(3, -3).replace(/\n$/, "");
      const bar = document.createElement("div");
      bar.className = "ai-code-bar";
      const lbl = document.createElement("span");
      lbl.textContent = lang || "code";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "ai-code-btn";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", async () => {
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(codeText);
            copyBtn.textContent = "Copied!";
            announceDt("Code copied.");
            setTimeout(() => { copyBtn.textContent = "Copy"; }, 1200);
          } else {
            announceDt("Clipboard unavailable.");
          }
        } catch (_) {
          copyBtn.textContent = "Failed";
          announceDt("Copy failed.");
          setTimeout(() => { copyBtn.textContent = "Copy"; }, 1200);
        }
      });
      bar.appendChild(lbl);
      bar.appendChild(copyBtn);
      const pre = document.createElement("pre");
      pre.className = "ai-code";
      pre.textContent = codeText;
      container.appendChild(bar);
      container.appendChild(pre);
    } else {
      const lines = part.split(/\r?\n/);
      let ul = null;
      const flush = () => { if (ul) { container.appendChild(ul); ul = null; } };
      lines.forEach((rawLine) => {
        const line = rawLine.trim();
        if (!line) { flush(); return; }
        const hm = line.match(/^#{1,4}\s+(.+)$/);
        if (hm) {
          flush();
          const h = document.createElement("div");
          h.className = "ai-heading";
          appendDtInline(h, hm[1]);
          container.appendChild(h);
          return;
        }
        const lm = line.match(/^[-*•]\s+(.+)$/);
        if (lm) {
          if (!ul) { ul = document.createElement("ul"); ul.className = "ai-list"; }
          const li = document.createElement("li");
          appendDtInline(li, lm[1]);
          ul.appendChild(li);
          return;
        }
        flush();
        const p = document.createElement("div");
        p.className = "ai-p";
        appendDtInline(p, rawLine);
        container.appendChild(p);
      });
      flush();
    }
  });
}

function setDtOut(val) {
  const el = document.getElementById("dt-output");
  if (!el) return;
  el.textContent = typeof val === "string" ? val : JSON.stringify(val, null, 2).slice(0, 8000);
}

function getInspectedTabId() {
  return (typeof browser !== "undefined" && browser.devtools && browser.devtools.inspectedWindow)
    ? browser.devtools.inspectedWindow.tabId
    : null;
}

function dtRun(action, params) {
  const finalParams = params && typeof params === "object" ? { ...params } : {};
  const tid = getInspectedTabId();
  if (tid !== null && finalParams.tab_id === undefined) finalParams.tab_id = tid;
  return browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action, params: finalParams });
}

function dtOn(id, ev, fn) {
  const el = document.getElementById(id);
  if (el && typeof el.addEventListener === "function") el.addEventListener(ev, fn);
}

function renderDtAiLog(history) {
  const box = document.getElementById("dt-ai-log");
  if (!box) return;
  box.textContent = "";
  const items = Array.isArray(history) ? history : [];
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "Ask Hagibis about the inspected tab or $0.";
    box.appendChild(empty);
    return;
  }
  items.slice(-12).forEach((m) => {
    const b = document.createElement("div");
    b.className = m.role === "user" ? "ai-msg ai-user" : (m.role === "error" ? "ai-msg ai-error" : "ai-msg ai-assistant");
    const meta = document.createElement("div");
    meta.className = "ai-meta";
    meta.textContent = m.role === "user" ? "YOU" : (m.role === "error" ? "AI ERROR" : `HAGIBIS${m.model ? ` • ${m.model}` : ""}`);
    const txt = document.createElement("div");
    txt.className = "ai-text";
    if (m.role === "assistant") renderDtRichText(txt, String(m.content || ""));
    else txt.textContent = String(m.content || "");
    b.appendChild(meta);
    b.appendChild(txt);
    box.appendChild(b);
  });
  box.scrollTop = box.scrollHeight;
}

function renderDtErrorFeed() {
  const list = document.getElementById("dt-failed-list");
  if (!list) return;
  list.textContent = "";
  if (!lastErrors.length && !lastFailed.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No runtime errors or failed requests captured.";
    list.appendChild(empty);
    return;
  }
  lastErrors.slice(0, 6).forEach((ev) => {
    const row = document.createElement("div");
    row.className = "failed-req-item";
    const meta = document.createElement("div");
    meta.textContent = `[${ev.type}] ${ev.detail || ev.url || ""}`;
    const acts = document.createElement("div");
    acts.className = "inline-actions";
    const fixBtn = document.createElement("button");
    fixBtn.type = "button";
    fixBtn.className = "ai-code-btn";
    fixBtn.textContent = "Fix with AI";
    fixBtn.addEventListener("click", () => submitDtPrompt(`Diagnose and fix this browser error: ${ev.type} ${ev.detail || ""} (${ev.url || ""})`));
    const searchBtn = document.createElement("button");
    searchBtn.type = "button";
    searchBtn.className = "ai-code-btn";
    searchBtn.textContent = "Search IDE";
    searchBtn.addEventListener("click", async () => {
      const q = String(ev.detail || ev.url || "").split(/[:\s]/).filter((s) => s.length > 3)[0] || "error";
      setDtOut(await dtRun("ide_search", { query: q }));
    });
    acts.appendChild(fixBtn);
    acts.appendChild(searchBtn);
    row.appendChild(meta);
    row.appendChild(acts);
    list.appendChild(row);
  });
  lastFailed.slice(0, 8).forEach((f) => {
    const row = document.createElement("div");
    row.className = "failed-req-item";
    const meta = document.createElement("div");
    meta.textContent = `${f.method} ${f.status || "ERR"} • ${f.url}`;
    const acts = document.createElement("div");
    acts.className = "inline-actions";
    const curlBtn = document.createElement("button");
    curlBtn.type = "button";
    curlBtn.className = "ai-code-btn";
    curlBtn.textContent = "Copy curl";
    curlBtn.addEventListener("click", async () => {
      const safeMethod = /^[A-Z]+$/.test(String(f.method || "").toUpperCase()) ? String(f.method).toUpperCase() : "GET";
      const safeUrl = "'" + String(f.url || "").replace(/'/g, "'\\''") + "'";
      const cmd = `curl -i -X ${safeMethod} ${safeUrl}`;
      try { if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(cmd); } catch (_) {}
      setDtOut(cmd);
    });
    const mockBtn = document.createElement("button");
    mockBtn.type = "button";
    mockBtn.className = "ai-code-btn";
    mockBtn.textContent = "Mock 200";
    mockBtn.addEventListener("click", async () => {
      let pat = f.url;
      try { pat = new URL(f.url).pathname; } catch (_) {}
      setDtOut(await dtRun("set_network_mock", { mock: { url_pattern: pat, status: 200, headers: { "Content-Type": "application/json" }, body: '{"ok":true,"mocked":true}' } }));
    });
    const fixBtn = document.createElement("button");
    fixBtn.type = "button";
    fixBtn.className = "ai-code-btn";
    fixBtn.textContent = "Explain";
    fixBtn.addEventListener("click", () => submitDtPrompt(`Why did ${f.method} ${f.url} fail with ${f.status || "ERR"}? ${f.preview || ""}`));
    acts.appendChild(curlBtn);
    acts.appendChild(mockBtn);
    acts.appendChild(fixBtn);
    row.appendChild(meta);
    row.appendChild(acts);
    list.appendChild(row);
  });
}

async function submitDtPrompt(text, extraCtx) {
  if (dtLocalAiInFlight || dtRemoteAiActive) {
    announceDt("AI is currently busy.");
    return;
  }
  const prompt = String(text || "").trim();
  if (!prompt) return;
  const inp = document.getElementById("dt-ai-prompt");
  if (inp) inp.value = "";
  const backendEl = document.getElementById("dt-ai-backend");
  const backend = backendEl ? backendEl.value : "ollama";
  const box = document.getElementById("dt-ai-log");
  let waitRow = null;
  let timer = null;
  const started = Date.now();
  dtHasStreamed = false;
  if (box) {
    const userRow = document.createElement("div");
    userRow.className = "ai-msg ai-user";
    const uMeta = document.createElement("div");
    uMeta.className = "ai-meta";
    uMeta.textContent = "YOU";
    const uTxt = document.createElement("div");
    uTxt.className = "ai-text";
    uTxt.textContent = prompt;
    userRow.appendChild(uMeta);
    userRow.appendChild(uTxt);
    box.appendChild(userRow);
    waitRow = document.createElement("div");
    waitRow.className = "ai-msg ai-assistant";
    const meta = document.createElement("div");
    meta.className = "ai-meta";
    meta.textContent = `HAGIBIS • ${backend}`;
    const body = document.createElement("div");
    body.className = "ai-text";
    body.textContent = `Thinking (${backend})... 0s`;
    dtActiveWaitBody = body;
    waitRow.appendChild(meta);
    waitRow.appendChild(body);
    box.appendChild(waitRow);
    box.scrollTop = box.scrollHeight;
    timer = setInterval(() => {
      if (dtHasStreamed) return;
      const secs = Math.floor((Date.now() - started) / 1000);
      body.textContent = `Thinking (${backend})... ${secs}s`;
    }, 1000);
  }
  dtLocalAiInFlight = true;
  refreshDtAiBusyUi();
  let res = null;
  try {
    res = await dtRun("ask_hagibis", {
      prompt,
      backend,
      context: extraCtx || undefined,
      context_mode: "compact",
      use_ide: true,
    }).catch((err) => ({ ok: false, error: String((err && err.message) || err) }));
  } finally {
    if (timer !== null) clearInterval(timer);
    if (waitRow && waitRow.parentNode) waitRow.parentNode.removeChild(waitRow);
    dtActiveWaitBody = null;
    dtHasStreamed = false;
    dtLocalAiInFlight = false;
    dtRemoteAiActive = false;
    refreshDtAiBusyUi();
  }
  setDtOut({ ok: Boolean(res && res.ok), mode: res && res.mode, model: res && res.model, error: res && res.error });
  const hist = await dtRun("ai_chat_history", {}).catch(() => null);
  if (hist && hist.ok && Array.isArray(hist.history)) renderDtAiLog(hist.history);
  if (res && !res.ok && box) {
    const errDiv = document.createElement("div");
    errDiv.className = "ai-msg ai-error";
    errDiv.textContent = String(res.error || "request_failed");
    box.appendChild(errDiv);
    box.scrollTop = box.scrollHeight;
    announceDt(`AI error: ${res.error || "request_failed"}`);
  }
}

async function refreshDtStatus() {
  try {
    const st = await browser.runtime.sendMessage({ type: "hagibis_ui_get_status" });
    if (!dtSettingsHydrated && st && st.settings && (st.settings.aiBackend === "workspace_agent" || st.settings.aiBackend === "ollama")) {
      dtSettingsHydrated = true;
      const bEl = document.getElementById("dt-ai-backend");
      if (bEl) bEl.value = st.settings.aiBackend;
    }
    const badge = document.getElementById("dt-badge");
    if (st && badge) {
      badge.textContent = st.connected ? "CONNECTED" : "OFFLINE";
      badge.className = st.connected ? "badge ok" : "badge err";
    }
    if (st && st.ai_stream && typeof st.ai_stream === "object" && !dtLocalAiInFlight) {
      dtRemoteAiActive = Boolean(st.ai_stream.active);
      refreshDtAiBusyUi();
    }
    if (st && Array.isArray(st.recent_events)) {
      const tid = getInspectedTabId();
      lastErrors = st.recent_events.filter((e) => {
        if (!e || !/error|fail|console/i.test(String(e.type || ""))) return false;
        if (tid !== null && e.tab_id !== undefined && e.tab_id !== null && Number(e.tab_id) !== Number(tid)) return false;
        return true;
      });
    }
    const fRes = await dtRun("failed_requests_list", {}).catch(() => null);
    if (fRes && fRes.ok && Array.isArray(fRes.items)) lastFailed = fRes.items;
    renderDtErrorFeed();
  } catch (err) {
    setDtOut(`Status error: ${err}`);
  }
}

async function inspectSelectedDollarZero() {
  if (!browser.devtools || !browser.devtools.inspectedWindow) {
    return { ok: false, error: "inspectedWindow_unavailable" };
  }
  try {
    const expr = `(() => { const el = $0; if (!el) return null; return { tag: el.tagName, id: el.id || '', classes: String(el.className || ''), text: String(el.innerText || '').slice(0, 200), html: String(el.outerHTML || '').slice(0, 600) }; })()`;
    const out = await browser.devtools.inspectedWindow.eval(expr);
    const info = Array.isArray(out) ? out[0] : out;
    return info ? { ok: true, element: info } : { ok: false, error: "no_element_selected_in_inspector" };
  } catch (err) {
    return { ok: false, error: String((err && err.message) || err || "eval_failed") };
  }
}

dtOn("dt-refresh", "click", refreshDtStatus);
dtOn("dt-errors-refresh", "click", refreshDtStatus);
dtOn("dt-ping", "click", async () => {
  setDtOut(await browser.runtime.sendMessage({ type: "hagibis_ui_ping" }).catch((e) => ({ ok: false, error: String(e) })));
  await refreshDtStatus();
});
dtOn("dt-reconnect", "click", async () => {
  setDtOut(await browser.runtime.sendMessage({ type: "hagibis_ui_reconnect" }).catch((e) => ({ ok: false, error: String(e) })));
  await refreshDtStatus();
});
dtOn("dt-out-copy", "click", async () => {
  const el = document.getElementById("dt-output");
  const txt = el ? el.textContent || "" : "";
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
      announceDt("Output copied.");
    } else {
      announceDt("Clipboard unavailable.");
    }
  } catch (_) {
    announceDt("Copy failed.");
  }
});
dtOn("dt-out-clear", "click", () => {
  const el = document.getElementById("dt-output");
  if (el) el.textContent = "";
});
dtOn("dt-ai-clear", "click", async () => {
  if (!armDtConfirm(document.getElementById("dt-ai-clear"), "Confirm?")) return;
  if (dtLocalAiInFlight || dtRemoteAiActive) await dtRun("ask_hagibis_cancel", {}).catch(() => {});
  await dtRun("ai_chat_clear", {});
  renderDtAiLog([]);
  announceDt("AI chat cleared.");
});
dtOn("dt-semantic-dom", "click", async () => setDtOut(await dtRun("semantic_dom", { max_nodes: 120 })));
dtOn("dt-extract-intel", "click", async () => setDtOut(await dtRun("extract_intelligence", { send_native: true })));
dtOn("dt-vitals", "click", async () => setDtOut(await dtRun("web_vitals", {})));
dtOn("dt-overflow", "click", async () => setDtOut(await dtRun("layout_overflow_check", {})));
dtOn("dt-hmr", "click", async () => setDtOut(await dtRun("hmr_reload", {})));
dtOn("dt-bug-md", "click", async () => {
  const res = await dtRun("export_bug_report", {});
  setDtOut(res && res.report_md ? res.report_md : res);
});
dtOn("dt-screenshot", "click", async () => {
  const res = await dtRun("capture_screenshot", { send_native: true });
  setDtOut({ ok: res && res.ok, byte_len: res && res.byte_len });
});
dtOn("dt-pick-element", "click", async () => setDtOut(await dtRun("start_picker", {})));
dtOn("dt-ide-rca", "click", async () => setDtOut(await dtRun("ide_rca", {})));
dtOn("dt-ask-dollar0", "click", async () => {
  const z = await inspectSelectedDollarZero();
  if (!z.ok) {
    setDtOut(z);
    return;
  }
  await submitDtPrompt(`Inspect this selected DevTools element ($0) for bugs, layout, and accessibility improvements.`, JSON.stringify(z.element, null, 2));
});
dtOn("dt-ai-ask", "click", () => {
  const el = document.getElementById("dt-ai-prompt");
  submitDtPrompt(el ? el.value : "");
});
dtOn("dt-ai-prompt", "keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey) {
    ev.preventDefault();
    submitDtPrompt(ev.target.value);
  }
});
dtOn("dt-ai-stop", "click", async () => {
  const res = await dtRun("ask_hagibis_cancel", {});
  setDtOut(res);
  if (!dtLocalAiInFlight && res && res.ok) {
    dtRemoteAiActive = false;
    refreshDtAiBusyUi();
    announceDt("AI request stopped.");
  }
});
dtOn("dt-eval-run", "click", async () => {
  const code = document.getElementById("dt-eval-code").value;
  if (!browser.devtools || !browser.devtools.inspectedWindow) {
    setDtOut("inspectedWindow API unavailable.");
    return;
  }
  try {
    const out = await browser.devtools.inspectedWindow.eval(code);
    const result = Array.isArray(out) ? out[0] : out;
    const exceptionInfo = Array.isArray(out) ? out[1] : null;
    if (exceptionInfo && exceptionInfo.isException) {
      lastEvalError = exceptionInfo.value || exceptionInfo.description || "Evaluation error";
      setDtOut({ ok: false, error: lastEvalError, exceptionInfo });
    } else {
      lastEvalError = null;
      setDtOut({ ok: true, result });
    }
  } catch (err) {
    lastEvalError = String(err && err.message ? err.message : err);
    setDtOut({ ok: false, error: lastEvalError });
  }
});
dtOn("dt-send-healer", "click", async () => {
  const btn = document.getElementById("dt-send-healer");
  if (btn && btn.disabled) return;
  if (btn) btn.disabled = true;
  try {
    const healTrigger = await dtRun("trigger_self_heal", {});
    const errSummary = lastEvalError
      || (lastErrors[0] ? `${lastErrors[0].type}: ${lastErrors[0].detail || ""}` : "")
      || (lastFailed[0] ? `${lastFailed[0].method} ${lastFailed[0].status} ${lastFailed[0].url}` : "");
    const rcaRes = errSummary ? await dtRun("ide_rca", { error: errSummary }).catch(() => null) : null;
    const allOk = Boolean((healTrigger && healTrigger.ok) || (rcaRes && rcaRes.ok));
    setDtOut({ ok: allOk, self_heal: healTrigger, error_attached: errSummary || null, ide_rca: rcaRes });
  } catch (err) {
    setDtOut({ ok: false, error: String((err && err.message) || err) });
  } finally {
    if (btn) btn.disabled = false;
  }
});

if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && dtAiInFlight) {
      ev.preventDefault();
      dtRun("ask_hagibis_cancel", {}).catch(() => {});
      if (!dtLocalAiInFlight) {
        dtRemoteAiActive = false;
        refreshDtAiBusyUi();
      }
      announceDt("Cancelling AI request.");
    }
  });
}

if (typeof browser !== "undefined" && browser.runtime && typeof browser.runtime.connect === "function") {
  try {
    dtStreamPort = browser.runtime.connect({ name: "hagibis_ui_stream" });
    if (dtStreamPort && dtStreamPort.onMessage && typeof dtStreamPort.onMessage.addListener === "function") {
      dtStreamPort.onMessage.addListener((ev) => {
        if (!ev || typeof ev !== "object") return;
        if (ev.type === "connection_status") {
          const badge = document.getElementById("dt-badge");
          if (badge) {
            badge.textContent = ev.connected ? "CONNECTED" : "OFFLINE";
            badge.className = ev.connected ? "badge ok" : "badge err";
          }
        }
        if (ev.type === "failed_request") {
          if (dtFailedRefreshTimer !== null) clearTimeout(dtFailedRefreshTimer);
          dtFailedRefreshTimer = setTimeout(() => {
            dtFailedRefreshTimer = null;
            refreshDtStatus().catch(() => {});
          }, 300);
        }
        if (ev.type === "picked_element" && ev.element && ev.element.selector) {
          setDtOut({ picked_element: ev.element });
          announceDt(`Picked element ${ev.element.selector}`);
        }
        if (ev.type === "ai_stream" && ev.stream) {
          if (ev.stream.active && dtLocalAiInFlight && dtActiveWaitBody && ev.stream.text) {
            dtHasStreamed = true;
            dtActiveWaitBody.textContent = `${ev.stream.text}\n\n... (streaming)`;
          } else if (!dtLocalAiInFlight) {
            dtRemoteAiActive = Boolean(ev.stream.active);
            refreshDtAiBusyUi();
            if (!ev.stream.active) {
              dtRun("ai_chat_history", {}).then((h) => {
                if (h && h.ok && Array.isArray(h.history)) renderDtAiLog(h.history);
              }).catch(() => {});
            }
          }
        }
      });
    }
  } catch (_) {}
}

refreshDtStatus();
dtRun("ai_chat_history", {}).then((res) => {
  if (res && res.ok && Array.isArray(res.history)) renderDtAiLog(res.history);
}).catch(() => {});
