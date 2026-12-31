"use strict";

let activeFilter = "all";
let lastEvents = [];
let macroRecording = false;
let sbTargetTabId = null;
let sbKillSwitchEngaged = false;
let sbSettingsHydrated = false;
let sbCockpitUrl = "http://127.0.0.1:8998/cockpit";
let sbIdeUrl = "http://127.0.0.1:4173";
let sbToastTimer = null;
const sbArmedButtons = new WeakMap();

function isSbLoopbackUrl(raw, allowPath) {
  try {
    const s = String(raw || "").trim();
    const re = allowPath
      ? /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?(?:[/?#].*)?$/i
      : /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d{1,5})?\/?$/i;
    if (!re.test(s)) return false;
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

function announceSb(msg) {
  const el = document.getElementById("sb-live-status");
  if (el) el.textContent = String(msg || "");
}

function showSbToast(msg, kind) {
  const el = document.getElementById("sb-toast");
  if (el) {
    el.textContent = String(msg || "");
    el.className = kind === "err" ? "toast-bar err" : (kind === "ok" ? "toast-bar ok" : "toast-bar");
    if (sbToastTimer !== null) clearTimeout(sbToastTimer);
    sbToastTimer = setTimeout(() => {
      if (el.textContent === String(msg || "")) el.textContent = "";
    }, 3500);
  }
  announceSb(msg);
}

function armSbConfirm(btn, armedLabel) {
  if (!btn) return true;
  const entry = sbArmedButtons.get(btn);
  if (entry) {
    clearTimeout(entry.timer);
    sbArmedButtons.delete(btn);
    btn.textContent = entry.orig;
    if (btn.classList && btn.classList.remove) btn.classList.remove("confirm-armed");
    return true;
  }
  const orig = btn.textContent;
  btn.textContent = armedLabel || "Confirm?";
  if (btn.classList && btn.classList.add) btn.classList.add("confirm-armed");
  announceSb(`Press again to confirm ${orig}`);
  const timer = setTimeout(() => {
    sbArmedButtons.delete(btn);
    btn.textContent = orig;
    if (btn.classList && btn.classList.remove) btn.classList.remove("confirm-armed");
  }, 3500);
  sbArmedButtons.set(btn, { orig, timer });
  return false;
}

function syncSbKillSwitchUi(engaged) {
  sbKillSwitchEngaged = Boolean(engaged);
  const btn = document.getElementById("sb-kill-switch");
  if (!btn) return;
  btn.textContent = sbKillSwitchEngaged ? "Release Kill" : "Kill-Switch";
  if (btn.classList && btn.classList.toggle) btn.classList.toggle("engaged", sbKillSwitchEngaged);
  if (typeof btn.setAttribute === "function") btn.setAttribute("aria-pressed", sbKillSwitchEngaged ? "true" : "false");
}

function isNearBottom(el) {
  if (!el || typeof el.scrollHeight !== "number" || typeof el.scrollTop !== "number" || typeof el.clientHeight !== "number") {
    return true;
  }
  return (el.scrollHeight - el.scrollTop - el.clientHeight) < 48;
}

function detectSbSurface() {
  try {
    const search = (typeof window !== "undefined" && window.location && typeof window.location.search === "string")
      ? window.location.search
      : "";
    if (search) {
      const m = search.match(/[?&]surface=([a-z0-9_-]+)/i);
      const val = m ? m[1].toLowerCase() : "";
      if (val === "popout") return "popout";
      if (val === "tab") return "tab";
    }
  } catch (_) {}
  return "sidebar";
}

function getSelectedTargetTabId() {
  return sbTargetTabId;
}

function applySurfaceBadge() {
  const badge = document.getElementById("sb-surface-badge");
  if (!badge) return;
  const s = detectSbSurface();
  badge.textContent = s === "popout" ? "POP-OUT" : (s === "tab" ? "FULL TAB" : "SIDEBAR");
}

function isExtensionTabUrl(rawUrl) {
  const u = String(rawUrl || "");
  return u.startsWith("moz-extension://") || u.startsWith("chrome-extension://");
}

async function refreshSbTargetTabs() {
  const sel = document.getElementById("sb-target-tab");
  const cmpSel = document.getElementById("sb-ai-compare-tab");
  if (!sel && !cmpSel) return;
  const res = await sbRun("tab_list", {});
  const tabs = res && res.ok && Array.isArray(res.tabs) ? res.tabs : [];
  const webTabs = tabs.filter((t) => t && !isExtensionTabUrl(t.url) && typeof t.id === "number");
  if (sel) {
    const prev = sbTargetTabId;
    sel.textContent = "";
    const autoOpt = document.createElement("option");
    autoOpt.value = "";
    autoOpt.textContent = "Target: Auto (Active Web Tab)";
    sel.appendChild(autoOpt);
    let stillExists = false;
    webTabs.forEach((t) => {
      const opt = document.createElement("option");
      opt.value = String(t.id);
      const title = String(t.title || t.url || `Tab ${t.id}`).slice(0, 48);
      opt.textContent = `#${t.id} ${title}`;
      if (prev !== null && t.id === prev) {
        opt.selected = true;
        stillExists = true;
      }
      sel.appendChild(opt);
    });
    if (prev !== null && !stillExists) {
      sbTargetTabId = null;
      sel.value = "";
    }
  }
  if (cmpSel) {
    const prevCmp = String(cmpSel.value || "");
    cmpSel.textContent = "";
    const noneOpt = document.createElement("option");
    noneOpt.value = "";
    noneOpt.textContent = "Compare: None";
    cmpSel.appendChild(noneOpt);
    webTabs.forEach((t) => {
      const opt = document.createElement("option");
      opt.value = String(t.id);
      const title = String(t.title || t.url || `Tab ${t.id}`).slice(0, 44);
      opt.textContent = `Compare #${t.id}: ${title}`;
      if (prevCmp && opt.value === prevCmp) opt.selected = true;
      cmpSel.appendChild(opt);
    });
  }
}

function matchesFilter(type, filter) {
  if (filter === "all") return true;
  const t = String(type || "").toLowerCase();
  if (filter === "error") return t.includes("error") || t.includes("fail");
  if (filter === "network") return t.includes("network") || t.includes("ajax") || t.includes("ws_frame");
  if (filter === "dom") return t.includes("dom") || t.includes("layout") || t.includes("element_picked");
  if (filter === "tab") return t.includes("tab") || t.includes("webnav") || t.includes("download");
  return true;
}

function renderStream() {
  const container = document.getElementById("sb-events");
  container.textContent = "";
  const filtered = lastEvents.filter((ev) => matchesFilter(ev.type, activeFilter));
  if (filtered.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No matching events.";
    container.appendChild(empty);
    return;
  }
  filtered.slice(0, 50).forEach((ev) => {
    const el = document.createElement("div");
    const t = String(ev.type || "").toLowerCase();
    const cls = (t.includes("error") || t.includes("fail")) ? "is-error"
      : (t.includes("network") || t.includes("ajax") || t.includes("ws_frame")) ? "is-net"
      : (t.includes("tab") || t.includes("webnav") || t.includes("download")) ? "is-tab" : "";
    el.className = `event-item ${cls}`;
    const meta = document.createElement("div");
    meta.className = "event-meta";
    const name = document.createElement("strong");
    name.textContent = ev.type || "event";
    const time = document.createElement("span");
    time.textContent = ev.ts_ms ? new Date(ev.ts_ms).toLocaleTimeString() : "";
    meta.appendChild(name);
    meta.appendChild(time);
    el.appendChild(meta);
    if (ev.detail || ev.url) {
      const d = document.createElement("div");
      d.textContent = ev.detail || ev.url;
      el.appendChild(d);
    }
    container.appendChild(el);
  });
}

async function poll() {
  if (typeof document !== "undefined" && document.hidden) return;
  try {
    const st = await browser.runtime.sendMessage({ type: "hagibis_ui_get_status" });
    if (!st) return;
    if (st.settings && typeof st.settings === "object") {
      if (st.settings.cockpitUrl && isSbLoopbackUrl(st.settings.cockpitUrl, true)) sbCockpitUrl = st.settings.cockpitUrl;
      if (st.settings.ideUrl && isSbLoopbackUrl(st.settings.ideUrl, false)) sbIdeUrl = st.settings.ideUrl.replace(/\/+$/, "");
      if (!sbSettingsHydrated) {
        sbSettingsHydrated = true;
        const bEl = document.getElementById("sb-ai-backend");
        if (bEl && (st.settings.aiBackend === "workspace_agent" || st.settings.aiBackend === "ollama")) {
          bEl.value = st.settings.aiBackend;
        }
      }
    }
    if (typeof st.kill_switch_engaged === "boolean") syncSbKillSwitchUi(st.kill_switch_engaged);
    if (st.macro_recording && typeof st.macro_recording === "object") {
      const wantRec = Boolean(st.macro_recording.active);
      if (wantRec !== macroRecording) {
        macroRecording = wantRec;
        const mBtn = document.getElementById("sb-macro");
        if (mBtn) {
          mBtn.textContent = macroRecording ? "Stop Macro" : "Rec Macro";
          if (mBtn.classList && mBtn.classList.toggle) mBtn.classList.toggle("danger", macroRecording);
          if (typeof mBtn.setAttribute === "function") mBtn.setAttribute("aria-pressed", macroRecording ? "true" : "false");
        }
      }
    }
    const badge = document.getElementById("sb-badge");
    if (st.ok === false && st.error) {
      if (badge) {
        badge.textContent = "ERROR";
        badge.className = "badge err";
      }
      const out = document.getElementById("sb-output");
      if (out) out.textContent = `Bridge error: ${st.error}`;
      return;
    }
    badge.textContent = st.connected ? "CONNECTED" : "OFFLINE";
    badge.className = st.connected ? "badge ok" : "badge err";
    document.getElementById("sb-stats").textContent =
      `PID ${st.host_pid || "--"} • RTT ${st.last_rtt_ms ?? "--"}ms • Queue ${st.queued_events || 0}`;
    lastEvents = Array.isArray(st.recent_events) ? st.recent_events : [];
    if (sbLocalAiInFlight && activeSbThinkingBody && st.ai_stream && st.ai_stream.active) {
      const secs = Math.floor((Date.now() - activeSbThinkingStart) / 1000);
      if (st.ai_stream.text) {
        const chatLog = document.getElementById("sb-ai-log");
        const stick = isNearBottom(chatLog);
        activeSbHasStreamedText = true;
        activeSbThinkingBody.textContent = `${st.ai_stream.text}\n\n... (${secs}s)`;
        if (chatLog && stick) chatLog.scrollTop = chatLog.scrollHeight;
      } else if (st.ai_stream.thinking_chars > 0) {
        activeSbHasStreamedText = true;
        activeSbThinkingBody.textContent = `Thinking with ${st.ai_stream.model || activeSbThinkingModel}... ${secs}s (${st.ai_stream.thinking_chars} reasoning chars)`;
      }
    } else if (!sbLocalAiInFlight) {
      if (typeof st.ai_history_version === "number" && st.ai_history_version !== lastSbAiHistoryVersion) {
        lastSbAiHistoryVersion = st.ai_history_version;
        sbRun("ai_chat_history").then((res) => {
          if (res && res.ok && Array.isArray(res.history)) {
            renderSbAiLog(res.history);
            if (sbLiveStreamBubble) {
              const box = document.getElementById("sb-ai-log");
              if (box) box.appendChild(sbLiveStreamBubble);
            }
          }
        }).catch(() => {});
      }
      const box = document.getElementById("sb-ai-log");
      if (st.ai_stream && st.ai_stream.active) {
        sbRemoteAiActive = true;
        refreshSbAiBusyUi();
        if (box) {
          const stick = isNearBottom(box);
          if (!sbLiveStreamBubble) {
            sbLiveStreamBubble = document.createElement("div");
            sbLiveStreamBubble.className = "ai-msg ai-assistant";
            const meta = document.createElement("div");
            meta.className = "ai-meta";
            meta.textContent = `HAGIBIS • ${st.ai_stream.model || "ai"} (live)`;
            sbLiveStreamBody = document.createElement("div");
            sbLiveStreamBody.className = "ai-text";
            sbLiveStreamBubble.appendChild(meta);
            sbLiveStreamBubble.appendChild(sbLiveStreamBody);
            box.appendChild(sbLiveStreamBubble);
          }
          const secs = st.ai_stream.started_ms ? Math.floor((Date.now() - st.ai_stream.started_ms) / 1000) : 0;
          if (st.ai_stream.text) {
            sbLiveStreamBody.textContent = `${st.ai_stream.text}\n\n... (${secs}s)`;
          } else if (st.ai_stream.thinking_chars > 0) {
            sbLiveStreamBody.textContent = `Thinking with ${st.ai_stream.model || "ai"}... ${secs}s (${st.ai_stream.thinking_chars} reasoning chars)`;
          } else {
            const pTxt = st.ai_stream.prompt ? ` for "${String(st.ai_stream.prompt).slice(0, 60)}"` : "";
            sbLiveStreamBody.textContent = `Generating with ${st.ai_stream.model || "ai"}${pTxt}... ${secs}s`;
          }
          if (stick) box.scrollTop = box.scrollHeight;
        }
      } else {
        if (sbLiveStreamBubble && sbLiveStreamBubble.parentNode) sbLiveStreamBubble.parentNode.removeChild(sbLiveStreamBubble);
        sbLiveStreamBubble = null;
        sbLiveStreamBody = null;
        if (sbRemoteAiActive || sbAiInFlight) {
          sbRemoteAiActive = false;
          refreshSbAiBusyUi();
        }
      }
      const lastErr = st.ai_last_error && typeof st.ai_last_error === "object" ? st.ai_last_error : null;
      if (lastErr && lastErr.ts_ms && lastErr.ts_ms > lastSbAiErrorTs) {
        lastSbAiErrorTs = lastErr.ts_ms;
        const metaLabel = lastErr.timed_out ? "AI TIMED OUT" : (lastErr.cancelled ? "AI CANCELLED" : "AI ERROR");
        appendSbAiBubble("error", `${lastErr.error || "request_failed"}${lastErr.hint ? `\n${lastErr.hint}` : ""}`, metaLabel);
      }
    }
    renderStream();
  } catch (err) {
    const badge = document.getElementById("sb-badge");
    if (badge) {
      badge.textContent = "ERROR";
      badge.className = "badge err";
    }
    const out = document.getElementById("sb-output");
    if (out) out.textContent = `Poll error: ${err}`;
  }
}

document.querySelectorAll("[data-filter]").forEach((btn) => {
  btn.addEventListener("click", () => {
    activeFilter = btn.dataset.filter;
    document.querySelectorAll("[data-filter]").forEach((b) => {
      const active = b === btn;
      b.classList.toggle("active-filter", active);
      if (typeof b.setAttribute === "function") b.setAttribute("aria-pressed", active ? "true" : "false");
    });
    renderStream();
  });
});

async function sbRun(action, params) {
  try {
    const finalParams = params && typeof params === "object" ? { ...params } : {};
    if (
      sbTargetTabId !== null &&
      (finalParams.tab_id === undefined || finalParams.tab_id === null || finalParams.tab_id === "") &&
      action !== "tab_list"
    ) {
      finalParams.tab_id = sbTargetTabId;
    }
    const res = await browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action, params: finalParams });
    if (res && res.error === "tab_not_found" && sbTargetTabId !== null) {
      sbTargetTabId = null;
      const tSel = document.getElementById("sb-target-tab");
      if (tSel) tSel.value = "";
      showSbToast("Target tab closed — reset to Auto.", "err");
      refreshSbTargetTabs().catch(() => {});
    }
    return res;
  } catch (err) {
    return { ok: false, error: String(err && err.message ? err.message : err) };
  }
}

document.getElementById("sb-send-ctx").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("send_page_context"), null, 2);
});
document.getElementById("sb-semantic").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("semantic_dom", { max_nodes: 80 }), null, 2).slice(0, 5000);
});
document.getElementById("sb-intel").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("extract_intelligence", { send_native: true }), null, 2).slice(0, 5000);
});
document.getElementById("sb-pick").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("start_picker"), null, 2);
});
document.getElementById("sb-shot").addEventListener("click", async () => {
  const res = await sbRun("capture_screenshot", { send_native: true });
  if (res && res.ok && res.data_url) {
    const img = document.getElementById("sb-shot-preview");
    img.src = res.data_url;
    img.classList.add("visible");
  }
  document.getElementById("sb-output").textContent = JSON.stringify({ ok: res && res.ok, byte_len: res && res.byte_len }, null, 2);
});
document.getElementById("sb-macro").addEventListener("click", async () => {
  const btn = document.getElementById("sb-macro");
  if (!macroRecording) {
    const res = await sbRun("macro_start");
    if (res && res.ok) {
      macroRecording = true;
      btn.textContent = "Stop Macro";
      btn.classList.add("danger");
      if (typeof btn.setAttribute === "function") btn.setAttribute("aria-pressed", "true");
    }
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  } else {
    const res = await sbRun("macro_stop");
    if (res && res.ok) {
      macroRecording = false;
      btn.textContent = "Rec Macro";
      btn.classList.remove("danger");
      if (typeof btn.setAttribute === "function") btn.setAttribute("aria-pressed", "false");
      const steps = (res.result && Array.isArray(res.result.steps)) ? res.result.steps : (Array.isArray(res.steps) ? res.steps : null);
      if (steps) lastSbMacroSteps = steps;
      showSbToast(`Macro stopped (${lastSbMacroSteps.length} steps).`, "ok");
    } else {
      showSbToast("Could not stop macro.", "err");
    }
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2).slice(0, 5000);
  }
});
document.getElementById("sb-export").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("export_state"), null, 2);
});
document.getElementById("sb-procs").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("firefox_proc_list"), null, 2).slice(0, 5000);
});
document.getElementById("sb-discard").addEventListener("click", async () => {
  if (!armSbConfirm(document.getElementById("sb-discard"), "Confirm RAM?")) return;
  showSbToast("Discarding idle tabs…");
  const res = await sbRun("tab_discard", { all_background: true });
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  showSbToast(res && res.ok ? "Idle tabs discarded." : "RAM Saver failed.", res && res.ok ? "ok" : "err");
});
document.getElementById("sb-ping").addEventListener("click", async () => {
  try {
    const res = await browser.runtime.sendMessage({ type: "hagibis_ui_ping" });
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  } catch (err) {
    document.getElementById("sb-output").textContent = `Ping error: ${err}`;
  }
  await poll();
});
document.getElementById("sb-copy").addEventListener("click", async () => {
  try {
    const txt = document.getElementById("sb-output").textContent || "";
    if (!txt) { showSbToast("Nothing to copy.", "err"); return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
      showSbToast("Output copied.", "ok");
    } else {
      showSbToast("Clipboard unavailable.", "err");
    }
  } catch (err) {
    showSbToast(`Copy failed: ${err}`, "err");
  }
});
document.getElementById("sb-model-load").addEventListener("click", async () => {
  const res = await sbRun("ide_models");
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2).slice(0, 4000);
  if (!res || !res.ok || !res.data) return;
  const sel = document.getElementById("sb-model-select");
  const badge = document.getElementById("sb-model-badge");
  const active = res.data.active_model || res.data.current_model || "";
  if (badge) badge.textContent = active ? String(active).slice(0, 20) : "--";
  sel.textContent = "";
  const models = Array.isArray(res.data.models) ? res.data.models : [];
  if (!models.length) {
    const emptyOpt = document.createElement("option");
    emptyOpt.value = "";
    emptyOpt.textContent = "No models available";
    sel.appendChild(emptyOpt);
    return;
  }
  models.forEach((m) => {
    const id = typeof m === "string" ? m : (m.id || m.model || "");
    const opt = document.createElement("option");
    opt.value = id;
    opt.textContent = formatSbModelOptionLabel(m);
    opt.dataset.provider = typeof m === "object" && m.provider ? m.provider : "";
    if (id === active) opt.selected = true;
    sel.appendChild(opt);
  });
});
document.getElementById("sb-model-use").addEventListener("click", async () => {
  const sel = document.getElementById("sb-model-select");
  if (!sel || !sel.value) return;
  const opt = sel.options[sel.selectedIndex];
  const res = await sbRun("ide_select_model", {
    model: sel.value,
    provider: opt && opt.dataset && opt.dataset.provider ? opt.dataset.provider : undefined,
  });
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  if (res && res.ok) {
    const badge = document.getElementById("sb-model-badge");
    if (badge) {
      badge.className = "badge";
      badge.textContent = sel.value.slice(0, 20);
    }
    showSbToast(`Model: ${sel.value.slice(0, 20)}`, "ok");
  }
});
function appendSbInlineFormatted(parent, text) {
  const s = String(text || "");
  const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let lastIdx = 0;
  let match;
  while ((match = tokenRe.exec(s)) !== null) {
    if (match.index > lastIdx) {
      parent.appendChild(document.createTextNode(s.slice(lastIdx, match.index)));
    }
    const tok = match[0];
    if (tok.startsWith("**") && tok.endsWith("**") && tok.length > 4) {
      const strong = document.createElement("strong");
      strong.textContent = tok.slice(2, -2);
      parent.appendChild(strong);
    } else if (tok.startsWith("`") && tok.endsWith("`") && tok.length > 2) {
      const code = document.createElement("code");
      code.className = "ai-inline-code";
      code.textContent = tok.slice(1, -1);
      parent.appendChild(code);
    } else {
      parent.appendChild(document.createTextNode(tok));
    }
    lastIdx = tokenRe.lastIndex;
  }
  if (lastIdx < s.length) {
    parent.appendChild(document.createTextNode(s.slice(lastIdx)));
  }
}

function renderSbFormattedAiText(container, rawText) {
  container.textContent = "";
  const full = String(rawText || "");
  if (!full) return;
  const parts = full.split(/```/);
  for (let i = 0; i < parts.length; i++) {
    const part = parts[i];
    if (i % 2 === 1) {
      let codeText = part;
      let lang = "code";
      const firstNl = codeText.indexOf("\n");
      if (firstNl >= 0 && /^[a-z0-9_+-]{0,20}$/i.test(codeText.slice(0, firstNl).trim())) {
        lang = codeText.slice(0, firstNl).trim().toLowerCase() || "code";
        codeText = codeText.slice(firstNl + 1);
      }
      const cleanCode = codeText.replace(/\n$/, "");
      const bar = document.createElement("div");
      bar.className = "ai-code-bar";
      const langSpan = document.createElement("span");
      langSpan.textContent = lang;
      const acts = document.createElement("div");
      acts.className = "ai-code-actions";
      const copyBtn = document.createElement("button");
      copyBtn.type = "button";
      copyBtn.className = "ai-code-btn";
      copyBtn.textContent = "Copy";
      copyBtn.addEventListener("click", async () => {
        try {
          if (navigator.clipboard && navigator.clipboard.writeText) {
            await navigator.clipboard.writeText(cleanCode);
            copyBtn.textContent = "Copied!";
            setTimeout(() => { copyBtn.textContent = "Copy"; }, 1000);
          }
        } catch (_) {}
      });
      acts.appendChild(copyBtn);
      if (lang === "css") {
        let applied = false;
        const cssBtn = document.createElement("button");
        cssBtn.type = "button";
        cssBtn.className = "ai-code-btn";
        cssBtn.textContent = "Preview CSS";
        cssBtn.addEventListener("click", async () => {
          if (!applied) {
            const r = await sbRun("css_insert", { css: cleanCode });
            if (r && r.ok) { applied = true; cssBtn.textContent = "Revert CSS"; }
          } else {
            const r = await sbRun("css_remove", { css: cleanCode });
            if (r && r.ok) { applied = false; cssBtn.textContent = "Preview CSS"; }
          }
        });
        acts.appendChild(cssBtn);
      } else if (lang === "js" || lang === "javascript") {
        const runBtn = document.createElement("button");
        runBtn.type = "button";
        runBtn.className = "ai-code-btn";
        runBtn.textContent = "Run in Tab";
        runBtn.addEventListener("click", async () => {
          document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("exec_script", { world: "MAIN", code: cleanCode }), null, 2).slice(0, 4000);
        });
        acts.appendChild(runBtn);
      } else if (lang === "json") {
        try {
          const parsed = JSON.parse(cleanCode);
          if (Array.isArray(parsed) && parsed.length > 0 && parsed[0] && (parsed[0].action || parsed[0].kind)) {
            const dryBtn = document.createElement("button");
            dryBtn.type = "button";
            dryBtn.className = "ai-code-btn";
            dryBtn.textContent = "Dry-Run";
            dryBtn.addEventListener("click", async () => {
              document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("run_agent_steps", { steps: parsed, dry_run: true }), null, 2).slice(0, 4000);
            });
            const execBtn = document.createElement("button");
            execBtn.type = "button";
            execBtn.className = "ai-code-btn";
            execBtn.textContent = "Run Plan";
            execBtn.addEventListener("click", async () => {
              document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("run_agent_steps", { steps: parsed, dry_run: false }), null, 2).slice(0, 4000);
            });
            acts.appendChild(dryBtn);
            acts.appendChild(execBtn);
          }
        } catch (_) {}
      }
      bar.appendChild(langSpan);
      bar.appendChild(acts);
      container.appendChild(bar);
      const pre = document.createElement("pre");
      pre.className = "ai-code";
      const code = document.createElement("code");
      code.textContent = cleanCode;
      pre.appendChild(code);
      container.appendChild(pre);
      continue;
    }
    const lines = part.split(/\r?\n/);
    let listEl = null;
    let listTag = "";
    const flushList = () => {
      if (listEl) {
        container.appendChild(listEl);
        listEl = null;
        listTag = "";
      }
    };
    for (const rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        flushList();
        continue;
      }
      const hMatch = line.match(/^#{1,4}\s+(.+)$/);
      if (hMatch) {
        flushList();
        const h = document.createElement("div");
        h.className = "ai-heading";
        appendSbInlineFormatted(h, hMatch[1]);
        container.appendChild(h);
        continue;
      }
      const ulMatch = line.match(/^[-*•]\s+(.+)$/);
      if (ulMatch) {
        if (listTag !== "ul") {
          flushList();
          listEl = document.createElement("ul");
          listEl.className = "ai-list";
          listTag = "ul";
        }
        const li = document.createElement("li");
        appendSbInlineFormatted(li, ulMatch[1]);
        listEl.appendChild(li);
        continue;
      }
      const olMatch = line.match(/^\d+\.\s+(.+)$/);
      if (olMatch) {
        if (listTag !== "ol") {
          flushList();
          listEl = document.createElement("ol");
          listEl.className = "ai-list";
          listTag = "ol";
        }
        const li = document.createElement("li");
        appendSbInlineFormatted(li, olMatch[1]);
        listEl.appendChild(li);
        continue;
      }
      flushList();
      const p = document.createElement("p");
      p.className = "ai-p";
      appendSbInlineFormatted(p, rawLine);
      container.appendChild(p);
    }
    flushList();
  }
}

function renderSbAiLog(history) {
  const box = document.getElementById("sb-ai-log");
  if (!box) return;
  box.textContent = "";
  const items = Array.isArray(history) ? history : [];
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "Ask Hagibis about this tab.";
    box.appendChild(empty);
    return;
  }

  items.slice(-12).forEach((m) => {
    const b = document.createElement("div");
    b.className = m.role === "user" ? "ai-msg ai-user" : "ai-msg ai-assistant";
    const meta = document.createElement("div");
    meta.className = "ai-meta";
    meta.textContent = m.role === "user" ? "YOU" : `HAGIBIS${m.model ? ` • ${m.model}` : ""}`;
    const txt = document.createElement("div");
    txt.className = "ai-text";
    if (m.role === "assistant") {
      renderSbFormattedAiText(txt, String(m.content || ""));
    } else {
      txt.textContent = String(m.content || "");
    }
    b.appendChild(meta);
    b.appendChild(txt);
    box.appendChild(b);
  });
  box.scrollTop = box.scrollHeight;
}

function appendSbAiBubble(role, text, metaLabel) {
  const box = document.getElementById("sb-ai-log");
  if (!box) return;
  const b = document.createElement("div");
  b.className = role === "user" ? "ai-msg ai-user" : (role === "error" ? "ai-msg ai-error" : "ai-msg ai-assistant");
  const meta = document.createElement("div");
  meta.className = "ai-meta";
  meta.textContent = metaLabel || role.toUpperCase();
  const txt = document.createElement("div");
  txt.className = "ai-text";
  if (role === "assistant") {
    renderSbFormattedAiText(txt, String(text || ""));
  } else {
    txt.textContent = String(text || "");
  }
  b.appendChild(meta);
  b.appendChild(txt);
  box.appendChild(b);
  if (role === "assistant") {
    box.scrollTop = Math.max(0, (b.offsetTop || 0) - 8);
  } else {
    box.scrollTop = box.scrollHeight;
  }
}

let sbAiInFlight = false;
let sbLocalAiInFlight = false;
let sbRemoteAiActive = false;
let activeSbThinkingBody = null;
let activeSbThinkingModel = "auto";
let activeSbThinkingStart = 0;
let activeSbHasStreamedText = false;
let lastSbAiHistoryVersion = -1;
let lastSbAiErrorTs = 0;
let sbLiveStreamBubble = null;
let sbLiveStreamBody = null;

function formatSbModelOptionLabel(m) {
  if (typeof m === "string") return m;
  const id = m.id || m.model || "";
  const prov = m.provider ? ` [${m.provider}]` : "";
  const sizeGb = m.size_gb !== undefined && m.size_gb !== null
    ? Number(m.size_gb)
    : (m.size && Number(m.size) > 0 ? Number((Number(m.size) / 1e9).toFixed(2)) : null);
  const sizeLabel = sizeGb !== null && Number.isFinite(sizeGb) ? ` (${sizeGb.toFixed(2)}GB)` : "";
  const heavyLabel = m.heavy ? " • slow" : "";
  return `${id}${sizeLabel}${heavyLabel}${prov}`;
}

function setSbAiBusyState(busy) {
  sbAiInFlight = Boolean(busy);
  const askBtn = document.getElementById("sb-ask");
  if (askBtn) {
    askBtn.disabled = sbAiInFlight;
    askBtn.textContent = sbAiInFlight ? "..." : "Ask";
  }
  const stopBtn = document.getElementById("sb-ai-cancel");
  if (stopBtn) {
    stopBtn.disabled = !sbAiInFlight;
    if (stopBtn.classList && stopBtn.classList.toggle) stopBtn.classList.toggle("danger", sbAiInFlight);
  }
  for (const pid of ["sb-preset-summary", "sb-preset-fix", "sb-preset-audit", "sb-preset-plan"]) {
    const el = document.getElementById(pid);
    if (el) el.disabled = sbAiInFlight;
  }
}

function refreshSbAiBusyUi() {
  setSbAiBusyState(sbLocalAiInFlight || sbRemoteAiActive);
}

async function submitSbPrompt(promptText) {
  if (sbLocalAiInFlight || sbRemoteAiActive) return;
  const prompt = String(promptText || "").trim();
  if (!prompt) return;
  const input = document.getElementById("sb-prompt");
  if (input) input.value = "";
  const sel = document.getElementById("sb-model-select");
  const ctxChk = document.getElementById("sb-ai-context");
  const ctxModeSel = document.getElementById("sb-ai-ctx-mode");
  const backendEl = document.getElementById("sb-ai-backend");
  const cmpSel = document.getElementById("sb-ai-compare-tab");
  const contextMode = ctxChk && !ctxChk.checked ? "off" : (ctxModeSel ? ctxModeSel.value : "balanced");
  const model = sel && sel.value ? sel.value : "";
  const backend = backendEl ? backendEl.value : undefined;
  const compareTabId = cmpSel && cmpSel.value ? Number(cmpSel.value) : undefined;
  appendSbAiBubble("user", prompt, "YOU");

  const box = document.getElementById("sb-ai-log");
  let thinkingBubble = null;
  let thinkingTimer = null;
  const startedAt = Date.now();
  const modelLabel = model || "auto";
  activeSbThinkingModel = modelLabel;
  activeSbThinkingStart = startedAt;
  activeSbHasStreamedText = false;
  if (box) {
    thinkingBubble = document.createElement("div");
    thinkingBubble.className = "ai-msg ai-assistant";
    const tMeta = document.createElement("div");
    tMeta.className = "ai-meta";
    tMeta.textContent = "HAGIBIS";
    const tTxt = document.createElement("div");
    tTxt.className = "ai-text";
    tTxt.textContent = `Thinking with ${modelLabel}... 0s`;
    activeSbThinkingBody = tTxt;
    thinkingBubble.appendChild(tMeta);
    thinkingBubble.appendChild(tTxt);
    box.appendChild(thinkingBubble);
    box.scrollTop = box.scrollHeight;
    thinkingTimer = setInterval(() => {
      if (activeSbHasStreamedText) return;
      const secs = Math.floor((Date.now() - startedAt) / 1000);
      tTxt.textContent = `Thinking with ${modelLabel}... ${secs}s`;
    }, 1000);
  }
  sbLocalAiInFlight = true;
  refreshSbAiBusyUi();
  let res = null;
  try {
    res = await sbRun("ask_hagibis", {
      prompt,
      model: model || undefined,
      backend,
      compare_tab_id: compareTabId,
      include_context: contextMode !== "off",
      context_mode: contextMode,
      use_ide: true,
    });
  } finally {
    if (thinkingTimer !== null) clearInterval(thinkingTimer);
    if (thinkingBubble && thinkingBubble.parentNode) thinkingBubble.parentNode.removeChild(thinkingBubble);
    activeSbThinkingBody = null;
    activeSbHasStreamedText = false;
    sbLocalAiInFlight = false;
    sbRemoteAiActive = false;
    refreshSbAiBusyUi();
  }
  const ansText = res && res.ok ? String(res.answer || (res.data && res.data.message && res.data.message.content) || "") : "";
  document.getElementById("sb-output").textContent = JSON.stringify({
    ok: Boolean(res && res.ok),
    mode: res && res.mode,
    model: res && res.model,
    answer_chars: ansText.length,
    done_reason: res && res.done_reason,
    continuations: (res && res.continuations) || 0,
    duration_ms: res && res.duration_ms,
    error: res && res.error,
  }, null, 2);
  if (res && res.ok) {
    lastSbAiHistoryVersion = lastSbAiHistoryVersion >= 0 ? lastSbAiHistoryVersion + 1 : 0;
    const answer = ansText || JSON.stringify(res.data || res);
    lastSbAnswer = answer;
    const contLabel = res.continuations > 0 ? " • full" : "";
    const fbLabel = res.fallback_reason === "timeout_switched_to_fast_model" ? " (fast fallback)" : "";
    const tpsLabel = res.tok_per_sec ? ` • ${res.tok_per_sec} t/s` : "";
    appendSbAiBubble("assistant", answer, `${(res.mode || "ai").toUpperCase()}${res.model ? ` • ${res.model}` : ""}${fbLabel}${res.partial ? " • partial" : ""}${contLabel}${tpsLabel}`);
    if (res.model) {
      const badge = document.getElementById("sb-model-badge");
      if (badge) badge.textContent = String(res.model).slice(0, 20);
    }
  } else {
    lastSbAiErrorTs = Date.now() + 500;
    const isCancelled = Boolean(res && res.cancelled);
    const metaLabel = (res && res.timed_out)
      ? "AI TIMED OUT"
      : (isCancelled ? "AI CANCELLED" : "AI ERROR");
    appendSbAiBubble(
      "error",
      isCancelled ? "Request cancelled." : `${(res && res.error) || "request_failed"}${res && res.hint ? `\n${res.hint}` : ""}`,
      metaLabel
    );
  }
}

document.getElementById("sb-ask").addEventListener("click", () => {
  submitSbPrompt(document.getElementById("sb-prompt").value);
});
document.getElementById("sb-prompt").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey) {
    ev.preventDefault();
    submitSbPrompt(ev.target.value);
  }
});
document.getElementById("sb-ai-cancel").addEventListener("click", async () => {
  const res = await sbRun("ask_hagibis_cancel");
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  if (!sbLocalAiInFlight && res && res.ok) {
    if (sbLiveStreamBubble && sbLiveStreamBubble.parentNode) sbLiveStreamBubble.parentNode.removeChild(sbLiveStreamBubble);
    sbLiveStreamBubble = null;
    sbLiveStreamBody = null;
    sbRemoteAiActive = false;
    refreshSbAiBusyUi();
    showSbToast("AI request stopped.");
  }
});
document.getElementById("sb-ai-clear").addEventListener("click", async () => {
  if (!armSbConfirm(document.getElementById("sb-ai-clear"), "Confirm Clear?")) return;
  if (sbLocalAiInFlight || sbRemoteAiActive) await sbRun("ask_hagibis_cancel");
  lastSbAnswer = "";
  const res = await sbRun("ai_chat_clear");
  if (res && typeof res.ai_history_version === "number") lastSbAiHistoryVersion = res.ai_history_version;
  renderSbAiLog([]);
  showSbToast("Chat cleared.", "ok");
});
const sbBtnExpand = document.getElementById("sb-ai-expand");
if (sbBtnExpand) {
  sbBtnExpand.addEventListener("click", () => {
    const box = document.getElementById("sb-ai-log");
    if (!box) return;
    const isExp = box.classList.toggle("expanded");
    sbBtnExpand.textContent = isExp ? "Compact" : "Expand";
    if (typeof sbBtnExpand.setAttribute === "function") sbBtnExpand.setAttribute("aria-expanded", isExp ? "true" : "false");
  });
}
document.getElementById("sb-preset-summary").addEventListener("click", () => {
  submitSbPrompt("Summarize this page concisely in 5 bullet points.");
});
document.getElementById("sb-preset-fix").addEventListener("click", () => {
  submitSbPrompt("Diagnose recent runtime, console, and network errors on this page.");
});
document.getElementById("sb-self-heal").addEventListener("click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("trigger_self_heal"), null, 2);
});
document.getElementById("sb-clear").addEventListener("click", async () => {
  try {
    await browser.runtime.sendMessage({ type: "hagibis_ui_clear_events" });
  } catch (_) {}
  await poll();
});

poll();
sbRun("ai_chat_history").then((res) => {
  if (res && res.ok && Array.isArray(res.history)) renderSbAiLog(res.history);
}).catch(() => {});
sbRun("ide_models").then((res) => {
  if (!res || !res.ok || !res.data) return;
  const sel = document.getElementById("sb-model-select");
  const badge = document.getElementById("sb-model-badge");
  const active = res.data.active_model || res.data.current_model || "";
  if (badge) badge.textContent = active ? String(active).slice(0, 20) : "--";
  if (!sel) return;
  sel.textContent = "";
  const models = Array.isArray(res.data.models) ? res.data.models : [];
  if (!models.length) {
    const emptyOpt = document.createElement("option");
    emptyOpt.value = "";
    emptyOpt.textContent = "No models available";
    sel.appendChild(emptyOpt);
    return;
  }
  models.forEach((m) => {
    const id = typeof m === "string" ? m : (m.id || m.model || "");
    const opt = document.createElement("option");
    opt.value = id;
    opt.textContent = formatSbModelOptionLabel(m);
    opt.dataset.provider = typeof m === "object" && m.provider ? m.provider : "";
    if (id === active) opt.selected = true;
    sel.appendChild(opt);
  });
}).catch(() => {});
setInterval(poll, 4000);

function sbOn(id, ev, fn) {
  const el = document.getElementById(id);
  if (el && typeof el.addEventListener === "function") el.addEventListener(ev, fn);
}

sbOn("sb-model-warm", "click", async () => {
  const btn = document.getElementById("sb-model-warm");
  if (btn && btn.disabled) return;
  const orig = btn ? btn.textContent : "Warm";
  if (btn) { btn.disabled = true; btn.textContent = "Warming..."; }
  try {
    const sel = document.getElementById("sb-model-select");
    const model = sel && sel.value ? sel.value : undefined;
    const res = await sbRun("ollama_warm_model", { model });
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
    const badge = document.getElementById("sb-model-badge");
    if (res && res.ok && badge) {
      badge.className = "badge warm";
      showSbToast("Model warmed.", "ok");
    } else {
      showSbToast("Warm failed.", "err");
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
});
sbOn("sb-undo-page", "click", async () => {
  const res = await sbRun("undo_page_changes");
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  showSbToast(res && res.ok ? "Page edits undone." : "Undo failed.", res && res.ok ? "ok" : "err");
});
sbOn("sb-export-bug-report", "click", async () => {
  const res = await sbRun("export_bug_report");
  if (res && res.ok && res.report_md) {
    document.getElementById("sb-output").textContent = res.report_md;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(res.report_md);
        showSbToast("Bug report copied!", "ok");
      } else {
        showSbToast("Report ready in Console Output.", "ok");
      }
    } catch (_) {
      showSbToast("Report ready — copy from Console Output.", "ok");
    }
  } else {
    showSbToast("Bug report export failed.", "err");
  }
});

let lastSbProposalId = "";
let lastSbSnapshotId = "";
async function refreshSbHealProposals() {
  const box = document.getElementById("sb-heal-diff-box");
  if (!box) return;
  const res = await sbRun("heal_proposals_list");
  const props = res && Array.isArray(res.proposals) ? res.proposals : [];
  const snaps = res && Array.isArray(res.snapshots) ? res.snapshots : [];
  lastSbSnapshotId = snaps.length ? String(snaps[snaps.length - 1]) : "";
  const approveBtn = document.getElementById("sb-heal-approve");
  const rollbackBtn = document.getElementById("sb-heal-rollback");
  if (!props.length) {
    lastSbProposalId = "";
    box.textContent = res && res.offline ? "Bridge host offline." : "No pending self-heal proposals.";
    if (approveBtn) approveBtn.disabled = true;
    if (rollbackBtn) rollbackBtn.disabled = !lastSbSnapshotId;
    return;
  }
  const latest = props[props.length - 1];
  lastSbProposalId = String(latest.id || "");
  if (latest.snapshot_id) lastSbSnapshotId = String(latest.snapshot_id);
  if (approveBtn) approveBtn.disabled = !lastSbProposalId;
  if (rollbackBtn) rollbackBtn.disabled = !lastSbSnapshotId;
  box.textContent = `[${latest.status}] ${latest.file || ""}\n${latest.diff_preview || latest.reason || ""}`;
}
sbOn("sb-heal-refresh", "click", refreshSbHealProposals);
sbOn("sb-heal-approve", "click", async () => {
  if (!lastSbProposalId) { showSbToast("No pending proposal.", "err"); return; }
  if (!armSbConfirm(document.getElementById("sb-heal-approve"), "Confirm Patch?")) return;
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("heal_patch_approve", { id: lastSbProposalId }), null, 2);
  await refreshSbHealProposals();
});
sbOn("sb-heal-rollback", "click", async () => {
  if (!lastSbSnapshotId) { showSbToast("No snapshot available.", "err"); return; }
  if (!armSbConfirm(document.getElementById("sb-heal-rollback"), "Confirm Rollback?")) return;
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("heal_patch_rollback", { snapshot_id: lastSbSnapshotId }), null, 2);
  await refreshSbHealProposals();
});

browser.runtime.sendMessage({ type: "hagibis_ui_get_status" })
  .then((st) => {
    const bar = document.getElementById("sb-custom-snippets");
    if (!bar || !st || !st.settings || !Array.isArray(st.settings.promptSnippets)) return;
    bar.textContent = "";
    st.settings.promptSnippets.forEach((sn) => {
      if (!sn || !sn.name || !sn.prompt) return;
      const b = document.createElement("button");
      b.type = "button";
      b.className = "btn preset-btn";
      b.textContent = sn.name;
      b.addEventListener("click", () => submitSbPrompt(sn.prompt));
      bar.appendChild(b);
    });
  }).catch(() => {});

// === Flexible Adjustable-Boundary & Auto-Arranging Pro-Coder Sidebar ===
const SB_LAYOUT_STORAGE_KEY = "hagibis_sidebar_layout_v1";
const SB_LAYOUT_DEFAULTS = {
  mode: "auto",
  density: "edge",
  leftColPct: 54,
  aiH: 280,
  telH: 220,
  outH: 130,
  collapsed: { net: true, vitals: true, kernel: true, ide: true },
  order: {
    primary: ["actions", "model", "ai"],
    secondary: ["heal", "telemetry", "output", "net", "vitals", "kernel", "ide"],
  },
  focusedPane: "",
};
const SB_DENSITY_ORDER = ["edge", "normal", "spacious"];
const SB_DENSITY_LABELS = { edge: "Border: Edge", normal: "Border: Normal", spacious: "Border: Spacious" };

function clampBoundary(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function computeAutoArrangement(width, mode) {
  const m = String(mode || "auto").toLowerCase();
  if (m === "split") return "wide";
  if (m === "ai_focus" || m === "debug") return "balanced";
  const w = Number(width || 0);
  if (w > 0 && w < 340) return "compact";
  if (w >= 620) return "wide";
  return "balanced";
}

function getSbLayoutStorageKey() {
  const s = detectSbSurface();
  return s === "sidebar" ? SB_LAYOUT_STORAGE_KEY : `${SB_LAYOUT_STORAGE_KEY}_${s}`;
}

function loadSidebarLayout() {
  const base = {
    ...SB_LAYOUT_DEFAULTS,
    collapsed: { ...SB_LAYOUT_DEFAULTS.collapsed },
    order: {
      primary: SB_LAYOUT_DEFAULTS.order.primary.slice(),
      secondary: SB_LAYOUT_DEFAULTS.order.secondary.slice(),
    },
  };
  try {
    if (typeof localStorage !== "undefined" && localStorage && typeof localStorage.getItem === "function") {
      const raw = localStorage.getItem(getSbLayoutStorageKey());
      if (raw) {
        const parsed = JSON.parse(raw);
        if (parsed && typeof parsed === "object") {
          if (["auto", "ai_focus", "debug", "split"].includes(parsed.mode)) base.mode = parsed.mode;
          if (SB_DENSITY_ORDER.includes(parsed.density)) base.density = parsed.density;
          base.leftColPct = clampBoundary(parsed.leftColPct, 28, 72, base.leftColPct);
          base.aiH = clampBoundary(parsed.aiH, 120, 760, base.aiH);
          base.telH = clampBoundary(parsed.telH, 90, 640, base.telH);
          base.outH = clampBoundary(parsed.outH, 64, 480, base.outH);
          if (parsed.collapsed && typeof parsed.collapsed === "object") base.collapsed = { ...parsed.collapsed };
          if (parsed.order && typeof parsed.order === "object") {
            if (Array.isArray(parsed.order.primary) && parsed.order.primary.length) base.order.primary = parsed.order.primary.slice();
            if (Array.isArray(parsed.order.secondary) && parsed.order.secondary.length) base.order.secondary = parsed.order.secondary.slice();
          }
          if (typeof parsed.focusedPane === "string") base.focusedPane = parsed.focusedPane;
        }
      }
    }
  } catch (_) {}
  return base;
}

function saveSidebarLayout(state) {
  try {
    if (typeof localStorage !== "undefined" && localStorage && typeof localStorage.setItem === "function") {
      localStorage.setItem(getSbLayoutStorageKey(), JSON.stringify(state));
    }
  } catch (_) {}
}

let sbLayoutState = loadSidebarLayout();

let lastSbOrderSig = "";

function applySidebarLayout(state, widthOverride) {
  const s = state || sbLayoutState;
  const body = (typeof document !== "undefined" && document.body) ? document.body : null;
  const winW = widthOverride !== undefined
    ? Number(widthOverride)
    : Number((typeof window !== "undefined" && window.innerWidth) || (body && body.clientWidth) || 400);
  const arrange = computeAutoArrangement(winW, s.mode);
  const density = SB_DENSITY_ORDER.includes(s.density) ? s.density : "edge";
  if (body) {
    if (body.dataset) {
      body.dataset.sbArrange = arrange;
      body.dataset.sbDensity = density;
    }
    if (body.style && typeof body.style.setProperty === "function") {
      body.style.setProperty("--sb-left-col", `${clampBoundary(s.leftColPct, 28, 72, 54)}%`);
      body.style.setProperty("--sb-ai-h", `${clampBoundary(s.aiH, 120, 760, 280)}px`);
      body.style.setProperty("--sb-tel-h", `${clampBoundary(s.telH, 90, 640, 220)}px`);
      body.style.setProperty("--sb-out-h", `${clampBoundary(s.outH, 64, 480, 130)}px`);
    }
  }
  const densityBtn = document.getElementById("sb-density-btn");
  if (densityBtn) {
    densityBtn.textContent = SB_DENSITY_LABELS[density] || "Border: Edge";
  }
  const badge = document.getElementById("sb-layout-badge");
  if (badge) {
    const autoLabel = winW > 0
      ? `AUTO • ${arrange.toUpperCase()} (${Math.round(winW)}px)`
      : `AUTO • ${arrange.toUpperCase()}`;
    const modeMap = { auto: autoLabel, ai_focus: "AI FOCUS", debug: "DEBUG", split: "SPLIT" };
    badge.textContent = modeMap[s.mode] || autoLabel;
  }
  if (typeof document.querySelectorAll === "function") {
    document.querySelectorAll("[data-sb-layout]").forEach((btn) => {
      const isAct = Boolean(btn.dataset && btn.dataset.sbLayout === s.mode);
      if (btn.classList && typeof btn.classList.toggle === "function") btn.classList.toggle("active", isAct);
      if (typeof btn.setAttribute === "function") btn.setAttribute("aria-pressed", isAct ? "true" : "false");
    });
    document.querySelectorAll("[data-pane-action]").forEach((btn) => {
      if (!btn.dataset || btn.dataset.paneAction !== "collapse") return;
      const t = btn.dataset.paneTarget;
      const isCol = Boolean(s.collapsed && s.collapsed[t]);
      btn.textContent = isCol ? "+" : "−";
      if (typeof btn.setAttribute === "function") {
        btn.setAttribute("aria-expanded", isCol ? "false" : "true");
        btn.setAttribute("aria-label", `${isCol ? "Expand" : "Collapse"} ${t} pane`);
      }
    });
  }
  const focusAiBtn = document.getElementById("sb-focus-ai");
  if (focusAiBtn) {
    const f = s.focusedPane === "ai";
    if (focusAiBtn.classList && focusAiBtn.classList.toggle) focusAiBtn.classList.toggle("active", f);
    if (typeof focusAiBtn.setAttribute === "function") focusAiBtn.setAttribute("aria-pressed", f ? "true" : "false");
  }
  const focusTelBtn = document.getElementById("sb-focus-tel");
  if (focusTelBtn) {
    const f = s.focusedPane === "telemetry";
    if (focusTelBtn.classList && focusTelBtn.classList.toggle) focusTelBtn.classList.toggle("active", f);
    if (typeof focusTelBtn.setAttribute === "function") focusTelBtn.setAttribute("aria-pressed", f ? "true" : "false");
  }
  const setSepVal = (id, v) => {
    const el = document.getElementById(id);
    if (el && typeof el.setAttribute === "function") el.setAttribute("aria-valuenow", String(v));
  };
  setSepVal("sb-split-ai", clampBoundary(s.aiH, 120, 760, 280));
  setSepVal("sb-split-tel", clampBoundary(s.telH, 90, 640, 220));
  setSepVal("sb-split-out", clampBoundary(s.outH, 64, 480, 130));
  setSepVal("sb-split-cols", clampBoundary(s.leftColPct, 28, 72, 54));
  const orderSig = JSON.stringify(s.order || {});
  const needsReorder = orderSig !== lastSbOrderSig;
  if (needsReorder) lastSbOrderSig = orderSig;
  for (const colKey of ["primary", "secondary"]) {
    const colEl = document.getElementById(`sb-col-${colKey}`);
    const orderList = (s.order && Array.isArray(s.order[colKey])) ? s.order[colKey] : [];
    for (const paneId of orderList) {
      const paneEl = document.getElementById(`sb-pane-${paneId}`);
      if (!paneEl) continue;
      if (needsReorder && colEl && typeof colEl.appendChild === "function") {
        try { colEl.appendChild(paneEl); } catch (_) {}
      }
      if (paneEl.classList && typeof paneEl.classList.toggle === "function") {
        paneEl.classList.toggle("collapsed", Boolean(s.collapsed && s.collapsed[paneId]));
        paneEl.classList.toggle("focused", s.focusedPane === paneId);
      }
    }
  }
  return arrange;
}

function setSidebarPreset(mode) {
  sbLayoutState.mode = mode;
  sbLayoutState.focusedPane = "";
  if (mode === "ai_focus") {
    sbLayoutState.collapsed = { ...sbLayoutState.collapsed, ai: false, heal: true, output: true };
    sbLayoutState.aiH = 420;
  } else if (mode === "debug") {
    sbLayoutState.collapsed = { ...sbLayoutState.collapsed, heal: false, telemetry: false, output: false, net: false, vitals: false };
    sbLayoutState.aiH = 180;
    sbLayoutState.telH = 260;
    sbLayoutState.outH = 160;
  } else if (mode === "split") {
    sbLayoutState.collapsed = {};
  }
  saveSidebarLayout(sbLayoutState);
  return applySidebarLayout(sbLayoutState);
}

function resetSidebarLayout() {
  sbLayoutState = {
    ...SB_LAYOUT_DEFAULTS,
    collapsed: { ...SB_LAYOUT_DEFAULTS.collapsed },
    order: {
      primary: SB_LAYOUT_DEFAULTS.order.primary.slice(),
      secondary: SB_LAYOUT_DEFAULTS.order.secondary.slice(),
    },
  };
  saveSidebarLayout(sbLayoutState);
  return applySidebarLayout(sbLayoutState);
}

function cycleSidebarDensity() {
  const curIdx = SB_DENSITY_ORDER.indexOf(sbLayoutState.density);
  const nextDensity = SB_DENSITY_ORDER[(curIdx + 1) % SB_DENSITY_ORDER.length];
  sbLayoutState.density = nextDensity;
  saveSidebarLayout(sbLayoutState);
  applySidebarLayout(sbLayoutState);
  return nextDensity;
}

function getSidebarPageUrl() {
  if (typeof browser !== "undefined" && browser && browser.runtime && typeof browser.runtime.getURL === "function") {
    return browser.runtime.getURL("sidebar.html");
  }
  return "sidebar.html";
}

function openSidebarWindow() {
  const url = `${getSidebarPageUrl()}?surface=popout`;
  if (typeof browser !== "undefined" && browser && browser.windows && typeof browser.windows.create === "function") {
    return browser.windows.create({ url, type: "popup", width: 1040, height: 780 });
  }
  if (typeof browser !== "undefined" && browser && browser.tabs && typeof browser.tabs.create === "function") {
    return browser.tabs.create({ url });
  }
  return undefined;
}

function openSidebarTab() {
  const url = `${getSidebarPageUrl()}?surface=tab`;
  if (typeof browser !== "undefined" && browser && browser.tabs && typeof browser.tabs.create === "function") {
    return browser.tabs.create({ url });
  }
  return undefined;
}

function attachHorizontalSplitter(id, stateKey, min, max, defaultVal) {
  const el = document.getElementById(id);
  if (!el || typeof el.addEventListener !== "function") return;
  el.addEventListener("pointerdown", (ev) => {
    ev.preventDefault();
    const startY = Number(ev.clientY || 0);
    const startVal = clampBoundary(sbLayoutState[stateKey], min, max, defaultVal);
    if (el.classList && el.classList.add) el.classList.add("dragging");
    if (typeof el.setPointerCapture === "function" && ev.pointerId !== undefined) {
      try { el.setPointerCapture(ev.pointerId); } catch (_) {}
    }
    const onMove = (mEv) => {
      if (ev.pointerId !== undefined && mEv.pointerId !== undefined && mEv.pointerId !== ev.pointerId) return;
      sbLayoutState[stateKey] = clampBoundary(startVal + (Number(mEv.clientY || 0) - startY), min, max, defaultVal);
      applySidebarLayout(sbLayoutState);
    };
    const onUp = () => {
      if (el.classList && el.classList.remove) el.classList.remove("dragging");
      if (typeof el.releasePointerCapture === "function" && ev.pointerId !== undefined) {
        try { el.releasePointerCapture(ev.pointerId); } catch (_) {}
      }
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      }
      saveSidebarLayout(sbLayoutState);
    };
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    }
  });
  el.addEventListener("dblclick", () => {
    sbLayoutState[stateKey] = defaultVal;
    saveSidebarLayout(sbLayoutState);
    applySidebarLayout(sbLayoutState);
  });
  el.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowDown" || ev.key === "ArrowRight") {
      ev.preventDefault();
      sbLayoutState[stateKey] = clampBoundary(sbLayoutState[stateKey] + 24, min, max, defaultVal);
      saveSidebarLayout(sbLayoutState);
      applySidebarLayout(sbLayoutState);
    } else if (ev.key === "ArrowUp" || ev.key === "ArrowLeft") {
      ev.preventDefault();
      sbLayoutState[stateKey] = clampBoundary(sbLayoutState[stateKey] - 24, min, max, defaultVal);
      saveSidebarLayout(sbLayoutState);
      applySidebarLayout(sbLayoutState);
    } else if (ev.key === "Home" || ev.key === "Enter") {
      ev.preventDefault();
      sbLayoutState[stateKey] = defaultVal;
      saveSidebarLayout(sbLayoutState);
      applySidebarLayout(sbLayoutState);
    }
  });
}

function attachVerticalSplitter(id) {
  const el = document.getElementById(id);
  const bench = document.getElementById("sb-workbench");
  if (!el || typeof el.addEventListener !== "function") return;
  el.addEventListener("pointerdown", (ev) => {
    ev.preventDefault();
    const startX = Number(ev.clientX || 0);
    const startPct = clampBoundary(sbLayoutState.leftColPct, 28, 72, 54);
    const totalW = Math.max(300, Number((bench && bench.clientWidth) || (typeof window !== "undefined" && window.innerWidth) || 600));
    if (el.classList && el.classList.add) el.classList.add("dragging");
    if (typeof el.setPointerCapture === "function" && ev.pointerId !== undefined) {
      try { el.setPointerCapture(ev.pointerId); } catch (_) {}
    }
    const onMove = (mEv) => {
      if (ev.pointerId !== undefined && mEv.pointerId !== undefined && mEv.pointerId !== ev.pointerId) return;
      const deltaPct = ((Number(mEv.clientX || 0) - startX) / totalW) * 100;
      const maxPct = Math.max(28, Math.min(72, Math.floor(((totalW - 240) / totalW) * 100)));
      sbLayoutState.leftColPct = clampBoundary(startPct + deltaPct, 28, maxPct, 54);
      applySidebarLayout(sbLayoutState);
    };
    const onUp = () => {
      if (el.classList && el.classList.remove) el.classList.remove("dragging");
      if (typeof el.releasePointerCapture === "function" && ev.pointerId !== undefined) {
        try { el.releasePointerCapture(ev.pointerId); } catch (_) {}
      }
      if (typeof window !== "undefined" && typeof window.removeEventListener === "function") {
        window.removeEventListener("pointermove", onMove);
        window.removeEventListener("pointerup", onUp);
        window.removeEventListener("pointercancel", onUp);
      }
      saveSidebarLayout(sbLayoutState);
    };
    if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
      window.addEventListener("pointermove", onMove);
      window.addEventListener("pointerup", onUp);
      window.addEventListener("pointercancel", onUp);
    }
  });
  el.addEventListener("dblclick", () => {
    sbLayoutState.leftColPct = 54;
    saveSidebarLayout(sbLayoutState);
    applySidebarLayout(sbLayoutState);
  });
  el.addEventListener("keydown", (ev) => {
    if (ev.key === "ArrowRight") {
      ev.preventDefault();
      sbLayoutState.leftColPct = clampBoundary(sbLayoutState.leftColPct + 4, 28, 72, 54);
      saveSidebarLayout(sbLayoutState);
      applySidebarLayout(sbLayoutState);
    } else if (ev.key === "ArrowLeft") {
      ev.preventDefault();
      sbLayoutState.leftColPct = clampBoundary(sbLayoutState.leftColPct - 4, 28, 72, 54);
      saveSidebarLayout(sbLayoutState);
      applySidebarLayout(sbLayoutState);
    } else if (ev.key === "Home" || ev.key === "Enter") {
      ev.preventDefault();
      sbLayoutState.leftColPct = 54;
      saveSidebarLayout(sbLayoutState);
      applySidebarLayout(sbLayoutState);
    }
  });
}

function initSidebarLayout() {
  applySurfaceBadge();
  applySidebarLayout(sbLayoutState);
  sbOn("sb-target-tab", "change", (ev) => {
    const val = ev && ev.target ? String(ev.target.value || "").trim() : "";
    const parsed = val ? Number(val) : NaN;
    sbTargetTabId = Number.isInteger(parsed) && parsed > 0 ? parsed : null;
  });
  sbOn("sb-target-refresh", "click", refreshSbTargetTabs);
  refreshSbTargetTabs().catch(() => {});
  if (typeof document.querySelectorAll === "function") {
    document.querySelectorAll("[data-sb-layout]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (btn.dataset && btn.dataset.sbLayout) setSidebarPreset(btn.dataset.sbLayout);
      });
    });
    document.querySelectorAll("[data-pane-action]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const act = btn.dataset && btn.dataset.paneAction;
        const target = btn.dataset && btn.dataset.paneTarget;
        if (!act || !target) return;
        if (act === "collapse") {
          sbLayoutState.collapsed[target] = !sbLayoutState.collapsed[target];
        } else if (act === "up" || act === "down") {
          for (const colKey of ["primary", "secondary"]) {
            const arr = sbLayoutState.order[colKey];
            const idx = Array.isArray(arr) ? arr.indexOf(target) : -1;
            if (idx < 0) continue;
            const swapIdx = act === "up" ? idx - 1 : idx + 1;
            if (swapIdx >= 0 && swapIdx < arr.length) {
              const tmp = arr[idx];
              arr[idx] = arr[swapIdx];
              arr[swapIdx] = tmp;
            }
            break;
          }
        }
        saveSidebarLayout(sbLayoutState);
        applySidebarLayout(sbLayoutState);
      });
    });
  }
  sbOn("sb-layout-reset", "click", resetSidebarLayout);
  sbOn("sb-density-btn", "click", cycleSidebarDensity);
  sbOn("sb-popout-win", "click", openSidebarWindow);
  sbOn("sb-open-tab", "click", openSidebarTab);
  sbOn("sb-focus-ai", "click", () => {
    sbLayoutState.focusedPane = sbLayoutState.focusedPane === "ai" ? "" : "ai";
    sbLayoutState.collapsed.ai = false;
    saveSidebarLayout(sbLayoutState);
    applySidebarLayout(sbLayoutState);
    const p = document.getElementById("sb-pane-ai");
    if (p && typeof p.scrollIntoView === "function") p.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });
  sbOn("sb-focus-tel", "click", () => {
    sbLayoutState.focusedPane = sbLayoutState.focusedPane === "telemetry" ? "" : "telemetry";
    sbLayoutState.collapsed.telemetry = false;
    saveSidebarLayout(sbLayoutState);
    applySidebarLayout(sbLayoutState);
    const p = document.getElementById("sb-pane-telemetry");
    if (p && typeof p.scrollIntoView === "function") p.scrollIntoView({ behavior: "smooth", block: "nearest" });
  });
  sbOn("sb-open-options", "click", () => {
    if (typeof browser !== "undefined" && browser.runtime && typeof browser.runtime.openOptionsPage === "function") {
      browser.runtime.openOptionsPage();
    } else if (typeof browser !== "undefined" && browser.tabs && browser.tabs.create) {
      const url = (browser.runtime && typeof browser.runtime.getURL === "function") ? browser.runtime.getURL("options.html") : "options.html";
      browser.tabs.create({ url });
    }
  });
  if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
    document.addEventListener("keydown", (ev) => {
      if (ev.key !== "Escape") return;
      if (sbAiInFlight) {
        ev.preventDefault();
        sbRun("ask_hagibis_cancel").then((res) => {
          if (!sbLocalAiInFlight && res && res.ok) {
            if (sbLiveStreamBubble && sbLiveStreamBubble.parentNode) sbLiveStreamBubble.parentNode.removeChild(sbLiveStreamBubble);
            sbLiveStreamBubble = null;
            sbLiveStreamBody = null;
            sbRemoteAiActive = false;
            refreshSbAiBusyUi();
            showSbToast("AI request stopped.");
          }
        }).catch(() => {});
        showSbToast("Cancelling AI request…");
      } else if (sbLayoutState.focusedPane) {
        ev.preventDefault();
        sbLayoutState.focusedPane = "";
        saveSidebarLayout(sbLayoutState);
        applySidebarLayout(sbLayoutState);
      }
    });
  }
  attachHorizontalSplitter("sb-split-ai", "aiH", 120, 760, 280);
  attachHorizontalSplitter("sb-split-tel", "telH", 90, 640, 220);
  attachHorizontalSplitter("sb-split-out", "outH", 64, 480, 130);
  attachVerticalSplitter("sb-split-cols");
  if (typeof window !== "undefined" && typeof window.addEventListener === "function") {
    window.addEventListener("resize", () => applySidebarLayout(sbLayoutState));
  }
  if (typeof ResizeObserver === "function" && typeof document !== "undefined" && document.body) {
    try {
      let roRaf = null;
      const ro = new ResizeObserver(() => {
        if (typeof requestAnimationFrame === "function") {
          if (roRaf !== null) return;
          roRaf = requestAnimationFrame(() => {
            roRaf = null;
            applySidebarLayout(sbLayoutState);
          });
        } else {
          applySidebarLayout(sbLayoutState);
        }
      });
      ro.observe(document.body);
    } catch (_) {}
  }
}

initSidebarLayout();

// === P0/P1/P2 Sidebar Parity Workbench & Push Streaming ===
let lastSbMacroSteps = [];
let lastSbAnswer = "";
let lastSbHitlId = "";
let sbPickedElement = null;

function formatSbMacroExport(steps, fmt) {
  const list = Array.isArray(steps) ? steps : [];
  if (fmt === "playwright") {
    const body = list.map((s) => {
      const sel = JSON.stringify(String(s.selector || ""));
      const kind = String(s.kind || s.type || "").toLowerCase();
      if (kind === "click") return `  await page.locator(${sel}).click();`;
      if (kind === "input" || kind === "change") return s.redacted ? `  // redacted ${sel}` : `  await page.locator(${sel}).fill(${JSON.stringify(String(s.value || ""))});`;
      if (kind === "submit") return `  await page.locator(${sel}).press('Enter');`;
      return `  // step: ${kind} ${sel}`;
    }).join("\n");
    return `import { test } from '@playwright/test';\n\ntest('hagibis macro', async ({ page }) => {\n${body}\n});\n`;
  }
  if (fmt === "python_unittest") {
    const stepItems = JSON.stringify(list.map((s) => ({
      kind: String(s.kind || s.type || "click"),
      selector: String(s.selector || ""),
      text: s.redacted ? "" : String(s.value || ""),
    })), null, 8);
    return `import json, time, unittest\nfrom bridge.ipc_bus import LocalIpcBus\n\nclass TestHagibisMacro(unittest.TestCase):\n    def test_flow(self):\n        steps = json.loads(${JSON.stringify(stepItems)})\n        bus = LocalIpcBus(ws_port=0)\n        bus.start_in_background()\n        try:\n            for i, step in enumerate(steps):\n                bus.publish_threadsafe("firefox.cmd.dispatch_synthetic_event", {"request_id": f"macro-{i}", "kind": step["kind"], "selector": step["selector"], "text": step["text"]}, source="unittest")\n                time.sleep(0.15)\n            self.assertEqual(len(steps), ${list.length})\n        finally:\n            bus.stop_background()\n`;
  }
  if (fmt === "hgb_cli") {
    return list.map((s) => {
      const payload = JSON.stringify({ kind: String(s.kind || "click"), selector: String(s.selector || ""), text: s.redacted ? "" : String(s.value || "") });
      return `hgb browser send --topic firefox.cmd.dispatch_synthetic_event --payload ${JSON.stringify(payload)}`;
    }).join("\n");
  }
  return JSON.stringify(list, null, 2);
}

function renderSbPickedChip(el) {
  sbPickedElement = el && el.selector ? el : null;
  const chip = document.getElementById("sb-picked-chip");
  const lbl = document.getElementById("sb-picked-label");
  if (!chip || !lbl) return;
  if (sbPickedElement) {
    lbl.textContent = `Picked: <${sbPickedElement.tag || "el"}> ${sbPickedElement.selector}`;
    chip.classList.add("visible");
  } else {
    chip.classList.remove("visible");
  }
}

function updateSbCtxEstimate() {
  const badge = document.getElementById("sb-ai-ctx-est");
  const modeEl = document.getElementById("sb-ai-ctx-mode");
  const chk = document.getElementById("sb-ai-context");
  if (!badge) return;
  const mode = (chk && !chk.checked) ? "off" : (modeEl ? modeEl.value : "balanced");
  const map = { off: "~0t", compact: "~350t", balanced: "~550t", full: "~800t" };
  badge.textContent = map[mode] || "~550t";
}
sbOn("sb-ai-ctx-mode", "change", updateSbCtxEstimate);
sbOn("sb-ai-context", "change", updateSbCtxEstimate);
updateSbCtxEstimate();

sbOn("sb-picked-ask", "click", () => {
  if (!sbPickedElement) return;
  submitSbPrompt(`Inspect picked element <${sbPickedElement.tag || "el"}> ${sbPickedElement.selector} for bugs, styling, and accessibility fixes.`);
});
sbOn("sb-picked-search", "click", async () => {
  if (!sbPickedElement) return;
  const q = sbPickedElement.id || sbPickedElement.selector || sbPickedElement.text || "";
  if (q) document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("ide_search", { query: q.slice(0, 80) }), null, 2).slice(0, 4000);
});
sbOn("sb-picked-clear", "click", async () => {
  await sbRun("clear_picked_element");
  renderSbPickedChip(null);
});

sbOn("sb-hmr", "click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("hmr_reload"), null, 2);
});
sbOn("sb-macro-replay", "click", async () => {
  if (!lastSbMacroSteps.length) {
    const fetched = await sbRun("macro_get");
    lastSbMacroSteps = (fetched && fetched.result && fetched.result.steps) || [];
  }
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("macro_replay", { steps: lastSbMacroSteps }), null, 2);
});
sbOn("sb-macro-export", "click", async () => {
  if (!lastSbMacroSteps.length) {
    const fetched = await sbRun("macro_get");
    lastSbMacroSteps = (fetched && fetched.result && fetched.result.steps) || [];
  }
  const fmtEl = document.getElementById("sb-macro-fmt");
  const fmt = fmtEl ? fmtEl.value : "json";
  document.getElementById("sb-output").textContent = formatSbMacroExport(lastSbMacroSteps, fmt);
});
sbOn("sb-kill-switch", "click", async () => {
  const btn = document.getElementById("sb-kill-switch");
  const nextEngaged = !sbKillSwitchEngaged;
  if (nextEngaged && !armSbConfirm(btn, "Confirm Halt?")) return;
  const res = await sbRun("ide_kill_switch", { engaged: nextEngaged });
  if (res && res.ok) syncSbKillSwitchUi(nextEngaged);
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  showSbToast(nextEngaged ? "Kill-switch engaged." : "Kill-switch released.", nextEngaged ? "err" : "ok");
});
sbOn("sb-open-cockpit", "click", () => {
  if (typeof browser !== "undefined" && browser.tabs && browser.tabs.create && isSbLoopbackUrl(sbCockpitUrl, true)) {
    browser.tabs.create({ url: sbCockpitUrl });
  }
});
sbOn("sb-open-ide", "click", () => {
  if (typeof browser !== "undefined" && browser.tabs && browser.tabs.create && isSbLoopbackUrl(sbIdeUrl, false)) {
    browser.tabs.create({ url: sbIdeUrl });
  }
});
sbOn("sb-preset-audit", "click", () => submitSbPrompt("Audit this page for accessibility, security, and performance issues."));
sbOn("sb-preset-plan", "click", () => submitSbPrompt("Provide a minimal JSON array agent plan (click/input/scroll/highlight) to test this page."));
sbOn("sb-ai-copy", "click", async () => {
  const txt = lastSbAnswer || (document.getElementById("sb-ai-log") ? document.getElementById("sb-ai-log").textContent : "");
  if (!String(txt || "").trim()) { showSbToast("No AI output to copy.", "err"); return; }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(String(txt));
      showSbToast("AI output copied.", "ok");
    } else {
      showSbToast("Clipboard unavailable.", "err");
    }
  } catch (err) {
    showSbToast(`Copy failed: ${err}`, "err");
  }
});

async function refreshSbFailedRequests() {
  const list = document.getElementById("sb-failed-list");
  if (!list) return;
  const res = await sbRun("failed_requests_list");
  list.textContent = "";
  const items = res && Array.isArray(res.items) ? res.items : [];
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No failed requests captured.";
    list.appendChild(empty);
    return;
  }
  items.slice(0, 12).forEach((f) => {
    const row = document.createElement("div");
    row.className = "failed-req-item";
    const meta = document.createElement("div");
    meta.textContent = `${f.method} ${f.status || "ERR"} • ${f.url}`;
    const acts = document.createElement("div");
    acts.className = "inline-actions";
    const curlBtn = document.createElement("button");
    curlBtn.type = "button"; curlBtn.className = "ai-code-btn"; curlBtn.textContent = "Copy curl";
    curlBtn.addEventListener("click", async () => {
      const safeMethod = /^[A-Z]+$/.test(String(f.method || "").toUpperCase()) ? String(f.method).toUpperCase() : "GET";
      const safeUrl = "'" + String(f.url || "").replace(/'/g, "'\\''") + "'";
      const cmd = `curl -i -X ${safeMethod} ${safeUrl}`;
      try { if (navigator.clipboard && navigator.clipboard.writeText) await navigator.clipboard.writeText(cmd); } catch (_) {}
      document.getElementById("sb-output").textContent = cmd;
    });
    const mockBtn = document.createElement("button");
    mockBtn.type = "button"; mockBtn.className = "ai-code-btn"; mockBtn.textContent = "Mock 200";
    mockBtn.addEventListener("click", async () => {
      let pat = f.url;
      try {
        const pn = new URL(f.url).pathname;
        pat = (pn && pn !== "/") ? pn : f.url;
      } catch (_) {}
      document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("set_network_mock", { mock: { url_pattern: pat, status: 200, headers: { "Content-Type": "application/json" }, body: '{"ok":true,"mocked":true}' } }), null, 2);
    });
    acts.appendChild(curlBtn); acts.appendChild(mockBtn);
    row.appendChild(meta); row.appendChild(acts);
    list.appendChild(row);
  });
}
sbOn("sb-failed-refresh", "click", refreshSbFailedRequests);
sbOn("sb-failed-clear", "click", async () => { await sbRun("clear_failed_requests"); await refreshSbFailedRequests(); });
sbOn("sb-mock-add", "click", async () => {
  const pat = (document.getElementById("sb-mock-pat") || {}).value || "";
  if (!pat.trim()) return;
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("set_network_mock", { mock: { url_pattern: pat.trim(), status: 200, headers: { "Content-Type": "application/json" }, body: '{"ok":true,"mocked":true}' } }), null, 2);
});
sbOn("sb-mock-clear", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("clear_network_mocks"), null, 2); });
sbOn("sb-necko-add", "click", async () => {
  const pat = (document.getElementById("sb-necko-pat") || {}).value || "";
  if (!pat.trim()) return;
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("net_rule_add", { url_pattern: pat.trim(), block: true }), null, 2);
});
sbOn("sb-necko-clear", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("net_rule_clear"), null, 2); });

sbOn("sb-vitals-run", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("web_vitals"), null, 2); });
sbOn("sb-overflow-run", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("layout_overflow_check"), null, 2); });
sbOn("sb-vp-mobile", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("viewport_preset", { preset: "mobile" }), null, 2); });
sbOn("sb-vp-tablet", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("viewport_preset", { preset: "tablet" }), null, 2); });
sbOn("sb-vp-desktop", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("viewport_preset", { preset: "desktop" }), null, 2); });
sbOn("sb-ports-scan", "click", async () => {
  const bar = document.getElementById("sb-ports-bar");
  const btn = document.getElementById("sb-ports-scan");
  if (bar) bar.textContent = "Scanning loopback ports...";
  if (btn) btn.disabled = true;
  try {
    const res = await sbRun("scan_dev_servers");
    if (!bar) return;
    bar.textContent = "";
    const servers = res && Array.isArray(res.servers) ? res.servers : [];
    if (!servers.length) {
      bar.textContent = "No dev servers detected.";
      return;
    }
    servers.forEach((s) => {
      const chip = document.createElement("button");
      chip.type = "button";
      chip.className = s.up ? "port-chip up" : "port-chip";
      chip.textContent = `:${s.port}${s.up ? " UP" : ""}`;
      chip.addEventListener("click", () => {
        if (browser && browser.tabs && browser.tabs.create && isSbLoopbackUrl(s.url, true)) {
          browser.tabs.create({ url: s.url });
        }
      });
      bar.appendChild(chip);
    });
  } finally {
    if (btn) btn.disabled = false;
  }
});

sbOn("sb-snap-save", "click", async () => {
  const name = ((document.getElementById("sb-snap-name") || {}).value || "").trim();
  if (!name) { showSbToast("Enter snapshot name.", "err"); return; }
  const res = await sbRun("dev_snapshot_save", { name });
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  showSbToast(res && res.ok ? `Saved "${name}".` : "Snapshot save failed.", res && res.ok ? "ok" : "err");
});
sbOn("sb-snap-load", "click", async () => {
  const name = ((document.getElementById("sb-snap-name") || {}).value || "").trim();
  if (!name) { showSbToast("Enter snapshot name.", "err"); return; }
  const res = await sbRun("dev_snapshot_load", { name });
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  showSbToast(res && res.ok ? `Loaded "${name}".` : "Snapshot load failed.", res && res.ok ? "ok" : "err");
});
sbOn("sb-snap-del", "click", async () => {
  const name = ((document.getElementById("sb-snap-name") || {}).value || "").trim();
  if (!name) { showSbToast("Enter snapshot name.", "err"); return; }
  if (!armSbConfirm(document.getElementById("sb-snap-del"), "Confirm Del?")) return;
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("dev_snapshot_delete", { name }), null, 2);
});
sbOn("sb-snap-list", "click", async () => {
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("dev_snapshot_list"), null, 2);
});

async function refreshSbProcTree() {
  const list = document.getElementById("sb-proc-list");
  const res = await sbRun("firefox_proc_list");
  const data = (res && res.result) || res;
  const procs = data && Array.isArray(data.processes) ? data.processes : [];
  if (!list) return;
  list.textContent = "";
  if (!procs.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = res && res.ok === false ? `Proc error: ${res.error || "offline"}` : "No processes returned.";
    list.appendChild(empty);
    return;
  }
  procs.slice(0, 12).forEach((pr) => {
    const row = document.createElement("div");
    row.className = "tab-item";
    const lbl = document.createElement("span");
    lbl.className = "tab-item-title";
    lbl.textContent = `PID ${pr.pid} ${pr.role || pr.type || ""} ${pr.rss_mb || pr.pss_mb || "?"}MB`;
    const acts = document.createElement("div");
    acts.className = "inline-actions";
    const niceBtn = document.createElement("button");
    niceBtn.type = "button"; niceBtn.className = "ai-code-btn"; niceBtn.textContent = "Nice";
    niceBtn.addEventListener("click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("firefox_proc_nice", { pid: pr.pid, nice: 15 }), null, 2); });
    const killBtn = document.createElement("button");
    killBtn.type = "button"; killBtn.className = "ai-code-btn"; killBtn.textContent = "Kill";
    killBtn.disabled = !pr.safe_to_terminate;
    if (!pr.safe_to_terminate) killBtn.title = "Protected Firefox process";
    killBtn.addEventListener("click", async () => {
      if (!pr.safe_to_terminate) return;
      if (!armSbConfirm(killBtn, "Confirm?")) return;
      document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("firefox_proc_terminate", { pid: pr.pid }), null, 2);
      refreshSbProcTree().catch(() => {});
    });
    acts.appendChild(niceBtn); acts.appendChild(killBtn);
    row.appendChild(lbl); row.appendChild(acts);
    list.appendChild(row);
  });
}
sbOn("sb-proc-tree-btn", "click", refreshSbProcTree);
sbOn("sb-mem-pressure-btn", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("firefox_mem_pressure"), null, 2); });
sbOn("sb-addon-list-btn", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("addon_list"), null, 2).slice(0, 4000); });
sbOn("sb-privacy-btn", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("privacy_get"), null, 2); });
sbOn("sb-tab-reload", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("tab_reload", { bypass_cache: true }), null, 2); });
sbOn("sb-tab-pin", "click", async () => {
  const tl = await sbRun("tab_list", {});
  const cur = (tl && Array.isArray(tl.tabs)) ? tl.tabs.find((t) => sbTargetTabId !== null ? t.id === sbTargetTabId : t.active) : null;
  const nextPin = !(cur && cur.pinned);
  const res = await sbRun("tab_pin", { pinned: nextPin });
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  if (res && res.ok) showSbToast(nextPin ? "Tab pinned." : "Tab unpinned.", "ok");
  else showSbToast("Pin failed.", "err");
});
sbOn("sb-tab-mute", "click", async () => {
  const tl = await sbRun("tab_list", {});
  const cur = (tl && Array.isArray(tl.tabs)) ? tl.tabs.find((t) => sbTargetTabId !== null ? t.id === sbTargetTabId : t.active) : null;
  const nextMute = !(cur && cur.mutedInfo && cur.mutedInfo.muted);
  const res = await sbRun("tab_mute", { muted: nextMute });
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
  if (res && res.ok) showSbToast(nextMute ? "Tab muted." : "Tab unmuted.", "ok");
  else showSbToast("Mute failed.", "err");
});
sbOn("sb-tab-dup", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("tab_duplicate"), null, 2); });
sbOn("sb-tab-pdf", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("tab_save_pdf"), null, 2); });
sbOn("sb-proxy-add", "click", async () => {
  const h = ((document.getElementById("sb-proxy-host") || {}).value || "").trim();
  const u = ((document.getElementById("sb-proxy-url") || {}).value || "").trim();
  if (!h || !u) return;
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("proxy_rule_add", { host_pattern: h, proxy_url: u }), null, 2);
});
sbOn("sb-proxy-clear", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("proxy_rule_clear"), null, 2); });

sbOn("sb-ide-search-btn", "click", async () => {
  const q = ((document.getElementById("sb-ide-search-q") || {}).value || "").trim();
  document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("ide_search", { query: q }), null, 2).slice(0, 4000);
});
sbOn("sb-ide-rca-btn", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("ide_rca"), null, 2).slice(0, 4000); });
sbOn("sb-ide-tests-btn", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("ide_run_tests"), null, 2).slice(0, 4000); });
sbOn("sb-ide-cp-btn", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("ide_checkpoints", { op: "list" }), null, 2).slice(0, 4000); });
sbOn("sb-inbox-btn", "click", async () => { document.getElementById("sb-output").textContent = JSON.stringify(await sbRun("browser_inbox_list"), null, 2).slice(0, 4000); });
async function refreshSbHitl() {
  const res = await sbRun("ide_hitl_pending");
  const pending = res && res.ide_hitl && Array.isArray(res.ide_hitl.pending) ? res.ide_hitl.pending : [];
  lastSbHitlId = (pending[0] && pending[0].id) ? String(pending[0].id) : "";
  const aBtn = document.getElementById("sb-hitl-approve");
  const dBtn = document.getElementById("sb-hitl-deny");
  if (aBtn) aBtn.disabled = !lastSbHitlId;
  if (dBtn) dBtn.disabled = !lastSbHitlId;
  document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2).slice(0, 4000);
}
sbOn("sb-hitl-refresh", "click", refreshSbHitl);
sbOn("sb-hitl-approve", "click", async () => {
  if (!lastSbHitlId) { showSbToast("No pending HITL request.", "err"); return; }
  const aBtn = document.getElementById("sb-hitl-approve");
  const dBtn = document.getElementById("sb-hitl-deny");
  if (!armSbConfirm(aBtn, "Confirm Approve?")) return;
  if (aBtn) aBtn.disabled = true;
  if (dBtn) dBtn.disabled = true;
  try {
    const res = await sbRun("ide_hitl_decide", { id: lastSbHitlId, decision: "approve" });
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
    showSbToast(res && res.ok ? "HITL approved." : "HITL approve failed.", res && res.ok ? "ok" : "err");
  } finally {
    lastSbHitlId = "";
    refreshSbHitl().catch(() => {});
  }
});
sbOn("sb-hitl-deny", "click", async () => {
  if (!lastSbHitlId) { showSbToast("No pending HITL request.", "err"); return; }
  const aBtn = document.getElementById("sb-hitl-approve");
  const dBtn = document.getElementById("sb-hitl-deny");
  if (!armSbConfirm(dBtn, "Confirm Deny?")) return;
  if (aBtn) aBtn.disabled = true;
  if (dBtn) dBtn.disabled = true;
  try {
    const res = await sbRun("ide_hitl_decide", { id: lastSbHitlId, decision: "deny" });
    document.getElementById("sb-output").textContent = JSON.stringify(res, null, 2);
    showSbToast(res && res.ok ? "HITL denied." : "HITL deny failed.", res && res.ok ? "ok" : "err");
  } finally {
    lastSbHitlId = "";
    refreshSbHitl().catch(() => {});
  }
});

// Hydrate Kill-Switch state silently on sidebar init
sbRun("ide_status").then((res) => {
  const engaged = res && res.ok
    ? (typeof res.kill_switch_engaged === "boolean"
      ? res.kill_switch_engaged
      : (res.data && res.data.alignment && typeof res.data.alignment.kill_switch_engaged === "boolean"
        ? res.data.alignment.kill_switch_engaged
        : (res.data && typeof res.data.kill_switch_engaged === "boolean" ? res.data.kill_switch_engaged : null)))
    : null;
  if (engaged !== null) syncSbKillSwitchUi(engaged);
}).catch(() => {});

if (typeof browser !== "undefined" && browser.runtime && typeof browser.runtime.connect === "function") {
  try {
    const sbPort = browser.runtime.connect({ name: "hagibis_ui_stream" });
    if (sbPort && sbPort.onMessage && typeof sbPort.onMessage.addListener === "function") {
      sbPort.onMessage.addListener((ev) => {
        if (!ev || typeof ev !== "object") return;
        if (ev.type === "picked_element") renderSbPickedChip(ev.element);
        if (ev.type === "snapshot" && ev.last_picked_element) renderSbPickedChip(ev.last_picked_element);
        if (ev.type === "kill_switch" && typeof ev.engaged === "boolean") syncSbKillSwitchUi(ev.engaged);
        if (ev.type === "settings_updated" && ev.settings) {
          if (ev.settings.aiBackend === "workspace_agent" || ev.settings.aiBackend === "ollama") {
            const bEl = document.getElementById("sb-ai-backend");
            if (bEl) bEl.value = ev.settings.aiBackend;
          }
          if (Array.isArray(ev.settings.promptSnippets)) {
            const bar = document.getElementById("sb-custom-snippets");
            if (bar) {
              bar.textContent = "";
              ev.settings.promptSnippets.forEach((sn) => {
                if (!sn || !sn.name || !sn.prompt) return;
                const b = document.createElement("button");
                b.type = "button";
                b.className = "btn preset-btn";
                b.textContent = sn.name;
                b.addEventListener("click", () => submitSbPrompt(sn.prompt));
                bar.appendChild(b);
              });
            }
          }
        }
        if (ev.type === "ram_pressure" && ev.pressure) {
          const advice = String(ev.pressure.recommendation || ev.pressure.advice || "ok");
          if (advice !== "ok") {
            const out = document.getElementById("sb-output");
            if (out) out.textContent = `RAM Watchdog: ${JSON.stringify(ev.pressure)}`;
          }
        }
        if (ev.type === "ai_stream" && ev.stream && ev.stream.active) {
          if (sbLocalAiInFlight && activeSbThinkingBody && ev.stream.text) {
            activeSbHasStreamedText = true;
            activeSbThinkingBody.textContent = `${ev.stream.text}\n\n... (streaming)`;
          } else if (!sbLocalAiInFlight) {
            sbRemoteAiActive = true;
            refreshSbAiBusyUi();
            if (sbLiveStreamBody && ev.stream.text) {
              sbLiveStreamBody.textContent = `${ev.stream.text}\n\n... (streaming)`;
            }
          }
        }
        if (ev.type === "ai_stream" && ev.stream && !ev.stream.active && !sbLocalAiInFlight) {
          if (sbLiveStreamBubble && sbLiveStreamBubble.parentNode) sbLiveStreamBubble.parentNode.removeChild(sbLiveStreamBubble);
          sbLiveStreamBubble = null;
          sbLiveStreamBody = null;
          sbRemoteAiActive = false;
          refreshSbAiBusyUi();
          poll().catch(() => {});
        }
      });
    }
  } catch (_) {}
}
