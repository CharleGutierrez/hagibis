"use strict";

const PIPELINE_STAGES = [
  "L1", "L2", "L3", "L4", "L5", "L6", "L7", "L8",
  "L9", "L10", "L11", "L12", "L13", "L14", "L15", "L16",
];
let currentIdeUrl = "http://127.0.0.1:4173";
let currentCockpitUrl = "http://127.0.0.1:8998/cockpit";
let lastMacroSteps = [];
let killSwitchEngaged = false;
let animRunning = false;
let animCancel = false;
let selectedModelId = "";
let lastAiAnswer = "";
let lastContainerId = "";
let aiInFlight = false;
let localAiInFlight = false;
let remoteAiActive = false;
let activeThinkingBody = null;
let activeThinkingModel = "auto";
let activeThinkingStart = 0;
let activeHasStreamedText = false;
let lastRenderedAiHistoryVersion = -1;
let lastRenderedAiErrorTs = 0;
let liveStreamBubble = null;
let liveStreamBody = null;
let didAutoFocusAiTab = false;
let popupSettingsHydrated = false;
let popupToastTimer = null;
const popupArmedButtons = new WeakMap();

function announcePopup(msg) {
  const el = document.getElementById("popup-live-status");
  if (el) el.textContent = String(msg || "");
}

function showPopupToast(msg, kind) {
  const el = document.getElementById("popup-toast");
  if (el) {
    el.textContent = String(msg || "");
    el.className = kind === "err" ? "toast-bar err" : (kind === "ok" ? "toast-bar ok" : "toast-bar");
    if (popupToastTimer !== null) clearTimeout(popupToastTimer);
    popupToastTimer = setTimeout(() => {
      if (el.textContent === String(msg || "")) el.textContent = "";
    }, 3500);
  }
  announcePopup(msg);
}

function armPopupConfirm(btn, armedLabel) {
  if (!btn) return true;
  const entry = popupArmedButtons.get(btn);
  if (entry) {
    clearTimeout(entry.timer);
    popupArmedButtons.delete(btn);
    btn.textContent = entry.orig;
    if (btn.classList && btn.classList.remove) btn.classList.remove("confirm-armed");
    return true;
  }
  const orig = btn.textContent;
  btn.textContent = armedLabel || "Confirm?";
  if (btn.classList && btn.classList.add) btn.classList.add("confirm-armed");
  announcePopup(`Press again to confirm ${orig}`);
  const timer = setTimeout(() => {
    popupArmedButtons.delete(btn);
    btn.textContent = orig;
    if (btn.classList && btn.classList.remove) btn.classList.remove("confirm-armed");
  }, 3500);
  popupArmedButtons.set(btn, { orig, timer });
  return false;
}

function isPopupNearBottom(el) {
  if (!el || typeof el.scrollHeight !== "number" || typeof el.scrollTop !== "number" || typeof el.clientHeight !== "number") {
    return true;
  }
  return (el.scrollHeight - el.scrollTop - el.clientHeight) < 48;
}

function activatePopupTab(target) {
  if (!target) return;
  document.querySelectorAll(".tab-btn").forEach((b) => {
    const active = Boolean(b.dataset && b.dataset.tab === target);
    b.classList.toggle("active", active);
    if (typeof b.setAttribute === "function") {
      b.setAttribute("aria-selected", active ? "true" : "false");
      b.setAttribute("tabindex", active ? "0" : "-1");
    }
  });
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === `panel-${target}`));
  try {
    if (typeof localStorage !== "undefined" && localStorage && typeof localStorage.setItem === "function") {
      localStorage.setItem("hagibis_popup_active_tab", target);
    }
  } catch (_) {}
}

function syncRemoteAiState(st) {
  if (!st || typeof st !== "object") return;
  const stream = st.ai_stream && typeof st.ai_stream === "object" ? st.ai_stream : null;
  if (!didAutoFocusAiTab && stream && stream.active) {
    activatePopupTab("telemetry");
    didAutoFocusAiTab = true;
  }
  if (!localAiInFlight && typeof st.ai_history_version === "number" && st.ai_history_version !== lastRenderedAiHistoryVersion) {
    lastRenderedAiHistoryVersion = st.ai_history_version;
    browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "ai_chat_history", params: {} })
      .then((res) => {
        if (res && res.ok && Array.isArray(res.history)) {
          renderAiChatLog(res.history);
          if (liveStreamBubble) {
            const box = document.getElementById("ai-chat-log");
            if (box) box.appendChild(liveStreamBubble);
          }
        }
      }).catch(() => {});
  }
  if (!localAiInFlight) {
    const box = document.getElementById("ai-chat-log");
    if (stream && stream.active) {
      remoteAiActive = true;
      refreshAiBusyUi();
      if (box) {
        if (!liveStreamBubble) {
          liveStreamBubble = document.createElement("div");
          liveStreamBubble.className = "ai-msg ai-assistant";
          const meta = document.createElement("div");
          meta.className = "ai-meta";
          meta.textContent = `HAGIBIS • ${stream.model || "ai"} (running in background)`;
          liveStreamBody = document.createElement("div");
          liveStreamBody.className = "ai-text";
          liveStreamBubble.appendChild(meta);
          liveStreamBubble.appendChild(liveStreamBody);
          box.appendChild(liveStreamBubble);
        }
        const secs = stream.started_ms ? Math.floor((Date.now() - stream.started_ms) / 1000) : 0;
        if (stream.text) {
          liveStreamBody.textContent = `${stream.text}\n\n... (${secs}s)`;
        } else if (stream.thinking_chars > 0) {
          liveStreamBody.textContent = `Thinking with ${stream.model || "ai"}... ${secs}s (${stream.thinking_chars} reasoning chars)`;
        } else {
          const pTxt = stream.prompt ? ` for "${String(stream.prompt).slice(0, 60)}"` : "";
          liveStreamBody.textContent = `Generating with ${stream.model || "ai"}${pTxt}... ${secs}s`;
        }
        box.scrollTop = box.scrollHeight;
      }
    } else {
      if (liveStreamBubble && liveStreamBubble.parentNode) liveStreamBubble.parentNode.removeChild(liveStreamBubble);
      liveStreamBubble = null;
      liveStreamBody = null;
      if (remoteAiActive || aiInFlight) {
        remoteAiActive = false;
        refreshAiBusyUi();
      }
    }
    const lastErr = st.ai_last_error && typeof st.ai_last_error === "object" ? st.ai_last_error : null;
    if (lastErr && lastErr.ts_ms && lastErr.ts_ms > lastRenderedAiErrorTs) {
      lastRenderedAiErrorTs = lastErr.ts_ms;
      const metaLabel = lastErr.timed_out ? "AI TIMED OUT" : (lastErr.cancelled ? "AI CANCELLED" : "AI ERROR");
      appendAiBubble("error", `${lastErr.error || "request_failed"}${lastErr.hint ? `\n${lastErr.hint}` : ""}`, metaLabel);
    }
  }
}

function formatModelOptionLabel(m) {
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

function setAiBusyState(busy) {
  aiInFlight = Boolean(busy);
  const askBtn = document.getElementById("btn-ask-hagibis");
  if (askBtn) {
    askBtn.disabled = aiInFlight;
    askBtn.textContent = aiInFlight ? "Thinking..." : "Ask";
  }
  const stopBtn = document.getElementById("btn-ai-cancel");
  if (stopBtn) {
    stopBtn.disabled = !aiInFlight;
    if (stopBtn.classList && stopBtn.classList.toggle) stopBtn.classList.toggle("danger", aiInFlight);
  }
  for (const pid of ["btn-ai-preset-summary", "btn-ai-preset-fix", "btn-ai-preset-audit", "btn-ai-preset-plan"]) {
    const el = document.getElementById(pid);
    if (el) el.disabled = aiInFlight;
  }
}

function refreshAiBusyUi() {
  setAiBusyState(localAiInFlight || remoteAiActive);
}

function appendInlineFormatted(parent, text) {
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

function renderFormattedAiText(container, rawText) {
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
            const r = await runAction("css_insert", { css: cleanCode });
            if (r && r.ok) { applied = true; cssBtn.textContent = "Revert CSS"; }
          } else {
            const r = await runAction("css_remove", { css: cleanCode });
            if (r && r.ok) { applied = false; cssBtn.textContent = "Preview CSS"; }
          }
        });
        acts.appendChild(cssBtn);
      } else if (lang === "js" || lang === "javascript") {
        const runBtn = document.createElement("button");
        runBtn.type = "button";
        runBtn.className = "ai-code-btn";
        runBtn.textContent = "Run in Tab";
        runBtn.addEventListener("click", () => { runAction("exec_script", { world: "MAIN", code: cleanCode }); });
        acts.appendChild(runBtn);
      } else if (lang === "json") {
        try {
          const parsed = JSON.parse(cleanCode);
          if (Array.isArray(parsed) && parsed.length > 0 && parsed[0] && (parsed[0].action || parsed[0].kind)) {
            const dryBtn = document.createElement("button");
            dryBtn.type = "button";
            dryBtn.className = "ai-code-btn";
            dryBtn.textContent = "Dry-Run";
            dryBtn.addEventListener("click", () => { runAction("run_agent_steps", { steps: parsed, dry_run: true }); });
            const execBtn = document.createElement("button");
            execBtn.type = "button";
            execBtn.className = "ai-code-btn";
            execBtn.textContent = "Run Plan";
            execBtn.addEventListener("click", () => { runAction("run_agent_steps", { steps: parsed, dry_run: false }); });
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
        appendInlineFormatted(h, hMatch[1]);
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
        appendInlineFormatted(li, ulMatch[1]);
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
        appendInlineFormatted(li, olMatch[1]);
        listEl.appendChild(li);
        continue;
      }
      flushList();
      const p = document.createElement("p");
      p.className = "ai-p";
      appendInlineFormatted(p, rawLine);
      container.appendChild(p);
    }
    flushList();
  }
}

function renderAiChatLog(history) {
  const box = document.getElementById("ai-chat-log");
  if (!box) return;
  box.textContent = "";
  const items = Array.isArray(history) ? history : [];
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "Ask anything about the active tab — page Markdown, Semantic DOM & errors attach automatically.";
    box.appendChild(empty);
    return;
  }
  items.slice(-12).forEach((m) => {
    const bubble = document.createElement("div");
    bubble.className = m.role === "user" ? "ai-msg ai-user" : "ai-msg ai-assistant";
    const meta = document.createElement("div");
    meta.className = "ai-meta";
    meta.textContent = m.role === "user" ? "YOU" : `HAGIBIS${m.model ? ` • ${m.model}` : ""}`;
    const body = document.createElement("div");
    body.className = "ai-text";
    if (m.role === "assistant") {
      renderFormattedAiText(body, String(m.content || ""));
    } else {
      body.textContent = String(m.content || "");
    }
    bubble.appendChild(meta);
    bubble.appendChild(body);
    box.appendChild(bubble);
    if (m.role === "assistant" && m.content) lastAiAnswer = String(m.content);
  });
  box.scrollTop = box.scrollHeight;
}

function appendAiBubble(role, text, metaLabel) {
  const box = document.getElementById("ai-chat-log");
  if (!box) return;
  const bubble = document.createElement("div");
  bubble.className = role === "user" ? "ai-msg ai-user" : (role === "error" ? "ai-msg ai-error" : "ai-msg ai-assistant");
  const meta = document.createElement("div");
  meta.className = "ai-meta";
  meta.textContent = metaLabel || (role === "user" ? "YOU" : (role === "error" ? "ERROR" : "HAGIBIS"));
  const body = document.createElement("div");
  body.className = "ai-text";
  if (role === "assistant") {
    renderFormattedAiText(body, String(text || ""));
  } else {
    body.textContent = String(text || "");
  }
  bubble.appendChild(meta);
  bubble.appendChild(body);
  box.appendChild(bubble);
  if (role === "assistant") {
    box.scrollTop = Math.max(0, (bubble.offsetTop || 0) - 8);
  } else {
    box.scrollTop = box.scrollHeight;
  }
}

async function submitAiPrompt(promptText) {
  if (localAiInFlight || remoteAiActive) return;
  const prompt = String(promptText || "").trim();
  if (!prompt) return;
  const input = document.getElementById("input-ai-prompt");
  if (input) input.value = "";
  const sel = document.getElementById("select-ai-model");
  const model = sel && sel.value ? sel.value : selectedModelId;
  const ctxChk = document.getElementById("chk-ai-context");
  const ctxModeSel = document.getElementById("select-ai-ctx-mode");
  const cmpSel = document.getElementById("select-ai-compare-tab");
  const backendEl = document.getElementById("select-ai-backend");
  const backend = backendEl ? backendEl.value : undefined;
  const contextMode = ctxChk && !ctxChk.checked ? "off" : (ctxModeSel ? ctxModeSel.value : "balanced");
  const includeContext = contextMode !== "off";
  const compareTabId = cmpSel && cmpSel.value ? Number(cmpSel.value) : undefined;
  appendAiBubble("user", prompt, "YOU");

  const box = document.getElementById("ai-chat-log");
  let thinkingBubble = null;
  let thinkingTimer = null;
  const startedAt = Date.now();
  const modelLabel = model || "auto";
  activeThinkingModel = modelLabel;
  activeThinkingStart = startedAt;
  activeHasStreamedText = false;
  if (box) {
    thinkingBubble = document.createElement("div");
    thinkingBubble.className = "ai-msg ai-assistant";
    const tMeta = document.createElement("div");
    tMeta.className = "ai-meta";
    tMeta.textContent = "HAGIBIS";
    const tBody = document.createElement("div");
    tBody.className = "ai-text";
    tBody.textContent = `Thinking with ${modelLabel}... 0s`;
    activeThinkingBody = tBody;
    thinkingBubble.appendChild(tMeta);
    thinkingBubble.appendChild(tBody);
    box.appendChild(thinkingBubble);
    box.scrollTop = box.scrollHeight;
    thinkingTimer = setInterval(() => {
      if (activeHasStreamedText) return;
      const secs = Math.floor((Date.now() - startedAt) / 1000);
      tBody.textContent = `Thinking with ${modelLabel}... ${secs}s`;
    }, 1000);
  }
  localAiInFlight = true;
  refreshAiBusyUi();
  let res = null;
  try {
    res = await browser.runtime.sendMessage({
      type: "hagibis_ui_run_action",
      action: "ask_hagibis",
      params: {
        prompt,
        model: model || undefined,
        backend,
        include_context: includeContext,
        context_mode: contextMode,
        compare_tab_id: compareTabId,
        use_ide: true,
      },
    });
  } catch (err) {
    res = { ok: false, error: String(err && err.message ? err.message : err) };
  } finally {
    if (thinkingTimer !== null) clearInterval(thinkingTimer);
    if (thinkingBubble && thinkingBubble.parentNode) thinkingBubble.parentNode.removeChild(thinkingBubble);
    activeThinkingBody = null;
    activeHasStreamedText = false;
    localAiInFlight = false;
    remoteAiActive = false;
    refreshAiBusyUi();
  }
  const ansText = res && res.ok ? String(res.answer || (res.data && res.data.message && res.data.message.content) || "") : "";
  setOutput({
    ok: Boolean(res && res.ok),
    mode: res && res.mode,
    model: res && res.model,
    answer_chars: ansText.length,
    done_reason: res && res.done_reason,
    continuations: (res && res.continuations) || 0,
    duration_ms: res && res.duration_ms,
    error: res && res.error,
  });
  if (res && res.ok) {
    lastRenderedAiHistoryVersion = lastRenderedAiHistoryVersion >= 0 ? lastRenderedAiHistoryVersion + 1 : 0;
    const answer = ansText || JSON.stringify(res.data || res);
    lastAiAnswer = String(answer || "");
    const contLabel = res.continuations > 0 ? " • full" : "";
    const fbLabel = res.fallback_reason === "timeout_switched_to_fast_model" ? " (fast fallback)" : "";
    const tpsLabel = res.tok_per_sec ? ` • ${res.tok_per_sec} t/s` : "";
    const label = `${(res.mode || "ai").toUpperCase()}${res.model ? ` • ${res.model}` : ""}${res.resolved_model && !fbLabel ? " (auto)" : ""}${fbLabel}${res.partial ? " • partial" : ""}${contLabel}${tpsLabel}${res.duration_ms ? ` • ${res.duration_ms}ms` : ""}`;
    appendAiBubble("assistant", lastAiAnswer, label);
    if (res.model) {
      const badge = document.getElementById("active-model-badge");
      if (badge) badge.textContent = String(res.model).slice(0, 22);
    }
  } else {
    lastRenderedAiErrorTs = Date.now() + 500;
    const isCancelled = Boolean(res && res.cancelled);
    const metaLabel = (res && res.timed_out)
      ? "AI TIMED OUT"
      : (isCancelled ? "AI CANCELLED" : "AI ERROR");
    if (isCancelled) {
      appendAiBubble("error", "Request cancelled.", metaLabel);
    } else {
      const detail = (res && res.error) || "request_failed";
      const hint = (res && res.hint) ? `\n${res.hint}` : "";
      const attemptsStr = res && Array.isArray(res.attempts) && res.attempts.length
        ? `\n${res.attempts.map((a) => `${a.backend}: ${a.status || 0} ${a.error || "ok"} (${a.duration_ms || 0}ms)`).join("\n")}`
        : "";
      appendAiBubble("error", `${detail}${hint}${attemptsStr}`, metaLabel);
    }
  }
}

function setKillSwitchVisual(engaged) {
  killSwitchEngaged = Boolean(engaged);
  const btn = document.getElementById("btn-kill-switch");
  if (!btn) return;
  btn.classList.toggle("engaged", killSwitchEngaged);
  btn.textContent = killSwitchEngaged ? "Release Kill" : "Kill-Switch";
  if (typeof btn.setAttribute === "function") btn.setAttribute("aria-pressed", killSwitchEngaged ? "true" : "false");
}

function initProcessGrid() {
  const grid = document.getElementById("proc-grid");
  if (!grid || grid.childElementCount > 0) return;
  PIPELINE_STAGES.forEach((stage, idx) => {
    const node = document.createElement("button");
    node.type = "button";
    node.className = "proc-node";
    node.id = `proc-node-${stage}`;
    node.textContent = stage;
    node.title = `Step ${stage}`;
    if (typeof node.setAttribute === "function") node.setAttribute("aria-label", `Stage ${stage}: idle`);
    node.addEventListener("click", () => runPipelineStage(stage, idx));
    grid.appendChild(node);
  });
}

async function runPipelineStage(stage, idx) {
  const node = document.getElementById(`proc-node-${stage}`);
  const cap = document.getElementById("proc-caption");
  const bar = document.getElementById("proc-svg-progress");
  const wrap = document.getElementById("proc-progress-wrap");
  if (node) {
    node.className = "proc-node active";
    node.textContent = `${stage}…`;
    if (typeof node.setAttribute === "function") node.setAttribute("aria-label", `Stage ${stage}: running`);
  }
  if (cap) cap.textContent = `Running ${stage}...`;
  if (bar) bar.setAttribute("x2", String(Math.round(((idx + 0.5) / PIPELINE_STAGES.length) * 320)));
  if (wrap && typeof wrap.setAttribute === "function") wrap.setAttribute("aria-valuenow", String(Math.round(((idx + 0.5) / PIPELINE_STAGES.length) * 100)));
  let res;
  try {
    res = await browser.runtime.sendMessage({
      type: "hagibis_ui_run_action",
      action: "pipeline_step",
      params: { stage },
    });
  } catch (err) {
    res = { ok: false, error: String(err && err.message ? err.message : err) };
  }
  const ok = Boolean(res && res.ok && (!res.data || res.data.passed !== false));
  if (node) {
    node.className = ok ? "proc-node ok" : "proc-node err";
    node.textContent = ok ? `${stage}✓` : `${stage}✕`;
    if (typeof node.setAttribute === "function") node.setAttribute("aria-label", `Stage ${stage}: ${ok ? "passed" : "failed"}`);
  }
  if (bar) bar.setAttribute("x2", String(Math.round(((idx + 1) / PIPELINE_STAGES.length) * 320)));
  if (wrap && typeof wrap.setAttribute === "function") wrap.setAttribute("aria-valuenow", String(Math.round(((idx + 1) / PIPELINE_STAGES.length) * 100)));
  if (cap) {
    const detail = (res && res.data && (res.data.summary || res.data.error)) || (res && res.error) || (ok ? "PASS" : "FAIL");
    cap.textContent = `${stage}: ${String(detail).slice(0, 72)}`;
  }
  return ok;
}

async function animateAllStages() {
  if (animRunning) return;
  animRunning = true;
  animCancel = false;
  const runBtn = document.getElementById("btn-anim-run");
  const stopBtn = document.getElementById("btn-anim-stop");
  if (runBtn) runBtn.disabled = true;
  if (stopBtn) stopBtn.disabled = false;
  PIPELINE_STAGES.forEach((s) => {
    const el = document.getElementById(`proc-node-${s}`);
    if (el) el.className = "proc-node";
  });
  for (let i = 0; i < PIPELINE_STAGES.length; i++) {
    if (animCancel) {
      const cap = document.getElementById("proc-caption");
      if (cap) cap.textContent = "Animation stopped.";
      break;
    }
    await runPipelineStage(PIPELINE_STAGES[i], i);
  }
  animRunning = false;
  if (runBtn) runBtn.disabled = false;
  if (stopBtn) stopBtn.disabled = true;
}

async function loadIdeModels() {
  const sel = document.getElementById("select-ai-model");
  const badge = document.getElementById("active-model-badge");
  const res = await runAction("ide_models");
  if (!sel || !res || !res.ok || !res.data) return;
  const models = Array.isArray(res.data.models) ? res.data.models : [];
  const active = res.data.active_model || res.data.current_model || "";
  selectedModelId = active;
  if (badge) badge.textContent = active ? String(active).slice(0, 22) : "--";
  sel.textContent = "";
  if (!models.length) {
    const emptyOpt = document.createElement("option");
    emptyOpt.value = "";
    emptyOpt.textContent = "No models available";
    sel.appendChild(emptyOpt);
    return;
  }
  models.forEach((m) => {
    const opt = document.createElement("option");
    const id = typeof m === "string" ? m : (m.id || m.model || "");
    opt.value = id;
    opt.textContent = formatModelOptionLabel(m);
    opt.dataset.provider = typeof m === "object" && m.provider ? m.provider : "";
    if (id === active) opt.selected = true;
    sel.appendChild(opt);
  });
}

function setOutput(obj) {
  const el = document.getElementById("output-box");
  if (!el) return;
  if (typeof obj === "string") {
    el.textContent = obj;
    return;
  }
  try {
    el.textContent = JSON.stringify(obj, null, 2).slice(0, 6000);
  } catch (_) {
    el.textContent = String(obj);
  }
}

function showScreenshot(dataUrl) {
  const img = document.getElementById("shot-preview");
  if (!img || !dataUrl) return;
  img.src = dataUrl;
  img.classList.add("visible");
}

function classifyEvent(type) {
  const t = String(type || "").toLowerCase();
  if (t.includes("error") || t.includes("fail")) return "is-error";
  if (t.includes("network") || t.includes("ajax") || t.includes("ws_frame")) return "is-net";
  if (t.includes("tab") || t.includes("webnav") || t.includes("download")) return "is-tab";
  return "";
}

function renderEvents(events) {
  const list = document.getElementById("event-list");
  if (!list) return;
  list.textContent = "";
  const items = Array.isArray(events) ? events : [];
  if (items.length === 0) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No recent telemetry events.";
    list.appendChild(empty);
    return;
  }
  items.slice(0, 40).forEach((ev) => {
    const row = document.createElement("div");
    row.className = `event-item ${classifyEvent(ev.type)}`;
    const meta = document.createElement("div");
    meta.className = "event-meta";
    const t = document.createElement("strong");
    t.textContent = ev.type || "event";
    const ts = document.createElement("span");
    ts.textContent = ev.ts_ms ? new Date(ev.ts_ms).toLocaleTimeString() : "";
    meta.appendChild(t);
    meta.appendChild(ts);
    row.appendChild(meta);
    if (ev.detail || ev.url) {
      const body = document.createElement("div");
      body.textContent = ev.detail || ev.url;
      row.appendChild(body);
    }
    list.appendChild(row);
  });
}

async function refreshStatus() {
  if (typeof document !== "undefined" && document.hidden) return;
  try {
    const st = await browser.runtime.sendMessage({ type: "hagibis_ui_get_status" });
    if (!st) return;
    if (st.settings && st.settings.ideUrl) currentIdeUrl = st.settings.ideUrl;
    if (st.settings && st.settings.cockpitUrl) currentCockpitUrl = st.settings.cockpitUrl;
    if (!popupSettingsHydrated && st.settings && (st.settings.aiBackend === "workspace_agent" || st.settings.aiBackend === "ollama")) {
      popupSettingsHydrated = true;
      const bEl = document.getElementById("select-ai-backend");
      if (bEl) bEl.value = st.settings.aiBackend;
    }
    const badge = document.getElementById("status-badge");
    if (badge) {
      badge.textContent = st.connected ? "CONNECTED" : "OFFLINE";
      badge.className = st.connected ? "badge ok" : "badge err";
    }
    const meta = document.getElementById("ext-meta");
    if (meta) meta.textContent = `v${st.version || "0.4.1"} • ${st.protocol_version || "hgb-ff-mv3-v1"}`;
    document.getElementById("stat-pid").textContent = st.host_pid ? String(st.host_pid) : "--";
    document.getElementById("stat-rtt").textContent = st.last_rtt_ms !== null && st.last_rtt_ms !== undefined ? `${st.last_rtt_ms}ms` : "--";
    document.getElementById("stat-queue").textContent = String(st.queued_events || 0);
    document.getElementById("stat-events").textContent = String((st.recent_events || []).length);
    if (localAiInFlight && activeThinkingBody && st.ai_stream && st.ai_stream.active) {
      const secs = Math.floor((Date.now() - activeThinkingStart) / 1000);
      if (st.ai_stream.text) {
        const chatLog = document.getElementById("ai-chat-log");
        const stick = isPopupNearBottom(chatLog);
        activeHasStreamedText = true;
        activeThinkingBody.textContent = `${st.ai_stream.text}\n\n... (${secs}s)`;
        if (chatLog && stick) chatLog.scrollTop = chatLog.scrollHeight;
      } else if (st.ai_stream.thinking_chars > 0) {
        activeHasStreamedText = true;
        activeThinkingBody.textContent = `Thinking with ${st.ai_stream.model || activeThinkingModel}... ${secs}s (${st.ai_stream.thinking_chars} reasoning chars)`;
      }
    }
    syncRemoteAiState(st);
    renderEvents(st.recent_events);
  } catch (err) {
    setOutput(`Status error: ${err}`);
  }
}

async function runAction(action, params) {
  setOutput(`Running ${action}...`);
  try {
    const res = await browser.runtime.sendMessage({
      type: "hagibis_ui_run_action",
      action,
      params: params || {},
    });
    setOutput(res);
    return res;
  } catch (err) {
    setOutput(`Action ${action} failed: ${err}`);
    return null;
  }
}

const popupTabBtns = Array.from(document.querySelectorAll(".tab-btn"));
popupTabBtns.forEach((btn, idx) => {
  btn.addEventListener("click", () => {
    activatePopupTab(btn.dataset.tab);
  });
  btn.addEventListener("keydown", (ev) => {
    let nextIdx = -1;
    if (ev.key === "ArrowRight") nextIdx = (idx + 1) % popupTabBtns.length;
    else if (ev.key === "ArrowLeft") nextIdx = (idx - 1 + popupTabBtns.length) % popupTabBtns.length;
    else if (ev.key === "Home") nextIdx = 0;
    else if (ev.key === "End") nextIdx = popupTabBtns.length - 1;
    if (nextIdx >= 0) {
      ev.preventDefault();
      const target = popupTabBtns[nextIdx];
      activatePopupTab(target.dataset.tab);
      if (typeof target.focus === "function") target.focus();
    }
  });
});

document.getElementById("btn-ping").addEventListener("click", async () => {
  try {
    const res = await browser.runtime.sendMessage({ type: "hagibis_ui_ping" });
    setOutput(res);
  } catch (err) {
    setOutput(`Ping error: ${err}`);
  }
  await refreshStatus();
});

document.getElementById("btn-reconnect").addEventListener("click", async () => {
  try {
    const res = await browser.runtime.sendMessage({ type: "hagibis_ui_reconnect" });
    setOutput(res);
  } catch (err) {
    setOutput(`Reconnect error: ${err}`);
  }
  await refreshStatus();
});

document.getElementById("btn-send-ctx").addEventListener("click", () => runAction("send_page_context"));

document.getElementById("btn-screenshot").addEventListener("click", async () => {
  const res = await runAction("capture_screenshot", { send_native: true });
  if (res && res.ok && res.data_url) showScreenshot(res.data_url);
});

document.getElementById("btn-pick-element").addEventListener("click", async () => {
  const res = await runAction("start_picker");
  if (res && res.ok) window.close();
});

document.getElementById("btn-kill-switch").addEventListener("click", async () => {
  const next = !killSwitchEngaged;
  if (next && !armPopupConfirm(document.getElementById("btn-kill-switch"), "Confirm Halt?")) return;
  const res = await runAction("ide_kill_switch", { engaged: next, reason: "firefox_popup_toggle" });
  if (res && res.ok) {
    setKillSwitchVisual(next);
    showPopupToast(next ? "Kill-switch engaged." : "Kill-switch released.", next ? "err" : "ok");
  }
});

document.getElementById("btn-sidebar").addEventListener("click", async () => {
  if (browser.sidebarAction && typeof browser.sidebarAction.open === "function") {
    try {
      await browser.sidebarAction.open();
      window.close();
    } catch (err) {
      setOutput(`Failed to open sidebar: ${(err && err.message) || err}`);
      showPopupToast("Could not open sidebar.", "err");
    }
  } else {
    setOutput("Sidebar API unavailable in this context.");
  }
});

function isValidLoopbackHttpUrl(raw) {
  try {
    const u = new URL(String(raw || "").trim());
    if (u.protocol !== "http:") return false;
    const host = u.hostname.toLowerCase();
    if (host !== "127.0.0.1" && host !== "localhost" && host !== "::1" && host !== "[::1]") return false;
    if (u.username || u.password) return false;
    if (u.port) {
      const p = Number(u.port);
      if (!Number.isInteger(p) || p < 1 || p > 65535) return false;
    }
    return true;
  } catch (_) {
    return false;
  }
}

document.getElementById("btn-open-cockpit").addEventListener("click", () => {
  if (!isValidLoopbackHttpUrl(currentCockpitUrl)) {
    setOutput("Refused to open non-loopback Cockpit URL.");
    return;
  }
  browser.tabs.create({ url: currentCockpitUrl });
});

document.getElementById("btn-open-ide").addEventListener("click", () => {
  if (!isValidLoopbackHttpUrl(currentIdeUrl)) {
    setOutput("Refused to open non-loopback IDE URL.");
    return;
  }
  browser.tabs.create({ url: currentIdeUrl });
});

document.getElementById("btn-options").addEventListener("click", () => {
  if (browser.runtime.openOptionsPage) browser.runtime.openOptionsPage();
});

document.getElementById("btn-semantic-dom").addEventListener("click", () => runAction("semantic_dom", { max_nodes: 120 }));
document.getElementById("btn-extract-intel").addEventListener("click", () => runAction("extract_intelligence", { send_native: true }));
document.getElementById("btn-hmr-reload").addEventListener("click", () => runAction("hmr_reload"));
document.getElementById("btn-copy-output").addEventListener("click", async () => {
  const btn = document.getElementById("btn-copy-output");
  const txt = document.getElementById("output-box").textContent || "";
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(txt);
      if (btn) {
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = orig; }, 1200);
      }
    } else {
      setOutput("Clipboard API unavailable.");
    }
  } catch (err) {
    setOutput(`Copy failed: ${err}`);
  }
});

document.getElementById("btn-dom-query").addEventListener("click", () => {
  runAction("dom_query", { selector: document.getElementById("input-dom-selector").value });
});
document.getElementById("btn-highlight-el").addEventListener("click", () => {
  runAction("highlight_selector", { selector: document.getElementById("input-dom-selector").value, duration_ms: 2500 });
});
document.getElementById("btn-computed-style").addEventListener("click", () => {
  runAction("computed_style", { selector: document.getElementById("input-style-selector").value });
});

document.getElementById("btn-exec-script").addEventListener("click", () => {
  runAction("exec_script", {
    world: document.getElementById("select-world").value,
    code: document.getElementById("input-script-code").value,
  });
});
document.getElementById("btn-dispatch-event").addEventListener("click", () => {
  const kind = document.getElementById("select-event-kind").value;
  runAction("dispatch_event", {
    selector: document.getElementById("input-event-selector").value,
    event_kind: kind,
    text: document.getElementById("input-event-text").value,
    delta_y: kind === "scroll" ? 320 : undefined,
  });
});

document.getElementById("btn-macro-start").addEventListener("click", async () => {
  const res = await runAction("macro_start");
  if (res && res.ok) document.getElementById("macro-status").textContent = "recording";
});
document.getElementById("btn-macro-stop").addEventListener("click", async () => {
  const res = await runAction("macro_stop");
  if (res && res.ok) {
    const steps = (res.result && res.result.steps) || res.steps || [];
    lastMacroSteps = Array.isArray(steps) ? steps : [];
    document.getElementById("macro-status").textContent = `${lastMacroSteps.length} steps`;
  }
});
document.getElementById("btn-macro-replay").addEventListener("click", async () => {
  if (!lastMacroSteps.length) {
    const fetched = await runAction("macro_get");
    lastMacroSteps = (fetched && fetched.result && fetched.result.steps) || [];
  }
  await runAction("macro_replay", { steps: lastMacroSteps });
});
function formatMacroAsTest(steps, fmt) {
  const list = Array.isArray(steps) ? steps : [];
  if (fmt === "playwright") {
    const body = list.map((s) => {
      const sel = JSON.stringify(String(s.selector || ""));
      if (s.kind === "click") return `  await page.locator(${sel}).click();`;
      if (s.kind === "input" || s.kind === "change") return s.redacted ? `  // redacted input ${sel}` : `  await page.locator(${sel}).fill(${JSON.stringify(String(s.value || ""))});`;
      if (s.kind === "submit") return `  await page.locator(${sel}).press('Enter');`;
      return `  // step: ${s.kind} ${sel}`;
    }).join("\n");
    return `import { test, expect } from '@playwright/test';\n\ntest('hagibis macro', async ({ page }) => {\n${body}\n});\n`;
  }
  if (fmt === "python_unittest") {
    const stepItems = JSON.stringify(list.map((s) => ({
      kind: String(s.kind || "click"),
      selector: String(s.selector || ""),
      text: s.redacted ? "" : String(s.value || ""),
    })), null, 8);
    return `import json, time, unittest\nfrom bridge.ipc_bus import LocalIpcBus\n\nclass TestHagibisMacro(unittest.TestCase):\n    def test_recorded_flow(self):\n        steps = json.loads(${JSON.stringify(stepItems)})\n        bus = LocalIpcBus(ws_port=0)\n        bus.start_in_background()\n        try:\n            for i, step in enumerate(steps):\n                bus.publish_threadsafe("firefox.cmd.dispatch_synthetic_event", {"request_id": f"macro-{i}", "kind": step["kind"], "selector": step["selector"], "text": step["text"]}, source="unittest")\n                time.sleep(0.15)\n            self.assertEqual(len(steps), ${list.length})\n        finally:\n            bus.stop_background()\n`;
  }
  if (fmt === "hgb_cli") {
    return list.map((s) => {
      const payload = JSON.stringify({
        kind: String(s.kind || "click"),
        selector: String(s.selector || ""),
        text: s.redacted ? "" : String(s.value || ""),
      });
      return `hgb browser send --topic firefox.cmd.dispatch_synthetic_event --payload ${JSON.stringify(payload)}`;
    }).join("\n");
  }
  return JSON.stringify(list, null, 2);
}

document.getElementById("btn-macro-export").addEventListener("click", async () => {
  if (!lastMacroSteps.length) {
    const fetched = await runAction("macro_get");
    lastMacroSteps = (fetched && fetched.result && fetched.result.steps) || [];
  }
  const fmtEl = document.getElementById("select-macro-export-fmt");
  const fmt = fmtEl ? fmtEl.value : "json";
  const box = document.getElementById("input-macro-json");
  if (box) box.value = formatMacroAsTest(lastMacroSteps, fmt);
  setOutput({ ok: true, format: fmt, exported_steps: lastMacroSteps.length });
});
document.getElementById("btn-macro-import").addEventListener("click", () => {
  try {
    const raw = (document.getElementById("input-macro-json").value || "").trim();
    if (!raw) {
      showPopupToast("Paste macro JSON array first.", "err");
      setOutput("Empty macro JSON — paste a valid JSON array.");
      return;
    }
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) throw new Error("Macro JSON must be an array of steps");
    lastMacroSteps = parsed;
    document.getElementById("macro-status").textContent = `${lastMacroSteps.length} steps`;
    setOutput({ ok: true, imported_steps: lastMacroSteps.length });
    showPopupToast(`Imported ${lastMacroSteps.length} macro steps.`, "ok");
  } catch (err) {
    setOutput(`Invalid macro JSON: ${err}`);
    showPopupToast("Invalid macro JSON.", "err");
  }
});

document.getElementById("btn-bookmark-save").addEventListener("click", () => runAction("bookmark_save"));
document.getElementById("btn-download-list").addEventListener("click", () => runAction("download_list"));

document.getElementById("btn-tab-list").addEventListener("click", async () => {
  const res = await runAction("tab_list");
  const container = document.getElementById("tab-list-container");
  container.textContent = "";
  if (!res || !res.ok || !Array.isArray(res.tabs)) {
    container.textContent = "Failed to list tabs.";
    return;
  }
  res.tabs.forEach((t) => {
    const item = document.createElement("div");
    item.className = "tab-item";
    const title = document.createElement("span");
    title.className = "tab-item-title";
    title.textContent = `${t.active ? "* " : ""}${t.title || t.url || `Tab ${t.id}`}`;
    const go = document.createElement("button");
    go.type = "button";
    go.className = "btn";
    go.textContent = "Focus";
    go.addEventListener("click", () => runAction("tab_activate", { tab_id: t.id }));
    item.appendChild(title);
    item.appendChild(go);
    container.appendChild(item);
  });
});

document.getElementById("btn-set-mock").addEventListener("click", () => {
  runAction("set_network_mock", {
    mock: {
      url_pattern: document.getElementById("input-mock-pattern").value,
      status: Number(document.getElementById("input-mock-status").value || 200),
      headers: { "Content-Type": "application/json" },
      body: document.getElementById("input-mock-body").value,
    },
  });
});
document.getElementById("btn-clear-mocks").addEventListener("click", () => runAction("clear_network_mocks"));
document.getElementById("btn-export-state").addEventListener("click", () => runAction("export_state"));
document.getElementById("btn-storage-inspect").addEventListener("click", () => runAction("storage_inspect", { reveal: false }));
document.getElementById("btn-clear-storage").addEventListener("click", () => {
  if (!armPopupConfirm(document.getElementById("btn-clear-storage"), "Confirm Clear?")) return;
  runAction("clear_site_storage");
});
document.getElementById("btn-import-state").addEventListener("click", () => {
  try {
    const parsed = JSON.parse(document.getElementById("input-import-state").value || "{}");
    runAction("import_state_json", { state: parsed });
  } catch (err) {
    setOutput(`Invalid state JSON: ${err}`);
  }
});

document.getElementById("btn-ask-hagibis").addEventListener("click", () => {
  submitAiPrompt(document.getElementById("input-ai-prompt").value);
});
document.getElementById("input-ai-prompt").addEventListener("keydown", (ev) => {
  if (ev.key === "Enter" && !ev.shiftKey) {
    ev.preventDefault();
    submitAiPrompt(ev.target.value);
  }
});
document.getElementById("btn-ai-cancel").addEventListener("click", async () => {
  const res = await runAction("ask_hagibis_cancel");
  if (!localAiInFlight && res && res.ok) {
    if (liveStreamBubble && liveStreamBubble.parentNode) liveStreamBubble.parentNode.removeChild(liveStreamBubble);
    liveStreamBubble = null;
    liveStreamBody = null;
    remoteAiActive = false;
    refreshAiBusyUi();
    showPopupToast("AI request stopped.");
  }
});
document.getElementById("btn-ai-clear").addEventListener("click", async () => {
  if (!armPopupConfirm(document.getElementById("btn-ai-clear"), "Confirm Clear?")) return;
  if (localAiInFlight || remoteAiActive) await runAction("ask_hagibis_cancel");
  lastAiAnswer = "";
  const res = await runAction("ai_chat_clear");
  if (res && typeof res.ai_history_version === "number") lastRenderedAiHistoryVersion = res.ai_history_version;
  renderAiChatLog([]);
  showPopupToast("Chat cleared.", "ok");
});
const btnAiExpand = document.getElementById("btn-ai-expand");
if (btnAiExpand) {
  btnAiExpand.addEventListener("click", () => {
    const box = document.getElementById("ai-chat-log");
    if (!box) return;
    const isExp = box.classList.toggle("expanded");
    btnAiExpand.textContent = isExp ? "Compact" : "Expand";
    if (typeof btnAiExpand.setAttribute === "function") btnAiExpand.setAttribute("aria-expanded", isExp ? "true" : "false");
  });
}
document.getElementById("btn-ai-copy").addEventListener("click", async () => {
  const btn = document.getElementById("btn-ai-copy");
  if (!lastAiAnswer) { showPopupToast("No answer to copy.", "err"); return; }
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(lastAiAnswer);
      showPopupToast("Answer copied.", "ok");
      if (btn) {
        const orig = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = orig; }, 1200);
      }
    } else {
      showPopupToast("Clipboard unavailable.", "err");
    }
  } catch (err) {
    setOutput(`Copy failed: ${err}`);
    showPopupToast("Copy failed.", "err");
  }
});
document.getElementById("btn-ai-preset-summary").addEventListener("click", () => {
  submitAiPrompt("Summarize this page concisely in 5 bullet points.");
});
document.getElementById("btn-ai-preset-fix").addEventListener("click", () => {
  submitAiPrompt("Diagnose the recent runtime, console, and network errors on this page and propose exact fixes.");
});
document.getElementById("btn-ai-preset-audit").addEventListener("click", () => {
  submitAiPrompt("Audit this page for accessibility and security risks using the attached A11y/DOM context.");
});
document.getElementById("btn-ai-preset-plan").addEventListener("click", () => {
  submitAiPrompt("Propose a short step-by-step browser automation plan (JSON steps using click/input/scroll/highlight) for this page.");
});
document.getElementById("btn-self-heal").addEventListener("click", () => runAction("trigger_self_heal"));
document.getElementById("btn-cockpit-status").addEventListener("click", () => runAction("cockpit_status"));
document.getElementById("btn-ide-status").addEventListener("click", async () => {
  const res = await runAction("ide_status");
  const engaged = res && res.ok
    ? (typeof res.kill_switch_engaged === "boolean"
      ? res.kill_switch_engaged
      : (res.data && res.data.alignment && typeof res.data.alignment.kill_switch_engaged === "boolean"
        ? res.data.alignment.kill_switch_engaged
        : (res.data && typeof res.data.kill_switch_engaged === "boolean" ? res.data.kill_switch_engaged : null)))
    : null;
  if (engaged !== null) setKillSwitchVisual(engaged);
});
document.getElementById("btn-refresh-models").addEventListener("click", loadIdeModels);
document.getElementById("btn-apply-model").addEventListener("click", async () => {
  const sel = document.getElementById("select-ai-model");
  if (!sel || !sel.value) return;
  const opt = sel.options[sel.selectedIndex];
  const provider = opt && opt.dataset ? opt.dataset.provider : undefined;
  const res = await runAction("ide_select_model", { model: sel.value, provider: provider || undefined });
  if (res && res.ok) {
    selectedModelId = sel.value;
    const badge = document.getElementById("active-model-badge");
    if (badge) {
      badge.className = "badge";
      badge.textContent = sel.value.slice(0, 22);
    }
    showPopupToast(`Model: ${sel.value.slice(0, 22)}`, "ok");
  }
});
document.getElementById("btn-anim-run").addEventListener("click", animateAllStages);
document.getElementById("btn-anim-stop").addEventListener("click", () => { animCancel = true; });

async function refreshFirefoxProcs() {
  const res = await runAction("firefox_proc_list");
  const container = document.getElementById("proc-tree-list");
  const badge = document.getElementById("proc-mem-badge");
  if (!container) return;
  container.textContent = "";
  if (!res || !res.ok || !Array.isArray(res.processes)) {
    if (badge) badge.textContent = "ERR";
    const msg = document.createElement("div");
    msg.className = "muted";
    msg.textContent = (res && res.error) || "Process list unavailable.";
    container.appendChild(msg);
    return;
  }
  if (badge) badge.textContent = `${res.total_pss_mb || 0}MB / ${res.host_mem_available_mb || 0}MB free`;
  res.processes.slice(0, 15).forEach((p) => {
    const row = document.createElement("div");
    row.className = "tab-item";
    const label = document.createElement("span");
    label.className = "tab-item-title";
    label.textContent = `${p.pid} [${p.role}] ${p.pss_mb}MB ${p.threads}T n=${p.nice}`;
    const niceBtn = document.createElement("button");
    niceBtn.type = "button";
    niceBtn.className = "btn";
    niceBtn.textContent = "Nice";
    niceBtn.addEventListener("click", async () => {
      await runAction("firefox_proc_nice", { pid: p.pid, nice: 15 });
      await refreshFirefoxProcs();
    });
    const killBtn = document.createElement("button");
    killBtn.type = "button";
    killBtn.className = "btn danger";
    killBtn.textContent = "Kill";
    killBtn.disabled = !p.safe_to_terminate;
    killBtn.title = p.safe_to_terminate ? "Terminate disposable child process" : "Protected browser process";
    killBtn.addEventListener("click", async () => {
      if (!p.safe_to_terminate) return;
      if (!armPopupConfirm(killBtn, "Confirm?")) return;
      await runAction("firefox_proc_terminate", { pid: p.pid });
      await refreshFirefoxProcs();
    });
    row.appendChild(label);
    row.appendChild(niceBtn);
    row.appendChild(killBtn);
    container.appendChild(row);
  });
}

document.getElementById("btn-proc-refresh").addEventListener("click", refreshFirefoxProcs);
document.getElementById("btn-mem-pressure").addEventListener("click", () => runAction("firefox_mem_pressure"));
document.getElementById("btn-discard-idle").addEventListener("click", () => {
  if (!armPopupConfirm(document.getElementById("btn-discard-idle"), "Confirm Discard?")) return;
  runAction("tab_discard", { all_background: true });
});

document.getElementById("btn-necko-add").addEventListener("click", () => {
  const urlPattern = document.getElementById("input-necko-pattern").value.trim();
  const block = document.getElementById("chk-necko-block").checked;
  const hdrLine = document.getElementById("input-necko-hdr").value.trim();
  let respHeaders = null;
  if (hdrLine.includes(":")) {
    const idx = hdrLine.indexOf(":");
    respHeaders = { [hdrLine.slice(0, idx).trim()]: hdrLine.slice(idx + 1).trim() };
  }
  const rewriteFind = document.getElementById("input-necko-find").value;
  const rewriteReplace = document.getElementById("input-necko-replace").value;
  runAction("net_rule_add", {
    url_pattern: urlPattern,
    block,
    resp_headers: respHeaders,
    rewrite_find: rewriteFind || undefined,
    rewrite_replace: rewriteFind ? rewriteReplace : undefined,
  });
});
document.getElementById("btn-necko-list").addEventListener("click", () => runAction("net_rule_list"));
document.getElementById("btn-necko-clear").addEventListener("click", () => runAction("net_rule_clear"));

function renderContainerSelect(containers, preferredId) {
  const sel = document.getElementById("select-container-id");
  if (!sel) return;
  sel.textContent = "";
  const list = Array.isArray(containers) ? containers : [];
  if (!list.length) {
    const opt = document.createElement("option");
    opt.value = "";
    opt.textContent = "No containers";
    sel.appendChild(opt);
    return;
  }
  list.forEach((c) => {
    const opt = document.createElement("option");
    opt.value = String(c.cookieStoreId || "");
    opt.textContent = String(c.name || c.cookieStoreId || "container");
    if (preferredId && opt.value === preferredId) opt.selected = true;
    sel.appendChild(opt);
  });
  if (preferredId) sel.value = preferredId;
  else if (!sel.value && list[0] && list[0].cookieStoreId) sel.value = list[0].cookieStoreId;
  lastContainerId = sel.value || "";
}

document.getElementById("btn-container-create").addEventListener("click", async () => {
  const name = document.getElementById("input-container-name").value.trim();
  if (!name) { showPopupToast("Enter a container name.", "err"); return; }
  const res = await runAction("container_create", { name, color: "toolbar", icon: "circle" });
  if (res && res.ok && res.container && res.container.cookieStoreId) {
    lastContainerId = res.container.cookieStoreId;
    const listed = await runAction("container_list");
    if (listed && listed.ok && Array.isArray(listed.containers)) renderContainerSelect(listed.containers, lastContainerId);
    showPopupToast(`Created container "${name}".`, "ok");
  }
});
document.getElementById("btn-container-open").addEventListener("click", async () => {
  const sel = document.getElementById("select-container-id");
  const typedName = (document.getElementById("input-container-name").value || "").trim().toLowerCase();
  let csid = (sel && sel.value) ? sel.value : lastContainerId;
  if (!csid || typedName) {
    const listed = await runAction("container_list");
    if (listed && listed.ok && Array.isArray(listed.containers) && listed.containers.length > 0) {
      const matched = typedName
        ? listed.containers.find((c) => String(c.name || "").toLowerCase() === typedName)
        : null;
      csid = matched ? matched.cookieStoreId : (csid || listed.containers[0].cookieStoreId);
      renderContainerSelect(listed.containers, csid);
    }
  }
  if (!csid) {
    setOutput("Create or list a container first.");
    showPopupToast("Select or create a container first.", "err");
    return;
  }
  let targetUrl = currentCockpitUrl;
  try {
    const tl = await runAction("tab_list");
    const active = tl && tl.ok && Array.isArray(tl.tabs) ? tl.tabs.find((t) => t && t.active && /^https?:/i.test(String(t.url || ""))) : null;
    if (active && active.url) targetUrl = active.url;
  } catch (_) {}
  await runAction("container_open_tab", { cookie_store_id: csid, url: targetUrl });
});
document.getElementById("btn-container-list").addEventListener("click", async () => {
  const res = await runAction("container_list");
  if (res && res.ok && Array.isArray(res.containers)) renderContainerSelect(res.containers, lastContainerId);
});

document.getElementById("btn-purge-cache").addEventListener("click", () => {
  if (!armPopupConfirm(document.getElementById("btn-purge-cache"), "Confirm Purge?")) return;
  runAction("browsing_data_clear", { data_types: { cache: true, serviceWorkers: true } });
});
document.getElementById("btn-sessions-recent").addEventListener("click", () => runAction("sessions_recent", { max_results: 10 }));
document.getElementById("btn-sessions-restore").addEventListener("click", () => runAction("sessions_restore"));
document.getElementById("btn-addon-list").addEventListener("click", () => runAction("addon_list"));
document.getElementById("btn-privacy-get").addEventListener("click", () => runAction("privacy_get"));
document.getElementById("btn-dns-resolve").addEventListener("click", () => {
  const hostname = document.getElementById("input-dns-host").value.trim();
  if (hostname) runAction("dns_resolve", { hostname });
});
document.getElementById("btn-history-search").addEventListener("click", () => {
  const query = document.getElementById("input-history-query").value.trim();
  runAction("history_search", { query, max_results: 15 });
});

document.getElementById("btn-clear-events").addEventListener("click", async () => {
  try {
    await browser.runtime.sendMessage({ type: "hagibis_ui_clear_events" });
  } catch (err) {
    setOutput(`Clear events error: ${err}`);
  }
  await refreshStatus();
});

initProcessGrid();
try {
  if (typeof localStorage !== "undefined" && localStorage && typeof localStorage.getItem === "function") {
    const savedTab = localStorage.getItem("hagibis_popup_active_tab");
    if (savedTab && document.getElementById(`panel-${savedTab}`)) activatePopupTab(savedTab);
  }
} catch (_) {}
refreshStatus();
// Hydrate saved AI chat history & auto-load Ollama models silently on open
browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "ai_chat_history", params: {} })
  .then((res) => {
    if (res && res.ok && Array.isArray(res.history)) renderAiChatLog(res.history);
  }).catch(() => {});
browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "ide_models", params: {} })
  .then((res) => {
    if (!res || !res.ok || !res.data) return;
    const sel = document.getElementById("select-ai-model");
    const badge = document.getElementById("active-model-badge");
    const models = Array.isArray(res.data.models) ? res.data.models : [];
    const active = res.data.active_model || res.data.current_model || "";
    selectedModelId = active;
    if (badge) badge.textContent = active ? String(active).slice(0, 22) : "--";
    if (!sel) return;
    sel.textContent = "";
    if (!models.length) {
      const emptyOpt = document.createElement("option");
      emptyOpt.value = "";
      emptyOpt.textContent = "No models available";
      sel.appendChild(emptyOpt);
      return;
    }
    models.forEach((m) => {
      const opt = document.createElement("option");
      const id = typeof m === "string" ? m : (m.id || m.model || "");
      opt.value = id;
      opt.textContent = formatModelOptionLabel(m);
      opt.dataset.provider = typeof m === "object" && m.provider ? m.provider : "";
      if (id === active) opt.selected = true;
      sel.appendChild(opt);
    });
  }).catch(() => {});
// Hydrate Kill-Switch state silently from Web IDE
browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "ide_status", params: {} })
  .then((res) => {
    const engaged = res && res.ok
      ? (typeof res.kill_switch_engaged === "boolean"
        ? res.kill_switch_engaged
        : (res.data && res.data.alignment && typeof res.data.alignment.kill_switch_engaged === "boolean"
          ? res.data.alignment.kill_switch_engaged
          : (res.data && typeof res.data.kill_switch_engaged === "boolean" ? res.data.kill_switch_engaged : null)))
      : null;
    if (engaged !== null) setKillSwitchVisual(engaged);
  }).catch(() => {});
setInterval(refreshStatus, 4000);

// === Vibe-Coder Superpower Handlers (guarded for Node VM compatibility) ===
function onEl(id, ev, fn) {
  const el = document.getElementById(id);
  if (el && typeof el.addEventListener === "function") el.addEventListener(ev, fn);
}

function updateAiCtxEstimate() {
  const badge = document.getElementById("ai-ctx-estimate");
  const modeEl = document.getElementById("select-ai-ctx-mode");
  const chk = document.getElementById("chk-ai-context");
  if (!badge) return;
  const mode = (chk && !chk.checked) ? "off" : (modeEl ? modeEl.value : "balanced");
  const map = { off: "~0t (fast)", compact: "~350t", balanced: "~550t", full: "~800t" };
  badge.textContent = map[mode] || "~550t";
}
onEl("select-ai-ctx-mode", "change", updateAiCtxEstimate);
onEl("chk-ai-context", "change", updateAiCtxEstimate);
updateAiCtxEstimate();

function renderCustomSnippets(snippets) {
  const bar = document.getElementById("ai-custom-snippets");
  if (!bar) return;
  bar.textContent = "";
  const list = Array.isArray(snippets) ? snippets : [];
  list.forEach((sn) => {
    if (!sn || !sn.name || !sn.prompt) return;
    const b = document.createElement("button");
    b.type = "button";
    b.className = "btn preset-btn";
    b.textContent = sn.name;
    b.addEventListener("click", () => submitAiPrompt(sn.prompt));
    bar.appendChild(b);
  });
}

function populateCompareTabs() {
  const sel = document.getElementById("select-ai-compare-tab");
  if (!sel || typeof browser.runtime.sendMessage !== "function") return;
  browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "tab_list", params: {} })
    .then((res) => {
      if (!res || !res.ok || !Array.isArray(res.tabs)) return;
      sel.textContent = "";
      const noneOpt = document.createElement("option");
      noneOpt.value = "";
      noneOpt.textContent = "Compare: None (single tab)";
      sel.appendChild(noneOpt);
      res.tabs.filter((t) => !t.active).slice(0, 15).forEach((t) => {
        const opt = document.createElement("option");
        opt.value = String(t.id);
        opt.textContent = `Compare: ${String(t.title || t.url || `Tab ${t.id}`).slice(0, 44)}`;
        sel.appendChild(opt);
      });
    }).catch(() => {});
}
populateCompareTabs();

browser.runtime.sendMessage({ type: "hagibis_ui_get_status" })
  .then((st) => {
    if (st && st.settings && Array.isArray(st.settings.promptSnippets)) {
      renderCustomSnippets(st.settings.promptSnippets);
    }
  }).catch(() => {});

onEl("btn-undo-page", "click", () => runAction("undo_page_changes"));
onEl("btn-web-vitals", "click", () => runAction("web_vitals"));
onEl("btn-overflow-check", "click", () => runAction("layout_overflow_check"));
onEl("btn-vp-mobile", "click", () => runAction("viewport_preset", { preset: "mobile" }));
onEl("btn-vp-tablet", "click", () => runAction("viewport_preset", { preset: "tablet" }));
onEl("btn-vp-desktop", "click", () => runAction("viewport_preset", { preset: "desktop" }));
onEl("btn-ask-why-slow", "click", async () => {
  const v = await runAction("web_vitals");
  const summary = v && v.ok ? JSON.stringify(v) : "vitals unavailable";
  submitAiPrompt(`Why might this page be slow given these Web Vitals and DOM? ${summary}`);
});

let baselineShotDataUrl = "";
onEl("btn-snap-baseline", "click", async () => {
  const res = await runAction("capture_screenshot", { send_native: false });
  if (res && res.ok && res.data_url) {
    baselineShotDataUrl = res.data_url;
    await runAction("visual_diff_set_baseline", { data_url: baselineShotDataUrl }).catch(() => {});
    const badge = document.getElementById("diff-pct-badge");
    if (badge) badge.textContent = "BASE OK";
    const box = document.getElementById("visual-diff-box");
    if (box) box.textContent = "Baseline captured. Make changes, then click Visual Diff.";
    showPopupToast("Baseline saved.", "ok");
  }
});
onEl("btn-visual-diff", "click", async () => {
  const box = document.getElementById("visual-diff-box");
  const badge = document.getElementById("diff-pct-badge");
  if (!baselineShotDataUrl) {
    const saved = await runAction("visual_diff_get_baseline").catch(() => null);
    if (saved && saved.ok && saved.data_url) baselineShotDataUrl = saved.data_url;
  }
  if (!baselineShotDataUrl) {
    if (box) box.textContent = "Snap a baseline screenshot first.";
    return;
  }
  const afterRes = await runAction("capture_screenshot", { send_native: false });
  if (!afterRes || !afterRes.ok || !afterRes.data_url) return;
  try {
    const loadImg = (src) => new Promise((resolve, reject) => {
      const img = new Image();
      img.onload = () => resolve(img);
      img.onerror = reject;
      img.src = src;
    });
    const [imgA, imgB] = await Promise.all([loadImg(baselineShotDataUrl), loadImg(afterRes.data_url)]);
    const w = Math.min(360, imgA.width || 360, imgB.width || 360);
    const h = Math.round(w * ((imgA.height || 240) / (imgA.width || 360)));
    const cA = document.createElement("canvas"); cA.width = w; cA.height = h;
    const cB = document.createElement("canvas"); cB.width = w; cB.height = h;
    const cD = document.createElement("canvas"); cD.width = w; cD.height = h; cD.className = "diff-canvas";
    const ctxA = cA.getContext("2d"); ctxA.drawImage(imgA, 0, 0, w, h);
    const ctxB = cB.getContext("2d");
    const scaleB = Math.min(w / (imgB.width || w), h / (imgB.height || h));
    ctxB.drawImage(imgB, 0, 0, Math.round((imgB.width || w) * scaleB), Math.round((imgB.height || h) * scaleB));
    const dA = ctxA.getImageData(0, 0, w, h).data;
    const dB = ctxB.getImageData(0, 0, w, h).data;
    const ctxD = cD.getContext("2d");
    const out = ctxD.createImageData(w, h);
    let diffPx = 0;
    const totalPx = w * h;
    for (let i = 0; i < dA.length; i += 4) {
      const delta = Math.abs(dA[i] - dB[i]) + Math.abs(dA[i + 1] - dB[i + 1]) + Math.abs(dA[i + 2] - dB[i + 2]);
      if (delta > 36) {
        diffPx += 1;
        out.data[i] = 248; out.data[i + 1] = 113; out.data[i + 2] = 113; out.data[i + 3] = 255;
      } else {
        const gray = Math.round((dB[i] + dB[i + 1] + dB[i + 2]) / 6);
        out.data[i] = gray; out.data[i + 1] = gray; out.data[i + 2] = gray; out.data[i + 3] = 255;
      }
    }
    ctxD.putImageData(out, 0, 0);
    const pct = totalPx > 0 ? ((diffPx / totalPx) * 100).toFixed(2) : "0.00";
    if (badge) badge.textContent = `${pct}% DIFF`;
    if (box) { box.textContent = ""; box.appendChild(cD); }
  } catch (err) {
    if (box) box.textContent = `Visual diff error: ${err}`;
  }
});

onEl("btn-warm-model", "click", async () => {
  const btn = document.getElementById("btn-warm-model");
  if (btn && btn.disabled) return;
  const orig = btn ? btn.textContent : "Warm";
  if (btn) { btn.disabled = true; btn.textContent = "Warming..."; }
  try {
    const sel = document.getElementById("select-ai-model");
    const model = sel && sel.value ? sel.value : selectedModelId;
    const res = await runAction("ollama_warm_model", { model });
    const badge = document.getElementById("active-model-badge");
    if (res && res.ok && badge) {
      badge.className = "badge warm";
      showPopupToast("Model warmed.", "ok");
    } else {
      showPopupToast("Warm failed.", "err");
    }
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = orig; }
  }
});
browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "ollama_ps", params: {} })
  .then((res) => {
    const badge = document.getElementById("active-model-badge");
    if (res && res.ok && Array.isArray(res.models) && res.models.length > 0 && badge) {
      badge.className = "badge warm";
      if (!badge.textContent || badge.textContent === "--") {
        badge.textContent = String(res.models[0].name || "warm").slice(0, 22);
      }
    }
  }).catch(() => {});

onEl("btn-ai-run-plan", "click", async () => {
  const blocks = String(lastAiAnswer || "").match(/```json\s*([\s\S]*?)```/gi) || [];
  let steps = null;
  for (const rawBlock of blocks) {
    const inner = rawBlock.replace(/^```json\s*/i, "").replace(/```$/, "");
    try {
      const parsed = JSON.parse(inner);
      if (Array.isArray(parsed) && parsed.length > 0 && parsed[0] && (parsed[0].action || parsed[0].kind || parsed[0].type)) {
        steps = parsed;
        break;
      }
    } catch (_) {}
  }
  if (!steps) {
    setOutput("No valid JSON agent plan array found in latest AI answer.");
    showPopupToast("No agent plan found.", "err");
    return;
  }
  if (!armPopupConfirm(document.getElementById("btn-ai-run-plan"), `Run ${steps.length} steps?`)) return;
  await runAction("run_agent_steps", { steps, dry_run: false });
});

onEl("btn-export-bug-report", "click", async () => {
  const res = await runAction("export_bug_report");
  if (res && res.ok && res.report_md) {
    setOutput(res.report_md);
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(res.report_md);
        showPopupToast("Bug report copied!", "ok");
      } else {
        showPopupToast("Report ready in Output.", "ok");
      }
    } catch (_) {
      showPopupToast("Report ready — click Copy Output.", "ok");
    }
  }
});

async function refreshFailedRequests() {
  const list = document.getElementById("failed-reqs-list");
  if (!list) return;
  const res = await runAction("failed_requests_list");
  list.textContent = "";
  const items = res && Array.isArray(res.items) ? res.items : [];
  if (!items.length) {
    const empty = document.createElement("div");
    empty.className = "muted";
    empty.textContent = "No failed requests captured.";
    list.appendChild(empty);
    return;
  }
  items.slice(0, 15).forEach((f) => {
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
      try {
        if (navigator.clipboard && navigator.clipboard.writeText) {
          await navigator.clipboard.writeText(cmd);
          showPopupToast("curl copied!", "ok");
        }
      } catch (_) {
        showPopupToast("Copy failed — see Output.", "err");
      }
      setOutput(cmd);
    });
    const mockBtn = document.createElement("button");
    mockBtn.type = "button";
    mockBtn.className = "ai-code-btn";
    mockBtn.textContent = "Mock 200";
    mockBtn.addEventListener("click", () => {
      let pat = f.url;
      try {
        const pn = new URL(f.url).pathname;
        pat = (pn && pn !== "/") ? pn : f.url;
      } catch (_) {}
      runAction("set_network_mock", { mock: { url_pattern: pat, status: 200, headers: { "Content-Type": "application/json" }, body: '{"ok":true,"mocked":true}' } });
    });
    acts.appendChild(curlBtn);
    acts.appendChild(mockBtn);
    row.appendChild(meta);
    row.appendChild(acts);
    list.appendChild(row);
  });
}
onEl("btn-failed-reqs", "click", refreshFailedRequests);
onEl("btn-failed-reqs-clear", "click", async () => {
  await runAction("clear_failed_requests");
  await refreshFailedRequests();
});

onEl("btn-scan-ports", "click", async () => {
  const bar = document.getElementById("dev-ports-bar");
  if (!bar) return;
  bar.textContent = "Scanning loopback ports...";
  const res = await runAction("scan_dev_servers");
  bar.textContent = "";
  const servers = res && Array.isArray(res.servers) ? res.servers : [];
  servers.forEach((s) => {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = s.up ? "port-chip up" : "port-chip";
    chip.textContent = `:${s.port}${s.up ? " UP" : ""}`;
    chip.addEventListener("click", () => {
      if (isValidLoopbackHttpUrl(s.url)) browser.tabs.create({ url: s.url });
    });
    bar.appendChild(chip);
  });
});

// === Popup Width Switcher & Wide Window Pop Out ===
const POPUP_WIDTH_KEY = "hagibis_popup_width_v1";
const POPUP_WIDTH_PRESETS = [
  { id: "default", label: "580px" },
  { id: "wide", label: "680px" },
  { id: "ultra", label: "760px" },
  { id: "compact", label: "460px" },
];

function applyPopupWidthPreset(presetId) {
  const found = POPUP_WIDTH_PRESETS.find((p) => p.id === presetId) || POPUP_WIDTH_PRESETS[0];
  const body = (typeof document !== "undefined" && document.body) ? document.body : null;
  if (body && body.dataset) body.dataset.popupWidth = found.id;
  const btn = document.getElementById("btn-popup-width");
  if (btn) {
    btn.textContent = found.label;
    const presetPx = parseInt(found.label, 10);
    const vw = (typeof window !== "undefined" && typeof window.innerWidth === "number") ? window.innerWidth : 0;
    if (vw > 0 && Number.isFinite(presetPx) && vw < presetPx) {
      btn.title = `Width preset: ${found.label} (clamped to ${vw}px viewport). Click to cycle.`;
    } else {
      btn.title = "Cycle popup width (580px / 680px / 760px / 460px)";
    }
  }
  try {
    if (typeof localStorage !== "undefined" && localStorage && typeof localStorage.setItem === "function") {
      localStorage.setItem(POPUP_WIDTH_KEY, found.id);
    }
  } catch (_) {}
  return found.id;
}

function cyclePopupWidthPreset() {
  const body = (typeof document !== "undefined" && document.body) ? document.body : null;
  const current = (body && body.dataset && body.dataset.popupWidth) || "default";
  const idx = POPUP_WIDTH_PRESETS.findIndex((p) => p.id === current);
  const next = POPUP_WIDTH_PRESETS[(idx + 1) % POPUP_WIDTH_PRESETS.length];
  return applyPopupWidthPreset(next.id);
}

let initialPopupWidth = "default";
try {
  if (typeof localStorage !== "undefined" && localStorage && typeof localStorage.getItem === "function") {
    const saved = localStorage.getItem(POPUP_WIDTH_KEY);
    if (saved) initialPopupWidth = saved;
  }
} catch (_) {}
applyPopupWidthPreset(initialPopupWidth);

onEl("btn-popup-width", "click", cyclePopupWidthPreset);
onEl("btn-popout-sidebar", "click", () => {
  const baseUrl = (typeof browser !== "undefined" && browser && browser.runtime && typeof browser.runtime.getURL === "function")
    ? browser.runtime.getURL("sidebar.html")
    : "sidebar.html";
  const url = `${baseUrl}?surface=popout`;
  if (typeof browser !== "undefined" && browser && browser.windows && typeof browser.windows.create === "function") {
    Promise.resolve(browser.windows.create({ url, type: "popup", width: 1040, height: 780 })).catch(() => {
      if (browser.tabs && typeof browser.tabs.create === "function") {
        Promise.resolve(browser.tabs.create({ url })).catch(() => {});
      }
    });
  } else if (typeof browser !== "undefined" && browser && browser.tabs && typeof browser.tabs.create === "function") {
    Promise.resolve(browser.tabs.create({ url })).catch(() => {});
  }
});

// === P0/P1/P2 Popup Additions: Stream Push, Picked Chip, Tab Power Strip, Proxy & User-Scripts ===
function renderPopupPickedChip(el) {
  const chip = document.getElementById("picked-chip");
  const lbl = document.getElementById("picked-chip-label");
  if (!chip || !lbl) return;
  if (el && el.selector) {
    lbl.textContent = `Picked: <${el.tag || "el"}> ${el.selector}`;
    chip.classList.add("visible");
    const domSel = document.getElementById("input-dom-selector");
    if (domSel && !domSel.value) domSel.value = el.selector;
  } else {
    chip.classList.remove("visible");
  }
}

onEl("btn-picked-ask", "click", () => {
  const lbl = document.getElementById("picked-chip-label");
  submitAiPrompt(`Inspect this picked element for bugs, styling, and accessibility improvements: ${lbl ? lbl.textContent : ""}`);
});
onEl("btn-picked-clear", "click", async () => {
  await runAction("clear_picked_element");
  renderPopupPickedChip(null);
});
onEl("btn-container-delete", "click", async () => {
  const sel = document.getElementById("select-container-id");
  const csid = (sel && sel.value) ? sel.value : lastContainerId;
  if (!csid) { setOutput("Select/create a container first."); showPopupToast("Select a container first.", "err"); return; }
  const cName = (sel && sel.options && sel.selectedIndex >= 0 && sel.options[sel.selectedIndex])
    ? sel.options[sel.selectedIndex].textContent
    : csid;
  if (!armPopupConfirm(document.getElementById("btn-container-delete"), `Del "${String(cName).slice(0, 12)}"?`)) return;
  const res = await runAction("container_remove", { cookie_store_id: csid });
  if (res && res.ok) {
    lastContainerId = "";
    const listed = await runAction("container_list");
    if (listed && listed.ok && Array.isArray(listed.containers)) renderContainerSelect(listed.containers, "");
    showPopupToast(`Deleted "${cName}".`, "ok");
  } else {
    showPopupToast("Container delete failed.", "err");
  }
});
onEl("btn-tab-hard-reload", "click", () => runAction("tab_reload", { bypass_cache: true }));
onEl("btn-tab-pin", "click", async () => {
  const tl = await runAction("tab_list");
  const cur = (tl && tl.ok && Array.isArray(tl.tabs))
    ? (tl.tabs.find((t) => t && t.active && t.windowId !== undefined) || tl.tabs.find((t) => t && t.active))
    : null;
  const nextPin = !(cur && cur.pinned);
  const res = await runAction("tab_pin", { pinned: nextPin });
  if (res && res.ok) showPopupToast(nextPin ? "Tab pinned." : "Tab unpinned.", "ok");
  else showPopupToast("Pin failed.", "err");
});
onEl("btn-tab-mute", "click", async () => {
  const tl = await runAction("tab_list");
  const cur = (tl && tl.ok && Array.isArray(tl.tabs))
    ? (tl.tabs.find((t) => t && t.active && t.windowId !== undefined) || tl.tabs.find((t) => t && t.active))
    : null;
  const nextMute = !(cur && cur.mutedInfo && cur.mutedInfo.muted);
  const res = await runAction("tab_mute", { muted: nextMute });
  if (res && res.ok) showPopupToast(nextMute ? "Tab muted." : "Tab unmuted.", "ok");
  else showPopupToast("Mute failed.", "err");
});
if (typeof document !== "undefined" && typeof document.addEventListener === "function") {
  document.addEventListener("keydown", (ev) => {
    if (ev.key === "Escape" && aiInFlight) {
      ev.preventDefault();
      if (typeof ev.stopPropagation === "function") ev.stopPropagation();
      runAction("ask_hagibis_cancel").then((res) => {
        if (!localAiInFlight && res && res.ok) {
          if (liveStreamBubble && liveStreamBubble.parentNode) liveStreamBubble.parentNode.removeChild(liveStreamBubble);
          liveStreamBubble = null;
          liveStreamBody = null;
          remoteAiActive = false;
          refreshAiBusyUi();
          showPopupToast("AI request stopped.");
        }
      }).catch(() => {});
      showPopupToast("Cancelling AI request…");
    }
  });
}
onEl("btn-tab-dup", "click", () => runAction("tab_duplicate", {}));
onEl("btn-tab-pdf", "click", () => runAction("tab_save_pdf", {}));
async function stepPopupZoom(delta) {
  let cur = 1.0;
  try {
    if (browser.tabs && typeof browser.tabs.getZoom === "function") {
      cur = Number(await browser.tabs.getZoom()) || 1.0;
    }
  } catch (_) {}
  const next = Math.max(0.5, Math.min(2.5, Number((cur + delta).toFixed(2))));
  return runAction("tab_zoom", { zoom_factor: next });
}
onEl("btn-tab-zoom-in", "click", () => stepPopupZoom(0.15));
onEl("btn-tab-zoom-out", "click", () => stepPopupZoom(-0.15));
onEl("btn-proxy-add", "click", () => {
  const h = (document.getElementById("input-proxy-host") || {}).value || "";
  const u = (document.getElementById("input-proxy-url") || {}).value || "";
  if (!h.trim() || !u.trim()) { showPopupToast("Enter host pattern and proxy URL.", "err"); return; }
  runAction("proxy_rule_add", { host_pattern: h.trim(), proxy_url: u.trim() });
});
onEl("btn-proxy-clear", "click", () => runAction("proxy_rule_clear", {}));
onEl("btn-userscript-add", "click", () => {
  const m = (document.getElementById("input-userscript-match") || {}).value || "";
  const c = (document.getElementById("input-userscript-code") || {}).value || "";
  if (!m.trim() || !c.trim()) { showPopupToast("Enter match pattern and JS code.", "err"); return; }
  runAction("script_register", { matches: [m.trim()], js: [{ code: c }] });
});
onEl("btn-userscript-list", "click", () => runAction("script_list", {}));

if (typeof browser !== "undefined" && browser.runtime && typeof browser.runtime.connect === "function") {
  try {
    const port = browser.runtime.connect({ name: "hagibis_ui_stream" });
    if (port && port.onMessage && typeof port.onMessage.addListener === "function") {
      port.onMessage.addListener((ev) => {
        if (!ev || typeof ev !== "object") return;
        if (ev.type === "picked_element") renderPopupPickedChip(ev.element);
        if (ev.type === "snapshot" && ev.last_picked_element) renderPopupPickedChip(ev.last_picked_element);
        if (ev.type === "kill_switch" && typeof ev.engaged === "boolean") setKillSwitchVisual(ev.engaged);
        if (ev.type === "settings_updated" && ev.settings) {
          if (ev.settings.aiBackend === "workspace_agent" || ev.settings.aiBackend === "ollama") {
            const bEl = document.getElementById("select-ai-backend");
            if (bEl) bEl.value = ev.settings.aiBackend;
          }
          if (Array.isArray(ev.settings.promptSnippets) && typeof renderCustomSnippets === "function") {
            renderCustomSnippets(ev.settings.promptSnippets);
          }
        }
        if (ev.type === "ai_stream" && ev.stream) {
          if (localAiInFlight && activeThinkingBody && ev.stream.active && ev.stream.text) {
            const chatLog = document.getElementById("ai-chat-log");
            const stick = isPopupNearBottom(chatLog);
            activeHasStreamedText = true;
            const secs = Math.floor((Date.now() - activeThinkingStart) / 1000);
            activeThinkingBody.textContent = `${ev.stream.text}\n\n... (${secs}s)`;
            if (chatLog && stick) chatLog.scrollTop = chatLog.scrollHeight;
          } else {
            syncRemoteAiState({ ai_stream: ev.stream });
            if (!ev.stream.active && !localAiInFlight) refreshStatus().catch(() => {});
          }
        }
      });
    }
  } catch (_) {}
}
