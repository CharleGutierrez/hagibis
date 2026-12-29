"use strict";

let lastEvalError = null;

function setDtOut(val) {
  const el = document.getElementById("dt-output");
  if (!el) return;
  el.textContent = typeof val === "string" ? val : JSON.stringify(val, null, 2).slice(0, 8000);
}

async function refreshDtStatus() {
  try {
    const st = await browser.runtime.sendMessage({ type: "hagibis_ui_get_status" });
    const badge = document.getElementById("dt-badge");
    if (st && badge) {
      badge.textContent = st.connected ? "CONNECTED" : "OFFLINE";
      badge.className = st.connected ? "badge ok" : "badge err";
    }
  } catch (err) {
    setDtOut(`Status error: ${err}`);
  }
}

document.getElementById("dt-refresh").addEventListener("click", refreshDtStatus);
document.getElementById("dt-ping").addEventListener("click", async () => {
  try {
    setDtOut(await browser.runtime.sendMessage({ type: "hagibis_ui_ping" }));
  } catch (err) {
    setDtOut({ ok: false, error: String((err && err.message) || err) });
  }
  await refreshDtStatus();
});
function getInspectedTabId() {
  return browser.devtools && browser.devtools.inspectedWindow
    ? browser.devtools.inspectedWindow.tabId
    : null;
}

document.getElementById("dt-semantic-dom").addEventListener("click", async () => {
  try {
    setDtOut(await browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "semantic_dom", params: { max_nodes: 120, tab_id: getInspectedTabId() } }));
  } catch (err) {
    setDtOut({ ok: false, error: String((err && err.message) || err) });
  }
});
document.getElementById("dt-extract-intel").addEventListener("click", async () => {
  try {
    setDtOut(await browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "extract_intelligence", params: { send_native: true, tab_id: getInspectedTabId() } }));
  } catch (err) {
    setDtOut({ ok: false, error: String((err && err.message) || err) });
  }
});
document.getElementById("dt-screenshot").addEventListener("click", async () => {
  try {
    const res = await browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "capture_screenshot", params: { send_native: true, tab_id: getInspectedTabId() } });
    setDtOut({ ok: res && res.ok, byte_len: res && res.byte_len });
  } catch (err) {
    setDtOut({ ok: false, error: String((err && err.message) || err) });
  }
});
document.getElementById("dt-pick-element").addEventListener("click", async () => {
  try {
    setDtOut(await browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "start_picker", params: { tab_id: getInspectedTabId() } }));
  } catch (err) {
    setDtOut({ ok: false, error: String((err && err.message) || err) });
  }
});
document.getElementById("dt-eval-run").addEventListener("click", async () => {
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
document.getElementById("dt-send-healer").addEventListener("click", async () => {
  const tabId = getInspectedTabId();
  try {
    const ctxRes = await browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "send_page_context", params: { tab_id: tabId } });
    const healRes = lastEvalError
      ? await browser.runtime.sendMessage({ type: "hagibis_ui_run_action", action: "ask_hagibis", params: { prompt: `Self-heal error: ${lastEvalError}`, tab_id: tabId, use_ide: false } })
      : null;
    setDtOut({ ok: true, page_context: ctxRes, healer_dispatch: healRes });
  } catch (err) {
    setDtOut({ ok: false, error: String((err && err.message) || err) });
  }
});

refreshDtStatus();
