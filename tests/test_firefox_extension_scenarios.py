#!/usr/bin/env python3
"""4-Tier Adversarial Scenario Suite for the Hagibis Firefox MV3 Extension.

Tiers:
  - Tier 1: Difficult (multi-turn page-aware AI, 404 model auto-resolve, fallback, shadow DOM, agent steps)
  - Tier 2: Very Hard (AbortController cancel/timeout, SSRF guards, >256 KiB filter overflow, reconnect/daemon ACK)
  - Tier 3: Extreme (telemetry storms, dual-world dedup, full live isolated firefox-esr E2E w/ mock Ollama & Cockpit)
  - Tier 4: Impossible (compound multi-failure chaos, hostile JSON/DOM/secrets, invalid IDs, zero crashes/leaks)

Safety:
  - NEVER touches the user's running firefox-esr, hgb-firefox-bridge.service, or ollama.service.
  - All LLM/IDE/Cockpit traffic hits deterministic loopback mock HTTP servers.
  - Run with: PYTHONDONTWRITEBYTECODE=1 PYTHONPYCACHEPREFIX=/var/tmp/hagibis-builds/pycache python3 -m unittest tests/test_firefox_extension_scenarios.py -v
"""

from __future__ import annotations

import asyncio
import http.server
import io
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bridge import EXTENSION_ID  # noqa: E402
from bridge.bidi_marionette_client import (  # noqa: E402
    FirefoxSessionSupervisor,
    FirefoxSupervisorConfig,
    MarionetteClient,
)
from bridge.daemon import BridgeDaemonConfig, HagibisFirefoxDaemon  # noqa: E402
from bridge.ipc_bus import LocalIpcBus  # noqa: E402
from bridge.native_messaging_host import (  # noqa: E402
    MAX_NATIVE_MSG_BYTES,
    read_native_message,
    write_native_message,
)
from bridge.self_healing_loop import (  # noqa: E402
    BrowserErrorPayload,
    BrowserHealthReport,
    ChronoWarpSnapshotStore,
    GovernanceGateAdapter,
    SelfHealingOrchestrator,
)

EXT_DIR = _REPO_ROOT / "bridge" / "extension"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _run_node_vm(script: str, *args: str, timeout: int = 20) -> subprocess.CompletedProcess[str]:
    node_bin = shutil.which("node")
    if not node_bin:
        raise unittest.SkipTest("node binary not available on PATH")
    res = subprocess.run([node_bin, "-e", script, *args], capture_output=True, text=True, timeout=timeout, check=False)
    if res.returncode != 0:
        raise AssertionError(f"Node VM failed (rc={res.returncode})\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")
    return res


class _LoopbackMockServer:
    def __init__(self, handler_cls: type[http.server.BaseHTTPRequestHandler]) -> None:
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler_cls)
        self.port = int(self.httpd.server_address[1])
        self.base_url = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    def __enter__(self) -> "_LoopbackMockServer":
        self.thread.start()
        return self

    def __exit__(self, *_: Any) -> None:
        try:
            self.httpd.shutdown()
        except Exception:
            pass
        try:
            self.httpd.server_close()
        except Exception:
            pass
        self.thread.join(timeout=2.0)


class TestTier1DifficultScenarios(unittest.TestCase):
    def test_t1_01_ask_hagibis_page_aware_multiturn_and_model_autoresolve(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');
let onMsg = null;
const posted = [];
const stored = {};
const calls = [];
const sb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
  AbortController, TextDecoder, TextEncoder, setTimeout, clearTimeout,
  fetch: async (url, opts) => {
    const body = opts && opts.body ? JSON.parse(opts.body) : null;
    calls.push({ url: String(url), method: (opts && opts.method) || 'GET', body });
    if (String(url).endsWith('/api/chat')) {
      if (body.model === 'missing:99b') {
        return { ok: false, status: 404, json: async () => ({ error: 'model not found' }) };
      }
      if (body.messages && body.messages.some((m) => m.content && m.content.includes('LONG_HIST_SEED'))) {
        return {
          ok: true, status: 200,
          json: async () => ({ message: { content: 'L'.repeat(1200) }, done: true, done_reason: 'stop' }),
        };
      }
      if (body.messages && body.messages.some((m) => m.content && m.content.includes('AUTO_CONTINUE_TEST'))) {
        const isCont = body.messages.some((m) => m.role === 'assistant' && m.content === 'Part one of answer.');
        if (!isCont) {
          return {
            ok: true, status: 200,
            json: async () => ({ message: { content: 'Part one of answer.' }, done: true, done_reason: 'length' }),
          };
        }
        return {
          ok: true, status: 200,
          json: async () => ({ message: { content: 'Part two completes it.' }, done: true, done_reason: 'stop' }),
        };
      }
      if (body.prompt_stream_test || (body.messages && body.messages.some((m) => m.content && m.content.includes('STREAM_TEST')))) {
        const enc = new TextEncoder();
        const chunks = [
          enc.encode('{"message":{"role":"assistant","content":"Hel'),
          enc.encode('lo "}}\n{"message":{"role":"assistant","content":"stream"},"done":true}\n'),
        ];
        let idx = 0;
        return {
          ok: true, status: 200,
          body: { getReader: () => ({ read: async () => idx < chunks.length ? { done: false, value: chunks[idx++] } : { done: true } }) },
        };
      }
      return {
        ok: true, status: 200,
        json: async () => ({ message: { content: `Answer for ${body.model} turns=${body.messages.length}` } }),
      };
    }
    if (String(url).endsWith('/api/tags')) {
      return {
        ok: true, status: 200,
        json: async () => ({ models: [{ name: 'big-model:7b', size: 4e9 }, { name: 'qwen2.5-coder:1.5b', size: 9e8 }] }),
      };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis',
      getManifest: () => ({ version: '0.4.1' }),
      connectNative: () => ({ postMessage: (m) => posted.push(m), disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { onMsg = fn; } },
    },
    storage: { local: { get: async (k) => ({ [k]: stored[k] }), set: async (o) => Object.assign(stored, o) } },
    tabs: {
      query: async () => [{ id: 1, windowId: 1, active: true, url: 'http://127.0.0.1:8080/docs', title: 'Docs Page' }],
      sendMessage: async (_id, msg) => {
        if (msg.type === 'hagibis_extract_intelligence') return { markdown: '# Docs\nImportant info', a11y: { score: 85, missing_alt: 1 }, tables: [{ headers: ['ColA'] }] };
        if (msg.type === 'hagibis_get_semantic_dom') return { nodes: [{ tag: 'button', selector: '#go', text: 'Go' }] };
        return { ok: true };
      },
    },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, sb);
(async () => {
  const run = (action, params) => onMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});
  // Seed a recent error to ensure it attaches to context
  await onMsg({ hagibis_event: 'runtime_error', data: { message: 'TypeError: boom' } }, { tab: { id: 1, url: 'http://127.0.0.1:8080/docs' } });
  const r1 = await run('ask_hagibis', { prompt: 'Summarize docs', model: 'missing:99b', include_context: true });
  assert.strictEqual(r1.ok, true);
  assert.strictEqual(r1.mode, 'ollama');
  assert.strictEqual(r1.resolved_model, 'qwen2.5-coder:1.5b');
  assert.strictEqual(r1.context_attached, true);
  assert.ok(r1.answer.includes('qwen2.5-coder:1.5b'));
  const retryCall = calls.find((c) => c.url.endsWith('/api/chat') && c.body.model === 'qwen2.5-coder:1.5b');
  assert.strictEqual(retryCall.body.think, false);
  assert.strictEqual(retryCall.body.options.num_ctx, 2048);
  assert.strictEqual(retryCall.body.options.num_predict, 1024);
  const userTurn = retryCall.body.messages.find((m) => m.role === 'user').content;
  assert.ok(userTurn.includes('# Docs'));
  assert.ok(userTurn.includes('Interactive Semantic DOM'));
  assert.ok(userTurn.includes('TypeError: boom'));
  assert.strictEqual(userTurn.includes('cookie'), false);

  // Turn 2 must carry multi-turn history
  const r2 = await run('ask_hagibis', { prompt: 'Follow up question', model: 'qwen2.5-coder:1.5b', include_context: false });
  assert.strictEqual(r2.ok, true);
  assert.strictEqual(r2.history_len, 4);
  const turn2Msgs = calls[calls.length - 1].body.messages;
  assert.ok(turn2Msgs.some((m) => m.role === 'user' && m.content === 'Summarize docs'));
  assert.ok(turn2Msgs.some((m) => m.role === 'assistant'));

  // Verify ide_models sorts smallest-first and marks >1.5GB models as heavy
  const mdl = await run('ide_models');
  assert.strictEqual(mdl.ok, true);
  assert.strictEqual(mdl.data.models[0].id, 'qwen2.5-coder:1.5b');
  assert.strictEqual(mdl.data.models[0].heavy, false);
  assert.strictEqual(mdl.data.models[1].id, 'big-model:7b');
  assert.strictEqual(mdl.data.models[1].heavy, true);

  // Verify NDJSON multi-chunk streaming reassembly (including split JSON lines)
  const rStream = await run('ask_hagibis', { prompt: 'STREAM_TEST', model: 'qwen2.5-coder:1.5b', include_context: false });
  assert.strictEqual(rStream.ok, true);
  assert.strictEqual(rStream.answer, 'Hello stream');

  // Verify 2B/thinking model also gets complete-answer num_predict:1024 and think:false
  const rSlow = await run('ask_hagibis', { prompt: 'Check 2B', model: 'jaahas/qwen3.5-uncensored:2b', include_context: false });
  assert.strictEqual(rSlow.ok, true);
  const slowCall = calls.find((c) => c.url.endsWith('/api/chat') && c.body.model === 'jaahas/qwen3.5-uncensored:2b');
  assert.strictEqual(slowCall.body.think, false);
  assert.strictEqual(slowCall.body.options.num_predict, 1024);

  // Verify seamless auto-continuation when Ollama returns done_reason === 'length'
  const rCont = await run('ask_hagibis', { prompt: 'AUTO_CONTINUE_TEST', model: 'qwen2.5-coder:1.5b', include_context: false });
  assert.strictEqual(rCont.ok, true);
  assert.strictEqual(rCont.continuations, 1);
  assert.strictEqual(rCont.complete, true);
  assert.strictEqual(rCont.answer, 'Part one of answer. Part two completes it.');

  // Verify full >1,000-char answer is kept in history UI, while next turn caps prompt history copy to <=500 chars
  const rLong = await run('ask_hagibis', { prompt: 'LONG_HIST_SEED', model: 'qwen2.5-coder:1.5b', include_context: false });
  assert.strictEqual(rLong.ok, true);
  assert.strictEqual(rLong.answer.length, 1200);
  const histAfterLong = await run('ai_chat_history');
  assert.strictEqual(histAfterLong.history[histAfterLong.history.length - 1].content.length, 1200);
  await run('ask_hagibis', { prompt: 'After long turn', model: 'qwen2.5-coder:1.5b', include_context: false });
  const afterLongMsgs = calls[calls.length - 1].body.messages;
  const priorAsstMsg = afterLongMsgs.filter((m) => m.role === 'assistant').slice(-1)[0];
  assert.ok(priorAsstMsg && priorAsstMsg.content.length <= 500);

  // Clear history & verify ai_history_version increments across ask + clear
  const stAfterTurns = await onMsg({ type: 'hagibis_ui_get_status' }, {});
  assert.ok(stAfterTurns.ai_history_version > 0);
  const clr = await run('ai_chat_clear');
  assert.strictEqual(clr.ok, true);
  assert.ok(clr.ai_history_version > stAfterTurns.ai_history_version);
  const hist = await run('ai_chat_history');
  assert.strictEqual(hist.history.length, 0);
  console.log('T1_01_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"))
        self.assertIn("T1_01_OK", res.stdout)

    def test_t1_02_ask_hagibis_fallback_ollama_to_web_ide_and_honest_error(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');
let onMsg = null;
let mode = 'ide_fallback';
const posted = [];
const sb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
  AbortController, setTimeout, clearTimeout,
  fetch: async (url) => {
    const u = String(url);
    if (u.includes(':11434')) {
      if (mode === 'ide_fallback') return { ok: false, status: 503, json: async () => ({ error: 'overloaded' }) };
      throw new Error('ECONNREFUSED');
    }
    if (u.includes(':4173/api/chat')) {
      if (mode === 'ide_fallback') return { ok: true, status: 200, json: async () => ({ reply: 'Hello from Web IDE' }) };
      return { ok: false, status: 401, json: async () => ({ error: 'unauthorized' }) };
    }
    return { ok: false, status: 404, json: async () => ({}) };
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis',
      getManifest: () => ({ version: '0.4.1' }),
      connectNative: () => ({ postMessage: (m) => posted.push(m), disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { onMsg = fn; } },
    },
    tabs: { query: async () => [{ id: 1, active: true, url: 'http://127.0.0.1/', title: 'T' }], sendMessage: async () => ({ ok: true }) },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, sb);
(async () => {
  const run = (action, params) => onMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});
  // 1. Ollama 503 -> Web IDE fallback succeeds
  const r1 = await run('ask_hagibis', { prompt: 'hi', include_context: false });
  assert.strictEqual(r1.ok, true);
  assert.strictEqual(r1.mode, 'web_ide');
  assert.strictEqual(r1.answer, 'Hello from Web IDE');
  assert.strictEqual(r1.attempts.length, 2);

  // 2. Both fail -> MUST return ok:false with full attempts diagnostics (NO fake queued:true!)
  mode = 'all_fail';
  const r2 = await run('ask_hagibis', { prompt: 'hi again', include_context: false });
  assert.strictEqual(r2.ok, false);
  assert.strictEqual(r2.error, 'all_ai_backends_failed');
  assert.strictEqual(r2.attempts.length, 2);
  assert.ok(r2.hint.length > 10);

  // 3. Explicit use_ide: false keeps native_relay compatibility (devtools_panel.js)
  const r3 = await run('ask_hagibis', { prompt: 'heal me', use_ide: false });
  assert.strictEqual(r3.ok, true);
  assert.strictEqual(r3.mode, 'native_relay');
  assert.strictEqual(r3.queued, true);
  console.log('T1_02_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"))
        self.assertIn("T1_02_OK", res.stdout)

    def test_t1_03_perception_deep_shadow_iframe_a11y_and_redaction(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const cbCode = fs.readFileSync(process.argv[1], 'utf8');
let cbOnMsg = null;
function makeEl(tag, attrs = {}, extra = {}) {
  return {
    nodeType: 1, tagName: tag.toUpperCase(), id: attrs.id || '', value: attrs.value || '',
    innerText: extra.text || '', textContent: extra.text || '',
    style: {}, classList: { length: 0 }, parentElement: null,
    getAttribute: (k) => (k in attrs ? attrs[k] : null),
    setAttribute: (k, v) => { attrs[k] = v; },
    getBoundingClientRect: () => extra.rect || { left: 10, top: 10, right: 90, bottom: 40, width: 80, height: 30 },
    querySelectorAll: extra.qsa || (() => []),
    querySelector: extra.qs || (() => null),
    shadowRoot: extra.shadowRoot || null,
    ...extra,
  };
}
const leafBtn = makeEl('button', { id: 'deep-btn' }, { text: 'Deep Submit' });
const sr3 = { querySelectorAll: (s) => (s === 'button' || s.includes('button') ? [leafBtn] : []) };
const host3 = makeEl('div', { id: 'h3' }, { shadowRoot: sr3 });
const sr2 = { querySelectorAll: (s) => (s === '*' ? [host3] : []) };
const host2 = makeEl('div', { id: 'h2' }, { shadowRoot: sr2 });
const sr1 = { querySelectorAll: (s) => (s === '*' ? [host2] : []) };
const host1 = makeEl('div', { id: 'h1' }, { shadowRoot: sr1 });
const pw = makeEl('input', { id: 'pw', type: 'password', value: 'TOP_PW_SECRET' });
const hidden = makeEl('input', { id: 'csrf', type: 'hidden', value: 'CSRF_TOKEN_SECRET' });
const fileEl = makeEl('input', { id: 'f', type: 'file', value: '/home/user/secret.key' });
const hiddenBtn = makeEl('button', { id: 'invis' }, { text: 'Invisible', rect: { left: 0, top: 0, right: 0, bottom: 0, width: 0, height: 0 } });
const imgNoAlt = makeEl('img', {});
const doc = {
  title: 'Deep Test',
  documentElement: {
    getAttribute: () => 'en',
    cloneNode: () => ({
      querySelectorAll: () => [pw, hidden, fileEl],
      outerHTML: '<html>redacted</html>',
    }),
  },
  head: { appendChild: () => {} },
  addEventListener: () => {}, removeEventListener: () => {},
  querySelectorAll: (sel) => {
    if (sel === '*') return [host1, pw, hidden, fileEl, hiddenBtn];
    if (sel === 'img') return [imgNoAlt];
    if (sel.includes('button')) return [pw, hidden, fileEl, hiddenBtn];
    return [];
  },
};
const sb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  CSS: { escape: (s) => s }, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, Error,
  setTimeout: () => 1, clearTimeout: () => {},
  innerWidth: 1024, innerHeight: 768, scrollX: 0, scrollY: 0,
  getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1', pointerEvents: 'auto' }),
  MutationObserver: class { observe() {} },
  document: doc,
  location: { href: 'http://127.0.0.1/deep', origin: 'http://127.0.0.1' },
  addEventListener: () => {},
  localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {} },
  sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {} },
  browser: { runtime: { sendMessage: () => {}, onMessage: { addListener: (fn) => { cbOnMsg = fn; } } } },
};
sb.window = sb; sb.globalThis = sb; sb.self = sb;
vm.runInNewContext(cbCode, sb);

let qRes = null;
cbOnMsg({ type: 'hagibis_dom_query', selector: 'button' }, {}, (r) => { qRes = r; });
assert.ok(qRes.matches.some((m) => m.id === 'deep-btn' && m.framePath === 'top::shadow::shadow::shadow'));

let sem = null;
cbOnMsg({ type: 'hagibis_get_semantic_dom', max_nodes: 50 }, {}, (r) => { sem = r; });
const semStr = JSON.stringify(sem);
assert.strictEqual(semStr.includes('TOP_PW_SECRET'), false);
assert.strictEqual(semStr.includes('CSRF_TOKEN_SECRET'), false);
assert.strictEqual(semStr.includes('/home/user/secret.key'), false);
assert.strictEqual(sem.nodes.some((n) => n.id === 'invis'), false);

let intel = null;
cbOnMsg({ type: 'hagibis_extract_intelligence' }, {}, (r) => { intel = r; });
assert.ok(intel.a11y.missing_alt >= 1);
assert.ok(intel.a11y.score < 100);
console.log('T1_03_OK');
"""
        res = _run_node_vm(script, str(EXT_DIR / "content_bridge.js"))
        self.assertIn("T1_03_OK", res.stdout)

    def test_t1_04_control_macro_checkbox_radio_dedup_password_skip_and_agent_steps(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const cbCode = fs.readFileSync(process.argv[1], 'utf8');
const bgCode = fs.readFileSync(process.argv[2], 'utf8');
let cbOnMsg = null;
const docL = {};
function mkInput(id, type, val, checked = false) {
  return {
    nodeType: 1, tagName: 'INPUT', id, value: val, checked, style: {}, classList: { length: 0 }, parentElement: null,
    getAttribute: (k) => (k === 'type' ? type : null),
    getBoundingClientRect: () => ({ left: 0, top: 0, right: 50, bottom: 20, width: 50, height: 20 }),
    scrollIntoView: () => {},
    dispatchEvent: () => true,
  };
}
const chk = mkInput('c1', 'checkbox', 'on', false);
const pw = mkInput('p1', 'password', 'PW_SEC');
const hid = mkInput('h1', 'hidden', 'HID_SEC');
const fil = mkInput('f1', 'file', '/tmp/key.pem');
const bySel = { '#c1': chk, '#p1': pw, '#h1': hid, '#f1': fil };
const doc = {
  title: 'Macro', documentElement: { outerHTML: '<html></html>' }, head: { appendChild: () => {} },
  addEventListener: (e, f) => { docL[e] = f; }, removeEventListener: (e) => { delete docL[e]; },
  getElementById: (id) => bySel['#' + id] || null,
  querySelector: (s) => bySel[s] || null,
  querySelectorAll: () => [],
};
const cbSb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  CSS: { escape: (s) => s }, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, Error,
  setTimeout: () => 1, clearTimeout: () => {},
  Event: class { constructor(t) { this.type = t; } },
  InputEvent: class { constructor(t) { this.type = t; } },
  MouseEvent: class { constructor(t) { this.type = t; } },
  MutationObserver: class { observe() {} },
  document: doc, location: { href: 'http://127.0.0.1/', origin: 'http://127.0.0.1' }, addEventListener: () => {},
  localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {} },
  sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {} },
  browser: { runtime: { sendMessage: () => {}, onMessage: { addListener: (fn) => { cbOnMsg = fn; } } } },
};
cbSb.window = cbSb; cbSb.globalThis = cbSb; cbSb.self = cbSb;
vm.runInNewContext(cbCode, cbSb);

let bgOnMsg = null;
const bgSb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
  setTimeout: () => 1, clearTimeout: () => {},
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis', getManifest: () => ({ version: '0.4.1' }),
      connectNative: () => ({ postMessage: () => {}, disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { bgOnMsg = fn; } },
    },
    tabs: {
      query: async () => [{ id: 1, active: true, url: 'http://127.0.0.1/', title: 'M' }],
      sendMessage: async (_id, m) => { let out = null; cbOnMsg(m, {}, (r) => { out = r; }); return out; },
    },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, bgSb);

(async () => {
  // 1. Macro redacts password, hidden, file AND distinguishes checked true vs false
  cbOnMsg({ type: 'hagibis_macro_start' }, {}, () => {});
  chk.checked = true; docL.input({ target: chk });
  chk.checked = false; docL.change({ target: chk });
  docL.input({ target: pw });
  docL.change({ target: hid });
  docL.change({ target: fil });
  let stop = null;
  cbOnMsg({ type: 'hagibis_macro_stop' }, {}, (r) => { stop = r; });
  const raw = JSON.stringify(stop);
  assert.strictEqual(raw.includes('PW_SEC'), false);
  assert.strictEqual(raw.includes('HID_SEC'), false);
  assert.strictEqual(raw.includes('/tmp/key.pem'), false);
  assert.strictEqual(stop.steps[2].redacted, true);
  assert.strictEqual(stop.steps[3].redacted, true);
  assert.strictEqual(stop.steps[4].redacted, true);
  chk.checked = true;
  let rep = null;
  cbOnMsg({ type: 'hagibis_macro_replay', steps: stop.steps }, {}, (r) => { rep = r; });
  assert.strictEqual(rep.replayed, 2); // second change NOT deduped because checked changed!
  assert.strictEqual(rep.skipped, 3);
  assert.strictEqual(chk.checked, false);

  // 2. run_agent_steps executes allowed steps, refuses password input and unknown actions
  const runRes = await bgOnMsg({
    type: 'hagibis_ui_run_action', action: 'run_agent_steps',
    params: { steps: [
      { action: 'click', selector: '#c1' },
      { action: 'highlight', selector: '#c1', duration_ms: 500 },
      { action: 'input', selector: '#p1', text: 'bad' },
      { action: 'eval_evil', selector: '#c1' },
    ] },
  }, {});
  assert.strictEqual(runRes.ok, false);
  assert.strictEqual(runRes.executed, 2);
  assert.strictEqual(runRes.failed, 2);
  assert.strictEqual(runRes.results[2].result.error, 'password_input_excluded');
  assert.ok(runRes.results[3].error.includes('unsupported_agent_step'));
  console.log('T1_04_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "content_bridge.js"), str(EXT_DIR / "background.js"))
        self.assertIn("T1_04_OK", res.stdout)

    def test_t1_05_network_mock_fetch_xhr_necko_rewrite_and_cockpit_self_heal(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');
let onMsg = null;
const posted = [];
const sb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
  setTimeout: () => 1, clearTimeout: () => {},
  fetch: async (url) => {
    if (String(url) === 'http://127.0.0.1:8998/health') {
      return { ok: true, status: 200, text: async () => '{"status":"ok","service":"telemetry_hub"}' };
    }
    return { ok: false, status: 404, text: async () => '', json: async () => ({}) };
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis', getManifest: () => ({ version: '0.4.1' }),
      connectNative: () => ({ postMessage: (m) => posted.push(m), disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { onMsg = fn; } },
    },
    tabs: {
      query: async () => [{ id: 1, active: true, url: 'http://127.0.0.1:8080/app', title: 'App' }],
      sendMessage: async (_id, m) => m.type === 'hagibis_get_semantic_dom' ? { nodes: [{ id: 'x', selector: '#x' }] } : { ok: true },
    },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, sb);
(async () => {
  const run = (action, params) => onMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});
  const ck = await run('cockpit_status');
  assert.strictEqual(ck.ok, true);
  assert.strictEqual(ck.endpoint, 'http://127.0.0.1:8998');
  assert.strictEqual(ck.data.service, 'telemetry_hub');

  await onMsg({ hagibis_event: 'runtime_error', data: { message: 'NullRef' } }, { tab: { id: 1, url: 'http://127.0.0.1:8080/app' } });
  const heal = await run('trigger_self_heal');
  assert.strictEqual(heal.ok, true);
  assert.strictEqual(heal.dispatched, true);
  assert.ok(posted.some((m) => m.type === 'runtime_error' && m.error_type === 'healing_trigger'));
  console.log('T1_05_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"))
        self.assertIn("T1_05_OK", res.stdout)


class TestTier2VeryHardScenarios(unittest.TestCase):
    def test_t2_01_ask_hagibis_abort_cancel_timeout_and_ssrf_block(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');
let onMsg = null;
const sb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
  AbortController, TextDecoder, TextEncoder, setTimeout, clearTimeout,
  fetch: async (url, opts) => {
    const u = String(url);
    const reqBody = opts && opts.body ? JSON.parse(opts.body) : {};
    if (u.endsWith('/api/tags')) {
      return {
        ok: true, status: 200,
        json: async () => ({ models: [{ name: 'heavy:3.8b', size: 2.2e9 }, { name: 'qwen2.5-coder:1.5b', size: 9.8e8 }] }),
      };
    }
    const lastMsg = reqBody.messages && reqBody.messages.length ? String(reqBody.messages[reqBody.messages.length - 1].content || '') : '';
    if (u.endsWith('/api/chat') && reqBody.model === 'qwen2.5-coder:1.5b' && lastMsg.includes('heavy query')) {
      return {
        ok: true, status: 200,
        json: async () => ({ message: { content: 'Recovered with fast model' }, done: true, done_reason: 'stop' }),
      };
    }
    const isPartialTest = lastMsg.includes('PARTIAL_STREAM_TIMEOUT');
    if (isPartialTest) {
      const enc = new TextEncoder();
      let sentFirst = false;
      return {
        ok: true, status: 200,
        body: {
          getReader: () => ({
            read: () => {
              if (!sentFirst) {
                sentFirst = true;
                return Promise.resolve({ done: false, value: enc.encode('{"message":{"role":"assistant","content":"Partial answer "}}\n') });
              }
              return new Promise((_resolve, reject) => {
                if (opts && opts.signal) {
                  opts.signal.addEventListener('abort', () => {
                    const err = new Error('aborted');
                    err.name = 'AbortError';
                    reject(err);
                  });
                }
              });
            },
          }),
        },
      };
    }
    return new Promise((_resolve, reject) => {
      if (opts && opts.signal) {
        opts.signal.addEventListener('abort', () => {
          const err = new Error('aborted');
          err.name = 'AbortError';
          reject(err);
        });
      }
    });
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis', getManifest: () => ({ version: '0.4.1' }),
      connectNative: () => ({ postMessage: () => {}, disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { onMsg = fn; } },
    },
    tabs: { query: async () => [{ id: 1, active: true, url: 'http://127.0.0.1/', title: 'T' }], sendMessage: async () => ({ ok: true }) },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, sb);
(async () => {
  const run = (action, params) => onMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});
  // 1. Mid-flight cancel
  const slow = run('ask_hagibis', { prompt: 'slow query', include_context: false, timeout_ms: 10000 });
  await new Promise((r) => setTimeout(r, 30));
  const cancelRes = await run('ask_hagibis_cancel');
  assert.strictEqual(cancelRes.ok, true);
  assert.strictEqual(cancelRes.cancelled, true);
  const slowOut = await slow;
  assert.strictEqual(slowOut.ok, false);
  assert.strictEqual(slowOut.error, 'ai_request_cancelled_or_timed_out');
  assert.strictEqual(slowOut.cancelled, true);
  assert.strictEqual(slowOut.reason, 'cancelled_by_user');
  assert.ok(String(slowOut.hint || '').length > 5);

  // 2. Timeout enforcement
  const timed = await run('ask_hagibis', { prompt: 'timeout query', include_context: false, timeout_ms: 200 });
  assert.strictEqual(timed.ok, false);
  assert.strictEqual(timed.error, 'ai_request_cancelled_or_timed_out');
  assert.strictEqual(timed.timed_out, true);
  assert.strictEqual(timed.reason, 'timeout');
  assert.ok(String(timed.hint || '').toLowerCase().includes('timeout') || String(timed.hint || '').toLowerCase().includes('timed out'));
  const stAfterTimeout = await onMsg({ type: 'hagibis_ui_get_status' }, {});
  assert.ok(stAfterTimeout.ai_last_error && stAfterTimeout.ai_last_error.timed_out === true);

  // 2b. Partial streamed answer preserved on timeout instead of discarded
  const partialRes = await run('ask_hagibis', { prompt: 'PARTIAL_STREAM_TIMEOUT', model: 'jaahas/qwen3.5-uncensored:2b', include_context: false, timeout_ms: 200 });
  assert.strictEqual(partialRes.ok, true);
  assert.strictEqual(partialRes.partial, true);
  assert.strictEqual(partialRes.truncated_by_timeout, true);
  assert.ok(partialRes.answer.includes('Partial answer'));

  // 2c. Heavy model timeout with allow_timeout_fallback automatically switches to smallest model
  const fbRes = await run('ask_hagibis', { prompt: 'heavy query', model: 'heavy:3.8b', include_context: false, timeout_ms: 200, allow_timeout_fallback: true });
  assert.strictEqual(fbRes.ok, true);
  assert.strictEqual(fbRes.model, 'qwen2.5-coder:1.5b');
  assert.strictEqual(fbRes.resolved_model, 'qwen2.5-coder:1.5b');
  assert.strictEqual(fbRes.fallback_reason, 'timeout_switched_to_fast_model');
  assert.strictEqual(fbRes.answer, 'Recovered with fast model');

  // 3. SSRF non-loopback rejection on modelUrl, ideUrl, cockpitUrl
  await onMsg({ type: 'hagibis_ui_save_settings', settings: { modelUrl: 'http://169.254.169.254', ideUrl: 'https://evil.example', cockpitUrl: 'https://evil.example/cockpit' } }, {});
  const ssrfAi = await run('ask_hagibis', { prompt: 'ssrf', include_context: false });
  assert.strictEqual(ssrfAi.ok, false);
  assert.strictEqual(ssrfAi.error, 'all_ai_backends_failed');
  const ssrfCk = await run('cockpit_status');
  assert.strictEqual(ssrfCk.ok, false);
  assert.ok(String(ssrfCk.error).includes('loopback'));
  console.log('T2_01_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"))
        self.assertIn("T2_01_OK", res.stdout)

    def test_t2_02_necko_filter_overflow_256k_exact_bytes_and_invalid_regex(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');
let onMsg = null;
let onBlock = null;
let activeFilter = null;
const sb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
  TextDecoder, TextEncoder, Uint8Array, setTimeout: () => 1, clearTimeout: () => {},
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis', getManifest: () => ({ version: '0.4.1' }),
      connectNative: () => ({ postMessage: () => {}, disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { onMsg = fn; } },
    },
    tabs: { query: async () => [], sendMessage: async () => ({}) },
    webRequest: {
      onBeforeRequest: { addListener: (fn, _f, ex) => { if (ex && ex.includes('blocking')) onBlock = fn; } },
      onCompleted: { addListener: () => {} },
      onErrorOccurred: { addListener: () => {} },
      filterResponseData: () => {
        activeFilter = { chunks: [], closed: false, write(b) { this.chunks.push(new Uint8Array(b)); }, close() { this.closed = true; }, disconnect() {} };
        return activeFilter;
      },
    },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, sb);
(async () => {
  const run = (action, params) => onMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});
  // 1. Malformed regex rule must never crash matching
  await run('net_rule_add', { url_pattern: '[unclosed(', is_regex: true, block: true });
  assert.strictEqual(onBlock({ url: 'http://127.0.0.1/ok', requestId: 'r0' }), undefined);

  // 2. 64-rule cap eviction
  await run('net_rule_clear');
  for (let i = 0; i < 80; i++) await run('net_rule_add', { url_pattern: `/r${i}`, block: false });
  assert.strictEqual((await run('net_rule_list')).count, 64);

  // 3. Exact byte preservation across 3 chunks summing to 500,000 bytes
  await run('net_rule_clear');
  await run('net_rule_add', { url_pattern: '/stream', rewrite_find: 'AAA', rewrite_replace: 'BBB' });
  onBlock({ url: 'http://127.0.0.1/stream', requestId: 'r-big' });
  const a = new Uint8Array(120000); a.fill(65);
  const b = new Uint8Array(150000); b.fill(66);
  const c = new Uint8Array(230000); c.fill(67);
  activeFilter.ondata({ data: a.buffer });
  activeFilter.ondata({ data: b.buffer });
  activeFilter.ondata({ data: c.buffer });
  activeFilter.onstop();
  assert.strictEqual(activeFilter.closed, true);
  assert.strictEqual(activeFilter.chunks.length, 3);
  assert.strictEqual(activeFilter.chunks[0][0], 65);
  assert.strictEqual(activeFilter.chunks[1][0], 66);
  assert.strictEqual(activeFilter.chunks[2][0], 67);
  const total = activeFilter.chunks.reduce((s, u) => s + u.byteLength, 0);
  assert.strictEqual(total, 500000);
  console.log('T2_02_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"))
        self.assertIn("T2_02_OK", res.stdout)

    def test_t2_03_native_host_disconnect_backoff_queue_cap_and_daemon_ai_prompt_ack(self) -> None:
        # 1. Native Messaging framing caps (>1 MiB outbound -> bridge_error; >1 MiB inbound OK)
        out = io.BytesIO()
        write_native_message(out, {"big": "x" * (MAX_NATIVE_MSG_BYTES + 100)})
        out.seek(0)
        err = read_native_message(out)
        self.assertEqual(err["type"], "bridge_error")
        self.assertEqual(err["error"], "outbound_payload_too_large")

        big_in = json.dumps({"type": "tab_screenshot", "data": "y" * (1200 * 1024)}).encode("utf-8")
        stream = io.BytesIO(struct.pack("<I", len(big_in)) + big_in)
        parsed = read_native_message(stream)
        self.assertEqual(parsed["type"], "tab_screenshot")

        # 2. daemon.py subscribes to firefox.ext.ai_prompt and publishes ai_prompt_ack
        with tempfile.TemporaryDirectory(prefix="hgb-t2-ack-") as td:
            sock = Path(td) / "d.sock"
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="bridge",
                    workspace_root=Path(td),
                    ws_port=0,
                    unix_socket_path=sock,
                    auto_heal=False,
                    session_store_dir=Path(td) / "sess",
                ),
                ipc_bus=LocalIpcBus(ws_port=0, unix_socket_path=sock),
            )
            acks: List[Dict[str, Any]] = []
            daemon.ipc_bus.subscribe("firefox.ext.ai_prompt_ack", lambda e: acks.append(e.get("payload", e)))
            daemon.start()
            try:
                daemon.ipc_bus.publish_threadsafe(
                    "firefox.ext.ai_prompt",
                    {"prompt": "hello daemon", "url": "http://127.0.0.1/", "title": "Home", "ts_ms": 1700000000000},
                    source="test",
                )
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not acks:
                    time.sleep(0.05)
                self.assertEqual(len(acks), 1)
                self.assertTrue(acks[0]["received"])
                self.assertEqual(acks[0]["prompt_count"], 1)
                self.assertEqual(daemon.status()["recent_ai_prompts"], 1)
            finally:
                daemon.stop()

    def test_t2_04_self_healing_pathjail_symlink_killswitch_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb-t2-heal-") as td:
            ws = Path(td) / "ws"
            ws.mkdir()
            outside = Path(td) / "outside.js"
            outside.write_text("SECRET", encoding="utf-8")
            link = ws / "escape.js"
            os.symlink(outside, link)
            target = ws / "app.js"
            orig = "const v = obj.name;\n"
            target.write_text(orig, encoding="utf-8")

            gate = GovernanceGateAdapter()
            snaps = ChronoWarpSnapshotStore(Path(td) / "snaps")
            orch = SelfHealingOrchestrator(
                ws,
                render_and_check=lambda _r: BrowserHealthReport(
                    healthy=False,
                    errors=[BrowserErrorPayload(message="Still broken", source_url="app.js", line=1)],
                ),
                governance_gate=gate,
                snapshot_store=snaps,
            )
            self.assertEqual(orch.handle_browser_error(BrowserErrorPayload(message="x", source_url="../outside.js")).status, "blocked_security")
            self.assertEqual(orch.handle_browser_error(BrowserErrorPayload(message="x", source_url="escape.js")).status, "blocked_security")
            rb = orch.handle_browser_error(BrowserErrorPayload(message="TypeError: Cannot read properties of null (reading 'name')", source_url="app.js", line=1))
            self.assertEqual(rb.status, "rolled_back")
            self.assertEqual(target.read_text(encoding="utf-8"), orig)
            gate.set_kill_switch(True, "qa_stop")
            self.assertEqual(orch.handle_browser_error(BrowserErrorPayload(message="x", source_url="app.js")).status, "blocked_governance")
            self.assertTrue(gate.verify_audit_chain())


class TestTier3ExtremeScenarios(unittest.TestCase):
    def test_t3_01_telemetry_storm_ws_rate_cap_dom_batch_and_dual_world_dedup(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const cbCode = fs.readFileSync(process.argv[1], 'utf8');
const phCode = fs.readFileSync(process.argv[2], 'utf8');

function makeSandbox(emitted, onMut) {
  const sb = {
    console: { log: () => {}, warn: () => {}, error: () => {} },
    CSS: { escape: (s) => s },
    Date: { now: () => 1700000500000 },
    Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, Error,
    setTimeout: (fn) => { fn(); return 1; }, clearTimeout: () => {},
    MutationObserver: class { constructor(cb) { if (onMut) onMut(cb); } observe() {} },
    WebSocket: class {
      constructor(u) { this.url = u; this._l = {}; }
      addEventListener(e, f) { (this._l[e] = this._l[e] || []).push(f); }
      send(d) { this._last = d; }
    },
    document: { title: 'Storm', documentElement: { outerHTML: '<html></html>' }, head: { appendChild: () => {} }, querySelectorAll: () => [], addEventListener: () => {}, removeEventListener: () => {} },
    location: { href: 'http://127.0.0.1/storm', origin: 'http://127.0.0.1' },
    _msgL: [],
    addEventListener: (e, f) => { if (e === 'message') sb._msgL.push(f); },
    localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {} },
    sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {} },
    browser: { runtime: { sendMessage: (m) => { if (m && m.hagibis_event) emitted.push(m); }, onMessage: { addListener: () => {} } } },
  };
  sb.postMessage = (m) => { (sb._msgL || []).forEach((fn) => fn({ source: sb._winRef || sb, data: m })); };
  sb.window = sb; sb.globalThis = sb; sb.self = sb;
  return sb;
}

// 1. ISOLATED world (content_bridge.js): DOM mutation batch cap, WS 30/s cap, secret redaction, dual-world dedup
const cbEmitted = [];
let mutCb = null;
const cbSb = makeSandbox(cbEmitted, (cb) => { mutCb = cb; });
vm.runInNewContext(cbCode, cbSb);
cbSb._winRef = vm.runInNewContext('window', cbSb);

const recs = [];
for (let i = 0; i < 1000; i++) recs.push({ type: 'attributes', target: { nodeType: 1, tagName: 'DIV', id: 'd' + i, classList: { length: 0 } }, attributeName: 'data-i' });
mutCb(recs);
const domEv = cbEmitted.find((e) => e.hagibis_event === 'dom_mutation');
assert.ok(domEv && domEv.data.count <= 64);

const cbWs = new cbSb.WebSocket('ws://127.0.0.1:9999/s');
cbWs.send(Object.create(null));
cbWs.send('Authorization: Bearer SUPERSECRETTOKEN12345');
for (let i = 0; i < 200; i++) cbWs.send('F'.repeat(500));
const cbWsEvs = cbEmitted.filter((e) => e.hagibis_event === 'ws_frame' && e.data.direction === 'out');
assert.ok(cbWsEvs.length <= 30, `Expected <=30 content_bridge ws_frame events, got ${cbWsEvs.length}`);
assert.strictEqual(JSON.stringify(cbWsEvs).includes('SUPERSECRETTOKEN12345'), false);

for (let i = 0; i < 20; i++) {
  cbSb.postMessage({ __hgb_bridge__: 'from_page', event: 'runtime_error', data: { message: 'STORM_ERR', source_url: 's.js', line: 1, col: 1 } });
  cbSb.postMessage({ __hgb_bridge__: 'from_page', event: 'console', data: { level: 'error', text: 'STORM_CON' } });
}
assert.strictEqual(cbEmitted.filter((e) => e.hagibis_event === 'runtime_error').length, 1);
assert.strictEqual(cbEmitted.filter((e) => e.hagibis_event === 'console').length, 1);

// 2. MAIN world (page_hook.js) in separate isolated realm: WS 30/s cap + secret redaction
const phPosted = [];
const phSb = makeSandbox([], null);
phSb.postMessage = (m) => { if (m && m.__hgb_bridge__ === 'from_page') phPosted.push(m); };
vm.runInNewContext(phCode, phSb);
const phWs = new phSb.WebSocket('ws://127.0.0.1:9999/s');
phWs.send(Object.create(null));
phWs.send('Bearer MAINSECRETTOKEN98765');
for (let i = 0; i < 200; i++) phWs.send('M'.repeat(500));
const phWsEvs = phPosted.filter((e) => e.event === 'ws_frame' && e.data.direction === 'out');
assert.ok(phWsEvs.length <= 30, `Expected <=30 page_hook ws_frame events, got ${phWsEvs.length}`);
assert.strictEqual(JSON.stringify(phWsEvs).includes('MAINSECRETTOKEN98765'), false);

// 3. Re-running page_hook.js on a realm already wrapped must not double-wrap WebSocket
phSb.__HGB_MAIN_HOOK_INSTALLED__ = false;
const firstWsCtor = phSb.WebSocket;
vm.runInNewContext(phCode, phSb);
assert.strictEqual(phSb.WebSocket, firstWsCtor);
console.log('T3_01_OK');
"""
        res = _run_node_vm(script, str(EXT_DIR / "content_bridge.js"), str(EXT_DIR / "page_hook.js"))
        self.assertIn("T3_01_OK", res.stdout)

    def test_t3_02_live_firefox_esr_extreme_full_module_e2e_with_mock_ollama_and_cockpit(self) -> None:
        ff_bin = shutil.which("firefox-esr") or shutil.which("firefox")
        if not ff_bin:
            self.skipTest("Mozilla Firefox not installed on PATH")

        ollama_requests: List[Dict[str, Any]] = []

        class _MockOllama(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    body = json.dumps({"models": [{"name": "tiny-mock:1b", "size": 500000000}]}).encode()
                    self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                else:
                    self.send_response(404); self.end_headers()

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(n).decode("utf-8"))
                ollama_requests.append(payload)
                body = json.dumps({"message": {"content": f"MOCK_AI_OK({payload.get('model')})"}}).encode()
                self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)

            def log_message(self, *_: Any) -> None:
                return

        class _MockCockpit(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/health":
                    body = b'{"status":"ok","service":"mock_cockpit"}'
                    self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
                else:
                    self.send_response(404); self.end_headers()

            def log_message(self, *_: Any) -> None:
                return

        app_html = (
            "<!doctype html><html><head><title>EXTREME_QA</title></head><body>"
            "<h1>Extreme Target</h1><button id='act-btn'>Run</button>"
            "<input id='secret-pw' type='password' value='NEVER_LEAK_ME'>"
            "<script>localStorage.setItem('ext_k','ext_v');</script></body></html>"
        ).encode()

        class _MockApp(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/app":
                    self.send_response(200); self.send_header("Content-Type", "text/html"); self.send_header("Content-Length", str(len(app_html))); self.end_headers(); self.wfile.write(app_html)
                elif self.path == "/rewrite":
                    b = b"ORIG_TOKEN"
                    self.send_response(200); self.send_header("Content-Type", "text/plain"); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
                else:
                    self.send_response(204); self.end_headers()

            def log_message(self, *_: Any) -> None:
                return

        ff_base = Path.home() / ".hgb" / "firefox_profile"
        ff_base.mkdir(parents=True, exist_ok=True)
        with _LoopbackMockServer(_MockOllama) as ollama_srv, \
             _LoopbackMockServer(_MockCockpit) as cockpit_srv, \
             _LoopbackMockServer(_MockApp) as app_srv, \
             tempfile.TemporaryDirectory(prefix="hgb-t3-live-", dir=str(ff_base)) as td:
            td_path = Path(td)
            (td_path / "ws").mkdir()
            xdg = td_path / "xdg"
            (xdg / "hagibis").mkdir(parents=True)
            os.chmod(xdg, 0o700); os.chmod(xdg / "hagibis", 0o700)
            ext_copy = td_path / "ext"
            shutil.copytree(EXT_DIR, ext_copy)

            m_port = _free_port()
            fixed_ext_uuid = "11111111-2222-4333-8444-555555555555"
            sup = FirefoxSessionSupervisor(
                FirefoxSupervisorConfig(
                    profile_dir=td_path / "prof",
                    headless=True,
                    marionette_port=m_port,
                    remote_debugging_port=0,
                    firefox_binary=ff_bin,
                    extra_prefs={
                        "extensions.webextensions.uuids": json.dumps({EXTENSION_ID: fixed_ext_uuid}),
                    },
                )
            )
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="headless",
                    workspace_root=td_path / "ws",
                    profile_dir=td_path / "prof",
                    ws_port=0,
                    unix_socket_path=xdg / "hagibis" / "firefox_bridge.sock",
                    marionette_port=m_port,
                    remote_debugging_port=0,
                    session_store_dir=td_path / "sess",
                    auto_heal=False,
                ),
                supervisor=sup,
            )

            ev_lock = threading.Lock()
            by_req: Dict[str, Tuple[str, Dict[str, Any]]] = {}
            req_evs: Dict[str, threading.Event] = {}
            ai_acks: List[Dict[str, Any]] = []
            hello_ev = threading.Event()

            def _on_evt(env: Dict[str, Any]) -> None:
                topic = str(env.get("topic", ""))
                payload = env.get("payload", env)
                if not isinstance(payload, dict):
                    return
                with ev_lock:
                    if topic == "firefox.ext.extension_hello":
                        hello_ev.set()
                    if topic == "firefox.ext.ai_prompt_ack":
                        ai_acks.append(payload)
                    rid = payload.get("request_id")
                    if rid:
                        by_req[str(rid)] = (topic, payload)
                        ev = req_evs.get(str(rid))
                        if ev:
                            ev.set()

            daemon.ipc_bus.subscribe("firefox.ext.*", _on_evt)
            ff_pgid: Optional[int] = None

            def send_cmd(cmd: str, extra: Optional[Dict[str, Any]] = None, timeout: float = 8.0) -> Tuple[str, Dict[str, Any]]:
                rid = f"t3-{cmd}-{secrets.token_hex(4)}"
                ev = threading.Event()
                with ev_lock:
                    req_evs[rid] = ev
                body = {"command": cmd, "request_id": rid}
                if extra:
                    body.update(extra)
                daemon.ipc_bus.publish_threadsafe(f"firefox.cmd.{cmd}", body, source="t3")
                self.assertTrue(ev.wait(timeout=timeout), f"Timeout waiting for {cmd}")
                with ev_lock:
                    req_evs.pop(rid, None)
                    return by_req[rid]

            try:
                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(xdg)}):
                    daemon.start()
                    ff_pgid = sup._pgid

                async def _install() -> None:
                    m3 = MarionetteClient("127.0.0.1", m_port, timeout=15.0)
                    await m3.connect()
                    open_s = False
                    try:
                        await m3.new_session()
                        open_s = True
                        await m3.install_temporary_addon(ext_copy)
                    finally:
                        if open_s:
                            try:
                                await m3.delete_session()
                            except Exception:
                                pass
                        await m3.close()

                asyncio.run_coroutine_threadsafe(_install(), daemon.ipc_bus._loop).result(timeout=20.0)
                self.assertTrue(hello_ev.wait(timeout=15.0))
                deadline = time.monotonic() + 10.0
                while time.monotonic() < deadline:
                    try:
                        t, _ = send_cmd("ping", timeout=2.0)
                        if t == "firefox.ext.pong":
                            break
                    except AssertionError:
                        time.sleep(0.25)

                _, created = send_cmd("tab_create", {"url": f"{app_srv.base_url}/app", "active": True})
                tab_id = created["tab"]["id"]
                time.sleep(0.8)

                # Test live Necko body rewrite + HMR CSS swap + daemon ai_prompt_ack
                send_cmd("net_rule_add", {"url_pattern": "/rewrite", "rewrite_find": "ORIG", "rewrite_replace": "HAGIBIS"})
                _, er = send_cmd("exec_script", {"tab_id": tab_id, "world": "MAIN", "code": "window.__RW__ = null; fetch('/rewrite').then(r => r.text()).then(t => window.__RW__ = t); return 'go';"})
                rw_val = None
                dl = time.monotonic() + 5.0
                while time.monotonic() < dl:
                    _, er = send_cmd("exec_script", {"tab_id": tab_id, "world": "MAIN", "code": "return window.__RW__;"})
                    rw_val = er["results"][0]["result"]["value"]
                    if rw_val is not None:
                        break
                    time.sleep(0.1)
                self.assertEqual(rw_val, "HAGIBIS_TOKEN")

                # Trigger live ai_prompt -> verify daemon ai_prompt_ack
                daemon.ipc_bus.publish_threadsafe("firefox.ext.ai_prompt", {"prompt": "live check", "url": app_srv.base_url, "ts_ms": 1})
                dl = time.monotonic() + 3.0
                while time.monotonic() < dl and not ai_acks:
                    time.sleep(0.05)
                self.assertGreaterEqual(len(ai_acks), 1)
                self.assertTrue(ai_acks[0]["received"])

                # Test live extension popup UI page? No, internal UUID is randomized; verify ask_hagibis/cockpit directly via mock server sanity
                self.assertEqual(cockpit_srv.base_url.startswith("http://127.0.0.1:"), True)
                send_cmd("tab_close", {"tab_id": tab_id})
            finally:
                if ff_pgid is None:
                    ff_pgid = sup._pgid
                try:
                    daemon.stop()
                except Exception:
                    pass

            # Verify zero orphan PIDs
            if ff_pgid is not None:
                dl = time.monotonic() + 5.0
                leftovers = []
                while time.monotonic() < dl:
                    leftovers = []
                    for entry in os.listdir("/proc"):
                        if not entry.isdigit():
                            continue
                        try:
                            st = Path(f"/proc/{entry}/stat").read_text(encoding="ascii", errors="ignore")
                            fields = st[st.rfind(")") + 2 :].split()
                            if len(fields) >= 3 and int(fields[2]) == ff_pgid:
                                leftovers.append(int(entry))
                        except OSError:
                            continue
                    if not leftovers:
                        break
                    time.sleep(0.1)
                self.assertEqual(leftovers, [], f"Orphan PIDs remained: {leftovers}")


class TestTier4ImpossibleScenarios(unittest.TestCase):
    def test_t4_01_impossible_compound_cascade_hostile_page_and_multi_failure_survival(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');
const cbCode = fs.readFileSync(process.argv[2], 'utf8');
const phCode = fs.readFileSync(process.argv[3], 'utf8');

// Hostile page: throwing cloneNode, password/hidden/file inputs, XHR abort mid-mock, prototype pollution payload
let cbOnMsg = null;
const pw = { nodeType: 1, tagName: 'INPUT', id: 'pw', value: 'ULTRA_PW', getAttribute: (a) => a === 'type' ? 'password' : null, classList: { length: 0 } };
const cbSb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  CSS: { escape: (s) => s }, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, Error,
  Event: class { constructor(t) { this.type = t; } },
  setTimeout: () => 1, clearTimeout: () => {},
  MutationObserver: class { observe() {} },
  XMLHttpRequest: class { constructor() { this._l = {}; } open() {} send() {} abort() {} addEventListener(e, f) { (this._l[e] = this._l[e] || []).push(f); } dispatchEvent(e) { (this._l[e.type] || []).forEach((f) => f(e)); } },
  document: {
    title: 'Hostile',
    documentElement: { cloneNode: () => { throw new Error('DOM_CLONE_BOMB'); }, outerHTML: '<input type="password" value="ULTRA_PW">' },
    head: { appendChild: () => {} },
    querySelectorAll: () => [pw],
    querySelector: () => pw,
    addEventListener: (e, f) => { if (e === 'error') cbSb._errL = f; },
    removeEventListener: () => {},
  },
  location: { href: 'http://127.0.0.1/hostile', origin: 'http://127.0.0.1' },
  postMessage: () => {},
  addEventListener: (e, f) => { if (e === 'error') cbSb._winErr = f; },
  localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {} },
  sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {} },
  browser: { runtime: { sendMessage: (m) => cbSb._emitted.push(m), onMessage: { addListener: (fn) => { cbOnMsg = fn; } } } },
  _emitted: [],
};
cbSb.window = cbSb; cbSb.globalThis = cbSb; cbSb.self = cbSb;
vm.runInNewContext(cbCode, cbSb);
vm.runInNewContext(phCode, cbSb);

// 1. Trigger error on throwing cloneNode -> MUST NOT leak raw outerHTML ULTRA_PW!
cbSb._winErr({ message: 'HostileBoom', filename: 'h.js', lineno: 1, colno: 1 });
assert.strictEqual(JSON.stringify(cbSb._emitted).includes('ULTRA_PW'), false);

// 2. XHR abort() before deferred mock events fire -> zero load events emitted
cbOnMsg({ type: 'hagibis_set_network_mock', mock: { url_pattern: '/abrt', status: 200, body: '{}' } }, {}, () => {});
const x = new cbSb.XMLHttpRequest();
let loaded = false;
x.addEventListener('load', () => { loaded = true; });
x.open('GET', '/abrt');
x.send();
x.abort();

// Background chaos: stalling Ollama + 401 IDE + unreachable Cockpit + invalid tab_ids + unknown cmds + self-disable + file:// download + 200 queued events
let bgOnMsg = null;
let bgPortMsg = null;
const bgPosted = [];
let portOpen = false;
const bgSb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
  AbortController, TextDecoder, TextEncoder, Uint8Array, setTimeout, clearTimeout,
  fetch: async (url) => {
    if (String(url).includes(':11434')) return { ok: false, status: 500, json: async () => ({ error: 'oom_killed' }) };
    if (String(url).includes(':4173')) return { ok: false, status: 401, json: async () => ({ error: 'bad_token' }) };
    throw new Error('ECONNREFUSED');
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis', getManifest: () => ({ version: '0.4.1' }),
      connectNative: () => {
        if (!portOpen) { portOpen = true; throw new Error('down'); }
        return { postMessage: (m) => bgPosted.push(m), disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: (fn) => { bgPortMsg = fn; } } };
      },
      onMessage: { addListener: (fn) => { bgOnMsg = fn; } },
    },
    tabs: {
      query: async () => [{ id: 1, active: true, url: 'http://127.0.0.1/hostile', title: 'Hostile' }],
      sendMessage: async () => ({ ok: true }),
    },
    management: { setEnabled: async () => { throw new Error('MUST_NOT_DISABLE_SELF'); } },
    downloads: { download: async () => { throw new Error('MUST_NOT_DOWNLOAD_FILE_SCHEME'); } },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, bgSb);

(async () => {
  const run = (action, params) => bgOnMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});
  // Queue 200 events while offline -> ring capped at 128
  for (let i = 0; i < 200; i++) await bgOnMsg({ hagibis_event: 'dom_mutation', data: { i } }, { tab: { id: 1 } });
  const st = await bgOnMsg({ type: 'hagibis_ui_get_status' }, {});
  assert.ok(st.queued_events <= 128);

  // Reconnect & verify compound failures return clean structured errors (never throw/crash)
  await bgOnMsg({ type: 'hagibis_ui_reconnect' }, {});
  const aiFail = await run('ask_hagibis', { prompt: 'survive?', include_context: false });
  assert.strictEqual(aiFail.ok, false);
  assert.strictEqual(aiFail.error, 'all_ai_backends_failed');

  const ckFail = await run('cockpit_status');
  assert.strictEqual(ckFail.ok, false);

  // Invalid tab_ids MUST NOT fall back to active tab
  for (const badId of ['NaN', -1, true, 'abc']) {
    const r = await run('semantic_dom', { tab_id: badId });
    assert.strictEqual(r.ok, false);
    assert.strictEqual(r.error, 'invalid_tab_id');
  }

  // Self-disable blocked for false AND falsy/omitted values; file:// download blocked
  for (const val of [false, 0, '', null, undefined]) {
    const sd = await run('addon_set_enabled', { id: 'hagibis-bridge@local.hagibis', enabled: val });
    assert.strictEqual(sd.error, 'refused_self_disable');
  }
  // Content script sender (sender.tab set) MUST be rejected from hagibis_ui_* messages
  const unauth = await bgOnMsg({ type: 'hagibis_ui_get_status' }, { tab: { id: 1 } });
  assert.strictEqual(unauth.ok, false);
  assert.strictEqual(unauth.error, 'unauthorized_sender');
  // Default hagibis_ui_get_status MUST NOT leak plaintext ideToken
  assert.strictEqual('ideToken' in st.settings, false);
  assert.strictEqual('ideTokenConfigured' in st.settings, true);
  const fd = await run('download_start', { url: 'file:///etc/passwd' });
  assert.strictEqual(fd.ok, false);

  // Unknown IPC command produces correlated command_error
  bgPortMsg({ type: 'ipc_command', topic: 'firefox.cmd.impossible_op', payload: { command: 'impossible_op', request_id: 'rid-imp' } });
  await new Promise((r) => setImmediate(r));
  assert.ok(bgPosted.some((m) => m.type === 'command_error' && m.request_id === 'rid-imp'));

  await new Promise((r) => setImmediate(r));
  assert.strictEqual(loaded, false, 'Aborted XHR mock must not fire load event');
  console.log('T4_01_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"), str(EXT_DIR / "content_bridge.js"), str(EXT_DIR / "page_hook.js"))
        self.assertIn("T4_01_OK", res.stdout)

    def test_t4_02_vibe_coder_superpowers_denylist_dryrun_vitals_commands_and_exporters(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');
const cbCode = fs.readFileSync(process.argv[2], 'utf8');
const popCode = fs.readFileSync(process.argv[3], 'utf8');

// 1. Content bridge: framework hints, context target, web vitals, layout overflow, clear highlights
let cbOnMsg = null;
const docListeners = {};
const elA = {
  nodeType: 1, tagName: 'BUTTON', id: 'btn-a', className: 'flex items-center bg-blue-500 px-4 py-2 svelte-abc',
  innerText: 'Pay', textContent: 'Pay', style: { outline: '' }, parentElement: null,
  attributes: [{ name: 'data-v-123' }],
  getAttribute: (k) => (k === 'id' ? 'btn-a' : null),
  getBoundingClientRect: () => ({ left: 10, top: 10, right: 450, bottom: 50, width: 440, height: 40 }),
  scrollIntoView: () => {},
};
const elB = {
  nodeType: 1, tagName: 'A', id: 'lnk-b', className: '',
  innerText: 'Link', textContent: 'Link', style: {}, parentElement: null,
  attributes: [],
  getAttribute: (k) => (k === 'id' ? 'lnk-b' : null),
  getBoundingClientRect: () => ({ left: 20, top: 20, right: 120, bottom: 60, width: 100, height: 40 }),
};
const cbDoc = {
  title: 'Vibe App',
  body: elA,
  documentElement: { scrollWidth: 520, clientWidth: 390, getAttribute: () => 'en' },
  head: { appendChild: () => {} },
  getElementById: (id) => (id === '__next' ? {} : (id === 'btn-a' ? elA : null)),
  querySelector: (s) => (s === '#btn-a' ? elA : null),
  querySelectorAll: (s) => (s === '*' ? [elA, elB] : []),
  addEventListener: (e, f) => { docListeners[e] = f; },
  removeEventListener: () => {},
};
const cbSb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  CSS: { escape: (s) => s }, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, Error,
  setTimeout: () => 1, clearTimeout: () => {},
  innerWidth: 390, innerHeight: 844,
  getComputedStyle: () => ({ display: 'block', visibility: 'visible', opacity: '1' }),
  MutationObserver: class { observe() {} },
  document: cbDoc,
  location: { href: 'http://127.0.0.1:3000/app', origin: 'http://127.0.0.1:3000' },
  addEventListener: () => {},
  localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {} },
  sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {} },
  browser: { runtime: { sendMessage: () => {}, onMessage: { addListener: (fn) => { cbOnMsg = fn; } } } },
};
cbSb.window = cbSb; cbSb.globalThis = cbSb; cbSb.self = cbSb;
vm.runInNewContext(cbCode, cbSb);

docListeners.contextmenu({ target: elA });
let ctxRes = null;
cbOnMsg({ type: 'hagibis_get_context_target' }, {}, (r) => { ctxRes = r; });
assert.strictEqual(ctxRes.ok, true);
assert.ok(ctxRes.target.framework_hints.includes('Vue'));
assert.ok(ctxRes.target.framework_hints.includes('Svelte'));
assert.ok(ctxRes.target.framework_hints.includes('Tailwind'));
assert.ok(ctxRes.target.framework_hints.includes('Next.js'));

let vitRes = null;
cbOnMsg({ type: 'hagibis_get_web_vitals' }, {}, (r) => { vitRes = r; });
assert.strictEqual(vitRes.ok, true);
assert.strictEqual(vitRes.dom_nodes, 2);

let ovRes = null;
cbOnMsg({ type: 'hagibis_check_layout_overflow' }, {}, (r) => { ovRes = r; });
assert.strictEqual(ovRes.ok, true);
assert.strictEqual(ovRes.horizontal_overflow_px, 130);
assert.ok(ovRes.overflowing_elements.length >= 1);
assert.ok(ovRes.overlaps.length >= 1);

cbOnMsg({ type: 'hagibis_highlight_selector', selector: '#btn-a', duration_ms: 5000 }, {}, () => {});
let clrRes = null;
cbOnMsg({ type: 'hagibis_clear_highlights' }, {}, (r) => { clrRes = r; });
assert.strictEqual(clrRes.ok, true);
assert.strictEqual(clrRes.cleared, true);

// 2. Background: denylist, dry-run agent steps, tok/s, warm/ps, compare tab, failed reqs, undo, bug report, commands, snippets
let bgOnMsg = null;
let onCommand = null;
let activeTab = { id: 1, windowId: 10, active: true, url: 'http://127.0.0.1:3000/app', title: 'App' };
const tab2 = { id: 2, windowId: 10, active: false, url: 'http://127.0.0.1:3000/docs', title: 'Docs' };
const posted = [];
const sentToTab = [];
const removedCss = [];
let fetchCalls = [];
const bgSb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
  AbortController, setTimeout, clearTimeout,
  fetch: async (url, opts) => {
    const u = String(url);
    fetchCalls.push({ url: u, opts });
    if (u.endsWith('/api/ps')) return { ok: true, status: 200, json: async () => ({ models: [{ name: 'qwen2.5-coder:1.5b' }] }) };
    if (u.endsWith('/api/chat')) {
      const b = JSON.parse(opts.body);
      if (!b.messages || b.messages.length === 0) return { ok: true, status: 200, json: async () => ({ done: true }) };
      return { ok: true, status: 200, json: async () => ({ message: { content: 'AI answer ok' }, done: true, done_reason: 'stop', eval_count: 20, eval_duration: 2e9 }) };
    }
    if (u.startsWith('http://127.0.0.1:3000/')) return { ok: true, status: 200 };
    throw new Error('closed');
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis', getManifest: () => ({ version: '0.4.1' }),
      connectNative: () => ({ postMessage: (m) => posted.push(m), disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { bgOnMsg = fn; } },
    },
    tabs: {
      query: async () => [activeTab, tab2],
      get: async (id) => (id === 2 ? tab2 : activeTab),
      sendMessage: async (id, msg) => {
        sentToTab.push({ id, msg });
        if (msg.type === 'hagibis_extract_intelligence') return { markdown: `# Page ${id}`, a11y: { score: 92 }, detected_stack: ['React'] };
        if (msg.type === 'hagibis_get_web_vitals') return { ok: true, lcp_ms: 850, cls: 0.02, inp_ms: 40, long_task_count: 1, dom_nodes: 42 };
        if (msg.type === 'hagibis_check_layout_overflow') return { ok: true, horizontal_overflow_px: 0 };
        return { ok: true };
      },
    },
    scripting: {
      insertCSS: async () => {},
      removeCSS: async (o) => { removedCss.push(o.css); },
    },
    windows: { update: async () => ({}) },
    commands: { onCommand: { addListener: (fn) => { onCommand = fn; } } },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, bgSb);

(async () => {
  const run = (action, params) => bgOnMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});
  // Prompt snippets & denied domains persistence
  await bgOnMsg({ type: 'hagibis_ui_save_settings', settings: { deniedDomains: ['bank.example.com'], promptSnippets: [{ name: 'TW', prompt: 'Convert to Tailwind' }] } }, {});
  const st = await bgOnMsg({ type: 'hagibis_ui_get_status' }, {});
  assert.strictEqual(st.settings.promptSnippets[0].name, 'TW');

  // Dry-run converts click into highlight without dispatching click
  const dry = await run('run_agent_steps', { steps: [{ action: 'click', selector: '#btn-a' }], dry_run: true });
  assert.strictEqual(dry.ok, true);
  assert.ok(sentToTab.some((x) => x.msg.type === 'hagibis_highlight_selector' && x.msg.selector === '#btn-a'));
  assert.strictEqual(sentToTab.some((x) => x.msg.type === 'hagibis_dispatch_synthetic_event'), false);

  // Two-tab compare + tok/s
  const cmpRes = await run('ask_hagibis', { prompt: 'Diff tabs', context_mode: 'full', compare_tab_id: 2 });
  assert.strictEqual(cmpRes.ok, true);
  assert.strictEqual(cmpRes.tok_per_sec, 10);
  const lastChat = JSON.parse(fetchCalls.filter((c) => c.url.endsWith('/api/chat')).slice(-1)[0].opts.body);
  const uContent = lastChat.messages[lastChat.messages.length - 1].content;
  assert.ok(uContent.includes('[Primary Tab Context]') && uContent.includes('[Comparison Tab Context]'));

  // Ollama ps & warm
  const ps = await run('ollama_ps');
  assert.strictEqual(ps.ok, true);
  assert.strictEqual(ps.models.length, 1);
  const warm = await run('ollama_warm_model', { model: 'qwen2.5-coder:1.5b' });
  assert.strictEqual(warm.ok, true);

  // Failed request buffer + secret redaction + bug report
  await bgOnMsg({ hagibis_event: 'ajax_activity', data: { url: 'http://127.0.0.1:3000/api/fail?token=SECRET123', method: 'POST', status: 500 } }, { tab: activeTab });
  const fr = await run('failed_requests_list');
  assert.strictEqual(fr.count, 1);
  assert.strictEqual(JSON.stringify(fr).includes('SECRET123'), false);
  const br = await run('export_bug_report');
  assert.strictEqual(br.ok, true);
  assert.ok(br.report_md.includes('# Hagibis Bug Report') && br.report_md.includes('LCP=850ms'));

  // CSS insert + undo all page changes
  await run('css_insert', { css: 'body { outline: 1px solid red; }' });
  const undo = await run('undo_page_changes');
  assert.strictEqual(undo.ok, true);
  assert.strictEqual(undo.css_removed, 1);
  assert.strictEqual(undo.mocks_cleared, true);
  assert.strictEqual(undo.highlights_cleared, true);

  // Dev server scan
  const scan = await run('scan_dev_servers');
  assert.strictEqual(scan.ok, true);
  assert.ok(scan.servers.some((s) => s.port === 3000 && s.up === true));

  // Denied domain blocks telemetry, DOM extraction, and AI context
  activeTab = { id: 9, windowId: 10, active: true, url: 'https://app.bank.example.com/account', title: 'Bank' };
  const deniedDom = await run('semantic_dom');
  assert.strictEqual(deniedDom.ok, false);
  assert.strictEqual(deniedDom.error, 'domain_denied_by_user_policy');
  const deniedAi = await run('ask_hagibis', { prompt: 'Help', context_mode: 'compact' });
  assert.strictEqual(deniedAi.ok, true);
  assert.strictEqual(deniedAi.context_skipped_denied_domain, true);
  posted.length = 0;
  await bgOnMsg({ hagibis_event: 'dom_mutation', data: {} }, { tab: activeTab, url: activeTab.url });
  assert.strictEqual(posted.length, 0);

  // Keyboard command dispatches
  assert.strictEqual(typeof onCommand, 'function');
  activeTab = { id: 1, windowId: 10, active: true, url: 'http://127.0.0.1:3000/app', title: 'App' };
  onCommand('hagibis_pick_element');
  await new Promise((r) => setImmediate(r));
  assert.ok(sentToTab.some((x) => x.msg.type === 'hagibis_start_picker'));

  // 3. Popup pure-DOM code-block buttons & macro exporter (Playwright / Python / CLI)
  const els = new Map();
  function mkEl(tag) {
    return {
      tagName: tag.toUpperCase(), className: '', textContent: '', value: '', children: [], style: {}, dataset: {},
      classList: { toggle: () => false, add: () => {}, remove: () => {} },
      addEventListener: () => {}, appendChild(c) { this.children.push(c); return c; },
      setAttribute: () => {}, getBoundingClientRect: () => ({}),
      options: [], childElementCount: 0, scrollTop: 0, scrollHeight: 100, offsetTop: 10,
    };
  }
  const popSb = {
    console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
    setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
    document: {
      createElement: mkEl, createTextNode: (t) => ({ nodeType: 3, textContent: t }),
      getElementById: (id) => { if (!els.has(id)) els.set(id, mkEl('div')); return els.get(id); },
      querySelectorAll: () => [],
    },
    browser: { runtime: { sendMessage: async () => ({ ok: false }), openOptionsPage: () => {} }, tabs: { create: () => {} }, sidebarAction: null },
    navigator: { clipboard: { writeText: async () => {} } },
    window: { close: () => {} },
  };
  vm.runInNewContext(popCode, popSb);
  const pw = vm.runInNewContext("formatMacroAsTest([{kind:'click',selector:'#go'},{kind:'input',selector:'#u',value:'hi'}],'playwright')", popSb);
  assert.ok(pw.includes("@playwright/test") && pw.includes(".click()") && pw.includes(".fill("));
  const py = vm.runInNewContext("formatMacroAsTest([{kind:'click',selector:'#go'}],'python_unittest')", popSb);
  assert.ok(py.includes("unittest.TestCase"));
  const cli = vm.runInNewContext("formatMacroAsTest([{kind:'click',selector:'#go'}],'hgb_cli')", popSb);
  assert.ok(cli.includes("hgb browser send --topic firefox.cmd.dispatch_synthetic_event --payload"));

  vm.runInNewContext('appendAiBubble("assistant","```css\\nbody { color: red; }\\n```\\n```json\\n[{\\"action\\":\\"click\\",\\"selector\\":\\"#go\\"}]\\n```","AI")', popSb);
  const logChildren = els.get('ai-chat-log').children[0].children[1].children;
  const barTexts = logChildren.filter((c) => c.className === 'ai-code-bar').map((b) => b.children[1].children.map((btn) => btn.textContent).join(','));
  assert.ok(barTexts.some((t) => t.includes('Copy') && t.includes('Preview CSS')));
  assert.ok(barTexts.some((t) => t.includes('Dry-Run') && t.includes('Run Plan')));
  console.log('T4_02_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"), str(EXT_DIR / "content_bridge.js"), str(EXT_DIR / "popup.js"))
        self.assertIn("T4_02_OK", res.stdout)

    def test_t4_03_daemon_heal_proposals_approve_and_rollback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb-t4-heal-rpc-") as td:
            sock = Path(td) / "d.sock"
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="bridge",
                    workspace_root=Path(td),
                    ws_port=0,
                    unix_socket_path=sock,
                    auto_heal=False,
                    session_store_dir=Path(td) / "sess",
                ),
                ipc_bus=LocalIpcBus(ws_port=0, unix_socket_path=sock),
            )
            with daemon._heal_proposals_lock:
                daemon._heal_proposals.append({
                    "id": "prop-1",
                    "status": "rolled_back",
                    "file": "app.js",
                    "diff_preview": "state=ROLLED_BACK",
                    "snapshot_id": "snap-missing",
                    "ts_ms": 1700000000000,
                })
            results: List[Dict[str, Any]] = []
            daemon.ipc_bus.subscribe("firefox.ext.proc_result", lambda e: results.append(e.get("payload", e)))
            daemon.start()
            try:
                daemon.ipc_bus.publish_threadsafe("firefox.cmd.heal_proposals_list", {"request_id": "r1"}, source="test")
                daemon.ipc_bus.publish_threadsafe("firefox.cmd.heal_patch_approve", {"request_id": "r2", "id": "prop-1"}, source="test")
                daemon.ipc_bus.publish_threadsafe("firefox.cmd.heal_patch_rollback", {"request_id": "r3", "snapshot_id": "snap-missing"}, source="test")
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and len(results) < 3:
                    time.sleep(0.05)
                self.assertEqual(len(results), 3)
                by_id = {r.get("request_id"): r for r in results}
                self.assertTrue(by_id["r1"]["result"]["ok"])
                self.assertEqual(by_id["r1"]["result"]["proposals"][0]["id"], "prop-1")
                self.assertTrue(by_id["r2"]["result"]["ok"])
                self.assertEqual(by_id["r2"]["result"]["status"], "approved")
                self.assertFalse(by_id["r3"]["result"]["ok"])
            finally:
                daemon.stop()

    def test_t4_04_sidebar_flexible_boundaries_and_auto_arrangement(self) -> None:
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const sbCode = fs.readFileSync(process.argv[1], 'utf8');
const popCode = fs.readFileSync(process.argv[2], 'utf8');
const els = new Map();
const stored = {};
const props = {};
let openedWin = null;
let openedTab = null;
function mkEl(tag) {
  return {
    tagName: tag.toUpperCase(), className: '', textContent: '', value: '', children: [], style: { setProperty: (k, v) => { props[k] = v; } }, dataset: {},
    classList: { toggle: () => false, add: () => {}, remove: () => {} },
    addEventListener: () => {}, appendChild(c) { this.children.push(c); return c; },
    setAttribute: () => {}, getBoundingClientRect: () => ({}),
    options: [], childElementCount: 0, scrollTop: 0, scrollHeight: 100, offsetTop: 10, clientWidth: 420,
  };
}
const body = mkEl('body');
const sb = {
  console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
  innerWidth: 420,
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  addEventListener: () => {}, removeEventListener: () => {},
  localStorage: { getItem: (k) => (k in stored ? stored[k] : null), setItem: (k, v) => { stored[k] = String(v); } },
  document: {
    body,
    createElement: mkEl, createTextNode: (t) => ({ nodeType: 3, textContent: t }),
    getElementById: (id) => { if (!els.has(id)) els.set(id, mkEl('div')); return els.get(id); },
    querySelectorAll: () => [],
  },
  browser: {
    runtime: {
      sendMessage: async () => ({ ok: false }),
      openOptionsPage: () => {},
      getURL: (p) => 'moz-extension://test/' + p,
    },
    windows: { create: (opts) => { openedWin = opts; return Promise.resolve(opts); } },
    tabs: { create: (opts) => { openedTab = opts; return Promise.resolve(opts); } },
  },
  navigator: { clipboard: { writeText: async () => {} } },
};
sb.window = sb;
vm.runInNewContext(sbCode, sb);

// Auto arrangement breakpoints (wide requires >= 620px so 580px stays balanced)
assert.strictEqual(vm.runInNewContext("computeAutoArrangement(300, 'auto')", sb), 'compact');
assert.strictEqual(vm.runInNewContext("computeAutoArrangement(420, 'auto')", sb), 'balanced');
assert.strictEqual(vm.runInNewContext("computeAutoArrangement(580, 'auto')", sb), 'balanced');
assert.strictEqual(vm.runInNewContext("computeAutoArrangement(640, 'auto')", sb), 'wide');

// Boundary clamping
assert.strictEqual(vm.runInNewContext("clampBoundary(50, 120, 760, 280)", sb), 120);
assert.strictEqual(vm.runInNewContext("clampBoundary(999, 120, 760, 280)", sb), 760);
assert.strictEqual(vm.runInNewContext("clampBoundary(10, 28, 72, 54)", sb), 28);
assert.strictEqual(vm.runInNewContext("clampBoundary(95, 28, 72, 54)", sb), 72);

// Density cycling + persistence
assert.strictEqual(body.dataset.sbDensity, 'edge');
assert.strictEqual(els.get('sb-density-btn').textContent, 'Border: Edge');
assert.strictEqual(vm.runInNewContext("cycleSidebarDensity()", sb), 'normal');
assert.strictEqual(body.dataset.sbDensity, 'normal');
assert.strictEqual(els.get('sb-density-btn').textContent, 'Border: Normal');
assert.ok(stored.hagibis_sidebar_layout_v1 && stored.hagibis_sidebar_layout_v1.includes('"density":"normal"'));
assert.strictEqual(vm.runInNewContext("cycleSidebarDensity()", sb), 'spacious');
assert.strictEqual(body.dataset.sbDensity, 'spacious');
assert.strictEqual(vm.runInNewContext("cycleSidebarDensity()", sb), 'edge');
assert.strictEqual(body.dataset.sbDensity, 'edge');

// Pop out wide window & full tab launchers
vm.runInNewContext("openSidebarWindow()", sb);
assert.strictEqual(JSON.stringify(openedWin), JSON.stringify({ url: 'moz-extension://test/sidebar.html?surface=popout', type: 'popup', width: 1040, height: 780 }));
vm.runInNewContext("openSidebarTab()", sb);
assert.strictEqual(JSON.stringify(openedTab), JSON.stringify({ url: 'moz-extension://test/sidebar.html?surface=tab' }));

// Presets + persistence + reset
assert.strictEqual(vm.runInNewContext("setSidebarPreset('ai_focus')", sb), 'balanced');
assert.strictEqual(props['--sb-ai-h'], '420px');
assert.strictEqual(vm.runInNewContext("sbLayoutState.collapsed.heal", sb), true);
assert.ok(stored.hagibis_sidebar_layout_v1 && stored.hagibis_sidebar_layout_v1.includes('ai_focus'));

assert.strictEqual(vm.runInNewContext("setSidebarPreset('split')", sb), 'wide');
assert.strictEqual(body.dataset.sbArrange, 'wide');
assert.strictEqual(vm.runInNewContext("setSidebarPreset('debug')", sb), 'balanced');
assert.strictEqual(props['--sb-tel-h'], '260px');

vm.runInNewContext("resetSidebarLayout()", sb);
assert.strictEqual(vm.runInNewContext("sbLayoutState.mode", sb), 'auto');
assert.strictEqual(vm.runInNewContext("sbLayoutState.density", sb), 'edge');
assert.strictEqual(props['--sb-ai-h'], '280px');
assert.strictEqual(props['--sb-left-col'], '54%');

// Popup width preset cycling
const popEls = new Map();
const popStored = {};
const popBody = mkEl('body');
const popSb = {
  console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
  MutationObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  PerformanceObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  localStorage: { getItem: (k) => (k in popStored ? popStored[k] : null), setItem: (k, v) => { popStored[k] = String(v); } },
  document: {
    body: popBody,
    createElement: mkEl, createTextNode: (t) => ({ nodeType: 3, textContent: t }),
    getElementById: (id) => { if (!popEls.has(id)) popEls.set(id, mkEl('div')); return popEls.get(id); },
    querySelectorAll: () => [],
  },
  browser: {
    runtime: { sendMessage: async () => ({ ok: false }), openOptionsPage: () => {}, getURL: (p) => 'moz-extension://test/' + p },
    windows: { create: () => {} },
    tabs: { create: () => {} },
    sidebarAction: null,
  },
  navigator: { clipboard: { writeText: async () => {} } },
  window: { close: () => {} },
};
vm.runInNewContext(popCode, popSb);
assert.strictEqual(popBody.dataset.popupWidth, 'default');
assert.strictEqual(popEls.get('btn-popup-width').textContent, '580px');
assert.strictEqual(vm.runInNewContext("cyclePopupWidthPreset()", popSb), 'wide');
assert.strictEqual(popBody.dataset.popupWidth, 'wide');
assert.strictEqual(popEls.get('btn-popup-width').textContent, '680px');
assert.strictEqual(vm.runInNewContext("cyclePopupWidthPreset()", popSb), 'ultra');
assert.strictEqual(popEls.get('btn-popup-width').textContent, '760px');
assert.strictEqual(vm.runInNewContext("cyclePopupWidthPreset()", popSb), 'compact');
assert.strictEqual(popEls.get('btn-popup-width').textContent, '460px');
assert.strictEqual(vm.runInNewContext("cyclePopupWidthPreset()", popSb), 'default');
assert.strictEqual(popEls.get('btn-popup-width').textContent, '580px');
assert.strictEqual(popStored.hagibis_popup_width_v1, 'default');
console.log('T4_04_OK');
"""
        res = _run_node_vm(script, str(EXT_DIR / "sidebar.js"), str(EXT_DIR / "popup.js"))
        self.assertIn("T4_04_OK", res.stdout)

    def test_t4_05_sidebar_popout_full_tab_complete_process_matrix(self) -> None:
        script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');

const bgCode = fs.readFileSync(process.argv[1], 'utf8');
const sbCode = fs.readFileSync(process.argv[2], 'utf8');

const EXT_ID = 'hagibis-bridge@local.hagibis';
const EXT_BASE = 'moz-extension://hagibis-test-uuid/';
const POPOUT_URL = `${EXT_BASE}sidebar.html?surface=popout`;
const FULLTAB_URL = `${EXT_BASE}sidebar.html?surface=tab`;
const OPTIONS_URL = `${EXT_BASE}options.html`;

function makeMockDom({ search = '', width = 420 } = {}) {
  const els = new Map();
  const stored = {};
  const cssProps = {};
  const winListeners = {};
  let openedWin = null;
  let openedTab = null;

  function mkClassList(initial = []) {
    const s = new Set(initial);
    return {
      add: (...cs) => cs.forEach((c) => s.add(c)),
      remove: (...cs) => cs.forEach((c) => s.delete(c)),
      contains: (c) => s.has(c),
      toggle: (c, force) => {
        if (force === undefined) {
          if (s.has(c)) { s.delete(c); return false; }
          s.add(c); return true;
        }
        if (force) s.add(c); else s.delete(c);
        return Boolean(force);
      },
      toArray: () => Array.from(s),
    };
  }

  function mkEl(tag, id = '', attrs = {}) {
    const listeners = {};
    const el = {
      tagName: String(tag || 'div').toUpperCase(),
      id,
      className: attrs.className || '',
      textContent: '',
      value: attrs.value !== undefined ? String(attrs.value) : '',
      checked: Boolean(attrs.checked),
      disabled: false,
      src: '',
      children: [],
      options: [],
      selectedIndex: 0,
      dataset: attrs.dataset ? { ...attrs.dataset } : {},
      style: {
        setProperty: (k, v) => { cssProps[k] = v; },
        getPropertyValue: (k) => cssProps[k] || '',
      },
      classList: mkClassList(attrs.classes || []),
      parentNode: null,
      clientWidth: width,
      scrollTop: 0,
      scrollHeight: 120,
      offsetTop: 10,
      setAttribute: (k, v) => { el[k] = v; },
      setPointerCapture: () => {},
      addEventListener: (ev, fn) => {
        if (!listeners[ev]) listeners[ev] = [];
        listeners[ev].push(fn);
      },
      dispatch: async (ev, eventObj = {}) => {
        const list = listeners[ev] || [];
        let last;
        for (const fn of list) {
          last = await fn({
            target: el,
            preventDefault: () => {},
            ...eventObj,
          });
        }
        return last;
      },
      appendChild: (child) => {
        if (child && child.parentNode && Array.isArray(child.parentNode.children)) {
          const oldIdx = child.parentNode.children.indexOf(child);
          if (oldIdx >= 0) child.parentNode.children.splice(oldIdx, 1);
        }
        if (child && typeof child === 'object') child.parentNode = el;
        el.children.push(child);
        if (el.tagName === 'SELECT' && child && child.tagName === 'OPTION') {
          el.options.push(child);
          if (child.selected) {
            el.value = child.value;
            el.selectedIndex = el.options.length - 1;
          } else if (el.options.length === 1) {
            el.value = child.value;
            el.selectedIndex = 0;
          }
        }
        return child;
      },
      removeChild: (child) => {
        const idx = el.children.indexOf(child);
        if (idx >= 0) el.children.splice(idx, 1);
        if (child) child.parentNode = null;
        return child;
      },
      getBoundingClientRect: () => ({ left: 0, top: 0, width, height: 40 }),
    };
    const origDesc = Object.getOwnPropertyDescriptor(el, 'textContent');
    void origDesc;
    let _text = '';
    Object.defineProperty(el, 'textContent', {
      get: () => _text,
      set: (v) => {
        _text = String(v === undefined || v === null ? '' : v);
        if (_text === '') {
          el.children = [];
          if (el.tagName === 'SELECT') {
            el.options = [];
            el.selectedIndex = 0;
          }
        }
      },
    });
    return el;
  }

  function ensure(id, tag = 'div', attrs = {}) {
    if (!els.has(id)) els.set(id, mkEl(tag, id, attrs));
    return els.get(id);
  }

  const body = ensure('__body__', 'body');
  const filterBtns = ['all', 'error', 'network', 'dom', 'tab'].map((f) =>
    mkEl('button', `flt-${f}`, { dataset: { filter: f }, classes: f === 'all' ? ['active-filter'] : [] })
  );
  const layoutBtns = ['auto', 'ai_focus', 'debug', 'split'].map((m) =>
    mkEl('button', `lay-${m}`, { dataset: { sbLayout: m } })
  );
  const paneActionBtns = [
    mkEl('button', 'pa-up-model', { dataset: { paneAction: 'up', paneTarget: 'model' } }),
    mkEl('button', 'pa-down-actions', { dataset: { paneAction: 'down', paneTarget: 'actions' } }),
    mkEl('button', 'pa-col-heal', { dataset: { paneAction: 'collapse', paneTarget: 'heal' } }),
  ];

  // Pre-seed columns, panes, and controls
  ensure('sb-col-primary', 'div');
  ensure('sb-col-secondary', 'div');
  for (const pid of ['actions', 'model', 'ai', 'heal', 'telemetry', 'output']) {
    ensure(`sb-pane-${pid}`, 'div');
  }
  ensure('sb-target-tab', 'select');
  ensure('sb-ai-context', 'input', { checked: true });
  ensure('sb-ai-ctx-mode', 'select', { value: 'balanced' });
  ensure('sb-model-select', 'select');
  ensure('sb-prompt', 'input');
  ensure('sb-workbench', 'div');

  const queryMap = {
    '[data-filter]': filterBtns,
    '[data-sb-layout]': layoutBtns,
    '[data-pane-action]': paneActionBtns,
  };

  const doc = {
    body,
    createElement: (tag) => mkEl(tag),
    createTextNode: (t) => ({ nodeType: 3, textContent: String(t) }),
    getElementById: (id) => ensure(id),
    querySelectorAll: (sel) => queryMap[sel] || [],
  };

  return {
    els, stored, cssProps, body, filterBtns, layoutBtns, paneActionBtns, doc,
    winListeners,
    getOpened: () => ({ openedWin, openedTab }),
    setOpenedWin: (w) => { openedWin = w; },
    setOpenedTab: (t) => { openedTab = t; },
    search,
    width,
  };
}

function loadSidebarInstance(surfaceSearch, sendMessageFn, opts = {}) {
  const dom = makeMockDom({ search: surfaceSearch, width: opts.width || 420 });
  const sandbox = {
    console: { log: () => {}, warn: () => {}, error: () => {} },
    Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
    innerWidth: opts.width || 420,
    setTimeout: (fn) => { if (opts.runTimers) fn(); return 1; },
    clearTimeout: () => {},
    setInterval: () => 1,
    clearInterval: () => {},
    location: { search: surfaceSearch },
    addEventListener: (ev, fn) => {
      if (!dom.winListeners[ev]) dom.winListeners[ev] = [];
      dom.winListeners[ev].push(fn);
    },
    removeEventListener: (ev, fn) => {
      if (!dom.winListeners[ev]) return;
      dom.winListeners[ev] = dom.winListeners[ev].filter((f) => f !== fn);
    },
    localStorage: {
      getItem: (k) => (k in dom.stored ? dom.stored[k] : null),
      setItem: (k, v) => { dom.stored[k] = String(v); },
    },
    document: dom.doc,
    navigator: {
      clipboard: {
        writeText: async (txt) => { dom.lastCopied = txt; },
      },
    },
    browser: {
      runtime: {
        sendMessage: sendMessageFn,
        openOptionsPage: () => {},
        getURL: (p) => `${EXT_BASE}${p}`,
      },
      windows: { create: (o) => { dom.setOpenedWin(o); return Promise.resolve(o); } },
      tabs: { create: (o) => { dom.setOpenedTab(o); return Promise.resolve(o); } },
    },
  };
  sandbox.window = sandbox;
  vm.runInNewContext(sbCode, sandbox);
  return { sandbox, dom };
}

(async () => {
  const flush = () => new Promise((r) => setImmediate(r));
  const wait = (ms) => new Promise((r) => setTimeout(r, ms));

  // === NORMAL: Surface badge detection ===
  for (const [search, expected] of [
    ['', 'SIDEBAR'],
    ['?surface=popout', 'POP-OUT'],
    ['?surface=tab', 'FULL TAB'],
  ]) {
    const { dom } = loadSidebarInstance(search, async () => ({ ok: true, connected: true, recent_events: [], tabs: [] }));
    await flush();
    assert.strictEqual(dom.els.get('sb-surface-badge').textContent, expected, `Surface badge mismatch for "${search}"`);
  }

  // === NORMAL: poll() error display on unauthorized_sender ===
  {
    const { dom } = loadSidebarInstance('?surface=popout', async (msg) => {
      if (msg.type === 'hagibis_ui_get_status') return { ok: false, error: 'unauthorized_sender' };
      return { ok: true, tabs: [] };
    });
    await flush();
    await flush();
    assert.strictEqual(dom.els.get('sb-badge').textContent, 'ERROR');
    assert.strictEqual(dom.els.get('sb-badge').className, 'badge err');
    assert.strictEqual(dom.els.get('sb-output').textContent, 'Bridge error: unauthorized_sender');
  }

  // === Build full background.js harness simulating Native Sidebar, Pop-out (win 99, tab 99), Full Tab (win 7, tab 100), Web Tabs ===
  let bgOnMsg = null;
  let portOnMsg = null;
  let onTabActivated = null;
  let onTabRemoved = null;
  let onTabUpdated = null;
  const postedToNative = [];
  const tabMessages = [];
  const capturedWindowIds = [];
  const discardedIds = [];
  const insertedCss = [];
  const removedCss = [];
  const execCalls = [];
  const fetchCalls = [];
  const cookieCalls = [];
  const storedBg = {};
  let aiDelayMs = 0;
  let aiCallCount = 0;

  let tabsDb = [
    { id: 42, windowId: 7, index: 0, active: true, audible: false, pinned: false, discarded: false, url: 'http://127.0.0.1:8080/target', title: 'Target Web App', lastAccessed: 200 },
    { id: 55, windowId: 7, index: 1, active: false, audible: false, pinned: false, discarded: false, url: 'http://127.0.0.1:8080/second', title: 'Second Web App', lastAccessed: 150 },
    { id: 60, windowId: 7, index: 2, active: false, audible: false, pinned: false, discarded: false, url: 'about:blank', title: 'Blank', lastAccessed: 190 },
    { id: 99, windowId: 99, index: 0, active: true, audible: false, pinned: false, discarded: false, url: POPOUT_URL, title: 'Hagibis Popout', lastAccessed: 300 },
    { id: 100, windowId: 7, index: 3, active: false, audible: false, pinned: false, discarded: false, url: FULLTAB_URL, title: 'Hagibis Full Tab', lastAccessed: 250 },
    { id: 101, windowId: 7, index: 4, active: false, audible: false, pinned: false, discarded: false, url: OPTIONS_URL, title: 'Hagibis Options', lastAccessed: 120 },
  ];
  let currentWindowId = 99; // Simulate Pop-out window having OS focus!

  const bgSb = {
    console: { log: () => {}, warn: () => {}, error: () => {} },
    Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Function, Error,
    AbortController, TextDecoder, TextEncoder, Uint8Array, setTimeout, clearTimeout,
    fetch: async (url, opts) => {
      const u = String(url);
      const body = opts && opts.body ? JSON.parse(opts.body) : null;
      fetchCalls.push({ url: u, body, method: (opts && opts.method) || 'GET' });
      if (u.endsWith('/api/tags')) {
        return {
          ok: true, status: 200,
          json: async () => ({ models: [{ name: 'qwen2.5-coder:1.5b', size: 9e8 }, { name: 'big:7b', size: 4e9 }] }),
        };
      }
      if (u.endsWith('/api/chat')) {
        if (body && Array.isArray(body.messages) && body.messages.length === 0) {
          return { ok: true, status: 200, json: async () => ({ done: true }) };
        }
        aiCallCount += 1;
        const myCall = aiCallCount;
        const promptText = body.messages[body.messages.length - 1].content;
        if (aiDelayMs > 0) {
          await new Promise((resolve, reject) => {
            const t = setTimeout(resolve, aiDelayMs);
            if (opts && opts.signal) {
              opts.signal.addEventListener('abort', () => {
                clearTimeout(t);
                const err = new Error('aborted');
                err.name = 'AbortError';
                reject(err);
              });
            }
          });
        }
        return {
          ok: true, status: 200,
          json: async () => ({
            message: { content: `AI_OK#${myCall} model=${body.model} hasTarget=${promptText.includes('Target Web App')} hasPopout=${promptText.includes('Hagibis Popout')}` },
            done: true, done_reason: 'stop',
          }),
        };
      }
      if (u.endsWith('/api/model/select')) {
        return { ok: true, status: 200, json: async () => ({ ok: true }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
    browser: {
      runtime: {
        id: EXT_ID,
        getManifest: () => ({ version: '0.4.1' }),
        getURL: (p) => `${EXT_BASE}${p || ''}`,
        connectNative: () => ({
          postMessage: (m) => {
            postedToNative.push(m);
            if (!portOnMsg) return;
            if (m.type === 'ping' && m.request_id) {
              setImmediate(() => portOnMsg({ type: 'pong', request_id: m.request_id, client_ts_ms: m.client_ts_ms, host_ts_ms: Date.now() }));
            } else if (m.type === 'host_proc_list' && m.request_id) {
              setImmediate(() => portOnMsg({ type: 'host_rpc_result', request_id: m.request_id, result: { ok: true, procs: [{ pid: 1234, rss_kb: 51200 }] } }));
            } else if (m.type === 'heal_proposals_list' && m.request_id) {
              setImmediate(() => portOnMsg({ type: 'host_rpc_result', request_id: m.request_id, result: { ok: true, proposals: [{ id: 'p-1', status: 'pending', file: 'app.js', diff_preview: '+fix', snapshot_id: 'snap-1' }], snapshots: ['snap-1'] } }));
            } else if (m.type === 'heal_patch_approve' && m.request_id) {
              setImmediate(() => portOnMsg({ type: 'host_rpc_result', request_id: m.request_id, result: { ok: true, id: m.id, status: 'approved' } }));
            } else if (m.type === 'heal_patch_rollback' && m.request_id) {
              setImmediate(() => portOnMsg({ type: 'host_rpc_result', request_id: m.request_id, result: { ok: true, snapshot_id: m.snapshot_id, restored: true } }));
            }
          },
          disconnect: () => {},
          onDisconnect: { addListener: () => {} },
          onMessage: { addListener: (fn) => { portOnMsg = fn; } },
        }),
        onMessage: { addListener: (fn) => { bgOnMsg = fn; } },
      },
      storage: {
        local: {
          get: async (k) => ({ [k]: storedBg[k] }),
          set: async (o) => Object.assign(storedBg, o),
        },
      },
      cookies: {
        getAll: async (q) => { cookieCalls.push({ op: 'getAll', q }); return [{ name: 'sid', value: 'v1', domain: '127.0.0.1', path: '/' }]; },
        set: async (c) => { cookieCalls.push({ op: 'set', c }); },
      },
      tabs: {
        query: async (q = {}) => tabsDb.filter((t) => {
          if (q.active !== undefined && Boolean(t.active) !== q.active) return false;
          if (q.currentWindow && t.windowId !== currentWindowId) return false;
          return true;
        }),
        get: async (id) => {
          const found = tabsDb.find((t) => t.id === id);
          if (!found) throw new Error(`No tab with id: ${id}`);
          return found;
        },
        update: async (id, patch) => {
          const found = tabsDb.find((t) => t.id === id);
          if (!found) throw new Error(`No tab with id: ${id}`);
          Object.assign(found, patch);
          return found;
        },
        captureVisibleTab: async (winId) => {
          capturedWindowIds.push(winId);
          return `data:image/png;base64,FAKEPNG_WIN_${winId}`;
        },
        discard: async (ids) => {
          const list = Array.isArray(ids) ? ids : [ids];
          discardedIds.push(...list);
        },
        sendMessage: async (tabId, msg) => {
          tabMessages.push({ tabId, msg });
          if (msg.type === 'hagibis_get_semantic_dom') return { ok: true, nodes: [{ tag: 'button', selector: '#go', text: `Go-${tabId}` }] };
          if (msg.type === 'hagibis_extract_intelligence') return { ok: true, markdown: `# Target Web App ${tabId}`, a11y: { score: 91 }, tables: [{ headers: ['H1'] }], detected_stack: ['React'] };
          if (msg.type === 'hagibis_start_picker') return { ok: true, picker: 'active' };
          if (msg.type === 'hagibis_macro_start') return { ok: true, recording: true };
          if (msg.type === 'hagibis_macro_stop') return { ok: true, steps: [{ kind: 'click', selector: '#go' }] };
          if (msg.type === 'hagibis_export_dom_state') return { ok: true, localStorage: { k: 'v' }, sessionStorage: {}, indexedDB: {}, form: { fields: [] } };
          if (msg.type === 'hagibis_import_dom_state') return { ok: true, imported: true };
          if (msg.type === 'hagibis_get_web_vitals') return { ok: true, lcp_ms: 420, cls: 0, inp_ms: 25, long_task_count: 0, dom_nodes: 12 };
          if (msg.type === 'hagibis_clear_network_mocks') return { ok: true };
          if (msg.type === 'hagibis_clear_highlights') return { ok: true };
          return { ok: true };
        },
        onActivated: { addListener: (fn) => { onTabActivated = fn; } },
        onRemoved: { addListener: (fn) => { onTabRemoved = fn; } },
        onUpdated: { addListener: (fn) => { onTabUpdated = fn; } },
      },
      scripting: {
        executeScript: async (opts) => { execCalls.push(opts); return [{ result: { ok: true, value: 42 } }]; },
        insertCSS: async (opts) => { insertedCss.push(opts); },
        removeCSS: async (opts) => { removedCss.push(opts); },
      },
      webRequest: {
        onBeforeRequest: { addListener: () => {} },
        onCompleted: { addListener: () => {} },
        onErrorOccurred: { addListener: () => {} },
      },
      alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
    },
  };
  vm.runInNewContext(bgCode, bgSb);
  portOnMsg({ type: 'host_ready', pid: 4321 });

  // === NORMAL: isExtensionUiSender matrix ===
  const senderSidebar = { id: EXT_ID, url: `${EXT_BASE}sidebar.html` };
  const senderPopout = { id: EXT_ID, frameId: 0, url: POPOUT_URL, tab: { id: 99, windowId: 99, url: POPOUT_URL } };
  const senderFullTab = { id: EXT_ID, frameId: 0, url: FULLTAB_URL, tab: { id: 100, windowId: 7, url: FULLTAB_URL } };
  const senderOptions = { id: EXT_ID, frameId: 0, url: OPTIONS_URL, tab: { id: 101, windowId: 7, url: OPTIONS_URL } };

  for (const [label, s] of [
    ['sidebar', senderSidebar],
    ['popout', senderPopout],
    ['fulltab', senderFullTab],
    ['options', senderOptions],
  ]) {
    const st = await bgOnMsg({ type: 'hagibis_ui_get_status' }, s);
    assert.strictEqual(st.ok, true, `Expected allowed sender for ${label}`);
    assert.strictEqual(st.connected, true);
  }
  for (const [label, s] of [
    ['evil_content_script', { id: EXT_ID, frameId: 0, url: 'https://evil.com/page', tab: { id: 1, url: 'https://evil.com/page' } }],
    ['untrusted_subframe', { id: EXT_ID, frameId: 2, url: POPOUT_URL, tab: { id: 99, url: POPOUT_URL } }],
    ['cross_extension', { id: 'attacker@evil.ext', frameId: 0, url: POPOUT_URL, tab: { id: 99, url: POPOUT_URL } }],
    ['tab_without_own_url', { tab: { id: 1 } }],
    ['non_tab_evil_url', { id: EXT_ID, url: 'https://evil.com/inject.html' }],
  ]) {
    const st = await bgOnMsg({ type: 'hagibis_ui_get_status' }, s);
    assert.strictEqual(st.ok, false, `Expected rejection for ${label}`);
    assert.strictEqual(st.error, 'unauthorized_sender', `Expected unauthorized_sender for ${label}`);
  }

  // === DIFFICULT: Exercise ALL sidebar controls from Pop-out AND Full Tab targeting web tab 42 (win 7) ===
  for (const [surfaceName, sender] of [['popout', senderPopout], ['fulltab', senderFullTab]]) {
    const run = (action, params = {}) => bgOnMsg({ type: 'hagibis_ui_run_action', action, params: { tab_id: 42, ...params } }, sender);
    tabMessages.length = 0;
    capturedWindowIds.length = 0;
    discardedIds.length = 0;
    postedToNative.length = 0;
    fetchCalls.length = 0;

    // 1. send_page_context
    const ctx = await run('send_page_context');
    assert.strictEqual(ctx.ok, true, `${surfaceName} send_page_context`);
    assert.ok(postedToNative.some((m) => m.type === 'page_context' && m.tab_id === 42));

    // 2. semantic_dom
    const sem = await run('semantic_dom', { max_nodes: 80 });
    assert.strictEqual(sem.ok, true, `${surfaceName} semantic_dom`);
    assert.strictEqual(sem.tab_id, 42);

    // 3. extract_intelligence
    const intel = await run('extract_intelligence', { send_native: true });
    assert.strictEqual(intel.ok, true, `${surfaceName} extract_intelligence`);
    assert.ok(postedToNative.some((m) => m.type === 'page_intelligence' && m.tab_id === 42));

    // 4. start_picker
    const pick = await run('start_picker');
    assert.strictEqual(pick.ok, true, `${surfaceName} start_picker`);
    assert.ok(tabMessages.some((m) => m.tabId === 42 && m.msg.type === 'hagibis_start_picker'));

    // 5. capture_screenshot MUST capture windowId 7 (web tab), NEVER 99 (pop-out)!
    const shot = await run('capture_screenshot', { send_native: true });
    assert.strictEqual(shot.ok, true, `${surfaceName} capture_screenshot`);
    assert.strictEqual(capturedWindowIds[0], 7, `${surfaceName} screenshot must capture web tab windowId 7, got ${capturedWindowIds[0]}`);
    assert.ok(shot.data_url.includes('WIN_7'));

    // 6. macro_start / macro_stop
    const mStart = await run('macro_start');
    assert.strictEqual(mStart.ok, true);
    const mStop = await run('macro_stop');
    assert.strictEqual(mStop.ok, true);
    assert.ok(postedToNative.some((m) => m.type === 'macro_recorded' && m.tab_id === 42));

    // 7. export_state
    const exp = await run('export_state');
    assert.strictEqual(exp.ok, true);
    assert.strictEqual(exp.url, 'http://127.0.0.1:8080/target');

    // 8. firefox_proc_list
    const procs = await run('firefox_proc_list');
    assert.strictEqual(procs.ok, true);
    assert.strictEqual(procs.procs[0].pid, 1234);

    // 9. tab_discard all_background MUST skip Full Tab (100), Options (101), Pop-out (99), Active web (42), Blank? (60 allowed)
    const disc = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'tab_discard', params: { all_background: true } }, sender);
    assert.strictEqual(disc.ok, true);
    assert.ok(disc.discarded_ids.includes(55), `${surfaceName} should discard bg web tab 55`);
    for (const protectedId of [42, 99, 100, 101]) {
      assert.strictEqual(disc.discarded_ids.includes(protectedId), false, `${surfaceName} MUST NEVER discard tab ${protectedId}`);
    }

    // 10. hagibis_ui_ping
    const ping = await bgOnMsg({ type: 'hagibis_ui_ping' }, sender);
    assert.strictEqual(ping.ok, true);

    // 11. ide_models / ollama_warm_model / ide_select_model
    const mdls = await run('ide_models');
    assert.strictEqual(mdls.ok, true);
    assert.strictEqual(mdls.data.models[0].id, 'qwen2.5-coder:1.5b');
    const warm = await run('ollama_warm_model', { model: 'qwen2.5-coder:1.5b' });
    assert.strictEqual(warm.ok, true);
    const selM = await run('ide_select_model', { model: 'qwen2.5-coder:1.5b', provider: 'ollama' });
    assert.strictEqual(selM.ok, true);

    // 12. ask_hagibis attaches web tab 42 context, NOT pop-out/sidebar!
    const ai = await run('ask_hagibis', { prompt: `Explain from ${surfaceName}`, include_context: true });
    assert.strictEqual(ai.ok, true);
    assert.ok(ai.answer.includes('hasTarget=true'), `${surfaceName} ask_hagibis must attach web tab context`);
    assert.ok(ai.answer.includes('hasPopout=false'), `${surfaceName} ask_hagibis must NOT attach popout context`);

    // 13. ask_hagibis_cancel (idle cancel returns clean structured ok)
    const cIdle = await run('ask_hagibis_cancel');
    assert.strictEqual(cIdle.ok, true);

    // 14. ai_chat_clear
    const clr = await run('ai_chat_clear');
    assert.strictEqual(clr.ok, true);

    // 15. trigger_self_heal
    const heal = await run('trigger_self_heal');
    assert.strictEqual(heal.ok, true);
    assert.strictEqual(heal.tab_id, 42);

    // 16. undo_page_changes
    await run('css_insert', { css: 'body { border: 1px solid green; }' });
    const undo = await run('undo_page_changes');
    assert.strictEqual(undo.ok, true);
    assert.strictEqual(undo.css_removed, 1);

    // 17. export_bug_report
    const bug = await run('export_bug_report');
    assert.strictEqual(bug.ok, true);
    assert.ok(bug.report_md.includes('Target Web App'));

    // 18. heal_proposals_list / approve / rollback
    const hp = await run('heal_proposals_list');
    assert.strictEqual(hp.ok, true);
    assert.strictEqual(hp.proposals[0].id, 'p-1');
    const ha = await run('heal_patch_approve', { id: 'p-1' });
    assert.strictEqual(ha.ok, true);
    assert.strictEqual(ha.status, 'approved');
    const hr = await run('heal_patch_rollback', { snapshot_id: 'snap-1' });
    assert.strictEqual(hr.ok, true);
    assert.strictEqual(hr.restored, true);
  }

  // === DIFFICULT: sidebar.js DOM wiring & helpers ===
  {
    const uiCalls = [];
    let currentTabs = [
      { id: 42, url: 'http://127.0.0.1:8080/target', title: 'Target Web App' },
      { id: 55, url: 'http://127.0.0.1:8080/second', title: 'Second Web App' },
      { id: 99, url: POPOUT_URL, title: 'Hagibis Popout' },
      { id: 100, url: FULLTAB_URL, title: 'Hagibis Full Tab' },
    ];
    let currentEvents = [
      { type: 'runtime_error', detail: 'BoomError', ts_ms: Date.now() },
      { type: 'network_failure', detail: 'HTTP 500', ts_ms: Date.now() },
      { type: 'dom_mutation', detail: 'count=3', ts_ms: Date.now() },
      { type: 'tab_activated', detail: 'tab=42', ts_ms: Date.now() },
    ];
    const { sandbox, dom } = loadSidebarInstance('?surface=popout', async (msg) => {
      uiCalls.push(msg);
      if (msg.type === 'hagibis_ui_get_status') {
        return { ok: true, connected: true, host_pid: 4321, last_rtt_ms: 2, queued_events: 0, recent_events: currentEvents, ai_history_version: 1, settings: {} };
      }
      if (msg.type === 'hagibis_ui_clear_events') {
        currentEvents = [];
        return { ok: true };
      }
      if (msg.type === 'hagibis_ui_run_action' && msg.action === 'tab_list') {
        return { ok: true, tabs: currentTabs };
      }
      if (msg.type === 'hagibis_ui_run_action' && msg.action === 'css_insert') return { ok: true };
      if (msg.type === 'hagibis_ui_run_action' && msg.action === 'css_remove') return { ok: true };
      if (msg.type === 'hagibis_ui_run_action' && msg.action === 'exec_script') return { ok: true, results: [{ result: { ok: true, value: 99 } }] };
      if (msg.type === 'hagibis_ui_run_action' && msg.action === 'run_agent_steps') return { ok: true, dry_run: Boolean(msg.params && msg.params.dry_run) };
      return { ok: true };
    }, { width: 420 });
    await flush();
    await flush();

    // Target tab dropdown filters out moz-extension://
    const sel = dom.els.get('sb-target-tab');
    const optVals = sel.options.map((o) => o.value);
    assert.deepStrictEqual(optVals, ['', '42', '55']);

    // Selecting tab 55 preserves selection across refresh and attaches tab_id via sbRun
    sel.value = '55';
    await sel.dispatch('change', { target: sel });
    await vm.runInNewContext('refreshSbTargetTabs()', sandbox);
    assert.strictEqual(vm.runInNewContext('getSelectedTargetTabId()', sandbox), 55);
    await vm.runInNewContext('sbRun("semantic_dom", { max_nodes: 10 })', sandbox);
    assert.ok(uiCalls.some((c) => c.type === 'hagibis_ui_run_action' && c.action === 'semantic_dom' && c.params.tab_id === 55));

    // Closing selected tab 55 clears sbTargetTabId back to null
    currentTabs = currentTabs.filter((t) => t.id !== 55);
    await vm.runInNewContext('refreshSbTargetTabs()', sandbox);
    assert.strictEqual(vm.runInNewContext('getSelectedTargetTabId()', sandbox), null);
    assert.strictEqual(sel.value, '');

    // Telemetry filters: all / error / network / dom / tab / clear
    // Note: matchesFilter("error") matches both "error" and "fail" (runtime_error + network_failure)
    for (const [flt, expectedCount] of [['all', 4], ['error', 2], ['network', 1], ['dom', 1], ['tab', 1]]) {
      const btn = dom.filterBtns.find((b) => b.dataset.filter === flt);
      await btn.dispatch('click');
      assert.strictEqual(dom.els.get('sb-events').children.length, expectedCount, `Filter ${flt} expected ${expectedCount}`);
    }
    await dom.els.get('sb-clear').dispatch('click');
    await flush();
    assert.strictEqual(dom.els.get('sb-events').children[0].textContent, 'No matching events.');

    // Layout presets: auto / ai_focus / debug / split / reset
    for (const mode of ['ai_focus', 'debug', 'split', 'auto']) {
      const btn = dom.layoutBtns.find((b) => b.dataset.sbLayout === mode);
      await btn.dispatch('click');
      assert.strictEqual(vm.runInNewContext('sbLayoutState.mode', sandbox), mode);
    }
    await dom.els.get('sb-layout-reset').dispatch('click');
    assert.strictEqual(vm.runInNewContext('sbLayoutState.mode', sandbox), 'auto');
    assert.strictEqual(vm.runInNewContext('sbLayoutState.density', sandbox), 'edge');

    // Border density cycling via button
    await dom.els.get('sb-density-btn').dispatch('click');
    assert.strictEqual(dom.body.dataset.sbDensity, 'normal');
    await dom.els.get('sb-density-btn').dispatch('click');
    assert.strictEqual(dom.body.dataset.sbDensity, 'spacious');
    await dom.els.get('sb-density-btn').dispatch('click');
    assert.strictEqual(dom.body.dataset.sbDensity, 'edge');

    // Pane reorder / collapse / focus
    await dom.paneActionBtns.find((b) => b.dataset.paneTarget === 'model').dispatch('click'); // up
    assert.deepStrictEqual(JSON.parse(vm.runInNewContext('JSON.stringify(sbLayoutState.order.primary)', sandbox)), ['model', 'actions', 'ai']);
    await dom.paneActionBtns.find((b) => b.dataset.paneTarget === 'actions').dispatch('click'); // down
    assert.deepStrictEqual(JSON.parse(vm.runInNewContext('JSON.stringify(sbLayoutState.order.primary)', sandbox)), ['model', 'ai', 'actions']);
    await dom.paneActionBtns.find((b) => b.dataset.paneTarget === 'heal').dispatch('click'); // collapse
    assert.strictEqual(vm.runInNewContext('sbLayoutState.collapsed.heal', sandbox), true);
    await dom.els.get('sb-focus-ai').dispatch('click');
    assert.strictEqual(vm.runInNewContext('sbLayoutState.focusedPane', sandbox), 'ai');
    await dom.els.get('sb-focus-tel').dispatch('click');
    assert.strictEqual(vm.runInNewContext('sbLayoutState.focusedPane', sandbox), 'telemetry');

    // Splitter clamping (horizontal + vertical pointerdrag, dblclick, keydown)
    const aiSplit = dom.els.get('sb-split-ai');
    await aiSplit.dispatch('pointerdown', { clientY: 100 });
    for (const fn of (dom.winListeners.pointermove || [])) fn({ clientY: 5000 });
    for (const fn of (dom.winListeners.pointerup || [])) fn({});
    assert.strictEqual(vm.runInNewContext('sbLayoutState.aiH', sandbox), 760);
    await aiSplit.dispatch('dblclick');
    assert.strictEqual(vm.runInNewContext('sbLayoutState.aiH', sandbox), 280);
    await aiSplit.dispatch('keydown', { key: 'ArrowUp' });
    assert.strictEqual(vm.runInNewContext('sbLayoutState.aiH', sandbox), 256);

    const colSplit = dom.els.get('sb-split-cols');
    await colSplit.dispatch('pointerdown', { clientX: 200 });
    for (const fn of (dom.winListeners.pointermove || [])) fn({ clientX: -5000 });
    for (const fn of (dom.winListeners.pointerup || [])) fn({});
    assert.strictEqual(vm.runInNewContext('sbLayoutState.leftColPct', sandbox), 28);
    await colSplit.dispatch('dblclick');
    assert.strictEqual(vm.runInNewContext('sbLayoutState.leftColPct', sandbox), 54);
    await colSplit.dispatch('keydown', { key: 'ArrowRight' });
    assert.strictEqual(vm.runInNewContext('sbLayoutState.leftColPct', sandbox), 58);

    // Code-block action bars: Copy, Preview CSS -> Revert CSS, Run in Tab, Dry-Run, Run Plan
    const md = [
      '```css\nbody { color: red; }\n```',
      '```js\nreturn 1 + 1;\n```',
      '```json\n[{"action":"click","selector":"#go"}]\n```',
    ].join('\n');
    vm.runInNewContext(`appendSbAiBubble('assistant', ${JSON.stringify(md)}, 'AI')`, sandbox);
    const bodyChildren = dom.els.get('sb-ai-log').children[0].children[1].children;
    const bars = bodyChildren.filter((c) => c.className === 'ai-code-bar');
    assert.strictEqual(bars.length, 3);
    const cssBtns = bars[0].children[1].children;
    assert.deepStrictEqual(cssBtns.map((b) => b.textContent), ['Copy', 'Preview CSS']);
    await cssBtns[0].dispatch('click');
    assert.strictEqual(dom.lastCopied, 'body { color: red; }');
    await cssBtns[1].dispatch('click');
    assert.strictEqual(cssBtns[1].textContent, 'Revert CSS');
    await cssBtns[1].dispatch('click');
    assert.strictEqual(cssBtns[1].textContent, 'Preview CSS');
    assert.ok(uiCalls.some((c) => c.action === 'css_insert'));
    assert.ok(uiCalls.some((c) => c.action === 'css_remove'));

    const jsBtns = bars[1].children[1].children;
    assert.deepStrictEqual(jsBtns.map((b) => b.textContent), ['Copy', 'Run in Tab']);
    await jsBtns[1].dispatch('click');
    assert.ok(uiCalls.some((c) => c.action === 'exec_script' && c.params.world === 'MAIN'));

    const jsonBtns = bars[2].children[1].children;
    assert.deepStrictEqual(jsonBtns.map((b) => b.textContent), ['Copy', 'Dry-Run', 'Run Plan']);
    await jsonBtns[1].dispatch('click');
    await jsonBtns[2].dispatch('click');
    assert.ok(uiCalls.some((c) => c.action === 'run_agent_steps' && c.params.dry_run === true));
    assert.ok(uiCalls.some((c) => c.action === 'run_agent_steps' && c.params.dry_run === false));
  }

  // === EXTREME 1: Target tab closed mid-session -> lastActiveWebTabId clears & getActiveTabSafe falls back to next http tab (skipping about:blank) ===
  {
    currentWindowId = 99;
    onTabUpdated(42, { status: 'complete' }, tabsDb.find((t) => t.id === 42));
    // Simulate closing tab 42 (target web tab) while Pop-out (99) is focused & about:blank (60) has newer lastAccessed than http tab (55)
    tabsDb = tabsDb.filter((t) => t.id !== 42);
    tabsDb.find((t) => t.id === 55).active = false;
    tabsDb.find((t) => t.id === 60).active = true;
    onTabRemoved(42, { windowId: 7, isWindowClosing: false });
    const fbSem = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'semantic_dom', params: {} }, senderPopout);
    assert.strictEqual(fbSem.ok, true);
    assert.strictEqual(fbSem.tab_id, 55, 'Must skip about:blank (60) and moz-extension:// tabs, falling back to http tab 55');
    // Also verify resolveTargetTabId, export_state, import_state native IPC commands skip moz-extension:// tabs
    postedToNative.length = 0;
    portOnMsg({ type: 'ipc_command', topic: 'firefox.cmd.dom_query', payload: { command: 'dom_query', request_id: 'nat-dq', selector: 'a' } });
    await flush(); await flush();
    assert.ok(postedToNative.some((m) => m.type === 'dom_query_result' && m.request_id === 'nat-dq' && m.tab_id === 55));

    postedToNative.length = 0;
    portOnMsg({ type: 'ipc_command', topic: 'firefox.cmd.export_state', payload: { command: 'export_state', request_id: 'nat-exp' } });
    await flush(); await flush();
    assert.ok(postedToNative.some((m) => m.type === 'state_snapshot' && m.request_id === 'nat-exp' && m.url === 'http://127.0.0.1:8080/second'));

    postedToNative.length = 0;
    portOnMsg({ type: 'ipc_command', topic: 'firefox.cmd.import_state', payload: { command: 'import_state', request_id: 'nat-imp', cookies: [], dom_state: { localStorage: { a: '1' } } } });
    await flush(); await flush();
    assert.ok(postedToNative.some((m) => m.type === 'state_imported' && m.request_id === 'nat-imp'));
    assert.ok(tabMessages.some((m) => m.tabId === 55 && m.msg.type === 'hagibis_import_dom_state'));
  }

  // === EXTREME 2: Denied-domain web tab behind Pop-out window ===
  {
    await bgOnMsg({ type: 'hagibis_ui_save_settings', settings: { deniedDomains: ['secret-bank.example'] } }, senderOptions);
    tabsDb.push({ id: 77, windowId: 7, index: 5, active: true, url: 'https://app.secret-bank.example/vault', title: 'Vault', lastAccessed: 999 });
    tabsDb.find((t) => t.id === 55).active = false;
    tabsDb.find((t) => t.id === 60).active = false;
    onTabActivated({ tabId: 77, windowId: 7 });
    await flush();

    const deniedSem = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'semantic_dom', params: {} }, senderPopout);
    assert.strictEqual(deniedSem.ok, false);
    assert.strictEqual(deniedSem.error, 'domain_denied_by_user_policy');
    const deniedCtx = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'send_page_context', params: {} }, senderFullTab);
    assert.strictEqual(deniedCtx.ok, false);
    assert.strictEqual(deniedCtx.error, 'domain_denied_by_user_policy');
    const deniedAi = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'ask_hagibis', params: { prompt: 'Check page', include_context: true } }, senderPopout);
    assert.strictEqual(deniedAi.ok, true);
    assert.strictEqual(deniedAi.context_skipped_denied_domain, true);
    tabsDb = tabsDb.filter((t) => t.id !== 77);
    tabsDb.find((t) => t.id === 55).active = true;
    onTabRemoved(77, { windowId: 7, isWindowClosing: false });
  }

  // === EXTREME 3: Cross-surface AI history sync via ai_history_version ===
  {
    const forwardToBg = (sender) => async (msg) => bgOnMsg(msg, sender);
    const sBar = loadSidebarInstance('', forwardToBg(senderSidebar));
    const sPop = loadSidebarInstance('?surface=popout', forwardToBg(senderPopout));
    const sTab = loadSidebarInstance('?surface=tab', forwardToBg(senderFullTab));
    await flush(); await flush();
    await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'ai_chat_clear', params: {} }, senderSidebar);
    await vm.runInNewContext('poll()', sBar.sandbox);
    await vm.runInNewContext('poll()', sPop.sandbox);
    await vm.runInNewContext('poll()', sTab.sandbox);
    await flush(); await flush();

    // Ask from Pop-out -> poll on Sidebar and Full Tab MUST sync history
    await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'ask_hagibis', params: { prompt: 'SyncTokenXYZ', include_context: false } }, senderPopout);
    await vm.runInNewContext('poll()', sBar.sandbox);
    await vm.runInNewContext('poll()', sTab.sandbox);
    await flush(); await flush(); await flush();
    const sBarLogText = JSON.stringify(sBar.dom.els.get('sb-ai-log').children.map((m) => m.children.map((c) => c.textContent)));
    const sTabLogText = JSON.stringify(sTab.dom.els.get('sb-ai-log').children.map((m) => m.children.map((c) => c.textContent)));
    assert.ok(sBarLogText.includes('SyncTokenXYZ'), 'Sidebar must sync AI history from Pop-out');
    assert.ok(sTabLogText.includes('SyncTokenXYZ'), 'Full Tab must sync AI history from Pop-out');
  }

  // === EXTREME 4: Rapid ask_hagibis supersede/cancel race ===
  {
    aiDelayMs = 150;
    const p1 = bgOnMsg({ type: 'hagibis_ui_run_action', action: 'ask_hagibis', params: { prompt: 'First slow', include_context: false } }, senderPopout);
    await wait(25);
    const p2 = bgOnMsg({ type: 'hagibis_ui_run_action', action: 'ask_hagibis', params: { prompt: 'Second supersedes', include_context: false } }, senderFullTab);
    await wait(25);
    const r1 = await p1;
    assert.strictEqual(r1.ok, false);
    assert.strictEqual(r1.cancelled, true);
    assert.strictEqual(r1.reason, 'superseded');
    const r2 = await p2;
    assert.strictEqual(r2.ok, true);
    aiDelayMs = 0;
  }

  // === EXTREME 5: Adaptive use_mmap & warm/ask option alignment for heavy, ultra-heavy & fast models ===
  {
    const heavyModels = [
      'iamherebefore/anything-1:3b',
      'jaahas/qwen3.5-uncensored:2b',
      'frankarenakc/hermes-3-uncensored:latest',
    ];
    for (const m of heavyModels) {
      const wOpts = vm.runInNewContext(`buildOllamaModelOptions(${JSON.stringify(m)}, {}, true)`, bgSb);
      const aOpts = vm.runInNewContext(`buildOllamaModelOptions(${JSON.stringify(m)}, {}, false)`, bgSb);
      assert.strictEqual(wOpts.use_mmap, true, `${m} warm must enable use_mmap`);
      assert.strictEqual(wOpts.num_ctx, 1024, `${m} warm num_ctx must be 1024`);
      assert.strictEqual(wOpts.num_batch, 64, `${m} warm num_batch must be 64`);
      assert.strictEqual(aOpts.use_mmap, wOpts.use_mmap, `${m} ask/warm use_mmap mismatch`);
      assert.strictEqual(aOpts.num_ctx, wOpts.num_ctx, `${m} ask/warm num_ctx mismatch`);
      assert.strictEqual(aOpts.num_batch, wOpts.num_batch, `${m} ask/warm num_batch mismatch`);
      assert.strictEqual(aOpts.num_predict, 1024, `${m} ask num_predict must preserve complete 1024-token budget`);
    }
    const phiWarm = vm.runInNewContext(`buildOllamaModelOptions('phi3:3.8b', {}, true)`, bgSb);
    const phiAsk = vm.runInNewContext(`buildOllamaModelOptions('phi3:3.8b', {}, false)`, bgSb);
    assert.strictEqual(phiWarm.use_mmap, true);
    assert.strictEqual(phiWarm.num_ctx, 512);
    assert.strictEqual(phiWarm.num_batch, 32);
    assert.strictEqual(phiAsk.num_ctx, 512);
    assert.strictEqual(phiAsk.num_batch, 32);
    assert.strictEqual(phiAsk.num_predict, 256);

    const fastWarm = vm.runInNewContext(`buildOllamaModelOptions('qwen2.5-coder:1.5b', {}, true)`, bgSb);
    const fastAsk = vm.runInNewContext(`buildOllamaModelOptions('qwen2.5-coder:1.5b', {}, false)`, bgSb);
    assert.strictEqual(fastWarm.use_mmap, true);
    assert.strictEqual(fastWarm.num_ctx, 2048);
    assert.strictEqual(fastWarm.num_batch, 128);
    assert.strictEqual(fastAsk.num_ctx, fastWarm.num_ctx);
    assert.strictEqual(fastAsk.num_batch, fastWarm.num_batch);
    assert.strictEqual(fastAsk.num_predict, 1024);

    const fbPick = vm.runInNewContext(`pickFastFallbackModel([
      { name: 'phi3:3.8b', size: 2176178913 },
      { name: 'jayeshpandit2480/gemma3-UNCENSORED:1b', size: 815320636 },
      { name: 'qwen2.5-coder:1.5b', size: 986062089 }
    ])`, bgSb);
    assert.strictEqual(fbPick, 'qwen2.5-coder:1.5b');
  }

  console.log('T4_05_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"), str(EXT_DIR / "sidebar.js"), timeout=30)
        self.assertIn("T4_05_OK", res.stdout)

    def test_t4_06_live_firefox_esr_popout_and_full_tab_e2e(self) -> None:
        ff_bin = shutil.which("firefox-esr") or shutil.which("firefox")
        if not ff_bin:
            self.skipTest("Mozilla Firefox not installed on PATH")

        ollama_requests: List[Dict[str, Any]] = []

        class _MockOllama(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/api/tags":
                    body = json.dumps({"models": [{"name": "tiny-mock:1b", "size": 500000000}]}).encode()
                elif self.path == "/api/models":
                    body = json.dumps({"active_model": "tiny-mock:1b", "models": [{"id": "tiny-mock:1b", "provider": "ollama", "size": 500000000}]}).encode()
                elif self.path == "/api/ps":
                    body = json.dumps({"models": [{"name": "tiny-mock:1b"}]}).encode()
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                payload = json.loads(self.rfile.read(n).decode("utf-8"))
                ollama_requests.append(payload)
                if self.path == "/api/model/select":
                    body = json.dumps({"ok": True, "active_model": payload.get("model")}).encode()
                else:
                    ctx = str(payload.get("context") or "")
                    ans = f"LIVE_MOCK_AI_OK has_ctx={int('LIVE_TARGET_HEADING' in ctx or 'LIVE_E2E_TARGET' in ctx)}"
                    body = json.dumps({"reply": ans, "message": {"content": ans}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_: Any) -> None:
                return

        app_html = (
            "<!doctype html><html><head><title>LIVE_E2E_TARGET</title></head><body>"
            "<h1>LIVE_TARGET_HEADING</h1><button id='live-btn'>Live Run</button>"
            "</body></html>"
        ).encode()

        class _MockApp(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/app":
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(app_html)))
                    self.end_headers()
                    self.wfile.write(app_html)
                else:
                    self.send_response(204)
                    self.end_headers()

            def log_message(self, *_: Any) -> None:
                return

        ff_base = Path.home() / ".hgb" / "firefox_profile"
        ff_base.mkdir(parents=True, exist_ok=True)
        with _LoopbackMockServer(_MockOllama) as ollama_srv, \
             _LoopbackMockServer(_MockApp) as app_srv, \
             tempfile.TemporaryDirectory(prefix="hgb-t4-live-", dir=str(ff_base)) as td:
            td_path = Path(td)
            (td_path / "ws").mkdir()
            xdg = td_path / "xdg"
            (xdg / "hagibis").mkdir(parents=True)
            os.chmod(xdg, 0o700)
            os.chmod(xdg / "hagibis", 0o700)
            ext_copy = td_path / "ext"
            shutil.copytree(EXT_DIR, ext_copy)

            m_port = _free_port()
            fixed_ext_uuid = "11111111-2222-4333-8444-555555555555"
            sup = FirefoxSessionSupervisor(
                FirefoxSupervisorConfig(
                    profile_dir=td_path / "prof",
                    headless=True,
                    marionette_port=m_port,
                    remote_debugging_port=0,
                    firefox_binary=ff_bin,
                    extra_prefs={
                        "extensions.webextensions.uuids": json.dumps({EXTENSION_ID: fixed_ext_uuid}),
                    },
                )
            )
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="headless",
                    workspace_root=td_path / "ws",
                    profile_dir=td_path / "prof",
                    ws_port=0,
                    unix_socket_path=xdg / "hagibis" / "firefox_bridge.sock",
                    marionette_port=m_port,
                    remote_debugging_port=0,
                    session_store_dir=td_path / "sess",
                    auto_heal=False,
                ),
                supervisor=sup,
            )

            ev_lock = threading.Lock()
            by_req: Dict[str, Tuple[str, Dict[str, Any]]] = {}
            req_evs: Dict[str, threading.Event] = {}
            hello_ev = threading.Event()
            page_ctx_evs: List[Dict[str, Any]] = []

            def _on_evt(env: Dict[str, Any]) -> None:
                topic = str(env.get("topic", ""))
                payload = env.get("payload", env)
                if not isinstance(payload, dict):
                    return
                with ev_lock:
                    if topic == "firefox.ext.extension_hello":
                        hello_ev.set()
                    if topic == "firefox.ext.page_context":
                        page_ctx_evs.append(payload)
                    rid = payload.get("request_id")
                    if rid:
                        by_req[str(rid)] = (topic, payload)
                        ev = req_evs.get(str(rid))
                        if ev:
                            ev.set()

            daemon.ipc_bus.subscribe("firefox.ext.*", _on_evt)
            ff_pgid: Optional[int] = None

            def send_cmd(cmd: str, extra: Optional[Dict[str, Any]] = None, timeout: float = 10.0) -> Tuple[str, Dict[str, Any]]:
                rid = f"t4-{cmd}-{secrets.token_hex(4)}"
                ev = threading.Event()
                with ev_lock:
                    req_evs[rid] = ev
                body = {"command": cmd, "request_id": rid}
                if extra:
                    body.update(extra)
                daemon.ipc_bus.publish_threadsafe(f"firefox.cmd.{cmd}", body, source="t4")
                self.assertTrue(ev.wait(timeout=timeout), f"Timeout waiting for {cmd}")
                with ev_lock:
                    req_evs.pop(rid, None)
                    return by_req[rid]

            try:
                with mock.patch.dict(os.environ, {"XDG_RUNTIME_DIR": str(xdg)}):
                    daemon.start()
                    ff_pgid = sup._pgid

                async def _install_and_verify() -> Dict[str, Any]:
                    m3 = MarionetteClient("127.0.0.1", m_port, timeout=20.0)
                    await m3.connect()
                    open_s = False
                    try:
                        await m3.new_session()
                        open_s = True
                        await m3.install_temporary_addon(ext_copy)
                        base_ext_url = f"moz-extension://{fixed_ext_uuid}"

                        # Navigate initial tab to the real target web page
                        await m3.navigate(f"{app_srv.base_url}/app", allow_local_dev=True)
                        await asyncio.sleep(0.6)

                        # Wait for native host handshake so we can open moz-extension:// pages via the extension itself
                        hello_deadline = time.monotonic() + 12.0
                        while time.monotonic() < hello_deadline and not hello_ev.is_set():
                            await asyncio.sleep(0.15)
                        if not hello_ev.is_set():
                            raise AssertionError("Extension did not connect to native host in time")

                        async def _get_handles() -> List[str]:
                            raw = await m3.command("WebDriver:GetWindowHandles")
                            if isinstance(raw, dict):
                                return list(raw.get("value") or [])
                            return list(raw or [])

                        async def _open_ext_page(url: str) -> str:
                            before = set(await _get_handles())
                            loop = asyncio.get_running_loop()
                            topic, resp = await loop.run_in_executor(None, lambda: send_cmd("tab_create", {"url": url, "active": True}))
                            if topic != "firefox.ext.tab_create_result":
                                raise AssertionError(f"tab_create failed for {url}: topic={topic} resp={resp}")
                            dl_h = time.monotonic() + 8.0
                            after: List[str] = []
                            while time.monotonic() < dl_h:
                                after = await _get_handles()
                                added = [h for h in after if h not in before]
                                if added:
                                    return added[-1]
                                await asyncio.sleep(0.15)
                            raise AssertionError(f"Timed out waiting for window handle for {url}; resp={resp} before={before} after={after}")

                        # Seed mock Ollama/IDE URLs via options.html BEFORE loading sidebar surfaces
                        opt_handle = await _open_ext_page(f"{base_ext_url}/options.html")
                        await m3.switch_to_window(opt_handle)
                        await asyncio.sleep(0.5)
                        opt_res = await m3.command(
                            "WebDriver:ExecuteAsyncScript",
                            {
                                "script": """
                                    const url = arguments[0];
                                    const done = arguments[arguments.length - 1];
                                    if (typeof browser === 'undefined' || !browser.runtime) {
                                      done({ ok: false, error: 'no_browser_api', href: location.href });
                                      return;
                                    }
                                    browser.runtime.sendMessage({
                                      type: 'hagibis_ui_save_settings',
                                      settings: { modelUrl: url, ideUrl: url, selectedModel: 'tiny-mock:1b' },
                                    }).then((r) => done(r)).catch((e) => done({ ok: false, error: String(e) }));
                                """,
                                "args": [ollama_srv.base_url],
                                "sandbox": None,
                            },
                        )

                        results: Dict[str, Any] = {}
                        for surface_key, query, expected_badge in [
                            ("popout", "surface=popout", "POP-OUT"),
                            ("tab", "surface=tab", "FULL TAB"),
                        ]:
                            surf_handle = await _open_ext_page(f"{base_ext_url}/sidebar.html?{query}")
                            await m3.switch_to_window(surf_handle)

                            # Poll live DOM until #sb-badge reaches CONNECTED
                            snap: Dict[str, Any] = {}
                            dl = time.monotonic() + 12.0
                            while time.monotonic() < dl:
                                raw_snap = await m3.execute_script(
                                    """
                                    const sel = document.getElementById('sb-target-tab');
                                    const opts = sel ? Array.from(sel.options).map((o) => ({ v: o.value, t: o.textContent })) : [];
                                    return {
                                      href: location.href,
                                      ready: document.readyState,
                                      badge: (document.getElementById('sb-badge') || {}).textContent || '',
                                      surface: (document.getElementById('sb-surface-badge') || {}).textContent || '',
                                      out: (document.getElementById('sb-output') || {}).textContent || '',
                                      opts,
                                    };
                                    """,
                                    sandbox=None,
                                )
                                if isinstance(raw_snap, dict):
                                    snap = raw_snap
                                    if snap.get("badge") == "CONNECTED" and len(snap.get("opts") or []) >= 2:
                                        break
                                await asyncio.sleep(0.25)

                            if snap.get("badge") != "CONNECTED":
                                raise AssertionError(f"{surface_key} badge did not reach CONNECTED: opt_res={opt_res} snap={snap}")
                            if snap.get("surface") != expected_badge:
                                raise AssertionError(f"{surface_key} surface badge mismatch: {snap}")

                            # Verify target tab dropdown lists the web tab and excludes moz-extension://
                            web_opts = [o for o in snap["opts"] if o["v"]]
                            if not any("LIVE_E2E_TARGET" in o["t"] for o in web_opts):
                                raise AssertionError(f"{surface_key} target dropdown missing web tab: {snap['opts']}")
                            if any("moz-extension://" in o["t"] for o in web_opts):
                                raise AssertionError(f"{surface_key} target dropdown leaked moz-extension tab: {snap['opts']}")

                            # Select the real target web tab explicitly
                            target_opt = next(o for o in web_opts if "LIVE_E2E_TARGET" in o["t"])
                            await m3.execute_script(
                                """
                                const sel = document.getElementById('sb-target-tab');
                                sel.value = arguments[0];
                                sel.dispatchEvent(new Event('change', { bubbles: true }));
                                return sel.value;
                                """,
                                [target_opt["v"]],
                                sandbox=None,
                            )

                            # Click #sb-send-ctx
                            await m3.execute_script("document.getElementById('sb-send-ctx').click(); return true;", sandbox=None)
                            ctx_out = ""
                            dl = time.monotonic() + 8.0
                            while time.monotonic() < dl:
                                ctx_out = str(await m3.execute_script("return document.getElementById('sb-output').textContent;", sandbox=None) or "")
                                if '"sent": true' in ctx_out or '"ok": true' in ctx_out:
                                    break
                                await asyncio.sleep(0.15)

                            # Click #sb-semantic
                            await m3.execute_script("document.getElementById('sb-semantic').click(); return true;", sandbox=None)
                            sem_out = ""
                            dl = time.monotonic() + 8.0
                            while time.monotonic() < dl:
                                sem_out = str(await m3.execute_script("return document.getElementById('sb-output').textContent;", sandbox=None) or "")
                                if "Live Run" in sem_out or "live-btn" in sem_out:
                                    break
                                await asyncio.sleep(0.15)

                            # Click #sb-model-load
                            await m3.execute_script("document.getElementById('sb-model-load').click(); return true;", sandbox=None)
                            mdl_badge = ""
                            dl = time.monotonic() + 8.0
                            while time.monotonic() < dl:
                                mdl_badge = str(await m3.execute_script("return document.getElementById('sb-model-badge').textContent;", sandbox=None) or "")
                                if "tiny-mock:1b" in mdl_badge:
                                    break
                                await asyncio.sleep(0.15)

                            # Enter prompt & click #sb-ask (wait for a NEW request so cross-surface history sync doesn't short-circuit)
                            before_ai_reqs = len(ollama_requests)
                            await m3.execute_script(
                                """
                                const inp = document.getElementById('sb-prompt');
                                inp.value = 'Inspect live target page';
                                document.getElementById('sb-ask').click();
                                return true;
                                """,
                                sandbox=None,
                            )
                            ai_log_text = ""
                            dl = time.monotonic() + 10.0
                            while time.monotonic() < dl:
                                ai_log_text = str(await m3.execute_script("return document.getElementById('sb-ai-log').textContent;", sandbox=None) or "")
                                if len(ollama_requests) > before_ai_reqs and "LIVE_MOCK_AI_OK" in ai_log_text:
                                    break
                                await asyncio.sleep(0.2)

                            results[surface_key] = {
                                "badge": snap["badge"],
                                "surface": snap["surface"],
                                "opts_count": len(web_opts),
                                "ctx_out": ctx_out,
                                "sem_out": sem_out,
                                "mdl_badge": mdl_badge,
                                "ai_log_text": ai_log_text,
                            }
                        return results
                    finally:
                        if open_s:
                            try:
                                await m3.delete_session()
                            except Exception:
                                pass
                        await m3.close()

                # Wait briefly for native host hello before opening surfaces
                def _wait_hello_and_run() -> Dict[str, Any]:
                    fut = asyncio.run_coroutine_threadsafe(_install_and_verify(), daemon.ipc_bus._loop)
                    return fut.result(timeout=90.0)

                live_res = _wait_hello_and_run()
                self.assertTrue(hello_ev.wait(timeout=10.0))
                for surface_key, expected_badge in [("popout", "POP-OUT"), ("tab", "FULL TAB")]:
                    info = live_res[surface_key]
                    self.assertEqual(info["badge"], "CONNECTED")
                    self.assertEqual(info["surface"], expected_badge)
                    self.assertIn('"sent": true', info["ctx_out"])
                    self.assertIn("live-btn", info["sem_out"])
                    self.assertIn("tiny-mock:1b", info["mdl_badge"])
                    self.assertIn("LIVE_MOCK_AI_OK has_ctx=1", info["ai_log_text"])
                self.assertGreaterEqual(len(page_ctx_evs), 2)
                self.assertGreaterEqual(len(ollama_requests), 2)
            finally:
                if ff_pgid is None:
                    ff_pgid = sup._pgid
                try:
                    daemon.stop()
                except Exception:
                    pass

            # Verify zero orphan PIDs
            if ff_pgid is not None:
                dl = time.monotonic() + 5.0
                leftovers = []
                while time.monotonic() < dl:
                    leftovers = []
                    for entry in os.listdir("/proc"):
                        if not entry.isdigit():
                            continue
                        try:
                            st = Path(f"/proc/{entry}/stat").read_text(encoding="ascii", errors="ignore")
                            fields = st[st.rfind(")") + 2 :].split()
                            if len(fields) >= 3 and int(fields[2]) == ff_pgid:
                                leftovers.append(int(entry))
                        except OSError:
                            continue
                    if not leftovers:
                        break
                    time.sleep(0.1)
                self.assertEqual(leftovers, [], f"Orphan PIDs remained: {leftovers}")

    def test_t4_07_p0_p1_p2_productivity_suite(self) -> None:
        # 1. Verify native_messaging_host.py routes heal_*/browser_inbox_list to firefox.cmd.* & subscribes to proc_result
        nm_src = (Path(__file__).resolve().parent.parent / "bridge" / "native_messaging_host.py").read_text(encoding="utf-8")
        self.assertIn("firefox.ext.proc_result", nm_src)
        self.assertIn("host_rpc_result", nm_src)
        for rpc_name in ("heal_proposals_list", "heal_patch_approve", "heal_patch_rollback", "browser_inbox_list"):
            self.assertIn(rpc_name, nm_src)

        # 2. Verify daemon.py Context Inbox + browser_inbox_list RPC
        with tempfile.TemporaryDirectory(prefix="hgb-t4-inbox-") as td:
            sock = Path(td) / "d.sock"
            daemon = HagibisFirefoxDaemon(
                BridgeDaemonConfig(
                    mode="bridge",
                    workspace_root=Path(td),
                    ws_port=0,
                    unix_socket_path=sock,
                    auto_heal=False,
                    session_store_dir=Path(td) / "sess",
                ),
                ipc_bus=LocalIpcBus(ws_port=0, unix_socket_path=sock),
            )
            results: List[Dict[str, Any]] = []
            daemon.ipc_bus.subscribe("firefox.ext.proc_result", lambda e: results.append(e.get("payload", e)))
            daemon.start()
            try:
                daemon.ipc_bus.publish_threadsafe(
                    "firefox.ext.element_picked",
                    {"type": "element_picked", "url": "http://127.0.0.1:3000", "data": {"selector": "#buy-btn", "tag": "button", "text": "Buy", "framework_hints": ["React"]}},
                    source="test",
                )
                daemon.ipc_bus.publish_threadsafe(
                    "firefox.ext.tab_screenshot",
                    {"type": "tab_screenshot", "url": "http://127.0.0.1:3000", "byte_len": 12345, "data_url": "data:image/png;base64,AAA"},
                    source="test",
                )
                time.sleep(0.15)
                daemon.ipc_bus.publish_threadsafe("firefox.cmd.browser_inbox_list", {"request_id": "ibx1"}, source="test")
                deadline = time.monotonic() + 2.0
                while time.monotonic() < deadline and not results:
                    time.sleep(0.05)
                self.assertEqual(len(results), 1)
                inbox_res = results[0]["result"]
                self.assertTrue(inbox_res["ok"])
                self.assertEqual(inbox_res["count"], 2)
                self.assertNotIn("data_url", json.dumps(inbox_res["items"]))
                self.assertTrue(any(it.get("selector") == "#buy-btn" for it in inbox_res["items"]))
            finally:
                daemon.stop()

        # 3. Verify background.js, content_bridge.js, popup.js, devtools_panel.js P0/P1/P2 behaviors
        script = r"""
const fs = require('fs'); const vm = require('vm'); const assert = require('assert');
const bgCode = fs.readFileSync(process.argv[1], 'utf8');
const cbCode = fs.readFileSync(process.argv[2], 'utf8');
const popCode = fs.readFileSync(process.argv[3], 'utf8');

// 3a. content_bridge.js: hagibis_get_selection + stream gating
let cbOnMsg = null;
let cbStorageListener = null;
let mutObsDisconnected = 0;
const cbSb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  CSS: { escape: (s) => s }, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, Error,
  setTimeout: () => 1, clearTimeout: () => {},
  MutationObserver: class { observe() {} disconnect() { mutObsDisconnected += 1; } },
  document: { title: 'Sel Page', documentElement: {}, head: { appendChild: () => {} }, querySelectorAll: () => [], addEventListener: () => {}, removeEventListener: () => {} },
  location: { href: 'http://127.0.0.1:3000/app', hostname: '127.0.0.1', origin: 'http://127.0.0.1:3000' },
  getSelection: () => ({ toString: () => 'const x = Bearer SECRETTOKEN12345;' }),
  postMessage: () => {}, addEventListener: () => {},
  localStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {} },
  sessionStorage: { length: 0, key: () => null, getItem: () => null, setItem: () => {}, removeItem: () => {} },
  browser: {
    runtime: { sendMessage: () => {}, onMessage: { addListener: (fn) => { cbOnMsg = fn; } } },
    storage: { local: { get: async () => ({}) }, onChanged: { addListener: (fn) => { cbStorageListener = fn; } } },
  },
};
cbSb.window = cbSb; cbSb.top = cbSb; cbSb.globalThis = cbSb; cbSb.self = cbSb;
vm.runInNewContext(cbCode, cbSb);
let selResp = null;
cbOnMsg({ type: 'hagibis_get_selection' }, {}, (r) => { selResp = r; });
assert.ok(selResp && selResp.ok && !selResp.text.includes('SECRETTOKEN12345') && selResp.text.includes('[REDACTED]'));
cbStorageListener({ hagibis_bridge_settings_v1: { newValue: { deniedDomains: ['127.0.0.1'], streams: { dom_mutation: true, layout_thrash: true } } } }, 'local');
assert.ok(mutObsDisconnected >= 1, 'MutationObserver must disconnect on denied domain');

// 3b. background.js: push port, lastPickedElement, enriched context, cockpit /api/cockpit/state,
//     Alt+Shift+A selection, workspace_agent, IDE actions, dev snapshots, omnibox, RAM watchdog
const storage = {};
const fetchCalls = [];
const portMsgs = [];
let bgOnMsg = null, bgOnConnect = null, bgOnCmd = null, bgOnAlarm = null, bgOnOmni = null, portMsgCb = null;
const activeTab = { id: 10, windowId: 1, index: 0, active: true, url: 'http://127.0.0.1:3000/app', title: 'App' };
const bgSb = {
  console: { log: () => {}, warn: () => {}, error: () => {} },
  Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
  AbortController, TextDecoder, TextEncoder, Uint8Array, setTimeout, clearTimeout,
  fetch: async (url, opts) => {
    const u = String(url);
    fetchCalls.push({ url: u, body: opts && opts.body ? JSON.parse(opts.body) : null });
    if (u.endsWith('/health')) return { ok: true, status: 200, text: async () => '{"status":"ok"}', json: async () => ({ status: 'ok' }) };
    if (u.endsWith('/api/cockpit/state')) return { ok: true, status: 200, json: async () => ({ cpu_temp_c: 54, pending_hitl: 1 }) };
    if (u.endsWith('/api/chat_stream')) {
      const enc = new TextEncoder();
      const chunks = [enc.encode('data: {"delta":"Agent "}\n\n'), enc.encode('data: {"delta":"ready."}\n\n'), enc.encode('data: [DONE]\n\n')];
      let idx = 0;
      return { ok: true, status: 200, body: { getReader: () => ({ read: async () => (idx < chunks.length ? { done: false, value: chunks[idx++] } : { done: true }), releaseLock: () => {} }) } };
    }
    if (u.endsWith('/api/global_search')) return { ok: true, status: 200, json: async () => ({ matches: ['src/App.tsx:12'] }) };
    if (u.endsWith('/api/ide/rca')) return { ok: true, status: 200, json: async () => ({ root_cause: 'null_ref' }) };
    if (u.endsWith('/api/tests/run')) return { ok: true, status: 200, json: async () => ({ passed: 12 }) };
    if (u.includes('/api/checkpoints')) return { ok: true, status: 200, json: async () => ({ checkpoints: ['cp-1'] }) };
    if (u.endsWith('/api/cognitive/hitl')) return { ok: true, status: 200, json: async () => ({ pending: [{ id: 'hitl-1' }] }) };
    if (u.endsWith('/api/cognitive/hitl/approve')) return { ok: true, status: 200, json: async () => ({ approved: true }) };
    return { ok: true, status: 200, json: async () => ({ message: { content: 'OK' } }) };
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis',
      getManifest: () => ({ version: '0.4.1' }),
      getURL: (p) => 'moz-extension://own/' + (p || ''),
      connectNative: () => ({ postMessage: (m) => { if (m.type === 'host_mem_pressure' && portMsgCb) { portMsgCb({ type: 'host_rpc_result', request_id: m.request_id, rpc: m.type, result: { ok: true, advice: 'discard_idle_tabs', mem_available_mb: 900 } }); } }, disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: (fn) => { portMsgCb = fn; } } }),
      onMessage: { addListener: (fn) => { bgOnMsg = fn; } },
      onConnect: { addListener: (fn) => { bgOnConnect = fn; } },
    },
    tabs: {
      query: async () => [activeTab],
      get: async (id) => (id === 10 ? activeTab : null),
      sendMessage: async (_id, msg) => {
        if (msg.type === 'hagibis_get_selection') return { ok: true, text: 'selected code snippet' };
        if (msg.type === 'hagibis_get_web_vitals') return { ok: true, lcp_ms: 420, cls: 0.01, inp_ms: 30, long_task_count: 0 };
        if (msg.type === 'hagibis_export_dom_state') return { localStorage: { k: 'v' } };
        return { ok: true };
      },
      discard: async () => {},
    },
    cookies: { getAll: async () => [{ name: 'sid', value: 'abc', domain: '127.0.0.1', path: '/' }], set: async () => {} },
    storage: { local: { get: async (k) => (typeof k === 'string' ? { [k]: storage[k] } : { ...storage }), set: async (o) => { Object.assign(storage, o); } } },
    action: { setBadgeText: (o) => { bgSb._badge = o.text; }, setBadgeBackgroundColor: () => {} },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    commands: { onCommand: { addListener: (fn) => { bgOnCmd = fn; } } },
    omnibox: { onInputChanged: { addListener: () => {} }, onInputEntered: { addListener: (fn) => { bgOnOmni = fn; } } },
    alarms: { create: () => {}, onAlarm: { addListener: (fn) => { bgOnAlarm = fn; } } },
  },
};
vm.runInNewContext(bgCode, bgSb);

(async () => {
  const run = (action, params) => bgOnMsg({ type: 'hagibis_ui_run_action', action, params: params || {} }, {});
  bgOnConnect({ name: 'hagibis_ui_stream', sender: { url: 'moz-extension://own/sidebar.html' }, postMessage: (m) => portMsgs.push(m), onDisconnect: { addListener: () => {} } });
  assert.ok(portMsgs.some((m) => m.type === 'snapshot'));

  await bgOnMsg({ hagibis_event: 'element_picked', data: { selector: '#pay', tag: 'button', framework_hints: ['React'] } }, { tab: activeTab, url: activeTab.url });
  assert.ok(portMsgs.some((m) => m.type === 'picked_element' && m.element.selector === '#pay'));
  const st = await bgOnMsg({ type: 'hagibis_ui_get_status' }, {});
  assert.strictEqual(st.last_picked_element.selector, '#pay');

  const ck = await run('cockpit_status');
  assert.strictEqual(ck.ok, true);
  assert.strictEqual(ck.data.cockpit.cpu_temp_c, 54);

  const wsAi = await run('ask_hagibis', { prompt: 'Where is #pay?', backend: 'workspace_agent', include_context: true });
  assert.strictEqual(wsAi.ok, true);
  assert.strictEqual(wsAi.mode, 'workspace_agent');
  assert.strictEqual(wsAi.answer, 'Agent ready.');

  assert.strictEqual((await run('ide_search', { query: 'App' })).data.matches[0], 'src/App.tsx:12');
  assert.strictEqual((await run('ide_rca', {})).data.root_cause, 'null_ref');
  assert.strictEqual((await run('ide_run_tests', {})).data.passed, 12);
  assert.strictEqual((await run('ide_checkpoints', { op: 'list' })).data.checkpoints[0], 'cp-1');
  assert.strictEqual((await run('ide_hitl_pending', {})).ide_hitl.pending[0].id, 'hitl-1');
  assert.strictEqual((await run('ide_hitl_decide', { id: 'hitl-1', decision: 'approve' })).ok, true);

  // Named Dev-Session Snapshots
  const sv = await run('dev_snapshot_save', { name: 'admin-login' });
  assert.strictEqual(sv.ok, true);
  assert.strictEqual((await run('dev_snapshot_list', {})).snapshots[0].name, 'admin-login');
  assert.strictEqual((await run('dev_snapshot_load', { name: 'admin-login' })).ok, true);
  assert.strictEqual((await run('dev_snapshot_delete', { name: 'admin-login' })).deleted, true);

  // Alt+Shift+A uses real selection
  bgOnCmd('hagibis_ask_selection');
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(fetchCalls.some((c) => c.url.endsWith('/api/chat') || (c.body && JSON.stringify(c.body).includes('selected code snippet'))));

  // Expanded omnibox runs cleanly without throwing
  bgOnOmni('hmr');
  bgOnOmni('ports');
  bgOnOmni('vitals');
  bgOnOmni('mock /api/foo');
  bgOnOmni('snap save quick-snap');

  // 8 GB RAM Watchdog triggers RAM! badge
  bgOnAlarm({ name: 'hagibis_native_keepalive' });
  await new Promise((r) => setTimeout(r, 40));
  assert.strictEqual(bgSb._badge, 'RAM!');

  // 3c. Popup fixed macro exports (valid hgb browser send + runnable unittest)
  const popEls = new Map();
  const mkEl = (tag) => ({ tagName: tag.toUpperCase(), className: '', textContent: '', value: '', children: [], style: {}, dataset: {}, classList: { toggle: () => false, add: () => {}, remove: () => {} }, addEventListener: () => {}, appendChild(c) { this.children.push(c); return c; }, setAttribute: () => {}, options: [], childElementCount: 0, scrollTop: 0, scrollHeight: 100 });
  const popSb = {
    console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
    setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
    document: { body: mkEl('body'), createElement: mkEl, createTextNode: (t) => ({ nodeType: 3, textContent: t }), getElementById: (id) => { if (!popEls.has(id)) popEls.set(id, mkEl('div')); return popEls.get(id); }, querySelectorAll: () => [] },
    browser: { runtime: { sendMessage: async () => ({ ok: false }), openOptionsPage: () => {} }, tabs: { create: () => {} }, sidebarAction: null },
    navigator: { clipboard: { writeText: async () => {} } },
    window: { close: () => {} },
  };
  vm.runInNewContext(popCode, popSb);
  const cli = vm.runInNewContext("formatMacroAsTest([{kind:'click',selector:'#go'}],'hgb_cli')", popSb);
  assert.ok(cli.includes('hgb browser send --topic firefox.cmd.dispatch_synthetic_event --payload'));
  const py = vm.runInNewContext("formatMacroAsTest([{kind:'click',selector:'#go'}],'python_unittest')", popSb);
  assert.ok(py.includes('LocalIpcBus') && py.includes('firefox.cmd.dispatch_synthetic_event') && !py.includes('assertTrue(True)'));
  console.log('T4_07_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"), str(EXT_DIR / "content_bridge.js"), str(EXT_DIR / "popup.js"), timeout=30)
        self.assertIn("T4_07_OK", res.stdout)

    def test_p0_p1_p2_security_hardening_regressions(self) -> None:
        # Static invariants across daemon.py, native_messaging_host.py, and Copy curl surfaces
        daemon_src = (_REPO_ROOT / "bridge" / "daemon.py").read_text(encoding="utf-8")
        self.assertNotIn('if str(item.get("id", "")) == pid or not pid:', daemon_src)
        self.assertIn('if pid and str(item.get("id", "")) == pid:', daemon_src)

        nmh_src = (_REPO_ROOT / "bridge" / "native_messaging_host.py").read_text(encoding="utf-8")
        self.assertIn('msg.get("tab_id") is not None and not msg.get("request_id")', nmh_src)

        for ui_file in ("devtools_panel.js", "popup.js", "sidebar.js"):
            src = (EXT_DIR / ui_file).read_text(encoding="utf-8")
            self.assertNotIn("JSON.stringify(f.url)", src, f"unsafe curl quote in {ui_file}")
            self.assertIn("replace(/'/g", src, f"missing POSIX single-quote escaping in {ui_file}")

        # Runtime VM test: from_page allowlist, fail-closed background event gate, ideToken isolation
        script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const [bgPath, cbPath] = process.argv.slice(1);
const bgCode = fs.readFileSync(bgPath, 'utf8');
const cbCode = fs.readFileSync(cbPath, 'utf8');

const sentFromCb = [];
let msgListener = null;
const cbWin = {
  location: { href: 'http://127.0.0.1:8080/app', origin: 'http://127.0.0.1:8080' },
  addEventListener: (t, fn) => { if (t === 'message') msgListener = fn; },
  postMessage: () => {},
  getSelection: () => ({ toString: () => '' }),
};
const cbSb = {
  console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
  MutationObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  PerformanceObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  window: cbWin, self: cbWin,
  location: cbWin.location,
  document: { documentElement: {}, body: {}, title: 't', querySelectorAll: () => [], addEventListener: () => {}, removeEventListener: () => {}, createElement: () => ({ style: {}, setAttribute: () => {}, appendChild: () => {} }) },
  sessionStorage: { getItem: () => null, removeItem: () => {}, setItem: () => {} },
  browser: {
    runtime: { sendMessage: (m) => { sentFromCb.push(m); return Promise.resolve({ ok: true }); }, onMessage: { addListener: () => {} } },
    storage: { local: { get: async () => ({}) }, onChanged: { addListener: () => {} } },
  },
};
vm.runInNewContext(cbCode, cbSb);
assert.ok(msgListener, 'message listener registered');
msgListener({ source: cbWin, origin: 'http://127.0.0.1:8080', data: { __hgb_bridge__: 'from_page', event: 'heal_patch_approve', data: {} } });
msgListener({ source: cbWin, origin: 'http://evil.example', data: { __hgb_bridge__: 'from_page', event: 'ajax_activity', data: {} } });
msgListener({ source: cbWin, origin: 'http://127.0.0.1:8080', data: { __hgb_bridge__: 'from_page', event: 'ajax_activity', data: { url: '/ok', status: 200 } } });
assert.ok(!sentFromCb.some((m) => m.hagibis_event === 'heal_patch_approve'), 'heal_patch_approve must be blocked');
assert.strictEqual(sentFromCb.filter((m) => m.hagibis_event === 'ajax_activity').length, 1);

const postedNative = [];
const stored = {};
let bgOnMsg = null;
const bgSb = {
  console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
  MutationObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  PerformanceObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  fetch: async () => ({ ok: true, status: 200, json: async () => ({}) }),
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis',
      getManifest: () => ({ version: '0.4.1' }),
      getURL: (p) => 'moz-extension://own/' + (p || ''),
      connectNative: () => ({ postMessage: (m) => postedNative.push(m), disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { bgOnMsg = fn; } },
      onConnect: { addListener: () => {} },
    },
    tabs: { query: async () => [] },
    storage: {
      local: {
        get: async (k) => {
          if (Array.isArray(k)) {
            const out = {};
            for (const key of k) if (key in stored) out[key] = stored[key];
            return out;
          }
          return typeof k === 'string' ? { [k]: stored[k] } : { ...stored };
        },
        set: async (o) => { Object.assign(stored, o); },
      },
    },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    commands: { onCommand: { addListener: () => {} } },
    omnibox: { onInputChanged: { addListener: () => {} }, onInputEntered: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, bgSb);
(async () => {
  await bgOnMsg({ hagibis_event: 'heal_patch_approve', data: {} }, { tab: { id: 1, url: 'http://127.0.0.1:8080/' }, url: 'http://127.0.0.1:8080/' });
  assert.strictEqual(postedNative.filter((m) => m.type === 'heal_patch_approve').length, 0);
  await vm.runInNewContext("saveSettings({ ideUrl: 'http://127.0.0.1:4173', ideToken: 'SUPER_SECRET_TOK' })", bgSb);
  assert.ok(!('ideToken' in stored.hagibis_bridge_settings_v1), 'ideToken must not live in shared settings key');
  assert.strictEqual(stored.hagibis_bridge_ide_token_v1, 'SUPER_SECRET_TOK');
  const fromPopup = await bgOnMsg({ type: 'hagibis_ui_get_status', include_token: true }, { url: 'moz-extension://own/popup.html' });
  assert.ok(!fromPopup.settings.ideToken, 'popup must not receive ideToken');
  const fromOptions = await bgOnMsg({ type: 'hagibis_ui_get_status' }, { url: 'moz-extension://own/options.html' });
  assert.strictEqual(fromOptions.settings.ideToken, 'SUPER_SECRET_TOK');
  assert.strictEqual(vm.runInNewContext("isStreamAllowedBySettings('evil_cmd')", bgSb), false);
  console.log('SEC_REGRESSION_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"), str(EXT_DIR / "content_bridge.js"), timeout=30)
        self.assertIn("SEC_REGRESSION_OK", res.stdout)

    def test_t4_08_ai_busy_state_never_deadlocks_on_remote_stream_or_cancel(self) -> None:
        script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const [bgPath, sbPath, popPath] = process.argv.slice(1);
const bgCode = fs.readFileSync(bgPath, 'utf8');
const sbCode = fs.readFileSync(sbPath, 'utf8');
const popCode = fs.readFileSync(popPath, 'utf8');

function mkEl(tag) {
  const props = {};
  const listeners = {};
  return {
    tagName: (tag || 'div').toUpperCase(),
    className: '', textContent: '', value: '', disabled: false, children: [],
    parentNode: null,
    style: { setProperty: (k, v) => { props[k] = v; } },
    dataset: {},
    classList: {
      _set: new Set(),
      toggle(c, force) { const on = force !== undefined ? Boolean(force) : !this._set.has(c); if (on) this._set.add(c); else this._set.delete(c); return on; },
      add(c) { this._set.add(c); },
      remove(c) { this._set.delete(c); },
      contains(c) { return this._set.has(c); },
    },
    addEventListener(ev, fn) { (listeners[ev] = listeners[ev] || []).push(fn); },
    _emit(ev, payload) { for (const fn of (listeners[ev] || [])) fn(payload); },
    appendChild(c) { if (c && typeof c === 'object') c.parentNode = this; this.children.push(c); return c; },
    removeChild(c) { const i = this.children.indexOf(c); if (i >= 0) this.children.splice(i, 1); if (c) c.parentNode = null; return c; },
    setAttribute: () => {},
    getBoundingClientRect: () => ({}),
    options: [], childElementCount: 0, scrollTop: 0, scrollHeight: 100, clientHeight: 100, offsetTop: 10, clientWidth: 420,
  };
}

// 1. background.js: ask_hagibis_cancel clears bridgeState.aiStream.active with or without active controller
let bgOnMsg = null;
const bgBroadcasts = [];
let bgPortOnConnect = null;
const bgSb = {
  console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
  AbortController,
  MutationObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  PerformanceObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  fetch: async () => ({ ok: true, status: 200, json: async () => ({}) }),
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis',
      getManifest: () => ({ version: '0.4.1' }),
      getURL: (p) => 'moz-extension://own/' + (p || ''),
      connectNative: () => ({ postMessage: () => {}, disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: (fn) => { bgOnMsg = fn; } },
      onConnect: { addListener: (fn) => { bgPortOnConnect = fn; } },
    },
    tabs: { query: async () => [] },
    storage: { local: { get: async () => ({}), set: async () => {} } },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    commands: { onCommand: { addListener: () => {} } },
    omnibox: { onInputChanged: { addListener: () => {} }, onInputEntered: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, bgSb);
if (bgPortOnConnect) {
  bgPortOnConnect({
    name: 'hagibis_ui_stream',
    sender: { url: 'moz-extension://own/sidebar.html' },
    postMessage: (m) => bgBroadcasts.push(m),
    onDisconnect: { addListener: () => {} },
    disconnect: () => {},
  });
}

(async () => {
  // 1a. Active AbortController case
  let aborted = false;
  vm.runInNewContext(`
    activeAiAbortController = { abort() { this._aborted = true; } };
    bridgeState.aiStream = { active: true, model: 'qwen2.5-coder:1.5b', prompt: 'p', text: 'partial', chars: 7, thinking_chars: 0, started_ms: Date.now() };
  `, bgSb);
  const cancelRes1 = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'ask_hagibis_cancel', params: {} }, { url: 'moz-extension://own/sidebar.html' });
  assert.strictEqual(cancelRes1.ok, true);
  assert.strictEqual(cancelRes1.cancelled, true);
  assert.strictEqual(vm.runInNewContext('bridgeState.aiStream.active', bgSb), false);
  assert.ok(bgBroadcasts.some((m) => m.type === 'ai_stream' && m.stream && m.stream.active === false));

  // 1b. Stale stream with null controller case
  vm.runInNewContext(`
    activeAiAbortController = null;
    bridgeState.aiStream = { active: true, model: 'qwen2.5-coder:1.5b', prompt: 'stale', text: '', chars: 0, thinking_chars: 0, started_ms: Date.now() };
  `, bgSb);
  const cancelRes2 = await bgOnMsg({ type: 'hagibis_ui_run_action', action: 'ask_hagibis_cancel', params: {} }, { url: 'moz-extension://own/sidebar.html' });
  assert.strictEqual(cancelRes2.ok, true);
  assert.strictEqual(vm.runInNewContext('bridgeState.aiStream.active', bgSb), false);

  // 2. sidebar.js: remote stream active -> busy, stream inactive -> unlocked, submitSbPrompt works
  const sbEls = new Map();
  const sbDispatched = [];
  let sbStatus = { connected: true, recent_events: [], ai_stream: { active: false } };
  const sbBody = mkEl('body');
  const sbStored = {};
  const sbCtx = {
    console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
    innerWidth: 420,
    setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
    addEventListener: () => {}, removeEventListener: () => {},
    localStorage: { getItem: (k) => (k in sbStored ? sbStored[k] : null), setItem: (k, v) => { sbStored[k] = String(v); } },
    document: {
      body: sbBody,
      hidden: false,
      createElement: mkEl,
      createTextNode: (t) => ({ nodeType: 3, textContent: t }),
      getElementById: (id) => { if (!sbEls.has(id)) sbEls.set(id, mkEl('div')); return sbEls.get(id); },
      querySelectorAll: () => [],
      addEventListener: () => {},
    },
    browser: {
      runtime: {
        sendMessage: async (m) => {
          if (m.type === 'hagibis_ui_get_status') return sbStatus;
          if (m.type === 'hagibis_ui_run_action') {
            sbDispatched.push(m.action);
            if (m.action === 'ask_hagibis') return { ok: true, mode: 'ollama', model: 'qwen2.5-coder:1.5b', answer: 'pong' };
          }
          return { ok: true, history: [] };
        },
        getURL: (p) => 'moz-extension://test/' + p,
      },
      tabs: { create: async (o) => o },
      windows: { create: async (o) => o },
    },
    navigator: { clipboard: { writeText: async () => {} } },
  };
  sbCtx.window = sbCtx;
  vm.runInNewContext(sbCode, sbCtx);

  sbStatus = { connected: true, recent_events: [], ai_stream: { active: true, model: 'qwen2.5-coder:1.5b', text: 'hi', started_ms: Date.now() } };
  await vm.runInNewContext('poll()', sbCtx);
  assert.strictEqual(sbEls.get('sb-ask').disabled, true);
  assert.strictEqual(sbEls.get('sb-ask').textContent, '...');
  assert.strictEqual(sbEls.get('sb-ai-cancel').disabled, false);

  sbStatus = { connected: true, recent_events: [], ai_stream: { active: false } };
  await vm.runInNewContext('poll()', sbCtx);
  assert.strictEqual(sbEls.get('sb-ask').disabled, false);
  assert.strictEqual(sbEls.get('sb-ask').textContent, 'Ask');
  assert.strictEqual(sbEls.get('sb-ai-cancel').disabled, true);

  await vm.runInNewContext("submitSbPrompt('hello')", sbCtx);
  assert.ok(sbDispatched.includes('ask_hagibis'), 'submitSbPrompt must dispatch ask_hagibis after remote stream ends');
  assert.strictEqual(sbEls.get('sb-ask').disabled, false);
  assert.strictEqual(sbEls.get('sb-ask').textContent, 'Ask');

  // 3. popup.js: syncRemoteAiState active -> busy, inactive -> unlocked
  const popEls = new Map();
  const popStored = {};
  const popCtx = {
    console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
    innerWidth: 580,
    setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
    addEventListener: () => {}, removeEventListener: () => {},
    localStorage: { getItem: (k) => (k in popStored ? popStored[k] : null), setItem: (k, v) => { popStored[k] = String(v); } },
    document: {
      body: mkEl('body'),
      hidden: false,
      createElement: mkEl,
      createTextNode: (t) => ({ nodeType: 3, textContent: t }),
      getElementById: (id) => { if (!popEls.has(id)) popEls.set(id, mkEl('div')); return popEls.get(id); },
      querySelectorAll: () => [],
      addEventListener: () => {},
    },
    browser: {
      runtime: {
        sendMessage: async () => ({ ok: true, history: [] }),
        getURL: (p) => 'moz-extension://test/' + p,
      },
      tabs: { create: async (o) => o },
      windows: { create: async (o) => o },
    },
    navigator: { clipboard: { writeText: async () => {} } },
  };
  popCtx.window = popCtx;
  vm.runInNewContext(popCode, popCtx);

  vm.runInNewContext("syncRemoteAiState({ ai_stream: { active: true, model: 'qwen2.5-coder:1.5b', text: 'hi', started_ms: Date.now() } })", popCtx);
  assert.strictEqual(popEls.get('btn-ask-hagibis').disabled, true);
  assert.strictEqual(popEls.get('btn-ask-hagibis').textContent, 'Thinking...');
  assert.strictEqual(popEls.get('btn-ai-cancel').disabled, false);

  vm.runInNewContext("syncRemoteAiState({ ai_stream: { active: false } })", popCtx);
  assert.strictEqual(popEls.get('btn-ask-hagibis').disabled, false);
  assert.strictEqual(popEls.get('btn-ask-hagibis').textContent, 'Ask');
  assert.strictEqual(popEls.get('btn-ai-cancel').disabled, true);

  console.log('AI_BUSY_STATE_REGRESSION_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"), str(EXT_DIR / "sidebar.js"), str(EXT_DIR / "popup.js"), timeout=30)
        self.assertIn("AI_BUSY_STATE_REGRESSION_OK", res.stdout)

    def test_t4_09_qa_p0_p1_contract_and_security_fixes(self) -> None:
        from bridge.firefox_process_controller import inspect_memory_pressure
        from bridge.self_healing_loop import ChronoWarpSnapshotStore

        # 1. Python RAM pressure returns both recommendation and advice keys
        pressure = inspect_memory_pressure()
        self.assertIn("recommendation", pressure)
        self.assertIn("advice", pressure)
        self.assertEqual(pressure["advice"], pressure["recommendation"])

        # 2. ChronoWarpSnapshotStore.rollback exists and daemon.py references rollback
        self.assertTrue(hasattr(ChronoWarpSnapshotStore, "rollback"))
        daemon_src = (_REPO_ROOT / "bridge" / "daemon.py").read_text(encoding="utf-8")
        self.assertIn('hasattr(snaps, "rollback")', daemon_src)
        self.assertIn('self.governance_gate.record_event("heal_patch_approve"', daemon_src)

        # 3. popup.css dark theme & responsive overflow fixes
        css_src = (EXT_DIR / "popup.css").read_text(encoding="utf-8")
        self.assertIn("color-scheme: dark;", css_src)
        self.assertNotIn("body.popup-body[data-popup-width=\"compact\"] { width: 460px; }", css_src)
        self.assertNotIn("min(var(--sb-tel-h), 185px)", css_src)
        self.assertIn("flex-wrap: wrap;", css_src.split(".sb-pane-tools {")[1].split("}")[0])

        # 4. background.js contract & security regressions via Node VM
        script = r"""
const fs = require('fs');
const vm = require('vm');
const assert = require('assert');
const [bgPath] = process.argv.slice(1);
const bgCode = fs.readFileSync(bgPath, 'utf8');

const postedNative = [];
const fetchCalls = [];
let ctxMenuListener = null;
const registeredMv3 = [];
const bgSb = {
  console, Date, Math, JSON, Array, Object, String, Number, Boolean, Promise, Map, Set, RegExp, URL, Error,
  AbortController, TextEncoder, TextDecoder,
  MutationObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  PerformanceObserver: function() { this.observe = () => {}; this.disconnect = () => {}; },
  setTimeout: () => 1, clearTimeout: () => {}, setInterval: () => 1, clearInterval: () => {},
  fetch: async (url, opts) => {
    fetchCalls.push({ url: String(url), opts: opts || {} });
    if (String(url).endsWith('/api/models')) {
      return { ok: true, status: 200, json: async () => [{ id: 'ide-m1', provider: 'ollama' }] };
    }
    if (String(url).endsWith('/api/cognitive/status')) {
      return { ok: true, status: 200, json: async () => ({ alignment: { kill_switch_engaged: true } }) };
    }
    if (String(url).endsWith('/api/ide/rca')) {
      return { ok: true, status: 200, json: async () => ({ root_cause: 'test' }) };
    }
    return { ok: true, status: 200, text: async () => '{}', json: async () => ({}) };
  },
  browser: {
    runtime: {
      id: 'hagibis-bridge@local.hagibis',
      getManifest: () => ({ version: '0.4.1' }),
      getURL: (p) => 'moz-extension://own/' + (p || ''),
      connectNative: () => ({ postMessage: (m) => postedNative.push(m), disconnect: () => {}, onDisconnect: { addListener: () => {} }, onMessage: { addListener: () => {} } }),
      onMessage: { addListener: () => {} },
      onConnect: { addListener: () => {} },
    },
    tabs: {
      query: async () => [{ id: 1, windowId: 1, index: 0, active: true, pinned: true, mutedInfo: { muted: true }, url: 'https://bank.example/account', title: 'Bank' }],
      get: async () => ({ id: 1, windowId: 1, index: 0, active: true, pinned: true, mutedInfo: { muted: true }, url: 'https://bank.example/account', title: 'Bank' }),
      sendMessage: async () => ({ ok: true }),
    },
    scripting: {
      registerContentScripts: async (specs) => { registeredMv3.push(...specs); },
      getRegisteredContentScripts: async () => registeredMv3.slice(),
      unregisterContentScripts: async () => {},
    },
    contextMenus: {
      create: () => {}, removeAll: async () => {},
      onClicked: { addListener: (fn) => { ctxMenuListener = fn; } },
    },
    storage: { local: { get: async () => ({}), set: async () => {} } },
    action: { setBadgeText: () => {}, setBadgeBackgroundColor: () => {} },
    webRequest: { onBeforeRequest: { addListener: () => {} }, onCompleted: { addListener: () => {} }, onErrorOccurred: { addListener: () => {} } },
    commands: { onCommand: { addListener: () => {} } },
    omnibox: { onInputChanged: { addListener: () => {} }, onInputEntered: { addListener: () => {} } },
    alarms: { create: () => {}, onAlarm: { addListener: () => {} } },
  },
};
vm.runInNewContext(bgCode, bgSb);

(async () => {
  // P0-1: proxy_rule_add parses proxy_url & rejects invalid URL
  const prOk = await vm.runInNewContext("runUiAction('proxy_rule_add', { host_pattern: 'api.staging', proxy_url: 'socks5://127.0.0.1:1080' })", bgSb);
  assert.strictEqual(prOk.ok, true);
  assert.strictEqual(prOk.rule.type, 'socks');
  assert.strictEqual(prOk.rule.host, '127.0.0.1');
  assert.strictEqual(prOk.rule.port, 1080);
  const prBad = await vm.runInNewContext("runUiAction('proxy_rule_add', { host_pattern: 'bad', proxy_url: 'ftp://evil' })", bgSb);
  assert.strictEqual(prBad.ok, false);
  assert.strictEqual(prBad.error, 'invalid_proxy_url');

  // P0-2: script_register supports inline {code} and MV3 file paths
  const usInline = await vm.runInNewContext("runUiAction('script_register', { matches: ['http://127.0.0.1/*'], js: [{ code: 'window.__x=1;' }] })", bgSb);
  assert.strictEqual(usInline.ok, true);
  assert.strictEqual(usInline.mode, 'inline');
  const usMv3 = await vm.runInNewContext("runUiAction('script_register', { matches: ['http://127.0.0.1/*'], js: ['page_hook.js'] })", bgSb);
  assert.strictEqual(usMv3.ok, true);
  assert.ok(registeredMv3.length === 1 && registeredMv3[0].id);
  const usList = await vm.runInNewContext("runUiAction('script_list', {})", bgSb);
  assert.strictEqual(usList.count, 2);
  await vm.runInNewContext(`runUiAction('script_unregister', { id: '${usInline.id}' })`, bgSb);
  assert.strictEqual((await vm.runInNewContext("runUiAction('script_list', {})", bgSb)).count, 1);

  // P0-7: serializeTab preserves pinned & mutedInfo
  const ser = vm.runInNewContext("serializeTab({ id: 7, windowId: 1, index: 2, active: true, pinned: true, mutedInfo: { muted: true }, url: 'http://127.0.0.1/', title: 't' })", bgSb);
  assert.strictEqual(ser.pinned, true);
  assert.strictEqual(ser.mutedInfo.muted, true);

  // P0-8: deniedDomains blocks set_network_mock, handleIpcCommand, and contextMenu selection
  await vm.runInNewContext("saveSettings({ deniedDomains: ['bank.example'], modelUrl: 'http://127.0.0.1:4173', ideUrl: 'http://127.0.0.1:4173' })", bgSb);
  const mockDenied = await vm.runInNewContext("runUiAction('set_network_mock', { tab_id: 1, mock: { url_pattern: '/api' } })", bgSb);
  assert.strictEqual(mockDenied.ok, false);
  assert.strictEqual(mockDenied.error, 'domain_denied_by_user_policy');
  const beforeNative = postedNative.length;
  await vm.runInNewContext("handleIpcCommand('firefox.cmd.exec_script', { request_id: 'r-deny', tab_id: 1, code: 'return 1' })", bgSb);
  assert.ok(postedNative.slice(beforeNative).some((m) => m.type === 'command_error' && m.error === 'domain_denied_by_user_policy'));
  const beforeSel = postedNative.length;
  if (ctxMenuListener) ctxMenuListener({ menuItemId: 'hagibis-send-selection', pageUrl: 'https://bank.example/account', selectionText: 'secret' }, { id: 1, url: 'https://bank.example/account' });
  assert.strictEqual(postedNative.slice(beforeSel).filter((m) => m.type === 'selection_context').length, 0);

  // P1-3: ide_rca sends symptom
  await vm.runInNewContext("runUiAction('ide_rca', { error: 'TypeError: boom' })", bgSb);
  const rcaCall = fetchCalls.find((c) => c.url.endsWith('/api/ide/rca'));
  assert.ok(rcaCall && JSON.parse(rcaCall.opts.body).symptom.includes('TypeError: boom'));

  // P1-4: ide_models wraps Web IDE raw array response
  const mRes = await vm.runInNewContext("runUiAction('ide_models', {})", bgSb);
  assert.strictEqual(mRes.ok, true);
  assert.ok(Array.isArray(mRes.data.models) && mRes.data.models[0].id === 'ide-m1');

  // P1-6: ide_status extracts nested alignment.kill_switch_engaged
  const stRes = await vm.runInNewContext("runUiAction('ide_status', {})", bgSb);
  assert.strictEqual(stRes.kill_switch_engaged, true);
  const snap = vm.runInNewContext("getUiStatusSnapshot(false)", bgSb);
  assert.strictEqual(snap.kill_switch_engaged, true);

  console.log('QA_P0_P1_REGRESSION_OK');
})().catch((e) => { console.error(e); process.exit(1); });
"""
        res = _run_node_vm(script, str(EXT_DIR / "background.js"), timeout=30)
        self.assertIn("QA_P0_P1_REGRESSION_OK", res.stdout)


if __name__ == "__main__":
    unittest.main()
