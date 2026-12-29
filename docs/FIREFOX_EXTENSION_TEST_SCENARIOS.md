# Hagibis Firefox MV3 Extension — Adversarial Test Scenario Specification & Reference

> **Extension ID:** `hagibis-bridge@local.hagibis` (`v0.4.1`, `strict_min_version: 128.0`)  
> **Protocol:** `hgb-ff-mv3-v1` · **Native Host:** `hagibis_firefox_bridge`  
> **Target Test Suite:** `tests/test_firefox_extension_scenarios.py` (`test_t1_01`–`test_t4_01`)  
> **Harnesses:** Python 3.12 stdlib `unittest` · Node.js `vm` sandbox · Isolated headless `firefox-esr`  
> **Scope Notice:** This document is a specification & QA reference only. It documents **both** the exact `v0.4.1` codebase baseline and the **hardening target** contracts that Agent 1's implementation/test suite validates.

---

## 1. Safety & Test-Isolation Mandates

Every automated test mapped in this specification **must** enforce the following non-negotiable guardrails:

1. **Zero interference with live user services:** Never signal, restart, probe, or connect to the user's running `firefox-esr`, `hgb-firefox-bridge.service`, or `ollama.service`.
2. **Deterministic loopback mocks only:** All LLM, Web IDE, and Cockpit requests in automated tests target ephemeral `127.0.0.1:<random_free_port>` HTTP mock servers—never live `:11434`, `:4173`, or `:8998`—preventing 8 GB host swap thrashing and nondeterministic CI results.
3. **Ephemeral isolated browser profiles:** Live `firefox-esr` tests (Tier 4 / opt-in integration) create disposable profiles under `~/.hgb/firefox_profile/hgb-qa-*` on native POSIX storage (never on `vfat` mounts; enforced by `bridge.assert_posix_storage()`), use a dedicated `0o700` `XDG_RUNTIME_DIR`, bind random free ports, launch in a new session/process group (`start_new_session=True`), shut down via full PGID termination (`SIGTERM` → grace → `SIGKILL`), remove ephemeral dirs, and assert **zero orphan PIDs**.
4. **Zero bytecode pollution on `vfat`:** Always invoke Python tests with:
   ```bash
   PYTHONDONTWRITEBYTECODE=1 PYTHONPYCACHEPREFIX=/var/tmp/hagibis-builds/pycache \
     python3 -m unittest tests.test_firefox_extension_scenarios -v
   ```
   Verify zero `__pycache__` directories exist inside `/media/toshiba/Lexar/hagibis` after execution.

---

## 2. Architecture & Component Map

```mermaid
flowchart LR
    subgraph FF["Firefox MV3 Process (Isolated Profile)"]
        MAIN["page_hook.js (world: MAIN)\nfetch / XHR / WS / console / error"]
        ISO["content_bridge.js (world: ISOLATED)\nSemantic DOM / Picker / Macro / Mocks / Telemetry"]
        BG["background.js (MV3 Background)\nIPC Router / Necko / Containers / Tabs / AI / Settings"]
        UI["UI Surfaces\npopup / sidebar / devtools_panel / options / omnibox"]
    end

    subgraph HOST["Host Python Bridge (POSIX)"]
        NH["native_messaging_host.py\n16 MiB in / 1 MiB out framing"]
        BUS["LocalIpcBus\nAF_UNIX + WS loopback"]
        DMN["daemon.py\nHMR / Proc RPC / Error Intake"]
        PROC["firefox_process_controller.py\n/proc inspector & safe terminator"]
        HEAL["self_healing_loop.py\nPathJail / GovGate / Chrono-Warp / AST Patcher"]
    end

    subgraph MOCK["Loopback Mocks (Automated Tests)"]
        OL["Mock Ollama\n127.0.0.1:rand"]
        IDE["Mock Web IDE\n127.0.0.1:rand"]
        CK["Mock Cockpit\n127.0.0.1:rand"]
    end

    MAIN -- "window.postMessage (__hgb_bridge__)" --> ISO
    ISO -- "browser.runtime.sendMessage" --> BG
    UI -- "hagibis_ui_*" --> BG
    BG <-- "stdin/stdout 4B LE JSON" --> NH
    NH <-- "AF_UNIX" --> BUS
    BUS <-- "topics" --> DMN
    NH --> PROC
    DMN --> PROC
    DMN --> HEAL
    BG -- "loopback HTTP" --> OL
    BG -- "loopback HTTP + Bearer" --> IDE
    BG -- "loopback HTTP" --> CK
```

### Canonical Constants & Resource Ceilings (v0.4.1 Source-Verified)

| Constant / Limit | Value | Source File | Purpose |
| :--- | :--- | :--- | :--- |
| `PROTOCOL_VERSION` | `"hgb-ff-mv3-v1"` | `bridge/extension/background.js` | Envelope schema version |
| `MAX_PENDING_EVENTS` | `128` | `bridge/extension/background.js` | Bounded offline Native Messaging queue |
| `MAX_UI_EVENTS` | `60` | `bridge/extension/background.js` | Popup/Sidebar telemetry ring buffer |
| `reconnectDelayMs` / `MAX_RECONNECT_MS` | `1000` → `30000` ms | `bridge/extension/background.js` | Exponential native-host reconnect backoff |
| `MAX_NECKO_RULES` | `64` | `bridge/extension/background.js` | Cap on `webRequest` blocking/header/body rules |
| `MAX_PROXY_RULES` | `32` | `bridge/extension/background.js` | Cap on dynamic `proxy.onRequest` rules |
| `MAX_RESPONSE_FILTER_BYTES` | `262144` (256 KiB) | `bridge/extension/background.js` | Exact-byte `filterResponseData` overflow cap |
| `MAX_MUTATION_BATCH` / `MUTATION_FLUSH_MS` | `64` / `150` ms | `bridge/extension/content_bridge.js` | MutationObserver batching without layout reflow |
| `WS_MAX_FRAMES_PER_SEC` | `30` | `content_bridge.js` & `page_hook.js` | Per-second WebSocket frame telemetry cap |
| `WS_PREVIEW_MAX_CHARS` | `256` | `content_bridge.js` & `page_hook.js` | Bounded WS payload preview |
| `AJAX_PREVIEW_MAX_CHARS` / `MAX_PREVIEW_BYTES` | `512` / `2048` | `content_bridge.js` / `page_hook.js` | Bounded HTTP preview |
| `MAX_BODY_READ_BYTES` | `262144` (256 KiB) | `bridge/extension/page_hook.js` | Prevents cloning binary/huge responses |
| `MAX_DOM_SNAPSHOT_BYTES` / `MAX_EXEC_STATE_BYTES` | `16384` (16 KiB) | `bridge/extension/content_bridge.js` | Error snapshot & `__HGB_EXEC_STATE__` cap |
| `RUNTIME_ERROR_DEDUP_MS` / `CONSOLE_DEDUP_MS` | `250` ms / `100` ms | `bridge/extension/content_bridge.js` | MAIN + ISOLATED duplicate suppression |
| `MAX_MACRO_STEPS` | `200` | `bridge/extension/content_bridge.js` | Macro recording & replay step cap |
| `MAX_INBOUND_NATIVE_BYTES` | `16777216` (16 MiB) | `bridge/native_messaging_host.py` | Extension → Host stdin cap (screenshots) |
| `MAX_OUTBOUND_NATIVE_BYTES` | `1048576` (1 MiB) | `bridge/native_messaging_host.py` | Mozilla Host → Extension stdout ceiling |
| `SAFE_OUTBOUND_LIMIT` | `1048448` (`1 MiB - 128`) | `bridge/native_messaging_host.py` | Guarded outbound frame threshold |
| `_pending_to_ipc` maxlen | `256` | `bridge/native_messaging_host.py` | Host → AF_UNIX bus offline queue |
| `_recent_errors` maxlen | `64` | `bridge/daemon.py` | Recent browser error ring buffer |
| `SAFE_CHILD_CONTENT_ROLES` | `web_content`, `isolated_web_content`, `rdd`, `utility`, `privileged_content` | `bridge/firefox_process_controller.py` | Only roles allowed for `terminate_content_process` |
| `max_patches_per_session` / `max_attempts_per_file` | `32` / `3` | `bridge/self_healing_loop.py` | Governance budget & retry cap |
| `max_snapshots` | `50` | `bridge/self_healing_loop.py` | Chrono-Warp `.bak` retention cap |

---

## 3. Baseline (`v0.4.1`) vs. Hardening Target Deltas

Audit of the current source tree identified concrete gaps that Agent 1's test suite and hardening pass specifically target. Scenarios below tag their status accurately:

| Area | Current `v0.4.1` Behavior | Hardening Target Contract | Covered By |
| :--- | :--- | :--- | :--- |
| Ask Hagibis AI (`background.js`) | Single-turn `messages: [{role:"user"}]`, no `num_ctx`/`num_predict`, no 404 model fallback, silent `catch(_){}` without `attempts`, no `AbortController` | Multi-turn history, 8GB-safe `options: {num_ctx, num_predict}`, 404 auto-resolution via `/api/tags`, explicit `attempts[]` array, `AbortController` cancel/timeout | `T1-01`, `T2-01`, `T3-06` |
| `exec_script` world (`background.js`) | `executeUserScriptSafe` ignores `_world` and always runs in `MAIN` (reports `world: "MAIN"`) | Explicit contract: `ISOLATED` uses non-eval safe path or clearly reports `world: "MAIN"` with CSP catch; args forwarded identically | `T2-03` |
| XHR mock `abort()` (`content_bridge.js`) | `page_hook.js` guards `if (aborted) return;`; `content_bridge.js` `WrappedXHR` mock omits `aborted` guard | Both MAIN and ISOLATED XHR mocks suppress `readystatechange`/`load`/`loadend` after `abort()` | `T2-06` |
| `Object.create(null)` WS frame (`content_bridge.js`) | `page_hook.js` wraps `String(data)` in `try/catch`; `content_bridge.js` does not | Both `summarizeWsData` implementations catch `TypeError` and return `{byte_length: 0, preview: "[unserializable]"}` | `T3-03` |
| Macro Recorder | Captures click/input/change/submit, redacts password/hidden/file, dedups `change` after `input` on replay; no JSON export/import helpers in background/UI yet | Full JSON export/import schema validation, password skip on record & replay, checkbox/radio `checked` dedup | `T2-04` |
| Bounded Agent Executor | Not yet in `background.js` / `content_bridge.js` | `run_agent_steps` bounded executor with step cap, per-step timeout, allowlisted actions, abort on first fatal error | `T3-07` |
| Omnibox (`background.js`) | Implements `ping`, `ide`, `dom`, `md`, `pick`, `shot`, `ask` (+ freeform ask) | Adds `summary`, `heal`, `status`, `clear` commands & suggestion entries | `T1-10` |
| `daemon.py` `ai_prompt_ack` | Daemon subscribes to `firefox.ext.runtime_error`, `browser.error`, and `firefox.cmd.firefox_*`; no `ai_prompt_ack` handler yet | Subscribes to `firefox.ext.ai_prompt` and publishes `ai_prompt_ack` receipt on IPC bus | `T3-09` |
| `cockpit` loopback health | `default_settings.cockpitUrl = "http://127.0.0.1:8998/cockpit"`; popup opens tab | Explicit loopback health probe action validating `127.0.0.1` / `localhost` / `[::1]` only | `T1-09` |

---

## 4. Module × Difficulty Tier Coverage Matrix

| Module | Tier 1: Difficult | Tier 2: Very Hard | Tier 3: Extreme | Tier 4: Impossible |
| :--- | :--- | :--- | :--- | :--- |
| **Ask Hagibis AI** | `T1-01`, `T1-02`, `T1-03` | `T2-01` | `T3-06` | `T4-01` |
| **Perception** | `T1-04`, `T1-05` | `T2-02` | `T3-05` | `T4-01` |
| **Control** | `T1-06`, `T1-07`, `T1-08` | `T2-03`, `T2-04`, `T2-05` | `T3-07` | `T4-01` |
| **Network & State** | — | `T2-06`, `T2-07`, `T2-08` | — | `T4-01` |
| **Internals & Host Bridge** | — | `T2-09`, `T2-10`, `T2-11`, `T2-12` | `T3-08`, `T3-09`, `T3-10` | `T4-01` |
| **Hagibis Power Features** | `T1-09`, `T1-10`, `T1-11`, `T1-12` | — | `T3-09` | `T4-01` |
| **Telemetry Storms & Chaos** | — | — | `T3-01`, `T3-02`, `T3-03`, `T3-04`, `T3-05`, `T3-10` | `T4-01` |

**Total Scenarios:** `12` (Tier 1) + `12` (Tier 2) + `10` (Tier 3) + `1` (Tier 4) = **35 scenarios** (`test_t1_01`–`test_t4_01`).

---

## 5. Scenario Specifications

### Tier 1: Difficult (`test_t1_01` – `test_t1_12`)

Focused single- and dual-module contracts with subtle edge cases, security boundaries, and UI integration checks.

---

#### `T1-01` — Ask Hagibis AI: Page-Aware Context & `use_ide: false` Native Relay
- **Module:** Ask Hagibis AI
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_01`
- **Execution Harness:** Node VM (`background.js`) + mock native port
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Active tab at `http://127.0.0.1:<port>/app` titled `"Billing Console"`; native port connected; mock Ollama and Web IDE counters at `0`.
- **Step-by-Step Actions:**
  1. Invoke `hagibis_ui_run_action` with `action: "ask_hagibis"`, `params: { prompt: "Explain this error", use_ide: false }`.
  2. Invoke again with `params: { prompt: "   ", use_ide: false }` (whitespace-only prompt).
  3. Invoke with `params: { prompt: "Summarize", use_ide: true }` against mock Ollama returning `200 OK`.
- **Expected Invariants / Assertions:**
  - Step 1 posts `{ type: "ai_prompt", prompt, url, title, ts_ms }` over native port, performs **zero** HTTP `fetch()` calls, and returns `{ ok: true, mode: "native_relay", queued: true }`.
  - Step 2 returns `{ ok: false, error: "empty_prompt" }` without posting to native port or calling `fetch()`.
  - Step 3 injects `[Page: <url>]\n` prefix into the Ollama `/api/chat` user message and returns `mode: "ollama"`.

---

#### `T1-02` — Ask Hagibis AI: SSRF Loopback Guard on `modelUrl` & `ideUrl`
- **Module:** Ask Hagibis AI
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_02`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented (`assertLoopbackIdeUrl`)
- **Preconditions:** Mock `fetch` that records every attempted URL and fails the test if invoked.
- **Step-by-Step Actions:**
  1. Test `assertLoopbackIdeUrl` / `ide_status` / `ide_models` / `ask_hagibis` with hostile URLs:
     - `http://169.254.169.254/latest/meta-data`
     - `http://evil.com:11434`
     - `http://127.0.0.1.evil.com:4173`
     - `https://127.0.0.1:4173` (non-HTTP scheme)
     - `http://127.0.0.1:4173@evil.com`
     - `http://0.0.0.0:11434`
     - `http://[::ffff:169.254.169.254]:80`
     - `file:///etc/passwd`
  2. Test valid loopback URLs: `http://127.0.0.1:11434`, `http://localhost:4173/`, `http://[::1]:8998`.
- **Expected Invariants / Assertions:**
  - Every hostile URL is rejected with `ide_url_must_be_loopback` and **zero** `fetch()` calls.
  - Bearer token (`ideToken`) is **never** transmitted to any non-loopback origin.
  - Valid loopback URLs have trailing slashes stripped and pass validation.

---

#### `T1-03` — Options Page Loopback Validation & Non-Destructive Diagnostics Probe
- **Module:** Hagibis Power Features (Options) / Ask Hagibis AI
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_03`
- **Execution Harness:** Node VM (`options.js`) + loopback mock HTTP servers
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Saved settings point to `http://127.0.0.1:<mock_ol>` and `http://127.0.0.1:<mock_ide>`; user types unsaved values into `#opt-model-url`, `#opt-ide-url`, `#opt-ide-token`.
- **Step-by-Step Actions:**
  1. Attempt Save (`#opt-save`) with `modelUrl = "http://evil.example:11434"`.
  2. Attempt Save with `ideUrl = "http://10.0.0.1:4173"`.
  3. Set valid loopback URLs in inputs **without** clicking Save; click Test (`#opt-test`).
  4. Click Save with valid loopback URLs, custom stream toggles, and a per-domain rule.
- **Expected Invariants / Assertions:**
  - Steps 1–2 display loopback validation error in `#opt-feedback` and do **not** emit `hagibis_ui_save_settings`.
  - Step 3 probes the **typed** loopback URLs (`/api/tags` when `:11434`, else `/api/models`), prints JSON diagnostics in `#opt-diag`, and does **not** overwrite unsaved input values.
  - Step 4 persists trimmed settings with `sanitizeDomainRules` (host lowercased, max 64 rules, CSS ≤ 16 KiB, mock_body ≤ 32 KiB).

---

#### `T1-04` — Perception: Semantic DOM Extraction, Visibility Filtering & Sensitive Field Redaction
- **Module:** Perception
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_04`
- **Execution Harness:** Node VM (`content_bridge.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Fixture DOM containing: visible button, disabled button (`aria-disabled="true"`), `display:none` div, `visibility:hidden` link, `opacity:0` input, zero-size element (`0x0`), off-viewport element (`top: 9999`), `<input type="password" value="s3cr3t">`, `<input type="hidden" value="csrf_tok">`, `<input type="file" value="id_rsa">`.
- **Step-by-Step Actions:**
  1. Send `hagibis_get_semantic_dom` with `max_nodes: 50`.
  2. Trigger `hagibis_export_dom_state` and inspect `form.fields`.
  3. Trigger `captureDomSnapshot()` via synthetic `window.error` event.
- **Expected Invariants / Assertions:**
  - Hidden, zero-area, `opacity:0`, and off-viewport elements are excluded from `nodes`.
  - Disabled button reports `visible: true, disabled: true, interactable: false`.
  - Password input in `semantic_dom` emits `value: "[REDACTED]"`, `text: ""`.
  - `exportDomState().form.fields` completely omits `password`, `hidden`, and `file` inputs.
  - `captureDomSnapshot()` replaces values of `password`, `hidden`, and `file` inputs with `"[REDACTED]"` and caps HTML at `16384` bytes.

---

#### `T1-05` — Perception: Computed Style Inspection, Markdown/Tables/A11y Intelligence & Visual Picker
- **Module:** Perception
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_05`
- **Execution Harness:** Node VM (`content_bridge.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Fixture DOM with headings (`h1` → `h3` skip), duplicate IDs, an `<img>` missing `alt`, an unlabeled `<input>`, a 2-column HTML `<table>`, internal and external `<a>` links, and a password input.
- **Step-by-Step Actions:**
  1. Send `hagibis_get_computed_style` for a known selector (both default props and custom subset) and a missing selector.
  2. Send `hagibis_extract_intelligence`.
  3. Send `hagibis_start_picker`, simulate `mousemove` + `click` on a normal element and then on `<input type="password">`, and verify `Escape` cancels via `hagibis_stop_picker`.
  4. Send `hagibis_highlight_selector` with `duration_ms: 50` (below min) and `duration_ms: 99999` (above max).
- **Expected Invariants / Assertions:**
  - Missing selector returns `{ found: false, selector }`; found selector returns all 9 `DEFAULT_STYLE_PROPS` plus geometry and visibility flags.
  - `extractPageIntelligence()` produces valid Markdown (≤ 16 KiB), parsed `tables[0].headers` & `rows`, accurate `links.internal`/`external` counts, and `a11y.score = max(0, 100 - missingAlt*10 - unlabeled*10 - duplicateIds*8 - headingSkips*5)`.
  - Picker emits `element_picked` with redacted outerHTML for password elements, removes overlay on click or `Escape`, and cleans up all 3 capture-phase listeners.
  - Highlight duration is clamped to `[200, 10000]` ms and restores original `outline` / `outlineOffset`.

---

#### `T1-06` — Control: Synthetic Event Dispatcher Across Supported & Disallowed Targets
- **Module:** Control
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_06`
- **Execution Harness:** Node VM (`content_bridge.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** DOM with text input, contenteditable div, button, `<input type="password">`, and scrollable container.
- **Step-by-Step Actions:**
  1. Dispatch `click`, `mousedown`, `mouseup`, `mouseover`, `pointerdown`, `pointerup`, `keydown`, `keyup`, `input`, and `scroll` (relative `delta_y` and absolute `scroll_y`).
  2. Dispatch `input` targeting `<input type="password">`.
  3. Dispatch unsupported event kind `"dblclick_evil"`.
  4. Dispatch `click` on nonexistent selector `#does-not-exist`.
- **Expected Invariants / Assertions:**
  - All 10 `SYNTHETIC_EVENT_KINDS` succeed; `input` emits both `input` and `change` events.
  - `input` on password field returns `{ ok: false, error: "password_input_excluded" }` without mutating value.
  - Unsupported kind returns `{ ok: false, error: "unsupported_event_kind:dblclick_evil" }`.
  - Missing selector returns `{ ok: false, error: "element_not_found" }`.

---

#### `T1-07` — Control: Tab & Window Lifecycle CRUD + Strict ID Parsing
- **Module:** Control
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_07`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock `browser.tabs` and `browser.windows` APIs.
- **Step-by-Step Actions:**
  1. Dispatch IPC commands `tab_list`, `tab_create`, `tab_activate`, `tab_navigate`, `tab_close`.
  2. Dispatch `window_list`, `window_create` (with width/height/focused), `window_focus`, `window_close`.
  3. Dispatch `tab_reload` (`bypass_cache: true`), `tab_duplicate`, `tab_pin`, `tab_mute`, `tab_zoom` (test clamp at `0.1` → `0.3` and `9.9` → `5.0`), `tab_move`, `tab_save_pdf`.
  4. Repeat ID-bearing commands with `null`, `""`, `-1`, `1.5`, `true`, `"abc"`.
- **Expected Invariants / Assertions:**
  - Valid operations return serialized `{ id, windowId, index, active, url, title, status }` and matching `*_result` message type.
  - `tab_zoom` clamps strictly to `[0.3, 5.0]`.
  - Non-integer / negative / boolean IDs are rejected with `invalid_tab_id` or `invalid_window_id` before hitting `browser.tabs` / `browser.windows`.

---

#### `T1-08` — Control: Bookmarks Capture Folder Reuse & Downloads Allowlist
- **Module:** Control
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_08`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock `browser.bookmarks` and `browser.downloads` APIs.
- **Step-by-Step Actions:**
  1. Call `bookmark_save` twice against an empty bookmarks tree.
  2. Call `download_start` with `https://127.0.0.1/file.txt`, then with `file:///etc/shadow`, `javascript:alert(1)`, and `data:text/plain,x`.
  3. Call `download_control` with `pause`, `resume`, `cancel`, invalid ID `"NaN"`, and unsupported op `"delete"`.
  4. Call `download_list`.
- **Expected Invariants / Assertions:**
  - `bookmark_save` creates the `"Hagibis Captures"` folder exactly once and places both bookmarks inside it.
  - Non-HTTP(S) download URLs return `{ ok: false, error: "download_url_must_be_http_or_https" }`.
  - Invalid download ID / unsupported op return explicit errors without throwing.

---

#### `T1-09` — Hagibis Power Features: Cockpit `:8998` Loopback Health Check
- **Module:** Hagibis Power Features (Cockpit)
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_09`
- **Execution Harness:** Python loopback mock HTTP Cockpit + Node VM (`background.js` / `popup.js`)
- **Status vs. v0.4.1:** Partial — Hardening Target (popup opens `cockpitUrl`; explicit health-probe action target)
- **Preconditions:** Ephemeral mock Cockpit server listening on `http://127.0.0.1:<rand>/cockpit` and `/health`.
- **Step-by-Step Actions:**
  1. Verify default `cockpitUrl` matches `http://127.0.0.1:8998/cockpit`.
  2. Override `cockpitUrl` in test settings to `http://127.0.0.1:<rand>/cockpit` and probe health (200 OK).
  3. Simulate Cockpit returning `503` and connection refused.
  4. Attempt setting `cockpitUrl` to non-loopback `http://example.com:8998/cockpit`.
- **Expected Invariants / Assertions:**
  - Mock Cockpit returns healthy JSON on `200`, degraded status on `503`/refused without hanging or throwing.
  - Non-loopback Cockpit URL is refused by loopback guard.

---

#### `T1-10` — Hagibis Power Features: Omnibox Keyword `hgb` Full Command Matrix
- **Module:** Hagibis Power Features (Omnibox)
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_10`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Partial — Hardening Target (`ping`, `ide`, `dom`, `md`, `pick`, `shot`, `ask` implemented; `summary`, `heal`, `status`, `clear` hardening targets)
- **Preconditions:** Registered `omnibox.onInputChanged` and `omnibox.onInputEntered` listeners in `background.js`.
- **Step-by-Step Actions:**
  1. Trigger `onInputChanged` with `""`, `"p"`, `"ask"`, `"sum"`, `"heal"`, `"stat"`, `"cl"`.
  2. Dispatch `onInputEntered` for every command:
     - `ping`, `ide`, `dom`, `md`, `pick`, `shot`, `ask <prompt>`
     - `summary`, `heal`, `status`, `clear`
  3. Dispatch freeform text `"explain this page"`.
- **Expected Invariants / Assertions:**
  - Baseline 7 commands (`ping`, `ide`, `dom`, `md`, `pick`, `shot`, `ask`) dispatch the exact mapped action (`sendUiPing`, `tabs.create(ideUrl)`, `send_page_context`, `extract_intelligence`, `start_picker`, `capture_screenshot`, `ask_hagibis`).
  - Hardening target commands map cleanly: `summary` → page summary prompt, `heal` → self-heal dispatch, `status` → bridge/IDE status snapshot, `clear` → clear `recentEvents` ring buffer.
  - Freeform non-command text routes to `ask_hagibis`.

---

#### `T1-11` — Hagibis Power Features: DevTools Panel Inspected-Tab Binding & Healer Handoff
- **Module:** Hagibis Power Features (DevTools Panel)
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_11`
- **Execution Harness:** Node VM (`devtools.js` + `devtools_panel.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock `browser.devtools.panels.create` and `browser.devtools.inspectedWindow` with `tabId: 42`.
- **Step-by-Step Actions:**
  1. Load `devtools.js` and verify panel registration (`"Hagibis AI"`, `"devtools_panel.html"`).
  2. Click `#dt-semantic-dom`, `#dt-extract-intel`, `#dt-screenshot`, `#dt-pick-element`.
  3. Click `#dt-eval-run` with an expression returning `{ exceptionInfo: { isException: true, value: "TypeError: x is null" } }`.
  4. Click `#dt-send-healer`.
  5. Repeat step 3 with a clean eval expression and click `#dt-send-healer`.
- **Expected Invariants / Assertions:**
  - Every action forwards explicit `tab_id: 42` (never drifts to another active tab).
  - After eval error, `#dt-send-healer` sends both `send_page_context` and `ask_hagibis` (`use_ide: false`, prompt containing `"Self-heal error: TypeError: x is null"`).
  - After clean eval, `lastEvalError` resets to `null` and `healer_dispatch` is `null`.

---

#### `T1-12` — Hagibis Power Features: Sidebar Event Filtering, Model Switcher & Status Polling
- **Module:** Hagibis Power Features (Sidebar)
- **Difficulty Tier:** Tier 1: Difficult
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier1Difficult::test_t1_12`
- **Execution Harness:** Node VM (`sidebar.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock `browser.runtime.sendMessage` returning mixed events (`runtime_error`, `network_failure`, `ajax_activity`, `ws_frame`, `dom_mutation`, `layout_thrash`, `tab_created`, `download_changed`).
- **Step-by-Step Actions:**
  1. Render initial poll; verify badge (`CONNECTED` / `OFFLINE`), PID, RTT, and Queue stats.
  2. Toggle every filter button: `all`, `error`, `network`, `dom`, `tab`.
  3. Click `#sb-model-load` (against mock Ollama `/api/tags`), select a model, click `#sb-model-use`.
  4. Toggle `#sb-macro` start → stop and verify button label/class transitions (`Rec Macro` ↔ `Stop Macro`, `.danger`).
  5. Click `#sb-clear` and verify `hagibis_ui_clear_events`.
- **Expected Invariants / Assertions:**
  - Each filter displays strictly matching event categories (max 50 rendered).
  - Safe DOM creation (`textContent`, zero `innerHTML`) prevents XSS from malicious event `detail` / `url` strings.
  - Model switcher badge updates to selected model ID (truncated to 20 chars) and persists via `ide_select_model`.

---

### Tier 2: Very Hard (`test_t2_01` – `test_t2_12`)

Multi-layer interactions, boundary overflows, browser-internals safety guards, and cross-realm state synchronization.

---

#### `T2-01` — Ask Hagibis AI: Multi-Turn History, 8GB-Safe `num_ctx`/`num_predict`, Model 404 Auto-Resolution & Ollama→Web IDE Fallback
- **Module:** Ask Hagibis AI
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_01`
- **Execution Harness:** Python loopback mock Ollama + mock Web IDE + Node VM (`background.js`)
- **Status vs. v0.4.1:** Partial — Hardening Target
- **Preconditions:** Mock Ollama on `127.0.0.1:<ol_port>` serving `/api/tags` (`["qwen2.5-coder:1.5b", "llama3.2:1b"]`) and configurable `/api/chat`; mock Web IDE on `127.0.0.1:<ide_port>` serving `/api/chat`.
- **Step-by-Step Actions:**
  1. Send a 3-turn conversation with `history: [{role:"user",...},{role:"assistant",...}]` and inspect the request body received by mock Ollama.
  2. Request nonexistent model `"missing-model:7b"` so Ollama `/api/chat` returns `404 {"error":"model not found"}`.
  3. Force Ollama `/api/chat` to return `500` (or drop TCP) while mock Web IDE returns `200 OK`.
  4. Force **both** Ollama and Web IDE to fail (`500` / connection refused).
- **Expected Invariants / Assertions:**
  - Request payload enforces 8 GB host-safe Ollama options (bounded `num_ctx` and `num_predict`, `stream: false`, `keep_alive: "2m"`).
  - Multi-turn `history` is preserved in order, truncated safely to bounded token/turn budget, and ends with the current page-aware user message.
  - On `404`, extension queries `/api/tags`, auto-resolves to an installed fallback model, retries `/api/chat`, and reports the resolved model name.
  - On Ollama failure with healthy Web IDE, extension transparently falls back to `mode: "web_ide"` and records prior failure in `attempts[]`.
  - When **both** backends fail, response never lies—returns honest failure telemetry with all `attempts[]` entries (endpoint, status/error, latency) or clearly tagged fallback state.

---

#### `T2-02` — Perception: 3-Level Nested Shadow DOM + Same-Origin Iframe Piercing (With Cross-Origin Guard)
- **Module:** Perception
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_02`
- **Execution Harness:** Node VM (`content_bridge.js`)
- **Status vs. v0.4.1:** Baseline Implemented (`queryShadowAndIframes`, `findElementPiercingShadow`, `serializeSemanticViewport`)
- **Preconditions:** Constructed DOM tree: `document` → `host1.shadowRoot` → `host2.shadowRoot` → `host3.shadowRoot` containing `<button id="deep-btn">Deep</button>`, plus a same-origin `<iframe>` containing `<input id="frame-inp">`, plus a cross-origin `<iframe>` whose `contentDocument` getter throws `SecurityError`.
- **Step-by-Step Actions:**
  1. Run `hagibis_dom_query` with `selector: "button, input"`.
  2. Run `hagibis_get_semantic_dom` with `max_nodes: 120`.
  3. Run `hagibis_dispatch_synthetic_event` (`click`) targeting `#deep-btn`.
  4. Query >150 matching elements across shadow roots to test `128`-hit cap.
- **Expected Invariants / Assertions:**
  - `deep-btn` is returned with `framePath: "top::shadow::shadow::shadow"`.
  - `frame-inp` is returned with `framePath: "top>iframe"`.
  - Cross-origin `SecurityError` is silently caught without aborting traversal of sibling nodes/frames.
  - `queryShadowAndIframes` caps hits at `128`; `findElementPiercingShadow` resolves `#deep-btn` and dispatches click.

---

#### `T2-03` — Control: `exec_script` MAIN / ISOLATED World Handling, Argument Passing & CSP Failure
- **Module:** Control
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_03`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented (note: v0.4.1 explicitly executes dynamic code in `world: "MAIN"` and reports `world: "MAIN"`)
- **Preconditions:** Mock `browser.scripting.executeScript` invoking `func(...args)` inside a simulated realm.
- **Step-by-Step Actions:**
  1. Run `exec_script` with `world: "MAIN"`, `code: "return args[0] + args[1];"`, `args: [19, 23]`.
  2. Run `exec_script` with `world: "ISOLATED"`, `code: "return document.title;"`.
  3. Run `exec_script` with code throwing `EvalError` (simulating strict `Content-Security-Policy: script-src 'self'`).
  4. Run `exec_script` when `browser.scripting.executeScript` itself rejects.
  5. Run `exec_script` when `browser.scripting` is `undefined`.
- **Expected Invariants / Assertions:**
  - Step 1 returns `results[0].value === 42` and `world: "MAIN"`.
  - Step 2 explicitly reports the actual execution realm (`world: "MAIN"` in v0.4.1—never silently misrepresenting realm).
  - Step 3 catches `EvalError` cleanly and returns `{ ok: false, error: "csp_blocked_or_eval_failed", detail }`.
  - Step 4 returns `{ ok: false, error: "scripting_exec_failed" }`; step 5 returns `{ ok: false, error: "scripting_api_unavailable" }`.

---

#### `T2-04` — Control: Macro Recorder Checkbox/Radio Dedup, Password Skip & JSON Export/Import
- **Module:** Control
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_04`
- **Execution Harness:** Node VM (`content_bridge.js`)
- **Status vs. v0.4.1:** Partial — Hardening Target (dedup & password skip implemented; JSON export/import round-trip verified)
- **Preconditions:** Form containing `#email` (text), `#pw` (password), `#agree` (checkbox), `#plan-pro` (radio), and `<form id="signup">`.
- **Step-by-Step Actions:**
  1. Start recording (`hagibis_macro_start`).
  2. Fire `input`+`change` on `#email` (`"a@b.test"`), `input`+`change` on `#pw` (`"TopSecret!"`), `input`+`change` on `#agree` (`checked: true`), `input`+`change` on `#plan-pro` (`checked: true`), and `submit` on `#signup`.
  3. Record >210 synthetic clicks to verify `MAX_MACRO_STEPS = 200` cap.
  4. Stop recording, serialize `steps` to JSON, reset form state, parse JSON back, and send `hagibis_macro_replay`.
- **Expected Invariants / Assertions:**
  - Password steps carry `value: "[REDACTED]"` and `redacted: true` (secret `"TopSecret!"` never appears anywhere in exported JSON).
  - Replay skips all redacted steps (`skipped` counter incremented) and never writes `"[REDACTED]"` into `#pw`.
  - Duplicate `change` immediately following `input` with identical `(selector, value, checked)` key is skipped with `reason: "dedup_change_after_input"`.
  - Checkbox & radio `checked` state is restored idempotently (no double-toggle) and fires `change` only when state differs.
  - Recording stops cleanly at `200` steps.

---

#### `T2-05` — Control: Domain Auto-Rules Injection on `webNavigation.onCompleted`
- **Module:** Control / Network & State
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_05`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented (`applyDomainRulesForTab`)
- **Preconditions:** Configured `domainRules`: `[{ host: "app.local", css: "body{border:2px solid cyan}", mock_url: "/api/flag", mock_status: 201, mock_body: '{"on":true}' }, { host: "*", css: ":root{--hgb:1}" }]`.
- **Step-by-Step Actions:**
  1. Fire `webNavigation.onCompleted` for `frameId: 0`, `url: "https://sub.app.local/dashboard"`.
  2. Fire `webNavigation.onCompleted` for `frameId: 1` (subframe).
  3. Fire `webNavigation.onCompleted` for `frameId: 0`, `url: "https://notapp.local/"`.
  4. Attempt rule injection with 100 rules and 50 KiB CSS.
- **Expected Invariants / Assertions:**
  - `sub.app.local` matches both `app.local` (subdomain rule) and `*` (wildcard rule), sending HMR CSS + network mock.
  - Subframe (`frameId: 1`) does **not** re-apply domain rules.
  - `notapp.local` matches only `*`, **not** `app.local` (no suffix-spoofing bug).
  - `sanitizeDomainRules` caps rules at `64`, CSS at `16384` chars, `mock_body` at `32768` chars.

---

#### `T2-06` — Network & State: MAIN-World Fetch/XHR Mocks & `abort()` Guard
- **Module:** Network & State
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_06`
- **Execution Harness:** Node VM (`page_hook.js` & `content_bridge.js`)
- **Status vs. v0.4.1:** Partial — Hardening Target (`page_hook.js` has `aborted` guard; `content_bridge.js` XHR mock gap)
- **Preconditions:** Mock rule `{ url_pattern: "/api/orders", method: "POST", status: 201, headers: {"Content-Type": "application/json", "X-Mock": "1"}, body: '{"id":99}' }` pushed via `to_page` message and `addNetworkMock`.
- **Step-by-Step Actions:**
  1. Execute `fetch("/api/orders", { method: "POST" })` and `fetch("/api/orders", { method: "GET" })`.
  2. Execute mocked `XMLHttpRequest` (`responseType: "json"`) and read `status`, `response`, `getResponseHeader("x-mock")`, `getAllResponseHeaders()`.
  3. Execute mocked `XMLHttpRequest`, call `xhr.abort()` synchronously before microtask flush, and await microtasks.
  4. Test `fetch` preview guard against `content-type: application/octet-stream` and `content-length: 300000` (> 256 KiB).
  5. Send `clear_mocks` and verify mocks are removed.
- **Expected Invariants / Assertions:**
  - `POST /api/orders` returns mocked `201` response; `GET /api/orders` bypasses mock (method filter respected).
  - Aborted mocked XHR fires **zero** `readystatechange`, `load`, or `loadend` events (enforced in both `page_hook.js` and hardened `content_bridge.js`).
  - Binary / >256 KiB responses are **never** `.clone()`d for preview (`MAX_BODY_READ_BYTES = 262144`).
  - Header lookups are case-insensitive.

---

#### `T2-07` — Network & State: Necko Blocking, Header Mutations & `filterResponseData` >256 KiB Exact-Byte Overflow
- **Module:** Network & State
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_07`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented (`attachResponseBodyRewrite`, `applyHeaderMutations`, `MAX_RESPONSE_FILTER_BYTES = 262144`)
- **Preconditions:** Mock `browser.webRequest` with `onBeforeRequest` (blocking), `onBeforeSendHeaders`, `onHeadersReceived`, and `filterResponseData` recording every written `Uint8Array` chunk and `close()` call.
- **Step-by-Step Actions:**
  1. Add 65 Necko rules and verify FIFO eviction caps `neckoRules.length` at `64`.
  2. Add blocking rule (`doubleclick.net`), regex rule, request header mutation (add, overwrite, delete via `null`), and response header mutation (`X-Hagibis: 1`).
  3. Add body rewrite rule (`rewrite_find: "OLD"`, `rewrite_replace: "NEW"`).
  4. Stream a **100 KiB** UTF-8 response containing `"OLD"` split across chunk boundaries.
  5. Stream an **exact 262,144-byte** (`256 KiB`) response containing `"OLD"`.
  6. Stream a **262,145-byte** (`256 KiB + 1 byte`) multi-chunk response (e.g. `100 KiB + 100 KiB + 62 KiB + 1 B`) containing `"OLD"` and arbitrary binary bytes.
  7. Add an invalid regex pattern (`"[unclosed"`).
- **Expected Invariants / Assertions:**
  - Blocking rule returns `{ cancel: true }` and emits `network_blocked`.
  - Header mutations are case-insensitive and delete keys mapped to `null`/`undefined`/`""`.
  - 100 KiB and exact 262,144-byte payloads rewrite `"OLD"` → `"NEW"` cleanly (including split chunks).
  - At **262,145 bytes** (`totalBytes > MAX_RESPONSE_FILTER_BYTES`), filter sets `overflow = true`, flushes buffered chunks verbatim without rewriting, passes through remaining chunks verbatim, closes cleanly, and preserves **byte-for-byte identity** with the original stream!
  - Invalid regex returns `false` without throwing.

---

#### `T2-08` — Network & State: Full Cookies / localStorage / sessionStorage / IndexedDB / Form / Focus Sync
- **Module:** Network & State
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_08`
- **Execution Harness:** Node VM (`background.js` + `content_bridge.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock `browser.cookies`, `localStorage`, `sessionStorage`, `indexedDB` (2 stores, missing-store schema upgrade on import), populated form (text, checkbox, select, password, active input with caret selection range), `scrollX/Y`, and `window.__HGB_EXEC_STATE__`.
- **Step-by-Step Actions:**
  1. Run `export_state`; verify cookie URL synthesis (`synthesizeCookieUrl` for `.example.com` + `secure: true` → `https://example.com/...`).
  2. Run `storage_inspect` with `reveal: false` and `reveal: true`.
  3. Clear site storage (`clear_site_storage`).
  4. Run `import_state_json` with exported snapshot including an IndexedDB store absent in the fresh DB (triggers version bump + `createObjectStore`).
  5. Test `window.__HGB_EXEC_STATE__` > 16 KiB and circular object.
- **Expected Invariants / Assertions:**
  - `storage_inspect` masks cookie values as `"[MASKED]"` unless `reveal: true`.
  - Import restores cookies, `localStorage`, `sessionStorage`, IndexedDB records (without throwing on schema upgrade), non-sensitive form fields, caret `selectionStart/End`, and scroll position.
  - Password/hidden/file inputs are excluded on both export and import.
  - Oversized (>16 KiB) or circular `__HGB_EXEC_STATE__` safely yields `null`.

---

#### `T2-09` — Internals & Host Bridge: Linux `/proc` Process List, Nice Clamping & Safe Kill Refusal
- **Module:** Internals & Host Bridge
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_09`
- **Execution Harness:** Python 3.12 stdlib `unittest` (`bridge/firefox_process_controller.py`) with mocked `/proc` & `os.kill`
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Temporary fake `/proc` fixture or monkeypatched inspectors representing roles: `main`, `socket`, `gpu`, `webextensions`, `fork_server`, `web_content`, `isolated_web_content`, `rdd`, `utility`, `privileged_content`, plus a non-Firefox PID and a wrong-UID PID.
- **Step-by-Step Actions:**
  1. Run `classify_firefox_role()` against every `prctl` `comm` name and `-contentproc` tail arg.
  2. Run `set_process_nice()` with `nice = -20` and `nice = 99`.
  3. Run `terminate_content_process()` against `pid=1`, `main`, `socket`, `gpu`, `webextensions`, `fork_server`, wrong-UID PID, and non-Firefox PID.
  4. Run `terminate_content_process()` against `isolated_web_content` with `force=False` and `force=True`.
  5. Run `inspect_memory_pressure()` across three thresholds (`ok`, `discard_idle_tabs`, `throttle_and_discard`).
- **Expected Invariants / Assertions:**
  - `nice` clamps strictly to `[0, 19]` (never raises priority negatively).
  - Protected roles (`main`, `socket`, `gpu`, `webextensions`, `fork_server`) return `{ ok: false, error: "refused_non_content_process" }` with **zero** `os.kill()` calls.
  - Wrong-UID / non-Firefox PIDs return `not_a_firefox_process_or_wrong_uid`; `pid <= 1` returns `invalid_pid`.
  - Only `SAFE_CHILD_CONTENT_ROLES` emit `SIGTERM` (`force=False`) or `SIGKILL` (`force=True`).
  - Pressure recommendations match exact thresholds: `mem_avail < 1200` or `total_pss > 2200` → `throttle_and_discard`; `mem_avail < 2000` or `total_pss > 1400` or `len(heavy) >= 2` → `discard_idle_tabs`; else `ok`.

---

#### `T2-10` — Internals & Host Bridge: Idle Tab Discard & Multi-Account Containers (`contextualIdentities`)
- **Module:** Internals & Host Bridge
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_10`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock tab set: active tab, audible background tab, pinned background tab, already-discarded background tab, and 2 eligible idle background tabs.
- **Step-by-Step Actions:**
  1. Execute `tab_discard` with `{ all_background: true }`.
  2. Execute `container_create` (valid name, empty name), `container_list`, `container_open_tab` (valid & missing `cookieStoreId`), `container_remove`.
- **Expected Invariants / Assertions:**
  - `tab_discard(all_background=true)` discards **only** the 2 eligible tabs—never active, audible, pinned, or already-discarded tabs.
  - `container_create` rejects empty name (`container_name_required`) and truncates name at 64 chars.
  - `container_open_tab` passes `cookieStoreId` through to `browser.tabs.create` and rejects missing ID.

---

#### `T2-11` — Internals & Host Bridge: `browsingData`, History, Sessions & Add-ons Self-Disable Refusal
- **Module:** Internals & Host Bridge
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_11`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock `browsingData`, `history`, `sessions`, and `management` APIs (including self addon `hagibis-bridge@local.hagibis` and a third-party addon).
- **Step-by-Step Actions:**
  1. Execute `browsing_data_clear` with default args and with `since_ms` + `hostnames`.
  2. Execute `history_search` (test `max_results: 0` → `1` and `999` → `100`) and `history_delete_url` (valid & empty).
  3. Execute `sessions_recent` (clamp `[1, 25]`) and `sessions_restore`.
  4. Execute `addon_list`.
  5. Execute `addon_set_enabled` with `{ id: "hagibis-bridge@local.hagibis", enabled: false }`.
  6. Repeat with `allow_self: true` and separately for a third-party addon.
- **Expected Invariants / Assertions:**
  - `browsing_data_clear` defaults to `{ cache: true, serviceWorkers: true }`.
  - History & session `max_results` strictly clamp to `[1, 100]` and `[1, 25]`.
  - Self-disable without `allow_self: true` returns `{ ok: false, error: "refused_self_disable" }` and does **not** invoke `browser.management.setEnabled`.

---

#### `T2-12` — Internals & Host Bridge: Privacy, Dynamic Proxy Routing, Internal DNS & Dynamic Scripts/CSS
- **Module:** Internals & Host Bridge
- **Difficulty Tier:** Tier 2: Very Hard
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier2VeryHard::test_t2_12`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock `privacy`, `proxy.onRequest`, `dns.resolve`, and `scripting` APIs.
- **Step-by-Step Actions:**
  1. Execute `privacy_get` and `privacy_set` (valid key + nonexistent `evil.key`).
  2. Add 33 proxy rules (verify `MAX_PROXY_RULES = 32` eviction); test unknown proxy type fallback (`"carrier_pigeon"` → `"direct"`), subdomain matching, LIFO precedence, and malformed URL.
  3. Execute `dns_resolve` (valid hostname, empty hostname).
  4. Execute `script_register` including disallowed extra keys (`__proto__`, `evilField`), `script_list`, `script_unregister`.
  5. Execute `css_insert` and `css_remove` (valid CSS and empty CSS).
- **Expected Invariants / Assertions:**
  - Unknown privacy key returns `unknown_privacy_setting:<grp>.<key>`.
  - Proxy matching evaluates newest rule first, rejects malformed URLs with `null`, and clamps rule list at `32`.
  - `script_register` strictly allowlists keys (`id`, `matches`, `excludeMatches`, `js`, `css`, `allFrames`, `runAt`, `world`, `persistAcrossSessions`).
  - Empty CSS returns `css_required`.

---

### Tier 3: Extreme (`test_t3_01` – `test_t3_10`)

Storms, hostile/malformed inputs, framing ceilings, async race conditions, and closed-loop security/rollback invariants.

---

#### `T3-01` — Telemetry Storm: 1,000 DOM Mutations Batch Cap & Zero Synchronous Reflow
- **Module:** Telemetry Storms & Chaos Survival
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_01`
- **Execution Harness:** Node VM (`content_bridge.js`)
- **Status vs. v0.4.1:** Baseline Implemented (`MAX_MUTATION_BATCH = 64`, `MUTATION_FLUSH_MS = 150`)
- **Preconditions:** Spy attached to `getBoundingClientRect` / `getComputedStyle` / `browser.runtime.sendMessage`.
- **Step-by-Step Actions:**
  1. Inject a single `MutationObserver` callback burst of **1,000** `childList` + `attributes` records.
  2. Advance fake clock past `150` ms (`MUTATION_FLUSH_MS`).
- **Expected Invariants / Assertions:**
  - Emits **exactly 1** `dom_mutation` event with `count === 64` and `diffs.length === 64` (936 excess records dropped cleanly).
  - `mutationQueue` is empty after flush.
  - **Zero** calls to `getBoundingClientRect()` or `getComputedStyle()` during flush (no synchronous layout thrashing).

---

#### `T3-02` — Telemetry Storm: 200 WebSocket Frames/s Rate Cap & Binary/Blob Summarization
- **Module:** Telemetry Storms & Chaos Survival
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_02`
- **Execution Harness:** Node VM (`page_hook.js` & `content_bridge.js`)
- **Status vs. v0.4.1:** Baseline Implemented (`WS_MAX_FRAMES_PER_SEC = 30`)
- **Preconditions:** Fake clock frozen at `t = T0`; mock `WebSocket` instance.
- **Step-by-Step Actions:**
  1. Send **100** outbound string frames (5,000 chars each) and trigger **100** inbound frames (mix of `ArrayBuffer`, `Blob`, and strings) within `< 1000 ms`.
  2. Advance clock by `1001 ms` and send 5 more frames.
- **Expected Invariants / Assertions:**
  - In the first 1-second window, **at most 30** `ws_frame` telemetry events are emitted—yet **all 100** underlying `origSend()` calls still execute unimpeded!
  - Every `preview` is `<= 256` chars (`WS_PREVIEW_MAX_CHARS`).
  - After the 1-second window rolls over, telemetry resumes and emits all 5 new frames.

---

#### `T3-03` — Chaos: Unserializable `Object.create(null)` & Throwing `toString()` WebSocket Frame
- **Module:** Telemetry Storms & Chaos Survival
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_03`
- **Execution Harness:** Node VM (`page_hook.js` & `content_bridge.js`)
- **Status vs. v0.4.1:** Partial — Hardening Target (`page_hook.js` catches; `content_bridge.js` `summarizeWsData` lacks `try/catch`)
- **Preconditions:** Mock `WebSocket` wrapped by both `page_hook.js` and `content_bridge.js`.
- **Step-by-Step Actions:**
  1. Call `ws.send(Object.create(null))`.
  2. Call `ws.send({ toString() { throw new Error("boom"); }, valueOf() { throw new Error("boom2"); } })`.
  3. Trigger inbound `message` events with the same two objects.
- **Expected Invariants / Assertions:**
  - Neither `page_hook.js` nor `content_bridge.js` throws an uncaught `TypeError` or propagates the trap error.
  - Telemetry emits `{ byte_length: 0, preview: "[unserializable]" }`.
  - Underlying `origSend()` still receives the original object untouched.

---

#### `T3-04` — Telemetry Dedup: MAIN + ISOLATED Duplicate Suppression & Per-Stream Toggles
- **Module:** Telemetry Storms & Chaos Survival
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_04`
- **Execution Harness:** Node VM (`content_bridge.js` + `background.js`)
- **Status vs. v0.4.1:** Baseline Implemented (`RUNTIME_ERROR_DEDUP_MS = 250`, `CONSOLE_DEDUP_MS = 100`, `isStreamAllowedBySettings`)
- **Preconditions:** Both `page_hook.js` relay and `content_bridge.js` listeners active; clock controllable.
- **Step-by-Step Actions:**
  1. Emit identical `runtime_error` (`message`, `source_url`, `line`, `col`) from both `window.error` and `from_page` `postMessage` within `10` ms; repeat after `260` ms.
  2. Emit identical `console.error` twice within `20` ms; repeat after `120` ms.
  3. Toggle each stream off individually in `settings.streams` (`dom_mutation`, `ws_frame`, `layout_thrash`, `ajax_activity`, `web_navigation`, `tabs`) and fire matching events (including `webnav_error`, `tab_removed`).
  4. Send a `postMessage` with `ev.source !== window` or wrong `__hgb_bridge__` tag.
- **Expected Invariants / Assertions:**
  - Duplicate `runtime_error` within 250 ms emits **once**; after 260 ms emits again.
  - Duplicate `console` within 100 ms emits **once**; after 120 ms emits again.
  - Disabled streams emit **zero** native messages while enabled streams and `runtime_error` continue flowing.
  - Spoofed `postMessage` frames (`ev.source !== window`) are dropped.

---

#### `T3-05` — Chaos: Hostile Prototype-Polluting JSON & Throwing `cloneNode()`
- **Module:** Telemetry Storms & Chaos Survival / Perception
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_05`
- **Execution Harness:** Node VM (`background.js` + `content_bridge.js`)
- **Status vs. v0.4.1:** Baseline Implemented (`captureDomSnapshot` try/catch, picker `cloneNode` try/catch, `Object.create(null)` in `extractPageIntelligence`)
- **Preconditions:** Clean `Object.prototype` snapshot before test.
- **Step-by-Step Actions:**
  1. Pass `JSON.parse('{"__proto__":{"polluted":true},"constructor":{"prototype":{"pwned":1}}}')` into `import_state_json`, `hagibis_ui_save_settings`, `script_register`, and `handleIpcCommand`.
  2. Create DOM fixture with element `id="__proto__"`, `id="constructor"`, `id="toString"` and run `extractPageIntelligence()`.
  3. Override `document.documentElement.cloneNode` (and picked element's `cloneNode`) to throw `DOMException("clone failed")`.
  4. Trigger `window.error`, `unhandledrejection`, and visual picker click.
- **Expected Invariants / Assertions:**
  - `({}).polluted === undefined` and `({}).pwned === undefined` across all code paths.
  - `extractPageIntelligence()` counts duplicate IDs safely using `Object.create(null)` without crashing on `id="toString"`.
  - Throwing `cloneNode()` yields empty snapshot string `""` / empty excerpt `""` while still emitting `runtime_error` / `element_picked` without crashing.

---

#### `T3-06` — Ask Hagibis AI: `AbortController` Cancel/Timeout & Honest Failure `attempts[]`
- **Module:** Ask Hagibis AI
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_06`
- **Execution Harness:** Python delayed/hanging loopback mock server + Node VM (`background.js`)
- **Status vs. v0.4.1:** Hardening Target
- **Preconditions:** Mock Ollama sleeps 10 seconds before replying (stalled stream); mock Web IDE returns `502 Bad Gateway`.
- **Step-by-Step Actions:**
  1. Invoke `ask_hagibis` with a short timeout (e.g., `timeout_ms: 150`).
  2. Invoke `ask_hagibis` and trigger explicit cancel (`ask_cancel` / `AbortController.abort()`) mid-flight.
  3. Verify subsequent `ask_hagibis` call against a healthy mock succeeds cleanly without leaked timers/controllers.
- **Expected Invariants / Assertions:**
  - In-flight `fetch` receives an aborted `AbortSignal` within budget; request does **not** hang.
  - Result reports `ok: false` (or explicitly flagged failure/fallback), honest `error` (`timeout` / `aborted`), and complete `attempts[]` recording elapsed time per backend tried.
  - Subsequent healthy call succeeds with zero state corruption or lingering `setTimeout` handles.

---

#### `T3-07` — Control: `run_agent_steps` Bounded Executor
- **Module:** Control
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_07`
- **Execution Harness:** Node VM (`background.js` / `content_bridge.js`)
- **Status vs. v0.4.1:** Hardening Target
- **Preconditions:** Mock DOM with target elements for valid steps (`click`, `input`, `scroll`, `wait`, `assert_text`).
- **Step-by-Step Actions:**
  1. Submit a valid 4-step workflow ending in `assert_text`.
  2. Submit a workflow exceeding max step cap (e.g., 500 steps).
  3. Submit a workflow containing a step targeting a password input or disallowed action (e.g., arbitrary `eval` / `exec_script`).
  4. Submit a workflow where step 2 of 5 fails (`element_not_found`) with `stop_on_error: true`.
- **Expected Invariants / Assertions:**
  - Valid workflow executes sequentially and returns per-step results + timing.
  - Oversized workflow is truncated or rejected cleanly by the bounded cap without exhausting CPU/RAM.
  - Password mutation and non-allowlisted action kinds are refused.
  - `stop_on_error: true` halts immediately after step 2 (steps 3–5 never execute).

---

#### `T3-08` — Host Bridge: Native Messaging 1 MiB Outbound / 16 MiB Inbound Framing, Reconnect Backoff & 128-Event Queue Cap
- **Module:** Internals & Host Bridge
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_08`
- **Execution Harness:** Python 3.12 stdlib `unittest` (`native_messaging_host.py`) + Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** In-memory `io.BytesIO` streams for host framing; fake timers & mock `connectNative` for extension backoff.
- **Step-by-Step Actions:**
  1. `read_native_message`: pass `0`-byte length, `16 MiB` valid screenshot payload, `16 MiB + 1` byte length, truncated 2-byte header, truncated body, and valid JSON array `[1,2,3]` (non-object root).
  2. `write_native_message`: pass `SAFE_OUTBOUND_LIMIT` (`1 MiB - 128`) payload and `1 MiB + 50` byte payload.
  3. Disconnect native port in `background.js`; emit **200** events while disconnected (`MAX_PENDING_EVENTS = 128`).
  4. Trigger 10 consecutive disconnects and record `setTimeout` backoff delays.
  5. Reconnect and emit `host_ready` followed by a pending ping.
- **Expected Invariants / Assertions:**
  - `read_native_message` accepts 16 MiB object, rejects `0`, `16 MiB + 1`, truncated header/body, and non-object JSON.
  - `write_native_message` emits `{ type: "bridge_error", error: "outbound_payload_too_large" }` whenever encoded JSON exceeds `SAFE_OUTBOUND_LIMIT`, staying strictly under Mozilla's 1 MiB stdout limit.
  - Offline queue holds **exactly 128** newest events (oldest 72 evicted via FIFO `shift()`), flushing in order upon reconnect.
  - Backoff strictly doubles `1000 → 2000 → 4000 → 8000 → 16000 → 30000 → 30000` (capped at `MAX_RECONNECT_MS = 30000`) and resets to `1000` on first valid inbound message.
  - Pending UI pings and host RPCs resolve immediately with `native_host_disconnected` on `onDisconnect` (never hang).

---

#### `T3-09` — Power Features & Daemon: Self-Heal Tab Dispatch, PathJail Escape Refusal, Chrono-Warp Rollback & `daemon.py` `ai_prompt_ack`
- **Module:** Hagibis Power Features / Internals & Host Bridge
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_09`
- **Execution Harness:** Python 3.12 stdlib `unittest` (`self_healing_loop.py`, `daemon.py`) in isolated temp workspace
- **Status vs. v0.4.1:** Partial — Hardening Target (PathJail/Chrono-Warp/GovGate implemented; `ai_prompt_ack` in `daemon.py` hardening target)
- **Preconditions:** Temp workspace root with `app.js` (null-deref bug) and `bad.py` (missing colon), plus a symlink pointing to `/etc/passwd` outside workspace; mock `render_and_check`.
- **Step-by-Step Actions:**
  1. Send `BrowserErrorPayload` with traversal/escape URLs: `../../etc/passwd`, `http://127.0.0.1/%2e%2e/etc/passwd`, `file:///etc/hosts`, `C:\Windows\win.ini`, `\x00` NUL byte, and symlink-escape path.
  2. Engage `GovernanceGateAdapter.set_kill_switch(True)` and send a valid in-jail error.
  3. Release kill-switch; send error on `app.js` where post-patch `render_and_check` returns **healthy** (healed path).
  4. Send error on `app.js` where post-patch `render_and_check` returns **unhealthy** (rollback path) and assert SHA-256 byte equality with original.
  5. Corrupt a Chrono-Warp `.bak` file and verify `rollback()` raises integrity mismatch `RuntimeError`.
  6. Verify `GovernanceGateAdapter.verify_audit_chain()` (BLAKE2b chain).
  7. Publish `firefox.ext.ai_prompt` onto `daemon.ipc_bus` and verify `ai_prompt_ack` receipt (hardening target).
- **Expected Invariants / Assertions:**
  - All 6 escape payloads yield `status: "blocked_security"`, `final_state: "HALTED"`, zero disk writes, and a `CRITICAL` `security_incident_event` receipt.
  - Kill-switch engaged yields `status: "blocked_governance"`, `final_state: "HALTED"`.
  - Healthy patch yields `status: "healed"`, `final_state: "HEALTH_VERIFIED"`.
  - Unhealthy post-patch yields `status: "rolled_back"`, `final_state: "ROLLED_BACK"`, and restores exact original bytes.
  - Audit chain verifies `True` end-to-end.
  - `daemon.py` acknowledges `firefox.ext.ai_prompt` with `ai_prompt_ack` referencing original `request_id` / `prompt`.

---

#### `T3-10` — Hostile IPC Validation: Invalid `tab_id` Rejection & Unknown IPC `command_error`
- **Module:** Telemetry Storms & Chaos Survival / Internals & Host Bridge
- **Difficulty Tier:** Tier 3: Extreme
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier3Extreme::test_t3_10`
- **Execution Harness:** Node VM (`background.js`)
- **Status vs. v0.4.1:** Baseline Implemented
- **Preconditions:** Mock native port & `browser.tabs`.
- **Step-by-Step Actions:**
  1. Send kernel commands (`tab_discard`, `tab_reload`, `css_insert`) with `tab_id: "not-a-num"`, `tab_id: -5`, `tab_id: 3.14`, `tab_id: true`, `tab_id: {}`.
  2. Send `hagibis_ui_run_action` with `tab_id: "bad"`.
  3. Send `ipc_command` with unknown command `"nuke_host_fs"`, empty `topic: ""`, and `payload: null`.
  4. Force a known command handler to throw an unexpected exception and verify `command_error` wrapping.
- **Expected Invariants / Assertions:**
  - Invalid `tab_id` on kernel commands returns `{ type: "kernel_cmd_result", result: { ok: false, error: "invalid_tab_id" } }`.
  - Invalid `tab_id` on UI actions returns `{ ok: false, error: "invalid_tab_id" }`.
  - Unknown command emits `{ type: "command_error", error: "unknown_command:nuke_host_fs", request_id }` without crashing the listener loop.
  - Thrown handler error is caught by `.catch()` and relayed as `command_error`.

---

### Tier 4: Impossible (`test_t4_01`)

Full-stack, concurrent chaos gauntlet inside a real, isolated headless `firefox-esr` session.

---

#### `T4-01` — Full Compound Chaos Gauntlet (Isolated Live Headless `firefox-esr`)
- **Module:** All Modules (End-to-End Symbiosis & Chaos Survival)
- **Difficulty Tier:** Tier 4: Impossible
- **Automated Test Mapping:** `tests/test_firefox_extension_scenarios.py::TestTier4Impossible::test_t4_01`
- **Execution Harness:** Isolated headless `firefox-esr` (Marionette + WebDriver BiDi / temporary addon install of `bridge/extension`) + isolated `LocalIpcBus` + loopback mock Ollama / Web IDE / Cockpit HTTP servers
- **Status vs. v0.4.1:** Integration Gauntlet (gates Tier 1–3 hardening together)
- **Preconditions:**
  - `firefox-esr` binary available on host; skipped gracefully only if absent.
  - Dedicated POSIX ephemeral profile under `~/.hgb/firefox_profile/hgb-qa-<uuid>`.
  - Dedicated `0o700` `XDG_RUNTIME_DIR` on native POSIX tmpfs/ext4.
  - Random free loopback ports for: Marionette, WebDriver BiDi/CDP, `LocalIpcBus` WS, mock HTTP test fixture page, mock Ollama, mock Web IDE, mock Cockpit.
  - Zero contact with user's live `firefox-esr`, `hgb-firefox-bridge.service`, or `ollama.service`.
- **Step-by-Step Actions:**
  1. Boot ephemeral loopback servers (test HTML app with 3-level nested Shadow DOM, same-origin iframe, password/hidden/file inputs, WebSocket echo endpoint, >256 KiB streaming endpoint, mock Ollama, mock Web IDE, mock Cockpit).
  2. Launch headless `firefox-esr` in its own session (`start_new_session=True`), install `bridge/extension` temporarily, and verify extension loads cleanly without manifest or JS errors.
  3. Simultaneously inject/execute:
     - **Storm A:** 1,000 rapid DOM mutations in the live page.
     - **Storm B:** 200 WebSocket frames/s burst including `Object.create(null)` edge case.
     - **Storm C:** Necko blocking rule + header rewrite + >256 KiB (`262,145 B+`) streaming download verification for exact-byte preservation.
     - **Perception Pass:** Semantic DOM extraction piercing 3-level Shadow DOM + iframe with verified `[REDACTED]` password/hidden/file masking + A11y/Markdown/tables extraction.
     - **Control Pass:** Synthetic events + Macro recording with checkbox/radio dedup & password skip + `exec_script` args check.
     - **AI Resilience Pass:** Ask Hagibis multi-turn query triggering mock Ollama `404` auto-resolution → fallback to mock Web IDE → `AbortController` timeout test → SSRF rejection check.
     - **Host/Security Pass:** `/proc` inspection verifying safe-kill refuses main `firefox-esr` PID, PathJail refuses `../../etc/passwd` traversal, Chrono-Warp rolls back a failing patch to exact original SHA-256, and hostile prototype-polluting JSON leaves `Object.prototype` clean.
     - **IPC Fault Injection:** Briefly drop native host / IPC connection, emit >128 events, reconnect, and verify queue cap + backoff + recovery ping.
  4. Tear down Firefox via full PGID shutdown (`SIGTERM` → wait → `SIGKILL`), close all mock servers, delete `~/.hgb/firefox_profile/hgb-qa-<uuid>` and ephemeral `XDG_RUNTIME_DIR`.
- **Expected Invariants / Assertions:**
  - Extension remains responsive (`ping` → `pong` succeeds after chaos wave).
  - Exact-byte equality verified on >256 KiB streamed response.
  - Zero password/hidden/file secrets leaked in any snapshot, DOM extraction, or macro JSON.
  - Zero `Object.prototype` pollution; zero out-of-jail writes; Chrono-Warp SHA-256 matches original.
  - `main` Firefox process refused by `terminate_content_process`.
  - **Zero** orphan `firefox-esr` / child PIDs remain in the spawned PGID.
  - **Zero** `__pycache__` directories inside `/media/toshiba/Lexar/hagibis`.
  - User's pre-existing `firefox-esr`, `hgb-firefox-bridge.service`, and `ollama.service` PIDs are completely untouched.

---

## 6. Execution & Verification Commands

Run the full automated suite (zero bytecode inside the `vfat` workspace):

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPYCACHEPREFIX=/var/tmp/hagibis-builds/pycache \
  python3 -m unittest tests.test_firefox_extension_scenarios -v
```

Run a single difficulty tier:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPYCACHEPREFIX=/var/tmp/hagibis-builds/pycache \
  python3 -m unittest tests.test_firefox_extension_scenarios.TestTier1Difficult -v
```

Post-run hygiene checks:

```bash
# 1. Confirm zero __pycache__ leaked into the vfat workspace
find /media/toshiba/Lexar/hagibis -name "__pycache__"

# 2. Confirm zero leftover ephemeral QA profiles
ls -la ~/.hgb/firefox_profile/hgb-qa-* 2>/dev/null || echo "Clean: no QA profiles left"

# 3. Confirm no orphan headless QA firefox-esr processes remain
pgrep -af "hgb-qa-" || echo "Clean: zero orphan QA PIDs"
```
