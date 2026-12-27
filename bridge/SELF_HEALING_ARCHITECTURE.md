# Hagibis-Firefox Closed-Loop Self-Healing Architecture

> Pure Python 3.12 stdlib-only · Zero external packages · `vfat`/Snap-safe · 8 GB RAM budget

---

## 1. Overview & Design Goals

The Hagibis-Firefox bridge implements a deterministic, fail-closed, **zero-latency closed-loop self-healing engine** coupling Mozilla Firefox telemetry directly to AST-verified workspace patching, state-preserving Hot Module Replacement (HMR), and atomic Chrono-Warp rollback.

| Design Goal | Architectural Guarantee |
| :--- | :--- |
| **Zero-Latency Interception** | Browser errors, rejections, console error/warn calls, network failures, and batched DOM mutations stream from `bridge/extension/content_bridge.js` -> `bridge/extension/background.js` -> `bridge/native_messaging_host.py` (4-byte LE stdio) -> `bridge/ipc_bus.py` (`AF_UNIX` `0o600` + loopback RFC 6455 WS) without polling lag. |
| **Gapless Closed-Loop FSM** | Every invocation of `SelfHealingOrchestrator` records deterministic `HealingTransition` records (`from_state`, `to_state`, `ts_ms`, `detail`) across the 10-state `HealingState` enum on every `HealingOutcome` and OTel event. |
| **Python 3.12 Stdlib Only** | Zero third-party dependencies (`asyncio`, `ast`, `hashlib`, `hmac`, `sqlite3`, `struct`, `secrets`, `urllib.parse`). |
| **8 GB RAM Safe** | Firefox runs with `dom.ipc.processCount=2`, `dom.ipc.processCount.webIsolated=1`, `browser.cache.disk.enable=false`, `browser.cache.memory.capacity=65536`, and a `1200` MB PGID `VmRSS` watchdog. |
| **Filesystem (`vfat`) Safe** | Runtime sockets, bearer tokens, Firefox profiles, and encrypted session snapshots refuse `/media/`, `/mnt/`, and non-POSIX mounts via `assert_posix_storage()` and `SessionStateCloner`. HMR uses SHA-256 content hashing on `/media/` & `/mnt/` to avoid `vfat` coarse `mtime` bugs. |
| **100% Backwards-Compatible** | Existing `bridge/self_healing_loop.py` APIs, signatures, and `HealingOutcome` fields remain unchanged; `final_state` and `state_trace` are defaulted additions. |

---

## 2. Deterministic 10-State Machine (`HealingState`)

```mermaid
stateDiagram-v2
    [*] --> IDLE

    IDLE --> ERROR_CAPTURED: "Browser RuntimeException / ConsoleAPIcalled / log.entryAdded -> LocalIpcBus"
    IDLE --> HOT_RELOAD_DISPATCHED: "run_closed_loop(changed_rel_path) initial render_and_check"

    ERROR_CAPTURED --> HALTED: "WorkspacePathJail rejects traversal / symlink / NUL / abs path (blocked_security)"
    ERROR_CAPTURED --> CONTEXT_ASSEMBLED: "Source file inside jail read + HealingContextEnvelope(hgb-apex-gov-v1) built"
    ERROR_CAPTURED --> GOVERNANCE_CHECK: "Target file absent inside jail; still checked against kill-switch"

    CONTEXT_ASSEMBLED --> GOVERNANCE_CHECK: "authorize_patch(action_id, rel_path)"

    GOVERNANCE_CHECK --> HALTED: "GovernanceHaltError (kill-switch or patch budget) / retry cap / missing target"
    GOVERNANCE_CHECK --> SNAPSHOT_CAPTURED: "Governance ALLOW + ChronoWarpSnapshotStore.capture(target_path)"

    SNAPSHOT_CAPTURED --> HALTED: "DeterministicAstPatcher returns None or syntax_verified=False (unfixable)"
    SNAPSHOT_CAPTURED --> AST_PATCHED: "Syntax-verified patch written via atomic_write_bytes (temp + fsync + os.replace)"

    AST_PATCHED --> HOT_RELOAD_DISPATCHED: "State-preserving HMR reload + render_and_check(rel_path) [form + scroll + activeElement + caret + __HGB_EXEC_STATE__ + cookies/storage/IndexedDB]"

    HOT_RELOAD_DISPATCHED --> HEALTH_VERIFIED: "health.healthy and not health.errors (status=healed / healthy)"
    HOT_RELOAD_DISPATCHED --> ROLLED_BACK: "Post-patch unhealthy -> ChronoWarpSnapshotStore.rollback(snapshot_id) (SHA-256 verified)"

    HEALTH_VERIFIED --> [*]
    ROLLED_BACK --> [*]
    HALTED --> [*]
```

### State Transition Summary

- **Fast-path healthy edit (`run_closed_loop`)**: `IDLE -> HOT_RELOAD_DISPATCHED -> HEALTH_VERIFIED`
- **Successful self-heal (`handle_browser_error`)**: `IDLE -> ERROR_CAPTURED -> CONTEXT_ASSEMBLED -> GOVERNANCE_CHECK -> SNAPSHOT_CAPTURED -> AST_PATCHED -> HOT_RELOAD_DISPATCHED -> HEALTH_VERIFIED`
- **Failed verification with automatic rollback**: `IDLE -> ERROR_CAPTURED -> CONTEXT_ASSEMBLED -> GOVERNANCE_CHECK -> SNAPSHOT_CAPTURED -> AST_PATCHED -> HOT_RELOAD_DISPATCHED -> ROLLED_BACK`
- **PathJail security block**: `IDLE -> ERROR_CAPTURED -> HALTED` (`blocked_security`, `CRITICAL` `security_incident_event`)
- **Governance kill-switch / budget block**: `IDLE -> ERROR_CAPTURED -> [CONTEXT_ASSEMBLED ->] GOVERNANCE_CHECK -> HALTED` (`blocked_governance`, `WARN` `security_incident_event`)
- **Retry cap or missing file**: `IDLE -> ERROR_CAPTURED -> [CONTEXT_ASSEMBLED ->] GOVERNANCE_CHECK -> HALTED` (`unfixable`)
- **No syntax-verified patch available**: `IDLE -> ERROR_CAPTURED -> CONTEXT_ASSEMBLED -> GOVERNANCE_CHECK -> SNAPSHOT_CAPTURED -> HALTED` (`unfixable`, `WARN` `autonomous_healing_event`)

---

## 3. Deterministic Closed-Loop Pseudo-Code

Matches `bridge/self_healing_loop.py` (`SelfHealingOrchestrator`) and `bridge/daemon.py` (`HagibisFirefoxDaemon`).

```python
# Event ingestion & wiring (bridge/daemon.py)
on_hmr_event(event: HmrEvent):
    if config.auto_heal and event.change_kind != "deleted":
        healer.run_closed_loop(event.rel_path)

on_browser_error_event(envelope):   # subscribed to "firefox.ext.runtime_error", "browser.error"
    if config.auto_heal:
        err = BrowserErrorPayload(**normalize(envelope))
        outcome = healer.handle_browser_error(err)
        ipc_bus.publish_threadsafe("healing.outcome", {
            "status": outcome.status,
            "rel_path": outcome.rel_path,
            "reason": outcome.reason,
        })

# Initial closed-loop entry (bridge/self_healing_loop.py)
def run_closed_loop(changed_rel_path):
    tracker = _StateTracker(IDLE)
    tracker.transition(HOT_RELOAD_DISPATCHED, f"initial_check:{changed_rel_path}")
    initial_health = render_and_check(changed_rel_path)
    if initial_health.healthy or not initial_health.errors:
        tracker.transition(HEALTH_VERIFIED, "initial_health_check_passed")
        return HealingOutcome(status="healthy", ..., final_state="HEALTH_VERIFIED", state_trace=tracker.trace())
    return handle_browser_error(initial_health.errors[0])

# Core self-healing FSM (bridge/self_healing_loop.py)
def handle_browser_error(error: BrowserErrorPayload) -> HealingOutcome:
    action_id = f"heal-{uuid4().hex[:10]}"
    tracker = _StateTracker(IDLE)
    tracker.transition(ERROR_CAPTURED, f"{error.error_type}:{error.source_url}:{error.line}")

    # 1. Strict WorkspacePathJail (traversal, NUL, drive prefix, symlink escape)
    try:
        target_path = jail.map_browser_source_url(error.source_url)
        rel_path = target_path.relative_to(jail.root).as_posix()
    except PathJailViolationError as exc:
        tracker.transition(HALTED, f"path_jail_violation:{error.source_url}")
        gate.record_event(action_id, "DENY", f"path_jail_violation: {exc}")
        receipt = otel.emit("security_incident_event", "CRITICAL", ...,
                            attributes={..., "final_state": "HALTED", "transition_count": len(tracker)})
        return HealingOutcome(status="blocked_security", ..., otel_receipt=receipt,
                              final_state="HALTED", state_trace=tracker.trace())

    # 2. Source excerpt + HealingContextEnvelope (schema="hgb-apex-gov-v1")
    source_text, envelope = None, None
    if target_path.is_file():
        source_text = target_path.read_text(encoding="utf-8", errors="replace")
        excerpt = format_window(source_text, error.line, before=4, after=3)
        envelope = HealingContextEnvelope("hgb-apex-gov-v1", action_id, "reversible_workspace",
                                          rel_path, asdict(error), excerpt, now_iso())
        tracker.transition(CONTEXT_ASSEMBLED, f"envelope_ready:{rel_path}")

    # 3. SovereignAlignmentGate kill-switch & session patch budget
    tracker.transition(GOVERNANCE_CHECK, f"authorize_patch:{rel_path}")
    try:
        gate.authorize_patch(action_id, rel_path)
    except GovernanceHaltError as exc:
        tracker.transition(HALTED, f"governance_halt:{rel_path}")
        receipt = otel.emit("security_incident_event", "WARN", ...,
                            attributes={..., "final_state": "HALTED", "transition_count": len(tracker)})
        return HealingOutcome(status="blocked_governance", ..., otel_receipt=receipt,
                              final_state="HALTED", state_trace=tracker.trace())

    # 4. Retry cap & target presence checks
    if attempt_counts.inc(rel_path) > max_attempts_per_file:
        tracker.transition(HALTED, f"retry_cap_exceeded:{rel_path}")
        gate.record_event(action_id, "DENY", f"retry_cap_exceeded:{rel_path}")
        return HealingOutcome(status="unfixable", ..., final_state="HALTED", state_trace=tracker.trace())
    if source_text is None or envelope is None:
        tracker.transition(HALTED, f"target_missing:{rel_path}")
        gate.record_event(action_id, "SKIP", f"target_missing:{rel_path}")
        return HealingOutcome(status="unfixable", ..., final_state="HALTED", state_trace=tracker.trace())

    # 5. Fail-safe Chrono-Warp snapshot before proposal or mutation
    snap = snapshots.capture(target_path)   # backup + SHA-256 + fsync + os.replace
    tracker.transition(SNAPSHOT_CAPTURED, f"snapshot:{snap.snapshot_id}")

    # 6. Syntax-verified deterministic AST/structural patch (+ optional LLM hook)
    proposal = patcher.propose_patch(target_path, source_text, error, envelope)
    if proposal is None or not proposal.syntax_verified:
        tracker.transition(HALTED, f"no_verified_patch:{rel_path}")
        gate.record_event(action_id, "UNFIXABLE", f"no_verified_patch:{rel_path}")
        receipt = otel.emit("autonomous_healing_event", "WARN", ...,
                            attributes={..., "final_state": "HALTED", "transition_count": len(tracker)})
        return HealingOutcome(status="unfixable", snapshot_id=snap.snapshot_id, ..., otel_receipt=receipt,
                              final_state="HALTED", state_trace=tracker.trace())

    # 7. Atomic patch write & state-preserving HMR reload + health check
    atomic_write_bytes(target_path, proposal.patched_source.encode("utf-8"))
    tracker.transition(AST_PATCHED, f"{proposal.strategy}:{rel_path}")

    tracker.transition(HOT_RELOAD_DISPATCHED, f"render_and_check:{rel_path}")
    post_health = render_and_check(rel_path)

    if post_health.healthy and not post_health.errors:
        attempt_counts[rel_path] = 0
        tracker.transition(HEALTH_VERIFIED, f"healthy:{rel_path}")
        gate.record_event(action_id, "HEALED", f"{proposal.strategy}:{rel_path}")
        receipt = otel.emit("autonomous_healing_event", "INFO", ...,
                            attributes={..., "final_state": "HEALTH_VERIFIED", "transition_count": len(tracker)})
        return HealingOutcome(status="healed", strategy=proposal.strategy, snapshot_id=snap.snapshot_id,
                              rolled_back=False, otel_receipt=receipt,
                              final_state="HEALTH_VERIFIED", state_trace=tracker.trace())

    # 8. Unhealthy post-patch -> SHA-256 verified atomic Chrono-Warp rollback
    snapshots.rollback(snap.snapshot_id)
    tracker.transition(ROLLED_BACK, f"rollback:{snap.snapshot_id}")
    gate.record_event(action_id, "ROLLBACK", f"post_patch_unhealthy:{rel_path}:{snap.snapshot_id}")
    receipt = otel.emit("autonomous_healing_event", "WARN", ...,
                        attributes={..., "final_state": "ROLLED_BACK", "transition_count": len(tracker)})
    return HealingOutcome(status="rolled_back", strategy=proposal.strategy, snapshot_id=snap.snapshot_id,
                          rolled_back=True, otel_receipt=receipt,
                          final_state="ROLLED_BACK", state_trace=tracker.trace())
```

### State-Preserving Reload Envelope

During `HOT_RELOAD_DISPATCHED`, reload scripts and extension handlers preserve non-sensitive browser execution context:

- **CSS hot-swap** (`build_css_hot_swap_js`, `content_bridge.js`): injects/updates `<style id="hgb-hmr-css-...">` without reloading the document.
- **Form, scroll, focus, and caret** (`build_form_state_capture_js` / `build_form_state_restore_js` via `window.__HGB_HMR_STATE__` & `sessionStorage['__hgb_hmr_state__']`): preserves input/textarea/select values, checkbox/radio `checked`, `selectedIndex`, `scrollX`/`scrollY`, `low-spec-mode`/`compact-density` body classes, `activeElement.id`, and `selectionStart`/`selectionEnd`.
- **Execution state slot**: `__HGB_EXEC_STATE__` (extension/page runtime contract carried across reload alongside `__HGB_HMR_STATE__`).
- **Cookies, `localStorage`, `sessionStorage`, `IndexedDB`**: exported/imported via `SessionStateCloner` (`build_storage_export_js` / `build_storage_import_js`) and `background.js` (`export_state` / `import_state`) scoped strictly to an explicit domain allowlist.

---

## 4. Security & Low-RAM Failure-Mode Invariant Matrix

| Threat / Failure Mode | Enforced Invariant | Failure Behavior | Owner Module / Symbol |
| :--- | :--- | :--- | :--- |
| **Path traversal & symlink escape** (`../`, `%2e%2e`, NUL, `C:\`, abs paths, `file://` outside root, workspace symlinks) | Every browser `source_url` is decoded, normalized, and symlink-walked against `jail.root.resolve()`. | Raises `PathJailViolationError`; transitions `ERROR_CAPTURED -> HALTED`; logs `DENY`; emits `CRITICAL` `security_incident_event`. | `bridge/self_healing_loop.py` (`WorkspacePathJail`) |
| **Runaway autonomous patching / operator abort** | `SovereignAlignmentGate` parity kill-switch + `max_patches_per_session` (default `32`) + `max_attempts_per_file` (default `3`). | Raises `GovernanceHaltError`; transitions `-> HALTED`; no file write occurs; emits `WARN` `security_incident_event`. | `bridge/self_healing_loop.py` (`GovernanceGateAdapter`) |
| **Audit log tampering** | Append-only chain using `BLAKE2b-256` (`hgb-align-audit-v1\|seq\|ts_ms\|action_id\|decision\|reason\|prev_hash`), genesis `0*64`. | `verify_audit_chain()` returns `False` on any mutation, deletion, or reordering; exposed in `HagibisFirefoxDaemon.status()`. | `bridge/self_healing_loop.py` (`GovernanceAuditEntry`, `GovernanceGateAdapter`) |
| **Partial / corrupted source write or rollback** | Pre-patch backup stored with SHA-256 digest; writes use sibling temp file + `flush()` + `fsync()` + atomic `os.replace()`. | Backup integrity mismatch raises `RuntimeError`; post-patch failure automatically restores exact original bytes (`ROLLED_BACK`). | `bridge/self_healing_loop.py` (`atomic_write_bytes`, `ChronoWarpSnapshotStore`) |
| **Syntax-broken auto-patch** | Python validated with `ast.parse()`; JS/TS validated with string-aware bracket balancing; JSON validated with `json.loads()`. | Unverified proposal rejected; transitions `SNAPSHOT_CAPTURED -> HALTED`; original file untouched. | `bridge/self_healing_loop.py` (`DeterministicAstPatcher`) |
| **SSRF / IMDS / unsafe URI schemes** (`169.254.169.254`, `file://`, `chrome://`, `javascript:`) | Loopback-only client binding (`127.0.0.1`/`::1`) and `guard_browser_url()` enforcing `http://`/`https://` (or `about:blank`) + `validate_outbound_url()`. | Raises `SandboxSecurityError` prior to navigation. | `bridge/bidi_marionette_client.py` (`guard_browser_url`) |
| **Unauthorized local IPC client** | 256-bit bearer token stored at `0o600`; RFC 6455 WS rejects invalid token with HTTP `401`; `AF_UNIX` socket `chmod 0o600` in `0o700` dir. | Unauthorized connection closed before event delivery. | `bridge/ipc_bus.py` (`load_or_create_bearer_token`, `LocalIpcBus`), `bridge/__init__.py` |
| **Credential leakage during HMR state capture** | `input[type="password"]`, `input[type="file"]`, and `input[type="hidden"]` are unconditionally skipped on capture. | Sensitive field values are never serialized into `__HGB_HMR_STATE__` or `sessionStorage`. | `bridge/hmr_watcher.py` (`build_form_state_capture_js`), `bridge/extension/content_bridge.js` (`captureFormState`) |
| **Stolen/tampered cloned sessions or cross-domain leak** | Explicit non-empty domain allowlist; Encrypt-then-MAC (`_sha256_ctr_xor` + `HMAC-SHA256` with domain-separated derived subkeys); `0o600` atomic writes; `cookies.sqlite` read via temp copy (`?mode=ro`). | Missing allowlist raises `SessionSecurityError`; tampered envelope raises `SessionIntegrityError` (constant-time `hmac.compare_digest`). | `bridge/session_cloner.py` (`SessionStateCloner`, `is_domain_allowed`) |
| **Native Messaging DoS / oversized frame** | Hard 4-byte LE framing cap: inbound rejected above `1 MiB` (`MAX_NATIVE_MSG_BYTES`); outbound capped at `SAFE_OUTBOUND_LIMIT` (`1 MiB - 128`). Extension ID verified on `argv[2]`. | Oversized inbound raises `ValueError` without large allocation; oversized outbound degrades to `bridge_error` JSON frame. | `bridge/native_messaging_host.py` (`read_native_message`, `write_native_message`, `NativeMessagingBridge`) |
| **Orphan/zombie Firefox processes & OOM on 8 GB RAM** | Firefox spawned in its own session (`start_new_session=True`), full PGID reaped on stop; `measure_pgid_rss_mb(pgid)` polls `/proc/*/stat` + `VmRSS`; `max_rss_mb=1200`; `dom.ipc.processCount=2`; disk cache disabled. | Supervisor terminates PGID and restarts with exponential backoff (`max_backoff_s=30.0`) when RSS exceeds cap. | `bridge/bidi_marionette_client.py` (`measure_pgid_rss_mb`, `FirefoxSessionSupervisor`) |
| **Snap Firefox `/tmp` confinement** | Snap-confined Firefox isolates `/tmp`; live profiles MUST live on native POSIX storage under `~/.hgb/firefox_profile/<name>` (`0o700`). | Ephemeral test/runtime profiles created under `~/.hgb/firefox_profile/` remain visible to Snap Firefox and support SQLite locking. | `bridge/__init__.py` (`resolve_firefox_profile_dir`), `bridge/bidi_marionette_client.py` |
| **`vfat` / non-POSIX mount corruption** | `detect_mount_fstype()` inspects `/proc/mounts` and rejects `vfat`, `msdos`, `exfat`, `fat`, `ntfs`, `fuseblk`. `SessionStateCloner` refuses `/media/` & `/mnt/`. HMR switches to SHA-256 content hashing on `/media/` & `/mnt/`. | Raises `RuntimeError` / `SessionSecurityError` before creating sockets, tokens, profiles, or session files. | `bridge/__init__.py` (`assert_posix_storage`), `bridge/session_cloner.py`, `bridge/hmr_watcher.py` |
| **Privileged chrome-context RCE & telemetry leak** | Enterprise policy locks `devtools.chrome.enabled=false`, `toolkit.telemetry.enabled=false`, `datareporting.healthreport.uploadEnabled=false`; `MOZ_DISABLE_CONTENT_SANDBOX=0`. | Privileged chrome eval remains permanently disabled even with remote debugging active. | `bridge/policies/policies.json`, `bridge/bidi_marionette_client.py` (`write_user_js`) |

---

## 5. Protocol & State-to-Code Reference Table

### A. `HealingState` -> Implementation Mapping

| `HealingState` | Trigger / Invariant | Module & Symbol |
| :--- | :--- | :--- |
| `IDLE` | Initial tracker state prior to event handling or `run_closed_loop()` | `bridge/self_healing_loop.py` (`HealingState.IDLE`, `_StateTracker`) |
| `ERROR_CAPTURED` | Entry into `handle_browser_error(error)` with `BrowserErrorPayload` | `bridge/self_healing_loop.py` (`SelfHealingOrchestrator.handle_browser_error`) |
| `CONTEXT_ASSEMBLED` | Source window excerpt + `HealingContextEnvelope` (`hgb-apex-gov-v1`) constructed | `bridge/self_healing_loop.py` (`HealingContextEnvelope`, `SelfHealingOrchestrator.handle_browser_error`) |
| `GOVERNANCE_CHECK` | Immediately before `gate.authorize_patch(action_id, rel_path)` | `bridge/self_healing_loop.py` (`GovernanceGateAdapter.authorize_patch`) |
| `SNAPSHOT_CAPTURED` | After `ChronoWarpSnapshotStore.capture(target_path)` persists SHA-256 backup | `bridge/self_healing_loop.py` (`ChronoWarpSnapshotStore.capture`, `ChronoWarpSnapshot`) |
| `AST_PATCHED` | After `DeterministicAstPatcher.propose_patch()` verifies syntax and `atomic_write_bytes()` completes | `bridge/self_healing_loop.py` (`DeterministicAstPatcher.propose_patch`, `atomic_write_bytes`) |
| `HOT_RELOAD_DISPATCHED` | Immediately before `render_and_check(rel_path)` triggers reload & verification | `bridge/self_healing_loop.py` (`SelfHealingOrchestrator`), `bridge/daemon.py` (`HagibisFirefoxDaemon._default_render_and_check`), `bridge/hmr_watcher.py` (`HmrFileWatcher`) |
| `HEALTH_VERIFIED` | `BrowserHealthReport.healthy` is `True` and `errors` is empty | `bridge/self_healing_loop.py` (`BrowserHealthReport`, `HealingOutcome`, `OtelHealingEmitter`) |
| `ROLLED_BACK` | Post-patch unhealthy -> `ChronoWarpSnapshotStore.rollback(snapshot_id)` restores exact bytes | `bridge/self_healing_loop.py` (`ChronoWarpSnapshotStore.rollback`, `OtelHealingEmitter`) |
| `HALTED` | `PathJailViolationError`, `GovernanceHaltError`, retry cap exceeded, missing target, or no syntax-verified patch | `bridge/self_healing_loop.py` (`WorkspacePathJail`, `GovernanceGateAdapter`, `OtelHealingEmitter`) |

### B. Browser Telemetry Channels -> Bridge Routing Mapping

| Telemetry Channel | Capture Source | IPC Topic / Transport | Handler / Normalizer |
| :--- | :--- | :--- | :--- |
| **`RuntimeException`** (`error`, `unhandledrejection`, JS exceptions) | `bridge/extension/content_bridge.js` (`window.addEventListener("error"/"unhandledrejection")`); BiDi `log.entryAdded` | `firefox.ext.runtime_error` (Native Messaging -> `LocalIpcBus`) & BiDi WS | `bridge/daemon.py` (`_on_browser_error_event`), `bridge/bidi_marionette_client.py` (`bidi_event_to_browser_incident`), `bridge/self_healing_loop.py` (`SelfHealingOrchestrator.handle_browser_error`) |
| **`ConsoleAPIcalled`** (`console.error` / `console.warn` / BiDi console logs) | `bridge/extension/content_bridge.js` (wrapped `console.error`/`warn`); BiDi `log.entryAdded` | `firefox.ext.console` (Native Messaging -> `LocalIpcBus`) & BiDi WS | `bridge/native_messaging_host.py` (`NativeMessagingBridge._stdin_pump`), `bridge/bidi_marionette_client.py` (`bidi_event_to_browser_incident`) |
| **`network.*`** (`beforeRequestSent`, `responseCompleted`, `>=400`, errors) | `bridge/extension/background.js` (`webRequest.onBeforeRequest`/`onCompleted`/`onErrorOccurred`); BiDi `DEFAULT_BIDI_EVENTS` | `firefox.ext.network_failure` & BiDi `network.beforeRequestSent` / `network.responseCompleted` | `bridge/bidi_marionette_client.py` (`bidi_event_to_browser_incident`), `bridge/ipc_bus.py` (`LocalIpcBus`) |
| **`ws_frame`** (WebSocket frame telemetry) | Extension / BiDi transport contract routed via `NativeMessagingBridge` | `firefox.ext.ws_frame` (Native Messaging -> `LocalIpcBus` topic namespace `firefox.ext.<type>`) | `bridge/native_messaging_host.py` (`NativeMessagingBridge._stdin_pump`), `bridge/ipc_bus.py` (`LocalIpcBus`) |
| **`layout_thrash`** (reflow/layout thrash telemetry) | Extension / BiDi performance observer contract routed via `NativeMessagingBridge` | `firefox.ext.layout_thrash` (Native Messaging -> `LocalIpcBus` topic namespace `firefox.ext.<type>`) | `bridge/native_messaging_host.py` (`NativeMessagingBridge._stdin_pump`), `bridge/ipc_bus.py` (`LocalIpcBus`) |
| **`DOM mutations`** (`childList`, `attributes`, batched at 64 / 150 ms) | `bridge/extension/content_bridge.js` (`MutationObserver`, `flushMutations`) | `firefox.ext.dom_mutation` (Native Messaging -> `LocalIpcBus`) | `bridge/native_messaging_host.py` (`NativeMessagingBridge._stdin_pump`), `bridge/ipc_bus.py` (`LocalIpcBus`) |
| **HMR file updates** (`css_hot_swap`, `js_reload`, `html_refresh`, `backend_change`) | `bridge/hmr_watcher.py` (`HmrFileWatcher.poll_once`) | `hmr.update` -> `firefox.hmr.*` (`LocalIpcBus` -> `NativeMessagingBridge._ipc_pump` -> `background.js` -> `content_bridge.js`) | `bridge/daemon.py` (`_on_hmr_event`), `bridge/extension/background.js` (`handleIpcCommand`), `bridge/extension/content_bridge.js` (`hagibis_hmr_apply`) |
| **OTel audit & healing receipts** | `bridge/self_healing_loop.py` (`OtelHealingEmitter.emit`) | JSONL sink (`HGB_OTEL_SINK`) with `final_state` & `transition_count` in `attributes` | `integrations/otel_sink_daemon.py` (`OtelSinkEvent`-compatible schema) |

---

## 6. Live Daemon Runtime & Guardrails

- **Persistent BiDi + Watchdog Runtime on `LocalIpcBus._loop`**: In `headless` / `headful` mode, `HagibisFirefoxDaemon.start()` schedules `_start_live_firefox()` onto `self.ipc_bus._loop` via `asyncio.run_coroutine_threadsafe(...).result(timeout=45.0)` rather than `asyncio.run()`. It launches Firefox with `profile_dir`, starts the `VmRSS` PGID watchdog, connects `WebDriverBiDiClient` to `ws://127.0.0.1:<remote_debugging_port>/session`, attaches `BiDiTelemetryRelay`, subscribes to `DEFAULT_BIDI_EVENTS`, installs the `script.addPreloadScript` telemetry preload (logging a warning if rejected), and optionally installs `bridge/extension` temporarily via Marionette when `--install-extension` / `auto_install_extension=True`. `stop()` joins active heal workers, shuts down BiDi and the supervisor on the same loop, and then stops the IPC bus.
- **Error-Aware Verification & Deadlock-Free Worker Healing**: `_on_browser_error_event()` clamps Firefox 0-based/null `line` & `col` values to `>= 1`, records `(time.monotonic(), err)` into the bounded `_recent_errors` ring buffer (`maxlen=64`) under `_errors_lock`, and dispatches healing onto a lightweight daemon worker thread (`_run_heal_worker`) guarded by `_healing_in_progress` so `LocalIpcBus._loop` never blocks or re-enters nested healing. `_default_render_and_check()` waits `health_check_wait_s` after publishing `browser.health_check` and returns `BrowserHealthReport(healthy=..., errors=...)` from any errors captured since `t0`.
- **Fail-Closed Marionette Chrome Guard**: `MarionetteClient.get_context()` queries `Marionette:GetContext`; `set_context(value, allow_chrome=False)` accepts only `"content"` or `"chrome"` (`ValueError` otherwise) and raises `PermissionError` when requesting `"chrome"` without explicit `allow_chrome=True`.
- **Encrypted Live Session Mirroring**: `export_live_session(snapshot_name, allowed_domains, context=None)` captures live BiDi cookies (normalizing `RemoteValue` payloads) and evaluates `build_storage_export_js()` in the active context before persisting an allowlist-filtered, `0o600`, Encrypt-then-MAC snapshot via `SessionStateCloner`. `import_live_session(snapshot_path, context=None)` verifies HMAC integrity first, then restores cookies via `storage.setCookie` and origin-matched `localStorage`/`sessionStorage`/`IndexedDB` via `build_storage_import_js()`.
