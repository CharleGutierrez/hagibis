# Hagibis PWA and Desktop IDE Review

Reviewed source at `58ad20e` on 25 October 2026. This is a source review plus focused automated tests, not a complete browser usability study. The machine has Firefox and Node, but no Chromium browser or Playwright driver; the live interface could not be opened and inspected visually. The app exposes 87 API routes and the HTML contains 232 inline click handlers, so the focused Rust tests do not establish that every control works end to end.

## What users launch

| Entry point | Actual behavior | User-facing consequence |
| --- | --- | --- |
| `hgb ide [PATH]` (aliases `gui`, `pwa`, `visual-ide`) | Starts `VisualIdeServer` on loopback, defaults to port `4173`, then launches a Chromium `--app` window unless `--no-open` is passed. | This is the normal all-in-one path for the PWA-backed IDE. |
| `hgb desktop-ide` (alias `studio-app`) | Only opens `http://127.0.0.1:38472` in standalone Chromium mode or a browser fallback. It does not start `VisualIdeServer`. | Unless a server was started separately on that port, users see a connection error. Its default does not match `hgb ide`'s port. |
| Installed PWA | Uses the web manifest and service worker served by `hgb ide`. | It is an installed shell around the running local server; API-backed IDE functions are not fully offline. |

## Main user flow

| Stage | User action | Implementation | UX / test observation |
| --- | --- | --- | --- |
| Start | Run `hgb ide [workspace]`. | Starts an Axum server bound to `127.0.0.1`; optionally starts Chromium. | Good default for a local desktop. Startup prints the auth token in the URL/terminal when supplied, which is convenient but can expose it through terminal history/screenshots. |
| Explore | Select files, search, view rules/symbols, inspect Git. | Workspace tree and API-backed panels. | Large single-page IDE surface has many actions; no `aria-label` attributes were found in the HTML. Icon-only controls rely on title text/tooltips. |
| Edit | Use Monaco, split editor, diff, inline edit, or composer. | Save/edit/diff/composer endpoints. | Most workflows depend on live server and providers. Save, diff, and local editor state should show clear dirty/saved/error states. |
| Run | Use terminal, tests, debugger, preview, or agent. | PTY/WebSocket, test runner, DAP, preview and agent APIs. | Powerful, but command and filesystem routes need strict workspace boundaries and access policy. |
| Install/offline | Install from browser prompt; service worker caches shell/assets. | `manifest.json`, `sw.js`, install prompt. | Precache uses external CDNs and catches `addAll` failure; one failed CDN fetch can leave an incomplete cache. App shortcuts are declared but `?action=terminal/agent/composer` is not handled in the HTML. |
| Exit | Close browser and stop server with Ctrl+C. | CLI waits on Ctrl+C; desktop launcher exits after spawning a browser. | The separate launcher does not manage/start/stop the server lifecycle. |

## Focused test results

| Check | Result | Coverage limit |
| --- | --- | --- |
| `cargo test -p hgb-nextgen --lib --locked --offline` | **144 passed, 2 failed** of 146 tests. Failures: `vibe_cockpit_tui::tests::test_headless_buffer_renders_all_four_panes` expected `[s] Toggle Sound`; `voice_hook::tests::test_continuous_vad_listener_stream` expected `Refactor payment handlers` but got `Refactor payment handlers with`. | Broad crate health check, not an exhaustive PWA route/UI suite; the failures are in TUI/voice modules, not `visual_ide`. |
| `cargo test -p hgb-nextgen --lib visual_ide::tests --locked --offline` | Passed: 16 tests, 0 failures, 109.26 seconds. | Exercises selected handlers for diff, file create/delete, composer, sessions, search/replace, PWA assets, WASM headers, preview, Git history, and test discovery/run. Not all 87 API routes or browser interactions. |
| `cargo test -p hgb-cli --lib desktop_ide::tests --locked --offline` | Passed: 2 tests, 0 failures. | Only default config and launcher construction; it does not spawn a browser or verify that a server is reachable. |
| Frontend static checks | Passed: inline JS parsed by Node; service worker passed `node --check`; manifest parsed as JSON. | Syntax/metadata only, not DOM runtime, network behavior, layout, installability, or keyboard interaction. |
| Browser UI / responsive view | Not completed. Headless Firefox launch timed out before producing a screenshot. | No Chromium/Playwright harness; layout, runtime state, keyboard, touch, and visual quality remain unverified in a real rendered session. |

## Findings and suggested fixes

| Priority | Finding | Why it matters | Recommendation / acceptance check |
| --- | --- | --- | --- |
| Critical | `VisualIdeServer` binds to loopback, but CORS replies allow `Access-Control-Allow-Origin: *`. Authentication is optional by default. The API includes file read/write and arbitrary shell command routes; file endpoints accept caller-supplied paths rather than resolving them beneath `workspace_root`. | A page on another site can make browser requests to the local IDE and, when no token is configured, potentially read or change local files and run commands. The loopback bind alone does not prevent browser-origin attacks. | Require authentication by default, restrict CORS to the exact local UI origin, reject cross-origin requests, and jail every path to the selected workspace. Test from a separate origin: file/terminal calls must fail without explicit auth and traversal/absolute paths must be rejected. |
| High | `hgb desktop-ide` is only a browser launcher with default port `38472`; `hgb ide` starts the server on default port `4173`. | A user following the desktop command alone can open an empty/unreachable app window. | Make one command own server and window lifecycle, or name the launcher as an attach-to-running-server command and default it to the same port. Show a useful readiness check and actionable error instead of reporting launch success unconditionally. |
| High | The manifest's three shortcuts use `?action=...`, but client code only reads `token` from the query string. | Shortcut taps open the IDE but do not navigate to their advertised Terminal/Agent/Composer destination. | Parse the `action` parameter during startup, route to the requested view, and add a smoke test for each shortcut URL. |
| High | PWA service worker precaches external CDNs in one `cache.addAll`; failure is swallowed, allowing install/activation to continue with only part of the cache. | Offline startup can fail unpredictably depending on CDN availability. PWA backend calls also still need the local daemon/server. | Bundle critical JS/CSS locally, separate optional CDN cache, show offline/server status, and test first install with CDN offline plus later reconnect. Describe offline limits accurately. |
| Medium | Layout queries are designed for laptop widths (1440/1250/950), while manifest advertises any orientation and mobile categories. Three major columns remain on narrow widths. | Small tablet/phone screens are likely cramped; no real viewport review was possible. | Add a mobile breakpoint that turns sidebars into toggleable drawers and preserves editor width; validate 375, 768, 1024 and 1440 px screenshots. |
| Medium | The UI has 232 inline click handlers and zero `aria-label` attributes; visible controls include many icon-only actions. | Keyboard and screen-reader use, focus visibility, and touch target discoverability are hard to verify and likely uneven. | Add semantic buttons/labels, visible focus, keyboard access, reduced-motion support, and automated accessibility checks. Prefer delegated listeners/components over inline handler strings. |
| Medium | Desktop launcher creates an isolated profile but ignores profile-directory creation failure; fallback launcher spawn failure is also ignored and still returns a success-shaped report. | The UI can claim launch succeeded even if profile setup or app launch failed. | Propagate profile and spawn errors; probe server readiness; report whether the app window actually launched or only a URL was opened. |
| Medium | Existing tests cover a small subset of API routes and backend handler calls, not end-to-end controls. | A handler can pass while the UI calls the wrong route or fails to render an error. | Add Playwright smoke flows for launch/auth, file open/edit/save/reopen, search/replace/rollback, terminal, test run, Git status/stage, agent approval, PWA shortcut, offline state, and desktop launcher. |

## Recommended test sequence

| Order | Scenario | Pass condition |
| --- | --- | --- |
| 1 | Start `hgb ide` with a temporary workspace | Server responds on the printed port; wrong port and occupied port produce clear errors. |
| 2 | Load UI and check workspace tree | Tree shows only workspace files; hidden/system exclusions behave as intended. |
| 3 | Edit, save, reload, diff, and rollback a fixture | Exact bytes persist; diff is correct; rollback restores the checkpoint. |
| 4 | Exercise terminal, tests, Git, agent approvals, debugger, and preview | Each control reaches its expected route and surfaces failures without false success. |
| 5 | Probe hostile origin and path inputs | No unauthenticated cross-origin operation; no access outside workspace. |
| 6 | Install PWA, use shortcuts, disconnect network, reconnect | Each shortcut opens its named view; shell behavior and backend-required features are clearly described. |
| 7 | Launch desktop mode and close/restart it | Server/window lifecycle is predictable; failures are visible; no orphan server/profile issue. |
| 8 | Inspect mobile, keyboard, screen reader and contrast | Layout remains usable at phone/tablet widths; all actions have accessible names and focus states. |

Source review references: `crates/hgb-cli/src/main.rs`, `crates/hgb-cli/src/desktop_ide.rs`, `crates/hgb-nextgen/src/visual_ide.rs`, and `crates/hgb-nextgen/dist/{index.html,manifest.json,sw.js}`.

---

## Verification & Remediation Status Addendum (Updated 2026-12-03)

| Audit Finding | Resolution Implemented | Verification Evidence |
| --- | --- | --- |
| **Critical**: Wildcard CORS, optional auth, unjailed file paths | Restricted CORS in `VisualIdeServer`, `TelemetryWebSocketHub`, and `LocalProxyFabric` to validated loopback origins (rejects untrusted origins with `403`); enabled default UUID auth token + non-loopback enforcement; canonicalized workspace path confinement in `verify_contained_path` (`403` on traversal and symlink escapes). | `cargo test -p hgb-nextgen --test cockpit_pwa_security_test` (3/3 passed) & `cargo test -p hgb-nextgen --lib visual_ide` (23/23 passed). |
| **High**: `desktop-ide` port mismatch (`38472` vs `4173`) & lifecycle | Unified `DesktopLaunchConfig::default().port = 4173` matching `hgb ide`, added `probe_server_ready` TCP readiness check and explicit server ownership guidance. | `cargo test -p hgb-cli --lib desktop_ide` (5/5 passed). |
| **High**: `?action=` PWA shortcuts ignored on boot | Implemented `applyInitialUrlAction()` in `dist/index.html` routing `?action=terminal`, `?action=agent`, `?action=composer`, and `?action=cockpit`; added `/?action=cockpit` to `dist/manifest.json`. | Verified in `cockpit_pwa_security_test::test_pwa_manifest_shortcuts_resilient_sw_and_3d_cockpit_html`. |
| **High**: Brittle CDN `cache.addAll` in `sw.js` | Split `LOCAL_SHELL_ASSETS` and `OPTIONAL_CDN_ASSETS` with `Promise.allSettled` per-asset precaching, `buildOfflineCdnFallback`, and offline terminal fallback in `dist/index.html`. | `node --check crates/hgb-nextgen/dist/sw.js` (exit 0) & `cockpit_pwa_security_test`. |
| **Medium**: Laptop-only CSS widths & zero `aria-label` attributes | Added responsive drawer layout (`@media (max-width: 950px)` / `<= 640px`), `closeMobileDrawers()`, focus-visible outlines, `prefers-reduced-motion`, keyboard `[role="button"]` Enter/Space delegation, and 61 `aria-label` attributes. | Inspected `crates/hgb-nextgen/dist/index.html` (`61` `aria-label=` matches) & `node --check` on inline `<script>` (`rc=0`). |
| **Medium**: Silent profile directory / browser spawn errors in `desktop_ide.rs` | Propagated `fs::create_dir_all` and `Command::spawn` `std::io::Error`s cleanly with contextual paths/commands. | `desktop_ide::tests::test_custom_browser_spawn_error_propagates` & `test_profile_dir_creation_error_propagates` passed. |
| **Feature 4**: Interactive 3D Autonomous Cockpit PWA | Extended `TelemetryBroadcastPacket` with `NeuralGovernorHudState`, `UnifiedWarmPoolHudState`, `HotWasmAdapterHudState`, `CognitionMeshHudState`, `PgoBoltPmuHudState`; wired `CockpitControlHandler` over HTTP & `/ws/telemetry` plus interactive 3D Canvas topology (`cockpit-3d-canvas`) and time-series graphs (`cockpit-ts-canvas`). | `telemetry_websocket_hub::tests` (4/4 passed) & `cockpit_pwa_security_test` (3/3 passed). |

---

## Step 3 Parity, Zero-Install Cockpit PWA & Playwright CDP Visual Verification Addendum

- **Zero-Install Self-Contained Cockpit PWA (`TelemetryWebSocketHub::pwa_cockpit_routes`)**:
  - `TelemetryWebSocketHub` now serves a zero-CDN, self-contained PWA bundle directly at `/`, `/cockpit`, `/manifest.json`, `/manifest.webmanifest`, `/sw.js`, `/icon.svg`, and `/favicon.ico` (usable on standalone `:8998` and composable into daemon routers on `:8084` / `:8085`), while keeping `/api/cockpit/*` and `/ws/telemetry` gated by Bearer / `X-Hgb-Token` authentication and strict loopback Origin CORS enforcement.
  - `COCKPIT_PWA_SW_JS` uses `Promise.allSettled` per-asset precaching with offline fallback handling (`503` offline shell) and bypasses `/api/`, `/ws/`, and `/cockpit/ws`.
- **URL `?token=` Scrubbing (`consumeAndCleanUrlToken` / `getAuthToken`)**:
  - Implemented `consumeAndCleanUrlToken()` in both `COCKPIT_PWA_HTML` and `crates/hgb-nextgen/dist/index.html` (invoked on startup and inside `getAuthToken()`). Query-string `?token=` credentials are persisted to `sessionStorage` (`hgb_token`) and immediately stripped from the browser URL bar via `window.history.replaceState(...)`, preventing token exposure in browser history, screenshots, or copy-pasted URLs.
- **Subsystem HUD & Interactive Workbench Parity (`dist/index.html` + `COCKPIT_PWA_HTML`)**:
  - Added live telemetry cards, 3D topology entities, hysteresis deadband time-series plotting, and interactive controls for `spsc_mpmc`, `predictive_hysteresis`, `tiered_exec`, `vector_fabric`, `bft_consensus`, `intent_to_wit`, `cpu_governor_override`, and `circuit_override_active`, including Circuit Breaker (`CLOSED`, `HALF_OPEN`, `OPEN`, `RECOVERY`, `Release Override`) and CPU Governor (`performance`, `powersave`, `balanced`, `schedutil`) overrides plus Tiered Execution, Merkle Vector Sync, PBFT Consensus, and Intent-to-WIT workbench triggers.
- **Plugin 1: Headless Chrome CDP Visual Web Agent & PWA Auto-Healer (`crates/hgb-nextgen/src/playwright_visual_agent.rs`)**:
  - `PlaywrightVisualAgent` discovers host Chromium/Chrome binaries (`/usr/bin/google-chrome`, `google-chrome-stable`, `chromium`, `chromium-browser`) with support for `BrowserLaunchMode::{DirectHeadlessChrome, FirecrackerMicroVmWrapper}`, launches `--headless=new --remote-debugging-port=0`, polls `/json/version` and `/json` over HTTP (`reqwest`), drives CDP over `tokio-tungstenite` WebSocket (`Page.enable`, `Runtime.enable`, `DOM.enable`, `Log.enable`, `Emulation.setDeviceMetricsOverride`, `Page.navigate`, `Runtime.evaluate`, `Page.captureScreenshot`), validates real PNG magic bytes (`\x89PNG\r\n\x1a\n`), audits horizontal overflow (`scrollWidth <= innerWidth`), interactive ARIA accessibility, PWA manifest/viewport tags, URL `?token=` scrubbing, and console/JS errors across `Desktop1280x800`, `Tablet768x1024`, and `Mobile375x812`, and tears down child processes and temp profiles on `Drop`/shutdown.
  - `audit_and_heal_pwa_html` detects missing `<meta name="viewport">`, missing `<link rel="manifest">`, missing `@media (max-width: 640px)`, missing `<button>` `aria-label`s, unguarded `?token=` reads without `history.replaceState`, and fixed pixel widths `>375px`, applying idempotent non-destructive HTML/CSS healing patches.
- **Expanded Integration Coverage (`crates/hgb-nextgen/tests/cockpit_pwa_security_test.rs`)**:
  - Added `test_telemetry_hub_serves_zero_install_pwa_assets_and_enforces_api_auth`, `test_telemetry_hub_new_subsystems_stream_and_control_mutations`, and `test_playwright_cdp_live_cockpit_pwa_visual_verification` (exercising live `TelemetryWebSocketHub` + real Headless Chrome CDP across Desktop 1280x800 and Mobile 375x812 plus `audit_and_heal_pwa_html`).


