// =============================================================================
// Hagibis Reference Firefox Profile Configuration (bridge/firefox_profile/user.js)
// =============================================================================
// Combines full unthrottled telemetry & remote protocol control with strict
// loopback binding and 8 GB RAM host safety limits.
//
// IMPORTANT: Never place active Firefox profiles, SQLite databases, or sockets
// on /media/ (vfat/exFAT). Always deploy to a POSIX filesystem (e.g. ~/.cache
// or ~/.local/share/hagibis/firefox-profiles/<name>, chmod 0700).
//
// Recommended loopback-safe Firefox launch flags (headless):
//   MOZ_HEADLESS=1 firefox \
//     --no-remote \
//     --profile /path/to/posix/firefox-profile \
//     --marionette \
//     --remote-debugging-port 9222 \
//     --start-debugger-server 127.0.0.1:6000 \
//     --headless \
//     about:blank
//
// Headed vs Headless toggles:
//   - Headless (default automation): pass `--headless` and set `MOZ_HEADLESS=1`.
//   - Headed (visible desktop UI / visual inspection): omit `--headless` and set
//     `MOZ_HEADLESS=0` (or pass `FirefoxSupervisorConfig(headless=False)`).
//
// Protocol endpoints enabled by these flags (all bound to loopback only):
//   - Marionette (TCP 2828): `--marionette` (used by MarionetteClient and geckodriver).
//   - Remote Agent WebDriver BiDi (WS 9222): `--remote-debugging-port 9222`
//     (`ws://127.0.0.1:9222/session`, requires `remote.active-protocols` = 3).
//   - DevTools Server (TCP 6000): `--start-debugger-server 127.0.0.1:6000`
//     (enforced loopback-only via `devtools.debugger.force-local` = true).
//
// Optional W3C WebDriver HTTP bridge attached to an already-running Firefox:
//   geckodriver --host 127.0.0.1 --port 4444 --connect-existing --marionette-port 2828
// =============================================================================

// --- Remote Protocol & Automation Endpoints (loopback-only) ---
user_pref("marionette.port", 2828);
user_pref("remote.active-protocols", 3);
user_pref("devtools.debugger.remote-enabled", true);
user_pref("devtools.debugger.force-local", true);
user_pref("devtools.debugger.prompt-connection", false);

// Safe default: chrome-context debugger is disabled.
// Explicit opt-in only (e.g. FirefoxSupervisorConfig(allow_chrome_debugger=True))
// when inspecting privileged browser chrome during trusted local debugging.
user_pref("devtools.chrome.enabled", false);

// --- Background Timer Throttling (8 GB / 2-Core Safe) ---
user_pref("dom.min_background_timeout_value", 250);
user_pref("dom.timeout.enable_budget_timer_throttling", true);
user_pref("network.websocket.max-connections", 200);

// --- 8 GB RAM Host Safety & Process Caps ---
user_pref("dom.ipc.processCount", 2);
user_pref("dom.ipc.processCount.webIsolated", 1);
user_pref("browser.cache.disk.enable", false);
user_pref("browser.cache.memory.enable", true);
user_pref("browser.cache.memory.capacity", 65536);
user_pref("browser.sessionstore.interval", 60000);

// --- Clean Automation Startup & Disabled Background Noise ---
user_pref("browser.shell.checkDefaultBrowser", false);
user_pref("browser.startup.homepage_override.mstone", "ignore");
user_pref("toolkit.telemetry.enabled", false);
user_pref("datareporting.healthreport.uploadEnabled", false);
user_pref("app.update.auto", false);
user_pref("extensions.autoDisableScopes", 0);
user_pref("privacy.userContext.enabled", true);
