//! # Standalone Desktop IDE Launcher (`hgb desktop-ide`, `hgb ide --desktop`)
//!
//! Spawns the sovereign Hagibis PWA Studio as a dedicated, borderless desktop application window:
//! 1. Discovers local Chromium-based runtimes (`google-chrome`, `chromium`, `brave`, `edge`).
//! 2. Launches clean standalone window mode (`--app=http://127.0.0.1:<port> --window-size=1400,900`).
//! 3. Creates an isolated profile at `~/.hgb/desktop_profile/` preventing cookie or extension interference,
//!    propagating filesystem and spawn errors cleanly.
//! 4. Seamless fallback to `xdg-open` on Linux if no Chromium browser binary is located.

use std::fs;
use std::io;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

/// Unified default port matching `hgb ide` (`VisualIdeServer`)
pub const DEFAULT_DESKTOP_IDE_PORT: u16 = 4173;

/// Configuration options for the Desktop IDE launcher
#[derive(Debug, Clone)]
pub struct DesktopLaunchConfig {
    pub port: u16,
    pub width: u32,
    pub height: u32,
    pub custom_browser: Option<String>,
    pub isolated_profile: bool,
    pub auth_token: Option<String>,
    /// Optional initial route (e.g. `"/cockpit"` or `"/"`)
    pub route: Option<String>,
    /// Low-spec mode for 8GB RAM / dual-core hosts (single renderer process)
    pub low_spec: bool,
}

impl Default for DesktopLaunchConfig {
    fn default() -> Self {
        Self {
            port: DEFAULT_DESKTOP_IDE_PORT,
            width: 1400,
            height: 900,
            custom_browser: None,
            isolated_profile: true,
            auth_token: None,
            route: None,
            low_spec: true,
        }
    }
}

/// Status report returned after launching Desktop IDE
#[derive(Debug, Clone)]
pub struct DesktopLaunchReport {
    pub url: String,
    pub browser_binary: String,
    pub is_app_mode: bool,
    pub profile_dir: Option<PathBuf>,
}

/// Standalone Desktop IDE application launcher
pub struct DesktopIdeLauncher {
    config: DesktopLaunchConfig,
}

impl DesktopIdeLauncher {
    pub fn new(config: Option<DesktopLaunchConfig>) -> Self {
        Self {
            config: config.unwrap_or_default(),
        }
    }

    /// List of candidate browser binaries supporting `--app` mode
    const CANDIDATE_BROWSERS: &'static [&'static str] = &[
        "google-chrome-stable",
        "google-chrome",
        "chromium-browser",
        "chromium",
        "brave-browser",
        "brave",
        "microsoft-edge-stable",
        "microsoft-edge",
    ];

    /// Build the target loopback application URL.
    /// Uses `#token=` URL fragment (never sent in HTTP server logs or Referer headers)
    /// and supports explicit route selection (e.g. `/cockpit`).
    pub fn build_url(&self) -> String {
        let route_part = self
            .config
            .route
            .as_deref()
            .map(str::trim)
            .filter(|r| !r.is_empty() && *r != "/")
            .map(|r| {
                if r.starts_with('/') {
                    r.to_string()
                } else {
                    format!("/{}", r)
                }
            })
            .unwrap_or_default();
        let base = format!("http://127.0.0.1:{}{}", self.config.port, route_part);
        if let Some(ref tok) = self.config.auth_token {
            let clean = tok.trim();
            if !clean.is_empty() {
                return format!("{}#hgb_token={}", base, clean);
            }
        }
        base
    }

    /// Wait up to `timeout` for the Visual IDE / Cockpit HTTP server to accept connections.
    pub fn wait_for_server_ready(port: u16, timeout: Duration) -> bool {
        let deadline = std::time::Instant::now() + timeout;
        while std::time::Instant::now() < deadline {
            if Self::probe_server_reachable(port) {
                return true;
            }
            std::thread::sleep(Duration::from_millis(80));
        }
        Self::probe_server_reachable(port)
    }

    /// Probe whether the Visual IDE / Cockpit HTTP server is accepting TCP connections on localhost
    pub fn probe_server_reachable(port: u16) -> bool {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok()
    }

    /// Locate first available Chromium-based browser on host system using pure-Rust `PATH` lookup
    pub fn find_app_browser() -> Option<String> {
        let path_var = std::env::var_os("PATH")?;
        for candidate in Self::CANDIDATE_BROWSERS {
            for dir in std::env::split_paths(&path_var) {
                let full = dir.join(candidate);
                if full.is_file() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        if let Ok(meta) = fs::metadata(&full) {
                            if (meta.permissions().mode() & 0o111) != 0 {
                                return Some(full.to_string_lossy().to_string());
                            }
                        }
                    }
                    #[cfg(not(unix))]
                    {
                        return Some(full.to_string_lossy().to_string());
                    }
                }
            }
        }
        None
    }

    /// Launch standalone desktop IDE window (alias for `launch`)
    pub fn launch_standalone_window(&self) -> io::Result<DesktopLaunchReport> {
        self.launch()
    }

    /// Launch standalone desktop IDE window
    pub fn launch(&self) -> io::Result<DesktopLaunchReport> {
        let home_dir = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("."));
        self.launch_with_profile_base(&home_dir)
    }

    /// Launch standalone desktop IDE window with an explicit profile base directory
    pub fn launch_with_profile_base(&self, home_dir: &Path) -> io::Result<DesktopLaunchReport> {
        let url = self.build_url();

        let profile_dir = if self.config.isolated_profile {
            let dir = home_dir.join(".hgb").join("desktop_profile");
            fs::create_dir_all(&dir).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "Failed to create isolated Desktop IDE profile directory '{}': {}",
                        dir.display(),
                        e
                    ),
                )
            })?;
            Some(dir)
        } else {
            None
        };

        // Explicit custom browser must fail directly if it cannot spawn
        if let Some(ref custom_browser) = self.config.custom_browser {
            return self.spawn_app_browser(custom_browser, &url, profile_dir);
        }

        if let Some(browser) = Self::find_app_browser() {
            match self.spawn_app_browser(&browser, &url, profile_dir) {
                Ok(report) => Ok(report),
                Err(app_err) => self.fallback_launch(&url).map_err(|fb_err| {
                    io::Error::new(
                        fb_err.kind(),
                        format!(
                            "App-mode browser '{}' failed ({}) and system fallback failed ({})",
                            browser, app_err, fb_err
                        ),
                    )
                }),
            }
        } else {
            self.fallback_launch(&url)
        }
    }

    fn spawn_app_browser(
        &self,
        browser: &str,
        url: &str,
        profile_dir: Option<PathBuf>,
    ) -> io::Result<DesktopLaunchReport> {
        let mut cmd = Command::new(browser);
        cmd.arg(format!("--app={}", url));
        cmd.arg(format!(
            "--window-size={},{}",
            self.config.width, self.config.height
        ));
        cmd.arg("--no-first-run");
        cmd.arg("--no-default-browser-check");
        cmd.arg("--disable-extensions");
        cmd.arg("--disable-sync");
        cmd.arg("--ozone-platform-hint=auto");
        // Hardware-safe browser limits for 8GB RAM / dual-core laptops
        // (keep Chromium background timer throttling enabled to save CPU/battery)
        let renderer_limit = if self.config.low_spec { "1" } else { "2" };
        cmd.arg(format!("--renderer-process-limit={}", renderer_limit));
        cmd.arg("--js-flags=--max-old-space-size=512");
        cmd.arg("--disable-dev-shm-usage");
        cmd.arg("--disk-cache-size=67108864");
        cmd.arg("--media-cache-size=16777216");
        cmd.arg("--disable-background-networking");
        cmd.arg("--disable-component-update");
        cmd.arg("--disable-gpu-memory-buffer-video-frames");
        cmd.arg("--disable-features=Translate,BackForwardCache,MediaRouter");

        // Write restricted 0o600 bootstrap token file inside isolated profile if provided
        if let (Some(ref prof), Some(ref tok)) = (&profile_dir, &self.config.auth_token) {
            let clean = tok.trim();
            if !clean.is_empty() {
                let tok_file = prof.join(".hgb_bootstrap_token");
                if fs::write(&tok_file, clean.as_bytes()).is_ok() {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&tok_file, fs::Permissions::from_mode(0o600));
                    }
                }
            }
        }

        if let Some(ref prof) = profile_dir {
            cmd.arg(format!("--user-data-dir={}", prof.display()));
        }

        // Ensure Chromium locates system fontconfig and does not spam terminal stderr/stdout
        if std::env::var_os("FONTCONFIG_FILE").is_none()
            && Path::new("/etc/fonts/fonts.conf").exists()
        {
            cmd.env("FONTCONFIG_FILE", "/etc/fonts/fonts.conf");
        }
        if std::env::var_os("FONTCONFIG_PATH").is_none() && Path::new("/etc/fonts").is_dir() {
            cmd.env("FONTCONFIG_PATH", "/etc/fonts");
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        cmd.spawn().map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("Failed to spawn desktop browser '{}': {}", browser, e),
            )
        })?;

        Ok(DesktopLaunchReport {
            url: url.to_string(),
            browser_binary: browser.to_string(),
            is_app_mode: true,
            profile_dir,
        })
    }

    /// Fallback launcher using system default handler (e.g. `xdg-open`)
    fn fallback_launch(&self, url: &str) -> io::Result<DesktopLaunchReport> {
        let launcher = if cfg!(target_os = "macos") {
            "open"
        } else if cfg!(target_os = "windows") {
            "explorer"
        } else {
            "xdg-open"
        };

        let mut cmd = Command::new(launcher);
        cmd.arg(url);
        if std::env::var_os("FONTCONFIG_FILE").is_none()
            && Path::new("/etc/fonts/fonts.conf").exists()
        {
            cmd.env("FONTCONFIG_FILE", "/etc/fonts/fonts.conf");
        }
        if std::env::var_os("FONTCONFIG_PATH").is_none() && Path::new("/etc/fonts").is_dir() {
            cmd.env("FONTCONFIG_PATH", "/etc/fonts");
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());

        cmd.spawn().map_err(|e| {
            io::Error::new(
                e.kind(),
                format!("Failed to spawn system browser handler '{}': {}", launcher, e),
            )
        })?;

        Ok(DesktopLaunchReport {
            url: url.to_string(),
            browser_binary: launcher.to_string(),
            is_app_mode: false,
            profile_dir: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn test_desktop_config_default() {
        let cfg = DesktopLaunchConfig::default();
        assert_eq!(cfg.port, 4173);
        assert_eq!(cfg.width, 1400);
        assert_eq!(cfg.height, 900);
        assert!(cfg.isolated_profile);
    }

    #[test]
    fn test_launcher_instantiation() {
        let launcher = DesktopIdeLauncher::new(None);
        assert_eq!(launcher.config.port, 4173);
        assert_eq!(launcher.build_url(), "http://127.0.0.1:4173");
    }

    #[test]
    fn test_profile_dir_creation_error_propagates() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let blocking_file = tmp_dir.path().join("not_a_dir");
        fs::write(&blocking_file, b"blocker").unwrap();

        let launcher = DesktopIdeLauncher::new(None);
        let err = launcher
            .launch_with_profile_base(&blocking_file)
            .expect_err("must propagate fs::create_dir_all error");
        assert!(
            err.to_string().contains("isolated Desktop IDE profile directory"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_custom_browser_spawn_error_propagates() {
        let tmp_dir = tempfile::tempdir().unwrap();
        let cfg = DesktopLaunchConfig {
            custom_browser: Some("/nonexistent/hagibis-browser-binary-xyz".to_string()),
            ..Default::default()
        };
        let launcher = DesktopIdeLauncher::new(Some(cfg));
        let err = launcher
            .launch_with_profile_base(tmp_dir.path())
            .expect_err("must propagate Command::spawn error for missing browser");
        assert!(
            err.to_string().contains("Failed to spawn desktop browser"),
            "unexpected error: {}",
            err
        );
    }

    #[test]
    fn test_server_readiness_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let open_port = listener.local_addr().unwrap().port();
        assert!(DesktopIdeLauncher::probe_server_reachable(open_port));
        drop(listener);
        assert!(!DesktopIdeLauncher::probe_server_reachable(open_port));
    }
}
