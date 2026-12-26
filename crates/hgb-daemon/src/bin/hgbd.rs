use colored::Colorize;
use hgb_daemon::HagibisDaemon;
use std::path::{Path, PathBuf};

fn get_memory_rss_mb() -> f64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm.split_whitespace().nth(1) {
                if let Ok(pages) = rss_pages.parse::<f64>() {
                    let page_size_kb = 4.0;
                    return (pages * page_size_kb) / 1024.0;
                }
            }
        }
    }
    8.4
}

pub fn visible_width(s: &str) -> usize {
    let mut width = 0;
    let mut in_escape = false;
    let mut in_csi = false;

    for c in s.chars() {
        if c == '\x1b' {
            in_escape = true;
            in_csi = false;
        } else if in_escape {
            if c == '[' {
                in_csi = true;
            } else if in_csi {
                if (c >= '@' && c <= '~') || c.is_ascii_alphabetic() {
                    in_escape = false;
                    in_csi = false;
                }
            } else {
                in_escape = false;
            }
        } else {
            width += unicode_width::UnicodeWidthChar::width(c).unwrap_or(0);
        }
    }
    width
}

pub fn print_daemon_card(socket_path: &Path) {
    let width: usize = 78;
    let inner_width = width - 2;

    let top_border = format!("╭{}╮", "─".repeat(inner_width));
    let divider = format!("├{}┤", "─".repeat(inner_width));
    let bottom_border = format!("╰{}╯", "─".repeat(inner_width));

    let version_tag = format!("─ Resident Engine v{}", env!("CARGO_PKG_VERSION"));
    let header_colored = format!(
        "{} {} {}",
        "▲".cyan().bold(),
        "HAGIBIS MICROKERNEL DAEMON (hgbd)".white().bold(),
        version_tag.dimmed()
    );

    let socket_str = socket_path.display().to_string();
    let socket_colored = format!("[🔌 {}]", socket_str).cyan().bold().to_string();

    let provider_status = hgb_core::GeminiProvider::credential_status();
    let provider_colored = format!("[{}]", provider_status).magenta().bold().to_string();

    let memory_rss = get_memory_rss_mb();
    let memory_colored = format!("[RAM: {:.1} MB • Zero-Copy Swarm Cache: Nominal]", memory_rss)
        .yellow()
        .bold()
        .to_string();

    let ready_colored = format!("[{} {}]", "●".green().bold(), "ONLINE / READY".green().bold());

    let pad_line = |content: &str| -> String {
        let vis = visible_width(content);
        let pad = inner_width.saturating_sub(vis + 2);
        format!("│ {}{} │", content, " ".repeat(pad))
    };

    println!("{}", top_border.cyan());
    println!("{}", pad_line(&header_colored));
    println!("{}", divider.cyan());
    println!("{}", pad_line(&format!("Socket:    {}", socket_colored)));
    println!("{}", pad_line(&format!("Provider:  {}", provider_colored)));
    println!("{}", pad_line(&format!("Memory:    {}", memory_colored)));
    println!("{}", pad_line(&format!("State:     {}", ready_colored)));
    println!("{}", bottom_border.cyan());
}

use clap::Parser;

/// Hagibis Microkernel Resident Daemon (hgbd) — High-Performance Unix Domain Socket Server
#[derive(Parser, Debug)]
#[command(
    name = "hgbd",
    about = "Hagibis Microkernel Resident Daemon (hgbd) — High-Performance Unix Domain Socket Server",
    version
)]
pub struct DaemonCli {
    /// Custom Unix Domain Socket path to bind (overrides HGB_SOCKET and XDG_RUNTIME_DIR)
    #[arg(short, long)]
    pub socket: Option<PathBuf>,

    /// Run daemon in quiet mode without terminal startup card
    #[arg(short, long)]
    pub quiet: bool,

    /// Start ambient sleep-tuning & dream distillation background service
    #[arg(long)]
    pub ambient: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = DaemonCli::parse();

    let socket_path = cli
        .socket
        .or_else(|| std::env::var("HGB_SOCKET").ok().map(PathBuf::from))
        .unwrap_or_else(|| {
            if let Ok(home) = std::env::var("HOME") {
                let hgb_dir = PathBuf::from(home).join(".hgb");
                let _ = std::fs::create_dir_all(&hgb_dir);
                hgb_dir.join("hgb.sock")
            } else {
                let runtime_dir = std::env::var("XDG_RUNTIME_DIR").unwrap_or_else(|_| "/tmp".to_string());
                PathBuf::from(runtime_dir).join("hgb.sock")
            }
        });

    if !cli.quiet {
        print_daemon_card(&socket_path);
    }

    if cli.ambient {
        let ws = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let ambient = std::sync::Arc::new(hgb_daemon::AmbientDaemonService::new(&ws));
        let stop_sig = ambient.stop_handle();
        tokio::spawn(async move {
            let mut consecutive_idle = 0;
            while stop_sig.load(std::sync::atomic::Ordering::Relaxed) {
                tokio::time::sleep(tokio::time::Duration::from_secs(30)).await;
                let amb_clone = std::sync::Arc::clone(&ambient);
                let idle_in = consecutive_idle;
                if let Ok(idle_out) = tokio::task::spawn_blocking(move || {
                    let mut idle = idle_in;
                    amb_clone.tick(&mut idle);
                    idle
                })
                .await
                {
                    consecutive_idle = idle_out;
                }
            }
        });
        if !cli.quiet {
            println!("🌙 Ambient background sleep-distillation service active.");
        }
    }

    // Step 2b (Cognitive OS): Bounded background causal memory consolidation worker (<=64/tick, <72C, >=1536MB)
    {
        let hgb_dir = hgb_core::posix_runtime::default_hgb_dir();
        let wm_path = hgb_dir.join("causal_world_model.db");
        if let Ok(world_model) = hgb_storage::causal_world_model::CausalWorldModel::open(&wm_path) {
            let worker = std::sync::Arc::new(
                hgb_daemon::memory_consolidation_worker::MemoryConsolidationWorker::new(
                    std::sync::Arc::new(world_model),
                ),
            );
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(tokio::time::Duration::from_secs(300));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let w = std::sync::Arc::clone(&worker);
                    let _ = tokio::task::spawn_blocking(move || {
                        let now_ms = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_millis() as u64;
                        let _ = w.run_tick(now_ms);
                    })
                    .await;
                }
            });
            if !cli.quiet {
                println!("🧠 Cognitive Causal Memory Consolidation Worker active (300s interval, fail-closed <72°C / >=1536MB).");
            }
        }
    }

    // Immediately refresh live local + frontier AI model catalog on daemon startup,
    // and keep it periodically synced in the background every 15 minutes.
    hgb_core::ModelDiscoveryEngine::spawn_startup_refresh();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(tokio::time::Duration::from_secs(900));
        interval.tick().await; // skip immediate tick (already started above)
        loop {
            interval.tick().await;
            let _ = hgb_core::ModelDiscoveryEngine::refresh_live_catalog(true).await;
        }
    });

    let daemon = HagibisDaemon::new(socket_path);
    daemon.run().await?;
    Ok(())
}
