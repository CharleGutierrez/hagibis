pub mod canvas;
pub mod client;
pub mod repl;
pub mod menu;
pub mod desktop_ide;
pub mod init_vibe;
pub mod setup_ide;
pub mod pgo_benchmark;
pub mod vibe_autonomous_loop;
pub mod cockpit_tui;
pub mod humanizer;

pub use humanizer::{HagibisHumanizer, HumanToneProfile, HumanizedOutput, HumanizerConfig};

pub use canvas::{ChatCanvas, ToolCallCard, ToolCardStatus};
pub use client::HgbClient;
pub use repl::{install_terminal_panic_hook, HagibisRepl, RawModeGuard};
pub use menu::InteractiveCommandCatalog;
pub use desktop_ide::{DesktopIdeLauncher, DesktopLaunchConfig, DesktopLaunchReport};
pub use init_vibe::{AppScaffolder, FrameworkType, ScaffoldReport, VibeOnboardingEngine, VibeOnboardingReport};
pub use setup_ide::{install_ide_mcp, run_setup, IdeOnboardingEngine, IdeSetupResult, IdeTarget, InstalledIdeInfo, SetupArgs};
pub use pgo_benchmark::run_pgo_benchmark;
pub use vibe_autonomous_loop::{
    CodebaseSelfOptimizer, CowSandboxVerifier, EventDebouncer, OptimizationReport,
    PatchFile, PatchHunk, PatchLine, SpeculativeTestRunner, TestFailureDetail,
    TestRunReport, UnifiedPatch, VibeAutonomousConfig, VibeAutonomousLoop, VibeAutonomousStatus,
};
pub use cockpit_tui::{
    run_cockpit_tui, CockpitTab, CockpitTuiState, HardwareTelemetry, McpToolCallEvent,
    MemoryTelemetry, AgentLoopTelemetry,
};
