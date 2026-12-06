pub mod canvas;
pub mod client;
pub mod repl;
pub mod menu;
pub mod desktop_ide;
pub mod init_vibe;
pub mod setup_ide;
pub mod claude_code_setup;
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
pub use claude_code_setup::{
    ArtifactProbe, CanaryTelemetry, ClaudeCodeDiagnosticBridge, ClaudeCodeSetupConfig,
    ClaudeCodeSetupEngine, ClaudeCodeSetupReport, ComponentAbiTelemetry,
    ConversationalDiagnosticSession, CrateManifestSummary, DiagnosticQueryIntent,
    DiagnosticReply, DiagnosticSnapshot, DiagnosticTurn, GovernorTelemetry,
    LocalBuildTelemetry, RingMetricsTelemetry, WorkspaceInspection,
    DEFAULT_CLAUDE_MCP_URL, DEFAULT_CONTROL_PLANE_URL,
};
pub use pgo_benchmark::run_pgo_benchmark;
pub use vibe_autonomous_loop::{
    CodebaseSelfOptimizer, CowSandboxVerifier, EventDebouncer, OptimizationReport,
    PatchFile, PatchHunk, PatchLine, SpeculativeTestRunner, TestFailureDetail,
    TestRunReport, UnifiedPatch, VibeAutonomousConfig, VibeAutonomousLoop, VibeAutonomousStatus,
};
pub mod mcp_stdio;

pub use cockpit_tui::{
    run_cockpit_tui, CockpitTab, CockpitTuiState, HardwareTelemetry, McpToolCallEvent,
    MemoryTelemetry, AgentLoopTelemetry,
};
pub use mcp_stdio::{run_standardized_mcp_stdio, serve_mcp_streams};
