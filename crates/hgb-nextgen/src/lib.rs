pub mod auto_spec;
pub mod openclaw_browser;
pub mod browser_snoop;
pub mod checkpoint;
pub mod chrono_warp;
pub mod clipboard_xerox;
pub mod cockpit;
pub mod compactor;
pub mod council;
pub mod crash_interceptor;
pub mod diff_hud;
pub mod drift_lock;
pub mod fuzz;
pub mod ghost_engine;
pub mod glance_engine;
pub mod green_light;
pub mod guardian;
pub mod hallucination_sentry;
pub mod heal;
pub mod hybrid;
pub mod mesh;
pub mod local_proxy_fabric;
pub mod passive_sentinel;
pub mod phantom_swarm;
pub mod pixel_radar;
pub mod pod;
pub mod port_multiplexer;
pub mod pr_storyteller;
pub mod provenance;
pub mod qr;
pub mod race;
pub mod redteam;
pub mod self_validating;
pub mod sentinel;
pub mod storyteller;
pub mod syntax_slicer;
pub mod terminal_graphics;
pub mod variant_race;
pub mod voice_hook;
pub mod wattage_governor;
pub mod wiretap;
pub mod worktree;
pub mod dom_teleport;
pub mod stream_steer;
pub mod rootless_sandbox;
pub mod arena_mode;
pub mod context_gc;
pub mod vibe_deployer;
pub mod type_harmonizer;
pub mod shadow_exec;
pub mod db_migration_synthesizer;
pub mod zero_proxy;
pub mod ghost_typing;
pub mod invariant_shield;
pub mod architecture_dag;
pub mod voice_stream;
pub mod inline_diff_engine;
pub mod ide_agent_engine;
pub mod visual_ide;
pub mod visual_ide_cognitive;
pub mod lsp_engine;
pub mod semantic_index;
pub mod dap_engine;
pub mod worktree_swarm;
pub mod pty_engine;
pub mod fs_watcher;
pub mod cloud_settings;
pub mod agent_loop;
pub mod tui_syntax;
pub mod bare_metal_bridge;
pub mod wit_contract;

pub use wit_contract::{
    validate_nextgen_wit_contract, NextgenWitValidationReport, NEXTGEN_COCKPIT_WIT_SOURCE,
};


pub use visual_ide::VisualIdeServer;
pub use inline_diff_engine::{
    DiffOpKind, DualBufferOverlay, InlineDiffEngine, InlineDiffLine, InlineDiffMetrics,
    InlineDiffSpan,
};
pub use auto_spec::AutoSpecEngine;
pub use browser_snoop::BrowserSnoopEngine;
pub use checkpoint::{FileSnapshotState, RollbackReport, SwarmCheckpoint, SwarmCheckpointManager, SwarmEvent, SwarmWal};
pub use chrono_warp::{ChronoWarpEngine, ChronoWarpRollbackReport, ChronoWarpSnapshot, ProcessStatus, TrackedProcess};
pub use clipboard_xerox::{ClipboardXeroxEngine, ColorRole, DominantColor, LayoutRegion, XeroxSynthesisResult};
pub use cockpit::{
    AttachmentKind, ChronoWarpCardItem, ClipboardXeroxCardItem, CockpitActiveTab, CockpitApp,
    CockpitArtifactDiff, CockpitBackgroundTask, CockpitChatItem, CockpitChatSender,
    CockpitDagNode, CockpitInputMode, CockpitItem, CockpitNodeStatus, CockpitOverlay,
    CockpitState, CockpitTelemetry, CockpitHudSubscriber, CockpitHudTelemetry, CockpitToolCall, CockpitVibeManager, CockpitViewMode,
    CouncilCardItem, CrashBannerItem, DbTimeMachineCardItem, DiffAction, DiffActionHitbox,
    DiffCardItem, DiffCardStatus, GhostCardItem, GreenLightCardItem,
    HallucinationSentryCardItem, HealHitbox, ImagePreviewItem, PhantomSwarmCardItem,
    PixelRadarCardItem, PromptAttachment, SteeringAction, TelepathyCardItem, TunnelCardItem,
    WattageGovernorCardItem, WiretapCardItem, WebBrowseCardItem, WebSearchCardItem,
    MemoryCardItem, AmbientCardItem, ValidationCardItem, ForgeCardItem, PruneCardItem,
    PortCardItem, ShipCardItem,
    BrowserIncidentCardItem, SeedCardItem, RewindCardItem,
    RedTeamCardItem, BlueprintCardItem, PassiveSentinelCardItem,
};
pub use compactor::{CompactionReport, SmartAutoCompactor};
pub use council::{CouncilDebate, CouncilEngine, CouncilRound, CouncilVerdict};
pub use crash_interceptor::{CrashDetector, CrashSourceType, InterceptedCrash};
pub use diff_hud::{DiffHunk, DiffLine, DiffLineKind, SelectivePatcher};
pub use drift_lock::DriftLockEngine;
pub use fuzz::{AgenticFuzzEngine, FuzzViolation};
pub use ghost_engine::{CursorContext, GhostCandidate, GhostEngine};
pub use glance_engine::{
    BoundingBox, CssSuggestion, DefectCategory, DefectSeverity, GlanceEngine, ImagePayload,
    LayoutDefect, PatchTarget, VisualInspectionReport,
};
pub use green_light::{GreenLightEngine, GreenLightReport, SpecRequirement};
pub use guardian::{GhostFix, GhostFixStatus, GuardianConfig, GuardianEngine, GuardianEvent};
pub use heal::{CompilerDiagnostic, HealAttempt, HealEngine, HealReport};
pub use hybrid::{CandidateToken, DraftDistribution, LakandiwaVerdict, SpeculativeHybridEngine};
pub use mesh::{MeshNode, P2pSwarmMesh as LegacyP2pSwarmMesh};
pub use local_proxy_fabric::{LocalProxyFabric, LocalProxyFabricConfig, LocalProxyFabricServer};
pub use phantom_swarm::{LatencyPercentiles, PhantomSwarmConfig, PhantomSwarmEngine, PhantomSwarmReport};
pub use pixel_radar::{CssOverflowDefect, DomSnapshot, PixelDiffRadar, PixelDiffReport};
pub use pod::{RoleOutput, SwarmPod, SwarmPodResult, SwarmRole};
pub use port_multiplexer::{GatewayRoute, PortCollision, PortMultiplexer, PortMultiplexerReport};
pub use pr_storyteller::{AtomicCommit, PrStoryReport, PrStorytellerEngine};
pub use provenance::{MerkleHop, MerkleProof, MerkleTree, ProvenanceEntry, ProvenanceLedger, HAGIBIS_PROVENANCE_GENESIS};
pub use qr::{detect_local_ip, render_mobile_test_card, QrMatrix};
pub use race::{RaceCandidateResult, SpeculativeRaceRunner};
pub use self_validating::{CompilerHealer, SelfValidatingEngine, ValidationError, ValidationReport};
pub type SelfValidatingLoop = SelfValidatingEngine;
pub use sentinel::{DevServerEndpoint, DevServerFramework, DevServerSentinel, RuntimeDiagnostic};
pub use storyteller::{PrReport, PrStoryteller};
pub use syntax_slicer::SyntaxSlicer;
pub use terminal_graphics::{
    detect_graphics_protocol, ImageBuffer, RgbPixel, TerminalGraphicsProtocol,
};
pub use variant_race::VariantRaceEngine;
pub use voice_hook::{
    play_alert_tone, play_auto_healing_tone, play_compile_start_tone, play_green_chime,
    play_vibe_audio_cue, synthesize_alert_tone_wav, synthesize_auto_healing_wav,
    synthesize_compile_start_wav, synthesize_green_chime_wav, AudioPromptEngine,
    ContinuousVadListener, EnergyVadDetector, VadConfig, VadState, VibeAudioCue,
    VoiceIntentTranscriber, VoicePromptSession, WavAudioInfo,
};
pub use wattage_governor::{GovernorConfig, RoutingDecision, SessionExpenditure, WattageGovernor};
pub use wiretap::{ContractDrift, ContractPatch, DriftKind, ExpectedField, WiretapEngine};
pub use worktree::{AtmosphericWorktreeHandle, SemanticStash, SemanticStashManager, SpeculativeWorktree};
pub use redteam::{RedTeamAuditor, RedTeamCategory, RedTeamFinding, RedTeamReport, RedTeamSeverity, RedTeamVerdict};
pub use passive_sentinel::{PassiveSentinel, SentinelEvent, SentinelEventKind, SentinelHealthStatus, SentinelTelemetry};
pub use hallucination_sentry::{HallucinationSentry, ManifestAuditReport, ManifestEcosystem, PackageAuditEntry};
pub use dom_teleport::{DomElementClickEvent, DomToAstTeleporter, TeleportResult};
pub use stream_steer::{NudgeReport, SteeringStatus, StreamSteeringController};
pub use rootless_sandbox::{RootlessSandboxEngine, SandboxConfig, SandboxExecutionReport};
pub use arena_mode::{ArenaCandidate, ArenaManifest, ArenaMergeReport, ArenaSwarmEngine};
pub use context_gc::{ContextAntiRotGc, GcReport, TurnRecord};
pub use vibe_deployer::{DeployReport, DeployTarget, VibeDeployerEngine};
pub use type_harmonizer::{FieldDefinition, HarmonizeReport, ModelDefinition, TypeDriftHarmonizer};
pub use shadow_exec::{ShadowExecutionEngine, ShadowExecutionReport, ShadowTestResult};
pub use db_migration_synthesizer::{ColumnSpec, DbMigrationSynthesizer, MigrationPlan, TableSpec};
pub use zero_proxy::{InterceptedCall, ProxyResponse, ZeroLocalProxyFabric, ZeroProxyReport};
pub use ghost_typing::{GhostPrediction, GhostTypingEngine};
pub use invariant_shield::{HazardKind, InvariantAuditReport, InvariantShieldEngine, PanicHazard};
pub use architecture_dag::{ArchitectureDagVisualizer, ArchitectureTopology, DagEdge, DagNode};
pub use voice_stream::{VoicePacket, VoiceStreamCoPilot, VoiceTranscriptionEvent};
pub use tui_syntax::{
    detect_code_language, detect_code_language_lines, highlight_and_wrap_code_line,
    highlight_code_line, parse_markdown, score_code_line, tokenize_code_line,
    wrap_tokens_to_width, CodeToken, MarkdownItem,
};
pub use bare_metal_bridge::{
    BareMetalPerformanceBridge, BareMetalTelemetry, GovernorGuard, GovernorShiftReport,
    KernelProfile,
};

// Pillar 4: Distributed P2P Swarm Mesh
pub mod p2p_swarm_mesh;
pub use p2p_swarm_mesh::{
    DelegatedTaskReceipt, DelegatedWorkloadSpec, EncryptedDhtEntry, MeshPeerNode,
    P2pSwarmMesh, P2pSwarmStatus, WorkloadKind,
};

// Strategic Upgrade 4: Autonomous Loop Self-Healing & Genetic Patching
pub mod genetic_patch_mutator;
pub use genetic_patch_mutator::{
    DiagnosticInfo, GeneticMutateStatusReport, GeneticMutationReport, GeneticPatchMutator,
    MutationKind, PatchMutationCandidate,
};

// Strategic Upgrade 5: Autonomous "Self-Healing" Vibe Loops (Masterclass Chapter 8)
pub mod self_healing_vibe_loop;
pub use self_healing_vibe_loop::{
    build_simple_unified_diff, canonical_tx_file_key, compute_topological_file_order,
    compute_weakest_verification_level, run_multifile_transactional_repair_gate, DiagnosticKind,
    FailureDiagnostic, HealCandidate, HealIterationAttempt, MultiFileTransactionConfig,
    MultiFileTransactionOutcome, PatchSource, SandboxMode, SelfHealingVibeConfig,
    SelfHealingVibeLoopReport, SelfHealingVibeRunner, TestRunResult, TransactionalFileTarget,
    VerifiedPatchReceipt, VibeLoopRecord, VibeLoopStats,
};

// Recommendation 4: Interactive "Vibe Cockpit" & TUI Dashboard
pub mod vibe_cockpit_tui;
pub use vibe_cockpit_tui::{
    FocusedPane, VibeChatMessage, VibeChatSender, VibeCockpitApp, VibeCockpitState,
    VibeFileDiff, VibeStatus, VibeStepStatus, VibeTelemetrySnapshot, VirtualTuiBuffer,
};

// Pillar 4: Autonomous Agent Loop Expansion (Masterclass Chapter 8)
pub mod ch8_autonomous_agent_loop;
pub use ch8_autonomous_agent_loop::{
    AstSelfHealingEngine, AutonomousConsensusCertificate, AutonomousLoopStore,
    AutonomousPlanGraph, AutonomousPlanStep, AutonomousPlanningEngine,
    AutonomousRecoveryStory, AutonomousReinforcementReport, CandidatePatch, Ch8AutonomousAgentLoop, ExecutionTier,
    InterceptedDiagnostic, MultiTierSandboxRouter, StepExecutionResult, StepStatus,
    WorkflowRunRecord, WorkflowStatus,
};

// Pillar IV: Autonomous Self-Healing Agent Loops & Self-Optimization
pub mod self_optimize_healer;
pub use self_optimize_healer::{
    BottleneckInterceptor, BottleneckTrace, ErrorKind, OptimizationPatch,
    OptimizationReceipt, OptimizationStrategy, PatchGenerator, RegressionGuard,
    SandboxVerificationReceipt, SandboxedVerifier, SelfOptimizeHealer,
    SelfOptimizeReport, SelfOptimizeStore,
};

// Pillar 6: Polish Cockpit & PWA Experience
pub mod cockpit_web_hud;
pub use cockpit_web_hud::{
    create_cockpit_router, spawn_cockpit_web_server, CockpitWebServerState, CockpitWebTelemetry,
    McpToolInvocationRecord,
};

// Pillar 5: Enhanced Observability & Telemetry OpenTelemetry Integration
pub mod otel_exporter;
pub use otel_exporter::{
    OtelMetricsExporter, OtelTraceSpan, OtelTraceStore, DEFAULT_MAX_TRACE_CAPACITY,
};

// Pillar III: Edge Prompt Cache Router (Cloudflare Worker & Wasm Synergy)
pub mod edge_prompt_cache_router;
pub use edge_prompt_cache_router::{
    CachedPrefixKv, CachedPromptResponse, CacheLookupResult, CloudflareRoutes,
    EdgeCacheStats, EdgePromptCache, EdgePromptCacheRouter, EdgeRouteAction,
    EdgeRouteDecision, HierarchicalPromptHash, PromptComponents, RoutingDestination,
    WranglerConfig,
};// Strategic Power-Up: Real-Time WebGL/WebSocket Holographic Control Room
pub mod holographic_control_room;
pub use holographic_control_room::{
    create_holographic_router, spawn_holographic_server, AgentThoughtEvent,
    HardwareThermalTelemetry, HolographicControlRoomState, HolographicSwarmNode,
    HolographicTelemetrySnapshot, HumanSteeringCommand, SelfHealingLoopTelemetry,
    SteeringAcknowledgement, DEFAULT_MAX_THOUGHT_HISTORY,
    DEFAULT_TELEMETRY_BROADCAST_INTERVAL_MS, HOLOGRAPHIC_DASHBOARD_HTML,
};

// Strategic Power-Up Pillar 1: Distributed Multi-Node Agent Mesh (P2P Gossip & Raft Consensus)
pub mod p2p_raft_mesh_network;
pub use p2p_raft_mesh_network::{
    DistributedWorkflowPlan, DistributedWorkflowStep, MeshPeerIdentity, MeshRpcMessage,
    P2pRaftMeshNetwork, PeerNodeTelemetry, RaftClusterCommand, RaftLogEntry, RaftRole,
    DEFAULT_RAFT_ELECTION_TIMEOUT_MAX_MS, DEFAULT_RAFT_ELECTION_TIMEOUT_MIN_MS,
    DEFAULT_RAFT_HEARTBEAT_INTERVAL_MS, DEFAULT_VECTOR_SYNC_BATCH_SIZE,
};

// Strategic Power-Up Directive 4: Zero-Latency Predictive Prefetching (Anticipatory AI)
pub mod predictive_prefetch_engine;
pub use predictive_prefetch_engine::{
    AnticipatoryActionKind, PrefetchEvaluationResult, PredictivePrefetchEngine,
    SpeculativePrefetchDecision, DEFAULT_MAX_MARKOV_STATES,
    DEFAULT_PREDICTION_CONFIDENCE_THRESHOLD,
};

// Superpower 3: Predictive Profile-Guided Autonomous Tuning (perf-dynatune + kernel-optimizer)
pub mod predictive_autonomous_tuner;
pub use predictive_autonomous_tuner::{
    AutonomousTuningAction, CompilerOptPreset, PredictiveAutonomousTuner, ThermalTrajectory,
    TuningExecutionReceipt, DEFAULT_FORECAST_HORIZON_SECS, DEFAULT_MAX_TELEMETRY_WINDOW,
    HIGH_PSI_SOME_AVG10_THRESHOLD, LOW_MEMORY_AVAILABLE_PCT_THRESHOLD,
    THERMAL_RUNAWAY_SLOPE_C_PER_SEC,
};

// Strategic Enhancement Pillar 4: Native WebGPU / Browser Control Cockpit PWA
pub mod webgpu_desktop_cockpit;
pub use webgpu_desktop_cockpit::{
    create_webgpu_cockpit_router, CockpitSteerAck, CockpitSteerCommand, WebGpuCockpitSnapshot,
    WebGpuCockpitState, WebGpuTopologyEdge, WebGpuTopologyNode, DEFAULT_MAX_WEBGPU_NODES,
    DEFAULT_WEBGPU_COCKPIT_PORT, WEBGPU_COCKPIT_HTML,
};

// Strategic Power Pillar 4: Zero-Overhead PGO + BOLT Binary Layout Optimizer
pub mod bolt_profile_optimizer;
pub use bolt_profile_optimizer::{
    BoltDynoStats, BoltOptimizationConfig, BoltOptimizationReceipt,
    BoltProfileOptimizer, ElfRelocationCheckReport,
};

// Pillar V: Real-Time Telemetry HUD & PWA Command Center WebSocket Hub
pub mod telemetry_websocket_hub;
pub use telemetry_websocket_hub::{
    AgentThoughtStep, ClusterNodeHudTelemetry, MicrovmHudTelemetry,
    TelemetryBroadcastPacket, TelemetryWebSocketHub,
    COCKPIT_PWA_HTML, DEFAULT_TELEMETRY_WS_PORT,
};

// Pillar V: Interactive Web UI / PWA Cockpit (Leptos / Dioxus Reactive Component Architecture)
pub mod pwa_leptos_cockpit;
pub use pwa_leptos_cockpit::{
    create_pwa_leptos_router, generate_pwa_manifest, generate_service_worker,
    get_brand_badge_data_uri, render_winged_sandal_svg, ChaosFaultType, ChaosIncident,
    ChaosIncidentStatus, ChaosLabState, CpuGovernorKind, GotBranchNode, HardwareTelemetryState,
    LeptosCockpitSnapshot, LeptosCockpitState, LeptosCockpitTelemetryPacket, McpToolRecord,
    MicroVmCard, MicroVmState, PwaLeptosCockpit, Signal, VNode,
};

// Strategic Upgrade: Unified PWA Control Plane & Web UI Dashboard (Pillar 1)
pub mod unified_pwa_control_dashboard;
pub use unified_pwa_control_dashboard::{
    DashboardError, DashboardState, McpCatalog, McpExecuteRequest, McpExecuteResponse,
    McpParameterField, McpToolDefinition, MicroVmState as PwaMicroVmState, MicroVmTelemetry,
    NodeTelemetry, PwaConfig, SelfHealingReceipt, SelfHealingTarget, SelfHealingTriggerRequest,
    WasmComponentMetadata, WasmDeployRequest,
};

pub mod playwright_visual_agent;
pub use playwright_visual_agent::{
    audit_and_heal_pwa_html, parse_devtools_listening_line, read_devtools_active_port,
    AccessibilityViolation, BrowserLaunchCommand, BrowserLaunchMode, PlaywrightAgentConfig,
    PlaywrightVisualAgent, PwaHealPatch, PwaSelfHealResult, ViewportPreset,
    VisualDomAuditReport, DEFAULT_CDP_TIMEOUT_MS, PNG_MAGIC,
};








