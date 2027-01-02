use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Explicit workspace identity sent with daemon requests to guarantee project isolation
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceIdentity {
    pub root: PathBuf,
    pub canonical_root: PathBuf,
    pub project_id: String,
}

impl WorkspaceIdentity {
    pub fn from_path<P: AsRef<Path>>(path: P) -> Self {
        let root = path.as_ref().to_path_buf();
        let canonical_root = root.canonicalize().unwrap_or_else(|_| root.clone());
        let project_id = blake3::hash(canonical_root.to_string_lossy().as_bytes()).to_hex()[..16].to_string();
        Self {
            root,
            canonical_root,
            project_id,
        }
    }

    pub fn current() -> Option<Self> {
        std::env::current_dir().ok().map(Self::from_path)
    }

    pub fn resolve_path<P: AsRef<Path>>(&self, p: P) -> PathBuf {
        let p = p.as_ref();
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            self.root.join(p)
        }
    }
}

/// Request sent from hgb CLI to hgbd Daemon over Unix Domain Socket
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HgbRequest {
    /// Enveloped request providing explicit request ID and caller workspace context
    Enveloped {
        request_id: String,
        workspace: Option<WorkspaceIdentity>,
        inner: Box<HgbRequest>,
    },
    Ping,
    Status,
    Doctor,
    Prompt {
        prompt: String,
        model: Option<String>,
        provider: Option<String>,
        stream: bool,
    },
    Verify {
        target: String,
        invariant: String,
    },
    Checkpoint {
        action: String,
        label: Option<String>,
    },
    Provenance {
        action: String,
    },
    Fuzz {
        target: String,
        iterations: usize,
    },
    MeshStatus,
    AuthStatus,
    Login,
    // --- AGY Surgical CRUD Requests ---
    CrudView {
        path: String,
        #[serde(default)]
        start_line: Option<usize>,
        #[serde(default)]
        end_line: Option<usize>,
        #[serde(default)]
        offset: Option<usize>,
    },
    CrudWrite {
        path: String,
        content: String,
        overwrite: bool,
        #[serde(default)]
        artifact_summary: Option<String>,
    },
    CrudEdit {
        path: String,
        target: String,
        replacement: String,
        #[serde(default)]
        start_line: Option<usize>,
        #[serde(default)]
        end_line: Option<usize>,
        #[serde(default)]
        allow_multiple: bool,
        #[serde(default)]
        instruction: Option<String>,
        #[serde(default)]
        description: Option<String>,
        #[serde(default)]
        target_lint_error_ids: Vec<String>,
    },
    CrudList {
        path: String,
    },
    CrudGrep {
        pattern: String,
        #[serde(default)]
        path: Option<String>,
        #[serde(default)]
        is_regex: bool,
        #[serde(default)]
        case_insensitive: bool,
        #[serde(default = "default_true")]
        match_per_line: bool,
        #[serde(default)]
        includes: Vec<String>,
    },
    CrudFind {
        search_directory: String,
        #[serde(default)]
        pattern: Option<String>,
        #[serde(default)]
        extensions: Vec<String>,
        #[serde(default)]
        excludes: Vec<String>,
        #[serde(default)]
        max_depth: Option<usize>,
        #[serde(default)]
        target_type: Option<String>,
    },
    // --- Dynamic Model Hot-Swapping ---
    ModelSwitch {
        model: String,
    },
    ModelList,
    // --- Speculative Dual-Draft Race ---
    VibeRace {
        prompt: String,
        #[serde(default)]
        target_dir: Option<String>,
    },
    // --- Style Memory & Reject-Learner Vault ---
    RecordStyleFeedback {
        snippet: String,
        accepted: bool,
    },
    GetStyleGuidance,
    // --- Autonomous PR Storyteller ---
    Ship {
        #[serde(default)]
        dry_run: bool,
    },
    // --- Vibe Coding Next Sprint Capabilities ---
    RunCommand {
        command: String,
        #[serde(default)]
        cwd: Option<String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
    },
    AgentRun {
        prompt: String,
        #[serde(default)]
        model: Option<String>,
        #[serde(default)]
        max_turns: Option<usize>,
        #[serde(default)]
        workspace_root: Option<String>,
    },
    Heal {
        #[serde(default)]
        check_command: Option<String>,
        #[serde(default)]
        workspace_root: Option<String>,
    },
    Undo {
        #[serde(default)]
        checkpoint_id: Option<String>,
    },
    GetRules {
        #[serde(default)]
        workspace_root: Option<String>,
    },
    InitRules {
        #[serde(default)]
        workspace_root: Option<String>,
    },
    GetRepoMap {
        #[serde(default)]
        workspace_root: Option<String>,
        #[serde(default)]
        max_files: Option<usize>,
    },
    // --- Next-Gen Vibe Coding Requests ---
    GuardianStart {
        #[serde(default)]
        check_command: Option<String>,
        #[serde(default)]
        debounce_ms: Option<u64>,
    },
    GuardianStatus,
    GuardianApplyFix {
        fix_id: String,
    },
    DevServerScan,
    ImpactAnalyze {
        symbol: String,
        originating_file: String,
    },
    SwarmPodRun {
        task: String,
    },
    RescueDiagnose {
        failed_command: String,
        exit_code: i32,
        stderr: String,
        stdout: String,
    },
    MemoryGetAnchor {
        #[serde(default)]
        max_tokens: Option<usize>,
    },
    MemoryRecordDecision {
        title: String,
        decision: String,
        context: String,
    },
    // --- Pillar 1: GlanceEngine ---
    GlanceInspect {
        image_path: String,
        #[serde(default)]
        context_path: Option<String>,
    },
    // --- Pillar 2: PackageGuard ---
    PackageVerify {
        ecosystem: String,
        name: String,
        #[serde(default)]
        version: Option<String>,
    },
    // --- Pillar 3: EnvSentinel ---
    EnvScan {
        #[serde(default)]
        workspace_root: Option<String>,
        #[serde(default)]
        env_file: Option<String>,
    },
    EnvExampleGenerate {
        #[serde(default)]
        workspace_root: Option<String>,
    },
    EnvShred {
        content: String,
    },
    // --- Pillar 4: LocalProxyFabric ---
    ProxyServerStart {
        resource_name: String,
        #[serde(default)]
        schema_json: Option<String>,
        #[serde(default)]
        port: Option<u16>,
        #[serde(default = "default_five")]
        seed_count: usize,
    },
    ProxyServerStop {
        port: u16,
    },
    // --- Pillar 5: TraceRingBuffer ---
    TraceGetContext {
        #[serde(default = "default_twenty")]
        last_n: usize,
    },
    // --- Pillar 6: AtmosphericWorktree & Semantic Stash ---
    WorktreeCreate {
        branch: String,
        #[serde(default)]
        base_commit: Option<String>,
    },
    WorktreeCleanup {
        branch: String,
    },
    SemanticStash {
        action: String,
        #[serde(default)]
        tag: Option<String>,
        #[serde(default)]
        description: Option<String>,
    },
    // --- Pillar 1: BrowserSnoop ---
    BrowserSnoopReport {
        #[serde(default)]
        target_url: Option<String>,
    },
    BrowserSnoopClear,
    // --- Pillar 2: VariantRace ---
    VariantRaceStart {
        prompt: String,
        #[serde(default)]
        archetypes: Option<Vec<crate::variant_race::DesignArchetype>>,
    },
    VariantRacePick {
        race_id: String,
        winner_id: String,
    },
    VariantRaceAbort {
        race_id: String,
    },
    // --- Pillar 3: DbSentinel ---
    DbSentinelScan {
        #[serde(default)]
        db_path: Option<String>,
        #[serde(default)]
        ddl_path: Option<String>,
    },
    DbSentinelDryRun {
        db_path: String,
        migration_sql: String,
    },
    DbSentinelApply {
        db_path: String,
        migration_sql: String,
        migration_name: String,
    },
    // --- Pillar 4: SyntaxSlicer ---
    SyntaxSlice {
        file_path: String,
        focal_symbol: String,
        #[serde(default = "default_two")]
        depth: usize,
    },
    // --- Pillar 5: AutoSpec ---
    AutoSpecSynthesize {
        target_function: String,
        file_path: String,
    },
    AutoSpecRun {
        #[serde(default)]
        strict: bool,
    },
    AutoSpecList,
    // --- Pillar 6: DriftLock ---
    DriftLockScan {
        #[serde(default)]
        workspace_root: Option<String>,
    },
    DriftLockAuditPatch {
        patch_content: String,
    },
    // --- Superpowers Vibe Coding Requests ---
    // 1. Universal MCP Client
    McpListTools {
        #[serde(default)]
        config_path: Option<String>,
    },
    McpCallTool {
        server_name: String,
        tool_name: String,
        arguments: serde_json::Value,
        #[serde(default)]
        config_path: Option<String>,
    },
    // 2. Ephemeral Worktree "What-If" Timelines
    TimelineCreate {
        name: String,
        #[serde(default)]
        base_branch: Option<String>,
        #[serde(default)]
        workspace_root: Option<String>,
    },
    TimelineList {
        #[serde(default)]
        workspace_root: Option<String>,
    },
    TimelineDiff {
        name: String,
        #[serde(default)]
        workspace_root: Option<String>,
    },
    TimelineMerge {
        name: String,
        #[serde(default)]
        workspace_root: Option<String>,
    },
    TimelineDiscard {
        name: String,
        #[serde(default)]
        workspace_root: Option<String>,
    },
    // 3. Verification Gate & Golden Invariant Guard
    VerificationGateRun {
        #[serde(default)]
        workspace_root: Option<String>,
        #[serde(default)]
        auto_heal: bool,
    },
    // 4. Shell Companion & Crash Interceptor
    ShellInit {
        shell: String,
    },
    ShellCrashRecord {
        record: crate::shell_hook::CrashRecord,
    },
    ShellCrashFix {
        #[serde(default)]
        workspace_root: Option<String>,
    },
    // 5. Ambient Watch-and-Vibe Autonomous Loop
    AmbientVibeRunOnce {
        #[serde(default)]
        workspace_root: Option<String>,
    },
    // 6. Visual Ingestion Component Synthesis
    GlanceSynthesize {
        image_path: String,
        target_framework: String,
    },
    // 7. AST-Aware Visual Patch Arbiter
    AstPatchParse {
        original: String,
        modified: String,
        file_ext: String,
    },
    AstPatchApply {
        original: String,
        hunks: Vec<crate::ast_arbiter::AstHunk>,
        file_ext: String,
    },
    // 8. Instant P2P Mobile QR Live-Sync & Ephemeral Preview Tunnel
    LiveTunnelCreate {
        local_port: u16,
        session_id: Option<String>,
    },
    LiveTunnelTelemetry {
        payload: String,
    },
    // 9. Autonomous Speculative TDD Loop
    TddCycleRun {
        intent: String,
        target_fn: String,
        file_ext: String,
    },
    // 10. Ephemeral Micro-WASM & Capability Sandbox
    MicroSandboxRun {
        command: String,
        args: Vec<String>,
        timeout_ms: Option<u64>,
    },
    // 11. Ambient Audio Earcons & Voice Flow Bridge
    AudioCuePlay {
        cue: crate::ambient_audio::AudioCueKind,
    },
    VoiceIntentParse {
        transcript: String,
    },
    // 12. Hot-Module CDP Live Patching
    CdpLivePatch {
        patch_kind: String,
        target: String,
        payload: String,
    },
    // 13. AST Skeleton Lens & Context Token Budgeter
    SkeletonLensProject {
        source_code: String,
        target_symbol: String,
        file_ext: String,
    },
    // 14. Lakandiwa Triple-Model Consensus Swarm
    LakandiwaSwarmRace {
        prompt: String,
        target_symbol: String,
        file_ext: String,
    },
    // 15. Instant Database CoW Time Machine
    DbCowSnapshotCreate {
        db_path: String,
        description: String,
    },
    DbCowSnapshotRollback {
        snapshot_file: String,
        source_path: String,
        blake3_hash: String,
    },
    // 16. Supply-Chain & Slopsquatting Hallucination Firewall
    SlopsquattingAudit {
        packages: Vec<String>,
        ecosystem: String,
    },
    // 17. Zero-Ops Cloud Launchpad & Ephemeral Edge Deployer
    CloudLaunchpadDeploy {
        workspace_path: Option<String>,
        project_name: String,
    },
    // 18. Living Architecture Flight Simulator
    FlightSimulatorTrace {
        workspace_path: Option<String>,
        endpoint_name: String,
    },
    // 19. Sub-Millisecond Predictive Shadow Synthesizer
    ShadowSynthesize {
        prefix: String,
    },
    // 20. Universal Offline API Mirage
    ApiMirageSimulate {
        endpoint: String,
        method: String,
    },
    // 21. In-Process Chaos Monkey & UI Invariant Fuzzer
    ChaosExperimentRun {
        target_component: String,
    },
    ChaosIdempotencyFuzz {
        key: String,
        runs: usize,
    },
    // 22. Autonomous Night-Shift Swarm Worktree Pipeline
    NightShiftDispatch {
        goal: String,
        base_branch: String,
    },
    // 23. Kernel-Level Memory-Only Ghost Envs
    VaultSeal {
        secrets: Vec<(String, String)>,
        passphrase: String,
    },
    VaultAuditDisk {
        disk_content: String,
    },
    // 24. Zero-Drift Polyglot Type Lock
    TypeLockSync {
        rust_source: String,
        existing_ts: Option<String>,
    },
    // 25. Spatial Cockpit Radar & Semantic Zoom
    SpatialRadarQuery {
        tier: crate::spatial_radar::ZoomTier,
    },
    // 26. Click-to-Source CDP Teleport
    CdpTeleportResolve {
        selector: String,
    },
    // 27. Full-Duplex Voice Flow Co-Pilot
    VoiceFlowProcess {
        transcript: String,
    },
    // 28. Headless Screenplay & PR Loom Tape
    PrTapeRecord {
        url: String,
        scenario_name: String,
    },
    // 29. Token FinOps & Dynamic Latency Arbitrage
    FinOpsRoute {
        prompt: String,
    },
    // 30. Zero-Knowledge Airgap Cloak & PII Sanitizer
    AirgapCloakText {
        text: String,
    },
    AirgapRehydrateText {
        response_text: String,
    },
    // 31. Active SQL Interceptor & Shadow Transaction Jail
    SqlGuardInspect {
        sql: String,
    },
    // 32. Deterministic Execution Replay & Rewind-Exec
    ExecutionReplayScrub {
        target_frame: Option<usize>,
    },
    // 33. Two-Way Visual Canvas & Live CSS/Tailwind Bi-Directional Mirror
    CanvasApplyTweak {
        source_code: String,
        target_file: String,
        symbol_name: String,
        mutation: crate::visual_canvas::CanvasStyleMutation,
    },
    // 34. Multi-Repo Swarm & Monorepo Mesh Federator
    MultiRepoFederate {
        goal: String,
    },
    // 35. Relational Time-Warp Data Synthesizer
    TimeWarpGenerate {
        #[serde(default)]
        config: Option<crate::time_warp_data::TimeWarpConfig>,
    },
    // 36. Structural Invariant Guardrails & Anti-Spaghetti Linter
    StructuralGuardrailsAudit {
        #[serde(default)]
        workspace_path: Option<String>,
    },
    // 37. Production Crash Auto-Triage & Reproduction Pipeline
    CrashTriageTrace {
        raw_trace: String,
    },
    // 38. Flaky Test Exterminator & Deterministic Stress Fuzzer
    FlakyDeflake {
        test_name: String,
        #[serde(default)]
        test_code: Option<String>,
    },
    // 39. Associative Neural Context & Infinite Cross-Session Memory
    ContextAnchorGenerate,
    ContextAnchorRecord {
        category: crate::neural_context_anchor::AnchorCategory,
        key: String,
        statement: String,
    },
    // 40. Universal LSP Ghost Daemon Bridge & Inline Prediction
    LspGhostComplete {
        params: crate::lsp_ghost_bridge::LspInlineCompletionParams,
    },
    // 41. Automated Rolling Context Compactor & Semantic Tree Pruner
    RollingCompactSession {
        session_id: String,
        turns: Vec<crate::rolling_compactor::ConversationTurn>,
        #[serde(default)]
        max_tokens: Option<usize>,
    },
    // 42. Atomic Conventional Git Micro-Commit Mirror
    GitMicroCommit {
        files: Vec<String>,
        intent: String,
        diff_preview: String,
    },
    // 43. Declarative Vibe Recipes & Runbook Engine
    VibeRecipeList,
    VibeRecipeRun {
        recipe_name: String,
    },
    // 44. Pre-Flight Behavioral Contract Matrix Generator
    BehaviorMatrixGenerate {
        symbol_name: String,
        intent_desc: String,
    },
    // 45. Live Agent Flight-Graph & Real-Time Task DAG Visualizer
    FlightGraphQuery {
        goal: String,
        #[serde(default)]
        active_step: usize,
    },
    // 46. Tree-sitter PageRank Symbol Graph & Token Density Repo-Map
    RepoMapRank {
        #[serde(default)]
        extensions: Vec<String>,
        #[serde(default)]
        token_budget: Option<usize>,
    },
    // 47. Cursor-Style Silent Pre-Flight Shadow Workspace & Speculative Repair
    ShadowPreflight {
        relative_path: String,
        candidate_content: String,
    },
    // 48. Claude Code-Style Terminal Stream Squeezer & High-Signal Digest
    StreamSqueeze {
        raw_output: String,
        #[serde(default)]
        max_tokens: Option<usize>,
    },
    // 49. Qodo-Style Test Integrity & Anti-Placebo Mutation Testing
    MutationAudit {
        source_code: String,
        file_name: String,
    },
    // 50. Bolt.new-Style Visual Click-to-Code DOM Telemetry & Inspector
    DomInspect {
        template_content: String,
        file_name: String,
        #[serde(default)]
        click_coords: Option<(f64, f64)>,
        #[serde(default)]
        css_selector: Option<String>,
    },
    // 51. Goose-Style Universal MCP Host Orchestrator & Tool Namespace Hub
    McpOrchestrate {
        action: String, // "discover", "start", "stop", "list", "call"
        #[serde(default)]
        server_name: Option<String>,
        #[serde(default)]
        tool_name: Option<String>,
        #[serde(default)]
        arguments: Option<serde_json::Value>,
    },
    // 52. Augment Code-Style Live Graph Watcher & Incremental In-Memory Index
    LiveGraphSync {
        #[serde(default)]
        extensions: Vec<String>,
    },
    // 53. Warp Terminal-Style Shell Panic Interceptor & 1-Key Auto-Repair
    ShellPanicDiagnose {
        command: String,
        exit_code: i32,
        stderr: String,
    },
    // 54. Copilot Workspace-Style Spec -> Plan -> Diff Task Decomposer
    SpecDecompose {
        intent: String,
        #[serde(default)]
        workspace_files: Vec<String>,
    },
    // 55. Continue.dev & Roo Code-Style Dynamic @Context Expander
    DynamicContextExpand {
        prompt: String,
    },
    // 56. Devin & Replit-Style Visual DOM Layout Regression Sentry
    VisualRegressionAudit {
        baseline_nodes: Vec<crate::visual_regression_sentry::VisualNodeSnapshot>,
        current_nodes: Vec<crate::visual_regression_sentry::VisualNodeSnapshot>,
    },
    // 57. Meta SapFix & Qodo-Style Continuous Autonomous Healing Loop
    ContinuousHealWatch {
        #[serde(default)]
        workspace_errors: Vec<String>,
        #[serde(default)]
        flaky_tests: Vec<String>,
    },
    // 58. Windsurf Cascade & Supermaven Next-Edit Anticipator
    AmbientPredict {
        file_path: String,
        symbol_name: String,
        change_kind: crate::ambient_predictor::EditKind,
        #[serde(default)]
        old_snippet: Option<String>,
        #[serde(default)]
        new_snippet: Option<String>,
    },
    // 59. Bolt.new & Devin Bidirectional DevTools Click-to-Source Sync
    CdpTweakSync {
        event: crate::cdp_tweak_mirror::DomTweakEvent,
        #[serde(default)]
        apply_to_disk: bool,
    },
    // 60. Continue.dev & Roo Code Composable Modes & Live Docs Harvester
    PromptModeHarvest {
        mode: crate::prompt_mode_docs_harvester::VibePromptMode,
        user_prompt: String,
        #[serde(default)]
        doc_targets: Vec<String>,
        #[serde(default)]
        raw_doc_content: Option<String>,
    },
    // 61. Replit Agent & WebContainers Zero-Config Ephemeral Stack Sandbox
    EphemeralSandboxSpinUp {
        stack_name: String,
        #[serde(default)]
        tables_to_seed: Vec<String>,
    },
    // 62. Qodo & Meta SapFix Anti-Placebo Mutation Testing Gatekeeper
    AntiPlaceboAudit {
        source_code: String,
        test_code: String,
    },
    // 63. Circular Loop Circuit Breaker & Anti-Thrashing Gate
    CircuitBreakerCheck {
        turn_number: usize,
        files: Vec<(String, String)>,
        #[serde(default)]
        error_output: Option<String>,
        intent: String,
    },
    // 64. Autonomous AppSec Sentinel & Pre-Apply Vulnerability Gate
    AppSecAudit {
        file_path: String,
        content: String,
    },
    // 65. Cognitive Walkthrough & Invariant Diff Explainer
    CognitiveWalkthroughExplain {
        intent: String,
        file_diffs: Vec<(String, String)>,
    },
    // 66. Click-to-Logic DevTools Teleport & Reactive State Sync
    LogicTeleport {
        event: crate::logic_teleport_mirror::DomInteractionEvent,
    },
    // 67. Instant Relational Proxy API & Webhook Replay Fabric
    ProxyApiReplay {
        service: crate::relational_webhook_replayer::ProxyServiceKind,
        endpoint: String,
        #[serde(default)]
        method: Option<String>,
        #[serde(default)]
        payload: Option<serde_json::Value>,
    },
    // 68. Embedded Visual Live-Preview Sidecar
    LivePreviewStart {
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        proxy_devserver_port: Option<u16>,
    },
    // 69. Multimodal Vision Ingestion & Clipboard Capture
    MultimodalVisionCapture {
        prompt: String,
        #[serde(default)]
        base64_image: Option<String>,
    },
    // 70. One-Click Public Share & Instant Tunneling
    ShareTunnelCreate {
        local_port: u16,
        #[serde(default)]
        custom_slug: Option<String>,
    },
    // 71. BaaS Auto-Graduation ("Proxy-to-Real")
    BaasGraduate {
        resource_name: String,
        sample_json: serde_json::Value,
        target: crate::baas_graduate::BaasTarget,
    },
    // 72. Vibe-to-Spec Intent Expander
    VibeIntentExpand {
        prompt: String,
    },
    // 73. Invisible Dependency & Package Auto-Healing
    AutoDependencyHeal {
        compiler_log: String,
    },
    // 74. Embedded Webview HUD & Live Canvas Sidecar
    VisualCanvasHudStart {
        #[serde(default)]
        port: Option<u16>,
        #[serde(default)]
        preferred_model: Option<String>,
    },
    // 75. Zero-Config 1-Click Public Edge Deployer
    EdgeDeploy {
        provider: crate::edge_deployer::EdgeProvider,
        project_slug: String,
        #[serde(default)]
        write_configs: Option<bool>,
        #[serde(default)]
        custom_domain: Option<String>,
    },
    // 76. Visual Screenshot Annotation & Clipboard Xerox Engine
    VisualAnnotate {
        raw_annotation: String,
    },
    // 77. Collaborative Real-Time Multiplayer Vibe Swarm
    MultiplayerSwarmAction {
        session_id: String,
        action: String,
        payload: serde_json::Value,
    },
    // 78. Universal Companion Editor & LSP Sidecar Bridge
    CompanionBridgeSetup {
        editor: crate::companion_bridge::CompanionEditorKind,
        #[serde(default)]
        install: Option<bool>,
    },
    // 79. Instant Monetization & Auth Fabric
    SaasScaffold {
        config: crate::saas_monetization::SaasScaffoldConfig,
    },
    SaasWebhookVerify {
        provider: crate::saas_monetization::SaasProvider,
        payload: String,
        signature: String,
        secret: String,
    },
    // 80. Full-Duplex Ambient Conversational Voice Loop
    ContinuousVoiceTurn {
        speaker: String,
        transcript: String,
        #[serde(default)]
        intent_action: Option<String>,
        #[serde(default)]
        energy: Option<f32>,
    },
    // 81. Bi-Directional Figma & Design Token Synchronization
    FigmaSync {
        file_key: String,
        #[serde(default)]
        raw_json: Option<String>,
    },
    FigmaExport {
        component_name: String,
        markup: String,
    },
    // 82. Autonomous Production Database Shadow Simulator & Load Tester
    ShadowDbStress {
        profile: crate::shadow_db_stress::StressProfile,
        #[serde(default)]
        schema_sql: Option<String>,
    },
    // 83. Viral Social Graph & Dynamic OpenGraph Engine
    ViralOgGenerate {
        config: crate::viral_social_og::OgCardConfig,
    },
    // 84. Instant Mobile QR Teleport & PWA Matrix
    MobileQrTeleportGenerate {
        target_url: String,
        #[serde(default)]
        config: Option<crate::mobile_qr_teleport::MobilePwaConfig>,
    },
    // 85. Live Production Telemetry Ingest & Auto-Hotfixer
    ProductionHotfixTriage {
        payload: crate::production_hotfix_sentinel::ProductionErrorPayload,
    },
    // 86. AI Semantic Cost Gateway & Model Arbitrage
    LlmCostRoute {
        request: crate::llm_cost_gateway::LlmPromptRequest,
    },
    // 87. Zero-Cookie Privacy Funnel Analytics
    PrivacyFunnelQuery {
        #[serde(default)]
        event_to_record: Option<crate::privacy_funnel_analytics::AnalyticsEvent>,
    },
    PrivacyAnalyticsScaffold,
    // 88. Rails Intelligence Engine
    RailsDetect {
        #[serde(default)]
        workspace_path: Option<String>,
    },
    RailsLintMigration {
        file_name: String,
        migration_code: String,
    },
    RailsScaffold {
        model_name: String,
        fields: Vec<crate::rails_engine::ScaffoldField>,
    },
    RailsAuditNPlusOne {
        file_path: String,
        content: String,
    },
    RailsParseRoutes {
        routes_content: String,
    },
    // 89. Persistent Project Coordinator
    ProjectSnapshot,
    ProjectAddTask {
        title: String,
        description: String,
        priority: crate::project_coordinator::TaskPriority,
        tags: Vec<String>,
    },
    ProjectUpdateTask {
        task_id: String,
        status: crate::project_coordinator::TaskStatus,
    },
    ProjectAddAdr {
        title: String,
        context: String,
        decision: String,
        consequences: String,
        why: String,
    },
    // 90. Tiered Rules Auto-Engine
    RulesEngineEvaluate {
        active_files: Vec<String>,
        manual_mentions: Vec<String>,
    },
    // 91. Ticket-to-PR Autopilot
    AutopilotRun {
        ticket_text: String,
    },
    // 92. Agent Decision Explainer & ADR Generator
    ExplainAction {
        intent: String,
        diff_content: String,
    },
    // 93. Merkle Tree Collaborative Codebase Index
    SmartIndexSnapshot {
        #[serde(default)]
        workspace_path: Option<String>,
    },
    SmartIndexDiff {
        prev_snapshot: crate::merkle_smart_index::MerkleCodebaseSnapshot,
        curr_snapshot: crate::merkle_smart_index::MerkleCodebaseSnapshot,
    },
    // 94. PR / Deployment Health Monitor
    RolloutWatchEvaluate {
        deployment_id: String,
        samples: Vec<crate::rollout_health_watch::TelemetrySample>,
        baseline_samples: Vec<crate::rollout_health_watch::TelemetrySample>,
        #[serde(default)]
        config: Option<crate::rollout_health_watch::RolloutWatchConfig>,
    },
    // 95. AI-PR Security Audit
    PrAuditScan {
        files: Vec<(String, String)>,
    },
    // 96. Ephemeral Cloud Preview Deployment
    PreviewCloudDeploy {
        config: crate::preview_cloud_deployer::PreviewDeploymentConfig,
    },
    // 97. Multi-Dev Real-Time Collaboration
    CollabSessionSnapshot,
    CollabJoin {
        username: String,
    },
    CollabSubmitIntent {
        intent: crate::multi_dev_collab::CollabPatchIntent,
    },
    // 98. Prompt A/B Engineering Workspace
    PromptLabBenchmark {
        variants: Vec<crate::prompt_lab_workspace::PromptVariant>,
        test_cases: Vec<String>,
    },
    // 99. Framework Language Intelligence Packs
    LangPackInspect {
        #[serde(default)]
        workspace_path: Option<String>,
    },
    // 100. React Native & Flutter Mobile Dev Intelligence
    NativeMobileDetect {
        #[serde(default)]
        workspace_path: Option<String>,
    },
    NativeMobileDiagnoseCrash {
        raw_trace: String,
    },
    // 101. Session Cost Budget Envelope & Hard Cap
    BudgetStatus,
    BudgetSetLimit {
        limit_usd: f64,
    },
    BudgetRecordCall {
        model: String,
        prompt_tokens: usize,
        completion_tokens: usize,
    },
    // 102. VS Code Extension Bridge to hgbd IPC
    VsCodeScaffold {
        #[serde(default)]
        config: Option<crate::vscode_extension_bridge::VsCodeBridgeConfig>,
    },
    // 103. Headless CI/CD & Unix Pipe Streamer
    CiExecute {
        config: crate::ci_streamer::CiExecutionConfig,
    },
    // 104. Interactive Plan Mode & Blueprint Approver
    PlanGenerate {
        goal: String,
    },
    PlanApproveStep {
        plan_id: String,
        step_id: String,
        approve: bool,
    },
    // 105. Universal Issue Ingestor
    TicketIngest {
        input_or_url: String,
    },
    // 106. Persistent Project Memory & Context Profiles
    ProfileGet {
        #[serde(default)]
        root_path: Option<String>,
    },
    ProfilePatchConventions {
        #[serde(default)]
        root_path: Option<String>,
        conventions: crate::profile_manager::ProjectCodingConventions,
    },
    // 107. Automated Git Pre-Commit / Pre-Push Security Guardrails
    HookInstall {
        #[serde(default)]
        repo_root: Option<String>,
        hooks: Vec<crate::git_hook_guard::GitHookType>,
    },
    HookRunPreCommit {
        staged_files: Vec<String>,
    },
    // 108. Style Guide & Architectural DNA Harvester
    ConventionsHarvest {
        #[serde(default)]
        repo_root: Option<String>,
        #[serde(default)]
        force_refresh: bool,
    },
    // 109. Parallel Multi-Session Autopilot Worktree Swarm
    QueueEnqueue {
        tasks: Vec<String>,
        #[serde(default)]
        concurrency: usize,
    },
    QueueQuery,
    // 110. Agentic PR Code Reviewer & Inline Diff Commenter
    ReviewDiff {
        diff_patch: String,
    },
    // 111. Autonomous SWE-Bench & Coding Rigor Harness
    BenchmarkRunSuite {
        suite_name: String,
        #[serde(default)]
        model: Option<String>,
    },
    // 112. 90-Second MVP Full-Stack Synthesizer
    QuickstartSynthesize {
        spec: crate::quickstart_synthesizer::QuickstartSpec,
    },
    // 113. Decentralized Community Agent Fleet & Plugin Marketplace
    RegistrySearch {
        query: String,
    },
    RegistryInstall {
        plugin_id: String,
    },
    // 114. Blake3 Cryptographic AI Code Authorship Ledger
    ProvenanceAuditFile {
        file_path: String,
    },
    // 115. Encrypted Remote Daemon Tunnel & Cockpit Steering
    RemoteTunnelConnect {
        config: crate::remote_tunnel::RemoteTunnelConfig,
    },
    // 116. Unified Observation Bus
    ObserveQueryRecent {
        #[serde(default)]
        limit: usize,
    },
    // 117. Zero-Config Managed Full-Stack Preset Fabric
    StackWireup {
        config: crate::stack_preset_fabric::StackWireupConfig,
    },
    // 118. Recursive Self-Evolution & Autonomous DPO Distillation Engine
    SelfEvolutionRun {
        config: crate::self_evolution_engine::SelfEvolutionConfig,
    },
    // 119. OS-Level Desktop Computer-Use & Multi-Modal Window Sentry
    DesktopInspect,
    DesktopActionExecute {
        action: crate::desktop_computer_use::DesktopAction,
    },
    // 120. Formal Verification & SMT Solver Proof Engine
    FormalVerifyRun {
        config: crate::formal_verification_engine::FormalVerificationConfig,
    },
    // 121. Enterprise Distributed Monorepo Hypergraph & Build Cache
    MonorepoAnalyze,
    MonorepoBlastRadius {
        changed_files: Vec<String>,
    },
    // 122. Embedded Firmware, Microcontroller & HDL Lab
    EmbeddedCheck {
        code: String,
        config: crate::embedded_firmware_lab::EmbeddedCheckConfig,
    },
    // 123. Native App Store Release & Fastlane Orchestrator
    StoreReleaseRun {
        config: crate::store_release_orchestrator::StoreReleaseConfig,
    },
    // 124. Local Neural Speech Synthesis Engine
    SpeechSynthesize {
        text: String,
        config: crate::speech_synthesis_engine::SynthesisConfig,
    },
    SpeechListVoices,
    // 125. Interactive Visual WYSIWYG Web Canvas Studio
    StudioStart {
        port: Option<u16>,
    },
    StudioApplyPatch {
        patch: crate::visual_canvas_studio::VisualStudioSyncPatch,
    },
    // 126. Hybrid Dual-Brain Orchestration Engine
    HybridExecute {
        task: String,
        target_path: Option<String>,
        verification_command: Option<String>,
        force_local: bool,
        force_codex: bool,
        consent_given: bool,
    },
    HybridScorecard,
    // 127. Local Ollama Inference Routing Pipeline
    OllamaRoute {
        prompt: String,
        #[serde(default)]
        force_local: bool,
        #[serde(default)]
        force_remote: bool,
    },
    // 128. Dynatune Hardware Sentry & Kernel Synergy
    DynatuneMetrics,
    // 129. Automated Masterclass CI Pipeline
    MasterclassGen,
    // 130. Wasm-Kernel Plugin System
    WasmPluginRun {
        wasm_path: String,
        input: serde_json::Value,
    },
    // 131. Dual-Layer Sandbox Execution (Wasm + Firecracker MicroVM)
    DualLayerSandboxRun {
        workload: String,
        #[serde(default)]
        shell_command: Option<String>,
    },
    // 132. Semantic Query Cache
    SemanticCacheStatus,
    SemanticCacheClear,
    // 133. Bare-Metal Kernel & Dynatune Performance Bridge
    BareMetalStatus,
    BareMetalCommand {
        profile: String,
    },
    // 134. Stateful WebAssembly Distributed Sync
    WasmDistributedMigrate {
        target_node: String,
        package_bundle: bool,
    },
    // 135. Autonomous Vibe Coding Agent Loop
    VibeAutonomousCycle {
        auto_patch: bool,
        run_tests: bool,
    },
    // 136. Zero-Copy WASM Execution Hot-Pool
    WasmPoolStatus,
    WasmPoolExec {
        wasm_path: String,
        input: serde_json::Value,
    },
    WasmPoolPrewarm {
        wasm_paths: Vec<String>,
    },
    // 137. Adaptive Power-Aware Scheduler (Ollama + Dynatune)
    PowerSchedulerStatus,
    PowerScheduleTask {
        #[serde(default)]
        requested_threads: Option<usize>,
    },
    // 138. Unified Distributed Event Bus
    EventBusStatus,
    PublishEvent {
        topic: String,
        payload: String,
    },
    SubscribeEvents {
        #[serde(default)]
        topic_filter: Option<String>,
    },
    // Superpower 1: Native Ollama Integration & Hardware-Aware Routing
    HardwareRouterStatus,
    HardwareRouterSelect {
        complexity: String,
    },
    // Superpower 2: Distributed MicroVM Swarms via Firecracker & WASM
    MicroVmSwarmExec {
        code: String,
        language: String,
        use_microvm: bool,
    },
    MicroVmSwarmStatus,
    // Superpower 3: Unified MCP Mesh Network
    McpMeshStatus,
    McpMeshSync,
    McpMeshCall {
        node_id: String,
        tool_name: String,
        arguments: String,
    },
    // Superpower 4: Autonomous Self-Patching & Continuous Learning Loop
    SelfPatchStatus,
    SelfPatchTrigger {
        #[serde(default)]
        context_log: Option<String>,
    },
    // Elite Superpower 1: Distributed Vector & Event Streaming
    VectorStreamQuery {
        collection: String,
        query_vec: Vec<f32>,
        #[serde(default = "default_five")]
        top_k: usize,
        #[serde(default)]
        min_score: f32,
    },
    VectorStreamUpsert {
        id: String,
        collection: String,
        embedding: Vec<f32>,
        metadata: String,
    },
    VectorStreamStatus,
    // Elite Superpower 2: Autonomous Self-Healing Compilation Loops
    SelfHealingCompile {
        target_file: String,
        code: String,
        #[serde(default)]
        command: Option<String>,
        #[serde(default)]
        max_retries: Option<usize>,
    },
    SelfHealingStatus,
    // Elite Superpower 3: JIT GPU/NPU Offloading via Dynatune Integration
    JitAllocBoost {
        #[serde(default)]
        target_pid: Option<i32>,
        #[serde(default)]
        cores: Option<Vec<usize>>,
        #[serde(default)]
        priority_boost: bool,
    },
    JitAllocRelax,
    JitAllocStatus,
    // Elite Superpower 4: Zero-Copy WASM Shared Memory Pipelines
    WasmShmBench {
        #[serde(default)]
        chunk_size_kb: Option<usize>,
        #[serde(default)]
        iterations: Option<usize>,
    },
    WasmShmStatus,
    // --- Pillar 1: Neural Coprocessor & Local Model Hot-Swapping ---
    CoprocessorRoute {
        prompt: String,
    },
    CoprocessorStatus,
    // --- Pillar 2: Zero-Copy POSIX Shared Memory Ring Buffer ---
    ShmRingPush {
        ring_name: String,
        data_b64: String,
    },
    ShmRingPop {
        ring_name: String,
        max_bytes: usize,
    },
    ShmRingBench {
        #[serde(default)]
        ring_name: Option<String>,
        #[serde(default)]
        chunk_size: Option<usize>,
        #[serde(default)]
        iterations: Option<usize>,
    },
    ShmRingStatus {
        #[serde(default)]
        ring_name: Option<String>,
    },
    // --- Pillar 3: Self-Healing Autonomous Daemon Loops ---
    DaemonSelfHealTrigger {
        #[serde(default)]
        command: Option<String>,
        #[serde(default)]
        target_file: Option<String>,
    },
    DaemonSelfHealStatus,
    // --- Pillar 4: Autonomous Watchdog & Self-Correction ---
    WatchdogStatus,
    WatchdogSnapshots {
        #[serde(default)]
        cycle_id: Option<String>,
    },
    AutonomousHealTrigger {
        #[serde(default)]
        target_crate: Option<String>,
        #[serde(default)]
        max_retries: Option<usize>,
    },
    // --- Pillar 4: Native Self-Healing Autonomous Daemon Loops (Chapter 8) ---
    NativeSelfHeal {
        #[serde(default)]
        check: bool,
        #[serde(default)]
        test: bool,
        #[serde(default)]
        bench: bool,
        #[serde(default)]
        auto_apply: bool,
        #[serde(default)]
        max_retries: Option<usize>,
        #[serde(default)]
        target_crate: Option<String>,
        #[serde(default)]
        target_file: Option<String>,
    },
    // --- Pillar 4: Distributed P2P Swarm Mesh ---
    SwarmMeshDelegate {
        task_id: String,
        kind: String,
        payload: String,
        #[serde(default = "default_five")]
        timeout_secs: usize,
    },
    SwarmMeshSync {
        key: String,
        value: String,
        entry_type: String,
        #[serde(default = "default_twenty_u64")]
        ttl_secs: u64,
    },
    SwarmMeshStatus,
    // --- Superpower 1: Zero-Overhead SHM-IPC Transport ---
    ShmIpcBench,
    // --- Superpower 2: Autonomous Multi-Agent Swarm Orchestration ---
    ActorSwarmExecute {
        task: String,
        #[serde(default = "default_two")]
        max_rounds: usize,
    },
    ActorSwarmStatus,
    // --- Superpower 3: Distributed Edge-to-Cloud State Synchronization ---
    CrdtSyncExport,
    CrdtSyncMerge {
        remote_payload: String,
    },
    CrdtSyncStatus,
    // --- Superpower 4: Hardware-Aware Dynamic CPU Governor Integration ---
    GovernorBoost {
        workload: String,
    },
    GovernorRelax,
    GovernorStatus,
    // --- Pillar 1: Hardware Telemetry Optimizer ---
    HardwareOptimizeStatus,
    HardwareOptimizeBoost {
        workload: String,
    },
    HardwareOptimizeRelax,
    // --- Pillar 2: Ollama Speculative Orchestrator ---
    OllamaSpeculativeExec {
        prompt: String,
        #[serde(default)]
        draft_model: Option<String>,
        #[serde(default)]
        target_model: Option<String>,
    },
    OllamaTaskSplit {
        prompt: String,
    },
    // --- Pillar 3: WebAssembly Plugin Marketplace ---
    WasmSkillList,
    WasmSkillHotLoad {
        name: String,
        wasm_path: String,
    },
    WasmSkillExec {
        name: String,
        payload: String,
    },
    // --- Pillar 4: Ephemeral Code Execution Sandboxes ---
    MicrovmEphemeralExec {
        code: String,
        language: String,
        #[serde(default)]
        patch_content: Option<String>,
    },
    // --- Three-Pillar Expansion ---
    // Pillar 1: Hybrid Kernel-Level Acceleration
    HybridKernelStatus,
    HybridKernelBoost {
        workload: String,
    },
    HybridKernelRelax,
    // Pillar 2: Distributed P2P WASM Mesh Networking
    WasmMeshStatus,
    WasmMeshPackagePublish {
        name: String,
        wasm_path: String,
        capabilities: Vec<String>,
    },
    WasmMeshExecute {
        task_id: String,
        module_name: String,
        payload: String,
        prefer_microvm: bool,
    },
    // Pillar 3: Proactive Autonomous Feedback Loops
    VibeWatcherStatus,
    VibeWatcherTrigger {
        path: String,
        #[serde(default)]
        target_command: Option<String>,
    },
    VibeWatcherHistory,
    // Superpower 1: Sibling Ollama Pipeline & Local Mutation Vector Cache
    SiblingOllamaStatus,
    SiblingOllamaSync {
        file_path: String,
        content: String,
    },
    SiblingOllamaQuery {
        query: String,
        top_k: usize,
    },
    // Strategic Upgrade 1: Native Hardware Synergy with Local AI Runtimes
    HardwareSynergyStatus,
    HardwareSynergyEvaluate {
        task_intensity: String,
    },
    // Strategic Upgrade 2: Distributed MicroVM Swarms & Agent Mesh via Firecracker & WASM
    AgentMeshSubmit {
        task_type: String,
        payload: String,
        worker_preference: String,
    },
    AgentMeshStatus,
    AgentMeshWorkers,
    // Strategic Upgrade 3: Advanced Vector Memory & Long-Horizon Self-Correction
    EpisodicMemoryStore {
        episode_id: String,
        task: String,
        embedding: Vec<f32>,
        lesson: String,
        success: bool,
    },
    EpisodicMemoryQuery {
        query_vec: Vec<f32>,
        top_k: usize,
    },
    EpisodicMemoryStatus,
    // Strategic Upgrade 4: Universal Model Context Protocol (MCP) Hot-Reloading
    McpHotReloadScan,
    McpHotReloadAdd {
        plugin_name: String,
        wasm_path: String,
        description: String,
    },
    McpHotReloadStatus,

    // Hyper-Execution Engine Strategic Upgrades:
    // Upgrade 1: Native eBPF & Kernel-Level Telemetry
    EbpfTelemetryStatus,
    EbpfGovernorBoost {
        workload: String,
    },
    EbpfGovernorRelax,

    // Upgrade 2: Distributed Raft Vector & State Mesh
    RaftMeshStatus,
    RaftMeshPropose {
        key: String,
        value: String,
    },
    RaftMeshAddNode {
        node_id: u64,
        address: String,
    },

    // Upgrade 3: Ephemeral GPU-Accelerated WASM Sandboxing & WASI-NN
    WasiNnStatus,
    WasiNnExec {
        model_format: String,
        input_tensor: Vec<f32>,
        dimensions: Vec<usize>,
    },

    // Upgrade 4: Autonomous Loop Self-Healing & Genetic Patching
    GeneticMutateStatus,
    GeneticMutateTrigger {
        target_file: String,
        failure_log: String,
    },

    // Upgrade 5: Zero-Copy IPC Daemon Communication
    ZeroCopyIpcStatus,
    ZeroCopyIpcBench {
        iterations: usize,
    },

    // Strategic Upgrade 1: Unified Shared-Memory IPC & WASM Linear Memory Bridge
    UnifiedShmWasmStatus,
    UnifiedShmWasmBench {
        iterations: usize,
        chunk_size: usize,
    },

    // Strategic Upgrade 2: Native Multi-Modal MCP Streaming & Dynamic Tool Hot-Swapping
    DynamicToolHotswapCompile {
        tool_name: String,
        language: String,
        source_code: String,
        description: String,
    },
    DynamicToolHotswapStatus,

    // Strategic Upgrade 3: Hardware-Aware Autonomous Throttling (Integrating dynatune)
    DynatuneThrottleStatus,
    DynatuneThrottleSample,

    // Strategic Upgrade 4: Distributed Edge-to-Cloud Vector Mesh (hgb-storage)
    CrdtMeshStatus,
    CrdtMeshSyncCloudflare,
    CrdtMeshAddVector {
        id: String,
        embedding: Vec<f32>,
        metadata: String,
    },

    // Strategic Upgrade 5: Autonomous "Self-Healing" Vibe Loops (hgb-nextgen)
    SelfHealingVibeStatus,
    SelfHealingVibeTrigger {
        target_crate: Option<String>,
        test_filter: Option<String>,
    },

    // Frictionless Vibe Prompting & Hardware Governor
    VibePrompt {
        prompt: String,
        target_dir: Option<String>,
        auto_commit: bool,
    },
    VibeGovernorStatus,

    // Pillar 3: Zero-Copy Shared-Memory Ring Buffer Negotiation & Streaming
    NegotiateShmRingBuffer {
        #[serde(default)]
        client_pid: u32,
        #[serde(default)]
        buffer_capacity: Option<usize>,
    },
    StreamTokensToShm {
        client_pid: u32,
        prompt: String,
        #[serde(default)]
        model: Option<String>,
    },
    StreamTelemetryToShm {
        client_pid: u32,
    },
    DispatchTaskShm {
        client_pid: u32,
        task: crate::shm_ring_channel::ShmTaskDispatch,
    },

    // Pillar 2: Distributed MicroVM Mesh & WASM Swarm Federation
    SwarmStatus,
    SwarmListPeers,
    SwarmDispatchTask {
        title: String,
        task_kind: String,
        code: String,
    },

    // Vector 2: Universal WASM Plugin Hot-Reloading
    WasmHotReloadStatus,
    TriggerWasmReload {
        module_path: Option<String>,
    },

    // Pillar 2: Multi-Tier Execution Sandbox
    MultiTierSandboxExec {
        request: crate::multi_tier_sandbox::SandboxExecutionRequest,
    },

    // Pillar 2: Distributed MicroVM Orchestration (firecracker-microvm/firecracker)
    FirecrackerProvision {
        #[serde(default)]
        vm_id: Option<String>,
        #[serde(default)]
        vcpu_count: Option<u32>,
        #[serde(default)]
        mem_size_mib: Option<u32>,
        #[serde(default)]
        kernel_path: Option<String>,
        #[serde(default)]
        rootfs_path: Option<String>,
    },
    FirecrackerExec {
        #[serde(default)]
        vm_id: Option<String>,
        code: String,
        language: String,
        #[serde(default)]
        args: Vec<String>,
        #[serde(default)]
        env_vars: std::collections::HashMap<String, String>,
        #[serde(default)]
        timeout_ms: Option<u64>,
        #[serde(default)]
        stdin: Option<String>,
        #[serde(default)]
        patch_content: Option<String>,
    },
    FirecrackerTeardown {
        vm_id: String,
    },
    /// Google Antigravity CLI -> Hagibis declarative manifest execution inside persistent daemon
    AgyExecuteManifest {
        manifest: crate::antigravity_cli_bridge::AgentManifestSpec,
        #[serde(default)]
        workspace_root: Option<String>,
        #[serde(default)]
        detach: bool,
    },
    /// Query status of detached background Antigravity daemon workflows
    AgyJobStatus {
        #[serde(default)]
        job_id: Option<String>,
    },
    /// Query active eBPF syscall sandbox policy and verified ELF telemetry
    EbpfPolicyGet,
    /// Apply updated eBPF syscall sandbox policy and custom allow/cgroup rules
    EbpfPolicyApply {
        policy: crate::ebpf_syscall_sandbox::EbpfSyscallPolicy,
        #[serde(default)]
        allowed_syscalls: Vec<u32>,
        #[serde(default)]
        cgroup_rules: Vec<(u64, u32, u32)>,
    },
    /// Tail recent eBPF sandbox ringbuf events and counters
    EbpfEventsTail {
        #[serde(default = "default_twenty")]
        limit: usize,
    },
    /// Sample full Dynatune hardware telemetry (PSI, MGLRU, per-core frequencies, battery)
    HardwareCompleteTelemetry,
    /// Inspect `/proc/self/maps` for stale deleted Mojo shared libraries
    DeletedMojoMapsCheck,
    // --- Hagibis v3.0 Streaming & Cancellation Protocol ---
    /// Stream LLM tokens/thoughts/output chunks over UDS with explicit request ID
    StreamPromptV3 {
        request_id: String,
        prompt: String,
        model: Option<String>,
        provider: Option<String>,
        thinking_budget: Option<i32>,
    },
    /// Cancel an in-flight daemon request by ID
    CancelRequestV3 {
        target_request_id: String,
        reason: Option<String>,
    },
}

impl HgbRequest {
    /// Returns true if this request mutates workspace or daemon state
    pub fn is_mutation(&self) -> bool {
        match self {
            HgbRequest::CrudWrite { .. }
            | HgbRequest::CrudEdit { .. }
            | HgbRequest::RunCommand { .. }
            | HgbRequest::AgentRun { .. }
            | HgbRequest::AgyExecuteManifest { .. }
            | HgbRequest::Heal { .. }
            | HgbRequest::Ship { dry_run: false, .. }
            | HgbRequest::Checkpoint { .. }
            | HgbRequest::SelfPatchTrigger { .. }
            | HgbRequest::FirecrackerProvision { .. }
            | HgbRequest::FirecrackerExec { .. }
            | HgbRequest::FirecrackerTeardown { .. }
            | HgbRequest::StudioApplyPatch { .. }
            | HgbRequest::EbpfPolicyApply { .. } => true,
            HgbRequest::Enveloped { inner, .. } => inner.is_mutation(),
            _ => false,
        }
    }

    /// Wrap request in an Enveloped envelope with a generated UUID and current directory
    pub fn enveloped(self) -> Self {
        let req_id = uuid::Uuid::new_v4().to_string();
        let ws = WorkspaceIdentity::current();
        HgbRequest::Enveloped {
            request_id: req_id,
            workspace: ws,
            inner: Box::new(self),
        }
    }

    /// Wrap request with an explicit request_id and optional workspace
    pub fn with_envelope(self, request_id: String, workspace: Option<WorkspaceIdentity>) -> Self {
        HgbRequest::Enveloped {
            request_id,
            workspace,
            inner: Box::new(self),
        }
    }
}

fn default_twenty_u64() -> u64 {
    20
}

fn default_two() -> usize {
    2
}

fn default_true() -> bool {
    true
}

fn default_five() -> usize {
    5
}

fn default_twenty() -> usize {
    20
}

/// Endpoint summary for discovered local dev servers
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DevServerEndpointInfo {
    pub port: u16,
    pub url: String,
    pub framework: String,
    pub http_status: Option<u16>,
    pub response_time_ms: u64,
    pub is_healthy: bool,
}

/// Completed result from a 4-role concurrent Swarm Pod execution
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SwarmPodResult {
    pub task: String,
    pub architect_plan: String,
    pub code_solution: String,
    pub review_status: bool,
    pub review_notes: Vec<String>,
    pub test_coverage: String,
    pub total_tokens: usize,
    pub duration_ms: u64,
}

/// Response returned from hgbd Daemon to hgb CLI
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum HgbResponse {
    Pong { latency_us: u64 },
    Status(DaemonStatus),
    DoctorReport(Vec<DoctorPillar>),
    TextChunk(String),
    Complete { output: String, tokens_used: usize, duration_ms: u64 },
    Error(String),
    // --- Dynamic Model Hot-Swapping ---
    ModelSwitched {
        previous: String,
        current: String,
        duration_ms: u64,
    },
    ModelList(Vec<String>),
    // --- Speculative Dual-Draft Race ---
    RaceResult {
        winner: String,
        duration_ms: u64,
        patch: String,
        passed_checks: bool,
    },
    // --- Style Memory & Reject-Learner Vault ---
    StyleFeedbackRecorded,
    StyleGuidance(String),
    // --- Autonomous PR Storyteller ---
    ShipReport {
        pr_title: String,
        pr_body: String,
        commits: Vec<String>,
        security_passed: bool,
    },
    // --- Vibe Coding Next Sprint Responses ---
    CommandOutput {
        stdout: String,
        stderr: String,
        exit_code: i32,
        duration_ms: u64,
        timed_out: bool,
    },
    AgentSession {
        output: String,
        turns: usize,
        duration_ms: u64,
        steps_count: usize,
    },
    HealResult {
        check_command: String,
        initial_errors: usize,
        final_errors: usize,
        fully_healed: bool,
        duration_ms: u64,
        attempts_count: usize,
    },
    UndoResult {
        checkpoint_id: String,
        files_restored: Vec<String>,
        files_deleted: Vec<String>,
        duration_ms: u64,
    },
    RulesReport {
        rules_count: usize,
        aggregate_hash: String,
        aggregated_content: String,
    },
    RepoMapReport {
        content: String,
        symbol_count: usize,
        file_count: usize,
    },
    // --- Next-Gen Vibe Coding Responses ---
    GuardianReport {
        is_active: bool,
        staged_ghost_fixes: usize,
        last_check_passed: bool,
    },
    GhostFixApplied {
        report: String,
    },
    DevServerEndpoints(Vec<DevServerEndpointInfo>),
    ImpactReport(crate::impact::ImpactReport),
    SwarmPodCompleted(SwarmPodResult),
    RescueReport(crate::rescue::RescueReport),
    MemoryAnchor(String),
    MemoryRecorded {
        id: String,
    },
    // --- Sprint Vibe Coding Responses ---
    GlanceReport(crate::glance::VisualInspectionReport),
    PackageVerified(crate::package_guard::PackageVerificationReport),
    EnvAudit(crate::env_sentinel::EnvAuditReport),
    EnvExample(String),
    EnvShredded {
        sanitized_content: String,
        leaks_detected: usize,
    },
    ProxyServerStarted {
        url: String,
        port: u16,
        resource: String,
        seed_count: usize,
    },
    ProxyServerStopped {
        port: u16,
    },
    TraceContext(String),
    WorktreeCreated {
        branch: String,
        path: String,
    },
    WorktreeCleaned {
        branch: String,
    },
    SemanticStashResult {
        output: String,
    },
    // --- Next-Gen Vibe Coding Responses ---
    BrowserHealth(crate::browser_snoop::BrowserHealthReport),
    BrowserSnoopCleared,
    VariantRaceManifestReport(crate::variant_race::VariantRaceManifest),
    VariantWinnerCherryPicked {
        commit_hash_or_patch: String,
    },
    VariantRaceAborted,
    DbDriftReport(crate::db_sentinel::SchemaDriftReport),
    DbDryRunResult {
        success: bool,
        error: Option<String>,
    },
    DbMigrationApplied {
        migration_file: String,
    },
    SyntaxSliceReport(crate::syntax_slicer::SyntaxSliceResult),
    AutoSpecSynthesized(crate::auto_spec::GoldenSpec),
    AutoSpecRunReport(Vec<crate::auto_spec::SpecExecutionReport>),
    AutoSpecListReport(Vec<crate::auto_spec::GoldenSpec>),
    DriftDnaReport(crate::drift_lock::ArchitecturalDna),
    ComplianceAuditResult(crate::drift_lock::ComplianceAuditReport),
    // --- Superpowers Vibe Coding Responses ---
    McpToolsList(Vec<crate::mcp::McpTool>),
    McpToolCallResult(serde_json::Value),
    TimelineCreated(crate::timeline::TimelineInfo),
    TimelineListReport(Vec<crate::timeline::TimelineInfo>),
    TimelineDiffReport(crate::timeline::TimelineDiff),
    TimelineMergeReport(crate::timeline::TimelineMergeReport),
    TimelineDiscarded { name: String },
    VerificationGateCertificate(crate::verification_gate::VerificationCertificate),
    ShellInitScript(String),
    ShellCrashRecorded { crash_id: String },
    ShellCrashDiagnosis(crate::shell_hook::CrashDiagnosis),
    AmbientVibeReport(Vec<crate::ambient_vibe::VibeWatchEvent>),
    GlanceSynthesizedCode {
        framework: String,
        code: String,
        css: Option<String>,
    },
    AstPatchReport(crate::ast_arbiter::AstPatchReport),
    AstPatchApplied {
        code: String,
    },
    LiveTunnelSessionReport(crate::live_tunnel::LiveTunnelSession),
    MobileTelemetryReport(crate::live_tunnel::MobileTelemetryEvent),
    TddCycleReport(crate::tdd_loop::TddReport),
    MicroSandboxExecutionReport(crate::micro_sandbox::MicroSandboxReport),
    AudioCuePlayed {
        cue: crate::ambient_audio::AudioCueKind,
    },
    VoiceIntentReport(Option<crate::ambient_audio::VoiceDiffIntent>),
    // 12. Hot-Module CDP Live Patching
    CdpPatchResult(crate::cdp_patcher::CdpPatchReport),
    // 13. AST Skeleton Lens & Context Token Budgeter
    SkeletonLensResult(crate::skeleton_lens::SkeletonLensReport),
    // 14. Lakandiwa Triple-Model Consensus Swarm
    LakandiwaSwarmResult(crate::lakandiwa_swarm::SwarmConsensusReport),
    // 15. Instant Database CoW Time Machine
    DbCowSnapshotCreated(crate::db_cow_time_machine::DbSnapshotRecord),
    DbCowSnapshotRestored { bytes_restored: u64 },
    // 16. Supply-Chain & Slopsquatting Hallucination Firewall
    SlopsquattingReport(crate::slopsquatting_firewall::FirewallAuditReport),
    // 17. Zero-Ops Cloud Launchpad & Ephemeral Edge Deployer
    CloudLaunchpadReport(crate::cloud_launchpad::LaunchpadDeploymentReport),
    // 18. Living Architecture Flight Simulator
    FlightSimulatorResult(crate::flight_simulator::FlightSimulatorReport),
    // 19. Sub-Millisecond Predictive Shadow Synthesizer
    ShadowSynthesizerResult(crate::shadow_synthesizer::ShadowSynthesisReport),
    // 20. Universal Offline API Mirage
    ApiMirageResult(crate::api_mirage::MirageExecutionReport),
    // 21. In-Process Chaos Monkey & UI Invariant Fuzzer
    ChaosMonkeyResult(crate::chaos_monkey::ChaosMonkeyReport),
    ChaosTrialResult(crate::chaos_monkey::ChaosTrialResult),
    // 22. Autonomous Night-Shift Swarm Worktree Pipeline
    NightShiftResult(crate::nightshift_pipeline::NightShiftPipelineReport),
    // 23. Kernel-Level Memory-Only Ghost Envs
    VaultSealResult(crate::vault_ghost_envs::GhostVaultSeal),
    VaultAuditResult(crate::vault_ghost_envs::GhostEnvAuditReport),
    // 24. Zero-Drift Polyglot Type Lock
    TypeLockResult(crate::polyglot_typelock::TypeLockSyncReport),
    // 25. Spatial Cockpit Radar & Semantic Zoom
    SpatialRadarResult(crate::spatial_radar::SpatialRadarReport),
    // 26. Click-to-Source CDP Teleport
    CdpTeleportResult(crate::cdp_teleport::TeleportTargetReport),
    // 27. Full-Duplex Voice Flow Co-Pilot
    VoiceFlowResult(crate::voice_flow::VoiceFlowSessionReport),
    // 28. Headless Screenplay & PR Loom Tape
    PrTapeResult(crate::pr_tape::PrTapeReport),
    // 29. Token FinOps & Dynamic Latency Arbitrage
    FinOpsResult(crate::finops_arbitrage::FinOpsReport),
    // 30. Zero-Knowledge Airgap Cloak & PII Sanitizer
    AirgapCloakResult(crate::airgap_cloak::CloakAuditReport),
    AirgapRehydrateResult { rehydrated_text: String },
    // 31. Active SQL Interceptor & Shadow Transaction Jail
    SqlGuardResult(crate::sql_guard::SqlGuardReport),
    // 32. Deterministic Execution Replay & Rewind-Exec
    ExecutionReplayResult(crate::execution_replay::ExecutionTraceReport),
    // 33. Two-Way Visual Canvas & Live CSS/Tailwind Bi-Directional Mirror
    CanvasMutationResult(crate::visual_canvas::CanvasMutationReport),
    // 34. Multi-Repo Swarm & Monorepo Mesh Federator
    MultiRepoFederateResult(crate::multi_repo_federator::FederatedSyncReport),
    // 35. Relational Time-Warp Data Synthesizer
    TimeWarpResult(crate::time_warp_data::TimeWarpReport),
    // 36. Structural Invariant Guardrails & Anti-Spaghetti Linter
    StructuralGuardrailsResult(crate::structural_guardrails::GuardrailReport),
    // 37. Production Crash Auto-Triage & Reproduction Pipeline
    CrashTriageResult(crate::crash_triage::CrashTriageReport),
    // 38. Flaky Test Exterminator & Deterministic Stress Fuzzer
    FlakyDeflakeResult(crate::flaky_exterminator::FlakyAnalysisReport),
    // 39. Associative Neural Context & Infinite Cross-Session Memory
    ContextAnchorResult(crate::neural_context_anchor::ContextAnchorReport),
    ContextAnchorRecorded { id: String },
    // 40. Universal LSP Ghost Daemon Bridge & Inline Prediction
    LspGhostResult(crate::lsp_ghost_bridge::LspGhostReport),
    // 41. Automated Rolling Context Compactor & Semantic Tree Pruner
    RollingCompactResult(crate::rolling_compactor::CompactionReport),
    // 42. Atomic Conventional Git Micro-Commit Mirror
    GitMicroCommitResult(crate::git_micro_commit::MicroCommitReport),
    // 43. Declarative Vibe Recipes & Runbook Engine
    VibeRecipeListResult(Vec<crate::vibe_recipe::VibeRecipe>),
    VibeRecipeRunResult(crate::vibe_recipe::RecipeExecutionReport),
    // 44. Pre-Flight Behavioral Contract Matrix Generator
    BehaviorMatrixResult(crate::behavior_matrix::BehaviorMatrixReport),
    // 45. Live Agent Flight-Graph & Real-Time Task DAG Visualizer
    FlightGraphResult(crate::flight_graph::FlightGraphReport),
    // 46. Tree-sitter PageRank Symbol Graph & Token Density Repo-Map
    RepoMapRankResult(String),
    // 47. Cursor-Style Silent Pre-Flight Shadow Workspace & Speculative Repair
    ShadowPreflightResult(crate::shadow_workspace::PreflightResult),
    // 48. Claude Code-Style Terminal Stream Squeezer & High-Signal Digest
    StreamSqueezeResult(crate::stream_squeezer::SqueezedDigest),
    // 49. Qodo-Style Test Integrity & Anti-Placebo Mutation Testing
    MutationAuditResult(crate::mutation_fuzzer::MutationReport),
    // 50. Bolt.new-Style Visual Click-to-Code DOM Telemetry & Inspector
    DomInspectResult {
        elements: Vec<crate::dom_preview_bridge::DomElement>,
        hierarchy_map: String,
        target_element: Option<crate::dom_preview_bridge::DomElement>,
    },
    // 51. Goose-Style Universal MCP Host Orchestrator & Tool Namespace Hub
    McpOrchestrateResult {
        active_servers: std::collections::HashMap<String, crate::mcp_host_orchestrator::McpServerStatus>,
        tools: Vec<crate::mcp_host_orchestrator::NamespacedMcpTool>,
        tool_output: Option<serde_json::Value>,
    },
    // 52. Augment Code-Style Live Graph Watcher & Incremental In-Memory Index
    LiveGraphSyncResult(crate::live_graph_watcher::LiveGraphSummary),
    // 53. Warp Terminal-Style Shell Panic Interceptor & 1-Key Auto-Repair
    ShellPanicDiagnosisResult(crate::shell_panic_hook::ShellPanicDiagnosis),
    // 54. Copilot Workspace-Style Spec -> Plan -> Diff Task Decomposer
    SpecDecomposeResult(crate::spec_decomposer::SpecDecompositionReport),
    // 55. Continue.dev & Roo Code-Style Dynamic @Context Expander
    DynamicContextExpandResult(crate::dynamic_at_context::ExpandedPromptResult),
    // 56. Devin & Replit-Style Visual DOM Layout Regression Sentry
    VisualRegressionResult(crate::visual_regression_sentry::VisualRegressionReport),
    // 57. Meta SapFix & Qodo-Style Continuous Autonomous Healing Loop
    ContinuousHealResult(crate::continuous_flaky_watchdog::WatchdogReport),
    // 58. Windsurf Cascade & Supermaven Next-Edit Anticipator
    AmbientPredictResult(crate::ambient_predictor::PredictionBatchReport),
    // 59. Bolt.new & Devin Bidirectional DevTools Click-to-Source Sync
    CdpTweakSyncResult(crate::cdp_tweak_mirror::TweakSyncReport),
    // 60. Continue.dev & Roo Code Composable Modes & Live Docs Harvester
    PromptModeHarvestResult(crate::prompt_mode_docs_harvester::ModeHarvesterReport),
    // 61. Replit Agent & WebContainers Zero-Config Ephemeral Stack Sandbox
    EphemeralSandboxResult(crate::ephemeral_stack_sandbox::SandboxReport),
    // 62. Qodo & Meta SapFix Anti-Placebo Mutation Testing Gatekeeper
    AntiPlaceboAuditResult(crate::anti_placebo_gatekeeper::AntiPlaceboReport),
    // 63. Circular Loop Circuit Breaker & Anti-Thrashing Gate
    CircuitBreakerResult(crate::circular_circuit_breaker::CircuitBreakerReport),
    // 64. Autonomous AppSec Sentinel & Pre-Apply Vulnerability Gate
    AppSecAuditResult(crate::appsec_sentinel::AppSecReport),
    // 65. Cognitive Walkthrough & Invariant Diff Explainer
    CognitiveWalkthroughResult(crate::cognitive_walkthrough::WalkthroughReport),
    // 66. Click-to-Logic DevTools Teleport & Reactive State Sync
    LogicTeleportResult(crate::logic_teleport_mirror::LogicTeleportReport),
    // 67. Instant Relational Proxy API & Webhook Replay Fabric
    ProxyApiReplayResult(crate::relational_webhook_replayer::ProxyReplayReport),
    // 68. Embedded Visual Live-Preview Sidecar
    LivePreviewResult {
        port: u16,
        base_url: String,
        status: String,
    },
    // 69. Multimodal Vision Ingestion & Clipboard Capture
    MultimodalVisionResult(crate::multimodal_vision::MultimodalPromptPayload),
    // 70. One-Click Public Share & Instant Tunneling
    ShareTunnelResult(crate::share_tunnel::ShareTunnelSession),
    // 71. BaaS Auto-Graduation ("Proxy-to-Real")
    BaasGraduationResult(crate::baas_graduate::BaasGraduationReport),
    // 72. Vibe-to-Spec Intent Expander
    VibeIntentExpandResult(crate::vibe_intent_expander::ExpandedVibeSpec),
    // 73. Invisible Dependency & Package Auto-Healing
    AutoDependencyHealResult(crate::auto_dependency_healer::DependencyHealingReport),
    // 74. Embedded Webview HUD & Live Canvas Sidecar
    VisualCanvasHudResult(crate::visual_canvas_hud::CanvasHudReport),
    // 75. Zero-Config 1-Click Public Edge Deployer
    EdgeDeployResult(crate::edge_deployer::EdgeDeployReport),
    // 76. Visual Screenshot Annotation & Clipboard Xerox Engine
    VisualAnnotateResult(crate::visual_annotation::VisualAnnotationReport),
    // 77. Collaborative Real-Time Multiplayer Vibe Swarm
    MultiplayerSwarmResult(crate::multiplayer_swarm::MultiplayerSessionReport),
    // 78. Universal Companion Editor & LSP Sidecar Bridge
    CompanionBridgeResult(crate::companion_bridge::CompanionBridgeConfigReport),
    // 79. Instant Monetization & Auth Fabric
    SaasScaffoldResult(crate::saas_monetization::SaasScaffoldReport),
    SaasWebhookVerifyResult(crate::saas_monetization::WebhookVerificationResult),
    // 80. Full-Duplex Ambient Conversational Voice Loop
    ContinuousVoiceResult(crate::continuous_voice::VoiceSessionReport),
    // 81. Bi-Directional Figma & Design Token Synchronization
    FigmaSyncResult(crate::figma_bridge::FigmaSyncReport),
    FigmaExportResult(crate::figma_bridge::VectorCanvasExportReport),
    // 82. Autonomous Production Database Shadow Simulator & Load Tester
    ShadowDbStressResult(crate::shadow_db_stress::ShadowDbStressReport),
    // 83. Viral Social Graph & Dynamic OpenGraph Engine
    ViralOgResult(crate::viral_social_og::ViralOgReport),
    // 84. Instant Mobile QR Teleport & PWA Matrix
    MobileQrTeleportResult(crate::mobile_qr_teleport::QrDisplayReport),
    // 85. Live Production Telemetry Ingest & Auto-Hotfixer
    ProductionHotfixResult(crate::production_hotfix_sentinel::HotfixReproductionReport),
    // 86. AI Semantic Cost Gateway & Model Arbitrage
    LlmCostResult(crate::llm_cost_gateway::LlmCostReport),
    // 87. Zero-Cookie Privacy Funnel Analytics
    PrivacyFunnelResult(crate::privacy_funnel_analytics::FunnelReport),
    PrivacyAnalyticsScaffoldResult(crate::privacy_funnel_analytics::AnalyticsScaffoldReport),
    // 88. Rails Intelligence Engine
    RailsDetectResult(crate::rails_engine::RailsAppInfo),
    RailsLintMigrationResult(crate::rails_engine::MigrationSafetyReport),
    RailsScaffoldResult(crate::rails_engine::RailsScaffoldResult),
    RailsAuditNPlusOneResult(crate::rails_engine::NPlusOneReport),
    RailsParseRoutesResult(Vec<crate::rails_engine::ParsedRoute>),
    // 89. Persistent Project Coordinator
    ProjectSnapshotResult(crate::project_coordinator::ProjectCoordinatorSnapshot),
    ProjectTaskResult(Option<crate::project_coordinator::ProjectTask>),
    ProjectTasksListResult(Vec<crate::project_coordinator::ProjectTask>),
    ProjectAdrResult(crate::project_coordinator::AdrRecord),
    ProjectAdrsListResult(Vec<crate::project_coordinator::AdrRecord>),
    // 90. Tiered Rules Auto-Engine
    RulesEngineResult(crate::tiered_rules_engine::EvaluatedRuleset),
    // 91. Ticket-to-PR Autopilot
    AutopilotResult(crate::autopilot_pipeline::AutopilotReport),
    // 92. Agent Decision Explainer & ADR Generator
    ExplainResult(crate::decision_explainer::DecisionExplanationReport),
    // 93. Merkle Tree Collaborative Codebase Index
    SmartIndexSnapshotResult(crate::merkle_smart_index::MerkleCodebaseSnapshot),
    SmartIndexDiffResult(crate::merkle_smart_index::MerkleDiffReport),
    // 94. PR / Deployment Health Monitor
    RolloutWatchResult(crate::rollout_health_watch::RolloutWatchReport),
    // 95. AI-PR Security Audit
    PrAuditResult(crate::ai_pr_security_audit::PrSecurityReport),
    // 96. Ephemeral Cloud Preview Deployment
    PreviewCloudResult(crate::preview_cloud_deployer::PreviewDeploymentReport),
    // 97. Multi-Dev Real-Time Collaboration
    CollabSessionResult(crate::multi_dev_collab::CollabSessionState),
    CollabConflictResult(Vec<crate::multi_dev_collab::CollabConflictWarning>),
    // 98. Prompt A/B Engineering Workspace
    PromptLabResult(crate::prompt_lab_workspace::PromptLabReport),
    // 99. Framework Language Intelligence Packs
    LangPackResult(crate::language_intelligence_pack::FrameworkDiagnosisReport),
    // 100. React Native & Flutter Mobile Dev Intelligence
    NativeMobileDetectResult(crate::native_mobile_matrix::MobileEnvironmentReport),
    NativeMobileCrashResult(crate::native_mobile_matrix::MobileCrashDiagnosis),
    // 101. Session Cost Budget Envelope & Hard Cap
    BudgetStatusResult(crate::session_budget_envelope::BudgetStatusReport),
    // 102. VS Code Extension Bridge to hgbd IPC
    VsCodeScaffoldResult(crate::vscode_extension_bridge::VsCodeExtensionScaffoldReport),
    // 103. Headless CI/CD & Unix Pipe Streamer
    CiResult(crate::ci_streamer::CiExecutionSummary),
    // 104. Interactive Plan Mode & Blueprint Approver
    PlanResult(crate::plan_mode::ExecutionPlan),
    // 105. Universal Issue Ingestor
    TicketResult(crate::ticket_ingest::ParsedTicketContext),
    // 106. Persistent Project Memory & Context Profiles
    ProfileResult(crate::profile_manager::ProjectProfile),
    // 107. Automated Git Pre-Commit / Pre-Push Security Guardrails
    HookInstallResult(crate::git_hook_guard::HookInstallReport),
    HookRunResult(crate::git_hook_guard::HookScanResult),
    // 108. Style Guide & Architectural DNA Harvester
    ConventionsResult(crate::conventions_harvester::ConventionsDna),
    // 109. Parallel Multi-Session Autopilot Worktree Swarm
    QueueResult(crate::worktree_queue::WorktreeQueueReport),
    // 110. Agentic PR Code Reviewer & Inline Diff Commenter
    ReviewResult(crate::agentic_reviewer::PrReviewReport),
    // 111. Autonomous SWE-Bench & Coding Rigor Harness
    BenchmarkResult(crate::swe_bench_harness::BenchmarkRunReport),
    // 112. 90-Second MVP Full-Stack Synthesizer
    QuickstartResult(crate::quickstart_synthesizer::QuickstartReport),
    // 113. Decentralized Community Agent Fleet & Plugin Marketplace
    RegistrySearchResult(crate::agent_registry::RegistrySearchReport),
    RegistryInstallResult(crate::agent_registry::AgentPluginManifest),
    // 114. Blake3 Cryptographic AI Code Authorship Ledger
    ProvenanceResult(crate::provenance_ledger::AuthorshipAuditReport),
    // 115. Encrypted Remote Daemon Tunnel & Cockpit Steering
    RemoteTunnelResult(crate::remote_tunnel::RemoteTunnelReport),
    // 116. Unified Observation Bus
    ObserveResult(crate::observation_bus::ObservationStreamReport),
    // 117. Zero-Config Managed Full-Stack Preset Fabric
    StackResult(crate::stack_preset_fabric::StackWireupReport),
    // 118. Recursive Self-Evolution & Autonomous DPO Distillation Engine
    SelfEvolutionResult(crate::self_evolution_engine::SelfEvolutionReport),
    // 119. OS-Level Desktop Computer-Use & Multi-Modal Window Sentry
    DesktopInspectResult(crate::desktop_computer_use::DesktopInspectionReport),
    DesktopActionResult(crate::desktop_computer_use::DesktopActionResult),
    // 120. Formal Verification & SMT Solver Proof Engine
    FormalVerifyResult(crate::formal_verification_engine::FormalVerificationReport),
    // 121. Enterprise Distributed Monorepo Hypergraph & Build Cache
    MonorepoAnalyzeResult(crate::monorepo_hypergraph::MonorepoHypergraphReport),
    MonorepoBlastRadiusResult(crate::monorepo_hypergraph::BlastRadiusReport),
    // 122. Embedded Firmware, Microcontroller & HDL Lab
    EmbeddedCheckResult(crate::embedded_firmware_lab::EmbeddedCheckReport),
    // 123. Native App Store Release & Fastlane Orchestrator
    StoreReleaseResult(crate::store_release_orchestrator::StoreReleaseReport),
    // 124. Local Neural Speech Synthesis Engine
    SpeechSynthesizeResult(crate::speech_synthesis_engine::SynthesisReport),
    SpeechListVoicesResult(Vec<crate::speech_synthesis_engine::VoiceProfile>),
    // 125. Interactive Visual WYSIWYG Web Canvas Studio
    StudioStartResult(crate::visual_canvas_studio::VisualStudioSessionReport),
    StudioApplyPatchResult(String),
    // 126. Hybrid Dual-Brain Orchestration Engine
    HybridExecuteResult(crate::hybrid_orchestrator::HybridExecutionReport),
    HybridScorecardResult(crate::hybrid_orchestrator::PerformanceScorecard),
    // 127. Local Ollama Inference Routing Pipeline
    OllamaRouteResult(crate::ollama_inference_router::OllamaRouteExecutionReport),
    // 128. Dynatune Hardware Sentry & Kernel Synergy
    DynatuneMetricsResult(crate::dynatune_synergy::HardwareSafeguardReport),
    // 129. Automated Masterclass CI Pipeline
    MasterclassGenResult(crate::masterclass_pipeline::MasterclassGenerationReport),
    // 130. Wasm-Kernel Plugin System
    WasmPluginResult(serde_json::Value),
    // 131. Dual-Layer Sandbox Execution
    DualLayerSandboxResult(crate::dual_layer_sandbox::DualLayerExecutionReport),
    // 132. Semantic Query Cache
    SemanticCacheStatusResult(String),
    // 133. Bare-Metal Kernel & Dynatune Performance Bridge
    BareMetalStatusResult(String),
    BareMetalCommandResult(String),
    // 134. Stateful WebAssembly Distributed Sync
    WasmDistributedMigrateResult(crate::wasm_distributed_sync::WasmMigrationReceipt),
    // 135. Autonomous Vibe Coding Agent Loop
    VibeAutonomousCycleResult(crate::vibe_autonomous_loop::VibeCycleReport),
    // 136. Zero-Copy WASM Execution Hot-Pool
    WasmPoolStatusResult(crate::wasm_hot_pool::WasmHotPoolStatus),
    WasmPoolExecResult(crate::wasm_hot_pool::WasmHotExecReport),
    WasmPoolPrewarmResult(Vec<crate::wasm_hot_pool::ModulePrewarmReport>),
    // 137. Adaptive Power-Aware Scheduler (Ollama + Dynatune)
    PowerSchedulerStatusResult(crate::power_scheduler::PowerSchedulerStatus),
    PowerScheduleTaskResult(crate::power_scheduler::ScheduledInferenceConfig),
    // 138. Unified Distributed Event Bus
    EventBusStatusResult(crate::event_bus::EventBusStatus),
    PublishEventResult { receivers: usize },
    // Superpower 1: Native Ollama Integration & Hardware-Aware Routing
    HardwareRouterStatusResult(crate::hardware_aware_router::HardwareRouterStatus),
    HardwareRouterDecisionResult(crate::hardware_aware_router::HardwareRoutingDecision),
    // Superpower 2: Distributed MicroVM Swarms via Firecracker & WASM
    MicroVmSwarmExecResult(crate::microvm_swarm::IsolatedExecutionReport),
    MicroVmSwarmStatusResult(crate::microvm_swarm::MicroVmSwarmStatus),
    // Superpower 3: Unified MCP Mesh Network
    McpMeshStatusResult(String),
    McpMeshSyncResult(String),
    McpMeshCallResult(String),
    // Superpower 4: Autonomous Self-Patching & Continuous Learning Loop
    SelfPatchStatusResult(crate::autonomous_self_patcher::SelfPatchStatusReport),
    SelfPatchTriggerResult(crate::autonomous_self_patcher::SelfPatchRecord),
    // Elite Superpower 1: Distributed Vector & Event Streaming
    VectorStreamQueryResult(String),
    VectorStreamUpsertResult(String),
    VectorStreamStatusResult(String),
    // Elite Superpower 2: Autonomous Self-Healing Compilation Loops
    SelfHealingCompileResult(crate::compiler_interceptor::SelfHealingReport),
    SelfHealingStatusResult(String),
    // Elite Superpower 3: JIT GPU/NPU Offloading via Dynatune Integration
    JitAllocBoostResult(String),
    JitAllocRelaxResult(String),
    JitAllocStatusResult(crate::jit_resource_allocator::JitAllocationStatus),
    // Elite Superpower 4: Zero-Copy WASM Shared Memory Pipelines
    WasmShmBenchResult(crate::wasm_shared_memory::WasmShmBenchReport),
    WasmShmStatusResult(crate::wasm_shared_memory::WasmShmStatus),
    // Pillar 1: Neural Coprocessor & Local Model Hot-Swapping
    CoprocessorRouteResult(crate::neural_coprocessor::RoutingDecision),
    CoprocessorStatusResult(crate::neural_coprocessor::CoprocessorStatus),
    // Pillar 2: Zero-Copy POSIX Shared Memory Ring Buffer
    ShmRingPushResult(usize),
    ShmRingPopResult(String),
    ShmRingBenchResult(String),
    ShmRingStatusResult(String),
    // Pillar 3: Self-Healing Autonomous Daemon Loops
    DaemonSelfHealResult(String),
    DaemonSelfHealStatusResult(String),
    // Pillar 4: Autonomous Self-Healing Agent Loops (Watchdog & Self-Correction)
    WatchdogStatus(crate::autonomous_watchdog::WatchdogStatusReport),
    WatchdogSnapshots(Vec<crate::autonomous_watchdog::AgentContextSnapshot>),
    AutonomousHealResult(serde_json::Value),
    // Pillar 4: Native Self-Healing Autonomous Daemon Loops (Chapter 8)
    NativeSelfHealResult(String),
    // Pillar 2: Distributed MicroVM Mesh & WASM Swarm Federation
    SwarmStatus(crate::p2p_swarm_federation::SwarmFederationStatusReport),
    SwarmPeers(Vec<crate::p2p_swarm_federation::WorkerNodeAdvertisement>),
    SwarmTaskResult(crate::p2p_swarm_federation::SwarmFederationResult),
    // Pillar 4: Distributed P2P Swarm Mesh
    SwarmMeshDelegateResult(String),
    SwarmMeshSyncResult(String),
    SwarmMeshStatusResult(String),
    // --- Superpower 1: Zero-Overhead SHM-IPC Transport ---
    ShmIpcBenchResult(String),
    // --- Superpower 2: Autonomous Multi-Agent Swarm Orchestration ---
    ActorSwarmExecuteResult(String),
    ActorSwarmStatusResult(String),
    // --- Superpower 3: Distributed Edge-to-Cloud State Synchronization ---
    CrdtSyncExportResult(String),
    CrdtSyncMergeResult(String),
    CrdtSyncStatusResult(String),
    // --- Superpower 4: Hardware-Aware Dynamic CPU Governor Integration ---
    GovernorBoostResult(String),
    GovernorRelaxResult(String),
    GovernorStatusResult(String),
    // --- Pillar 1: Hardware Telemetry Optimizer ---
    HardwareOptimizeStatusResult(crate::hardware_telemetry_optimizer::HardwareOptimizationTelemetry),
    HardwareOptimizeBoostResult(String),
    HardwareOptimizeRelaxResult(String),
    // --- Pillar 2: Ollama Speculative Orchestrator ---
    OllamaSpeculativeResult(crate::ollama_speculative_orchestrator::OllamaSpeculativeTelemetry),
    OllamaTaskSplitResult(crate::ollama_speculative_orchestrator::OllamaRoutingDecision),
    // --- Pillar 3: WebAssembly Plugin Marketplace ---
    WasmSkillListResult(Vec<crate::wasm_skill_marketplace::WasmSkillInfo>),
    WasmSkillHotLoadResult(String),
    WasmSkillExecResult(String),
    // --- Pillar 4: Ephemeral Code Execution Sandboxes ---
    MicrovmEphemeralResult(crate::microvm_sandbox_executor::EphemeralExecResult),
    // --- Three-Pillar Expansion ---
    // Pillar 1: Hybrid Kernel-Level Acceleration
    HybridKernelStatusResult(crate::hybrid_kernel_accelerator::HybridKernelTelemetry),
    HybridKernelBoostResult(String),
    HybridKernelRelaxResult(String),
    // Pillar 2: Distributed P2P WASM Mesh Networking
    WasmMeshStatusResult(Vec<crate::wasm_mesh_network::WasmMeshNode>),
    WasmMeshPackagePublishResult(crate::wasm_mesh_network::WasmMeshPackage),
    WasmMeshExecuteResult(crate::wasm_mesh_network::WasmMeshExecutionResult),
    // Pillar 3: Proactive Autonomous Feedback Loops
    VibeWatcherStatusResult(String),
    VibeWatcherTriggerResult(String),
    VibeWatcherHistoryResult(String),
    // Superpower 1: Sibling Ollama Pipeline & Local Mutation Vector Cache
    SiblingOllamaStatusResult(crate::ollama_sibling_accelerator::SiblingOllamaMetadata),
    SiblingOllamaSyncResult(crate::ollama_sibling_accelerator::VectorSyncReport),
    SiblingOllamaQueryResult(Vec<crate::ollama_sibling_accelerator::MutationVectorMatch>),
    // Strategic Upgrade 1: Native Hardware Synergy with Local AI Runtimes
    HardwareSynergyStatusResult(hardware_runtime_synergy::HardwareRuntimeTelemetry),
    HardwareSynergyEvaluateResult(hardware_runtime_synergy::WorkloadGovernorDecision),
    // Strategic Upgrade 2: Distributed MicroVM Swarms & Agent Mesh via Firecracker & WASM
    AgentMeshSubmitResult(String),
    AgentMeshStatusResult(String),
    AgentMeshWorkersResult(String),
    // Strategic Upgrade 3: Advanced Vector Memory & Long-Horizon Self-Correction
    EpisodicMemoryStoreResult(String),
    EpisodicMemoryQueryResult(String),
    EpisodicMemoryStatusResult(String),
    // Strategic Upgrade 4: Universal Model Context Protocol (MCP) Hot-Reloading
    McpHotReloadScanResult(String),
    McpHotReloadAddResult(String),
    McpHotReloadStatusResult(String),

    // Hyper-Execution Engine Strategic Upgrades:
    // Upgrade 1: Native eBPF & Kernel-Level Telemetry
    EbpfTelemetryStatusResult(crate::ebpf_telemetry_probe::EbpfTelemetryReport),
    EbpfGovernorBoostResult(String),
    EbpfGovernorRelaxResult(String),

    // Upgrade 2: Distributed Raft Vector & State Mesh
    RaftMeshStatusResult(String),
    RaftMeshProposeResult(String),
    RaftMeshAddNodeResult(String),

    // Upgrade 3: Ephemeral GPU-Accelerated WASM Sandboxing & WASI-NN
    WasiNnStatusResult(crate::wasm_gpu_wasi_nn::WasiNnStatusReport),
    WasiNnExecResult(crate::wasm_gpu_wasi_nn::WasiNnExecutionResult),

    // Upgrade 4: Autonomous Loop Self-Healing & Genetic Patching
    GeneticMutateStatusResult(String),
    GeneticMutateTriggerResult(String),

    // Upgrade 5: Zero-Copy IPC Daemon Communication
    ZeroCopyIpcStatusResult(String),
    ZeroCopyIpcBenchResult(String),

    // Strategic Upgrade 1: Unified Shared-Memory IPC & WASM Linear Memory Bridge
    UnifiedShmWasmStatusResult(String),
    UnifiedShmWasmBenchResult(String),

    // Strategic Upgrade 2: Native Multi-Modal MCP Streaming & Dynamic Tool Hot-Swapping
    DynamicToolHotswapCompileResult(String),
    DynamicToolHotswapStatusResult(String),

    // Strategic Upgrade 3: Hardware-Aware Autonomous Throttling (Integrating dynatune)
    DynatuneThrottleStatusResult(crate::dynatune_ffi_throttler::HardwareThrottleReport),

    // Strategic Upgrade 4: Distributed Edge-to-Cloud Vector Mesh (hgb-storage)
    CrdtMeshStatusResult(String),
    CrdtMeshSyncCloudflareResult(String),
    CrdtMeshAddVectorResult(String),

    // Strategic Upgrade 5: Autonomous "Self-Healing" Vibe Loops (hgb-nextgen)
    SelfHealingVibeStatusResult(String),
    SelfHealingVibeTriggerResult(String),

    // Frictionless Vibe Prompting & Hardware Governor
    VibePromptResult(crate::vibe_prompt_runner::VibePromptResult),
    VibeGovernorStatusResult(crate::vibe_hardware_governor::VibeThermalState),

    // Pillar 3: Zero-Copy Shared-Memory Ring Buffer Negotiation & Streaming
    ShmRingNegotiated {
        ring_name: String,
        ring_path: String,
        capacity: usize,
    },
    ShmStreamCompleted {
        total_tokens: usize,
        duration_ms: u64,
    },
    ShmTaskResult(crate::shm_ring_channel::ShmTaskExecutionReport),

    // Vector 2: Universal WASM Plugin Hot-Reloading
    WasmHotReloadStatusResult(serde_json::Value),
    TriggerWasmReloadResult(serde_json::Value),

    // Pillar 2: Multi-Tier Execution Sandbox
    MultiTierSandboxResult(crate::multi_tier_sandbox::SandboxExecutionOutcome),

    // Pillar 2: Distributed MicroVM Orchestration (firecracker-microvm/firecracker)
    FirecrackerProvisionResult(FirecrackerProvisionReport),
    FirecrackerExecResult(FirecrackerExecReport),
    FirecrackerTeardownResult(FirecrackerTeardownReport),

    /// Google Antigravity declarative workflow execution result
    AgyManifestResult {
        preflight: crate::antigravity_cli_bridge::ManifestPreExecutionReport,
        agent_output: String,
        turns_taken: usize,
        duration_ms: u64,
        steps_count: usize,
        heal_recovery: Option<crate::antigravity_cli_bridge::HealMiddlewareReport>,
        otel_event_id: String,
    },
    /// Accepted detached background Antigravity daemon workflow
    AgyJobAccepted {
        job_id: String,
        status: String,
    },
    /// Status list of background Antigravity daemon workflows
    AgyJobReport(Vec<crate::antigravity_cli_bridge::AgyBackgroundJobStatus>),
    /// eBPF syscall sandbox policy update & verification receipt
    EbpfPolicyReport(crate::ebpf_syscall_sandbox::EbpfPolicyUpdateReport),
    /// eBPF sandbox counters and recent ringbuf event tail
    EbpfEventsReport {
        counters: crate::ebpf_syscall_sandbox::EbpfSandboxCounters,
        events: Vec<crate::ebpf_syscall_sandbox::EbpfRingEventDto>,
    },
    /// Complete host Dynatune hardware telemetry sample
    HardwareCompleteTelemetryResult(crate::dynatune_bridge::CompleteHardwareTelemetry),
    /// Stale `(deleted)` `libhgb_mojo*.so` mappings from `/proc/<pid>/maps`
    DeletedMojoMapsResult {
        pid: u32,
        deleted_mappings: Vec<String>,
    },
    // --- Hagibis v3.0 Streaming & Cancellation Protocol ---
    /// Individual multiplexed stream frame for an active `StreamPromptV3` request
    StreamChunkV3 {
        request_id: String,
        seq: u64,
        channel: StreamChannelV3,
        payload: String,
    },
    /// Terminal frame concluding a `StreamPromptV3` stream
    StreamEndV3 {
        request_id: String,
        tokens_used: usize,
        duration_ms: u64,
        cancelled: bool,
        audit_head_blake3: Option<String>,
    },
    /// Acknowledgement for `CancelRequestV3`
    CancelAckV3 {
        target_request_id: String,
        cancelled: bool,
        elapsed_us: u64,
    },
}

/// Logical channel multiplexing streaming v3 responses over UDS
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum StreamChannelV3 {
    Token,
    Thought,
    Stdout,
    Stderr,
    Telemetry,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FirecrackerProvisionReport {
    pub vm_id: String,
    pub status: String,
    pub backend: String,
    pub socket_path: String,
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FirecrackerExecReport {
    pub vm_id: String,
    pub backend: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub duration_ms: u64,
    pub duration_us: u64,
    pub memory_consumed_mb: u32,
    pub success: bool,
    pub timed_out: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FirecrackerTeardownReport {
    pub vm_id: String,
    pub success: bool,
    pub message: String,
}

#[path = "hardware_runtime_synergy.rs"]
pub mod hardware_runtime_synergy;
pub use hardware_runtime_synergy::{
    HardwareRuntimeSynergy, HardwareRuntimeTelemetry, HardwareWorkloadTier,
    WorkloadGovernorDecision, HEADROOM_CRITICAL_C, HEADROOM_WARM_C, HEADROOM_COOL_C,
    LATENCY_OVERLOAD_THRESHOLD_MS, THERMAL_OVERLOAD_TEMP_C,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub uptime_secs: u64,
    pub active_models: Vec<String>,
    pub memory_rss_mb: f64,
    pub active_peers: usize,
    pub socket_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorPillar {
    pub name: String,
    pub status: String,
    pub message: String,
}
