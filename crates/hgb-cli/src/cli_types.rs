//! Extracted clap CLI type definitions (Phase 2 monolith modularization).

use std::path::PathBuf;
use clap::{Parser, Subcommand};
use crate::{claude_code_setup, setup_ide};

#[derive(Parser)]
#[command(
    name = "hgb",
    bin_name = "hgb",
    version,
    about = "🪽 Hagibis (hgb): Sub-Millisecond Microkernel & Swarm Engine in Systems-Grade Rust",
    long_about = "🪽 Hagibis (hgb) — The Sub-Millisecond Microkernel Swarm Engine in Systems-Grade Rust.\nRunning without arguments launches the AGY Chat Canvas & Interactive Cockpit."
)]
pub(crate) struct Cli {
    /// Launch classic line-by-line scrolling terminal REPL instead of AGY Chat Canvas
    #[arg(long, global = true)]
    pub(crate) classic: bool,

    /// Resume the latest saved Cockpit session
    #[arg(long, global = true)]
    pub(crate) resume: bool,

    /// Humanize agent responses, compiler traces, and telemetry output
    #[arg(long, global = true)]
    pub(crate) human: bool,

    #[command(subcommand)]
    pub(crate) command: Option<Commands>,
}

#[derive(Subcommand, Debug, Clone)]
pub enum MeshSubcommand {
    /// Run a lightweight remote compute worker for non-PII Cognitive OS offload
    Worker {
        #[arg(long, default_value = "127.0.0.1:9455")]
        listen: String,
        #[arg(long)]
        gpu: bool,
        #[arg(long, default_value_t = 0)]
        vram_mb: u64,
        #[arg(long)]
        token: String,
        #[arg(long)]
        worker_id: Option<String>,
    },
    /// Pair this control host with a remote Hagibis mesh worker
    Pair {
        peer_addr: String,
        #[arg(long)]
        token: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ToolSubcommand {
    /// Safely validate, fuzz-probe, and onboard an OpenAPI/JSON tool spec into Procedural Memory
    Onboard {
        spec_path: PathBuf,
        #[arg(long)]
        db_path: Option<PathBuf>,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum BrowserSubcommand {
    /// Show live Hagibis-Firefox bridge socket, service, and Native Messaging install status
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Send a low-latency framed ping over AF_UNIX to the live bridge daemon
    Ping {
        #[arg(long)]
        json: bool,
    },
    /// Install the Firefox Native Messaging host wrapper & manifest (standard + Snap)
    Install,
    /// Publish a topic/payload command to the live Hagibis-Firefox IPC bus
    Send {
        #[arg(long)]
        topic: String,
        #[arg(long, default_value = "{}")]
        payload: String,
        #[arg(long)]
        json: bool,
    },
    /// Manage the hgb-firefox-bridge.service systemd user unit
    Service {
        #[arg(value_parser = ["start", "stop", "restart", "status"])]
        action: String,
    },
    /// Show optional Blood Browser headless backend detection, capabilities, TLS notice, and MCP config
    BloodStatus {
        #[arg(long)]
        json: bool,
    },
    /// Fetch a public URL as token-budgeted Markdown using auto-detected Blood Browser or HTTP fallback
    Fetch {
        url: String,
        #[arg(long, default_value = "auto")]
        backend: String,
        #[arg(long, default_value_t = 1500)]
        max_tokens: usize,
        #[arg(long)]
        json: bool,
    },
    /// Capture a PNG screenshot via optional Blood Browser (PathJail-contained output)
    Screenshot {
        url: String,
        out: PathBuf,
        #[arg(long, default_value_t = 12)]
        timeout_secs: u64,
        #[arg(long)]
        json: bool,
    },
    /// Export a PDF via optional Blood Browser (PathJail-contained output)
    Pdf {
        url: String,
        out: PathBuf,
        #[arg(long, default_value_t = 12)]
        timeout_secs: u64,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ApexSubcommand {
    /// Show active Sovereign Apex Governance policy, directive BLAKE3 & truthful host ExecutionMode summary
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Compile an Apex-governed payload with enterprise headers and untrusted-input isolation
    Compile {
        task: String,
        #[arg(long)]
        untrusted_input: Option<String>,
        #[arg(long)]
        tenant_id: Option<String>,
        #[arg(long)]
        correlation_id: Option<String>,
        #[arg(long, default_value = "office365")]
        bus_source: String,
        #[arg(long)]
        schema_id: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Validate subordinate node output for determinism, context integrity, WASM-outbox JSON & exceptions
    Validate {
        #[arg(long)]
        output: Option<String>,
        #[arg(long)]
        file: Option<PathBuf>,
        #[arg(long)]
        tenant_id: Option<String>,
        #[arg(long)]
        correlation_id: Option<String>,
        #[arg(long)]
        bus_source: Option<String>,
        #[arg(long)]
        schema_id: Option<String>,
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        require_wasm_outbox: bool,
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum EvalSubcommand {
    /// Run the locked BLAKE3 multi-domain benchmark harness
    Run {
        /// Domain filter: all|coding|logic|sysops|tools|planning|safety
        #[arg(long, default_value = "all")]
        domain: String,
        /// Optional path to candidate adapter eval response JSON
        #[arg(long)]
        candidate_adapter: Option<PathBuf>,
        /// Record this run as the active promotion baseline if approved
        #[arg(long)]
        baseline: bool,
        /// Enforce automated promotion gate against latest baseline
        #[arg(long)]
        promote: bool,
        /// Emit structured JSON report
        #[arg(long)]
        json: bool,
        /// Optional override path to SQLite trajectory ledger
        #[arg(long)]
        db_path: Option<PathBuf>,
    },
    /// Show recent persisted Cognitive OS evaluation runs
    History {
        #[arg(long, default_value_t = 20)]
        limit: usize,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        db_path: Option<PathBuf>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum ModelSubcommand {
    /// Switch resident daemon's active model
    Switch {
        /// Target model name (e.g. gemini-3.8-flash, gpt-6.2-astra, ollama/qwen2.5-coder:1.5b)
        name: String,
    },
    /// List autodetected local & frontier LLM models
    List {
        /// Include all new frontier LLM catalogs even before API keys are configured
        #[arg(long)]
        all: bool,
    },
    /// Force a live refresh of local runtimes and frontier serving AI models
    Refresh {
        /// Include all frontier LLM catalogs even before API keys are configured
        #[arg(long)]
        all: bool,
    },
    /// Display currently active model
    Current,
}

#[derive(Subcommand, Debug, Clone)]
pub enum EnterpriseSubcommand {
    /// Show current Hagibis edition (Community vs. Enterprise) and entitlement status
    Status,
    /// Activate Enterprise edition with a license token (saves to .hgb/enterprise.lic)
    Activate {
        /// Cryptographic license token string (e.g. HGB-ENT-...)
        token: String,
    },
    /// Issue a new cryptographic enterprise license token
    Issue {
        /// Tenant identifier (e.g. contoso-production)
        #[arg(long, default_value = "default-enterprise-tenant")]
        tenant_id: String,
        /// Organization or company name
        #[arg(long, default_value = "Enterprise Client")]
        org: String,
        /// Number of authorized developer seats
        #[arg(long, default_value_t = 100)]
        seats: u32,
        /// Validity period in days
        #[arg(long, default_value_t = 365)]
        days: i64,
        /// Automatically save and activate this license in .hgb/enterprise.lic
        #[arg(long)]
        save: bool,
    },
    /// Export SOC2 / ISO 27001 append-only cryptographic audit records
    Audit {
        /// Export format: json or csv
        #[arg(long, default_value = "json")]
        format: String,
    },
    /// Generate a Microsoft 365 MCP configuration (.hgb/mcp.microsoft.json)
    McpConfig {
        /// Optional tenant ID
        #[arg(long)]
        tenant_id: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum DaemonCliSubcommand {
    /// Inspect daemon status, uptime, and ambient background service health
    Status,
    /// Read overnight dream journal (.hgb/dream_journal.json)
    Journal,
    /// Install systemd user service unit (~/.config/systemd/user/hgbd.service)
    InstallService,
}

#[derive(Subcommand, Debug, Clone)]
pub enum CheckpointSubcommand {
    /// List all recorded workspace checkpoints
    List,
    /// Create a new checkpoint snapshot
    Create {
        /// Label or description for the checkpoint
        label: String,
    },
    /// Roll back to a specific checkpoint ID
    Rewind {
        /// Target checkpoint ID
        id: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum StyleSubcommand {
    /// Record accepted style pattern or rejected anti-pattern
    Learn {
        /// Code snippet or pattern to record
        #[arg(short, long)]
        snippet: String,
        /// Mark snippet as accepted style pattern
        #[arg(long, conflicts_with = "reject")]
        accept: bool,
        /// Mark snippet as rejected anti-pattern
        #[arg(long, conflicts_with = "accept")]
        reject: bool,
    },
    /// View learned style guidelines
    View,
}

#[derive(Subcommand, Debug, Clone)]
pub enum ClaudeSubcommand {
    /// Configure Claude Code workspace (.mcp.json, .claude/settings.json, CLAUDE.md)
    Setup {
        /// Base workspace directory (defaults to current directory)
        #[arg(short, long)]
        path: Option<PathBuf>,

        /// Hagibis control-plane base HTTP URL (default: http://127.0.0.1:8085)
        #[arg(long, default_value = claude_code_setup::DEFAULT_CONTROL_PLANE_URL)]
        control_url: String,

        /// Hagibis MCP SSE/HTTP URL registered in .mcp.json (default: http://127.0.0.1:8083/mcp)
        #[arg(long, default_value = claude_code_setup::DEFAULT_CLAUDE_MCP_URL)]
        mcp_url: String,
    },

    /// Ask a conversational diagnostic question against live hgbd telemetry & workspace artifacts
    Ask {
        /// Natural-language diagnostic query
        #[arg(required = true, num_args = 1..)]
        query: Vec<String>,

        /// Hagibis control-plane base HTTP URL (default: http://127.0.0.1:8085)
        #[arg(long, default_value = claude_code_setup::DEFAULT_CONTROL_PLANE_URL)]
        control_url: String,

        /// Output structured JSON diagnostic report
        #[arg(long)]
        json: bool,
    },

    /// Launch interactive conversational diagnostics loop (type /exit or Ctrl+D to quit)
    Chat {
        /// Hagibis control-plane base HTTP URL (default: http://127.0.0.1:8085)
        #[arg(long, default_value = claude_code_setup::DEFAULT_CONTROL_PLANE_URL)]
        control_url: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum McpSubcommand {
    /// List all discovered tools across configured external MCP servers
    List {
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Call an external MCP server tool with JSON arguments
    Call {
        server: String,
        tool: String,
        #[arg(default_value = "{}")]
        args: String,
        #[arg(short, long)]
        config: Option<String>,
    },
    /// Run Hagibis as a Model Context Protocol (MCP) stdio server
    Serve,
    /// Configure Hagibis MCP server in IDE configs (cursor, windsurf, claude, all)
    #[command(name = "install-ide", alias = "install_ide")]
    InstallIde {
        /// Target IDE to configure: cursor, windsurf, claude, or all
        #[arg(default_value = "all")]
        target: String,
    },
    /// Watch skills/ directory and hot-reload dynamic MCP tools in real time
    #[command(name = "watch-skills", alias = "watch_skills")]
    WatchSkills {
        /// Optional path to skills directory
        #[arg(short, long)]
        skills_dir: Option<String>,
        /// Optional sync back to hagibis.mcp.json
        #[arg(long, default_value_t = false)]
        sync_mcp_json: bool,
    },
    /// Reload dynamic skills immediately and update MCP registry
    #[command(name = "reload", alias = "reload-skills")]
    Reload {
        /// Optional path to skills directory
        #[arg(short, long)]
        skills_dir: Option<String>,
        /// Sync back to hagibis.mcp.json
        #[arg(long, default_value_t = false)]
        sync_mcp_json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum TimelineSubcommand {
    /// List active ephemeral timelines
    List,
    /// Create an isolated timeline worktree
    Create {
        name: String,
        #[arg(short, long)]
        base: Option<String>,
    },
    /// Diff changes in timeline against current workspace
    Diff {
        name: String,
    },
    /// Merge timeline changes back into main workspace
    Merge {
        name: String,
    },
    /// Discard and delete ephemeral timeline
    Discard {
        name: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum SkillSubcommand {
    /// Seed the skill store with default real skills
    Seed,
    /// List all skills in the store
    List,
    /// Add a new skill (or replace if name exists)
    Add {
        name: String,
        description: String,
        content: String,
        #[arg(long, default_value = "custom")]
        tier: String,
        #[arg(long, value_delimiter = ',')]
        triggers: Vec<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum RemoteSubcommand {
    /// Launch Telegram Bot long-polling daemon
    Telegram {
        /// Telegram Bot Token (or read from $TELEGRAM_BOT_TOKEN)
        #[arg(long)]
        token: Option<String>,
        /// Allowed user ID whitelist (repeatable)
        #[arg(long)]
        allowed_user: Vec<String>,
    },
    /// Dispatch notification to Discord webhook
    Discord {
        /// Discord webhook URL (or read from $DISCORD_WEBHOOK_URL)
        #[arg(long)]
        webhook: Option<String>,
        /// Message text to dispatch
        message: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum SwarmSubcommand {
    /// Inspect local node status, active peer count, load score, and task dispatch metrics
    Status,
    /// List all discovered peer nodes in the local network/swarm
    Peers,
    /// Dispatch a task across the federated swarm
    Dispatch {
        #[arg(long, default_value = "Swarm Task")]
        title: String,
        #[arg(long, default_value = "wasm")]
        kind: String,
        #[arg(long, default_value = "pub fn execute() -> usize { 42 }")]
        code: String,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum WatchdogSubcommand {
    /// Inspect autonomous watchdog status, active snapshots, and failure patterns
    Status,
    /// List agent context snapshots in SQLite WAL
    Snapshots {
        #[arg(long)]
        cycle: Option<String>,
    },
    /// Trigger an autonomous self-healing test cycle with First-Green verification
    Test {
        #[arg(long)]
        target_crate: Option<String>,
        #[arg(long, default_value_t = 3)]
        max_retries: usize,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum EdgeSubcommand {
    /// Display current Cloudflare Workers mesh status, configured routes, and sync state
    Status {
        /// Workspace root path containing wrangler.toml (default: current directory)
        #[arg(short, long)]
        path: Option<String>,
    },
    /// Trigger immediate full bidirectional synchronization (telemetry + vector cache)
    Sync {
        /// Override Cloudflare Workers edge endpoint URL
        #[arg(short, long)]
        endpoint: Option<String>,
        /// Workspace root path containing wrangler.toml (default: current directory)
        #[arg(short, long)]
        path: Option<String>,
    },
    /// Publish current agent state and telemetry to edge
    Publish {
        /// Override Cloudflare Workers edge endpoint URL
        #[arg(short, long)]
        endpoint: Option<String>,
        /// Workspace root path containing wrangler.toml (default: current directory)
        #[arg(short, long)]
        path: Option<String>,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum AgentSubcommand {
    /// Run an autonomous agent from a declarative manifest (.json, .toml, .yaml) or prompt
    Run {
        /// Path to declarative agent manifest (.json, .toml, or .yaml)
        #[arg(short = 'f', long)]
        manifest: Option<PathBuf>,
        /// Optional prompt override (required if --manifest is omitted)
        #[arg(short, long)]
        prompt: Option<String>,
        /// Positional prompt fallback when running `hgb agent run "<prompt>"`
        #[arg(value_name = "PROMPT")]
        positional_prompt: Option<String>,
        /// Maximum execution turns
        #[arg(short, long)]
        turns: Option<usize>,
        /// Optional model override
        #[arg(short, long)]
        model: Option<String>,
        /// Execute preflight pipeline locally without contacting daemon
        #[arg(long, default_value_t = false)]
        local: bool,
        /// Dispatch persistently in daemon background and return a job ID immediately
        #[arg(long, alias = "background", default_value_t = false)]
        detach: bool,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum SandboxSubcommand {
    /// Execute code inside verified eBPF + Firecracker/Landlock MicroVM sandbox
    Exec {
        /// Inline code or shell command to execute
        #[arg(short, long)]
        code: Option<String>,
        /// Positional code/command fallback for `hgb sandbox exec "<cmd>"`
        #[arg(value_name = "CMD")]
        positional: Option<String>,
        /// Execution language (bash, python, rust)
        #[arg(short, long, default_value = "bash")]
        lang: String,
        /// Optional .patch file to apply inside ephemeral sandbox
        #[arg(long)]
        patch: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum AgySubcommand {
    /// Inspect Antigravity CLI -> Hagibis bridge capabilities and library availability
    Map {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Route query or float vector via Mojo NPU tensor router & Arrow/FlatBuffers envelope
    #[command(name = "route-npu")]
    RouteNpu {
        #[arg(short, long)]
        query: String,
        #[arg(short, long)]
        vector: Option<String>,
        #[arg(short, long, default_value_t = 128)]
        dim: usize,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Scan or invoke Wasm plugins (plugins/wasm/) with zero-copy Arrow & eBPF verification
    Wasm {
        #[arg(long, default_value_t = false)]
        list: bool,
        #[arg(short, long, default_value = "arrow_vector_dot")]
        plugin: String,
        #[arg(short, long)]
        function: Option<String>,
        #[arg(short, long)]
        args: Option<String>,
        #[arg(short, long)]
        vector: Option<String>,
        #[arg(long, default_value_t = false)]
        no_ebpf: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Sanitize LLM output or patch via scripts/unslop_sanitize.py
    Sanitize {
        #[arg(short, long)]
        input: Option<PathBuf>,
        #[arg(short, long)]
        code: Option<String>,
        #[arg(short, long, default_value = "auto")]
        mode: String,
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect or compact AST/vector indices via scripts/vector-ast-compaction.sh & Mojo SIMD
    Compact {
        #[arg(long, default_value_t = false)]
        check: bool,
        #[arg(long, default_value_t = false)]
        compact: bool,
        #[arg(long, default_value_t = false)]
        verify_provenance: bool,
        #[arg(long)]
        dataset: Option<PathBuf>,
        #[arg(long)]
        sqlite: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Execute payload inside verified eBPF + Firecracker/Landlock MicroVM orchestrator
    #[command(name = "sandbox-exec")]
    SandboxExec {
        #[arg(short, long)]
        code: String,
        #[arg(short, long, default_value = "bash")]
        lang: String,
        #[arg(long)]
        patch: Option<PathBuf>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Execute a declarative Antigravity workflow manifest (.json, .toml, .yaml)
    #[command(name = "run-manifest")]
    RunManifest {
        #[arg(short, long)]
        manifest: PathBuf,
        #[arg(long, default_value_t = false)]
        local: bool,
        #[arg(long, alias = "background", default_value_t = false)]
        detach: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect persistent background Antigravity daemon workflow jobs
    Jobs {
        #[arg(short, long)]
        id: Option<String>,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Guard command execution with circuit-breaker, unslop & compiler-healer middleware
    #[command(name = "heal-middleware")]
    HealMiddleware {
        #[arg(short, long)]
        command: String,
        #[arg(short, long, default_value = "hgb-build")]
        skill: String,
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Collect live hardware/token OTel snapshot or emit an OTel sink + SPSC ring event
    Otel {
        #[arg(long, default_value_t = false)]
        collect_hardware: bool,
        #[arg(long)]
        emit: Option<String>,
        #[arg(long, default_value = "agent_lifecycle_event")]
        event_type: String,
        #[arg(long, default_value = "INFO")]
        severity: String,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum BloodSubcommand {
    /// Detect optional Blood compiler toolchain availability and version
    Status {
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run `blood check` with structured diagnostics and static effect extraction
    Check {
        /// Path to a Blood source file or package
        path: PathBuf,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run `blood test` and display pass/fail counts with shrunk counterexamples
    Test {
        /// Path to a Blood source file or package
        path: PathBuf,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Extract algebraic effects and evaluate them against a deny-by-default manifest
    Effects {
        /// Path to a Blood source file
        file: PathBuf,
        /// Comma-separated granted effects (default: pure only)
        #[arg(long = "manifest-effects")]
        manifest_effects: Option<String>,
        /// Allow external network egress effects (Net.external)
        #[arg(long = "allow-external-net", default_value_t = false)]
        allow_external_net: bool,
        /// Allow HITL-gated privileged effects (Env, Process)
        #[arg(long = "allow-hitl", default_value_t = false)]
        allow_hitl: bool,
        /// Workspace root required for FS.read / FS.write / IO effects
        #[arg(long = "workspace-root")]
        workspace_root: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compile a Blood source file to a wasm32-wasi module via optional `blood` CLI
    #[command(name = "build-wasm")]
    BuildWasm {
        /// Path to a Blood source file
        file: PathBuf,
        /// Output .wasm path (defaults to <file> with .wasm extension)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run `blood lint` with structured diagnostics
    Lint {
        /// Path to a Blood source file or package
        path: PathBuf,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Run bounded `blood test --fuzz` property fuzzing
    Fuzz {
        /// Path to a Blood source file or package
        path: PathBuf,
        /// Fuzz duration in seconds (clamped to 1..=5)
        #[arg(long, default_value_t = 3)]
        secs: u32,
        /// Maximum shrink probes for counterexamples (clamped to 1..=200)
        #[arg(long, default_value_t = 50)]
        shrink_probes: u32,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Replay a specific shrunk Blood counterexample via `--replay <token>`
    Replay {
        /// Path to a Blood source file or package
        path: PathBuf,
        /// Replay token matching `^bt1_[A-Za-z0-9_-]+$`
        #[arg(long)]
        token: String,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect compiler-reported function signatures and effects via `blood map --sig --json`
    Map {
        /// Path to a Blood source file or package
        path: PathBuf,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Scaffold a new pure Blood 0.0.28 WASM plugin package without overwriting existing files
    #[command(name = "new-plugin")]
    NewPlugin {
        /// Plugin identifier (`[a-zA-Z0-9_-]+`, no leading '.' or '-')
        name: String,
        /// Target directory for package.blood and main.blood (defaults to `./<name>`)
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Check installed Blood version compatibility, toolchain list, and rewrite availability
    #[command(name = "upgrade-check")]
    UpgradeCheck {
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum DlpSubcommand {
    /// Scan a file (bounded) for secrets and optional PII without printing raw values
    Scan {
        /// Path to file to scan
        path: PathBuf,
        /// Enable optional PII detection (email, phone, SSN)
        #[arg(long, default_value_t = false)]
        pii: bool,
        /// Emit machine-readable JSON metadata (never contains raw secret values)
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum SbomSubcommand {
    /// Export a CycloneDX 1.5 SBOM for the current Cargo workspace
    Export {
        /// Optional output path for the CycloneDX JSON BOM (atomic, symlink-safe)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Include installed WASM plugins from .hgb/plugins/ in the SBOM
        #[arg(long, default_value_t = false)]
        include_wasm: bool,
        /// Emit BOM JSON directly to stdout
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum BundleSubcommand {
    /// Export a portable session/repro bundle (.hgbbundle), DLP-scrubbed by default
    Export {
        /// Destination .hgbbundle file path
        out: PathBuf,
        /// Disable default DLP secret redaction on export
        #[arg(long, default_value_t = false)]
        no_redact: bool,
        /// Environment variable name holding encryption passphrase (never passed as CLI arg)
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
        /// Emit machine-readable JSON manifest
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify integrity, optional MAC authentication, audit chain, and path safety
    Verify {
        /// Path to .hgbbundle file
        file: PathBuf,
        /// Environment variable name holding decryption passphrase
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
        /// Emit machine-readable JSON verification report
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Load and dry-run replay a validated .hgbbundle file
    Replay {
        /// Path to .hgbbundle file
        file: PathBuf,
        /// Perform side-effect-free dry-run replay planning
        #[arg(long, default_value_t = true)]
        dry_run: bool,
        /// Environment variable name holding decryption passphrase
        #[arg(long = "passphrase-env")]
        passphrase_env: Option<String>,
        /// Emit machine-readable JSON replay plan
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum WorkspaceSubcommand {
    /// Initialize .hgb/workspace.toml manifest in the current directory
    Init {
        /// Workspace name (defaults to directory name)
        #[arg(long)]
        name: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Show loaded multi-repo workspace manifest and isolated member jails
    Status {
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Compute cross-repo blast radius for a file changed inside a member repo
    Impact {
        /// Member repository ID declared in .hgb/workspace.toml
        repo_id: String,
        /// Relative file path inside that member repository
        file: String,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ScheduleSubcommand {
    /// List jobs configured in .hgb/schedules.toml
    List {
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Evaluate cron and hardware/quiet-hours gates without executing jobs
    #[command(name = "dry-run")]
    DryRun {
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Evaluate safety gates and immediately run a single allowlisted job by ID
    #[command(name = "run-now")]
    RunNow {
        /// Job ID from .hgb/schedules.toml
        id: String,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum CostSubcommand {
    /// Summarize per-model latency percentiles, timeout rate, and USD spend
    Report {
        /// Lookback window in days (0 = all recorded invocations)
        #[arg(long, default_value_t = 7)]
        days: u32,
        /// Emit machine-readable JSON report
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum PluginSubcommand {
    /// List installed signed plugins in .hgb/plugins/
    List {
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Inspect artifact BLAKE3 digest, WASM memory limits, and Blood effects
    Inspect {
        /// Path to candidate plugin artifact
        path: PathBuf,
        /// Optional Blood source file for algebraic-effect extraction
        #[arg(long = "blood-source")]
        blood_source: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Verify and install a signed plugin under the 4-point security gate
    Install {
        /// Path to plugin artifact (.wasm or .blood)
        path: PathBuf,
        /// Plugin identifier
        #[arg(long)]
        name: String,
        /// Plugin version string
        #[arg(long)]
        version: String,
        /// Trusted publisher ID in .hgb/plugins/trusted_keys.json
        #[arg(long)]
        publisher: String,
        /// Ed25519 signature hex over canonical plugin signing message
        #[arg(long)]
        sig: String,
        /// Comma-separated granted Blood effects (default: pure only)
        #[arg(long)]
        grant: Option<String>,
        /// Optional Blood source file for algebraic-effect authorization
        #[arg(long = "blood-source")]
        blood_source: Option<PathBuf>,
        /// Allow Net.external effect (deny by default)
        #[arg(long = "allow-external-net", default_value_t = false)]
        allow_external_net: bool,
        /// Allow HITL-gated privileged effects (Env, Process)
        #[arg(long = "allow-hitl", default_value_t = false)]
        allow_hitl: bool,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Re-verify revocation status, BLAKE3 digest, and Ed25519 signatures for all plugins
    #[command(name = "verify-all")]
    VerifyAll {
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Mark an installed plugin as revoked
    Revoke {
        /// Installed plugin name
        name: String,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub(crate) enum ContractSubcommand {
    /// Synthesize a contract spec, Rust property-test skeleton, and optional harness stub
    Synth {
        /// Source file path (.rs or .blood)
        file: PathBuf,
        /// Optional target function/symbol name
        #[arg(long)]
        symbol: Option<String>,
        /// Optional plain-English safety specification
        #[arg(long)]
        spec: Option<String>,
        /// Emit machine-readable JSON bundle
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand)]
pub(crate) enum Commands {
    /// Native Editor Integration & LSP Predictions
    LspGhostBridge,

    /// Cloud-Offloaded Compute & Multi-Node Execution
    CloudSwarm {
        #[arg(long, default_value = "https://swarm.hagibis.io")]
        endpoint: String,
        #[arg(short, long, default_value_t = 42)]
        max_nodes: usize,
        #[arg(long, default_value = "")]
        auth_token: String,
        #[arg(long)]
        payload: String,
    },

    /// WASM/Lua Hackability Plugin Fabric
    PluginFabric {
        #[arg(short, long, default_value = "lua")]
        language: String,
        #[arg(short, long)]
        script_path: String,
    },

    /// Non-Dev Web Access Dashboard
    StakeholderPortal {
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
        #[arg(short, long, default_value = "Hagibis Portal")]
        title: String,
    },

    /// SSO & Compliance Corporate Gateway
    EnterpriseGateway {
        #[arg(long, default_value = "okta")]
        sso_provider: String,
        #[arg(long)]
        require_mfa: bool,
        #[arg(long)]
        audit_logging: bool,
        #[arg(long)]
        token: String,
    },

    /// NVMe/RAM/VRAM Memory Multi-Tiering
    MemoryTiering {
        #[arg(long, default_value = "100B")]
        model_size: String,
        #[arg(long, default_value = "/tmp/hgb_swap")]
        swap_path: String,
    },
    
    /// Contextual MoE Streaming
    MoeStreamer {
        #[arg(long)]
        expert: String,
    },

    /// Hardware Auto-Adaptation (CPU/GPU/NPU)
    HardwareAdapt,

    /// Zero-Dependency Built-In Inference
    NativeInference {
        prompt: String,
    },

    /// Decentralized Compute Pooling
    P2pGrid {
        #[arg(long, default_value = "global")]
        seed: String,
    },

    /// Background Indexing
    AmbientLearning,

    /// Cryptographic Code Sandboxing
    MerkleLedger,

    /// Transparent HUD Overlay
    GhostOverlay,

    /// Launch the classic terminal REPL (line-by-line scrolling mode)
    #[command(alias = "repl")]
    Classic,

    /// Launch the AGY Conversational Chat Canvas & Cockpit (default)
    #[command(alias = "chat-canvas", alias = "c")]
    Chat,

    /// Systems Self-Diagnosis & Environment Health Audit
    #[command(alias = "diag", alias = "check")]
    Doctor {
        /// Output diagnosis report in JSON format
        #[arg(long)]
        json: bool,
        /// Auto-repair permissions and systemd resource caps
        #[arg(long)]
        fix: bool,
        /// Print planned --fix actions without modifying disk
        #[arg(long)]
        dry_run: bool,
        /// Run Hagibis v3.0 sovereign microkernel self-attestation
        #[arg(long, default_value_t = false)]
        v3: bool,
    },

    /// Turnkey remote GPU / multi-node mesh worker & pairing
    Mesh {
        #[command(subcommand)]
        action: MeshSubcommand,
    },

    /// Safe autonomous external tool onboarding into Procedural Memory
    Tool {
        #[command(subcommand)]
        action: ToolSubcommand,
    },

    /// Online WAL-safe backup of ~/.hgb/*.db into a BLAKE3-verified gzip bundle
    Backup {
        output: PathBuf,
    },

    /// Restore a BLAKE3-verified Hagibis backup bundle into ~/.hgb
    Restore {
        archive: PathBuf,
    },

    /// Resume Cockpit session from disk (.hgb/sessions/)
    Resume {
        /// Optional specific session ID to resume (defaults to latest)
        id: Option<String>,
    },

    /// Enterprise Fleet & Microsoft 365 Architecture Management
    #[command(alias = "ent")]
    Enterprise {
        #[command(subcommand)]
        action: EnterpriseSubcommand,
    },


    /// Interactive Blast-Radius Architecture Radar
    #[command(alias = "blast")]
    BlastRadius {
        /// Target files to analyze
        files: Vec<String>,
    },

    /// 100% Air-Gapped Offline Submarine Mode
    Submarine {
        /// Audit active system network sockets and proxy status
        #[arg(long)]
        audit: bool,
    },

    /// Multi-Agent Builder vs. Red-Teamer Security Tournament
    Tournament {
        /// Code specification or task description to debate and harden
        spec: String,
        /// Maximum debate and refinement rounds
        #[arg(long, default_value_t = 3)]
        rounds: usize,
    },

    /// Autonomous Agentic Git Bisect Regression Hunter
    Bisect {
        /// Bug symptom description or test command that reproduces the issue
        #[arg(long)]
        bug: String,
        /// Good commit hash (defaults to HEAD~10)
        #[arg(long)]
        good: Option<String>,
        /// Bad commit hash (defaults to HEAD)
        #[arg(long)]
        bad: Option<String>,
    },

    /// Local-First Speculative Draft Decoding (Ollama + Cloud Hybrid)
    SpeculativeDraft {
        /// Prompt to execute with speculative decoding
        prompt: String,
        /// Local draft model name
        #[arg(long, default_value = "qwen2.5-coder:1.5b")]
        draft_model: String,
    },

    /// Zero-Broken-Diff Speculative Memory Sandbox & Healing
    SpeculativeSandbox {
        /// Check or build command to run inside speculative sandbox (e.g. "cargo check")
        #[arg(short, long, default_value = "cargo check")]
        cmd: String,
        /// Target files or directories to mirror into sandbox (comma separated or defaults to src/, Cargo.toml)
        #[arg(long)]
        files: Option<String>,
    },

    /// Zero-HTTP In-Process Embedded Inference (GGUF / Direct VRAM)
    #[command(alias = "embed-infer")]
    Infer {
        /// Prompt text to generate completion for
        prompt: String,
        /// Optional path to GGUF model file
        #[arg(short, long)]
        model: Option<String>,
        /// Maximum tokens to generate
        #[arg(long, default_value_t = 128)]
        max_tokens: usize,
        /// Temperature (0.0 = greedy)
        #[arg(short, long, default_value_t = 0.2)]
        temperature: f32,
    },

    /// Instant Linux Copy-on-Write (CoW) Workspace Sandbox
    #[command(alias = "cow")]
    CowSandbox {
        /// Verification command to execute inside sandboxed merged view (e.g. "cargo check")
        #[arg(short, long, default_value = "cargo check")]
        cmd: String,
    },

    /// Speculative Graph-of-Thought (GoT) Multi-Branch Reasoning Arbiter
    #[command(alias = "graph-of-thought")]
    Got {
        /// Engineering problem, bug symptom, or feature specification
        spec: String,
        /// Target file path to synthesize and optimize
        #[arg(short, long, default_value = "src/solution.rs")]
        target: String,
    },

    /// Ambient Sleep-State Self-Tuning & DPO Dataset Synthesis
    #[command(alias = "sleep-tune")]
    Dream {
        /// Audit system headroom and power state
        #[arg(long)]
        audit: bool,
        /// Run DPO distillation cycle on git history
        #[arg(long)]
        distill: bool,
        /// Max commits to inspect
        #[arg(short, long, default_value_t = 15)]
        limit: usize,
    },

    /// Unified autonomous driver with RAM CoW isolation, GoT reasoning, and DPO distillation
    #[command(alias = "do-task", alias = "one")]
    Do {
        /// Task or feature specification
        spec: String,
        /// Optional target file path
        #[arg(short, long)]
        target: Option<String>,
        /// Automatically commit verified changes to real workspace
        #[arg(long)]
        commit: bool,
    },

    /// Control Hagibis microkernel resident daemon, ambient sleep-tuning, and dream journal
    #[command(alias = "d")]
    Daemon {
        #[command(subcommand)]
        action: DaemonCliSubcommand,
    },

    /// Interactive fuzzy command search and navigator menu
    #[command(alias = "find-cmd", alias = "catalog")]
    Menu {
        /// Search query string
        #[arg(short, long)]
        query: Option<String>,
    },

    /// Official GitHub Action PR runner and blast radius auditor
    #[command(alias = "gh-action")]
    CiAction {
        /// Specific task or "full"
        #[arg(short, long, default_value = "full")]
        task: String,
        /// Custom PR diff string (optional; reads git diff if omitted)
        #[arg(short, long)]
        diff: Option<String>,
        /// Print GitHub Flavored Markdown summary to stdout
        #[arg(long)]
        summary: bool,
    },

    /// Run direct GPU/Vulkan GEMM compute benchmark (GFLOPS/TFLOPS)
    #[command(alias = "vulkan-bench")]
    GpuBench {
        /// Matrix dimension (M=N=K)
        #[arg(short, long, default_value_t = 64)]
        dim: usize,
        /// Iterations to benchmark
        #[arg(short, long, default_value_t = 5)]
        iterations: usize,
    },

    /// Pull and verify canonical GGUF models into ~/.hgb/models/
    #[command(alias = "pull")]
    ModelPull {
        /// Model identifier or alias (e.g. qwen2.5-coder:1.5b)
        name: String,
    },

    /// Launch standalone borderless Desktop IDE connected to Axum PWA Studio
    #[command(alias = "studio-app")]
    DesktopIde {
        /// Local port for PWA Studio
        #[arg(short, long, default_value_t = 4173)]
        port: u16,
        /// Optional custom browser executable path
        #[arg(short, long)]
        browser: Option<String>,
        /// Optional initial route (e.g. "/" or "/cockpit")
        #[arg(long)]
        route: Option<String>,
        /// Enable low-spec 8GB RAM single-renderer mode (accepts true/false)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        low_spec: bool,
    },

    /// High-concurrency Anthropic & OpenAI drop-in proxy server with TokenShredder
    #[command(name = "proxy", alias = "serve-anthropic", alias = "dropin")]
    ProxyBridge {
        /// Port to bind proxy server (default: 8082)
        #[arg(short, long, default_value_t = 8082)]
        port: u16,

        /// Target provider override (e.g. copilot, groq, nvidia, gemini, openrouter, ollama)
        #[arg(long)]
        provider: Option<String>,

        /// Enable SIMD Token Shredder prompt optimization
        #[arg(long, default_value_t = true)]
        shred_tokens: bool,
    },

    /// Interactive Authentication & Device Flow (GitHub Copilot)
    #[command(name = "auth-copilot", alias = "copilot-auth", alias = "copilot-login")]
    AuthCopilot,

    /// Store OpenAI API key permanently (~/.hgb/credentials.json)
    #[command(name = "auth-openai", alias = "openai-auth", alias = "openai-login")]
    AuthOpenAi {
        /// OpenAI API key (sk-...)
        #[arg(value_name = "API_KEY")]
        key: Option<String>,
    },

    /// Import and verify OpenAI Codex CLI Web Authentication (~/.codex/auth.json)
    #[command(name = "auth-codex", alias = "codex-auth", alias = "import-codex", alias = "auth-chatgpt")]
    AuthCodex,

    /// Save provider API key permanently (~/.hgb/credentials.json)
    #[command(name = "key", alias = "set-key")]
    Key {
        /// Provider name (openai, anthropic, deepseek, openrouter)
        provider: String,
        /// Secret API key
        key: Option<String>,
    },

    /// Universal Cloud Fabric: catalog inspection & multi-provider latency benchmark
    #[command(alias = "fabric", alias = "cloud-bench")]
    CloudFabric {
        /// Ping all providers to measure live round-trip latency
        #[arg(long, default_value_t = true)]
        ping: bool,
    },

    /// Remote Mobile Gateway (Telegram & Discord task dispatcher)
    #[command(name = "remote-bot", alias = "remote-gateway", alias = "bot")]
    RemoteGateway {
        #[command(subcommand)]
        command: RemoteSubcommand,
    },

    /// Frontier Superpower 127: Visual Multimodal Debugger via CDP
    #[command(name = "visual-loop", alias = "visual-debug", alias = "cdp-debug")]
    VisualLoop {
        #[arg(short, long, default_value = "http://localhost:3000")]
        url: String,
        #[arg(short, long, default_value_t = 9222)]
        port: u16,
        #[arg(short, long)]
        screenshot: Option<String>,
    },

    /// Frontier Superpower 128: ChronoWarp Time-Machine TUI & Ledger
    #[command(name = "time-machine", alias = "chrono", alias = "tm")]
    TimeMachine {
        #[arg(short, long)]
        list: bool,
        #[arg(short, long)]
        restore: Option<String>,
        #[arg(short, long)]
        scrub: bool,
    },

    /// Frontier Superpower 129: Deterministic AST Query & Refactor Engine
    #[command(name = "ast-query", alias = "ast-refactor")]
    AstQuery {
        #[arg(short, long, default_value = "fn:public")]
        query: String,
        #[arg(short, long, default_value = "src/main.rs")]
        path: String,
        #[arg(long, default_value_t = true)]
        preview: bool,
        #[arg(long)]
        make_public: Option<String>,
    },

    /// Frontier Superpower 130: Zero-Config P2P Encrypted Tunnel & QR
    #[command(name = "p2p-tunnel", alias = "p2p", alias = "share-p2p")]
    Tunnel {
        #[arg(short, long, default_value_t = 3000)]
        port: u16,
        #[arg(short, long, default_value = "0.0.0.0")]
        bind: String,
        #[arg(long, default_value_t = 4040)]
        bind_port: u16,
        #[arg(long, default_value_t = true)]
        qr: bool,
    },

    /// Execute a prompt directly through the microkernel swarm
    #[command(alias = "ask", alias = "p")]
    Run {
        /// Prompt text to execute
        text: String,
        /// Optional model identifier
        #[arg(short, long)]
        model: Option<String>,
        /// Optional provider identifier
        #[arg(short, long)]
        provider: Option<String>,
        /// Continue conversation from previous session or memory
        #[arg(short = 'c', long = "continue")]
        continue_session: bool,
        /// Resume a specific past session by ID
        #[arg(long)]
        session: Option<String>,
    },

    /// Browse a live web URL, sanitize against SSRF and prompt injection, and render clean markdown
    #[command(alias = "web", alias = "fetch-url")]
    Browse {
        /// Target HTTP or HTTPS URL to browse
        url: String,
        /// Maximum tokens to extract (default 1500)
        #[arg(short, long, default_value_t = 1500)]
        tokens: usize,
    },

    /// Search the live web via DuckDuckGo and return ranked organic results
    #[command(alias = "web-search", alias = "ddg")]
    SearchWeb {
        /// Search query terms
        query: String,
        /// Maximum search results to return (default 5)
        #[arg(short, long, default_value_t = 5)]
        limit: usize,
    },

    /// Inspect local folder, storage partitions, or network shares & ARP neighbors
    #[command(name = "inspect-folder", alias = "folder", alias = "inspect-dir", alias = "ls-net")]
    InspectFolder {
        /// Target folder path or URI to inspect (defaults to current directory)
        path: Option<String>,
        /// Discover mounted storage drives and partitions
        #[arg(long)]
        storage: bool,
        /// Discover network shares and active local network computers via ARP
        #[arg(long)]
        network: bool,
        /// Discover standard user XDG directories
        #[arg(long)]
        xdg: bool,
        /// Maximum directory recursion depth (default 3)
        #[arg(short, long, default_value_t = 3)]
        depth: usize,
        /// Perform deep architectural analysis (archetype, storage saturation, network topology, hygiene audit)
        #[arg(short = 'a', long = "analyze")]
        analyze: bool,
    },

    /// Ping the resident hgbd daemon and measure UDS roundtrip latency
    Ping,

    /// Inspect daemon status, uptime, active models, and memory RSS
    #[command(alias = "info")]
    Status,

    /// Authenticate Hagibis with Google Account via OAuth 2.0 Web Login
    Login,

    /// Check Google Gemini OAuth and API Key credentials status
    Auth,

    /// View, list, or dynamically switch the active AI model
    #[command(alias = "models")]
    Model {
        #[command(subcommand)]
        action: Option<ModelSubcommand>,
        /// Optional model name for backwards compatibility (e.g. gemini-2.5-pro)
        name: Option<String>,
    },

    /// Manage Agent Skills (seed, add, list)
    #[command(alias = "skills")]
    Skill {
        #[command(subcommand)]
        action: SkillSubcommand,
    },

    /// Speculative dual-draft racing & Masterclass Autonomous Vibe Coding Agent Loop
    #[command(alias = "vibe-mode")]
    Vibe {
        /// Launch interactive real-time Vibe Cockpit TUI dashboard
        #[arg(long)]
        cockpit: bool,
        /// Prompt or task description to race
        #[arg(default_value = "")]
        prompt: String,
        /// Optional target directory
        #[arg(short, long)]
        target_dir: Option<String>,
        /// Enable speculative dual-draft racing
        #[arg(long, default_value_t = true)]
        race: bool,
        /// Run continuous ambient watcher loop
        #[arg(short, long)]
        watch: bool,
        /// Execute single autonomous vibe cycle and output detailed diagnostic scorecard
        #[arg(long)]
        once: bool,
        /// Automatically apply verified green patches to workspace
        #[arg(long)]
        auto_patch: bool,
        /// Skip running compiler and test suite
        #[arg(long)]
        no_tests: bool,
        /// Debounce interval in milliseconds
        #[arg(long, default_value_t = 500)]
        debounce: u64,
    },

    /// Hands-Free Voice Vibe Coding & Multimodal Push-to-Talk Execution
    #[command(alias = "vibe-voice", alias = "listen")]
    Voice {
        /// Optional audio WAV file to ingest instead of live microphone capture
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Automatically commit First-Green verified changes to git
        #[arg(short, long, default_value_t = true)]
        auto_commit: bool,
    },

    /// Style Memory & Reject-Learner Vault
    Style {
        #[command(subcommand)]
        action: Option<StyleSubcommand>,
    },

    /// Autonomous PR Storyteller: stage atomic conventional commits and generate PR story
    Ship {
        /// Preview PR story without modifying git commit state
        #[arg(long)]
        dry_run: bool,
    },

    /// Instant App Scaffolder: generate zero-boilerplate fullstack architectures under 2s
    Forge {
        /// Stack template: rust-ratatui-tui, react-fastapi, rust-microservice, flutter-gemini, python-agent
        stack: String,
        /// Project directory name
        name: Option<String>,
    },

    /// Verification Gate & Golden Invariant Guard (or formal invariant solver)
    Verify {
        /// Target code expression or file (optional; defaults to full workspace)
        #[arg(short, long)]
        target: Option<String>,
        /// Invariant type: division, bounds, overflow
        #[arg(short, long, default_value = "division")]
        invariant: String,
        /// Attempt 3-iteration self-healing loop on invariant failures
        #[arg(long)]
        heal: bool,
        /// Run Rattle-inspired security kernel contract verification suite
        #[arg(long, default_value_t = false)]
        contracts: bool,
        /// Verify an Ed25519-signed Proof-Carrying Patch Bundle (.hgbpcc)
        #[arg(long)]
        pcc: Option<PathBuf>,
        /// Optional trusted Ed25519 public key (hex) for --pcc verification
        #[arg(long = "trusted-pubkey")]
        trusted_pubkey: Option<String>,
        /// Optional path to export SARIF 2.1.0 report (with --contracts or --pcc)
        #[arg(long)]
        sarif: Option<PathBuf>,
        /// Emit machine-readable JSON output (with --contracts or --pcc)
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Workspace Checkpoint Time-Machine (create, list, rewind)
    #[command(alias = "cp", alias = "ckpt")]
    Checkpoint {
        #[command(subcommand)]
        action: CheckpointSubcommand,
    },

    /// Audit and inspect Blake3 Merkle Provenance Ledger
    #[command(alias = "prov")]
    Provenance {
        /// Action: append, root
        #[arg(short, long, default_value = "append")]
        action: String,
    },

    /// Run differential fuzzing mutation suite against target
    Fuzz {
        /// Target input string or function signature
        #[arg(short, long)]
        target: String,
        /// Iteration count
        #[arg(short, long, default_value = "100")]
        iterations: usize,
    },

    /// Superpower 3: Unified MCP Mesh Network (Distributed tools, node discovery, mutation vectors)
    #[command(name = "mcp-mesh", alias = "mcp_mesh")]
    McpMesh {
        /// Synchronize tools and discovery across all peers
        #[arg(long)]
        sync: bool,
        /// Call a specific tool on a node
        #[arg(long)]
        call: Option<String>,
        /// Target node ID for tool call
        #[arg(long)]
        node: Option<String>,
        /// Arguments JSON for tool call
        #[arg(long, default_value = "{}")]
        args: String,
        /// Display mesh status
        #[arg(long)]
        status: bool,
    },

    /// Interactive Cockpit TUI Engine & Mid-Flight Steering
    #[command(alias = "tui")]
    Cockpit {
        /// Launch interactive split-screen Vibe Cockpit TUI dashboard
        #[arg(long)]
        vibe: bool,
        /// Render in headless mode without spawning terminal interactive loop
        #[arg(long)]
        headless: bool,
        /// Launch the lightweight native-feeling Web/Desktop cockpit HUD
        #[arg(long)]
        web: bool,
        /// Port for the Web Cockpit HUD (default: 8084)
        #[arg(long, default_value_t = 8084)]
        port: u16,
    },

    /// Autonomous Reinforcement Vibe-Coding Loop (Masterclass Chapter 8)
    Auto {
        /// High-level autonomous optimization goal
        #[arg(short, long)]
        goal: String,
        /// Target crate to benchmark and optimize (default: hgb-core)
        #[arg(short, long)]
        crate_name: Option<String>,
        /// Max self-healing iterations before aborting (default: 3)
        #[arg(long, default_value_t = 3)]
        max_retries: usize,
        /// Automatically commit verified First-Green improvements to git
        #[arg(long)]
        commit: bool,
        /// Run profile-guided optimization passes
        #[arg(long)]
        pgo: bool,
    },

    /// Generate synthetic personas and relational seed batches with edge-case UTF-8
    Seed {
        /// Entity type (users, customers, orders, payments, auth_sessions)
        #[arg(default_value = "users")]
        entity: String,
        /// Number of records to generate
        #[arg(short, long, default_value = "10")]
        count: usize,
        /// Output SQL insert script
        #[arg(long, default_value_t = true)]
        sql: bool,
        /// Output JSON batch
        #[arg(long)]
        json: bool,
    },

    /// Scan repository and generate Living Architecture Blueprint (Mermaid & ASCII)
    Blueprint {
        /// Output path for BLUEPRINT.md
        #[arg(short, long)]
        output: Option<std::path::PathBuf>,
        /// Print Mermaid.js flowchart to stdout
        #[arg(long)]
        mermaid: bool,
    },

    /// Run Adversarial Red-Team & Edge-Case Audit (auth leaks, O(N^2), unbounded queries)
    #[command(alias = "audit")]
    RedTeam {
        /// Target file or directory (defaults to current workspace)
        path: Option<std::path::PathBuf>,
        /// Audit git diff only
        #[arg(long)]
        diff: bool,
    },

    /// Surgically rollback an individual function/symbol without touching adjacent edits
    Rewind {
        /// Source file path containing symbol
        file: String,
        /// Symbol/function name to rollback
        symbol: String,
        /// Target revision index (defaults to 0)
        #[arg(short, long, default_value = "0")]
        revision: usize,
    },

    // --- AGY Surgical CRUD Subcommands ---
    /// View file with AGY paged slicing and binary safety
    #[command(alias = "cat", alias = "read")]
    View {
        /// Path to target file
        path: String,
        /// Optional 1-indexed start line
        #[arg(short, long)]
        start: Option<usize>,
        /// Optional 1-indexed end line
        #[arg(short, long)]
        end: Option<usize>,
        /// Optional byte offset
        #[arg(long)]
        offset: Option<usize>,
    },

    /// Atomically write content to file with overwrite protection
    Write {
        /// Path to target file
        path: String,
        /// Content to write
        content: String,
        /// Overwrite if file exists
        #[arg(short, long)]
        overwrite: bool,
        /// Optional artifact summary
        #[arg(short = 's', long)]
        summary: Option<String>,
    },

    /// Surgically search and replace contiguous text blocks
    #[command(alias = "replace")]
    Edit {
        /// Path to target file
        path: String,
        /// Exact target content to replace
        #[arg(short, long)]
        target: String,
        /// Replacement content
        #[arg(short, long)]
        replacement: String,
        /// Optional 1-indexed start line boundary
        #[arg(short, long)]
        start: Option<usize>,
        /// Optional 1-indexed end line boundary
        #[arg(short, long)]
        end: Option<usize>,
        /// Allow replacing multiple occurrences
        #[arg(short, long)]
        multiple: bool,
        /// Optional user-facing instruction
        #[arg(long)]
        instruction: Option<String>,
        /// Optional change description
        #[arg(long)]
        description: Option<String>,
        /// Associated lint error IDs resolved by edit
        #[arg(long = "lint")]
        lints: Vec<String>,
    },

    /// List directory contents with file sizes and recursive counts
    #[command(alias = "dir")]
    Ls {
        /// Directory path (defaults to current directory)
        #[arg(default_value = ".")]
        path: String,
    },

    /// Search files recursively for regex pattern with line snippets
    Grep {
        /// Search pattern or regex
        pattern: String,
        /// Root directory or file (defaults to current directory)
        #[arg(default_value = ".")]
        path: String,
        /// Treat pattern as regular expression
        #[arg(short, long)]
        regex: bool,
        /// Case-insensitive search
        #[arg(short, long)]
        ignore_case: bool,
        /// Only return file names matching the pattern
        #[arg(short = 'l', long)]
        files_only: bool,
        /// Glob patterns to include or exclude (e.g. *.rs or !**/target/*)
        #[arg(short = 'I', long = "include")]
        includes: Vec<String>,
    },

    /// Find files and subdirectories by name, extension, exclusion, or depth
    #[command(alias = "search", alias = "fd")]
    Find {
        /// Pattern to search for (wildcards supported)
        pattern: Option<String>,
        /// Directory to search within (defaults to current directory)
        #[arg(short = 'd', long = "dir", default_value = ".")]
        dir: String,
        /// File extensions to include (without leading dot)
        #[arg(short = 'e', long = "ext")]
        extensions: Vec<String>,
        /// Exclude patterns
        #[arg(short = 'x', long = "exclude")]
        excludes: Vec<String>,
        /// Maximum directory depth to search
        #[arg(short = 'm', long = "max-depth")]
        max_depth: Option<usize>,
        /// Filter by type: file, directory, or any
        #[arg(short = 't', long = "type")]
        target_type: Option<String>,
    },

    /// Execute sandboxed shell command with AgentShieldLight validation and timeout
    #[command(alias = "exec", alias = "sh")]
    RunCmd {
        /// Shell command line to execute
        command: String,
        /// Working directory
        #[arg(short, long)]
        dir: Option<String>,
        /// Timeout in milliseconds (default: 30000ms)
        #[arg(short, long, default_value_t = 30000)]
        timeout: u64,
    },

    /// Run autonomous ReAct multi-turn agent loop or declarative Antigravity manifest
    #[command(alias = "act", args_conflicts_with_subcommands = false)]
    Agent {
        #[command(subcommand)]
        action: Option<AgentSubcommand>,
        /// Task or prompt for the autonomous agent
        prompt: Option<String>,
        /// Path to declarative agent manifest (.json, .toml, or .yaml)
        #[arg(short = 'f', long)]
        manifest: Option<PathBuf>,
        /// Maximum execution turns (default: 10)
        #[arg(short, long, default_value_t = 10)]
        turns: usize,
        /// Optional model override
        #[arg(short, long)]
        model: Option<String>,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Compiler & test-driven self-healing loop (Masterclass Ch 8 / Pillar 4)
    Heal {
        /// Verification command to execute (e.g. "cargo check", "cargo test", "npm test")
        #[arg(short, long)]
        cmd: Option<String>,
        /// Optional target workspace directory
        #[arg(short, long)]
        dir: Option<String>,
        /// Run compilation diagnostic verification (cargo check)
        #[arg(long)]
        check: bool,
        /// Run test suite verification (cargo test)
        #[arg(long)]
        test: bool,
        /// Run benchmark regression monitoring (>5% latency degradation)
        #[arg(long)]
        bench: bool,
        /// Atomically commit verified First-Green patch to workspace disk
        #[arg(long, default_value_t = false)]
        auto_apply: bool,
        /// Maximum retry iterations for LLM refinement
        #[arg(long, default_value_t = 3)]
        max_retries: usize,
    },

    /// Instant time-travel rollback to previous checkpoint or specific ID
    Undo {
        /// Specific checkpoint ID to restore
        #[arg(short, long)]
        checkpoint: Option<String>,
    },

    /// Discover or initialize workspace rules (.hgb/rules, HGB.md, .cursorrules)
    Rules {
        /// Initialize default .hgb/rules workspace rules
        #[arg(long)]
        init: bool,
        /// Target workspace directory (default current directory)
        #[arg(short, long)]
        dir: Option<String>,
    },

    /// Generate AST syntactic repository map outline
    #[command(alias = "map")]
    RepoMap {
        /// Target workspace directory (default current directory)
        #[arg(short, long)]
        dir: Option<String>,
        /// Maximum files to index (default 50)
        #[arg(short, long, default_value_t = 50)]
        max_files: usize,
    },

    /// Continuous Guardian background watcher with debounced passive verification
    #[command(alias = "guardian")]
    Watch {
        /// Custom check command (e.g. "cargo check --workspace")
        #[arg(short, long)]
        cmd: Option<String>,
        /// Debounce interval in milliseconds (default: 350ms)
        #[arg(short, long, default_value_t = 350)]
        debounce: u64,
    },

    /// Inspect or apply pre-computed staged ghost-fixes
    Ghost {
        /// Specific Ghost-Fix ID to apply
        #[arg(short, long)]
        apply: Option<String>,
    },

    /// DevServer Sentinel: scan localhost ports and probe dev server endpoints
    #[command(alias = "devs", alias = "sentinel")]
    DevScan,

    /// Ripple Effect Radar: assess transitive blast radius and symbol call-sites
    Impact {
        /// Target symbol to analyze (e.g. struct name, fn name, type)
        symbol: String,
        /// Originating source file path
        #[arg(short, long)]
        file: String,
    },

    /// Specialist Swarm Pod: 4-role concurrent consensus DAG (Architect -> Coder -> [Reviewer + QA])
    #[command(alias = "swarm-pod", alias = "pod-swarm")]
    Pod {
        /// Development task or feature specification
        task: String,
    },

    /// Terminal Rescue: diagnose failed shell commands and suggest verified corrective fixes
    #[command(alias = "rescue")]
    Fix {
        /// Failed command line to diagnose (defaults to latest recorded crash in .hgb/crashes/)
        command: Option<String>,
        /// Exit code of the failure (default: 1)
        #[arg(short, long, default_value_t = 1)]
        exit_code: i32,
        /// Stderr captured from the run
        #[arg(long, default_value = "")]
        stderr: String,
        /// Stdout captured from the run
        #[arg(long, default_value = "")]
        stdout: String,
    },

    /// Project Memory Ledger: manage architectural decisions, tech debt, and context anchors
    #[command(alias = "mem")]
    Memory {
        /// Record a new architectural decision (ADR)
        #[arg(long)]
        record: bool,
        /// ADR title
        #[arg(short, long)]
        title: Option<String>,
        /// ADR decision description
        #[arg(long)]
        decision: Option<String>,
        /// ADR context / rationale
        #[arg(long)]
        context: Option<String>,
        /// Output low-token XML prompt context anchor
        #[arg(short, long)]
        anchor: bool,
        /// Max tokens for context anchor
        #[arg(long, default_value_t = 2000)]
        max_tokens: usize,
    },

    /// Multimodal Visual Canvas & Layout Autopsy
    #[command(alias = "inspect", alias = "layout")]
    Glance {
        /// Path to screenshot or UI image (PNG, JPEG, WebP, GIF, SVG)
        image: String,
        /// Optional path to source HTML/CSS file context
        #[arg(short, long)]
        context: Option<String>,
        /// Synthesize production UI component code (react, html, ratatui)
        #[arg(short, long)]
        synthesize: Option<String>,
    },

    /// Dependency Hallucination Firewall: verify packages against live ecosystem registries
    #[command(alias = "pkg", alias = "guard")]
    PkgCheck {
        /// Package ecosystem: crates.io, npm, or pypi
        #[arg(short, long, default_value = "crates.io")]
        ecosystem: String,
        /// Package name to verify
        name: String,
        /// Optional requested version
        #[arg(short, long)]
        version: Option<String>,
    },

    /// No-Leak Secret Sentinel: scan polyglot env var references and reconcile .env
    #[command(alias = "env")]
    EnvAudit {
        /// Generate clean git-safe .env.example template
        #[arg(short, long)]
        example: bool,
        /// Shred and sanitize secrets from a string payload
        #[arg(short, long)]
        shred: Option<String>,
        /// Target workspace directory (default: ".")
        #[arg(short, long)]
        dir: Option<String>,
        /// Specific .env file path override
        #[arg(long)]
        env_file: Option<String>,
    },

    /// Ephemeral Proxy Fabric: launch dynamic in-memory CRUD REST server on localhost
    #[command(name = "mock-proxy", alias = "proxy-server", alias = "ephemeral-proxy")]
    Proxy {
        /// Resource entity name (e.g. users, products, orders)
        #[arg(default_value = "items")]
        resource: String,
        /// Preferred port (default: ephemeral dynamic port)
        #[arg(short, long)]
        port: Option<u16>,
        /// Number of realistic synthetic items to seed (default: 5)
        #[arg(short, long, default_value_t = 5)]
        seed: usize,
        /// Optional JSON template for entity schema
        #[arg(long)]
        schema: Option<String>,
        /// Stop a running proxy server on port
        #[arg(long)]
        stop: Option<u16>,
    },

    /// Ambient Execution Recorder: retrieve post-mortem XML context dump of recent events
    #[command(alias = "history")]
    Trace {
        /// Number of recent events to include in dump (default: 20)
        #[arg(short, long, default_value_t = 20)]
        last: usize,
    },

    /// Atmospheric Git Worktrees: create and manage isolated scratch branches
    #[command(alias = "wt")]
    Worktree {
        /// Branch name for the worktree
        branch: String,
        /// Clean up and remove worktree
        #[arg(short, long)]
        cleanup: bool,
        /// Base commit or branch to branch from (default: HEAD)
        #[arg(short, long)]
        base: Option<String>,
    },

    /// Semantic Stash: tag and restore uncommitted changes with structured JSON metadata
    #[command(alias = "st")]
    Stash {
        /// Stash action: create, apply, list, drop (default: create)
        #[arg(default_value = "create")]
        action: String,
        /// Tag identifier for the stash
        #[arg(short, long)]
        tag: Option<String>,
        /// Optional description of changes
        #[arg(short, long)]
        description: Option<String>,
    },

    /// Browser Snoop: inspect devserver runtime errors, unhandled DOM exceptions, and CDP console
    #[command(alias = "snoop")]
    BrowserSnoop {
        /// Optional target URL to probe (e.g. http://localhost:3000)
        #[arg(short, long)]
        url: Option<String>,
        /// Clear recorded incidents
        #[arg(short, long)]
        clear: bool,
    },

    /// Variant Race: 3-way speculative design forking on ephemeral ports
    #[command(alias = "race")]
    VariantRace {
        /// UI prompt for the 3-way speculative race
        #[arg(short, long)]
        prompt: Option<String>,
        /// Candidate ID to pick as winner
        #[arg(long)]
        pick: Option<String>,
        /// Race ID to abort
        #[arg(long)]
        abort: Option<String>,
        /// Target race ID (for pick action)
        #[arg(long)]
        race_id: Option<String>,
    },

    /// DbSentinel: live database schema drift detection and safe auto-migration
    #[command(alias = "dbsync", alias = "db")]
    DbSentinel {
        /// Path to SQLite database file (default: sqlite.db)
        #[arg(short, long)]
        db: Option<String>,
        /// Path to expected SQL DDL file (default: schema.sql)
        #[arg(long)]
        ddl: Option<String>,
        /// Dry-run migration syntax and safety checks using transactional savepoints
        #[arg(long)]
        dry_run: bool,
        /// Apply generated migration to live database
        #[arg(long)]
        apply: bool,
        /// Migration identifier or name
        #[arg(long, default_value = "auto_migration")]
        name: String,
    },

    /// Syntax Slicer: surgical AST call-graph and type projector for token compression
    #[command(alias = "slice")]
    SyntaxSlice {
        /// Target function, struct, or symbol name
        symbol: String,
        /// Source file path
        #[arg(short, long)]
        file: String,
        /// Call graph traversal depth
        #[arg(short, long, default_value_t = 2)]
        depth: usize,
    },

    /// AutoSpec: autonomous invariant fuzzer and regression blocker
    #[command(alias = "spec")]
    AutoSpec {
        /// Synthesize golden invariant spec for function
        #[arg(long)]
        synth: Option<String>,
        /// Source file containing the function
        #[arg(short, long)]
        file: Option<String>,
        /// Run regression checks for all golden specs
        #[arg(long)]
        run: bool,
        /// Strict mode: exit with error code if any invariant fails
        #[arg(long)]
        strict: bool,
        /// List all active golden specs
        #[arg(long)]
        list: bool,
    },

    /// DriftLock: architectural DNA extractor and patch compliance auditor
    #[command(alias = "dna")]
    DriftLock {
        /// Scan workspace and extract Architectural DNA
        #[arg(long)]
        scan: bool,
        /// Audit patch file against Architectural DNA
        #[arg(long)]
        audit: Option<String>,
    },

    /// Internal helper invoked by shell integration hooks to record failed commands
    #[command(name = "crash-record", hide = true)]
    CrashRecord {
        #[arg(long)]
        cmd: String,
        #[arg(long)]
        code: i32,
        #[arg(long)]
        pwd: String,
        #[arg(long, default_value = "")]
        stderr: String,
    },

    /// Generate shell companion integration script or run 1-click frictionless Vibe onboarding
    Init {
        /// Target shell (bash, zsh, fish) or target workspace path
        #[arg(value_name = "TARGET")]
        target: Option<String>,

        /// 1-Click frictionless Vibe Coding onboarding initialization
        #[arg(long)]
        vibe: bool,

        /// Optional target directory for onboarding
        #[arg(short, long, value_name = "PATH")]
        dir: Option<PathBuf>,
    },

    /// 1-Click IDE Onboarding & MCP Configuration (Cursor, VS Code, Windsurf)
    #[command(alias = "ide-setup")]
    Setup(setup_ide::SetupArgs),

    /// Hagibis-Firefox BiDi/Marionette/MV3 zero-gap bridge control & diagnostics
    Browser {
        #[command(subcommand)]
        action: BrowserSubcommand,
    },

    /// Sovereign Apex Governance policy status, compiler & subordinate output validator
    #[command(alias = "apex-gov")]
    Apex {
        #[command(subcommand)]
        action: ApexSubcommand,
    },

    /// Locked multi-domain Cognitive OS evaluation harness & promotion gate
    Eval {
        #[command(subcommand)]
        action: EvalSubcommand,
    },

    /// Native Claude Code Onboarding & Conversational Systems Diagnostics Bridge
    #[command(alias = "claude-code")]
    Claude {
        #[command(subcommand)]
        action: ClaudeSubcommand,
    },

    /// Conversational Systems Diagnostics across live hgbd telemetry, Mojo governor, WASM & rustc traces
    #[command(alias = "diag-ask")]
    Diagnose {
        /// Natural-language diagnostic query (defaults to full overview when omitted with --stderr-file/--error)
        #[arg(num_args = 0..)]
        query: Vec<String>,

        /// Hagibis control-plane base HTTP URL (default: http://127.0.0.1:8085)
        #[arg(long, default_value = claude_code_setup::DEFAULT_CONTROL_PLANE_URL)]
        control_url: String,

        /// Optional path to Cargo / rustc compiler stderr log file
        #[arg(long)]
        stderr_file: Option<PathBuf>,

        /// Optional inline Cargo / rustc compiler stderr snippet
        #[arg(long)]
        error: Option<String>,

        /// Output structured JSON diagnostic report
        #[arg(long)]
        json: bool,
    },

    /// Generate shell completion scripts (bash, zsh, fish, powershell, elvish)
    #[command(name = "completions", alias = "completion")]
    Completions {
        /// Shell to generate completions for: bash, zsh, fish, powershell, elvish
        shell: String,
    },

    /// Universal Model Context Protocol (MCP) Client & Sovereign Stdio Server
    Mcp {
        #[command(subcommand)]
        action: Option<McpSubcommand>,
    },

    /// Manage Ephemeral "What-If" Worktree & Snapshot Timelines
    #[command(alias = "fork")]
    Timeline {
        #[command(subcommand)]
        action: TimelineSubcommand,
    },

    /// AST-Aware Visual Patch Arbiter: deconstruct diff into hunks and selectively apply
    #[command(alias = "hunk")]
    Patch {
        /// Target file path
        path: String,
        /// Modified code string or patch file path
        #[arg(short, long)]
        modified: Option<String>,
        /// Automatically accept all valid AST hunks
        #[arg(short, long)]
        accept_all: bool,
    },

    /// Instant P2P Mobile QR Live-Sync & Ephemeral Preview Tunnel
    #[command(alias = "tunnel")]
    Live {
        /// Local devserver port (e.g. 3000, 5173, 8080)
        #[arg(default_value_t = 3000)]
        port: u16,
        /// Custom session identifier
        #[arg(short, long)]
        name: Option<String>,
    },

    /// Autonomous Speculative TDD Loop ("Red-to-Green Synthesis")
    Tdd {
        /// Intent or specification prompt
        intent: String,
        /// Target function name (e.g. calculate_total)
        #[arg(short, long, default_value = "process_action")]
        target: String,
        /// Language / file extension (e.g. rs, ts, py)
        #[arg(short, long, default_value = "rs")]
        lang: String,
    },

    /// Ephemeral Micro-WASM & Capability Sandbox: execute command in clean jail
    #[command(alias = "jail")]
    Isolate {
        /// Shell command to run inside sandbox
        command: String,
        /// Arguments for the command
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,
        /// Timeout in milliseconds (default: 15000ms)
        #[arg(short, long, default_value_t = 15000)]
        timeout: u64,
    },

    /// Ambient Audio Earcon: play flow-state harmonic chime
    Chime {
        /// Cue kind: green, error, race, heal, check
        #[arg(default_value = "green")]
        cue: String,
    },

    /// Local SIMD Vector Index: index and search codebase symbols
    Index {
        /// Action: search, scan, invalidate
        #[arg(default_value = "scan")]
        action: String,
        /// Query string or target file path
        query: Option<String>,
    },

    /// Hot-Module CDP Live Patching: inject CSS or JS in-memory into running browser
    #[command(alias = "cdp")]
    Hmr {
        /// Patch kind: css, js, dom
        #[arg(short, long, default_value = "css")]
        kind: String,
        /// Target CSS selector or function name
        target: String,
        /// Property/value or function body payload
        payload: String,
    },

    /// AST Skeleton Lens: project compact typed outline with 80% token reduction
    Lens {
        /// File path to project
        path: String,
        /// Target symbol name to keep expanded
        #[arg(short, long, default_value = "")]
        symbol: String,
    },

    /// Lakandiwa Triple-Model Consensus Swarm: 3-way speculative race and auto-merge
    #[command(name = "lakandiwa-swarm", alias = "consensus-swarm")]
    LakandiwaSwarm {
        /// Coding intent or prompt
        prompt: String,
        /// Target symbol
        #[arg(short, long, default_value = "process_action")]
        symbol: String,
        /// Language extension
        #[arg(short, long, default_value = "rs")]
        lang: String,
    },

    /// Instant Database CoW Time Machine: take atomic snapshot or rollback database
    DbSnap {
        /// Database file path
        path: String,
        /// Rollback to snapshot file if specified
        #[arg(short, long)]
        rollback: Option<String>,
        /// Snapshot description
        #[arg(short, long, default_value = "Manual snapshot")]
        description: String,
    },

    /// Supply-Chain & Slopsquatting Hallucination Firewall: audit package additions
    Shield {
        /// Package names to audit
        packages: Vec<String>,
        /// Ecosystem: cargo, npm, pypi
        #[arg(short, long, default_value = "cargo")]
        ecosystem: String,
    },

    /// Zero-Ops Cloud Launchpad: deploy ephemeral serverless preview to edge with TLS
    ShipLive {
        /// Project name or slug
        #[arg(short, long, default_value = "hagibis-app")]
        name: String,
    },

    /// Living Architecture Flight Simulator: trace end-to-end request pipeline
    Flight {
        /// Endpoint name to trace (e.g. POST /checkout)
        #[arg(default_value = "POST /api/v1/checkout")]
        endpoint: String,
    },

    /// Predictive Shadow Synthesizer: speculative AST precomputation
    #[command(alias = "shadow-coder", alias = "spec-coder")]
    GhostCoder {
        /// Code prefix trigger
        prefix: String,
    },

    /// Universal Offline API Mirage: synthetic proxys & wiretapping
    Mirage {
        /// Route path (e.g. /v1/payment_intents)
        endpoint: String,
        /// HTTP method (default: GET)
        #[arg(short, long, default_value = "GET")]
        method: String,
    },

    /// In-Process Chaos Monkey & UI Invariant Fuzzer
    Chaos {
        /// Target component name (e.g. PaymentGateway)
        #[arg(default_value = "CoreService")]
        target: String,
        /// Optional idempotency key to test rapid replay bursts
        #[arg(short, long)]
        idempotency_key: Option<String>,
        /// Number of duplicate bursts (default: 5)
        #[arg(short, long, default_value_t = 5)]
        runs: usize,
    },

    /// Autonomous Night-Shift Swarm Worktree Pipeline
    Nightshift {
        /// High-level goal or feature prompt
        goal: String,
        /// Base branch to branch from (default: main)
        #[arg(short, long, default_value = "main")]
        base: String,
    },

    /// Kernel-Level Memory-Only Ghost Envs: Blake3 vault encryption and disk audit
    Vault {
        /// Passphrase to seal vault
        #[arg(short, long)]
        passphrase: Option<String>,
        /// File path of .env on disk to audit for raw secret leaks
        #[arg(short, long, default_value = ".env")]
        disk_file: String,
    },

    /// Zero-Drift Polyglot Type Lock: sync Rust structs to TypeScript & Zod schemas
    Typelock {
        /// Path to Rust source file with struct definitions
        source_file: String,
        /// Optional TypeScript file to audit for drift
        #[arg(short, long)]
        ts_file: Option<String>,
    },

    /// Spatial Cockpit Radar: 3-tier semantic zoom (Orbit, Atmosphere, Surface)
    Radar {
        /// Zoom tier: orbit, atmosphere, or surface (default: orbit)
        #[arg(default_value = "orbit")]
        tier: String,
    },

    /// Click-to-Source CDP Teleport: resolve browser DOM element to source file and AST symbol
    Teleport {
        /// DOM selector or test ID (e.g. button#checkout-btn)
        selector: String,
    },

    /// Headless Screenplay & Automated PR Loom Tape: capture animated visual proof
    Tape {
        /// Target URL to navigate and record
        #[arg(default_value = "http://localhost:3000")]
        url: String,
        /// Scenario name
        #[arg(short, long, default_value = "Feature Verification")]
        scenario: String,
    },

    /// Token FinOps & Dynamic Latency Arbitrage: route prompts between local Ollama and frontier cloud
    Finops {
        /// Prompt to evaluate for token footprint and optimal tier routing
        prompt: String,
    },

    /// Zero-Knowledge Airgap Cloak: mask sensitive credentials and PII
    Cloak {
        /// Input text or prompt to sanitize
        text: String,
        /// If true, simulate rehydrating the response
        #[arg(short, long)]
        rehydrate: bool,
    },

    /// Active SQL Interceptor & Shadow Transaction Jail: barrier against destructive queries
    SqlGuard {
        /// SQL query to inspect (e.g. DELETE FROM users;)
        sql: String,
    },

    /// Deterministic Execution Replay & Rewind-Exec: time-travel flight recorder
    Replay {
        /// Historical frame index to scrub to
        #[arg(short, long)]
        frame: Option<usize>,
    },

    /// Two-Way Visual Canvas & Live CSS/Tailwind Bi-Directional Mirror
    Canvas {
        /// Target file path (e.g. src/components/Hero.tsx)
        file: String,
        /// Old CSS class or property (e.g. p-4)
        old: String,
        /// New CSS class or property (e.g. p-6)
        new: String,
        /// Optional selector or component name
        #[arg(short, long, default_value = "div")]
        selector: String,
    },

    /// Multi-Repo Swarm & Monorepo Mesh Federator: synchronized cross-repo PRs
    Federate {
        /// Feature goal to coordinate across repos
        goal: String,
    },

    /// Relational Time-Warp Data Synthesizer: temporal proxy datasets with strict FK integrity
    TimeWarp {
        /// Number of months to simulate backwards (default: 6)
        #[arg(short, long, default_value_t = 6)]
        months: u32,
        /// Randomization seed (default: 42)
        #[arg(short, long, default_value_t = 42)]
        seed: u64,
        /// Record scale per organization (default: 5)
        #[arg(long, default_value_t = 5)]
        scale: usize,
    },

    /// Structural Invariant Guardrails & Anti-Spaghetti Linter
    Guardrails {
        /// Target workspace directory (default: current directory)
        #[arg(default_value = ".")]
        dir: String,
    },

    /// Production Crash Auto-Triage & Reproduction Pipeline
    Triage {
        /// Raw stack trace or panic dump to analyze
        trace: String,
    },

    /// Flaky Test Exterminator & Deterministic Stress Fuzzer
    Deflake {
        /// Test function name to stress test
        test: String,
        /// Optional path to test file
        #[arg(short, long)]
        file: Option<String>,
    },

    /// Associative Neural Context & Infinite Cross-Session Memory
    ContextAnchor {
        /// Optional new key to record
        #[arg(short, long)]
        key: Option<String>,
        /// Statement or decision text to record
        #[arg(short, long)]
        statement: Option<String>,
        /// Category: arch, sec, style, banned, or entity (default: arch)
        #[arg(short, long, default_value = "arch")]
        category: String,
    },

    /// Universal LSP Ghost Daemon Bridge & Inline Prediction
    GhostLsp {
        /// Target file path
        file: String,
        /// Optional prefix line
        #[arg(short, long, default_value = "pub async fn handle_checkout")]
        prefix: String,
        /// Cursor line
        #[arg(short, long, default_value_t = 1)]
        line: usize,
    },

    /// Automated Rolling Context Compactor & Semantic Tree Pruner
    Compact {
        /// Max token threshold for compaction (default: 32000)
        #[arg(short, long, default_value_t = 32000)]
        max_tokens: usize,
    },

    /// Atomic Conventional Git Micro-Commit Mirror
    MicroCommit {
        /// Feature or bugfix intent description
        intent: String,
        /// Target files or path (default: current workspace)
        #[arg(short, long, default_value = ".")]
        path: String,
    },

    /// Declarative Vibe Recipes & Runbook Engine
    Recipe {
        /// Name of recipe to run (e.g. migrate-tailwind-v4, setup-biometric-passkey)
        name: Option<String>,
        /// List all available pre-packaged recipes
        #[arg(short, long)]
        list: bool,
    },

    /// Pre-Flight Behavioral Contract Matrix Generator or NL-to-Contract Synthesizer
    #[command(args_conflicts_with_subcommands = false)]
    Contract {
        #[command(subcommand)]
        action: Option<ContractSubcommand>,
        /// Target symbol or function name (e.g. process_payment)
        symbol: Option<String>,
        /// Intent description for the contract
        #[arg(short, long, default_value = "Standard nominal processing")]
        intent: String,
    },

    /// Live Agent Flight-Graph & Real-Time Task DAG Visualizer
    FlightGraph {
        /// High-level goal or task to graph
        goal: String,
        /// Active step index (default: 2)
        #[arg(short, long, default_value_t = 2)]
        step: usize,
    },

    /// Tree-sitter PageRank Symbol Graph & Token Density Repo-Map
    #[command(alias = "rank-map")]
    RepoMapRank {
        /// Extensions to scan (comma separated or multiple flags, default: rs, ts, py, go)
        #[arg(short, long, default_values_t = vec!["rs".to_string(), "ts".to_string(), "py".to_string()])]
        exts: Vec<String>,
        /// Token budget for rendered map (default: 1024)
        #[arg(short, long, default_value_t = 1024)]
        budget: usize,
    },

    /// Cursor-Style Silent Pre-Flight Shadow Workspace & Speculative Repair
    #[command(alias = "preflight")]
    ShadowCheck {
        /// Target file path to validate in shadow workspace
        file: String,
        /// Optional path to candidate modified file (if omitted, reads file)
        #[arg(short, long)]
        candidate_file: Option<String>,
    },

    /// Claude Code-Style Terminal Stream Squeezer & High-Signal Digest
    Squeeze {
        /// Input log string or path to log file
        #[arg(short, long)]
        file: Option<String>,
        /// Max tokens for compressed output (default: 2048)
        #[arg(short, long, default_value_t = 2048)]
        max_tokens: usize,
    },

    /// Qodo-Style Test Integrity & Anti-Placebo Mutation Testing
    #[command(alias = "fuzz-test")]
    MutationAudit {
        /// Target source file to fuzz with mutations
        file: String,
    },

    /// Bolt.new-Style Visual Click-to-Code DOM Telemetry & Inspector
    #[command(alias = "inspect-dom")]
    DomInspect {
        /// Target HTML or JSX template file
        file: String,
        /// Optional CSS selector to query (.class or #id)
        #[arg(short, long)]
        selector: Option<String>,
        /// Click coordinates in format "x,y" (e.g. "150,45")
        #[arg(short, long)]
        coords: Option<String>,
    },

    /// Goose-Style Universal MCP Fleet Host Orchestrator & Multi-Server Hub
    McpHub {
        /// Action: list, discover, start, stop, call
        #[arg(default_value = "list")]
        action: String,
        /// Server name
        #[arg(short, long)]
        server: Option<String>,
        /// Tool name (for call)
        #[arg(short, long)]
        tool: Option<String>,
        /// JSON arguments (for call)
        #[arg(short, long)]
        args: Option<String>,
    },

    /// Augment Code-Style Live Graph Watcher & Incremental In-Memory Index
    #[command(alias = "graph-sync")]
    LiveGraph {
        /// Extensions to track (default: rs, ts, py)
        #[arg(short, long, default_values_t = vec!["rs".to_string(), "ts".to_string(), "py".to_string()])]
        exts: Vec<String>,
    },

    /// Warp Terminal-Style Shell Panic Interceptor & 1-Key Auto-Repair
    #[command(alias = "panic-fix")]
    ShellPanic {
        /// Exit code of failed command
        #[arg(short, long, default_value_t = 1)]
        code: i32,
        /// Failed command string
        #[arg(short = 'm', long)]
        cmd: String,
        /// Stderr output of failed command
        #[arg(short, long, default_value = "")]
        stderr: String,
    },

    /// Copilot Workspace-Style Spec -> Plan -> Diff Task Decomposer
    #[command(alias = "decompose")]
    PlanSpec {
        /// High-level feature intent or bug description
        intent: String,
    },

    /// Continue.dev & Roo Code-Style Dynamic @Context Expander
    #[command(alias = "at-expand")]
    ExpandContext {
        /// User prompt containing @-directives
        prompt: String,
    },

    /// Devin & Replit-Style Visual DOM Layout Regression Sentry
    #[command(alias = "pixel-diff")]
    VisualSentry {
        /// Path to baseline HTML/DOM snapshot
        baseline: Option<String>,
        /// Path to current HTML/DOM snapshot
        current: Option<String>,
    },

    /// Meta SapFix & Qodo-Style Continuous Autonomous Healing Loop
    HealWatch {
        /// Error string or test name to heal
        #[arg(short, long)]
        error: Option<String>,
    },

    /// Windsurf Cascade & Supermaven Next-Edit Anticipator
    #[command(alias = "predict-edit")]
    AmbientPredict {
        /// Modified source file path
        #[arg(short, long)]
        file: String,
        /// Modified symbol name
        #[arg(short, long)]
        symbol: String,
        /// Old snippet or signature
        #[arg(short, long)]
        old: Option<String>,
        /// New snippet or signature
        #[arg(short, long)]
        new: Option<String>,
    },

    /// Bolt.new & Devin Bidirectional DevTools Click-to-Source Sync
    #[command(alias = "tweak-sync")]
    CdpTweak {
        /// DOM CSS selector (e.g. 'button.checkout')
        #[arg(short, long)]
        selector: String,
        /// Property or attribute name (e.g. 'className')
        #[arg(short, long)]
        prop: String,
        /// Old attribute/property value
        #[arg(short, long)]
        old: String,
        /// New attribute/property value
        #[arg(short, long)]
        new: String,
        /// Apply changes directly to disk
        #[arg(long, default_value_t = true)]
        apply: bool,
    },

    /// Continue.dev & Roo Code Composable Modes & Live Docs Harvester
    #[command(alias = "mode-harvest")]
    PromptHarvest {
        /// Operating mode (architect, code, debug, security, doc)
        #[arg(short, long, default_value = "code")]
        mode: String,
        /// User request prompt
        #[arg(short, long)]
        prompt: String,
        /// Target documentation library or URL
        #[arg(short, long)]
        doc: Option<String>,
    },

    /// Replit Agent & WebContainers Zero-Config Ephemeral Stack Sandbox or Antigravity `sandbox exec`
    #[command(alias = "stack-sandbox", args_conflicts_with_subcommands = false)]
    Sandbox {
        #[command(subcommand)]
        action: Option<SandboxSubcommand>,
        /// Stack template name (e.g. axum-sqlite, react-fastapi)
        #[arg(short, long, default_value = "fullstack-sqlite")]
        stack: String,
        /// Tables to initialize and seed
        #[arg(long, default_values_t = vec!["users".to_string(), "orders".to_string()])]
        seed: Vec<String>,
    },

    /// Qodo & Meta SapFix Anti-Placebo Mutation Testing Gatekeeper
    #[command(alias = "mutation-gate")]
    AntiPlacebo {
        /// Target source code file
        #[arg(short, long)]
        file: Option<String>,
        /// Test code file to audit
        #[arg(short, long)]
        test: Option<String>,
    },

    /// Superpower 74: Embedded Webview HUD & Live Canvas Sidecar on localhost
    #[command(alias = "hud", alias = "canvas-hud")]
    Ui {
        /// Local port to bind HUD server
        #[arg(short, long)]
        port: Option<u16>,
        /// Preferred AI model identifier
        #[arg(short, long)]
        model: Option<String>,
    },

    /// Superpower 75: Zero-Config 1-Click Public Edge Deployer
    Deploy {
        /// Target edge provider (cloudflare, vercel, fly, vella)
        #[arg(short, long, default_value = "cloudflare")]
        provider: String,
        /// Project name or slug
        #[arg(short, long, default_value = "hagibis-app")]
        name: String,
        /// Custom public domain name
        #[arg(short, long)]
        domain: Option<String>,
        /// Write configuration files to workspace
        #[arg(long, default_value_t = true)]
        write_configs: bool,
    },

    /// Superpower 76: Visual Screenshot Annotation & Multimodal Clipboard Xerox Engine
    #[command(alias = "xerox")]
    Annotate {
        /// Raw annotation payload (JSON, SVG, base64 data URI, or natural language intent)
        #[arg(default_value = "")]
        input: String,
        /// Ingest image from system clipboard
        #[arg(short, long)]
        clipboard: bool,
    },

    /// Superpower 77: Collaborative Real-Time Multiplayer Vibe Swarm
    #[command(alias = "swarm-hub", alias = "multiplayer")]
    Pair {
        /// Multiplayer session ID
        #[arg(default_value = "vibe-room-1")]
        session: String,
        /// Action: join, status, leave
        #[arg(short, long, default_value = "join")]
        action: String,
        /// Peer display username
        #[arg(short, long, default_value = "vibe_coder")]
        username: String,
        /// Peer role: driver, navigator, reviewer, spectator
        #[arg(short, long, default_value = "driver")]
        role: String,
    },

    /// Superpower 78: Universal Companion Editor and LSP Sidecar Bridge
    #[command(alias = "bridge")]
    Companion {
        /// Target editor: vscode, neovim, helix, zed
        #[arg(default_value = "vscode")]
        editor: String,
        /// Automatically install generated config files to workspace
        #[arg(short, long)]
        install: bool,
    },

    /// Superpower 79: Instant Monetization & Auth Fabric
    #[command(alias = "monetize", alias = "stripe")]
    Saas {
        /// Project name
        #[arg(default_value = "vibe-app")]
        project: String,
        /// Provider: stripe, lemonsqueezy, paddle
        #[arg(short, long, default_value = "stripe")]
        provider: String,
        /// Target framework: nextjs, axum, express
        #[arg(short, long, default_value = "nextjs")]
        framework: String,
        /// Enable JWT auth guard
        #[arg(long, default_value_t = true)]
        auth: bool,
        /// Enable Stripe customer billing portal
        #[arg(long, default_value_t = true)]
        portal: bool,
    },

    /// Superpower 80: Full-Duplex Ambient Conversational Voice Loop
    #[command(alias = "duplex-voice", alias = "ambient-voice")]
    ContinuousVoice {
        /// Spoken turn transcript
        #[arg(default_value = "")]
        transcript: String,
        /// Speaker: user or hgb_agent
        #[arg(short, long, default_value = "user")]
        speaker: String,
        /// Acoustic energy level (0.0 to 1.0)
        #[arg(short, long)]
        energy: Option<f32>,
    },

    /// Superpower 81: Bi-Directional Figma & Design Token Synchronization
    #[command(alias = "figma-sync")]
    Figma {
        /// Figma file key or URL
        #[arg(default_value = "sample_figma_key")]
        file_key: String,
        /// Export local component to SVG canvas vector frame
        #[arg(short, long)]
        export: Option<String>,
    },

    /// Superpower 82: Autonomous Production Database Shadow Simulator & Load Tester
    #[command(alias = "stress-db", alias = "shadow-stress")]
    ShadowDb {
        /// Target database: sqlite, postgres, mysql
        #[arg(short, long, default_value = "sqlite")]
        db: String,
        /// Total simulated operations
        #[arg(short, long, default_value_t = 1000)]
        ops: usize,
        /// Concurrency workers
        #[arg(short, long, default_value_t = 8)]
        workers: usize,
    },

    /// Superpower 83: Viral Social Graph & Dynamic OpenGraph Engine
    #[command(alias = "viral", alias = "og")]
    ViralOg {
        /// Launch card title
        #[arg(default_value = "LaunchFast AI")]
        title: String,
        /// Card badge text
        #[arg(short, long, default_value = "⚡ Viral Launch")]
        badge: String,
        /// Card description
        #[arg(short, long, default_value = "Autonomous AI microkernel for elite vibe coders")]
        desc: String,
        /// Author twitter handle
        #[arg(long, default_value = "@hagibis_ai")]
        twitter: String,
    },

    /// Superpower 84: Instant Mobile QR Teleport & PWA Matrix
    #[command(alias = "qr", alias = "teleport-mobile")]
    Mobile {
        /// Target URL to teleport (local dev server or tunnel)
        #[arg(default_value = "http://127.0.0.1:3000")]
        url: String,
        /// App title for PWA manifest
        #[arg(short, long, default_value = "Hagibis Vibe App")]
        name: String,
    },

    /// Superpower 85: Live Production Telemetry Ingest & Auto-Hotfixer
    #[command(alias = "sentry", alias = "hotfix")]
    IncidentHotfix {
        /// Error message or exception string
        #[arg(default_value = "Cannot read property 'tier' of undefined")]
        error: String,
        /// Culprit source file path
        #[arg(short, long, default_value = "src/billing/checkout.ts")]
        file: String,
        /// Culprit line number
        #[arg(short, long, default_value_t = 42)]
        line: usize,
    },

    /// Superpower 86: AI Semantic Cost Gateway & Model Arbitrage
    #[command(alias = "cost-guard", alias = "gateway")]
    LlmGateway {
        /// Prompt query to route and cache
        #[arg(default_value = "Hello AI, summarize changes")]
        prompt: String,
        /// Force frontier reasoning model
        #[arg(short, long)]
        frontier: bool,
    },

    /// Superpower 87: Zero-Cookie Privacy Funnel Analytics
    #[command(alias = "funnel", alias = "telemetry-funnel")]
    Analytics {
        /// Display conversion funnel metrics
        #[arg(short, long, default_value_t = true)]
        funnel: bool,
        /// Scaffold drop-in edge route and tracking script
        #[arg(short, long)]
        scaffold: bool,
    },

    /// Superpower 88: Rails Intelligence Engine
    #[command(alias = "ror", alias = "rubyonrails")]
    Rails {
        /// Action: detect, lint, scaffold, nplusone, routes
        #[arg(default_value = "detect")]
        action: String,
        /// Target model name or file path
        #[arg(short, long)]
        target: Option<String>,
        /// Migration code or file path to lint
        #[arg(short, long)]
        migration: Option<String>,
    },

    /// Superpower 89: Persistent Project Coordinator
    #[command(alias = "coord", alias = "proj")]
    Project {
        /// Action: status, task, adr
        #[arg(default_value = "status")]
        action: String,
        /// Title for task or ADR
        #[arg(short, long)]
        title: Option<String>,
        /// Description or rationale context
        #[arg(short, long)]
        desc: Option<String>,
        /// Task status transition: pending, in_progress, completed, blocked
        #[arg(short, long)]
        status: Option<String>,
    },

    /// Superpower 90: Tiered Rules Auto-Engine
    #[command(alias = "tiered-rules")]
    RulesEngine {
        /// Active target files to evaluate rules for (comma separated)
        #[arg(short, long, default_value = "src/main.rs")]
        files: String,
        /// Optional manual rule summon mentions (comma separated)
        #[arg(short, long)]
        summon: Option<String>,
    },

    /// Superpower 91: Ticket-to-PR Autopilot (Devin-killer)
    #[command(alias = "pilot", alias = "devin")]
    Autopilot {
        /// Issue / ticket description, URL, or goal text
        #[arg(default_value = "GH-42: Implement idempotent webhook verification")]
        ticket: String,
    },

    /// Superpower 92: Agent Decision Explainer & ADR Generator (29% trust gap solver)
    #[command(alias = "why", alias = "adr")]
    Explain {
        /// Developer intent or action summary
        #[arg(default_value = "Refactored IPC socket to length-delimited framing")]
        intent: String,
        /// Diff or code snippet to analyze
        #[arg(short, long, default_value = "+ pub fn send_framed() {}")]
        diff: String,
    },

    /// Superpower 93: Merkle Tree Collaborative Codebase Index
    #[command(alias = "merkle", alias = "c-index")]
    SmartIndex {
        /// Snapshot or diff action
        #[arg(default_value = "snapshot")]
        action: String,
        /// Workspace directory to index
        #[arg(short, long, default_value = ".")]
        dir: String,
    },

    /// Superpower 94: PR / Deployment Health Monitor
    #[command(alias = "rollout", alias = "canary-watch")]
    RolloutWatch {
        /// Deployment ID to monitor
        #[arg(default_value = "prod-release-v1.4")]
        deployment_id: String,
        /// Simulated error rate percentage (0.0 to 100.0)
        #[arg(short, long, default_value_t = 0.2)]
        error_rate: f32,
        /// Simulated p99 latency in milliseconds
        #[arg(short, long, default_value_t = 45.0)]
        p99: f32,
    },

    /// Superpower 95: AI-PR Security Audit
    #[command(alias = "pr-security", alias = "sec-audit")]
    PrAudit {
        /// Target file path to scan
        #[arg(short, long, default_value = "src/lib.rs")]
        file: String,
        /// Optional file content override (or reads from disk)
        #[arg(short, long)]
        content: Option<String>,
    },

    /// Superpower 96: Ephemeral Cloud Preview Deployment
    #[command(alias = "preview", alias = "cloud-preview")]
    PreviewCloud {
        /// App name
        #[arg(default_value = "vibe-app")]
        app: String,
        /// Local port to tunnel/preview
        #[arg(short, long, default_value_t = 3000)]
        port: u16,
        /// Provider: cloudflare, fly, railway, local
        #[arg(long, default_value = "cloudflare")]
        provider: String,
        /// Time-to-live in hours (default: 4)
        #[arg(short, long, default_value_t = 4)]
        ttl: u32,
    },

    /// Superpower 97: Multi-Dev Real-Time Collaboration
    #[command(alias = "collab-mesh", alias = "peer-collab")]
    Collab {
        /// Action: status, join, intent
        #[arg(default_value = "status")]
        action: String,
        /// Peer username
        #[arg(short, long, default_value = "vibe_developer")]
        user: String,
        /// Target file for patch intent
        #[arg(short, long)]
        file: Option<String>,
        /// Line range for patch intent (e.g. "10:30")
        #[arg(long)]
        lines: Option<String>,
    },

    /// Superpower 98: Prompt A/B Engineering Workspace
    #[command(alias = "prompt-a-b", alias = "prompt-bench")]
    PromptLab {
        /// Benchmark action: run, status
        #[arg(default_value = "run")]
        action: String,
        /// System prompt variant A
        #[arg(long, default_value = "Generate code following strict architectural invariants.")]
        prompt_a: String,
        /// System prompt variant B
        #[arg(long, default_value = "You are an autonomous vibe coding agent. Write real code.")]
        prompt_b: String,
    },

    /// Superpower 99: Framework Language Intelligence Packs
    #[command(alias = "lang", alias = "framework-pack")]
    LangPack {
        /// Target workspace directory
        #[arg(default_value = ".")]
        dir: String,
    },

    /// Superpower 100: React Native & Flutter Mobile Dev Intelligence
    #[command(alias = "mobile-dev", alias = "native")]
    NativeMobile {
        /// Action: detect, crash-triage
        #[arg(default_value = "detect")]
        action: String,
        /// Workspace directory
        #[arg(short, long, default_value = ".")]
        dir: String,
        /// Raw crash stack trace for triage
        #[arg(short, long)]
        trace: Option<String>,
    },

    /// Superpower 101: Session Cost Budget Envelope & Hard Cap
    #[command(alias = "spending", alias = "finops-budget")]
    Budget {
        /// View status or record call
        #[arg(default_value = "status")]
        action: String,
        /// Set budget limit in USD
        #[arg(short, long)]
        set_limit: Option<f64>,
        /// Record simulated call cost (model name)
        #[arg(short, long)]
        record: Option<String>,
    },

    /// Superpower 102: VS Code Extension Bridge to hgbd IPC
    #[command(alias = "vscode", alias = "ide-bridge")]
    VsCodeExt {
        /// Action: scaffold, status
        #[arg(default_value = "scaffold")]
        action: String,
        /// Extension name
        #[arg(short, long, default_value = "hagibis-vibe-bridge")]
        name: String,
    },

    /// Superpower 103: Headless CI/CD & Unix Pipe Streamer
    #[command(alias = "headless")]
    Ci {
        /// Task prompt or instruction (can also pipe stdin)
        #[arg(default_value = "")]
        prompt: String,
        /// Output format: json, compact, github
        #[arg(short, long, default_value = "json")]
        format: String,
        /// Stop on first invariant failure
        #[arg(long, default_value_t = true)]
        fail_fast: bool,
    },

    /// Superpower 104: Interactive Plan Mode & Blueprint Approver
    #[command(alias = "blueprint-plan")]
    Plan {
        /// High-level goal or task
        #[arg(default_value = "Implement feature")]
        goal: String,
        /// Approve specific step ID
        #[arg(short, long)]
        approve_step: Option<String>,
        /// Reject specific step ID
        #[arg(short, long)]
        reject_step: Option<String>,
        /// Plan ID when approving/rejecting
        #[arg(short, long)]
        plan_id: Option<String>,
    },

    /// Superpower 105: Universal Issue Ingestor
    #[command(alias = "issue")]
    Ticket {
        /// Issue URL, issue key (ENG-123), or path to ticket markdown
        input: String,
    },

    /// Superpower 106: Persistent Project Memory & Context Profiles
    #[command(alias = "project-profile")]
    Profile {
        /// Project root directory path
        #[arg(default_value = ".")]
        path: String,
        /// Set indentation style (e.g. 2-spaces, 4-spaces, tabs)
        #[arg(long)]
        indent: Option<String>,
        /// Set preferred test runner
        #[arg(long)]
        test_framework: Option<String>,
    },

    /// Superpower 107: Automated Git Pre-Commit / Pre-Push Security Guardrails
    #[command(alias = "git-hook")]
    Hook {
        /// Action: install, pre-commit, pre-push
        #[arg(default_value = "install")]
        action: String,
        /// Files to scan during pre-commit check
        #[arg(short, long)]
        files: Vec<String>,
    },

    /// Superpower 108: Style Guide & Architectural DNA Harvester
    #[command(alias = "style-dna", alias = "harvest-dna")]
    Conventions {
        /// Repository root path
        #[arg(default_value = ".")]
        path: String,
        /// Force re-harvesting ignoring cache
        #[arg(short, long)]
        force: bool,
    },

    /// Superpower 109: Parallel Multi-Session Autopilot Worktree Swarm
    #[command(alias = "worktree-swarm")]
    Queue {
        /// Action: enqueue, status
        #[arg(default_value = "status")]
        action: String,
        /// Tasks to enqueue (multiple flags supported)
        #[arg(short, long)]
        tasks: Vec<String>,
        /// Max concurrency
        #[arg(short, long, default_value_t = 4)]
        concurrency: usize,
    },

    /// Superpower 110: Agentic PR Code Reviewer & Inline Diff Commenter
    #[command(alias = "bugbot")]
    Review {
        /// Path to diff patch file, or inline diff string
        #[arg(default_value = "")]
        diff: String,
    },

    /// Superpower 111: Autonomous SWE-Bench & Coding Rigor Harness
    #[command(alias = "swe-bench")]
    Benchmark {
        /// Benchmark suite name (swe-bench-lite, humaneval, hgb-rigor-matrix)
        #[arg(default_value = "hgb-rigor-matrix")]
        suite: String,
        /// Model to evaluate
        #[arg(short, long)]
        model: Option<String>,
    },

    /// Superpower 112: 90-Second MVP Full-Stack Synthesizer
    #[command(alias = "scaffold-mvp")]
    Quickstart {
        /// Prompt describing the application to generate
        description: String,
        /// Framework preset: nextjs-tailwind, rust-axum-htmx, fastapi-react
        #[arg(short, long, default_value = "nextjs-tailwind")]
        framework: String,
        /// App directory name
        #[arg(short, long, default_value = "vibe-app")]
        name: String,
    },

    /// Superpower 113: Decentralized Community Agent Fleet & Plugin Marketplace
    #[command(alias = "plugins")]
    Registry {
        /// Action: search, install, list
        #[arg(default_value = "list")]
        action: String,
        /// Search query or plugin ID to install
        #[arg(short, long, default_value = "")]
        target: String,
    },

    /// Superpower 114: Blake3 Cryptographic AI Code Authorship Ledger
    #[command(alias = "code-provenance", alias = "ai-ledger")]
    Authorship {
        /// File path to audit line-by-line authorship
        file: String,
    },

    /// Superpower 115: Encrypted Remote Daemon Tunnel & Cockpit Steering
    #[command(alias = "remote-steer")]
    Remote {
        /// Remote host IP or domain
        host: String,
        /// Remote port
        #[arg(short, long, default_value_t = 8443)]
        port: u16,
        /// PSK authentication token
        #[arg(short, long, default_value = "")]
        token: String,
    },

    /// Superpower 116: Unified Observation Bus
    #[command(alias = "observe-bus", alias = "obs")]
    Observe {
        /// Number of recent observation events to inspect
        #[arg(short, long, default_value_t = 50)]
        limit: usize,
    },

    /// Superpower 117: Zero-Config Managed Full-Stack Preset Fabric
    #[command(alias = "managed-stack")]
    Stack {
        /// Project name
        #[arg(default_value = "vibe-production-app")]
        name: String,
        /// Enable Supabase (Auth + Postgres)
        #[arg(long, default_value_t = true)]
        supabase: bool,
        /// Enable Stripe (Billing + Webhooks)
        #[arg(long, default_value_t = true)]
        stripe: bool,
        /// Enable Tailwind / shadcn UI
        #[arg(long, default_value_t = true)]
        tailwind: bool,
        /// Enable Cloudflare Workers Edge
        #[arg(long, default_value_t = false)]
        cloudflare: bool,
    },

    /// Superpower 118: Recursive Self-Evolution & Autonomous DPO Distillation Engine
    #[command(alias = "self-evolve", alias = "dpo")]
    Evolve {
        /// Base model identifier to distill / evolve
        #[arg(default_value = "hagibis-core")]
        model: String,
        /// Maximum generations to simulate
        #[arg(short, long, default_value_t = 3)]
        generations: usize,
        /// Minimum win-rate threshold for preference acceptance
        #[arg(long, default_value_t = 0.85)]
        threshold: f64,
    },

    /// Superpower 119: OS-Level Desktop Computer-Use & Multi-Modal Window Sentry
    #[command(alias = "os-control", alias = "desktop-sentry")]
    Desktop {
        /// Desktop action: inspect, click, key, type, drag
        #[arg(default_value = "inspect")]
        action: String,
        /// X coordinate for click/drag
        #[arg(short, long, default_value_t = 0)]
        x: i32,
        /// Y coordinate for click/drag
        #[arg(short, long, default_value_t = 0)]
        y: i32,
        /// Text payload for typing or key name
        #[arg(short, long, default_value = "")]
        text: String,
    },

    /// Superpower 120: Formal Mathematical Verification & SMT Solver Proof Engine
    #[command(alias = "formal-verify", alias = "smt-proof")]
    VerifyProof {
        /// Target source file to verify
        #[arg(default_value = "src/lib.rs")]
        target: String,
        /// SMT Solver: z3, cvc5, kani
        #[arg(short, long, default_value = "z3")]
        solver: String,
        /// Formally verify absence of integer overflows
        #[arg(long, default_value_t = true)]
        overflows: bool,
        /// Formally verify slice bounds safety
        #[arg(long, default_value_t = true)]
        bounds: bool,
    },

    /// Superpower 121: Enterprise Distributed Monorepo Hypergraph & Build Cache
    #[command(alias = "hypergraph", alias = "mono")]
    Monorepo {
        /// Action: analyze or blast-radius
        #[arg(default_value = "analyze")]
        action: String,
        /// Comma-separated list of changed files for blast radius calculation
        #[arg(short, long, default_value = "")]
        files: String,
    },

    /// Superpower 122: Embedded Firmware, Microcontroller & HDL Lab
    #[command(alias = "embedded-lab", alias = "firmware")]
    Embedded {
        /// Target MCU architecture: arm, esp32, riscv, avr
        #[arg(default_value = "arm")]
        arch: String,
        /// Source file or snippet to analyze
        #[arg(short, long, default_value = "src/main.rs")]
        file: String,
        /// Enforce strict no_std bare-metal compatibility
        #[arg(long, default_value_t = true)]
        no_std: bool,
        /// Validate FreeRTOS task deadlock freedom
        #[arg(long, default_value_t = true)]
        freertos: bool,
    },

    /// Superpower 123: Native App Store Release & Fastlane Orchestrator
    #[command(alias = "app-store", alias = "fastlane")]
    StoreRelease {
        /// App Platform: ios, android, macos, windows
        #[arg(default_value = "ios")]
        platform: String,
        /// Release track: internal, alpha, beta, production
        #[arg(short, long, default_value = "beta")]
        track: String,
        /// Bundle identifier (e.g. com.hagibis.app)
        #[arg(short, long, default_value = "com.hagibis.app")]
        bundle_id: String,
        /// Version string (e.g. 1.0.0)
        #[arg(short, long, default_value = "1.0.0")]
        version: String,
    },

    /// Superpower 124: Local Neural Speech Synthesis Engine
    #[command(alias = "tts", alias = "speak")]
    VoiceTts {
        /// Text message to synthesize
        #[arg(default_value = "Hagibis vibe system is fully operational.")]
        text: String,
        /// Voice model: piper-en-lessac, piper-en-amy, kokoro-82m, vits-neutral
        #[arg(short, long, default_value = "piper-en-lessac")]
        voice: String,
        /// Speaking rate (0.5 to 2.0)
        #[arg(short, long, default_value_t = 1.0)]
        rate: f32,
        /// List available neural voices
        #[arg(long)]
        list_voices: bool,
    },

    /// WASI & WebAssembly Component Orchestration
    #[command(alias = "wasm")]
    WasmFabric {
        #[arg(default_value = "orchestrate")]
        action: String,
    },

    /// Autonomous Tech-Debt Exterminator
    #[command(alias = "debt")]
    DebtShredder {
        #[arg(default_value = "shred")]
        action: String,
    },

    /// Agentic Security Sandboxing via MicroVMs
    #[command(alias = "firecracker")]
    FirecrackerShield {
        #[arg(default_value = "start")]
        action: String,
    },

    /// Hyper-Local NPU AI Offloading
    #[command(alias = "npu")]
    NpuNative {
        #[arg(default_value = "offload")]
        action: String,
    },

    /// Multi-Modal Vision-to-Code Real-Time Sync
    #[command(alias = "vision")]
    VisionSync {
        #[arg(default_value = "sync")]
        action: String,
    },

    /// AI-Native RAG & Vector Database Scaffolding
    #[command(alias = "rag")]
    RagStack {
        #[arg(default_value = "scaffold")]
        action: String,
    },
    Studio {
        /// Local port for WYSIWYG canvas server (default: 4000)
        #[arg(short, long)]
        port: Option<u16>,
        /// Component ID to test patching
        #[arg(long)]
        patch_component: Option<String>,
        /// CSS class to add via visual patch
        #[arg(long)]
        add_class: Option<String>,
    },

    /// Visual IDE GUI & Inline Diffing Cockpit (TrueColor ANSI + Myers SES intra-line highlighting)
    #[command(alias = "inline-diff")]
    DiffUi {
        /// Original / baseline file path (or target file when diffing against git HEAD)
        original: String,
        /// Modified file path (optional; defaults to comparing original file on disk against git HEAD)
        modified: Option<String>,
        /// Render side-by-side split diff layout instead of unified inline diff
        #[arg(short, long)]
        side_by_side: bool,
        /// Interactive live acceptance cockpit (navigate hunks with Tab to accept, Esc to discard)
        #[arg(short, long)]
        interactive: bool,
    },

    /// Hagibis Sovereign PWA Studio & Cursor IDE Cockpit (Axum + WebSockets + Monaco + ServiceWorker)
    #[command(alias = "gui", alias = "pwa", alias = "visual-ide")]
    Ide {
        /// Optional workspace directory or file path to open (defaults to current directory)
        #[arg(value_name = "PATH")]
        path: Option<std::path::PathBuf>,

        /// Launch as standalone desktop PWA app (default: true)
        #[arg(long, default_value_t = true)]
        pwa: bool,

        /// Unified Web mode (deprecated alias for --pwa)
        #[arg(long, default_value_t = true, hide = true)]
        web: bool,

        /// Custom port for PWA Studio server (default: 4173)
        #[arg(short, long, default_value_t = 4173)]
        port: u16,

        /// Do not automatically launch PWA browser/standalone window
        #[arg(long)]
        no_open: bool,

        /// Require secure auth token for remote hosting
        #[arg(long)]
        token: Option<String>,

        /// Auto-generate a high-entropy security token on launch
        #[arg(long)]
        generate_token: bool,

        /// Optional initial route (e.g. "/" or "/cockpit")
        #[arg(long)]
        route: Option<String>,

        /// Enable low-spec 8GB RAM single-renderer mode (accepts true/false)
        #[arg(long, default_value_t = true, action = clap::ArgAction::Set)]
        low_spec: bool,
    },

    /// Hybrid Dual-Brain Orchestration Engine (Clear Routing, Sandboxed Quality Verification, Escalation, Shared Context, Privacy Firewall & Scorecards)
    #[command(alias = "orchestrate", alias = "dual-brain")]
    Hybrid {
        /// Task specification or prompt to execute
        task: Option<String>,

        /// Display the performance and cost-arbitrage scorecard
        #[arg(long, alias = "scorecard")]
        benchmark: bool,

        /// Specific target file path to inspect, modify, or verify
        #[arg(short, long)]
        target: Option<String>,

        /// Force execution on Local Edge tier (Ollama / GGUF)
        #[arg(long)]
        force_local: bool,

        /// Force execution on Frontier Codex tier
        #[arg(long)]
        force_codex: bool,

        /// Run privacy firewall and outbound data sovereignty audit only
        #[arg(long)]
        privacy_check: bool,

        /// Custom deterministic compiler or verification command (e.g. "cargo check", "cargo test")
        #[arg(long)]
        check_command: Option<String>,

        /// Grant explicit consent to outbound remote API transmission of sensitive code
        #[arg(long)]
        consent: bool,
    },

    /// Dynatune Hardware Sentry & Kernel Synergy (Thermal safeguards, CPU governor, PSI memory pressure, dynamic throttling)
    #[command(alias = "hardware-sentry", alias = "thermal")]
    Dynatune {
        /// Output hardware metrics and safeguards as structured JSON
        #[arg(long)]
        json: bool,
    },

    /// Automated Masterclass & Architecture Documentation Pipeline (Compiles 85-page PDF artifact)
    #[command(alias = "docs-gen", alias = "build-pdf")]
    Masterclass {
        /// Force re-generation even if cached
        #[arg(long, short)]
        force: bool,
    },

    /// WebAssembly (hgb-wasm-kernel) Plugin System: sandboxed execution of user-defined agent tools
    #[command(alias = "plugin-kernel", alias = "wasm-exec")]
    WasmPlugin {
        /// Path to .wasm plugin file
        wasm_path: String,
        /// JSON input string to pass to the tool
        #[arg(default_value = "{}")]
        input: String,
    },

    /// Local Ollama Inference Routing Pipeline (Heuristic offloading of routine tasks to local models, $0.00 cost)
    #[command(alias = "local-infer", alias = "infer-route")]
    OllamaRoute {
        /// Prompt or code to analyze
        prompt: String,
        /// Force local Ollama execution
        #[arg(long)]
        force_local: bool,
        /// Force cloud frontier execution
        #[arg(long)]
        force_remote: bool,
    },

    /// Dual-Layer Secure Execution Engine (Fast Wasm Sandbox + Heavy Firecracker MicroVM)
    #[command(alias = "dual-layer", alias = "microvm")]
    DualSandbox {
        /// Workload name, file, or command
        workload: String,
        /// Optional explicit shell command to run in microVM
        #[arg(long, short)]
        command: Option<String>,
    },

    /// Semantic Query Cache: inspect cached prompt embeddings, hit rates, and latency savings
    #[command(alias = "cache-stats", alias = "sem-cache")]
    SemanticCache {
        /// Clear all cached entries
        #[arg(long)]
        clear: bool,
    },

    /// Bare-Metal Telemetry & Kernel Optimizer Bridge (intel_pstate, MGLRU, EPP, dynatune)
    #[command(alias = "kernel", alias = "governor")]
    BareMetal {
        /// Switch to performance boost mode
        #[arg(long)]
        boost: bool,
        /// Switch to power-saving / relax mode
        #[arg(long)]
        relax: bool,
        /// Set specific kernel profile (performance, balanced, powersave)
        #[arg(long, short)]
        profile: Option<String>,
    },

    /// Stateful WebAssembly Edge Sync & Cloudflare Workers Migration (WIT bindings)
    #[command(alias = "wasm-migrate", alias = "wasm-edge-sync")]
    WasmSync {
        /// Target node or tier (edge, worker, local, firecracker)
        #[arg(long, short, default_value = "edge")]
        target: String,
        /// Package deployment bundle for Cloudflare Workers (wrangler.toml)
        #[arg(long)]
        bundle: bool,
        /// Initial memory pages count (64KB each)
        #[arg(long, default_value_t = 4)]
        pages: usize,
        /// Step instruction count
        #[arg(long, default_value_t = 1000)]
        step: u64,
        /// Show status of Wasm distributed state
        #[arg(long)]
        status: bool,
    },

    /// Zero-Copy WebAssembly Execution Hot-Pool
    #[command(alias = "hot-pool", alias = "pool")]
    WasmPool {
        /// Show status of the Wasm hot pool
        #[arg(long)]
        status: bool,
        /// Pre-warm specific WASM modules
        #[arg(long, num_args = 1..)]
        prewarm: Vec<String>,
        /// Path to WASM module to execute
        #[arg(long)]
        exec: Option<String>,
        /// Input JSON or string
        #[arg(long, default_value = "{}")]
        input: String,
    },

    /// Adaptive Power-Aware Scheduler (Ollama + Dynatune)
    #[command(alias = "power-tune", alias = "adaptive-tune")]
    PowerScheduler {
        /// Show status and live thermal profile
        #[arg(long)]
        status: bool,
        /// Schedule an inference task
        #[arg(long)]
        schedule: bool,
        /// Requested hardware execution threads
        #[arg(long)]
        threads: Option<usize>,
    },

    /// Unified Distributed Event Bus (Tokio Broadcast Streamer)
    #[command(alias = "events", alias = "event-bus")]
    Bus {
        /// Show status of the event bus
        #[arg(long)]
        status: bool,
        /// Live follow stream of events in real time
        #[arg(long, short)]
        follow: bool,
        /// Filter events by topic
        #[arg(long, short)]
        topic: Option<String>,
        /// Publish a discrete event: --publish <topic> <payload_json>
        #[arg(long, num_args = 2)]
        publish: Vec<String>,
    },

    /// Superpower 1: Native Ollama Integration & Hardware-Aware Routing
    #[command(name = "hw-route", alias = "model-route")]
    HwRoute {
        /// Task complexity: heavy, standard, lint, deterministic
        #[arg(short, long)]
        complexity: Option<String>,
        /// Show live hardware telemetry and router status
        #[arg(long)]
        status: bool,
    },

    /// Superpower 2: Distributed MicroVM Swarms via Firecracker & WASM
    #[command(name = "microvm-swarm", alias = "swarm-sandbox")]
    MicroVmSwarm {
        /// Code string or file to execute in isolated sandbox
        #[arg(short, long)]
        code: Option<String>,
        /// Language / runtime: rust, wasm, bash, python
        #[arg(short, long, default_value = "rust")]
        language: String,
        /// Force heavy microVM / CoW isolation tier
        #[arg(long)]
        heavy: bool,
        /// Show swarm virtualization status
        #[arg(long)]
        status: bool,
    },

    /// Superpower 4: Autonomous Self-Patching & Continuous Learning Loop
    #[command(name = "self-patch", alias = "auto-patch")]
    SelfPatch {
        /// Trigger autonomous self-patching and learning cycle
        #[arg(long)]
        trigger: bool,
        /// Optional context log or error message to triage
        #[arg(short, long)]
        log: Option<String>,
        /// Show status of synthesized patches and DPO dataset
        #[arg(long)]
        status: bool,
    },

    /// Elite Superpower 1: Distributed Vector & Event Streaming Engine
    #[command(name = "vector-stream", alias = "vstream", alias = "vec-stream")]
    VectorStream {
        /// Collection name
        #[arg(short, long, default_value = "default")]
        collection: String,
        /// Query text or comma-separated float vector
        #[arg(short, long)]
        query: Option<String>,
        /// Upsert vector entry: ID, comma-separated floats, and metadata
        #[arg(long, num_args = 3, value_names = ["ID", "EMBEDDING", "METADATA"])]
        upsert: Option<Vec<String>>,
        /// Top-K nearest neighbors
        #[arg(short, long, default_value_t = 5)]
        top_k: usize,
        /// Minimum similarity score
        #[arg(short, long, default_value_t = 0.0)]
        min_score: f32,
        /// Show vector engine status and active collections
        #[arg(long)]
        status: bool,
    },

    /// Autonomous Self-Healing & Profile-Guided Code Super-Optimization
    #[command(name = "self-optimize", alias = "self_optimize", alias = "optimize")]
    SelfOptimize {
        /// Optional target file or directory path to analyze and optimize
        #[arg(short, long)]
        target: Option<PathBuf>,

        /// Enable production profile-guided optimization mode
        #[arg(short, long)]
        profile: bool,

        /// Maximum optimization and self-healing iterations (default: 3)
        #[arg(short, long, default_value_t = 3)]
        max_iterations: usize,

        /// Dry-run mode: verify optimizations in sandbox without writing to workspace disk
        #[arg(short = 'd', long)]
        dry_run: bool,
    },

    /// Elite Superpower 2: Autonomous Self-Healing Compilation Loop
    #[command(name = "self-heal", alias = "heal-loop", alias = "fix-compile")]
    SelfHeal {
        /// Target source file path to heal
        #[arg(short, long)]
        file: Option<String>,
        /// Candidate code string or file content
        #[arg(short, long)]
        code: Option<String>,
        /// Explicit compiler command (e.g. cargo check, zig test, python3 -m py_compile)
        #[arg(long)]
        command: Option<String>,
        /// Max autonomous healing retry iterations
        #[arg(short, long, default_value_t = 3)]
        max_retries: usize,
        /// Show self-healing interceptor status
        #[arg(long)]
        status: bool,
        /// Run compilation diagnostic verification (cargo check)
        #[arg(long)]
        check: bool,
        /// Run test suite verification (cargo test)
        #[arg(long)]
        test: bool,
        /// Run benchmark regression monitoring (>5% latency degradation)
        #[arg(long)]
        bench: bool,
        /// Atomically commit verified First-Green patch to workspace disk
        #[arg(long, default_value_t = false)]
        auto_apply: bool,
    },

    /// Elite Superpower 3: JIT GPU/NPU Offloading & Dynatune Resource Allocator
    #[command(name = "jit-alloc", alias = "gpu-jit", alias = "resource-tune")]
    JitAlloc {
        /// Boost hardware execution resources for active workload
        #[arg(long)]
        boost: bool,
        /// Relax hardware execution resources back to powersave/balanced
        #[arg(long)]
        relax: bool,
        /// Target PID to boost (defaults to heavy active processes)
        #[arg(short, long)]
        pid: Option<i32>,
        /// Comma-separated CPU core indices to bind (e.g. 0,1)
        #[arg(short, long)]
        cores: Option<String>,
        /// Apply priority renice (-5)
        #[arg(long)]
        priority: bool,
        /// Show status and telemetry
        #[arg(long)]
        status: bool,
    },

    /// Elite Superpower 4: Zero-Copy WebAssembly Shared Memory Pipelines
    #[command(name = "wasm-shm", alias = "shm-pipe", alias = "wasm-zero-copy")]
    WasmShm {
        /// Run high-throughput zero-copy stream benchmark
        #[arg(long)]
        bench: bool,
        /// Benchmark chunk size in Kilobytes (default 64 KB)
        #[arg(long, default_value_t = 64)]
        chunk_kb: usize,
        /// Benchmark iterations count (default 20 iterations)
        #[arg(short, long, default_value_t = 20)]
        iterations: usize,
        /// Show shared memory status and capacity
        #[arg(long)]
        status: bool,
    },

    /// Pillar 1: Neural Coprocessor & Local Model Hot-Swapping
    #[command(alias = "coproc", alias = "smart-router")]
    NeuralCoprocessor {
        /// Developer prompt to inspect and route
        #[arg(short, long)]
        prompt: Option<String>,
        /// Show neural coprocessor hardware and inventory status
        #[arg(long)]
        status: bool,
    },

    /// Pillar 2: Zero-Copy POSIX Shared Memory Ring Buffer
    #[command(alias = "ring-buffer", alias = "shm-ring-pipe")]
    ShmRing {
        /// Push string data into shared memory ring buffer
        #[arg(long)]
        push: Option<String>,
        /// Pop bytes from shared memory ring buffer
        #[arg(long)]
        pop: Option<usize>,
        /// Run nanosecond throughput benchmark
        #[arg(long)]
        bench: bool,
        /// Benchmark chunk size in bytes (default 4096)
        #[arg(long, default_value_t = 4096)]
        chunk_size: usize,
        /// Benchmark iterations count (default 50)
        #[arg(short, long, default_value_t = 50)]
        iterations: usize,
        /// Show shared memory ring buffer status
        #[arg(long)]
        status: bool,
    },

    /// Pillar 3: Self-Healing Autonomous Daemon Loops
    #[command(alias = "daemon-heal", alias = "daemon-heal-loop")]
    SelfHealingDaemon {
        /// Trigger autonomous self-healing loop
        #[arg(long)]
        trigger: bool,
        /// Verification command to execute (e.g. cargo check, zig test)
        #[arg(short, long)]
        command: Option<String>,
        /// Target file path to diagnose and repair
        #[arg(short, long)]
        file: Option<String>,
        /// Show self-healing daemon status and recent reports
        #[arg(long)]
        status: bool,
    },

    /// Pillar 4: Distributed P2P Swarm Mesh
    #[command(alias = "p2p-mesh", alias = "peer-mesh")]
    SwarmMesh {
        /// Delegate workload payload to best idle peer node
        #[arg(long)]
        delegate: Option<String>,
        /// Workload kind (compile, wasm, embed, tool)
        #[arg(short, long, default_value = "compile")]
        kind: String,
        /// Sync key-value pair to encrypted distributed DHT
        #[arg(long)]
        sync_dht: Option<String>,
        /// Show swarm mesh active peers and DHT status
        #[arg(long)]
        status: bool,
    },

    /// Pillar 1: Zero-Overhead IPC via Shared Memory & Unix Domain Sockets
    #[command(name = "shm-ipc", alias = "ipc-bench")]
    ShmIpc {
        /// Execute live nanosecond throughput benchmark comparing loopback vs SHM
        #[arg(long)]
        bench: bool,
        /// Show SHM-IPC bridge status and ring buffer telemetry
        #[arg(long)]
        status: bool,
        /// Benchmark chunk size in bytes (default: 8192)
        #[arg(long, default_value_t = 8192)]
        chunk_size: usize,
        /// Benchmark iterations count (default: 50)
        #[arg(short, long, default_value_t = 50)]
        iterations: usize,
    },

    /// Pillar 2: Autonomous Multi-Agent Swarm Orchestration
    #[command(name = "actor-swarm", alias = "swarm-debate", alias = "agent-swarm")]
    ActorSwarm {
        /// Task requirements to debate and autonomously synthesize
        #[arg(short, long)]
        task: Option<String>,
        /// Maximum debate and refinement rounds (default: 2)
        #[arg(short, long, default_value_t = 2)]
        rounds: usize,
        /// Show actor roles and swarm engine status
        #[arg(long)]
        status: bool,
    },

    /// Pillar 3: Distributed Edge-to-Cloud State Synchronization
    #[command(name = "crdt-sync", alias = "edge-sync", alias = "crdt")]
    CrdtSync {
        /// Export delta sync JSON payload for Cloudflare Workers KV / Durable Objects
        #[arg(long)]
        export: bool,
        /// Import and merge remote delta sync JSON payload
        #[arg(long)]
        merge: Option<String>,
        /// Show active vector clock, ADRs, skills, and style preferences status
        #[arg(long)]
        status: bool,
    },

    /// Pillar 4: Hardware-Aware Dynamic CPU Governor Integration
    #[command(name = "cpu-governor", alias = "gov-tune", alias = "dynatune-boost")]
    CpuGovernor {
        /// Boost CPU governor and EPP for heavy workload (compile, llm, test, wasm)
        #[arg(long)]
        boost: Option<String>,
        /// Relax CPU governor and EPP back to baseline / powersave
        #[arg(long)]
        relax: bool,
        /// Show active governor, EPP, turbo boost, core frequencies, and thermal status
        #[arg(long)]
        status: bool,
    },

    /// Pillar 1: Hardware Telemetry Optimizer (dynatune & kernel-optimizer bridge)
    #[command(name = "hw-optimizer", alias = "hw-opt")]
    HwOptimizer {
        /// Show active governor, EPP, MGLRU active, memory PSI avg10, CPU temp, and throttling
        #[arg(long)]
        status: bool,
        /// Boost CPU governor and EPP for workload (compile, llm, test, wasm)
        #[arg(long)]
        boost: Option<String>,
        /// Relax CPU governor and EPP back to baseline / powersave
        #[arg(long)]
        relax: bool,
    },

    /// Pillar 2: Ollama Speculative Orchestrator & Task Splitter
    #[command(name = "ollama-speculative", alias = "spec-infer", alias = "ollama-split")]
    OllamaSpeculative {
        /// Run speculative decoding inference on prompt
        #[arg(long)]
        prompt: Option<String>,
        /// Evaluate prompt and autonomous task splitting routing
        #[arg(long)]
        split: Option<String>,
        /// Fast small draft model (default: qwen2.5-coder:1.5b)
        #[arg(long)]
        draft: Option<String>,
        /// Larger sovereign target model (default: phi3:3.8b)
        #[arg(long)]
        target: Option<String>,
    },

    /// Pillar 3: WebAssembly (hgb-wasm-kernel) Plugin Marketplace
    #[command(name = "wasm-skills", alias = "skill-market", alias = "wasm-market")]
    WasmSkills {
        /// List all loaded and built-in WebAssembly skills
        #[arg(long)]
        list: bool,
        /// Path to .wasm file to dynamically hot-load into daemon
        #[arg(long)]
        hot_load: Option<String>,
        /// Name identifier for hot-loaded skill
        #[arg(long)]
        name: Option<String>,
        /// Execute skill by name
        #[arg(long)]
        exec: Option<String>,
        /// Payload string to pass to skill
        #[arg(long, default_value = "")]
        payload: String,
    },

    /// Pillar 4: Ephemeral Code Execution Sandboxes (Firecracker & Landlock CoW)
    #[command(name = "microvm-exec", alias = "vm-exec", alias = "microvm-sandbox")]
    MicrovmExec {
        /// Code string or script to execute inside ephemeral sandbox
        #[arg(long)]
        code: String,
        /// Workload language (bash, python, rust, javascript)
        #[arg(long, default_value = "bash")]
        lang: String,
        /// Path to .patch file to apply inside ephemeral sandbox before execution
        #[arg(long)]
        patch: Option<String>,
    },

    /// Three-Pillar Expansion: Pillar 1: Hybrid Kernel-Level Acceleration (dynatune & kernel-optimizer)
    #[command(name = "kernel-boost", alias = "hybrid-accel", alias = "mglru-tune")]
    KernelBoost {
        /// Query live hybrid kernel telemetry & MGLRU status
        #[arg(long)]
        status: bool,
        /// Workload to boost hardware for (compile, test, llm, wasm, embed)
        #[arg(long)]
        boost: Option<String>,
        /// Relax hardware back to powersave / balanced baseline
        #[arg(long)]
        relax: bool,
    },

    /// Three-Pillar Expansion: Pillar 2: Distributed P2P WASM Mesh Networking
    #[command(name = "wasm-mesh", alias = "mesh-compute", alias = "p2p-wasm")]
    WasmMesh {
        /// Query peer nodes and active mesh state
        #[arg(long)]
        status: bool,
        /// Publish a WASM package to the mesh
        #[arg(long)]
        publish: Option<String>,
        /// Path to .wasm file to publish
        #[arg(long)]
        wasm: Option<String>,
        /// Capabilities for published module (comma-separated, e.g. "fs_read,crypto")
        #[arg(long)]
        caps: Option<String>,
        /// Execute a task across the mesh
        #[arg(long)]
        exec: Option<String>,
        /// Payload string for mesh execution
        #[arg(long, default_value = "")]
        payload: String,
        /// Require Firecracker microVM hardware sandbox isolation
        #[arg(long)]
        microvm: bool,
    },

    /// Three-Pillar Expansion: Pillar 3: Proactive Autonomous Feedback Loops
    #[command(name = "vibe-watcher", alias = "self-heal-loop", alias = "vibe-watch")]
    VibeWatcher {
        /// Query vibe-coding watcher status and auto-healed statistics
        #[arg(long)]
        status: bool,
        /// Run an immediate watch & self-healing cycle on target path
        #[arg(long)]
        trigger: Option<String>,
        /// Custom test/check command to invoke (e.g. "cargo test")
        #[arg(long)]
        cmd: Option<String>,
        /// View recent cycle history
        #[arg(long)]
        history: bool,
    },

    /// Superpower 1: Direct Local Ollama Pipeline Acceleration & SQLite Mutation Vector Mesh
    #[command(name = "ollama-sibling", alias = "sibling-ollama", alias = "ollama-vector")]
    OllamaSibling {
        /// Inspect sibling Ollama engine state, active models, and Dynabook patch
        #[arg(long)]
        status: bool,
        /// Synchronize a file into SQLite mutation vector database (.hgb/mutation_vectors.db)
        #[arg(long)]
        sync: Option<String>,
        /// Semantic search query over stored file mutation vectors
        #[arg(long)]
        query: Option<String>,
        /// Number of top similarity matches to retrieve
        #[arg(long, default_value_t = 3)]
        top_k: usize,
    },

    /// Strategic Upgrade 1: Native Hardware Synergy with Local AI Runtimes
    #[command(name = "hw-synergy", alias = "synergy", alias = "vitals-route")]
    HwSynergy {
        /// Show live hardware & AI runtime telemetry report
        #[arg(long)]
        status: bool,
        /// Evaluate workload scheduling decision for specified task intensity (e.g. coding, deterministic, minimal)
        #[arg(long)]
        evaluate: Option<String>,
    },

    /// Strategic Upgrade 2: Distributed MicroVM Swarms & Agent Mesh via Firecracker & WASM
    #[command(name = "agent-mesh", alias = "microvm-mesh", alias = "swarm-mesh-v2")]
    AgentMesh {
        /// Show distributed task queue, worker pools, and heartbeat status
        #[arg(long)]
        status: bool,
        /// Submit a new task into the distributed priority queue
        #[arg(long)]
        submit: Option<String>,
        /// Payload data or script for submitted task
        #[arg(long, default_value = "")]
        payload: String,
        /// Worker tier preference (fast, heavy, auto)
        #[arg(long, default_value = "auto")]
        worker: String,
        /// List all registered workers and heartbeats
        #[arg(long)]
        workers: bool,
    },

    /// Strategic Upgrade 3: Advanced Vector Memory & Long-Horizon Self-Correction
    #[command(name = "episodic-mem", alias = "vector-memory", alias = "reflection-loop")]
    EpisodicMem {
        /// Show status of episodic vector memory database
        #[arg(long)]
        status: bool,
        /// Query semantically similar past failures and self-correction reflections
        #[arg(long)]
        query: Option<String>,
        /// Store an episode: task specification
        #[arg(long)]
        store: Option<String>,
        /// Lesson learned for stored episode
        #[arg(long, default_value = "Manual verification")]
        lesson: String,
        /// Mark episode as failure instead of success
        #[arg(long)]
        fail: bool,
    },

    /// Strategic Upgrade 4: Universal Model Context Protocol (MCP) Hot-Reloading
    #[command(name = "mcp-hotload", alias = "mcp-reload", alias = "plugin-reload")]
    McpHotload {
        /// Show hot-reloaded tools catalog and plugins directory status
        #[arg(long)]
        status: bool,
        /// Scan .hgb/mcp_plugins/ and hot-register newly discovered tools
        #[arg(long)]
        scan: bool,
        /// Register a standalone WebAssembly plugin by name
        #[arg(long)]
        add: Option<String>,
        /// Path to .wasm plugin file
        #[arg(long)]
        path: Option<String>,
        /// Description of the plugin
        #[arg(long, default_value = "Hot-loaded WASM tool")]
        desc: String,
    },

    /// Strategic Upgrade 1: Native eBPF & Kernel-Level Telemetry Probe
    #[command(name = "ebpf-telemetry", alias = "ebpf", alias = "kernel-vitals")]
    EbpfTelemetry {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        boost: Option<String>,
        #[arg(long)]
        relax: bool,
    },

    /// Strategic Upgrade 2: Distributed Raft Vector & State Mesh
    #[command(name = "raft-mesh", alias = "raft", alias = "state-mesh")]
    RaftMesh {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        propose: Option<String>,
        #[arg(long)]
        value: Option<String>,
        #[arg(long)]
        add_node: Option<u64>,
        #[arg(long, default_value = "127.0.0.1:9090")]
        addr: String,
    },

    /// Strategic Upgrade 3: Ephemeral GPU-Accelerated WASM Sandboxing & WASI-NN
    #[command(name = "wasi-nn", alias = "gpu-wasm", alias = "wasi-gpu")]
    WasiNn {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        bench: bool,
        #[arg(long)]
        exec: Option<String>,
    },

    /// Strategic Upgrade 4: Autonomous Loop Self-Healing & Genetic Patching
    #[command(name = "genetic-patch", alias = "genetic", alias = "auto-mutate")]
    GeneticPatch {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        heal: Option<String>,
        #[arg(long, default_value = "")]
        log: String,
    },

    /// Strategic Upgrade 5: Zero-Copy POSIX Shared Memory IPC Transport
    #[command(name = "zero-copy-ipc", alias = "zc-ipc", alias = "fast-ipc")]
    ZeroCopyIpc {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        bench: bool,
        #[arg(long, default_value_t = 100)]
        iterations: usize,
    },

    /// Upgrade 1: Unified Shared-Memory IPC (hgb-daemon <-> hgb-wasm-kernel)
    #[command(name = "wasm-shm-pipe", alias = "shm-wasm", alias = "nano-ipc")]
    WasmShmPipe {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        bench: bool,
        #[arg(long, default_value_t = 100)]
        iterations: usize,
        #[arg(long, default_value_t = 65536)]
        chunk_size: usize,
    },

    /// Upgrade 2: Native Multi-Modal MCP Streaming & Dynamic Tool Hot-Swapping
    #[command(name = "mcp-hotswap", alias = "tool-hotswap", alias = "compile-tool")]
    McpHotswap {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        compile: Option<String>,
        #[arg(long, default_value = "rust")]
        lang: String,
        #[arg(long)]
        code: Option<String>,
        #[arg(long, default_value = "Dynamic hot-swapped tool")]
        desc: String,
    },

    /// Upgrade 3: Hardware-Aware Autonomous Throttling (Integrating dynatune)
    #[command(name = "dynatune-throttle", alias = "hw-throttle", alias = "thermal-guard")]
    DynatuneThrottle {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        tune: bool,
    },

    /// Upgrade 4: Distributed Edge-to-Cloud Vector Mesh (hgb-storage)
    #[command(name = "crdt-mesh", alias = "mesh-crdt", alias = "vector-mesh")]
    CrdtMesh {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        sync_edge: bool,
        #[arg(long)]
        add_vec: Option<String>,
    },

    /// Upgrade 5: Autonomous "Self-Healing" Vibe Loops (hgb-nextgen)
    #[command(name = "vibe-heal", alias = "vibe-healing", alias = "vibe-auto-heal")]
    VibeHeal {
        #[arg(long)]
        status: bool,
        #[arg(long)]
        run: bool,
        #[arg(long)]
        target_crate: Option<String>,
        #[arg(long)]
        test_filter: Option<String>,
    },

    /// Speculative Dry-Run Diff Viewer & Cherry-Picker (`hgb diff --speculative`)
    #[command(name = "diff", alias = "spec-diff")]
    Diff {
        /// Inspect speculative dry-run patches from active OverlaySandbox or session
        #[arg(long, default_value_t = false)]
        speculative: bool,
        /// Render side-by-side split layout instead of unified diff
        #[arg(long, default_value_t = false)]
        side_by_side: bool,
        /// Filter diff to a specific file path
        #[arg(short, long)]
        file: Option<String>,
        /// Interactive hunk navigation and cherry-picking
        #[arg(short, long, default_value_t = false)]
        interactive: bool,
        /// Automatically accept all speculative hunks and write to disk
        #[arg(long, default_value_t = false)]
        apply: bool,
    },

    /// Pillar 1: Active Hardware-Aware Memory & Thermal Loop Telemetry (Dynatune Synergy)
    #[command(name = "hardware", alias = "hw", alias = "telemetry", alias = "dynatune-hw")]
    Hardware {
        /// Force direct reading from host sysfs without querying daemon UDS
        #[arg(long, default_value_t = false)]
        direct: bool,
    },

    /// Pillar 3: Zero-Copy Shared Memory IPC Benchmark (hgb-storage & memmap2)
    #[command(name = "shm-bench", alias = "shm-benchmark", alias = "zc-bench")]
    ShmBench {
        /// Benchmark iterations count (default: 100)
        #[arg(short, long, default_value_t = 100)]
        iterations: usize,
        /// Payload chunk size in bytes (default: 65536 = 64KB)
        #[arg(short, long, default_value_t = 65536)]
        chunk_size: usize,
    },

    /// Pillar 2: Distributed MicroVM Mesh & WASM Swarm Federation
    #[command(subcommand)]
    Swarm(SwarmSubcommand),

    /// Pillar 3: Edge-Native Synchronization via Cloudflare Workers & Wrangler
    #[command(subcommand)]
    Edge(EdgeSubcommand),

    /// Pillar 4: Autonomous Watchdog & Self-Healing Agent Loops
    #[command(subcommand)]
    Watchdog(WatchdogSubcommand),

    /// Superpower 4: Turn CLI into Fully Autonomous "Vibe Coding" Agent Loop
    #[command(name = "vibe-loop", alias = "vloop")]
    VibeLoop {
        /// Workspace path to monitor and auto-heal (default: current directory)
        #[arg(short, long)]
        path: Option<String>,
        /// Automatically commit validated First-Green patches to git
        #[arg(long, default_value_t = false)]
        auto_commit: bool,
        /// Maximum self-healing retry iterations
        #[arg(short, long, default_value_t = 3)]
        max_retries: usize,
        /// Enable codebase self-optimization
        #[arg(long, default_value_t = false)]
        optimize: bool,
    },

    /// Fully Autonomous Vibe Coding Watcher
    #[command(name = "autonomous", alias = "auto-loop")]
    Autonomous {
        /// Continuously watch workspace for filesystem events and auto-heal
        #[arg(long, default_value_t = false)]
        watch: bool,
        /// Workspace path to monitor and auto-heal (default: current directory)
        #[arg(short, long)]
        path: Option<String>,
        /// Automatically commit validated First-Green patches to git
        #[arg(long, default_value_t = false)]
        auto_commit: bool,
        /// Maximum self-healing retry iterations
        #[arg(short, long, default_value_t = 3)]
        max_retries: usize,
        /// Enable codebase self-optimization
        #[arg(long, default_value_t = false)]
        optimize: bool,
    },

    /// Pillar 4: Autonomous Agent Loop Expansion (Masterclass Chapter 8)
    #[command(name = "autonomous-loop", alias = "auto-loop-ch8", alias = "ch8-loop")]
    AutonomousLoop {
        /// High-level developer intent to decompose and autonomously execute
        #[arg(short, long)]
        intent: Option<String>,
        /// Continuously watch workspace for filesystem events and loop on intents
        #[arg(long, default_value_t = false)]
        watch: bool,
        /// Maximum self-healing retry iterations
        #[arg(short, long, default_value_t = 3)]
        max_retries: usize,
    },

    /// Google Antigravity CLI Integration Engine (Mojo NPU routing, Wasm Arrow tools, eBPF+MicroVM, Healer & OTel)
    #[command(alias = "antigravity")]
    Agy {
        #[command(subcommand)]
        action: AgySubcommand,
    },

    /// Unified Natural-Language Intent Parser & Execution Graph (`hgb intent "<operator request>"`)
    Intent {
        /// Free-form operator command or multi-step workflow (joined automatically)
        #[arg(value_name = "PROMPT", num_args = 1..)]
        prompt: Vec<String>,
        /// Print the parsed topological execution graph without running stages
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Optional standalone local NVMe Wasm cache override directory
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Ephemeral Standalone Execution Profile (caches Wasm runtimes in memory & /var/lib/hagibis or ~/.hgb)
    Standalone {
        /// Synchronize workspace plugins/wasm artifacts into local/in-memory standalone cache
        #[arg(long, default_value_t = false)]
        sync: bool,
        /// List cached/embedded Wasm plugins without executing
        #[arg(long, default_value_t = false)]
        list: bool,
        /// Target Wasm plugin name to execute from standalone cache
        #[arg(short, long)]
        plugin: Option<String>,
        /// Optional exported Wasm function name
        #[arg(short, long)]
        function: Option<String>,
        /// Optional comma-separated scalar arguments (e.g. "21,21")
        #[arg(short, long)]
        args: Option<String>,
        /// Optional comma-separated float vector for Arrow zero-copy bindings
        #[arg(short, long)]
        vector: Option<String>,
        /// Optional standalone cache directory override (default: /var/lib/hagibis/plugins/wasm or ~/.hgb/standalone_cache/plugins/wasm)
        #[arg(long)]
        cache_dir: Option<PathBuf>,
        /// Enforce strict on-disk eBPF ELF verification before Wasm execution
        #[arg(long, default_value_t = false)]
        ebpf: bool,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },

    /// Optional Blood language toolchain driver & algebraic-effect policy inspector
    Blood {
        #[command(subcommand)]
        action: BloodSubcommand,
    },

    /// Egress DLP firewall scanner (secret-free metadata & audit summary only)
    Dlp {
        #[command(subcommand)]
        action: DlpSubcommand,
    },

    /// CycloneDX 1.5 SBOM exporter with optional WASM plugin attestations
    Sbom {
        #[command(subcommand)]
        action: SbomSubcommand,
    },

    /// Portable encrypted session & repro bundle (.hgbbundle) exporter/verifier/replayer
    Bundle {
        #[command(subcommand)]
        action: BundleSubcommand,
    },

    /// Multi-repo federated workspace manager with per-repo PathJail isolation
    Workspace {
        #[command(subcommand)]
        action: WorkspaceSubcommand,
    },

    /// Battery-, thermal-, and quiet-hours-aware autonomous cron scheduler
    Schedule {
        #[command(subcommand)]
        action: ScheduleSubcommand,
    },

    /// Live model token, latency percentile, and USD cost ledger reporter
    Cost {
        #[command(subcommand)]
        action: CostSubcommand,
    },

    /// Ed25519-signed plugin registry with Blood effect & WASM memory gating
    Plugin {
        #[command(subcommand)]
        action: PluginSubcommand,
    },

    /// Turnkey OpenCode <-> Hagibis v3.0 bridge integration & execution
    Opencode {
        #[command(subcommand)]
        action: OpencodeSubcommand,
    },

    /// Hagibis v3.0 sovereign microkernel diagnostics & tooling
    V3 {
        #[command(subcommand)]
        action: V3Subcommand,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum OpencodeSubcommand {
    /// Atomically configure OpenCode (`opencode.jsonc` 0600) for Hagibis MCP & Streamable HTTP
    Init {
        /// Override path to opencode.jsonc
        #[arg(long)]
        config: Option<PathBuf>,
        /// Loopback MCP/Opencode bridge port
        #[arg(long, default_value_t = 8083)]
        port: u16,
        /// Print planned JSON config without modifying disk
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Emit machine-readable JSON output
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Query live Opencode bridge status on 127.0.0.1:<port>
    Status {
        #[arg(long, default_value_t = 8083)]
        port: u16,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Submit a `.wat`/`.wasm`/`.blood` artifact to `/v1/opencode/execute/stream`
    Exec {
        /// Source or binary artifact path
        file: PathBuf,
        /// Exported entrypoint symbol
        #[arg(long, default_value = "run")]
        entrypoint: String,
        /// Enable counterexample-guided Gemini auto-repair loop
        #[arg(long, default_value_t = false)]
        auto_repair: bool,
        #[arg(long, default_value_t = 8083)]
        port: u16,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Preemptively cancel an in-flight Opencode execution by idempotency key
    Cancel {
        idempotency_key: String,
        #[arg(long, default_value_t = 8083)]
        port: u16,
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

#[derive(Subcommand, Debug, Clone)]
pub enum V3Subcommand {
    /// Run live Hagibis v3.0 sovereign microkernel self-attestation across all 4 security kernels
    Doctor {
        #[arg(long, default_value_t = false)]
        json: bool,
    },
}

