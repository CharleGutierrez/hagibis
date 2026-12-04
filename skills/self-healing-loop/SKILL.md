---
name: self-healing-loop
version: 0.2.0
tier: Autonomous Resilience
author: CaldoAI Untangling Architect & Hardware Loop Sentry
description: Autonomous diagnostic sentry, flaky test exterminator, PGO profiling loop, automated code patch absorption engine, and closed-loop hardware thermal/power governor for Hagibis.
triggers:
  - "self-healing-loop"
  - "crash-triage"
  - "patch-absorption"
  - "flaky-exterminator"
  - "pgo-loop"
  - "hardware-governor"
  - "thermal-sentry"
---

# 🛡️ Skill: Autonomous Diagnostic, PGO Profiling, Patch Absorption & Autonomic Hardware Governor

## 1. Overview
The `self-healing-loop` skill establishes autonomous self-repair, continuous optimization, and autonomic hardware governor loops within Hagibis. When compilation errors, runtime panics, or flaky test failures occur, the skill captures diagnostic telemetry, isolates remediation inside temporary git worktrees, synthesizes invariant-preserving patches, verifies them via multi-step TDD, and cleanly absorbs changes into the codebase without leaving dead `.patch` files behind.

Furthermore, it integrates closed-loop bare-metal hardware thermal and power monitoring via sibling systems `/home/toshiba/My AI Project/kernel-optimizer` (`dynabook-kernel-ctl`) and `/home/toshiba/My AI Project/dynatune`.

## 2. Autonomous Healing Pipeline

```mermaid
flowchart TD
    FAIL["Failure Detected (Compiler / Test / Crash)"] --> TRIAGE["Diagnostic Triage & AST Slicing"]
    TRIAGE --> WORKTREE["Spawn Ephemeral Git Worktree"]
    WORKTREE --> SYNTH["Synthesize Invariant Patch"]
    SYNTH --> TDD["Multi-Step TDD Verification (`cargo test`)"]
    TDD -->|Pass| ABSORB["Absorb Patch & Delete Stale .patch"]
    TDD -->|Fail| RETRY["Refine AST Repair Loop (Max 3 Attempts)"]
    RETRY --> SYNTH
    ABSORB --> PGO["Trigger Hardened PGO Re-profile"]
    PGO --> HW["Hardware Governor & Thermal Watchdog (dynatune)"]
    HW -->|Temp >= 78°C| THROTTLE["Backoff EPP to Power / Cooldown Sleep"]
    HW -->|Optimal Temp| BOOST["Restore High-Throughput Preemption"]
```

### Key Pillars:
1. **Crash Triage & Flaky Exterminator**:
   - Integrates with `crates/hgb-core/src/crash_triage.rs` and `crates/hgb-core/src/flaky_exterminator.rs`.
   - Parses Rust backtraces, compiler error codes, and thread panic payloads to pinpoint responsible modules.
2. **Patch Absorption & Dead Patch Retirement**:
   - Strictly enforces the `ARCH-003` zero dead patches invariant.
   - When external or nightshift agents output patch diffs, the self-healing skill immediately merges their functionality into target source crates and deletes stale patch files.
3. **PGO (Profile-Guided Optimization) Continuous Tuning**:
   - Automates the 4-step PGO lifecycle (`make pgo`):
     1. Build with `-Cprofile-generate`.
     2. Train on synthetic benchmark workloads (`pgo_workload`).
     3. Merge `.profraw` traces into `merged.profdata` using `llvm-profdata`.
     4. Compile final hardened binaries with `-Cprofile-use` and Fat LTO.
4. **Closed-Loop Hardware Thermal & Power Governor**:
   - Interacts with `/home/toshiba/My AI Project/kernel-optimizer` (`dynabook-kernel-ctl`) and `/home/toshiba/My AI Project/dynatune`.
   - Real-time sysfs thermal polling (`/sys/class/thermal/thermal_zone*/temp`) and throttle counters.
   - **Thermal Spike Mitigation (>= 78.0°C)**:
     - Automatically downscales CPU governor to `powersave` and EPP to `power`.
     - Clamps LLM reasoning token budget from 4096 down to 512 tokens.
     - Inserts 250ms cooling pauses between agent reasoning turns.
     - Triggers automated PGO training passes (`scripts/pgo-optimize.sh`) to eliminate hot-spot branch mispredictions and reduce CPU thermal dissipation.
   - **Battery Conservation Mode**:
     - Detects AC disconnection (`/sys/class/power_supply/AC*/online == 0`).
     - Constrains maximum reasoning turns to 5 iterations and clamps EPP to `balance_power`.

## 3. Autonomous Diagnostic Tools (MCP Schema)
The skill exposes the following MCP actions:
- `hgb_self_heal_triage`: Categorizes runtime panic logs and compiler diagnostics into actionable remediation vectors.
- `hgb_self_heal_worktree`: Spins up an isolated ephemeral git worktree branch for safe test-driven code evolution.
- `hgb_self_heal_absorb_patch`: Cleanly merges `.patch` files into source crates, runs verification, and unlinks the patch file.
- `hgb_self_heal_pgo_cycle`: Coordinates instrumented training and profile generation with bare-metal hardware dynatuning.
- `hgb_hardware_thermal_sentry`: Inspects real-time CPU package temperature, AC mains connection, and adjusts token budgets and cooling pauses.
- `hgb_kernel_optimizer_apply`: Invokes `dynabook-kernel-ctl` to enforce preemption modes, MGLRU aging, and energy performance profiles.

## 4. Usage Example
```rust
use hgb_core::nightshift_pipeline::{NightShiftPipeline, NightShiftPipelineReport};
use hgb_core::rig_agent_orchestrator::{HardwareGovernor, RigThermalStatus};

// 1. Inspect real-time hardware status before autonomous run
let hw = HardwareGovernor::sample();
println!("Current CPU Temp: {:.1}°C, Status: {:?}", hw.cpu_pkg_temp_c, hw.thermal_status);

if hw.thermal_status == RigThermalStatus::Critical {
    println!("System throttled. Awaiting thermal cooldown before starting patch cycle.");
}

// 2. Launch autonomous nightshift verification pipeline
let pipeline = NightShiftPipeline::new(".");
let report = pipeline.run("absorb-patches-and-verify", "main");
assert!(report.ready_for_review);
```

---

## 5. Closed-Loop Self-Hosting PGO & Runtime Hot-Swapping

The `self-healing-loop` skill directly wires into [`crates/hgb-daemon/src/self_healing_pgo_rewriter.rs`](file:///home/toshiba/My%20AI%20Project/hagibis/crates/hgb-daemon/src/self_healing_pgo_rewriter.rs):
1. **Continuous Telemetry Profiling**: Tracks execution hot-paths and latency regressions during multi-agent workloads.
2. **Autonomous Recompilation Trigger**: Automatically invokes `scripts/pgo-optimize.sh` when latency regressions (>25%) or hotspot invocations (>1000) occur.
3. **Zero-Downtime Hot-Swap**: Replaces live binaries and WASM microkernels using atomic filesystem symlink swaps with automatic rollback if health probes fail.

---

## 6. Autonomous Evolutionary Code Loop (Pillar 3)

The evolutionary cycle integrates `crates/hgb-daemon/src/autonomous_evolutionary_loop.rs`:
- **Diagnostic Capture**: Detects unit test failures, compiler errors, or latency regressions in real time.
- **Untangle Invariant Check**: Enforces CaldoAI 100/100 DAG layering and crate boundaries.
- **Local Hybrid Inference**: Invokes `HybridCandleOnnxPipeline` (`crates/hgb-core/src/hybrid_candle_onnx_pipeline.rs`) to synthesize surgical diff patches.
- **Firecracker MicroVM Isolation**: Spawns an isolated ephemeral VM (or Landlock CoW sandbox) to test patches in complete isolation.
- **PGO Benchmark Gate & Atomic Hot-Reload**: Benchmarks performance to avoid regressions, then atomically reloads compiled Wasm kernels into the live daemon.

---

## 7. Native Agentic Self-Compilation & Predictive Prefetching

1. **Agentic Self-Compiler (`crates/hgb-daemon/src/agentic_self_compiler.rs`)**:
   - Synthesizes freestanding Zig or Rust source code when novel, unhandled tasks occur.
   - Compiles dynamically to WebAssembly and verifies safety invariants inside `FirecrackerEphemeralSandbox`.
   - Hot-reloads the newly validated Wasm skill into the live daemon without restarts.

2. **Predictive Prefetching Engine (`crates/hgb-nextgen/src/predictive_prefetch_engine.rs`)**:
   - Online Markov chain transitions anticipate next actions ($P \ge 60\%$).
   - Speculatively pre-warms Firecracker microVM snapshots, pre-loads vector memories into RAM, pre-compiles Wasm kernels, and pre-ramps CPU governors before the user or agent even executes the command.

---

## 8. Universal eBPF Kernel Anomaly Interception & Autonomous Self-Healing

1. **eBPF Anomaly Sentry (`crates/hgb-core/src/ebpf_kernel_probe_loader.rs`)**:
   - Sub-microsecond detection across 8 kernel tracepoint probes (`sched_switch`, `sched_stat_wait`, `page_fault_user`, `inet_sock_set_state`, `tcp_drop`, `thermal_temperature`, `sys_enter`, `sys_exit`).
   - Tracks CPU scheduler latency spikes (p99 > 15ms or runqueue > 16), PSI full memory pressure (> 25%), cgroup saturation (> 80%), and socket exhaustion (`TCP_TIME_WAIT` > 10k, FD > 85%).
   - Autonomic triggering of CPU governor down-throttling (`performance` / `powersave`) and live alert dispatch to the self-healing loop.

2. **Autonomous Self-Healing Daemon (`crates/hgb-daemon/src/ebpf_autonomic_healer.rs`)**:
   - **Preemptive WASM Isolation**: Identifies failing, crashing, or memory-leaking WASM components and quarantines them into `FirecrackerEphemeralSandbox` sandboxes *before* user requests fail.
   - **Adaptive Loop Throttling**: Applies dynamic cognitive throttling multipliers (e.g., 50% backpressure) when kernel CPU scheduler congestion is detected.
   - **Socket Backlog Reclamation**: Actively drains and purges lingering socket buffers during high TCP connection pressure.

---

## 9. Distributed Vector-Cognitive Mesh (`hgb-cognition-mesh`) & Circuit Breaker Immunity Propagation

The `self-healing-loop` integrates with the distributed P2P consensus mesh (`crates/hgb-mesh/src/cognition_mesh.rs`, `quorum_circuit_breaker.rs`, `consensus_mediated_mesh_coordinator.rs`) and semantic knowledge store (`crates/hgb-storage/src/semantic_knowledge_mesh.rs`) to share fix intelligence and preemptively harden peer builders:

1. **Compressed AST Cognitive Routing (`CognitionMeshRouter` & `QuantizedAstEmbedding`)**:
   - Extracts AST structural tokens (`extract_ast_semantic_text`) and encodes modules/diagnostics into `Q8`-quantized embeddings + sparse top-k sketches persisted in `LanceDbShard` and synced via `CognitionStorageSyncBundle`.
   - When a compiler diagnostic or optimization query arrives, `route_error_or_query(...)` routes over authenticated Tokio TCP (`TcpCognitionPeerServer` / `CognitionWireProtocol` with BLAKE3 + HMAC-SHA256 + Ed25519 `SecureEnvelope` and replay-safe `NonceValidator`) to the peer with the strongest semantic match and historical build weight vector.
2. **Cryptographic Immunity Signatures (`ImmunitySignature`, `FailureModeKind`)**:
   - When `autonomous-compiler-healer.sh` trips a consecutive AST fingerprint circuit breaker (or detects sustained leaks / thermal runaways / ABI mismatches), it synthesizes and signs an `ImmunitySignature` containing `BuilderConfigPatch` (`rustflags_add`, `feature_flags_disable`, `codegen_units_override`, `env_overrides`, `quarantine_targets`).
   - Peers commit the immunity record via Raft consensus (`ConsensusMediatedMeshCoordinator`) and broadcast it atomically to `immunity_ledger.json`, `preemptive_builder_patches.json` (`PreemptiveBuilderPatchStore`), and `builder_overrides.env`.
3. **CLI Integration (`scripts/autonomous-compiler-healer.sh`)**:
   - `--propagate-immunity`: Signs and broadcasts an `ImmunitySignature` into `HGB_IMMUNITY_LEDGER` / `preemptive_builder_patches.json`.
   - `--apply-mesh-immunity`: Verifies all signed `ImmunitySignature` entries and materializes deterministic `builder_overrides.env` compiler guardrails for downstream builds.


