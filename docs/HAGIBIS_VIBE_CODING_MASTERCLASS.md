# 🪽 HAGIBIS VIBE CODING MASTERCLASS
## Hagibis v2.0.0 Edition — Sovereign Polyglot Systems, Mojo 1.2 Kernels, Fail-Closed eBPF, Zero-Trust MCP & Autonomous Swarms

<p align="center">
  <img src="../assets/hagibis-winged-sandal.png" alt="Hagibis — Winged Sandal of Mercury" width="210" />
</p>

> **Edition:** Hagibis v2.0.0 (Commit `476e512`, December 2026)  
> **Audience:** Vibe coders, Rust/Mojo/Python systems engineers, AI agent builders, and security architects  
> **Companion PDF:** [HAGIBIS_VIBE_CODING_MASTERCLASS.pdf](../HAGIBIS_VIBE_CODING_MASTERCLASS.pdf) · **Generator:** [build_v2_pdf.py](masterclass/build_v2_pdf.py)

---

## Course Syllabus & Curriculum

| Chapter | Title | Core Competencies |
| :--- | :--- | :--- |
| **Foreword** | **The Sub-Millisecond Manifesto (v2.0.0)** | Eliminating friction, Talaria mythos, flow-state engineering |
| **Chapter 1** | **The Vibe Coding Paradigm** | Speculative dual-draft racing, verified diffs, context hygiene |
| **Chapter 2** | **Polyglot v2.0.0 Systems Architecture** | 12-crate Rust workspace, Mojo 1.2 kernels, hardened C FFI (`-D_FORTIFY_SOURCE=3`) |
| **Chapter 3** | **Zero-Trust Security & Unified Sandbox Policy** | Fail-closed eBPF, `unified_sandbox_policy.toml`, Firecracker, Wasm capability tokens |
| **Chapter 4** | **Autonomous Agents, Antigravity CLI & Swarms** | `hgb agy`, MCP bridge, Hermes reflection, OpenClaw DOM pipeline, JIT Wasm |
| **Chapter 5** | **Resilient Storage, Outboxes & Telemetry** | Dynamic XDG/fallback paths, distributed lease locks, shared circuit breakers, mmap rings |
| **Chapter 6** | **Six Hands-On v2.0.0 Production Labs** | Real runnable labs from `hgb doctor` to zero-trust MCP verification |
| **Chapter 7** | **Operator Cheat-Sheet & Troubleshooting Matrix** | `hgb`, `hgb agy`, `systemd`, `zig cc`, `mojo build`, `vfat` & ABI gotchas |

---

## Foreword by Talaria: The Sub-Millisecond Manifesto

> *"The greatest impediment to software engineering has never been syntax, type systems, or algorithmic complexity. The true killer of great software has always been **friction**."* — **Talaria**, Avatar of Swiftness

In v1, Hagibis proved that a developer CLI could feel instantaneous. In **v2.0.0**, Hagibis evolves into a **sovereign, hardened polyglot platform**: a 12-crate Rust workspace backed by Mojo 1.2 SIMD/PID kernels, `-D_FORTIFY_SOURCE=3` C-ABI boundaries, a fail-closed Linux eBPF syscall sandbox, a declarative cross-runtime security policy, autonomous reflection/swarm loops, zero-trust MCP interoperability with **Google Antigravity CLI**, and mount-resilient enterprise storage/telemetry.

---

## Chapter 1: The Vibe Coding Paradigm

Vibe coding is **not** blind prompt-and-pray development. In Hagibis v2.0.0, vibe coding means keeping your creative mind in flow while deterministic guardrails enforce correctness beneath you:

1. **Invert the 80/20 Cognitive Tax:** Let `hgb` and Antigravity synthesize boilerplate, diffs, and tests while you steer architecture, invariants, and trade-offs.
2. **Verify Before You Trust:** Every AI-generated patch runs inside `hgb speculative-sandbox`, `hgb cow-sandbox`, or `hgb agy heal-middleware` with `scripts/unslop_sanitize.py` and real tests.
3. **Fail Closed, Recover Gracefully:** Untrusted tools run inside capability-bounded Wasm + eBPF; external USB storage disconnects degrade to local NVMe/RAMFS buffers without killing daemons.
4. **Measure Real Telemetry:** Adaptive sampling and memory-mapped ring buffers keep hardware metrics visible without slowing down the hot path.

---

## Chapter 2: Polyglot v2.0.0 Systems Architecture

### 2.1 The 12-Crate Rust Workspace (`Cargo.toml` v2.0.0)

Centralized dependency governance eliminates version drift across every binary (`release`: `lto="fat"`, `opt-level=3`, `strip=true`, `panic="abort"`):

| Crate | Responsibility |
| :--- | :--- |
| `hgb-cli` (`hgb`) | Interactive AGY Cockpit, `hgb doctor`, `hgb agy`, `hgb do`, `hgb daemon`, auth & proxy |
| `hgb-daemon` (`hgbd`, `hgb-otel`) | Resident ambient microkernel daemon, `swarm_orchestrator.rs`, Cockpit PWA (`8998`/`8084`), Enterprise plane (`8085`), Rust OTel sink |
| `hgb-core` | Shared error types, `ffi_safety.rs` (`catch_ffi_panic`, `HgbFfiStatus`, `HgbFfiError`), `antigravity_cli_bridge.rs`, `deadlock_replay_guard.rs`, `firecracker.toml` |
| `hgb-storage` | `local_overlay_resilience.rs` (`discover_hagibis_storage_paths`, `TmpfsRingBufferCache`), LanceDB/SQLite WAL, HDV memory |
| `hgb-wasm-kernel` (`hgb-wasm-kernel`) | Wasmtime runtime, `guarded_vector_dot.rs` (`WasmCapabilityToken`, `GuardedZeroCopyView`), SIMD linear memory IPC |
| `hgb-npu-router` | Mojo NPU bridge, Pareto routing, model hot-swap governor |
| `hgb-compiler` | AST neural rewriter, compilation healer, PGO/BOLT integration |
| `hgb-mesh` | Vector-clock causal ordering, Raft quorum checks, peer discovery |
| `hgb-autopoietic` | `hermes_reflection.rs` self-correction & failure-to-remediation reflection loop |
| `hgb-nextgen` | `openclaw_browser.rs` headless DOM/Arrow pipeline |
| `hgb-office-bridge` / `wat` | Office/enterprise bridges and WebAssembly Text parser |

*(Standalone UI crate: `crates/hgb-cockpit-wasm` -> `assets/hgb_cockpit_wasm.wasm`.)*

### 2.2 Mojo 1.2.0 Kernels & Governors (`mojo/`)

- `mojo/governance/pid_adaptive_governor.mojo` — PID adaptive controller with back-calculation anti-windup, derivative low-pass filter (`deriv_tau_s`), thermal hysteresis, 100ms neural-causal homeostatic step, and zero-I/O `hgb_mojo_pid_stage_telemetry_sample`.
- `mojo/ipc/arrow_flatbuffers_bridge.mojo` — Pinned, page-aligned zero-copy Apache Arrow / FlatBuffers batch pipeline & prefetch dot-product.
- `mojo/kernels/npu_tensor_router.mojo`, `ast_weight_compiler.mojo`, `hdv_associative_memory.mojo`, `power_apex_bridge_kernel.mojo` — Hardware-aware tensor routing, quantized AST weights, hyper-dimensional associative memory, and backoff/health scoring.

### 2.3 Hardened C-FFI & Rust Panic Boundaries

`mojo/include/hagibis_mojo_ffi.h`, `mojo/governor/libhgb_mojo_governor.c`, and `crates/hgb-core/src/ffi_safety.rs` enforce strict contracts at every cross-language border:

- **Compiler hardening (`scripts/build-mojo-c-hardened.sh`):** `zig cc -O2 -D_FORTIFY_SOURCE=3 -fstack-protector-strong -fno-strict-overflow -Wall -Wextra -Werror -Wl,-z,relro,-z,now` (optional `HGB_ENABLE_SAN=1` for ASan/UBSan).
- **Compile-time ABI layout checks (`_Static_assert`):** `HgbFfiError` (`136B`), `HgbByteSpan` (`24B`), `HgbTrackedView` (`40B`), `HgbRefCountedView` (`40B`), `HgbArrowRingControlHeader` (`128B`, `64B`-aligned).
- **Lifetime & reference counting:** `HgbTrackedView` blocks use-after-release (`-30`); `HgbRefCountedView` enforces atomic refcounts and immutable-only borrowing on sealed/shared Arrow views.
- **Unified error contracts:** `HgbFfiStatus` codes (`0` OK, `-1` NULL, `-3` MUT_REQUIRED, `-6` NON_FINITE, `-10` BAD_MAGIC, `-30` USE_AFTER_RELEASE, `-40` PANIC_CAUGHT) mirrored across C, Rust (`catch_ffi_panic`), and Python (`integrations/ffi_contracts.py` `call_ffi_checked`).

---

## Chapter 3: Zero-Trust Security & Unified Sandbox Policy

### 3.1 Single Declarative Policy Schema

`deploy/policy/unified_sandbox_policy.toml` (`profile = "sovereign-fail-closed"`) unifies constraints across every execution tier and is validated by `integrations/unified_sandbox_policy.py` (`verify_cross_runtime_parity()`):

- **Native eBPF (`deploy/ebpf/hgb_syscall_sandbox.bpf.c`):** Compiled with `zig cc -target bpfel-freestanding-none -O2 -Wall -Werror` (`20,832` bytes). Enforces fail-closed default when policy maps are missing, dynamic allow/deny hash maps, W^X `mmap`/`mprotect` protection for guest Wasm linear memory, IPv4/IPv6 IMDS SSRF blocking (`169.254.0.0/16`, `100.100.100.200`, `fd00:ec2::/32`), and kernel-layer `hgb_pid_governor_map` thermal/PSI triggers.
- **Firecracker MicroVM (`crates/hgb-core/firecracker.toml`):** 2 vCPUs, 1024 MiB RAM, `smt = false`, `isolation_level = "strict"`, `ebpf_cgroup_enforced = true`, referencing `unified_policy_path = "deploy/policy/unified_sandbox_policy.toml"`.
- **WebAssembly Runtime (`crates/hgb-wasm-kernel/` & `plugins/wasm/`):** `WasmCapabilityToken` (BLAKE3 MAC + expiry + memory range), `GuardedZeroCopyView` (`Arc<[u8]>`), and manifest limits (`calculator.capabilities.json`, `arrow_vector_dot.capabilities.json`) checked against `wasm_max_linear_memory_bytes` (`256 MiB`) and `max_fuel_per_invocation` (`10,000,000`).

### 3.2 Zero-Trust MCP & Signed Policy Manifests

`integrations/zero_trust_mcp.py` protects `integrations/antigravity_mcp_bridge.py` (`tools/call`) and `integrations/external_skill_mcp_bridge.py`:

- **Payload signing:** RFC 2104 HMAC-SHA256 with replay nonce & timestamp window (`NonceReplayGuard`).
- **Mutual TLS (mTLS):** `build_mtls_ssl_context()` enforcing **TLS 1.3 minimum** and `ssl.CERT_REQUIRED`.
- **Policy-bound capability tokens:** `McpCapabilityToken` scoped to `allowed_tools`, TTL, and exact `policy_sha256`.
- **Strict mode:** Enable fail-closed enforcement with `export HGB_MCP_ZERO_TRUST_STRICT=1` and `export HGB_MCP_SIGNING_SECRET=...`.

---

## Chapter 4: Autonomous Agents, Antigravity CLI & Swarms

- **Google Antigravity CLI Control Plane (`hgb agy`):** Subcommands `map`, `route-npu`, `wasm`, `sanitize`, `compact`, `sandbox-exec`, `run-manifest`, `jobs`, `heal-middleware`, and `otel` bridge directly through `integrations/antigravity_mcp_bridge.py` and `scripts/agy-hagibis-cli-bridge.sh` (`AF_UNIX` socket `/tmp/hgb_antigravity_mcp.sock` or stdio/HTTP loopback).
- **Hermes-Style Reflection & Multi-Agent Swarm:** `crates/hgb-autopoietic/src/hermes_reflection.rs` captures tool/ERP failures, reasons over remediations, and records semantic memory into `integrations/planetary_ontology_graph.py`. `crates/hgb-daemon/src/swarm_orchestrator.rs` coordinates peer-to-peer role negotiation, dynamic task decomposition, and PID-governed token budgets.
- **OpenClaw Headless Browser & DOM Pipeline:** `crates/hgb-nextgen/src/openclaw_browser.rs` and `integrations/web_crawler_agent/` stream extracted DOM payloads through zero-copy Arrow/FlatBuffers IPC with strict **halt-and-report anti-bot ethics** (never bypassing CAPTCHAs).
- **Dynamic JIT Wasm Sandbox:** `integrations/dynamic_wasm_jit_sandbox.py` validates WAT syntax and registers AI-drafted Wasm plugins strictly inside the capability/eBPF sandbox.

---

## Chapter 5: Resilient Storage, Outboxes & High-Throughput Telemetry

### 5.1 Decoupled Mounts & Graceful Degradation

Never hardcode removable USB mounts. `integrations/storage_paths.py` (`resolve_storage_paths()`, `resync_pending_file()`, `auto_resync_directory()`) and `discover_hagibis_storage_paths()` in `crates/hgb-storage/src/local_overlay_resilience.rs` resolve paths dynamically across `HGB_ROOT`, `HGB_EXTERNAL_STORAGE_ROOT`, `HGB_EXTERNAL_MOUNT`, `XDG_*`, `/var/lib/hagibis`, `~/hagibis`, and optional external volumes. Systemd units load `EnvironmentFile=-%h/.config/hagibis/paths.env` (see `deploy/systemd/hagibis.env.example`) with `Wants=` instead of brittle `BindsTo=` and `HGB_STORAGE_GRACEFUL_DEGRADE=1`.

### 5.2 Distributed Outboxes & Unified Circuit Breakers

- `integrations/resilient_outbox.py` (`PersistentTransactionalOutbox`): SQLite WAL (`PRAGMA synchronous=FULL` in `strict_acid=True`), BLAKE2b checksummed JSONL event logs, distributed worker leases (`lease_owner`, `lease_token`, `lease_expires_at_ms`), `BEGIN IMMEDIATE` atomic `claim_due_batch()`, `release_lease()`, jittered exponential backoff with `_run_with_busy_retry()`, disk spill, and DLQ offloading.
- **Singleton Resilience Registry:** `SharedResilienceRegistry` / `get_shared_circuit_breaker()` (`integrations/resilience.py`) and `get_shared_outbox()` standardize backoff, jitter, and circuit state across `integrations/erp_suite/` (SAP, NetSuite, Odoo, Dynamics, ERPNext), `integrations/office365/`, `integrations/oracle_apex/`, and `integrations/power_platform/`.

### 5.3 High-Throughput Non-Blocking Telemetry

`integrations/telemetry/otel_hardware_collector.py` keeps heavy I/O completely off hot control loops:

- `AdaptiveTelemetrySampler` — relaxes cadence during sustained NPU bursts, tightens immediately under thermal/PSI alerts.
- `LockFreeMetricsRing` — power-of-two bitmask ring with `check_burst_overshoot()`.
- `MmapTelemetryRingStager` (`HGBTRNG1`) — local RAMFS/NVMe mmap staging ring preventing USB stalls.
- `AsyncBatchedTelemetrySink` & `AsyncWriteBackCache` — background batch flushing with BLAKE2b integrity metadata.
- Resident Rust sink daemon: `hgb-otel-sink.service` (`/home/toshiba/.cargo/bin/hgb-otel`).

---

## Chapter 6: Six Hands-On v2.0.0 Production Labs

### Lab 1 — System Health & Antigravity CLI Map
```bash
hgb --version
hgb doctor
hgb agy map --json
hgb agy otel --collect-hardware --json
```

### Lab 2 — Build & Verify Hardened C-FFI + Fail-Closed eBPF
```bash
cd /media/toshiba/Lexar/hagibis
bash scripts/build-mojo-c-hardened.sh
zig cc -target bpfel-freestanding-none -O2 -Wall -Werror -c \
  -I/usr/include -I/usr/include/x86_64-linux-gnu \
  deploy/ebpf/hgb_syscall_sandbox.bpf.c \
  -o /tmp/hgb_syscall_sandbox.bpf.o
```

### Lab 3 — Validate Cross-Runtime Unified Sandbox Policy Parity
```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 - <<'PY'
from integrations.unified_sandbox_policy import verify_cross_runtime_parity
report = verify_cross_runtime_parity()
print(report)
assert report.ok
PY
```

### Lab 4 — Atomic Distributed Leasing with `PersistentTransactionalOutbox`
```python
from pathlib import Path
from integrations.resilient_outbox import PersistentTransactionalOutbox

ob = PersistentTransactionalOutbox(Path("/tmp/demo_outbox.db"), strict_acid=True)
rec = ob.enqueue("idem-demo-1", "sap", "sync", "ORD-42", {"total": 1250})
claimed = ob.claim_due_batch(max_batch=4, channel="sap", lease_owner="worker-1")
lease = ob.get_active_lease(rec.op_id)
assert lease is not None
ob.mark_delivered(rec.op_id, response={"status": "synced"})
ob.close()
```

### Lab 5 — Sign & Verify a Zero-Trust MCP Invocation
```python
from pathlib import Path
from integrations.zero_trust_mcp import (
    NonceReplayGuard, compute_policy_sha256, issue_mcp_capability_token,
    sign_mcp_payload, sign_policy_manifest, verify_mcp_invocation_zero_trust,
)
secret = b"replace-with-env-secret-32bytes!"
policy = Path("deploy/policy/unified_sandbox_policy.toml")
env = sign_mcp_payload(secret, "hagibis_mojo_npu_route", {"metrics": [0.4, 0.8]})
pol_env = sign_policy_manifest(policy, secret)
cap = issue_mcp_capability_token(secret, "agy-cli", ["hagibis_mojo_npu_route"], compute_policy_sha256(policy))
verify_mcp_invocation_zero_trust(
    tool_name="hagibis_mojo_npu_route",
    arguments={"_signed_envelope": env, "_signed_policy": pol_env, "_capability_token": cap.to_dict()},
    policy_path=policy, secret=secret, strict=True, replay_guard=NonceReplayGuard(),
)
```

### Lab 6 — Run the Full v2.0.0 Hardening Verification Suites
```bash
cd /media/toshiba/Lexar/hagibis
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -m unittest -v \
  tests.test_zero_trust_and_realtime_hardening \
  tests.test_five_pillar_remediation \
  tests.test_remediation_hardening_v3 \
  tests.test_platform_hardening_suite
```

---

## Chapter 7: Operator Cheat-Sheet & Troubleshooting Matrix

### Essential Commands
| Task | Command |
| :--- | :--- |
| Check resident services & timers | `systemctl --user status hgbd.service hgb-otel-sink.service hagibis.service` |
| Verify systemd drop-ins silently | `systemd-analyze --user verify ~/.config/systemd/user/*.service` |
| Rebuild Mojo 1.2 governor | `mojo build -I mojo --optimization-level 3 --emit shared-lib -o /var/tmp/libhgb_mojo_governor.so mojo/governance/pid_adaptive_governor.mojo` |
| Build Rust binaries off `vfat` | `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo build --release --offline -p hgb-cli -p hgb-daemon --bin hgb --bin hgbd --bin hgb-otel` |
| Inspect Wasm runner status | `hgb-wasm-kernel --status` |
| Verify Rust FFI panic boundary | `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target cargo test --offline -p hgb-core --lib ffi_safety::tests` |

### Troubleshooting Matrix
| Symptom | Root Cause | Resolution |
| :--- | :--- | :--- |
| `chmod +x` fails / Unix socket error on `/media/...` | `/media/toshiba/Lexar` is mounted `vfat` | Run scripts via `bash`/`python3`, put sockets in `/tmp/`, build Rust with `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target` |
| `hgbd` misses Mojo symbols from `~/.local/lib/libhgb_mojo_governor.so` | C-hardened lib shares filename with Mojo governor (`pid_adaptive_governor.mojo`) | Keep Mojo `.so` in `/var/tmp/hagibis-target/release/` & `/var/tmp/hagibis-lexar-target/release/` (or build C lib with `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so`) |
| `WorkingDirectory= path is not absolute` in systemd | Systemd does not expand env vars in `WorkingDirectory=` | Use absolute fallback path `WorkingDirectory=-/media/toshiba/Lexar/hagibis` (env vars work in `ExecStart=`) |
| `Address already in use` warning on port `8970` | Secondary P2P swarm init shares `DEFAULT_P2P_MCP_PORT` (`8970`) | Harmless when primary `hgbd` listener already owns `0.0.0.0:8970`; inspect with `ss -tlnp \| grep 8970` |
| Strict MCP call rejected (`ZeroTrustMcpError`) | `HGB_MCP_ZERO_TRUST_STRICT=1` requires signed policy, envelope, and cap token | Supply `_signed_policy`, `_signed_envelope`, `_capability_token`, and matching `HGB_MCP_SIGNING_SECRET` |

---

*The Vibe Coder's Oath v2.0.0: Move at the speed of thought. Never bypass a sandbox. Verify every boundary. Measure real latency. Ship sovereign systems.*
