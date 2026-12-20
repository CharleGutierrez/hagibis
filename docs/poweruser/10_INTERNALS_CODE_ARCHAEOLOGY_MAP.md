# Power-User Vol. 10 — Deep Internals Code-Archaeology Map

Curated "where to look first" reading guide across the 12-crate Rust workspace, Mojo 1.2 kernels, eBPF sandbox, and Python integration plane.

## Symptom → Open These 3 Files First

| Area / Symptom | 1st File | 2nd File | 3rd File |
| :--- | :--- | :--- | :--- |
| CLI command / `hgb agy` | `crates/hgb-cli/src/main.rs` | `crates/hgb-core/src/antigravity_cli_bridge.rs` | `integrations/antigravity_mcp_bridge.py` |
| Resident daemon / ports | `crates/hgb-daemon/src/swarm_orchestrator.rs` | `crates/hgb-core/src/p2p_mcp_swarm.rs` | `deploy/systemd/hagibis.service` |
| USB mount / storage fallback | `crates/hgb-storage/src/local_overlay_resilience.rs` | `integrations/storage_paths.py` | `deploy/systemd/10-lexar-mount.conf` |
| C / Rust / Mojo FFI ABI | `mojo/include/hagibis_mojo_ffi.h` | `mojo/governor/libhgb_mojo_governor.c` | `crates/hgb-core/src/ffi_safety.rs` |
| PID tuning / Arrow IPC | `mojo/governance/pid_adaptive_governor.mojo` | `mojo/ipc/arrow_flatbuffers_bridge.mojo` | `integrations/telemetry/otel_hardware_collector.py` |
| eBPF / Wasm / Firecracker policy | `deploy/policy/unified_sandbox_policy.toml` | `deploy/ebpf/hgb_syscall_sandbox.bpf.c` | `crates/hgb-wasm-kernel/src/guarded_vector_dot.rs` |
| Zero-trust MCP & skills | `integrations/zero_trust_mcp.py` | `integrations/external_skill_mcp_bridge.py` | `integrations/security_sandbox_guard.py` |
| Enterprise outbox & breakers | `integrations/resilient_outbox.py` | `integrations/resilience.py` | `integrations/erp_suite/resilience_wrapper.py` |
| Autonomous reflection & DOM | `crates/hgb-autopoietic/src/hermes_reflection.rs` | `integrations/planetary_ontology_graph.py` | `crates/hgb-nextgen/src/openclaw_browser.rs` |

## Recommended Contributor Reading Order
1. `Cargo.toml` → `deploy/policy/unified_sandbox_policy.toml` → `scripts/workshop_check.py`
2. `mojo/include/hagibis_mojo_ffi.h` → `crates/hgb-core/src/ffi_safety.rs` → `integrations/ffi_contracts.py`
3. `integrations/storage_paths.py` → `integrations/resilient_outbox.py` → `integrations/resilience.py`
4. `deploy/ebpf/hgb_syscall_sandbox.bpf.c` → `crates/hgb-wasm-kernel/src/guarded_vector_dot.rs` → `integrations/zero_trust_mcp.py`
