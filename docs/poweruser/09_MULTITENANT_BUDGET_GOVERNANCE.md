# Power-User Vol. 9 — Multi-Tenant Swarm & Runaway-Agent Budget Governance

Keep autonomous multi-agent swarms (`swarm_orchestrator.rs`, `hermes_reflection.rs`) productive without starving host CPU, memory, or thermal headroom.

## 1. Four Hard Guardrails for Parallel Swarms
- **Token & Frequency Governance:** Regulate multi-agent execution cadence via `mojo/governance/pid_adaptive_governor.mojo` driven by real-time thermal/PSI feedback.
- **Tenant Cgroup Isolation:** Bind tenant workloads in `hgb_sandboxed_cgroups` (eBPF) and systemd cgroup limits (`MemoryHigh`, `MemoryMax`, `CPUWeight`, `TasksMax`).
- **Reflection Loop Bounds:** Cap retry/reflection depth in `crates/hgb-autopoietic/src/hermes_reflection.rs` and persist remediation outcomes into `integrations/planetary_ontology_graph.py` so agents learn rather than repeat failures.
- **Circuit Breakers & DLQ:** Route repeated downstream failures through `SharedResilienceRegistry` and DLQ instead of infinite hot retries.

## 2. Live Resource Check Command
```bash
systemctl --user status hgbd.service hgb-otel-sink.service hagibis.service --no-pager \
  | grep -E 'Active:|Memory:|CPU:|Tasks:'
```
