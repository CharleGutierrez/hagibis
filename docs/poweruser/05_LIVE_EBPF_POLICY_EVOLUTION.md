# Power-User Vol. 5 — Live eBPF Map Inspection & Safe Policy Evolution

Evolve syscall and thermal rules in `deploy/ebpf/hgb_syscall_sandbox.bpf.c` safely using compile-time verification and audit-before-enforce rollouts.

## 1. Key BPF Maps Defined in `hgb_syscall_sandbox.bpf.c`
| Map Name | Type | Purpose |
| :--- | :--- | :--- |
| `hgb_policy_map` | `ARRAY` (1) | Global enforce mode, IMDS, ptrace, mount, kernel-mod & edge-audit toggles |
| `hgb_denied_syscalls` | `HASH` (512) | Dynamic per-syscall deny overrides (`1=audit`, `2=kill`) |
| `hgb_wasm_mem_regions` | `HASH` (1024) | Per-PID whitelisted Wasm linear memory bounds (`allow_exec=0` W^X) |
| `hgb_sandboxed_pids` | `HASH` (4096) | Target PID scoping filter |
| `hgb_sandboxed_cgroups` | `HASH` (2048) | Multi-tenant cgroup v2 inheritance rules |
| `hgb_pid_governor_map` | `ARRAY` (1) | Kernel-layer thermal millidegree & PSI basis-point trigger state |

## 2. Safe Compile & Parity Gate
```bash
cd /media/toshiba/Lexar/hagibis
zig cc -target bpfel-freestanding-none -O2 -Wall -Werror -c \
  -I/usr/include -I/usr/include/x86_64-linux-gnu \
  deploy/ebpf/hgb_syscall_sandbox.bpf.c \
  -o /tmp/hgb_syscall_sandbox.bpf.o
mv -f /tmp/hgb_syscall_sandbox.bpf.o deploy/ebpf/hgb_syscall_sandbox.bpf.o
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 -c \
  "from integrations.unified_sandbox_policy import verify_cross_runtime_parity as v; r=v(); print(r); assert r.ok"
```

## 3. Audit-First Rollout Discipline
1. Stage any new syscall entry with `action = 1` (`HGB_POLICY_AUDIT_ONLY`) first.
2. Observe ring-buffer events for false positives across normal `hgb`, `hgbd`, and Wasm workloads.
3. Promote to `action = 2` (`HGB_POLICY_ENFORCE_KILL`) and update `deploy/policy/unified_sandbox_policy.toml` in the same commit.
4. Keep `HGB_EBPF_FAIL_CLOSED=1` and `ExecStartPre=/usr/bin/test -r ...` enabled in `hagibis-system.service`.
