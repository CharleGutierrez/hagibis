# Dynamic eBPF Policy Synchronization Architecture (`hgbd` Startup & Live Reload)

This document captures the codebase-grounded engineering recommendations from the Linux Kernel eBPF & Systemd Security audit of Hagibis (`/media/toshiba/Lexar/hagibis`).

## 1. Critical Findings in Current Source

| Severity | Location | Finding |
| --- | --- | --- |
| **CRITICAL** | `deploy/ebpf/hgb_syscall_sandbox.bpf.c:295-336` | `hgb_policy_map` is `BPF_MAP_TYPE_ARRAY` (`max_entries=1`), which the kernel always pre-allocates and zero-fills. `bpf_map_lookup_elem(&hgb_policy_map, &zero)` **never returns `NULL`**, making the `FAIL-CLOSED` fallback at L310–322 dead code. Before userspace populates slot `0`, `enforce_mode == 0` causes L336 to return `0` (**fail-open**). |
| **HIGH** | `crates/hgb-daemon/src/server.rs:552,5890-5947` | `DaemonState::new` hardcodes `EbpfSyscallPolicy::strict()` instead of reading `deploy/policy/unified_sandbox_policy.toml`, and `HgbRequest::EbpfPolicyApply` updates only in-memory Rust state without writing `/sys/fs/bpf/hagibis_sandbox`. |
| **MEDIUM** | `crates/hgb-core/src/execution_mode.rs:48-70` | `classify_capabilities()` returns `ExecutionMode::RealKernel` when `/sys/fs/bpf` is writable and `CAP_BPF`/`euid == 0` exists, without verifying that `hgb_syscall_sandbox.bpf.o` is actually loaded, attached, and policy-synced. |
| **MEDIUM** | `crates/hgb-core/src/ebpf_syscall_sandbox.rs:38-105,336-349,475-477` | Rust `strict()` omits `pivot_root` (155), `chroot` (161), `pidfd_getfd` (438), and `bpf` (321); `EbpfSandboxCounters` omits slot `6` (`pre_enforce_audit_events`); `verify_bpf_elf_object()` probes only 3/13 BPF maps. |
| **LOW** | `deploy/ebpf/hgb_syscall_sandbox.bpf.c:515-530` | Static fallback denies 6 extra syscalls (`keyctl`, `open_by_handle_at`, `open_tree`, `move_mount`, `fsopen`, `fsmount`) not yet listed in `unified_sandbox_policy.toml`. |

## 2. Recommended Fix for Fail-Open Zero-Init Bug

Add an explicit `initialized` sentinel field (or reserve bit `0` in `flags`) inside `struct hgb_sandbox_policy` (maintaining 32-byte alignment parity with `EbpfSyscallPolicy::to_bpf_map_value_bytes()`):

1. In `hgb_tp_sys_enter_sandbox`, treat `pol->enforce_mode == 0 && !(pol->flags & HGB_POL_FLAG_INITIALIZED)` as **uninitialized** and fall through to the fail-closed default policy (`HGB_POLICY_ENFORCE_KILL` on high-risk categories) rather than returning `0`.
2. Userspace sets `HGB_POL_FLAG_INITIALIZED` only **after** all leaf maps are populated cleanly.

## 3. Atomic Startup Map-Sync Protocol (`hgbd`)

1. **Parse & Validate TOML at `DaemonState::new` (`crates/hgb-daemon/src/server.rs:552`):**
   - Load `deploy/policy/unified_sandbox_policy.toml` (overrideable via `HGB_SANDBOX_POLICY_PATH`).
   - Run schema invariants (`meta.fail_closed == true`, `memory.allow_wx_pages == false`, disjoint allow/deny sets, valid x86_64 syscall numbers).
   - Refuse startup (or drop to `ExecutionMode::SimulatedFallback` with explicit warning when unprivileged) if validation fails.
2. **Stage Leaf Maps Before Activating Policy Slot 0:**
   - Reconcile `hgb_denied_syscalls`, `hgb_allowed_syscalls`, and `hgb_syscall_category_map` under `/sys/fs/bpf/hagibis_sandbox/` via `bpf(BPF_MAP_UPDATE_ELEM)` / `BPF_MAP_DELETE_ELEM`.
   - Snapshot previous map entries in userspace before applying updates so partial failures roll back deterministically.
3. **Commit `hgb_policy_map[0]` Last (Atomic Generation Bump):**
   - Write the 32-byte `EbpfSyscallPolicy::to_bpf_map_value_bytes()` struct with incremented `policy_gen` / `flags |= HGB_POL_FLAG_INITIALIZED` via `bpf_map_update_elem(..., BPF_ANY)`.
   - Verify readback (`bpf_map_lookup_elem`) matches the written BLAKE3 digest and generation before reporting `parity_ok: true`.
4. **Honest `ExecutionMode` Telemetry:**
   - Update `crates/hgb-core/src/execution_mode.rs:48-70` so `ebpf_syscall_sandbox` reports `ExecutionMode::RealKernel` **only** when:
     - All 4 BPF programs are loaded & attached (`tracepoint/raw_syscalls/sys_enter`, `tracepoint/sched/sched_process_exec`, `cgroup/connect4`, `cgroup/connect6`),
     - Pinned `hgb_policy_map[0]` has `HGB_POL_FLAG_INITIALIZED` set, and
     - Loaded generation matches the active TOML policy hash.
   - Otherwise truthfully report `ExecutionMode::SimulatedFallback`.

## 4. Enforcement Automation

- **Linter:** `python3 scripts/lint_ebpf_policy.py --root . [--object /var/tmp/hagibis-builds/ebpf/hgb_syscall_sandbox.bpf.o] [--strict-parity]`
- **Pre-commit hook:** `make install-hooks` (installs `scripts/hooks/pre-commit-ebpf-policy`)
- **CI gate:** `.github/workflows/hagibis-ci.yml` executes `--check-git-timestamps` and `tests/test_ebpf_policy_linter.py` on every push/PR.
