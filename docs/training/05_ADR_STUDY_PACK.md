# Hagibis v2.0.0 — Architecture Decision Records (ADR) Study Pack

Six concise 1-page ADRs explaining *why* Hagibis v2.0.0 chose each architectural trade-off.

---

## ADR-001: Release Profile `lto="fat"`, `opt-level=3`, `strip=true`, `panic="abort"`
- **Decision:** Optimize release builds for minimum binary size, maximum cross-crate inlining, and deterministic abort-on-panic behavior.
- **Trade-off:** Full release rebuilds of `hgb`/`hgbd` take ~40–45 minutes on laptop hardware; dev/test profiles stay fast (`cargo test --lib`).

## ADR-002: Fail-Closed eBPF Syscall Sandbox (`HGB_EBPF_FAIL_CLOSED=1`)
- **Decision:** Default to dropping/aborting when policy maps are missing rather than falling back to unconstrained execution (`deploy/ebpf/hgb_syscall_sandbox.bpf.c`, `deploy/systemd/hagibis-system.service`).
- **Trade-off:** Higher operational strictness at startup (verified via `ExecStartPre`), guaranteeing zero silent sandbox bypass.

## ADR-003: SQLite WAL + BLAKE2b Event Logs + Distributed Leases over External Broker
- **Decision:** Implement `PersistentTransactionalOutbox` with `strict_acid=True`, BLAKE2b checksummed logs, `BEGIN IMMEDIATE` leases, and jittered busy-retry.
- **Trade-off:** Zero external broker dependency (works offline/air-gapped); databases must live on local ext4 rather than high-latency `vfat` USB mounts.

## ADR-004: `Wants=` + `EnvironmentFile` over Hard `BindsTo=` for External Mounts
- **Decision:** Decouple systemd services from hard USB mount dependencies so disconnects trigger local NVMe/RAMFS degradation instead of crashing daemons.
- **Trade-off:** Operators must keep `WorkingDirectory=` literal (systemd does not expand env vars there) and use `auto_resync_directory()` on remount.

## ADR-005: `HgbRefCountedView`, `HgbFfiError` & `catch_ffi_panic` at Polyglot Borders
- **Decision:** Ban raw unchecked pointer assumptions across C/Rust/Mojo/Python borders; freeze struct sizes via `_Static_assert` and Rust ABI tests.
- **Trade-off:** Slightly more wrapper boilerplate in exchange for zero UB unwinds and deterministic `-3` / `-30` / `-40` diagnostics.

## ADR-006: Headless Chrome HTML/CSS/SVG PDF Generation over ReportLab
- **Decision:** Build masterclass, workshop, desk cards, and slide deck PDFs from stdlib Python -> HTML/CSS/inline SVG -> `/usr/bin/google-chrome --headless=new --print-to-pdf`.
- **Trade-off:** Requires Chrome on build host, eliminates Python third-party PDF deps, and delivers magazine-grade vector typography.
