# Hagibis v2.0.0 — Role-Based Day-1 / Week-1 Onboarding Checklists

Tailored onboarding paths for four distinct engineering roles.

---

## 1. App / Vibe Coder
- **Day 1:** Run `hgb --version`, `hgb doctor`, `hgb menu`, `hgb login`, and `hgb --classic`.
- **Day 1:** Complete Workshop Modules 1–3 (`cow-sandbox`, `speculative-sandbox`, `blast-radius`).
- **Week 1:** Run `hgb agy map --json` and `hgb do`; keep secrets out of git; never bypass sandbox prompts.

## 2. Platform / SRE Operator
- **Day 1:** Audit `systemctl --user status hgbd.service hgb-otel-sink.service hagibis.service` and timers `hgb-*`.
- **Day 1:** Verify `ss -tlnp | grep -E '8084|8085|8970|8998'` and silent `systemd-analyze --user verify`.
- **Week 1:** Copy `deploy/systemd/hagibis.env.example` to `~/.config/hagibis/paths.env`, run `scripts/workshop_check.py`, and practice Chaos Drills 1–4.

## 3. Rust / Mojo Core Contributor
- **Day 1:** Export `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target`; review `Cargo.toml` 12-crate workspace layout.
- **Day 1:** Run `cargo test -p hgb-core --lib ffi_safety::tests` and `cargo test -p hgb-wasm-kernel --lib guarded_vector_dot`.
- **Week 1:** Build hardened C governor (`HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so bash scripts/build-mojo-c-hardened.sh`), review `mojo/include/hagibis_mojo_ffi.h`, and complete Benchmark Worksheets 1–3.

## 4. Security Auditor
- **Day 1:** Review `deploy/policy/unified_sandbox_policy.toml` and run `verify_cross_runtime_parity()`.
- **Day 1:** Audit `deploy/ebpf/hgb_syscall_sandbox.bpf.c` (fail-closed default, W^X `mmap`/`mprotect`, IMDS SSRF, `hgb_pid_governor_map`).
- **Week 1:** Execute Red/Blue Labs R1–R5, audit `integrations/zero_trust_mcp.py` (HMAC-SHA256, `NonceReplayGuard`, TLS 1.3 mTLS), and verify `HGB_EBPF_FAIL_CLOSED=1` in `hagibis-system.service`.
