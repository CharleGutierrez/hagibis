# Hagibis v2.0.0 — Red-Team vs. Blue-Team Security Lab Playbook

Safe, local adversarial verification drills proving every Hagibis defense layer fires deterministically and fails closed.

---

## Lab R1 — MCP Nonce Replay Attack vs. `NonceReplayGuard`
- **Red Action:** Capture a legitimately signed MCP envelope and re-submit it with the same `nonce`.
- **Blue Control:** `integrations/zero_trust_mcp.py` (`NonceReplayGuard.check_and_record()`).
- **Expected Result:** First call returns `(tool, arguments)`; second call raises `ZeroTrustMcpError("MCP payload rejected by replay/timestamp guard")`.

## Lab R2 — Tampered Policy Manifest Digest
- **Red Action:** Modify a single byte of a temporary copy of `unified_sandbox_policy.toml` (e.g., flip `fail_closed = true` to `false`) while presenting the original `_signed_policy` envelope.
- **Blue Control:** `verify_signed_policy_manifest()`.
- **Expected Result:** Raises `ZeroTrustMcpError("Policy manifest file digest tampered")`.

## Lab R3 — Out-of-Bounds / Unaligned Wasm Linear Memory Read
- **Red Action:** Request a dot-product slice outside `[allowed_mem_start, allowed_mem_end)` or at an unaligned offset inside `crates/hgb-wasm-kernel/src/guarded_vector_dot.rs`.
- **Blue Control:** `checked_f32_slice_bounds()` + BLAKE3 `WasmCapabilityToken`.
- **Expected Result:** Rejected cleanly before any slice read; verified by `cargo test -p hgb-wasm-kernel --lib guarded_vector_dot`.

## Lab R4 — Sealed Mutation & Use-After-Release on `HgbRefCountedView`
- **Red Action:** Attempt to mutate a sealed immutable Arrow view (`hgb_mojo_arrow_view_borrow_mut_check`), then release all references and attempt `hgb_mojo_arrow_view_borrow_imm`.
- **Blue Control:** Atomic reference-count checks in `mojo/governor/libhgb_mojo_governor.c`.
- **Expected Result:** Mutation rejected with `-3` (`HGB_FFI_ERR_MUT_REQUIRED`); post-release borrow rejected with `-30` (`HGB_FFI_ERR_USE_AFTER_RELEASE`).

## Lab R5 — Cloud IMDS SSRF & eBPF Fail-Closed Audit
- **Red Action:** Inspect `deploy/ebpf/hgb_syscall_sandbox.bpf.c` and `plugins/wasm/*.capabilities.json` for `169.254.0.0/16`, `100.100.100.200`, and `fd00:ec2::/32`.
- **Blue Control:** `cgroup/connect4`, `cgroup/connect6`, and `verify_cross_runtime_parity()`.
- **Expected Result:** Kernel hooks return `0` (`-EPERM`), and `verify_cross_runtime_parity()` rejects any plugin listing `169.254.*` hosts.
