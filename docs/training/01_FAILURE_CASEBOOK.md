# Hagibis v2.0.0 — Healthy vs. Broken Output Failure Casebook

Side-by-side transcripts of the six most common real-world Hagibis operational failures, how to recognize them instantly, and the exact verified fix.

---

## Case 1 — `chmod +x` or Unix Socket Fails on `/media/toshiba/Lexar/hagibis`

- **Broken Output:**
  ```text
  $ ./scripts/build-mojo-c-hardened.sh
  bash: ./scripts/build-mojo-c-hardened.sh: Permission denied
  OSError: [Errno 1] Operation not permitted: '/media/toshiba/Lexar/hagibis/mcp.sock'
  ```
- **Healthy Output:**
  ```text
  $ bash scripts/build-mojo-c-hardened.sh
  [OK] Built hardened /home/toshiba/.local/lib/libhgb_mojo_governor.so (FORTIFY_SOURCE=3, RELRO+NOW)
  ```
- **Root Cause:** `/media/toshiba/Lexar` is mounted `vfat`, which has no POSIX execute bits or Unix domain socket support.
- **Exact Fix:** Invoke scripts via `bash` or `python3`, place Unix sockets in `/tmp/` (e.g., `/tmp/hgb_antigravity_mcp.sock`), and always build Rust with `CARGO_TARGET_DIR=/var/tmp/hagibis-lexar-target`.

---

## Case 2 — Systemd Warning: `WorkingDirectory= path is not absolute`

- **Broken Output:**
  ```text
  $ systemd-analyze --user verify ~/.config/systemd/user/hgbd.service
  .../10-lexar-mount.conf:11: WorkingDirectory= path is not absolute, ignoring: ${HGB_ROOT}
  ```
- **Healthy Output:**
  ```text
  $ systemd-analyze --user verify ~/.config/systemd/user/hgbd.service
  (silent — exit code 0)
  ```
- **Root Cause:** Systemd expands `${VAR}` only in `ExecStart=`/`ExecStartPre=`, **never** in `WorkingDirectory=`.
- **Exact Fix:** Use a literal fallback path such as `WorkingDirectory=-/media/toshiba/Lexar/hagibis` in drop-ins and keep `${HGB_ROOT}` only in `ExecStart=`.

---

## Case 3 — `libhgb_mojo_governor.so` Symbol Shadowing

- **Broken Symptom:**
  A caller loads `~/.local/lib/libhgb_mojo_governor.so` expecting Mojo symbols like `hgb_mojo_deadlock_watchdog_step` and misses 19 Mojo-exported symbols.
- **Healthy State:**
  - Hardened C library (with `HgbFfiError`, `HgbTrackedView`, `HgbRefCountedView`): `~/.local/lib/libhgb_mojo_governor.so` (or renamed with `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so`).
  - Mojo 1.2 governor (with all 33 Mojo symbols + `hgb_mojo_pid_stage_telemetry_sample`): `/var/tmp/hagibis-target/release/libhgb_mojo_governor.so`.
- **Exact Fix:** Build the C companion library cleanly via `HGB_MOJO_C_LIB_NAME=libhgb_mojo_governor_c.so bash scripts/build-mojo-c-hardened.sh` when separating the two libraries.

---

## Case 4 — `ZeroTrustMcpError` Under Strict Mode

- **Broken Output:**
  ```text
  ZeroTrustMcpError: Missing _signed_policy envelope in strict zero-trust mode
  ```
- **Healthy Output:**
  `verify_mcp_invocation_zero_trust(...)` returns `True` after validating HMAC-SHA256 signature, replay nonce, policy SHA-256 digest, and `McpCapabilityToken`.
- **Root Cause:** `HGB_MCP_ZERO_TRUST_STRICT=1` enforces fail-closed authentication on every MCP tool call.
- **Exact Fix:** Export `HGB_MCP_SIGNING_SECRET`, sign the manifest (`sign_policy_manifest`), sign the call (`sign_mcp_payload`), and mint a short-lived policy-bound token (`issue_mcp_capability_token`).

---

## Case 5 — Concurrent Outbox Flush Contention (`SQLITE_BUSY` / Lease Mismatch)

- **Broken Symptom:**
  Two workers attempt to release or double-process the same `outbox_messages` row; `release_lease(op_id, "wrong-token")` returns `False`.
- **Healthy Behavior:**
  ```text
  Worker A claim_due_batch -> 1 record (lease_owner='worker-a')
  Worker B claim_due_batch -> 0 records (exclusively leased)
  release_lease(op_id, 'wrong-token') -> False
  release_lease(op_id, lease['lease_token']) -> True
  ```
- **Root Cause:** Working as designed! `PersistentTransactionalOutbox` wraps claims in `BEGIN IMMEDIATE` + `_run_with_busy_retry()`.
- **Exact Fix:** Keep SQLite databases on local ext4 (`/tmp` or `~/.local/state/hagibis/outbox/`), never on high-latency USB mounts.

---

## Case 6 — Port `8970` `Address already in use` Warning

- **Log Output:**
  ```text
  Swarm Daemon Service initialization warning: Failed to bind P2P MCP swarm listener on 0.0.0.0:8970: Address already in use (os error 98)
  ```
- **Verification Command:**
  ```bash
  ss -tlnp | grep 8970
  # Expected: LISTEN ... 0.0.0.0:8970 ... users:(("hgbd",...))
  ```
- **Root Cause:** A secondary P2P swarm initializer shares `DEFAULT_P2P_MCP_PORT` (`8970`) with the already-bound primary `hgbd` listener.
- **Exact Fix:** Harmless when the primary `hgbd` process owns `0.0.0.0:8970`. Only investigate if `ss -tlnp` shows a different PID holding port `8970`.
