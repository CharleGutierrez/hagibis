# Hagibis v2.0.0 — Incident Response & Failure-Drill Runbook (Chaos Drills)

Four safe, local, repeatable chaos drills you can run on any laptop without touching production data.

---

## Drill 1 — Simulated External USB Disconnect & Remount Resync

- **Scenario:** External storage vanishes mid-write; writes must land in local fallback and reconcile cleanly upon remount.
- **Run Drill:**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 - <<'PY'
  import tempfile
  from pathlib import Path
  from integrations.storage_paths import auto_resync_directory

  with tempfile.TemporaryDirectory(prefix="hgb_drill1_") as tmp:
      t = Path(tmp)
      stage = t / "local_stage"
      ext = t / "remounted_usb"
      stage.mkdir()
      (stage / "event_01.json").write_text('{"seq":1}\n', encoding="utf-8")
      (stage / "event_02.json").write_text('{"seq":2}\n', encoding="utf-8")
      res = auto_resync_directory(stage, ext, remove_synced=True)
      print("Resync result:", res)
      assert res["synced"] == 2 and res["failed"] == 0
      assert (ext / "event_02.json").is_file()
  PY
  ```
- **Pass Criteria:** `synced == 2`, `failed == 0`, staged files cleared only after atomic SHA-256 sync.

---

## Drill 2 — Poisoned Payload Quarantine (DLQ) & Safe Requeue

- **Scenario:** A malformed ERP event fails permanently (`retryable=False`) and must move to the Dead-Letter Queue without blocking healthy events.
- **Run Drill:**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 - <<'PY'
  import tempfile
  from pathlib import Path
  from integrations.resilient_outbox import OutboxStatus, PersistentTransactionalOutbox

  with tempfile.TemporaryDirectory(prefix="hgb_drill2_") as tmp:
      ob = PersistentTransactionalOutbox(Path(tmp) / "outbox.db", strict_acid=True)
      poison = ob.enqueue("poison-1", "sap", "sync", "BAD", {"bad": True})
      healthy = ob.enqueue("ok-1", "sap", "sync", "GOOD", {"ok": True})
      status = ob.mark_failed(poison.op_id, "HTTP 422 schema mismatch", retryable=False)
      assert status == OutboxStatus.DEAD_LETTER
      assert ob.dead_letter_count() == 1
      assert ob.pending_count() == 1
      assert ob.requeue_dead_letter(poison.op_id) is True
      print("DLQ drill passed — poisoned isolated, healthy unblocked, requeue verified.")
      ob.close()
  PY
  ```

---

## Drill 3 — Expired or Stale-Policy MCP Capability Token

- **Scenario:** An agent presents a token bound to an outdated policy SHA-256 or expired TTL.
- **Run Drill:**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 - <<'PY'
  from pathlib import Path
  from integrations.zero_trust_mcp import (
      ZeroTrustMcpError, compute_policy_sha256,
      issue_mcp_capability_token, verify_mcp_capability_token,
  )
  secret = b"chaos-drill-secret-key-0123456789"
  real_sha = compute_policy_sha256(Path("deploy/policy/unified_sandbox_policy.toml"))
  tok = issue_mcp_capability_token(secret, "agent-x", ["hagibis_mojo_npu_route"], "0" * 64, ttl_secs=60)
  try:
      verify_mcp_capability_token(secret, tok, requested_tool="hagibis_mojo_npu_route", expected_policy_sha256=real_sha)
      raise AssertionError("Should have rejected stale policy digest!")
  except ZeroTrustMcpError as exc:
      print("PASS — Rejected stale token:", exc)
  PY
  ```

---

## Drill 4 — Thermal & Power Burst Overshoot Detection

- **Scenario:** Sustained NPU load spikes temperature past `78°C` and power past `15W`.
- **Run Drill:**
  ```bash
  PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python3 - <<'PY'
  from integrations.telemetry.otel_hardware_collector import LockFreeMetricsRing
  ring = LockFreeMetricsRing(capacity=16, thermal_limit_c=78.0, power_limit_w=15.0, psi_limit_pct=10.0)
  ring.push_metric(55.0, 6.2, 1.2, 0.35)
  ring.push_metric(81.0, 16.4, 4.5, 0.92)
  verdict = ring.check_burst_overshoot(window=4)
  print("Verdict:", verdict)
  assert verdict["overshoot"] is True and verdict["burst_overshoots"] == 1
  PY
  ```
