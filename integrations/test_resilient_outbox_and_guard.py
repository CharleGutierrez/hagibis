#!/usr/bin/env python3
"""Unit tests for standardized PersistentTransactionalOutbox & Sandbox Guard audit telemetry."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.office365.offline_resilience import OfficeOfflineResilienceQueue  # noqa: E402
from integrations.office365.office_graph_client import (  # noqa: E402
    OfficeGraphConfig,
    OfficeJsCommand,
)
from integrations.office365.office_sync_service import (  # noqa: E402
    OfficeSyncConfig,
    Office365SyncService,
)
from integrations.resilient_outbox import (  # noqa: E402
    OutboxStatus,
    PersistentTransactionalOutbox,
    compute_exponential_backoff_ms,
)
from integrations.security_sandbox_guard import (  # noqa: E402
    SandboxSecurityError,
    clear_security_audit_events,
    enforce_agent_capability,
    get_security_audit_events,
    validate_agent_command,
    validate_outbound_url,
    validate_untrusted_payload,
)


class ResilientOutboxAndGuardTests(unittest.TestCase):
    def test_persistent_outbox_backoff_lease_and_dead_letter(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_outbox_") as tmp:
            db = Path(tmp) / "outbox.db"
            bus = Path(tmp) / "events.jsonl"
            outbox = PersistentTransactionalOutbox(
                db,
                event_bus_path=bus,
                default_max_attempts=3,
                default_backoff_base_ms=100.0,
                default_backoff_max_ms=1000.0,
                in_flight_lease_ms=200,
            )

            r1 = outbox.enqueue(
                "idem-k1",
                "sap",
                "post_invoice",
                "INV-100",
                {"amount": 42.5},
                "upstream timeout",
            )
            # Duplicate active key coalesces cleanly
            r1_dup = outbox.enqueue(
                "idem-k1",
                "sap",
                "post_invoice",
                "INV-100",
                {"amount": 42.5},
                "retry timeout",
            )
            self.assertEqual(r1.op_id, r1_dup.op_id)
            self.assertEqual(outbox.pending_count("sap"), 1)

            # Claim transitions PENDING -> IN_FLIGHT atomically
            claimed = outbox.claim_due_batch(max_batch=8, channel="sap", now_ms=10_000)
            self.assertEqual(len(claimed), 1)
            self.assertEqual(claimed[0].status, OutboxStatus.IN_FLIGHT.value)
            self.assertEqual(outbox.pending_count("sap"), 0)

            # Failure #1 schedules exponential backoff & returns to PENDING
            st1 = outbox.mark_failed(r1.op_id, "err1", now_ms=10_000, deterministic_jitter=True)
            self.assertEqual(st1, OutboxStatus.PENDING)
            self.assertEqual(outbox.pending_count("sap"), 1)
            # Not due yet while inside backoff window (now_ms=10_010)
            self.assertEqual(outbox.peek_batch(channel="sap", respect_backoff=True, now_ms=10_010), [])
            # Due once backoff window elapses
            due_later = outbox.peek_batch(channel="sap", respect_backoff=True, now_ms=10_500)
            self.assertEqual(len(due_later), 1)

            # Exhaust remaining attempts -> quarantines into DEAD_LETTER
            outbox.mark_failed(r1.op_id, "err2", now_ms=10_500, deterministic_jitter=True)
            st3 = outbox.mark_failed(r1.op_id, "err3", now_ms=12_000, deterministic_jitter=True)
            self.assertEqual(st3, OutboxStatus.DEAD_LETTER)
            self.assertEqual(outbox.pending_count("sap"), 0)
            self.assertEqual(outbox.dead_letter_count("sap"), 1)

            # Operator requeue restores clean PENDING delivery
            self.assertTrue(outbox.requeue_dead_letter(r1.op_id))
            self.assertEqual(outbox.pending_count("sap"), 1)
            outbox.mark_delivered(r1.op_id, response={"doc": "SAP-999"})
            self.assertEqual(outbox.pending_count("sap"), 0)
            self.assertEqual(outbox.get_idempotent_result("idem-k1"), {"doc": "SAP-999"})

            d1 = compute_exponential_backoff_ms(1, base_ms=50.0, max_ms=500.0, deterministic_key="k")
            d3 = compute_exponential_backoff_ms(3, base_ms=50.0, max_ms=500.0, deterministic_key="k")
            self.assertGreater(d3, d1)
            outbox.close()

    def test_office_sync_short_circuits_when_breaker_open(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_o365_cb_") as tmp:
            svc = Office365SyncService(
                OfficeSyncConfig(
                    runtime_dir=Path(tmp),
                    graph_config=OfficeGraphConfig(graph_base_url="http://127.0.0.1:9"),
                    failure_trip_threshold=1,
                )
            )
            # Force breaker OPEN and guarantee graph client isn't touched
            svc.breaker.record_failure(error_trace="partitioned", diagnostic_code="NET_DOWN")
            self.assertEqual(svc.breaker.state.value, "OPEN")

            with patch.object(svc.graph, "save_document", side_effect=AssertionError("should not call remote while OPEN")):
                res = svc.save_document(
                    OfficeJsCommand(
                        document_id="plan-9",
                        action="save",
                        app="word",
                        content="offline while circuit open",
                    )
                )
            self.assertTrue(res.queued_offline)
            self.assertEqual(svc.queue.pending_count(), 1)
            svc.close()

    def test_office_queue_dead_letter_on_non_retryable(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_o365_dlq_") as tmp:
            q = OfficeOfflineResilienceQueue(Path(tmp), max_attempts=3)
            q.enqueue("doc-1", "excel", {"document_id": "doc-1", "content": "rows"}, reason="net")
            err = RuntimeError("400 malformed")
            setattr(err, "retryable", False)

            summary = q.drain(lambda _op: (_ for _ in ()).throw(err), stop_on_error=True)
            self.assertEqual(summary.failed_count, 1)
            self.assertEqual(q.pending_count(), 0)
            self.assertEqual(q.dead_letter_count(), 1)
            q.close()

    def test_security_sandbox_guard_pre_enforcement_audit_logging(self) -> None:
        clear_security_audit_events()
        with tempfile.TemporaryDirectory(prefix="hgb_sec_audit_") as tmp:
            audit_file = Path(tmp) / "sandbox_audit.jsonl"
            with patch.dict(os.environ, {"HGB_SANDBOX_AUDIT_LOG": str(audit_file)}):
                with self.assertRaises(SandboxSecurityError):
                    validate_outbound_url("http://169.254.169.254/latest/meta-data/")
                with self.assertRaises(SandboxSecurityError):
                    validate_agent_command("sudo rm -rf /")
                with self.assertRaises(SandboxSecurityError):
                    enforce_agent_capability(["read"], "write", sandbox_tier="raw")
                with self.assertRaises(SandboxSecurityError):
                    validate_untrusted_payload(
                        "erpnext",
                        b"payload",
                        allowed_url="https://allowed.example.com",
                        max_bytes=2,
                    )

            events = get_security_audit_events(10)
            self.assertEqual(len(events), 4)
            categories = [e["category"] for e in events]
            self.assertEqual(
                categories,
                ["ssrf_imds", "agent_command_pattern", "agent_sandbox_tier", "payload_bounds"],
            )
            self.assertTrue(all(e["enforced"] is True for e in events))

            lines = [json.loads(ln) for ln in audit_file.read_text(encoding="utf-8").splitlines() if ln.strip()]
            self.assertEqual(len(lines), 4)
            self.assertEqual(lines[0]["event_type"], "sandbox_pre_enforce_audit")


if __name__ == "__main__":
    unittest.main()
