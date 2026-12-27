#!/usr/bin/env python3
"""Enterprise Outbox & Resilience Guard Integration Test Suite.

Runnable under BOTH:
  - python3 -m unittest tests/test_enterprise_outbox_resilience.py -v
  - pytest tests/test_enterprise_outbox_resilience.py -v
"""

from __future__ import annotations

import concurrent.futures
import email.message
import email.utils
import inspect
import io
import json
import random
import sys
import tempfile
import threading
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.erp_suite.resilience_guard import (
    BackoffConfig,
    CircuitBreakerConfig,
    CircuitOpenError,
    CircuitState,
    EndpointCircuitBreakerRegistry,
    EnterpriseResilienceGuard,
    FaultDisposition,
    OtelSinkBridge,
    OutboxSpoolSpec,
    SoapFaultError,
    classify_enterprise_error,
    compute_full_jitter_backoff_secs,
    parse_retry_after_secs,
    parse_soap_fault,
    resilient_enterprise_call,
)
from integrations.resilient_outbox import PersistentTransactionalOutbox


class VirtualClock:
    def __init__(self, start: float = 1000.0) -> None:
        self._lock = threading.Lock()
        self._now = float(start)

    def __call__(self) -> float:
        with self._lock:
            return self._now

    def advance(self, secs: float) -> float:
        with self._lock:
            self._now += float(secs)
            return self._now


class HttpStatusException(RuntimeError):
    def __init__(
        self,
        status_code: int,
        message: str = "HTTP error",
        *,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.headers = headers or {}
        self.body = body


SOAP_11_SERVER_FAULT = b"""<?xml version="1.0" encoding="utf-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <soapenv:Fault>
      <faultcode>soapenv:Server</faultcode>
      <faultstring>SAP RFC gateway temporarily overloaded</faultstring>
      <detail>BAPI_ACC_DOCUMENT_POST lock timeout</detail>
    </soapenv:Fault>
  </soapenv:Body>
</soapenv:Envelope>"""

SOAP_11_CLIENT_FAULT = b"""<?xml version="1.0" encoding="utf-8"?>
<soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/">
  <soapenv:Body>
    <soapenv:Fault>
      <faultcode>soapenv:Client</faultcode>
      <faultstring>Invalid GL account 999999 for CompanyCode 1000</faultstring>
    </soapenv:Fault>
  </soapenv:Body>
</soapenv:Envelope>"""

SOAP_12_RECEIVER_FAULT = b"""<?xml version="1.0" encoding="utf-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">
  <env:Body>
    <env:Fault>
      <env:Code><env:Value>env:Receiver</env:Value></env:Code>
      <env:Reason><env:Text xml:lang="en">NetSuite database failover in progress</env:Text></env:Reason>
    </env:Fault>
  </env:Body>
</env:Envelope>"""

SOAP_12_SENDER_FAULT = b"""<?xml version="1.0" encoding="utf-8"?>
<env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope">
  <env:Body>
    <env:Fault>
      <env:Code>
        <env:Value>env:Sender</env:Value>
        <env:Subcode><env:Value>ns:InvalidSchema</env:Value></env:Subcode>
      </env:Code>
      <env:Reason><env:Text xml:lang="en">Missing required field tranDate</env:Text></env:Reason>
    </env:Fault>
  </env:Body>
</env:Envelope>"""

SOAP_XXE_POISON = b"""<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">
  <soap:Body><soap:Fault><faultcode>soap:Server</faultcode><faultstring>&xxe;</faultstring></soap:Fault></soap:Body>
</soap:Envelope>"""


class TestRetryAfterAndSoapClassification(unittest.TestCase):
    def test_parse_retry_after_numeric_and_http_date(self) -> None:
        fixed_now = datetime(2026, 12, 26, 12, 0, 0, tzinfo=timezone.utc)
        self.assertAlmostEqual(parse_retry_after_secs("3.5", now_utc=fixed_now), 3.5)
        self.assertAlmostEqual(parse_retry_after_secs(0, now_utc=fixed_now), 0.0)
        self.assertAlmostEqual(
            parse_retry_after_secs("999", now_utc=fixed_now, max_retry_after_secs=60.0), 60.0
        )

        target_dt = fixed_now + timedelta(seconds=17)
        http_date = email.utils.format_datetime(target_dt, usegmt=True)
        parsed = parse_retry_after_secs(http_date, now_utc=fixed_now)
        self.assertIsNotNone(parsed)
        self.assertAlmostEqual(parsed, 17.0, places=2)

        past_date = email.utils.format_datetime(fixed_now - timedelta(seconds=10), usegmt=True)
        self.assertAlmostEqual(parse_retry_after_secs(past_date, now_utc=fixed_now), 0.0)
        self.assertIsNone(parse_retry_after_secs("not-a-valid-header", now_utc=fixed_now))

    def test_full_jitter_backoff_bounds_and_retry_after_floor(self) -> None:
        cfg = BackoffConfig(
            max_attempts=5,
            base_delay_secs=0.1,
            max_delay_secs=0.5,
            multiplier=2.0,
            max_retry_after_secs=10.0,
            retry_after_jitter_ratio=0.1,
        )
        rng = random.Random(42)
        for attempt in range(1, 6):
            cap = min(cfg.max_delay_secs, cfg.base_delay_secs * (cfg.multiplier ** (attempt - 1)))
            samples = [compute_full_jitter_backoff_secs(attempt, cfg, rng=rng) for _ in range(50)]
            self.assertTrue(all(0.0 <= s <= cap for s in samples))
            self.assertTrue(any(s < cap * 0.35 for s in samples))

        ra_delay = compute_full_jitter_backoff_secs(1, cfg, retry_after_secs=2.5, rng=random.Random(7))
        self.assertGreaterEqual(ra_delay, 2.5)
        self.assertLessEqual(ra_delay, 2.75)

    def test_soap_11_12_and_http_error_classification(self) -> None:
        s11_srv = parse_soap_fault(SOAP_11_SERVER_FAULT, status_code=500)
        assert s11_srv is not None
        self.assertTrue(s11_srv.retryable)
        c1 = classify_enterprise_error(s11_srv)
        self.assertEqual(c1.disposition, FaultDisposition.TRANSIENT)
        self.assertTrue(c1.trip_circuit)

        s11_cli = parse_soap_fault(SOAP_11_CLIENT_FAULT, status_code=500)
        assert s11_cli is not None
        self.assertFalse(s11_cli.retryable)
        c2 = classify_enterprise_error(s11_cli)
        self.assertEqual(c2.disposition, FaultDisposition.PERMANENT)
        self.assertFalse(c2.trip_circuit)

        http500_soap_client = HttpStatusException(500, "SOAP Fault", body=SOAP_11_CLIENT_FAULT)
        c3 = classify_enterprise_error(http500_soap_client)
        self.assertEqual(c3.disposition, FaultDisposition.PERMANENT)
        self.assertFalse(c3.retryable)
        self.assertFalse(c3.trip_circuit)

        s12_rcv = parse_soap_fault(SOAP_12_RECEIVER_FAULT)
        assert s12_rcv is not None
        self.assertTrue(s12_rcv.retryable)

        s12_snd = parse_soap_fault(SOAP_12_SENDER_FAULT)
        assert s12_snd is not None
        self.assertFalse(s12_snd.retryable)
        self.assertEqual(s12_snd.subcode, "ns:InvalidSchema")

        xxe_fault = parse_soap_fault(SOAP_XXE_POISON)
        assert xxe_fault is not None
        self.assertFalse(xxe_fault.retryable)

        hdrs = email.message.Message()
        hdrs["Retry-After"] = "4"
        http_429 = urllib.error.HTTPError(
            "https://graph.microsoft.com/v1.0/me/drive/items/1/content",
            429,
            "Too Many Requests",
            hdrs,
            io.BytesIO(b'{"error":"throttled"}'),
        )
        c429 = classify_enterprise_error(http_429)
        self.assertEqual(c429.disposition, FaultDisposition.RATE_LIMITED)
        self.assertTrue(c429.retryable)
        self.assertAlmostEqual(c429.retry_after_secs or 0.0, 4.0)

        # Seekable HTTPError.fp containing SOAP Client Fault
        http_500_fp = urllib.error.HTTPError(
            "https://sap.example/rfc",
            500,
            "Server Error",
            email.message.Message(),
            io.BytesIO(SOAP_11_CLIENT_FAULT),
        )
        c_fp = classify_enterprise_error(http_500_fp)
        self.assertEqual(c_fp.disposition, FaultDisposition.PERMANENT)
        self.assertFalse(c_fp.retryable)


class TestPerEndpointCircuitBreaker(unittest.TestCase):
    def test_per_endpoint_isolation_and_full_lifecycle(self) -> None:
        clock = VirtualClock(500.0)
        transitions: List[tuple[str, CircuitState, CircuitState]] = []
        reg = EndpointCircuitBreakerRegistry(clock=clock)
        cfg = CircuitBreakerConfig(
            failure_threshold=2,
            recovery_timeout_secs=10.0,
            half_open_max_calls=1,
            half_open_success_threshold=1,
        )

        cb_invoice = reg.get(
            "sap_s4hana",
            "/A_BillingDocument",
            config=cfg,
            on_state_change=lambda t, o, n, _r: transitions.append((t, o, n)),
        )
        cb_ledger = reg.get("sap_s4hana", "/A_JournalEntry", config=cfg)

        p1 = cb_invoice.acquire()
        cb_invoice.record_failure("503 unavailable", p1)
        self.assertEqual(cb_invoice.state, CircuitState.CLOSED)

        p2 = cb_invoice.acquire()
        cb_invoice.record_failure("503 unavailable", p2)
        self.assertEqual(cb_invoice.state, CircuitState.OPEN)

        self.assertEqual(cb_ledger.state, CircuitState.CLOSED)
        p_led = cb_ledger.acquire()
        cb_ledger.record_success(p_led)

        with self.assertRaises(CircuitOpenError) as ctx:
            cb_invoice.acquire()
        self.assertGreater(ctx.exception.remaining_secs, 9.0)

        clock.advance(10.5)
        probe_fail = cb_invoice.acquire()
        self.assertEqual(cb_invoice.state, CircuitState.HALF_OPEN)
        cb_invoice.record_failure("still down", probe_fail)
        self.assertEqual(cb_invoice.state, CircuitState.OPEN)

        clock.advance(10.5)
        probe_client_err = cb_invoice.acquire()
        self.assertEqual(cb_invoice.state, CircuitState.HALF_OPEN)
        cb_invoice.release_probe_without_outcome(probe_client_err)
        self.assertEqual(cb_invoice.state, CircuitState.HALF_OPEN)

        probe_ok = cb_invoice.acquire()
        cb_invoice.record_success(probe_ok)
        self.assertEqual(cb_invoice.state, CircuitState.CLOSED)

        self.assertEqual(
            [(o, n) for _, o, n in transitions],
            [
                (CircuitState.CLOSED, CircuitState.OPEN),
                (CircuitState.OPEN, CircuitState.HALF_OPEN),
                (CircuitState.HALF_OPEN, CircuitState.OPEN),
                (CircuitState.OPEN, CircuitState.HALF_OPEN),
                (CircuitState.HALF_OPEN, CircuitState.CLOSED),
            ],
        )

    def test_thread_safe_half_open_probe_gating(self) -> None:
        clock = VirtualClock(100.0)
        reg = EndpointCircuitBreakerRegistry(clock=clock)
        cb = reg.get(
            "office365",
            "save_document",
            config=CircuitBreakerConfig(
                failure_threshold=1,
                recovery_timeout_secs=5.0,
                half_open_max_calls=1,
            ),
        )
        p = cb.acquire()
        cb.record_failure("network drop", p)
        clock.advance(6.0)

        workers = 6
        barrier = threading.Barrier(workers)
        probe_hold = threading.Event()
        acquired_count = 0
        rejected_count = 0
        count_lock = threading.Lock()

        def _worker() -> None:
            nonlocal acquired_count, rejected_count
            barrier.wait()
            try:
                permit = cb.acquire()
                with count_lock:
                    acquired_count += 1
                probe_hold.wait(timeout=1.0)
                cb.record_success(permit)
            except CircuitOpenError:
                with count_lock:
                    rejected_count += 1

        threads = [threading.Thread(target=_worker) for _ in range(workers)]
        for t in threads:
            t.start()

        waiter = threading.Event()
        while True:
            with count_lock:
                if acquired_count == 1 and rejected_count == workers - 1:
                    break
            waiter.wait(0.005)
        probe_hold.set()
        for t in threads:
            t.join(timeout=2.0)

        self.assertEqual(acquired_count, 1)
        self.assertEqual(rejected_count, workers - 1)
        self.assertEqual(cb.state, CircuitState.CLOSED)


class TestDecoratorContextManagerAndOtelSink(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.otel_jsonl = self.tmp_dir / "otel_sinks" / "resilience.jsonl"
        self.otel_bridge = OtelSinkBridge(jsonl_sink=self.otel_jsonl)
        self.outbox = PersistentTransactionalOutbox(
            self.tmp_dir / "outbox.db",
            event_bus_path=self.tmp_dir / "outbox_events.jsonl",
            default_max_attempts=3,
            default_backoff_base_ms=10.0,
            default_backoff_max_ms=100.0,
        )
        self.clock = VirtualClock(2000.0)
        self.registry = EndpointCircuitBreakerRegistry(clock=self.clock)

    def tearDown(self) -> None:
        self.outbox.close()
        self._tmp.cleanup()

    def test_sync_decorator_429_rate_limit_burst_and_otel_trace_continuity(self) -> None:
        sleeps: List[float] = []
        calls = 0
        fixed_now = datetime(2026, 12, 26, 15, 0, 0, tzinfo=timezone.utc)
        parent_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

        @resilient_enterprise_call(
            "office365",
            "/me/drive/items/doc1/content",
            operation="save_document",
            backoff=BackoffConfig(max_attempts=4, base_delay_secs=0.05, max_delay_secs=1.0),
            circuit_config=CircuitBreakerConfig(failure_threshold=5, recovery_timeout_secs=10.0),
            circuit_registry=self.registry,
            otel_sink=self.otel_bridge,
            clock=self.clock,
            now_utc_fn=lambda: fixed_now,
            sleep_fn=lambda s: (sleeps.append(s), self.clock.advance(s)),
            rng=random.Random(123),
            inject_traceparent=True,
        )
        def upload_doc(doc_id: str, traceparent: str = "") -> Dict[str, Any]:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise HttpStatusException(429, "Rate limited", headers={"Retry-After": "2.0"})
            if calls == 2:
                ra_date = email.utils.format_datetime(fixed_now + timedelta(seconds=3), usegmt=True)
                raise HttpStatusException(429, "Still throttled", headers={"Retry-After": ra_date})
            return {"doc_id": doc_id, "etag": '"v2"', "traceparent": traceparent}

        res = upload_doc("doc-001", _parent_traceparent=parent_tp)
        self.assertEqual(calls, 3)
        self.assertEqual(res["etag"], '"v2"')
        self.assertEqual(len(sleeps), 2)
        self.assertGreaterEqual(sleeps[0], 2.0)
        self.assertGreaterEqual(sleeps[1], 3.0)
        self.assertTrue(res["traceparent"].startswith("00-4bf92f3577b34da6a3ce929d0e0e4736-"))

        lines = [json.loads(ln) for ln in self.otel_jsonl.read_text(encoding="utf-8").splitlines()]
        self.assertEqual(len(lines), 1)
        evt = lines[0]
        self.assertEqual(evt["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736")
        self.assertEqual(evt["parent_span_id"], "00f067aa0ba902b7")
        self.assertEqual(evt["attributes"]["resilience.attempts"], 3)
        self.assertTrue(evt["attributes"]["resilience.status_ok"])
        self.assertEqual(self.otel_bridge.metrics_snapshot()["retries_total"], 2.0)

    async def test_async_decorator_soap_server_retry_vs_client_dlq_quarantine(self) -> None:
        async_sleeps: List[float] = []
        server_attempts = 0

        async def _fake_async_sleep(secs: float) -> None:
            async_sleeps.append(secs)
            self.clock.advance(secs)

        @resilient_enterprise_call(
            "sap_s4hana",
            "/sap/bc/soap/rfc/BAPI_ACC_DOCUMENT_POST",
            operation="post_invoice",
            backoff=BackoffConfig(max_attempts=3, base_delay_secs=0.05, max_delay_secs=0.5),
            circuit_config=CircuitBreakerConfig(failure_threshold=4, recovery_timeout_secs=10.0),
            circuit_registry=self.registry,
            otel_sink=self.otel_bridge,
            outbox=self.outbox,
            spool_factory=lambda inv_id, payload: OutboxSpoolSpec(
                idempotency_key=f"sap:inv:{inv_id}",
                entity_id=inv_id,
                payload=payload,
            ),
            clock=self.clock,
            async_sleep_fn=_fake_async_sleep,
            rng=random.Random(99),
        )
        async def post_sap_soap(inv_id: str, payload: Dict[str, Any]) -> Any:
            nonlocal server_attempts
            server_attempts += 1
            if payload.get("poison"):
                return SOAP_12_SENDER_FAULT
            if server_attempts == 1:
                return SOAP_11_SERVER_FAULT
            return {"status": "posted", "invoice_id": inv_id}

        ok_resp = await post_sap_soap("INV-100", {"amount": 500.0})
        self.assertEqual(ok_resp["status"], "posted")
        self.assertEqual(server_attempts, 2)
        self.assertEqual(len(async_sleeps), 1)

        before = server_attempts
        with self.assertRaises(SoapFaultError) as ctx:
            await post_sap_soap("INV-POISON", {"poison": True, "amount": -1.0})
        self.assertFalse(ctx.exception.retryable)
        self.assertEqual(server_attempts, before + 1)
        self.assertEqual(self.outbox.pending_count("sap_s4hana"), 0)
        self.assertEqual(self.outbox.dead_letter_count("sap_s4hana"), 1)
        cb = self.registry.get("sap_s4hana", "/sap/bc/soap/rfc/BAPI_ACC_DOCUMENT_POST")
        self.assertEqual(cb.state, CircuitState.CLOSED)

    async def test_context_manager_sync_and_async_spooling_and_circuit_open(self) -> None:
        cfg = CircuitBreakerConfig(failure_threshold=1, recovery_timeout_secs=30.0)
        spec1 = OutboxSpoolSpec(
            idempotency_key="ns:inv:001",
            entity_id="INV-001",
            payload={"invoice_id": "INV-001", "total": 1200.0},
        )
        with self.assertRaises(ConnectionResetError):
            with EnterpriseResilienceGuard(
                "oracle_netsuite",
                "/services/rest/record/v1/invoice",
                operation="post_invoice",
                circuit_config=cfg,
                circuit_registry=self.registry,
                otel_sink=self.otel_bridge,
                outbox=self.outbox,
                spool_spec=spec1,
                clock=self.clock,
            ) as guard:
                self.assertTrue(guard.traceparent.startswith("00-"))
                raise ConnectionResetError("TCP reset by peer")

        spec2 = OutboxSpoolSpec(
            idempotency_key="ns:inv:002",
            entity_id="INV-002",
            payload={"invoice_id": "INV-002", "total": 3400.0},
        )
        body_executed = False
        with self.assertRaises(CircuitOpenError):
            async with EnterpriseResilienceGuard(
                "oracle_netsuite",
                "/services/rest/record/v1/invoice",
                operation="post_invoice",
                circuit_config=cfg,
                circuit_registry=self.registry,
                otel_sink=self.otel_bridge,
                outbox=self.outbox,
                spool_spec=spec2,
                clock=self.clock,
            ):
                body_executed = True

        self.assertFalse(body_executed)
        self.assertEqual(self.outbox.pending_count("oracle_netsuite"), 2)
        metrics = self.otel_bridge.metrics_snapshot()
        self.assertEqual(metrics["outbox_spooled_total"], 2.0)
        self.assertEqual(metrics["circuit_open_rejects_total"], 1.0)


class TestTransactionalOutboxChaosAndRecovery(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.db_path = self.tmp_dir / "enterprise_outbox.db"
        self.events_path = self.tmp_dir / "enterprise_outbox_events.jsonl"
        self.otel_jsonl = self.tmp_dir / "otel_sinks" / "outbox_replay.jsonl"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_zero_silent_message_loss_across_network_drop_and_restart(self) -> None:
        ob1 = PersistentTransactionalOutbox(self.db_path, event_bus_path=self.events_path)
        for i in range(12):
            ob1.enqueue(
                idempotency_key=f"erp:inv:{i:03d}",
                channel="sap_s4hana",
                operation="post_invoice",
                entity_id=f"INV-{i:03d}",
                payload={"invoice_id": f"INV-{i:03d}", "amount": 100.0 + i},
                reason="network_drop_simulated",
            )
        self.assertEqual(ob1.pending_count("sap_s4hana"), 12)
        ob1.close()

        ob2 = PersistentTransactionalOutbox(self.db_path, event_bus_path=self.events_path)
        try:
            self.assertEqual(ob2.pending_count("sap_s4hana"), 12)
            claimed = ob2.claim_due_batch(max_batch=20, channel="sap_s4hana", lease_owner="worker-restart")
            self.assertEqual(len(claimed), 12)
            delivered_ids = []
            for rec in claimed:
                delivered_ids.append(rec.entity_id)
                self.assertTrue(ob2.mark_delivered(rec.op_id, response={"posted": rec.entity_id}, lease_token=rec.lease_token))
            self.assertEqual(len(set(delivered_ids)), 12)
            self.assertEqual(ob2.pending_count("sap_s4hana"), 0)
            integrity = ob2.verify_event_log_integrity()
            self.assertTrue(integrity["ok"])
            self.assertGreaterEqual(integrity["checked"], 24)
        finally:
            ob2.close()

    def test_mid_replay_crash_stale_lease_recovery_and_token_fencing(self) -> None:
        ob = PersistentTransactionalOutbox(
            self.db_path,
            event_bus_path=self.events_path,
            in_flight_lease_ms=5_000,
        )
        try:
            ob.enqueue(
                idempotency_key="o365:doc:crash-01",
                channel="office365",
                operation="save_document",
                entity_id="doc-crash-01",
                payload={"content": "Q4 Board Deck"},
                reason="initial_dropout",
            )
            t0_ms = 1_700_000_000_000

            batch_a = ob.claim_due_batch(
                max_batch=10, channel="office365", now_ms=t0_ms, lease_owner="worker-A", lease_duration_ms=5_000
            )
            self.assertEqual(len(batch_a), 1)
            rec_a = batch_a[0]
            token_a = rec_a.lease_token
            self.assertTrue(bool(token_a))

            batch_b_early = ob.claim_due_batch(
                max_batch=10, channel="office365", now_ms=t0_ms + 2_000, lease_owner="worker-B"
            )
            self.assertEqual(len(batch_b_early), 0)

            batch_b_recovered = ob.claim_due_batch(
                max_batch=10, channel="office365", now_ms=t0_ms + 6_000, lease_owner="worker-B", lease_duration_ms=5_000
            )
            self.assertEqual(len(batch_b_recovered), 1)
            token_b = batch_b_recovered[0].lease_token
            self.assertNotEqual(token_a, token_b)

            self.assertFalse(ob.release_lease(rec_a.op_id, token_a))
            self.assertFalse(ob.mark_delivered(rec_a.op_id, response={"by": "zombie-A"}, lease_token=token_a))
            self.assertTrue(ob.mark_delivered(rec_a.op_id, response={"by": "worker-B"}, lease_token=token_b))

            self.assertEqual(ob.get_idempotent_result("o365:doc:crash-01"), {"by": "worker-B"})
            self.assertEqual(ob.pending_count("office365"), 0)
        finally:
            ob.close()

    def test_concurrent_enqueue_dedup_and_multi_connection_wal_claim_disjointness(self) -> None:
        ob_writer = PersistentTransactionalOutbox(self.db_path, event_bus_path=self.events_path)
        ob_worker_1 = PersistentTransactionalOutbox(self.db_path, event_bus_path=self.events_path)
        ob_worker_2 = PersistentTransactionalOutbox(self.db_path, event_bus_path=self.events_path)
        try:
            def _race_enqueue(idx: int) -> str:
                rec = ob_writer.enqueue(
                    idempotency_key="shared:idem:race",
                    channel="odoo",
                    operation="sync_inventory",
                    entity_id="SKU-RACE",
                    payload={"sku": "SKU-RACE", "attempt": idx},
                    reason="concurrent_enqueue",
                )
                return rec.op_id

            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                op_ids = list(pool.map(_race_enqueue, range(8)))
            self.assertEqual(len(set(op_ids)), 1)
            self.assertEqual(ob_writer.pending_count("odoo"), 1)

            for i in range(39):
                ob_writer.enqueue(
                    idempotency_key=f"odoo:item:{i:03d}",
                    channel="odoo",
                    operation="sync_inventory",
                    entity_id=f"SKU-{i:03d}",
                    payload={"sku": f"SKU-{i:03d}", "qty": i},
                )
            self.assertEqual(ob_writer.pending_count("odoo"), 40)

            claimed_1: List[str] = []
            claimed_2: List[str] = []

            def _drain(ob: PersistentTransactionalOutbox, owner: str, sink: List[str]) -> None:
                while True:
                    batch = ob.claim_due_batch(max_batch=5, channel="odoo", lease_owner=owner)
                    if not batch:
                        break
                    for rec in batch:
                        sink.append(rec.op_id)
                        ob.mark_delivered(rec.op_id, response={"owner": owner}, lease_token=rec.lease_token)

            t1 = threading.Thread(target=_drain, args=(ob_worker_1, "conn-1", claimed_1))
            t2 = threading.Thread(target=_drain, args=(ob_worker_2, "conn-2", claimed_2))
            t1.start()
            t2.start()
            t1.join(timeout=10.0)
            t2.join(timeout=10.0)

            self.assertEqual(len(set(claimed_1) & set(claimed_2)), 0)
            self.assertEqual(len(claimed_1) + len(claimed_2), 40)
            self.assertEqual(ob_writer.pending_count("odoo"), 0)
        finally:
            ob_writer.close()
            ob_worker_1.close()
            ob_worker_2.close()

    def test_broker_partition_recovery_with_poison_pill_dlq_and_idempotent_replay(self) -> None:
        clock = VirtualClock(3000.0)
        registry = EndpointCircuitBreakerRegistry(clock=clock)
        otel = OtelSinkBridge(jsonl_sink=self.otel_jsonl)
        ob = PersistentTransactionalOutbox(
            self.db_path,
            event_bus_path=self.events_path,
            default_max_attempts=3,
            default_backoff_base_ms=10.0,
            default_backoff_max_ms=100.0,
        )
        try:
            partitioned = True
            downstream_executions: Dict[str, int] = {}

            @resilient_enterprise_call(
                "ms_dynamics365",
                "/api/data/v9.2/invoices",
                operation="post_invoice",
                backoff=BackoffConfig(max_attempts=2, base_delay_secs=0.01, max_delay_secs=0.05),
                circuit_config=CircuitBreakerConfig(
                    failure_threshold=2, recovery_timeout_secs=10.0, half_open_max_calls=1
                ),
                circuit_registry=registry,
                otel_sink=otel,
                outbox=ob,
                spool_factory=lambda inv_id, payload: OutboxSpoolSpec(
                    idempotency_key=f"d365:inv:{inv_id}", entity_id=inv_id, payload=payload
                ),
                clock=clock,
                sleep_fn=lambda s: clock.advance(s),
                rng=random.Random(7),
            )
            def send_invoice(inv_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
                if partitioned:
                    raise ConnectionError("Broker/ERP network partition")
                if payload.get("poison_soap"):
                    raise SoapFaultError("soap:Client", "Invalid Customer ID", retryable=False)
                if payload.get("poison_http"):
                    raise HttpStatusException(422, "Invalid currency code ZZZ")
                downstream_executions[inv_id] = downstream_executions.get(inv_id, 0) + 1
                return {"posted": True, "invoice_id": inv_id}

            batch_items = [(f"INV-{i:02d}", {"amount": 250.0 + i}) for i in range(10)]
            batch_items.append(("INV-POISON-SOAP", {"poison_soap": True}))
            batch_items.append(("INV-POISON-422", {"poison_http": True}))

            for inv_id, payload in batch_items:
                with self.assertRaises((ConnectionError, CircuitOpenError)):
                    send_invoice(inv_id, payload)

            cb = registry.get("ms_dynamics365", "/api/data/v9.2/invoices")
            self.assertEqual(cb.state, CircuitState.OPEN)
            self.assertEqual(ob.pending_count("ms_dynamics365"), 12)
            self.assertEqual(len(downstream_executions), 0)

            partitioned = False
            clock.advance(11.0)

            claimed = ob.claim_due_batch(
                max_batch=32, channel="ms_dynamics365", respect_backoff=False, lease_owner="replay-worker"
            )
            self.assertEqual(len(claimed), 12)

            for rec in claimed:
                if ob.get_idempotent_result(rec.idempotency_key) is not None:
                    ob.mark_delivered(rec.op_id, lease_token=rec.lease_token)
                    continue
                try:
                    guard = EnterpriseResilienceGuard(
                        "ms_dynamics365",
                        "/api/data/v9.2/invoices",
                        operation="replay_invoice",
                        backoff=BackoffConfig(max_attempts=2, base_delay_secs=0.01, max_delay_secs=0.05),
                        circuit_registry=registry,
                        otel_sink=otel,
                        clock=clock,
                        sleep_fn=lambda s: clock.advance(s),
                        rng=random.Random(11),
                    )
                    resp = guard.run(send_invoice.__wrapped__, rec.entity_id, rec.payload)
                    ob.mark_delivered(rec.op_id, response=resp, lease_token=rec.lease_token)
                except Exception as exc:
                    cls = classify_enterprise_error(exc)
                    ob.mark_failed(
                        rec.op_id,
                        f"[{cls.error_class}] {cls.reason}",
                        retryable=cls.retryable,
                        retry_after_secs=cls.retry_after_secs,
                        lease_token=rec.lease_token,
                    )

            self.assertEqual(cb.state, CircuitState.CLOSED)
            self.assertEqual(ob.pending_count("ms_dynamics365"), 0)
            self.assertEqual(ob.dead_letter_count("ms_dynamics365"), 2)
            self.assertEqual(len(downstream_executions), 10)
            self.assertTrue(all(v == 1 for v in downstream_executions.values()))
            self.assertEqual(
                {r.entity_id for r in ob.list_dead_letters("ms_dynamics365")},
                {"INV-POISON-SOAP", "INV-POISON-422"},
            )
            for i in range(10):
                self.assertEqual(
                    ob.get_idempotent_result(f"d365:inv:INV-{i:02d}"),
                    {"posted": True, "invoice_id": f"INV-{i:02d}"},
                )

            otel_lines = [
                json.loads(ln)
                for ln in self.otel_jsonl.read_text(encoding="utf-8").splitlines()
                if ln.strip()
            ]
            self.assertGreaterEqual(len(otel_lines), 24)
            outcomes = {ev["attributes"]["resilience.outcome"] for ev in otel_lines}
            self.assertIn("circuit_open", outcomes)
            self.assertIn("queued_offline", outcomes)
            self.assertIn("success", outcomes)
        finally:
            ob.close()


if __name__ == "__main__":
    unittest.main()
