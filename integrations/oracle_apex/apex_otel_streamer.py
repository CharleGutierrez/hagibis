#!/usr/bin/env python3
"""Real-time batched HTTP keep-alive OpenTelemetry streamer for Oracle APEX ORDS.

Targets:
- POST /ords/hagibis/v1/otel/metrics
- POST /ords/hagibis/v1/otel/canary-events
- POST /ords/hagibis/v1/otel/healing-events

Features:
- Persistent HTTP/1.1 keep-alive connection pooling with automatic stale-socket retry
- RFC 2104 HMAC-SHA256 (`X-Hagibis-Signature-256`) + optional Bearer token auth
- SQLite WAL dead-letter spool (`apex_otel_dead_letter`) on outage + automatic replay
- Hardware-aware dynamic batch cadence (faster on thermal/PSI spikes, throttled when idle)
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.resilience import (  # noqa: E402
    CB_CLOSED,
    CB_HALF_OPEN,
    CB_OPEN,
    CircuitBreaker,
    KeepAliveHttpPool,
    MojoPowerApexKernelBridge,
    RetryPolicy,
    compute_hmac_sha256_signature,
)
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    EVENT_AI_INFERENCE,
    EVENT_AUTONOMOUS_HEALING,
    EVENT_CANARY_ROLLBACK,
    EVENT_NODE_HEALTH,
    EVENT_OFFICE365_SYNC,
    EVENT_OSS_OFFICE,
    HardwareTelemetrySample,
    OtelSinkEvent,
)

ENDPOINT_SUBPATHS = {
    EVENT_NODE_HEALTH: "otel/metrics",
    EVENT_CANARY_ROLLBACK: "otel/canary-events",
    EVENT_AUTONOMOUS_HEALING: "otel/healing-events",
    EVENT_OFFICE365_SYNC: "otel/office365-events",
    EVENT_OSS_OFFICE: "otel/oss-office-events",
    EVENT_AI_INFERENCE: "otel/ai-inference-events",
}


@dataclass
class CadencePolicy:
    mode: str
    interval_ms: int
    max_batch_size: int
    reason: str


def compute_dynamic_cadence(
    sample: HardwareTelemetrySample,
    base_interval_ms: int = 1500,
    thermal_spike_c: float = 75.0,
    psi_spike_avg10: float = 10.0,
) -> CadencePolicy:
    base = max(250, int(base_interval_ms))
    thermal_spike = sample.thermal_available and sample.max_temp_c >= thermal_spike_c
    psi_spike = (
        (sample.psi_memory.available and sample.psi_memory.some_avg10 >= psi_spike_avg10)
        or (sample.psi_cpu.available and sample.psi_cpu.some_avg10 >= 25.0)
    )
    high_load = sample.load_1m >= (max(1, sample.cpu_count) * 0.85) or sample.mem_used_pct >= 88.0

    if thermal_spike or psi_spike or high_load:
        reasons: List[str] = []
        if thermal_spike:
            reasons.append(f"thermal={sample.max_temp_c:.1f}C")
        if psi_spike:
            reasons.append(f"psi_mem={sample.psi_memory.some_avg10:.2f}%")
        if high_load:
            reasons.append(f"load1m={sample.load_1m:.2f}")
        return CadencePolicy(
            mode="spike_burst",
            interval_ms=max(250, min(500, base // 4)),
            max_batch_size=2,
            reason=",".join(reasons),
        )

    if (
        (not sample.thermal_available or sample.max_temp_c < 62.0)
        and sample.psi_memory.some_avg10 < 1.5
        and sample.psi_cpu.some_avg10 < 5.0
        and sample.load_1m < (max(1, sample.cpu_count) * 0.35)
        and sample.mem_used_pct < 75.0
    ):
        return CadencePolicy(
            mode="healthy_idle",
            interval_ms=min(15000, base * 4),
            max_batch_size=20,
            reason="healthy_idle_headroom",
        )

    return CadencePolicy(
        mode="active",
        interval_ms=base,
        max_batch_size=8,
        reason="nominal_active_load",
    )


def resolve_ords_endpoint(base_url: str, subpath: str) -> Tuple[str, str, int, str]:
    parsed = urlparse(base_url.strip())
    if not parsed.hostname or parsed.scheme not in ("http", "https"):
        raise ValueError(f"Invalid ORDS base URL: {base_url!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    base_path = parsed.path.rstrip("/")
    if base_path.endswith("/ords/hagibis/v1") or base_path.endswith("/v1"):
        full_path = f"{base_path}/{subpath}"
    elif base_path.endswith("/ords/hagibis"):
        full_path = f"{base_path}/v1/{subpath}"
    else:
        full_path = f"{base_path}/ords/hagibis/v1/{subpath}"
    return parsed.scheme, parsed.hostname, port, full_path


class KeepAliveHttpPool:
    """Thread-safe persistent HTTP/1.1 keep-alive connection pool using stdlib http.client."""

    def __init__(self, scheme: str, host: str, port: int, timeout_secs: float = 3.0) -> None:
        self.scheme = scheme
        self.host = host
        self.port = port
        self.timeout_secs = timeout_secs
        self._lock = threading.Lock()
        self._conn: Optional[http.client.HTTPConnection] = None
        self.connections_opened = 0
        self.requests_sent = 0
        self.keepalive_reuses = 0

    def _open_conn(self) -> http.client.HTTPConnection:
        self.connections_opened += 1
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout_secs)
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout_secs)

    def post_json(
        self, path: str, body_bytes: bytes, headers: Dict[str, str]
    ) -> Tuple[int, str]:
        with self._lock:
            last_exc: Optional[Exception] = None
            for attempt in range(2):
                reused = self._conn is not None
                if self._conn is None:
                    self._conn = self._open_conn()
                try:
                    req_headers = dict(headers)
                    req_headers["Connection"] = "keep-alive"
                    req_headers["Content-Length"] = str(len(body_bytes))
                    self._conn.request("POST", path, body=body_bytes, headers=req_headers)
                    resp = self._conn.getresponse()
                    raw = resp.read().decode("utf-8", errors="replace")
                    self.requests_sent += 1
                    if reused:
                        self.keepalive_reuses += 1
                    if resp.will_close:
                        self._conn.close()
                        self._conn = None
                    return resp.status, raw
                except (http.client.HTTPException, OSError) as exc:
                    last_exc = exc
                    try:
                        if self._conn is not None:
                            self._conn.close()
                    except Exception:
                        pass
                    self._conn = None
                    if attempt == 0 and reused:
                        continue
                    break
            raise ConnectionError(f"ORDS keep-alive POST failed ({self.host}:{self.port}{path}): {last_exc}")

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None


@dataclass
class ApexStreamerConfig:
    base_url: str
    bearer_token: Optional[str] = None
    hmac_secret: Optional[str] = None
    spool_db_path: Path = Path(".hgb/apex_otel_spool.db")
    timeout_secs: float = 3.0
    base_interval_ms: int = 1500
    thermal_spike_c: float = 75.0
    psi_spike_avg10: float = 10.0
    failure_threshold: int = 3
    recovery_timeout_secs: float = 0.25
    retry_attempts: int = 1


class ApexOtelStreamer:
    """Real-time batched HTTP keep-alive OTel streamer to Oracle APEX ORDS with SQLite dead-letter spool."""

    def __init__(self, config: ApexStreamerConfig) -> None:
        self.config = config
        scheme, host, port, _ = resolve_ords_endpoint(config.base_url, "otel/metrics")
        self._pool = KeepAliveHttpPool(scheme, host, port, timeout_secs=config.timeout_secs)
        self.circuit_breaker = CircuitBreaker(
            failure_threshold=config.failure_threshold,
            recovery_timeout_secs=config.recovery_timeout_secs,
        )
        self._retry_policy = RetryPolicy(
            max_attempts=max(1, int(config.retry_attempts)),
            base_delay_ms=25.0,
            max_delay_ms=250.0,
        )
        self._mojo_kernel = MojoPowerApexKernelBridge()
        self._buffer_lock = threading.Lock()
        self._buffer: List[OtelSinkEvent] = []
        self._db_lock = threading.Lock()
        self.cadence = CadencePolicy(
            mode="active",
            interval_ms=max(250, config.base_interval_ms),
            max_batch_size=8,
            reason="startup_default",
        )
        self.delivered_events = 0
        self.spooled_batches = 0
        self.replayed_batches = 0

        config.spool_db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(config.spool_db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS apex_otel_dead_letter (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                spool_id TEXT NOT NULL UNIQUE,
                endpoint_path TEXT NOT NULL,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                hmac_signature TEXT NOT NULL DEFAULT '',
                traceparent TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'QUEUED',
                retry_count INTEGER NOT NULL DEFAULT 0,
                last_http_status INTEGER,
                last_error TEXT,
                created_at TEXT NOT NULL,
                sent_at TEXT
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_apex_dlq_status ON apex_otel_dead_letter (status, id)"
        )
        self._conn.commit()

    def update_cadence(self, sample: HardwareTelemetrySample) -> CadencePolicy:
        self.cadence = compute_dynamic_cadence(
            sample,
            base_interval_ms=self.config.base_interval_ms,
            thermal_spike_c=self.config.thermal_spike_c,
            psi_spike_avg10=self.config.psi_spike_avg10,
        )
        return self.cadence

    def enqueue(self, event: OtelSinkEvent) -> Optional[Dict[str, Any]]:
        if event.hardware_sample is not None:
            self.update_cadence(event.hardware_sample)
        should_flush = False
        with self._buffer_lock:
            self._buffer.append(event)
            if len(self._buffer) >= self.cadence.max_batch_size:
                should_flush = True
        if should_flush:
            return self.flush()
        return None

    def flush(self) -> Dict[str, Any]:
        with self._buffer_lock:
            if not self._buffer:
                return {"batches": 0, "delivered": 0, "spooled": 0}
            batch = list(self._buffer)
            self._buffer.clear()
        return self.send_batch(batch)

    def send_batch(self, events: List[OtelSinkEvent]) -> Dict[str, Any]:
        if not events:
            return {"batches": 0, "delivered": 0, "spooled": 0}

        grouped: Dict[str, List[OtelSinkEvent]] = {}
        for ev in events:
            grouped.setdefault(ev.event_type, []).append(ev)

        delivered = 0
        spooled = 0
        batches = 0
        statuses: List[int] = []
        errors: List[str] = []

        for ev_type, group in grouped.items():
            batches += 1
            subpath = ENDPOINT_SUBPATHS.get(ev_type, "otel/metrics")
            _, _, _, full_path = resolve_ords_endpoint(self.config.base_url, subpath)

            envelope = {
                "schema_version": "1.0",
                "batch_id": str(uuid.uuid4()),
                "event_type": ev_type,
                "node_id": group[0].node_id,
                "tenant_id": group[0].tenant_id,
                "sent_at": datetime.now(timezone.utc).isoformat(),
                "cadence_mode": self.cadence.mode,
                "count": len(group),
                "items": [ev.to_otlp_envelope() for ev in group],
                "resourceMetrics": [
                    ev.hardware_sample.to_otlp_resource_metrics()
                    for ev in group
                    if ev.hardware_sample is not None
                ],
                "resourceSpans": [ev.to_otlp_resource_spans() for ev in group],
            }
            payload_json = json.dumps(envelope, separators=(",", ":"), sort_keys=True)
            body_bytes = payload_json.encode("utf-8")
            sha_hex = hashlib.sha256(body_bytes).hexdigest()
            hmac_sig = self._sign(body_bytes)
            traceparent = group[0].traceparent

            headers = self._build_headers(sha_hex, hmac_sig, traceparent)
            allowed, cb_state = self.circuit_breaker.allow_request()
            if not allowed:
                err = f"Oracle ORDS circuit breaker {cb_state} ({self.circuit_breaker.last_error or 'partition'})"
                errors.append(err)
                self._spool_payload(
                    full_path, ev_type, payload_json, sha_hex, hmac_sig, traceparent, None, err
                )
                spooled += len(group)
                continue

            delivered_group = False
            last_status: Optional[int] = None
            last_err = ""
            for attempt in range(1, self._retry_policy.max_attempts + 1):
                try:
                    status, resp_body = self._pool.post_json(full_path, body_bytes, headers)
                    statuses.append(status)
                    last_status = status
                    if 200 <= status < 300:
                        self.circuit_breaker.record_success()
                        delivered += len(group)
                        self.delivered_events += len(group)
                        delivered_group = True
                        break
                    last_err = f"HTTP {status} from {full_path}: {resp_body[:200]}"
                    if status >= 500 or status == 429:
                        if attempt < self._retry_policy.max_attempts and self._retry_policy.sleep_enabled:
                            time.sleep(self._retry_policy.delay_secs_for_attempt(attempt, self._mojo_kernel))
                            continue
                        self.circuit_breaker.record_failure(last_err)
                        break
                    # Non-retryable 4xx client/validation error: report directly without tripping partition CB
                    break
                except Exception as exc:
                    last_err = str(exc)
                    if attempt < self._retry_policy.max_attempts and self._retry_policy.sleep_enabled:
                        time.sleep(self._retry_policy.delay_secs_for_attempt(attempt, self._mojo_kernel))
                        continue
                    self.circuit_breaker.record_failure(last_err)
                    break

            if not delivered_group:
                errors.append(last_err)
                if last_status is None or last_status >= 500 or last_status == 429:
                    self._spool_payload(
                        full_path, ev_type, payload_json, sha_hex, hmac_sig, traceparent, last_status, last_err
                    )
                    spooled += len(group)

        return {
            "batches": batches,
            "delivered": delivered,
            "spooled": spooled,
            "http_statuses": statuses,
            "circuit_state": self.circuit_breaker.state,
            "errors": errors,
        }

    def flush_spool(self, max_items: int = 100) -> Dict[str, Any]:
        with self._db_lock:
            rows = self._conn.execute(
                """
                SELECT spool_id, endpoint_path, payload_json, payload_sha256, hmac_signature, traceparent
                FROM apex_otel_dead_letter
                WHERE status IN ('QUEUED', 'FAILED_RETRY')
                ORDER BY id ASC
                LIMIT ?
                """,
                (max(1, int(max_items)),),
            ).fetchall()

        replayed = 0
        failed = 0
        errors: List[str] = []

        for spool_id, endpoint_path, payload_json, sha_hex, hmac_sig, traceparent in rows:
            allowed, cb_state = self.circuit_breaker.allow_request()
            if not allowed:
                errors.append(f"Skipped {spool_id}: circuit breaker {cb_state}")
                failed += 1
                continue

            body_bytes = payload_json.encode("utf-8")
            headers = self._build_headers(sha_hex, hmac_sig, traceparent)
            try:
                status, resp_body = self._pool.post_json(endpoint_path, body_bytes, headers)
                if 200 <= status < 300:
                    self.circuit_breaker.record_success()
                    with self._db_lock:
                        self._conn.execute(
                            """
                            UPDATE apex_otel_dead_letter
                            SET status = 'SENT', last_http_status = ?, sent_at = ?, last_error = NULL
                            WHERE spool_id = ?
                            """,
                            (status, datetime.now(timezone.utc).isoformat(), spool_id),
                        )
                        self._conn.commit()
                    replayed += 1
                    self.replayed_batches += 1
                else:
                    err = f"Replay HTTP {status}: {resp_body[:200]}"
                    if status >= 500 or status == 429:
                        self.circuit_breaker.record_failure(err)
                    errors.append(err)
                    self._mark_retry(spool_id, status, err)
                    failed += 1
            except Exception as exc:
                err = str(exc)
                self.circuit_breaker.record_failure(err)
                errors.append(err)
                self._mark_retry(spool_id, None, err)
                failed += 1

        return {
            "attempted": len(rows),
            "replayed": replayed,
            "failed": failed,
            "remaining_pending": self.pending_spool_count(),
            "circuit_state": self.circuit_breaker.state,
            "errors": errors,
        }

    def pending_spool_count(self) -> int:
        with self._db_lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM apex_otel_dead_letter WHERE status IN ('QUEUED', 'FAILED_RETRY')"
            ).fetchone()
        return int(row[0]) if row else 0

    def sent_spool_count(self) -> int:
        with self._db_lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM apex_otel_dead_letter WHERE status = 'SENT'"
            ).fetchone()
        return int(row[0]) if row else 0

    def stats(self) -> Dict[str, Any]:
        return {
            "cadence_mode": self.cadence.mode,
            "cadence_interval_ms": self.cadence.interval_ms,
            "cadence_max_batch_size": self.cadence.max_batch_size,
            "cadence_reason": self.cadence.reason,
            "delivered_events": self.delivered_events,
            "spooled_batches": self.spooled_batches,
            "replayed_batches": self.replayed_batches,
            "pending_spool_count": self.pending_spool_count(),
            "sent_spool_count": self.sent_spool_count(),
            "http_connections_opened": self._pool.connections_opened,
            "http_requests_sent": self._pool.requests_sent,
            "http_keepalive_reuses": self._pool.keepalive_reuses,
            "circuit_state": self.circuit_breaker.state,
            "consecutive_failures": self.circuit_breaker.consecutive_failures,
            "total_trips": self.circuit_breaker.total_trips,
        }

    def _sign(self, body_bytes: bytes) -> str:
        if not self.config.hmac_secret:
            return ""
        return compute_hmac_sha256_signature(self.config.hmac_secret, body_bytes)

    def _build_headers(self, sha_hex: str, hmac_sig: str, traceparent: str) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Hgb-Payload-Sha256": sha_hex,
            "traceparent": traceparent,
        }
        if hmac_sig:
            headers["X-Hagibis-Signature-256"] = hmac_sig
        if self.config.bearer_token:
            headers["Authorization"] = f"Bearer {self.config.bearer_token}"
        return headers

    def _spool_payload(
        self,
        endpoint_path: str,
        event_type: str,
        payload_json: str,
        sha_hex: str,
        hmac_sig: str,
        traceparent: str,
        http_status: Optional[int],
        error_msg: str,
    ) -> None:
        with self._db_lock:
            self._conn.execute(
                """
                INSERT INTO apex_otel_dead_letter (
                    spool_id, endpoint_path, event_type, payload_json, payload_sha256,
                    hmac_signature, traceparent, status, retry_count, last_http_status,
                    last_error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'QUEUED', 0, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    endpoint_path,
                    event_type,
                    payload_json,
                    sha_hex,
                    hmac_sig,
                    traceparent,
                    http_status,
                    error_msg,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            self._conn.commit()
        self.spooled_batches += 1

    def _mark_retry(self, spool_id: str, http_status: Optional[int], error_msg: str) -> None:
        with self._db_lock:
            self._conn.execute(
                """
                UPDATE apex_otel_dead_letter
                SET status = 'FAILED_RETRY', retry_count = retry_count + 1,
                    last_http_status = ?, last_error = ?
                WHERE spool_id = ?
                """,
                (http_status, error_msg, spool_id),
            )
            self._conn.commit()

    def close(self) -> None:
        self._pool.close()
        with self._db_lock:
            self._conn.close()
