#!/usr/bin/env python3
"""Real-time HMAC-SHA256 signed Power Automate & Copilot Studio OTel webhook sink.

Features:
- RFC 2104 HMAC-SHA256 payload signing (`X-Hagibis-Signature-256: sha256=<hex>`)
- Adaptive Card v1.5 + OTel JSON envelope builder for node health thresholds,
  MicroVM canary rollbacks, and autonomous compiler healing completions
- Persistent HTTP/1.1 keep-alive connection pool
- Explicit CLOSED/OPEN/HALF_OPEN circuit breaker with SQLite WAL dead-letter replay spool
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.oracle_apex.apex_otel_streamer import KeepAliveHttpPool  # noqa: E402
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    EVENT_AUTONOMOUS_HEALING,
    EVENT_CANARY_ROLLBACK,
    EVENT_NODE_HEALTH,
    EVENT_OFFICE365_SYNC,
    EVENT_OSS_OFFICE,
    HardwareTelemetrySample,
    OtelHardwareCollector,
    OtelSinkEvent,
)

CB_CLOSED = "CLOSED"
CB_OPEN = "OPEN"
CB_HALF_OPEN = "HALF_OPEN"


def compute_hmac_sha256_signature(secret: str, raw_body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac_sha256_signature(secret: str, raw_body: bytes, signature_header: str) -> bool:
    clean = signature_header.strip()
    if clean.lower().startswith("sha256="):
        provided_hex = clean[7:].strip().lower()
    else:
        provided_hex = clean.lower()
    expected_hex = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest().lower()
    return hmac.compare_digest(expected_hex, provided_hex)


def build_adaptive_card_v1_5(event: OtelSinkEvent, nonce: str) -> Dict[str, Any]:
    style = "attention" if event.severity == "CRITICAL" else ("warning" if event.severity == "WARN" else "good")
    facts: List[Dict[str, str]] = [
        {"title": "Event Type", "value": event.event_type},
        {"title": "Node ID", "value": event.node_id},
        {"title": "Severity", "value": event.severity},
        {"title": "Traceparent", "value": event.traceparent},
        {"title": "Replay Nonce", "value": nonce},
        {"title": "Timestamp (UTC)", "value": event.timestamp_iso},
    ]
    if event.hardware_sample is not None:
        hw = event.hardware_sample
        facts.extend(
            [
                {"title": "CPU Temp / Max", "value": f"{hw.cpu_pkg_temp_c:.1f}C / {hw.max_temp_c:.1f}C"},
                {"title": "Memory Used", "value": f"{hw.mem_used_pct:.1f}% ({hw.mem_available_mb} MB free)"},
                {"title": "Load 1m / PSI Mem10", "value": f"{hw.load_1m:.2f} / {hw.psi_memory.some_avg10:.2f}%"},
            ]
        )

    return {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.5",
        "speak": f"Hagibis {event.event_type}: {event.summary}",
        "body": [
            {
                "type": "Container",
                "style": style,
                "bleed": True,
                "items": [
                    {
                        "type": "TextBlock",
                        "text": f"Hagibis OTel Telemetry // {event.event_type}",
                        "size": "Large",
                        "weight": "Bolder",
                        "wrap": True,
                    },
                    {
                        "type": "TextBlock",
                        "text": event.summary,
                        "wrap": True,
                        "spacing": "Small",
                    },
                ],
            },
            {
                "type": "FactSet",
                "spacing": "Medium",
                "facts": facts,
            },
        ],
        "actions": [
            {
                "type": "Action.Submit",
                "id": "acknowledge_otel_event",
                "title": "Acknowledge Telemetry",
                "style": "positive",
                "data": {
                    "action": "acknowledge",
                    "event_id": event.event_id,
                    "event_type": event.event_type,
                    "node_id": event.node_id,
                    "nonce": nonce,
                },
            },
            {
                "type": "Action.Submit",
                "id": "trigger_autonomous_healer",
                "title": "Run Autonomous Diagnostics",
                "style": "destructive",
                "data": {
                    "action": "diagnose",
                    "event_id": event.event_id,
                    "node_id": event.node_id,
                    "nonce": nonce,
                },
            },
        ],
    }


def build_power_automate_envelope(event: OtelSinkEvent, nonce: str) -> Dict[str, Any]:
    recommended = {
        EVENT_CANARY_ROLLBACK: "inspect_microvm_canary_artifacts",
        EVENT_AUTONOMOUS_HEALING: "review_ast_patch_provenance",
        EVENT_NODE_HEALTH: "evaluate_dynatune_governor_and_psi",
        EVENT_OFFICE365_SYNC: "inspect_office365_sync_and_replay_queue",
        EVENT_OSS_OFFICE: "inspect_oss_office_sandbox_and_pid_governor",
    }.get(event.event_type, "inspect_telemetry")

    return {
        "schema_version": "1.0",
        "event": event.event_type,
        "event_type": event.event_type,
        "event_id": event.event_id,
        "timestamp": event.timestamp_iso,
        "tenant_id": event.tenant_id,
        "node_id": event.node_id,
        "severity": event.severity,
        "nonce": nonce,
        "traceparent": event.traceparent,
        "otel_event": event.to_dict(),
        "otlp_resource_spans": event.to_otlp_resource_spans(),
        "copilot_studio_context": {
            "summary": event.summary,
            "recommended_action": recommended,
            "attributes": event.attributes,
        },
        "adaptive_card": build_adaptive_card_v1_5(event, nonce),
    }


class CircuitBreaker:
    """Thread-safe CLOSED / OPEN / HALF_OPEN circuit breaker."""

    def __init__(
        self,
        failure_threshold: int = 3,
        recovery_timeout_secs: float = 5.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout_secs = max(0.05, float(recovery_timeout_secs))
        self._clock = clock
        self._lock = threading.Lock()
        self.state = CB_CLOSED
        self.consecutive_failures = 0
        self.opened_at: Optional[float] = None
        self.last_error: Optional[str] = None
        self.total_trips = 0

    def allow_request(self) -> Tuple[bool, str]:
        with self._lock:
            if self.state in (CB_CLOSED, CB_HALF_OPEN):
                return True, self.state
            if self.opened_at is not None and (self._clock() - self.opened_at) >= self.recovery_timeout_secs:
                self.state = CB_HALF_OPEN
                return True, self.state
            return False, self.state

    def record_success(self) -> str:
        with self._lock:
            self.state = CB_CLOSED
            self.consecutive_failures = 0
            self.opened_at = None
            self.last_error = None
            return self.state

    def record_failure(self, error: str) -> str:
        with self._lock:
            self.consecutive_failures += 1
            self.last_error = error
            if self.state == CB_HALF_OPEN or self.consecutive_failures >= self.failure_threshold:
                if self.state != CB_OPEN:
                    self.total_trips += 1
                self.state = CB_OPEN
                self.opened_at = self._clock()
            return self.state


@dataclass
class PowerAutomateConfig:
    webhook_url: str
    hmac_secret: str
    spool_db_path: Path = Path(".hgb/power_automate_spool.db")
    timeout_secs: float = 3.0
    failure_threshold: int = 3
    recovery_timeout_secs: float = 5.0
    temp_threshold_c: float = 78.0
    psi_mem_threshold_avg10: float = 10.0
    mem_used_threshold_pct: float = 90.0
    load_ratio_threshold: float = 1.5


class PowerAutomateOtelSink:
    """HMAC-SHA256 signed Adaptive Card v1.5 + OTel sink with circuit breaker and SQLite replay spool."""

    def __init__(self, config: PowerAutomateConfig) -> None:
        self.config = config
        parsed = urlparse(config.webhook_url.strip())
        if not parsed.hostname or parsed.scheme not in ("http", "https"):
            raise ValueError(f"Invalid Power Automate webhook URL: {config.webhook_url!r}")
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        self._webhook_path = parsed.path or "/"
        if parsed.query:
            self._webhook_path = f"{self._webhook_path}?{parsed.query}"
        self._pool = KeepAliveHttpPool(parsed.scheme, parsed.hostname, port, timeout_secs=config.timeout_secs)
        self.circuit_breaker = CircuitBreaker(
            failure_threshold=config.failure_threshold,
            recovery_timeout_secs=config.recovery_timeout_secs,
        )
        self._db_lock = threading.Lock()
        self.delivered_count = 0
        self.spooled_count = 0
        self.replayed_count = 0

        config.spool_db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(config.spool_db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS power_automate_dead_letter (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                spool_id TEXT NOT NULL UNIQUE,
                event_type TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                hmac_signature TEXT NOT NULL,
                nonce TEXT NOT NULL,
                traceparent TEXT NOT NULL,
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
            "CREATE INDEX IF NOT EXISTS idx_pa_dlq_status ON power_automate_dead_letter (status, id)"
        )
        self._conn.commit()

    def evaluate_health_thresholds(self, sample: HardwareTelemetrySample) -> Tuple[bool, List[str]]:
        reasons: List[str] = []
        if sample.thermal_available and sample.max_temp_c >= self.config.temp_threshold_c:
            reasons.append(f"thermal_threshold_exceeded:{sample.max_temp_c:.1f}C")
        if sample.psi_memory.available and sample.psi_memory.some_avg10 >= self.config.psi_mem_threshold_avg10:
            reasons.append(f"psi_memory_threshold_exceeded:{sample.psi_memory.some_avg10:.2f}%")
        if sample.mem_used_pct >= self.config.mem_used_threshold_pct:
            reasons.append(f"memory_utilization_exceeded:{sample.mem_used_pct:.1f}%")
        load_ratio = sample.load_1m / max(1, sample.cpu_count)
        if load_ratio >= self.config.load_ratio_threshold:
            reasons.append(f"load_ratio_exceeded:{load_ratio:.2f}")
        return len(reasons) > 0, reasons

    def evaluate_and_dispatch_health(
        self,
        sample: HardwareTelemetrySample,
        collector: Optional[OtelHardwareCollector] = None,
    ) -> Optional[Dict[str, Any]]:
        breached, reasons = self.evaluate_health_thresholds(sample)
        if not breached:
            return None
        col = collector or OtelHardwareCollector()
        ev = col.build_node_health_event(sample=sample, extra_attributes={"threshold_breaches": reasons})
        return self.dispatch_event(ev)

    def dispatch_event(self, event: OtelSinkEvent) -> Dict[str, Any]:
        nonce = uuid.uuid4().hex
        envelope = build_power_automate_envelope(event, nonce)
        payload_json = json.dumps(envelope, separators=(",", ":"), sort_keys=True)
        body_bytes = payload_json.encode("utf-8")
        hmac_sig = compute_hmac_sha256_signature(self.config.hmac_secret, body_bytes)

        allowed, cb_state = self.circuit_breaker.allow_request()
        if not allowed:
            err = f"Circuit breaker OPEN ({self.circuit_breaker.last_error or 'outage'})"
            self._spool_webhook(event.event_type, payload_json, hmac_sig, nonce, event.traceparent, None, err)
            return {
                "delivered": False,
                "spooled": True,
                "circuit_state": cb_state,
                "hmac_signature": hmac_sig,
                "http_status": None,
                "error": err,
            }

        headers = self._build_headers(hmac_sig, nonce, event.traceparent)
        try:
            status, resp_body = self._pool.post_json(self._webhook_path, body_bytes, headers)
            if 200 <= status < 300:
                new_state = self.circuit_breaker.record_success()
                self.delivered_count += 1
                return {
                    "delivered": True,
                    "spooled": False,
                    "circuit_state": new_state,
                    "hmac_signature": hmac_sig,
                    "http_status": status,
                    "error": None,
                }
            err = f"Power Automate HTTP {status}: {resp_body[:200]}"
            new_state = self.circuit_breaker.record_failure(err)
            self._spool_webhook(event.event_type, payload_json, hmac_sig, nonce, event.traceparent, status, err)
            return {
                "delivered": False,
                "spooled": True,
                "circuit_state": new_state,
                "hmac_signature": hmac_sig,
                "http_status": status,
                "error": err,
            }
        except Exception as exc:
            err = str(exc)
            new_state = self.circuit_breaker.record_failure(err)
            self._spool_webhook(event.event_type, payload_json, hmac_sig, nonce, event.traceparent, None, err)
            return {
                "delivered": False,
                "spooled": True,
                "circuit_state": new_state,
                "hmac_signature": hmac_sig,
                "http_status": None,
                "error": err,
            }

    def flush_spool(self, max_items: int = 100) -> Dict[str, Any]:
        with self._db_lock:
            rows = self._conn.execute(
                """
                SELECT spool_id, payload_json, hmac_signature, nonce, traceparent
                FROM power_automate_dead_letter
                WHERE status IN ('QUEUED', 'FAILED_RETRY')
                ORDER BY id ASC
                LIMIT ?
                """,
                (max(1, int(max_items)),),
            ).fetchall()

        replayed = 0
        failed = 0
        errors: List[str] = []

        for spool_id, payload_json, hmac_sig, nonce, traceparent in rows:
            allowed, cb_state = self.circuit_breaker.allow_request()
            if not allowed:
                errors.append(f"Skipped {spool_id}: circuit breaker {cb_state}")
                failed += 1
                continue

            body_bytes = payload_json.encode("utf-8")
            headers = self._build_headers(hmac_sig, nonce, traceparent)
            try:
                status, resp_body = self._pool.post_json(self._webhook_path, body_bytes, headers)
                if 200 <= status < 300:
                    self.circuit_breaker.record_success()
                    with self._db_lock:
                        self._conn.execute(
                            """
                            UPDATE power_automate_dead_letter
                            SET status = 'SENT', last_http_status = ?, sent_at = ?, last_error = NULL
                            WHERE spool_id = ?
                            """,
                            (status, datetime.now(timezone.utc).isoformat(), spool_id),
                        )
                        self._conn.commit()
                    replayed += 1
                    self.replayed_count += 1
                    self.delivered_count += 1
                else:
                    err = f"Replay HTTP {status}: {resp_body[:200]}"
                    self.circuit_breaker.record_failure(err)
                    self._mark_retry(spool_id, status, err)
                    errors.append(err)
                    failed += 1
            except Exception as exc:
                err = str(exc)
                self.circuit_breaker.record_failure(err)
                self._mark_retry(spool_id, None, err)
                errors.append(err)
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
                "SELECT COUNT(*) FROM power_automate_dead_letter WHERE status IN ('QUEUED', 'FAILED_RETRY')"
            ).fetchone()
        return int(row[0]) if row else 0

    def sent_spool_count(self) -> int:
        with self._db_lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM power_automate_dead_letter WHERE status = 'SENT'"
            ).fetchone()
        return int(row[0]) if row else 0

    def stats(self) -> Dict[str, Any]:
        return {
            "circuit_state": self.circuit_breaker.state,
            "consecutive_failures": self.circuit_breaker.consecutive_failures,
            "total_trips": self.circuit_breaker.total_trips,
            "delivered_count": self.delivered_count,
            "spooled_count": self.spooled_count,
            "replayed_count": self.replayed_count,
            "pending_spool_count": self.pending_spool_count(),
            "sent_spool_count": self.sent_spool_count(),
        }

    @staticmethod
    def _build_headers(hmac_sig: str, nonce: str, traceparent: str) -> Dict[str, str]:
        return {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "X-Hagibis-Signature-256": hmac_sig,
            "X-PowerAutomate-Signature": hmac_sig,
            "X-Hgb-Nonce": nonce,
            "traceparent": traceparent,
        }

    def _spool_webhook(
        self,
        event_type: str,
        payload_json: str,
        hmac_sig: str,
        nonce: str,
        traceparent: str,
        http_status: Optional[int],
        error_msg: str,
    ) -> None:
        with self._db_lock:
            self._conn.execute(
                """
                INSERT INTO power_automate_dead_letter (
                    spool_id, event_type, payload_json, hmac_signature, nonce,
                    traceparent, status, retry_count, last_http_status, last_error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'QUEUED', 0, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    event_type,
                    payload_json,
                    hmac_sig,
                    nonce,
                    traceparent,
                    http_status,
                    error_msg,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            self._conn.commit()
        self.spooled_count += 1

    def _mark_retry(self, spool_id: str, http_status: Optional[int], error_msg: str) -> None:
        with self._db_lock:
            self._conn.execute(
                """
                UPDATE power_automate_dead_letter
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
