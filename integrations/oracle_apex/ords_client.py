#!/usr/bin/env python3
"""Resilient Oracle APEX ORDS REST client with circuit breaker, backoff, and SQLite WAL offline queue.

Covers:
- `hagibis.powerplatform.v1`: `events`, `approvals`, `workflow-trigger`, `outbox/replay`, `circuit-state`
- `hagibis.v1`: `telemetry/ingest`, `vectors/sync`, `copilot/report`, `mcp/nl-query`
- `hagibis.otel.v1`: `metrics`, `canary-events`, `healing-events`
"""

from __future__ import annotations

import hashlib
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
from urllib.parse import urlencode

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.enterprise_bus import (  # noqa: E402
    EnterpriseBusEvent,
    UnifiedEnterpriseEventBus,
    ZeroConfigTokenManager,
    get_default_token_manager,
)
from integrations.oracle_apex.apex_otel_streamer import resolve_ords_endpoint  # noqa: E402
from integrations.resilience import (  # noqa: E402
    CB_OPEN,
    CircuitBreaker,
    KeepAliveHttpPool,
    MojoPowerApexKernelBridge,
    RetryPolicy,
    compute_hmac_sha256_signature,
    derive_child_trace_context,
    get_shared_circuit_breaker,
    normalize_timeout_secs,
    validate_external_target_url_or_path,
)


@dataclass
class OrdsClientConfig:
    base_url: str
    bearer_token: Optional[str] = None
    api_key: Optional[str] = None
    hmac_secret: Optional[str] = None
    spool_db_path: Path = Path(".hgb/apex_ords_client_spool.db")
    timeout_secs: float = 3.0
    failure_threshold: int = 3
    recovery_timeout_secs: float = 5.0
    retry_attempts: int = 2
    base_retry_delay_ms: float = 20.0
    max_retry_delay_ms: float = 250.0
    circuit_namespace: Optional[str] = None


class OracleApexOrdsClient:
    """Thread-safe Oracle APEX ORDS client with partition fallback & SQLite WAL replay."""

    def __init__(
        self,
        config: OrdsClientConfig,
        *,
        event_bus: Optional[UnifiedEnterpriseEventBus] = None,
        token_manager: Optional[ZeroConfigTokenManager] = None,
    ) -> None:
        self.config = config
        self.event_bus = event_bus
        self.token_manager = token_manager or get_default_token_manager()
        ok_url, reason = validate_external_target_url_or_path(config.base_url, strict=True)
        if not ok_url:
            raise ValueError(f"Unsafe ORDS base URL rejected ({reason}): {config.base_url!r}")
        eff_timeout = normalize_timeout_secs(config.timeout_secs, default=3.0)
        scheme, host, port, _ = resolve_ords_endpoint(config.base_url, "v1/power-platform/events")
        self._pool = KeepAliveHttpPool(scheme, host, port, timeout_secs=eff_timeout)
        if config.circuit_namespace:
            self.circuit_breaker = get_shared_circuit_breaker(
                f"oracle_apex:{config.circuit_namespace}",
                failure_threshold=config.failure_threshold,
                recovery_timeout_secs=config.recovery_timeout_secs,
            )
        else:
            self.circuit_breaker = CircuitBreaker(
                failure_threshold=config.failure_threshold,
                recovery_timeout_secs=config.recovery_timeout_secs,
            )
        self._mojo_kernel = MojoPowerApexKernelBridge()
        self._retry = RetryPolicy(
            max_attempts=max(1, int(config.retry_attempts)),
            base_delay_ms=config.base_retry_delay_ms,
            max_delay_ms=config.max_retry_delay_ms,
        )
        self._db_lock = threading.Lock()
        self.executed_requests = 0
        self.queued_operations = 0
        self.replayed_operations = 0

        config.spool_db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(config.spool_db_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS apex_ords_operations_dlq (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                op_id TEXT NOT NULL UNIQUE,
                method TEXT NOT NULL,
                endpoint_path TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                traceparent TEXT NOT NULL,
                correlation_id TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'QUEUED',
                retry_count INTEGER NOT NULL DEFAULT 0,
                last_http_status INTEGER,
                last_error TEXT,
                created_at TEXT NOT NULL,
                delivered_at TEXT
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_ords_dlq_status ON apex_ords_operations_dlq (status, id)"
        )
        self._conn.commit()

    def _build_path(self, module_subpath: str, query: Optional[Dict[str, Any]] = None) -> str:
        clean_sub = module_subpath.lstrip("/")
        # Support both `/ords/hagibis` root URL and `/ords/hagibis/v1` / `/ords/hagibis/hagibis/v1`
        parsed_base = self.config.base_url.rstrip("/")
        from urllib.parse import urlparse

        base_path = urlparse(parsed_base).path.rstrip("/")
        if clean_sub.startswith(("v1/", "hagibis/v1/")):
            if base_path.endswith("/hagibis/v1") and clean_sub.startswith("hagibis/v1/"):
                path = f"{base_path}/{clean_sub[len('hagibis/v1/'):]}"
            elif base_path.endswith("/v1") and clean_sub.startswith("v1/"):
                path = f"{base_path}/{clean_sub[len('v1/'):]}"
            else:
                path = f"{base_path}/{clean_sub}" if base_path else f"/{clean_sub}"
        else:
            _, _, _, path = resolve_ords_endpoint(self.config.base_url, clean_sub)
        if query:
            filtered = {k: str(v) for k, v in query.items() if v is not None}
            if filtered:
                path = f"{path}?{urlencode(filtered)}"
        return path

    def _headers(self, body_bytes: bytes, traceparent: str, correlation_id: Optional[str] = None) -> Dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "traceparent": traceparent,
            "X-Hgb-Payload-Sha256": hashlib.sha256(body_bytes).hexdigest(),
        }
        if correlation_id:
            headers["X-Hagibis-Correlation-Id"] = correlation_id
        bundle = self.token_manager.resolve(
            "oracle_apex",
            explicit_bearer=self.config.bearer_token,
            explicit_api_key=self.config.api_key,
            explicit_hmac_secret=self.config.hmac_secret,
        )
        eff_hmac = self.config.hmac_secret or (
            bundle.hmac_secret if not bundle.source.startswith("zero_config") else None
        )
        if eff_hmac:
            headers["X-Hagibis-Signature-256"] = compute_hmac_sha256_signature(
                eff_hmac, body_bytes
            )
        if bundle.bearer_token:
            headers["Authorization"] = f"Bearer {bundle.bearer_token}"
        if bundle.api_key:
            headers["X-Hgb-Api-Key"] = bundle.api_key
        return headers

    def _emit_bus_event(
        self,
        *,
        method: str,
        endpoint_path: str,
        ok: bool,
        traceparent: str,
        duration_ms: float = 0.0,
        correlation_id: str = "",
        error: Optional[str] = None,
    ) -> None:
        if self.event_bus is None:
            return
        self.event_bus.publish_sync(
            EnterpriseBusEvent(
                topic=f"oracle_apex.ords.{method.lower()}",
                domain="oracle_apex",
                provider="oracle_apex",
                operation=method.upper(),
                entity_id=correlation_id or endpoint_path,
                status_ok=ok,
                duration_ms=duration_ms,
                traceparent=traceparent,
                payload={"endpoint": endpoint_path},
                error_message=error,
            )
        )

    def request(
        self,
        method: str,
        subpath: str,
        payload: Optional[Dict[str, Any]] = None,
        query: Optional[Dict[str, Any]] = None,
        parent_traceparent: Optional[str] = None,
        correlation_id: Optional[str] = None,
        queue_on_failure: bool = True,
    ) -> Dict[str, Any]:
        traceparent, trace_id, span_id, parent_span_id = derive_child_trace_context(parent_traceparent)
        corr_id = correlation_id or span_id
        ok_sub, sub_reason = validate_external_target_url_or_path(subpath, strict=True)
        if not ok_sub:
            raise ValueError(f"Unsafe ORDS endpoint subpath rejected ({sub_reason}): {subpath!r}")
        full_path = self._build_path(subpath, query=query)
        payload_json = json.dumps(payload, separators=(",", ":"), sort_keys=True) if payload is not None else ""
        body_bytes = payload_json.encode("utf-8")
        headers = self._headers(body_bytes, traceparent, correlation_id=corr_id)

        allowed, cb_state = self.circuit_breaker.allow_request()
        if not allowed:
            err = f"Oracle ORDS circuit {cb_state} ({self.circuit_breaker.last_error or 'partition'})"
            queued_id = None
            if queue_on_failure and method.upper() in ("POST", "PUT"):
                queued_id = self._enqueue_dlq(method.upper(), full_path, payload_json, traceparent, corr_id, None, err)
            return {
                "ok": False,
                "degraded": True,
                "queued_offline": queued_id is not None,
                "op_id": queued_id,
                "circuit_state": cb_state,
                "http_status": None,
                "traceparent": traceparent,
                "trace_id": trace_id,
                "span_id": span_id,
                "parent_span_id": parent_span_id,
                "data": None,
                "error": err,
            }

        last_err = ""
        last_status: Optional[int] = None
        req_body = body_bytes if method.upper() in ("POST", "PUT", "PATCH") else None

        for attempt in range(1, self._retry.max_attempts + 1):
            try:
                status, raw = self._pool.request_json(method, full_path, body_bytes=req_body, headers=headers)
                last_status = status
                if 200 <= status < 300:
                    self.circuit_breaker.record_success()
                    self.executed_requests += 1
                    parsed: Any = raw
                    try:
                        parsed = json.loads(raw) if raw.strip() else {}
                    except Exception:
                        pass
                    self._emit_bus_event(
                        method=method,
                        endpoint_path=full_path,
                        ok=True,
                        traceparent=traceparent,
                        correlation_id=corr_id,
                    )
                    return {
                        "ok": True,
                        "degraded": False,
                        "queued_offline": False,
                        "op_id": None,
                        "circuit_state": self.circuit_breaker.state,
                        "http_status": status,
                        "traceparent": traceparent,
                        "trace_id": trace_id,
                        "span_id": span_id,
                        "parent_span_id": parent_span_id,
                        "data": parsed,
                        "error": None,
                    }

                last_err = f"ORDS HTTP {status} ({method} {full_path}): {raw[:200]}"
                if status >= 500 or status == 429:
                    if attempt < self._retry.max_attempts and self._retry.sleep_enabled:
                        time.sleep(self._retry.delay_secs_for_attempt(attempt, self._mojo_kernel))
                        continue
                    self.circuit_breaker.record_failure(last_err)
                break
            except Exception as exc:
                last_err = str(exc)
                if attempt < self._retry.max_attempts and self._retry.sleep_enabled:
                    time.sleep(self._retry.delay_secs_for_attempt(attempt, self._mojo_kernel))
                    continue
                self.circuit_breaker.record_failure(last_err)
                break

        queued_id = None
        is_partition_err = last_status is None or last_status >= 500 or last_status == 429
        if queue_on_failure and is_partition_err and method.upper() in ("POST", "PUT"):
            queued_id = self._enqueue_dlq(
                method.upper(), full_path, payload_json, traceparent, corr_id, last_status, last_err
            )

        return {
            "ok": False,
            "degraded": is_partition_err,
            "queued_offline": queued_id is not None,
            "op_id": queued_id,
            "circuit_state": self.circuit_breaker.state,
            "http_status": last_status,
            "traceparent": traceparent,
            "trace_id": trace_id,
            "span_id": span_id,
            "parent_span_id": parent_span_id,
            "data": None,
            "error": last_err,
        }

    # --- High-level Typed Operations matching OpenAPI / Swagger Specs ---

    def publish_power_event(
        self, payload: Dict[str, Any], parent_traceparent: Optional[str] = None
    ) -> Dict[str, Any]:
        return self.request(
            "POST",
            "v1/power-platform/events",
            payload=payload,
            parent_traceparent=parent_traceparent,
            correlation_id=payload.get("correlation_id"),
        )

    def list_power_outbox(
        self,
        tenant_id: Optional[str] = None,
        status: Optional[str] = None,
        parent_traceparent: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.request(
            "GET",
            "v1/power-platform/events",
            query={"tenant_id": tenant_id, "status": status},
            parent_traceparent=parent_traceparent,
            queue_on_failure=False,
        )

    def submit_approval_callback(
        self, payload: Dict[str, Any], parent_traceparent: Optional[str] = None
    ) -> Dict[str, Any]:
        return self.request(
            "POST",
            "v1/power-platform/approvals",
            payload=payload,
            parent_traceparent=parent_traceparent,
            correlation_id=payload.get("correlation_id"),
        )

    def trigger_power_workflow(
        self, payload: Dict[str, Any], parent_traceparent: Optional[str] = None
    ) -> Dict[str, Any]:
        return self.request(
            "POST",
            "v1/power-platform/workflow-trigger",
            payload=payload,
            parent_traceparent=parent_traceparent,
            correlation_id=payload.get("correlation_id"),
        )

    def get_circuit_state(self, parent_traceparent: Optional[str] = None) -> Dict[str, Any]:
        return self.request(
            "GET",
            "v1/power-platform/circuit-state",
            parent_traceparent=parent_traceparent,
            queue_on_failure=False,
        )

    def update_circuit_state(
        self,
        channel_id: str,
        circuit_state: str,
        partition_mode: str = "HEALTHY_BIDIRECTIONAL",
        parent_traceparent: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.request(
            "PUT",
            "v1/power-platform/circuit-state",
            payload={
                "channel_id": channel_id,
                "circuit_state": circuit_state,
                "partition_mode": partition_mode,
            },
            parent_traceparent=parent_traceparent,
        )

    def get_copilot_report(
        self,
        tenant_id: Optional[str] = None,
        node_id: Optional[str] = None,
        parent_traceparent: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.request(
            "GET",
            "hagibis/v1/copilot/report",
            query={"tenant_id": tenant_id, "node_id": node_id},
            parent_traceparent=parent_traceparent,
            queue_on_failure=False,
        )

    def execute_nl_mcp_query(
        self, nl_prompt: str, tenant_id: str = "default", parent_traceparent: Optional[str] = None
    ) -> Dict[str, Any]:
        return self.request(
            "POST",
            "hagibis/v1/mcp/nl-query",
            payload={"nl_prompt": nl_prompt, "tenant_id": tenant_id},
            parent_traceparent=parent_traceparent,
        )

    def flush_offline_queue(self, max_items: int = 100) -> Dict[str, Any]:
        with self._db_lock:
            rows = self._conn.execute(
                """
                SELECT op_id, method, endpoint_path, payload_json, traceparent, correlation_id
                FROM apex_ords_operations_dlq
                WHERE status IN ('QUEUED', 'FAILED_RETRY')
                ORDER BY id ASC
                LIMIT ?
                """,
                (max(1, int(max_items)),),
            ).fetchall()

        replayed = 0
        failed = 0
        errors: List[str] = []

        for op_id, method, endpoint_path, payload_json, traceparent, corr_id in rows:
            allowed, cb_state = self.circuit_breaker.allow_request()
            if not allowed:
                errors.append(f"Skipped {op_id}: circuit {cb_state}")
                failed += 1
                continue

            body_bytes = payload_json.encode("utf-8") if payload_json else b""
            headers = self._headers(body_bytes, traceparent, correlation_id=corr_id)
            replayed_ok = False
            last_replay_err = ""
            last_replay_status: Optional[int] = None
            for attempt in range(1, self._retry.max_attempts + 1):
                try:
                    status, raw = self._pool.request_json(
                        method,
                        endpoint_path,
                        body_bytes=body_bytes if method in ("POST", "PUT") else None,
                        headers=headers,
                    )
                    last_replay_status = status
                    if 200 <= status < 300:
                        self.circuit_breaker.record_success()
                        with self._db_lock:
                            self._conn.execute(
                                """
                                UPDATE apex_ords_operations_dlq
                                SET status = 'SENT', last_http_status = ?, delivered_at = ?, last_error = NULL
                                WHERE op_id = ?
                                """,
                                (status, datetime.now(timezone.utc).isoformat(), op_id),
                            )
                            self._conn.commit()
                        replayed += 1
                        self.replayed_operations += 1
                        replayed_ok = True
                        break
                    last_replay_err = f"Replay HTTP {status}: {raw[:200]}"
                    if status >= 500 or status == 429:
                        if attempt < self._retry.max_attempts and self._retry.sleep_enabled:
                            time.sleep(self._retry.delay_secs_for_attempt(attempt, self._mojo_kernel))
                            continue
                        self.circuit_breaker.record_failure(last_replay_err)
                    break
                except Exception as exc:
                    last_replay_err = str(exc)
                    if attempt < self._retry.max_attempts and self._retry.sleep_enabled:
                        time.sleep(self._retry.delay_secs_for_attempt(attempt, self._mojo_kernel))
                        continue
                    self.circuit_breaker.record_failure(last_replay_err)
                    break
            if not replayed_ok:
                self._mark_retry(op_id, last_replay_status, last_replay_err)
                errors.append(last_replay_err)
                failed += 1

        return {
            "attempted": len(rows),
            "replayed": replayed,
            "failed": failed,
            "remaining_pending": self.pending_queue_count(),
            "circuit_state": self.circuit_breaker.state,
            "errors": errors,
        }

    def pending_queue_count(self) -> int:
        with self._db_lock:
            row = self._conn.execute(
                "SELECT COUNT(*) FROM apex_ords_operations_dlq WHERE status IN ('QUEUED', 'FAILED_RETRY')"
            ).fetchone()
        return int(row[0]) if row else 0

    def stats(self) -> Dict[str, Any]:
        return {
            "executed_requests": self.executed_requests,
            "queued_operations": self.queued_operations,
            "replayed_operations": self.replayed_operations,
            "pending_queue_count": self.pending_queue_count(),
            "circuit": self.circuit_breaker.snapshot(),
            "mojo_accelerated": self._mojo_kernel.is_accelerated,
        }

    def _enqueue_dlq(
        self,
        method: str,
        endpoint_path: str,
        payload_json: str,
        traceparent: str,
        correlation_id: str,
        http_status: Optional[int],
        error_msg: str,
    ) -> str:
        op_id = str(uuid.uuid4())
        with self._db_lock:
            self._conn.execute(
                """
                INSERT INTO apex_ords_operations_dlq (
                    op_id, method, endpoint_path, payload_json, traceparent,
                    correlation_id, status, retry_count, last_http_status, last_error, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, 'QUEUED', 0, ?, ?, ?)
                """,
                (
                    op_id,
                    method,
                    endpoint_path,
                    payload_json,
                    traceparent,
                    correlation_id,
                    http_status,
                    error_msg,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )
            self._conn.commit()
        self.queued_operations += 1
        return op_id

    def _mark_retry(self, op_id: str, http_status: Optional[int], error_msg: str) -> None:
        with self._db_lock:
            self._conn.execute(
                """
                UPDATE apex_ords_operations_dlq
                SET status = 'FAILED_RETRY', retry_count = retry_count + 1,
                    last_http_status = ?, last_error = ?
                WHERE op_id = ?
                """,
                (http_status, error_msg, op_id),
            )
            self._conn.commit()

    def close(self) -> None:
        self._pool.close()
        with self._db_lock:
            self._conn.close()
