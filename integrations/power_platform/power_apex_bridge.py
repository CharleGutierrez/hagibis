#!/usr/bin/env python3
"""Bidirectional MS Power Platform <-> Oracle APEX Federation & Resilience Orchestrator.

Connects cloud Microsoft Power Platform (Power Automate / Copilot Studio / Teams Adaptive Cards)
with local/on-premise or autonomous Oracle APEX ORDS instances, featuring:
- Dual independent circuit breakers (`apex_circuit` & `cloud_circuit`) and partition detection
  (`HEALTHY_BIDIRECTIONAL`, `DEGRADED_APEX_PARTITION`, `DEGRADED_CLOUD_PARTITION`, `ISOLATED_LOCAL_SPOOL`)
- Shared Mojo C-ABI kernel (`libhgb_mojo_power_apex.so`) for backoff jitter, latency P95, and partition health
- End-to-end W3C `traceparent` child span propagation across `ApexOtelStreamer` and `PowerAutomateOtelSink`
- Offline SQLite WAL dead-letter queues and atomic recovery replay (`reconcile_and_replay`)
- Single-use replay nonce ledger + RFC 2104 HMAC-SHA256 verification for inbound Power Automate callbacks
"""

from __future__ import annotations

import json
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.oracle_apex.apex_otel_streamer import ApexOtelStreamer, ApexStreamerConfig  # noqa: E402
from integrations.oracle_apex.ords_client import OracleApexOrdsClient, OrdsClientConfig  # noqa: E402
from integrations.power_platform.power_automate_otel_sink import (  # noqa: E402
    PowerAutomateConfig,
    PowerAutomateOtelSink,
)
from integrations.resilience import (  # noqa: E402
    MojoPowerApexKernelBridge,
    PARTITION_HEALTHY,
    PARTITION_ISOLATED,
    derive_child_trace_context,
    get_shared_circuit_breaker,
    get_shared_retry_policy,
    verify_hmac_sha256_signature,
)
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    HardwareCollectorConfig,
    OtelHardwareCollector,
    OtelSinkEvent,
)
from integrations.security_sandbox_guard import validate_outbound_url  # noqa: E402


@dataclass
class PowerApexFederationConfig:
    ords_base_url: str
    power_webhook_url: str
    hmac_secret: str
    ords_bearer_token: Optional[str] = None
    ords_api_key: Optional[str] = None
    state_dir: Path = Path(".hgb/power_apex_bridge")
    node_id: str = "hgb-edge-gateway"
    tenant_id: str = "default"
    failure_threshold: int = 3
    recovery_timeout_secs: float = 5.0
    timeout_secs: float = 3.0
    retry_attempts: int = 2
    circuit_namespace: Optional[str] = None


@dataclass
class TraceSpanRecord:
    span_name: str
    trace_id: str
    span_id: str
    parent_span_id: Optional[str]
    traceparent: str
    plane: str
    status: str
    duration_ms: float
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "span_name": self.span_name,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "traceparent": self.traceparent,
            "plane": self.plane,
            "status": self.status,
            "duration_ms": round(self.duration_ms, 3),
            "attributes": self.attributes,
        }


def build_partition_sync_card(
    correlation_id: str,
    traceparent: str,
    partition_mode: str,
    apex_circuit_state: str,
    cloud_circuit_state: str,
    pending_apex_spool: int,
    pending_cloud_spool: int,
    nonce: str,
    summary: str,
) -> Dict[str, Any]:
    """Renders Adaptive Card v1.5 matching `adaptive_cards/power_apex_sync_card.json`."""
    style = "attention" if partition_mode == PARTITION_ISOLATED else (
        "good" if partition_mode == PARTITION_HEALTHY else "warning"
    )
    return {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.5",
        "speak": f"Hagibis Power Platform and Oracle APEX bridge state {partition_mode} for correlation {correlation_id}.",
        "body": [
            {
                "type": "Container",
                "style": style,
                "bleed": True,
                "items": [
                    {
                        "type": "TextBlock",
                        "text": "HAGIBIS POWER PLATFORM <-> ORACLE APEX BRIDGE",
                        "size": "Small",
                        "weight": "Bolder",
                        "color": "Warning",
                    },
                    {
                        "type": "TextBlock",
                        "text": f"Partition & Outbox Sync: {partition_mode}",
                        "size": "Large",
                        "weight": "Bolder",
                        "wrap": True,
                    },
                ],
            },
            {
                "type": "FactSet",
                "spacing": "Medium",
                "facts": [
                    {"title": "Correlation ID", "value": correlation_id},
                    {"title": "Traceparent", "value": traceparent},
                    {"title": "Oracle ORDS Circuit", "value": apex_circuit_state},
                    {"title": "Power Automate Circuit", "value": cloud_circuit_state},
                    {"title": "Pending ORDS Replay", "value": str(pending_apex_spool)},
                    {"title": "Pending Cloud Replay", "value": str(pending_cloud_spool)},
                    {"title": "Replay Nonce", "value": nonce},
                ],
            },
            {"type": "TextBlock", "text": summary, "wrap": True, "spacing": "Medium"},
        ],
        "actions": [
            {
                "type": "Action.Submit",
                "id": "approve_and_sync_apex",
                "title": "Approve & Replay Outbox",
                "style": "positive",
                "data": {
                    "card_action": "approve_and_sync",
                    "correlation_id": correlation_id,
                    "traceparent": traceparent,
                    "nonce": nonce,
                },
            },
            {
                "type": "Action.Submit",
                "id": "reset_bridge_circuits",
                "title": "Reset Partition Circuits",
                "style": "destructive",
                "data": {
                    "card_action": "trigger_outbox_replay",
                    "correlation_id": correlation_id,
                    "traceparent": traceparent,
                    "nonce": nonce,
                },
            },
        ],
    }


class PowerApexFederationOrchestrator:
    """Resilient enterprise orchestrator linking MS Power Platform and Oracle APEX ORDS."""

    def __init__(self, config: PowerApexFederationConfig) -> None:
        validate_outbound_url(config.ords_base_url, allow_private_loopback=True)
        validate_outbound_url(config.power_webhook_url, allow_private_loopback=True)
        self.config = config
        config.state_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._trace_spans: List[TraceSpanRecord] = []
        self._span_durations_ms: List[float] = []
        self._mojo = MojoPowerApexKernelBridge()

        self.collector = OtelHardwareCollector(
            HardwareCollectorConfig(node_id=config.node_id, tenant_id=config.tenant_id)
        )
        self.shared_circuit_breaker = get_shared_circuit_breaker(
            f"power_apex:{config.circuit_namespace or config.tenant_id}",
            failure_threshold=config.failure_threshold,
            recovery_timeout_secs=config.recovery_timeout_secs,
        )
        self.shared_retry_policy = get_shared_retry_policy(
            f"power_apex:{config.circuit_namespace or config.tenant_id}",
            max_attempts=config.retry_attempts,
            base_delay_ms=50.0,
            max_delay_ms=5_000.0,
        )
        self.ords_client = OracleApexOrdsClient(
            OrdsClientConfig(
                base_url=config.ords_base_url,
                bearer_token=config.ords_bearer_token,
                api_key=config.ords_api_key,
                hmac_secret=config.hmac_secret,
                spool_db_path=config.state_dir / "ords_ops_spool.db",
                timeout_secs=config.timeout_secs,
                failure_threshold=config.failure_threshold,
                recovery_timeout_secs=config.recovery_timeout_secs,
                retry_attempts=config.retry_attempts,
                circuit_namespace=config.circuit_namespace,
            )
        )
        self.apex_otel = ApexOtelStreamer(
            ApexStreamerConfig(
                base_url=config.ords_base_url,
                bearer_token=config.ords_bearer_token,
                hmac_secret=config.hmac_secret,
                spool_db_path=config.state_dir / "apex_otel_spool.db",
                timeout_secs=config.timeout_secs,
                failure_threshold=config.failure_threshold,
                recovery_timeout_secs=config.recovery_timeout_secs,
                retry_attempts=config.retry_attempts,
            )
        )
        self.power_sink = PowerAutomateOtelSink(
            PowerAutomateConfig(
                webhook_url=config.power_webhook_url,
                hmac_secret=config.hmac_secret,
                spool_db_path=config.state_dir / "power_automate_spool.db",
                timeout_secs=config.timeout_secs,
                failure_threshold=config.failure_threshold,
                recovery_timeout_secs=config.recovery_timeout_secs,
            )
        )

        self._nonce_conn = sqlite3.connect(
            str(config.state_dir / "power_apex_nonces.db"), check_same_thread=False
        )
        self._nonce_conn.execute("PRAGMA journal_mode=WAL;")
        self._nonce_conn.execute(
            """
            CREATE TABLE IF NOT EXISTS consumed_callback_nonces (
                nonce TEXT PRIMARY KEY,
                correlation_id TEXT NOT NULL,
                consumed_at TEXT NOT NULL
            )
            """
        )
        self._nonce_conn.commit()

    def current_partition_mode(self, sample: Optional[Any] = None) -> str:
        apex_fail = max(
            self.ords_client.circuit_breaker.failure_ratio(),
            self.apex_otel.circuit_breaker.failure_ratio(),
        )
        cloud_fail = self.power_sink.circuit_breaker.failure_ratio()
        temp_c = sample.max_temp_c if sample is not None else 50.0
        mem_pct = sample.mem_used_pct if sample is not None else 50.0
        return self._mojo.partition_mode(apex_fail, cloud_fail, temp_c=temp_c, mem_pct=mem_pct)

    def _record_span(self, span: TraceSpanRecord) -> None:
        with self._lock:
            self._trace_spans.append(span)
            self._span_durations_ms.append(span.duration_ms)

    def _emit_linked_otel_span(
        self,
        trace_id: str,
        span_id: str,
        parent_traceparent: str,
        operation: str,
        duration_ms: float,
        partition_mode: str,
        status_ok: bool,
        hw_sample: Any,
        extra_attrs: Optional[Dict[str, Any]] = None,
    ) -> Tuple[OtelSinkEvent, Dict[str, Any], Dict[str, Any]]:
        attrs: Dict[str, Any] = {
            "bridge.operation": operation,
            "bridge.partition_mode": partition_mode,
            "bridge.apex_circuit_state": self.ords_client.circuit_breaker.state,
            "bridge.cloud_circuit_state": self.power_sink.circuit_breaker.state,
            "bridge.mojo_accelerated": self._mojo.is_accelerated,
        }
        if extra_attrs:
            attrs.update(extra_attrs)

        event = self.collector.build_autonomous_healing_event(
            target_crate="power_apex_federation",
            target_file="integrations/power_platform/power_apex_bridge.py",
            diagnostic_code=operation,
            patch_blake3="federation-span",
            healing_duration_ms=duration_ms,
            first_green=status_ok and partition_mode == PARTITION_HEALTHY,
            compiler_backend="power-platform-apex-bridge",
            sample=hw_sample,
            extra_attributes=attrs,
        )
        event.trace_id = trace_id
        event.span_id = span_id
        event.traceparent = parent_traceparent

        apex_telemetry_res = self.apex_otel.send_batch([event])
        power_telemetry_res = self.power_sink.dispatch_event(event)
        return event, apex_telemetry_res, power_telemetry_res

    def dispatch_bidirectional_event(
        self,
        event_type: str,
        payload: Dict[str, Any],
        flow_name: str = "hagibis_power_apex_sync",
        parent_traceparent: Optional[str] = None,
        correlation_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Executes coordinated Power Platform <-> Oracle APEX dispatch with end-to-end tracing."""
        t0 = time.monotonic()
        hw_sample = self.collector.collect_hardware_sample(include_hgbd=False)
        root_tp, trace_id, root_span_id, ext_parent_span = derive_child_trace_context(parent_traceparent)
        corr_id = correlation_id or str(uuid.uuid4())
        idem_key = f"{corr_id}-{uuid.uuid4().hex[:8]}"

        # 1. Dispatch to Oracle APEX ORDS (`v1/power-platform/events`) with root_tp as parent
        apex_t0 = time.monotonic()
        ords_body = {
            "correlation_id": corr_id,
            "idempotency_key": idem_key,
            "tenant_id": self.config.tenant_id,
            "flow_name": flow_name,
            "event_type": event_type,
            "traceparent": root_tp,
            "payload": payload,
        }
        ords_res = self.ords_client.publish_power_event(ords_body, parent_traceparent=root_tp)
        apex_ms = (time.monotonic() - apex_t0) * 1000.0
        self._record_span(
            TraceSpanRecord(
                span_name="oracle_apex.ords.publish_event",
                trace_id=trace_id,
                span_id=ords_res["span_id"],
                parent_span_id=root_span_id,
                traceparent=ords_res["traceparent"],
                plane="oracle_apex",
                status="OK" if ords_res["ok"] else "DEGRADED",
                duration_ms=apex_ms,
                attributes={"http_status": ords_res["http_status"], "queued_offline": ords_res["queued_offline"]},
            )
        )

        # 2. Dispatch child span + Adaptive Card / webhook telemetry to Power Automate cloud sink
        pp_tp, _, pp_span_id, _ = derive_child_trace_context(root_tp)
        pp_t0 = time.monotonic()
        partition_mode = self.current_partition_mode(hw_sample)

        otel_event, apex_otel_res, power_res = self._emit_linked_otel_span(
            trace_id=trace_id,
            span_id=pp_span_id,
            parent_traceparent=pp_tp,
            operation=event_type,
            duration_ms=(time.monotonic() - t0) * 1000.0,
            partition_mode=partition_mode,
            status_ok=ords_res["ok"],
            hw_sample=hw_sample,
            extra_attrs={
                "bridge.correlation_id": corr_id,
                "bridge.apex_traceparent": ords_res["traceparent"],
                "bridge.apex_queued_offline": ords_res["queued_offline"],
                "bridge.flow_name": flow_name,
            },
        )
        pp_ms = (time.monotonic() - pp_t0) * 1000.0
        self._record_span(
            TraceSpanRecord(
                span_name="power_platform.webhook.dispatch",
                trace_id=trace_id,
                span_id=pp_span_id,
                parent_span_id=root_span_id,
                traceparent=pp_tp,
                plane="power_platform",
                status="OK" if power_res["delivered"] else "DEGRADED",
                duration_ms=pp_ms,
                attributes={
                    "http_status": power_res["http_status"],
                    "spooled": power_res["spooled"],
                    "circuit_state": power_res["circuit_state"],
                },
            )
        )

        final_mode = self.current_partition_mode(hw_sample)
        root_ms = (time.monotonic() - t0) * 1000.0
        self._record_span(
            TraceSpanRecord(
                span_name="power_apex.federation.sync",
                trace_id=trace_id,
                span_id=root_span_id,
                parent_span_id=ext_parent_span,
                traceparent=root_tp,
                plane="federation",
                status="OK" if (ords_res["ok"] and power_res["delivered"]) else "DEGRADED",
                duration_ms=root_ms,
                attributes={"partition_mode": final_mode, "correlation_id": corr_id},
            )
        )

        nonce = uuid.uuid4().hex
        card = build_partition_sync_card(
            correlation_id=corr_id,
            traceparent=root_tp,
            partition_mode=final_mode,
            apex_circuit_state=self.ords_client.circuit_breaker.state,
            cloud_circuit_state=self.power_sink.circuit_breaker.state,
            pending_apex_spool=self.ords_client.pending_queue_count() + self.apex_otel.pending_spool_count(),
            pending_cloud_spool=self.power_sink.pending_spool_count(),
            nonce=nonce,
            summary=(
                f"Operation '{event_type}' executed in mode {final_mode}. "
                f"ORDS ok={ords_res['ok']} (queued={ords_res['queued_offline']}), "
                f"Power Automate delivered={power_res['delivered']} (spooled={power_res['spooled']})."
            ),
        )

        return {
            "correlation_id": corr_id,
            "trace_id": trace_id,
            "root_traceparent": root_tp,
            "apex_traceparent": ords_res["traceparent"],
            "power_traceparent": pp_tp,
            "partition_mode": final_mode,
            "ords_result": ords_res,
            "power_result": power_res,
            "apex_otel_result": apex_otel_res,
            "adaptive_card": card,
            "telemetry_event": otel_event.to_dict(),
        }

    def handle_power_callback(
        self,
        raw_body: bytes,
        signature_header: str,
        parent_traceparent: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verifies inbound Power Automate callback HMAC + nonce and syncs approval to Oracle APEX."""
        if not verify_hmac_sha256_signature(self.config.hmac_secret, raw_body, signature_header):
            return {"accepted": False, "http_status": 401, "error": "invalid_hmac_signature"}

        try:
            body = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            return {"accepted": False, "http_status": 400, "error": f"invalid_json:{exc}"}

        nonce = str(body.get("nonce") or "").strip()
        if not nonce:
            return {"accepted": False, "http_status": 400, "error": "missing_replay_nonce"}

        corr_id = str(body.get("correlation_id") or uuid.uuid4())
        card_action = str(body.get("card_action") or "approve_and_sync")

        with self._lock:
            existing = self._nonce_conn.execute(
                "SELECT 1 FROM consumed_callback_nonces WHERE nonce = ?", (nonce,)
            ).fetchone()
            if existing is not None:
                return {"accepted": False, "http_status": 409, "error": "replay_nonce_already_consumed"}
            self._nonce_conn.execute(
                "INSERT INTO consumed_callback_nonces (nonce, correlation_id, consumed_at) VALUES (?, ?, ?)",
                (nonce, corr_id, datetime.now(timezone.utc).isoformat()),
            )
            self._nonce_conn.commit()

        root_tp, trace_id, _, _ = derive_child_trace_context(
            parent_traceparent or body.get("traceparent")
        )
        approval_payload = {
            "correlation_id": corr_id,
            "flow_run_id": body.get("flow_run_id") or f"run-{uuid.uuid4().hex[:8]}",
            "tenant_id": self.config.tenant_id,
            "card_action": card_action,
            "operator_id": body.get("operator_id") or "teams-operator",
            "nonce": nonce,
            "signature_verified": True,
            "traceparent": root_tp,
        }
        ords_res = self.ords_client.submit_approval_callback(
            approval_payload, parent_traceparent=root_tp
        )

        replay_summary = None
        if card_action in ("approve_and_sync", "trigger_outbox_replay"):
            replay_summary = self.reconcile_and_replay()

        return {
            "accepted": True,
            "http_status": 200 if ords_res["ok"] else 202,
            "correlation_id": corr_id,
            "trace_id": trace_id,
            "traceparent": root_tp,
            "card_action": card_action,
            "ords_approval_result": ords_res,
            "replay_summary": replay_summary,
        }

    def reconcile_and_replay(self, max_items: int = 100) -> Dict[str, Any]:
        """Replays spooled ORDS operations, APEX OTel batches, and Power Automate webhooks."""
        ords_replay = self.ords_client.flush_offline_queue(max_items=max_items)
        apex_otel_replay = self.apex_otel.flush_spool(max_items=max_items)
        cloud_replay = self.power_sink.flush_spool(max_items=max_items)
        mode = self.current_partition_mode()
        return {
            "partition_mode": mode,
            "ords_ops_replay": ords_replay,
            "apex_otel_replay": apex_otel_replay,
            "cloud_webhook_replay": cloud_replay,
        }

    def health_and_trace_summary(self) -> Dict[str, Any]:
        with self._lock:
            spans = [s.to_dict() for s in self._trace_spans]
            durations = list(self._span_durations_ms)
        return {
            "partition_mode": self.current_partition_mode(),
            "mojo_accelerated": self._mojo.is_accelerated,
            "span_latency_stats": self._mojo.batch_latency_stats(durations),
            "ords_client": self.ords_client.stats(),
            "apex_otel": self.apex_otel.stats(),
            "power_sink": self.power_sink.stats(),
            "recorded_span_count": len(spans),
            "spans": spans[-20:],
        }

    def close(self) -> None:
        self.ords_client.close()
        self.apex_otel.close()
        self.power_sink.close()
        with self._lock:
            self._nonce_conn.close()
