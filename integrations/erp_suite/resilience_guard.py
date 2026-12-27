#!/usr/bin/env python3
"""Enterprise Resilience Guard for Hagibis ERP Suite & Office 365 Connectors.

Provides BOTH:
  - Decorator API: ``@resilient_enterprise_call(...)`` (sync & async auto-detected)
  - Context Manager API: ``EnterpriseResilienceGuard(...)`` (``with`` & ``async with``)

Capabilities:
  1. Bounded exponential backoff with AWS full jitter + RFC 9110 ``Retry-After``
     (delta-seconds and HTTP-date) support.
  2. Thread-safe per-endpoint circuit breaker (``CLOSED`` / ``OPEN`` / ``HALF_OPEN``)
     with strict ``HALF_OPEN`` probe concurrency gating and leak-free probe release
     on non-tripping client errors.
  3. Structured transient vs permanent error classification covering HTTP 429/408/5xx,
     HTTP 4xx client errors, network/socket drops, and XXE-safe SOAP 1.1/1.2 Fault
     XML (``Server``/``Receiver`` vs ``Client``/``Sender``).
  4. OpenTelemetry span & metric receipt emission compatible with Hagibis's
     ``OtelSinkDaemon``, ``~/.hgb/otel_sinks`` JSONL sinks, or injected sinks, with
     W3C ``traceparent`` propagation.
  5. Optional ``PersistentTransactionalOutbox`` integration for zero-loss offline
     spooling (transient faults / open circuit) and immediate DLQ quarantine
     (permanent / poison-pill faults).
"""

from __future__ import annotations

import asyncio
import email.utils
import functools
import http.client
import inspect
import json
import math
import os
import random
import re
import socket
import threading
import time
import urllib.error
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Any,
    Awaitable,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Tuple,
    TypeVar,
    Union,
)

if TYPE_CHECKING:
    from integrations.resilient_outbox import PersistentTransactionalOutbox

T = TypeVar("T")

_TRACEPARENT_RE = re.compile(
    r"^00-([0-9a-fA-F]{32})-([0-9a-fA-F]{16})-([0-9a-fA-F]{2})$"
)

TRANSIENT_HTTP_STATUSES = frozenset({408, 425, 429, 500, 502, 503, 504})
PERMANENT_HTTP_STATUSES = frozenset({400, 401, 403, 404, 405, 406, 409, 410, 412, 413, 415, 422})


class CircuitState(str, Enum):
    CLOSED = "CLOSED"
    OPEN = "OPEN"
    HALF_OPEN = "HALF_OPEN"


class FaultDisposition(str, Enum):
    TRANSIENT = "transient"
    RATE_LIMITED = "rate_limited"
    PERMANENT = "permanent"
    CIRCUIT_OPEN = "circuit_open"


def derive_trace_context(
    parent_traceparent: Optional[str] = None,
) -> Tuple[str, str, str, Optional[str]]:
    """Derives ``(traceparent, trace_id, span_id, parent_span_id)`` preserving W3C trace lineage."""
    parent_span_id: Optional[str] = None
    trace_id = uuid.uuid4().hex
    if parent_traceparent:
        m = _TRACEPARENT_RE.match(parent_traceparent.strip())
        if m and m.group(1) != "0" * 32 and m.group(2) != "0" * 16:
            trace_id = m.group(1).lower()
            parent_span_id = m.group(2).lower()
    span_id = uuid.uuid4().hex[:16]
    return f"00-{trace_id}-{span_id}-01", trace_id, span_id, parent_span_id


class CircuitOpenError(RuntimeError):
    """Raised when a target endpoint's circuit breaker rejects execution."""

    def __init__(
        self,
        target: str,
        *,
        state: CircuitState = CircuitState.OPEN,
        remaining_secs: float = 0.0,
        last_error: Optional[str] = None,
    ) -> None:
        self.target = target
        self.state = state
        self.remaining_secs = max(0.0, float(remaining_secs))
        self.last_error = last_error
        self.retryable = True
        detail = f" ({last_error})" if last_error else ""
        super().__init__(
            f"Circuit breaker {state.value} for '{target}' "
            f"(retry in {self.remaining_secs:.2f}s){detail}"
        )


class SoapFaultError(RuntimeError):
    """Structured SOAP 1.1 / SOAP 1.2 Fault exception with retryability classification."""

    def __init__(
        self,
        fault_code: str,
        fault_string: str,
        *,
        soap_version: str = "1.1",
        subcode: str = "",
        detail: str = "",
        retryable: bool = False,
        status_code: Optional[int] = None,
    ) -> None:
        self.fault_code = fault_code
        self.fault_string = fault_string
        self.soap_version = soap_version
        self.subcode = subcode
        self.detail = detail
        self.retryable = bool(retryable)
        self.status_code = status_code
        super().__init__(
            f"SOAP {soap_version} Fault [{fault_code}"
            f"{('/' + subcode) if subcode else ''}]: {fault_string}"
        )


def parse_retry_after_secs(
    value: Any,
    *,
    now_utc: Optional[datetime] = None,
    max_retry_after_secs: float = 120.0,
) -> Optional[float]:
    """Parses HTTP ``Retry-After`` header (numeric delta-seconds OR RFC 9110 HTTP-date)."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        if math.isfinite(float(value)):
            return max(0.0, min(float(max_retry_after_secs), float(value)))
        return None
    raw = str(value).strip()
    if not raw:
        return None
    try:
        secs = float(raw)
        if math.isfinite(secs):
            return max(0.0, min(float(max_retry_after_secs), secs))
    except ValueError:
        pass
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        ref = now_utc or datetime.now(timezone.utc)
        if ref.tzinfo is None:
            ref = ref.replace(tzinfo=timezone.utc)
        delta = (dt - ref).total_seconds()
        return max(0.0, min(float(max_retry_after_secs), delta))
    except (TypeError, ValueError, OverflowError):
        return None


def _xml_local_name(tag: str) -> str:
    if "}" in tag:
        return tag.rsplit("}", 1)[1]
    if ":" in tag:
        return tag.rsplit(":", 1)[1]
    return tag


def parse_soap_fault(
    payload: Union[bytes, str],
    *,
    status_code: Optional[int] = None,
) -> Optional[SoapFaultError]:
    """XXE-safe SOAP 1.1 & SOAP 1.2 Fault XML parser."""
    if isinstance(payload, (bytes, bytearray, memoryview)):
        text = bytes(payload).decode("utf-8", errors="replace").strip()
    else:
        text = str(payload or "").strip()

    if not text or "<" not in text or "Fault" not in text:
        return None
    upper = text.upper()
    if "<!DOCTYPE" in upper or "<!ENTITY" in upper:
        return SoapFaultError(
            fault_code="Client.UnsafeXML",
            fault_string="Rejected unsafe SOAP XML containing DOCTYPE/ENTITY declaration",
            soap_version="1.1",
            retryable=False,
            status_code=status_code,
        )

    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None

    fault_elem: Optional[ET.Element] = None
    for elem in root.iter():
        if _xml_local_name(elem.tag) == "Fault":
            fault_elem = elem
            break
    if fault_elem is None:
        return None

    faultcode_el: Optional[ET.Element] = None
    faultstring_el: Optional[ET.Element] = None
    detail_el: Optional[ET.Element] = None
    code_el: Optional[ET.Element] = None
    reason_el: Optional[ET.Element] = None

    for child in list(fault_elem):
        lname = _xml_local_name(child.tag)
        if lname == "faultcode":
            faultcode_el = child
        elif lname == "faultstring":
            faultstring_el = child
        elif lname in ("detail", "Detail"):
            detail_el = child
        elif lname == "Code":
            code_el = child
        elif lname == "Reason":
            reason_el = child

    soap_version = "1.1"
    raw_code = ""
    subcode = ""
    fault_string = ""
    detail_text = "".join(detail_el.itertext()).strip() if detail_el is not None else ""

    if code_el is not None:
        soap_version = "1.2"
        for sub in list(code_el):
            slname = _xml_local_name(sub.tag)
            if slname == "Value" and sub.text:
                raw_code = sub.text.strip()
            elif slname == "Subcode":
                for ssc in sub.iter():
                    if _xml_local_name(ssc.tag) == "Value" and ssc.text:
                        subcode = ssc.text.strip()
                        break
        if reason_el is not None:
            for rchild in reason_el.iter():
                if _xml_local_name(rchild.tag) == "Text" and rchild.text:
                    fault_string = rchild.text.strip()
                    break
    elif faultcode_el is not None:
        soap_version = "1.1"
        raw_code = (faultcode_el.text or "").strip()
        fault_string = (faultstring_el.text or "").strip() if faultstring_el is not None else ""
    else:
        return None

    local_code = raw_code.rsplit(":", 1)[-1].split(".", 1)[0].strip().lower()
    if local_code in ("server", "receiver"):
        retryable = True
    elif local_code in (
        "client",
        "sender",
        "versionmismatch",
        "mustunderstand",
        "dataencodingunknown",
    ):
        retryable = False
    else:
        retryable = bool(status_code is not None and status_code >= 500)

    return SoapFaultError(
        fault_code=raw_code or "Unknown",
        fault_string=fault_string or "SOAP Fault returned by endpoint",
        soap_version=soap_version,
        subcode=subcode,
        detail=detail_text[:512],
        retryable=retryable,
        status_code=status_code,
    )


def raise_for_soap_fault(
    payload: Union[bytes, str],
    *,
    status_code: Optional[int] = None,
) -> None:
    """Inspects an XML response body and raises ``SoapFaultError`` if it contains a SOAP Fault."""
    fault = parse_soap_fault(payload, status_code=status_code)
    if fault is not None:
        raise fault


@dataclass(frozen=True)
class ErrorClassification:
    disposition: FaultDisposition
    retryable: bool
    trip_circuit: bool
    error_class: str
    status_code: Optional[int] = None
    retry_after_secs: Optional[float] = None
    reason: str = ""


def _extract_headers_ci(exc: BaseException) -> Dict[str, str]:
    raw_headers = getattr(exc, "headers", None)
    if raw_headers is None:
        resp = getattr(exc, "response", None)
        if resp is not None:
            raw_headers = getattr(resp, "headers", None)
    if raw_headers is None:
        return {}
    if isinstance(raw_headers, Mapping):
        return {str(k).lower(): str(v) for k, v in raw_headers.items()}
    if hasattr(raw_headers, "items"):
        return {str(k).lower(): str(v) for k, v in raw_headers.items()}
    return {}


def _extract_body_bytes(exc: BaseException) -> Optional[bytes]:
    for attr in ("body", "response_body", "raw_body"):
        val = getattr(exc, attr, None)
        if isinstance(val, (bytes, bytearray)):
            return bytes(val)
        if isinstance(val, str) and val:
            return val.encode("utf-8", errors="replace")
    resp = getattr(exc, "response", None)
    if resp is not None:
        content = getattr(resp, "content", None)
        if isinstance(content, (bytes, bytearray)):
            return bytes(content)
        text = getattr(resp, "text", None)
        if isinstance(text, str) and text:
            return text.encode("utf-8", errors="replace")
    if isinstance(exc, urllib.error.HTTPError) and exc.fp is not None:
        try:
            pos = exc.fp.tell()
            data = exc.fp.read()
            exc.fp.seek(pos)
            if isinstance(data, (bytes, bytearray)) and data:
                return bytes(data)
        except Exception:
            pass
    return None


def classify_enterprise_error(
    exc: BaseException,
    *,
    now_utc: Optional[datetime] = None,
    max_retry_after_secs: float = 120.0,
    trip_on_permanent: bool = False,
) -> ErrorClassification:
    """Classifies HTTP, SOAP, network, ERP, and Office 365 exceptions deterministically."""
    if isinstance(exc, CircuitOpenError):
        return ErrorClassification(
            disposition=FaultDisposition.CIRCUIT_OPEN,
            retryable=True,
            trip_circuit=False,
            error_class="circuit_open",
            retry_after_secs=exc.remaining_secs,
            reason=str(exc),
        )

    if isinstance(exc, SoapFaultError):
        if exc.retryable:
            return ErrorClassification(
                disposition=FaultDisposition.TRANSIENT,
                retryable=True,
                trip_circuit=True,
                error_class=f"soap_{exc.soap_version}_server_fault",
                status_code=exc.status_code,
                reason=str(exc),
            )
        return ErrorClassification(
            disposition=FaultDisposition.PERMANENT,
            retryable=False,
            trip_circuit=bool(trip_on_permanent),
            error_class=f"soap_{exc.soap_version}_client_fault",
            status_code=exc.status_code,
            reason=str(exc),
        )

    headers = _extract_headers_ci(exc)
    explicit_ra = getattr(exc, "retry_after_secs", None)
    retry_after = parse_retry_after_secs(
        explicit_ra if explicit_ra is not None else headers.get("retry-after"),
        now_utc=now_utc,
        max_retry_after_secs=max_retry_after_secs,
    )

    status_code: Optional[int] = None
    if isinstance(exc, urllib.error.HTTPError):
        status_code = int(exc.code)
    else:
        raw_sc = getattr(exc, "status_code", None)
        if raw_sc is None:
            resp = getattr(exc, "response", None)
            if resp is not None:
                raw_sc = getattr(resp, "status_code", None)
        if isinstance(raw_sc, int):
            status_code = raw_sc

    body_bytes = _extract_body_bytes(exc)
    if body_bytes is not None:
        soap_fault = parse_soap_fault(body_bytes, status_code=status_code)
        if soap_fault is not None:
            return classify_enterprise_error(
                soap_fault,
                now_utc=now_utc,
                max_retry_after_secs=max_retry_after_secs,
                trip_on_permanent=trip_on_permanent,
            )

    if status_code == 429:
        return ErrorClassification(
            disposition=FaultDisposition.RATE_LIMITED,
            retryable=True,
            trip_circuit=True,
            error_class="http_429_rate_limit",
            status_code=429,
            retry_after_secs=retry_after,
            reason=str(exc),
        )

    if status_code is not None:
        if status_code in TRANSIENT_HTTP_STATUSES or status_code >= 500:
            return ErrorClassification(
                disposition=FaultDisposition.TRANSIENT,
                retryable=True,
                trip_circuit=True,
                error_class=f"http_{status_code}_transient",
                status_code=status_code,
                retry_after_secs=retry_after,
                reason=str(exc),
            )
        if status_code in PERMANENT_HTTP_STATUSES or (400 <= status_code < 500):
            return ErrorClassification(
                disposition=FaultDisposition.PERMANENT,
                retryable=False,
                trip_circuit=bool(trip_on_permanent),
                error_class=f"http_{status_code}_permanent",
                status_code=status_code,
                reason=str(exc),
            )

    if hasattr(exc, "retryable"):
        is_ret = bool(getattr(exc, "retryable"))
        if is_ret:
            return ErrorClassification(
                disposition=FaultDisposition.TRANSIENT,
                retryable=True,
                trip_circuit=True,
                error_class=f"typed_transient:{type(exc).__name__}",
                status_code=status_code,
                retry_after_secs=retry_after,
                reason=str(exc),
            )
        return ErrorClassification(
            disposition=FaultDisposition.PERMANENT,
            retryable=False,
            trip_circuit=bool(trip_on_permanent),
            error_class=f"typed_permanent:{type(exc).__name__}",
            status_code=status_code,
            reason=str(exc),
        )

    if isinstance(
        exc,
        (
            TimeoutError,
            asyncio.TimeoutError,
            ConnectionError,
            socket.timeout,
            socket.gaierror,
            OSError,
            http.client.HTTPException,
            urllib.error.URLError,
        ),
    ) or type(exc).__name__ in ("GraphNetworkDropoutError", "ErpTransportError", "ErpRateLimitError"):
        return ErrorClassification(
            disposition=FaultDisposition.TRANSIENT,
            retryable=True,
            trip_circuit=True,
            error_class=f"network:{type(exc).__name__}",
            retry_after_secs=retry_after,
            reason=str(exc),
        )

    if isinstance(exc, (ValueError, TypeError, KeyError, LookupError, ArithmeticError)) or type(
        exc
    ).__name__ in ("SandboxSecurityError", "GraphConflictError", "ErpValidationError", "ErpAuthError"):
        return ErrorClassification(
            disposition=FaultDisposition.PERMANENT,
            retryable=False,
            trip_circuit=bool(trip_on_permanent),
            error_class=f"permanent:{type(exc).__name__}",
            reason=str(exc),
        )

    msg_low = str(exc).lower()
    if "429" in msg_low or "too many requests" in msg_low or "rate limit" in msg_low:
        return ErrorClassification(
            disposition=FaultDisposition.RATE_LIMITED,
            retryable=True,
            trip_circuit=True,
            error_class="inferred_rate_limit",
            status_code=429,
            retry_after_secs=retry_after,
            reason=str(exc),
        )
    return ErrorClassification(
        disposition=FaultDisposition.TRANSIENT,
        retryable=True,
        trip_circuit=True,
        error_class=f"transient:{type(exc).__name__}",
        retry_after_secs=retry_after,
        reason=str(exc),
    )


@dataclass(frozen=True)
class BackoffConfig:
    max_attempts: int = 4
    base_delay_secs: float = 0.05
    max_delay_secs: float = 30.0
    multiplier: float = 2.0
    max_retry_after_secs: float = 120.0
    retry_after_jitter_ratio: float = 0.10


def compute_full_jitter_backoff_secs(
    attempt: int,
    config: BackoffConfig,
    *,
    retry_after_secs: Optional[float] = None,
    rng: Optional[random.Random] = None,
) -> float:
    """Computes bounded exponential backoff with AWS full jitter."""
    eff_attempt = max(1, int(attempt))
    eff_base = max(0.001, float(config.base_delay_secs))
    eff_cap = max(eff_base, float(config.max_delay_secs))
    eff_mult = max(1.0, float(config.multiplier))

    raw_ceiling = eff_base * (eff_mult ** (eff_attempt - 1))
    ceiling = min(eff_cap, raw_ceiling)

    rand_unit = rng.random() if rng is not None else random.random()
    full_jitter_delay = rand_unit * ceiling

    if retry_after_secs is not None and math.isfinite(retry_after_secs) and retry_after_secs > 0.0:
        spread = retry_after_secs * max(0.0, float(config.retry_after_jitter_ratio)) * rand_unit
        ra_delay = min(float(config.max_retry_after_secs), retry_after_secs + spread)
        return max(full_jitter_delay, ra_delay)

    return full_jitter_delay


@dataclass(frozen=True)
class CircuitBreakerConfig:
    failure_threshold: int = 3
    recovery_timeout_secs: float = 10.0
    half_open_max_calls: int = 1
    half_open_success_threshold: int = 1
    trip_on_permanent: bool = False


@dataclass(frozen=True)
class CircuitPermit:
    target: str
    acquired_state: CircuitState
    is_half_open_probe: bool


class EndpointCircuitBreaker:
    """Thread-safe per-endpoint circuit breaker with gated ``HALF_OPEN`` probes."""

    def __init__(
        self,
        target: str,
        config: Optional[CircuitBreakerConfig] = None,
        *,
        clock: Callable[[], float] = time.monotonic,
        on_state_change: Optional[Callable[[str, CircuitState, CircuitState, str], None]] = None,
    ) -> None:
        self.target = target
        self.config = config or CircuitBreakerConfig()
        self._clock = clock
        self._on_state_change = on_state_change
        self._lock = threading.RLock()

        self._state = CircuitState.CLOSED
        self._consecutive_failures = 0
        self._opened_at: Optional[float] = None
        self._half_open_inflight = 0
        self._half_open_successes = 0
        self._last_error: Optional[str] = None

        self._total_trips = 0
        self._total_successes = 0
        self._total_failures = 0
        self._total_rejected = 0

    @property
    def state(self) -> CircuitState:
        with self._lock:
            return self._state

    def _transition_locked(self, new_state: CircuitState, reason: str) -> None:
        old_state = self._state
        if old_state == new_state:
            return
        self._state = new_state
        if self._on_state_change is not None:
            try:
                self._on_state_change(self.target, old_state, new_state, reason)
            except Exception:
                pass

    def acquire(self) -> CircuitPermit:
        with self._lock:
            if self._state == CircuitState.CLOSED:
                return CircuitPermit(
                    target=self.target,
                    acquired_state=CircuitState.CLOSED,
                    is_half_open_probe=False,
                )

            if self._state == CircuitState.OPEN:
                now = self._clock()
                elapsed = (now - self._opened_at) if self._opened_at is not None else 0.0
                if elapsed >= self.config.recovery_timeout_secs:
                    self._half_open_inflight = 1
                    self._half_open_successes = 0
                    self._transition_locked(CircuitState.HALF_OPEN, "recovery_timeout_elapsed")
                    return CircuitPermit(
                        target=self.target,
                        acquired_state=CircuitState.HALF_OPEN,
                        is_half_open_probe=True,
                    )
                self._total_rejected += 1
                remaining = max(0.0, self.config.recovery_timeout_secs - elapsed)
                raise CircuitOpenError(
                    self.target,
                    state=CircuitState.OPEN,
                    remaining_secs=remaining,
                    last_error=self._last_error,
                )

            if self._half_open_inflight < max(1, int(self.config.half_open_max_calls)):
                self._half_open_inflight += 1
                return CircuitPermit(
                    target=self.target,
                    acquired_state=CircuitState.HALF_OPEN,
                    is_half_open_probe=True,
                )

            self._total_rejected += 1
            raise CircuitOpenError(
                self.target,
                state=CircuitState.HALF_OPEN,
                remaining_secs=0.0,
                last_error="half_open_probe_in_flight",
            )

    def record_success(self, permit: Optional[CircuitPermit] = None) -> CircuitState:
        with self._lock:
            self._total_successes += 1
            if permit is not None and permit.is_half_open_probe:
                self._half_open_inflight = max(0, self._half_open_inflight - 1)

            if self._state == CircuitState.HALF_OPEN:
                self._half_open_successes += 1
                if self._half_open_successes >= max(1, int(self.config.half_open_success_threshold)):
                    self._consecutive_failures = 0
                    self._opened_at = None
                    self._half_open_successes = 0
                    self._half_open_inflight = 0
                    self._last_error = None
                    self._transition_locked(CircuitState.CLOSED, "half_open_probe_succeeded")
            elif self._state == CircuitState.CLOSED:
                self._consecutive_failures = 0
                self._last_error = None
            return self._state

    def record_failure(self, error: str, permit: Optional[CircuitPermit] = None) -> CircuitState:
        with self._lock:
            self._total_failures += 1
            self._consecutive_failures += 1
            self._last_error = str(error)[:512]
            if permit is not None and permit.is_half_open_probe:
                self._half_open_inflight = max(0, self._half_open_inflight - 1)

            if self._state == CircuitState.HALF_OPEN or (
                self._consecutive_failures >= max(1, int(self.config.failure_threshold))
            ):
                if self._state != CircuitState.OPEN:
                    self._total_trips += 1
                self._opened_at = self._clock()
                self._half_open_successes = 0
                self._half_open_inflight = 0
                self._transition_locked(CircuitState.OPEN, self._last_error)
            return self._state

    def release_probe_without_outcome(self, permit: Optional[CircuitPermit]) -> CircuitState:
        with self._lock:
            if permit is not None and permit.is_half_open_probe:
                self._half_open_inflight = max(0, self._half_open_inflight - 1)
            return self._state

    def reset(self) -> CircuitState:
        with self._lock:
            self._consecutive_failures = 0
            self._opened_at = None
            self._half_open_inflight = 0
            self._half_open_successes = 0
            self._last_error = None
            self._transition_locked(CircuitState.CLOSED, "manual_reset")
            return self._state

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "target": self.target,
                "state": self._state.value,
                "consecutive_failures": self._consecutive_failures,
                "half_open_inflight": self._half_open_inflight,
                "half_open_successes": self._half_open_successes,
                "total_trips": self._total_trips,
                "total_successes": self._total_successes,
                "total_failures": self._total_failures,
                "total_rejected": self._total_rejected,
                "last_error": self._last_error,
            }


class EndpointCircuitBreakerRegistry:
    """Thread-safe registry managing isolated ``EndpointCircuitBreaker`` instances per target."""

    def __init__(
        self,
        *,
        default_config: Optional[CircuitBreakerConfig] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._default_config = default_config or CircuitBreakerConfig()
        self._clock = clock
        self._lock = threading.RLock()
        self._breakers: Dict[str, EndpointCircuitBreaker] = {}

    @staticmethod
    def make_key(provider: str, endpoint: str) -> str:
        p = (provider or "enterprise").strip().lower()
        ep = (endpoint or "default").strip().lower()
        return f"{p}:{ep}"

    def get(
        self,
        provider: str,
        endpoint: str,
        *,
        config: Optional[CircuitBreakerConfig] = None,
        clock: Optional[Callable[[], float]] = None,
        on_state_change: Optional[Callable[[str, CircuitState, CircuitState, str], None]] = None,
    ) -> EndpointCircuitBreaker:
        key = self.make_key(provider, endpoint)
        with self._lock:
            existing = self._breakers.get(key)
            if existing is not None:
                return existing
            breaker = EndpointCircuitBreaker(
                target=key,
                config=config or self._default_config,
                clock=clock or self._clock,
                on_state_change=on_state_change,
            )
            self._breakers[key] = breaker
            return breaker

    def snapshot_all(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return {k: cb.snapshot() for k, cb in self._breakers.items()}

    def reset(self, provider: Optional[str] = None, endpoint: Optional[str] = None) -> None:
        with self._lock:
            if provider is None:
                self._breakers.clear()
            elif endpoint is not None:
                self._breakers.pop(self.make_key(provider, endpoint), None)
            else:
                prefix = f"{provider.strip().lower()}:"
                for k in [k for k in self._breakers if k.startswith(prefix)]:
                    self._breakers.pop(k, None)


_GLOBAL_REGISTRY = EndpointCircuitBreakerRegistry()


def get_global_circuit_registry() -> EndpointCircuitBreakerRegistry:
    return _GLOBAL_REGISTRY


@dataclass
class ResilienceSpanReceipt:
    event_id: str
    event_type: str
    provider: str
    endpoint: str
    operation: str
    trace_id: str
    span_id: str
    parent_span_id: Optional[str]
    traceparent: str
    status_ok: bool
    outcome: str
    attempts: int
    duration_ms: float
    backoff_total_ms: float
    circuit_state: str
    error_class: Optional[str] = None
    error_message: Optional[str] = None
    status_code: Optional[int] = None
    retry_after_secs: Optional[float] = None
    queued_offline: bool = False
    dead_lettered: bool = False
    outbox_op_id: Optional[str] = None
    idempotency_key: Optional[str] = None
    timestamp_iso: str = ""
    timestamp_unix_ms: int = 0
    timestamp_unix_nano: int = 0
    attributes: Dict[str, Any] = field(default_factory=dict)

    def to_otel_dict(self) -> Dict[str, Any]:
        severity = (
            "INFO"
            if self.status_ok
            else ("WARN" if (self.queued_offline or self.outcome == "circuit_open") else "CRITICAL")
        )
        attrs = {
            "erp.provider": self.provider,
            "erp.endpoint": self.endpoint,
            "erp.operation": self.operation,
            "resilience.outcome": self.outcome,
            "resilience.attempts": self.attempts,
            "resilience.duration_ms": round(self.duration_ms, 3),
            "resilience.backoff_total_ms": round(self.backoff_total_ms, 3),
            "resilience.circuit_state": self.circuit_state,
            "resilience.status_ok": self.status_ok,
            "resilience.queued_offline": self.queued_offline,
            "resilience.dead_lettered": self.dead_lettered,
            **({"resilience.error_class": self.error_class} if self.error_class else {}),
            **({"resilience.error_message": self.error_message} if self.error_message else {}),
            **({"http.status_code": self.status_code} if self.status_code is not None else {}),
            **(
                {"http.retry_after_secs": round(self.retry_after_secs, 3)}
                if self.retry_after_secs is not None
                else {}
            ),
            **({"outbox.op_id": self.outbox_op_id} if self.outbox_op_id else {}),
            **({"erp.idempotency_key": self.idempotency_key} if self.idempotency_key else {}),
            **self.attributes,
        }
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "tenant_id": "enterprise",
            "node_id": socket.gethostname(),
            "severity": severity,
            "timestamp_iso": self.timestamp_iso,
            "timestamp_unix_ms": self.timestamp_unix_ms,
            "timestamp_unix_nano": self.timestamp_unix_nano,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "traceparent": self.traceparent,
            "summary": (
                f"Resilience [{self.provider}:{self.endpoint}/{self.operation}] "
                f"outcome={self.outcome} attempts={self.attempts} "
                f"circuit={self.circuit_state} dur={self.duration_ms:.2f}ms"
            ),
            "attributes": attrs,
        }


class OtelSinkBridge:
    """Emits OTel span receipts & metrics to Hagibis's OTel JSONL sink or an injected daemon/hook."""

    def __init__(
        self,
        *,
        jsonl_sink: Optional[Union[Path, str]] = None,
        otel_daemon: Optional[Any] = None,
        on_span: Optional[Callable[[ResilienceSpanReceipt], None]] = None,
        enable_default_home_sink: bool = False,
    ) -> None:
        self._lock = threading.Lock()
        self.otel_daemon = otel_daemon
        self.on_span = on_span
        if jsonl_sink is not None:
            self.jsonl_sink: Optional[Path] = Path(jsonl_sink)
        else:
            env_sink = os.environ.get("HGB_OTEL_SINK", "").strip()
            if env_sink:
                self.jsonl_sink = Path(env_sink)
            elif enable_default_home_sink:
                self.jsonl_sink = Path.home() / ".hgb" / "otel_sinks" / "enterprise_resilience.jsonl"
            else:
                self.jsonl_sink = None
        self.emitted_receipts: List[ResilienceSpanReceipt] = []
        self._metrics: Dict[str, float] = {
            "calls_total": 0.0,
            "success_total": 0.0,
            "failure_total": 0.0,
            "retries_total": 0.0,
            "circuit_open_rejects_total": 0.0,
            "outbox_spooled_total": 0.0,
            "dlq_quarantined_total": 0.0,
            "latency_ms_sum": 0.0,
        }

    def emit(self, receipt: ResilienceSpanReceipt) -> Dict[str, Any]:
        record = receipt.to_otel_dict()
        with self._lock:
            self.emitted_receipts.append(receipt)
            self._metrics["calls_total"] += 1.0
            self._metrics["latency_ms_sum"] += receipt.duration_ms
            if receipt.status_ok:
                self._metrics["success_total"] += 1.0
            else:
                self._metrics["failure_total"] += 1.0
            if receipt.attempts > 1:
                self._metrics["retries_total"] += float(receipt.attempts - 1)
            if receipt.outcome == "circuit_open":
                self._metrics["circuit_open_rejects_total"] += 1.0
            if receipt.queued_offline:
                self._metrics["outbox_spooled_total"] += 1.0
            if receipt.dead_lettered:
                self._metrics["dlq_quarantined_total"] += 1.0

            if self.jsonl_sink is not None:
                self.jsonl_sink.parent.mkdir(parents=True, exist_ok=True)
                with self.jsonl_sink.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")
                    fh.flush()

        if self.otel_daemon is not None and hasattr(self.otel_daemon, "emit_erp_span"):
            try:
                self.otel_daemon.emit_erp_span(
                    provider=receipt.provider,
                    protocol=receipt.endpoint,
                    operation=receipt.operation,
                    entity_id=receipt.idempotency_key or receipt.operation,
                    idempotency_key=receipt.idempotency_key or "",
                    duration_ms=receipt.duration_ms,
                    circuit_state=receipt.circuit_state,
                    queued_offline=receipt.queued_offline,
                    throttled=(receipt.error_class == "http_429_rate_limit"),
                    status_ok=receipt.status_ok,
                    traceparent=receipt.traceparent,
                    error_message=receipt.error_message,
                    extra_attributes={
                        "resilience.outcome": receipt.outcome,
                        "resilience.attempts": receipt.attempts,
                        "resilience.dead_lettered": receipt.dead_lettered,
                        **({"resilience.error_class": receipt.error_class} if receipt.error_class else {}),
                    },
                )
            except Exception:
                pass

        if self.on_span is not None:
            try:
                self.on_span(receipt)
            except Exception:
                pass

        return record

    def metrics_snapshot(self) -> Dict[str, float]:
        with self._lock:
            return dict(self._metrics)


@dataclass(frozen=True)
class OutboxSpoolSpec:
    idempotency_key: str
    entity_id: str
    payload: Dict[str, Any]
    channel: Optional[str] = None
    operation: Optional[str] = None
    max_attempts: Optional[int] = None


class EnterpriseResilienceGuard:
    """Dual-mode enterprise resilience guard (sync/async context manager + retry runner)."""

    def __init__(
        self,
        provider: str,
        endpoint: str,
        *,
        operation: str = "call",
        backoff: Optional[BackoffConfig] = None,
        circuit_config: Optional[CircuitBreakerConfig] = None,
        circuit_registry: Optional[EndpointCircuitBreakerRegistry] = None,
        otel_sink: Optional[Union[OtelSinkBridge, Path, str, Any]] = None,
        outbox: Optional["PersistentTransactionalOutbox"] = None,
        spool_spec: Optional[OutboxSpoolSpec] = None,
        parent_traceparent: Optional[str] = None,
        event_type: str = "erp_integration_event",
        clock: Callable[[], float] = time.monotonic,
        now_utc_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
        sleep_fn: Callable[[float], None] = time.sleep,
        async_sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
        rng: Optional[random.Random] = None,
        inspect_soap_response: bool = True,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> None:
        self.provider = provider.strip().lower()
        self.endpoint = endpoint.strip()
        self.operation = operation.strip()
        self.backoff = backoff or BackoffConfig()
        self.circuit_config = circuit_config or CircuitBreakerConfig()
        self.registry = circuit_registry or get_global_circuit_registry()
        self.breaker = self.registry.get(
            self.provider,
            self.endpoint,
            config=self.circuit_config,
            clock=clock,
        )
        self.outbox = outbox
        self.spool_spec = spool_spec
        self.parent_traceparent = parent_traceparent
        self.event_type = event_type
        self._clock = clock
        self._now_utc_fn = now_utc_fn
        self._sleep_fn = sleep_fn
        self._async_sleep_fn = async_sleep_fn
        self._rng = rng
        self.inspect_soap_response = bool(inspect_soap_response)
        self.extra_attributes = dict(extra_attributes or {})

        if isinstance(otel_sink, OtelSinkBridge):
            self.otel_bridge = otel_sink
        elif isinstance(otel_sink, (Path, str)):
            self.otel_bridge = OtelSinkBridge(jsonl_sink=Path(otel_sink))
        elif otel_sink is not None:
            self.otel_bridge = OtelSinkBridge(otel_daemon=otel_sink)
        else:
            self.otel_bridge = OtelSinkBridge()

        tp, tid, sid, psid = derive_trace_context(parent_traceparent)
        self.traceparent = tp
        self.trace_id = tid
        self.span_id = sid
        self.parent_span_id = psid

        self.attempts = 0
        self.backoff_total_ms = 0.0
        self.last_receipt: Optional[ResilienceSpanReceipt] = None
        self.last_classification: Optional[ErrorClassification] = None
        self._active_permit: Optional[CircuitPermit] = None
        self._enter_t0: float = 0.0

    @property
    def circuit_state(self) -> CircuitState:
        return self.breaker.state

    def _build_receipt(
        self,
        *,
        status_ok: bool,
        outcome: str,
        attempts: int,
        duration_ms: float,
        backoff_total_ms: float,
        classification: Optional[ErrorClassification] = None,
        queued_offline: bool = False,
        dead_lettered: bool = False,
        outbox_op_id: Optional[str] = None,
    ) -> ResilienceSpanReceipt:
        now_ns = time.time_ns()
        now_ms = now_ns // 1_000_000
        iso = datetime.fromtimestamp(now_ns / 1_000_000_000, tz=timezone.utc).isoformat()
        receipt = ResilienceSpanReceipt(
            event_id=str(uuid.uuid4()),
            event_type=self.event_type,
            provider=self.provider,
            endpoint=self.endpoint,
            operation=self.operation,
            trace_id=self.trace_id,
            span_id=self.span_id,
            parent_span_id=self.parent_span_id,
            traceparent=self.traceparent,
            status_ok=status_ok,
            outcome=outcome,
            attempts=attempts,
            duration_ms=duration_ms,
            backoff_total_ms=backoff_total_ms,
            circuit_state=self.breaker.state.value,
            error_class=classification.error_class if classification else None,
            error_message=classification.reason[:512] if classification else None,
            status_code=classification.status_code if classification else None,
            retry_after_secs=classification.retry_after_secs if classification else None,
            queued_offline=queued_offline,
            dead_lettered=dead_lettered,
            outbox_op_id=outbox_op_id,
            idempotency_key=self.spool_spec.idempotency_key if self.spool_spec else None,
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            attributes=dict(self.extra_attributes),
        )
        self.last_receipt = receipt
        self.otel_bridge.emit(receipt)
        return receipt

    def _spool_failure_to_outbox(
        self,
        classification: ErrorClassification,
        spool_spec: Optional[OutboxSpoolSpec],
    ) -> Tuple[bool, bool, Optional[str]]:
        if self.outbox is None or spool_spec is None:
            return False, False, None
        chan = spool_spec.channel or self.provider
        op_name = spool_spec.operation or self.operation
        if classification.disposition == FaultDisposition.PERMANENT:
            rec = self.outbox.quarantine_poisoned_payload(
                idempotency_key=spool_spec.idempotency_key,
                channel=chan,
                operation=op_name,
                entity_id=spool_spec.entity_id,
                payload=spool_spec.payload,
                error=f"[{classification.error_class}] {classification.reason}",
            )
            return False, True, rec.op_id

        next_attempt_at_ms = 0
        if classification.retry_after_secs and classification.retry_after_secs > 0.0:
            next_attempt_at_ms = (time.time_ns() // 1_000_000) + int(
                round(classification.retry_after_secs * 1000.0)
            )
        enqueue_kwargs: Dict[str, Any] = {
            "max_attempts": spool_spec.max_attempts,
            "next_attempt_at_ms": next_attempt_at_ms,
        }
        if "traceparent" in inspect.signature(self.outbox.enqueue).parameters:
            enqueue_kwargs["traceparent"] = self.traceparent
        rec = self.outbox.enqueue(
            idempotency_key=spool_spec.idempotency_key,
            channel=chan,
            operation=op_name,
            entity_id=spool_spec.entity_id,
            payload=spool_spec.payload,
            reason=f"[{classification.error_class}] {classification.reason}",
            **enqueue_kwargs,
        )
        return True, False, rec.op_id

    def _inspect_result_for_soap_fault(self, result: Any) -> Any:
        if not self.inspect_soap_response:
            return result
        if isinstance(result, (bytes, bytearray, str)):
            raise_for_soap_fault(result)
        elif isinstance(result, dict) and isinstance(result.get("raw_text"), str):
            raise_for_soap_fault(result["raw_text"])
        return result

    def _handle_attempt_exception(
        self,
        exc: BaseException,
        permit: Optional[CircuitPermit],
        *,
        attempt: int,
        max_attempts: int,
        t0: float,
        spool_spec: Optional[OutboxSpoolSpec],
    ) -> Tuple[bool, float, ErrorClassification]:
        """Handles a single attempt exception; returns ``(should_retry, sleep_secs, classification)``."""
        cls = classify_enterprise_error(
            exc,
            now_utc=self._now_utc_fn(),
            max_retry_after_secs=self.backoff.max_retry_after_secs,
            trip_on_permanent=self.circuit_config.trip_on_permanent,
        )
        self.last_classification = cls
        if cls.trip_circuit:
            self.breaker.record_failure(f"[{cls.error_class}] {cls.reason}", permit)
        else:
            self.breaker.release_probe_without_outcome(permit)

        if cls.retryable and attempt < max_attempts:
            delay_s = compute_full_jitter_backoff_secs(
                attempt,
                self.backoff,
                retry_after_secs=cls.retry_after_secs,
                rng=self._rng,
            )
            self.backoff_total_ms += delay_s * 1000.0
            return True, delay_s, cls

        queued, dlq, op_id = self._spool_failure_to_outbox(cls, spool_spec)
        outcome = (
            "dead_lettered"
            if dlq
            else ("queued_offline" if queued else ("permanent_error" if not cls.retryable else "failed"))
        )
        self._build_receipt(
            status_ok=False,
            outcome=outcome,
            attempts=attempt,
            duration_ms=max(0.0, (self._clock() - t0) * 1000.0),
            backoff_total_ms=self.backoff_total_ms,
            classification=cls,
            queued_offline=queued,
            dead_lettered=dlq,
            outbox_op_id=op_id,
        )
        return False, 0.0, cls

    # --- Context Manager Protocol (Sync & Async) ---

    def __enter__(self) -> "EnterpriseResilienceGuard":
        self._enter_t0 = self._clock()
        self.attempts = 1
        try:
            self._active_permit = self.breaker.acquire()
        except CircuitOpenError as exc:
            cls = classify_enterprise_error(exc)
            self.last_classification = cls
            queued, dlq, op_id = self._spool_failure_to_outbox(cls, self.spool_spec)
            self._build_receipt(
                status_ok=False,
                outcome="circuit_open",
                attempts=0,
                duration_ms=max(0.0, (self._clock() - self._enter_t0) * 1000.0),
                backoff_total_ms=0.0,
                classification=cls,
                queued_offline=queued,
                dead_lettered=dlq,
                outbox_op_id=op_id,
            )
            raise
        return self

    def __exit__(self, exc_type: Any, exc: Optional[BaseException], tb: Any) -> bool:
        dur_ms = max(0.0, (self._clock() - self._enter_t0) * 1000.0)
        permit = self._active_permit
        self._active_permit = None
        if exc is None:
            self.breaker.record_success(permit)
            self._build_receipt(
                status_ok=True,
                outcome="success",
                attempts=1,
                duration_ms=dur_ms,
                backoff_total_ms=0.0,
            )
            return False
        self._handle_attempt_exception(
            exc,
            permit,
            attempt=1,
            max_attempts=1,
            t0=self._enter_t0,
            spool_spec=self.spool_spec,
        )
        return False

    async def __aenter__(self) -> "EnterpriseResilienceGuard":
        return self.__enter__()

    async def __aexit__(self, exc_type: Any, exc: Optional[BaseException], tb: Any) -> bool:
        return self.__exit__(exc_type, exc, tb)

    # --- Full Retry Execution Runners (Sync & Async) ---

    def run(
        self,
        fn: Callable[..., T],
        *args: Any,
        spool_spec: Optional[OutboxSpoolSpec] = None,
        **kwargs: Any,
    ) -> T:
        eff_spool = spool_spec if spool_spec is not None else self.spool_spec
        max_attempts = max(1, int(self.backoff.max_attempts))
        t0 = self._clock()
        self.attempts = 0
        self.backoff_total_ms = 0.0

        for attempt in range(1, max_attempts + 1):
            self.attempts = attempt
            try:
                permit = self.breaker.acquire()
            except CircuitOpenError as exc:
                cls = classify_enterprise_error(exc)
                self.last_classification = cls
                queued, dlq, op_id = self._spool_failure_to_outbox(cls, eff_spool)
                self._build_receipt(
                    status_ok=False,
                    outcome="circuit_open",
                    attempts=attempt - 1,
                    duration_ms=max(0.0, (self._clock() - t0) * 1000.0),
                    backoff_total_ms=self.backoff_total_ms,
                    classification=cls,
                    queued_offline=queued,
                    dead_lettered=dlq,
                    outbox_op_id=op_id,
                )
                raise

            try:
                result = fn(*args, **kwargs)
                self._inspect_result_for_soap_fault(result)
            except BaseException as exc:
                if not isinstance(exc, Exception):
                    self.breaker.release_probe_without_outcome(permit)
                    raise
                should_retry, delay_s, _ = self._handle_attempt_exception(
                    exc,
                    permit,
                    attempt=attempt,
                    max_attempts=max_attempts,
                    t0=t0,
                    spool_spec=eff_spool,
                )
                if should_retry:
                    if delay_s > 0.0:
                        self._sleep_fn(delay_s)
                    continue
                raise

            self.breaker.record_success(permit)
            self._build_receipt(
                status_ok=True,
                outcome="success",
                attempts=attempt,
                duration_ms=max(0.0, (self._clock() - t0) * 1000.0),
                backoff_total_ms=self.backoff_total_ms,
            )
            return result

        raise RuntimeError("Resilience retry loop exited unexpectedly")

    async def run_async(
        self,
        fn: Callable[..., Awaitable[T]],
        *args: Any,
        spool_spec: Optional[OutboxSpoolSpec] = None,
        **kwargs: Any,
    ) -> T:
        eff_spool = spool_spec if spool_spec is not None else self.spool_spec
        max_attempts = max(1, int(self.backoff.max_attempts))
        t0 = self._clock()
        self.attempts = 0
        self.backoff_total_ms = 0.0

        for attempt in range(1, max_attempts + 1):
            self.attempts = attempt
            try:
                permit = self.breaker.acquire()
            except CircuitOpenError as exc:
                cls = classify_enterprise_error(exc)
                self.last_classification = cls
                queued, dlq, op_id = self._spool_failure_to_outbox(cls, eff_spool)
                self._build_receipt(
                    status_ok=False,
                    outcome="circuit_open",
                    attempts=attempt - 1,
                    duration_ms=max(0.0, (self._clock() - t0) * 1000.0),
                    backoff_total_ms=self.backoff_total_ms,
                    classification=cls,
                    queued_offline=queued,
                    dead_lettered=dlq,
                    outbox_op_id=op_id,
                )
                raise

            try:
                result = await fn(*args, **kwargs)
                self._inspect_result_for_soap_fault(result)
            except BaseException as exc:
                if not isinstance(exc, Exception):
                    self.breaker.release_probe_without_outcome(permit)
                    raise
                should_retry, delay_s, _ = self._handle_attempt_exception(
                    exc,
                    permit,
                    attempt=attempt,
                    max_attempts=max_attempts,
                    t0=t0,
                    spool_spec=eff_spool,
                )
                if should_retry:
                    if delay_s > 0.0:
                        await self._async_sleep_fn(delay_s)
                    continue
                raise

            self.breaker.record_success(permit)
            self._build_receipt(
                status_ok=True,
                outcome="success",
                attempts=attempt,
                duration_ms=max(0.0, (self._clock() - t0) * 1000.0),
                backoff_total_ms=self.backoff_total_ms,
            )
            return result

        raise RuntimeError("Async resilience retry loop exited unexpectedly")


def resilient_enterprise_call(
    provider: str,
    endpoint: str,
    *,
    operation: Optional[str] = None,
    backoff: Optional[BackoffConfig] = None,
    circuit_config: Optional[CircuitBreakerConfig] = None,
    circuit_registry: Optional[EndpointCircuitBreakerRegistry] = None,
    otel_sink: Optional[Union[OtelSinkBridge, Path, str, Any]] = None,
    outbox: Optional["PersistentTransactionalOutbox"] = None,
    spool_factory: Optional[Callable[..., OutboxSpoolSpec]] = None,
    event_type: str = "erp_integration_event",
    clock: Callable[[], float] = time.monotonic,
    now_utc_fn: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    sleep_fn: Callable[[float], None] = time.sleep,
    async_sleep_fn: Callable[[float], Awaitable[None]] = asyncio.sleep,
    rng: Optional[random.Random] = None,
    inspect_soap_response: bool = True,
    inject_traceparent: bool = False,
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Decorator wrapping sync or async enterprise calls with retry, full jitter, circuit breaking & OTel."""

    def _decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        op_name = operation or fn.__name__

        def _make_guard(parent_tp: Optional[str], args: Tuple[Any, ...], kwargs: Dict[str, Any]) -> Tuple[EnterpriseResilienceGuard, Optional[OutboxSpoolSpec]]:
            spool = spool_factory(*args, **kwargs) if spool_factory is not None else None
            guard = EnterpriseResilienceGuard(
                provider,
                endpoint,
                operation=op_name,
                backoff=backoff,
                circuit_config=circuit_config,
                circuit_registry=circuit_registry,
                otel_sink=otel_sink,
                outbox=outbox,
                spool_spec=spool,
                parent_traceparent=parent_tp,
                event_type=event_type,
                clock=clock,
                now_utc_fn=now_utc_fn,
                sleep_fn=sleep_fn,
                async_sleep_fn=async_sleep_fn,
                rng=rng,
                inspect_soap_response=inspect_soap_response,
            )
            return guard, spool

        if inspect.iscoroutinefunction(fn):

            @functools.wraps(fn)
            async def _async_wrapper(*args: Any, **kwargs: Any) -> Any:
                parent_tp = kwargs.pop("_parent_traceparent", None)
                guard, spool = _make_guard(parent_tp, args, kwargs)
                call_kwargs = dict(kwargs)
                if inject_traceparent:
                    call_kwargs.setdefault("traceparent", guard.traceparent)
                return await guard.run_async(fn, *args, spool_spec=spool, **call_kwargs)

            return _async_wrapper

        @functools.wraps(fn)
        def _sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            parent_tp = kwargs.pop("_parent_traceparent", None)
            guard, spool = _make_guard(parent_tp, args, kwargs)
            call_kwargs = dict(kwargs)
            if inject_traceparent:
                call_kwargs.setdefault("traceparent", guard.traceparent)
            return guard.run(fn, *args, spool_spec=spool, **call_kwargs)

        return _sync_wrapper

    return _decorator
