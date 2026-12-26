#!/usr/bin/env python3
"""Shared resilience, W3C tracing, HMAC signing, HTTP keep-alive pool, and Mojo C-ABI bridge.

Centralizes reusable infrastructure shared across Oracle APEX ORDS and MS Power Platform:
- RFC 2104 HMAC-SHA256 signing and constant-time verification
- W3C Trace Context (`traceparent`) validation and parent->child span linking
- Thread-safe HTTP/1.1 persistent keep-alive pooling (`GET`/`POST`/`PUT`)
- CLOSED / OPEN / HALF_OPEN circuit breakers and partition mode evaluation
- Dynamic FFI loader for `libhgb_mojo_power_apex.so` (Fibonacci backoff, P95 stats, partition mode)
"""

from __future__ import annotations

import ctypes
import hashlib
import hmac
import http.client
import json
import math
import os
import random
import re
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

CB_CLOSED = "CLOSED"
CB_OPEN = "OPEN"
CB_HALF_OPEN = "HALF_OPEN"

PARTITION_HEALTHY = "HEALTHY_BIDIRECTIONAL"
PARTITION_APEX_DOWN = "DEGRADED_APEX_PARTITION"
PARTITION_CLOUD_DOWN = "DEGRADED_CLOUD_PARTITION"
PARTITION_ISOLATED = "ISOLATED_LOCAL_SPOOL"

_PARTITION_CODE_TO_MODE = {
    0: PARTITION_HEALTHY,
    1: PARTITION_APEX_DOWN,
    2: PARTITION_CLOUD_DOWN,
    3: PARTITION_ISOLATED,
}

_TRACEPARENT_RE = re.compile(r"^00-([0-9a-fA-F]{32})-([0-9a-fA-F]{16})-([0-9a-fA-F]{2})$")


def compute_hmac_sha256_signature(secret: str, raw_body: bytes) -> str:
    """Computes an RFC 2104 HMAC-SHA256 signature header formatted as `sha256=<hex>`."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac_sha256_signature(secret: str, raw_body: bytes, signature_header: str) -> bool:
    """Constant-time verification of `sha256=<hex>` or bare hex HMAC-SHA256 signatures."""
    clean = signature_header.strip()
    provided_hex = clean[7:].strip().lower() if clean.lower().startswith("sha256=") else clean.lower()
    expected_hex = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest().lower()
    return hmac.compare_digest(expected_hex, provided_hex)


def derive_child_trace_context(parent_traceparent: Optional[str] = None) -> Tuple[str, str, str, Optional[str]]:
    """Generates `(traceparent, trace_id, span_id, parent_span_id)` preserving trace continuity."""
    parent_span_id: Optional[str] = None
    trace_id = uuid.uuid4().hex
    if parent_traceparent:
        match = _TRACEPARENT_RE.match(parent_traceparent.strip())
        if match and match.group(1) != "0" * 32 and match.group(2) != "0" * 16:
            trace_id = match.group(1).lower()
            parent_span_id = match.group(2).lower()
    span_id = uuid.uuid4().hex[:16]
    return f"00-{trace_id}-{span_id}-01", trace_id, span_id, parent_span_id


class MojoPowerApexKernelBridge:
    """Optional `libhgb_mojo_power_apex.so` ctypes wrapper with exact pure-Python parity fallback."""

    def __init__(self, explicit_path: Optional[Path] = None) -> None:
        self._lib: Optional[ctypes.CDLL] = None
        self.library_path: Optional[str] = None

        candidates: List[Path] = []
        if explicit_path is not None:
            candidates.append(explicit_path)
        repo_root = Path(__file__).resolve().parents[1]
        candidates.extend(
            [
                Path.home() / ".local" / "lib" / "libhgb_mojo_power_apex.so",
                Path("/var/tmp/hagibis-lexar-target/release/libhgb_mojo_power_apex.so"),
                Path("/var/tmp/hagibis-target/release/libhgb_mojo_power_apex.so"),
                Path("/home/toshiba/hagibis/target/release/libhgb_mojo_power_apex.so"),
                repo_root / "target" / "release" / "libhgb_mojo_power_apex.so",
            ]
        )

        for cand in candidates:
            if cand.is_file():
                try:
                    lib = ctypes.CDLL(str(cand))
                    lib.hgb_mojo_apex_fibonacci_backoff_ms.argtypes = [
                        ctypes.c_int32,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                    ]
                    lib.hgb_mojo_apex_fibonacci_backoff_ms.restype = ctypes.c_double

                    lib.hgb_mojo_apex_batch_latency_stats.argtypes = [
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.c_int32,
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.POINTER(ctypes.c_double),
                    ]
                    lib.hgb_mojo_apex_batch_latency_stats.restype = ctypes.c_int32

                    lib.hgb_mojo_apex_partition_health_score.argtypes = [
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                    ]
                    lib.hgb_mojo_apex_partition_health_score.restype = ctypes.c_int32
                    self._lib = lib
                    self.library_path = str(cand)
                    break
                except OSError:
                    continue

    @property
    def is_accelerated(self) -> bool:
        return self._lib is not None

    def fibonacci_backoff_ms(
        self, attempt: int, base_ms: float = 100.0, max_ms: float = 10_000.0, jitter_unit: float = 0.25
    ) -> float:
        if self._lib is not None:
            return float(
                self._lib.hgb_mojo_apex_fibonacci_backoff_ms(
                    int(attempt), float(base_ms), float(max_ms), float(jitter_unit)
                )
            )
        n = max(1, min(20, int(attempt)))
        prev, curr = 0, 1
        for _ in range(1, n):
            prev, curr = curr, prev + curr
        eff_base = max(10.0, float(base_ms))
        cap = max(eff_base, float(max_ms))
        j = max(0.0, min(1.0, float(jitter_unit)))
        return min(cap, float(curr) * eff_base * (1.0 + 0.25 * j))

    def batch_latency_stats(self, latencies_ms: Sequence[float]) -> Dict[str, Any]:
        vals = [float(v) for v in latencies_ms]
        if not vals:
            return {"count": 0, "mean_ms": 0.0, "p95_ms": 0.0, "max_ms": 0.0, "accelerated": False}
        if self._lib is not None and len(vals) <= 4096:
            c_arr = (ctypes.c_double * len(vals))(*vals)
            mean_c, p95_c, max_c = ctypes.c_double(), ctypes.c_double(), ctypes.c_double()
            rc = self._lib.hgb_mojo_apex_batch_latency_stats(
                c_arr, len(vals), ctypes.byref(mean_c), ctypes.byref(p95_c), ctypes.byref(max_c)
            )
            if rc == 0:
                return {
                    "count": len(vals),
                    "mean_ms": round(mean_c.value, 4),
                    "p95_ms": round(p95_c.value, 4),
                    "max_ms": round(max_c.value, 4),
                    "accelerated": True,
                }
        sorted_vals = sorted(vals)
        rank = (95 * (len(sorted_vals) - 1)) // 100
        return {
            "count": len(vals),
            "mean_ms": round(sum(vals) / len(vals), 4),
            "p95_ms": round(sorted_vals[rank], 4),
            "max_ms": round(sorted_vals[-1], 4),
            "accelerated": False,
        }

    def partition_mode(
        self,
        apex_fail_rate: float,
        cloud_fail_rate: float,
        temp_c: float = 50.0,
        mem_pct: float = 50.0,
    ) -> str:
        if self._lib is not None:
            code = int(
                self._lib.hgb_mojo_apex_partition_health_score(
                    float(apex_fail_rate), float(cloud_fail_rate), float(temp_c), float(mem_pct)
                )
            )
            return _PARTITION_CODE_TO_MODE.get(code, PARTITION_ISOLATED)
        if temp_c >= 78.0 or mem_pct >= 92.0:
            return PARTITION_ISOLATED
        apex_down = apex_fail_rate >= 0.5
        cloud_down = cloud_fail_rate >= 0.5
        if apex_down and cloud_down:
            return PARTITION_ISOLATED
        if apex_down:
            return PARTITION_APEX_DOWN
        if cloud_down:
            return PARTITION_CLOUD_DOWN
        return PARTITION_HEALTHY


@dataclass
class ResilienceAdaptiveProfile:
    """Dynamically tunable resilience thresholds managed by shadow chaos self-patching."""

    failure_threshold: int = 3
    recovery_timeout_secs: float = 5.0
    retry_max_attempts: int = 3
    retry_base_delay_ms: float = 50.0
    retry_max_delay_ms: float = 2000.0
    injection_guard_strict: bool = True
    patch_generation: int = 1

    @classmethod
    def from_json_file(cls, path: Path) -> "ResilienceAdaptiveProfile":
        if not path.is_file():
            return cls()
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(
            failure_threshold=max(1, int(raw.get("failure_threshold", 3))),
            recovery_timeout_secs=max(0.05, float(raw.get("recovery_timeout_secs", 5.0))),
            retry_max_attempts=max(1, int(raw.get("retry_max_attempts", 3))),
            retry_base_delay_ms=max(10.0, float(raw.get("retry_base_delay_ms", 50.0))),
            retry_max_delay_ms=max(50.0, float(raw.get("retry_max_delay_ms", 2000.0))),
            injection_guard_strict=bool(raw.get("injection_guard_strict", True)),
            patch_generation=max(1, int(raw.get("patch_generation", 1))),
        )

    def atomic_save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "failure_threshold": self.failure_threshold,
            "recovery_timeout_secs": self.recovery_timeout_secs,
            "retry_max_attempts": self.retry_max_attempts,
            "retry_base_delay_ms": self.retry_base_delay_ms,
            "retry_max_delay_ms": self.retry_max_delay_ms,
            "injection_guard_strict": self.injection_guard_strict,
            "patch_generation": self.patch_generation,
        }
        tmp = path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
        os.replace(tmp, path)


_DANGEROUS_INJECTION_RE = re.compile(
    r"(169\.254\.169\.254|100\.100\.100\.200|fd00:(?:0)?ec2:|metadata\.google\.internal|\.\./|;\s*rm\b|\|\s*sh\b|`|\$\(|[\r\n\x00])",
    re.IGNORECASE,
)


def normalize_timeout_secs(timeout_secs: float, default: float = 3.0) -> float:
    """Normalizes HTTP/IPC timeout seconds into a finite bounded range [0.1, 120.0]."""
    try:
        val = float(timeout_secs)
    except (TypeError, ValueError):
        return float(default)
    if not math.isfinite(val) or val <= 0.0:
        return float(default)
    return max(0.1, min(120.0, val))


def validate_external_target_url_or_path(target: str, strict: bool = True) -> Tuple[bool, Optional[str]]:
    """Guards connector inputs against cloud IMDS SSRF, embedded credentials, path traversal, and injection."""
    clean = (target or "").strip()
    if not clean:
        return False, "empty_target"
    if strict and _DANGEROUS_INJECTION_RE.search(clean):
        return False, "blocked_injection_or_ssrf_pattern"
    if clean.lower().startswith(("http://", "https://")):
        parsed = urlparse(clean)
        if not parsed.hostname:
            return False, "missing_url_hostname"
        if strict and (parsed.username is not None or parsed.password is not None):
            return False, "blocked_url_userinfo"
    return True, None


@dataclass
class RetryPolicy:
    max_attempts: int = 3
    base_delay_ms: float = 50.0
    max_delay_ms: float = 2000.0
    sleep_enabled: bool = True

    @classmethod
    def from_adaptive_profile(cls, profile: ResilienceAdaptiveProfile, sleep_enabled: bool = True) -> "RetryPolicy":
        return cls(
            max_attempts=profile.retry_max_attempts,
            base_delay_ms=profile.retry_base_delay_ms,
            max_delay_ms=profile.retry_max_delay_ms,
            sleep_enabled=sleep_enabled,
        )

    def delay_secs_for_attempt(
        self,
        attempt: int,
        kernel: Optional[MojoPowerApexKernelBridge] = None,
        retry_after_secs: Optional[float] = None,
    ) -> float:
        jitter = random.random()
        if kernel is not None:
            ms = kernel.fibonacci_backoff_ms(attempt, self.base_delay_ms, self.max_delay_ms, jitter)
        else:
            prev, curr = 0, 1
            for _ in range(1, max(1, min(20, attempt))):
                prev, curr = curr, prev + curr
            ms = min(self.max_delay_ms, curr * max(10.0, self.base_delay_ms) * (1.0 + 0.25 * jitter))
        delay_s = ms / 1000.0
        if retry_after_secs is not None:
            try:
                ra = float(retry_after_secs)
            except (TypeError, ValueError):
                ra = 0.0
            if math.isfinite(ra) and ra > 0.0:
                max_cap_s = max(self.max_delay_ms / 1000.0, 1.0)
                jittered_ra = min(max_cap_s, ra * (1.0 + 0.15 * jitter))
                delay_s = max(delay_s, jittered_ra)
        return max(0.0, delay_s)


class CircuitBreaker:
    """Thread-safe CLOSED / OPEN / HALF_OPEN circuit breaker with window telemetry."""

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
        self.total_successes = 0
        self.total_failures = 0

    @classmethod
    def from_adaptive_profile(
        cls, profile: ResilienceAdaptiveProfile, clock: Callable[[], float] = time.monotonic
    ) -> "CircuitBreaker":
        return cls(
            failure_threshold=profile.failure_threshold,
            recovery_timeout_secs=profile.recovery_timeout_secs,
            clock=clock,
        )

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
            self.total_successes += 1
            return self.state

    def record_failure(self, error: str) -> str:
        with self._lock:
            self.consecutive_failures += 1
            self.total_failures += 1
            self.last_error = error
            if self.state == CB_HALF_OPEN or self.consecutive_failures >= self.failure_threshold:
                if self.state != CB_OPEN:
                    self.total_trips += 1
                self.state = CB_OPEN
                self.opened_at = self._clock()
            return self.state

    def failure_ratio(self) -> float:
        with self._lock:
            if self.state == CB_OPEN:
                return 1.0
            total = self.total_successes + self.total_failures
            if total == 0:
                return 0.0
            if self.consecutive_failures > 0:
                return min(1.0, self.consecutive_failures / float(self.failure_threshold))
            return 0.0

    def reset(self) -> str:
        return self.record_success()

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "state": self.state,
                "consecutive_failures": self.consecutive_failures,
                "total_trips": self.total_trips,
                "total_successes": self.total_successes,
                "total_failures": self.total_failures,
                "last_error": self.last_error,
            }


class KeepAliveHttpPool:
    """Thread-safe persistent HTTP/1.1 keep-alive connection pool using stdlib http.client."""

    def __init__(self, scheme: str, host: str, port: int, timeout_secs: float = 3.0) -> None:
        clean_scheme = (scheme or "").strip().lower()
        if clean_scheme not in ("http", "https"):
            raise ValueError(f"Unsupported HTTP scheme: {scheme!r}")
        clean_host = (host or "").strip()
        if not clean_host or any(c in clean_host for c in "\r\n\x00"):
            raise ValueError(f"Invalid HTTP host: {host!r}")
        port_i = int(port)
        if not (1 <= port_i <= 65535):
            raise ValueError(f"Invalid TCP port: {port!r}")
        self.scheme = clean_scheme
        self.host = clean_host
        self.port = port_i
        self.timeout_secs = normalize_timeout_secs(timeout_secs, default=3.0)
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

    def request_json(
        self,
        method: str,
        path: str,
        body_bytes: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, str]:
        if any(c in path for c in "\r\n\x00"):
            raise ValueError("Rejected CR/LF control byte in HTTP request path")
        for hk, hv in (headers or {}).items():
            if any(c in str(hk) or c in str(hv) for c in "\r\n\x00"):
                raise ValueError("Rejected CR/LF control byte in HTTP header")
        with self._lock:
            last_exc: Optional[Exception] = None
            for attempt in range(2):
                reused = self._conn is not None
                if self._conn is None:
                    self._conn = self._open_conn()
                try:
                    req_headers = dict(headers or {})
                    req_headers["Connection"] = "keep-alive"
                    if body_bytes is not None:
                        req_headers["Content-Length"] = str(len(body_bytes))
                    self._conn.request(method.upper(), path, body=body_bytes, headers=req_headers)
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
            raise ConnectionError(
                f"HTTP keep-alive {method.upper()} failed ({self.host}:{self.port}{path}): {last_exc}"
            )

    def post_json(self, path: str, body_bytes: bytes, headers: Dict[str, str]) -> Tuple[int, str]:
        return self.request_json("POST", path, body_bytes=body_bytes, headers=headers)

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None


class SharedResilienceRegistry:
    """Thread-safe singleton registry unifying CircuitBreaker & RetryPolicy across integrations.

    Prevents ERP, Office 365, and Oracle APEX connectors from drifting onto separate
    ad-hoc retry/backoff loops during downstream outages or mount flaps.
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._breakers: Dict[str, CircuitBreaker] = {}
        self._policies: Dict[str, RetryPolicy] = {}

    def get_circuit_breaker(
        self,
        namespace: str,
        *,
        failure_threshold: int = 3,
        recovery_timeout_secs: float = 15.0,
    ) -> CircuitBreaker:
        key = namespace.strip().lower() or "default"
        with self._lock:
            cb = self._breakers.get(key)
            if cb is None:
                cb = CircuitBreaker(
                    failure_threshold=max(1, int(failure_threshold)),
                    recovery_timeout_secs=max(0.1, float(recovery_timeout_secs)),
                )
                self._breakers[key] = cb
            return cb

    def get_retry_policy(
        self,
        namespace: str,
        *,
        max_attempts: int = 3,
        base_delay_ms: float = 50.0,
        max_delay_ms: float = 5_000.0,
        sleep_enabled: bool = True,
    ) -> RetryPolicy:
        key = namespace.strip().lower() or "default"
        with self._lock:
            pol = self._policies.get(key)
            if pol is None:
                pol = RetryPolicy(
                    max_attempts=max(1, int(max_attempts)),
                    base_delay_ms=max(1.0, float(base_delay_ms)),
                    max_delay_ms=max(1.0, float(max_delay_ms)),
                    sleep_enabled=bool(sleep_enabled),
                )
                self._policies[key] = pol
            return pol

    def snapshot(self) -> Dict[str, str]:
        with self._lock:
            return {ns: cb.state for ns, cb in self._breakers.items()}

    def reset(self, namespace: Optional[str] = None) -> None:
        with self._lock:
            if namespace is None:
                self._breakers.clear()
                self._policies.clear()
            else:
                key = namespace.strip().lower()
                self._breakers.pop(key, None)
                self._policies.pop(key, None)


_SHARED_REGISTRY_LOCK = threading.Lock()
_SHARED_REGISTRY: Optional[SharedResilienceRegistry] = None


def get_shared_resilience_registry() -> SharedResilienceRegistry:
    """Returns the process-wide singleton `SharedResilienceRegistry`."""
    global _SHARED_REGISTRY
    if _SHARED_REGISTRY is None:
        with _SHARED_REGISTRY_LOCK:
            if _SHARED_REGISTRY is None:
                _SHARED_REGISTRY = SharedResilienceRegistry()
    return _SHARED_REGISTRY


def get_shared_circuit_breaker(
    namespace: str,
    *,
    failure_threshold: int = 3,
    recovery_timeout_secs: float = 15.0,
) -> CircuitBreaker:
    return get_shared_resilience_registry().get_circuit_breaker(
        namespace,
        failure_threshold=failure_threshold,
        recovery_timeout_secs=recovery_timeout_secs,
    )


def get_shared_retry_policy(
    namespace: str,
    *,
    max_attempts: int = 3,
    base_delay_ms: float = 50.0,
    max_delay_ms: float = 5_000.0,
    sleep_enabled: bool = True,
) -> RetryPolicy:
    return get_shared_resilience_registry().get_retry_policy(
        namespace,
        max_attempts=max_attempts,
        base_delay_ms=base_delay_ms,
        max_delay_ms=max_delay_ms,
        sleep_enabled=sleep_enabled,
    )
