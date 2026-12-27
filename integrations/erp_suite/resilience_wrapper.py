#!/usr/bin/env python3
"""ERP Resilience Wrapper combining Mojo PID Adaptive Governor, Hagibis Circuit
Breaker with Flapping/Cryptolock detection, Idempotency Hashing, Dual-Tier
`hgb-storage` (SPSC SHM/mmap ring + SQLite WAL) Offline Queue, and OTel Sinks.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.enterprise_bus import (  # noqa: E402
    EnterpriseBusEvent,
    UnifiedEnterpriseEventBus,
)
from integrations.office365.offline_resilience import SpscMmapRingSpool  # noqa: E402
from integrations.oss_office.governor_otel_connector import MojoPidGovernorClient  # noqa: E402
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.resilient_outbox import (  # noqa: E402
    OutboxRateLimiter,
    OutboxStatus,
    PersistentTransactionalOutbox,
    compute_exponential_backoff_ms,
)

# Automated per-provider token-bucket limits protecting SAP, NetSuite, Odoo & Microsoft Graph APIs
DEFAULT_PROVIDER_TOKEN_BUCKETS: Dict[str, Tuple[float, float]] = {
    "sap": (15.0, 30.0),
    "sap_s4hana": (15.0, 30.0),
    "netsuite": (10.0, 20.0),
    "oracle_netsuite": (10.0, 20.0),
    "odoo": (25.0, 50.0),
    "erpnext": (25.0, 50.0),
    "microsoft_graph": (20.0, 40.0),
    "office365": (20.0, 40.0),
    "ms_dynamics365": (20.0, 40.0),
}
from integrations.resilience import (  # noqa: E402
    CB_CLOSED,
    CB_HALF_OPEN,
    CB_OPEN,
    CircuitBreaker,
    MojoPowerApexKernelBridge,
    RetryPolicy,
    derive_child_trace_context,
)

CB_RECOVERY = "RECOVERY"
CB_PERM_CRYPTOLOCKED = "PERM_TRIPPED_CRYPTOLOCKED"


def canonical_json_bytes(payload: Any) -> bytes:
    """Encodes arbitrary JSON-serializable payloads deterministically for hashing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def compute_idempotency_key(
    provider: str,
    operation: str,
    entity_id: str,
    payload: Any,
    explicit_key: Optional[str] = None,
) -> str:
    """Computes a deterministic BLAKE2b-256 idempotency digest preventing duplicate writes."""
    if explicit_key and explicit_key.strip():
        clean = explicit_key.strip()
        if clean.startswith(("blake2b:", "sha256:")):
            return clean
        digest = hashlib.blake2b(clean.encode("utf-8"), digest_size=32).hexdigest()
        return f"blake2b:{digest}"

    envelope = {
        "provider": provider.strip().lower(),
        "operation": operation.strip().lower(),
        "entity_id": entity_id.strip(),
        "payload": payload,
    }
    digest = hashlib.blake2b(canonical_json_bytes(envelope), digest_size=32).hexdigest()
    return f"blake2b:{digest}"


def fingerprint_error(error: Exception | str) -> str:
    """Normalizes exception text into a short deterministic error fingerprint."""
    msg = f"{type(error).__name__}:{error}" if isinstance(error, Exception) else str(error)
    return hashlib.blake2b(msg.strip().encode("utf-8"), digest_size=16).hexdigest()


@dataclass
class ErpPidGovernorDecision:
    allow_execution: bool
    circuit_state: str
    pid_output: float
    throttle_delay_ms: int
    concurrency_limit: int
    mojo_accelerated: bool
    mojo_version: str
    reason: str


@dataclass
class QueuedErpOperation:
    op_id: str
    idempotency_key: str
    provider: str
    operation: str
    entity_id: str
    payload: Dict[str, Any]
    created_at_ms: int
    attempts: int = 0
    last_error: str = ""
    status: str = "PENDING"
    lease_token: str = ""
    traceparent: str = ""


@dataclass
class ErpReplayReport:
    replayed_count: int
    failed_count: int
    skipped_idempotent: int
    remaining_depth: int
    elapsed_ms: float
    last_error: str = ""


class ErpPidGovernor:
    """Routes ERP burst traffic and error spikes through `mojo/governance/pid_adaptive_governor.mojo`."""

    def __init__(
        self,
        mojo_lib_path: Optional[str] = None,
        failure_weight: float = 1.8,
        rate_limit_weight: float = 2.4,
        max_throttle_ms: int = 1500,
    ) -> None:
        self._client = MojoPidGovernorClient(lib_path=mojo_lib_path)
        self._failure_weight = float(failure_weight)
        self._rate_limit_weight = float(rate_limit_weight)
        self._max_throttle_ms = int(max_throttle_ms)
        self._last_eval = time.monotonic()
        self._lock = threading.Lock()
        self._window_outcomes: List[Tuple[bool, bool]] = []  # (is_ok, is_429)

    @property
    def is_accelerated(self) -> bool:
        return self._client.is_accelerated

    def reset(self) -> None:
        with self._lock:
            self._window_outcomes.clear()
            self._client.reset()

    def record_outcome(self, ok: bool, rate_limited: bool = False) -> None:
        with self._lock:
            self._window_outcomes.append((bool(ok), bool(rate_limited)))
            if len(self._window_outcomes) > 32:
                self._window_outcomes = self._window_outcomes[-32:]

    def window_rates(self) -> Tuple[float, float]:
        with self._lock:
            if not self._window_outcomes:
                return 0.0, 0.0
            n = float(len(self._window_outcomes))
            fail_rate = sum(1 for ok, _ in self._window_outcomes if not ok) / n
            rl_rate = sum(1 for _, rl in self._window_outcomes if rl) / n
            return fail_rate, rl_rate

    def evaluate(
        self,
        provider: str,
        mem_used_pct: float = 40.0,
        cpu_load_pct: float = 25.0,
        payload_bytes: int = 1024,
        burst_rps: float = 1.0,
    ) -> ErpPidGovernorDecision:
        with self._lock:
            now = time.monotonic()
            dt = max(0.01, now - self._last_eval)
            self._last_eval = now

        fail_rate, rl_rate = self.window_rates()
        load_err = (
            max(0.0, mem_used_pct - 75.0) / 25.0
            + max(0.0, cpu_load_pct - 78.0) / 22.0
            + max(0.0, burst_rps - 20.0) / 80.0
            + fail_rate * self._failure_weight
            + rl_rate * self._rate_limit_weight
            + float(payload_bytes) / (64.0 * 1024.0 * 1024.0)
        )

        lib = getattr(self._client, "_lib", None)
        if lib is not None:
            pid_out = float(lib.hgb_mojo_pid_hysteresis_step(float(load_err), float(dt)))
        else:
            pid_out = float(load_err) * 1.4

        mojo_ver = getattr(self._client, "_version", "python-fallback")
        if mem_used_pct >= 94.0 or cpu_load_pct >= 97.0 or rl_rate >= 0.75:
            return ErpPidGovernorDecision(
                allow_execution=False,
                circuit_state=CB_OPEN,
                pid_output=pid_out,
                throttle_delay_ms=self._max_throttle_ms,
                concurrency_limit=1,
                mojo_accelerated=self.is_accelerated,
                mojo_version=mojo_ver,
                reason=(
                    f"PID shed {provider} request (mem={mem_used_pct:.1f}%, "
                    f"cpu={cpu_load_pct:.1f}%, rl={rl_rate:.2f}, pid={pid_out:.2f})"
                ),
            )

        if pid_out >= 1.5 or rl_rate >= 0.25:
            delay_ms = min(self._max_throttle_ms, max(25, int(pid_out * 180.0)))
            return ErpPidGovernorDecision(
                allow_execution=True,
                circuit_state=CB_HALF_OPEN,
                pid_output=pid_out,
                throttle_delay_ms=delay_ms,
                concurrency_limit=2,
                mojo_accelerated=self.is_accelerated,
                mojo_version=mojo_ver,
                reason=f"PID damping active for {provider} (delay={delay_ms}ms, pid={pid_out:.2f})",
            )

        return ErpPidGovernorDecision(
            allow_execution=True,
            circuit_state=CB_CLOSED,
            pid_output=pid_out,
            throttle_delay_ms=0,
            concurrency_limit=8,
            mojo_accelerated=self.is_accelerated,
            mojo_version=mojo_ver,
            reason="Headroom nominal",
        )


class ErpCircuitGovernor:
    """Sliding-window circuit breaker with flapping detection compatible with `circuit-breaker-governor.sh`."""

    def __init__(
        self,
        provider: str,
        state_dir: Path,
        failure_threshold: int = 3,
        recovery_timeout_secs: float = 2.0,
        flapping_enabled: bool = True,
    ) -> None:
        self.provider = provider
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.registry_path = self.state_dir / "circuit_breaker_registry.json"
        self.breaker = CircuitBreaker(
            failure_threshold=failure_threshold,
            recovery_timeout_secs=recovery_timeout_secs,
        )
        self.flapping_enabled = flapping_enabled
        self._lock = threading.Lock()
        self._error_fingerprints: List[str] = []
        self._cryptolocked = False
        self._lockout_reason: Optional[str] = None
        self._persist_registry()

    def allow_request(self) -> Tuple[bool, str]:
        with self._lock:
            if self._cryptolocked:
                return False, CB_PERM_CRYPTOLOCKED
            return self.breaker.allow_request()

    def record_success(self) -> str:
        with self._lock:
            if self._cryptolocked:
                return CB_PERM_CRYPTOLOCKED
            state = self.breaker.record_success()
            self._error_fingerprints.clear()
        self._persist_registry()
        return state

    def record_failure(self, error: Exception | str, check_flapping: bool = True) -> str:
        fp = fingerprint_error(error)
        with self._lock:
            state = self.breaker.record_failure(str(error))
            if self.flapping_enabled and check_flapping:
                self._error_fingerprints.append(fp)
                if len(self._error_fingerprints) > 12:
                    self._error_fingerprints = self._error_fingerprints[-12:]
                tail = self._error_fingerprints
                # Mirror scripts/circuit-breaker-governor.sh flapping rules:
                # 1) 3 consecutive identical error signatures (A -> A -> A)
                # 2) 2-cycle oscillation (A <-> B -> A -> B)
                if len(tail) >= 3 and tail[-1] == tail[-2] == tail[-3]:
                    self._cryptolocked = True
                    self._lockout_reason = f"Consecutive identical error fingerprint loop ({fp})"
                    state = CB_PERM_CRYPTOLOCKED
                elif (
                    len(tail) >= 4
                    and tail[-1] == tail[-3]
                    and tail[-2] == tail[-4]
                    and tail[-1] != tail[-2]
                ):
                    self._cryptolocked = True
                    self._lockout_reason = "2-cycle error fingerprint oscillation detected"
                    state = CB_PERM_CRYPTOLOCKED
        self._persist_registry()
        return state

    def operator_unlock(self, operator_id: str = "operator", reason: str = "manual_unlock") -> str:
        with self._lock:
            self._cryptolocked = False
            self._lockout_reason = None
            self._error_fingerprints.clear()
            state = self.breaker.reset()
        self._persist_registry(extra={"last_unlock": {"operator": operator_id, "reason": reason}})
        return state

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            snap = self.breaker.snapshot()
            snap["provider"] = self.provider
            snap["cryptolocked"] = self._cryptolocked
            snap["lockout_reason"] = self._lockout_reason
            if self._cryptolocked:
                snap["state"] = CB_PERM_CRYPTOLOCKED
            return snap

    def _persist_registry(self, extra: Optional[Dict[str, Any]] = None) -> None:
        with self._lock:
            if self.registry_path.is_file():
                try:
                    data = json.loads(self.registry_path.read_text(encoding="utf-8"))
                except Exception:
                    data = {"version": "2.0", "skills": {}, "history": []}
            else:
                data = {"version": "2.0", "skills": {}, "history": []}

            snap = self.breaker.snapshot()
            skill_entry = {
                "state": CB_PERM_CRYPTOLOCKED if self._cryptolocked else snap["state"],
                "consecutive_failures": snap["consecutive_failures"],
                "total_trips": snap["total_trips"],
                "total_successes": snap["total_successes"],
                "total_failures": snap["total_failures"],
                "cryptolocked": self._cryptolocked,
                "lockout_reason": self._lockout_reason,
                "updated_at_ms": time.time_ns() // 1_000_000,
            }
            if extra:
                skill_entry.update(extra)
            data.setdefault("skills", {})[f"erp:{self.provider}"] = skill_entry
            tmp = self.registry_path.parent / f".{self.registry_path.name}.{os.getpid()}.{threading.get_ident()}.tmp"
            tmp.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
            tmp.replace(self.registry_path)

    @staticmethod
    def query_shell_governor(repo_root: Optional[Path] = None, state_dir: Optional[Path] = None) -> Dict[str, Any]:
        """Non-blocking diagnostic probe against `/scripts/circuit-breaker-governor.sh` registry."""
        root = repo_root or _REPO_ROOT
        script = root / "scripts" / "circuit-breaker-governor.sh"
        if not script.is_file():
            return {"available": False, "reason": "circuit-breaker-governor.sh not found"}
        env_state = str(state_dir or (Path.home() / ".hagibis"))
        proc = subprocess.run(
            ["bash", str(script), "--help"],
            env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HGB_STATE_DIR": env_state},
            capture_output=True,
            text=True,
            timeout=5,
        )
        return {
            "available": True,
            "script": str(script),
            "returncode": proc.returncode,
        }


class ErpStorageFallbackQueue:
    """Dual-tier `hgb-storage` offline queue & idempotency ledger (`SpscMmapRingSpool` + SQLite WAL transactional outbox)."""

    def __init__(
        self,
        state_dir: Path | str,
        ring_capacity: int = 262_144,
        max_attempts: int = 5,
        backoff_base_ms: float = 50.0,
        backoff_max_ms: float = 30_000.0,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.sqlite_path = self.state_dir / "erp_offline_queue.db"
        self.event_bus_path = self.state_dir / "erp_hgb_storage_events.jsonl"
        self.ring = SpscMmapRingSpool(
            self.state_dir / f"erp_spsc_{threading.get_ident()}.shm",
            capacity_bytes=ring_capacity,
        )
        self.outbox = PersistentTransactionalOutbox(
            self.sqlite_path,
            event_bus_path=self.event_bus_path,
            ring=self.ring,
            default_max_attempts=max_attempts,
            default_backoff_base_ms=backoff_base_ms,
            default_backoff_max_ms=backoff_max_ms,
        )

    def get_idempotent_result(self, idempotency_key: str) -> Optional[Dict[str, Any]]:
        return self.outbox.get_idempotent_result(idempotency_key)

    def record_idempotent_result(
        self,
        idempotency_key: str,
        provider: str,
        operation: str,
        entity_id: str,
        response: Dict[str, Any],
    ) -> None:
        self.outbox.record_idempotent_result(
            idempotency_key, provider, operation, entity_id, response
        )

    def enqueue(
        self,
        idempotency_key: str,
        provider: str,
        operation: str,
        entity_id: str,
        payload: Dict[str, Any],
        reason: str,
        *,
        max_attempts: Optional[int] = None,
    ) -> QueuedErpOperation:
        rec = self.outbox.enqueue(
            idempotency_key=idempotency_key,
            channel=provider,
            operation=operation,
            entity_id=entity_id,
            payload=payload,
            reason=reason,
            max_attempts=max_attempts,
            op_prefix="erp-op",
        )
        return QueuedErpOperation(
            op_id=rec.op_id,
            idempotency_key=rec.idempotency_key,
            provider=rec.channel,
            operation=rec.operation,
            entity_id=rec.entity_id,
            payload=rec.payload,
            created_at_ms=rec.created_at_ms,
            attempts=rec.attempts,
            last_error=rec.last_error,
            status=rec.status,
        )

    def pending_count(self, provider: Optional[str] = None) -> int:
        return self.outbox.pending_count(channel=provider)

    def dead_letter_count(self, provider: Optional[str] = None) -> int:
        return self.outbox.dead_letter_count(channel=provider)

    def peek_batch(
        self,
        max_batch: int = 32,
        provider: Optional[str] = None,
        *,
        respect_backoff: bool = True,
    ) -> List[QueuedErpOperation]:
        recs = self.outbox.peek_batch(
            max_batch=max_batch,
            channel=provider,
            respect_backoff=respect_backoff,
        )
        return [
            QueuedErpOperation(
                op_id=r.op_id,
                idempotency_key=r.idempotency_key,
                provider=r.channel,
                operation=r.operation,
                entity_id=r.entity_id,
                payload=r.payload,
                created_at_ms=r.created_at_ms,
                attempts=r.attempts,
                last_error=r.last_error,
                status=r.status,
            )
            for r in recs
        ]

    def claim_due_batch(
        self,
        max_batch: int = 32,
        provider: Optional[str] = None,
        *,
        respect_backoff: bool = True,
        lease_owner: str = "",
    ) -> List[QueuedErpOperation]:
        recs = self.outbox.claim_due_batch(
            max_batch=max_batch,
            channel=provider,
            respect_backoff=respect_backoff,
            lease_owner=lease_owner,
        )
        return [
            QueuedErpOperation(
                op_id=r.op_id,
                idempotency_key=r.idempotency_key,
                provider=r.channel,
                operation=r.operation,
                entity_id=r.entity_id,
                payload=r.payload,
                created_at_ms=r.created_at_ms,
                attempts=r.attempts,
                last_error=r.last_error,
                status=r.status,
                lease_token=r.lease_token,
                traceparent=r.traceparent,
            )
            for r in recs
        ]

    def release_lease(self, op_id: str, lease_token: str) -> bool:
        if not lease_token:
            return False
        return self.outbox.release_lease(op_id, lease_token)

    def mark_replayed(self, op_id: str, *, lease_token: Optional[str] = None) -> bool:
        return self.outbox.mark_delivered(op_id, lease_token=lease_token)

    def mark_retry_failed(
        self,
        op_id: str,
        error: str,
        *,
        retryable: bool = True,
        retry_after_secs: Optional[float] = None,
        lease_token: Optional[str] = None,
    ) -> OutboxStatus:
        return self.outbox.mark_failed(
            op_id,
            error,
            retryable=retryable,
            retry_after_secs=retry_after_secs,
            lease_token=lease_token,
        )

    def quarantine_poisoned_payload(
        self,
        idempotency_key: str,
        provider: str,
        operation: str,
        entity_id: str,
        payload: Dict[str, Any],
        error: str,
    ) -> QueuedErpOperation:
        """Routes non-retryable poisoned ERP payloads directly to the DLQ."""
        rec = self.outbox.quarantine_poisoned_payload(
            idempotency_key=idempotency_key,
            channel=provider,
            operation=operation,
            entity_id=entity_id,
            payload=payload,
            error=error,
        )
        return QueuedErpOperation(
            op_id=rec.op_id,
            idempotency_key=rec.idempotency_key,
            provider=rec.channel,
            operation=rec.operation,
            entity_id=rec.entity_id,
            payload=rec.payload,
            created_at_ms=rec.created_at_ms,
            attempts=rec.attempts,
            last_error=rec.last_error,
            status=rec.status,
        )

    def close(self) -> None:
        self.outbox.close()


@dataclass
class ResilienceOutcome:
    ok: bool
    result: Any
    idempotency_key: str
    traceparent: str
    circuit_state: str
    pid_output: float
    queued_offline: bool = False
    idempotent_replay: bool = False
    error: Optional[str] = None
    attempts: int = 1
    otel_event: Optional[Dict[str, Any]] = None


class ErpResilienceWrapper:
    """Unified async resilience facade integrating PID governor, circuit breaker,
    idempotency hashing, `hgb-storage` WAL/SHM queue fallback, and OTel sinks."""

    def __init__(
        self,
        provider: str,
        protocol: str,
        state_dir: Path | str,
        otel_daemon: Optional[OtelSinkDaemon] = None,
        retry_policy: Optional[RetryPolicy] = None,
        failure_threshold: int = 3,
        recovery_timeout_secs: float = 1.0,
        flapping_enabled: bool = True,
        event_bus: Optional[UnifiedEnterpriseEventBus] = None,
        rate_limit_rps: Optional[float] = None,
        rate_limit_burst: Optional[float] = None,
    ) -> None:
        self.provider = provider
        self.protocol = protocol
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        default_rps, default_burst = DEFAULT_PROVIDER_TOKEN_BUCKETS.get(
            provider.strip().lower(), (20.0, 40.0)
        )
        self.rate_limiter = OutboxRateLimiter(
            rate_per_sec=default_rps if rate_limit_rps is None else rate_limit_rps,
            burst=default_burst if rate_limit_burst is None else rate_limit_burst,
        )
        self.mojo_kernel = MojoPowerApexKernelBridge()
        self.pid_governor = ErpPidGovernor()
        self.circuit = ErpCircuitGovernor(
            provider=provider,
            state_dir=self.state_dir,
            failure_threshold=failure_threshold,
            recovery_timeout_secs=recovery_timeout_secs,
            flapping_enabled=flapping_enabled,
        )
        self.storage_queue = ErpStorageFallbackQueue(self.state_dir / "hgb_storage")
        self.retry_policy = retry_policy or RetryPolicy(
            max_attempts=3,
            base_delay_ms=15.0,
            max_delay_ms=250.0,
            sleep_enabled=True,
        )
        self.otel_daemon = otel_daemon or OtelSinkDaemon(
            OtelSinkDaemonConfig(
                spool_dir=self.state_dir / "otel_spool",
                jsonl_sink=self.state_dir / "erp_otel_events.jsonl",
            )
        )
        self._owns_otel = otel_daemon is None
        self.emitted_spans: List[Dict[str, Any]] = []
        self.event_bus = event_bus or UnifiedEnterpriseEventBus(
            otel_daemon=self.otel_daemon,
            fallback_outbox=self.storage_queue.outbox,
        )

    def _emit_otel(
        self,
        operation: str,
        entity_id: str,
        idempotency_key: str,
        duration_ms: float,
        circuit_state: str,
        pid_output: float,
        wasm_sandbox_tier: str,
        arrow_rows: int,
        queued_offline: bool,
        throttled: bool,
        status_ok: bool,
        traceparent: str,
        error_message: Optional[str] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        res = self.otel_daemon.emit_erp_span(
            provider=self.provider,
            protocol=self.protocol,
            operation=operation,
            entity_id=entity_id,
            idempotency_key=idempotency_key,
            duration_ms=duration_ms,
            circuit_state=circuit_state,
            pid_output=pid_output,
            wasm_sandbox_tier=wasm_sandbox_tier,
            arrow_rows=arrow_rows,
            queued_offline=queued_offline,
            throttled=throttled,
            status_ok=status_ok,
            traceparent=traceparent,
            error_message=error_message,
            extra_attributes=extra_attributes,
        )
        self.emitted_spans.append(res["event"])
        self.event_bus.publish_sync(
            EnterpriseBusEvent(
                topic=f"erp.{self.provider}.{operation}",
                domain="erp",
                provider=self.provider,
                operation=operation,
                entity_id=entity_id,
                status_ok=status_ok,
                duration_ms=duration_ms,
                traceparent=traceparent,
                payload={
                    "protocol": self.protocol,
                    "idempotency_key": idempotency_key,
                    "circuit_state": circuit_state,
                    "pid_output": pid_output,
                    "queued_offline": queued_offline,
                },
                error_message=error_message,
            ),
            emit_otel=False,
        )
        return res["event"]

    async def _emit_otel_async(
        self,
        operation: str,
        entity_id: str,
        idempotency_key: str,
        duration_ms: float,
        circuit_state: str,
        pid_output: float,
        wasm_sandbox_tier: str,
        arrow_rows: int,
        queued_offline: bool,
        throttled: bool,
        status_ok: bool,
        traceparent: str,
        error_message: Optional[str] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Offloads synchronous OTel sink HTTP/JSONL delivery off the asyncio event loop."""
        return await asyncio.to_thread(
            self._emit_otel,
            operation,
            entity_id,
            idempotency_key,
            duration_ms,
            circuit_state,
            pid_output,
            wasm_sandbox_tier,
            arrow_rows,
            queued_offline,
            throttled,
            status_ok,
            traceparent,
            error_message,
            extra_attributes,
        )

    async def execute(
        self,
        operation: str,
        entity_id: str,
        canonical_payload: Dict[str, Any],
        coro_factory: Callable[[str], Awaitable[Dict[str, Any]]],
        *,
        explicit_idempotency_key: Optional[str] = None,
        idempotent_write: bool = True,
        queue_on_failure: bool = True,
        check_flapping: bool = True,
        wasm_sandbox_tier: str = "wasmtime_component_sandbox",
        arrow_rows: int = 0,
        arrow_rows_extractor: Optional[Callable[[Dict[str, Any]], int]] = None,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
        parent_traceparent: Optional[str] = None,
    ) -> ResilienceOutcome:
        """Executes an ERP operation through idempotency cache, PID governor, circuit breaker, retries, and OTel."""
        t0 = time.perf_counter()
        traceparent, _, _, _ = derive_child_trace_context(parent_traceparent)
        idem_key = compute_idempotency_key(
            self.provider, operation, entity_id, canonical_payload, explicit_key=explicit_idempotency_key
        )

        # 1. Idempotent dedup short-circuit
        if idempotent_write:
            cached = self.storage_queue.get_idempotent_result(idem_key)
            if cached is not None:
                dur_ms = (time.perf_counter() - t0) * 1000.0
                evt = await self._emit_otel_async(
                    operation=operation,
                    entity_id=entity_id,
                    idempotency_key=idem_key,
                    duration_ms=dur_ms,
                    circuit_state=self.circuit.snapshot()["state"],
                    pid_output=0.0,
                    wasm_sandbox_tier=wasm_sandbox_tier,
                    arrow_rows=arrow_rows,
                    queued_offline=False,
                    throttled=False,
                    status_ok=True,
                    traceparent=traceparent,
                    extra_attributes={"erp.idempotent_replay": True},
                )
                return ResilienceOutcome(
                    ok=True,
                    result=cached,
                    idempotency_key=idem_key,
                    traceparent=traceparent,
                    circuit_state=self.circuit.snapshot()["state"],
                    pid_output=0.0,
                    idempotent_replay=True,
                    otel_event=evt,
                )

        # 2. Live telemetry & PID Adaptive Governor check
        sample = self.otel_daemon.collector.collect_hardware_sample(include_hgbd=False)
        eff_mem = sample.mem_used_pct if mem_used_pct is None else float(mem_used_pct)
        eff_cpu = min(100.0, sample.load_1m * 15.0) if cpu_load_pct is None else float(cpu_load_pct)
        payload_bytes = len(canonical_json_bytes(canonical_payload))
        pid_dec = self.pid_governor.evaluate(
            self.provider, mem_used_pct=eff_mem, cpu_load_pct=eff_cpu, payload_bytes=payload_bytes
        )

        allowed_cb, cb_state = self.circuit.allow_request()
        if not pid_dec.allow_execution or not allowed_cb:
            reason = pid_dec.reason if not pid_dec.allow_execution else f"Circuit breaker {cb_state} blocking {self.provider}"
            queued = False
            if queue_on_failure:
                self.storage_queue.enqueue(
                    idem_key, self.provider, operation, entity_id, canonical_payload, reason
                )
                queued = True
            dur_ms = (time.perf_counter() - t0) * 1000.0
            evt = await self._emit_otel_async(
                operation=operation,
                entity_id=entity_id,
                idempotency_key=idem_key,
                duration_ms=dur_ms,
                circuit_state=cb_state if not allowed_cb else pid_dec.circuit_state,
                pid_output=pid_dec.pid_output,
                wasm_sandbox_tier=wasm_sandbox_tier,
                arrow_rows=arrow_rows,
                queued_offline=queued,
                throttled=True,
                status_ok=False,
                traceparent=traceparent,
                error_message=reason,
            )
            return ResilienceOutcome(
                ok=False,
                result={"queued": queued, "reason": reason, "idempotency_key": idem_key},
                idempotency_key=idem_key,
                traceparent=traceparent,
                circuit_state=cb_state if not allowed_cb else pid_dec.circuit_state,
                pid_output=pid_dec.pid_output,
                queued_offline=queued,
                error=reason,
                attempts=0,
                otel_event=evt,
            )

        # 2b. Automated per-provider token-bucket rate limiter (SAP, NetSuite, Odoo, MS Graph)
        if not self.rate_limiter.try_acquire():
            rl_reason = f"Token-bucket rate limit exceeded for provider '{self.provider}'"
            queued = False
            if queue_on_failure:
                self.storage_queue.enqueue(
                    idem_key, self.provider, operation, entity_id, canonical_payload, rl_reason
                )
                queued = True
            dur_ms = (time.perf_counter() - t0) * 1000.0
            evt = await self._emit_otel_async(
                operation=operation,
                entity_id=entity_id,
                idempotency_key=idem_key,
                duration_ms=dur_ms,
                circuit_state=cb_state,
                pid_output=pid_dec.pid_output,
                wasm_sandbox_tier=wasm_sandbox_tier,
                arrow_rows=arrow_rows,
                queued_offline=queued,
                throttled=True,
                status_ok=False,
                traceparent=traceparent,
                error_message=rl_reason,
                extra_attributes={"erp.rate_limited": True},
            )
            return ResilienceOutcome(
                ok=False,
                result={"queued": queued, "rate_limited": True, "reason": rl_reason, "idempotency_key": idem_key},
                idempotency_key=idem_key,
                traceparent=traceparent,
                circuit_state=cb_state,
                pid_output=pid_dec.pid_output,
                queued_offline=queued,
                error=rl_reason,
                attempts=0,
                otel_event=evt,
            )

        if pid_dec.throttle_delay_ms > 0:
            await asyncio.sleep(pid_dec.throttle_delay_ms / 1000.0)

        # 3. Retry loop with randomized exponential backoff + jitter
        last_exc: Optional[Exception] = None
        last_state = cb_state
        attempts = 0
        for attempt in range(1, max(1, self.retry_policy.max_attempts) + 1):
            attempts = attempt
            try:
                response = await coro_factory(traceparent)
                last_state = self.circuit.record_success()
                self.pid_governor.record_outcome(ok=True, rate_limited=False)
                if idempotent_write:
                    self.storage_queue.record_idempotent_result(
                        idem_key, self.provider, operation, entity_id, response
                    )
                dur_ms = (time.perf_counter() - t0) * 1000.0
                final_arrow_rows = arrow_rows_extractor(response) if arrow_rows_extractor else arrow_rows
                evt = await self._emit_otel_async(
                    operation=operation,
                    entity_id=entity_id,
                    idempotency_key=idem_key,
                    duration_ms=dur_ms,
                    circuit_state=last_state,
                    pid_output=pid_dec.pid_output,
                    wasm_sandbox_tier=wasm_sandbox_tier,
                    arrow_rows=final_arrow_rows,
                    queued_offline=False,
                    throttled=pid_dec.throttle_delay_ms > 0,
                    status_ok=True,
                    traceparent=traceparent,
                )
                return ResilienceOutcome(
                    ok=True,
                    result=response,
                    idempotency_key=idem_key,
                    traceparent=traceparent,
                    circuit_state=last_state,
                    pid_output=pid_dec.pid_output,
                    attempts=attempts,
                    otel_event=evt,
                )
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                status_code = getattr(exc, "status_code", None)
                is_rl = status_code == 429 or "429" in str(exc) or "rate" in str(exc).lower()
                self.pid_governor.record_outcome(ok=False, rate_limited=is_rl)
                retryable = getattr(exc, "retryable", True)
                if not retryable or attempt >= self.retry_policy.max_attempts:
                    last_state = self.circuit.record_failure(exc, check_flapping=check_flapping)
                    break
                if self.retry_policy.sleep_enabled:
                    retry_after = getattr(exc, "retry_after_secs", None)
                    jitter_ms = compute_exponential_backoff_ms(
                        attempt,
                        base_ms=self.retry_policy.base_delay_ms,
                        max_ms=self.retry_policy.max_delay_ms,
                        jitter_ratio=0.35,
                    )
                    delay_s = max(float(retry_after or 0.0), jitter_ms / 1000.0)
                    await asyncio.sleep(delay_s)

        err_msg = str(last_exc) if last_exc else "Unknown ERP error"
        retryable_final = getattr(last_exc, "retryable", True) if last_exc else True
        queued = False
        dead_lettered = False
        if queue_on_failure and retryable_final:
            self.storage_queue.enqueue(
                idem_key, self.provider, operation, entity_id, canonical_payload, err_msg
            )
            queued = True
        elif queue_on_failure and not retryable_final:
            # Offload poisoned / non-retryable payload straight to DLQ for operator audit.
            self.storage_queue.quarantine_poisoned_payload(
                idem_key, self.provider, operation, entity_id, canonical_payload, err_msg
            )
            dead_lettered = True

        dur_ms = (time.perf_counter() - t0) * 1000.0
        evt = await self._emit_otel_async(
            operation=operation,
            entity_id=entity_id,
            idempotency_key=idem_key,
            duration_ms=dur_ms,
            circuit_state=last_state,
            pid_output=pid_dec.pid_output,
            wasm_sandbox_tier=wasm_sandbox_tier,
            arrow_rows=arrow_rows,
            queued_offline=queued,
            throttled=False,
            status_ok=False,
            traceparent=traceparent,
            error_message=err_msg,
            extra_attributes={"erp.dead_lettered": True} if dead_lettered else None,
        )
        return ResilienceOutcome(
            ok=False,
            result={"queued": queued, "dead_lettered": dead_lettered, "error": err_msg, "idempotency_key": idem_key},
            idempotency_key=idem_key,
            traceparent=traceparent,
            circuit_state=last_state,
            pid_output=pid_dec.pid_output,
            queued_offline=queued,
            error=err_msg,
            attempts=attempts,
            otel_event=evt,
        )

    async def replay_offline_queue(
        self,
        dispatcher: Callable[[QueuedErpOperation], Awaitable[Dict[str, Any]]],
        max_batch: int = 32,
    ) -> ErpReplayReport:
        """Replays pending offline ERP operations from `hgb-storage` WAL/SHM queue idempotently."""
        from integrations.erp_suite.resilience_guard import classify_enterprise_error

        t0 = time.perf_counter()
        batch = self.storage_queue.claim_due_batch(
            max_batch=max_batch,
            provider=self.provider,
            lease_owner=f"erp-wrapper-{self.provider}-{threading.get_ident()}",
        )
        replayed = 0
        failed = 0
        skipped = 0
        last_error = ""

        for idx, op in enumerate(batch):
            cached = self.storage_queue.get_idempotent_result(op.idempotency_key)
            if cached is not None:
                self.storage_queue.mark_replayed(op.op_id, lease_token=op.lease_token or None)
                skipped += 1
                continue
            allowed, cb_state = self.circuit.allow_request()
            if not allowed:
                last_error = f"Circuit breaker {cb_state} stopped replay"
                for rest in batch[idx:]:
                    self.storage_queue.release_lease(rest.op_id, rest.lease_token)
                break
            op_ok = False
            op_last_exc: Optional[Exception] = None
            max_replay_attempts = max(1, self.retry_policy.max_attempts)
            for attempt in range(1, max_replay_attempts + 1):
                try:
                    resp = await dispatcher(op)
                    self.circuit.record_success()
                    self.pid_governor.record_outcome(ok=True, rate_limited=False)
                    self.storage_queue.record_idempotent_result(
                        op.idempotency_key, op.provider, op.operation, op.entity_id, resp
                    )
                    self.storage_queue.mark_replayed(op.op_id, lease_token=op.lease_token or None)
                    replayed += 1
                    op_ok = True
                    break
                except Exception as exc:  # noqa: BLE001
                    op_last_exc = exc
                    cls = classify_enterprise_error(exc)
                    is_rl = cls.status_code == 429 or "429" in str(exc) or "rate" in str(exc).lower()
                    self.pid_governor.record_outcome(ok=False, rate_limited=is_rl)
                    if not cls.retryable or attempt >= max_replay_attempts:
                        break
                    if self.retry_policy.sleep_enabled:
                        jitter_ms = compute_exponential_backoff_ms(
                            attempt,
                            base_ms=self.retry_policy.base_delay_ms,
                            max_ms=self.retry_policy.max_delay_ms,
                            jitter_ratio=0.25,
                        )
                        delay_s = max(float(cls.retry_after_secs or 0.0), jitter_ms / 1000.0)
                        await asyncio.sleep(delay_s)
            if not op_ok and op_last_exc is not None:
                failed += 1
                cls = classify_enterprise_error(op_last_exc)
                last_error = str(op_last_exc)
                if cls.trip_circuit:
                    self.circuit.record_failure(op_last_exc, check_flapping=False)
                self.storage_queue.mark_retry_failed(
                    op.op_id,
                    last_error,
                    retryable=cls.retryable,
                    retry_after_secs=cls.retry_after_secs,
                    lease_token=op.lease_token or None,
                )

        return ErpReplayReport(
            replayed_count=replayed,
            failed_count=failed,
            skipped_idempotent=skipped,
            remaining_depth=self.storage_queue.pending_count(provider=self.provider),
            elapsed_ms=(time.perf_counter() - t0) * 1000.0,
            last_error=last_error,
        )

    def close(self) -> None:
        self.storage_queue.close()
        if self._owns_otel:
            self.otel_daemon.close()


_ERP_WRAPPER_LOCK = threading.Lock()
_SHARED_ERP_WRAPPERS: Dict[str, ErpResilienceWrapper] = {}


def get_shared_erp_resilience_wrapper(
    provider: str,
    *,
    protocol: str = "generic",
    state_dir: Optional[Path] = None,
) -> ErpResilienceWrapper:
    """Returns a keyed singleton `ErpResilienceWrapper` for standardized ERP resilience."""
    key = provider.strip().lower() or "generic"
    with _ERP_WRAPPER_LOCK:
        existing = _SHARED_ERP_WRAPPERS.get(key)
        if existing is not None:
            return existing
        if state_dir is None:
            from integrations.storage_paths import resolve_storage_paths

            paths = resolve_storage_paths(create_local_dirs=True)
            eff_dir = paths.outbox_dir / f"erp_{key}"
        else:
            eff_dir = Path(state_dir)
        wrapper = ErpResilienceWrapper(provider=key, protocol=protocol, state_dir=eff_dir)
        _SHARED_ERP_WRAPPERS[key] = wrapper
        return wrapper


def reset_shared_erp_resilience_wrappers() -> None:
    """Closes and clears all cached singleton ERP resilience wrappers."""
    with _ERP_WRAPPER_LOCK:
        for w in _SHARED_ERP_WRAPPERS.values():
            try:
                w.close()
            except Exception:
                pass
        _SHARED_ERP_WRAPPERS.clear()
