#!/usr/bin/env python3
"""Shared Transactional Outbox & Exponential Backoff Engine (`integrations/`).

Standardizes persistent offline queueing, idempotency deduplication, atomic lease
claiming, exponential backoff with jitter, dead-letter quarantine, and optional
SPSC mmap ring spooling across `integrations/erp_suite/` and
`integrations/office365/` without duplicating persistence logic.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import random
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

try:
    import aiofiles  # type: ignore[import-not-found]
    _HAS_AIOFILES = True
except ImportError:
    aiofiles = None
    _HAS_AIOFILES = False


class OutboxStatus(str, Enum):
    PENDING = "PENDING"
    IN_FLIGHT = "IN_FLIGHT"
    DELIVERED = "DELIVERED"
    DEAD_LETTER = "DEAD_LETTER"


class OutboxBackpressureError(RuntimeError):
    """Raised when outbox pending queue depth or payload size exceeds configured SLA limits."""


class OutboxRateLimitError(OutboxBackpressureError):
    """Raised when outbox token-bucket rate limit is exceeded."""


class OutboxCircuitOpenError(RuntimeError):
    """Raised when the outbox downstream circuit breaker is OPEN."""


class OutboxRateLimiter:
    """Thread-safe token-bucket rate limiter protecting downstream ERP/bus consumers."""

    def __init__(self, rate_per_sec: float = 500.0, burst: Optional[float] = None) -> None:
        self.rate_per_sec = max(0.0, float(rate_per_sec))
        self.burst = max(1.0, float(burst if burst is not None else max(1.0, self.rate_per_sec)))
        self._tokens = self.burst
        self._last_refill = time.monotonic()
        self._lock = threading.RLock()
        self._rejected = 0

    def try_acquire(self, tokens: float = 1.0) -> bool:
        if self.rate_per_sec <= 0.0:
            return True
        now = time.monotonic()
        with self._lock:
            elapsed = max(0.0, now - self._last_refill)
            self._last_refill = now
            self._tokens = min(self.burst, self._tokens + elapsed * self.rate_per_sec)
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            self._rejected += 1
            return False

    @property
    def rejected_count(self) -> int:
        with self._lock:
            return self._rejected


class OutboxCircuitBreaker:
    """Lightweight circuit breaker preventing retry storms during network partitions."""

    def __init__(self, failure_threshold: int = 5, recovery_timeout_secs: float = 5.0) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_timeout_secs = max(0.05, float(recovery_timeout_secs))
        self._lock = threading.RLock()
        self._state = "CLOSED"
        self._consecutive_failures = 0
        self._opened_at = 0.0
        self._total_trips = 0

    def allow(self) -> bool:
        with self._lock:
            if self._state == "CLOSED":
                return True
            if self._state == "OPEN":
                if (time.monotonic() - self._opened_at) >= self.recovery_timeout_secs:
                    self._state = "HALF_OPEN"
                    return True
                return False
            return True

    def record_success(self) -> str:
        with self._lock:
            self._consecutive_failures = 0
            self._state = "CLOSED"
            return self._state

    def record_failure(self) -> str:
        with self._lock:
            self._consecutive_failures += 1
            if self._state == "HALF_OPEN" or self._consecutive_failures >= self.failure_threshold:
                if self._state != "OPEN":
                    self._total_trips += 1
                self._state = "OPEN"
                self._opened_at = time.monotonic()
            return self._state

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "state": self._state,
                "consecutive_failures": self._consecutive_failures,
                "total_trips": self._total_trips,
            }


def _sync_write_with_fsync(path: Path, line: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8", buffering=65536) as fh:
        fh.write(line)
        fh.flush()
        os.fsync(fh.fileno())


async def buffered_append_async(
    path: Path,
    payload_line: str,
    *,
    fsync_timeout_secs: float = 0.5,
) -> bool:
    """Buffered asynchronous file append using `aiofiles` when installed, else `asyncio.to_thread`.

    Enforces an explicit fsync timeout so USB/vfat stalls never block the event loop.
    Returns True if fsync succeeded within timeout, False if timed out after flush.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    if _HAS_AIOFILES and aiofiles is not None:
        async with aiofiles.open(str(path), mode="a", encoding="utf-8", buffering=65536) as fh:
            await fh.write(payload_line)
            await fh.flush()
            fileno = fh.fileno()
            try:
                await asyncio.wait_for(
                    asyncio.to_thread(os.fsync, fileno),
                    timeout=max(0.01, float(fsync_timeout_secs)),
                )
                return True
            except (asyncio.TimeoutError, OSError):
                return False

    try:
        await asyncio.wait_for(
            asyncio.to_thread(_sync_write_with_fsync, path, payload_line),
            timeout=max(0.01, float(fsync_timeout_secs)),
        )
        return True
    except (asyncio.TimeoutError, OSError):
        return False


@dataclass
class OutboxRecord:
    op_id: str
    idempotency_key: str
    channel: str
    operation: str
    entity_id: str
    payload: Dict[str, Any]
    created_at_ms: int
    updated_at_ms: int = 0
    next_attempt_at_ms: int = 0
    attempts: int = 0
    max_attempts: int = 5
    last_error: str = ""
    status: str = OutboxStatus.PENDING.value
    lease_owner: str = ""
    lease_token: str = ""
    lease_expires_at_ms: int = 0
    traceparent: str = ""


def canonical_json_bytes(payload: Any) -> bytes:
    """Encodes arbitrary JSON-serializable payloads deterministically."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def compute_exponential_backoff_ms(
    attempt: int,
    *,
    base_ms: float = 50.0,
    max_ms: float = 30_000.0,
    jitter_ratio: float = 0.25,
    deterministic_key: Optional[str] = None,
) -> float:
    """Computes bounded exponential backoff with equal jitter (deterministic or PRNG)."""
    eff_attempt = max(1, int(attempt))
    eff_base = max(1.0, float(base_ms))
    eff_max = max(eff_base, float(max_ms))
    raw_ms = min(eff_max, eff_base * (2.0 ** (eff_attempt - 1)))

    eff_jitter = max(0.0, min(0.9, float(jitter_ratio)))
    if eff_jitter <= 0.0:
        return raw_ms

    if deterministic_key is not None:
        digest = hashlib.blake2b(
            f"{deterministic_key}:{eff_attempt}".encode("utf-8"), digest_size=8
        ).digest()
        unit = int.from_bytes(digest, "little") / float((1 << 64) - 1)
    else:
        unit = random.random()

    # Center around 1.0 within [1 - jitter_ratio, 1 + jitter_ratio], capped at max_ms.
    factor = (1.0 - eff_jitter) + (2.0 * eff_jitter * unit)
    return min(eff_max, max(1.0, raw_ms * factor))


class PersistentTransactionalOutbox:
    """SQLite WAL-backed transactional outbox with idempotency ledger & DLQ."""

    def __init__(
        self,
        sqlite_path: Path | str,
        *,
        event_bus_path: Optional[Path | str] = None,
        ring: Optional[Any] = None,
        default_max_attempts: int = 5,
        default_backoff_base_ms: float = 50.0,
        default_backoff_max_ms: float = 30_000.0,
        in_flight_lease_ms: int = 60_000,
        max_pending_messages: int = 10_000,
        max_payload_bytes: int = 1_048_576,
        max_event_log_bytes: int = 33_554_432,
        rate_limit_per_sec: float = 0.0,
        rate_limit_burst: Optional[float] = None,
        circuit_failure_threshold: int = 5,
        circuit_recovery_secs: float = 5.0,
        disk_spill_dir: Optional[Path | str] = None,
        max_disk_spill_bytes: int = 67_108_864,
        fsync_timeout_secs: float = 0.5,
        strict_acid: bool = True,
    ) -> None:
        self.sqlite_path = Path(sqlite_path)
        self.sqlite_path.parent.mkdir(parents=True, exist_ok=True)
        self.event_bus_path = Path(event_bus_path) if event_bus_path is not None else None
        if self.event_bus_path is not None:
            self.event_bus_path.parent.mkdir(parents=True, exist_ok=True)
        self.ring = ring
        self.default_max_attempts = max(1, int(default_max_attempts))
        self.default_backoff_base_ms = max(1.0, float(default_backoff_base_ms))
        self.default_backoff_max_ms = max(self.default_backoff_base_ms, float(default_backoff_max_ms))
        self.in_flight_lease_ms = max(100, int(in_flight_lease_ms))
        self.max_pending_messages = max(1, int(max_pending_messages))
        self.max_payload_bytes = max(1024, int(max_payload_bytes))
        self.max_event_log_bytes = max(4096, int(max_event_log_bytes))
        self.fsync_timeout_secs = max(0.01, float(fsync_timeout_secs))
        self.rate_limiter = OutboxRateLimiter(rate_per_sec=rate_limit_per_sec, burst=rate_limit_burst)
        self.circuit_breaker = OutboxCircuitBreaker(
            failure_threshold=circuit_failure_threshold,
            recovery_timeout_secs=circuit_recovery_secs,
        )
        self.disk_spill_dir = Path(disk_spill_dir) if disk_spill_dir is not None else None
        if self.disk_spill_dir is not None:
            self.disk_spill_dir.mkdir(parents=True, exist_ok=True)
        self.max_disk_spill_bytes = max(4096, int(max_disk_spill_bytes))
        self._spill_file_name = "outbox_disk_spill.jsonl"
        self._spill_count = 0

        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.sqlite_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(f"PRAGMA synchronous={'FULL' if strict_acid else 'NORMAL'};")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS outbox_messages (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                op_id TEXT NOT NULL UNIQUE,
                idempotency_key TEXT NOT NULL,
                channel TEXT NOT NULL,
                operation TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'PENDING',
                attempts INTEGER NOT NULL DEFAULT 0,
                max_attempts INTEGER NOT NULL DEFAULT 5,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL,
                next_attempt_at_ms INTEGER NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT '',
                lease_owner TEXT NOT NULL DEFAULT '',
                lease_token TEXT NOT NULL DEFAULT '',
                lease_expires_at_ms INTEGER NOT NULL DEFAULT 0,
                traceparent TEXT NOT NULL DEFAULT ''
            );
            CREATE UNIQUE INDEX IF NOT EXISTS idx_outbox_active_idem
                ON outbox_messages (idempotency_key)
                WHERE status IN ('PENDING', 'IN_FLIGHT');
            CREATE INDEX IF NOT EXISTS idx_outbox_due
                ON outbox_messages (status, channel, next_attempt_at_ms, seq);
            CREATE TABLE IF NOT EXISTS outbox_idempotency_ledger (
                idempotency_key TEXT PRIMARY KEY,
                channel TEXT NOT NULL,
                operation TEXT NOT NULL,
                entity_id TEXT NOT NULL,
                status TEXT NOT NULL,
                response_json TEXT NOT NULL,
                response_blake2b TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                updated_at_ms INTEGER NOT NULL
            );
            """
        )
        self._conn.commit()
        self._ensure_lease_columns()

    def _ensure_lease_columns(self) -> None:
        """Idempotently migrates older outbox databases with distributed lease columns."""
        existing = {
            str(r[1])
            for r in self._conn.execute("PRAGMA table_info(outbox_messages);").fetchall()
        }
        migrations = (
            ("lease_owner", "ALTER TABLE outbox_messages ADD COLUMN lease_owner TEXT NOT NULL DEFAULT '';"),
            ("lease_token", "ALTER TABLE outbox_messages ADD COLUMN lease_token TEXT NOT NULL DEFAULT '';"),
            ("lease_expires_at_ms", "ALTER TABLE outbox_messages ADD COLUMN lease_expires_at_ms INTEGER NOT NULL DEFAULT 0;"),
            ("traceparent", "ALTER TABLE outbox_messages ADD COLUMN traceparent TEXT NOT NULL DEFAULT '';"),
        )
        changed = False
        for col, ddl in migrations:
            if col not in existing:
                self._conn.execute(ddl)
                changed = True
        if changed:
            self._conn.commit()

    def _run_with_busy_retry(self, fn: Any, *, max_retries: int = 5) -> Any:
        """Retries transient SQLite BUSY/LOCKED errors with jittered exponential backoff."""
        for attempt in range(max_retries + 1):
            try:
                return fn()
            except sqlite3.OperationalError as exc:
                msg = str(exc).lower()
                if attempt >= max_retries or ("locked" not in msg and "busy" not in msg):
                    raise
                delay_ms = compute_exponential_backoff_ms(attempt + 1, base_ms=5.0, max_ms=120.0, jitter_ratio=0.35)
                time.sleep(delay_ms / 1000.0)

    def _append_event(self, record: Dict[str, Any]) -> None:
        if self.event_bus_path is None:
            return
        try:
            if self.event_bus_path.exists() and self.event_bus_path.stat().st_size >= self.max_event_log_bytes:
                rotated = self.event_bus_path.with_suffix(self.event_bus_path.suffix + ".1")
                self.event_bus_path.replace(rotated)
        except OSError:
            pass
        raw = json.dumps(record, sort_keys=True, default=str)
        checksum = hashlib.blake2b(raw.encode("utf-8"), digest_size=16).hexdigest()
        envelope = json.dumps({"checksum_blake2b": checksum, "record": record}, sort_keys=True, default=str)
        with self.event_bus_path.open("a", encoding="utf-8") as fh:
            fh.write(envelope + "\n")

    def verify_event_log_integrity(self) -> Dict[str, Any]:
        """Verifies BLAKE2b checksums across the append-only event log."""
        if self.event_bus_path is None or not self.event_bus_path.is_file():
            return {"ok": True, "checked": 0, "corrupted": 0}
        checked = 0
        corrupted = 0
        with self._lock:
            for line in self.event_bus_path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                checked += 1
                try:
                    env = json.loads(line)
                    if "checksum_blake2b" in env and "record" in env:
                        raw = json.dumps(env["record"], sort_keys=True, default=str)
                        expected = hashlib.blake2b(raw.encode("utf-8"), digest_size=16).hexdigest()
                        if env["checksum_blake2b"] != expected:
                            corrupted += 1
                except Exception:
                    corrupted += 1
        return {"ok": corrupted == 0, "checked": checked, "corrupted": corrupted}

    def _drain_ring(self) -> None:
        if self.ring is None:
            return
        while self.ring.pop() is not None:
            pass

    def _row_to_record(self, r: tuple[Any, ...]) -> OutboxRecord:
        return OutboxRecord(
            op_id=str(r[0]),
            idempotency_key=str(r[1]),
            channel=str(r[2]),
            operation=str(r[3]),
            entity_id=str(r[4]),
            payload=json.loads(r[5]),
            status=str(r[6]),
            attempts=int(r[7]),
            max_attempts=int(r[8]),
            created_at_ms=int(r[9]),
            updated_at_ms=int(r[10]),
            next_attempt_at_ms=int(r[11]),
            last_error=str(r[12]),
            lease_owner=str(r[13]) if len(r) > 13 else "",
            lease_token=str(r[14]) if len(r) > 14 else "",
            lease_expires_at_ms=int(r[15]) if len(r) > 15 else 0,
            traceparent=str(r[16]) if len(r) > 16 else "",
        )

    def _recover_expired_leases_locked(self, now_ms: int) -> None:
        cutoff = now_ms - self.in_flight_lease_ms
        self._conn.execute(
            """
            UPDATE outbox_messages
            SET status = 'PENDING', updated_at_ms = ?,
                lease_owner = '', lease_token = '', lease_expires_at_ms = 0
            WHERE status = 'IN_FLIGHT'
              AND (
                    (lease_expires_at_ms > 0 AND lease_expires_at_ms <= ?)
                    OR (lease_expires_at_ms = 0 AND updated_at_ms <= ?)
                  )
            """,
            (now_ms, now_ms, cutoff),
        )

    def get_idempotent_result(self, idempotency_key: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT response_json FROM outbox_idempotency_ledger WHERE idempotency_key = ? AND status = 'COMPLETED'",
                (idempotency_key,),
            ).fetchone()
            if not row:
                return None
            return json.loads(row[0])

    def record_idempotent_result(
        self,
        idempotency_key: str,
        channel: str,
        operation: str,
        entity_id: str,
        response: Dict[str, Any],
    ) -> None:
        raw_json = json.dumps(response, sort_keys=True, default=str)
        digest = hashlib.blake2b(raw_json.encode("utf-8"), digest_size=32).hexdigest()
        now_ms = time.time_ns() // 1_000_000
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO outbox_idempotency_ledger
                    (idempotency_key, channel, operation, entity_id, status, response_json, response_blake2b, created_at_ms, updated_at_ms)
                VALUES (?, ?, ?, ?, 'COMPLETED', ?, ?, ?, ?)
                ON CONFLICT(idempotency_key) DO UPDATE SET
                    status='COMPLETED',
                    response_json=excluded.response_json,
                    response_blake2b=excluded.response_blake2b,
                    updated_at_ms=excluded.updated_at_ms
                """,
                (idempotency_key, channel, operation, entity_id, raw_json, digest, now_ms, now_ms),
            )
            self._conn.commit()
            self._append_event(
                {
                    "event": "idempotency_committed",
                    "idempotency_key": idempotency_key,
                    "channel": channel,
                    "operation": operation,
                    "entity_id": entity_id,
                    "response_blake2b": digest,
                    "ts_ms": now_ms,
                }
            )

    def _spill_path(self) -> Optional[Path]:
        if self.disk_spill_dir is None:
            return None
        return self.disk_spill_dir / self._spill_file_name

    def spill_to_disk(
        self,
        idempotency_key: str,
        channel: str,
        operation: str,
        entity_id: str,
        payload: Dict[str, Any],
        reason: str,
    ) -> bool:
        """Spills an event to the bounded disk-spill JSONL queue under backpressure."""
        spill_path = self._spill_path()
        if spill_path is None:
            return False
        record = {
            "idempotency_key": idempotency_key,
            "channel": channel,
            "operation": operation,
            "entity_id": entity_id,
            "payload": payload,
            "reason": reason[:512],
            "spilled_at_ms": time.time_ns() // 1_000_000,
        }
        line = json.dumps(record, sort_keys=True, default=str) + "\n"
        encoded = line.encode("utf-8")
        with self._lock:
            cur_size = spill_path.stat().st_size if spill_path.exists() else 0
            if cur_size + len(encoded) > self.max_disk_spill_bytes:
                return False
            spill_path.parent.mkdir(parents=True, exist_ok=True)
            with spill_path.open("a", encoding="utf-8", buffering=65536) as fh:
                fh.write(line)
            self._spill_count += 1
        return True

    def drain_disk_spill(self, max_items: int = 100) -> int:
        """Re-ingests spilled events back into the SQLite WAL outbox once capacity clears."""
        spill_path = self._spill_path()
        if spill_path is None or not spill_path.exists():
            return 0
        with self._lock:
            lines = [ln for ln in spill_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return 0
        drained = 0
        remaining: List[str] = []
        for idx, line in enumerate(lines):
            if drained >= max_items:
                remaining.extend(lines[idx:])
                break
            try:
                rec = json.loads(line)
                self.enqueue(
                    idempotency_key=str(rec["idempotency_key"]),
                    channel=str(rec["channel"]),
                    operation=str(rec["operation"]),
                    entity_id=str(rec["entity_id"]),
                    payload=rec["payload"],
                    reason=str(rec.get("reason", "drained_from_spill")),
                )
                drained += 1
            except OutboxBackpressureError:
                remaining.extend(lines[idx:])
                break
            except Exception as exc:
                self.quarantine_poisoned_payload(
                    idempotency_key=f"corrupt-spill-{uuid.uuid4().hex[:12]}",
                    channel="spill_recovery",
                    operation="drain_disk_spill",
                    entity_id=f"line-{idx}",
                    payload={"raw_line": line[:2048]},
                    error=f"Corrupt disk spill JSONL line: {exc}",
                )
                continue
        with self._lock:
            if remaining:
                spill_path.write_text("\n".join(remaining) + "\n", encoding="utf-8")
            else:
                spill_path.unlink(missing_ok=True)
            self._spill_count = len(remaining)
        return drained

    def quarantine_poisoned_payload(
        self,
        idempotency_key: str,
        channel: str,
        operation: str,
        entity_id: str,
        payload: Dict[str, Any],
        error: str,
    ) -> OutboxRecord:
        """Offloads non-retryable / poisoned payloads directly to the DEAD_LETTER queue (DLQ)."""
        now_ms = time.time_ns() // 1_000_000
        payload_json = json.dumps(payload, sort_keys=True, default=str)[: self.max_payload_bytes]
        op_id = f"dlq-{uuid.uuid4().hex[:16]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO outbox_messages (
                    op_id, idempotency_key, channel, operation, entity_id,
                    payload_json, status, attempts, max_attempts,
                    created_at_ms, updated_at_ms, next_attempt_at_ms, last_error
                )
                VALUES (?, ?, ?, ?, ?, ?, 'DEAD_LETTER', 1, 1, ?, ?, ?, ?)
                """,
                (
                    op_id,
                    idempotency_key,
                    channel,
                    operation,
                    entity_id,
                    payload_json,
                    now_ms,
                    now_ms,
                    now_ms,
                    error[:512],
                ),
            )
            self._conn.commit()
            self._append_event(
                {
                    "event": "dlq_quarantined",
                    "op_id": op_id,
                    "idempotency_key": idempotency_key,
                    "channel": channel,
                    "operation": operation,
                    "error": error[:256],
                    "ts_ms": now_ms,
                }
            )
        return OutboxRecord(
            op_id=op_id,
            idempotency_key=idempotency_key,
            channel=channel,
            operation=operation,
            entity_id=entity_id,
            payload=payload,
            created_at_ms=now_ms,
            updated_at_ms=now_ms,
            next_attempt_at_ms=now_ms,
            attempts=1,
            max_attempts=1,
            last_error=error[:512],
            status=OutboxStatus.DEAD_LETTER.value,
        )

    async def enqueue_async(
        self,
        idempotency_key: str,
        channel: str,
        operation: str,
        entity_id: str,
        payload: Dict[str, Any],
        reason: str = "",
        *,
        max_attempts: Optional[int] = None,
        next_attempt_at_ms: int = 0,
        op_prefix: str = "outbox-op",
    ) -> OutboxRecord:
        """Async wrapper executing enqueue off the event loop with bounded fsync event logging."""
        rec = await asyncio.to_thread(
            self.enqueue,
            idempotency_key,
            channel,
            operation,
            entity_id,
            payload,
            reason,
            max_attempts=max_attempts,
            next_attempt_at_ms=next_attempt_at_ms,
            op_prefix=op_prefix,
        )
        if self.event_bus_path is not None:
            line = json.dumps(
                {
                    "event": "queued_offline_async",
                    "op_id": rec.op_id,
                    "channel": channel,
                    "operation": operation,
                    "ts_ms": rec.created_at_ms,
                },
                sort_keys=True,
            ) + "\n"
            await buffered_append_async(
                self.event_bus_path,
                line,
                fsync_timeout_secs=self.fsync_timeout_secs,
            )
        return rec

    def health_snapshot(self) -> Dict[str, Any]:
        """Returns queue depth, DLQ count, rate-limiter rejections, disk spill, and breaker state."""
        spill_path = self._spill_path()
        return {
            "pending_count": self.pending_count(),
            "dead_letter_count": self.dead_letter_count(),
            "rate_limit_rejected": self.rate_limiter.rejected_count,
            "circuit_breaker": self.circuit_breaker.snapshot(),
            "disk_spill_bytes": spill_path.stat().st_size if (spill_path and spill_path.exists()) else 0,
            "aiofiles_enabled": _HAS_AIOFILES,
        }

    def enqueue(
        self,
        idempotency_key: str,
        channel: str,
        operation: str,
        entity_id: str,
        payload: Dict[str, Any],
        reason: str = "",
        *,
        max_attempts: Optional[int] = None,
        next_attempt_at_ms: int = 0,
        op_prefix: str = "outbox-op",
        traceparent: str = "",
        dedup_completed: bool = False,
    ) -> OutboxRecord:
        if not self.rate_limiter.try_acquire():
            raise OutboxRateLimitError(
                f"Outbox rate limit exceeded for channel '{channel}'"
            )
        now_ms = time.time_ns() // 1_000_000
        eff_max_attempts = max(1, int(max_attempts or self.default_max_attempts))
        payload_json = json.dumps(payload, sort_keys=True, default=str)
        if len(payload_json.encode("utf-8")) > self.max_payload_bytes:
            raise OutboxBackpressureError(
                f"Outbox payload exceeds max_payload_bytes ({self.max_payload_bytes})"
            )
        op_id = f"{op_prefix}-{uuid.uuid4().hex[:16]}"

        def _tx() -> OutboxRecord:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    if dedup_completed:
                        done = self._conn.execute(
                            "SELECT updated_at_ms FROM outbox_idempotency_ledger "
                            "WHERE idempotency_key = ? AND status = 'COMPLETED'",
                            (idempotency_key,),
                        ).fetchone()
                        if done:
                            self._conn.commit()
                            return OutboxRecord(
                                op_id=f"completed-{idempotency_key[:16]}",
                                idempotency_key=idempotency_key,
                                channel=channel,
                                operation=operation,
                                entity_id=entity_id,
                                payload=payload,
                                created_at_ms=int(done[0]),
                                updated_at_ms=int(done[0]),
                                status=OutboxStatus.DELIVERED.value,
                                traceparent=traceparent,
                            )

                    existing = self._conn.execute(
                        """
                        SELECT op_id, idempotency_key, channel, operation, entity_id, payload_json,
                               status, attempts, max_attempts, created_at_ms, updated_at_ms,
                               next_attempt_at_ms, last_error, lease_owner, lease_token,
                               lease_expires_at_ms, traceparent
                        FROM outbox_messages
                        WHERE idempotency_key = ? AND status IN ('PENDING', 'IN_FLIGHT')
                        LIMIT 1
                        """,
                        (idempotency_key,),
                    ).fetchone()
                    if existing:
                        self._conn.commit()
                        return self._row_to_record(existing)

                    active_row = self._conn.execute(
                        "SELECT COUNT(*) FROM outbox_messages WHERE status IN ('PENDING', 'IN_FLIGHT')"
                    ).fetchone()
                    active_count = int(active_row[0]) if active_row else 0
                    if active_count >= self.max_pending_messages:
                        self._conn.rollback()
                        if self.spill_to_disk(idempotency_key, channel, operation, entity_id, payload, reason):
                            return OutboxRecord(
                                op_id=f"spill-{uuid.uuid4().hex[:16]}",
                                idempotency_key=idempotency_key,
                                channel=channel,
                                operation=operation,
                                entity_id=entity_id,
                                payload=payload,
                                created_at_ms=now_ms,
                                updated_at_ms=now_ms,
                                next_attempt_at_ms=int(next_attempt_at_ms),
                                attempts=0,
                                max_attempts=eff_max_attempts,
                                last_error=f"spilled_to_disk:{reason[:256]}",
                                status=OutboxStatus.PENDING.value,
                                traceparent=traceparent,
                            )
                        raise OutboxBackpressureError(
                            f"Outbox backpressure ceiling reached ({active_count}/{self.max_pending_messages})"
                        )

                    self._conn.execute(
                        """
                        INSERT INTO outbox_messages (
                            op_id, idempotency_key, channel, operation, entity_id,
                            payload_json, status, attempts, max_attempts,
                            created_at_ms, updated_at_ms, next_attempt_at_ms, last_error, traceparent
                        )
                        VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            op_id,
                            idempotency_key,
                            channel,
                            operation,
                            entity_id,
                            payload_json,
                            eff_max_attempts,
                            now_ms,
                            now_ms,
                            int(next_attempt_at_ms),
                            reason[:512],
                            traceparent[:128],
                        ),
                    )
                    self._conn.commit()
                except sqlite3.IntegrityError:
                    self._conn.rollback()
                    dup = self._conn.execute(
                        """
                        SELECT op_id, idempotency_key, channel, operation, entity_id, payload_json,
                               status, attempts, max_attempts, created_at_ms, updated_at_ms,
                               next_attempt_at_ms, last_error, lease_owner, lease_token,
                               lease_expires_at_ms, traceparent
                        FROM outbox_messages
                        WHERE idempotency_key = ? AND status IN ('PENDING', 'IN_FLIGHT')
                        LIMIT 1
                        """,
                        (idempotency_key,),
                    ).fetchone()
                    if dup:
                        return self._row_to_record(dup)
                    raise
                except Exception:
                    self._conn.rollback()
                    raise

                if self.ring is not None:
                    staged = {
                        "op_id": op_id,
                        "idempotency_key": idempotency_key,
                        "channel": channel,
                        "operation": operation,
                        "entity_id": entity_id,
                        "payload": payload,
                        "created_at_ms": now_ms,
                        "traceparent": traceparent,
                    }
                    self.ring.push(canonical_json_bytes(staged))
                self._append_event(
                    {
                        "event": "queued_offline",
                        "op_id": op_id,
                        "idempotency_key": idempotency_key,
                        "channel": channel,
                        "operation": operation,
                        "reason": reason[:256],
                        "traceparent": traceparent,
                        "ts_ms": now_ms,
                    }
                )
            return OutboxRecord(
                op_id=op_id,
                idempotency_key=idempotency_key,
                channel=channel,
                operation=operation,
                entity_id=entity_id,
                payload=payload,
                created_at_ms=now_ms,
                updated_at_ms=now_ms,
                next_attempt_at_ms=int(next_attempt_at_ms),
                attempts=0,
                max_attempts=eff_max_attempts,
                last_error=reason[:512],
                status=OutboxStatus.PENDING.value,
                traceparent=traceparent,
            )

        return self._run_with_busy_retry(_tx)

    def _count_status(self, status: str, channel: Optional[str] = None) -> int:
        with self._lock:
            if channel:
                row = self._conn.execute(
                    "SELECT COUNT(*) FROM outbox_messages WHERE status = ? AND channel = ?",
                    (status, channel),
                ).fetchone()
            else:
                row = self._conn.execute(
                    "SELECT COUNT(*) FROM outbox_messages WHERE status = ?",
                    (status,),
                ).fetchone()
            return int(row[0]) if row else 0

    def pending_count(self, channel: Optional[str] = None) -> int:
        return self._count_status(OutboxStatus.PENDING.value, channel=channel)

    def dead_letter_count(self, channel: Optional[str] = None) -> int:
        return self._count_status(OutboxStatus.DEAD_LETTER.value, channel=channel)

    def list_dead_letters(self, channel: Optional[str] = None, limit: int = 32) -> List[OutboxRecord]:
        with self._lock:
            if channel:
                rows = self._conn.execute(
                    """
                    SELECT op_id, idempotency_key, channel, operation, entity_id, payload_json,
                           status, attempts, max_attempts, created_at_ms, updated_at_ms,
                           next_attempt_at_ms, last_error
                    FROM outbox_messages
                    WHERE status = 'DEAD_LETTER' AND channel = ?
                    ORDER BY seq ASC LIMIT ?
                    """,
                    (channel, max(1, int(limit))),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT op_id, idempotency_key, channel, operation, entity_id, payload_json,
                           status, attempts, max_attempts, created_at_ms, updated_at_ms,
                           next_attempt_at_ms, last_error
                    FROM outbox_messages
                    WHERE status = 'DEAD_LETTER'
                    ORDER BY seq ASC LIMIT ?
                    """,
                    (max(1, int(limit)),),
                ).fetchall()
            return [self._row_to_record(r) for r in rows]

    def peek_batch(
        self,
        max_batch: int = 32,
        channel: Optional[str] = None,
        *,
        respect_backoff: bool = True,
        now_ms: Optional[int] = None,
    ) -> List[OutboxRecord]:
        self._drain_ring()
        eff_now = time.time_ns() // 1_000_000 if now_ms is None else int(now_ms)
        with self._lock:
            self._recover_expired_leases_locked(eff_now)
            backoff_clause = "AND next_attempt_at_ms <= ?" if respect_backoff else ""
            params: List[Any] = [OutboxStatus.PENDING.value]
            if channel:
                chan_clause = "AND channel = ?"
                params.append(channel)
            else:
                chan_clause = ""
            if respect_backoff:
                params.append(eff_now)
            params.append(max(1, int(max_batch)))

            rows = self._conn.execute(
                f"""
                SELECT op_id, idempotency_key, channel, operation, entity_id, payload_json,
                       status, attempts, max_attempts, created_at_ms, updated_at_ms,
                       next_attempt_at_ms, last_error
                FROM outbox_messages
                WHERE status = ? {chan_clause} {backoff_clause}
                ORDER BY seq ASC LIMIT ?
                """,
                tuple(params),
            ).fetchall()
            self._conn.commit()
            return [self._row_to_record(r) for r in rows]

    def claim_due_batch(
        self,
        max_batch: int = 32,
        channel: Optional[str] = None,
        *,
        respect_backoff: bool = True,
        now_ms: Optional[int] = None,
        lease_owner: str = "",
        lease_duration_ms: Optional[int] = None,
    ) -> List[OutboxRecord]:
        """Atomically leases due PENDING rows as IN_FLIGHT for exclusive replay."""
        self._drain_ring()
        eff_now = time.time_ns() // 1_000_000 if now_ms is None else int(now_ms)
        eff_lease_ms = max(100, int(lease_duration_ms)) if lease_duration_ms is not None else self.in_flight_lease_ms
        lease_exp = eff_now + eff_lease_ms
        owner_val = str(lease_owner or f"worker-{threading.get_ident()}")

        def _tx() -> List[OutboxRecord]:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    self._recover_expired_leases_locked(eff_now)
                    backoff_clause = "AND next_attempt_at_ms <= ?" if respect_backoff else ""
                    params: List[Any] = [OutboxStatus.PENDING.value]
                    if channel:
                        chan_clause = "AND channel = ?"
                        params.append(channel)
                    else:
                        chan_clause = ""
                    if respect_backoff:
                        params.append(eff_now)
                    params.append(max(1, int(max_batch)))

                    rows = self._conn.execute(
                        f"""
                        SELECT op_id, idempotency_key, channel, operation, entity_id, payload_json,
                               status, attempts, max_attempts, created_at_ms, updated_at_ms,
                               next_attempt_at_ms, last_error, lease_owner, lease_token,
                               lease_expires_at_ms, traceparent
                        FROM outbox_messages
                        WHERE status = ? {chan_clause} {backoff_clause}
                        ORDER BY seq ASC LIMIT ?
                        """,
                        tuple(params),
                    ).fetchall()
                    claimed: List[OutboxRecord] = []
                    for r in rows:
                        rec = self._row_to_record(r)
                        token = uuid.uuid4().hex
                        cur = self._conn.execute(
                            """
                            UPDATE outbox_messages
                            SET status = 'IN_FLIGHT',
                                updated_at_ms = ?,
                                lease_owner = ?,
                                lease_token = ?,
                                lease_expires_at_ms = ?
                            WHERE op_id = ? AND status = 'PENDING'
                            """,
                            (eff_now, owner_val, token, lease_exp, rec.op_id),
                        )
                        if cur.rowcount == 1:
                            rec.status = OutboxStatus.IN_FLIGHT.value
                            rec.updated_at_ms = eff_now
                            rec.lease_owner = owner_val
                            rec.lease_token = token
                            rec.lease_expires_at_ms = lease_exp
                            claimed.append(rec)
                    self._conn.commit()
                    return claimed
                except Exception:
                    self._conn.rollback()
                    raise

        return self._run_with_busy_retry(_tx)

    def get_active_lease(self, op_id: str) -> Optional[Dict[str, Any]]:
        """Returns active distributed lease metadata for `op_id`, if held."""
        with self._lock:
            row = self._conn.execute(
                "SELECT status, lease_owner, lease_token, lease_expires_at_ms FROM outbox_messages WHERE op_id = ?",
                (op_id,),
            ).fetchone()
            if not row or row[0] != OutboxStatus.IN_FLIGHT.value:
                return None
            return {
                "op_id": op_id,
                "lease_owner": str(row[1]),
                "lease_token": str(row[2]),
                "lease_expires_at_ms": int(row[3]),
            }

    def release_lease(self, op_id: str, lease_token: str) -> bool:
        """Releases an IN_FLIGHT lease back to PENDING only if `lease_token` matches."""
        now_ms = time.time_ns() // 1_000_000

        def _tx() -> bool:
            with self._lock:
                cur = self._conn.execute(
                    """
                    UPDATE outbox_messages
                    SET status = 'PENDING',
                        updated_at_ms = ?,
                        lease_owner = '',
                        lease_token = '',
                        lease_expires_at_ms = 0
                    WHERE op_id = ? AND status = 'IN_FLIGHT' AND lease_token = ?
                    """,
                    (now_ms, op_id, lease_token),
                )
                self._conn.commit()
                return cur.rowcount == 1

        return bool(self._run_with_busy_retry(_tx))

    def reap_stale_leases(self, now_ms: Optional[int] = None) -> int:
        """Reclaims expired IN_FLIGHT leases back to PENDING and returns the count recovered."""
        eff_now = time.time_ns() // 1_000_000 if now_ms is None else int(now_ms)
        cutoff = eff_now - self.in_flight_lease_ms

        def _tx() -> int:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    cur = self._conn.execute(
                        """
                        UPDATE outbox_messages
                        SET status = 'PENDING',
                            updated_at_ms = ?,
                            lease_owner = '',
                            lease_token = '',
                            lease_expires_at_ms = 0
                        WHERE status = 'IN_FLIGHT'
                          AND ((lease_expires_at_ms > 0 AND lease_expires_at_ms <= ?)
                               OR (lease_expires_at_ms = 0 AND updated_at_ms <= ?))
                        """,
                        (eff_now, eff_now, cutoff),
                    )
                    self._conn.commit()
                    return int(cur.rowcount)
                except Exception:
                    self._conn.rollback()
                    raise

        return int(self._run_with_busy_retry(_tx))

    def mark_delivered(
        self,
        op_id: str,
        *,
        response: Optional[Dict[str, Any]] = None,
        lease_token: Optional[str] = None,
    ) -> bool:
        now_ms = time.time_ns() // 1_000_000

        def _tx() -> bool:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    if lease_token is not None:
                        cur = self._conn.execute(
                            """
                            UPDATE outbox_messages
                            SET status = 'DELIVERED',
                                updated_at_ms = ?,
                                lease_owner = '',
                                lease_token = '',
                                lease_expires_at_ms = 0
                            WHERE op_id = ? AND status = 'IN_FLIGHT' AND lease_token = ?
                            """,
                            (now_ms, op_id, lease_token),
                        )
                    else:
                        cur = self._conn.execute(
                            """
                            UPDATE outbox_messages
                            SET status = 'DELIVERED',
                                updated_at_ms = ?,
                                lease_owner = '',
                                lease_token = '',
                                lease_expires_at_ms = 0
                            WHERE op_id = ?
                            """,
                            (now_ms, op_id),
                        )
                    if cur.rowcount == 0:
                        self._conn.rollback()
                        return False
                    row = self._conn.execute(
                        "SELECT idempotency_key, channel, operation, entity_id FROM outbox_messages WHERE op_id = ?",
                        (op_id,),
                    ).fetchone()
                    if row and response is not None:
                        raw_json = json.dumps(response, sort_keys=True, default=str)
                        digest = hashlib.blake2b(raw_json.encode("utf-8"), digest_size=32).hexdigest()
                        self._conn.execute(
                            """
                            INSERT INTO outbox_idempotency_ledger
                                (idempotency_key, channel, operation, entity_id, status, response_json, response_blake2b, created_at_ms, updated_at_ms)
                            VALUES (?, ?, ?, ?, 'COMPLETED', ?, ?, ?, ?)
                            ON CONFLICT(idempotency_key) DO UPDATE SET
                                status='COMPLETED',
                                response_json=excluded.response_json,
                                response_blake2b=excluded.response_blake2b,
                                updated_at_ms=excluded.updated_at_ms
                            """,
                            (row[0], row[1], row[2], row[3], raw_json, digest, now_ms, now_ms),
                        )
                    self._conn.commit()
                except Exception:
                    self._conn.rollback()
                    raise
                self._append_event({"event": "replayed", "op_id": op_id, "ts_ms": now_ms})
                return True

        return bool(self._run_with_busy_retry(_tx))

    def mark_failed(
        self,
        op_id: str,
        error: str,
        *,
        retryable: bool = True,
        backoff_base_ms: Optional[float] = None,
        backoff_max_ms: Optional[float] = None,
        retry_after_secs: Optional[float] = None,
        now_ms: Optional[int] = None,
        deterministic_jitter: bool = False,
        full_jitter: bool = True,
        lease_token: Optional[str] = None,
    ) -> OutboxStatus:
        eff_now = time.time_ns() // 1_000_000 if now_ms is None else int(now_ms)

        def _tx() -> OutboxStatus:
            with self._lock:
                self._conn.execute("BEGIN IMMEDIATE;")
                try:
                    row = self._conn.execute(
                        "SELECT attempts, max_attempts, idempotency_key, status, lease_token FROM outbox_messages WHERE op_id = ?",
                        (op_id,),
                    ).fetchone()
                    if not row:
                        self._conn.rollback()
                        return OutboxStatus.DEAD_LETTER
                    if lease_token is not None and (str(row[3]) != OutboxStatus.IN_FLIGHT.value or str(row[4]) != lease_token):
                        self._conn.rollback()
                        return OutboxStatus(str(row[3])) if str(row[3]) in OutboxStatus._value2member_map_ else OutboxStatus.PENDING
                    new_attempts = int(row[0]) + 1
                    max_att = max(1, int(row[1]))
                    idem_key = str(row[2])

                    if (not retryable) or new_attempts >= max_att:
                        next_status = OutboxStatus.DEAD_LETTER
                        next_attempt_at_ms = eff_now
                    else:
                        next_status = OutboxStatus.PENDING
                        if full_jitter and not deterministic_jitter:
                            eff_base = max(1.0, float(backoff_base_ms or self.default_backoff_base_ms))
                            eff_max = max(eff_base, float(backoff_max_ms or self.default_backoff_max_ms))
                            cap_ms = min(eff_max, eff_base * (2.0 ** (new_attempts - 1)))
                            delay_ms = random.random() * cap_ms
                        else:
                            delay_ms = compute_exponential_backoff_ms(
                                new_attempts,
                                base_ms=backoff_base_ms or self.default_backoff_base_ms,
                                max_ms=backoff_max_ms or self.default_backoff_max_ms,
                                deterministic_key=(idem_key if deterministic_jitter else None),
                            )
                        if retry_after_secs is not None and retry_after_secs > 0.0:
                            delay_ms = max(delay_ms, float(retry_after_secs) * 1000.0)
                        next_attempt_at_ms = eff_now + int(round(delay_ms))

                    self._conn.execute(
                        """
                        UPDATE outbox_messages
                        SET attempts = ?,
                            status = ?,
                            last_error = ?,
                            updated_at_ms = ?,
                            next_attempt_at_ms = ?,
                            lease_owner = '',
                            lease_token = '',
                            lease_expires_at_ms = 0
                        WHERE op_id = ?
                        """,
                        (new_attempts, next_status.value, error[:512], eff_now, next_attempt_at_ms, op_id),
                    )
                    self._conn.commit()
                except Exception:
                    self._conn.rollback()
                    raise
                self._append_event(
                    {
                        "event": "replay_failed",
                        "op_id": op_id,
                        "status": next_status.value,
                        "attempts": new_attempts,
                        "next_attempt_at_ms": next_attempt_at_ms,
                        "error": error[:256],
                        "ts_ms": eff_now,
                    }
                )
                return next_status

        return self._run_with_busy_retry(_tx)

    def requeue_dead_letter(self, op_id: str) -> bool:
        now_ms = time.time_ns() // 1_000_000
        with self._lock:
            cur = self._conn.execute(
                """
                UPDATE outbox_messages
                SET status = 'PENDING', attempts = 0, next_attempt_at_ms = 0, updated_at_ms = ?
                WHERE op_id = ? AND status = 'DEAD_LETTER'
                """,
                (now_ms, op_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def close(self) -> None:
        if self.ring is not None:
            self.ring.close()
        with self._lock:
            self._conn.close()


_OUTBOX_REGISTRY_LOCK = threading.Lock()
_SHARED_OUTBOXES: Dict[str, PersistentTransactionalOutbox] = {}


def get_shared_outbox(
    namespace: str = "default",
    *,
    db_path: Optional[Path] = None,
    strict_acid: bool = True,
) -> PersistentTransactionalOutbox:
    """Returns a keyed singleton `PersistentTransactionalOutbox` backed by dynamic storage paths."""
    key = namespace.strip().lower() or "default"
    with _OUTBOX_REGISTRY_LOCK:
        existing = _SHARED_OUTBOXES.get(key)
        if existing is not None:
            return existing
        if db_path is None:
            from integrations.storage_paths import resolve_storage_paths

            paths = resolve_storage_paths(create_local_dirs=True)
            safe_key = "".join(c if c.isalnum() or c in ("-", "_") else "_" for c in key)
            eff_db = paths.outbox_dir / f"{safe_key}_outbox.db"
            eff_log = paths.outbox_dir / f"{safe_key}_events.jsonl"
        else:
            eff_db = Path(db_path)
            eff_log = eff_db.with_suffix(".events.jsonl")
        ob = PersistentTransactionalOutbox(
            eff_db,
            event_bus_path=eff_log,
            strict_acid=strict_acid,
        )
        _SHARED_OUTBOXES[key] = ob
        return ob


def reset_shared_outbox_registry() -> None:
    """Closes and clears all cached singleton outboxes (used in tests/shutdown)."""
    with _OUTBOX_REGISTRY_LOCK:
        for ob in _SHARED_OUTBOXES.values():
            try:
                ob.close()
            except Exception:
                pass
        _SHARED_OUTBOXES.clear()
