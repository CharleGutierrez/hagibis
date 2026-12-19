#!/usr/bin/env python3
"""Shared Transactional Outbox & Exponential Backoff Engine (`integrations/`).

Standardizes persistent offline queueing, idempotency deduplication, atomic lease
claiming, exponential backoff with jitter, dead-letter quarantine, and optional
SPSC mmap ring spooling across `integrations/erp_suite/` and
`integrations/office365/` without duplicating persistence logic.
"""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import threading
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


class OutboxStatus(str, Enum):
    PENDING = "PENDING"
    IN_FLIGHT = "IN_FLIGHT"
    DELIVERED = "DELIVERED"
    DEAD_LETTER = "DEAD_LETTER"


class OutboxBackpressureError(RuntimeError):
    """Raised when outbox pending queue depth or payload size exceeds configured SLA limits."""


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

        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.sqlite_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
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
                last_error TEXT NOT NULL DEFAULT ''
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

    def _append_event(self, record: Dict[str, Any]) -> None:
        if self.event_bus_path is None:
            return
        try:
            if self.event_bus_path.exists() and self.event_bus_path.stat().st_size >= self.max_event_log_bytes:
                rotated = self.event_bus_path.with_suffix(self.event_bus_path.suffix + ".1")
                self.event_bus_path.replace(rotated)
        except OSError:
            pass
        line = json.dumps(record, sort_keys=True, default=str)
        with self.event_bus_path.open("a", encoding="utf-8") as fh:
            fh.write(line + "\n")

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
        )

    def _recover_expired_leases_locked(self, now_ms: int) -> None:
        cutoff = now_ms - self.in_flight_lease_ms
        self._conn.execute(
            """
            UPDATE outbox_messages
            SET status = 'PENDING', updated_at_ms = ?
            WHERE status = 'IN_FLIGHT' AND updated_at_ms <= ?
            """,
            (now_ms, cutoff),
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
    ) -> OutboxRecord:
        now_ms = time.time_ns() // 1_000_000
        eff_max_attempts = max(1, int(max_attempts or self.default_max_attempts))
        payload_json = json.dumps(payload, sort_keys=True, default=str)
        if len(payload_json.encode("utf-8")) > self.max_payload_bytes:
            raise OutboxBackpressureError(
                f"Outbox payload exceeds max_payload_bytes ({self.max_payload_bytes})"
            )
        op_id = f"{op_prefix}-{uuid.uuid4().hex[:16]}"

        with self._lock:
            existing = self._conn.execute(
                """
                SELECT op_id, idempotency_key, channel, operation, entity_id, payload_json,
                       status, attempts, max_attempts, created_at_ms, updated_at_ms,
                       next_attempt_at_ms, last_error
                FROM outbox_messages
                WHERE idempotency_key = ? AND status IN ('PENDING', 'IN_FLIGHT')
                LIMIT 1
                """,
                (idempotency_key,),
            ).fetchone()
            if existing:
                return self._row_to_record(existing)

            active_row = self._conn.execute(
                "SELECT COUNT(*) FROM outbox_messages WHERE status IN ('PENDING', 'IN_FLIGHT')"
            ).fetchone()
            active_count = int(active_row[0]) if active_row else 0
            if active_count >= self.max_pending_messages:
                raise OutboxBackpressureError(
                    f"Outbox backpressure ceiling reached ({active_count}/{self.max_pending_messages})"
                )

            self._conn.execute(
                """
                INSERT INTO outbox_messages (
                    op_id, idempotency_key, channel, operation, entity_id,
                    payload_json, status, attempts, max_attempts,
                    created_at_ms, updated_at_ms, next_attempt_at_ms, last_error
                )
                VALUES (?, ?, ?, ?, ?, ?, 'PENDING', 0, ?, ?, ?, ?, ?)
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
                ),
            )
            self._conn.commit()
            if self.ring is not None:
                staged = {
                    "op_id": op_id,
                    "idempotency_key": idempotency_key,
                    "channel": channel,
                    "operation": operation,
                    "entity_id": entity_id,
                    "payload": payload,
                    "created_at_ms": now_ms,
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
        )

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
    ) -> List[OutboxRecord]:
        """Atomically leases due PENDING rows as IN_FLIGHT for exclusive replay."""
        self._drain_ring()
        eff_now = time.time_ns() // 1_000_000 if now_ms is None else int(now_ms)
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
                           next_attempt_at_ms, last_error
                    FROM outbox_messages
                    WHERE status = ? {chan_clause} {backoff_clause}
                    ORDER BY seq ASC LIMIT ?
                    """,
                    tuple(params),
                ).fetchall()
                claimed: List[OutboxRecord] = []
                for r in rows:
                    rec = self._row_to_record(r)
                    self._conn.execute(
                        "UPDATE outbox_messages SET status = 'IN_FLIGHT', updated_at_ms = ? WHERE op_id = ?",
                        (eff_now, rec.op_id),
                    )
                    rec.status = OutboxStatus.IN_FLIGHT.value
                    rec.updated_at_ms = eff_now
                    claimed.append(rec)
                self._conn.commit()
                return claimed
            except Exception:
                self._conn.rollback()
                raise

    def mark_delivered(
        self,
        op_id: str,
        *,
        response: Optional[Dict[str, Any]] = None,
    ) -> None:
        now_ms = time.time_ns() // 1_000_000
        with self._lock:
            row = self._conn.execute(
                "SELECT idempotency_key, channel, operation, entity_id FROM outbox_messages WHERE op_id = ?",
                (op_id,),
            ).fetchone()
            self._conn.execute(
                "UPDATE outbox_messages SET status = 'DELIVERED', updated_at_ms = ? WHERE op_id = ?",
                (now_ms, op_id),
            )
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
            self._append_event({"event": "replayed", "op_id": op_id, "ts_ms": now_ms})

    def mark_failed(
        self,
        op_id: str,
        error: str,
        *,
        retryable: bool = True,
        backoff_base_ms: Optional[float] = None,
        backoff_max_ms: Optional[float] = None,
        now_ms: Optional[int] = None,
        deterministic_jitter: bool = False,
    ) -> OutboxStatus:
        eff_now = time.time_ns() // 1_000_000 if now_ms is None else int(now_ms)
        with self._lock:
            row = self._conn.execute(
                "SELECT attempts, max_attempts, idempotency_key FROM outbox_messages WHERE op_id = ?",
                (op_id,),
            ).fetchone()
            if not row:
                return OutboxStatus.DEAD_LETTER
            new_attempts = int(row[0]) + 1
            max_att = max(1, int(row[1]))
            idem_key = str(row[2])

            if (not retryable) or new_attempts >= max_att:
                next_status = OutboxStatus.DEAD_LETTER
                next_attempt_at_ms = eff_now
            else:
                next_status = OutboxStatus.PENDING
                delay_ms = compute_exponential_backoff_ms(
                    new_attempts,
                    base_ms=backoff_base_ms or self.default_backoff_base_ms,
                    max_ms=backoff_max_ms or self.default_backoff_max_ms,
                    deterministic_key=(idem_key if deterministic_jitter else None),
                )
                next_attempt_at_ms = eff_now + int(round(delay_ms))

            self._conn.execute(
                """
                UPDATE outbox_messages
                SET attempts = ?,
                    status = ?,
                    last_error = ?,
                    updated_at_ms = ?,
                    next_attempt_at_ms = ?
                WHERE op_id = ?
                """,
                (new_attempts, next_status.value, error[:512], eff_now, next_attempt_at_ms, op_id),
            )
            self._conn.commit()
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
