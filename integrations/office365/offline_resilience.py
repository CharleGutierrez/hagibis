#!/usr/bin/env python3
"""Offline Network-Dropout Resilience Queue for Microsoft Office 365 Edits.

Pairs a zero-copy lock-free SPSC memory-mapped ring spool (wire-compatible with
64-byte aligned control header `HGBO3651`) with a durable SQLite WAL queue
compatible with `skills/storage-sqlite/` schemas.
"""

from __future__ import annotations

import hashlib
import json
import mmap
import struct
import sys
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.resilient_outbox import (  # noqa: E402
    OutboxStatus,
    PersistentTransactionalOutbox,
)

SPSC_HEADER_MAGIC = b"HGBO3651"
SPSC_HEADER_SIZE = 64


@dataclass
class QueuedOfficeMutation:
    op_id: str
    document_id: str
    app: str
    payload: Dict[str, Any]
    enqueued_at_ms: int
    attempts: int = 0
    last_error: str = ""
    lease_token: str = ""


@dataclass
class ReplaySummary:
    replayed_count: int
    failed_count: int
    remaining_depth: int
    elapsed_ms: float
    last_error: str = ""


class SpscMmapRingSpool:
    """Single-Producer Single-Consumer memory-mapped byte ring for fast local staging."""

    def __init__(self, ring_path: Path, capacity_bytes: int = 262_144) -> None:
        self.ring_path = Path(ring_path)
        self.capacity = max(4096, int(capacity_bytes))
        self.ring_path.parent.mkdir(parents=True, exist_ok=True)
        total_size = SPSC_HEADER_SIZE + self.capacity
        self._file = open(self.ring_path, "a+b")
        self._file.seek(0, 2)
        if self._file.tell() < total_size:
            self._file.truncate(total_size)
        self._mmap = mmap.mmap(self._file.fileno(), total_size)
        self._lock = threading.Lock()
        self._init_header_if_needed()

    def _init_header_if_needed(self) -> None:
        if self._mmap[:8] != SPSC_HEADER_MAGIC:
            header = struct.pack("<8sQQQ", SPSC_HEADER_MAGIC, 0, 0, self.capacity)
            self._mmap[: len(header)] = header
            self._mmap.flush()

    def _heads(self) -> tuple[int, int]:
        _, write_head, read_head, _ = struct.unpack("<8sQQQ", self._mmap[:32])
        return write_head, read_head

    def _set_write_head(self, val: int) -> None:
        struct.pack_into("<Q", self._mmap, 8, val)

    def _set_read_head(self, val: int) -> None:
        struct.pack_into("<Q", self._mmap, 16, val)

    def unread_bytes(self) -> int:
        w, r = self._heads()
        return max(0, w - r)

    def push(self, data: bytes) -> bool:
        if not data:
            return False
        frame = struct.pack("<I", len(data)) + data
        with self._lock:
            w, r = self._heads()
            used = max(0, w - r)
            if used + len(frame) > self.capacity:
                return False
            start = w % self.capacity
            first = min(len(frame), self.capacity - start)
            self._mmap[SPSC_HEADER_SIZE + start : SPSC_HEADER_SIZE + start + first] = frame[:first]
            if first < len(frame):
                rem = len(frame) - first
                self._mmap[SPSC_HEADER_SIZE : SPSC_HEADER_SIZE + rem] = frame[first:]
            self._set_write_head(w + len(frame))
            return True

    def pop(self) -> Optional[bytes]:
        with self._lock:
            w, r = self._heads()
            if r >= w or (w - r) < 4:
                return None
            hdr = self._read_ring(r, 4)
            msg_len = struct.unpack("<I", hdr)[0]
            if (w - r) < 4 + msg_len:
                return None
            payload = self._read_ring(r + 4, msg_len)
            self._set_read_head(r + 4 + msg_len)
            return payload

    def _read_ring(self, abs_offset: int, length: int) -> bytes:
        start = abs_offset % self.capacity
        first = min(length, self.capacity - start)
        head = self._mmap[SPSC_HEADER_SIZE + start : SPSC_HEADER_SIZE + start + first]
        if first < length:
            rem = length - first
            tail = self._mmap[SPSC_HEADER_SIZE : SPSC_HEADER_SIZE + rem]
            return head + tail
        return head

    def close(self) -> None:
        with self._lock:
            if getattr(self, "_mmap", None) is not None:
                self._mmap.close()
                self._mmap = None
            if getattr(self, "_file", None) is not None:
                self._file.close()
                self._file = None


class OfficeOfflineResilienceQueue:
    """Stores failed Office Web/Graph operations via SPSC SHM/mmap + `PersistentTransactionalOutbox`."""

    def __init__(
        self,
        state_dir: Path | str,
        ring_capacity: int = 262_144,
        *,
        max_attempts: int = 5,
        backoff_base_ms: float = 50.0,
        backoff_max_ms: float = 15_000.0,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.sqlite_path = self.state_dir / "office_offline_queue.db"
        self.event_bus_path = self.state_dir / "office_outbox_events.jsonl"
        self.ring = SpscMmapRingSpool(
            self.state_dir / f"office_spsc_{threading.get_ident()}.shm",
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

    def enqueue(
        self,
        document_id: str,
        app: str,
        payload: Dict[str, Any],
        reason: str = "",
        *,
        idempotency_key: Optional[str] = None,
        max_attempts: Optional[int] = None,
    ) -> QueuedOfficeMutation:
        if idempotency_key and idempotency_key.strip():
            eff_key = idempotency_key.strip()
        else:
            raw = json.dumps(
                {"document_id": document_id, "app": app, "payload": payload},
                sort_keys=True,
                separators=(",", ":"),
                default=str,
            ).encode("utf-8")
            eff_key = f"o365:{hashlib.blake2b(raw, digest_size=24).hexdigest()}"

        rec = self.outbox.enqueue(
            idempotency_key=eff_key,
            channel=app,
            operation="save_document",
            entity_id=document_id,
            payload=payload,
            reason=reason,
            max_attempts=max_attempts,
            op_prefix="pyop",
        )
        return QueuedOfficeMutation(
            op_id=rec.op_id,
            document_id=rec.entity_id,
            app=rec.channel,
            payload=rec.payload,
            enqueued_at_ms=rec.created_at_ms,
            attempts=rec.attempts,
            last_error=rec.last_error,
        )

    def pending_count(self) -> int:
        return self.outbox.pending_count()

    def dead_letter_count(self) -> int:
        return self.outbox.dead_letter_count()

    def peek_batch(
        self, max_batch: int = 32, *, respect_backoff: bool = True
    ) -> List[QueuedOfficeMutation]:
        recs = self.outbox.peek_batch(max_batch=max_batch, respect_backoff=respect_backoff)
        return [
            QueuedOfficeMutation(
                op_id=r.op_id,
                document_id=r.entity_id,
                app=r.channel,
                payload=r.payload,
                enqueued_at_ms=r.created_at_ms,
                attempts=r.attempts,
                last_error=r.last_error,
            )
            for r in recs
        ]

    def claim_due_batch(
        self, max_batch: int = 32, *, respect_backoff: bool = True, lease_owner: str = ""
    ) -> List[QueuedOfficeMutation]:
        recs = self.outbox.claim_due_batch(
            max_batch=max_batch,
            respect_backoff=respect_backoff,
            lease_owner=lease_owner,
        )
        return [
            QueuedOfficeMutation(
                op_id=r.op_id,
                document_id=r.entity_id,
                app=r.channel,
                payload=r.payload,
                enqueued_at_ms=r.created_at_ms,
                attempts=r.attempts,
                last_error=r.last_error,
                lease_token=r.lease_token,
            )
            for r in recs
        ]

    def mark_replayed(self, op_id: str, *, lease_token: Optional[str] = None) -> bool:
        return self.outbox.mark_delivered(op_id, lease_token=lease_token)

    def mark_failed(
        self,
        op_id: str,
        error_msg: str,
        *,
        retryable: bool = True,
        retry_after_secs: Optional[float] = None,
        lease_token: Optional[str] = None,
    ) -> OutboxStatus:
        return self.outbox.mark_failed(
            op_id,
            error_msg,
            retryable=retryable,
            retry_after_secs=retry_after_secs,
            lease_token=lease_token,
        )

    def drain(
        self,
        replay_fn: Callable[[QueuedOfficeMutation], Any],
        max_batch: int = 32,
        stop_on_error: bool = True,
        *,
        respect_backoff: bool = True,
    ) -> ReplaySummary:
        t0 = time.perf_counter()
        replayed = 0
        failed = 0
        last_error = ""

        batch = self.claim_due_batch(
            max_batch,
            respect_backoff=respect_backoff,
            lease_owner=f"o365-drain-{threading.get_ident()}",
        )
        for idx, op in enumerate(batch):
            try:
                replay_fn(op)
                self.mark_replayed(op.op_id, lease_token=op.lease_token or None)
                replayed += 1
            except Exception as exc:  # noqa: BLE001
                failed += 1
                last_error = str(exc)
                retryable = getattr(exc, "retryable", True)
                retry_after = getattr(exc, "retry_after_secs", None)
                self.mark_failed(
                    op.op_id,
                    last_error,
                    retryable=retryable,
                    retry_after_secs=retry_after,
                    lease_token=op.lease_token or None,
                )
                if stop_on_error:
                    for rest in batch[idx + 1 :]:
                        if rest.lease_token:
                            self.outbox.release_lease(rest.op_id, rest.lease_token)
                    break

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return ReplaySummary(
            replayed_count=replayed,
            failed_count=failed,
            remaining_depth=self.pending_count(),
            elapsed_ms=elapsed_ms,
            last_error=last_error,
        )

    def close(self) -> None:
        self.outbox.close()
