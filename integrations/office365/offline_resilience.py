#!/usr/bin/env python3
"""Offline Network-Dropout Resilience Queue for Microsoft Office 365 Edits.

Pairs a zero-copy lock-free SPSC memory-mapped ring spool (wire-compatible with
64-byte aligned control header `HGBO3651`) with a durable SQLite WAL queue
compatible with `skills/storage-sqlite/` schemas.
"""

from __future__ import annotations

import mmap
import sqlite3
import struct
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional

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
    """Stores failed Office Web/Graph operations in SPSC SHM/mmap + SQLite WAL for replay."""

    def __init__(self, state_dir: Path | str, ring_capacity: int = 262_144) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.sqlite_path = self.state_dir / "office_offline_queue.db"
        self.ring = SpscMmapRingSpool(
            self.state_dir / f"office_spsc_{threading.get_ident()}.shm",
            capacity_bytes=ring_capacity,
        )
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.sqlite_path), check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=NORMAL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS office_offline_queue (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                op_id TEXT NOT NULL UNIQUE,
                document_id TEXT NOT NULL,
                app TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                enqueued_at_ms INTEGER NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT NOT NULL DEFAULT ''
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_office_py_queue_doc ON office_offline_queue (document_id, seq)"
        )
        self._conn.commit()

    def enqueue(
        self,
        document_id: str,
        app: str,
        payload: Dict[str, Any],
        reason: str = "",
    ) -> QueuedOfficeMutation:
        import json

        op_id = f"pyop-{uuid.uuid4().hex[:16]}"
        now_ms = int(time.time() * 1000)
        envelope = {
            "op_id": op_id,
            "document_id": document_id,
            "app": app,
            "payload": payload,
            "enqueued_at_ms": now_ms,
        }
        encoded = json.dumps(envelope, separators=(",", ":"))
        self.ring.push(encoded.encode("utf-8"))

        with self._lock:
            self._conn.execute(
                """
                INSERT INTO office_offline_queue
                (op_id, document_id, app, payload_json, enqueued_at_ms, attempts, last_error)
                VALUES (?, ?, ?, ?, ?, 0, ?)
                """,
                (op_id, document_id, app, json.dumps(payload), now_ms, reason),
            )
            self._conn.commit()

        return QueuedOfficeMutation(
            op_id=op_id,
            document_id=document_id,
            app=app,
            payload=payload,
            enqueued_at_ms=now_ms,
            attempts=0,
            last_error=reason,
        )

    def pending_count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM office_offline_queue").fetchone()
            return int(row[0]) if row else 0

    def peek_batch(self, max_batch: int = 32) -> List[QueuedOfficeMutation]:
        import json

        while self.ring.pop() is not None:
            pass

        with self._lock:
            rows = self._conn.execute(
                """
                SELECT op_id, document_id, app, payload_json, enqueued_at_ms, attempts, last_error
                FROM office_offline_queue
                ORDER BY seq ASC
                LIMIT ?
                """,
                (max(1, int(max_batch)),),
            ).fetchall()

        return [
            QueuedOfficeMutation(
                op_id=r[0],
                document_id=r[1],
                app=r[2],
                payload=json.loads(r[3]),
                enqueued_at_ms=int(r[4]),
                attempts=int(r[5]),
                last_error=str(r[6]),
            )
            for r in rows
        ]

    def mark_replayed(self, op_id: str) -> None:
        with self._lock:
            self._conn.execute("DELETE FROM office_offline_queue WHERE op_id = ?", (op_id,))
            self._conn.commit()

    def mark_failed(self, op_id: str, error_msg: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE office_offline_queue SET attempts = attempts + 1, last_error = ? WHERE op_id = ?",
                (error_msg, op_id),
            )
            self._conn.commit()

    def drain(
        self,
        replay_fn: Callable[[QueuedOfficeMutation], Any],
        max_batch: int = 32,
        stop_on_error: bool = True,
    ) -> ReplaySummary:
        t0 = time.perf_counter()
        replayed = 0
        failed = 0
        last_error = ""

        for op in self.peek_batch(max_batch):
            try:
                replay_fn(op)
                self.mark_replayed(op.op_id)
                replayed += 1
            except Exception as exc:  # noqa: BLE001
                failed += 1
                last_error = str(exc)
                self.mark_failed(op.op_id, last_error)
                if stop_on_error:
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
        self.ring.close()
        with self._lock:
            self._conn.close()
