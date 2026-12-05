#!/usr/bin/env python3
"""
elephant_goldfish.py — Integration 3: Elephant Goldfish Tiered Associative Memory
================================================================================

Bridges volatile short-term OTel telemetry (`GoldfishBuffer`, strictly bounded in
RAM via FIFO ring eviction) with infinite high-fidelity associative storage
(`ElephantStore`, backed by SQLite WAL + FTS5 BM25 + Zlib-compressed `HGQ8` INT8
symmetric quantized vectors).

Historical compiler errors (with patches), chaos-test outcomes (with root causes
and mitigations), and OTel spans are deduplicated by deterministic fingerprint and
recalled cleanly across restarts/months without bloating working RAM.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import sqlite3
import struct
import threading
import time
import uuid
import zlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Sequence, Tuple

try:
    from ponytail_manestream import compute_ponytail_embedding as compute_embedding
except ImportError:
    import sys as _sys

    _VEC_DIR = Path(__file__).resolve().parent.parent / "vector-lancedb"
    if str(_VEC_DIR) not in _sys.path:
        _sys.path.insert(0, str(_VEC_DIR))
    from ponytail_manestream import compute_ponytail_embedding as compute_embedding

DEFAULT_GOLDFISH_HOT_CAPACITY: int = 64
DEFAULT_ELEPHANT_VECTOR_DIM: int = 128
QUANTIZED_VEC_MAGIC: bytes = b"HGQ8"
QUANTIZED_VEC_VERSION: int = 1


def _now_epoch_ms() -> int:
    return int(time.time() * 1000)


def _tokenize_words(text: str) -> List[str]:
    return [t.lower() for t in re.split(r"[^a-zA-Z0-9_]+", text) if t]


def _normalize_ws(text: str) -> str:
    return " ".join(text.split())


def _blake_fingerprint(domain: bytes, parts: Sequence[str]) -> str:
    h = hashlib.blake2b(digest_size=32)
    h.update(domain)
    for p in parts:
        b = p.encode("utf-8")
        h.update(struct.pack("<Q", len(b)))
        h.update(b)
    return h.hexdigest()


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    n = min(len(a), len(b))
    if n == 0:
        return 0.0
    dot = 0.0
    na = 0.0
    nb = 0.0
    for i in range(n):
        va = float(a[i])
        vb = float(b[i])
        dot += va * vb
        na += va * va
        nb += vb * vb
    denom = math.sqrt(na) * math.sqrt(nb)
    if denom <= 1e-12:
        return 0.0
    return max(-1.0, min(1.0, dot / denom))


@dataclass(frozen=True)
class QuantizedInt8Vector:
    """Symmetric INT8 quantized embedding container compatible with `HGQ8` wire layout."""

    dim: int
    scale: float
    zero_point: int
    values: Tuple[int, ...]

    @classmethod
    def quantize(cls, vec: Sequence[float]) -> "QuantizedInt8Vector":
        dim = len(vec)
        if dim == 0:
            return cls(dim=0, scale=1.0, zero_point=0, values=())
        max_abs = max((abs(float(v)) for v in vec), default=0.0)
        scale = (max_abs / 127.0) if max_abs > 1e-9 else 1.0
        inv = 1.0 / scale
        qvals = tuple(
            max(-127, min(127, int(round(float(v) * inv))))
            for v in vec
        )
        return cls(dim=dim, scale=float(scale), zero_point=0, values=qvals)

    def dequantize(self) -> List[float]:
        return [float(q) * self.scale for q in self.values]

    def encode_zlib(self) -> bytes:
        header = (
            QUANTIZED_VEC_MAGIC
            + struct.pack("<BIfb", QUANTIZED_VEC_VERSION, self.dim, self.scale, self.zero_point)
        )
        body = struct.pack(f"<{self.dim}b", *self.values) if self.dim > 0 else b""
        return zlib.compress(header + body, level=6)

    @classmethod
    def decode_zlib(cls, compressed: bytes) -> "QuantizedInt8Vector":
        raw = zlib.decompress(compressed)
        if len(raw) < 14 or raw[:4] != QUANTIZED_VEC_MAGIC:
            raise ValueError("Invalid HGQ8 quantized vector header")
        version, dim, scale, zero_point = struct.unpack("<BIfb", raw[4:14])
        if version != QUANTIZED_VEC_VERSION:
            raise ValueError(f"Unsupported HGQ8 version: {version}")
        expected_len = 14 + dim
        if len(raw) != expected_len:
            raise ValueError(f"HGQ8 length mismatch: expected {expected_len}, got {len(raw)}")
        values = struct.unpack(f"<{dim}b", raw[14:]) if dim > 0 else ()
        return cls(dim=dim, scale=scale, zero_point=zero_point, values=values)


@dataclass
class CompilerErrorEpisode:
    diagnostic_code: str
    crate_name: str
    file_path: str
    error_message: str
    patch_diff: Optional[str] = None
    resolved: bool = False

    def searchable_text(self) -> str:
        return " ".join(
            p
            for p in (
                self.diagnostic_code,
                self.crate_name,
                self.file_path,
                self.error_message,
                self.patch_diff or "",
            )
            if p
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "compiler_error",
            "diagnostic_code": self.diagnostic_code,
            "crate_name": self.crate_name,
            "file_path": self.file_path,
            "error_message": self.error_message,
            "patch_diff": self.patch_diff,
            "resolved": bool(self.resolved),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CompilerErrorEpisode":
        return cls(
            diagnostic_code=str(data.get("diagnostic_code", "")),
            crate_name=str(data.get("crate_name", "")),
            file_path=str(data.get("file_path", "")),
            error_message=str(data.get("error_message", "")),
            patch_diff=data.get("patch_diff"),
            resolved=bool(data.get("resolved", False)),
        )


@dataclass
class ChaosOutcomeEpisode:
    chaos_scenario: str
    exit_code: int
    recovery_ms: int
    root_cause: str
    mitigation: str = ""

    def searchable_text(self) -> str:
        return " ".join(
            p
            for p in (
                self.chaos_scenario,
                f"exit_{self.exit_code}",
                self.root_cause,
                self.mitigation,
            )
            if p
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "chaos_outcome",
            "chaos_scenario": self.chaos_scenario,
            "exit_code": int(self.exit_code),
            "recovery_ms": int(self.recovery_ms),
            "root_cause": self.root_cause,
            "mitigation": self.mitigation,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ChaosOutcomeEpisode":
        return cls(
            chaos_scenario=str(data.get("chaos_scenario", "")),
            exit_code=int(data.get("exit_code", 0)),
            recovery_ms=int(data.get("recovery_ms", 0)),
            root_cause=str(data.get("root_cause", "")),
            mitigation=str(data.get("mitigation", "")),
        )


@dataclass
class OtelTelemetryEpisode:
    trace_id: str
    span_id: str
    service_name: str
    operation_name: str
    status_code: str
    latency_ms: float
    parent_span_id: Optional[str] = None
    attributes: Dict[str, Any] = field(default_factory=dict)

    def searchable_text(self) -> str:
        attrs = json.dumps(self.attributes, sort_keys=True) if self.attributes else ""
        return " ".join(
            p
            for p in (
                self.service_name,
                self.operation_name,
                self.status_code,
                attrs,
            )
            if p
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": "otel_event",
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "parent_span_id": self.parent_span_id,
            "service_name": self.service_name,
            "operation_name": self.operation_name,
            "status_code": self.status_code,
            "latency_ms": float(self.latency_ms),
            "attributes": dict(self.attributes),
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "OtelTelemetryEpisode":
        return cls(
            trace_id=str(data.get("trace_id", "")),
            span_id=str(data.get("span_id", "")),
            parent_span_id=data.get("parent_span_id"),
            service_name=str(data.get("service_name", "")),
            operation_name=str(data.get("operation_name", "")),
            status_code=str(data.get("status_code", "OK")),
            latency_ms=float(data.get("latency_ms", 0.0)),
            attributes=dict(data.get("attributes") or {}),
        )


@dataclass
class MemoryEpisode:
    episode_id: str
    fingerprint: str
    kind: str  # "compiler_error" | "chaos_outcome" | "otel_event"
    payload: Any  # CompilerErrorEpisode | ChaosOutcomeEpisode | OtelTelemetryEpisode
    timestamp_ms: int
    occurrence_count: int = 1
    first_seen_ms: int = 0
    last_seen_ms: int = 0
    tags: List[str] = field(default_factory=list)
    vector: List[float] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.first_seen_ms <= 0:
            self.first_seen_ms = self.timestamp_ms
        if self.last_seen_ms <= 0:
            self.last_seen_ms = self.timestamp_ms

    @classmethod
    def from_compiler_error(
        cls,
        error: CompilerErrorEpisode,
        timestamp_ms: Optional[int] = None,
        tags: Optional[Sequence[str]] = None,
        dim: int = DEFAULT_ELEPHANT_VECTOR_DIM,
    ) -> "MemoryEpisode":
        ts = timestamp_ms if timestamp_ms is not None else _now_epoch_ms()
        fp = _blake_fingerprint(
            b"HGB-FP-COMPILER-V1",
            (
                error.diagnostic_code.strip(),
                error.crate_name.strip(),
                error.file_path.strip(),
                _normalize_ws(error.error_message),
            ),
        )
        vec = compute_embedding(error.searchable_text(), dimension=dim)
        return cls(
            episode_id=str(uuid.uuid4()),
            fingerprint=fp,
            kind="compiler_error",
            payload=error,
            timestamp_ms=ts,
            first_seen_ms=ts,
            last_seen_ms=ts,
            tags=list(tags or ()),
            vector=vec,
        )

    @classmethod
    def from_chaos_outcome(
        cls,
        outcome: ChaosOutcomeEpisode,
        timestamp_ms: Optional[int] = None,
        tags: Optional[Sequence[str]] = None,
        dim: int = DEFAULT_ELEPHANT_VECTOR_DIM,
    ) -> "MemoryEpisode":
        ts = timestamp_ms if timestamp_ms is not None else _now_epoch_ms()
        fp = _blake_fingerprint(
            b"HGB-FP-CHAOS-V1",
            (
                outcome.chaos_scenario.strip(),
                _normalize_ws(outcome.root_cause),
            ),
        )
        vec = compute_embedding(outcome.searchable_text(), dimension=dim)
        return cls(
            episode_id=str(uuid.uuid4()),
            fingerprint=fp,
            kind="chaos_outcome",
            payload=outcome,
            timestamp_ms=ts,
            first_seen_ms=ts,
            last_seen_ms=ts,
            tags=list(tags or ()),
            vector=vec,
        )

    @classmethod
    def from_otel_event(
        cls,
        otel: OtelTelemetryEpisode,
        timestamp_ms: Optional[int] = None,
        tags: Optional[Sequence[str]] = None,
        dim: int = DEFAULT_ELEPHANT_VECTOR_DIM,
    ) -> "MemoryEpisode":
        ts = timestamp_ms if timestamp_ms is not None else _now_epoch_ms()
        fp = _blake_fingerprint(
            b"HGB-FP-OTEL-V1",
            (
                otel.service_name.strip(),
                otel.operation_name.strip(),
                otel.status_code.strip(),
                otel.trace_id.strip(),
                otel.span_id.strip(),
            ),
        )
        vec = compute_embedding(otel.searchable_text(), dimension=dim)
        return cls(
            episode_id=str(uuid.uuid4()),
            fingerprint=fp,
            kind="otel_event",
            payload=otel,
            timestamp_ms=ts,
            first_seen_ms=ts,
            last_seen_ms=ts,
            tags=list(tags or ()),
            vector=vec,
        )

    def searchable_text(self) -> str:
        tag_str = " ".join(self.tags)
        return f"{self.payload.searchable_text()} {tag_str}".strip()

    def has_historical_fix(self) -> bool:
        if isinstance(self.payload, CompilerErrorEpisode):
            return bool(self.payload.resolved and (self.payload.patch_diff or "").strip())
        if isinstance(self.payload, ChaosOutcomeEpisode):
            return bool(self.payload.mitigation.strip())
        return False


def merge_episodes(existing: MemoryEpisode, incoming: MemoryEpisode) -> MemoryEpisode:
    occ = existing.occurrence_count + max(1, incoming.occurrence_count)
    first_ms = min(existing.first_seen_ms, incoming.first_seen_ms)
    last_ms = max(existing.last_seen_ms, incoming.last_seen_ms)

    seen_tags = set(existing.tags)
    tags = list(existing.tags)
    for t in incoming.tags:
        if t not in seen_tags:
            seen_tags.add(t)
            tags.append(t)

    if isinstance(existing.payload, CompilerErrorEpisode) and isinstance(incoming.payload, CompilerErrorEpisode):
        resolved = existing.payload.resolved or incoming.payload.resolved
        if incoming.payload.resolved and (incoming.payload.patch_diff or "").strip():
            patch_diff = incoming.payload.patch_diff
        else:
            patch_diff = existing.payload.patch_diff or incoming.payload.patch_diff
        vec = incoming.vector if (not existing.payload.resolved and incoming.payload.resolved and incoming.vector) else (existing.vector or incoming.vector)
        payload: Any = CompilerErrorEpisode(
            diagnostic_code=incoming.payload.diagnostic_code,
            crate_name=incoming.payload.crate_name,
            file_path=incoming.payload.file_path,
            error_message=incoming.payload.error_message,
            patch_diff=patch_diff,
            resolved=resolved,
        )
    elif isinstance(existing.payload, ChaosOutcomeEpisode) and isinstance(incoming.payload, ChaosOutcomeEpisode):
        has_new_mit = bool(incoming.payload.mitigation.strip())
        mitigation = incoming.payload.mitigation if has_new_mit else existing.payload.mitigation
        exit_code = incoming.payload.exit_code if (incoming.payload.exit_code == 0 or existing.payload.exit_code != 0) else existing.payload.exit_code
        vec = incoming.vector if (has_new_mit and incoming.vector) else (existing.vector or incoming.vector)
        payload = ChaosOutcomeEpisode(
            chaos_scenario=incoming.payload.chaos_scenario,
            exit_code=exit_code,
            recovery_ms=min(existing.payload.recovery_ms, incoming.payload.recovery_ms),
            root_cause=incoming.payload.root_cause or existing.payload.root_cause,
            mitigation=mitigation,
        )
    else:
        payload = incoming.payload
        vec = incoming.vector or existing.vector

    return MemoryEpisode(
        episode_id=existing.episode_id,
        fingerprint=existing.fingerprint,
        kind=existing.kind,
        payload=payload,
        timestamp_ms=last_ms,
        occurrence_count=occ,
        first_seen_ms=first_ms,
        last_seen_ms=last_ms,
        tags=tags,
        vector=vec,
    )


class GoldfishBuffer:
    """Strictly capacity-bounded short-term OTel/episode ring buffer in RAM."""

    def __init__(self, capacity: int = DEFAULT_GOLDFISH_HOT_CAPACITY) -> None:
        if capacity <= 0:
            raise ValueError("GoldfishBuffer capacity must be > 0")
        self.capacity = int(capacity)
        self._ring: Deque[MemoryEpisode] = deque()
        self._lock = threading.Lock()
        self._total_evicted = 0

    def push(self, episode: MemoryEpisode) -> Optional[MemoryEpisode]:
        """Insert/merge episode; returns evicted oldest episode if capacity exceeded."""
        with self._lock:
            for idx, existing in enumerate(self._ring):
                if existing.fingerprint == episode.fingerprint:
                    merged = merge_episodes(existing, episode)
                    del self._ring[idx]
                    self._ring.append(merged)
                    return None
            evicted: Optional[MemoryEpisode] = None
            if len(self._ring) >= self.capacity:
                evicted = self._ring.popleft()
                self._total_evicted += 1
            self._ring.append(episode)
            return evicted

    def drain_all(self) -> List[MemoryEpisode]:
        with self._lock:
            items = list(self._ring)
            self._ring.clear()
            return items

    def snapshot_recent(self) -> List[MemoryEpisode]:
        with self._lock:
            return list(reversed(self._ring))

    def __len__(self) -> int:
        with self._lock:
            return len(self._ring)

    @property
    def total_evicted(self) -> int:
        with self._lock:
            return self._total_evicted


@dataclass
class RecallHit:
    episode: MemoryEpisode
    score: float
    cosine_score: float
    bm25_score: float
    source_tier: str  # "goldfish_hot" | "elephant_cold"


class ElephantStore:
    """Long-term SQLite WAL + FTS5 BM25 + Zlib INT8 quantized associative vector store."""

    def __init__(self, db_path: str | Path, vector_dim: int = DEFAULT_ELEPHANT_VECTOR_DIM) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.vector_dim = int(vector_dim)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA synchronous=NORMAL;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS elephant_episodes (
                    fingerprint TEXT PRIMARY KEY,
                    episode_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    occurrence_count INTEGER NOT NULL,
                    first_seen_ms INTEGER NOT NULL,
                    last_seen_ms INTEGER NOT NULL,
                    resolved INTEGER NOT NULL DEFAULT 0,
                    searchable_text TEXT NOT NULL,
                    payload_zlib BLOB NOT NULL,
                    quantized_vec_zlib BLOB NOT NULL,
                    tags_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_elephant_kind_ts
                    ON elephant_episodes(kind, last_seen_ms DESC);
                CREATE VIRTUAL TABLE IF NOT EXISTS elephant_fts USING fts5(
                    fingerprint UNINDEXED,
                    searchable_text
                );
                """
            )
            self._conn.commit()

    def _serialize_payload_zlib(self, payload: Any) -> bytes:
        raw = json.dumps(payload.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        return zlib.compress(raw, level=6)

    def _deserialize_payload_zlib(self, kind: str, data: bytes) -> Any:
        raw = zlib.decompress(data).decode("utf-8")
        obj = json.loads(raw)
        if kind == "compiler_error":
            return CompilerErrorEpisode.from_dict(obj)
        if kind == "chaos_outcome":
            return ChaosOutcomeEpisode.from_dict(obj)
        return OtelTelemetryEpisode.from_dict(obj)

    def upsert_batch(self, episodes: Sequence[MemoryEpisode]) -> int:
        if not episodes:
            return 0
        persisted = 0
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("BEGIN")
            try:
                for ep in episodes:
                    if not ep.vector:
                        ep.vector = compute_embedding(ep.searchable_text(), dimension=self.vector_dim)
                    existing = self._get_by_fingerprint_unlocked(cur, ep.fingerprint)
                    merged = merge_episodes(existing, ep) if existing is not None else ep
                    if not merged.vector:
                        merged.vector = compute_embedding(merged.searchable_text(), dimension=self.vector_dim)
                    qvec = QuantizedInt8Vector.quantize(merged.vector).encode_zlib()
                    payload_zlib = self._serialize_payload_zlib(merged.payload)
                    searchable = merged.searchable_text()
                    resolved_int = 1 if merged.has_historical_fix() else 0

                    cur.execute(
                        """
                        INSERT INTO elephant_episodes(
                            fingerprint, episode_id, kind, occurrence_count,
                            first_seen_ms, last_seen_ms, resolved,
                            searchable_text, payload_zlib, quantized_vec_zlib, tags_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(fingerprint) DO UPDATE SET
                            occurrence_count = excluded.occurrence_count,
                            first_seen_ms = excluded.first_seen_ms,
                            last_seen_ms = excluded.last_seen_ms,
                            resolved = excluded.resolved,
                            searchable_text = excluded.searchable_text,
                            payload_zlib = excluded.payload_zlib,
                            quantized_vec_zlib = excluded.quantized_vec_zlib,
                            tags_json = excluded.tags_json
                        """,
                        (
                            merged.fingerprint,
                            merged.episode_id,
                            merged.kind,
                            int(merged.occurrence_count),
                            int(merged.first_seen_ms),
                            int(merged.last_seen_ms),
                            resolved_int,
                            searchable,
                            payload_zlib,
                            qvec,
                            json.dumps(merged.tags),
                        ),
                    )
                    cur.execute("DELETE FROM elephant_fts WHERE fingerprint = ?", (merged.fingerprint,))
                    cur.execute(
                        "INSERT INTO elephant_fts(fingerprint, searchable_text) VALUES (?, ?)",
                        (merged.fingerprint, searchable),
                    )
                    persisted += 1
                cur.execute("COMMIT")
            except Exception:
                cur.execute("ROLLBACK")
                raise
        return persisted

    def _get_by_fingerprint_unlocked(self, cur: sqlite3.Cursor, fingerprint: str) -> Optional[MemoryEpisode]:
        row = cur.execute(
            """
            SELECT fingerprint, episode_id, kind, occurrence_count, first_seen_ms,
                   last_seen_ms, payload_zlib, quantized_vec_zlib, tags_json
            FROM elephant_episodes WHERE fingerprint = ?
            """,
            (fingerprint,),
        ).fetchone()
        if not row:
            return None
        fp, eid, kind, occ, first_ms, last_ms, p_zlib, v_zlib, tags_json = row
        payload = self._deserialize_payload_zlib(kind, p_zlib)
        vec = QuantizedInt8Vector.decode_zlib(v_zlib).dequantize()
        tags = json.loads(tags_json) if tags_json else []
        return MemoryEpisode(
            episode_id=eid,
            fingerprint=fp,
            kind=kind,
            payload=payload,
            timestamp_ms=last_ms,
            occurrence_count=occ,
            first_seen_ms=first_ms,
            last_seen_ms=last_ms,
            tags=tags,
            vector=vec,
        )

    def get_by_fingerprint(self, fingerprint: str) -> Optional[MemoryEpisode]:
        with self._lock:
            return self._get_by_fingerprint_unlocked(self._conn.cursor(), fingerprint)

    def count(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) FROM elephant_episodes").fetchone()
            return int(row[0]) if row else 0

    def search(
        self,
        query_text: str,
        top_k: int = 8,
        kind_filter: Optional[str] = None,
        only_resolved: bool = False,
    ) -> List[RecallHit]:
        if top_k <= 0:
            return []
        q_vec = compute_embedding(query_text, dimension=self.vector_dim)
        tokens = _tokenize_words(query_text)
        fts_scores: Dict[str, float] = {}

        with self._lock:
            if tokens:
                fts_query = " OR ".join(tokens[:16])
                try:
                    for fp, rank in self._conn.execute(
                        "SELECT fingerprint, bm25(elephant_fts) FROM elephant_fts WHERE elephant_fts MATCH ? LIMIT ?",
                        (fts_query, max(32, top_k * 8)),
                    ):
                        # SQLite FTS5 bm25() is negative for better matches
                        fts_scores[fp] = max(0.0, -float(rank))
                except sqlite3.OperationalError:
                    pass

            where_clauses = []
            params: List[Any] = []
            if kind_filter:
                where_clauses.append("kind = ?")
                params.append(kind_filter)
            if only_resolved:
                where_clauses.append("resolved = 1")
            where_sql = f"WHERE {' AND '.join(where_clauses)}" if where_clauses else ""

            rows = self._conn.execute(
                f"""
                SELECT fingerprint, episode_id, kind, occurrence_count, first_seen_ms,
                       last_seen_ms, payload_zlib, quantized_vec_zlib, tags_json
                FROM elephant_episodes {where_sql}
                """,
                params,
            ).fetchall()

        max_bm25 = max(fts_scores.values(), default=0.0)
        hits: List[RecallHit] = []
        for row in rows:
            fp, eid, kind, occ, first_ms, last_ms, p_zlib, v_zlib, tags_json = row
            vec = QuantizedInt8Vector.decode_zlib(v_zlib).dequantize()
            cos = max(0.0, _cosine_similarity(q_vec, vec))
            raw_bm25 = fts_scores.get(fp, 0.0)
            bm25_norm = (raw_bm25 / max_bm25) if max_bm25 > 1e-9 else 0.0
            payload = self._deserialize_payload_zlib(kind, p_zlib)
            tags = json.loads(tags_json) if tags_json else []
            ep = MemoryEpisode(
                episode_id=eid,
                fingerprint=fp,
                kind=kind,
                payload=payload,
                timestamp_ms=last_ms,
                occurrence_count=occ,
                first_seen_ms=first_ms,
                last_seen_ms=last_ms,
                tags=tags,
                vector=vec,
            )
            fix_boost = 0.25 if ep.has_historical_fix() else 0.0
            recency_recurrence = min(0.15, math.log1p(occ) * 0.04)
            score = 0.55 * cos + 0.30 * bm25_norm + fix_boost + recency_recurrence
            hits.append(
                RecallHit(
                    episode=ep,
                    score=score,
                    cosine_score=cos,
                    bm25_score=bm25_norm,
                    source_tier="elephant_cold",
                )
            )
        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[:top_k]

    def close(self) -> None:
        with self._lock:
            self._conn.close()


class ElephantGoldfishMemoryBridge:
    """Unified Goldfish hot RAM ring + Elephant infinite SQLite/FTS5/INT8 store."""

    def __init__(
        self,
        db_path: str | Path,
        hot_capacity: int = DEFAULT_GOLDFISH_HOT_CAPACITY,
        vector_dim: int = DEFAULT_ELEPHANT_VECTOR_DIM,
    ) -> None:
        self.goldfish = GoldfishBuffer(capacity=hot_capacity)
        self.elephant = ElephantStore(db_path=db_path, vector_dim=vector_dim)
        self.vector_dim = int(vector_dim)

    def record_compiler_error(
        self,
        diagnostic_code: str,
        crate_name: str,
        file_path: str,
        error_message: str,
        patch_diff: Optional[str] = None,
        resolved: bool = False,
        tags: Optional[Sequence[str]] = None,
        timestamp_ms: Optional[int] = None,
    ) -> MemoryEpisode:
        ep = MemoryEpisode.from_compiler_error(
            CompilerErrorEpisode(
                diagnostic_code=diagnostic_code,
                crate_name=crate_name,
                file_path=file_path,
                error_message=error_message,
                patch_diff=patch_diff,
                resolved=resolved,
            ),
            timestamp_ms=timestamp_ms,
            tags=tags,
            dim=self.vector_dim,
        )
        self._ingest_episode(ep)
        return ep

    def record_chaos_outcome(
        self,
        chaos_scenario: str,
        exit_code: int,
        recovery_ms: int,
        root_cause: str,
        mitigation: str = "",
        tags: Optional[Sequence[str]] = None,
        timestamp_ms: Optional[int] = None,
    ) -> MemoryEpisode:
        ep = MemoryEpisode.from_chaos_outcome(
            ChaosOutcomeEpisode(
                chaos_scenario=chaos_scenario,
                exit_code=exit_code,
                recovery_ms=recovery_ms,
                root_cause=root_cause,
                mitigation=mitigation,
            ),
            timestamp_ms=timestamp_ms,
            tags=tags,
            dim=self.vector_dim,
        )
        self._ingest_episode(ep)
        return ep

    def record_otel_event(
        self,
        trace_id: str,
        span_id: str,
        service_name: str,
        operation_name: str,
        status_code: str,
        latency_ms: float,
        parent_span_id: Optional[str] = None,
        attributes: Optional[Dict[str, Any]] = None,
        tags: Optional[Sequence[str]] = None,
        timestamp_ms: Optional[int] = None,
    ) -> MemoryEpisode:
        ep = MemoryEpisode.from_otel_event(
            OtelTelemetryEpisode(
                trace_id=trace_id,
                span_id=span_id,
                service_name=service_name,
                operation_name=operation_name,
                status_code=status_code,
                latency_ms=latency_ms,
                parent_span_id=parent_span_id,
                attributes=attributes or {},
            ),
            timestamp_ms=timestamp_ms,
            tags=tags,
            dim=self.vector_dim,
        )
        self._ingest_episode(ep)
        return ep

    def _ingest_episode(self, ep: MemoryEpisode) -> None:
        evicted = self.goldfish.push(ep)
        if evicted is not None:
            self.elephant.upsert_batch([evicted])

    def flush_hot_to_cold(self) -> int:
        drained = self.goldfish.drain_all()
        if not drained:
            return 0
        return self.elephant.upsert_batch(drained)

    def recall(
        self,
        query_text: str,
        top_k: int = 8,
        kind_filter: Optional[str] = None,
        only_resolved: bool = False,
    ) -> List[RecallHit]:
        q_vec = compute_embedding(query_text, dimension=self.vector_dim)
        q_tokens = set(_tokenize_words(query_text))
        hot_hits: Dict[str, RecallHit] = {}
        for ep in self.goldfish.snapshot_recent():
            if kind_filter and ep.kind != kind_filter:
                continue
            if only_resolved and not ep.has_historical_fix():
                continue
            cos = max(0.0, _cosine_similarity(q_vec, ep.vector))
            ep_tokens = set(_tokenize_words(ep.searchable_text()))
            overlap = (len(q_tokens & ep_tokens) / max(1, len(q_tokens))) if q_tokens else 0.0
            fix_boost = 0.25 if ep.has_historical_fix() else 0.0
            score = 0.55 * cos + 0.30 * overlap + fix_boost + 0.05  # hot recency bonus
            hot_hits[ep.fingerprint] = RecallHit(
                episode=ep,
                score=score,
                cosine_score=cos,
                bm25_score=overlap,
                source_tier="goldfish_hot",
            )

        cold_hits = self.elephant.search(
            query_text=query_text,
            top_k=max(top_k * 2, 16),
            kind_filter=kind_filter,
            only_resolved=only_resolved,
        )
        merged: Dict[str, RecallHit] = {}
        for hit in cold_hits:
            merged[hit.episode.fingerprint] = hit
        for fp, hit in hot_hits.items():
            existing = merged.get(fp)
            if existing is None or hit.score >= existing.score:
                merged[fp] = hit

        ordered = sorted(merged.values(), key=lambda h: h.score, reverse=True)
        return ordered[:top_k]

    def stats(self) -> Dict[str, Any]:
        return {
            "hot_buffer_len": len(self.goldfish),
            "hot_buffer_capacity": self.goldfish.capacity,
            "hot_total_evicted": self.goldfish.total_evicted,
            "elephant_episode_count": self.elephant.count(),
            "vector_dim": self.vector_dim,
        }

    def close(self) -> None:
        self.flush_hot_to_cold()
        self.elephant.close()
