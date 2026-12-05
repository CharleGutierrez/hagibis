#!/usr/bin/env python3
"""
ponytail_manestream.py — Integration 1: Ponytail Context & State Manestream
===========================================================================

Chronological multi-agent AST context vector braiding, causal stream alignment,
anti-saturation deduplication with strict AST ancestor continuity preservation,
and BLAKE3-authenticated multi-agent handoff braids backed by on-disk Lance
columnar fragments (`ponytail_manestream` partition) and SQLite WAL indexing.
"""

from __future__ import annotations

import json
import math
import os
import re
import sqlite3
import struct
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

try:
    from raft_lancedb_sync import (
        BM25_B,
        BM25_K1,
        LANCE_COL_MAGIC,
        LANCE_FORMAT_VERSION,
        LANCE_VEC_MAGIC,
        Blake3Hasher,
        _atomic_write_bytes,
        _cosine_similarity,
        _tokenize,
    )
except ImportError:
    from .raft_lancedb_sync import (  # type: ignore[no-redef]
        BM25_B,
        BM25_K1,
        LANCE_COL_MAGIC,
        LANCE_FORMAT_VERSION,
        LANCE_VEC_MAGIC,
        Blake3Hasher,
        _atomic_write_bytes,
        _cosine_similarity,
        _tokenize,
    )

PONYTAIL_LANCE_PARTITION: str = "ponytail_manestream"
DEFAULT_PONYTAIL_VECTOR_DIM: int = 128
PONYTAIL_BRAID_SCHEMA_VERSION: int = 1


def _now_ms() -> int:
    return int(time.time() * 1000)


def _estimate_tokens(text: str) -> int:
    return max(1, (len(text) + 3) // 4)


def _u64_le(v: int) -> bytes:
    return struct.pack("<Q", v)


def _u32_le(v: int) -> bytes:
    return struct.pack("<I", v)


def _f32_bits_le(v: float) -> bytes:
    return struct.pack("<f", float(v))


def _update_len_str(h: Blake3Hasher, s: str) -> None:
    b = s.encode("utf-8")
    h.update(_u64_le(len(b)))
    h.update(b)


def compute_ponytail_embedding(text: str, dimension: int = DEFAULT_PONYTAIL_VECTOR_DIM) -> List[float]:
    """Deterministic L2-normalized BLAKE3 token + bigram embedding."""
    if dimension <= 0:
        raise ValueError("dimension must be > 0")
    vec = [0.0] * dimension
    tokens = [t.lower() for t in re.split(r"[^a-zA-Z0-9_]+", text) if t]
    if not tokens:
        return vec

    for pos, tok in enumerate(tokens):
        h = Blake3Hasher()
        h.update(b"tok:")
        h.update(tok.encode("utf-8"))
        digest = h.digest(32)
        decay = 1.0 / (1.0 + pos * 0.005)
        for d in range(dimension):
            b = digest[d % 32]
            sign = 1.0 if (digest[(d + 7) % 32] & 1) == 0 else -1.0
            vec[d] += (b / 255.0) * sign * decay

        if pos + 1 < len(tokens):
            bh = Blake3Hasher()
            bh.update(tok.encode("utf-8"))
            bh.update(b"__")
            bh.update(tokens[pos + 1].encode("utf-8"))
            bd = bh.digest(32)
            idx = int.from_bytes(bd[0:4], "little") % dimension
            sign = 1.0 if (bd[4] & 1) == 0 else -1.0
            vec[idx] += sign * 0.65

    norm_sq = sum(v * v for v in vec)
    if norm_sq > 1e-9:
        inv = 1.0 / math.sqrt(norm_sq)
        vec = [v * inv for v in vec]
    return vec


def compute_node_blake3_hash(
    strand_id: str,
    agent_role: str,
    file_path: str,
    symbol_path: str,
    ast_kind: str,
    ast_summary: str,
    content_snippet: str,
    lamport_ts: int,
    timestamp_ms: int,
    sequence_id: int,
) -> str:
    h = Blake3Hasher()
    h.update(b"HGB-PONYTAIL-NODE-V1")
    for field_val in (
        strand_id,
        agent_role,
        file_path,
        symbol_path,
        ast_kind,
        ast_summary,
        content_snippet,
    ):
        _update_len_str(h, field_val)
    h.update(_u64_le(lamport_ts))
    h.update(_u64_le(timestamp_ms))
    h.update(_u64_le(sequence_id))
    return h.hexdigest(32)


@dataclass
class PonytailStrandNode:
    strand_id: str
    agent_role: str
    lamport_ts: int
    timestamp_ms: int
    sequence_id: int
    file_path: str
    symbol_path: str
    ast_kind: str
    ast_summary: str
    node_hash: str = ""
    parent_hash: Optional[str] = None
    depends_on: List[str] = field(default_factory=list)
    content_snippet: str = ""
    token_estimate: int = 0
    salience: float = 1.0
    vector: List[float] = field(default_factory=list)
    metadata: Any = None

    def __post_init__(self) -> None:
        if self.timestamp_ms <= 0:
            self.timestamp_ms = _now_ms()
        if not self.node_hash:
            self.node_hash = compute_node_blake3_hash(
                self.strand_id,
                self.agent_role,
                self.file_path,
                self.symbol_path,
                self.ast_kind,
                self.ast_summary,
                self.content_snippet,
                self.lamport_ts,
                self.timestamp_ms,
                self.sequence_id,
            )
        if self.token_estimate <= 0:
            self.token_estimate = _estimate_tokens(
                f"{self.symbol_path} {self.ast_summary} {self.content_snippet}"
            )
        self.salience = max(0.0, float(self.salience))

    def canonical_order_key(self) -> Tuple[int, int, int, str]:
        return (self.lamport_ts, self.timestamp_ms, self.sequence_id, self.node_hash)

    def searchable_text(self) -> str:
        return (
            f"{self.strand_id} {self.agent_role} {self.ast_kind} "
            f"{self.file_path} {self.symbol_path} {self.ast_summary} {self.content_snippet}"
        )

    def to_dict(self, include_vector: bool = True) -> Dict[str, Any]:
        return {
            "node_hash": self.node_hash,
            "parent_hash": self.parent_hash,
            "depends_on": list(self.depends_on),
            "strand_id": self.strand_id,
            "agent_role": self.agent_role,
            "lamport_ts": self.lamport_ts,
            "timestamp_ms": self.timestamp_ms,
            "sequence_id": self.sequence_id,
            "file_path": self.file_path,
            "symbol_path": self.symbol_path,
            "ast_kind": self.ast_kind,
            "ast_summary": self.ast_summary,
            "content_snippet": self.content_snippet,
            "token_estimate": self.token_estimate,
            "salience": float(self.salience),
            "vector": list(self.vector) if include_vector else [],
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PonytailStrandNode":
        return cls(
            node_hash=str(data.get("node_hash", "")),
            parent_hash=data.get("parent_hash"),
            depends_on=list(data.get("depends_on", [])),
            strand_id=str(data["strand_id"]),
            agent_role=str(data["agent_role"]),
            lamport_ts=int(data["lamport_ts"]),
            timestamp_ms=int(data["timestamp_ms"]),
            sequence_id=int(data["sequence_id"]),
            file_path=str(data["file_path"]),
            symbol_path=str(data["symbol_path"]),
            ast_kind=str(data["ast_kind"]),
            ast_summary=str(data["ast_summary"]),
            content_snippet=str(data.get("content_snippet", "")),
            token_estimate=int(data.get("token_estimate", 0)),
            salience=float(data.get("salience", 1.0)),
            vector=[float(x) for x in data.get("vector", [])],
            metadata=data.get("metadata"),
        )


@dataclass
class BraidConfig:
    max_vectors: int = 256
    max_tokens: int = 8192
    cosine_dedup_threshold: float = 0.97
    preserve_ast_ancestors: bool = True
    strand_filter: Optional[List[str]] = None
    focus_query_text: Optional[str] = None
    focus_query_vector: Optional[List[float]] = None
    pinned_hashes: List[str] = field(default_factory=list)


@dataclass
class StrandWatermark:
    strand_id: str
    agent_role: str
    node_count: int
    min_lamport_ts: int
    max_lamport_ts: int
    min_timestamp_ms: int
    max_timestamp_ms: int
    max_sequence_id: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "strand_id": self.strand_id,
            "agent_role": self.agent_role,
            "node_count": self.node_count,
            "min_lamport_ts": self.min_lamport_ts,
            "max_lamport_ts": self.max_lamport_ts,
            "min_timestamp_ms": self.min_timestamp_ms,
            "max_timestamp_ms": self.max_timestamp_ms,
            "max_sequence_id": self.max_sequence_id,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "StrandWatermark":
        return cls(**d)


@dataclass
class AstAncestryLink:
    child_hash: str
    parent_hash: Optional[str]
    depends_on: List[str]
    depth: int
    internal_refs_resolved: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "child_hash": self.child_hash,
            "parent_hash": self.parent_hash,
            "depends_on": list(self.depends_on),
            "depth": self.depth,
            "internal_refs_resolved": self.internal_refs_resolved,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "AstAncestryLink":
        return cls(
            child_hash=str(d["child_hash"]),
            parent_hash=d.get("parent_hash"),
            depends_on=list(d.get("depends_on", [])),
            depth=int(d["depth"]),
            internal_refs_resolved=bool(d["internal_refs_resolved"]),
        )


@dataclass
class ChronologicalAlignmentReceipt:
    receipt_id: str
    aligned_at_ms: int
    strand_count: int
    strand_watermarks: Dict[str, StrandWatermark]
    total_input_nodes: int
    retained_nodes: int
    deduplicated_saturated_nodes: int
    capacity_pruned_nodes: int
    preserved_ancestor_count: int
    structural_continuity_verified: bool
    chronological_monotonic_verified: bool
    total_tokens: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "aligned_at_ms": self.aligned_at_ms,
            "strand_count": self.strand_count,
            "strand_watermarks": {k: v.to_dict() for k, v in sorted(self.strand_watermarks.items())},
            "total_input_nodes": self.total_input_nodes,
            "retained_nodes": self.retained_nodes,
            "deduplicated_saturated_nodes": self.deduplicated_saturated_nodes,
            "capacity_pruned_nodes": self.capacity_pruned_nodes,
            "preserved_ancestor_count": self.preserved_ancestor_count,
            "structural_continuity_verified": self.structural_continuity_verified,
            "chronological_monotonic_verified": self.chronological_monotonic_verified,
            "total_tokens": self.total_tokens,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ChronologicalAlignmentReceipt":
        return cls(
            receipt_id=str(d["receipt_id"]),
            aligned_at_ms=int(d["aligned_at_ms"]),
            strand_count=int(d["strand_count"]),
            strand_watermarks={
                k: StrandWatermark.from_dict(v)
                for k, v in d.get("strand_watermarks", {}).items()
            },
            total_input_nodes=int(d["total_input_nodes"]),
            retained_nodes=int(d["retained_nodes"]),
            deduplicated_saturated_nodes=int(d["deduplicated_saturated_nodes"]),
            capacity_pruned_nodes=int(d["capacity_pruned_nodes"]),
            preserved_ancestor_count=int(d["preserved_ancestor_count"]),
            structural_continuity_verified=bool(d["structural_continuity_verified"]),
            chronological_monotonic_verified=bool(d["chronological_monotonic_verified"]),
            total_tokens=int(d["total_tokens"]),
        )


@dataclass
class MultiAgentHandoffBraid:
    schema_version: int
    braid_id: str
    session_id: str
    vector_dim: int
    created_at_ms: int
    nodes: List[PonytailStrandNode]
    ancestry_links: List[AstAncestryLink]
    alignment_receipt: ChronologicalAlignmentReceipt
    blake3_digest: str = ""

    def compute_blake3(self) -> str:
        h = Blake3Hasher()
        h.update(b"HGB-PONYTAIL-BRAID-V1")
        h.update(_u32_le(self.schema_version))
        _update_len_str(h, self.braid_id)
        _update_len_str(h, self.session_id)
        h.update(_u64_le(self.vector_dim))
        h.update(_u64_le(self.created_at_ms))

        h.update(_u64_le(len(self.nodes)))
        for n in self.nodes:
            _update_len_str(h, n.node_hash)
            if n.parent_hash is not None:
                h.update(b"\x01")
                _update_len_str(h, n.parent_hash)
            else:
                h.update(b"\x00")
            h.update(_u64_le(len(n.depends_on)))
            for dep in n.depends_on:
                _update_len_str(h, dep)
            _update_len_str(h, n.strand_id)
            _update_len_str(h, n.agent_role)
            h.update(_u64_le(n.lamport_ts))
            h.update(_u64_le(n.timestamp_ms))
            h.update(_u64_le(n.sequence_id))
            _update_len_str(h, n.file_path)
            _update_len_str(h, n.symbol_path)
            _update_len_str(h, n.ast_kind)
            _update_len_str(h, n.ast_summary)
            _update_len_str(h, n.content_snippet)
            h.update(_u64_le(n.token_estimate))
            h.update(_f32_bits_le(n.salience))
            h.update(_u64_le(len(n.vector)))
            for v in n.vector:
                h.update(_f32_bits_le(v))
            meta_bytes = json.dumps(n.metadata, separators=(",", ":"), sort_keys=True).encode("utf-8")
            h.update(_u64_le(len(meta_bytes)))
            h.update(meta_bytes)

        h.update(_u64_le(len(self.ancestry_links)))
        for link in self.ancestry_links:
            _update_len_str(h, link.child_hash)
            if link.parent_hash is not None:
                h.update(b"\x01")
                _update_len_str(h, link.parent_hash)
            else:
                h.update(b"\x00")
            h.update(_u64_le(len(link.depends_on)))
            for dep in link.depends_on:
                _update_len_str(h, dep)
            h.update(_u64_le(link.depth))
            h.update(b"\x01" if link.internal_refs_resolved else b"\x00")

        r = self.alignment_receipt
        _update_len_str(h, r.receipt_id)
        h.update(_u64_le(r.aligned_at_ms))
        h.update(_u64_le(r.strand_count))
        h.update(_u64_le(len(r.strand_watermarks)))
        for sid, wm in sorted(r.strand_watermarks.items()):
            _update_len_str(h, sid)
            _update_len_str(h, wm.agent_role)
            h.update(_u64_le(wm.node_count))
            h.update(_u64_le(wm.min_lamport_ts))
            h.update(_u64_le(wm.max_lamport_ts))
            h.update(_u64_le(wm.min_timestamp_ms))
            h.update(_u64_le(wm.max_timestamp_ms))
            h.update(_u64_le(wm.max_sequence_id))
        h.update(_u64_le(r.total_input_nodes))
        h.update(_u64_le(r.retained_nodes))
        h.update(_u64_le(r.deduplicated_saturated_nodes))
        h.update(_u64_le(r.capacity_pruned_nodes))
        h.update(_u64_le(r.preserved_ancestor_count))
        h.update(b"\x01" if r.structural_continuity_verified else b"\x00")
        h.update(b"\x01" if r.chronological_monotonic_verified else b"\x00")
        h.update(_u64_le(r.total_tokens))

        return h.hexdigest(32)

    def verify_chronological_order(self) -> bool:
        return all(
            self.nodes[i].canonical_order_key() <= self.nodes[i + 1].canonical_order_key()
            for i in range(len(self.nodes) - 1)
        )

    def verify_structural_continuity(self) -> bool:
        present = {n.node_hash for n in self.nodes}
        if len(self.ancestry_links) != len(self.nodes):
            return False
        for link in self.ancestry_links:
            if link.child_hash not in present:
                return False
            if link.internal_refs_resolved:
                if link.parent_hash is not None and link.parent_hash not in present:
                    return False
                for dep in link.depends_on:
                    if dep not in present:
                        return False
        return True

    def verify_integrity(self) -> bool:
        return (
            self.schema_version == PONYTAIL_BRAID_SCHEMA_VERSION
            and self.compute_blake3() == self.blake3_digest
            and self.verify_chronological_order()
            and self.verify_structural_continuity()
            and self.alignment_receipt.structural_continuity_verified
            and self.alignment_receipt.chronological_monotonic_verified
        )

    def to_json(self) -> str:
        payload = {
            "schema_version": self.schema_version,
            "braid_id": self.braid_id,
            "session_id": self.session_id,
            "vector_dim": self.vector_dim,
            "created_at_ms": self.created_at_ms,
            "nodes": [n.to_dict(include_vector=True) for n in self.nodes],
            "ancestry_links": [a.to_dict() for a in self.ancestry_links],
            "alignment_receipt": self.alignment_receipt.to_dict(),
            "blake3_digest": self.blake3_digest,
        }
        return json.dumps(payload, indent=2)

    @classmethod
    def from_json(cls, raw: str) -> "MultiAgentHandoffBraid":
        d = json.loads(raw)
        return cls(
            schema_version=int(d["schema_version"]),
            braid_id=str(d["braid_id"]),
            session_id=str(d["session_id"]),
            vector_dim=int(d["vector_dim"]),
            created_at_ms=int(d["created_at_ms"]),
            nodes=[PonytailStrandNode.from_dict(x) for x in d.get("nodes", [])],
            ancestry_links=[AstAncestryLink.from_dict(x) for x in d.get("ancestry_links", [])],
            alignment_receipt=ChronologicalAlignmentReceipt.from_dict(d["alignment_receipt"]),
            blake3_digest=str(d.get("blake3_digest", "")),
        )


@dataclass
class BraidImportReport:
    braid_id: str
    session_id: str
    imported_nodes: int
    upserted_to_lance: int
    max_lamport_ts: int
    blake3_digest: str


@dataclass
class AlignedContextHit:
    node: PonytailStrandNode
    score: float
    vector_score: float
    lexical_score: float
    included_as_ancestor: bool


@dataclass
class AlignedContextQueryResult:
    hits: List[AlignedContextHit]
    chronological_context: List[PonytailStrandNode]
    total_tokens: int
    structural_continuity_verified: bool


class PonytailLanceStore:
    """On-disk Lance columnar dataset storing `ponytail_manestream` partition records."""

    def __init__(self, base_dir: Path, manifest: Dict[str, Any]) -> None:
        self.base_dir = base_dir
        self.manifest = manifest

    @classmethod
    def open_or_create(cls, base_dir: Path, dimension: int) -> "PonytailLanceStore":
        if (base_dir / "_latest_version").exists():
            version = int((base_dir / "_latest_version").read_text(encoding="utf-8").strip())
            manifest = json.loads(
                (base_dir / "_versions" / f"{version:010d}.manifest").read_text(encoding="utf-8")
            )
            if int(manifest["dimension"]) != dimension:
                raise ValueError(
                    f"PonytailLanceStore dim {manifest['dimension']} != {dimension}"
                )
            return cls(base_dir, manifest)

        for sub in ("_versions", "_commits", "data"):
            (base_dir / sub).mkdir(parents=True, exist_ok=True)
        manifest = {
            "version": 1,
            "created_at": _now_ms(),
            "dimension": dimension,
            "default_metric": "Cosine",
            "total_records": 0,
            "fragments": [],
            "partitions": {},
            "tombstones": [],
        }
        _atomic_write_bytes(
            base_dir / "_versions" / "0000000001.manifest",
            json.dumps(manifest, indent=2).encode("utf-8"),
        )
        _atomic_write_bytes(base_dir / "_latest_version", b"1\n")
        return cls(base_dir, manifest)

    def dimension(self) -> int:
        return int(self.manifest["dimension"])

    def _read_fragment(self, frag_meta: Dict[str, Any]) -> List[Tuple[str, str, int, str, Dict[str, Any], List[float]]]:
        dim = self.dimension()
        vec_bytes = (self.base_dir / "data" / frag_meta["vector_file"]).read_bytes()
        magic, _fmt, fdim, count, _mcode = struct.unpack("<QIIQI", vec_bytes[:28])
        if magic != LANCE_VEC_MAGIC or fdim != dim:
            raise ValueError(f"Invalid .vec header magic={magic:#x} dim={fdim}")

        col_bytes = (self.base_dir / "data" / frag_meta["column_file"]).read_bytes()
        cmagic, _cfmt, ccount = struct.unpack("<QIQ", col_bytes[:20])
        if cmagic != LANCE_COL_MAGIC or ccount != count:
            raise ValueError(f"Invalid .col header magic={cmagic:#x}")

        offset_table_start = struct.unpack("<Q", col_bytes[-8:])[0]
        records = []
        for idx in range(count):
            off_pos = offset_table_start + idx * 12
            rec_off, rec_len = struct.unpack("<QI", col_bytes[off_pos : off_pos + 12])
            buf = col_bytes[rec_off : rec_off + rec_len]
            cursor = 0
            id_len = struct.unpack("<I", buf[cursor : cursor + 4])[0]
            cursor += 4
            rec_id = buf[cursor : cursor + id_len].decode("utf-8")
            cursor += id_len

            part_len = struct.unpack("<I", buf[cursor : cursor + 4])[0]
            cursor += 4
            partition = buf[cursor : cursor + part_len].decode("utf-8")
            cursor += part_len

            timestamp = struct.unpack("<Q", buf[cursor : cursor + 8])[0]
            cursor += 8

            text_len = struct.unpack("<I", buf[cursor : cursor + 4])[0]
            cursor += 4
            text = buf[cursor : cursor + text_len].decode("utf-8")
            cursor += text_len

            meta_len = struct.unpack("<I", buf[cursor : cursor + 4])[0]
            cursor += 4
            metadata = json.loads(buf[cursor : cursor + meta_len].decode("utf-8"))

            vec_off = 64 + idx * dim * 4
            vector = list(struct.unpack(f"<{dim}f", vec_bytes[vec_off : vec_off + dim * 4]))
            records.append((rec_id, partition, timestamp, text, metadata, vector))
        return records

    def all_nodes(self) -> List[PonytailStrandNode]:
        tombstones = set(self.manifest.get("tombstones", []))
        latest: Dict[str, PonytailStrandNode] = {}
        order: List[str] = []
        for frag in self.manifest.get("fragments", []):
            for rec_id, partition, _ts, _text, meta, vec in self._read_fragment(frag):
                if partition != PONYTAIL_LANCE_PARTITION:
                    continue
                if rec_id in tombstones:
                    latest.pop(rec_id, None)
                    continue
                node_dict = meta.get("ponytail_node")
                if not isinstance(node_dict, dict):
                    continue
                node = PonytailStrandNode.from_dict(node_dict)
                node.vector = vec
                if rec_id not in latest:
                    order.append(rec_id)
                latest[rec_id] = node
        return [latest[rid] for rid in order if rid in latest]

    def count(self) -> int:
        return len(self.all_nodes())

    def upsert_nodes(self, nodes: Sequence[PonytailStrandNode]) -> int:
        if not nodes:
            return 0
        dim = self.dimension()
        next_version = int(self.manifest["version"]) + 1
        count = len(nodes)

        vec_buf = bytearray(64)
        struct.pack_into("<QIIQI", vec_buf, 0, LANCE_VEC_MAGIC, LANCE_FORMAT_VERSION, dim, count, 0)
        for node in nodes:
            if len(node.vector) != dim:
                raise ValueError(f"Node '{node.node_hash}' vector dim {len(node.vector)} != {dim}")
            vec_buf.extend(struct.pack(f"<{dim}f", *node.vector))

        col_buf = bytearray(64)
        struct.pack_into("<QIQ", col_buf, 0, LANCE_COL_MAGIC, LANCE_FORMAT_VERSION, count)
        offsets: List[Tuple[int, int]] = []
        for node in nodes:
            rec_start = len(col_buf)
            id_b = node.node_hash.encode("utf-8")
            part_b = PONYTAIL_LANCE_PARTITION.encode("utf-8")
            text_b = node.searchable_text().encode("utf-8")
            meta_obj = {
                "strand_id": node.strand_id,
                "agent_role": node.agent_role,
                "lamport_ts": node.lamport_ts,
                "timestamp_ms": node.timestamp_ms,
                "sequence_id": node.sequence_id,
                "ast_kind": node.ast_kind,
                "symbol_path": node.symbol_path,
                "parent_hash": node.parent_hash,
                "ponytail_node": node.to_dict(include_vector=False),
            }
            meta_b = json.dumps(meta_obj, separators=(",", ":")).encode("utf-8")
            rec_bytes = (
                _u32_le(len(id_b))
                + id_b
                + _u32_le(len(part_b))
                + part_b
                + _u64_le(node.timestamp_ms)
                + _u32_le(len(text_b))
                + text_b
                + _u32_le(len(meta_b))
                + meta_b
            )
            col_buf.extend(rec_bytes)
            offsets.append((rec_start, len(rec_bytes)))

        offset_table_start = len(col_buf)
        for off, length in offsets:
            col_buf.extend(struct.pack("<QI", off, length))
        col_buf.extend(_u64_le(offset_table_start))

        vec_filename = f"fragment_{next_version:010d}.vec"
        col_filename = f"fragment_{next_version:010d}.col"
        _atomic_write_bytes(self.base_dir / "data" / vec_filename, bytes(vec_buf))
        _atomic_write_bytes(self.base_dir / "data" / col_filename, bytes(col_buf))

        frag_meta = {
            "fragment_id": next_version,
            "record_count": count,
            "vector_file": vec_filename,
            "column_file": col_filename,
            "byte_size": len(vec_buf) + len(col_buf),
        }

        tombstones = set(self.manifest.get("tombstones", []))
        partitions = self.manifest.setdefault("partitions", {})
        p_entry = partitions.setdefault(
            PONYTAIL_LANCE_PARTITION,
            {"name": PONYTAIL_LANCE_PARTITION, "record_count": 0, "centroid": [0.0] * dim},
        )
        for node in nodes:
            tombstones.discard(node.node_hash)
            n = float(p_entry["record_count"])
            p_entry["centroid"] = [
                (c * n + v) / (n + 1.0) for c, v in zip(p_entry["centroid"], node.vector)
            ]
            p_entry["record_count"] = int(p_entry["record_count"]) + 1

        self.manifest["tombstones"] = sorted(tombstones)
        self.manifest.setdefault("fragments", []).append(frag_meta)
        self.manifest["total_records"] = int(self.manifest.get("total_records", 0)) + count
        self.manifest["version"] = next_version

        commit_entry = {
            "version": next_version,
            "timestamp": _now_ms(),
            "action": {"Append": {"fragment_id": next_version, "record_count": count}},
        }
        _atomic_write_bytes(
            self.base_dir / "_commits" / f"commit_{next_version:010d}.log",
            json.dumps(commit_entry, separators=(",", ":")).encode("utf-8"),
        )
        _atomic_write_bytes(
            self.base_dir / "_versions" / f"{next_version:010d}.manifest",
            json.dumps(self.manifest, indent=2).encode("utf-8"),
        )
        _atomic_write_bytes(self.base_dir / "_latest_version", f"{next_version}\n".encode("utf-8"))
        return count

    def query(
        self,
        query_vector: List[float],
        query_text: Optional[str] = None,
        top_k: int = 5,
        hybrid_alpha: float = 0.65,
    ) -> List[Tuple[PonytailStrandNode, float, float, float]]:
        if top_k <= 0:
            return []
        live = self.all_nodes()
        if not live:
            return []

        q_terms = _tokenize(query_text or "")
        has_lex = bool(q_terms)
        doc_freq: Dict[str, int] = {}
        total_dl = 0
        if has_lex:
            for node in live:
                toks = _tokenize(node.searchable_text())
                total_dl += len(toks)
                for ut in set(toks):
                    if ut in q_terms:
                        doc_freq[ut] = doc_freq.get(ut, 0) + 1
        avg_dl = (total_dl / len(live)) if (has_lex and live) else 1.0
        alpha = max(0.0, min(1.0, hybrid_alpha)) if has_lex else 1.0

        scored: List[Tuple[PonytailStrandNode, float, float, float]] = []
        for node in live:
            vec_score = _cosine_similarity(query_vector, node.vector)
            norm_vec = (vec_score + 1.0) * 0.5
            lex_score = 0.0
            if has_lex:
                dtoks = _tokenize(node.searchable_text())
                dl = float(len(dtoks))
                tf_map: Dict[str, int] = {}
                for t in dtoks:
                    tf_map[t] = tf_map.get(t, 0) + 1
                n_docs = float(max(1, len(live)))
                for q in q_terms:
                    tf = tf_map.get(q, 0)
                    if tf > 0:
                        df = float(doc_freq.get(q, 1))
                        idf = max(0.01, math.log((n_docs - df + 0.5) / (df + 0.5) + 1.0))
                        num = tf * (BM25_K1 + 1.0)
                        den = tf + BM25_K1 * (1.0 - BM25_B + BM25_B * (dl / max(1.0, avg_dl)))
                        lex_score += idf * (num / den)
            norm_lex = max(0.0, min(1.0, lex_score / (lex_score + 1.0)))
            combined = (alpha * norm_vec + (1.0 - alpha) * norm_lex) if has_lex else norm_vec
            scored.append((node, combined, vec_score, lex_score))

        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[:top_k]


def _collect_ast_closure(start_hash: str, by_hash: Dict[str, PonytailStrandNode]) -> List[str]:
    visited: Set[str] = set()
    order: List[str] = []
    q: deque[str] = deque([start_hash])
    while q:
        curr = q.popleft()
        if curr in visited or curr not in by_hash:
            continue
        visited.add(curr)
        order.append(curr)
        node = by_hash[curr]
        if node.parent_hash and node.parent_hash in by_hash and node.parent_hash not in visited:
            q.append(node.parent_hash)
        for dep in node.depends_on:
            if dep in by_hash and dep not in visited:
                q.append(dep)
    return order


def _compute_ast_depth(start_hash: str, by_hash: Dict[str, PonytailStrandNode]) -> int:
    depth = 0
    seen: Set[str] = set()
    curr: Optional[str] = start_hash
    while curr and curr not in seen and curr in by_hash:
        seen.add(curr)
        parent = by_hash[curr].parent_hash
        if not parent or parent not in by_hash:
            break
        depth += 1
        curr = parent
    return depth


def _verify_internal_continuity(
    retained: Sequence[PonytailStrandNode],
    retained_set: Set[str],
    all_known: Set[str],
) -> bool:
    for node in retained:
        if node.parent_hash and node.parent_hash in all_known and node.parent_hash not in retained_set:
            return False
        for dep in node.depends_on:
            if dep in all_known and dep not in retained_set:
                return False
    return True


def _build_strand_watermarks(nodes: Sequence[PonytailStrandNode]) -> Dict[str, StrandWatermark]:
    watermarks: Dict[str, StrandWatermark] = {}
    for n in nodes:
        wm = watermarks.get(n.strand_id)
        if wm is None:
            watermarks[n.strand_id] = StrandWatermark(
                strand_id=n.strand_id,
                agent_role=n.agent_role,
                node_count=1,
                min_lamport_ts=n.lamport_ts,
                max_lamport_ts=n.lamport_ts,
                min_timestamp_ms=n.timestamp_ms,
                max_timestamp_ms=n.timestamp_ms,
                max_sequence_id=n.sequence_id,
            )
        else:
            wm.node_count += 1
            wm.min_lamport_ts = min(wm.min_lamport_ts, n.lamport_ts)
            wm.max_lamport_ts = max(wm.max_lamport_ts, n.lamport_ts)
            wm.min_timestamp_ms = min(wm.min_timestamp_ms, n.timestamp_ms)
            wm.max_timestamp_ms = max(wm.max_timestamp_ms, n.timestamp_ms)
            wm.max_sequence_id = max(wm.max_sequence_id, n.sequence_id)
    return watermarks


class PonytailManestream:
    """Chronological multi-agent AST vector braid engine synced to LanceDB & SQLite."""

    def __init__(
        self,
        storage_dir: Path,
        dimension: int,
        lance_store: PonytailLanceStore,
        db_conn: sqlite3.Connection,
    ) -> None:
        self.storage_dir = storage_dir
        self.dimension = dimension
        self.lance_store = lance_store
        self.db_conn = db_conn
        self.nodes_by_hash: Dict[str, PonytailStrandNode] = {}
        self.chronological_order: List[str] = []
        self.max_lamport_ts: int = 0
        self.receipts: List[ChronologicalAlignmentReceipt] = []
        self._hydrate_from_disk()

    @classmethod
    def open_or_create(
        cls,
        storage_dir: str | Path,
        dimension: int = DEFAULT_PONYTAIL_VECTOR_DIM,
    ) -> "PonytailManestream":
        if dimension <= 0:
            raise ValueError("dimension must be > 0")
        base = Path(storage_dir)
        base.mkdir(parents=True, exist_ok=True)
        lance = PonytailLanceStore.open_or_create(base / "ponytail_lance", dimension)
        conn = sqlite3.connect(str(base / "ponytail_manestream.db"))
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS strand_chronology (
                node_hash TEXT PRIMARY KEY,
                strand_id TEXT NOT NULL,
                agent_role TEXT NOT NULL,
                lamport_ts INTEGER NOT NULL,
                timestamp_ms INTEGER NOT NULL,
                sequence_id INTEGER NOT NULL,
                parent_hash TEXT,
                symbol_path TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS alignment_receipts (
                receipt_id TEXT PRIMARY KEY,
                aligned_at_ms INTEGER NOT NULL,
                receipt_json TEXT NOT NULL
            )
            """
        )
        conn.commit()
        return cls(base, lance.dimension(), lance, conn)

    def _hydrate_from_disk(self) -> None:
        for node in self.lance_store.all_nodes():
            self.nodes_by_hash[node.node_hash] = node
            self.max_lamport_ts = max(self.max_lamport_ts, node.lamport_ts)
        self._rebuild_order()

    def _rebuild_order(self) -> None:
        ordered = sorted(self.nodes_by_hash.values(), key=lambda n: n.canonical_order_key())
        self.chronological_order = [n.node_hash for n in ordered]

    def close(self) -> None:
        self.db_conn.close()

    def __len__(self) -> int:
        return len(self.nodes_by_hash)

    def lance_count(self) -> int:
        return self.lance_store.count()

    def get_node(self, node_hash: str) -> Optional[PonytailStrandNode]:
        return self.nodes_by_hash.get(node_hash)

    def get_chronological_braid(self) -> List[PonytailStrandNode]:
        return [self.nodes_by_hash[h] for h in self.chronological_order if h in self.nodes_by_hash]

    def _normalize_node(self, node: PonytailStrandNode) -> PonytailStrandNode:
        if not node.strand_id.strip():
            raise ValueError("strand_id must not be empty")
        if not node.vector:
            node.vector = compute_ponytail_embedding(node.searchable_text(), self.dimension)
        elif len(node.vector) != self.dimension:
            raise ValueError(f"Node '{node.node_hash}' dim {len(node.vector)} != {self.dimension}")
        return node

    def ingest_strand_node(self, node: PonytailStrandNode) -> str:
        return self.ingest_strand_batch([node])[0]

    def ingest_strand_batch(self, nodes: Sequence[PonytailStrandNode]) -> List[str]:
        if not nodes:
            return []
        normalized = [self._normalize_node(n) for n in nodes]
        self.lance_store.upsert_nodes(normalized)

        with self.db_conn:
            for n in normalized:
                self.db_conn.execute(
                    """
                    INSERT OR REPLACE INTO strand_chronology (
                        node_hash, strand_id, agent_role, lamport_ts,
                        timestamp_ms, sequence_id, parent_hash, symbol_path
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        n.node_hash,
                        n.strand_id,
                        n.agent_role,
                        n.lamport_ts,
                        n.timestamp_ms,
                        n.sequence_id,
                        n.parent_hash,
                        n.symbol_path,
                    ),
                )
                self.nodes_by_hash[n.node_hash] = n
                self.max_lamport_ts = max(self.max_lamport_ts, n.lamport_ts)

        self._rebuild_order()
        return [n.node_hash for n in normalized]

    def align_streams(
        self,
        strand_ids: Optional[Sequence[str]] = None,
    ) -> Tuple[List[PonytailStrandNode], ChronologicalAlignmentReceipt]:
        filter_set = set(strand_ids) if strand_ids is not None else None
        aligned = [
            self.nodes_by_hash[h]
            for h in self.chronological_order
            if filter_set is None or self.nodes_by_hash[h].strand_id in filter_set
        ]
        aligned.sort(key=lambda n: n.canonical_order_key())
        all_known = set(self.nodes_by_hash.keys())
        present = {n.node_hash for n in aligned}
        watermarks = _build_strand_watermarks(aligned)
        receipt = ChronologicalAlignmentReceipt(
            receipt_id=str(uuid.uuid4()),
            aligned_at_ms=_now_ms(),
            strand_count=len(watermarks),
            strand_watermarks=watermarks,
            total_input_nodes=len(aligned),
            retained_nodes=len(aligned),
            deduplicated_saturated_nodes=0,
            capacity_pruned_nodes=0,
            preserved_ancestor_count=0,
            structural_continuity_verified=_verify_internal_continuity(aligned, present, all_known),
            chronological_monotonic_verified=all(
                aligned[i].canonical_order_key() <= aligned[i + 1].canonical_order_key()
                for i in range(len(aligned) - 1)
            ),
            total_tokens=sum(n.token_estimate for n in aligned),
        )
        return aligned, receipt

    def braid_and_align(
        self,
        session_id: str,
        config: Optional[BraidConfig] = None,
    ) -> MultiAgentHandoffBraid:
        cfg = config or BraidConfig()
        if cfg.max_vectors <= 0 or cfg.max_tokens <= 0:
            raise ValueError("max_vectors and max_tokens must be > 0")

        focus_vec: Optional[List[float]] = None
        if cfg.focus_query_vector is not None:
            if len(cfg.focus_query_vector) != self.dimension:
                raise ValueError(f"focus_query_vector dim {len(cfg.focus_query_vector)} != {self.dimension}")
            focus_vec = cfg.focus_query_vector
        elif cfg.focus_query_text and cfg.focus_query_text.strip():
            focus_vec = compute_ponytail_embedding(cfg.focus_query_text, self.dimension)

        filter_set = set(cfg.strand_filter) if cfg.strand_filter is not None else None
        candidates = [
            self.nodes_by_hash[h]
            for h in self.chronological_order
            if filter_set is None or self.nodes_by_hash[h].strand_id in filter_set
        ]

        if cfg.preserve_ast_ancestors and filter_set is not None:
            pool_hashes = {n.node_hash for n in candidates}
            q: deque[str] = deque(pool_hashes)
            while q:
                h = q.popleft()
                node = self.nodes_by_hash.get(h)
                if not node:
                    continue
                for ref in ([node.parent_hash] if node.parent_hash else []) + list(node.depends_on):
                    if ref not in pool_hashes and ref in self.nodes_by_hash:
                        pool_hashes.add(ref)
                        candidates.append(self.nodes_by_hash[ref])
                        q.append(ref)
            candidates.sort(key=lambda n: n.canonical_order_key())

        now_ms = _now_ms()
        if not candidates:
            receipt = ChronologicalAlignmentReceipt(
                receipt_id=str(uuid.uuid4()),
                aligned_at_ms=now_ms,
                strand_count=0,
                strand_watermarks={},
                total_input_nodes=0,
                retained_nodes=0,
                deduplicated_saturated_nodes=0,
                capacity_pruned_nodes=0,
                preserved_ancestor_count=0,
                structural_continuity_verified=True,
                chronological_monotonic_verified=True,
                total_tokens=0,
            )
            braid = MultiAgentHandoffBraid(
                schema_version=PONYTAIL_BRAID_SCHEMA_VERSION,
                braid_id=str(uuid.uuid4()),
                session_id=session_id,
                vector_dim=self.dimension,
                created_at_ms=now_ms,
                nodes=[],
                ancestry_links=[],
                alignment_receipt=receipt,
            )
            braid.blake3_digest = braid.compute_blake3()
            return braid

        protected_refs: Set[str] = set()
        for c in candidates:
            if c.parent_hash:
                protected_refs.add(c.parent_hash)
            protected_refs.update(c.depends_on)
        pinned_set = set(cfg.pinned_hashes)

        # Anti-saturation deduplication preserving structurally referenced nodes
        dedup_sorted = sorted(
            candidates,
            key=lambda n: (
                n.node_hash in protected_refs or n.node_hash in pinned_set,
                n.salience,
                n.canonical_order_key(),
            ),
            reverse=True,
        )
        kept: List[PonytailStrandNode] = []
        dedup_count = 0
        for cand in dedup_sorted:
            is_protected = cand.node_hash in protected_refs or cand.node_hash in pinned_set
            if not is_protected and cfg.cosine_dedup_threshold < 1.0:
                if any(_cosine_similarity(rep.vector, cand.vector) >= cfg.cosine_dedup_threshold for rep in kept):
                    dedup_count += 1
                    continue
            kept.append(cand)

        kept.sort(key=lambda n: n.canonical_order_key())
        by_hash = {n.node_hash: n for n in kept}
        max_lamport = max((n.lamport_ts for n in kept), default=1) or 1

        def score_node(n: PonytailStrandNode) -> Tuple[float, Tuple[int, int, int, str]]:
            recency = n.lamport_ts / float(max_lamport)
            focus_bonus = max(0.0, _cosine_similarity(focus_vec, n.vector)) * 1.5 if focus_vec else 0.0
            pin_bonus = 1000.0 if n.node_hash in pinned_set else 0.0
            return (pin_bonus + n.salience + recency * 0.35 + focus_bonus, n.canonical_order_key())

        ranked = sorted(kept, key=score_node, reverse=True)

        selected: Set[str] = set()
        directly_selected: Set[str] = set()
        used_tokens = 0

        for cand in ranked:
            h = cand.node_hash
            if h in selected:
                continue
            closure = _collect_ast_closure(h, by_hash) if cfg.preserve_ast_ancestors else [h]
            missing = [m for m in closure if m not in selected]
            missing_tokens = sum(by_hash[m].token_estimate for m in missing)

            fits_budget = (
                len(selected) + len(missing) <= cfg.max_vectors
                and used_tokens + missing_tokens <= cfg.max_tokens
            )
            must_admit_pinned = cfg.preserve_ast_ancestors and h in pinned_set
            must_admit_primary = len(selected) == 0

            if fits_budget or must_admit_pinned or must_admit_primary:
                directly_selected.add(h)
                for m in missing:
                    if m not in selected:
                        selected.add(m)
                        used_tokens += by_hash[m].token_estimate

        preserved_ancestor_count = 0
        for h in selected:
            if h not in directly_selected and h in protected_refs:
                preserved_ancestor_count += 1
            elif h in directly_selected and any(
                other != h
                and (
                    by_hash[other].parent_hash == h
                    or h in by_hash[other].depends_on
                )
                for other in selected
            ):
                preserved_ancestor_count += 1

        retained = sorted((by_hash[h] for h in selected), key=lambda n: n.canonical_order_key())
        retained_set = {n.node_hash for n in retained}
        retained_map = {n.node_hash: n for n in retained}
        all_known = set(self.nodes_by_hash.keys())

        ancestry_links = [
            AstAncestryLink(
                child_hash=n.node_hash,
                parent_hash=n.parent_hash,
                depends_on=list(n.depends_on),
                depth=_compute_ast_depth(n.node_hash, retained_map),
                internal_refs_resolved=(
                    (n.parent_hash is None or n.parent_hash not in all_known or n.parent_hash in retained_set)
                    and all(d not in all_known or d in retained_set for d in n.depends_on)
                ),
            )
            for n in retained
        ]

        watermarks = _build_strand_watermarks(retained)
        receipt = ChronologicalAlignmentReceipt(
            receipt_id=str(uuid.uuid4()),
            aligned_at_ms=now_ms,
            strand_count=len(watermarks),
            strand_watermarks=watermarks,
            total_input_nodes=len(candidates),
            retained_nodes=len(retained),
            deduplicated_saturated_nodes=dedup_count,
            capacity_pruned_nodes=max(0, len(kept) - len(retained)),
            preserved_ancestor_count=preserved_ancestor_count,
            structural_continuity_verified=_verify_internal_continuity(retained, retained_set, all_known),
            chronological_monotonic_verified=all(
                retained[i].canonical_order_key() <= retained[i + 1].canonical_order_key()
                for i in range(len(retained) - 1)
            ),
            total_tokens=sum(n.token_estimate for n in retained),
        )
        self.receipts.append(receipt)
        with self.db_conn:
            self.db_conn.execute(
                "INSERT OR REPLACE INTO alignment_receipts (receipt_id, aligned_at_ms, receipt_json) VALUES (?, ?, ?)",
                (receipt.receipt_id, receipt.aligned_at_ms, json.dumps(receipt.to_dict())),
            )

        braid = MultiAgentHandoffBraid(
            schema_version=PONYTAIL_BRAID_SCHEMA_VERSION,
            braid_id=str(uuid.uuid4()),
            session_id=session_id,
            vector_dim=self.dimension,
            created_at_ms=now_ms,
            nodes=retained,
            ancestry_links=ancestry_links,
            alignment_receipt=receipt,
        )
        braid.blake3_digest = braid.compute_blake3()
        return braid

    def export_handoff_braid(
        self,
        session_id: str,
        config: Optional[BraidConfig] = None,
    ) -> MultiAgentHandoffBraid:
        return self.braid_and_align(session_id, config)

    def import_handoff_braid(self, braid: MultiAgentHandoffBraid) -> BraidImportReport:
        if not braid.verify_integrity():
            raise ValueError(f"MultiAgentHandoffBraid '{braid.braid_id}' failed integrity verification")
        if braid.vector_dim != self.dimension:
            raise ValueError(f"Braid vector_dim {braid.vector_dim} != {self.dimension}")
        upserted = len(self.ingest_strand_batch(braid.nodes)) if braid.nodes else 0
        self.receipts.append(braid.alignment_receipt)
        return BraidImportReport(
            braid_id=braid.braid_id,
            session_id=braid.session_id,
            imported_nodes=len(braid.nodes),
            upserted_to_lance=upserted,
            max_lamport_ts=self.max_lamport_ts,
            blake3_digest=braid.blake3_digest,
        )

    def query_aligned_context(
        self,
        query_text: Optional[str] = None,
        query_vector: Optional[List[float]] = None,
        top_k: int = 5,
        expand_ancestors: bool = True,
    ) -> AlignedContextQueryResult:
        if top_k <= 0:
            return AlignedContextQueryResult([], [], 0, True)
        if query_vector is not None:
            if len(query_vector) != self.dimension:
                raise ValueError(f"query_vector dim {len(query_vector)} != {self.dimension}")
            q_vec = query_vector
        else:
            q_vec = compute_ponytail_embedding(query_text or "", self.dimension)

        lance_hits = self.lance_store.query(q_vec, query_text=query_text, top_k=top_k)
        hits: List[AlignedContextHit] = []
        ctx_hashes: Set[str] = set()
        for node, score, vscore, lscore in lance_hits:
            ctx_hashes.add(node.node_hash)
            hits.append(
                AlignedContextHit(
                    node=node,
                    score=score,
                    vector_score=vscore,
                    lexical_score=lscore,
                    included_as_ancestor=False,
                )
            )

        if expand_ancestors:
            for dh in list(ctx_hashes):
                for anc in _collect_ast_closure(dh, self.nodes_by_hash):
                    if anc not in ctx_hashes:
                        ctx_hashes.add(anc)
                        hits.append(
                            AlignedContextHit(
                                node=self.nodes_by_hash[anc],
                                score=0.0,
                                vector_score=0.0,
                                lexical_score=0.0,
                                included_as_ancestor=True,
                            )
                        )

        chronological = sorted(
            (self.nodes_by_hash[h] for h in ctx_hashes if h in self.nodes_by_hash),
            key=lambda n: n.canonical_order_key(),
        )
        all_known = set(self.nodes_by_hash.keys())
        present = {n.node_hash for n in chronological}
        return AlignedContextQueryResult(
            hits=hits,
            chronological_context=chronological,
            total_tokens=sum(n.token_estimate for n in chronological),
            structural_continuity_verified=_verify_internal_continuity(chronological, present, all_known),
        )
