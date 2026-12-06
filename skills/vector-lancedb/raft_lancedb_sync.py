#!/usr/bin/env python3
"""
raft_lancedb_sync.py - Local AST Optimization LanceDB Snapshot Bundle Manager
==============================================================================
Enhancement 4: Distributed Swarm Vector Consensus (`hgb-mesh` + LanceDB)

Provides exact on-disk LanceDB columnar dataset I/O (`_latest_version`,
`_versions/*.manifest`, `_commits/commit_*.log`, `data/*.vec`, `data/*.col`),
pure-Python BLAKE3 + SHA-256 cryptographic snapshot bundle framing matching
Rust `hgb_storage::lancedb_vector_engine::LanceDatasetSnapshotBundle`,
chunked `InstallSnapshot` transfer framing (`HGLR` wire frames), atomic restore,
tamper rejection, and hybrid BM25 + Cosine/L2/Dot k-NN AST optimization search.
"""

from __future__ import annotations

import asyncio
import base64
from collections import deque
import hashlib
import json
import math
import os
import re
import socket
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, AsyncIterator, Awaitable, Callable, Deque, Dict, List, Optional, Sequence, Set, Tuple

# ==============================================================================
# Binary Format Constants (1:1 match with lancedb_vector_engine.rs & lancedb_raft_swarm.rs)
# ==============================================================================

LANCE_VEC_MAGIC: int = 0x4C414E4345564543  # "LANCEVEC"
LANCE_COL_MAGIC: int = 0x4C414E4345434F4C  # "LANCECOL"
LANCE_FORMAT_VERSION: int = 1
LANCE_RAFT_WIRE_MAGIC: bytes = b"HGLR"
SNAPSHOT_BUNDLE_SCHEMA_VERSION: int = 1

BM25_K1: float = 1.2
BM25_B: float = 0.75

# ==============================================================================
# Pure-Python Reference BLAKE3 + SHA-256 Helpers
# ==============================================================================

_BLAKE3_IV: Tuple[int, ...] = (
    0x6A09E667,
    0xBB67AE85,
    0x3C6EF372,
    0xA54FF53A,
    0x510E527F,
    0x9B05688C,
    0x1F83D9AB,
    0x5BE0CD19,
)

_MSG_PERMUTATION: Tuple[int, ...] = (
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
)

_CHUNK_START = 1 << 0
_CHUNK_END = 1 << 1
_PARENT = 1 << 2
_ROOT = 1 << 3
_BLOCK_LEN = 64
_CHUNK_LEN = 1024


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _g(
    state: List[int],
    a: int,
    b: int,
    c: int,
    d: int,
    mx: int,
    my: int,
) -> None:
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state: List[int], m: List[int]) -> None:
    # Columns
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    # Diagonals
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(
    chaining_value: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
) -> List[int]:
    state = [
        chaining_value[0], chaining_value[1], chaining_value[2], chaining_value[3],
        chaining_value[4], chaining_value[5], chaining_value[6], chaining_value[7],
        _BLAKE3_IV[0], _BLAKE3_IV[1], _BLAKE3_IV[2], _BLAKE3_IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]
    m = list(block_words)
    for r in range(7):
        _round(state, m)
        if r < 6:
            m = [m[i] for i in _MSG_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= chaining_value[i]
    return state


def _words_from_bytes(block: bytes) -> List[int]:
    padded = block.ljust(_BLOCK_LEN, b"\x00")
    return list(struct.unpack("<16I", padded))


def _first_8_words(out: List[int]) -> List[int]:
    return out[:8]


class _Blake3Output:
    __slots__ = ("input_cv", "block_words", "counter", "block_len", "flags")

    def __init__(
        self,
        input_cv: List[int],
        block_words: List[int],
        counter: int,
        block_len: int,
        flags: int,
    ) -> None:
        self.input_cv = input_cv
        self.block_words = block_words
        self.counter = counter
        self.block_len = block_len
        self.flags = flags

    def chaining_value(self) -> List[int]:
        return _first_8_words(
            _compress(self.input_cv, self.block_words, self.counter, self.block_len, self.flags)
        )

    def root_bytes(self, out_len: int = 32) -> bytes:
        out = bytearray()
        counter = 0
        while len(out) < out_len:
            words = _compress(
                self.input_cv,
                self.block_words,
                counter,
                self.block_len,
                self.flags | _ROOT,
            )
            for w in words:
                out.extend(struct.pack("<I", w))
            counter += 1
        return bytes(out[:out_len])


class _Blake3ChunkState:
    def __init__(self, chunk_counter: int) -> None:
        self.chaining_value = list(_BLAKE3_IV)
        self.chunk_counter = chunk_counter
        self.block = bytearray()
        self.blocks_compressed = 0

    def length(self) -> int:
        return self.blocks_compressed * _BLOCK_LEN + len(self.block)

    def start_flag(self) -> int:
        return _CHUNK_START if self.blocks_compressed == 0 else 0

    def update(self, data: bytes) -> None:
        pos = 0
        while pos < len(data):
            if len(self.block) == _BLOCK_LEN:
                bw = _words_from_bytes(bytes(self.block))
                self.chaining_value = _first_8_words(
                    _compress(
                        self.chaining_value,
                        bw,
                        self.chunk_counter,
                        _BLOCK_LEN,
                        self.start_flag(),
                    )
                )
                self.blocks_compressed += 1
                self.block.clear()
            take = min(_BLOCK_LEN - len(self.block), len(data) - pos)
            self.block.extend(data[pos : pos + take])
            pos += take

    def output(self) -> _Blake3Output:
        bw = _words_from_bytes(bytes(self.block))
        return _Blake3Output(
            self.chaining_value,
            bw,
            self.chunk_counter,
            len(self.block),
            self.start_flag() | _CHUNK_END,
        )


class Blake3Hasher:
    """Pure-Python standard BLAKE3 streaming hasher compatible with Rust `blake3::Hasher`."""

    def __init__(self) -> None:
        self._chunk_state = _Blake3ChunkState(0)
        self._cv_stack: List[List[int]] = []

    def _push_stack(self, cv: List[int]) -> None:
        self._cv_stack.append(cv)

    def _add_chunk_cv(self, new_cv: List[int], total_chunks: int) -> None:
        while total_chunks & 1 == 0:
            left_cv = self._cv_stack.pop()
            parent_out = _Blake3Output(
                list(_BLAKE3_IV),
                left_cv + new_cv,
                0,
                _BLOCK_LEN,
                _PARENT,
            )
            new_cv = parent_out.chaining_value()
            total_chunks >>= 1
        self._push_stack(new_cv)

    def update(self, data: bytes) -> "Blake3Hasher":
        pos = 0
        while pos < len(data):
            if self._chunk_state.length() == _CHUNK_LEN:
                chunk_cv = self._chunk_state.output().chaining_value()
                total_chunks = self._chunk_state.chunk_counter + 1
                self._add_chunk_cv(chunk_cv, total_chunks)
                self._chunk_state = _Blake3ChunkState(total_chunks)
            take = min(_CHUNK_LEN - self._chunk_state.length(), len(data) - pos)
            self._chunk_state.update(data[pos : pos + take])
            pos += take
        return self

    def digest(self, out_len: int = 32) -> bytes:
        output = self._chunk_state.output()
        for left_cv in reversed(self._cv_stack):
            output = _Blake3Output(
                list(_BLAKE3_IV),
                left_cv + output.chaining_value(),
                0,
                _BLOCK_LEN,
                _PARENT,
            )
        return output.root_bytes(out_len)

    def hexdigest(self, out_len: int = 32) -> str:
        return self.digest(out_len).hex()


def blake3_bytes(data: bytes) -> bytes:
    return Blake3Hasher().update(data).digest(32)


def blake3_hex(data: bytes) -> str:
    return Blake3Hasher().update(data).hexdigest(32)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# ==============================================================================
# Embedding & Similarity Kernels
# ==============================================================================


def compute_ast_embedding(text_or_ast: str, dimension: int = 128) -> List[float]:
    """Deterministic normalized embedding matching semantic hashing in `hgb-mesh` / Python tools."""
    if dimension <= 0:
        raise ValueError("dimension must be > 0")
    vec = [0.0] * dimension
    tokens = [t for t in re.split(r"[^a-zA-Z0-9_]+", text_or_ast.lower()) if t]
    if not tokens:
        vec[0] = 1.0
        return vec
    for pos, tok in enumerate(tokens):
        digest = hashlib.sha256(f"{tok}:{pos % 8}".encode("utf-8")).digest()
        idx = int.from_bytes(digest[0:4], "little") % dimension
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        weight = 1.0 + (digest[5] / 255.0) * 0.5
        vec[idx] += sign * weight
        # Bigram context projection
        if pos + 1 < len(tokens):
            bi = f"{tok}__{tokens[pos + 1]}".encode("utf-8")
            bh = hashlib.sha256(bi).digest()
            bidx = int.from_bytes(bh[0:4], "little") % dimension
            bsign = 1.0 if (bh[4] & 1) == 0 else -1.0
            vec[bidx] += bsign * 0.5
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 1e-9:
        vec = [v / norm for v in vec]
    else:
        vec[0] = 1.0
    return vec


def _cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    denom = na * nb
    if denom <= 1e-9:
        return 0.0
    return max(-1.0, min(1.0, dot / denom))


def _l2_distance(a: Sequence[float], b: Sequence[float]) -> float:
    return math.sqrt(sum((x - y) ** 2 for x, y in zip(a, b)))


def _dot_product(a: Sequence[float], b: Sequence[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


def _tokenize(text: str) -> List[str]:
    return [t.lower() for t in re.split(r"[^a-zA-Z0-9_]+", text) if t]


# ==============================================================================
# Data Models (Matching Rust LanceDatasetSnapshotBundle & AST Optimization Records)
# ==============================================================================


@dataclass
class AstOptimizationVectorRecord:
    path_id: str
    ast_pattern: str
    optimization_pass: str
    speedup_ratio: float
    embedding: List[float]
    partition: str = "ast_opt"
    source_node_id: str = "local"
    timestamp_ms: int = field(default_factory=lambda: int(time.time() * 1000))

    @property
    def text(self) -> str:
        return f"{self.optimization_pass} {self.ast_pattern} {self.path_id}"

    @property
    def metadata(self) -> Dict[str, Any]:
        return {
            "path_id": self.path_id,
            "ast_pattern": self.ast_pattern,
            "optimization_pass": self.optimization_pass,
            "speedup_ratio": self.speedup_ratio,
            "source_node_id": self.source_node_id,
        }


@dataclass
class AstSearchResult:
    path_id: str
    score: float
    vector_score: float
    lexical_score: float
    distance: float
    ast_pattern: str
    optimization_pass: str
    speedup_ratio: float
    source_node_id: str
    partition: str
    timestamp_ms: int


@dataclass
class LanceSnapshotFragmentBlob:
    fragment_id: int
    record_count: int
    vector_file: str
    column_file: str
    vector_bytes: bytes
    column_bytes: bytes


@dataclass
class LanceDatasetSnapshotBundle:
    schema_version: int
    version: int
    dimension: int
    default_metric: str
    manifest_json: str
    fragments: List[LanceSnapshotFragmentBlob]
    commit_entries: List[Dict[str, Any]]
    exported_at_ms: int
    bundle_blake3: str = ""

    def compute_blake3(self) -> str:
        """Exact byte-for-byte mirror of Rust `LanceDatasetSnapshotBundle::compute_blake3`."""
        metric_map = {"Cosine": 0, "L2": 1, "Dot": 2}
        if self.default_metric not in metric_map:
            raise ValueError(f"Unsupported metric: {self.default_metric}")
        manifest_bytes = self.manifest_json.encode("utf-8")

        h = Blake3Hasher()
        h.update(b"HGB-LANCE-SNAPSHOT-V1")
        h.update(struct.pack("<I", self.schema_version))
        h.update(struct.pack("<Q", self.version))
        h.update(struct.pack("<Q", self.dimension))
        h.update(struct.pack("<B", metric_map[self.default_metric]))
        h.update(struct.pack("<Q", len(manifest_bytes)))
        h.update(manifest_bytes)
        h.update(struct.pack("<Q", len(self.fragments)))

        for frag in self.fragments:
            vf_bytes = frag.vector_file.encode("utf-8")
            cf_bytes = frag.column_file.encode("utf-8")
            h.update(struct.pack("<Q", frag.fragment_id))
            h.update(struct.pack("<Q", frag.record_count))
            h.update(struct.pack("<Q", len(vf_bytes)))
            h.update(vf_bytes)
            h.update(struct.pack("<Q", len(cf_bytes)))
            h.update(cf_bytes)
            h.update(struct.pack("<Q", len(frag.vector_bytes)))
            h.update(frag.vector_bytes)
            h.update(struct.pack("<Q", len(frag.column_bytes)))
            h.update(frag.column_bytes)

        h.update(struct.pack("<Q", len(self.commit_entries)))
        for entry in self.commit_entries:
            cj = json.dumps(entry, separators=(",", ":")).encode("utf-8")
            h.update(struct.pack("<Q", len(cj)))
            h.update(cj)

        h.update(struct.pack("<Q", self.exported_at_ms))
        return h.hexdigest(32)

    def verify_integrity(self) -> bool:
        return self.compute_blake3() == self.bundle_blake3

    def to_json(self) -> str:
        payload = {
            "schema_version": self.schema_version,
            "version": self.version,
            "dimension": self.dimension,
            "default_metric": self.default_metric,
            "manifest_json": self.manifest_json,
            "fragments": [
                {
                    "fragment_id": f.fragment_id,
                    "record_count": f.record_count,
                    "vector_file": f.vector_file,
                    "column_file": f.column_file,
                    # Support both Rust serde Vec<u8> list[int] and base64 if used in JSON
                    "vector_bytes": list(f.vector_bytes),
                    "column_bytes": list(f.column_bytes),
                }
                for f in self.fragments
            ],
            "commit_entries": self.commit_entries,
            "exported_at_ms": self.exported_at_ms,
            "bundle_blake3": self.bundle_blake3,
        }
        return json.dumps(payload, indent=2)

    @classmethod
    def from_json(cls, raw_json: str) -> "LanceDatasetSnapshotBundle":
        data = json.loads(raw_json)
        fragments: List[LanceSnapshotFragmentBlob] = []
        for f in data["fragments"]:
            vb = f["vector_bytes"]
            cb = f["column_bytes"]
            vec_bytes = (
                base64.b64decode(vb) if isinstance(vb, str) else bytes(vb)
            )
            col_bytes = (
                base64.b64decode(cb) if isinstance(cb, str) else bytes(cb)
            )
            fragments.append(
                LanceSnapshotFragmentBlob(
                    fragment_id=int(f["fragment_id"]),
                    record_count=int(f["record_count"]),
                    vector_file=str(f["vector_file"]),
                    column_file=str(f["column_file"]),
                    vector_bytes=vec_bytes,
                    column_bytes=col_bytes,
                )
            )
        return cls(
            schema_version=int(data["schema_version"]),
            version=int(data["version"]),
            dimension=int(data["dimension"]),
            default_metric=str(data["default_metric"]),
            manifest_json=str(data["manifest_json"]),
            fragments=fragments,
            commit_entries=list(data["commit_entries"]),
            exported_at_ms=int(data["exported_at_ms"]),
            bundle_blake3=str(data["bundle_blake3"]),
        )


# ==============================================================================
# On-Disk LanceDB Dataset Engine (Interoperable with Rust `LanceDbVectorEngine`)
# ==============================================================================


class LanceDbLocalDataset:
    """Manages on-disk LanceDB `.vec`/`.col`/manifest/commit files and snapshot bundles."""

    def __init__(self, base_dir: Path | str, manifest: Dict[str, Any]) -> None:
        self.base_dir = Path(base_dir)
        self.manifest = manifest

    @classmethod
    def open_or_create(
        cls,
        path: Path | str,
        dimension: int = 128,
        metric: str = "Cosine",
    ) -> "LanceDbLocalDataset":
        base = Path(path)
        latest_ptr = base / "_latest_version"
        if base.exists() and latest_ptr.exists():
            return cls.open(base)
        return cls.create(base, dimension, metric)

    @classmethod
    def create(
        cls,
        path: Path | str,
        dimension: int = 128,
        metric: str = "Cosine",
    ) -> "LanceDbLocalDataset":
        if dimension <= 0:
            raise ValueError("dimension must be > 0")
        if metric not in ("Cosine", "L2", "Dot"):
            raise ValueError(f"Unsupported metric: {metric}")
        base = Path(path)
        (base / "_versions").mkdir(parents=True, exist_ok=True)
        (base / "_commits").mkdir(parents=True, exist_ok=True)
        (base / "data").mkdir(parents=True, exist_ok=True)

        manifest = {
            "version": 1,
            "created_at": int(time.time() * 1000),
            "dimension": dimension,
            "default_metric": metric,
            "total_records": 0,
            "fragments": [],
            "partitions": {},
            "tombstones": [],
        }
        _atomic_write_bytes(
            base / "_versions" / f"{1:010d}.manifest",
            json.dumps(manifest, indent=2).encode("utf-8"),
        )
        _atomic_write_bytes(base / "_latest_version", b"1\n")
        return cls(base, manifest)

    @classmethod
    def open(cls, path: Path | str) -> "LanceDbLocalDataset":
        base = Path(path)
        latest_ptr = base / "_latest_version"
        if not latest_ptr.exists():
            raise FileNotFoundError(f"Missing _latest_version at {base}")
        version = int(latest_ptr.read_text(encoding="utf-8").strip())
        manifest_path = base / "_versions" / f"{version:010d}.manifest"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        return cls(base, manifest)

    def dimension(self) -> int:
        return int(self.manifest["dimension"])

    def default_metric(self) -> str:
        return str(self.manifest["default_metric"])

    def _read_fragment(
        self, frag_meta: Dict[str, Any]
    ) -> List[Tuple[str, str, int, str, Dict[str, Any], List[float]]]:
        dim = self.dimension()
        vec_path = self.base_dir / "data" / frag_meta["vector_file"]
        col_path = self.base_dir / "data" / frag_meta["column_file"]

        vec_bytes = vec_path.read_bytes()
        if len(vec_bytes) < 64:
            raise ValueError("Vector fragment truncated")
        magic, _fmt, fdim, count, _mcode = struct.unpack("<QIIQI", vec_bytes[:28])
        if magic != LANCE_VEC_MAGIC or fdim != dim:
            raise ValueError(f"Invalid .vec header magic={magic:#x} dim={fdim}")

        col_bytes = col_path.read_bytes()
        if len(col_bytes) < 72:
            raise ValueError("Column fragment truncated")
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

    def _write_fragment_files(
        self,
        fragment_id: int,
        records: List[AstOptimizationVectorRecord],
    ) -> Tuple[Dict[str, Any], bytes, bytes]:
        dim = self.dimension()
        metric_map = {"Cosine": 0, "L2": 1, "Dot": 2}
        metric_code = metric_map[self.default_metric()]
        count = len(records)

        # Build .vec payload
        vec_buf = bytearray(64)
        struct.pack_into(
            "<QIIQI",
            vec_buf,
            0,
            LANCE_VEC_MAGIC,
            LANCE_FORMAT_VERSION,
            dim,
            count,
            metric_code,
        )
        for rec in records:
            if len(rec.embedding) != dim:
                raise ValueError(
                    f"Record '{rec.path_id}' vector dim {len(rec.embedding)} != {dim}"
                )
            vec_buf.extend(struct.pack(f"<{dim}f", *rec.embedding))

        # Build .col payload
        col_buf = bytearray(64)
        struct.pack_into("<QIQ", col_buf, 0, LANCE_COL_MAGIC, LANCE_FORMAT_VERSION, count)
        offsets: List[Tuple[int, int]] = []
        for rec in records:
            rec_start = len(col_buf)
            id_b = rec.path_id.encode("utf-8")
            part_b = rec.partition.encode("utf-8")
            text_b = rec.text.encode("utf-8")
            meta_b = json.dumps(rec.metadata, separators=(",", ":")).encode("utf-8")
            rec_bytes = (
                struct.pack("<I", len(id_b))
                + id_b
                + struct.pack("<I", len(part_b))
                + part_b
                + struct.pack("<Q", rec.timestamp_ms)
                + struct.pack("<I", len(text_b))
                + text_b
                + struct.pack("<I", len(meta_b))
                + meta_b
            )
            col_buf.extend(rec_bytes)
            offsets.append((rec_start, len(rec_bytes)))

        offset_table_start = len(col_buf)
        for off, length in offsets:
            col_buf.extend(struct.pack("<QI", off, length))
        col_buf.extend(struct.pack("<Q", offset_table_start))

        vec_filename = f"fragment_{fragment_id:010d}.vec"
        col_filename = f"fragment_{fragment_id:010d}.col"
        _atomic_write_bytes(self.base_dir / "data" / vec_filename, bytes(vec_buf))
        _atomic_write_bytes(self.base_dir / "data" / col_filename, bytes(col_buf))

        frag_meta = {
            "fragment_id": fragment_id,
            "record_count": count,
            "vector_file": vec_filename,
            "column_file": col_filename,
            "byte_size": len(vec_buf) + len(col_buf),
        }
        return frag_meta, bytes(vec_buf), bytes(col_buf)

    def _live_record_tuples(self) -> List[Tuple[str, str, int, str, Dict[str, Any], List[float]]]:
        tombstones = set(self.manifest.get("tombstones", []))
        latest_by_id: Dict[str, Tuple[str, str, int, str, Dict[str, Any], List[float]]] = {}
        order: List[str] = []
        for frag_meta in self.manifest.get("fragments", []):
            for item in self._read_fragment(frag_meta):
                rec_id = item[0]
                if rec_id in tombstones:
                    latest_by_id.pop(rec_id, None)
                    continue
                if rec_id not in latest_by_id:
                    order.append(rec_id)
                latest_by_id[rec_id] = item
        return [latest_by_id[rid] for rid in order if rid in latest_by_id]

    def all_records(self) -> List[AstOptimizationVectorRecord]:
        out: List[AstOptimizationVectorRecord] = []
        for rec_id, partition, ts, text, meta, vec in self._live_record_tuples():
            out.append(
                AstOptimizationVectorRecord(
                    path_id=rec_id,
                    ast_pattern=str(meta.get("ast_pattern", text)),
                    optimization_pass=str(meta.get("optimization_pass", "")),
                    speedup_ratio=float(meta.get("speedup_ratio", 1.0)),
                    embedding=vec,
                    partition=partition,
                    source_node_id=str(meta.get("source_node_id", "local")),
                    timestamp_ms=ts,
                )
            )
        return out

    def count(self) -> int:
        return len(self._live_record_tuples())

    def upsert(self, records: List[AstOptimizationVectorRecord]) -> int:
        if not records:
            return 0
        dim = self.dimension()
        next_version = int(self.manifest["version"]) + 1
        frag_meta, _, _ = self._write_fragment_files(next_version, records)

        tombstones = set(self.manifest.get("tombstones", []))
        partitions = self.manifest.setdefault("partitions", {})
        for rec in records:
            tombstones.discard(rec.path_id)
            p_entry = partitions.setdefault(
                rec.partition,
                {"name": rec.partition, "record_count": 0, "centroid": [0.0] * dim},
            )
            n = float(p_entry["record_count"])
            p_entry["centroid"] = [
                (c * n + v) / (n + 1.0) for c, v in zip(p_entry["centroid"], rec.embedding)
            ]
            p_entry["record_count"] = int(p_entry["record_count"]) + 1

        self.manifest["tombstones"] = sorted(tombstones)
        self.manifest.setdefault("fragments", []).append(frag_meta)
        self.manifest["total_records"] = int(self.manifest.get("total_records", 0)) + len(records)
        self.manifest["version"] = next_version

        commit_entry = {
            "version": next_version,
            "timestamp": int(time.time() * 1000),
            "action": {"Append": {"fragment_id": next_version, "record_count": len(records)}},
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
        return len(records)

    def delete(self, path_id: str) -> bool:
        live_ids = {t[0] for t in self._live_record_tuples()}
        if path_id not in live_ids:
            return False
        tombstones = set(self.manifest.get("tombstones", []))
        tombstones.add(path_id)
        next_version = int(self.manifest["version"]) + 1
        self.manifest["tombstones"] = sorted(tombstones)
        self.manifest["version"] = next_version
        commit_entry = {
            "version": next_version,
            "timestamp": int(time.time() * 1000),
            "action": {"Delete": {"record_ids": [path_id]}},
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
        return True

    def compact(self) -> int:
        live = self.all_records()
        dim = self.dimension()
        next_version = int(self.manifest["version"]) + 1
        retired = [int(f["fragment_id"]) for f in self.manifest.get("fragments", [])]
        frag_meta, _, _ = self._write_fragment_files(next_version, live)

        partitions: Dict[str, Any] = {}
        for rec in live:
            p = partitions.setdefault(
                rec.partition,
                {"name": rec.partition, "record_count": 0, "centroid": [0.0] * dim},
            )
            n = float(p["record_count"])
            p["centroid"] = [
                (c * n + v) / (n + 1.0) for c, v in zip(p["centroid"], rec.embedding)
            ]
            p["record_count"] += 1

        self.manifest["fragments"] = [frag_meta]
        self.manifest["total_records"] = len(live)
        self.manifest["tombstones"] = []
        self.manifest["partitions"] = partitions
        self.manifest["version"] = next_version

        commit_entry = {
            "version": next_version,
            "timestamp": int(time.time() * 1000),
            "action": {"Compact": {"new_fragment_id": next_version, "retired_fragments": retired}},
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
        return len(live)

    def query(
        self,
        query_vector: Optional[List[float]] = None,
        query_text: Optional[str] = None,
        top_k: int = 5,
        partition: Optional[str] = None,
        metric: Optional[str] = None,
        hybrid_alpha: Optional[float] = None,
    ) -> List[AstSearchResult]:
        dim = self.dimension()
        use_metric = metric or self.default_metric()
        if query_vector is None:
            query_vector = compute_ast_embedding(query_text or "", dim)
        if len(query_vector) != dim:
            raise ValueError(f"Query vector dim {len(query_vector)} != {dim}")

        live = [
            rec
            for rec in self.all_records()
            if partition is None or rec.partition == partition
        ]

        q_terms = _tokenize(query_text or "")
        has_lex = bool(q_terms)
        doc_freq: Dict[str, int] = {}
        total_dl = 0
        if has_lex:
            for rec in live:
                toks = _tokenize(rec.text)
                total_dl += len(toks)
                for ut in set(toks):
                    if ut in q_terms:
                        doc_freq[ut] = doc_freq.get(ut, 0) + 1
        avg_dl = (total_dl / len(live)) if (has_lex and live) else 1.0

        hits: List[AstSearchResult] = []
        alpha = (
            max(0.0, min(1.0, hybrid_alpha))
            if hybrid_alpha is not None
            else (0.7 if has_lex else 1.0)
        )

        for rec in live:
            if use_metric == "Cosine":
                sim = _cosine_similarity(query_vector, rec.embedding)
                dist = 1.0 - sim
                vec_score = sim
                norm_vec = (sim + 1.0) * 0.5
            elif use_metric == "L2":
                dist = _l2_distance(query_vector, rec.embedding)
                vec_score = 1.0 / (1.0 + dist)
                norm_vec = vec_score
            elif use_metric == "Dot":
                dot = _dot_product(query_vector, rec.embedding)
                dist = -dot
                vec_score = dot
                norm_vec = (1.0 - 1.0 / (1.0 + dot)) if dot >= 0 else (1.0 / (1.0 - dot))
            else:
                raise ValueError(f"Unsupported metric: {use_metric}")

            lex_score = 0.0
            if has_lex:
                dtoks = _tokenize(rec.text)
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
            score = (alpha * norm_vec + (1.0 - alpha) * norm_lex) if has_lex else norm_vec

            hits.append(
                AstSearchResult(
                    path_id=rec.path_id,
                    score=score,
                    vector_score=vec_score,
                    lexical_score=lex_score,
                    distance=dist,
                    ast_pattern=rec.ast_pattern,
                    optimization_pass=rec.optimization_pass,
                    speedup_ratio=rec.speedup_ratio,
                    source_node_id=rec.source_node_id,
                    partition=rec.partition,
                    timestamp_ms=rec.timestamp_ms,
                )
            )

        hits.sort(key=lambda h: h.score, reverse=True)
        return hits[: max(1, top_k)]

    def export_snapshot_bundle(self) -> LanceDatasetSnapshotBundle:
        tombstones = self.manifest.get("tombstones", [])
        fragments = self.manifest.get("fragments", [])
        raw_count = sum(int(f["record_count"]) for f in fragments)
        if tombstones or len(fragments) > 1 or raw_count != self.count():
            self.compact()

        version = int(self.manifest["version"])
        manifest_path = self.base_dir / "_versions" / f"{version:010d}.manifest"
        manifest_json = (
            manifest_path.read_text(encoding="utf-8")
            if manifest_path.exists()
            else json.dumps(self.manifest, indent=2)
        )

        blobs: List[LanceSnapshotFragmentBlob] = []
        for frag in self.manifest.get("fragments", []):
            vec_bytes = (self.base_dir / "data" / frag["vector_file"]).read_bytes()
            col_bytes = (self.base_dir / "data" / frag["column_file"]).read_bytes()
            blobs.append(
                LanceSnapshotFragmentBlob(
                    fragment_id=int(frag["fragment_id"]),
                    record_count=int(frag["record_count"]),
                    vector_file=str(frag["vector_file"]),
                    column_file=str(frag["column_file"]),
                    vector_bytes=vec_bytes,
                    column_bytes=col_bytes,
                )
            )

        commit_entries: List[Dict[str, Any]] = []
        commits_dir = self.base_dir / "_commits"
        if commits_dir.exists():
            for cpath in sorted(commits_dir.glob("*.log")):
                commit_entries.append(json.loads(cpath.read_text(encoding="utf-8")))

        bundle = LanceDatasetSnapshotBundle(
            schema_version=SNAPSHOT_BUNDLE_SCHEMA_VERSION,
            version=version,
            dimension=self.dimension(),
            default_metric=self.default_metric(),
            manifest_json=manifest_json,
            fragments=blobs,
            commit_entries=commit_entries,
            exported_at_ms=int(time.time() * 1000),
        )
        bundle.bundle_blake3 = bundle.compute_blake3()
        return bundle

    def install_snapshot_bundle(self, bundle: LanceDatasetSnapshotBundle) -> int:
        if not bundle.verify_integrity():
            raise ValueError(
                f"Snapshot bundle BLAKE3 tamper detected: expected {bundle.compute_blake3()}, got {bundle.bundle_blake3}"
            )
        manifest = json.loads(bundle.manifest_json)
        if (
            int(manifest["version"]) != bundle.version
            or int(manifest["dimension"]) != bundle.dimension
            or str(manifest["default_metric"]) != bundle.default_metric
            or len(manifest["fragments"]) != len(bundle.fragments)
        ):
            raise ValueError("Snapshot bundle metadata mismatch with manifest_json")
        if bundle.dimension != self.dimension():
            raise ValueError(
                f"Bundle dimension {bundle.dimension} != engine dimension {self.dimension()}"
            )

        for meta, blob in zip(manifest["fragments"], bundle.fragments):
            if not _is_safe_filename(blob.vector_file) or not _is_safe_filename(blob.column_file):
                raise ValueError("Unsafe fragment filename in snapshot bundle")
            if (
                blob.vector_file != meta["vector_file"]
                or blob.column_file != meta["column_file"]
                or blob.fragment_id != int(meta["fragment_id"])
            ):
                raise ValueError("Fragment metadata mismatch in snapshot bundle")
            if len(blob.vector_bytes) < 64 or struct.unpack("<Q", blob.vector_bytes[:8])[0] != LANCE_VEC_MAGIC:
                raise ValueError("Invalid vector fragment magic in snapshot bundle")
            if len(blob.column_bytes) < 72 or struct.unpack("<Q", blob.column_bytes[:8])[0] != LANCE_COL_MAGIC:
                raise ValueError("Invalid column fragment magic in snapshot bundle")

        (self.base_dir / "_versions").mkdir(parents=True, exist_ok=True)
        (self.base_dir / "_commits").mkdir(parents=True, exist_ok=True)
        (self.base_dir / "data").mkdir(parents=True, exist_ok=True)

        for blob in bundle.fragments:
            _atomic_write_bytes(self.base_dir / "data" / blob.vector_file, blob.vector_bytes)
            _atomic_write_bytes(self.base_dir / "data" / blob.column_file, blob.column_bytes)

        for entry in bundle.commit_entries:
            ver = int(entry["version"])
            _atomic_write_bytes(
                self.base_dir / "_commits" / f"commit_{ver:010d}.log",
                json.dumps(entry, separators=(",", ":")).encode("utf-8"),
            )

        _atomic_write_bytes(
            self.base_dir / "_versions" / f"{bundle.version:010d}.manifest",
            bundle.manifest_json.encode("utf-8"),
        )
        _atomic_write_bytes(
            self.base_dir / "_latest_version",
            f"{bundle.version}\n".encode("utf-8"),
        )

        self.manifest = manifest
        return self.count()


# ==============================================================================
# Chunked InstallSnapshot & HGLR Wire Framing Helpers
# ==============================================================================


def seal_hglr_frame(payload_obj: Any) -> bytes:
    """Seals an RPC object into a length-prefixed, BLAKE3-verified `HGLR` wire frame."""
    payload = json.dumps(payload_obj, separators=(",", ":")).encode("utf-8")
    digest = blake3_bytes(payload)
    return LANCE_RAFT_WIRE_MAGIC + struct.pack(">I", len(payload)) + digest + payload


def open_hglr_frame(frame: bytes) -> Any:
    """Verifies magic, length, and BLAKE3 digest of an `HGLR` wire frame and decodes payload."""
    if len(frame) < 40 or frame[:4] != LANCE_RAFT_WIRE_MAGIC:
        raise ValueError("Invalid HGLR wire frame magic header")
    length = struct.unpack(">I", frame[4:8])[0]
    if len(frame) != 40 + length:
        raise ValueError(f"Frame length mismatch: header={length}, actual={len(frame) - 40}")
    expected_b3 = frame[8:40]
    payload = frame[40:]
    actual_b3 = blake3_bytes(payload)
    if actual_b3 != expected_b3:
        raise ValueError(
            f"HGLR frame BLAKE3 mismatch: expected {expected_b3.hex()}, got {actual_b3.hex()}"
        )
    return json.loads(payload.decode("utf-8"))


def build_install_snapshot_chunks(
    bundle: LanceDatasetSnapshotBundle,
    term: int,
    leader_id: str,
    last_included_index: int,
    last_included_term: int,
    chunk_bytes: int = 4096,
) -> List[Dict[str, Any]]:
    """Splits an authenticated `LanceDatasetSnapshotBundle` into chunked `InstallSnapshotRequest` frames."""
    if not bundle.verify_integrity():
        raise ValueError("Refusing to chunk tampered LanceDatasetSnapshotBundle")
    payload_bytes = bundle.to_json().encode("utf-8")
    snapshot_digest = sha256_hex(payload_bytes)
    step = max(64, chunk_bytes)
    chunks: List[Dict[str, Any]] = []
    offset = 0
    total = len(payload_bytes)
    while offset < total:
        end = min(offset + step, total)
        chunks.append(
            {
                "term": term,
                "leader_id": leader_id,
                "last_included_index": last_included_index,
                "last_included_term": last_included_term,
                "offset": offset,
                "data": list(payload_bytes[offset:end]),
                "done": end == total,
                "snapshot_digest": snapshot_digest,
            }
        )
        offset = end
    return chunks


class SnapshotChunkAccumulator:
    """Reassembles chunked `InstallSnapshot` frames, validates SHA-256 + BLAKE3, and restores LanceDB."""

    def __init__(self, target_dataset: LanceDbLocalDataset) -> None:
        self.target_dataset = target_dataset
        self.current_term: int = 0
        self.current_leader: Optional[str] = None
        self.last_included_index: int = 0
        self.last_included_term: int = 0
        self._pending_header: Optional[Tuple[int, str, int, int, str]] = None
        self._buffer = bytearray()

    def apply_chunk(self, req: Dict[str, Any]) -> Dict[str, Any]:
        term = int(req["term"])
        leader_id = str(req["leader_id"])
        idx = int(req["last_included_index"])
        snap_term = int(req["last_included_term"])
        offset = int(req["offset"])
        data = bytes(req["data"])
        done = bool(req["done"])
        digest = str(req.get("snapshot_digest", ""))

        if term < self.current_term:
            return {
                "term": self.current_term,
                "success": False,
                "next_offset": 0,
                "last_included_index": self.last_included_index,
                "reason": f"Stale leader term {term} < {self.current_term}",
            }

        self.current_term = term
        self.current_leader = leader_id

        if offset == 0:
            self._pending_header = (term, leader_id, idx, snap_term, digest)
            self._buffer = bytearray(data)
        else:
            if self._pending_header is None:
                return {
                    "term": self.current_term,
                    "success": False,
                    "next_offset": 0,
                    "last_included_index": self.last_included_index,
                    "reason": "Missing active snapshot transfer",
                }
            if self._pending_header[:4] != (term, leader_id, idx, snap_term):
                return {
                    "term": self.current_term,
                    "success": False,
                    "next_offset": 0,
                    "last_included_index": self.last_included_index,
                    "reason": "Snapshot chunk transfer metadata mismatch",
                }
            if offset != len(self._buffer):
                return {
                    "term": self.current_term,
                    "success": False,
                    "next_offset": len(self._buffer),
                    "last_included_index": self.last_included_index,
                    "reason": f"Offset mismatch: expected {len(self._buffer)}, got {offset}",
                }
            self._buffer.extend(data)

        if not done:
            return {
                "term": self.current_term,
                "success": True,
                "next_offset": len(self._buffer),
                "last_included_index": self.last_included_index,
                "reason": None,
            }

        raw_payload = bytes(self._buffer)
        expected_sha = self._pending_header[4] if self._pending_header else ""
        self._pending_header = None
        self._buffer.clear()

        if expected_sha and sha256_hex(raw_payload) != expected_sha:
            return {
                "term": self.current_term,
                "success": False,
                "next_offset": 0,
                "last_included_index": self.last_included_index,
                "reason": "Snapshot chunk payload SHA-256 digest mismatch",
            }

        try:
            bundle = LanceDatasetSnapshotBundle.from_json(raw_payload.decode("utf-8"))
            self.target_dataset.install_snapshot_bundle(bundle)
        except Exception as exc:
            return {
                "term": self.current_term,
                "success": False,
                "next_offset": 0,
                "last_included_index": self.last_included_index,
                "reason": str(exc),
            }

        self.last_included_index = idx
        self.last_included_term = snap_term
        return {
            "term": self.current_term,
            "success": True,
            "next_offset": len(raw_payload),
            "last_included_index": idx,
            "reason": None,
        }


def _is_safe_filename(name: str) -> bool:
    return bool(name) and "/" not in name and "\\" not in name and ".." not in name and Path(name).name == name


def _atomic_write_bytes(target: Path, data: bytes) -> None:
    tmp = target.parent / f".{target.name}.{uuid.uuid4().hex}.tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
    os.replace(tmp, target)


# ==============================================================================
# Enhancement 3: Event-Driven HTTP/2 h2c + application/grpc + Protobuf Layer
# Wire-format parity with Rust `/hagibis.mesh.v1.RaftVectorSync/*`
# ==============================================================================

GRPC_RAFT_SERVICE_NAME: str = "hagibis.mesh.v1.RaftVectorSync"
GRPC_METHOD_APPEND_ENTRIES: str = "/hagibis.mesh.v1.RaftVectorSync/AppendEntries"
GRPC_METHOD_INSTALL_SNAPSHOT: str = "/hagibis.mesh.v1.RaftVectorSync/InstallSnapshot"
GRPC_METHOD_SUBSCRIBE_LOG_EVENTS: str = "/hagibis.mesh.v1.RaftVectorSync/SubscribeLogEvents"
GRPC_METHOD_REQUEST_VOTE: str = "/hagibis.mesh.v1.RaftVectorSync/RequestVote"

HTTP2_PREFACE: bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
H2_FRAME_DATA: int = 0x0
H2_FRAME_HEADERS: int = 0x1
H2_FRAME_PRIORITY: int = 0x2
H2_FRAME_RST_STREAM: int = 0x3
H2_FRAME_SETTINGS: int = 0x4
H2_FRAME_PING: int = 0x6
H2_FRAME_GOAWAY: int = 0x7
H2_FRAME_WINDOW_UPDATE: int = 0x8
H2_FRAME_CONTINUATION: int = 0x9

H2_FLAG_END_STREAM: int = 0x1
H2_FLAG_ACK: int = 0x1
H2_FLAG_END_HEADERS: int = 0x4
H2_FLAG_PADDED: int = 0x8
H2_FLAG_PRIORITY: int = 0x20

MAX_GRPC_FRAME_BYTES: int = 32 * 1024 * 1024

_HPACK_STATIC_TABLE: Tuple[Tuple[str, str], ...] = (
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
)


class _HpackContext:
    """Minimal RFC 7541 HPACK header encoder/decoder with static & dynamic tables."""

    def __init__(self, max_dynamic_size: int = 4096) -> None:
        self.max_dynamic_size = max_dynamic_size
        self.dynamic_size = 0
        self.dynamic_table: Deque[Tuple[str, str]] = deque()

    def _set_max_size(self, new_max: int) -> None:
        self.max_dynamic_size = max(0, new_max)
        while self.dynamic_size > self.max_dynamic_size and self.dynamic_table:
            k, v = self.dynamic_table.pop()
            self.dynamic_size -= len(k.encode("utf-8")) + len(v.encode("utf-8")) + 32

    def _add_dynamic(self, name: str, value: str) -> None:
        entry_size = len(name.encode("utf-8")) + len(value.encode("utf-8")) + 32
        if entry_size > self.max_dynamic_size:
            self.dynamic_table.clear()
            self.dynamic_size = 0
            return
        while self.dynamic_size + entry_size > self.max_dynamic_size and self.dynamic_table:
            k, v = self.dynamic_table.pop()
            self.dynamic_size -= len(k.encode("utf-8")) + len(v.encode("utf-8")) + 32
        self.dynamic_table.appendleft((name, value))
        self.dynamic_size += entry_size

    def _lookup(self, index: int) -> Tuple[str, str]:
        if index <= 0:
            raise ValueError(f"Invalid HPACK index {index}")
        if index <= len(_HPACK_STATIC_TABLE):
            return _HPACK_STATIC_TABLE[index - 1]
        dyn_idx = index - len(_HPACK_STATIC_TABLE) - 1
        if dyn_idx >= len(self.dynamic_table):
            raise ValueError(f"HPACK index out of range: {index}")
        return self.dynamic_table[dyn_idx]

    @staticmethod
    def _encode_int(value: int, prefix_bits: int, prefix_mask: int) -> bytes:
        max_prefix = (1 << prefix_bits) - 1
        if value < max_prefix:
            return bytes([prefix_mask | value])
        out = bytearray([prefix_mask | max_prefix])
        value -= max_prefix
        while value >= 128:
            out.append((value & 0x7F) | 0x80)
            value >>= 7
        out.append(value)
        return bytes(out)

    @staticmethod
    def _decode_int(buf: bytes, pos: int, prefix_bits: int) -> Tuple[int, int]:
        if pos >= len(buf):
            raise ValueError("Truncated HPACK integer")
        max_prefix = (1 << prefix_bits) - 1
        val = buf[pos] & max_prefix
        pos += 1
        if val < max_prefix:
            return val, pos
        shift = 0
        while True:
            if pos >= len(buf):
                raise ValueError("Truncated HPACK integer continuation")
            b = buf[pos]
            pos += 1
            val += (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return val, pos
            shift += 7

    @classmethod
    def _encode_str(cls, text: str) -> bytes:
        raw = text.encode("utf-8")
        return cls._encode_int(len(raw), 7, 0x00) + raw

    @classmethod
    def _decode_str(cls, buf: bytes, pos: int) -> Tuple[str, int]:
        if pos >= len(buf):
            raise ValueError("Truncated HPACK string")
        huffman = (buf[pos] & 0x80) != 0
        length, pos = cls._decode_int(buf, pos, 7)
        if pos + length > len(buf):
            raise ValueError("Truncated HPACK string payload")
        raw = buf[pos : pos + length]
        pos += length
        if huffman:
            raise ValueError("Huffman-encoded HPACK string received by literal-only decoder")
        return raw.decode("utf-8"), pos

    def encode_headers(self, headers: Sequence[Tuple[str, str]]) -> bytes:
        out = bytearray()
        static_exact: Dict[Tuple[str, str], int] = {}
        static_name: Dict[str, int] = {}
        for idx, (k, v) in enumerate(_HPACK_STATIC_TABLE, start=1):
            static_exact[(k, v)] = idx
            static_name.setdefault(k, idx)

        for name, value in headers:
            lname = name.lower()
            exact_idx = static_exact.get((lname, value))
            if exact_idx is not None:
                out.extend(self._encode_int(exact_idx, 7, 0x80))
                continue
            name_idx = static_name.get(lname)
            if name_idx is not None:
                out.extend(self._encode_int(name_idx, 4, 0x00))
                out.extend(self._encode_str(value))
            else:
                out.append(0x00)
                out.extend(self._encode_str(lname))
                out.extend(self._encode_str(value))
        return bytes(out)

    def decode_headers(self, block: bytes) -> List[Tuple[str, str]]:
        headers: List[Tuple[str, str]] = []
        pos = 0
        while pos < len(block):
            first = block[pos]
            if first & 0x80:
                idx, pos = self._decode_int(block, pos, 7)
                headers.append(self._lookup(idx))
            elif (first & 0xC0) == 0x40:
                idx, pos = self._decode_int(block, pos, 6)
                if idx == 0:
                    name, pos = self._decode_str(block, pos)
                else:
                    name, _ = self._lookup(idx)
                value, pos = self._decode_str(block, pos)
                self._add_dynamic(name, value)
                headers.append((name, value))
            elif (first & 0xE0) == 0x20:
                new_max, pos = self._decode_int(block, pos, 5)
                self._set_max_size(new_max)
            else:
                idx, pos = self._decode_int(block, pos, 4)
                if idx == 0:
                    name, pos = self._decode_str(block, pos)
                else:
                    name, _ = self._lookup(idx)
                value, pos = self._decode_str(block, pos)
                headers.append((name, value))
        return headers


# ==============================================================================
# Protobuf Wire Codec & Message Schemas (1:1 parity with `prost` in Rust)
# ==============================================================================


@dataclass
class ProtoAstVectorPayload:
    path_id: str = ""
    ast_pattern: str = ""
    optimization_pass: str = ""
    speedup_ratio: float = 0.0
    embedding: List[float] = field(default_factory=list)
    partition: str = ""
    source_node_id: str = ""
    timestamp_ms: int = 0


@dataclass
class ProtoRaftLogEntry:
    index: int = 0
    term: int = 0
    timestamp_ms: int = 0
    checksum: str = ""
    vector_payload: Optional[ProtoAstVectorPayload] = None
    command_json: str = ""


@dataclass
class ProtoAppendEntriesRequest:
    term: int = 0
    leader_id: str = ""
    prev_log_index: int = 0
    prev_log_term: int = 0
    entries: List[ProtoRaftLogEntry] = field(default_factory=list)
    leader_commit: int = 0
    sender_peer_id: str = ""
    sender_pubkey_proto: bytes = b""
    ed25519_signature: bytes = b""
    nonce: int = 0


@dataclass
class ProtoAppendEntriesReply:
    term: int = 0
    success: bool = False
    match_index: int = 0
    reason: str = ""
    responder_peer_id: str = ""


@dataclass
class ProtoInstallSnapshotChunk:
    term: int = 0
    leader_id: str = ""
    last_included_index: int = 0
    last_included_term: int = 0
    offset: int = 0
    data: bytes = b""
    done: bool = False
    snapshot_digest: str = ""
    sender_peer_id: str = ""
    sender_pubkey_proto: bytes = b""
    ed25519_signature: bytes = b""
    nonce: int = 0


@dataclass
class ProtoInstallSnapshotReply:
    term: int = 0
    success: bool = False
    next_offset: int = 0
    last_included_index: int = 0
    reason: str = ""
    responder_peer_id: str = ""


@dataclass
class ProtoSubscribeLogRequest:
    subscriber_id: str = ""
    subscriber_peer_id: str = ""
    from_index: int = 0
    current_term: int = 0
    subscriber_pubkey_proto: bytes = b""
    ed25519_signature: bytes = b""
    nonce: int = 0


@dataclass
class ProtoCommittedVectorEvent:
    term: int = 0
    log_index: int = 0
    leader_commit: int = 0
    leader_id: str = ""
    leader_peer_id: str = ""
    vector_payload: Optional[ProtoAstVectorPayload] = None
    entry_checksum: str = ""
    leader_pubkey_proto: bytes = b""
    ed25519_signature: bytes = b""
    committed_at_ms: int = 0
    log_entry: Optional[ProtoRaftLogEntry] = None


@dataclass
class ProtoRequestVoteRequest:
    term: int = 0
    candidate_id: str = ""
    last_log_index: int = 0
    last_log_term: int = 0
    sender_peer_id: str = ""
    sender_pubkey_proto: bytes = b""
    ed25519_signature: bytes = b""
    nonce: int = 0


@dataclass
class ProtoRequestVoteReply:
    term: int = 0
    vote_granted: bool = False
    reason: str = ""
    responder_peer_id: str = ""


class GrpcProtobufCodec:
    """Pure-stdlib Protobuf proto3 wire encoder/decoder & gRPC 5-byte frame codec."""

    @staticmethod
    def encode_varint(value: int) -> bytes:
        if value < 0:
            value &= (1 << 64) - 1
        out = bytearray()
        while True:
            b = value & 0x7F
            value >>= 7
            if value:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    @staticmethod
    def decode_varint(buf: bytes, pos: int) -> Tuple[int, int]:
        result = 0
        shift = 0
        while True:
            if pos >= len(buf):
                raise ValueError("Truncated Protobuf varint")
            b = buf[pos]
            pos += 1
            result |= (b & 0x7F) << shift
            if (b & 0x80) == 0:
                return result, pos
            shift += 7
            if shift > 63:
                raise ValueError("Protobuf varint overflow")

    @classmethod
    def _skip_field(cls, buf: bytes, pos: int, wire_type: int) -> int:
        if wire_type == 0:
            _, pos = cls.decode_varint(buf, pos)
            return pos
        if wire_type == 1:
            return pos + 8
        if wire_type == 2:
            length, pos = cls.decode_varint(buf, pos)
            return pos + length
        if wire_type == 5:
            return pos + 4
        raise ValueError(f"Unsupported Protobuf wire type {wire_type}")

    @classmethod
    def _enc_u64(cls, tag: int, val: int) -> bytes:
        if val == 0:
            return b""
        return cls.encode_varint((tag << 3) | 0) + cls.encode_varint(val)

    @classmethod
    def _enc_bool(cls, tag: int, val: bool) -> bytes:
        if not val:
            return b""
        return cls.encode_varint((tag << 3) | 0) + b"\x01"

    @classmethod
    def _enc_bytes(cls, tag: int, val: bytes) -> bytes:
        if not val:
            return b""
        return cls.encode_varint((tag << 3) | 2) + cls.encode_varint(len(val)) + val

    @classmethod
    def _enc_str(cls, tag: int, val: str) -> bytes:
        if not val:
            return b""
        raw = val.encode("utf-8")
        return cls.encode_varint((tag << 3) | 2) + cls.encode_varint(len(raw)) + raw

    @classmethod
    def _enc_double(cls, tag: int, val: float) -> bytes:
        if val == 0.0:
            return b""
        return cls.encode_varint((tag << 3) | 1) + struct.pack("<d", val)

    @classmethod
    def _enc_packed_floats(cls, tag: int, vals: Sequence[float]) -> bytes:
        if not vals:
            return b""
        raw = struct.pack(f"<{len(vals)}f", *vals)
        return cls.encode_varint((tag << 3) | 2) + cls.encode_varint(len(raw)) + raw

    @classmethod
    def _enc_submsg(cls, tag: int, encoded: Optional[bytes]) -> bytes:
        if encoded is None:
            return b""
        return cls.encode_varint((tag << 3) | 2) + cls.encode_varint(len(encoded)) + encoded

    @staticmethod
    def pack_grpc_frame(payload: bytes, compressed: int = 0) -> bytes:
        if len(payload) > MAX_GRPC_FRAME_BYTES:
            raise ValueError(f"gRPC frame exceeds maximum size: {len(payload)}")
        return struct.pack(">BI", compressed & 0xFF, len(payload)) + payload

    @staticmethod
    def unpack_grpc_frames(buffer: bytearray) -> List[bytes]:
        frames: List[bytes] = []
        while len(buffer) >= 5:
            compressed = buffer[0]
            if compressed != 0:
                raise ValueError(f"Unsupported gRPC compression flag: {compressed}")
            length = struct.unpack(">I", buffer[1:5])[0]
            if length > MAX_GRPC_FRAME_BYTES:
                raise ValueError(f"gRPC frame length exceeds limit: {length}")
            if len(buffer) < 5 + length:
                break
            frames.append(bytes(buffer[5 : 5 + length]))
            del buffer[: 5 + length]
        return frames

    @classmethod
    def encode_ast_vector_payload(cls, msg: ProtoAstVectorPayload) -> bytes:
        return b"".join(
            (
                cls._enc_str(1, msg.path_id),
                cls._enc_str(2, msg.ast_pattern),
                cls._enc_str(3, msg.optimization_pass),
                cls._enc_double(4, msg.speedup_ratio),
                cls._enc_packed_floats(5, msg.embedding),
                cls._enc_str(6, msg.partition),
                cls._enc_str(7, msg.source_node_id),
                cls._enc_u64(8, msg.timestamp_ms),
            )
        )

    @classmethod
    def decode_ast_vector_payload(cls, buf: bytes) -> ProtoAstVectorPayload:
        msg = ProtoAstVectorPayload()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.path_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 2 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.ast_pattern = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 3 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.optimization_pass = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 4 and wire_type == 1:
                msg.speedup_ratio = struct.unpack("<d", buf[pos : pos + 8])[0]
                pos += 8
            elif field_num == 5 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                count = length // 4
                msg.embedding.extend(struct.unpack(f"<{count}f", buf[pos : pos + count * 4]))
                pos += length
            elif field_num == 5 and wire_type == 5:
                msg.embedding.append(struct.unpack("<f", buf[pos : pos + 4])[0])
                pos += 4
            elif field_num == 6 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.partition = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 7 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.source_node_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 8 and wire_type == 0:
                msg.timestamp_ms, pos = cls.decode_varint(buf, pos)
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_raft_log_entry(cls, msg: ProtoRaftLogEntry) -> bytes:
        sub = (
            cls.encode_ast_vector_payload(msg.vector_payload)
            if msg.vector_payload is not None
            else None
        )
        return b"".join(
            (
                cls._enc_u64(1, msg.index),
                cls._enc_u64(2, msg.term),
                cls._enc_u64(3, msg.timestamp_ms),
                cls._enc_str(4, msg.checksum),
                cls._enc_submsg(5, sub),
                cls._enc_str(6, msg.command_json),
            )
        )

    @classmethod
    def decode_raft_log_entry(cls, buf: bytes) -> ProtoRaftLogEntry:
        msg = ProtoRaftLogEntry()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 0:
                msg.index, pos = cls.decode_varint(buf, pos)
            elif field_num == 2 and wire_type == 0:
                msg.term, pos = cls.decode_varint(buf, pos)
            elif field_num == 3 and wire_type == 0:
                msg.timestamp_ms, pos = cls.decode_varint(buf, pos)
            elif field_num == 4 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.checksum = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 5 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.vector_payload = cls.decode_ast_vector_payload(buf[pos : pos + length])
                pos += length
            elif field_num == 6 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.command_json = buf[pos : pos + length].decode("utf-8")
                pos += length
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_append_entries_request(cls, msg: ProtoAppendEntriesRequest) -> bytes:
        parts = [
            cls._enc_u64(1, msg.term),
            cls._enc_str(2, msg.leader_id),
            cls._enc_u64(3, msg.prev_log_index),
            cls._enc_u64(4, msg.prev_log_term),
        ]
        for entry in msg.entries:
            parts.append(cls._enc_submsg(5, cls.encode_raft_log_entry(entry)))
        parts.extend(
            (
                cls._enc_u64(6, msg.leader_commit),
                cls._enc_str(7, msg.sender_peer_id),
                cls._enc_bytes(8, msg.sender_pubkey_proto),
                cls._enc_bytes(9, msg.ed25519_signature),
                cls._enc_u64(10, msg.nonce),
            )
        )
        return b"".join(parts)

    @classmethod
    def decode_append_entries_request(cls, buf: bytes) -> ProtoAppendEntriesRequest:
        msg = ProtoAppendEntriesRequest()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 0:
                msg.term, pos = cls.decode_varint(buf, pos)
            elif field_num == 2 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.leader_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 3 and wire_type == 0:
                msg.prev_log_index, pos = cls.decode_varint(buf, pos)
            elif field_num == 4 and wire_type == 0:
                msg.prev_log_term, pos = cls.decode_varint(buf, pos)
            elif field_num == 5 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.entries.append(cls.decode_raft_log_entry(buf[pos : pos + length]))
                pos += length
            elif field_num == 6 and wire_type == 0:
                msg.leader_commit, pos = cls.decode_varint(buf, pos)
            elif field_num == 7 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.sender_peer_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 8 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.sender_pubkey_proto = buf[pos : pos + length]
                pos += length
            elif field_num == 9 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.ed25519_signature = buf[pos : pos + length]
                pos += length
            elif field_num == 10 and wire_type == 0:
                msg.nonce, pos = cls.decode_varint(buf, pos)
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_append_entries_reply(cls, msg: ProtoAppendEntriesReply) -> bytes:
        return b"".join(
            (
                cls._enc_u64(1, msg.term),
                cls._enc_bool(2, msg.success),
                cls._enc_u64(3, msg.match_index),
                cls._enc_str(4, msg.reason),
                cls._enc_str(5, msg.responder_peer_id),
            )
        )

    @classmethod
    def decode_append_entries_reply(cls, buf: bytes) -> ProtoAppendEntriesReply:
        msg = ProtoAppendEntriesReply()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 0:
                msg.term, pos = cls.decode_varint(buf, pos)
            elif field_num == 2 and wire_type == 0:
                val, pos = cls.decode_varint(buf, pos)
                msg.success = val != 0
            elif field_num == 3 and wire_type == 0:
                msg.match_index, pos = cls.decode_varint(buf, pos)
            elif field_num == 4 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.reason = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 5 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.responder_peer_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_install_snapshot_chunk(cls, msg: ProtoInstallSnapshotChunk) -> bytes:
        return b"".join(
            (
                cls._enc_u64(1, msg.term),
                cls._enc_str(2, msg.leader_id),
                cls._enc_u64(3, msg.last_included_index),
                cls._enc_u64(4, msg.last_included_term),
                cls._enc_u64(5, msg.offset),
                cls._enc_bytes(6, msg.data),
                cls._enc_bool(7, msg.done),
                cls._enc_str(8, msg.snapshot_digest),
                cls._enc_str(9, msg.sender_peer_id),
                cls._enc_bytes(10, msg.sender_pubkey_proto),
                cls._enc_bytes(11, msg.ed25519_signature),
                cls._enc_u64(12, msg.nonce),
            )
        )

    @classmethod
    def decode_install_snapshot_chunk(cls, buf: bytes) -> ProtoInstallSnapshotChunk:
        msg = ProtoInstallSnapshotChunk()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 0:
                msg.term, pos = cls.decode_varint(buf, pos)
            elif field_num == 2 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.leader_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 3 and wire_type == 0:
                msg.last_included_index, pos = cls.decode_varint(buf, pos)
            elif field_num == 4 and wire_type == 0:
                msg.last_included_term, pos = cls.decode_varint(buf, pos)
            elif field_num == 5 and wire_type == 0:
                msg.offset, pos = cls.decode_varint(buf, pos)
            elif field_num == 6 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.data = buf[pos : pos + length]
                pos += length
            elif field_num == 7 and wire_type == 0:
                val, pos = cls.decode_varint(buf, pos)
                msg.done = val != 0
            elif field_num == 8 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.snapshot_digest = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 9 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.sender_peer_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 10 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.sender_pubkey_proto = buf[pos : pos + length]
                pos += length
            elif field_num == 11 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.ed25519_signature = buf[pos : pos + length]
                pos += length
            elif field_num == 12 and wire_type == 0:
                msg.nonce, pos = cls.decode_varint(buf, pos)
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_install_snapshot_reply(cls, msg: ProtoInstallSnapshotReply) -> bytes:
        return b"".join(
            (
                cls._enc_u64(1, msg.term),
                cls._enc_bool(2, msg.success),
                cls._enc_u64(3, msg.next_offset),
                cls._enc_u64(4, msg.last_included_index),
                cls._enc_str(5, msg.reason),
                cls._enc_str(6, msg.responder_peer_id),
            )
        )

    @classmethod
    def decode_install_snapshot_reply(cls, buf: bytes) -> ProtoInstallSnapshotReply:
        msg = ProtoInstallSnapshotReply()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 0:
                msg.term, pos = cls.decode_varint(buf, pos)
            elif field_num == 2 and wire_type == 0:
                val, pos = cls.decode_varint(buf, pos)
                msg.success = val != 0
            elif field_num == 3 and wire_type == 0:
                msg.next_offset, pos = cls.decode_varint(buf, pos)
            elif field_num == 4 and wire_type == 0:
                msg.last_included_index, pos = cls.decode_varint(buf, pos)
            elif field_num == 5 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.reason = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 6 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.responder_peer_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_subscribe_log_request(cls, msg: ProtoSubscribeLogRequest) -> bytes:
        return b"".join(
            (
                cls._enc_str(1, msg.subscriber_id),
                cls._enc_str(2, msg.subscriber_peer_id),
                cls._enc_u64(3, msg.from_index),
                cls._enc_u64(4, msg.current_term),
                cls._enc_bytes(5, msg.subscriber_pubkey_proto),
                cls._enc_bytes(6, msg.ed25519_signature),
                cls._enc_u64(7, msg.nonce),
            )
        )

    @classmethod
    def decode_subscribe_log_request(cls, buf: bytes) -> ProtoSubscribeLogRequest:
        msg = ProtoSubscribeLogRequest()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.subscriber_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 2 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.subscriber_peer_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 3 and wire_type == 0:
                msg.from_index, pos = cls.decode_varint(buf, pos)
            elif field_num == 4 and wire_type == 0:
                msg.current_term, pos = cls.decode_varint(buf, pos)
            elif field_num == 5 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.subscriber_pubkey_proto = buf[pos : pos + length]
                pos += length
            elif field_num == 6 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.ed25519_signature = buf[pos : pos + length]
                pos += length
            elif field_num == 7 and wire_type == 0:
                msg.nonce, pos = cls.decode_varint(buf, pos)
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_committed_vector_event(cls, msg: ProtoCommittedVectorEvent) -> bytes:
        sub_vp = (
            cls.encode_ast_vector_payload(msg.vector_payload)
            if msg.vector_payload is not None
            else None
        )
        sub_le = (
            cls.encode_raft_log_entry(msg.log_entry)
            if msg.log_entry is not None
            else None
        )
        return b"".join(
            (
                cls._enc_u64(1, msg.term),
                cls._enc_u64(2, msg.log_index),
                cls._enc_u64(3, msg.leader_commit),
                cls._enc_str(4, msg.leader_id),
                cls._enc_str(5, msg.leader_peer_id),
                cls._enc_submsg(6, sub_vp),
                cls._enc_str(7, msg.entry_checksum),
                cls._enc_bytes(8, msg.leader_pubkey_proto),
                cls._enc_bytes(9, msg.ed25519_signature),
                cls._enc_u64(10, msg.committed_at_ms),
                cls._enc_submsg(11, sub_le),
            )
        )

    @classmethod
    def decode_committed_vector_event(cls, buf: bytes) -> ProtoCommittedVectorEvent:
        msg = ProtoCommittedVectorEvent()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 0:
                msg.term, pos = cls.decode_varint(buf, pos)
            elif field_num == 2 and wire_type == 0:
                msg.log_index, pos = cls.decode_varint(buf, pos)
            elif field_num == 3 and wire_type == 0:
                msg.leader_commit, pos = cls.decode_varint(buf, pos)
            elif field_num == 4 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.leader_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 5 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.leader_peer_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 6 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.vector_payload = cls.decode_ast_vector_payload(buf[pos : pos + length])
                pos += length
            elif field_num == 7 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.entry_checksum = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 8 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.leader_pubkey_proto = buf[pos : pos + length]
                pos += length
            elif field_num == 9 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.ed25519_signature = buf[pos : pos + length]
                pos += length
            elif field_num == 10 and wire_type == 0:
                msg.committed_at_ms, pos = cls.decode_varint(buf, pos)
            elif field_num == 11 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.log_entry = cls.decode_raft_log_entry(buf[pos : pos + length])
                pos += length
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_request_vote_request(cls, msg: ProtoRequestVoteRequest) -> bytes:
        return b"".join(
            (
                cls._enc_u64(1, msg.term),
                cls._enc_str(2, msg.candidate_id),
                cls._enc_u64(3, msg.last_log_index),
                cls._enc_u64(4, msg.last_log_term),
                cls._enc_str(5, msg.sender_peer_id),
                cls._enc_bytes(6, msg.sender_pubkey_proto),
                cls._enc_bytes(7, msg.ed25519_signature),
                cls._enc_u64(8, msg.nonce),
            )
        )

    @classmethod
    def decode_request_vote_request(cls, buf: bytes) -> ProtoRequestVoteRequest:
        msg = ProtoRequestVoteRequest()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 0:
                msg.term, pos = cls.decode_varint(buf, pos)
            elif field_num == 2 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.candidate_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 3 and wire_type == 0:
                msg.last_log_index, pos = cls.decode_varint(buf, pos)
            elif field_num == 4 and wire_type == 0:
                msg.last_log_term, pos = cls.decode_varint(buf, pos)
            elif field_num == 5 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.sender_peer_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 6 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.sender_pubkey_proto = buf[pos : pos + length]
                pos += length
            elif field_num == 7 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.ed25519_signature = buf[pos : pos + length]
                pos += length
            elif field_num == 8 and wire_type == 0:
                msg.nonce, pos = cls.decode_varint(buf, pos)
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg

    @classmethod
    def encode_request_vote_reply(cls, msg: ProtoRequestVoteReply) -> bytes:
        return b"".join(
            (
                cls._enc_u64(1, msg.term),
                cls._enc_bool(2, msg.vote_granted),
                cls._enc_str(3, msg.reason),
                cls._enc_str(4, msg.responder_peer_id),
            )
        )

    @classmethod
    def decode_request_vote_reply(cls, buf: bytes) -> ProtoRequestVoteReply:
        msg = ProtoRequestVoteReply()
        pos = 0
        while pos < len(buf):
            key, pos = cls.decode_varint(buf, pos)
            field_num, wire_type = key >> 3, key & 0x7
            if field_num == 1 and wire_type == 0:
                msg.term, pos = cls.decode_varint(buf, pos)
            elif field_num == 2 and wire_type == 0:
                val, pos = cls.decode_varint(buf, pos)
                msg.vote_granted = val != 0
            elif field_num == 3 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.reason = buf[pos : pos + length].decode("utf-8")
                pos += length
            elif field_num == 4 and wire_type == 2:
                length, pos = cls.decode_varint(buf, pos)
                msg.responder_peer_id = buf[pos : pos + length].decode("utf-8")
                pos += length
            else:
                pos = cls._skip_field(buf, pos, wire_type)
        return msg


# ==============================================================================
# Minimal Pure-Stdlib RFC 9113 HTTP/2 h2c Wire Framing Helpers
# ==============================================================================


def _pack_h2_frame(ftype: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    length = len(payload)
    return (
        length.to_bytes(3, "big")
        + struct.pack(">BBI", ftype & 0xFF, flags & 0xFF, stream_id & 0x7FFFFFFF)
        + payload
    )


async def _read_h2_frame(reader: asyncio.StreamReader) -> Tuple[int, int, int, bytes]:
    hdr = await reader.readexactly(9)
    length = int.from_bytes(hdr[:3], "big")
    ftype, flags, raw_sid = struct.unpack(">BBI", hdr[3:9])
    stream_id = raw_sid & 0x7FFFFFFF
    payload = await reader.readexactly(length) if length > 0 else b""
    return ftype, flags, stream_id, payload


def _extract_h2_data_payload(flags: int, payload: bytes) -> bytes:
    if flags & H2_FLAG_PADDED:
        if not payload:
            return b""
        pad_len = payload[0]
        end = len(payload) - pad_len
        return payload[1 : max(1, end)]
    return payload


def _extract_h2_headers_block(flags: int, payload: bytes) -> bytes:
    pos = 0
    end = len(payload)
    if flags & H2_FLAG_PADDED:
        pad_len = payload[0]
        pos += 1
        end -= pad_len
    if flags & H2_FLAG_PRIORITY:
        pos += 5
    return payload[pos : max(pos, end)]


def _parse_settings_payload(payload: bytes) -> Dict[int, int]:
    out: Dict[int, int] = {}
    for off in range(0, len(payload) - (len(payload) % 6), 6):
        sid, val = struct.unpack(">HI", payload[off : off + 6])
        out[sid] = val
    return out


class H2cGrpcRaftServer:
    """Real stdlib asyncio RFC 9113 HTTP/2 (h2c) `application/grpc` Raft server."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        append_entries_handler: Optional[
            Callable[[ProtoAppendEntriesRequest], Awaitable[ProtoAppendEntriesReply]]
        ] = None,
        install_snapshot_handler: Optional[
            Callable[[List[ProtoInstallSnapshotChunk]], Awaitable[ProtoInstallSnapshotReply]]
        ] = None,
        request_vote_handler: Optional[
            Callable[[ProtoRequestVoteRequest], Awaitable[ProtoRequestVoteReply]]
        ] = None,
        subscribe_handler: Optional[
            Callable[
                [
                    ProtoSubscribeLogRequest,
                    Callable[[], Awaitable[None]],
                    Callable[[ProtoCommittedVectorEvent], Awaitable[None]],
                ],
                Awaitable[None],
            ]
        ] = None,
    ) -> None:
        self.host = host
        self.port = port
        self._append_entries_handler = append_entries_handler
        self._install_snapshot_handler = install_snapshot_handler
        self._request_vote_handler = request_vote_handler
        self._subscribe_handler = subscribe_handler
        self._server: Optional[asyncio.AbstractServer] = None
        self.bound_port: int = 0
        self._conn_tasks: Set[asyncio.Task[Any]] = set()
        self._closed = False

    @property
    def endpoint(self) -> str:
        return f"{self.host}:{self.bound_port}"

    async def start(self) -> None:
        self._closed = False
        self._server = await asyncio.start_server(self._accept_connection, self.host, self.port)
        socks = self._server.sockets
        if not socks:
            raise RuntimeError("HTTP/2 gRPC server failed to bind TCP socket")
        self.bound_port = int(socks[0].getsockname()[1])

    async def stop(self) -> None:
        self._closed = True
        for task in list(self._conn_tasks):
            task.cancel()
        if self._conn_tasks:
            await asyncio.gather(*self._conn_tasks, return_exceptions=True)
        self._conn_tasks.clear()
        if self._server is not None:
            self._server.close()
            try:
                await asyncio.wait_for(self._server.wait_closed(), timeout=2.0)
            except asyncio.TimeoutError:
                pass
            self._server = None

    def _accept_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        sock = writer.get_extra_info("socket")
        if sock is not None:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except OSError:
                pass
        task = asyncio.create_task(self._serve_h2_connection(reader, writer))
        self._conn_tasks.add(task)
        task.add_done_callback(self._conn_tasks.discard)

    async def _serve_h2_connection(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        write_lock = asyncio.Lock()
        hpack_in = _HpackContext()
        hpack_out = _HpackContext()
        peer_max_frame_size = 16384
        stream_queues: Dict[int, asyncio.Queue[Optional[bytes]]] = {}
        stream_tasks: Dict[int, asyncio.Task[Any]] = {}
        pending_headers: Dict[int, Tuple[bytearray, bool]] = {}

        async def send_raw(data: bytes) -> None:
            async with write_lock:
                writer.write(data)
                await writer.drain()

        async def send_headers_frame(
            stream_id: int, hdrs: Sequence[Tuple[str, str]], end_stream: bool
        ) -> None:
            async with write_lock:
                block = hpack_out.encode_headers(hdrs)
                flags = H2_FLAG_END_HEADERS | (H2_FLAG_END_STREAM if end_stream else 0)
                writer.write(_pack_h2_frame(H2_FRAME_HEADERS, flags, stream_id, block))
                await writer.drain()

        async def send_data_frames(stream_id: int, payload: bytes, end_stream: bool = False) -> None:
            if not payload:
                if end_stream:
                    await send_raw(_pack_h2_frame(H2_FRAME_DATA, H2_FLAG_END_STREAM, stream_id, b""))
                return
            offset = 0
            total = len(payload)
            while offset < total:
                chunk = payload[offset : offset + peer_max_frame_size]
                offset += len(chunk)
                flags = H2_FLAG_END_STREAM if (offset == total and end_stream) else 0
                await send_raw(_pack_h2_frame(H2_FRAME_DATA, flags, stream_id, chunk))

        async def send_grpc_unary_ok(stream_id: int, proto_bytes: bytes) -> None:
            await send_headers_frame(
                stream_id,
                [(":status", "200"), ("content-type", "application/grpc")],
                end_stream=False,
            )
            await send_data_frames(
                stream_id, GrpcProtobufCodec.pack_grpc_frame(proto_bytes), end_stream=False
            )
            await send_headers_frame(stream_id, [("grpc-status", "0")], end_stream=True)

        async def send_grpc_error(
            stream_id: int, grpc_status: int, message: str, headers_already_sent: bool = False
        ) -> None:
            hdrs: List[Tuple[str, str]] = []
            if not headers_already_sent:
                hdrs.extend([(":status", "200"), ("content-type", "application/grpc")])
            hdrs.extend(
                [("grpc-status", str(grpc_status)), ("grpc-message", message[:256])]
            )
            await send_headers_frame(stream_id, hdrs, end_stream=True)

        async def handle_stream(
            stream_id: int,
            hdr_map: Dict[str, str],
            q: asyncio.Queue[Optional[bytes]],
        ) -> None:
            path = hdr_map.get(":path", "")
            decoder_buf = bytearray()
            headers_sent = False

            async def read_all_frames() -> List[bytes]:
                frames: List[bytes] = []
                while True:
                    chunk = await q.get()
                    if chunk is None:
                        break
                    decoder_buf.extend(chunk)
                    frames.extend(GrpcProtobufCodec.unpack_grpc_frames(decoder_buf))
                return frames

            async def read_first_frame() -> Optional[bytes]:
                while True:
                    chunk = await q.get()
                    if chunk is None:
                        frames = GrpcProtobufCodec.unpack_grpc_frames(decoder_buf)
                        return frames[0] if frames else None
                    decoder_buf.extend(chunk)
                    frames = GrpcProtobufCodec.unpack_grpc_frames(decoder_buf)
                    if frames:
                        return frames[0]

            try:
                if path == GRPC_METHOD_APPEND_ENTRIES:
                    if self._append_entries_handler is None:
                        await send_grpc_error(stream_id, 12, "AppendEntries unimplemented")
                        return
                    frames = await read_all_frames()
                    if not frames:
                        await send_grpc_error(stream_id, 3, "Missing AppendEntriesRequest frame")
                        return
                    req = GrpcProtobufCodec.decode_append_entries_request(frames[0])
                    reply = await self._append_entries_handler(req)
                    await send_grpc_unary_ok(
                        stream_id, GrpcProtobufCodec.encode_append_entries_reply(reply)
                    )
                elif path == GRPC_METHOD_INSTALL_SNAPSHOT:
                    if self._install_snapshot_handler is None:
                        await send_grpc_error(stream_id, 12, "InstallSnapshot unimplemented")
                        return
                    frames = await read_all_frames()
                    if not frames:
                        await send_grpc_error(stream_id, 3, "Missing InstallSnapshotChunk frame")
                        return
                    chunks = [GrpcProtobufCodec.decode_install_snapshot_chunk(f) for f in frames]
                    reply = await self._install_snapshot_handler(chunks)
                    await send_grpc_unary_ok(
                        stream_id, GrpcProtobufCodec.encode_install_snapshot_reply(reply)
                    )
                elif path == GRPC_METHOD_REQUEST_VOTE:
                    if self._request_vote_handler is None:
                        await send_grpc_error(stream_id, 12, "RequestVote unimplemented")
                        return
                    frames = await read_all_frames()
                    if not frames:
                        await send_grpc_error(stream_id, 3, "Missing RequestVoteRequest frame")
                        return
                    req = GrpcProtobufCodec.decode_request_vote_request(frames[0])
                    reply = await self._request_vote_handler(req)
                    await send_grpc_unary_ok(
                        stream_id, GrpcProtobufCodec.encode_request_vote_reply(reply)
                    )
                elif path == GRPC_METHOD_SUBSCRIBE_LOG_EVENTS:
                    if self._subscribe_handler is None:
                        await send_grpc_error(stream_id, 12, "SubscribeLogEvents unimplemented")
                        return
                    raw_req = await read_first_frame()
                    if raw_req is None:
                        await send_grpc_error(stream_id, 3, "Missing SubscribeLogRequest frame")
                        return
                    req = GrpcProtobufCodec.decode_subscribe_log_request(raw_req)

                    async def ensure_open_headers() -> None:
                        nonlocal headers_sent
                        if not headers_sent:
                            await send_headers_frame(
                                stream_id,
                                [(":status", "200"), ("content-type", "application/grpc")],
                                end_stream=False,
                            )
                            headers_sent = True

                    async def push_event(event: ProtoCommittedVectorEvent) -> None:
                        await ensure_open_headers()
                        frame = GrpcProtobufCodec.pack_grpc_frame(
                            GrpcProtobufCodec.encode_committed_vector_event(event)
                        )
                        await send_data_frames(stream_id, frame, end_stream=False)

                    await self._subscribe_handler(req, ensure_open_headers, push_event)
                    await send_headers_frame(stream_id, [("grpc-status", "0")], end_stream=True)
                else:
                    await send_grpc_error(stream_id, 12, f"Unknown gRPC method: {path}")
            except asyncio.CancelledError:
                raise
            except (ConnectionError, BrokenPipeError, EOFError):
                pass
            except Exception as exc:
                try:
                    await send_grpc_error(
                        stream_id, 13, str(exc), headers_already_sent=headers_sent
                    )
                except Exception:
                    pass
            finally:
                stream_queues.pop(stream_id, None)
                stream_tasks.pop(stream_id, None)

        try:
            preface = await reader.readexactly(len(HTTP2_PREFACE))
            if preface != HTTP2_PREFACE:
                return

            server_settings = struct.pack(
                ">HIHIHI",
                0x3,
                128,
                0x4,
                4 * 1024 * 1024,
                0x5,
                16384,
            )
            await send_raw(
                _pack_h2_frame(H2_FRAME_SETTINGS, 0, 0, server_settings)
                + _pack_h2_frame(
                    H2_FRAME_WINDOW_UPDATE, 0, 0, struct.pack(">I", 4 * 1024 * 1024)
                )
            )

            while not self._closed:
                try:
                    ftype, flags, sid, payload = await _read_h2_frame(reader)
                except (asyncio.IncompleteReadError, ConnectionError, EOFError):
                    break

                if ftype == H2_FRAME_SETTINGS:
                    if (flags & H2_FLAG_ACK) == 0:
                        s_map = _parse_settings_payload(payload)
                        if 0x5 in s_map and s_map[0x5] >= 16384:
                            peer_max_frame_size = s_map[0x5]
                        await send_raw(_pack_h2_frame(H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, b""))
                elif ftype == H2_FRAME_PING:
                    if (flags & H2_FLAG_ACK) == 0:
                        await send_raw(_pack_h2_frame(H2_FRAME_PING, H2_FLAG_ACK, 0, payload[:8]))
                elif ftype == H2_FRAME_WINDOW_UPDATE:
                    continue
                elif ftype == H2_FRAME_GOAWAY:
                    break
                elif ftype == H2_FRAME_RST_STREAM:
                    q = stream_queues.get(sid)
                    if q is not None:
                        await q.put(None)
                    t = stream_tasks.get(sid)
                    if t is not None:
                        t.cancel()
                elif ftype == H2_FRAME_HEADERS:
                    blk = _extract_h2_headers_block(flags, payload)
                    end_s = (flags & H2_FLAG_END_STREAM) != 0
                    if flags & H2_FLAG_END_HEADERS:
                        hdr_list = hpack_in.decode_headers(blk)
                        hdr_map = {k: v for k, v in hdr_list}
                        q: asyncio.Queue[Optional[bytes]] = asyncio.Queue()
                        if end_s:
                            await q.put(None)
                        stream_queues[sid] = q
                        t = asyncio.create_task(handle_stream(sid, hdr_map, q))
                        stream_tasks[sid] = t
                    else:
                        pending_headers[sid] = (bytearray(blk), end_s)
                elif ftype == H2_FRAME_CONTINUATION:
                    if sid in pending_headers:
                        buf, end_s = pending_headers[sid]
                        buf.extend(payload)
                        if flags & H2_FLAG_END_HEADERS:
                            pending_headers.pop(sid, None)
                            hdr_list = hpack_in.decode_headers(bytes(buf))
                            hdr_map = {k: v for k, v in hdr_list}
                            q = asyncio.Queue()
                            if end_s:
                                await q.put(None)
                            stream_queues[sid] = q
                            t = asyncio.create_task(handle_stream(sid, hdr_map, q))
                            stream_tasks[sid] = t
                elif ftype == H2_FRAME_DATA:
                    data = _extract_h2_data_payload(flags, payload)
                    if len(payload) > 0:
                        inc = struct.pack(">I", len(payload))
                        updates = _pack_h2_frame(H2_FRAME_WINDOW_UPDATE, 0, 0, inc)
                        if (flags & H2_FLAG_END_STREAM) == 0:
                            updates += _pack_h2_frame(H2_FRAME_WINDOW_UPDATE, 0, sid, inc)
                        await send_raw(updates)
                    q = stream_queues.get(sid)
                    if q is not None:
                        if data:
                            await q.put(data)
                        if flags & H2_FLAG_END_STREAM:
                            await q.put(None)
        finally:
            for q in list(stream_queues.values()):
                try:
                    q.put_nowait(None)
                except Exception:
                    pass
            for t in list(stream_tasks.values()):
                t.cancel()
            if stream_tasks:
                await asyncio.gather(*stream_tasks.values(), return_exceptions=True)
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


class H2cGrpcRaftClient:
    """Real stdlib asyncio persistent RFC 9113 HTTP/2 (h2c) `application/grpc` client."""

    def __init__(self, endpoint: str) -> None:
        self.endpoint = endpoint
        host, port_s = endpoint.rsplit(":", 1)
        self.host = host
        self.port = int(port_s)
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._write_lock = asyncio.Lock()
        self._conn_lock = asyncio.Lock()
        self._hpack_in = _HpackContext()
        self._hpack_out = _HpackContext()
        self._next_stream_id = 1
        self._peer_max_frame_size = 16384
        self._streams: Dict[int, asyncio.Queue[Tuple[str, Any]]] = {}
        self._pending_headers: Dict[int, Tuple[bytearray, bool]] = {}
        self._reader_task: Optional[asyncio.Task[Any]] = None
        self._closed = False

    async def _ensure_connected(self) -> None:
        async with self._conn_lock:
            if (
                not self._closed
                and self._writer is not None
                and not self._writer.is_closing()
                and self._reader_task is not None
                and not self._reader_task.done()
            ):
                return
            await self._reset_connection_locked()
            self._closed = False
            reader, writer = await asyncio.open_connection(self.host, self.port)
            sock = writer.get_extra_info("socket")
            if sock is not None:
                try:
                    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                except OSError:
                    pass
            self._reader = reader
            self._writer = writer
            self._hpack_in = _HpackContext()
            self._hpack_out = _HpackContext()
            self._next_stream_id = 1
            client_settings = struct.pack(
                ">HIHIHI",
                0x2,
                0,
                0x4,
                4 * 1024 * 1024,
                0x5,
                16384,
            )
            writer.write(
                HTTP2_PREFACE
                + _pack_h2_frame(H2_FRAME_SETTINGS, 0, 0, client_settings)
                + _pack_h2_frame(
                    H2_FRAME_WINDOW_UPDATE, 0, 0, struct.pack(">I", 4 * 1024 * 1024)
                )
            )
            await writer.drain()
            self._reader_task = asyncio.create_task(self._reader_loop(reader, writer))

    async def _reset_connection_locked(self) -> None:
        if self._reader_task is not None:
            self._reader_task.cancel()
            try:
                await self._reader_task
            except (asyncio.CancelledError, Exception):
                pass
            self._reader_task = None
        if self._writer is not None:
            try:
                self._writer.close()
                await self._writer.wait_closed()
            except Exception:
                pass
            self._writer = None
        self._reader = None
        for q in list(self._streams.values()):
            await q.put(("eof", None))
        self._streams.clear()

    async def close(self) -> None:
        self._closed = True
        async with self._conn_lock:
            await self._reset_connection_locked()

    async def _send_raw(self, data: bytes) -> None:
        async with self._write_lock:
            if self._writer is None or self._writer.is_closing():
                raise ConnectionError("HTTP/2 client connection closed")
            self._writer.write(data)
            await self._writer.drain()

    async def _reader_loop(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        try:
            while True:
                ftype, flags, sid, payload = await _read_h2_frame(reader)
                if ftype == H2_FRAME_SETTINGS:
                    if (flags & H2_FLAG_ACK) == 0:
                        s_map = _parse_settings_payload(payload)
                        if 0x5 in s_map and s_map[0x5] >= 16384:
                            self._peer_max_frame_size = s_map[0x5]
                        await self._send_raw(_pack_h2_frame(H2_FRAME_SETTINGS, H2_FLAG_ACK, 0, b""))
                elif ftype == H2_FRAME_PING:
                    if (flags & H2_FLAG_ACK) == 0:
                        await self._send_raw(
                            _pack_h2_frame(H2_FRAME_PING, H2_FLAG_ACK, 0, payload[:8])
                        )
                elif ftype == H2_FRAME_WINDOW_UPDATE:
                    continue
                elif ftype == H2_FRAME_GOAWAY:
                    break
                elif ftype == H2_FRAME_RST_STREAM:
                    q = self._streams.get(sid)
                    if q is not None:
                        await q.put(("rst", None))
                        await q.put(("eof", None))
                elif ftype == H2_FRAME_HEADERS:
                    blk = _extract_h2_headers_block(flags, payload)
                    end_s = (flags & H2_FLAG_END_STREAM) != 0
                    if flags & H2_FLAG_END_HEADERS:
                        hdrs = dict(self._hpack_in.decode_headers(blk))
                        q = self._streams.get(sid)
                        if q is not None:
                            await q.put(("headers", hdrs))
                            if end_s:
                                await q.put(("eof", None))
                    else:
                        self._pending_headers[sid] = (bytearray(blk), end_s)
                elif ftype == H2_FRAME_CONTINUATION:
                    if sid in self._pending_headers:
                        buf, end_s = self._pending_headers[sid]
                        buf.extend(payload)
                        if flags & H2_FLAG_END_HEADERS:
                            self._pending_headers.pop(sid, None)
                            hdrs = dict(self._hpack_in.decode_headers(bytes(buf)))
                            q = self._streams.get(sid)
                            if q is not None:
                                await q.put(("headers", hdrs))
                                if end_s:
                                    await q.put(("eof", None))
                elif ftype == H2_FRAME_DATA:
                    data = _extract_h2_data_payload(flags, payload)
                    if len(payload) > 0:
                        inc = struct.pack(">I", len(payload))
                        updates = _pack_h2_frame(H2_FRAME_WINDOW_UPDATE, 0, 0, inc)
                        if (flags & H2_FLAG_END_STREAM) == 0:
                            updates += _pack_h2_frame(H2_FRAME_WINDOW_UPDATE, 0, sid, inc)
                        await self._send_raw(updates)
                    q = self._streams.get(sid)
                    if q is not None:
                        if data:
                            await q.put(("data", data))
                        if flags & H2_FLAG_END_STREAM:
                            await q.put(("eof", None))
        except (asyncio.IncompleteReadError, ConnectionError, EOFError, asyncio.CancelledError):
            pass
        finally:
            for q in list(self._streams.values()):
                try:
                    q.put_nowait(("eof", None))
                except Exception:
                    pass

    async def _open_stream(
        self, path: str, request_payloads: Sequence[bytes]
    ) -> Tuple[int, asyncio.Queue[Tuple[str, Any]]]:
        await self._ensure_connected()
        async with self._write_lock:
            if self._writer is None or self._writer.is_closing():
                raise ConnectionError("HTTP/2 client connection closed")
            sid = self._next_stream_id
            self._next_stream_id += 2
            q: asyncio.Queue[Tuple[str, Any]] = asyncio.Queue()
            self._streams[sid] = q

            req_headers = [
                (":method", "POST"),
                (":scheme", "http"),
                (":path", path),
                (":authority", self.endpoint),
                ("content-type", "application/grpc"),
                ("te", "trailers"),
            ]
            hdr_block = self._hpack_out.encode_headers(req_headers)
            end_on_hdr = len(request_payloads) == 0
            self._writer.write(
                _pack_h2_frame(
                    H2_FRAME_HEADERS,
                    H2_FLAG_END_HEADERS | (H2_FLAG_END_STREAM if end_on_hdr else 0),
                    sid,
                    hdr_block,
                )
            )
            framed_all = b"".join(GrpcProtobufCodec.pack_grpc_frame(p) for p in request_payloads)
            if framed_all:
                off = 0
                total = len(framed_all)
                while off < total:
                    chunk = framed_all[off : off + self._peer_max_frame_size]
                    off += len(chunk)
                    flags = H2_FLAG_END_STREAM if off == total else 0
                    self._writer.write(_pack_h2_frame(H2_FRAME_DATA, flags, sid, chunk))
            elif not end_on_hdr:
                self._writer.write(_pack_h2_frame(H2_FRAME_DATA, H2_FLAG_END_STREAM, sid, b""))
            await self._writer.drain()
            return sid, q

    async def unary_or_client_stream_rpc(
        self, path: str, request_payloads: Sequence[bytes], timeout: float = 5.0
    ) -> bytes:
        sid, q = await self._open_stream(path, request_payloads)
        try:
            buf = bytearray()
            grpc_status: Optional[str] = None
            grpc_message = ""
            frames: List[bytes] = []

            async def _collect() -> None:
                nonlocal grpc_status, grpc_message
                while True:
                    kind, val = await q.get()
                    if kind == "headers":
                        if "grpc-status" in val:
                            grpc_status = val["grpc-status"]
                            grpc_message = val.get("grpc-message", "")
                    elif kind == "data":
                        buf.extend(val)
                        frames.extend(GrpcProtobufCodec.unpack_grpc_frames(buf))
                    elif kind == "rst":
                        raise ConnectionError(f"HTTP/2 stream {sid} reset by peer")
                    elif kind == "eof":
                        break

            await asyncio.wait_for(_collect(), timeout=timeout)
            if grpc_status is not None and grpc_status != "0":
                raise RuntimeError(f"gRPC error status={grpc_status}: {grpc_message}")
            if not frames:
                raise RuntimeError(f"Empty gRPC response from {path}")
            return frames[0]
        finally:
            self._streams.pop(sid, None)

    async def append_entries(
        self, req: ProtoAppendEntriesRequest, timeout: float = 5.0
    ) -> ProtoAppendEntriesReply:
        raw = await self.unary_or_client_stream_rpc(
            GRPC_METHOD_APPEND_ENTRIES,
            [GrpcProtobufCodec.encode_append_entries_request(req)],
            timeout=timeout,
        )
        return GrpcProtobufCodec.decode_append_entries_reply(raw)

    async def install_snapshot(
        self, chunks: Sequence[ProtoInstallSnapshotChunk], timeout: float = 10.0
    ) -> ProtoInstallSnapshotReply:
        raw = await self.unary_or_client_stream_rpc(
            GRPC_METHOD_INSTALL_SNAPSHOT,
            [GrpcProtobufCodec.encode_install_snapshot_chunk(c) for c in chunks],
            timeout=timeout,
        )
        return GrpcProtobufCodec.decode_install_snapshot_reply(raw)

    async def request_vote(
        self, req: ProtoRequestVoteRequest, timeout: float = 5.0
    ) -> ProtoRequestVoteReply:
        raw = await self.unary_or_client_stream_rpc(
            GRPC_METHOD_REQUEST_VOTE,
            [GrpcProtobufCodec.encode_request_vote_request(req)],
            timeout=timeout,
        )
        return GrpcProtobufCodec.decode_request_vote_reply(raw)

    async def open_log_event_stream(
        self, req: ProtoSubscribeLogRequest, timeout: float = 5.0
    ) -> Tuple[int, asyncio.Queue[Tuple[str, Any]]]:
        """Opens persistent HTTP/2 SubscribeLogEvents stream and awaits initial 200 OK headers."""
        sid, q = await self._open_stream(
            GRPC_METHOD_SUBSCRIBE_LOG_EVENTS,
            [GrpcProtobufCodec.encode_subscribe_log_request(req)],
        )
        kind, val = await asyncio.wait_for(q.get(), timeout=timeout)
        if kind != "headers":
            self._streams.pop(sid, None)
            raise ConnectionError(f"SubscribeLogEvents expected response headers, got {kind}")
        if val.get(":status") != "200":
            self._streams.pop(sid, None)
            raise RuntimeError(f"SubscribeLogEvents rejected with HTTP status {val.get(':status')}")
        if "grpc-status" in val and val["grpc-status"] != "0":
            self._streams.pop(sid, None)
            raise RuntimeError(
                f"SubscribeLogEvents gRPC error {val['grpc-status']}: {val.get('grpc-message', '')}"
            )
        return sid, q

    async def iter_log_event_stream(
        self, sid: int, q: asyncio.Queue[Tuple[str, Any]]
    ) -> AsyncIterator[ProtoCommittedVectorEvent]:
        buf = bytearray()
        try:
            while True:
                kind, val = await q.get()
                if kind == "data":
                    buf.extend(val)
                    for raw_msg in GrpcProtobufCodec.unpack_grpc_frames(buf):
                        yield GrpcProtobufCodec.decode_committed_vector_event(raw_msg)
                elif kind == "headers":
                    if "grpc-status" in val and val["grpc-status"] != "0":
                        raise RuntimeError(
                            f"SubscribeLogEvents stream trailer error {val['grpc-status']}: {val.get('grpc-message', '')}"
                        )
                elif kind in ("rst", "eof"):
                    break
        finally:
            self._streams.pop(sid, None)


# ==============================================================================
# Event-Driven Raft Consensus + LanceDB Coordinator (Zero Polling!)
# ==============================================================================


def _compute_proto_entry_checksum(entry: ProtoRaftLogEntry) -> str:
    vp = entry.vector_payload
    if vp is not None:
        embed_s = ",".join(f"{x:.6f}" for x in vp.embedding)
        canon = (
            f"{entry.index}:{entry.term}:{entry.timestamp_ms}:"
            f"{vp.path_id}:{vp.ast_pattern}:{vp.optimization_pass}:{vp.speedup_ratio}:"
            f"{vp.partition}:{vp.source_node_id}:{embed_s}"
        )
    else:
        canon = f"{entry.index}:{entry.term}:{entry.timestamp_ms}:{entry.command_json}"
    return sha256_hex(canon.encode("utf-8"))


class EventDrivenRaftLanceCoordinator:
    """Event-driven gRPC-over-HTTP/2 Raft consensus node persisting directly into LanceDbLocalDataset."""

    def __init__(
        self,
        node_id: str,
        dataset: LanceDbLocalDataset,
        host: str = "127.0.0.1",
        port: int = 0,
        rpc_timeout: float = 3.0,
        snapshot_chunk_bytes: int = 4096,
    ) -> None:
        self.node_id = node_id
        self.dataset = dataset
        self.rpc_timeout = rpc_timeout
        self.snapshot_chunk_bytes = max(128, snapshot_chunk_bytes)

        self.role: str = "Follower"
        self.current_term: int = 0
        self.voted_for: Optional[str] = None
        self.current_leader: Optional[str] = None
        self.peers: Dict[str, str] = {}
        self.log: List[ProtoRaftLogEntry] = []
        self.commit_index: int = 0
        self.last_applied: int = 0
        self.last_included_index: int = 0
        self.last_included_term: int = 0
        self.next_index: Dict[str, int] = {}
        self.match_index: Dict[str, int] = {}
        self.applied_history: List[ProtoRaftLogEntry] = []
        self.partitioned_peers: Set[str] = set()

        self._snapshot_acc = SnapshotChunkAccumulator(self.dataset)
        self._state_lock = asyncio.Lock()
        self._apply_cond = asyncio.Condition()
        self._subscribers: Set[asyncio.Queue[Optional[ProtoCommittedVectorEvent]]] = set()
        self._clients: Dict[str, H2cGrpcRaftClient] = {}
        self._sub_tasks: Dict[str, asyncio.Task[Any]] = {}
        self._nonce = 0

        self.events_pushed: int = 0
        self.events_received: int = 0
        self.snapshot_chunks_received: int = 0

        self._server = H2cGrpcRaftServer(
            host=host,
            port=port,
            append_entries_handler=self._on_append_entries,
            install_snapshot_handler=self._on_install_snapshot,
            request_vote_handler=self._on_request_vote,
            subscribe_handler=self._on_subscribe_log_events,
        )

    @property
    def endpoint(self) -> str:
        return self._server.endpoint

    @property
    def cluster_size(self) -> int:
        return len(self.peers) + 1

    @property
    def quorum(self) -> int:
        return (self.cluster_size // 2) + 1

    def last_log_index(self) -> int:
        return self.log[-1].index if self.log else self.last_included_index

    def last_log_term(self) -> int:
        return self.log[-1].term if self.log else self.last_included_term

    def get_entry_term(self, index: int) -> Optional[int]:
        if index == 0:
            return 0
        if index == self.last_included_index:
            return self.last_included_term
        if index < self.last_included_index:
            return None
        off = index - self.last_included_index - 1
        if 0 <= off < len(self.log):
            return self.log[off].term
        return None

    async def start(self) -> str:
        await self._server.start()
        return self.endpoint

    async def stop(self) -> None:
        for q in list(self._subscribers):
            q.put_nowait(None)
        for task in list(self._sub_tasks.values()):
            task.cancel()
        if self._sub_tasks:
            await asyncio.gather(*self._sub_tasks.values(), return_exceptions=True)
        self._sub_tasks.clear()
        for client in list(self._clients.values()):
            await client.close()
        self._clients.clear()
        await self._server.stop()

    def register_peer(self, peer_id: str, endpoint: str) -> None:
        if peer_id == self.node_id:
            return
        self.peers[peer_id] = endpoint
        if self.role == "Leader":
            self.next_index.setdefault(peer_id, 1)
            self.match_index.setdefault(peer_id, 0)

    def set_peer_partitioned(self, peer_id: str, partitioned: bool) -> None:
        if partitioned:
            self.partitioned_peers.add(peer_id)
        else:
            self.partitioned_peers.discard(peer_id)

    def _get_client(self, peer_id: str) -> H2cGrpcRaftClient:
        ep = self.peers.get(peer_id)
        if not ep:
            raise KeyError(f"Unknown peer {peer_id}")
        client = self._clients.get(ep)
        if client is None:
            client = H2cGrpcRaftClient(ep)
            self._clients[ep] = client
        return client

    def _next_nonce(self) -> int:
        self._nonce += 1
        return self._nonce

    def _apply_committed_locked(self) -> List[ProtoRaftLogEntry]:
        newly_applied: List[ProtoRaftLogEntry] = []
        records_to_upsert: List[AstOptimizationVectorRecord] = []
        while self.last_applied < self.commit_index:
            nxt = self.last_applied + 1
            if nxt <= self.last_included_index:
                self.last_applied = nxt
                continue
            off = nxt - self.last_included_index - 1
            if off < 0 or off >= len(self.log):
                break
            entry = self.log[off]
            if entry.vector_payload is not None:
                vp = entry.vector_payload
                emb = list(vp.embedding)
                if len(emb) != self.dataset.dimension():
                    emb = compute_ast_embedding(
                        f"{vp.optimization_pass} {vp.ast_pattern}", self.dataset.dimension()
                    )
                records_to_upsert.append(
                    AstOptimizationVectorRecord(
                        path_id=vp.path_id,
                        ast_pattern=vp.ast_pattern,
                        optimization_pass=vp.optimization_pass,
                        speedup_ratio=vp.speedup_ratio,
                        embedding=emb,
                        partition=vp.partition or "ast_opt",
                        source_node_id=vp.source_node_id or self.node_id,
                        timestamp_ms=vp.timestamp_ms,
                    )
                )
            self.applied_history.append(entry)
            self.last_applied = nxt
            newly_applied.append(entry)

        if records_to_upsert:
            self.dataset.upsert(records_to_upsert)
        return newly_applied

    async def _notify_applied(self) -> None:
        async with self._apply_cond:
            self._apply_cond.notify_all()

    async def wait_for_applied_index(self, target_index: int, timeout: float = 2.0) -> None:
        """Pure event-driven wait for LanceDB state-machine persistence (zero polling!)."""
        async def _wait() -> None:
            async with self._apply_cond:
                await self._apply_cond.wait_for(lambda: self.last_applied >= target_index)

        await asyncio.wait_for(_wait(), timeout=timeout)

    def _broadcast_committed_events(self, entries: Sequence[ProtoRaftLogEntry]) -> None:
        if not entries or not self._subscribers:
            return
        now_ms = int(time.time() * 1000)
        for entry in entries:
            evt = ProtoCommittedVectorEvent(
                term=self.current_term,
                log_index=entry.index,
                leader_commit=self.commit_index,
                leader_id=self.node_id,
                leader_peer_id=self.node_id,
                vector_payload=entry.vector_payload,
                entry_checksum=entry.checksum,
                committed_at_ms=now_ms,
                log_entry=entry,
            )
            for q in list(self._subscribers):
                q.put_nowait(evt)

    async def _on_request_vote(self, req: ProtoRequestVoteRequest) -> ProtoRequestVoteReply:
        if req.candidate_id in self.partitioned_peers:
            raise ConnectionError(f"Partitioned from candidate {req.candidate_id}")
        async with self._state_lock:
            if req.term < self.current_term:
                return ProtoRequestVoteReply(
                    term=self.current_term,
                    vote_granted=False,
                    reason=f"Candidate term {req.term} < {self.current_term}",
                    responder_peer_id=self.node_id,
                )
            if req.term > self.current_term:
                self.current_term = req.term
                self.role = "Follower"
                self.voted_for = None

            can_vote = self.voted_for is None or self.voted_for == req.candidate_id
            local_term = self.last_log_term()
            local_idx = self.last_log_index()
            up_to_date = (
                req.last_log_term > local_term
                if req.last_log_term != local_term
                else req.last_log_index >= local_idx
            )
            if can_vote and up_to_date:
                self.voted_for = req.candidate_id
                return ProtoRequestVoteReply(
                    term=self.current_term,
                    vote_granted=True,
                    responder_peer_id=self.node_id,
                )
            return ProtoRequestVoteReply(
                term=self.current_term,
                vote_granted=False,
                reason="Vote denied by Raft log/vote rules",
                responder_peer_id=self.node_id,
            )

    async def _on_append_entries(
        self, req: ProtoAppendEntriesRequest
    ) -> ProtoAppendEntriesReply:
        if req.leader_id in self.partitioned_peers:
            raise ConnectionError(f"Partitioned from leader {req.leader_id}")
        newly_applied: List[ProtoRaftLogEntry] = []
        async with self._state_lock:
            if req.term < self.current_term:
                return ProtoAppendEntriesReply(
                    term=self.current_term,
                    success=False,
                    match_index=self.last_log_index(),
                    reason=f"Leader term {req.term} < local term {self.current_term}",
                    responder_peer_id=self.node_id,
                )
            if req.term > self.current_term:
                self.current_term = req.term
                self.role = "Follower"
                self.voted_for = None
            elif self.role == "Candidate":
                self.role = "Follower"
            self.current_leader = req.leader_id

            if req.prev_log_index > self.last_log_index():
                return ProtoAppendEntriesReply(
                    term=self.current_term,
                    success=False,
                    match_index=self.last_log_index(),
                    reason=f"Missing entries: prev_log_index {req.prev_log_index} > {self.last_log_index()}",
                    responder_peer_id=self.node_id,
                )
            if req.prev_log_index > 0:
                local_prev_term = self.get_entry_term(req.prev_log_index)
                if local_prev_term is None or local_prev_term != req.prev_log_term:
                    return ProtoAppendEntriesReply(
                        term=self.current_term,
                        success=False,
                        match_index=max(self.last_included_index, req.prev_log_index - 1),
                        reason=f"Term mismatch at prev_log_index {req.prev_log_index}",
                        responder_peer_id=self.node_id,
                    )

            for entry in req.entries:
                if entry.checksum and entry.checksum != _compute_proto_entry_checksum(entry):
                    return ProtoAppendEntriesReply(
                        term=self.current_term,
                        success=False,
                        match_index=self.last_log_index(),
                        reason=f"Entry checksum mismatch at index {entry.index}",
                        responder_peer_id=self.node_id,
                    )
                if entry.index <= self.last_included_index:
                    continue
                off = entry.index - self.last_included_index - 1
                if off < len(self.log):
                    if self.log[off].term != entry.term:
                        del self.log[off:]
                        self.log.append(entry)
                elif off == len(self.log):
                    self.log.append(entry)
                else:
                    return ProtoAppendEntriesReply(
                        term=self.current_term,
                        success=False,
                        match_index=self.last_log_index(),
                        reason=f"Non-contiguous entry index {entry.index}",
                        responder_peer_id=self.node_id,
                    )

            if req.leader_commit > self.commit_index:
                self.commit_index = min(req.leader_commit, self.last_log_index())
                newly_applied = self._apply_committed_locked()

            reply = ProtoAppendEntriesReply(
                term=self.current_term,
                success=True,
                match_index=self.last_log_index(),
                responder_peer_id=self.node_id,
            )

        if newly_applied:
            await self._notify_applied()
        return reply

    async def _on_install_snapshot(
        self, chunks: List[ProtoInstallSnapshotChunk]
    ) -> ProtoInstallSnapshotReply:
        last_reply = ProtoInstallSnapshotReply(
            term=self.current_term,
            success=False,
            reason="No snapshot chunks provided",
            responder_peer_id=self.node_id,
        )
        installed_idx: Optional[int] = None
        async with self._state_lock:
            for ch in chunks:
                if ch.leader_id in self.partitioned_peers:
                    raise ConnectionError(f"Partitioned from leader {ch.leader_id}")
                if ch.term < self.current_term:
                    return ProtoInstallSnapshotReply(
                        term=self.current_term,
                        success=False,
                        last_included_index=self.last_included_index,
                        reason=f"Stale leader term {ch.term} < {self.current_term}",
                        responder_peer_id=self.node_id,
                    )
                if ch.term > self.current_term:
                    self.current_term = ch.term
                    self.role = "Follower"
                    self.voted_for = None
                self.current_leader = ch.leader_id
                self.snapshot_chunks_received += 1

                res = self._snapshot_acc.apply_chunk(
                    {
                        "term": ch.term,
                        "leader_id": ch.leader_id,
                        "last_included_index": ch.last_included_index,
                        "last_included_term": ch.last_included_term,
                        "offset": ch.offset,
                        "data": ch.data,
                        "done": ch.done,
                        "snapshot_digest": ch.snapshot_digest,
                    }
                )
                last_reply = ProtoInstallSnapshotReply(
                    term=int(res["term"]),
                    success=bool(res["success"]),
                    next_offset=int(res["next_offset"]),
                    last_included_index=int(res["last_included_index"]),
                    reason=res.get("reason") or "",
                    responder_peer_id=self.node_id,
                )
                if not last_reply.success:
                    return last_reply
                if ch.done and last_reply.success:
                    self.log = [e for e in self.log if e.index > ch.last_included_index]
                    self.last_included_index = ch.last_included_index
                    self.last_included_term = ch.last_included_term
                    self.last_applied = max(self.last_applied, ch.last_included_index)
                    self.commit_index = max(self.commit_index, ch.last_included_index)
                    installed_idx = ch.last_included_index

        if installed_idx is not None:
            await self._notify_applied()
        return last_reply

    async def _on_subscribe_log_events(
        self,
        req: ProtoSubscribeLogRequest,
        on_ready: Callable[[], Awaitable[None]],
        push_fn: Callable[[ProtoCommittedVectorEvent], Awaitable[None]],
    ) -> None:
        if req.subscriber_id in self.partitioned_peers:
            raise PermissionError(f"Subscriber {req.subscriber_id} partitioned")

        q: asyncio.Queue[Optional[ProtoCommittedVectorEvent]] = asyncio.Queue()
        async with self._state_lock:
            self._subscribers.add(q)
            backlog = [e for e in self.applied_history if e.index >= req.from_index]
            term_now = self.current_term
            commit_now = self.commit_index

        await on_ready()
        last_pushed = max(0, req.from_index - 1)
        try:
            for entry in backlog:
                if entry.index > last_pushed:
                    last_pushed = entry.index
                    await push_fn(
                        ProtoCommittedVectorEvent(
                            term=term_now,
                            log_index=entry.index,
                            leader_commit=commit_now,
                            leader_id=self.node_id,
                            leader_peer_id=self.node_id,
                            vector_payload=entry.vector_payload,
                            entry_checksum=entry.checksum,
                            committed_at_ms=int(time.time() * 1000),
                            log_entry=entry,
                        )
                    )
                    self.events_pushed += 1

            while True:
                evt = await q.get()
                if evt is None:
                    break
                if req.subscriber_id in self.partitioned_peers:
                    continue
                if evt.log_index > last_pushed:
                    last_pushed = evt.log_index
                    await push_fn(evt)
                    self.events_pushed += 1
        finally:
            self._subscribers.discard(q)

    async def elect_leader(self) -> int:
        async with self._state_lock:
            self.role = "Candidate"
            self.current_term += 1
            self.voted_for = self.node_id
            term = self.current_term
            votes = 1
            last_idx = self.last_log_index()
            last_term = self.last_log_term()
            peer_ids = [p for p in self.peers if p not in self.partitioned_peers]

        req = ProtoRequestVoteRequest(
            term=term,
            candidate_id=self.node_id,
            last_log_index=last_idx,
            last_log_term=last_term,
            sender_peer_id=self.node_id,
            nonce=self._next_nonce(),
        )

        async def _ask_peer(pid: str) -> Optional[ProtoRequestVoteReply]:
            try:
                return await self._get_client(pid).request_vote(req, timeout=self.rpc_timeout)
            except Exception:
                return None

        replies = await asyncio.gather(*(_ask_peer(pid) for pid in peer_ids))
        async with self._state_lock:
            for rep in replies:
                if rep is None:
                    continue
                if rep.term > self.current_term:
                    self.current_term = rep.term
                    self.role = "Follower"
                    self.voted_for = None
                    raise RuntimeError(f"Higher term {rep.term} discovered during election")
                if rep.term == self.current_term and rep.vote_granted:
                    votes += 1
            if votes < self.quorum:
                raise RuntimeError(f"Quorum not reached in election: {votes} < {self.quorum}")
            self.role = "Leader"
            self.current_leader = self.node_id
            nxt = self.last_log_index() + 1
            self.next_index = {pid: nxt for pid in self.peers}
            self.match_index = {pid: 0 for pid in self.peers}
            self.match_index[self.node_id] = self.last_log_index()

        await self.replicate_to_peers()
        return term

    async def subscribe_to_peer(self, peer_id: str, from_index: Optional[int] = None) -> None:
        """Opens persistent HTTP/2 SubscribeLogEvents stream and awaits initial 200 OK headers."""
        prev = self._sub_tasks.get(peer_id)
        if prev is not None and not prev.done():
            prev.cancel()
        client = self._get_client(peer_id)
        async with self._state_lock:
            start_idx = from_index if from_index is not None else (self.last_applied + 1)
            term_now = self.current_term
        req = ProtoSubscribeLogRequest(
            subscriber_id=self.node_id,
            subscriber_peer_id=self.node_id,
            from_index=start_idx,
            current_term=term_now,
            nonce=self._next_nonce(),
        )
        sid, q = await client.open_log_event_stream(req, timeout=self.rpc_timeout)

        async def _consume() -> None:
            async for evt in client.iter_log_event_stream(sid, q):
                await self._handle_pushed_commit_event(evt)

        self._sub_tasks[peer_id] = asyncio.create_task(_consume())

    async def _handle_pushed_commit_event(self, evt: ProtoCommittedVectorEvent) -> None:
        newly_applied: List[ProtoRaftLogEntry] = []
        async with self._state_lock:
            if evt.leader_id in self.partitioned_peers:
                return
            if evt.term < self.current_term:
                return
            if evt.term > self.current_term:
                self.current_term = evt.term
                self.role = "Follower"
                self.voted_for = None
            if evt.leader_id:
                self.current_leader = evt.leader_id

            self.events_received += 1
            if evt.log_index <= self.last_applied:
                return

            local_term = self.get_entry_term(evt.log_index)
            if local_term is None and evt.log_entry is not None:
                entry = evt.log_entry
                if entry.checksum and entry.checksum != _compute_proto_entry_checksum(entry):
                    return
                if entry.index == self.last_log_index() + 1:
                    self.log.append(entry)
                    local_term = entry.term

            if local_term is not None:
                self.commit_index = max(self.commit_index, evt.log_index)
                newly_applied = self._apply_committed_locked()

        if newly_applied:
            await self._notify_applied()

    def _build_append_request_locked(self, peer_id: str) -> ProtoAppendEntriesRequest:
        nxt = self.next_index.get(peer_id, self.last_log_index() + 1)
        prev_idx = max(0, nxt - 1)
        prev_term = self.get_entry_term(prev_idx) or 0
        if nxt <= self.last_included_index:
            entries: List[ProtoRaftLogEntry] = []
        else:
            start_off = nxt - self.last_included_index - 1
            entries = list(self.log[start_off:])
        return ProtoAppendEntriesRequest(
            term=self.current_term,
            leader_id=self.node_id,
            prev_log_index=prev_idx,
            prev_log_term=prev_term,
            entries=entries,
            leader_commit=self.commit_index,
            sender_peer_id=self.node_id,
            nonce=self._next_nonce(),
        )

    async def replicate_to_peers(self) -> List[int]:
        committed_indices: List[int] = []
        for _ in range(6):
            async with self._state_lock:
                if self.role != "Leader":
                    raise RuntimeError(f"Node {self.node_id} is not leader")
                work: List[Tuple[str, ProtoAppendEntriesRequest]] = []
                snap_peers: List[str] = []
                for pid in sorted(self.peers):
                    if pid in self.partitioned_peers:
                        continue
                    nxt = self.next_index.get(pid, self.last_log_index() + 1)
                    if self.last_included_index > 0 and nxt <= self.last_included_index:
                        snap_peers.append(pid)
                    else:
                        work.append((pid, self._build_append_request_locked(pid)))

            for pid in snap_peers:
                await self.sync_peer_with_snapshot(pid)

            if not work:
                break

            async def _send(
                pid: str, req: ProtoAppendEntriesRequest
            ) -> Tuple[str, Optional[ProtoAppendEntriesReply]]:
                try:
                    rep = await self._get_client(pid).append_entries(req, timeout=self.rpc_timeout)
                    return pid, rep
                except Exception:
                    return pid, None

            results = await asyncio.gather(*(_send(pid, r) for pid, r in work))
            retry = False
            newly_applied: List[ProtoRaftLogEntry] = []
            async with self._state_lock:
                if self.role != "Leader":
                    raise RuntimeError(f"Node {self.node_id} stepped down from leadership")
                for pid, rep in results:
                    if rep is None:
                        continue
                    if rep.term > self.current_term:
                        self.current_term = rep.term
                        self.role = "Follower"
                        self.voted_for = None
                        raise RuntimeError(f"Stepped down: peer {pid} has higher term {rep.term}")
                    if rep.success:
                        self.match_index[pid] = rep.match_index
                        self.next_index[pid] = rep.match_index + 1
                    else:
                        cur_nxt = self.next_index.get(pid, 1)
                        self.next_index[pid] = max(1, min(max(1, cur_nxt - 1), rep.match_index + 1))
                        retry = True

                new_commit = self.commit_index
                for n in range(self.commit_index + 1, self.last_log_index() + 1):
                    if self.get_entry_term(n) == self.current_term:
                        cnt = sum(1 for m in self.match_index.values() if m >= n)
                        if cnt >= self.quorum:
                            new_commit = n
                if new_commit > self.commit_index:
                    self.commit_index = new_commit
                    newly_applied = self._apply_committed_locked()
                    committed_indices.extend(e.index for e in newly_applied)
                    self._broadcast_committed_events(newly_applied)

            if newly_applied:
                await self._notify_applied()
            if not retry:
                break
        return committed_indices

    async def send_raw_append_entries(
        self, peer_id: str, req: ProtoAppendEntriesRequest
    ) -> ProtoAppendEntriesReply:
        return await self._get_client(peer_id).append_entries(req, timeout=self.rpc_timeout)

    async def propose_vector(self, record: AstOptimizationVectorRecord) -> Dict[str, Any]:
        async with self._state_lock:
            if self.role != "Leader":
                raise RuntimeError(f"Node {self.node_id} is not leader (role={self.role})")
            idx = self.last_log_index() + 1
            term = self.current_term
            vp = ProtoAstVectorPayload(
                path_id=record.path_id,
                ast_pattern=record.ast_pattern,
                optimization_pass=record.optimization_pass,
                speedup_ratio=record.speedup_ratio,
                embedding=list(record.embedding),
                partition=record.partition,
                source_node_id=record.source_node_id or self.node_id,
                timestamp_ms=record.timestamp_ms,
            )
            entry = ProtoRaftLogEntry(
                index=idx,
                term=term,
                timestamp_ms=record.timestamp_ms,
                vector_payload=vp,
            )
            entry.checksum = _compute_proto_entry_checksum(entry)
            self.log.append(entry)
            self.match_index[self.node_id] = idx

            if self.cluster_size == 1:
                self.commit_index = idx
                applied = self._apply_committed_locked()
                self._broadcast_committed_events(applied)

        if self.cluster_size == 1:
            await self._notify_applied()
        else:
            await self.replicate_to_peers()

        async with self._state_lock:
            if self.commit_index < idx:
                achieved = sum(1 for m in self.match_index.values() if m >= idx)
                raise RuntimeError(
                    f"Quorum not reached for log index {idx}: achieved {achieved} < {self.quorum}"
                )
            committed_peers = sorted(pid for pid, m in self.match_index.items() if m >= idx)
            return {
                "path_id": record.path_id,
                "log_index": idx,
                "term": term,
                "leader_id": self.node_id,
                "committed_peers": committed_peers,
                "quorum_required": self.quorum,
                "lancedb_record_count": self.dataset.count(),
            }

    async def compact_and_snapshot(self) -> Tuple[int, LanceDatasetSnapshotBundle]:
        async with self._state_lock:
            if self.last_applied <= self.last_included_index:
                bundle = self.dataset.export_snapshot_bundle()
                return 0, bundle
            target_idx = self.last_applied
            target_term = self.get_entry_term(target_idx) or self.current_term
            prune_count = target_idx - self.last_included_index
            del self.log[:prune_count]
            self.last_included_index = target_idx
            self.last_included_term = target_term
            bundle = self.dataset.export_snapshot_bundle()
            return prune_count, bundle

    async def sync_peer_with_snapshot(self, peer_id: str) -> int:
        async with self._state_lock:
            if self.role != "Leader":
                raise RuntimeError(f"Node {self.node_id} is not leader")
            bundle = self.dataset.export_snapshot_bundle()
            raw_chunks = build_install_snapshot_chunks(
                bundle=bundle,
                term=self.current_term,
                leader_id=self.node_id,
                last_included_index=self.last_included_index,
                last_included_term=self.last_included_term,
                chunk_bytes=self.snapshot_chunk_bytes,
            )
            proto_chunks = [
                ProtoInstallSnapshotChunk(
                    term=int(c["term"]),
                    leader_id=str(c["leader_id"]),
                    last_included_index=int(c["last_included_index"]),
                    last_included_term=int(c["last_included_term"]),
                    offset=int(c["offset"]),
                    data=bytes(c["data"]),
                    done=bool(c["done"]),
                    snapshot_digest=str(c["snapshot_digest"]),
                    sender_peer_id=self.node_id,
                    nonce=self._next_nonce(),
                )
                for c in raw_chunks
            ]

        rep = await self._get_client(peer_id).install_snapshot(
            proto_chunks, timeout=max(5.0, self.rpc_timeout)
        )
        if not rep.success:
            raise RuntimeError(f"InstallSnapshot rejected by {peer_id}: {rep.reason}")
        async with self._state_lock:
            self.match_index[peer_id] = max(
                self.match_index.get(peer_id, 0), rep.last_included_index
            )
            self.next_index[peer_id] = self.match_index[peer_id] + 1
            return self.match_index[peer_id]
