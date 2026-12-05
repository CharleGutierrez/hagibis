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

import base64
import hashlib
import json
import math
import os
import re
import struct
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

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
