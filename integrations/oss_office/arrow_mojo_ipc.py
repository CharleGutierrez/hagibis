#!/usr/bin/env python3
"""Zero-Copy Apache Arrow & HGBF FlatBuffers Python/Mojo IPC Connector
for Hagibis Top 10 Open Source Office Productivity Integration.
"""

from __future__ import annotations

import hashlib
import math
import mmap
import os
import struct
import sys
import tempfile
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
_OTEL_SKILL = _REPO_ROOT / "skills" / "observability-otel"
for _p in (_REPO_ROOT, _OTEL_SKILL):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import arrow_flatbuffers_ipc as afb  # noqa: E402
from integrations.oss_office.drivers import OssDocument  # noqa: E402

EMBED_DIM = 16
MAX_ARROW_SHM_BYTES = 256 * 1024 * 1024
_EXPECTED_ARROW_FIELDS = (
    ("row_index", "u32"),
    ("text_cell", "utf8"),
    ("embedding_f32", "fixed_list_f32"),
)


def deterministic_row_embedding(text: str, dim: int = EMBED_DIM) -> List[float]:
    """Deterministic unit-normalized float32 vector aligned with Hagibis vector stores."""
    vals: List[float] = []
    seed = text.encode("utf-8")
    counter = 0
    while len(vals) < dim:
        digest = hashlib.blake2b(seed + struct.pack("<I", counter), digest_size=32).digest()
        for off in range(0, 32, 4):
            if len(vals) >= dim:
                break
            u = struct.unpack_from("<I", digest, off)[0]
            vals.append(((u / 4294967295.0) * 2.0) - 1.0)
        counter += 1
    norm = sum(v * v for v in vals) ** 0.5
    if norm > 1e-12:
        vals = [v / norm for v in vals]
    return vals


@dataclass
class ArrowInterchangePacket:
    document_id: str
    software: str
    num_rows: int
    embed_dim: int
    arrow_ipc_bytes: bytes
    flatbuf_hgbf_bytes: bytes
    mojo_accelerated: bool
    mojo_cosine_scores: List[float]
    mojo_flatbuf_sum_f32: float

    def verify_integrity(self) -> bool:
        """Validates Arrow IPC schema/batches, HGBF FlatBuffer envelope, and finite Mojo outputs."""
        if (
            self.num_rows < 0
            or self.embed_dim <= 0
            or not self.arrow_ipc_bytes
            or len(self.flatbuf_hgbf_bytes) < 12
        ):
            return False
        if self.flatbuf_hgbf_bytes[4:8] != b"HGBF":
            return False
        if not math.isfinite(self.mojo_flatbuf_sum_f32):
            return False
        if not all(math.isfinite(score) for score in self.mojo_cosine_scores):
            return False
        if self.mojo_accelerated and len(self.mojo_cosine_scores) != self.num_rows:
            return False

        try:
            decoded_fields, decoded_batches = afb.parse_arrow_ipc_stream_metadata(self.arrow_ipc_bytes)
            if len(decoded_fields) != len(_EXPECTED_ARROW_FIELDS):
                return False
            for field_spec, (exp_name, exp_kind) in zip(decoded_fields, _EXPECTED_ARROW_FIELDS):
                if field_spec.name != exp_name or field_spec.kind != exp_kind:
                    return False
                if exp_kind == "fixed_list_f32" and field_spec.list_size != self.embed_dim:
                    return False
            if sum(b.num_rows for b in decoded_batches) != self.num_rows:
                return False

            env, _ = afb.verify_and_read_ast_vector_envelope(self.flatbuf_hgbf_bytes)
            if (
                env.dim != self.embed_dim
                or env.num_vectors != self.num_rows
                or len(env.vectors) != self.num_rows * self.embed_dim
                or not all(math.isfinite(v) for v in env.vectors)
            ):
                return False
        except Exception:  # noqa: BLE001
            return False
        return True


class OssArrowMojoConnector:
    """Encodes OSS Office tabular/textual documents into Apache Arrow IPC + HGBF FlatBuffers
    inside POSIX `MAP_SHARED` `mmap` buffers and verifies via `libhgb_mojo_arrow_ipc.so`."""

    def __init__(self, mojo_lib_path: Optional[str] = None) -> None:
        self.mojo_bridge: Optional[afb.MojoArrowIpcBridge] = None
        try:
            self.mojo_bridge = afb.MojoArrowIpcBridge(lib_path=mojo_lib_path)
        except Exception:  # noqa: BLE001
            self.mojo_bridge = None

    def encode_and_verify(
        self,
        doc: OssDocument,
        query_text: Optional[str] = None,
        shm_dir: Optional[Path] = None,
    ) -> ArrowInterchangePacket:
        rows_text: List[str] = (
            ["\t".join(r) for r in doc.tabular_rows]
            if doc.tabular_rows
            else (list(doc.sections) if doc.sections else [doc.markdown_body])
        )
        if not rows_text:
            rows_text = [""]

        num_rows = len(rows_text)
        row_indices = list(range(num_rows))
        flat_embeds: List[float] = []
        for row_s in rows_text:
            flat_embeds.extend(deterministic_row_embedding(row_s, EMBED_DIM))

        fields = [
            afb.ArrowIpcFieldSpec(name="row_index", kind="u32", nullable=False),
            afb.ArrowIpcFieldSpec(name="text_cell", kind="utf8", nullable=False),
            afb.ArrowIpcFieldSpec(
                name="embedding_f32",
                kind="fixed_list_f32",
                list_size=EMBED_DIM,
                nullable=False,
            ),
        ]
        arrow_ipc_bytes = afb.build_arrow_ipc_stream(
            fields,
            [row_indices, rows_text, flat_embeds],
            num_rows,
        )

        env = afb.AstVectorEnvelope(
            symbol_name=f"oss_office:{doc.software}",
            file_path=doc.document_id,
            dim=EMBED_DIM,
            num_vectors=num_rows,
            vectors=flat_embeds,
        )
        flatbuf_hgbf_bytes = afb.build_ast_vector_envelope(env)

        # Verify zero-copy Arrow metadata & FlatBuffer structure
        decoded_fields, decoded_batches = afb.parse_arrow_ipc_stream_metadata(arrow_ipc_bytes)
        if len(decoded_fields) != 3 or decoded_batches[0].num_rows != num_rows:
            raise RuntimeError("Arrow IPC verification failed on encoded OSS document")
        afb.verify_and_read_ast_vector_envelope(flatbuf_hgbf_bytes)

        cosine_scores: List[float] = []
        flatbuf_sum = float(sum(flat_embeds))
        mojo_used = False

        if self.mojo_bridge is not None:
            q_vec = deterministic_row_embedding(query_text or rows_text[0], EMBED_DIM)
            base_dir = Path(shm_dir) if shm_dir else Path(tempfile.gettempdir())
            if base_dir.is_symlink():
                raise RuntimeError(f"Refusing symlinked shared memory directory: {base_dir}")
            base_dir.mkdir(parents=True, exist_ok=True)
            shm_file = base_dir / (
                f"hgb_oss_arrow_{os.getpid()}_{threading.get_ident()}_{uuid.uuid4().hex[:8]}.mmap"
            )
            if shm_file.is_symlink():
                raise RuntimeError(f"Refusing symlinked shared memory file: {shm_file}")
            need_bytes = max(
                65_536,
                afb.align_up(len(arrow_ipc_bytes) + len(flatbuf_hgbf_bytes) + 4096, 4096),
            )
            if need_bytes > MAX_ARROW_SHM_BYTES:
                raise RuntimeError(f"Arrow IPC shm region request {need_bytes} exceeds cap {MAX_ARROW_SHM_BYTES}")
            try:
                with afb.PosixMmapArrowIpcRegion(shm_file, need_bytes, create=True) as region:
                    # 1. Stage query + candidate vectors & invoke Mojo Arrow cosine kernel
                    q_off = 0
                    keys_off = afb.align_up(len(q_vec) * 4, 64)
                    fb_off = afb.align_up(keys_off + len(flat_embeds) * 4, 64)
                    if (region.base_address(q_off) & 63) != 0 or (region.base_address(keys_off) & 63) != 0:
                        raise RuntimeError("Zero-copy mmap vector buffers are not 64-byte aligned")

                    import array as py_array

                    region.write_bytes_at(q_off, py_array.array("f", q_vec).tobytes())
                    region.write_bytes_at(keys_off, py_array.array("f", flat_embeds).tobytes())
                    region.write_bytes_at(fb_off, flatbuf_hgbf_bytes)

                    q_arrow = afb.ArrowArray()
                    k_arrow = afb.ArrowArray()
                    q_bufs = (afb.ctypes.c_void_p * 2)(0, region.base_address(q_off))
                    k_bufs = (afb.ctypes.c_void_p * 2)(0, region.base_address(keys_off))
                    q_arrow.length = len(q_vec)
                    q_arrow.null_count = 0
                    q_arrow.offset = 0
                    q_arrow.n_buffers = 2
                    q_arrow.buffers = q_bufs

                    k_arrow.length = len(flat_embeds)
                    k_arrow.null_count = 0
                    k_arrow.offset = 0
                    k_arrow.n_buffers = 2
                    k_arrow.buffers = k_bufs

                    cosine_scores = self.mojo_bridge.arrow_cosine_batch(
                        q_arrow, k_arrow, num_rows, EMBED_DIM
                    )
                    if len(cosine_scores) != num_rows or not all(math.isfinite(s) for s in cosine_scores):
                        raise RuntimeError("Mojo Arrow cosine batch returned invalid or non-finite scores")
                    _, flatbuf_sum = self.mojo_bridge.flatbuf_verify_and_sum_f32_mmap(
                        region.mm, offset=fb_off, length=len(flatbuf_hgbf_bytes)
                    )
                    if not math.isfinite(flatbuf_sum):
                        raise RuntimeError("Mojo FlatBuffer verification returned non-finite vector sum")
                    mojo_used = True
            finally:
                try:
                    shm_file.unlink(missing_ok=True)
                except OSError:
                    pass

        pkt = ArrowInterchangePacket(
            document_id=doc.document_id,
            software=doc.software,
            num_rows=num_rows,
            embed_dim=EMBED_DIM,
            arrow_ipc_bytes=arrow_ipc_bytes,
            flatbuf_hgbf_bytes=flatbuf_hgbf_bytes,
            mojo_accelerated=mojo_used,
            mojo_cosine_scores=cosine_scores,
            mojo_flatbuf_sum_f32=flatbuf_sum,
        )
        if not pkt.verify_integrity():
            raise RuntimeError("ArrowInterchangePacket zero-copy integrity verification failed")
        return pkt

    def stream_document_to_cognitive_fabric(
        self,
        doc: OssDocument,
        fabric_shm_path: Path | str,
        *,
        source_kind: int = 2,
        seq_start: int = 1,
        capacity_slots: int = 128,
        prototypes: Optional[List[List[float]]] = None,
        cpu_temp_c: float = 55.0,
    ) -> dict[str, Any]:
        """Streams OSS Office document row embeddings directly zero-copy into the unified
        `HGBCOG03` shared-memory cognitive tensor fabric (`arrow_flatbuffers_bridge.mojo`)
        and optionally routes them through `npu_tensor_router.mojo` without intermediate marshalling."""
        rows_text: List[str] = (
            ["\t".join(r) for r in doc.tabular_rows]
            if doc.tabular_rows
            else (list(doc.sections) if doc.sections else [doc.markdown_body])
        )
        if not rows_text:
            rows_text = [doc.document_id]

        shm_path = Path(fabric_shm_path)
        fabric = afb.UnifiedCognitiveTensorFabric(
            shm_path=shm_path,
            capacity_slots=capacity_slots,
            tensor_dim=EMBED_DIM,
            create_if_missing=True,
        )
        slots: List[int] = []
        try:
            for idx, row_s in enumerate(rows_text):
                vec = deterministic_row_embedding(row_s, EMBED_DIM)
                slot = fabric.ingest_otel_metrics_zero_copy(
                    vec,
                    source_kind=source_kind,
                    seq=int(seq_start) + idx,
                )
                slots.append(slot)
            routed: List[dict[str, Any]] = []
            if prototypes:
                routed = fabric.route_pending_npu_zero_copy(
                    prototypes,
                    cpu_temp_c=cpu_temp_c,
                    npu_available=True,
                    gpu_vram_free_mb=1024.0,
                    max_items=len(slots),
                )
            return {
                "document_id": doc.document_id,
                "software": doc.software,
                "fabric_shm_path": str(shm_path),
                "fabric_magic": "HGBCOG03",
                "slots_written": slots,
                "routed_receipts": routed,
                "mojo_accelerated": (fabric._arrow_lib is not None and fabric._npu_lib is not None),
            }
        finally:
            fabric.close()
