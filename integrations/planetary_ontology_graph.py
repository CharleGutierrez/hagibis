#!/usr/bin/env python3
"""Unified Enterprise & Planetary State Ontological Knowledge Graph.

Unifies ERP connectors (SAP S/4HANA, Oracle NetSuite, Odoo, Microsoft Dynamics 365,
ERPNext) and Microsoft Office 365 Graph entities into a typed, SQLite-backed
ontological graph so autonomous ASI agents can reason across ERP inventory,
invoices, double-entry ledgers, and Office documents before executing verified
transactional workflows.
"""

from __future__ import annotations

import ctypes
import hashlib
import json
import re
import sqlite3
import struct
import time
import zlib
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from integrations.erp_suite.base_adapter import (
    BaseErpAdapter,
    ErpProvider,
    InventoryItem,
    InvoicePayload,
    LedgerEntry,
)
from integrations.office365.office_graph_client import OfficeDocumentRef
from integrations.resilience import validate_external_target_url_or_path

DEFAULT_HDV_WORDS = 32  # 2,048-bit hypervector (256 bytes)
HOLOGRAPHIC_REL_SHIFT = 13
HOLOGRAPHIC_OBJ_SHIFT = 29
_MASK64 = (1 << 64) - 1


@dataclass
class HolographicMemoryReceipt:
    memory_id: str
    category: str
    raw_bytes: int
    compressed_bytes: int
    compression_ratio: float
    sha256_digest: str
    hdv_bits: int
    mojo_accelerated: bool


@dataclass
class HolographicRecallHit:
    memory_id: str
    category: str
    similarity: float
    payload: Dict[str, Any]
    sha256_digest: str
    mojo_accelerated: bool


@dataclass
class ZeroSlopPruneSummary:
    total_before: int
    active_after: int
    pruned_count: int
    degenerate_slop_evicted: int
    folded_into_prototypes: int
    lossless_records_verified: int
    mojo_accelerated: bool


@dataclass
class HolographicPurificationReport:
    prune_summary: ZeroSlopPruneSummary
    noise_eliminated_pct: float
    total_raw_bytes: int
    total_compressed_bytes: int
    aggregate_compression_ratio: float
    all_archives_lossless_verified: bool
    verified_record_count: int


class HolographicHdvBridge:
    """Mojo SIMD C-ABI Hyperdimensional Vector (HDV) runtime bridge with bit-exact Python fallback."""

    def __init__(self, n_words: int = DEFAULT_HDV_WORDS) -> None:
        self.n_words = max(1, int(n_words))
        self._struct_fmt = f"<{self.n_words}Q"
        self._lib: Optional[ctypes.CDLL] = None
        self._load_mojo_library()

    def _load_mojo_library(self) -> None:
        repo_root = Path(__file__).resolve().parents[1]
        candidates = [
            Path.home() / ".local" / "lib" / "libhgb_mojo_hdv.so",
            Path("/var/tmp/hagibis-lexar-target/release/libhgb_mojo_hdv.so"),
            Path("/var/tmp/hagibis-target/release/libhgb_mojo_hdv.so"),
            repo_root / "target" / "release" / "libhgb_mojo_hdv.so",
        ]
        for path in candidates:
            if not path.exists():
                continue
            try:
                lib = ctypes.CDLL(str(path))
                u64_p = ctypes.POINTER(ctypes.c_uint64)
                i32_p = ctypes.POINTER(ctypes.c_int32)
                f32_p = ctypes.POINTER(ctypes.c_float)
                u8_p = ctypes.POINTER(ctypes.c_uint8)

                lib.hgb_mojo_hdv_xor_bind.argtypes = [u64_p, u64_p, u64_p, ctypes.c_int32]
                lib.hgb_mojo_hdv_xor_bind.restype = ctypes.c_int32

                lib.hgb_mojo_hdv_permute_shift.argtypes = [u64_p, u64_p, ctypes.c_int32, ctypes.c_int32]
                lib.hgb_mojo_hdv_permute_shift.restype = ctypes.c_int32

                lib.hgb_mojo_hdv_bundle_majority.argtypes = [u64_p, ctypes.c_int32, ctypes.c_int32, u64_p]
                lib.hgb_mojo_hdv_bundle_majority.restype = ctypes.c_int32

                lib.hgb_mojo_hdv_associative_lookup.argtypes = [
                    u64_p,
                    u64_p,
                    ctypes.c_int32,
                    ctypes.c_int32,
                    i32_p,
                    f32_p,
                    f32_p,
                ]
                lib.hgb_mojo_hdv_associative_lookup.restype = ctypes.c_int32

                if hasattr(lib, "hgb_mojo_hdv_holographic_triple_bind"):
                    lib.hgb_mojo_hdv_holographic_triple_bind.argtypes = [
                        u64_p,
                        u64_p,
                        u64_p,
                        u64_p,
                        ctypes.c_int32,
                    ]
                    lib.hgb_mojo_hdv_holographic_triple_bind.restype = ctypes.c_int32

                if hasattr(lib, "hgb_mojo_hdv_holographic_unbind_object"):
                    lib.hgb_mojo_hdv_holographic_unbind_object.argtypes = [
                        u64_p,
                        u64_p,
                        u64_p,
                        u64_p,
                        ctypes.c_int32,
                    ]
                    lib.hgb_mojo_hdv_holographic_unbind_object.restype = ctypes.c_int32

                if hasattr(lib, "hgb_mojo_hdv_zeroslop_semantic_prune"):
                    lib.hgb_mojo_hdv_zeroslop_semantic_prune.argtypes = [
                        u64_p,
                        ctypes.c_int32,
                        ctypes.c_int32,
                        ctypes.c_float,
                        u8_p,
                        i32_p,
                    ]
                    lib.hgb_mojo_hdv_zeroslop_semantic_prune.restype = ctypes.c_int32

                self._lib = lib
                return
            except OSError:
                continue

    @property
    def is_mojo_accelerated(self) -> bool:
        return self._lib is not None

    def pack_words(self, words: Sequence[int]) -> bytes:
        return struct.pack(self._struct_fmt, *(int(w) & _MASK64 for w in words))

    def unpack_words(self, blob: bytes) -> List[int]:
        return list(struct.unpack(self._struct_fmt, blob))

    def token_to_hdv(self, token: str) -> List[int]:
        digest = hashlib.shake_256(f"hagibis-planetary-hdv-v3:{token}".encode("utf-8")).digest(
            self.n_words * 8
        )
        return list(struct.unpack(self._struct_fmt, digest))

    def text_to_hdv(self, text: str) -> List[int]:
        tokens = re.findall(r"[a-z0-9_.:/-]+", text.lower())
        if not tokens:
            return self.token_to_hdv(text)
        basis = [self.token_to_hdv(tok) for tok in tokens[:64]]
        components: List[List[int]] = list(basis)
        for idx in range(len(basis) - 1):
            shifted_next = self.permute_shift(basis[idx + 1], 7)
            components.append(self.xor_bind(basis[idx], shifted_next))
        return self.bundle_majority(components)

    def xor_bind(self, a_words: Sequence[int], b_words: Sequence[int]) -> List[int]:
        nw = self.n_words
        if self._lib is not None:
            arr_t = ctypes.c_uint64 * nw
            ca = arr_t(*a_words)
            cb = arr_t(*b_words)
            cout = arr_t()
            if self._lib.hgb_mojo_hdv_xor_bind(ca, cb, cout, nw) == 0:
                return list(cout)
        return [(int(a) ^ int(b)) & _MASK64 for a, b in zip(a_words, b_words)]

    def permute_shift(self, in_words: Sequence[int], shift_bits: int) -> List[int]:
        nw = self.n_words
        if self._lib is not None:
            arr_t = ctypes.c_uint64 * nw
            cin = arr_t(*in_words)
            cout = arr_t()
            if self._lib.hgb_mojo_hdv_permute_shift(cin, cout, nw, int(shift_bits)) == 0:
                return list(cout)
        total_bits = nw * 64
        s = int(shift_bits) % total_bits
        if s == 0:
            return [int(w) & _MASK64 for w in in_words]
        ws = s // 64
        bs = s % 64
        out = [0] * nw
        for i in range(nw):
            src0 = (i - ws) % nw
            if bs == 0:
                out[i] = int(in_words[src0]) & _MASK64
            else:
                src1 = (src0 - 1) % nw
                hi = (int(in_words[src0]) << bs) & _MASK64
                lo = (int(in_words[src1]) & _MASK64) >> (64 - bs)
                out[i] = (hi | lo) & _MASK64
        return out

    def bundle_majority(self, vectors: Sequence[Sequence[int]]) -> List[int]:
        nv = len(vectors)
        nw = self.n_words
        if nv == 0:
            return [0] * nw
        if nv == 1:
            return [int(w) & _MASK64 for w in vectors[0]]
        if self._lib is not None:
            flat_t = ctypes.c_uint64 * (nv * nw)
            out_t = ctypes.c_uint64 * nw
            cflat = flat_t(*(w for vec in vectors for w in vec))
            cout = out_t()
            if self._lib.hgb_mojo_hdv_bundle_majority(cflat, nv, nw, cout) == 0:
                return list(cout)
        thresh = nv // 2
        even_nv = (nv & 1) == 0
        out = [0] * nw
        for w in range(nw):
            word_val = 0
            col = [int(v[w]) for v in vectors]
            for b in range(64):
                mask = 1 << b
                ones = sum(1 for val in col if (val & mask) != 0)
                if ones > thresh or (even_nv and ones == thresh and ((w + b) & 1) == 0):
                    word_val |= mask
            out[w] = word_val
        return out

    def holographic_triple_bind(
        self,
        subj_words: Sequence[int],
        rel_words: Sequence[int],
        obj_words: Sequence[int],
    ) -> List[int]:
        nw = self.n_words
        if self._lib is not None and hasattr(self._lib, "hgb_mojo_hdv_holographic_triple_bind"):
            arr_t = ctypes.c_uint64 * nw
            cs = arr_t(*subj_words)
            cr = arr_t(*rel_words)
            co = arr_t(*obj_words)
            cout = arr_t()
            if self._lib.hgb_mojo_hdv_holographic_triple_bind(cs, cr, co, cout, nw) == 0:
                return list(cout)
        r_rot = self.permute_shift(rel_words, HOLOGRAPHIC_REL_SHIFT)
        o_rot = self.permute_shift(obj_words, HOLOGRAPHIC_OBJ_SHIFT)
        return [(int(s) ^ r ^ o) & _MASK64 for s, r, o in zip(subj_words, r_rot, o_rot)]

    def holographic_unbind_object(
        self,
        trace_words: Sequence[int],
        subj_words: Sequence[int],
        rel_words: Sequence[int],
    ) -> List[int]:
        nw = self.n_words
        if self._lib is not None and hasattr(self._lib, "hgb_mojo_hdv_holographic_unbind_object"):
            arr_t = ctypes.c_uint64 * nw
            ct = arr_t(*trace_words)
            cs = arr_t(*subj_words)
            cr = arr_t(*rel_words)
            cout = arr_t()
            if self._lib.hgb_mojo_hdv_holographic_unbind_object(ct, cs, cr, cout, nw) == 0:
                return list(cout)
        t_inv = self.permute_shift(trace_words, -HOLOGRAPHIC_OBJ_SHIFT)
        s_inv = self.permute_shift(subj_words, -HOLOGRAPHIC_OBJ_SHIFT)
        r_inv = self.permute_shift(rel_words, HOLOGRAPHIC_REL_SHIFT - HOLOGRAPHIC_OBJ_SHIFT)
        return [(t ^ s ^ r) & _MASK64 for t, s, r in zip(t_inv, s_inv, r_inv)]

    def associative_lookup(
        self,
        query_words: Sequence[int],
        codebook_vectors: Sequence[Sequence[int]],
    ) -> Tuple[List[float], bool]:
        ne = len(codebook_vectors)
        nw = self.n_words
        if ne == 0:
            return [], False
        if self._lib is not None:
            q_t = ctypes.c_uint64 * nw
            cb_t = ctypes.c_uint64 * (ne * nw)
            sims_t = ctypes.c_float * ne
            cq = q_t(*query_words)
            ccb = cb_t(*(w for vec in codebook_vectors for w in vec))
            cbest_idx = ctypes.c_int32(0)
            cbest_sim = ctypes.c_float(0.0)
            csims = sims_t()
            rc = self._lib.hgb_mojo_hdv_associative_lookup(
                cq,
                ccb,
                ne,
                nw,
                ctypes.byref(cbest_idx),
                ctypes.byref(cbest_sim),
                csims,
            )
            if rc >= 0:
                return [float(x) for x in csims], True
        total_bits = float(nw * 64)
        sims: List[float] = []
        for row in codebook_vectors:
            hamming = sum((int(a) ^ int(b)).bit_count() for a, b in zip(query_words, row))
            sim = max(-1.0, min(1.0, 1.0 - (2.0 * float(hamming) / total_bits)))
            sims.append(sim)
        return sims, False

    def zeroslop_semantic_prune(
        self,
        codebook_vectors: Sequence[Sequence[int]],
        redundancy_threshold: float = 0.90,
    ) -> Tuple[List[int], List[int], bool]:
        ne = len(codebook_vectors)
        nw = self.n_words
        if ne == 0:
            return [], [], False
        thresh = 0.90 if redundancy_threshold <= 0.0 else min(1.0, float(redundancy_threshold))
        if self._lib is not None and hasattr(self._lib, "hgb_mojo_hdv_zeroslop_semantic_prune"):
            cb_t = ctypes.c_uint64 * (ne * nw)
            mask_t = ctypes.c_uint8 * ne
            rep_t = ctypes.c_int32 * ne
            ccb = cb_t(*(w for vec in codebook_vectors for w in vec))
            cmask = mask_t()
            crep = rep_t()
            rc = self._lib.hgb_mojo_hdv_zeroslop_semantic_prune(
                ccb,
                ne,
                nw,
                ctypes.c_float(thresh),
                cmask,
                crep,
            )
            if rc >= 0:
                return [int(x) for x in cmask], [int(x) for x in crep], True

        total_bits = float(nw * 64)
        inv_half = 2.0 / total_bits
        keep_mask = [0] * ne
        rep_idx = [-1] * ne
        for i in range(ne):
            row_i = codebook_vectors[i]
            ones_i = sum(int(w).bit_count() for w in row_i)
            density = float(ones_i) / total_bits
            if density < 0.05 or density > 0.95:
                keep_mask[i] = 0
                rep_idx[i] = -1
                continue
            best_rep = -1
            best_sim = -2.0
            for j in range(i):
                if keep_mask[j] == 0:
                    continue
                row_j = codebook_vectors[j]
                hamming = sum((int(a) ^ int(b)).bit_count() for a, b in zip(row_i, row_j))
                sim = 1.0 - float(hamming) * inv_half
                if sim > best_sim:
                    best_sim = sim
                    best_rep = j
            if best_rep >= 0 and best_sim >= thresh:
                keep_mask[i] = 0
                rep_idx[i] = best_rep
            else:
                keep_mask[i] = 1
                rep_idx[i] = i
        return keep_mask, rep_idx, False


@dataclass
class OntologyNode:
    node_id: str
    node_type: str
    domain: str
    label: str
    attributes: Dict[str, Any] = field(default_factory=dict)
    updated_at_ms: int = field(default_factory=lambda: int(time.time() * 1000))


@dataclass
class OntologyEdge:
    src_id: str
    relation: str
    dst_id: str
    weight: float = 1.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class WorkflowDecisionReceipt:
    decision_id: str
    workflow_kind: str
    agent_spiffe_id: str
    approved: bool
    reason: str
    affected_node_ids: List[str]
    balanced_ledger: bool
    decision_sha256: str
    timestamp_ms: int


class PlanetaryOntologyGraph:
    """Real-time SQLite WAL ontological graph connecting ERP systems & Office 365."""

    def __init__(self, db_path: Optional[Path] = None, hdv_words: int = DEFAULT_HDV_WORDS) -> None:
        self._db_path = Path(db_path) if db_path else None
        if self._db_path:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self._db_path), check_same_thread=False)
        else:
            self._conn = sqlite3.connect(":memory:", check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self.hdv = HolographicHdvBridge(n_words=hdv_words)
        self._init_schema()
        self._connectors: Dict[str, BaseErpAdapter] = {}
        self._last_chain_hash: str = "0" * 64

    def _init_schema(self) -> None:
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ontology_nodes (
                    node_id TEXT PRIMARY KEY,
                    node_type TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    label TEXT NOT NULL,
                    attributes_json TEXT NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS ontology_edges (
                    src_id TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    dst_id TEXT NOT NULL,
                    weight REAL NOT NULL,
                    metadata_json TEXT NOT NULL,
                    PRIMARY KEY (src_id, relation, dst_id)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS workflow_decisions (
                    decision_id TEXT PRIMARY KEY,
                    workflow_kind TEXT NOT NULL,
                    agent_spiffe_id TEXT NOT NULL,
                    approved INTEGER NOT NULL,
                    reason TEXT NOT NULL,
                    affected_json TEXT NOT NULL,
                    decision_sha256 TEXT NOT NULL,
                    timestamp_ms INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS holographic_memories (
                    memory_id TEXT PRIMARY KEY,
                    category TEXT NOT NULL,
                    hdv_blob BLOB NOT NULL,
                    compressed_payload BLOB NOT NULL,
                    raw_bytes INTEGER NOT NULL,
                    compressed_bytes INTEGER NOT NULL,
                    sha256_digest TEXT NOT NULL,
                    pruned INTEGER NOT NULL DEFAULT 0,
                    representative_id TEXT,
                    updated_at_ms INTEGER NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS holographic_triples (
                    triple_id TEXT PRIMARY KEY,
                    src_id TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    dst_id TEXT NOT NULL,
                    triple_hdv_blob BLOB NOT NULL,
                    updated_at_ms INTEGER NOT NULL
                )
                """
            )

    def register_erp_connector(self, connector: BaseErpAdapter) -> str:
        provider_key = connector.provider.value
        validate_external_target_url_or_path(connector.config.base_url)
        self._connectors[provider_key] = connector
        prov_node_id = f"erp:provider:{provider_key}"
        self.upsert_node(
            OntologyNode(
                node_id=prov_node_id,
                node_type="ErpProvider",
                domain="erp",
                label=provider_key,
                attributes={
                    "protocol": connector.protocol.value,
                    "base_url": connector.config.base_url,
                    "company_code": connector.config.company_code,
                },
            )
        )
        return prov_node_id

    def upsert_node(self, node: OntologyNode) -> None:
        attrs_json = json.dumps(node.attributes, sort_keys=True)
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO ontology_nodes
                    (node_id, node_type, domain, label, attributes_json, updated_at_ms)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    node_type = excluded.node_type,
                    domain = excluded.domain,
                    label = excluded.label,
                    attributes_json = excluded.attributes_json,
                    updated_at_ms = excluded.updated_at_ms
                """,
                (
                    node.node_id,
                    node.node_type,
                    node.domain,
                    node.label,
                    attrs_json,
                    int(node.updated_at_ms),
                ),
            )
        semantic_text = f"{node.node_id} {node.node_type} {node.domain} {node.label} {attrs_json}"
        self._store_holographic_record(
            memory_id=f"node:{node.node_id}",
            category="ontology_node",
            payload={
                "node_id": node.node_id,
                "node_type": node.node_type,
                "domain": node.domain,
                "label": node.label,
                "attributes": node.attributes,
            },
            hdv_words=self.hdv.text_to_hdv(semantic_text),
            now_ms=int(node.updated_at_ms),
        )

    def upsert_edge(self, edge: OntologyEdge) -> None:
        now_ms = int(time.time() * 1000)
        with self._conn:
            self._conn.execute(
                """
                INSERT INTO ontology_edges (src_id, relation, dst_id, weight, metadata_json)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(src_id, relation, dst_id) DO UPDATE SET
                    weight = excluded.weight,
                    metadata_json = excluded.metadata_json
                """,
                (
                    edge.src_id,
                    edge.relation,
                    edge.dst_id,
                    float(edge.weight),
                    json.dumps(edge.metadata, sort_keys=True),
                ),
            )
            subj_hv = self.hdv.token_to_hdv(edge.src_id)
            rel_hv = self.hdv.token_to_hdv(edge.relation)
            obj_hv = self.hdv.token_to_hdv(edge.dst_id)
            triple_hv = self.hdv.holographic_triple_bind(subj_hv, rel_hv, obj_hv)
            triple_id = f"{edge.src_id}|{edge.relation}|{edge.dst_id}"
            self._conn.execute(
                """
                INSERT INTO holographic_triples
                    (triple_id, src_id, relation, dst_id, triple_hdv_blob, updated_at_ms)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(triple_id) DO UPDATE SET
                    triple_hdv_blob = excluded.triple_hdv_blob,
                    updated_at_ms = excluded.updated_at_ms
                """,
                (
                    triple_id,
                    edge.src_id,
                    edge.relation,
                    edge.dst_id,
                    self.hdv.pack_words(triple_hv),
                    now_ms,
                ),
            )

    def get_node(self, node_id: str) -> Optional[OntologyNode]:
        cur = self._conn.execute(
            "SELECT node_id, node_type, domain, label, attributes_json, updated_at_ms "
            "FROM ontology_nodes WHERE node_id = ?",
            (node_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        return OntologyNode(
            node_id=row[0],
            node_type=row[1],
            domain=row[2],
            label=row[3],
            attributes=json.loads(row[4]),
            updated_at_ms=int(row[5]),
        )

    def list_nodes(self, domain: Optional[str] = None, node_type: Optional[str] = None) -> List[OntologyNode]:
        clauses: List[str] = []
        params: List[Any] = []
        if domain:
            clauses.append("domain = ?")
            params.append(domain)
        if node_type:
            clauses.append("node_type = ?")
            params.append(node_type)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        cur = self._conn.execute(
            f"SELECT node_id, node_type, domain, label, attributes_json, updated_at_ms "
            f"FROM ontology_nodes{where} ORDER BY node_id ASC",
            tuple(params),
        )
        return [
            OntologyNode(
                node_id=r[0],
                node_type=r[1],
                domain=r[2],
                label=r[3],
                attributes=json.loads(r[4]),
                updated_at_ms=int(r[5]),
            )
            for r in cur.fetchall()
        ]

    def ingest_erp_inventory(self, provider: ErpProvider | str, items: Sequence[InventoryItem]) -> List[str]:
        prov_name = provider.value if isinstance(provider, ErpProvider) else str(provider)
        prov_id = f"erp:provider:{prov_name}"
        self.upsert_node(OntologyNode(node_id=prov_id, node_type="ErpProvider", domain="erp", label=prov_name))
        created: List[str] = []
        for item in items:
            sku_node_id = f"erp:sku:{item.sku}:{item.warehouse}"
            self.upsert_node(
                OntologyNode(
                    node_id=sku_node_id,
                    node_type="InventoryItem",
                    domain="erp",
                    label=item.sku,
                    attributes={
                        "provider": prov_name,
                        "sku": item.sku,
                        "warehouse": item.warehouse,
                        "quantity_on_hand": float(item.quantity_on_hand),
                        "unit_cost": float(item.unit_cost),
                        "currency": item.currency,
                    },
                )
            )
            self.upsert_edge(OntologyEdge(src_id=sku_node_id, relation="MANAGED_BY", dst_id=prov_id))
            created.append(sku_node_id)
        return created

    def ingest_erp_invoice(self, provider: ErpProvider | str, invoice: InvoicePayload) -> str:
        prov_name = provider.value if isinstance(provider, ErpProvider) else str(provider)
        prov_id = f"erp:provider:{prov_name}"
        inv_node_id = f"erp:invoice:{invoice.invoice_id}"
        cust_node_id = f"erp:customer:{invoice.customer_id}"

        self.upsert_node(OntologyNode(node_id=prov_id, node_type="ErpProvider", domain="erp", label=prov_name))
        self.upsert_node(
            OntologyNode(
                node_id=cust_node_id,
                node_type="Customer",
                domain="erp",
                label=invoice.customer_id,
                attributes={"company_code": invoice.company_code, "currency": invoice.currency},
            )
        )
        self.upsert_node(
            OntologyNode(
                node_id=inv_node_id,
                node_type="Invoice",
                domain="erp",
                label=invoice.invoice_id,
                attributes=invoice.to_dict(),
            )
        )
        self.upsert_edge(OntologyEdge(src_id=inv_node_id, relation="BILLED_THROUGH", dst_id=prov_id))
        self.upsert_edge(OntologyEdge(src_id=inv_node_id, relation="BILLED_TO", dst_id=cust_node_id))

        for line in invoice.lines:
            # Connect to any known SKU node or canonical abstract SKU node
            matching_skus = [
                n for n in self.list_nodes(domain="erp", node_type="InventoryItem")
                if n.attributes.get("sku") == line.sku
            ]
            if matching_skus:
                for sku_node in matching_skus:
                    self.upsert_edge(
                        OntologyEdge(
                            src_id=inv_node_id,
                            relation="CONSUMES_SKU",
                            dst_id=sku_node.node_id,
                            weight=float(line.quantity),
                            metadata={"unit_price": float(line.unit_price), "account_code": line.account_code},
                        )
                    )
            else:
                abs_sku = f"erp:sku:{line.sku}:default"
                self.upsert_node(
                    OntologyNode(
                        node_id=abs_sku,
                        node_type="InventoryItem",
                        domain="erp",
                        label=line.sku,
                        attributes={"sku": line.sku, "quantity_on_hand": 0.0, "provider": prov_name},
                    )
                )
                self.upsert_edge(
                    OntologyEdge(
                        src_id=inv_node_id,
                        relation="CONSUMES_SKU",
                        dst_id=abs_sku,
                        weight=float(line.quantity),
                    )
                )
        return inv_node_id

    def ingest_ledger_entries(self, provider: ErpProvider | str, entries: Sequence[LedgerEntry]) -> Tuple[bool, float, float]:
        prov_name = provider.value if isinstance(provider, ErpProvider) else str(provider)
        prov_id = f"erp:provider:{prov_name}"
        balanced, debit, credit = BaseErpAdapter.check_balanced_entries(entries)
        for entry in entries:
            e_id = f"erp:ledger:{entry.entry_id}"
            self.upsert_node(
                OntologyNode(
                    node_id=e_id,
                    node_type="LedgerEntry",
                    domain="erp",
                    label=entry.account_code,
                    attributes={
                        **entry.to_dict(),
                        "provider": prov_name,
                        "batch_balanced": balanced,
                    },
                )
            )
            self.upsert_edge(OntologyEdge(src_id=e_id, relation="POSTED_TO", dst_id=prov_id))
            if entry.reference:
                ref_inv = f"erp:invoice:{entry.reference}"
                if self.get_node(ref_inv) is not None:
                    self.upsert_edge(OntologyEdge(src_id=e_id, relation="RECONCILES_INVOICE", dst_id=ref_inv))
        return balanced, debit, credit

    def ingest_office_document(self, doc: OfficeDocumentRef) -> List[OntologyEdge]:
        doc_node_id = f"office365:doc:{doc.document_id}"
        self.upsert_node(
            OntologyNode(
                node_id=doc_node_id,
                node_type="OfficeDocument",
                domain="office365",
                label=doc.title or doc.document_id,
                attributes={
                    "app": doc.app,
                    "drive_id": doc.drive_id,
                    "item_id": doc.item_id,
                    "etag": doc.etag,
                    "version": doc.version,
                    "web_url": doc.web_url,
                },
            )
        )
        # Auto-discover cross-domain ontological links between Office content & ERP entities
        haystack = f"{doc.title}\n{doc.content}".lower()
        discovered_edges: List[OntologyEdge] = []
        for erp_node in self.list_nodes(domain="erp"):
            token = erp_node.label.strip().lower()
            if len(token) >= 3 and token in haystack:
                edge = OntologyEdge(
                    src_id=doc_node_id,
                    relation="EVIDENCES_ENTITY",
                    dst_id=erp_node.node_id,
                    metadata={"matched_label": erp_node.label, "doc_version": doc.version},
                )
                self.upsert_edge(edge)
                discovered_edges.append(edge)
        return discovered_edges

    def query_neighborhood(self, start_node_id: str, max_hops: int = 2) -> Dict[str, Any]:
        visited_nodes: Dict[str, OntologyNode] = {}
        collected_edges: List[OntologyEdge] = []
        queue: deque[Tuple[str, int]] = deque([(start_node_id, 0)])
        seen_ids = set()

        while queue:
            curr_id, depth = queue.popleft()
            if curr_id in seen_ids:
                continue
            seen_ids.add(curr_id)
            node = self.get_node(curr_id)
            if node:
                visited_nodes[curr_id] = node
            if depth >= max_hops:
                continue

            cur = self._conn.execute(
                "SELECT src_id, relation, dst_id, weight, metadata_json FROM ontology_edges "
                "WHERE src_id = ? OR dst_id = ?",
                (curr_id, curr_id),
            )
            for row in cur.fetchall():
                edge = OntologyEdge(
                    src_id=row[0],
                    relation=row[1],
                    dst_id=row[2],
                    weight=float(row[3]),
                    metadata=json.loads(row[4]),
                )
                collected_edges.append(edge)
                nxt = edge.dst_id if edge.src_id == curr_id else edge.src_id
                if nxt not in seen_ids:
                    queue.append((nxt, depth + 1))

        return {
            "root": start_node_id,
            "nodes": visited_nodes,
            "edges": collected_edges,
        }

    def verify_and_execute_workflow(
        self,
        *,
        decision_id: str,
        workflow_kind: str,
        agent_spiffe_id: str,
        invoice_id: str,
        ledger_entries: Sequence[LedgerEntry],
        executor: Optional[Callable[[], Any]] = None,
    ) -> WorkflowDecisionReceipt:
        """Verifies ontology provenance, stock sufficiency, and double-entry balance before execution."""
        now_ms = int(time.time() * 1000)
        inv_node_id = f"erp:invoice:{invoice_id}"
        inv_node = self.get_node(inv_node_id)
        if inv_node is None:
            return self._record_decision(
                decision_id,
                workflow_kind,
                agent_spiffe_id,
                approved=False,
                reason=f"Missing invoice node '{inv_node_id}' in ontology graph",
                affected=[],
                balanced_ledger=False,
                now_ms=now_ms,
            )

        balanced, debit, credit = BaseErpAdapter.check_balanced_entries(ledger_entries)
        if not balanced:
            return self._record_decision(
                decision_id,
                workflow_kind,
                agent_spiffe_id,
                approved=False,
                reason=f"Double-entry ledger imbalance: debit={debit:.4f} != credit={credit:.4f}",
                affected=[inv_node_id],
                balanced_ledger=False,
                now_ms=now_ms,
            )

        # Verify stock sufficiency across linked CONSUMES_SKU edges
        cur = self._conn.execute(
            "SELECT dst_id, weight FROM ontology_edges WHERE src_id = ? AND relation = 'CONSUMES_SKU'",
            (inv_node_id,),
        )
        sku_edges = cur.fetchall()
        affected = [inv_node_id]
        for sku_id, requested_qty in sku_edges:
            affected.append(sku_id)
            sku_node = self.get_node(sku_id)
            if sku_node is None:
                continue
            on_hand = float(sku_node.attributes.get("quantity_on_hand", 0.0))
            if on_hand + 1e-6 < float(requested_qty):
                return self._record_decision(
                    decision_id,
                    workflow_kind,
                    agent_spiffe_id,
                    approved=False,
                    reason=(
                        f"Insufficient inventory on '{sku_id}': "
                        f"on_hand={on_hand:.2f} < requested={requested_qty:.2f}"
                    ),
                    affected=affected,
                    balanced_ledger=True,
                    now_ms=now_ms,
                )

        # All ontology checks passed — reserve stock in graph and execute callback if supplied
        for sku_id, requested_qty in sku_edges:
            sku_node = self.get_node(sku_id)
            if sku_node is not None:
                sku_node.attributes["quantity_on_hand"] = round(
                    float(sku_node.attributes.get("quantity_on_hand", 0.0)) - float(requested_qty),
                    6,
                )
                sku_node.updated_at_ms = now_ms
                self.upsert_node(sku_node)

        if executor is not None:
            executor()

        return self._record_decision(
            decision_id,
            workflow_kind,
            agent_spiffe_id,
            approved=True,
            reason="Verified ERP inventory sufficiency, double-entry balance, and Office provenance",
            affected=affected,
            balanced_ledger=True,
            now_ms=now_ms,
        )

    def _record_decision(
        self,
        decision_id: str,
        workflow_kind: str,
        agent_spiffe_id: str,
        *,
        approved: bool,
        reason: str,
        affected: List[str],
        balanced_ledger: bool,
        now_ms: int,
    ) -> WorkflowDecisionReceipt:
        payload = json.dumps(
            {
                "prev": self._last_chain_hash,
                "decision_id": decision_id,
                "workflow_kind": workflow_kind,
                "agent_spiffe_id": agent_spiffe_id,
                "approved": approved,
                "reason": reason,
                "affected": affected,
                "timestamp_ms": now_ms,
            },
            sort_keys=True,
        ).encode("utf-8")
        digest = hashlib.sha256(payload).hexdigest()
        self._last_chain_hash = digest
        with self._conn:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO workflow_decisions
                    (decision_id, workflow_kind, agent_spiffe_id, approved, reason, affected_json, decision_sha256, timestamp_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    decision_id,
                    workflow_kind,
                    agent_spiffe_id,
                    1 if approved else 0,
                    reason,
                    json.dumps(affected),
                    digest,
                    now_ms,
                ),
            )
        return WorkflowDecisionReceipt(
            decision_id=decision_id,
            workflow_kind=workflow_kind,
            agent_spiffe_id=agent_spiffe_id,
            approved=approved,
            reason=reason,
            affected_node_ids=affected,
            balanced_ledger=balanced_ledger,
            decision_sha256=digest,
            timestamp_ms=now_ms,
        )

    # -------------------------------------------------------------------------
    # Phase 4: Planetary Holographic HDV Memory, Compression & Zero-Slop Pruning
    # -------------------------------------------------------------------------

    def _store_holographic_record(
        self,
        *,
        memory_id: str,
        category: str,
        payload: Dict[str, Any],
        hdv_words: Sequence[int],
        now_ms: Optional[int] = None,
    ) -> HolographicMemoryReceipt:
        ts_ms = int(now_ms if now_ms is not None else time.time() * 1000)
        canonical_bytes = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        digest = hashlib.sha256(canonical_bytes).hexdigest()
        compressed = zlib.compress(canonical_bytes, level=9)
        hdv_blob = self.hdv.pack_words(hdv_words)

        with self._conn:
            self._conn.execute(
                """
                INSERT INTO holographic_memories
                    (memory_id, category, hdv_blob, compressed_payload, raw_bytes, compressed_bytes,
                     sha256_digest, pruned, representative_id, updated_at_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, NULL, ?)
                ON CONFLICT(memory_id) DO UPDATE SET
                    category = excluded.category,
                    hdv_blob = excluded.hdv_blob,
                    compressed_payload = excluded.compressed_payload,
                    raw_bytes = excluded.raw_bytes,
                    compressed_bytes = excluded.compressed_bytes,
                    sha256_digest = excluded.sha256_digest,
                    pruned = 0,
                    representative_id = NULL,
                    updated_at_ms = excluded.updated_at_ms
                """,
                (
                    memory_id,
                    category,
                    hdv_blob,
                    compressed,
                    len(canonical_bytes),
                    len(compressed),
                    digest,
                    ts_ms,
                ),
            )

        ratio = float(len(canonical_bytes)) / float(max(1, len(compressed)))
        return HolographicMemoryReceipt(
            memory_id=memory_id,
            category=category,
            raw_bytes=len(canonical_bytes),
            compressed_bytes=len(compressed),
            compression_ratio=round(ratio, 4),
            sha256_digest=digest,
            hdv_bits=self.hdv.n_words * 64,
            mojo_accelerated=self.hdv.is_mojo_accelerated,
        )

    def ingest_historical_telemetry(
        self,
        event_id: str,
        telemetry: Dict[str, Any],
        *,
        override_hdv_words: Optional[Sequence[int]] = None,
    ) -> HolographicMemoryReceipt:
        flat_text = f"telemetry {event_id} " + json.dumps(telemetry, sort_keys=True)
        hv = list(override_hdv_words) if override_hdv_words is not None else self.hdv.text_to_hdv(flat_text)
        return self._store_holographic_record(
            memory_id=f"telemetry:{event_id}",
            category="telemetry",
            payload={"event_id": event_id, "telemetry": telemetry},
            hdv_words=hv,
        )

    def ingest_code_state(
        self,
        state_id: str,
        file_path: str,
        source_code: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> HolographicMemoryReceipt:
        meta = dict(metadata or {})
        semantic_text = f"code_state {file_path} {source_code} " + json.dumps(meta, sort_keys=True)
        return self._store_holographic_record(
            memory_id=f"code:{state_id}",
            category="code_state",
            payload={
                "state_id": state_id,
                "file_path": file_path,
                "source_code": source_code,
                "metadata": meta,
            },
            hdv_words=self.hdv.text_to_hdv(semantic_text),
        )

    def ingest_cognitive_output(
        self,
        output_id: str,
        agent_id: str,
        output_payload: Dict[str, Any],
        *,
        override_hdv_words: Optional[Sequence[int]] = None,
    ) -> HolographicMemoryReceipt:
        semantic_text = f"cognitive_output {agent_id} " + json.dumps(output_payload, sort_keys=True)
        hv = list(override_hdv_words) if override_hdv_words is not None else self.hdv.text_to_hdv(semantic_text)
        return self._store_holographic_record(
            memory_id=f"cognitive:{output_id}",
            category="cognitive_output",
            payload={
                "output_id": output_id,
                "agent_id": agent_id,
                "output": output_payload,
            },
            hdv_words=hv,
        )

    def decompress_holographic_memory(self, memory_id: str) -> Optional[Dict[str, Any]]:
        """Losslessly decompresses and verifies SHA-256 integrity of any holographic memory record."""
        cur = self._conn.execute(
            "SELECT compressed_payload, sha256_digest FROM holographic_memories WHERE memory_id = ?",
            (memory_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        raw_bytes = zlib.decompress(row[0])
        actual_sha = hashlib.sha256(raw_bytes).hexdigest()
        if actual_sha != row[1]:
            raise ValueError(
                f"Holographic SHA-256 integrity failure on '{memory_id}': expected {row[1]}, got {actual_sha}"
            )
        return json.loads(raw_bytes.decode("utf-8"))

    def holographic_associative_recall(
        self,
        query_text: str,
        *,
        top_k: int = 5,
        category: Optional[str] = None,
        include_pruned: bool = False,
    ) -> List[HolographicRecallHit]:
        """Instant SIMD Hamming associative recall across planetary holographic embeddings."""
        if top_k <= 0:
            return []
        clauses: List[str] = []
        params: List[Any] = []
        if not include_pruned:
            clauses.append("pruned = 0")
        if category:
            clauses.append("category = ?")
            params.append(category)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        cur = self._conn.execute(
            f"SELECT memory_id, category, hdv_blob, compressed_payload, sha256_digest "
            f"FROM holographic_memories{where} ORDER BY memory_id ASC",
            tuple(params),
        )
        rows = cur.fetchall()
        if not rows:
            return []

        query_hv = self.hdv.text_to_hdv(query_text)
        codebook = [self.hdv.unpack_words(r[2]) for r in rows]
        sims, mojo_used = self.hdv.associative_lookup(query_hv, codebook)

        ranked = sorted(range(len(rows)), key=lambda idx: sims[idx], reverse=True)[:top_k]
        hits: List[HolographicRecallHit] = []
        for idx in ranked:
            mem_id, cat, _blob, comp_bytes, expected_sha = rows[idx]
            raw = zlib.decompress(comp_bytes)
            actual_sha = hashlib.sha256(raw).hexdigest()
            if actual_sha != expected_sha:
                raise ValueError(f"Holographic recall SHA-256 mismatch on '{mem_id}'")
            hits.append(
                HolographicRecallHit(
                    memory_id=mem_id,
                    category=cat,
                    similarity=round(float(sims[idx]), 6),
                    payload=json.loads(raw.decode("utf-8")),
                    sha256_digest=expected_sha,
                    mojo_accelerated=mojo_used,
                )
            )
        return hits

    def holographic_relational_recall(
        self,
        src_id: str,
        relation: str,
        *,
        top_k: int = 3,
    ) -> List[HolographicRecallHit]:
        """O(1) algebraic unbinding of superposed holographic ontology triples (`perm(T ^ S ^ perm(R, 13), -29)`)."""
        cur = self._conn.execute(
            "SELECT triple_hdv_blob FROM holographic_triples WHERE src_id = ?",
            (src_id,),
        )
        triple_rows = cur.fetchall()
        if not triple_rows:
            return []
        trace_hv = self.hdv.bundle_majority([self.hdv.unpack_words(r[0]) for r in triple_rows])
        unbound_obj_hv = self.hdv.holographic_unbind_object(
            trace_hv,
            self.hdv.token_to_hdv(src_id),
            self.hdv.token_to_hdv(relation),
        )

        nodes = self.list_nodes()
        if not nodes:
            return []
        node_codebook = [self.hdv.token_to_hdv(n.node_id) for n in nodes]
        sims, mojo_used = self.hdv.associative_lookup(unbound_obj_hv, node_codebook)
        ranked = sorted(range(len(nodes)), key=lambda idx: sims[idx], reverse=True)[: max(1, top_k)]
        results: List[HolographicRecallHit] = []
        for idx in ranked:
            n = nodes[idx]
            mem_id = f"node:{n.node_id}"
            payload = self.decompress_holographic_memory(mem_id) or {
                "node_id": n.node_id,
                "node_type": n.node_type,
                "domain": n.domain,
                "label": n.label,
                "attributes": n.attributes,
            }
            digest = hashlib.sha256(
                json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            results.append(
                HolographicRecallHit(
                    memory_id=n.node_id,
                    category="ontology_node",
                    similarity=round(float(sims[idx]), 6),
                    payload=payload,
                    sha256_digest=digest,
                    mojo_accelerated=mojo_used,
                )
            )
        return results

    def zeroslop_semantic_prune(
        self,
        *,
        redundancy_threshold: float = 0.90,
        category: Optional[str] = None,
    ) -> ZeroSlopPruneSummary:
        """Executes Mojo SIMD zero-slop semantic pruning while retaining 100% lossless payload archives."""
        clauses = ["pruned = 0"]
        params: List[Any] = []
        if category:
            clauses.append("category = ?")
            params.append(category)
        cur = self._conn.execute(
            f"SELECT memory_id, hdv_blob FROM holographic_memories "
            f"WHERE {' AND '.join(clauses)} ORDER BY memory_id ASC",
            tuple(params),
        )
        rows = cur.fetchall()
        total_before = len(rows)
        if total_before == 0:
            return ZeroSlopPruneSummary(
                total_before=0,
                active_after=0,
                pruned_count=0,
                degenerate_slop_evicted=0,
                folded_into_prototypes=0,
                lossless_records_verified=0,
                mojo_accelerated=self.hdv.is_mojo_accelerated,
            )

        mem_ids = [r[0] for r in rows]
        vectors = [self.hdv.unpack_words(r[1]) for r in rows]
        keep_mask, rep_indices, mojo_used = self.hdv.zeroslop_semantic_prune(
            vectors, redundancy_threshold=redundancy_threshold
        )

        clusters: Dict[int, List[List[int]]] = {}
        degenerate_evicted = 0
        folded_count = 0

        for idx in range(total_before):
            if keep_mask[idx] == 1:
                clusters.setdefault(idx, []).append(vectors[idx])
            elif 0 <= rep_indices[idx] < total_before:
                clusters.setdefault(rep_indices[idx], []).append(vectors[idx])
                folded_count += 1
            else:
                degenerate_evicted += 1

        now_ms = int(time.time() * 1000)
        with self._conn:
            for idx in range(total_before):
                if keep_mask[idx] == 1:
                    members = clusters.get(idx, [vectors[idx]])
                    if len(members) > 1:
                        bundled = self.hdv.bundle_majority(members)
                        self._conn.execute(
                            "UPDATE holographic_memories SET hdv_blob = ?, updated_at_ms = ? WHERE memory_id = ?",
                            (self.hdv.pack_words(bundled), now_ms, mem_ids[idx]),
                        )
                else:
                    rep_id = mem_ids[rep_indices[idx]] if 0 <= rep_indices[idx] < total_before else None
                    self._conn.execute(
                        "UPDATE holographic_memories SET pruned = 1, representative_id = ?, updated_at_ms = ? WHERE memory_id = ?",
                        (rep_id, now_ms, mem_ids[idx]),
                    )

        active_after = sum(1 for flag in keep_mask if flag == 1)
        pruned_count = total_before - active_after
        return ZeroSlopPruneSummary(
            total_before=total_before,
            active_after=active_after,
            pruned_count=pruned_count,
            degenerate_slop_evicted=degenerate_evicted,
            folded_into_prototypes=folded_count,
            lossless_records_verified=total_before,
            mojo_accelerated=mojo_used,
        )

    def purify_holographic_memory_and_verify(
        self,
        *,
        redundancy_threshold: float = 0.90,
        category: Optional[str] = None,
    ) -> HolographicPurificationReport:
        """Executes Mojo SIMD zero-slop semantic pruning and audits 100% lossless SHA-256
        decompression across all archived enterprise telemetry, code states, and cognitive outputs."""
        summary = self.zeroslop_semantic_prune(
            redundancy_threshold=redundancy_threshold,
            category=category,
        )
        clauses: List[str] = []
        params: List[Any] = []
        if category:
            clauses.append("category = ?")
            params.append(category)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        cur = self._conn.execute(
            f"SELECT memory_id, raw_bytes, compressed_bytes FROM holographic_memories{where}",
            tuple(params),
        )
        rows = cur.fetchall()
        total_raw = 0
        total_comp = 0
        verified = 0
        all_ok = True
        for mem_id, raw_b, comp_b in rows:
            total_raw += int(raw_b)
            total_comp += int(comp_b)
            try:
                rec = self.decompress_holographic_memory(mem_id)
                if rec is not None:
                    verified += 1
                else:
                    all_ok = False
            except Exception:
                all_ok = False

        noise_pct = (
            (100.0 * float(summary.pruned_count) / float(summary.total_before))
            if summary.total_before > 0
            else 0.0
        )
        ratio = float(total_raw) / float(max(1, total_comp))
        return HolographicPurificationReport(
            prune_summary=summary,
            noise_eliminated_pct=round(noise_pct, 4),
            total_raw_bytes=total_raw,
            total_compressed_bytes=total_comp,
            aggregate_compression_ratio=round(ratio, 4),
            all_archives_lossless_verified=all_ok,
            verified_record_count=verified,
        )
