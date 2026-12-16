#!/usr/bin/env python3
"""Abstract Base Adapter, Domain Models, Zero-Copy Apache Arrow/FlatBuffers IPC
Encoder, Wasm Component Sandbox Client (`hgb-wasm-kernel`), and Non-Blocking
Async HTTP Transport (`httpx` / `asyncio`) for Hagibis ERP Integration Suite.
"""

from __future__ import annotations

import array as py_array
import asyncio
import ctypes
import hashlib
import http.client
import json
import os
import sys
import tempfile
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

_REPO_ROOT = Path(__file__).resolve().parents[2]
_OTEL_SKILL = _REPO_ROOT / "skills" / "observability-otel"
for _p in (_REPO_ROOT, _OTEL_SKILL):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import arrow_flatbuffers_ipc as afb  # noqa: E402
from integrations.oss_office.arrow_mojo_ipc import (  # noqa: E402
    EMBED_DIM,
    deterministic_row_embedding,
)
from integrations.otel_sink_daemon import OtelSinkDaemon  # noqa: E402
from integrations.resilience import (  # noqa: E402
    normalize_timeout_secs,
    validate_external_target_url_or_path,
)
from integrations.security_sandbox_guard import (  # noqa: E402
    SandboxSecurityError,
    validate_outbound_url,
    validate_untrusted_payload,
)
from integrations.erp_suite.resilience_wrapper import (  # noqa: E402
    ErpReplayReport,
    ErpResilienceWrapper,
    QueuedErpOperation,
)

try:
    import httpx  # type: ignore
except ImportError:  # pragma: no cover - optional runtime dependency with non-blocking fallback
    httpx = None  # type: ignore


class ErpProvider(str, Enum):
    SAP_S4HANA = "sap_s4hana"
    ORACLE_NETSUITE = "oracle_netsuite"
    MS_DYNAMICS365 = "ms_dynamics365"
    ODOO = "odoo"
    ERPNEXT = "erpnext"


class ErpProtocol(str, Enum):
    SAP_ODATA_RFC = "sap_odata_rfc"
    NETSUITE_SUITETALK_RESTLET = "netsuite_suitetalk_restlet"
    DYNAMICS_DATAVERSE_ODATA = "dynamics_dataverse_odata"
    ODOO_JSONRPC_XMLRPC = "odoo_jsonrpc_xmlrpc"
    ERPNEXT_FRAPPE_REST = "erpnext_frappe_rest"


# ---------------------------------------------------------------------------
# Typed Exceptions
# ---------------------------------------------------------------------------


class ErpIntegrationError(Exception):
    """Base structured exception raised across all Hagibis ERP connectors."""

    def __init__(
        self,
        message: str,
        *,
        provider: str = "erp",
        operation: str = "unknown",
        status_code: Optional[int] = None,
        retryable: bool = False,
        traceparent: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.operation = operation
        self.status_code = status_code
        self.retryable = retryable
        self.traceparent = traceparent


class ErpTransportError(ErpIntegrationError):
    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("retryable", True)
        super().__init__(message, **kwargs)


class ErpRateLimitError(ErpTransportError):
    def __init__(self, message: str, retry_after_secs: float = 1.0, **kwargs: Any) -> None:
        kwargs.setdefault("status_code", 429)
        kwargs["retryable"] = True
        super().__init__(message, **kwargs)
        self.retry_after_secs = retry_after_secs


class ErpAuthError(ErpIntegrationError):
    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("status_code", 401)
        kwargs["retryable"] = False
        super().__init__(message, **kwargs)


class ErpValidationError(ErpIntegrationError):
    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("status_code", 422)
        kwargs["retryable"] = False
        super().__init__(message, **kwargs)


class ErpCircuitOpenError(ErpIntegrationError):
    def __init__(self, message: str, **kwargs: Any) -> None:
        kwargs.setdefault("retryable", True)
        super().__init__(message, **kwargs)


class ErpConflictPolicy(str, Enum):
    """Conflict resolution strategy for bidirectional ERP inventory synchronization."""

    LAST_WRITE_WINS = "last_write_wins"
    LOCAL_WINS = "local_wins"
    REMOTE_WINS = "remote_wins"
    FAIL_ON_CONFLICT = "fail_on_conflict"
    DELTA_MERGE = "delta_merge"


class ErpConflictError(ErpValidationError):
    """Raised when bidirectional ERP reconciliation detects unresolvable conflicts."""

    def __init__(
        self,
        message: str,
        *,
        conflicts: Optional[Sequence[Dict[str, Any]]] = None,
        **kwargs: Any,
    ) -> None:
        kwargs.setdefault("status_code", 409)
        super().__init__(message, **kwargs)
        self.conflicts: List[Dict[str, Any]] = list(conflicts or [])


# ---------------------------------------------------------------------------
# Standardized Enterprise Domain Models
# ---------------------------------------------------------------------------


@dataclass
class InventoryItem:
    sku: str
    warehouse: str
    quantity_on_hand: float
    unit_cost: float = 0.0
    currency: str = "USD"
    uom: str = "EA"
    updated_at: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sku": self.sku,
            "warehouse": self.warehouse,
            "quantity_on_hand": round(float(self.quantity_on_hand), 6),
            "unit_cost": round(float(self.unit_cost), 6),
            "currency": self.currency,
            "uom": self.uom,
            "updated_at": self.updated_at,
            "metadata": dict(self.metadata),
        }


@dataclass
class InvoiceLine:
    sku: str
    description: str
    quantity: float
    unit_price: float
    tax_rate: float = 0.0
    account_code: str = "4000"

    @property
    def line_total(self) -> float:
        base = float(self.quantity) * float(self.unit_price)
        return round(base * (1.0 + float(self.tax_rate)), 4)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sku": self.sku,
            "description": self.description,
            "quantity": round(float(self.quantity), 6),
            "unit_price": round(float(self.unit_price), 6),
            "tax_rate": round(float(self.tax_rate), 6),
            "account_code": self.account_code,
            "line_total": self.line_total,
        }


@dataclass
class InvoicePayload:
    invoice_id: str
    customer_id: str
    currency: str
    issue_date: str
    lines: List[InvoiceLine]
    due_date: str = ""
    company_code: str = "1000"
    idempotency_key: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    @property
    def total_amount(self) -> float:
        return round(sum(line.line_total for line in self.lines), 4)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "invoice_id": self.invoice_id,
            "customer_id": self.customer_id,
            "currency": self.currency,
            "issue_date": self.issue_date,
            "due_date": self.due_date,
            "company_code": self.company_code,
            "lines": [ln.to_dict() for ln in self.lines],
            "total_amount": self.total_amount,
            "metadata": dict(self.metadata),
        }


@dataclass
class LedgerEntry:
    entry_id: str
    account_code: str
    debit: float
    credit: float
    currency: str
    posting_date: str
    account_name: str = ""
    cost_center: str = ""
    reference: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entry_id": self.entry_id,
            "account_code": self.account_code,
            "account_name": self.account_name,
            "debit": round(float(self.debit), 4),
            "credit": round(float(self.credit), 4),
            "currency": self.currency,
            "posting_date": self.posting_date,
            "cost_center": self.cost_center,
            "reference": self.reference,
            "metadata": dict(self.metadata),
        }


@dataclass
class TransactionValidationResult:
    valid: bool
    transaction_id: str
    provider: str
    protocol: str
    balanced_debit_credit: bool
    total_debit: float
    total_credit: float
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    wasm_audit: Optional[Dict[str, Any]] = None
    traceparent: Optional[str] = None


@dataclass
class ErpArrowBatchPacket:
    provider: str
    operation: str
    num_rows: int
    embed_dim: int
    arrow_ipc_bytes: bytes
    flatbuf_hgbf_bytes: bytes
    mojo_accelerated: bool
    mojo_cosine_scores: List[float]
    mojo_flatbuf_sum_f32: float
    blake2b_digest: str


@dataclass
class SyncResult:
    provider: str
    protocol: str
    operation: str
    status: str
    entity_id: str
    idempotency_key: str
    traceparent: str
    circuit_state: str
    pid_output: float
    queued_offline: bool = False
    idempotent_replay: bool = False
    records_processed: int = 0
    arrow_packet: Optional[ErpArrowBatchPacket] = None
    wasm_audit: Optional[Dict[str, Any]] = None
    otel_event: Optional[Dict[str, Any]] = None
    raw_response: Dict[str, Any] = field(default_factory=dict)
    ledger_entries: List[LedgerEntry] = field(default_factory=list)


@dataclass
class ErpConflictResolution:
    sku: str
    warehouse: str
    policy: str
    winner: str  # "local" | "remote" | "merged" | "unresolved"
    reason: str
    local_item: Optional[InventoryItem]
    remote_item: Optional[InventoryItem]
    resolved_item: InventoryItem

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sku": self.sku,
            "warehouse": self.warehouse,
            "policy": self.policy,
            "winner": self.winner,
            "reason": self.reason,
            "resolved_item": self.resolved_item.to_dict(),
        }


@dataclass
class BidirectionalSyncReport:
    provider: str
    policy: str
    status: str
    pushed_count: int
    pulled_count: int
    conflict_count: int
    unresolved_conflicts: int
    unchanged_count: int
    queued_offline: bool = False
    resolutions: List[ErpConflictResolution] = field(default_factory=list)
    pulled_items: List[InventoryItem] = field(default_factory=list)
    merged_items: List[InventoryItem] = field(default_factory=list)
    outbound_result: Optional[SyncResult] = None
    arrow_packet: Optional[ErpArrowBatchPacket] = None
    error: Optional[str] = None


def _parse_iso_timestamp_ms(ts: str) -> int:
    raw = str(ts or "").strip()
    if not raw:
        return 0
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
            try:
                dt = datetime.strptime(raw, fmt)
                break
            except ValueError:
                continue
        else:
            return 0
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000.0)


def _inventory_items_equal(a: InventoryItem, b: InventoryItem) -> bool:
    return (
        abs(float(a.quantity_on_hand) - float(b.quantity_on_hand)) <= 1e-6
        and abs(float(a.unit_cost) - float(b.unit_cost)) <= 1e-6
        and a.currency == b.currency
        and a.uom == b.uom
    )


def resolve_erp_conflict(
    local: InventoryItem,
    remote: InventoryItem,
    *,
    policy: ErpConflictPolicy = ErpConflictPolicy.LAST_WRITE_WINS,
    baseline: Optional[InventoryItem] = None,
) -> Tuple[str, InventoryItem, str]:
    """Deterministically resolves a local vs. remote `InventoryItem` divergence."""
    if policy == ErpConflictPolicy.FAIL_ON_CONFLICT:
        return "unresolved", remote, "policy=fail_on_conflict"
    if policy == ErpConflictPolicy.LOCAL_WINS:
        return "local", local, "policy=local_wins"
    if policy == ErpConflictPolicy.REMOTE_WINS:
        return "remote", remote, "policy=remote_wins"

    local_ms = _parse_iso_timestamp_ms(local.updated_at)
    remote_ms = _parse_iso_timestamp_ms(remote.updated_at)

    if policy == ErpConflictPolicy.DELTA_MERGE:
        base_qty: Optional[float] = None
        if baseline is not None:
            base_qty = float(baseline.quantity_on_hand)
        elif "baseline_quantity" in local.metadata:
            base_qty = float(local.metadata["baseline_quantity"])
        elif "baseline_quantity" in remote.metadata:
            base_qty = float(remote.metadata["baseline_quantity"])

        if base_qty is not None:
            delta_local = float(local.quantity_on_hand) - base_qty
            delta_remote = float(remote.quantity_on_hand) - base_qty
            merged_qty = max(0.0, round(base_qty + delta_local + delta_remote, 6))
            newer = local if local_ms > remote_ms else remote
            merged = InventoryItem(
                sku=local.sku,
                warehouse=local.warehouse,
                quantity_on_hand=merged_qty,
                unit_cost=newer.unit_cost,
                currency=newer.currency,
                uom=newer.uom,
                updated_at=newer.updated_at or local.updated_at or remote.updated_at,
                metadata={
                    **remote.metadata,
                    **local.metadata,
                    "conflict_policy": "delta_merge",
                    "baseline_quantity": base_qty,
                },
            )
            return "merged", merged, f"delta_merge(base={base_qty},local_d={delta_local},remote_d={delta_remote})"

    if local_ms != remote_ms:
        if local_ms > remote_ms:
            return "local", local, f"lww_timestamp({local.updated_at} > {remote.updated_at})"
        return "remote", remote, f"lww_timestamp({remote.updated_at} >= {local.updated_at})"

    local_ver = int(local.metadata.get("version", 0) or 0)
    remote_ver = int(remote.metadata.get("version", 0) or 0)
    if local_ver != remote_ver:
        if local_ver > remote_ver:
            return "local", local, f"lww_version({local_ver} > {remote_ver})"
        return "remote", remote, f"lww_version({remote_ver} > {local_ver})"
    return "remote", remote, "lww_tie_remote_authority"


@dataclass
class ErpConnectorConfig:
    provider: ErpProvider
    base_url: str
    protocol_mode: str = "default"
    tenant_id: str = "default"
    company_code: str = "1000"
    timeout_secs: float = 10.0
    verify_tls: bool = True
    allow_private_loopback: bool = True
    credentials: Dict[str, Any] = field(default_factory=dict)
    extra: Dict[str, Any] = field(default_factory=dict)
    state_dir: Optional[Path] = None
    wasm_lib_path: Optional[Path] = None


# ---------------------------------------------------------------------------
# Zero-Copy Apache Arrow & HGBF FlatBuffers Batch Encoder
# ---------------------------------------------------------------------------


class ErpArrowBatchEncoder:
    """Encodes bulk ERP inventory & GL records into Apache Arrow IPC + HGBF FlatBuffers
    buffers over POSIX `MAP_SHARED` `mmap` verified by `libhgb_mojo_arrow_ipc.so`."""

    def __init__(self, mojo_lib_path: Optional[str] = None) -> None:
        self.mojo_bridge: Optional[afb.MojoArrowIpcBridge] = None
        try:
            self.mojo_bridge = afb.MojoArrowIpcBridge(lib_path=mojo_lib_path)
        except Exception:  # noqa: BLE001
            self.mojo_bridge = None

    def encode_records(
        self,
        provider: str,
        operation: str,
        rows_json: Sequence[str],
        query_text: Optional[str] = None,
        shm_dir: Optional[Path] = None,
    ) -> ErpArrowBatchPacket:
        rows = list(rows_json) or ["{}"]
        num_rows = len(rows)
        row_indices = list(range(num_rows))
        flat_embeds: List[float] = []
        for row_s in rows:
            flat_embeds.extend(deterministic_row_embedding(row_s, EMBED_DIM))

        fields = [
            afb.ArrowIpcFieldSpec(name="row_index", kind="u32", nullable=False),
            afb.ArrowIpcFieldSpec(name="erp_record_json", kind="utf8", nullable=False),
            afb.ArrowIpcFieldSpec(
                name="embedding_f32",
                kind="fixed_list_f32",
                list_size=EMBED_DIM,
                nullable=False,
            ),
        ]
        arrow_ipc_bytes = afb.build_arrow_ipc_stream(fields, [row_indices, rows, flat_embeds], num_rows)
        env = afb.AstVectorEnvelope(
            symbol_name=f"erp:{provider}:{operation}",
            file_path=f"{provider}/{operation}.arrow",
            dim=EMBED_DIM,
            num_vectors=num_rows,
            vectors=flat_embeds,
        )
        flatbuf_hgbf_bytes = afb.build_ast_vector_envelope(env)

        decoded_fields, decoded_batches = afb.parse_arrow_ipc_stream_metadata(arrow_ipc_bytes)
        if len(decoded_fields) != 3 or decoded_batches[0].num_rows != num_rows:
            raise ErpValidationError("Arrow IPC verification failed on ERP batch")
        afb.verify_and_read_ast_vector_envelope(flatbuf_hgbf_bytes)

        cosine_scores: List[float] = []
        flatbuf_sum = float(sum(flat_embeds))
        mojo_used = False

        if self.mojo_bridge is not None:
            q_vec = deterministic_row_embedding(query_text or rows[0], EMBED_DIM)
            base_dir = Path(shm_dir) if shm_dir else Path(tempfile.gettempdir())
            base_dir.mkdir(parents=True, exist_ok=True)
            shm_file = base_dir / f"hgb_erp_arrow_{os.getpid()}.mmap"
            need_bytes = max(
                65_536,
                afb.align_up(len(arrow_ipc_bytes) + len(flatbuf_hgbf_bytes) + 4096, 4096),
            )
            try:
                with afb.PosixMmapArrowIpcRegion(shm_file, need_bytes, create=True) as region:
                    q_off = 0
                    keys_off = afb.align_up(len(q_vec) * 4, 64)
                    fb_off = afb.align_up(keys_off + len(flat_embeds) * 4, 64)
                    region.write_bytes_at(q_off, py_array.array("f", q_vec).tobytes())
                    region.write_bytes_at(keys_off, py_array.array("f", flat_embeds).tobytes())
                    region.write_bytes_at(fb_off, flatbuf_hgbf_bytes)

                    q_arrow = afb.ArrowArray()
                    k_arrow = afb.ArrowArray()
                    q_bufs = (afb.ctypes.c_void_p * 2)(0, region.base_address(q_off))
                    k_bufs = (afb.ctypes.c_void_p * 2)(0, region.base_address(keys_off))
                    q_arrow.length, q_arrow.n_buffers, q_arrow.buffers = len(q_vec), 2, q_bufs
                    k_arrow.length, k_arrow.n_buffers, k_arrow.buffers = len(flat_embeds), 2, k_bufs

                    cosine_scores = self.mojo_bridge.arrow_cosine_batch(
                        q_arrow, k_arrow, num_rows, EMBED_DIM
                    )
                    _, flatbuf_sum = self.mojo_bridge.flatbuf_verify_and_sum_f32_mmap(
                        region.mm, offset=fb_off, length=len(flatbuf_hgbf_bytes)
                    )
                    mojo_used = True
            finally:
                try:
                    shm_file.unlink(missing_ok=True)
                except OSError:
                    pass

        digest = hashlib.blake2b(arrow_ipc_bytes + flatbuf_hgbf_bytes, digest_size=32).hexdigest()
        return ErpArrowBatchPacket(
            provider=provider,
            operation=operation,
            num_rows=num_rows,
            embed_dim=EMBED_DIM,
            arrow_ipc_bytes=arrow_ipc_bytes,
            flatbuf_hgbf_bytes=flatbuf_hgbf_bytes,
            mojo_accelerated=mojo_used,
            mojo_cosine_scores=cosine_scores,
            mojo_flatbuf_sum_f32=float(flatbuf_sum),
            blake2b_digest=f"blake2b:{digest}",
        )


# ---------------------------------------------------------------------------
# WASI 0.2 / `hgb-wasm-kernel` Isolated ERP Protocol Connector Bridge
# ---------------------------------------------------------------------------


class WasmErpConnectorRuntime:
    """Invokes `crates/hgb-wasm-kernel` (`libhgb_wasm_kernel.so`) Wasmtime sandbox
    and enforces SSRF/WIT protocol isolation for each ERP connector component."""

    def __init__(self, explicit_lib_path: Optional[Path] = None) -> None:
        self._lib: Optional[ctypes.CDLL] = None
        self.library_path: Optional[str] = None
        candidates: List[Path] = []
        if explicit_lib_path is not None:
            candidates.append(Path(explicit_lib_path))
        candidates.extend(
            [
                Path.home() / ".local" / "lib" / "libhgb_wasm_kernel.so",
                Path("/var/tmp/hagibis-lexar-target/release/libhgb_wasm_kernel.so"),
                Path("/var/tmp/hagibis-lexar-target/debug/libhgb_wasm_kernel.so"),
                _REPO_ROOT / "target" / "release" / "libhgb_wasm_kernel.so",
                _REPO_ROOT / "target" / "debug" / "libhgb_wasm_kernel.so",
            ]
        )
        for cand in candidates:
            if cand.is_file():
                try:
                    lib = ctypes.CDLL(str(cand))
                    lib.hgb_wasm_erp_validate_wit.restype = ctypes.c_void_p
                    lib.hgb_wasm_erp_free_string.argtypes = [ctypes.c_void_p]
                    lib.hgb_wasm_erp_free_string.restype = None
                    lib.hgb_wasm_erp_execute_codec.argtypes = [
                        ctypes.c_char_p,
                        ctypes.c_char_p,
                        ctypes.c_uint16,
                        ctypes.c_int,
                        ctypes.c_char_p,
                        ctypes.c_uint16,
                        ctypes.POINTER(ctypes.c_uint8),
                        ctypes.c_size_t,
                    ]
                    lib.hgb_wasm_erp_execute_codec.restype = ctypes.c_void_p
                    self._lib = lib
                    self.library_path = str(cand)
                    break
                except (OSError, AttributeError):
                    continue

    @property
    def is_native_wasmtime(self) -> bool:
        return self._lib is not None

    def _take_c_json(self, ptr: int) -> Dict[str, Any]:
        assert self._lib is not None
        try:
            raw = ctypes.cast(ptr, ctypes.c_char_p).value or b"{}"
            return json.loads(raw.decode("utf-8"))
        finally:
            self._lib.hgb_wasm_erp_free_string(ptr)

    def validate_wit(self) -> Dict[str, Any]:
        if self._lib is not None:
            ptr = self._lib.hgb_wasm_erp_validate_wit()
            return self._take_c_json(ptr)
        wit_path = _REPO_ROOT / "wit" / "erp-protocol-connectors.wit"
        text = wit_path.read_text(encoding="utf-8") if wit_path.is_file() else ""
        return {
            "ok": "hagibis:erp-connectors@0.2.0" in text,
            "package_name": "hagibis:erp-connectors@0.2.0",
            "world_name": "erp-connector-runtime",
            "interfaces": ["erp-arrow-ipc", "erp-governor-telemetry", "erp-protocol-codec"],
        }

    def execute_codec(
        self,
        provider: str,
        allowed_url: str,
        target_url: str,
        payload_bytes: bytes,
        allow_private_loopback: bool = True,
    ) -> Dict[str, Any]:
        allowed_p = urlparse(allowed_url)
        target_p = urlparse(target_url)
        a_host = allowed_p.hostname or "localhost"
        a_port = allowed_p.port or (443 if allowed_p.scheme == "https" else 80)
        t_host = target_p.hostname or a_host
        t_port = target_p.port or (443 if target_p.scheme == "https" else 80)

        if self._lib is not None:
            buf_t = ctypes.c_uint8 * max(1, len(payload_bytes))
            buf = buf_t(*payload_bytes) if payload_bytes else buf_t(0)
            ptr = self._lib.hgb_wasm_erp_execute_codec(
                provider.encode("utf-8"),
                a_host.encode("utf-8"),
                int(a_port),
                1 if allow_private_loopback else 0,
                t_host.encode("utf-8"),
                int(t_port),
                buf,
                len(payload_bytes),
            )
            res = self._take_c_json(ptr)
            if not res.get("ok"):
                raise ErpValidationError(f"Wasm sandbox error for {provider}: {res.get('error')}")
            rep = res["report"]
            rep["sandbox_tier"] = "wasmtime_component_sandbox"
            if not rep.get("ssrf_allowed", False):
                raise ErpValidationError(
                    f"Wasm SSRF sandbox blocked endpoint {t_host}:{t_port} for {provider}"
                )
            return rep

        # Pure-Python parity fallback with DNS-resolving IMDS/host SSRF guard
        try:
            return validate_untrusted_payload(
                provider,
                payload_bytes,
                allowed_url=allowed_url,
                target_url=target_url,
                allow_private_loopback=allow_private_loopback,
            )
        except SandboxSecurityError as exc:
            raise ErpValidationError(str(exc)) from exc


# ---------------------------------------------------------------------------
# Asynchronous Non-Blocking HTTP Client (`httpx.AsyncClient` + stdlib fallback)
# ---------------------------------------------------------------------------

AsyncTransportCallable = Callable[
    [str, str, Dict[str, str], Optional[bytes]],
    Awaitable[Tuple[int, Dict[str, str], bytes]],
]


class AsyncErpHttpClient:
    """Asynchronous HTTP client using `httpx.AsyncClient` when available, with non-blocking
    `asyncio.to_thread` keep-alive fallback or injectable async transport for deterministic testing."""

    def __init__(
        self,
        base_url: str,
        timeout_secs: float = 10.0,
        verify_tls: bool = True,
        async_transport: Optional[AsyncTransportCallable] = None,
    ) -> None:
        clean_base = (base_url or "").strip().rstrip("/")
        ok_base, base_reason = validate_external_target_url_or_path(clean_base, strict=True)
        if not ok_base:
            raise ValueError(f"Unsafe ERP base_url rejected ({base_reason}): {base_url!r}")
        self.base_url = clean_base
        self.timeout_secs = normalize_timeout_secs(timeout_secs, default=10.0)
        self.verify_tls = bool(verify_tls)
        self._custom_transport = async_transport
        self._cookies: Dict[str, str] = {}
        self._httpx_client: Optional[Any] = None

    async def _ensure_httpx_client(self) -> Optional[Any]:
        if httpx is None or self._custom_transport is not None:
            return None
        if self._httpx_client is None:
            self._httpx_client = httpx.AsyncClient(
                base_url=self.base_url,
                timeout=self.timeout_secs,
                verify=self.verify_tls,
            )
        return self._httpx_client

    def _sync_http_request(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: Optional[bytes],
    ) -> Tuple[int, Dict[str, str], bytes]:
        parsed = urlparse(url)
        scheme = parsed.scheme or "http"
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if scheme == "https" else 80)
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        conn = (
            http.client.HTTPSConnection(host, port, timeout=self.timeout_secs)
            if scheme == "https"
            else http.client.HTTPConnection(host, port, timeout=self.timeout_secs)
        )
        try:
            req_hdrs = dict(headers)
            if body is not None:
                req_hdrs["Content-Length"] = str(len(body))
            conn.request(method.upper(), path, body=body, headers=req_hdrs)
            resp = conn.getresponse()
            raw = resp.read()
            resp_hdrs = {k.lower(): v for k, v in resp.getheaders()}
            return resp.status, resp_hdrs, raw
        finally:
            conn.close()

    async def request(
        self,
        method: str,
        path_or_url: str,
        *,
        headers: Optional[Dict[str, str]] = None,
        json_body: Optional[Any] = None,
        raw_body: Optional[bytes] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        url = (
            path_or_url
            if path_or_url.startswith(("http://", "https://"))
            else f"{self.base_url}/{path_or_url.lstrip('/')}"
        )
        ok_url, url_reason = validate_external_target_url_or_path(url, strict=True)
        if not ok_url:
            raise SandboxSecurityError(f"Blocked unsafe ERP target URL ({url_reason}): {url!r}")
        req_headers = {"Accept": "application/json", **(headers or {})}
        for hk, hv in req_headers.items():
            if any(c in str(hk) or c in str(hv) for c in "\r\n\x00"):
                raise SandboxSecurityError("Rejected CR/LF control byte in ERP request header")
        if self._cookies and "Cookie" not in req_headers:
            req_headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in self._cookies.items())

        body_bytes = raw_body
        if json_body is not None and body_bytes is None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            req_headers.setdefault("Content-Type", "application/json")

        if self._custom_transport is not None:
            status, resp_hdrs, data = await self._custom_transport(method.upper(), url, req_headers, body_bytes)
        else:
            client = await self._ensure_httpx_client()
            if client is not None:
                rel_or_abs = path_or_url if path_or_url.startswith(("http://", "https://")) else f"/{path_or_url.lstrip('/')}"
                resp = await client.request(method.upper(), rel_or_abs, headers=req_headers, content=body_bytes)
                status = resp.status_code
                resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                data = resp.content
            else:
                status, resp_hdrs, data = await asyncio.to_thread(
                    self._sync_http_request, method, url, req_headers, body_bytes
                )

        set_cookie = resp_hdrs.get("set-cookie")
        if set_cookie:
            for item in set_cookie.split(","):
                kv = item.split(";", 1)[0].strip()
                if "=" in kv:
                    k, v = kv.split("=", 1)
                    self._cookies[k.strip()] = v.strip()

        return status, resp_hdrs, data

    async def request_json(
        self,
        method: str,
        path_or_url: str,
        *,
        provider: str,
        operation: str,
        traceparent: Optional[str] = None,
        headers: Optional[Dict[str, str]] = None,
        json_body: Optional[Any] = None,
        raw_body: Optional[bytes] = None,
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        hdrs = dict(headers or {})
        if traceparent:
            hdrs.setdefault("traceparent", traceparent)
        try:
            status, resp_hdrs, data = await self.request(
                method, path_or_url, headers=hdrs, json_body=json_body, raw_body=raw_body
            )
        except ErpIntegrationError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise ErpTransportError(
                f"{provider} {operation} network failure: {exc}",
                provider=provider,
                operation=operation,
                traceparent=traceparent,
            ) from exc

        if status == 429:
            raw_ra = resp_hdrs.get("retry-after", "1.0")
            try:
                retry_after = max(0.05, min(30.0, float(raw_ra)))
            except (TypeError, ValueError):
                retry_after = 1.0
            raise ErpRateLimitError(
                f"{provider} rate limit hit (HTTP 429)",
                retry_after_secs=retry_after,
                provider=provider,
                operation=operation,
                status_code=429,
                traceparent=traceparent,
            )
        if status in (401, 403):
            raise ErpAuthError(
                f"{provider} authentication/authorization failed (HTTP {status})",
                provider=provider,
                operation=operation,
                status_code=status,
                traceparent=traceparent,
            )
        if status == 422:
            raise ErpValidationError(
                f"{provider} rejected payload (HTTP 422): {data.decode('utf-8', errors='replace')}",
                provider=provider,
                operation=operation,
                status_code=422,
                traceparent=traceparent,
            )
        if status >= 500 or status == 408:
            raise ErpTransportError(
                f"{provider} upstream HTTP {status}: {data.decode('utf-8', errors='replace')}",
                provider=provider,
                operation=operation,
                status_code=status,
                traceparent=traceparent,
            )
        if status >= 400:
            raise ErpValidationError(
                f"{provider} client error HTTP {status}: {data.decode('utf-8', errors='replace')}",
                provider=provider,
                operation=operation,
                status_code=status,
                traceparent=traceparent,
            )

        if not data:
            return status, resp_hdrs, {}
        text = data.decode("utf-8", errors="replace").strip()
        if text.startswith("{") or text.startswith("["):
            parsed = json.loads(text)
            return status, resp_hdrs, parsed if isinstance(parsed, dict) else {"items": parsed}
        return status, resp_hdrs, {"raw_text": text}

    async def aclose(self) -> None:
        if self._httpx_client is not None:
            await self._httpx_client.aclose()
            self._httpx_client = None


# ---------------------------------------------------------------------------
# Abstract Base Adapter for All Unified ERP Connectors
# ---------------------------------------------------------------------------


class BaseErpAdapter(ABC):
    """Abstract base class defining the unified asynchronous contract across SAP S/4HANA,
    Oracle NetSuite, Microsoft Dynamics 365, Odoo, and ERPNext."""

    provider: ErpProvider
    protocol: ErpProtocol

    def __init__(
        self,
        config: ErpConnectorConfig,
        *,
        otel_daemon: Optional[OtelSinkDaemon] = None,
        resilience: Optional[ErpResilienceWrapper] = None,
        wasm_runtime: Optional[WasmErpConnectorRuntime] = None,
        arrow_encoder: Optional[ErpArrowBatchEncoder] = None,
        async_transport: Optional[AsyncTransportCallable] = None,
    ) -> None:
        self.config = config
        state_dir = Path(config.state_dir) if config.state_dir else Path(tempfile.gettempdir()) / "hgb_erp_suite" / config.provider.value
        self.state_dir = state_dir
        self.http = AsyncErpHttpClient(
            config.base_url,
            timeout_secs=config.timeout_secs,
            verify_tls=config.verify_tls,
            async_transport=async_transport,
        )
        self.wasm_runtime = wasm_runtime or WasmErpConnectorRuntime(config.wasm_lib_path)
        self.arrow_encoder = arrow_encoder or ErpArrowBatchEncoder()
        # Zero-config token hydration when explicit connector credentials omit bearer_token/api_key
        from integrations.enterprise_bus import get_default_token_manager

        bundle = get_default_token_manager().resolve(
            config.provider.value,
            explicit_bearer=str(config.credentials.get("bearer_token") or "") or None,
            explicit_api_key=str(config.credentials.get("api_key") or "") or None,
        )
        if not config.credentials.get("bearer_token") and bundle.bearer_token:
            config.credentials["bearer_token"] = bundle.bearer_token
        if not config.credentials.get("api_key") and bundle.api_key:
            config.credentials["api_key"] = bundle.api_key
        self.resilience = resilience or ErpResilienceWrapper(
            provider=config.provider.value,
            protocol=self.protocol.value,
            state_dir=self.state_dir,
            otel_daemon=otel_daemon,
        )

    def _run_wasm_protocol_guard(
        self,
        wire_payload: bytes,
        target_url: Optional[str] = None,
    ) -> Dict[str, Any]:
        return self.wasm_runtime.execute_codec(
            provider=self.config.provider.value,
            allowed_url=self.config.base_url,
            target_url=target_url or self.config.base_url,
            payload_bytes=wire_payload,
            allow_private_loopback=self.config.allow_private_loopback,
        )

    def _encode_arrow_inventory(self, items: Sequence[InventoryItem]) -> ErpArrowBatchPacket:
        rows = [json.dumps(it.to_dict(), sort_keys=True) for it in items]
        return self.arrow_encoder.encode_records(
            self.config.provider.value,
            "sync_inventory",
            rows,
            shm_dir=self.state_dir / "arrow_shm",
        )

    def _encode_arrow_ledger(self, entries: Sequence[LedgerEntry]) -> ErpArrowBatchPacket:
        rows = [json.dumps(e.to_dict(), sort_keys=True) for e in entries]
        return self.arrow_encoder.encode_records(
            self.config.provider.value,
            "fetch_ledger",
            rows,
            shm_dir=self.state_dir / "arrow_shm",
        )

    @staticmethod
    def check_balanced_entries(entries: Sequence[LedgerEntry], tolerance: float = 0.01) -> Tuple[bool, float, float]:
        debit = round(sum(float(e.debit) for e in entries), 4)
        credit = round(sum(float(e.credit) for e in entries), 4)
        return abs(debit - credit) <= tolerance, debit, credit

    async def _validate_with_balance_and_remote(
        self,
        transaction_id: str,
        payload: Dict[str, Any],
        remote_call: Callable[[str], Awaitable[Dict[str, Any]]],
        *,
        account_keys: Tuple[str, ...] = ("account_code",),
        date_key: str = "posting_date",
        extra_errors: Optional[List[str]] = None,
    ) -> TransactionValidationResult:
        """Shared transaction preflight validating double-entry balance, Wasm SSRF, and remote endpoint."""
        raw_lines = payload.get("lines", [])
        entries = [
            LedgerEntry(
                entry_id=f"{transaction_id}-{idx}",
                account_code=next(
                    (str(ln[k]) for k in account_keys if k in ln and ln[k]),
                    "4000",
                ),
                debit=float(ln.get("debit", 0.0)),
                credit=float(ln.get("credit", 0.0)),
                currency=str(payload.get("currency", "USD")),
                posting_date=str(payload.get(date_key, "")),
            )
            for idx, ln in enumerate(raw_lines)
        ]
        balanced, total_dr, total_cr = self.check_balanced_entries(entries)
        errors: List[str] = list(extra_errors or [])
        if not raw_lines:
            errors.append(f"{self.config.provider.value} transaction requires non-empty lines")
        if not balanced:
            errors.append(f"Unbalanced GL lines (debit={total_dr}, credit={total_cr})")

        wasm_audit = await asyncio.to_thread(
            self._run_wasm_protocol_guard,
            json.dumps(payload, sort_keys=True, default=str).encode("utf-8"),
        )
        tp: Optional[str] = None
        if not errors:
            outcome = await self.resilience.execute(
                "validate_transaction",
                transaction_id,
                payload,
                remote_call,
                idempotent_write=False,
                queue_on_failure=False,
                wasm_sandbox_tier=wasm_audit.get("sandbox_tier", "wasmtime_component_sandbox"),
            )
            tp = outcome.traceparent
            if not outcome.ok:
                errors.append(outcome.error or f"{self.config.provider.value} remote validation failed")

        return TransactionValidationResult(
            valid=len(errors) == 0,
            transaction_id=transaction_id,
            provider=self.config.provider.value,
            protocol=self.protocol.value,
            balanced_debit_credit=balanced,
            total_debit=total_dr,
            total_credit=total_cr,
            errors=errors,
            wasm_audit=wasm_audit,
            traceparent=tp,
        )

    async def _execute_guarded(
        self,
        operation: str,
        entity_id: str,
        canonical_payload: Dict[str, Any],
        wire_call: Callable[[str], Awaitable[Dict[str, Any]]],
        *,
        explicit_idempotency_key: Optional[str] = None,
        idempotent_write: bool = True,
        queue_on_failure: bool = True,
        arrow_packet: Optional[ErpArrowBatchPacket] = None,
        ledger_extractor: Optional[Callable[[Dict[str, Any]], List[LedgerEntry]]] = None,
        target_url: Optional[str] = None,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
    ) -> SyncResult:
        wire_bytes = json.dumps(canonical_payload, sort_keys=True, default=str).encode("utf-8")
        wasm_audit = await asyncio.to_thread(self._run_wasm_protocol_guard, wire_bytes, target_url)
        arrow_rows = arrow_packet.num_rows if arrow_packet is not None else 0
        extracted_entries: List[LedgerEntry] = []
        encoded_post_packet: Optional[ErpArrowBatchPacket] = None

        def _extract_rows(resp: Dict[str, Any]) -> int:
            nonlocal extracted_entries, encoded_post_packet
            if ledger_extractor is not None:
                extracted_entries = ledger_extractor(resp)
                if extracted_entries:
                    encoded_post_packet = self._encode_arrow_ledger(extracted_entries)
                    return encoded_post_packet.num_rows
                return 0
            return arrow_rows

        outcome = await self.resilience.execute(
            operation=operation,
            entity_id=entity_id,
            canonical_payload=canonical_payload,
            coro_factory=wire_call,
            explicit_idempotency_key=explicit_idempotency_key,
            idempotent_write=idempotent_write,
            queue_on_failure=queue_on_failure,
            wasm_sandbox_tier=wasm_audit.get("sandbox_tier", "wasmtime_component_sandbox"),
            arrow_rows=arrow_rows,
            arrow_rows_extractor=_extract_rows if ledger_extractor is not None else None,
            mem_used_pct=mem_used_pct,
            cpu_load_pct=cpu_load_pct,
        )
        final_arrow = encoded_post_packet if encoded_post_packet is not None else arrow_packet
        final_rows = final_arrow.num_rows if final_arrow is not None else 1
        status_label = (
            "queued_offline"
            if outcome.queued_offline
            else ("replayed_idempotent" if outcome.idempotent_replay else ("ok" if outcome.ok else "failed"))
        )
        raw_resp = outcome.result if isinstance(outcome.result, dict) else {"value": outcome.result}
        return SyncResult(
            provider=self.config.provider.value,
            protocol=self.protocol.value,
            operation=operation,
            status=status_label,
            entity_id=entity_id,
            idempotency_key=outcome.idempotency_key,
            traceparent=outcome.traceparent,
            circuit_state=outcome.circuit_state,
            pid_output=outcome.pid_output,
            queued_offline=outcome.queued_offline,
            idempotent_replay=outcome.idempotent_replay,
            records_processed=final_rows,
            arrow_packet=final_arrow,
            wasm_audit=wasm_audit,
            otel_event=outcome.otel_event,
            raw_response=raw_resp,
            ledger_entries=extracted_entries,
        )

    @abstractmethod
    async def sync_inventory(
        self,
        items: Sequence[InventoryItem],
        *,
        idempotency_key: Optional[str] = None,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
    ) -> SyncResult:
        """Synchronizes bulk inventory quantities/costs into the target ERP using Arrow IPC."""

    @abstractmethod
    async def post_invoice(
        self,
        invoice: InvoicePayload,
        *,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
    ) -> SyncResult:
        """Creates/posts a sales or AP invoice idempotently with offline fallback queueing."""

    @abstractmethod
    async def fetch_ledger(
        self,
        start_date: str,
        end_date: str,
        account_code: Optional[str] = None,
        *,
        limit: int = 500,
    ) -> SyncResult:
        """Queries general ledger entries and packages results into Arrow IPC + HGBF FlatBuffers."""

    @abstractmethod
    async def validate_transaction(
        self,
        transaction_id: str,
        payload: Dict[str, Any],
    ) -> TransactionValidationResult:
        """Performs preflight accounting, schema, Wasm SSRF, and remote validation checks."""

    async def _dispatch_queued_operation(self, op: QueuedErpOperation) -> Dict[str, Any]:
        """Replays an offline queued mutation payload directly through the concrete adapter."""
        if op.operation == "sync_inventory":
            items = [
                InventoryItem(
                    sku=row["sku"],
                    warehouse=row["warehouse"],
                    quantity_on_hand=row["quantity_on_hand"],
                    unit_cost=row.get("unit_cost", 0.0),
                    currency=row.get("currency", "USD"),
                    uom=row.get("uom", "EA"),
                    updated_at=row.get("updated_at", ""),
                    metadata=row.get("metadata", {}),
                )
                for row in op.payload.get("items", [])
            ]
            res = await self.sync_inventory(items, idempotency_key=op.idempotency_key)
            if res.status == "failed" or res.queued_offline:
                raise ErpTransportError(res.raw_response.get("error", "Replay sync_inventory failed"))
            return res.raw_response
        if op.operation == "post_invoice":
            raw_inv = op.payload
            lines = [
                InvoiceLine(
                    sku=ln["sku"],
                    description=ln.get("description", ""),
                    quantity=ln["quantity"],
                    unit_price=ln["unit_price"],
                    tax_rate=ln.get("tax_rate", 0.0),
                    account_code=ln.get("account_code", "4000"),
                )
                for ln in raw_inv.get("lines", [])
            ]
            inv = InvoicePayload(
                invoice_id=raw_inv["invoice_id"],
                customer_id=raw_inv["customer_id"],
                currency=raw_inv["currency"],
                issue_date=raw_inv["issue_date"],
                lines=lines,
                due_date=raw_inv.get("due_date", ""),
                company_code=raw_inv.get("company_code", "1000"),
                idempotency_key=op.idempotency_key,
                metadata=raw_inv.get("metadata", {}),
            )
            res = await self.post_invoice(inv)
            if res.status == "failed" or res.queued_offline:
                raise ErpTransportError(res.raw_response.get("error", "Replay post_invoice failed"))
            return res.raw_response
        raise ErpValidationError(f"Unsupported queued operation replay: {op.operation}")

    async def replay_offline_queue(self, max_batch: int = 32) -> ErpReplayReport:
        """Drains pending offline mutations from `hgb-storage` WAL queue once ERP recovers."""
        return await self.resilience.replay_offline_queue(
            self._dispatch_queued_operation, max_batch=max_batch
        )

    @staticmethod
    def _extract_inventory_rows(resp: Dict[str, Any]) -> List[Dict[str, Any]]:
        if isinstance(resp.get("d"), dict) and isinstance(resp["d"].get("results"), list):
            return [r for r in resp["d"]["results"] if isinstance(r, dict)]
        for key in ("value", "items", "data", "result", "STOCK_ITEMS"):
            val = resp.get(key)
            if isinstance(val, list):
                return [r for r in val if isinstance(r, dict)]
        return []

    async def _execute_pull_inventory(
        self,
        entity_id: str,
        wire_call: Callable[[str], Awaitable[Dict[str, Any]]],
        row_mapper: Callable[[Dict[str, Any]], InventoryItem],
    ) -> List[InventoryItem]:
        wire_bytes = json.dumps({"op": "pull_inventory_records", "entity": entity_id}, sort_keys=True).encode("utf-8")
        wasm_audit = await asyncio.to_thread(self._run_wasm_protocol_guard, wire_bytes, None)
        outcome = await self.resilience.execute(
            operation="pull_inventory_records",
            entity_id=entity_id,
            canonical_payload={"entity": entity_id, "provider": self.config.provider.value},
            coro_factory=wire_call,
            idempotent_write=False,
            queue_on_failure=False,
            wasm_sandbox_tier=wasm_audit.get("sandbox_tier", "wasmtime_component_sandbox"),
            arrow_rows=0,
        )
        if not outcome.ok:
            msg = outcome.error or f"{self.config.provider.value} pull_inventory_records failed"
            if "401" in msg or "403" in msg or "Auth" in msg:
                raise ErpAuthError(msg, provider=self.config.provider.value, operation="pull_inventory_records")
            raise ErpTransportError(msg, provider=self.config.provider.value, operation="pull_inventory_records")
        raw = outcome.result if isinstance(outcome.result, dict) else {"result": outcome.result}
        return [row_mapper(r) for r in self._extract_inventory_rows(raw)]

    async def pull_inventory_records(
        self,
        warehouse: Optional[str] = None,
        *,
        limit: int = 500,
    ) -> List[InventoryItem]:
        """Fetches remote ERP inventory snapshots for bidirectional reconciliation."""
        return []

    async def sync_bidirectional_inventory(
        self,
        local_items: Sequence[InventoryItem],
        *,
        warehouse: Optional[str] = None,
        conflict_policy: ErpConflictPolicy = ErpConflictPolicy.LAST_WRITE_WINS,
        baseline_items: Optional[Sequence[InventoryItem]] = None,
        raise_on_conflict: bool = False,
        limit: int = 500,
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
    ) -> BidirectionalSyncReport:
        """Performs two-way inventory sync with deterministic conflict resolution & offline fallback."""
        local_list = list(local_items)
        try:
            remote_items = await self.pull_inventory_records(warehouse=warehouse, limit=limit)
        except ErpIntegrationError as exc:
            if not exc.retryable or not local_list:
                raise
            outbound = await self.sync_inventory(
                local_list,
                mem_used_pct=mem_used_pct,
                cpu_load_pct=cpu_load_pct,
            )
            return BidirectionalSyncReport(
                provider=self.config.provider.value,
                policy=conflict_policy.value,
                status="queued_offline" if outbound.queued_offline else outbound.status,
                pushed_count=0,
                pulled_count=0,
                conflict_count=0,
                unresolved_conflicts=0,
                unchanged_count=0,
                queued_offline=outbound.queued_offline,
                outbound_result=outbound,
                error=str(exc),
            )

        local_map = {(it.sku, it.warehouse): it for it in local_list}
        remote_map = {(it.sku, it.warehouse): it for it in remote_items}
        baseline_map = {(it.sku, it.warehouse): it for it in (baseline_items or [])}
        all_keys = sorted(set(local_map.keys()) | set(remote_map.keys()))

        to_push: List[InventoryItem] = []
        pulled_items: List[InventoryItem] = []
        merged_items: List[InventoryItem] = []
        resolutions: List[ErpConflictResolution] = []
        conflict_count = 0
        unresolved_count = 0
        unchanged_count = 0

        for key in all_keys:
            l_item = local_map.get(key)
            r_item = remote_map.get(key)
            if l_item is not None and r_item is None:
                to_push.append(l_item)
                merged_items.append(l_item)
            elif r_item is not None and l_item is None:
                pulled_items.append(r_item)
                merged_items.append(r_item)
            elif l_item is not None and r_item is not None:
                if _inventory_items_equal(l_item, r_item):
                    unchanged_count += 1
                    merged_items.append(r_item)
                    continue
                conflict_count += 1
                winner, resolved, reason = resolve_erp_conflict(
                    l_item,
                    r_item,
                    policy=conflict_policy,
                    baseline=baseline_map.get(key),
                )
                res = ErpConflictResolution(
                    sku=key[0],
                    warehouse=key[1],
                    policy=conflict_policy.value,
                    winner=winner,
                    reason=reason,
                    local_item=l_item,
                    remote_item=r_item,
                    resolved_item=resolved,
                )
                resolutions.append(res)
                if winner == "unresolved":
                    unresolved_count += 1
                elif winner in ("local", "merged"):
                    to_push.append(resolved)
                    merged_items.append(resolved)
                else:
                    pulled_items.append(resolved)
                    merged_items.append(resolved)

        if unresolved_count > 0 and raise_on_conflict:
            raise ErpConflictError(
                f"{unresolved_count} unresolvable inventory conflict(s) for {self.config.provider.value}",
                conflicts=[r.to_dict() for r in resolutions if r.winner == "unresolved"],
                provider=self.config.provider.value,
                operation="sync_bidirectional_inventory",
            )

        outbound_res: Optional[SyncResult] = None
        if to_push:
            outbound_res = await self.sync_inventory(
                to_push,
                mem_used_pct=mem_used_pct,
                cpu_load_pct=cpu_load_pct,
            )

        arrow_pkt = self._encode_arrow_inventory(merged_items) if merged_items else None
        status = (
            "queued_offline"
            if (outbound_res and outbound_res.queued_offline)
            else ("conflict_pending" if unresolved_count > 0 else "ok")
        )
        return BidirectionalSyncReport(
            provider=self.config.provider.value,
            policy=conflict_policy.value,
            status=status,
            pushed_count=0 if (outbound_res and outbound_res.queued_offline) else len(to_push),
            pulled_count=len(pulled_items),
            conflict_count=conflict_count,
            unresolved_conflicts=unresolved_count,
            unchanged_count=unchanged_count,
            queued_offline=bool(outbound_res and outbound_res.queued_offline),
            resolutions=resolutions,
            pulled_items=pulled_items,
            merged_items=merged_items,
            outbound_result=outbound_res,
            arrow_packet=arrow_pkt,
        )

    async def aclose(self) -> None:
        await self.http.aclose()
        self.resilience.close()

    async def __aenter__(self) -> "BaseErpAdapter":
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.aclose()
