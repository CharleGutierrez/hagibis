#!/usr/bin/env python3
"""Hermes Autonomous Reflection Bridge -> Mojo NPU Routing -> Planetary Ontology Graph.

Captures tool execution errors and enterprise connector failures (SAP, NetSuite, Odoo,
Microsoft Graph), encodes them into 16-dim failure embeddings, scores remediation
strategies via `libhgb_mojo_arrow_ipc.so` (`hgb_mojo_arrow_batch_prefetch_dot`), and
persists failure states and remediations as permanent semantic memory nodes in
`PlanetaryOntologyGraph` (SQLite WAL + holographic HDV memory).
"""

from __future__ import annotations

import ctypes
import hashlib
import math
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import integrations.erp_suite  # noqa: E402,F401  (breaks pre-existing ontology <-> erp_suite cycle)
from integrations.planetary_ontology_graph import (  # noqa: E402
    OntologyEdge,
    OntologyNode,
    PlanetaryOntologyGraph,
)

EMBED_DIM = 16
STRATEGY_NAMES: Tuple[str, ...] = (
    "retry_jittered_backoff",
    "refresh_oauth_token",
    "switch_fallback_endpoint_or_model",
    "quarantine_dlq_and_alert",
    "synthesize_wasm_tool",
    "spill_to_tmpfs_ring_and_backoff",
    "throttle_and_shed_load",
    "harden_and_audit_sandbox",
)


def _normalize(vec: List[float]) -> List[float]:
    norm = math.sqrt(sum(x * x for x in vec) + 1e-12)
    return [x / norm for x in vec]


def _strategy_prototypes() -> List[List[float]]:
    raw: List[List[float]] = []
    for name in STRATEGY_NAMES:
        p = [0.0] * EMBED_DIM
        if name == "retry_jittered_backoff":
            p[0], p[3], p[8], p[14] = 0.8, 0.7, 0.7, 0.5
        elif name == "refresh_oauth_token":
            p[1], p[8] = 1.0, 0.4
        elif name == "switch_fallback_endpoint_or_model":
            p[2], p[3] = 1.0, 0.4
        elif name == "quarantine_dlq_and_alert":
            p[4], p[9] = 1.0, 1.0
        elif name == "synthesize_wasm_tool":
            p[5], p[9] = 1.0, 0.5
        elif name == "spill_to_tmpfs_ring_and_backoff":
            p[6], p[8] = 1.0, 0.5
        elif name == "throttle_and_shed_load":
            p[0], p[7], p[10] = 0.6, 1.0, 0.5
        elif name == "harden_and_audit_sandbox":
            p[15], p[9] = 1.0, 0.6
        raw.append(_normalize(p))
    return raw


_PROTOTYPES = _strategy_prototypes()


def encode_failure_embedding(
    *,
    error_message: str,
    error_code: Optional[int] = None,
    provider: str = "",
    latency_ms: float = 0.0,
    retryable: bool = True,
    attempt: int = 1,
) -> List[float]:
    lower = error_message.lower()
    code = int(error_code or 0)
    v = [0.0] * EMBED_DIM
    v[0] = 1.0 if (code == 429 or "rate limit" in lower or "too many requests" in lower) else 0.0
    v[1] = 1.0 if (code in (401, 403) or "unauthorized" in lower or "oauth" in lower or "token" in lower) else 0.0
    v[2] = 1.0 if (code == 404 or "not found" in lower or "unknown model" in lower) else 0.0
    v[3] = 1.0 if (code >= 500 or "503" in lower or "capacity" in lower or "timeout" in lower) else 0.0
    v[4] = 1.0 if ("schema" in lower or "invalid" in lower or "poison" in lower or code in (400, 422)) else 0.0
    v[5] = 1.0 if ("missing tool" in lower or "unsupported" in lower or "not implemented" in lower) else 0.0
    v[6] = 1.0 if ("disk" in lower or "vfat" in lower or "mount" in lower or "io error" in lower) else 0.0
    v[7] = 1.0 if ("memory" in lower or "oom" in lower or "pressure" in lower) else 0.0
    v[8] = 0.7 if retryable else 0.0
    v[9] = 0.9 if not retryable else 0.0
    v[10] = min(1.0, max(0.0, latency_ms / 2000.0))
    v[11] = min(1.0, max(0.0, float(attempt) / 5.0))
    v[12] = 0.5 if any(p in provider.lower() for p in ("sap", "odoo", "netsuite")) else 0.0
    v[13] = 0.5 if any(p in provider.lower() for p in ("graph", "office")) else 0.0
    v[14] = 0.8 if ("circuit" in lower or "open" in lower) else 0.0
    v[15] = 0.9 if ("sandbox" in lower or "ebpf" in lower or "permission" in lower) else 0.0
    return _normalize(v)


@dataclass
class HermesReflectionOutcome:
    signal_id: str
    provider: str
    operation: str
    action: str
    confidence: float
    escalated: bool
    mojo_accelerated: bool
    failure_node_id: str
    remediation_node_id: str
    rationale: str


class HermesReflectionBridge:
    """Connects tool/ERP failures to Mojo NPU cosine routing and PlanetaryOntologyGraph."""

    def __init__(
        self,
        ontology: PlanetaryOntologyGraph,
        *,
        max_attempts: int = 4,
        mojo_arrow_lib_path: Optional[Path] = None,
    ) -> None:
        self.ontology = ontology
        self.max_attempts = max(1, int(max_attempts))
        self._attempt_counts: Dict[str, int] = {}
        self._lib: Optional[ctypes.CDLL] = None
        lib_path = mojo_arrow_lib_path or (Path.home() / ".local" / "lib" / "libhgb_mojo_arrow_ipc.so")
        if lib_path.is_file():
            try:
                lib = ctypes.CDLL(str(lib_path))
                if hasattr(lib, "hgb_mojo_arrow_batch_prefetch_dot"):
                    lib.hgb_mojo_arrow_batch_prefetch_dot.argtypes = [
                        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                        ctypes.c_int32, ctypes.c_int32, ctypes.c_int32,
                    ]
                    lib.hgb_mojo_arrow_batch_prefetch_dot.restype = ctypes.c_int32
                    self._lib = lib
            except OSError:
                self._lib = None

    def _score_strategies(self, embed: List[float]) -> Tuple[List[float], bool]:
        if self._lib is not None:
            q_arr = (ctypes.c_float * EMBED_DIM)(*embed)
            flat = [x for row in _PROTOTYPES for x in row]
            m_arr = (ctypes.c_float * len(flat))(*flat)
            out_arr = (ctypes.c_float * len(_PROTOTYPES))()
            rc = self._lib.hgb_mojo_arrow_batch_prefetch_dot(
                q_arr, m_arr, out_arr, len(_PROTOTYPES), EMBED_DIM, 2
            )
            if rc == len(_PROTOTYPES):
                return [float(out_arr[i]) for i in range(len(_PROTOTYPES))], True
        scores = [sum(a * b for a, b in zip(embed, proto)) for proto in _PROTOTYPES]
        return scores, False

    def reflect_and_record(
        self,
        *,
        source_component: str,
        provider: str,
        operation: str,
        error_message: str,
        error_code: Optional[int] = None,
        latency_ms: float = 0.0,
        retryable: bool = True,
        attempt: int = 1,
        resolved_successfully: Optional[bool] = None,
    ) -> HermesReflectionOutcome:
        key = f"{provider}:{operation}"
        seen = self._attempt_counts.get(key, 0) + 1
        self._attempt_counts[key] = seen
        escalated = seen > self.max_attempts or attempt > self.max_attempts

        embed = encode_failure_embedding(
            error_message=error_message,
            error_code=error_code,
            provider=provider,
            latency_ms=latency_ms,
            retryable=retryable,
            attempt=attempt,
        )
        scores, mojo_ok = self._score_strategies(embed)
        best_idx = max(range(len(scores)), key=lambda i: scores[i])
        best_action = "quarantine_dlq_and_alert" if escalated else STRATEGY_NAMES[best_idx]
        confidence = max(0.0, min(1.0, scores[best_idx]))

        sig_digest = hashlib.blake2b(
            f"{source_component}|{provider}|{operation}|{error_message}".encode("utf-8"),
            digest_size=8,
        ).hexdigest()
        signal_id = f"sig-{sig_digest}"
        now_ms = int(time.time() * 1000)
        failure_node_id = f"hermes:failure:{signal_id}"
        remediation_node_id = f"hermes:strategy:{best_action}"

        rationale = (
            f"Hermes reflection selected '{best_action}' (score={confidence:.3f}, mojo={mojo_ok}, "
            f"escalated={escalated}) for {provider}:{operation}"
        )

        # Persist permanent failure state + remediation strategy nodes and causal edge
        self.ontology.upsert_node(
            OntologyNode(
                node_id=failure_node_id,
                node_type="FailureState",
                domain="hermes_reflection",
                label=f"{provider}:{operation}",
                attributes={
                    "source_component": source_component,
                    "provider": provider,
                    "operation": operation,
                    "error_code": error_code,
                    "error_message": error_message[:512],
                    "retryable": retryable,
                    "attempt": attempt,
                    "escalated": escalated,
                },
                updated_at_ms=now_ms,
            )
        )
        self.ontology.upsert_node(
            OntologyNode(
                node_id=remediation_node_id,
                node_type="RemediationStrategy",
                domain="hermes_reflection",
                label=best_action,
                attributes={
                    "action": best_action,
                    "last_confidence": round(confidence, 4),
                    "mojo_accelerated": mojo_ok,
                },
                updated_at_ms=now_ms,
            )
        )
        relation = "RESOLVED_BY" if resolved_successfully is not False else "FAILED_ATTEMPT_WITH"
        self.ontology.upsert_edge(
            OntologyEdge(
                src_id=failure_node_id,
                relation=relation,
                dst_id=remediation_node_id,
                weight=round(max(0.1, confidence), 4),
                metadata={"rationale": rationale, "resolved": resolved_successfully},
            )
        )

        if resolved_successfully:
            self._attempt_counts.pop(key, None)

        return HermesReflectionOutcome(
            signal_id=signal_id,
            provider=provider,
            operation=operation,
            action=best_action,
            confidence=confidence,
            escalated=escalated,
            mojo_accelerated=mojo_ok,
            failure_node_id=failure_node_id,
            remediation_node_id=remediation_node_id,
            rationale=rationale,
        )
