#!/usr/bin/env python3
"""
headroom_context_pruner.py - Headroom Dynamic Memory & Context Window Governor
===============================================================================
Plugin 3: Bridges `hgb-core` Headroom context governance with `skills/vector-lancedb`
columnar vector schemas and `skills/observability-otel` live memory/thermal headroom
telemetry (`telemetry_governor_bridge.py`).

Five-Stage Pipeline:
  1. Live OTel & Host Pressure Tightening (memory PSI > 80.0% or thermal > 78.0 C)
  2. Unconditional Anchor Preservation (PinnedConstraint & recent CompilerError)
  3. Cosine-Similarity AST / Semantic Deduplication (> threshold -> DeduplicatedReference)
  4. Multi-Factor Scoring: score = (importance * recency_decay) / log2(tokens + 2)
  5. Hierarchical AST Structural Summarization + LanceDB Eviction ID Emission
"""

from __future__ import annotations

import glob
import hashlib
import math
import os
import re
import time
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    from telemetry_governor_bridge import (
        MEMORY_COMPACTION_THRESHOLD_PCT,
        NeuralPidRlGovernor,
        OtelSpan,
        OtelSpanMetricsCollector,
        _probe_memory_utilization_pct,
    )
except ImportError:
    MEMORY_COMPACTION_THRESHOLD_PCT = 80.0
    NeuralPidRlGovernor = None  # type: ignore
    OtelSpan = None  # type: ignore
    OtelSpanMetricsCollector = None  # type: ignore

    def _probe_memory_utilization_pct() -> float:
        try:
            mem_total = 0.0
            mem_avail = 0.0
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("MemTotal:"):
                        mem_total = float(line.split()[1])
                    elif line.startswith("MemAvailable:"):
                        mem_avail = float(line.split()[1])
            if mem_total > 0.0:
                return round(max(0.0, min(100.0, ((mem_total - mem_avail) / mem_total) * 100.0)), 2)
        except Exception:
            pass
        return 0.0


THERMAL_PRESSURE_THRESHOLD_C: float = 78.0


class ContextChunkKind(str, Enum):
    PINNED_CONSTRAINT = "PinnedConstraint"
    COMPILER_ERROR = "CompilerError"
    AST_SYMBOL = "AstSymbol"
    MEMORY_NOTE = "MemoryNote"
    TOOL_OUTPUT = "ToolOutput"
    CONVERSATION_TURN = "ConversationTurn"


def _coerce_chunk_kind(raw: Any) -> ContextChunkKind:
    if isinstance(raw, ContextChunkKind):
        return raw
    s = str(raw or "").strip()
    for kind in ContextChunkKind:
        if s.lower() in (kind.value.lower(), kind.name.lower()):
            return kind
    aliases = {
        "pinned": ContextChunkKind.PINNED_CONSTRAINT,
        "constraint": ContextChunkKind.PINNED_CONSTRAINT,
        "diagnostic": ContextChunkKind.COMPILER_ERROR,
        "error": ContextChunkKind.COMPILER_ERROR,
        "ast": ContextChunkKind.AST_SYMBOL,
        "code": ContextChunkKind.AST_SYMBOL,
        "codebase": ContextChunkKind.AST_SYMBOL,
        "memory": ContextChunkKind.MEMORY_NOTE,
        "note": ContextChunkKind.MEMORY_NOTE,
        "tool": ContextChunkKind.TOOL_OUTPUT,
        "turn": ContextChunkKind.CONVERSATION_TURN,
    }
    return aliases.get(s.lower(), ContextChunkKind.MEMORY_NOTE)


def estimate_structured_tokens(text: str, kind: ContextChunkKind = ContextChunkKind.MEMORY_NOTE) -> int:
    """Structured subword-aware token estimator tuned for code AST, compiler errors, and prose."""
    trimmed = (text or "").strip()
    if not trimmed:
        return 0

    lexical_units = 0
    ident_len = 0
    punct_run = 0
    newlines = 0
    prev_lower = False

    for ch in trimmed:
        if ch == "\n":
            newlines += 1
        if ch.isspace():
            if ident_len > 0:
                lexical_units += 1 + (max(0, ident_len - 1) // 8)
                ident_len = 0
            if punct_run > 0:
                lexical_units += (punct_run + 1) // 2
                punct_run = 0
            prev_lower = False
        elif ch.isalnum() or ch == "_":
            if punct_run > 0:
                lexical_units += (punct_run + 1) // 2
                punct_run = 0
            if ch == "_" or (prev_lower and ch.isupper()):
                lexical_units += 1
                ident_len = 0
            else:
                ident_len += 1
            prev_lower = ch.islower()
        else:
            if ident_len > 0:
                lexical_units += 1 + (max(0, ident_len - 1) // 8)
                ident_len = 0
            punct_run += 1
            prev_lower = False

    if ident_len > 0:
        lexical_units += 1 + (max(0, ident_len - 1) // 8)
    if punct_run > 0:
        lexical_units += (punct_run + 1) // 2

    structural_units = lexical_units + (newlines // 3)
    char_floor = (len(trimmed) + 3) // 4
    base = max(structural_units, char_floor)

    multiplier = (
        1.12
        if kind in (ContextChunkKind.COMPILER_ERROR, ContextChunkKind.AST_SYMBOL, ContextChunkKind.TOOL_OUTPUT)
        else 1.0
    )
    return max(1, int(math.ceil(base * multiplier)))


def cosine_similarity(a: Sequence[float], b: Sequence[float]) -> float:
    """Computes cosine similarity in [-1.0, 1.0] between two float sequences."""
    if len(a) != len(b) or not a:
        return 0.0
    dot = 0.0
    norm_a = 0.0
    norm_b = 0.0
    for x, y in zip(a, b):
        xf = float(x)
        yf = float(y)
        dot += xf * yf
        norm_a += xf * xf
        norm_b += yf * yf
    denom = math.sqrt(norm_a) * math.sqrt(norm_b)
    if denom <= 1e-12:
        return 0.0
    return max(-1.0, min(1.0, dot / denom))


def _structural_sketch_embedding(content: str, dims: int = 64) -> List[float]:
    vec = [0.0] * dims
    tokens = re.findall(r"[A-Za-z0-9_]+", (content or "").lower())
    if not tokens:
        return vec
    for tok in tokens:
        digest = hashlib.blake2b(tok.encode("utf-8"), digest_size=4).digest()
        idx = digest[0] % dims
        sign = 1.0 if (digest[1] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 1e-8:
        vec = [v / norm for v in vec]
    return vec


@dataclass
class ContextChunk:
    id: str
    source_path: str
    kind: ContextChunkKind
    content: str
    importance_score: float = 0.5
    turn_index: int = 0
    embedding: Optional[List[float]] = None
    token_count: int = 0
    partition: str = "default"
    lancedb_timestamp: int = 0

    def __post_init__(self) -> None:
        self.kind = _coerce_chunk_kind(self.kind)
        self.importance_score = max(0.0, min(1.0, float(self.importance_score)))
        self.turn_index = max(0, int(self.turn_index))
        if self.token_count <= 0 and self.content.strip():
            self.token_count = estimate_structured_tokens(self.content, self.kind)

    @classmethod
    def from_lancedb_record(cls, record: Dict[str, Any]) -> "ContextChunk":
        """Constructs a ContextChunk directly from a `skills/vector-lancedb` VectorRecord dict."""
        metadata = record.get("metadata") if isinstance(record.get("metadata"), dict) else {}
        partition = str(record.get("partition") or metadata.get("partition") or "default")
        default_kind = (
            ContextChunkKind.AST_SYMBOL
            if partition in ("codebase", "ast", "failing_ast_snapshots")
            else ContextChunkKind.MEMORY_NOTE
        )
        kind = _coerce_chunk_kind(metadata.get("kind") or metadata.get("chunk_kind") or default_kind)
        source_path = str(
            metadata.get("source_path")
            or metadata.get("file_path")
            or metadata.get("module_id")
            or f"lancedb://{partition}/{record.get('id', 'unknown')}"
        )
        importance = float(metadata.get("importance_score", metadata.get("importance", 0.6)))
        turn_index = int(metadata.get("turn_index", 0))
        raw_vec = record.get("vector")
        embedding = [float(x) for x in raw_vec] if isinstance(raw_vec, (list, tuple)) and raw_vec else None
        text = str(record.get("text") or "")
        return cls(
            id=str(record.get("id") or ""),
            source_path=source_path,
            kind=kind,
            content=text,
            importance_score=importance,
            turn_index=turn_index,
            embedding=embedding,
            partition=partition,
            lancedb_timestamp=int(record.get("timestamp", 0)),
        )

    def to_lancedb_record(self) -> Dict[str, Any]:
        """Exports chunk into `skills/vector-lancedb` VectorRecord schema."""
        return {
            "id": self.id,
            "vector": list(self.embedding) if self.embedding is not None else [],
            "text": self.content,
            "metadata": {
                "source_path": self.source_path,
                "kind": self.kind.value,
                "importance_score": self.importance_score,
                "turn_index": self.turn_index,
                "token_count": self.token_count,
            },
            "timestamp": self.lancedb_timestamp or int(time.time()),
            "partition": self.partition,
        }


@dataclass
class HeadroomPolicy:
    max_context_tokens: int = 32_768
    target_headroom_ratio: float = 0.15
    semantic_dedup_threshold: float = 0.92
    thermal_c: float = 55.0
    memory_psi_pct: float = 45.0
    pressure_shrink_factor: float = 0.65
    preemptive_prune_ratio: float = 0.0
    recommended_npu_freq_scale: float = 1.0
    rl_state_value: float = 0.0
    rl_throttle_risk_prob: float = 0.0
    preemptive_triggered: bool = False


@dataclass
class DeduplicatedReference:
    collapsed_chunk_id: str
    canonical_chunk_id: str
    cosine_similarity: float
    tokens_saved: int


@dataclass
class HeadroomPressureReport:
    effective_budget_tokens: int
    target_retained_tokens: int
    pressure_triggered: bool
    thermal_triggered: bool
    memory_psi_triggered: bool
    applied_shrink_factor: float
    preemptive_pruned: bool = False
    recommended_npu_freq_scale: float = 1.0
    rl_state_value: float = 0.0
    applied_prune_ratio: float = 0.0
    throttle_risk_prob: float = 0.0


@dataclass
class HeadroomCompactionResult:
    retained_chunks: List[ContextChunk]
    deduplicated_refs: List[DeduplicatedReference]
    structural_summaries: List[ContextChunk]
    evicted_chunk_ids: List[str]
    lancedb_prune_ids: List[str]
    original_tokens: int
    final_tokens: int
    headroom_tokens_remaining: int
    pressure_report: HeadroomPressureReport
    context_merkle_digest: str
    governed_at_iso: str
    lancedb_prune_by_partition: Dict[str, List[str]] = field(default_factory=dict)
    npu_freq_scale: float = 1.0
    rl_state_value: float = 0.0
    preemptive_pruned: bool = False

    def to_lancedb_prune_manifest(self) -> Dict[str, Any]:
        return {
            "lancedb_prune_ids": list(self.lancedb_prune_ids),
            "lancedb_prune_by_partition": dict(self.lancedb_prune_by_partition),
            "deduplicated_refs": [asdict(r) for r in self.deduplicated_refs],
            "pressure_triggered": self.pressure_report.pressure_triggered,
            "preemptive_pruned": self.preemptive_pruned,
            "npu_freq_scale": self.npu_freq_scale,
            "rl_state_value": self.rl_state_value,
            "effective_budget_tokens": self.pressure_report.effective_budget_tokens,
            "context_merkle_digest": self.context_merkle_digest,
            "governed_at_iso": self.governed_at_iso,
        }


def extract_structural_summary(chunk: ContextChunk) -> str:
    """Compresses an AST or diagnostic chunk into a dense structural signature summary."""
    prefixes = (
        "pub fn ",
        "pub async fn ",
        "async fn ",
        "fn ",
        "pub struct ",
        "struct ",
        "pub enum ",
        "enum ",
        "pub trait ",
        "trait ",
        "impl ",
        "impl<",
        "pub mod ",
        "export interface ",
        "export class ",
        "export async function ",
        "export function ",
        "class ",
        "def ",
        "async def ",
    )
    sigs: List[str] = []
    seen = set()
    for line in chunk.content.splitlines():
        trimmed = line.strip()
        if not trimmed or trimmed.startswith("//") or trimmed.startswith("#"):
            continue
        if trimmed.startswith(prefixes) or "error[E" in trimmed:
            clean = trimmed.split("{", 1)[0].strip()[:96]
            if clean and clean not in seen:
                seen.add(clean)
                sigs.append(clean)
                if len(sigs) >= 6:
                    break

    if not sigs:
        first_line = next((l.strip() for l in chunk.content.splitlines() if l.strip()), "")
        sigs.append(first_line[:110])

    line_count = max(1, len(chunk.content.splitlines()))
    return (
        f"[AST_SUMMARY id={chunk.id} path={chunk.source_path} "
        f"turn={chunk.turn_index} lines={line_count} orig_tokens={chunk.token_count} | "
        f"{' ; '.join(sigs)}]"
    )


def probe_silicon_thermal_c() -> float:
    """Reads host thermal zones from Linux sysfs when available; defaults safely to 50.0 C."""
    max_temp = 0.0
    try:
        for path in sorted(glob.glob("/sys/class/thermal/thermal_zone*/temp")):
            with open(path, "r", encoding="utf-8") as fh:
                raw = fh.read().strip()
            if raw:
                val = float(raw)
                celsius = val / 1000.0 if val > 200.0 else val
                if 0.0 < celsius < 150.0:
                    max_temp = max(max_temp, celsius)
    except Exception:
        pass
    return round(max_temp, 2) if max_temp > 0.0 else 50.0


class HeadroomContextGovernor:
    """Dynamic Memory & Context Window Governor integrated with OTel and LanceDB."""

    @staticmethod
    def compute_effective_budget(policy: HeadroomPolicy) -> HeadroomPressureReport:
        mem_triggered = policy.memory_psi_pct > MEMORY_COMPACTION_THRESHOLD_PCT
        thermal_triggered = policy.thermal_c > THERMAL_PRESSURE_THRESHOLD_C
        preemptive_pruned = bool(
            getattr(policy, "preemptive_triggered", False)
            or float(getattr(policy, "preemptive_prune_ratio", 0.0)) >= 0.12
        )
        pressure_triggered = mem_triggered or thermal_triggered or preemptive_pruned

        prune_ratio = max(0.0, min(0.70, float(getattr(policy, "preemptive_prune_ratio", 0.0))))
        rl_shrink = max(0.25, min(1.0, 1.0 - prune_ratio))

        if mem_triggered or thermal_triggered:
            shrink = max(0.15, min(1.0, float(policy.pressure_shrink_factor)))
            if preemptive_pruned:
                shrink = min(shrink, rl_shrink)
        elif preemptive_pruned:
            shrink = min(max(0.15, min(1.0, float(policy.pressure_shrink_factor))), rl_shrink)
        else:
            shrink = 1.0

        effective_budget = int(round(policy.max_context_tokens * shrink))
        headroom_ratio = max(0.0, min(0.85, float(policy.target_headroom_ratio)))
        target_retained = int(math.floor(effective_budget * (1.0 - headroom_ratio)))

        return HeadroomPressureReport(
            effective_budget_tokens=effective_budget,
            target_retained_tokens=target_retained,
            pressure_triggered=pressure_triggered,
            thermal_triggered=thermal_triggered,
            memory_psi_triggered=mem_triggered,
            applied_shrink_factor=shrink,
            preemptive_pruned=preemptive_pruned,
            recommended_npu_freq_scale=float(getattr(policy, "recommended_npu_freq_scale", 1.0)),
            rl_state_value=float(getattr(policy, "rl_state_value", 0.0)),
            applied_prune_ratio=prune_ratio if preemptive_pruned else 0.0,
            throttle_risk_prob=float(getattr(policy, "rl_throttle_risk_prob", 0.0)),
        )

    @staticmethod
    def score_chunk(chunk: ContextChunk, max_turn: int) -> float:
        importance = max(0.01, min(1.0, float(chunk.importance_score)))
        age = max(0, max_turn - chunk.turn_index)
        recency_decay = 1.0 / (1.0 + 0.15 * age)
        tokens = max(1, int(chunk.token_count))
        density_denom = max(1.0, math.log2(tokens + 2.0))
        return (importance * recency_decay) / density_denom

    @staticmethod
    def build_policy_from_otel(
        base_policy: Optional[HeadroomPolicy] = None,
        collector: Optional[Any] = None,
        memory_psi_pct: Optional[float] = None,
        thermal_c: Optional[float] = None,
    ) -> HeadroomPolicy:
        """Builds a HeadroomPolicy tightened by live OTel spans, /proc/meminfo, and sysfs thermals."""
        policy = HeadroomPolicy(**asdict(base_policy)) if base_policy else HeadroomPolicy()

        mem_pct = memory_psi_pct
        temp_c = thermal_c

        if collector is not None and hasattr(collector, "_spans"):
            try:
                with collector._lock:
                    recent_spans = list(collector._spans[-10:])
                for span in reversed(recent_spans):
                    attrs = getattr(span, "attributes", {}) or {}
                    if mem_pct is None:
                        for key in ("mem.pct", "memory_psi_pct", "memory_utilization_pct"):
                            if key in attrs:
                                mem_pct = float(attrs[key])
                                break
                    if temp_c is None:
                        for key in ("cpu.temp_c", "thermal_c", "silicon_temp_c"):
                            if key in attrs:
                                temp_c = float(attrs[key])
                                break
                    if mem_pct is not None and temp_c is not None:
                        break
            except Exception:
                pass

        if mem_pct is None:
            mem_pct = _probe_memory_utilization_pct()
        if temp_c is None:
            temp_c = probe_silicon_thermal_c()

        policy.memory_psi_pct = float(mem_pct)
        policy.thermal_c = float(temp_c)
        return policy

    @staticmethod
    def build_policy_from_neural_pid(
        telemetry_sample: Any,
        neural_pid_governor: Optional[Any] = None,
        base_budget: Optional[int] = 8192,
        base_policy: Optional[HeadroomPolicy] = None,
    ) -> HeadroomPolicy:
        """Builds a preemptive HeadroomPolicy driven by the Actor-Critic Hybrid Neural-PID RL
        governor before static thermal (>78C/82C) or memory PSI (>80%) thresholds breach.
        """
        policy = HeadroomPolicy(**asdict(base_policy)) if base_policy is not None else HeadroomPolicy()
        if base_budget is not None:
            policy.max_context_tokens = max(128, int(base_budget))

        gov = neural_pid_governor
        if gov is None:
            if NeuralPidRlGovernor is None:
                raise RuntimeError("NeuralPidRlGovernor unavailable from telemetry_governor_bridge")
            gov = NeuralPidRlGovernor()

        if isinstance(telemetry_sample, dict):
            tc = float(telemetry_sample.get("thermal_c", telemetry_sample.get("cpu.temp_c", policy.thermal_c)))
            mp = float(telemetry_sample.get("mem_psi_pct", telemetry_sample.get("mem.pct", policy.memory_psi_pct)))
            guidance = gov.step(telemetry_sample)
        elif isinstance(telemetry_sample, (list, tuple)) and len(telemetry_sample) >= 8:
            tc = float(telemetry_sample[0])
            mp = float(telemetry_sample[2])
            guidance = gov.step(*telemetry_sample[:8])
        else:
            tc = float(getattr(telemetry_sample, "thermal_c", policy.thermal_c))
            mp = float(getattr(telemetry_sample, "mem_psi_pct", policy.memory_psi_pct))
            guidance = gov.step(
                tc,
                float(getattr(telemetry_sample, "dthermal_dt", 0.0)),
                mp,
                float(getattr(telemetry_sample, "dmem_dt", 0.0)),
                float(getattr(telemetry_sample, "cpu_load_pct", 25.0)),
                float(getattr(telemetry_sample, "npu_freq_scale", 1.0)),
                float(getattr(telemetry_sample, "token_pressure_ratio", 0.30)),
                float(getattr(telemetry_sample, "error_rate", 0.0)),
            )

        prune_ratio = max(0.0, min(0.70, float(guidance["target_context_prune_ratio"])))
        npu_scale = max(0.25, min(1.0, float(guidance["target_npu_freq_scale"])))
        rl_val = float(guidance["state_value"])
        risk_prob = float(guidance["throttle_risk_prob"])
        preemptive = bool(guidance.get("preemptive_triggered", False))

        policy.thermal_c = tc
        policy.memory_psi_pct = mp
        policy.recommended_npu_freq_scale = npu_scale
        policy.rl_state_value = rl_val
        policy.rl_throttle_risk_prob = risk_prob

        if preemptive:
            base_hr = max(0.0, min(0.85, float(policy.target_headroom_ratio)))
            policy.target_headroom_ratio = round(min(0.80, base_hr + 0.50 * prune_ratio), 4)
            policy.pressure_shrink_factor = round(
                max(0.25, min(float(policy.pressure_shrink_factor), 1.0 - prune_ratio)),
                4,
            )
            policy.preemptive_prune_ratio = round(prune_ratio, 4)
            policy.preemptive_triggered = True
        else:
            policy.preemptive_prune_ratio = 0.0
            policy.preemptive_triggered = False

        return policy

    def govern_lancedb_records(
        self,
        records: Sequence[Dict[str, Any]],
        policy: HeadroomPolicy,
        collector: Optional[Any] = None,
        neural_pid_governor: Optional[Any] = None,
        telemetry_sample: Optional[Any] = None,
    ) -> HeadroomCompactionResult:
        """Converts `skills/vector-lancedb` VectorRecord dicts into ContextChunks and governs them."""
        chunks = [ContextChunk.from_lancedb_record(rec) for rec in records]
        return self.govern_context(
            chunks,
            policy,
            collector=collector,
            neural_pid_governor=neural_pid_governor,
            telemetry_sample=telemetry_sample,
        )

    def govern_context(
        self,
        chunks: Sequence[ContextChunk],
        policy: HeadroomPolicy,
        collector: Optional[Any] = None,
        neural_pid_governor: Optional[Any] = None,
        telemetry_sample: Optional[Any] = None,
    ) -> HeadroomCompactionResult:
        t0 = time.perf_counter()
        active_policy = policy
        if neural_pid_governor is not None or telemetry_sample is not None:
            sample = (
                telemetry_sample
                if telemetry_sample is not None
                else {
                    "thermal_c": policy.thermal_c,
                    "mem_psi_pct": policy.memory_psi_pct,
                    "token_pressure_ratio": min(
                        1.5,
                        sum(
                            c.token_count if c.token_count > 0 else estimate_structured_tokens(c.content, c.kind)
                            for c in chunks
                        )
                        / max(1.0, float(policy.max_context_tokens)),
                    ),
                }
            )
            active_policy = self.build_policy_from_neural_pid(
                sample,
                neural_pid_governor=neural_pid_governor,
                base_budget=None,
                base_policy=policy,
            )

        pressure_report = self.compute_effective_budget(active_policy)
        target_limit = pressure_report.target_retained_tokens

        if not chunks:
            digest = _compute_merkle_digest(pressure_report.effective_budget_tokens, [], [], [])
            res = HeadroomCompactionResult(
                retained_chunks=[],
                deduplicated_refs=[],
                structural_summaries=[],
                evicted_chunk_ids=[],
                lancedb_prune_ids=[],
                original_tokens=0,
                final_tokens=0,
                headroom_tokens_remaining=pressure_report.effective_budget_tokens,
                pressure_report=pressure_report,
                context_merkle_digest=digest,
                governed_at_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                lancedb_prune_by_partition={},
                npu_freq_scale=pressure_report.recommended_npu_freq_scale,
                rl_state_value=pressure_report.rl_state_value,
                preemptive_pruned=pressure_report.preemptive_pruned,
            )
            self._emit_otel_span(collector, res, (time.perf_counter() - t0) * 1000.0)
            return res

        normalized: List[ContextChunk] = []
        for c in chunks:
            tok = c.token_count if c.token_count > 0 else estimate_structured_tokens(c.content, c.kind)
            normalized.append(
                ContextChunk(
                    id=c.id,
                    source_path=c.source_path,
                    kind=c.kind,
                    content=c.content,
                    importance_score=c.importance_score,
                    turn_index=c.turn_index,
                    embedding=list(c.embedding) if c.embedding is not None else None,
                    token_count=tok,
                    partition=c.partition,
                    lancedb_timestamp=c.lancedb_timestamp,
                )
            )

        original_tokens = sum(c.token_count for c in normalized)
        max_turn = max(c.turn_index for c in normalized)

        def _canon_prio(c: ContextChunk) -> Tuple[int, int, float, str]:
            tier = (
                3
                if c.kind == ContextChunkKind.PINNED_CONSTRAINT
                else (2 if c.kind == ContextChunkKind.COMPILER_ERROR and c.turn_index + 3 >= max_turn else 1)
            )
            # Negative id for ascending tie-break when sorting reverse=True
            return (tier, c.turn_index, c.importance_score, "")

        prioritized = sorted(
            normalized,
            key=lambda c: (-_canon_prio(c)[0], -c.turn_index, -c.importance_score, c.id),
        )

        # Stage 2: Cosine deduplication
        dedup_threshold = max(0.5, min(1.0, float(active_policy.semantic_dedup_threshold)))
        canonicals: List[Tuple[ContextChunk, Optional[List[float]]]] = []
        deduplicated_refs: List[DeduplicatedReference] = []
        evicted_chunk_ids: List[str] = []
        lancedb_prune_ids: List[str] = []
        seen_prune_ids = set()
        partition_map: Dict[str, str] = {c.id: c.partition for c in normalized}

        for chunk in prioritized:
            if chunk.kind == ContextChunkKind.PINNED_CONSTRAINT:
                sketch = chunk.embedding if chunk.embedding is not None else _structural_sketch_embedding(chunk.content)
                canonicals.append((chunk, sketch))
                continue

            cand_sketch = _structural_sketch_embedding(chunk.content) if chunk.embedding is None else None
            dup_match: Optional[Tuple[str, float]] = None

            for canon, canon_sketch in canonicals:
                if (
                    chunk.embedding is not None
                    and canon.embedding is not None
                    and len(chunk.embedding) == len(canon.embedding)
                    and len(chunk.embedding) > 0
                ):
                    sim = cosine_similarity(chunk.embedding, canon.embedding)
                elif chunk.content.strip() == canon.content.strip():
                    sim = 1.0
                elif chunk.kind == canon.kind and cand_sketch is not None and canon_sketch is not None:
                    sim = cosine_similarity(cand_sketch, canon_sketch)
                else:
                    sim = 0.0

                if sim >= dedup_threshold:
                    dup_match = (canon.id, sim)
                    break

            if dup_match is not None:
                canon_id, sim = dup_match
                deduplicated_refs.append(
                    DeduplicatedReference(
                        collapsed_chunk_id=chunk.id,
                        canonical_chunk_id=canon_id,
                        cosine_similarity=round(sim, 6),
                        tokens_saved=chunk.token_count,
                    )
                )
                evicted_chunk_ids.append(chunk.id)
                if chunk.id not in seen_prune_ids:
                    seen_prune_ids.add(chunk.id)
                    lancedb_prune_ids.append(chunk.id)
            else:
                canonicals.append((chunk, chunk.embedding if chunk.embedding is not None else cand_sketch))

        # Stage 1 & 3: Protected vs scored candidates
        pinned: List[ContextChunk] = []
        recent_errors: List[ContextChunk] = []
        candidates: List[Tuple[ContextChunk, float]] = []

        for chunk, _ in canonicals:
            if chunk.kind == ContextChunkKind.PINNED_CONSTRAINT:
                pinned.append(chunk)
            elif chunk.kind == ContextChunkKind.COMPILER_ERROR and chunk.turn_index + 3 >= max_turn:
                recent_errors.append(chunk)
            else:
                candidates.append((chunk, self.score_chunk(chunk, max_turn)))

        candidates.sort(key=lambda item: (-item[1], -item[0].turn_index, item[0].id))

        retained_chunks: List[ContextChunk] = []
        structural_summaries: List[ContextChunk] = []
        used_tokens = 0

        for chunk in pinned:
            used_tokens += chunk.token_count
            retained_chunks.append(chunk)

        recent_errors.sort(key=lambda c: (-c.turn_index, c.id))
        for idx, chunk in enumerate(recent_errors):
            if idx == 0 or used_tokens + chunk.token_count <= target_limit:
                used_tokens += chunk.token_count
                retained_chunks.append(chunk)
            else:
                summary_text = extract_structural_summary(chunk)
                summary_tokens = estimate_structured_tokens(summary_text, chunk.kind)
                if used_tokens + summary_tokens <= target_limit:
                    used_tokens += summary_tokens
                    structural_summaries.append(
                        ContextChunk(
                            id=f"summary:{chunk.id}",
                            source_path=chunk.source_path,
                            kind=chunk.kind,
                            content=summary_text,
                            importance_score=chunk.importance_score,
                            turn_index=chunk.turn_index,
                            embedding=None,
                            token_count=summary_tokens,
                            partition=chunk.partition,
                        )
                    )
                evicted_chunk_ids.append(chunk.id)
                if chunk.id not in seen_prune_ids:
                    seen_prune_ids.add(chunk.id)
                    lancedb_prune_ids.append(chunk.id)

        deferred_evicted: List[ContextChunk] = []
        for chunk, _ in candidates:
            if used_tokens + chunk.token_count <= target_limit:
                used_tokens += chunk.token_count
                retained_chunks.append(chunk)
            elif chunk.kind == ContextChunkKind.AST_SYMBOL or (
                chunk.kind == ContextChunkKind.MEMORY_NOTE and chunk.importance_score >= 0.4 and chunk.token_count > 60
            ):
                summary_text = extract_structural_summary(chunk)
                summary_tokens = estimate_structured_tokens(summary_text, chunk.kind)
                if summary_tokens < chunk.token_count and used_tokens + summary_tokens <= target_limit:
                    used_tokens += summary_tokens
                    structural_summaries.append(
                        ContextChunk(
                            id=f"summary:{chunk.id}",
                            source_path=chunk.source_path,
                            kind=chunk.kind,
                            content=summary_text,
                            importance_score=chunk.importance_score,
                            turn_index=chunk.turn_index,
                            embedding=None,
                            token_count=summary_tokens,
                            partition=chunk.partition,
                        )
                    )
                evicted_chunk_ids.append(chunk.id)
                if chunk.id not in seen_prune_ids:
                    seen_prune_ids.add(chunk.id)
                    lancedb_prune_ids.append(chunk.id)
            else:
                deferred_evicted.append(chunk)

        for chunk in deferred_evicted:
            evicted_chunk_ids.append(chunk.id)
            if chunk.id not in seen_prune_ids:
                seen_prune_ids.add(chunk.id)
                lancedb_prune_ids.append(chunk.id)

        retained_chunks.sort(key=lambda c: (c.turn_index, c.id))
        structural_summaries.sort(key=lambda c: (c.turn_index, c.id))

        prune_by_partition: Dict[str, List[str]] = {}
        for pid in lancedb_prune_ids:
            part = partition_map.get(pid, "default")
            prune_by_partition.setdefault(part, []).append(pid)

        headroom_remaining = max(0, pressure_report.effective_budget_tokens - used_tokens)
        digest = _compute_merkle_digest(
            pressure_report.effective_budget_tokens,
            retained_chunks,
            structural_summaries,
            evicted_chunk_ids,
        )

        result = HeadroomCompactionResult(
            retained_chunks=retained_chunks,
            deduplicated_refs=deduplicated_refs,
            structural_summaries=structural_summaries,
            evicted_chunk_ids=evicted_chunk_ids,
            lancedb_prune_ids=lancedb_prune_ids,
            original_tokens=original_tokens,
            final_tokens=used_tokens,
            headroom_tokens_remaining=headroom_remaining,
            pressure_report=pressure_report,
            context_merkle_digest=digest,
            governed_at_iso=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            lancedb_prune_by_partition=prune_by_partition,
            npu_freq_scale=pressure_report.recommended_npu_freq_scale,
            rl_state_value=pressure_report.rl_state_value,
            preemptive_pruned=pressure_report.preemptive_pruned,
        )
        self._emit_otel_span(collector, result, (time.perf_counter() - t0) * 1000.0)
        return result

    @staticmethod
    def _emit_otel_span(
        collector: Optional[Any],
        result: HeadroomCompactionResult,
        duration_ms: float,
    ) -> None:
        if collector is None or not hasattr(collector, "record_span"):
            return
        try:
            collector.record_span(
                "headroom.context.govern",
                duration_ms,
                attributes={
                    "headroom.original_tokens": result.original_tokens,
                    "headroom.final_tokens": result.final_tokens,
                    "headroom.effective_budget_tokens": result.pressure_report.effective_budget_tokens,
                    "headroom.pressure_triggered": result.pressure_report.pressure_triggered,
                    "headroom.thermal_triggered": result.pressure_report.thermal_triggered,
                    "headroom.memory_psi_triggered": result.pressure_report.memory_psi_triggered,
                    "headroom.preemptive_pruned": result.preemptive_pruned,
                    "headroom.npu_freq_scale": result.npu_freq_scale,
                    "headroom.rl_state_value": result.rl_state_value,
                    "headroom.lancedb_prune_count": len(result.lancedb_prune_ids),
                    "headroom.dedup_count": len(result.deduplicated_refs),
                    "headroom.structural_summaries_count": len(result.structural_summaries),
                },
                status="OK",
            )
        except Exception:
            pass


def _compute_merkle_digest(
    effective_budget: int,
    retained: Sequence[ContextChunk],
    summaries: Sequence[ContextChunk],
    evicted_ids: Sequence[str],
) -> str:
    h = hashlib.blake2b(digest_size=16)
    h.update(int(effective_budget).to_bytes(8, "little"))
    for c in sorted(retained, key=lambda x: x.id):
        h.update(b"R:")
        h.update(c.id.encode("utf-8"))
        h.update(c.content.encode("utf-8"))
    for s in summaries:
        h.update(b"S:")
        h.update(s.id.encode("utf-8"))
        h.update(s.content.encode("utf-8"))
    for eid in evicted_ids:
        h.update(b"E:")
        h.update(eid.encode("utf-8"))
    return f"hgb-ctx-{h.hexdigest()[:24]}"
