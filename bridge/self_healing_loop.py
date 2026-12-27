#!/usr/bin/env python3
"""Zero-Latency Browser Error Interception & Closed-Loop AST Self-Healing Engine."""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import secrets
import socket
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import unquote, urlparse


class HealingState(str, Enum):
    """Deterministic FSM states for the closed-loop self-healing execution engine."""

    IDLE = "IDLE"
    ERROR_CAPTURED = "ERROR_CAPTURED"
    CONTEXT_ASSEMBLED = "CONTEXT_ASSEMBLED"
    GOVERNANCE_CHECK = "GOVERNANCE_CHECK"
    SNAPSHOT_CAPTURED = "SNAPSHOT_CAPTURED"
    AST_PATCHED = "AST_PATCHED"
    HOT_RELOAD_DISPATCHED = "HOT_RELOAD_DISPATCHED"
    HEALTH_VERIFIED = "HEALTH_VERIFIED"
    ROLLED_BACK = "ROLLED_BACK"
    HALTED = "HALTED"


@dataclass
class HealingTransition:
    from_state: str
    to_state: str
    ts_ms: int
    detail: str = ""


class _StateTracker:
    """Internal helper recording deterministic HealingTransition dicts from IDLE."""

    def __init__(self, initial: HealingState = HealingState.IDLE) -> None:
        self.current: HealingState = initial
        self._transitions: List[Dict[str, Any]] = []

    def transition(self, next_state: HealingState, detail: str = "") -> None:
        rec = HealingTransition(
            from_state=self.current.value,
            to_state=next_state.value,
            ts_ms=int(time.time() * 1000),
            detail=detail,
        )
        self._transitions.append(asdict(rec))
        self.current = next_state

    def trace(self) -> List[Dict[str, Any]]:
        return list(self._transitions)

    def __len__(self) -> int:
        return len(self._transitions)


class PathJailViolationError(PermissionError):
    """Raised when a browser error source URL attempts to escape the workspace jail."""


class GovernanceHaltError(PermissionError):
    """Raised when the SovereignAlignmentGate kill-switch or patch budget denies mutation."""


class WorkspacePathJail:
    """Strict workspace boundary enforcement mirroring `crates/hgb-core/src/path_jail.rs`."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def resolve_relative(self, rel_path: str) -> Path:
        raw = (rel_path or "").strip()
        if not raw or "\x00" in raw:
            raise PathJailViolationError("Empty or NUL-containing path rejected")
        if raw.startswith("/") or raw.startswith("\\"):
            raise PathJailViolationError(f"Absolute path rejected by PathJail: {raw!r}")
        if re.match(r"^[A-Za-z]:", raw):
            raise PathJailViolationError(f"Drive-prefixed path rejected by PathJail: {raw!r}")

        norm = raw.replace("\\", "/")
        parts = [p for p in norm.split("/") if p not in ("", ".")]
        if any(p == ".." for p in parts):
            raise PathJailViolationError(f"Path traversal ('..') rejected by PathJail: {raw!r}")
        if not parts:
            raise PathJailViolationError(f"Normalized path empty: {raw!r}")

        candidate = self.root.joinpath(*parts)
        self._verify_no_symlink_escape(candidate)
        return candidate

    def map_browser_source_url(self, source_url: str) -> Path:
        src = (source_url or "").strip()
        if not src:
            raise PathJailViolationError("Empty browser source URL rejected")

        if src.startswith(("http://", "https://", "file://")):
            parsed = urlparse(src)
            url_path = unquote(parsed.path or "")
            if parsed.scheme == "file":
                cand = Path(url_path)
                try:
                    rel = cand.resolve().relative_to(self.root).as_posix()
                except ValueError as exc:
                    raise PathJailViolationError(
                        f"file:// source escapes workspace jail: {source_url!r}"
                    ) from exc
                return self.resolve_relative(rel)
            rel = url_path.lstrip("/")
        else:
            rel = re.sub(r":\d+(?::\d+)?$", "", src.split("?", 1)[0])
            while rel.startswith("./"):
                rel = rel[2:]

        if ".." in unquote(rel).replace("\\", "/").split("/"):
            raise PathJailViolationError(f"Encoded traversal rejected in source URL: {source_url!r}")
        return self.resolve_relative(rel)

    def _verify_no_symlink_escape(self, candidate: Path) -> None:
        cur = self.root
        for part in candidate.relative_to(self.root).parts:
            cur = cur / part
            if cur.is_symlink():
                resolved = cur.resolve()
                try:
                    resolved.relative_to(self.root)
                except ValueError as exc:
                    raise PathJailViolationError(
                        f"Symlink escape detected: {cur} -> {resolved} outside {self.root}"
                    ) from exc
        if candidate.exists():
            resolved = candidate.resolve()
            try:
                resolved.relative_to(self.root)
            except ValueError as exc:
                raise PathJailViolationError(
                    f"Resolved path {resolved} escapes jail root {self.root}"
                ) from exc


@dataclass
class GovernanceAuditEntry:
    seq: int
    timestamp_ms: int
    action_id: str
    decision: str
    reason: str
    prev_hash: str
    entry_hash: str


class GovernanceGateAdapter:
    """Python parity adapter for `SovereignAlignmentGate` & `hgb-apex-gov-v1` envelopes."""

    def __init__(self, *, max_patches_per_session: int = 32) -> None:
        self._lock = threading.Lock()
        self._kill_switch = False
        self._max_patches = max(1, int(max_patches_per_session))
        self._patches_used = 0
        self._audit: List[GovernanceAuditEntry] = []

    def set_kill_switch(self, engaged: bool, reason: str = "operator_toggle") -> None:
        with self._lock:
            self._kill_switch = bool(engaged)
            self._append_locked("kill_switch", "ENGAGED" if engaged else "RELEASED", reason)

    def is_kill_switch_engaged(self) -> bool:
        with self._lock:
            return self._kill_switch

    def authorize_patch(self, action_id: str, rel_path: str) -> None:
        with self._lock:
            if self._kill_switch:
                self._append_locked(action_id, "DENY", "kill switch engaged")
                raise GovernanceHaltError("SovereignAlignmentGate kill switch engaged; self-healing halted")
            if self._patches_used >= self._max_patches:
                self._append_locked(action_id, "DENY", "session patch budget exhausted")
                raise GovernanceHaltError(
                    f"Self-healing patch budget exhausted ({self._patches_used}/{self._max_patches})"
                )
            self._patches_used += 1
            self._append_locked(action_id, "ALLOW", f"reversible_workspace patch authorized for {rel_path}")

    def record_event(self, action_id: str, decision: str, reason: str) -> None:
        with self._lock:
            self._append_locked(action_id, decision, reason)

    def verify_audit_chain(self) -> bool:
        with self._lock:
            for idx, e in enumerate(self._audit):
                expected = self._compute_hash(e.seq, e.timestamp_ms, e.action_id, e.decision, e.reason, e.prev_hash)
                if e.entry_hash != expected:
                    return False
                if idx > 0 and e.prev_hash != self._audit[idx - 1].entry_hash:
                    return False
            return True

    def audit_entries(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [asdict(e) for e in self._audit]

    @staticmethod
    def _compute_hash(seq: int, ts_ms: int, action_id: str, decision: str, reason: str, prev_hash: str) -> str:
        h = hashlib.blake2b(digest_size=32)
        h.update(f"hgb-align-audit-v1|{seq}|{ts_ms}|{action_id}|{decision}|{reason}|{prev_hash}".encode("utf-8"))
        return h.hexdigest()

    def _append_locked(self, action_id: str, decision: str, reason: str) -> None:
        prev = self._audit[-1].entry_hash if self._audit else ("0" * 64)
        seq = (self._audit[-1].seq + 1) if self._audit else 1
        ts_ms = int(time.time() * 1000)
        entry_hash = self._compute_hash(seq, ts_ms, action_id, decision, reason, prev)
        self._audit.append(GovernanceAuditEntry(seq, ts_ms, action_id, decision, reason, prev, entry_hash))


@dataclass
class BrowserErrorPayload:
    message: str
    source_url: str
    line: int = 1
    col: int = 1
    stack: str = ""
    dom_snapshot: str = ""
    console_tail: List[str] = field(default_factory=list)
    error_type: str = "runtime_error"
    url: str = ""
    timestamp_ms: int = field(default_factory=lambda: int(time.time() * 1000))


@dataclass
class HealingContextEnvelope:
    schema: str
    action_id: str
    risk_class: str
    workspace_rel_path: str
    error: Dict[str, Any]
    source_excerpt: str
    created_at_iso: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ChronoWarpSnapshot:
    snapshot_id: str
    target_path: Path
    backup_path: Path
    original_sha256: str
    created_at_ms: int


def atomic_write_bytes(target: Path, content: bytes) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.hgb_tmp_{secrets.token_hex(6)}"
    try:
        with tmp.open("wb") as fh:
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp, target)
    except Exception:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
        raise


class ChronoWarpSnapshotStore:
    """Atomic pre-patch snapshot and rollback store."""

    def __init__(self, snapshot_dir: Optional[Path] = None, *, max_snapshots: int = 50) -> None:
        self.snapshot_dir = (snapshot_dir or (Path.home() / ".hgb" / "chrono_warp")).resolve()
        self.snapshot_dir.mkdir(parents=True, exist_ok=True)
        self.max_snapshots = max(1, int(max_snapshots))
        self._snapshots: Dict[str, ChronoWarpSnapshot] = {}

    def _prune_old_snapshots(self) -> None:
        try:
            bak_files = sorted(
                self.snapshot_dir.glob("cw-*.bak"),
                key=lambda p: p.stat().st_mtime_ns,
            )
            excess = len(bak_files) - self.max_snapshots
            for old in bak_files[:max(0, excess)]:
                old_id = old.stem
                self._snapshots.pop(old_id, None)
                try:
                    old.unlink()
                except OSError:
                    pass
        except OSError:
            pass

    def capture(self, target_path: Path) -> ChronoWarpSnapshot:
        raw = target_path.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        snap_id = f"cw-{int(time.time() * 1000)}-{secrets.token_hex(4)}"
        backup_path = self.snapshot_dir / f"{snap_id}.bak"
        atomic_write_bytes(backup_path, raw)
        snap = ChronoWarpSnapshot(
            snapshot_id=snap_id,
            target_path=target_path,
            backup_path=backup_path,
            original_sha256=sha,
            created_at_ms=int(time.time() * 1000),
        )
        self._snapshots[snap_id] = snap
        self._prune_old_snapshots()
        return snap

    def rollback(self, snapshot_id: str) -> bool:
        snap = self._snapshots.get(snapshot_id)
        if snap is None or not snap.backup_path.is_file():
            return False
        raw = snap.backup_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != snap.original_sha256:
            raise RuntimeError(f"Chrono-Warp snapshot integrity mismatch for {snapshot_id}")
        atomic_write_bytes(snap.target_path, raw)
        return True


@dataclass
class PatchProposal:
    patched_source: str
    strategy: str
    description: str
    syntax_verified: bool


class DeterministicAstPatcher:
    """Real deterministic Python (`ast.parse`-verified), JS, and HTML patcher + pluggable LLM hook."""

    _PY_BLOCK_KW_RE = re.compile(
        r"^(\s*(?:async\s+def|def|class|if|elif|else|for|while|try|except|finally|with)\b[^#:\n]*?)\s*(#.*)?$"
    )
    _JS_NULL_PROP_PATTERNS = (
        re.compile(r"Cannot read propert(?:y|ies) of (?:null|undefined) \(reading ['\"]([A-Za-z_$][\w$]*)['\"]\)"),
        re.compile(r"can't access property ['\"]([A-Za-z_$][\w$]*)['\"],\s*([A-Za-z_$][\w$.]*)\s+is\s+(?:null|undefined)"),
        re.compile(r"([A-Za-z_$][\w$.]*)\s+is\s+(?:null|undefined)"),
    )

    def __init__(
        self,
        llm_patch_callback: Optional[Callable[[HealingContextEnvelope, str], Optional[str]]] = None,
    ) -> None:
        self.llm_patch_callback = llm_patch_callback

    def propose_patch(
        self,
        target_path: Path,
        source_text: str,
        error: BrowserErrorPayload,
        envelope: HealingContextEnvelope,
    ) -> Optional[PatchProposal]:
        ext = target_path.suffix.lower()
        proposal: Optional[PatchProposal] = None

        if ext == ".py":
            proposal = self._patch_python(source_text, error)
        elif ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
            proposal = self._patch_js(source_text, error)
        elif ext in (".html", ".htm"):
            proposal = self._patch_html(source_text, error)

        if proposal is None and self.llm_patch_callback is not None:
            candidate = self.llm_patch_callback(envelope, source_text)
            if isinstance(candidate, str) and candidate and candidate != source_text:
                if self.verify_syntax(target_path, candidate):
                    proposal = PatchProposal(
                        patched_source=candidate,
                        strategy="hagibis_llm_callback",
                        description="LLM-generated syntax-verified patch",
                        syntax_verified=True,
                    )
        return proposal

    @classmethod
    def verify_syntax(cls, target_path: Path, source_text: str) -> bool:
        ext = target_path.suffix.lower()
        if ext == ".py":
            try:
                ast.parse(source_text)
                return True
            except SyntaxError:
                return False
        if ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
            return cls._js_brackets_balanced(source_text)
        if ext == ".json":
            try:
                json.loads(source_text)
                return True
            except ValueError:
                return False
        return True

    @staticmethod
    def _js_brackets_balanced(text: str) -> bool:
        stack: List[str] = []
        pairs = {")": "(", "]": "[", "}": "{"}
        in_str: Optional[str] = None
        escaped = False
        for ch in text:
            if in_str is not None:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == in_str:
                    in_str = None
                continue
            if ch in ("'", '"', "`"):
                in_str = ch
            elif ch in "([{":
                stack.append(ch)
            elif ch in ")]}":
                if not stack or stack[-1] != pairs[ch]:
                    return False
                stack.pop()
        return in_str is None and not stack

    def _patch_python(self, source_text: str, error: BrowserErrorPayload) -> Optional[PatchProposal]:
        lines = source_text.splitlines(keepends=True)
        if not lines:
            return None
        idx = max(0, min(len(lines) - 1, int(error.line) - 1))

        try:
            ast.parse(source_text)
        except SyntaxError as exc:
            err_idx = max(0, min(len(lines) - 1, (exc.lineno or error.line) - 1))
            line = lines[err_idx]
            nl = "\n" if line.endswith("\n") else ""
            body = line.rstrip("\r\n")
            m = self._PY_BLOCK_KW_RE.match(body)
            if m and not m.group(1).rstrip().endswith(":"):
                comment = f" {m.group(2)}" if m.group(2) else ""
                candidate_lines = list(lines)
                candidate_lines[err_idx] = f"{m.group(1).rstrip()}:{comment}{nl}"
                candidate = "".join(candidate_lines)
                try:
                    ast.parse(candidate)
                    return PatchProposal(
                        patched_source=candidate,
                        strategy="python_ast_missing_colon",
                        description=f"Inserted missing ':' on line {err_idx + 1}",
                        syntax_verified=True,
                    )
                except SyntaxError:
                    pass

            if body.count("(") > body.count(")"):
                diff = body.count("(") - body.count(")")
                candidate_lines = list(lines)
                candidate_lines[err_idx] = body + (")" * diff) + nl
                candidate = "".join(candidate_lines)
                try:
                    ast.parse(candidate)
                    return PatchProposal(
                        patched_source=candidate,
                        strategy="python_ast_close_paren",
                        description=f"Closed {diff} missing ')' on line {err_idx + 1}",
                        syntax_verified=True,
                    )
                except SyntaxError:
                    pass
            return None

        if "ZeroDivisionError" in error.message:
            line = lines[idx]
            patched_line = re.sub(r"/\s*([A-Za-z_]\w*)\b", r"/ (\1 or 1)", line, count=1)
            if patched_line != line:
                candidate_lines = list(lines)
                candidate_lines[idx] = patched_line
                candidate = "".join(candidate_lines)
                try:
                    ast.parse(candidate)
                    return PatchProposal(
                        patched_source=candidate,
                        strategy="python_ast_zero_div_guard",
                        description=f"Added non-zero denominator guard on line {idx + 1}",
                        syntax_verified=True,
                    )
                except SyntaxError:
                    pass

        if "KeyError" in error.message:
            line = lines[idx]
            patched_line = re.sub(r"\b([A-Za-z_]\w*)\[(['\"][^'\"]+['\"])\]", r"\1.get(\2)", line, count=1)
            if patched_line != line:
                candidate_lines = list(lines)
                candidate_lines[idx] = patched_line
                candidate = "".join(candidate_lines)
                try:
                    ast.parse(candidate)
                    return PatchProposal(
                        patched_source=candidate,
                        strategy="python_ast_dict_get_guard",
                        description=f"Replaced unsafe subscript with .get() on line {idx + 1}",
                        syntax_verified=True,
                    )
                except SyntaxError:
                    pass
        return None

    def _patch_js(self, source_text: str, error: BrowserErrorPayload) -> Optional[PatchProposal]:
        lines = source_text.splitlines(keepends=True)
        if not lines:
            return None
        idx = max(0, min(len(lines) - 1, int(error.line) - 1))
        line = lines[idx]

        prop_name: Optional[str] = None
        obj_hint: Optional[str] = None
        for pat in self._JS_NULL_PROP_PATTERNS:
            m = pat.search(error.message)
            if m:
                if m.lastindex and m.lastindex >= 2:
                    prop_name, obj_hint = m.group(1), m.group(2)
                elif m.lastindex == 1:
                    token = m.group(1)
                    if "reading" in error.message:
                        prop_name = token
                    else:
                        obj_hint = token
                break

        if prop_name or obj_hint:
            patched_line = line
            if obj_hint and prop_name:
                target_pat = re.escape(obj_hint) + r"(?<!\?)\." + re.escape(prop_name) + r"\b"
                patched_line = re.sub(target_pat, f"{obj_hint}?.{prop_name}", line, count=1)
            if patched_line == line and prop_name:
                patched_line = re.sub(
                    r"([A-Za-z0-9_$\)\]])(?<!\?)\." + re.escape(prop_name) + r"\b",
                    rf"\1?.{prop_name}",
                    line,
                    count=1,
                )
            if patched_line == line and obj_hint:
                patched_line = re.sub(
                    re.escape(obj_hint) + r"(?<!\?)\.([A-Za-z_$][\w$]*)",
                    rf"{obj_hint}?.\1",
                    line,
                    count=1,
                )
            if patched_line != line:
                candidate_lines = list(lines)
                candidate_lines[idx] = patched_line
                candidate = "".join(candidate_lines)
                if self._js_brackets_balanced(candidate):
                    return PatchProposal(
                        patched_source=candidate,
                        strategy="js_optional_chaining_guard",
                        description=f"Injected optional chaining '?.' on line {idx + 1}",
                        syntax_verified=True,
                    )

        if "SyntaxError" in error.message and line.count("(") > line.count(")"):
            nl = "\n" if line.endswith("\n") else ""
            body = line.rstrip("\r\n")
            diff = body.count("(") - body.count(")")
            semi = ";" if body.endswith(";") else ""
            core = body[:-1] if semi else body
            candidate_lines = list(lines)
            candidate_lines[idx] = core + (")" * diff) + semi + nl
            candidate = "".join(candidate_lines)
            if self._js_brackets_balanced(candidate):
                return PatchProposal(
                    patched_source=candidate,
                    strategy="js_close_paren",
                    description=f"Closed {diff} missing ')' on JS line {idx + 1}",
                    syntax_verified=True,
                )
        return None

    def _patch_html(self, source_text: str, error: BrowserErrorPayload) -> Optional[PatchProposal]:
        lines = source_text.splitlines(keepends=True)
        if not lines:
            return None
        idx = max(0, min(len(lines) - 1, int(error.line) - 1))
        line = lines[idx]
        patched_line = re.sub(r"(\s[a-zA-Z0-9_-]+)=([^\s\"'>/]+)", r'\1="\2"', line)
        if patched_line != line:
            candidate_lines = list(lines)
            candidate_lines[idx] = patched_line
            return PatchProposal(
                patched_source="".join(candidate_lines),
                strategy="html_quote_attributes",
                description=f"Quoted unquoted HTML attributes on line {idx + 1}",
                syntax_verified=True,
            )
        return None


class OtelHealingEmitter:
    """Emits `OtelSinkEvent`-compatible JSONL receipts for `integrations/otel_sink_daemon.py`."""

    def __init__(self, jsonl_sink: Optional[Path] = None, node_id: Optional[str] = None, tenant_id: str = "default") -> None:
        self.jsonl_sink = jsonl_sink
        self.node_id = node_id or socket.gethostname()
        self.tenant_id = tenant_id
        self._lock = threading.Lock()

    def emit(
        self,
        *,
        event_type: str,
        severity: str,
        summary: str,
        attributes: Dict[str, Any],
    ) -> Dict[str, Any]:
        now_ns = time.time_ns()
        now_ms = now_ns // 1_000_000
        trace_id = uuid.uuid4().hex
        span_id = uuid.uuid4().hex[:16]
        record = {
            "event_id": str(uuid.uuid4()),
            "event_type": event_type,
            "tenant_id": self.tenant_id,
            "node_id": self.node_id,
            "severity": severity,
            "timestamp_iso": datetime.fromtimestamp(now_ns / 1_000_000_000, tz=timezone.utc).isoformat(),
            "timestamp_unix_ms": now_ms,
            "timestamp_unix_nano": now_ns,
            "trace_id": trace_id,
            "span_id": span_id,
            "traceparent": f"00-{trace_id}-{span_id}-01",
            "summary": summary,
            "attributes": attributes,
        }
        if self.jsonl_sink is not None:
            with self._lock:
                self.jsonl_sink.parent.mkdir(parents=True, exist_ok=True)
                with self.jsonl_sink.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True) + "\n")
        return record


@dataclass
class BrowserHealthReport:
    healthy: bool
    errors: List[BrowserErrorPayload] = field(default_factory=list)
    dom_ready: bool = True
    checked_at_ms: int = field(default_factory=lambda: int(time.time() * 1000))


@dataclass
class HealingOutcome:
    status: str  # "healthy" | "healed" | "rolled_back" | "blocked_security" | "blocked_governance" | "unfixable"
    rel_path: Optional[str]
    strategy: Optional[str]
    snapshot_id: Optional[str]
    rolled_back: bool
    duration_ms: float
    reason: str
    governance_envelope: Optional[Dict[str, Any]] = None
    otel_receipt: Optional[Dict[str, Any]] = None
    final_state: str = HealingState.IDLE.value
    state_trace: List[Dict[str, Any]] = field(default_factory=list)


class SelfHealingOrchestrator:
    """Closed-loop code-edit -> render -> health-check -> patch/rollback orchestrator."""

    def __init__(
        self,
        workspace_root: Path,
        *,
        render_and_check: Callable[[Optional[str]], BrowserHealthReport],
        governance_gate: Optional[GovernanceGateAdapter] = None,
        snapshot_store: Optional[ChronoWarpSnapshotStore] = None,
        patcher: Optional[DeterministicAstPatcher] = None,
        otel_emitter: Optional[OtelHealingEmitter] = None,
        max_attempts_per_file: int = 3,
    ) -> None:
        self.jail = WorkspacePathJail(workspace_root)
        self.render_and_check = render_and_check
        self.gate = governance_gate or GovernanceGateAdapter()
        self.snapshots = snapshot_store or ChronoWarpSnapshotStore()
        self.patcher = patcher or DeterministicAstPatcher()
        self.otel = otel_emitter or OtelHealingEmitter()
        self.max_attempts_per_file = max(1, int(max_attempts_per_file))
        self._attempt_counts: Dict[str, int] = {}

    def run_closed_loop(self, changed_rel_path: Optional[str] = None) -> HealingOutcome:
        t0 = time.monotonic()
        tracker = _StateTracker(HealingState.IDLE)
        tracker.transition(HealingState.HOT_RELOAD_DISPATCHED, f"initial_check:{changed_rel_path or ''}")
        initial_health = self.render_and_check(changed_rel_path)
        if initial_health.healthy or not initial_health.errors:
            tracker.transition(HealingState.HEALTH_VERIFIED, "initial_health_check_passed")
            return HealingOutcome(
                status="healthy",
                rel_path=changed_rel_path,
                strategy=None,
                snapshot_id=None,
                rolled_back=False,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                reason="Browser DOM and console health check passed",
                final_state=tracker.current.value,
                state_trace=tracker.trace(),
            )
        return self.handle_browser_error(initial_health.errors[0])

    def handle_browser_error(self, error: BrowserErrorPayload) -> HealingOutcome:
        t0 = time.monotonic()
        action_id = f"heal-{uuid.uuid4().hex[:10]}"
        tracker = _StateTracker(HealingState.IDLE)
        tracker.transition(
            HealingState.ERROR_CAPTURED,
            f"{error.error_type}:{error.source_url}:{error.line}",
        )

        # 1. Strict PathJail validation
        try:
            target_path = self.jail.map_browser_source_url(error.source_url)
            rel_path = target_path.relative_to(self.jail.root).as_posix()
        except PathJailViolationError as exc:
            tracker.transition(HealingState.HALTED, f"path_jail_violation:{error.source_url}")
            self.gate.record_event(action_id, "DENY", f"path_jail_violation: {exc}")
            trace = tracker.trace()
            receipt = self.otel.emit(
                event_type="security_incident_event",
                severity="CRITICAL",
                summary=f"Blocked browser self-healing path traversal: {error.source_url}",
                attributes={
                    "incident_kind": "path_jail_violation",
                    "source_url": error.source_url,
                    "blocked": True,
                    "final_state": tracker.current.value,
                    "transition_count": len(trace),
                },
            )
            return HealingOutcome(
                status="blocked_security",
                rel_path=None,
                strategy=None,
                snapshot_id=None,
                rolled_back=False,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                reason=str(exc),
                otel_receipt=receipt,
                final_state=tracker.current.value,
                state_trace=trace,
            )

        # 2. Assemble source excerpt & HealingContextEnvelope when file exists inside jail
        source_text: Optional[str] = None
        envelope: Optional[HealingContextEnvelope] = None
        if target_path.is_file():
            source_text = target_path.read_text(encoding="utf-8", errors="replace")
            src_lines = source_text.splitlines()
            lo = max(0, error.line - 4)
            hi = min(len(src_lines), error.line + 3)
            excerpt = "\n".join(f"{i + 1}: {src_lines[i]}" for i in range(lo, hi))
            envelope = HealingContextEnvelope(
                schema="hgb-apex-gov-v1",
                action_id=action_id,
                risk_class="reversible_workspace",
                workspace_rel_path=rel_path,
                error=asdict(error),
                source_excerpt=excerpt,
                created_at_iso=datetime.now(timezone.utc).isoformat(),
            )
            tracker.transition(HealingState.CONTEXT_ASSEMBLED, f"envelope_ready:{rel_path}")

        # 3. SovereignAlignmentGate kill-switch & budget authorization
        tracker.transition(HealingState.GOVERNANCE_CHECK, f"authorize_patch:{rel_path}")
        try:
            self.gate.authorize_patch(action_id, rel_path)
        except GovernanceHaltError as exc:
            tracker.transition(HealingState.HALTED, f"governance_halt:{rel_path}")
            trace = tracker.trace()
            receipt = self.otel.emit(
                event_type="security_incident_event",
                severity="WARN",
                summary=f"Self-healing halted by governance gate on {rel_path}",
                attributes={
                    "incident_kind": "governance_halt",
                    "rel_path": rel_path,
                    "reason": str(exc),
                    "final_state": tracker.current.value,
                    "transition_count": len(trace),
                },
            )
            return HealingOutcome(
                status="blocked_governance",
                rel_path=rel_path,
                strategy=None,
                snapshot_id=None,
                rolled_back=False,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                reason=str(exc),
                governance_envelope=envelope.to_dict() if envelope is not None else None,
                otel_receipt=receipt,
                final_state=tracker.current.value,
                state_trace=trace,
            )

        # 4. Per-file retry cap & target existence check
        used = self._attempt_counts.get(rel_path, 0) + 1
        self._attempt_counts[rel_path] = used
        if used > self.max_attempts_per_file:
            tracker.transition(HealingState.HALTED, f"retry_cap_exceeded:{rel_path}")
            self.gate.record_event(action_id, "DENY", f"retry_cap_exceeded:{rel_path}")
            return HealingOutcome(
                status="unfixable",
                rel_path=rel_path,
                strategy=None,
                snapshot_id=None,
                rolled_back=False,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                reason=f"Exceeded max_attempts_per_file ({self.max_attempts_per_file}) for {rel_path}",
                governance_envelope=envelope.to_dict() if envelope is not None else None,
                final_state=tracker.current.value,
                state_trace=tracker.trace(),
            )

        if source_text is None or envelope is None:
            tracker.transition(HealingState.HALTED, f"target_missing:{rel_path}")
            self.gate.record_event(action_id, "SKIP", f"target_missing:{rel_path}")
            return HealingOutcome(
                status="unfixable",
                rel_path=rel_path,
                strategy=None,
                snapshot_id=None,
                rolled_back=False,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                reason=f"Source file not found inside workspace: {rel_path}",
                final_state=tracker.current.value,
                state_trace=tracker.trace(),
            )

        # 5. Capture Chrono-Warp snapshot prior to patch proposal / mutation
        snap = self.snapshots.capture(target_path)
        tracker.transition(HealingState.SNAPSHOT_CAPTURED, f"snapshot:{snap.snapshot_id}")

        # 6. Propose syntax-verified deterministic AST/structural patch
        proposal = self.patcher.propose_patch(target_path, source_text, error, envelope)
        if proposal is None or not proposal.syntax_verified:
            tracker.transition(HealingState.HALTED, f"no_verified_patch:{rel_path}")
            self.gate.record_event(action_id, "UNFIXABLE", f"no_verified_patch:{rel_path}")
            trace = tracker.trace()
            receipt = self.otel.emit(
                event_type="autonomous_healing_event",
                severity="WARN",
                summary=f"No verified AST patch available for {rel_path}",
                attributes={
                    "rel_path": rel_path,
                    "status": "unfixable",
                    "error_message": error.message[:256],
                    "final_state": tracker.current.value,
                    "transition_count": len(trace),
                },
            )
            return HealingOutcome(
                status="unfixable",
                rel_path=rel_path,
                strategy=None,
                snapshot_id=snap.snapshot_id,
                rolled_back=False,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                reason="No deterministic or LLM-verified patch matched error",
                governance_envelope=envelope.to_dict(),
                otel_receipt=receipt,
                final_state=tracker.current.value,
                state_trace=trace,
            )

        # 7. Atomically write verified patch, dispatch HMR re-render & verify health
        atomic_write_bytes(target_path, proposal.patched_source.encode("utf-8"))
        tracker.transition(HealingState.AST_PATCHED, f"{proposal.strategy}:{rel_path}")

        tracker.transition(HealingState.HOT_RELOAD_DISPATCHED, f"render_and_check:{rel_path}")
        post_health = self.render_and_check(rel_path)
        if post_health.healthy and not post_health.errors:
            self._attempt_counts[rel_path] = 0
            tracker.transition(HealingState.HEALTH_VERIFIED, f"healthy:{rel_path}")
            self.gate.record_event(action_id, "HEALED", f"{proposal.strategy}:{rel_path}")
            trace = tracker.trace()
            receipt = self.otel.emit(
                event_type="autonomous_healing_event",
                severity="INFO",
                summary=f"Self-healed {rel_path} via {proposal.strategy}",
                attributes={
                    "rel_path": rel_path,
                    "strategy": proposal.strategy,
                    "snapshot_id": snap.snapshot_id,
                    "status": "healed",
                    "rolled_back": False,
                    "final_state": tracker.current.value,
                    "transition_count": len(trace),
                },
            )
            return HealingOutcome(
                status="healed",
                rel_path=rel_path,
                strategy=proposal.strategy,
                snapshot_id=snap.snapshot_id,
                rolled_back=False,
                duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
                reason=proposal.description,
                governance_envelope=envelope.to_dict(),
                otel_receipt=receipt,
                final_state=tracker.current.value,
                state_trace=trace,
            )

        # 8. Post-patch health check failed -> automatic Chrono-Warp rollback
        self.snapshots.rollback(snap.snapshot_id)
        tracker.transition(HealingState.ROLLED_BACK, f"rollback:{snap.snapshot_id}")
        self.gate.record_event(action_id, "ROLLBACK", f"post_patch_unhealthy:{rel_path}:{snap.snapshot_id}")
        trace = tracker.trace()
        receipt = self.otel.emit(
            event_type="autonomous_healing_event",
            severity="WARN",
            summary=f"Rolled back {rel_path} to {snap.snapshot_id} after failed browser health check",
            attributes={
                "rel_path": rel_path,
                "strategy": proposal.strategy,
                "snapshot_id": snap.snapshot_id,
                "status": "rolled_back",
                "rolled_back": True,
                "remaining_errors": len(post_health.errors),
                "final_state": tracker.current.value,
                "transition_count": len(trace),
            },
        )
        return HealingOutcome(
            status="rolled_back",
            rel_path=rel_path,
            strategy=proposal.strategy,
            snapshot_id=snap.snapshot_id,
            rolled_back=True,
            duration_ms=round((time.monotonic() - t0) * 1000.0, 2),
            reason="Post-patch browser health check failed; automatically rolled back",
            governance_envelope=envelope.to_dict(),
            otel_receipt=receipt,
            final_state=tracker.current.value,
            state_trace=trace,
        )


__all__ = [
    "HealingState",
    "HealingTransition",
    "PathJailViolationError",
    "GovernanceHaltError",
    "WorkspacePathJail",
    "GovernanceAuditEntry",
    "GovernanceGateAdapter",
    "BrowserErrorPayload",
    "HealingContextEnvelope",
    "ChronoWarpSnapshot",
    "atomic_write_bytes",
    "ChronoWarpSnapshotStore",
    "PatchProposal",
    "DeterministicAstPatcher",
    "OtelHealingEmitter",
    "BrowserHealthReport",
    "HealingOutcome",
    "SelfHealingOrchestrator",
]
