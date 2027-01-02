#!/usr/bin/env python3
"""Opencode <-> Hagibis Secure Execution Bridge & Google Gemini Reasoning Client.

Connects an Opencode code-generation event stream to Hagibis's loopback
`POST /v1/opencode/execute/stream` SSE orchestration API with:
- Fail-closed Pre-Egress DLP scrubbing (mirrors `egress_dlp_firewall.rs`)
- PathJail relative-path validation (blocks `..`, leading `/`, `\\`, NUL)
- Deterministic pre-LLM failure classification
- Google Gemini structured JSON reasoning (`google-genai` SDK, optional)
- Ed25519 envelope signing (`pynacl`, optional)
- Independent BLAKE3 audit chain verification (`blake3`, optional)

Run offline self-tests with zero third-party pip packages:
    python3 scripts/opencode_hagibis_bridge.py --self-test
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import re
import sys
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Any, AsyncIterator, Callable

try:
    import blake3 as _blake3_mod  # type: ignore
except ImportError:
    _blake3_mod = None

try:
    import httpx as _httpx_mod  # type: ignore
except ImportError:
    _httpx_mod = None

try:
    from google import genai as _genai_mod  # type: ignore
    from google.genai import types as _genai_types  # type: ignore
except ImportError:
    _genai_mod = None
    _genai_types = None

try:
    from nacl.signing import SigningKey as _SigningKey  # type: ignore
except ImportError:
    _SigningKey = None

OPENCODE_SCHEMA_VERSION = "opencode.hgb.exec.v1"
MAX_REPAIR_ATTEMPTS = 3
MAX_DLP_INPUT_BYTES = 4 * 1024 * 1024
MAX_WASM_MEMORY_BYTES = 512 * 65536  # 32 MiB

# =============================================================================
# 1. Core Contracts & Validators
# =============================================================================


class FsmAction(str, Enum):
    REWRITE_CODE = "REWRITE_CODE"
    REQUEST_DEPENDENCY = "REQUEST_DEPENDENCY"
    PASS_TO_USER = "PASS_TO_USER"
    ABORT_ROLLBACK = "ABORT_ROLLBACK"


class RootCauseClass(str, Enum):
    COMPILER_SYNTAX = "COMPILER_SYNTAX"
    COMPILER_TYPE_OR_SYMBOL = "COMPILER_TYPE_OR_SYMBOL"
    RUNTIME_PANIC = "RUNTIME_PANIC"
    WASM_TRAP_OR_FUEL = "WASM_TRAP_OR_FUEL"
    CONTRACT_COUNTEREXAMPLE = "CONTRACT_COUNTEREXAMPLE"
    FORMAL_INVARIANT_REFUTED = "FORMAL_INVARIANT_REFUTED"
    EFFECT_POLICY_DENIED = "EFFECT_POLICY_DENIED"
    MISSING_TOOL_OR_DEP = "MISSING_TOOL_OR_DEP"
    SECURITY_OR_KILL_SWITCH = "SECURITY_OR_KILL_SWITCH"
    ENVIRONMENT_OR_UNKNOWN = "ENVIRONMENT_OR_UNKNOWN"


def blake3_hex(data: bytes) -> str:
    """Compute BLAKE3 hex digest (requires `blake3` package in production)."""
    if _blake3_mod is None:
        raise RuntimeError(
            "The 'blake3' package is required to verify real Hagibis BLAKE3 audit chains."
        )
    return _blake3_mod.blake3(data).hexdigest()


def is_safe_relative_artifact_path(raw: str) -> bool:
    """Mirror of Rust `opencode_bridge::is_safe_relative_artifact_path`."""
    if not raw or "\x00" in raw or "\\" in raw or raw.startswith("/"):
        return False
    parts = PurePosixPath(raw).parts
    return all(part not in ("..", "/", "") for part in parts)


def is_loopback_base_url(url: str) -> bool:
    """Enforce Hagibis loopback-only policy (127.0.0.1 / localhost / [::1]) with valid port."""
    if not url or any(ch.isspace() for ch in url):
        return False
    m = re.match(
        r"^https?://(?P<host>127\.0\.0\.1|localhost|\[::1\])(?::(?P<port>\d{1,5}))?\Z",
        url,
        re.IGNORECASE,
    )
    if not m:
        return False
    port_s = m.group("port")
    if port_s is not None:
        port = int(port_s)
        return 1 <= port <= 65535
    return True


@dataclass
class CodeArtifact:
    relative_path: str
    content_utf8: str
    digest_hex: str

    def __post_init__(self) -> None:
        if not is_safe_relative_artifact_path(self.relative_path):
            raise ValueError(f"PathJail violation in relative_path: {self.relative_path!r}")

    def to_wire(self) -> dict[str, Any]:
        return {
            "relativePath": self.relative_path,
            "contentUtf8": self.content_utf8,
            "blake3Hex": self.digest_hex,
        }


@dataclass
class AuditEntry:
    seq: int
    timestamp_ms: int
    action_id: str
    decision: str
    reason: str
    prev_hash: str
    entry_hash: str


@dataclass
class SandboxRunResult:
    passed: bool = False
    kill_switch_blocked: bool = False
    effect_policy_denied: bool = False
    exit_code: int | None = None
    stdout: str = ""
    stderr: str = ""
    trap_kind: str | None = None
    counterexamples: list[dict[str, Any]] = field(default_factory=list)
    checkpoint_id: str | None = None
    audit_chain_valid: bool = False
    latest_audit_hash: str = ""
    audit_entries: list[AuditEntry] = field(default_factory=list)


# =============================================================================
# 2. Fail-Closed Pre-Egress DLP & BLAKE3 Audit Chain Verifier
# =============================================================================

_DLP_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS_ACCESS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GCP_API_KEY", re.compile(r"\bAIza[0-9A-Za-z\-_]{35,128}\b")),
    (
        "GITHUB_TOKEN",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,256}|github_pat_[A-Za-z0-9_]{20,256})\b"),
    ),
    ("OPENAI_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,256}\b")),
    ("ANTHROPIC_KEY", re.compile(r"\bsk-ant-[A-Za-z0-9\-_]{20,256}\b")),
    ("STRIPE_KEY", re.compile(r"\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,256}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{16,256}\b")),
    ("GOOGLE_OAUTH_TOKEN", re.compile(r"\bya29\.[A-Za-z0-9\-_]{20,512}\b")),
    ("JWT_TOKEN", re.compile(r"\beyJ[A-Za-z0-9_-]{10,1024}\.[A-Za-z0-9_-]{10,2048}\.[A-Za-z0-9_-]{10,1024}\b")),
    (
        "PEM_PRIVATE_KEY",
        re.compile(
            r"-----BEGIN [A-Z ]{0,40}PRIVATE KEY-----[\s\S]{0,16384}?(?:-----END [A-Z ]{0,40}PRIVATE KEY-----|\Z)"
        ),
    ),
    ("BEARER_SECRET", re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9\-._~+/]{20,2048}={0,4})")),
    (
        "DB_URI_SECRET",
        re.compile(r"(?i)\b([a-z][a-z0-9+.-]{1,31}://[^:\s/@]{1,128}:)([^@\s/]{1,512})(@)"),
    ),
]


def scrub_egress_fail_closed(text: str) -> tuple[str, int]:
    """Fail-closed secret scrubber executed before any outbound LLM call."""
    try:
        raw = text.encode("utf-8", errors="strict")
    except UnicodeEncodeError:
        return "<HGB_REDACTED_ENCODING_ERROR>", 1
    if len(raw) > MAX_DLP_INPUT_BYTES:
        return "<HGB_REDACTED_OVERSIZED_PAYLOAD>", 1
    redacted = text
    hits = 0
    for kind, pattern in _DLP_PATTERNS:

        def _repl(match: re.Match[str], k: str = kind) -> str:
            nonlocal hits
            hits += 1
            if match.lastindex == 3:
                return f"{match.group(1)}<HGB_REDACTED_{k}>{match.group(3)}"
            if match.lastindex == 2:
                return f"{match.group(1)}<HGB_REDACTED_{k}>"
            return f"<HGB_REDACTED_{k}>"

        redacted = pattern.sub(_repl, redacted)
    return redacted, hits


def verify_audit_chain(
    entries: list[AuditEntry],
    expected_head: str,
    hash_fn: Callable[[bytes], str] = blake3_hex,
) -> bool:
    """Verify append-only hash linkage, genesis link & head commitment against truncation/tampering."""
    import hmac

    if not entries:
        return False
    prev = "0" * 64
    for e in entries:
        if not hmac.compare_digest(e.prev_hash, prev):
            return False
        preimage = (
            f"hgb-align-audit-v1|{e.seq}|{e.timestamp_ms}|{e.action_id}"
            f"|{e.decision}|{e.reason}|{e.prev_hash}"
        )
        computed = hash_fn(preimage.encode("utf-8"))
        if not hmac.compare_digest(computed, e.entry_hash):
            return False
        prev = e.entry_hash
    return hmac.compare_digest(prev, expected_head)


def classify_failure_deterministically(run: SandboxRunResult) -> RootCauseClass:
    """Deterministic pre-LLM classifier; never delegates security classes to the LLM."""
    if run.kill_switch_blocked:
        return RootCauseClass.SECURITY_OR_KILL_SWITCH
    if run.effect_policy_denied:
        return RootCauseClass.EFFECT_POLICY_DENIED
    if run.trap_kind in {"fuel_exhausted", "epoch_timeout", "bounds_violation", "trap"}:
        return RootCauseClass.WASM_TRAP_OR_FUEL
    if run.counterexamples:
        return RootCauseClass.CONTRACT_COUNTEREXAMPLE
    stderr = run.stderr
    if "[FormalRefuted:" in stderr:
        return RootCauseClass.FORMAL_INVARIANT_REFUTED
    if any(
        code in stderr
        for code in ("E0308", "E0425", "E0432", "E0433", "TypeError", "NameError")
    ):
        return RootCauseClass.COMPILER_TYPE_OR_SYMBOL
    if (
        "SyntaxError" in stderr
        or "WAT parse error" in stderr
        or "WAT compile error" in stderr
        or "parse error" in stderr.lower()
    ):
        return RootCauseClass.COMPILER_SYNTAX
    if "missing_tool" in stderr or "ModuleNotFoundError" in stderr:
        return RootCauseClass.MISSING_TOOL_OR_DEP
    if "panicked at" in stderr or (run.exit_code not in (None, 0)):
        return RootCauseClass.RUNTIME_PANIC
    return RootCauseClass.ENVIRONMENT_OR_UNKNOWN


# =============================================================================
# 3. Async Opencode <-> Hagibis <-> Gemini Orchestrator Client
# =============================================================================

_GEMINI_DECISION_SCHEMA: dict[str, Any] = {
    "type": "OBJECT",
    "required": ["action", "confidence", "rootCauseClass", "rationale"],
    "properties": {
        "action": {
            "type": "STRING",
            "enum": ["REWRITE_CODE", "REQUEST_DEPENDENCY", "PASS_TO_USER", "ABORT_ROLLBACK"],
        },
        "confidence": {"type": "NUMBER"},
        "rootCauseClass": {"type": "STRING"},
        "rationale": {"type": "STRING"},
        "patch": {
            "type": "OBJECT",
            "properties": {
                "targetFile": {"type": "STRING"},
                "replacementContent": {"type": "STRING"},
            },
        },
    },
}


class OpencodeHagibisClient:
    """Async client bridging Opencode generation events to Hagibis `/v1/opencode/execute/stream`."""

    def __init__(
        self,
        hgbd_base_url: str = "http://127.0.0.1:8083",
        mcp_token_path: Path = Path.home() / ".hgb" / "mcp_auth_token",
    ) -> None:
        if not is_loopback_base_url(hgbd_base_url):
            raise ValueError(f"Hagibis loopback-only policy violated: {hgbd_base_url!r}")
        if _httpx_mod is None:
            raise RuntimeError("Install 'httpx' to run live OpencodeHagibisClient calls.")
        self.hgbd_base_url = hgbd_base_url.rstrip("/")
        self.bearer_token = (
            os.environ.get("HGB_MCP_AUTH_TOKEN")
            or mcp_token_path.read_text(encoding="utf-8").strip()
        )
        self._signing_key = _SigningKey.generate() if _SigningKey is not None else None
        self._genai_client = (
            _genai_mod.Client(api_key=os.environ["GEMINI_API_KEY"])
            if (_genai_mod is not None and os.environ.get("GEMINI_API_KEY"))
            else None
        )

    def _sign_envelope(self, idempotency_key: str, artifacts: list[CodeArtifact]) -> str | None:
        if self._signing_key is None or _blake3_mod is None:
            return None
        digest = blake3_hex(
            "|".join(f"{a.relative_path}:{a.digest_hex}" for a in artifacts).encode("utf-8")
        )
        msg = f"hgb-action-v1|{idempotency_key}|{digest}".encode("utf-8")
        return self._signing_key.sign(msg).signature.hex()

    async def stream_execute(
        self,
        workspace_root: str,
        session_id: str,
        turn_id: str,
        target: str,
        entrypoint: str,
        artifacts: list[CodeArtifact],
        allowed_effects: list[str] | None = None,
        auto_repair: bool = False,
        gemini_model: str = "gemini-2.5-flash",
        wall_timeout_ms: int = 10_000,
    ) -> AsyncIterator[dict[str, Any]]:
        idem_key = f"{session_id}:{turn_id}:{uuid.uuid4()}"
        canonical_root = str(Path(workspace_root).resolve())
        project_id = (
            blake3_hex(canonical_root.encode("utf-8"))[:16]
            if _blake3_mod is not None
            else hashlib.sha256(canonical_root.encode("utf-8")).hexdigest()[:16]
        )
        payload = {
            "schemaVersion": OPENCODE_SCHEMA_VERSION,
            "idempotencyKey": idem_key,
            "sessionId": session_id,
            "turnId": turn_id,
            "workspace": {"root": canonical_root, "projectId": project_id},
            "target": target,
            "entrypoint": entrypoint,
            "artifacts": [a.to_wire() for a in artifacts],
            "capabilities": {
                "allowedEffects": allowed_effects or ["Pure"],
                "readRoots": [],
                "writeRoots": [],
                "allowLoopbackEgress": False,
                "allowedEgressHosts": [],
                "allowHitlPrivileged": False,
            },
            "limits": {
                "wallTimeoutMs": wall_timeout_ms,
                "wasmFuelQuota": 10_000_000,
                "maxMemoryBytes": MAX_WASM_MEMORY_BYTES,
                "maxStdoutBytes": 4 * 1024 * 1024,
                "maxStderrBytes": 256 * 1024,
            },
            "autoRepair": {
                "enabled": auto_repair,
                "maxAttempts": MAX_REPAIR_ATTEMPTS,
                "geminiModel": gemini_model,
                "autoCommitOnGreen": False,
            },
            "envelopeEd25519SigHex": self._sign_envelope(idem_key, artifacts),
        }
        headers = {
            "Authorization": f"Bearer {self.bearer_token}",
            "Accept": "text/event-stream",
            "X-Hagibis-Idempotency-Key": idem_key,
        }
        async with _httpx_mod.AsyncClient(
            timeout=(wall_timeout_ms / 1000.0) + 10.0, follow_redirects=False
        ) as client:
            async with client.stream(
                "POST",
                f"{self.hgbd_base_url}/v1/opencode/execute/stream",
                json=payload,
                headers=headers,
            ) as resp:
                if resp.status_code == 423:
                    yield {"type": "terminal", "status": "kill_switch_blocked", "rolledBack": True}
                    return
                resp.raise_for_status()
                async for line in resp.aiter_lines():
                    if len(line) > MAX_DLP_INPUT_BYTES:
                        raise ValueError("SSE frame exceeded 4 MiB ceiling")
                    if not line.startswith("data:"):
                        continue
                    raw = line[5:].strip()
                    if not raw or raw == "[DONE]":
                        continue
                    yield json.loads(raw)

    async def reason_locally_with_gemini(
        self,
        model: str,
        root_cause: RootCauseClass,
        raw_context: str,
    ) -> dict[str, Any]:
        """Optional client-side Gemini fallback with fail-closed DLP scrubbing."""
        if self._genai_client is None or _genai_types is None:
            raise RuntimeError("google-genai SDK or GEMINI_API_KEY not configured.")
        scrubbed, _ = scrub_egress_fail_closed(raw_context)
        if scrubbed.startswith("<HGB_REDACTED_OVERSIZED"):
            return {
                "action": FsmAction.ABORT_ROLLBACK.value,
                "confidence": 1.0,
                "rootCauseClass": RootCauseClass.SECURITY_OR_KILL_SWITCH.value,
                "rationale": "Fail-closed: context exceeded DLP 4 MiB ceiling.",
            }
        resp = await asyncio.wait_for(
            asyncio.to_thread(
                self._genai_client.models.generate_content,
                model=model,
                contents=f"rootCauseClass={root_cause.value}\n{scrubbed}",
                config=_genai_types.GenerateContentConfig(
                    temperature=0.0,
                    response_mime_type="application/json",
                    response_schema=_GEMINI_DECISION_SCHEMA,
                ),
            ),
            timeout=45.0,
        )
        return json.loads(resp.text)


# =============================================================================
# 4. Offline Self-Test Suite (`--self-test`)
# =============================================================================


def _run_self_tests() -> int:
    # 1. PathJail validator
    assert is_safe_relative_artifact_path("src/main.wat")
    assert not is_safe_relative_artifact_path("../etc/passwd")
    assert not is_safe_relative_artifact_path("/etc/passwd")
    assert not is_safe_relative_artifact_path("foo\\bar.wat")
    assert not is_safe_relative_artifact_path("a\x00b.wat")

    # 2. Loopback enforcement
    assert is_loopback_base_url("http://127.0.0.1:8083")
    assert is_loopback_base_url("http://localhost:8083")
    assert is_loopback_base_url("http://[::1]:8083")
    assert not is_loopback_base_url("http://evil.example:8083")
    assert not is_loopback_base_url("http://169.254.169.254")
    assert not is_loopback_base_url("http://localhost:99999")
    assert not is_loopback_base_url("http://127.0.0.1:80.evil.com")

    # 3. Fail-closed DLP scrubber
    dirty = (
        "aws=AKIAIOSFODNN7EXAMPLE "
        "gcp=AIzaSyDummyKeyValueForUnitTest1234567890 "
        "gh=ghp_1234567890abcdefghijklmnop "
        "oai=sk-proj-1234567890abcdefghijklmnop "
        "hdr='Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9abc' "
        "db=postgres://admin:supersecretpw@127.0.0.1:5432/app "
        "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
    )
    cleaned, hits = scrub_egress_fail_closed(dirty)
    assert hits >= 6, f"expected >=6 redactions, got {hits}"
    for leak in ("AKIAIOSFODNN7EXAMPLE", "supersecretpw", "MIIE", "ghp_123456"):
        assert leak not in cleaned, f"DLP leak detected: {leak}"

    oversized, over_hits = scrub_egress_fail_closed("A" * (MAX_DLP_INPUT_BYTES + 1))
    assert oversized == "<HGB_REDACTED_OVERSIZED_PAYLOAD>" and over_hits == 1

    # 4. Deterministic classifier
    assert (
        classify_failure_deterministically(SandboxRunResult(kill_switch_blocked=True))
        == RootCauseClass.SECURITY_OR_KILL_SWITCH
    )
    assert (
        classify_failure_deterministically(SandboxRunResult(effect_policy_denied=True))
        == RootCauseClass.EFFECT_POLICY_DENIED
    )
    assert (
        classify_failure_deterministically(SandboxRunResult(trap_kind="fuel_exhausted"))
        == RootCauseClass.WASM_TRAP_OR_FUEL
    )
    assert (
        classify_failure_deterministically(SandboxRunResult(stderr="error[E0308]: mismatched types"))
        == RootCauseClass.COMPILER_TYPE_OR_SYMBOL
    )

    # 5. Hash chain verification (valid, tampered, truncated) using sha256 fallback for stdlib test
    test_hash = (
        blake3_hex
        if _blake3_mod is not None
        else (lambda b: hashlib.sha256(b).hexdigest())
    )
    prev = "0" * 64
    chain: list[AuditEntry] = []
    for seq in (1, 2, 3):
        ts = int(time.time() * 1000) + seq
        preimage = f"hgb-align-audit-v1|{seq}|{ts}|act-{seq}|ALLOW|ok|{prev}"
        digest = test_hash(preimage.encode("utf-8"))
        chain.append(AuditEntry(seq, ts, f"act-{seq}", "ALLOW", "ok", prev, digest))
        prev = digest

    assert verify_audit_chain(chain, prev, hash_fn=test_hash)
    assert not verify_audit_chain(chain[:-1], prev, hash_fn=test_hash)  # tail truncation
    assert not verify_audit_chain(chain[1:], prev, hash_fn=test_hash)   # head truncation
    tampered = list(chain)
    tampered[1] = AuditEntry(
        chain[1].seq,
        chain[1].timestamp_ms,
        chain[1].action_id,
        "DENY",
        chain[1].reason,
        chain[1].prev_hash,
        chain[1].entry_hash,
    )
    assert not verify_audit_chain(tampered, prev, hash_fn=test_hash)

    print("opencode_hagibis_bridge.py self-test OK (5/5 suites passed)")
    return 0


def _run_extreme_tests() -> int:
    # 1. ReDoS catastrophic-backtracking resistance (< 250ms per 100 KiB adversarial input)
    redos_inputs = [
        "-----BEGIN PRIVATE KEY-----" + ("A" * 100_000),
        "Bearer " + ("A" * 100_000) + "!",
        "postgres://user:" + ("p" * 100_000),
        "sk-proj-" + ("a" * 100_000) + "!",
    ]
    for sample in redos_inputs:
        t0 = time.monotonic()
        _, _ = scrub_egress_fail_closed(sample)
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert elapsed_ms < 250.0, f"ReDoS regression: {elapsed_ms:.1f}ms on len={len(sample)}"

    # 2. Lone UTF-16 surrogate & 4 MiB + 1 byte fail-closed boundaries
    sur, sur_hits = scrub_egress_fail_closed("prefix \ud800 suffix")
    assert sur == "<HGB_REDACTED_ENCODING_ERROR>" and sur_hits == 1
    big, big_hits = scrub_egress_fail_closed("Z" * (MAX_DLP_INPUT_BYTES + 1))
    assert big == "<HGB_REDACTED_OVERSIZED_PAYLOAD>" and big_hits == 1

    # 3. 12-secret soup: zero leaks allowed
    soup = " | ".join([
        "AKIAIOSFODNN7EXAMPLE",
        "AIzaSyDummyKeyValueForUnitTest1234567890",
        "ghp_1234567890abcdefghijklmnopqrstuvwxyz",
        "github_pat_1234567890abcdefghijklmnop",
        "sk-proj-1234567890abcdefghijklmnop",
        "sk-ant-api03-1234567890abcdefghijklmnop",
        "sk_live_1234567890abcdef",
        "xoxb-123456789012-123456789012-secret",
        "ya29.a0AfH6SMBxDummyGoogleOAuthTokenValue12345",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signatureVal",
        "-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIPartial\n-----END EC PRIVATE KEY-----",
        "Bearer abcdefghijklmnopqrstuvwxyz123456",
        "redis://default:RedisSuperSecret42@127.0.0.1:6379/0",
    ])
    cleaned, hits = scrub_egress_fail_closed(soup)
    assert hits >= 12, f"expected >=12 secret redactions, got {hits}"
    for leak in (
        "AKIAIOSFODNN7EXAMPLE",
        "AIzaSyDummyKeyValue",
        "ghp_123456",
        "github_pat_123456",
        "sk-proj-123456",
        "sk-ant-api03",
        "sk_live_123456",
        "xoxb-123456",
        "ya29.a0AfH6SMBx",
        "eyJhbGciOiJIUzI1NiJ9",
        "MHcCAQEEIPartial",
        "RedisSuperSecret42",
    ):
        assert leak not in cleaned, f"Extreme DLP leak: {leak}"

    # 4. PathJail & loopback normalization bombs
    for bad_path in ("foo/../../etc", "a/b/..", "x\x00y", "a\\b", "/etc/shadow"):
        assert not is_safe_relative_artifact_path(bad_path), f"PathJail allowed {bad_path!r}"
    for bad_url in (
        "http://127.0.0.1:80@evil.com",
        "http://localhost:0",
        "http://localhost:65536",
        "http://[::1]:8083/extra",
        "http://127.0.0.1:8083\n",
        "http://localhost:8083.evil.com",
    ):
        assert not is_loopback_base_url(bad_url), f"Loopback allowed {bad_url!r}"

    # 5. 50-entry audit chain extreme forgery gauntlet
    test_hash = (
        blake3_hex if _blake3_mod is not None else (lambda b: hashlib.sha256(b).hexdigest())
    )
    prev = "0" * 64
    chain: list[AuditEntry] = []
    for seq in range(1, 51):
        ts = int(time.time() * 1000) + seq
        pre = f"hgb-align-audit-v1|{seq}|{ts}|act-{seq}|ALLOW|ok|{prev}"
        digest = test_hash(pre.encode("utf-8"))
        chain.append(AuditEntry(seq, ts, f"act-{seq}", "ALLOW", "ok", prev, digest))
        prev = digest

    assert verify_audit_chain(chain, prev, hash_fn=test_hash)
    assert not verify_audit_chain(chain[1:], prev, hash_fn=test_hash)         # head drop
    assert not verify_audit_chain(chain[:-1], prev, hash_fn=test_hash)        # tail drop
    assert not verify_audit_chain(chain[:20] + chain[21:], prev, hash_fn=test_hash)  # interior delete
    swapped = list(chain)
    swapped[10], swapped[11] = swapped[11], swapped[10]
    assert not verify_audit_chain(swapped, prev, hash_fn=test_hash)           # reorder
    flipped = list(chain)
    last = flipped[-1]
    bad_d = ("0" if last.entry_hash[0] != "0" else "1") + last.entry_hash[1:]
    flipped[-1] = AuditEntry(last.seq, last.timestamp_ms, last.action_id, last.decision, last.reason, last.prev_hash, bad_d)
    assert not verify_audit_chain(flipped, prev, hash_fn=test_hash)           # 1-nibble flip
    bad_gen = list(chain)
    e0 = bad_gen[0]
    bad_gen[0] = AuditEntry(e0.seq, e0.timestamp_ms, e0.action_id, e0.decision, e0.reason, "1" * 64, e0.entry_hash)
    assert not verify_audit_chain(bad_gen, prev, hash_fn=test_hash)           # wrong genesis

    # 6. Canonical v3 Ed25519 envelope preimage sensitivity across all protected fields
    sample_env = {
        "schemaVersion": "hgb.opencode.v1",
        "idempotencyKey": "idem-canon-1",
        "sessionId": "sess-1",
        "turnId": "turn-1",
        "workspace": {"root": "/tmp/ws", "projectId": "0123456789abcdef"},
        "target": "wasm_wit",
        "entrypoint": "run",
        "artifacts": [
            {
                "relativePath": "main.wat",
                "blake3Hex": "a" * 64,
                "contentUtf8": "(module)",
                "wasmBase64": None,
            }
        ],
        "capabilities": {"allowedEffects": ["Pure"]},
        "limits": {"maxFuel": 5_000_000},
        "autoRepair": {"enabled": True, "maxAttempts": 3},
    }
    base_msg = canonical_opencode_envelope_message(sample_env)
    assert base_msg.startswith(b"hgb-opencode-envelope-v3|")
    for field, mutated in (
        ("entrypoint", "evil_entry"),
        ("limits", {"maxFuel": 5_000_001}),
        ("capabilities", {"allowedEffects": ["FS"]}),
        ("autoRepair", {"enabled": True, "maxAttempts": 99}),
    ):
        alt = dict(sample_env)
        alt[field] = mutated
        assert canonical_opencode_envelope_message(alt) != base_msg, f"Unbound field {field}"

    print("opencode_hagibis_bridge.py extreme-test OK (6/6 stress suites passed)")
    return 0


def canonical_opencode_envelope_message(payload: dict[str, Any]) -> bytes:
    """Mirror Rust `canonical_opencode_envelope_message` for full payload Ed25519 signing."""
    def _lp(b: bytes) -> bytes:
        return len(b).to_bytes(8, "little") + b

    def _opt_lp(s: Optional[str]) -> bytes:
        if s is None:
            return b"\x00"
        return b"\x01" + _lp(s.encode("utf-8"))

    ws = payload.get("workspace") or {}
    parts = [
        b"hgb-opencode-envelope-v3|",
        _lp(str(payload.get("schemaVersion", "")).encode("utf-8")),
        _lp(str(payload.get("idempotencyKey", "")).encode("utf-8")),
        _lp(str(payload.get("sessionId", "")).encode("utf-8")),
        _lp(str(payload.get("turnId", "")).encode("utf-8")),
        _lp(str(ws.get("root", "")).encode("utf-8")),
        _lp(str(ws.get("projectId", "")).encode("utf-8")),
        _lp(json.dumps(payload.get("target"), separators=(",", ":")).encode("utf-8")),
        _lp(str(payload.get("entrypoint", "")).encode("utf-8")),
    ]
    artifacts = payload.get("artifacts") or []
    parts.append(len(artifacts).to_bytes(8, "little"))
    for a in artifacts:
        parts.append(_lp(str(a.get("relativePath", "")).encode("utf-8")))
        parts.append(_lp(str(a.get("blake3Hex", "")).encode("utf-8")))
        parts.append(_opt_lp(a.get("contentUtf8")))
        parts.append(_opt_lp(a.get("wasmBase64")))
    for key in ("capabilities", "limits", "autoRepair"):
        parts.append(_lp(json.dumps(payload.get(key), separators=(",", ":")).encode("utf-8")))
    return b"".join(parts)


def main() -> int:
    parser = argparse.ArgumentParser(description="Opencode <-> Hagibis Bridge Client")
    parser.add_argument("--self-test", action="store_true", help="Run offline self-tests")
    parser.add_argument("--extreme-test", action="store_true", help="Run extreme/ReDoS stress tests")
    args = parser.parse_args()
    if args.self_test:
        rc = _run_self_tests()
        if rc != 0:
            return rc
    if args.extreme_test:
        return _run_extreme_tests()
    if not args.self_test:
        parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
