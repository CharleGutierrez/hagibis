#!/usr/bin/env python3
"""Zero-trust cryptographic signing, mTLS context builder, capability tokens,
and signed `unified_sandbox_policy.toml` verification for Hagibis MCP bridges.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import ssl
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, Mapping, Optional, Tuple


class ZeroTrustMcpError(PermissionError):
    """Raised when an MCP payload, token, or policy manifest fails cryptographic verification."""


def _canonical_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def _hmac_hex(secret: bytes, payload: bytes) -> str:
    return hmac.new(secret, payload, hashlib.sha256).hexdigest()


class NonceReplayGuard:
    """Thread-safe bounded replay-nonce ledger preventing MCP signature replay."""

    def __init__(self, max_entries: int = 8192) -> None:
        self._max = max(64, int(max_entries))
        self._lock = threading.Lock()
        self._seen: Dict[str, int] = {}

    def check_and_record(self, nonce: str, ts_ms: int, *, max_skew_ms: int = 300_000) -> bool:
        now_ms = time.time_ns() // 1_000_000
        if not nonce or abs(now_ms - int(ts_ms)) > max_skew_ms:
            return False
        with self._lock:
            if nonce in self._seen:
                return False
            if len(self._seen) >= self._max:
                cutoff = now_ms - max_skew_ms
                self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
                if len(self._seen) >= self._max:
                    keep_n = max(1, self._max // 2)
                    newest = sorted(self._seen.items(), key=lambda kv: kv[1], reverse=True)[:keep_n]
                    self._seen = dict(newest)
            self._seen[nonce] = int(ts_ms)
            return True


def sign_mcp_payload(
    secret: bytes,
    tool_name: str,
    arguments: Mapping[str, Any],
    *,
    nonce: Optional[str] = None,
    ts_ms: Optional[int] = None,
) -> Dict[str, Any]:
    """Signs an MCP tool invocation with RFC 2104 HMAC-SHA256 + replay nonce + timestamp."""
    if not secret:
        raise ValueError("MCP signing secret must be non-empty")
    eff_nonce = nonce or secrets.token_hex(16)
    eff_ts = (time.time_ns() // 1_000_000) if ts_ms is None else int(ts_ms)
    body = {"tool": str(tool_name), "arguments": dict(arguments), "nonce": eff_nonce, "ts_ms": eff_ts}
    sig = _hmac_hex(secret, b"hgb-mcp-v1|" + _canonical_bytes(body))
    return {**body, "sig_hmac_sha256": sig}


def verify_mcp_payload(
    secret: bytes,
    envelope: Mapping[str, Any],
    *,
    replay_guard: Optional[NonceReplayGuard] = None,
    max_skew_ms: int = 300_000,
) -> Tuple[str, Dict[str, Any]]:
    """Constant-time verification of a signed MCP payload envelope with replay protection."""
    if not secret:
        raise ZeroTrustMcpError("Missing MCP signing secret")
    provided_sig = str(envelope.get("sig_hmac_sha256") or "").strip().lower()
    if not provided_sig:
        raise ZeroTrustMcpError("Missing sig_hmac_sha256 on MCP envelope")
    tool = str(envelope.get("tool") or "")
    arguments = envelope.get("arguments")
    nonce = str(envelope.get("nonce") or "")
    ts_ms = int(envelope.get("ts_ms") or 0)
    if not isinstance(arguments, Mapping):
        raise ZeroTrustMcpError("MCP envelope arguments must be a mapping")
    body = {"tool": tool, "arguments": dict(arguments), "nonce": nonce, "ts_ms": ts_ms}
    expected_sig = _hmac_hex(secret, b"hgb-mcp-v1|" + _canonical_bytes(body))
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise ZeroTrustMcpError("MCP payload HMAC-SHA256 verification failed")
    if replay_guard is not None and not replay_guard.check_and_record(nonce, ts_ms, max_skew_ms=max_skew_ms):
        raise ZeroTrustMcpError("MCP payload rejected by replay/timestamp guard")
    return tool, dict(arguments)


def compute_policy_sha256(policy_path: Path) -> str:
    return hashlib.sha256(policy_path.read_bytes()).hexdigest()


def sign_policy_manifest(policy_path: Path, secret: bytes) -> Dict[str, Any]:
    """Produces a cryptographically signed envelope binding a sandbox policy file digest."""
    if not secret:
        raise ValueError("Policy signing secret must be non-empty")
    digest = compute_policy_sha256(policy_path)
    ts_ms = time.time_ns() // 1_000_000
    body = {"policy_name": policy_path.name, "policy_sha256": digest, "signed_at_ms": ts_ms}
    sig = _hmac_hex(secret, b"hgb-policy-v1|" + _canonical_bytes(body))
    return {**body, "sig_hmac_sha256": sig}


def verify_signed_policy_manifest(
    policy_path: Path,
    envelope: Mapping[str, Any],
    secret: bytes,
) -> bool:
    """Verifies that `policy_path` matches the signed digest and authentic HMAC-SHA256."""
    if not secret or not policy_path.is_file():
        raise ZeroTrustMcpError("Missing secret or policy file")
    provided_sig = str(envelope.get("sig_hmac_sha256") or "").strip().lower()
    body = {
        "policy_name": str(envelope.get("policy_name") or ""),
        "policy_sha256": str(envelope.get("policy_sha256") or ""),
        "signed_at_ms": int(envelope.get("signed_at_ms") or 0),
    }
    expected_sig = _hmac_hex(secret, b"hgb-policy-v1|" + _canonical_bytes(body))
    if not hmac.compare_digest(expected_sig, provided_sig):
        raise ZeroTrustMcpError("Policy manifest signature mismatch")
    actual_sha = compute_policy_sha256(policy_path)
    if not hmac.compare_digest(actual_sha, body["policy_sha256"].lower()):
        raise ZeroTrustMcpError("Policy manifest file digest tampered")
    return True


@dataclass(frozen=True)
class McpCapabilityToken:
    subject: str
    allowed_tools: FrozenSet[str]
    policy_sha256: str
    expires_at_unix_s: int
    signature_hex: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "subject": self.subject,
            "allowed_tools": sorted(self.allowed_tools),
            "policy_sha256": self.policy_sha256,
            "expires_at_unix_s": self.expires_at_unix_s,
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "McpCapabilityToken":
        return cls(
            subject=str(raw.get("subject") or ""),
            allowed_tools=frozenset(str(t) for t in raw.get("allowed_tools") or ()),
            policy_sha256=str(raw.get("policy_sha256") or ""),
            expires_at_unix_s=int(raw.get("expires_at_unix_s") or 0),
            signature_hex=str(raw.get("signature_hex") or ""),
        )


def _cap_token_body(
    subject: str,
    allowed_tools: Iterable[str],
    policy_sha256: str,
    expires_at_unix_s: int,
) -> bytes:
    return b"hgb-mcp-cap-v1|" + _canonical_bytes(
        {
            "subject": subject,
            "allowed_tools": sorted(set(str(t) for t in allowed_tools)),
            "policy_sha256": policy_sha256.lower(),
            "expires_at_unix_s": int(expires_at_unix_s),
        }
    )


def issue_mcp_capability_token(
    secret: bytes,
    subject: str,
    allowed_tools: Iterable[str],
    policy_sha256: str,
    *,
    ttl_secs: int = 300,
) -> McpCapabilityToken:
    if not secret:
        raise ValueError("Capability token signing secret must be non-empty")
    tools = frozenset(str(t) for t in allowed_tools)
    exp = int(time.time()) + max(1, int(ttl_secs))
    sig = _hmac_hex(secret, _cap_token_body(subject, tools, policy_sha256, exp))
    return McpCapabilityToken(
        subject=subject,
        allowed_tools=tools,
        policy_sha256=policy_sha256.lower(),
        expires_at_unix_s=exp,
        signature_hex=sig,
    )


def verify_mcp_capability_token(
    secret: bytes,
    token: McpCapabilityToken | Mapping[str, Any],
    *,
    requested_tool: str,
    expected_policy_sha256: str,
    now_unix_s: Optional[int] = None,
) -> bool:
    if not secret:
        raise ZeroTrustMcpError("Missing capability token secret")
    tok = token if isinstance(token, McpCapabilityToken) else McpCapabilityToken.from_dict(token)
    now = int(time.time()) if now_unix_s is None else int(now_unix_s)
    if now > tok.expires_at_unix_s:
        raise ZeroTrustMcpError("MCP capability token expired")
    expected_sig = _hmac_hex(
        secret,
        _cap_token_body(tok.subject, tok.allowed_tools, tok.policy_sha256, tok.expires_at_unix_s),
    )
    if not hmac.compare_digest(expected_sig, tok.signature_hex.lower()):
        raise ZeroTrustMcpError("MCP capability token signature mismatch")
    if not hmac.compare_digest(expected_policy_sha256.lower(), tok.policy_sha256.lower()):
        raise ZeroTrustMcpError("MCP capability token bound to stale policy digest")
    if requested_tool not in tok.allowed_tools and "*" not in tok.allowed_tools:
        raise ZeroTrustMcpError(f"Tool '{requested_tool}' denied by MCP capability token")
    return True


def build_mtls_ssl_context(
    *,
    ca_cert_path: Path | str,
    cert_path: Path | str,
    key_path: Path | str,
    server_side: bool = False,
) -> ssl.SSLContext:
    """Constructs a strict TLS 1.3 mutual-TLS (mTLS) `SSLContext` requiring peer certs."""
    purpose = ssl.Purpose.CLIENT_AUTH if server_side else ssl.Purpose.SERVER_AUTH
    ctx = ssl.create_default_context(purpose=purpose, cafile=str(ca_cert_path))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return ctx


def verify_mcp_invocation_zero_trust(
    *,
    tool_name: str,
    arguments: Mapping[str, Any],
    policy_path: Path,
    secret: Optional[bytes] = None,
    strict: Optional[bool] = None,
    replay_guard: Optional[NonceReplayGuard] = None,
) -> bool:
    """Validates MCP call envelope, capability token, and signed policy when strict or present."""
    eff_strict = (
        (os.environ.get("HGB_MCP_ZERO_TRUST_STRICT", "0").strip() == "1")
        if strict is None
        else bool(strict)
    )
    eff_secret = secret if secret is not None else os.environ.get("HGB_MCP_SIGNING_SECRET", "").encode("utf-8")

    cap_token = arguments.get("_capability_token")
    signed_env = arguments.get("_signed_envelope")
    policy_env = arguments.get("_signed_policy")

    if not eff_strict and cap_token is None and signed_env is None and policy_env is None:
        return True
    if not eff_secret:
        raise ZeroTrustMcpError("Zero-trust MCP verification enabled without signing secret")
    if policy_env is not None:
        verify_signed_policy_manifest(policy_path, policy_env, eff_secret)
    elif eff_strict:
        raise ZeroTrustMcpError("Missing _signed_policy envelope in strict zero-trust mode")

    if signed_env is not None:
        env_tool, env_args = verify_mcp_payload(eff_secret, signed_env, replay_guard=replay_guard)
        if env_tool != tool_name:
            raise ZeroTrustMcpError(f"Signed envelope tool '{env_tool}' != requested '{tool_name}'")
        unsigned_args = {k: v for k, v in arguments.items() if k not in ("_capability_token", "_signed_envelope", "_signed_policy")}
        if isinstance(env_args, dict) and env_args != unsigned_args:
            raise ZeroTrustMcpError("Signed envelope arguments do not match requested tool arguments")
    elif eff_strict:
        raise ZeroTrustMcpError("Missing _signed_envelope in strict zero-trust mode")

    if cap_token is not None:
        expected_sha = compute_policy_sha256(policy_path)
        verify_mcp_capability_token(
            eff_secret,
            cap_token,
            requested_tool=tool_name,
            expected_policy_sha256=expected_sha,
        )
    elif eff_strict:
        raise ZeroTrustMcpError("Missing _capability_token in strict zero-trust mode")
    return True
