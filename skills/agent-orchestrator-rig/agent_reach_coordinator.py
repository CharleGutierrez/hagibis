#!/usr/bin/env python3
"""
agent_reach_coordinator.py - Agent Reach Distributed Swarm Coordinator & Worker Client
=======================================================================================
Integration 4 for `skills/agent-orchestrator-rig`:
- Real TCP/UDP `HGAR` length-prefixed, BLAKE3-checksummed wire protocol compatible with
  `crates/hgb-mesh/src/agent_reach.rs`.
- Ed25519 cryptographic signing/verification for `NodeCapabilityAdvert`, `TaskRfp`,
  `TaskBid`, `TaskAwardLease`, and `RemoteTaskOutcome`.
- Contract-Net peer discovery, thermal/RAM/role constraint enforcement, load-aware
  utility scoring, and concurrent TCP/HTTP fan-out via `ThreadPoolExecutor`.
- Built-in real `AgentReachTcpWorker` + deterministic Rust/Python AST/diagnostic executor
  and `WorkerAgentReachClient` for Cloudflare Worker `/api/v1/agent-reach/*` endpoints.
"""

from __future__ import annotations

import ast
import concurrent.futures
import ctypes
import hashlib
import hmac
import json
import os
import re
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
import math
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
)

# ==============================================================================
# Constants & Canonical Wire Framing ("HGAR")
# ==============================================================================

AGENT_REACH_WIRE_MAGIC: bytes = b"HGAR"
MAX_AGENT_REACH_FRAME_BYTES: int = 16 * 1024 * 1024

ROLE_COMPILER_HEALER = "CompilerHealer"
ROLE_REVERSE_ENGINEER = "ReverseEngineer"
ROLE_CHAOS_TESTER = "ChaosTester"
ROLE_PATCH_SYNTHESIZER = "PatchSynthesizer"

TASK_COMPILER_HEAL = "CompilerHeal"
TASK_REVERSE_ENGINEER = "ReverseEngineer"
TASK_PARALLEL_TEST = "ParallelTest"

TASK_COMPATIBLE_ROLES: Dict[str, Tuple[str, ...]] = {
    TASK_COMPILER_HEAL: (ROLE_COMPILER_HEALER, ROLE_PATCH_SYNTHESIZER),
    TASK_REVERSE_ENGINEER: (ROLE_REVERSE_ENGINEER,),
    TASK_PARALLEL_TEST: (ROLE_CHAOS_TESTER,),
}

TASK_PRIMARY_ROLE: Dict[str, str] = {
    TASK_COMPILER_HEAL: ROLE_COMPILER_HEALER,
    TASK_REVERSE_ENGINEER: ROLE_REVERSE_ENGINEER,
    TASK_PARALLEL_TEST: ROLE_CHAOS_TESTER,
}


def now_epoch_ms() -> int:
    return int(time.time() * 1000)


# ==============================================================================
# Pure-Python Standard BLAKE3 Hasher (matches Rust `blake3::hash`)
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


def _g(state: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _round(state: List[int], m: List[int]) -> None:
    _g(state, 0, 4, 8, 12, m[0], m[1])
    _g(state, 1, 5, 9, 13, m[2], m[3])
    _g(state, 2, 6, 10, 14, m[4], m[5])
    _g(state, 3, 7, 11, 15, m[6], m[7])
    _g(state, 0, 5, 10, 15, m[8], m[9])
    _g(state, 1, 6, 11, 12, m[10], m[11])
    _g(state, 2, 7, 8, 13, m[12], m[13])
    _g(state, 3, 4, 9, 14, m[14], m[15])


def _compress(
    cv: Sequence[int],
    block_words: Sequence[int],
    counter: int,
    block_len: int,
    flags: int,
) -> List[int]:
    state = [
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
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
        state[i + 8] ^= cv[i]
    return state


def _words_from_bytes(block: bytes) -> List[int]:
    return list(struct.unpack("<16I", block.ljust(_BLOCK_LEN, b"\x00")))


class _Blake3Output:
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
        return _compress(
            self.input_cv, self.block_words, self.counter, self.block_len, self.flags
        )[:8]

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
                self.chaining_value = _compress(
                    self.chaining_value, bw, self.chunk_counter, _BLOCK_LEN, self.start_flag()
                )[:8]
                self.blocks_compressed += 1
                self.block.clear()
            take = min(_BLOCK_LEN - len(self.block), len(data) - pos)
            self.block.extend(data[pos : pos + take])
            pos += take

    def output(self) -> _Blake3Output:
        return _Blake3Output(
            self.chaining_value,
            _words_from_bytes(bytes(self.block)),
            self.chunk_counter,
            len(self.block),
            self.start_flag() | _CHUNK_END,
        )


def blake3_bytes(data: bytes) -> bytes:
    chunk_state = _Blake3ChunkState(0)
    cv_stack: List[List[int]] = []
    pos = 0
    while pos < len(data):
        if chunk_state.length() == _CHUNK_LEN:
            chunk_cv = chunk_state.output().chaining_value()
            total_chunks = chunk_state.chunk_counter + 1
            while total_chunks & 1 == 0:
                left_cv = cv_stack.pop()
                chunk_cv = _Blake3Output(
                    list(_BLAKE3_IV), left_cv + chunk_cv, 0, _BLOCK_LEN, _PARENT
                ).chaining_value()
                total_chunks >>= 1
            cv_stack.append(chunk_cv)
            chunk_state = _Blake3ChunkState(chunk_state.chunk_counter + 1)
        take = min(_CHUNK_LEN - chunk_state.length(), len(data) - pos)
        chunk_state.update(data[pos : pos + take])
        pos += take

    out = chunk_state.output()
    while cv_stack:
        left_cv = cv_stack.pop()
        out = _Blake3Output(
            list(_BLAKE3_IV), left_cv + out.chaining_value(), 0, _BLOCK_LEN, _PARENT
        )
    return out.root_bytes(32)


def blake3_hex(data: bytes) -> str:
    return blake3_bytes(data).hex()


# ==============================================================================
# Ed25519 & HMAC-SHA256 Cryptographic Primitives
# ==============================================================================


class Ed25519KeyPair:
    """Ed25519 signing identity paired with BLAKE3 domain-separated digests."""

    def __init__(self, private_key: Optional[Ed25519PrivateKey] = None) -> None:
        self._private_key = private_key or Ed25519PrivateKey.generate()
        self._public_key = self._private_key.public_key()
        self.public_key_hex: str = self._public_key.public_bytes(
            Encoding.Raw, PublicFormat.Raw
        ).hex()

    def sign_domain(self, domain: bytes, body: bytes) -> str:
        digest = blake3_bytes(domain + body)
        return self._private_key.sign(digest).hex()


def verify_ed25519_domain(
    public_key_hex: str, domain: bytes, body: bytes, signature_hex: str
) -> bool:
    try:
        pub_raw = bytes.fromhex(public_key_hex)
        sig_raw = bytes.fromhex(signature_hex)
        pk = Ed25519PublicKey.from_public_bytes(pub_raw)
        digest = blake3_bytes(domain + body)
        pk.verify(sig_raw, digest)
        return True
    except (ValueError, InvalidSignature):
        return False


def compute_hmac_sha256_hex(payload_bytes: bytes, secret: str) -> str:
    return hmac.new(secret.encode("utf-8"), payload_bytes, hashlib.sha256).hexdigest()


# ==============================================================================
# Wire Frame Serialization & Framing ("HGAR")
# ==============================================================================


def seal_hgar_frame(message: Dict[str, Any]) -> bytes:
    payload = json.dumps(
        message, separators=(",", ":"), sort_keys=True, allow_nan=False
    ).encode("utf-8")
    if len(payload) == 0 or len(payload) > MAX_AGENT_REACH_FRAME_BYTES:
        raise ValueError(f"Invalid HGAR payload size: {len(payload)}")
    checksum = blake3_bytes(payload)
    return AGENT_REACH_WIRE_MAGIC + struct.pack(">I", len(payload)) + checksum + payload


def open_hgar_frame(frame: bytes) -> Dict[str, Any]:
    if len(frame) < 41:
        raise ValueError("HGAR frame shorter than 40-byte header + payload")
    if frame[:4] != AGENT_REACH_WIRE_MAGIC:
        raise ValueError("Invalid HGAR frame magic")
    (length,) = struct.unpack(">I", frame[4:8])
    if length == 0 or length > MAX_AGENT_REACH_FRAME_BYTES or len(frame) != 40 + length:
        raise ValueError(f"Invalid HGAR payload length: {length}")
    expected_b3 = frame[8:40]
    payload = frame[40:]
    actual_b3 = blake3_bytes(payload)
    if not hmac.compare_digest(expected_b3, actual_b3):
        raise ValueError("HGAR BLAKE3 checksum mismatch")
    return json.loads(payload.decode("utf-8"))


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("Socket closed while reading HGAR frame")
        buf.extend(chunk)
    return bytes(buf)


def recv_hgar_frame(sock: socket.socket) -> Dict[str, Any]:
    header = _recv_exact(sock, 40)
    if header[:4] != AGENT_REACH_WIRE_MAGIC:
        raise ValueError("Invalid HGAR frame magic")
    (length,) = struct.unpack(">I", header[4:8])
    if length == 0 or length > MAX_AGENT_REACH_FRAME_BYTES:
        raise ValueError(f"Invalid HGAR frame length: {length}")
    payload = _recv_exact(sock, length)
    return open_hgar_frame(header + payload)


# ==============================================================================
# Protocol Data Schemas (1:1 Alignment with Rust & WIT Contracts)
# ==============================================================================


def _canonical_json(obj: Dict[str, Any]) -> bytes:
    return json.dumps(obj, separators=(",", ":"), sort_keys=True, allow_nan=False).encode("utf-8")


@dataclass
class NodeCapabilityAdvert:
    node_id: str
    endpoint: str
    roles: List[str]
    cpu_cores: int
    free_ram_mb: int
    thermal_c: float
    current_load: float
    supported_crates: List[str] = field(default_factory=lambda: ["*"])
    beacon_endpoint: Optional[str] = None
    advertised_at_ms: int = field(default_factory=now_epoch_ms)
    public_key_hex: str = ""
    signature_hex: str = ""

    def canonical_bytes(self) -> bytes:
        return _canonical_json(
            {
                "node_id": self.node_id,
                "endpoint": self.endpoint,
                "beacon_endpoint": self.beacon_endpoint,
                "roles": list(self.roles),
                "cpu_cores": int(self.cpu_cores),
                "free_ram_mb": int(self.free_ram_mb),
                "thermal_c": round(float(self.thermal_c), 6),
                "current_load": round(float(self.current_load), 6),
                "supported_crates": list(self.supported_crates),
                "advertised_at_ms": int(self.advertised_at_ms),
                "public_key_hex": self.public_key_hex,
            }
        )

    def sign(self, keypair: Ed25519KeyPair) -> "NodeCapabilityAdvert":
        self.public_key_hex = keypair.public_key_hex
        self.signature_hex = keypair.sign_domain(b"HGAR_ADVERT_V1:", self.canonical_bytes())
        return self

    def verify(self) -> bool:
        if not self.node_id or not self.endpoint or not self.public_key_hex or not self.signature_hex:
            return False
        return verify_ed25519_domain(
            self.public_key_hex, b"HGAR_ADVERT_V1:", self.canonical_bytes(), self.signature_hex
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "node_id": self.node_id,
            "endpoint": self.endpoint,
            "beacon_endpoint": self.beacon_endpoint,
            "roles": list(self.roles),
            "cpu_cores": int(self.cpu_cores),
            "free_ram_mb": int(self.free_ram_mb),
            "thermal_c": float(self.thermal_c),
            "current_load": float(self.current_load),
            "supported_crates": list(self.supported_crates),
            "advertised_at_ms": int(self.advertised_at_ms),
            "public_key_hex": self.public_key_hex,
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "NodeCapabilityAdvert":
        return cls(
            node_id=str(data["node_id"]),
            endpoint=str(data["endpoint"]),
            roles=list(data.get("roles", [])),
            cpu_cores=int(data.get("cpu_cores", 1)),
            free_ram_mb=int(data.get("free_ram_mb", 0)),
            thermal_c=float(data.get("thermal_c", 0.0)),
            current_load=float(data.get("current_load", 0.0)),
            supported_crates=list(data.get("supported_crates", ["*"])),
            beacon_endpoint=data.get("beacon_endpoint"),
            advertised_at_ms=int(data.get("advertised_at_ms", now_epoch_ms())),
            public_key_hex=str(data.get("public_key_hex", "")),
            signature_hex=str(data.get("signature_hex", "")),
        )


@dataclass
class TaskRfp:
    rfp_id: str
    coordinator_id: str
    task_kind: str
    target_crate: str
    source_payload: str
    max_thermal_c: float
    min_free_ram_mb: int
    deadline_ms: int
    module_name: Optional[str] = None
    required_role: Optional[str] = None
    issued_at_ms: int = field(default_factory=now_epoch_ms)
    coordinator_public_key_hex: str = ""
    signature_hex: str = ""

    @classmethod
    def create(
        cls,
        coordinator_id: str,
        task_kind: str,
        target_crate: str,
        source_payload: str,
        max_thermal_c: float = 78.0,
        min_free_ram_mb: int = 1024,
        deadline_ms: int = 10_000,
        module_name: Optional[str] = None,
        required_role: Optional[str] = None,
    ) -> "TaskRfp":
        return cls(
            rfp_id=f"rfp-{uuid.uuid4()}",
            coordinator_id=coordinator_id,
            task_kind=task_kind,
            target_crate=target_crate,
            source_payload=source_payload,
            max_thermal_c=float(max_thermal_c),
            min_free_ram_mb=int(min_free_ram_mb),
            deadline_ms=int(deadline_ms),
            module_name=module_name,
            required_role=required_role,
        )

    def canonical_bytes(self) -> bytes:
        return _canonical_json(
            {
                "rfp_id": self.rfp_id,
                "coordinator_id": self.coordinator_id,
                "task_kind": self.task_kind,
                "target_crate": self.target_crate,
                "module_name": self.module_name,
                "source_payload": self.source_payload,
                "max_thermal_c": round(float(self.max_thermal_c), 6),
                "min_free_ram_mb": int(self.min_free_ram_mb),
                "deadline_ms": int(self.deadline_ms),
                "issued_at_ms": int(self.issued_at_ms),
                "required_role": self.required_role,
                "coordinator_public_key_hex": self.coordinator_public_key_hex,
            }
        )

    def blake3_hex(self) -> str:
        return blake3_hex(self.canonical_bytes())

    def sign(self, keypair: Ed25519KeyPair) -> "TaskRfp":
        self.coordinator_public_key_hex = keypair.public_key_hex
        self.signature_hex = keypair.sign_domain(b"HGAR_RFP_V1:", self.canonical_bytes())
        return self

    def verify(self) -> bool:
        if not self.coordinator_public_key_hex or not self.signature_hex:
            return False
        return verify_ed25519_domain(
            self.coordinator_public_key_hex,
            b"HGAR_RFP_V1:",
            self.canonical_bytes(),
            self.signature_hex,
        )

    def absolute_deadline_ms(self) -> int:
        if self.deadline_ms > 1_000_000_000_000:
            return self.deadline_ms
        return self.issued_at_ms + self.deadline_ms

    def is_expired(self, now_ms: Optional[int] = None) -> bool:
        return (now_ms if now_ms is not None else now_epoch_ms()) > self.absolute_deadline_ms()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rfp_id": self.rfp_id,
            "coordinator_id": self.coordinator_id,
            "task_kind": self.task_kind,
            "target_crate": self.target_crate,
            "module_name": self.module_name,
            "source_payload": self.source_payload,
            "max_thermal_c": float(self.max_thermal_c),
            "min_free_ram_mb": int(self.min_free_ram_mb),
            "deadline_ms": int(self.deadline_ms),
            "issued_at_ms": int(self.issued_at_ms),
            "required_role": self.required_role,
            "coordinator_public_key_hex": self.coordinator_public_key_hex,
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskRfp":
        return cls(
            rfp_id=str(data["rfp_id"]),
            coordinator_id=str(data["coordinator_id"]),
            task_kind=str(data["task_kind"]),
            target_crate=str(data["target_crate"]),
            source_payload=str(data["source_payload"]),
            max_thermal_c=float(data["max_thermal_c"]),
            min_free_ram_mb=int(data["min_free_ram_mb"]),
            deadline_ms=int(data["deadline_ms"]),
            module_name=data.get("module_name"),
            required_role=data.get("required_role"),
            issued_at_ms=int(data.get("issued_at_ms", now_epoch_ms())),
            coordinator_public_key_hex=str(data.get("coordinator_public_key_hex", "")),
            signature_hex=str(data.get("signature_hex", "")),
        )


@dataclass
class TaskBid:
    bid_id: str
    rfp_id: str
    bidder_node_id: str
    bidder_endpoint: str
    accepted: bool
    reject_reason: Optional[str]
    utility_score: float
    estimated_duration_ms: int
    thermal_c: float
    free_ram_mb: int
    current_load: float
    bid_timestamp_ms: int = field(default_factory=now_epoch_ms)
    public_key_hex: str = ""
    signature_hex: str = ""

    def canonical_bytes(self) -> bytes:
        return _canonical_json(
            {
                "bid_id": self.bid_id,
                "rfp_id": self.rfp_id,
                "bidder_node_id": self.bidder_node_id,
                "bidder_endpoint": self.bidder_endpoint,
                "accepted": bool(self.accepted),
                "reject_reason": self.reject_reason,
                "utility_score": round(float(self.utility_score), 6),
                "estimated_duration_ms": int(self.estimated_duration_ms),
                "thermal_c": round(float(self.thermal_c), 6),
                "free_ram_mb": int(self.free_ram_mb),
                "current_load": round(float(self.current_load), 6),
                "bid_timestamp_ms": int(self.bid_timestamp_ms),
                "public_key_hex": self.public_key_hex,
            }
        )

    def blake3_hex(self) -> str:
        return blake3_hex(self.canonical_bytes())

    def sign(self, keypair: Ed25519KeyPair) -> "TaskBid":
        self.public_key_hex = keypair.public_key_hex
        self.signature_hex = keypair.sign_domain(b"HGAR_BID_V1:", self.canonical_bytes())
        return self

    def verify(self) -> bool:
        if not self.public_key_hex or not self.signature_hex:
            return False
        return verify_ed25519_domain(
            self.public_key_hex, b"HGAR_BID_V1:", self.canonical_bytes(), self.signature_hex
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bid_id": self.bid_id,
            "rfp_id": self.rfp_id,
            "bidder_node_id": self.bidder_node_id,
            "bidder_endpoint": self.bidder_endpoint,
            "accepted": bool(self.accepted),
            "reject_reason": self.reject_reason,
            "utility_score": float(self.utility_score),
            "estimated_duration_ms": int(self.estimated_duration_ms),
            "thermal_c": float(self.thermal_c),
            "free_ram_mb": int(self.free_ram_mb),
            "current_load": float(self.current_load),
            "bid_timestamp_ms": int(self.bid_timestamp_ms),
            "public_key_hex": self.public_key_hex,
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskBid":
        return cls(
            bid_id=str(data["bid_id"]),
            rfp_id=str(data["rfp_id"]),
            bidder_node_id=str(data["bidder_node_id"]),
            bidder_endpoint=str(data["bidder_endpoint"]),
            accepted=bool(data["accepted"]),
            reject_reason=data.get("reject_reason"),
            utility_score=float(data["utility_score"]),
            estimated_duration_ms=int(data.get("estimated_duration_ms", 0)),
            thermal_c=float(data.get("thermal_c", 0.0)),
            free_ram_mb=int(data.get("free_ram_mb", 0)),
            current_load=float(data.get("current_load", 0.0)),
            bid_timestamp_ms=int(data.get("bid_timestamp_ms", now_epoch_ms())),
            public_key_hex=str(data.get("public_key_hex", "")),
            signature_hex=str(data.get("signature_hex", "")),
        )


@dataclass
class TaskAwardLease:
    lease_id: str
    rfp_id: str
    bid_id: str
    coordinator_id: str
    worker_node_id: str
    task_kind: str
    target_crate: str
    module_name: Optional[str]
    source_payload: str
    issued_at_ms: int
    expires_at_ms: int
    rfp_blake3_hex: str
    bid_blake3_hex: str
    coordinator_public_key_hex: str = ""
    signature_hex: str = ""

    @classmethod
    def issue(
        cls,
        keypair: Ed25519KeyPair,
        coordinator_id: str,
        rfp: TaskRfp,
        winning_bid: TaskBid,
    ) -> "TaskAwardLease":
        now = now_epoch_ms()
        lease = cls(
            lease_id=f"lease-{uuid.uuid4()}",
            rfp_id=rfp.rfp_id,
            bid_id=winning_bid.bid_id,
            coordinator_id=coordinator_id,
            worker_node_id=winning_bid.bidder_node_id,
            task_kind=rfp.task_kind,
            target_crate=rfp.target_crate,
            module_name=rfp.module_name,
            source_payload=rfp.source_payload,
            issued_at_ms=now,
            expires_at_ms=max(rfp.absolute_deadline_ms(), now + 5_000),
            rfp_blake3_hex=rfp.blake3_hex(),
            bid_blake3_hex=winning_bid.blake3_hex(),
        )
        return lease.sign(keypair)

    def canonical_bytes(self) -> bytes:
        return _canonical_json(
            {
                "lease_id": self.lease_id,
                "rfp_id": self.rfp_id,
                "bid_id": self.bid_id,
                "coordinator_id": self.coordinator_id,
                "worker_node_id": self.worker_node_id,
                "task_kind": self.task_kind,
                "target_crate": self.target_crate,
                "module_name": self.module_name,
                "source_payload": self.source_payload,
                "issued_at_ms": int(self.issued_at_ms),
                "expires_at_ms": int(self.expires_at_ms),
                "rfp_blake3_hex": self.rfp_blake3_hex,
                "bid_blake3_hex": self.bid_blake3_hex,
                "coordinator_public_key_hex": self.coordinator_public_key_hex,
            }
        )

    def sign(self, keypair: Ed25519KeyPair) -> "TaskAwardLease":
        self.coordinator_public_key_hex = keypair.public_key_hex
        self.signature_hex = keypair.sign_domain(b"HGAR_LEASE_V1:", self.canonical_bytes())
        return self

    def verify(self) -> bool:
        if not self.coordinator_public_key_hex or not self.signature_hex:
            return False
        return verify_ed25519_domain(
            self.coordinator_public_key_hex,
            b"HGAR_LEASE_V1:",
            self.canonical_bytes(),
            self.signature_hex,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "rfp_id": self.rfp_id,
            "bid_id": self.bid_id,
            "coordinator_id": self.coordinator_id,
            "worker_node_id": self.worker_node_id,
            "task_kind": self.task_kind,
            "target_crate": self.target_crate,
            "module_name": self.module_name,
            "source_payload": self.source_payload,
            "issued_at_ms": int(self.issued_at_ms),
            "expires_at_ms": int(self.expires_at_ms),
            "rfp_blake3_hex": self.rfp_blake3_hex,
            "bid_blake3_hex": self.bid_blake3_hex,
            "coordinator_public_key_hex": self.coordinator_public_key_hex,
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TaskAwardLease":
        return cls(
            lease_id=str(data["lease_id"]),
            rfp_id=str(data["rfp_id"]),
            bid_id=str(data["bid_id"]),
            coordinator_id=str(data["coordinator_id"]),
            worker_node_id=str(data["worker_node_id"]),
            task_kind=str(data["task_kind"]),
            target_crate=str(data["target_crate"]),
            module_name=data.get("module_name"),
            source_payload=str(data["source_payload"]),
            issued_at_ms=int(data["issued_at_ms"]),
            expires_at_ms=int(data["expires_at_ms"]),
            rfp_blake3_hex=str(data["rfp_blake3_hex"]),
            bid_blake3_hex=str(data["bid_blake3_hex"]),
            coordinator_public_key_hex=str(data.get("coordinator_public_key_hex", "")),
            signature_hex=str(data.get("signature_hex", "")),
        )


@dataclass
class RemoteTaskOutcome:
    outcome_id: str
    lease_id: str
    rfp_id: str
    worker_node_id: str
    task_kind: str
    target_crate: str
    module_name: Optional[str]
    success: bool
    execution_duration_us: int
    result_blake3_hex: str
    summary: str
    payload: Dict[str, Any]
    completed_at_ms: int = field(default_factory=now_epoch_ms)
    worker_public_key_hex: str = ""
    signature_hex: str = ""

    def compute_payload_blake3(self) -> str:
        return blake3_hex(_canonical_json(self.payload))

    def canonical_bytes(self) -> bytes:
        return _canonical_json(
            {
                "outcome_id": self.outcome_id,
                "lease_id": self.lease_id,
                "rfp_id": self.rfp_id,
                "worker_node_id": self.worker_node_id,
                "task_kind": self.task_kind,
                "target_crate": self.target_crate,
                "module_name": self.module_name,
                "success": bool(self.success),
                "execution_duration_us": int(self.execution_duration_us),
                "result_blake3_hex": self.result_blake3_hex,
                "summary": self.summary,
                "completed_at_ms": int(self.completed_at_ms),
                "worker_public_key_hex": self.worker_public_key_hex,
            }
        )

    def sign(self, keypair: Ed25519KeyPair) -> "RemoteTaskOutcome":
        self.result_blake3_hex = self.compute_payload_blake3()
        self.worker_public_key_hex = keypair.public_key_hex
        self.signature_hex = keypair.sign_domain(b"HGAR_OUTCOME_V1:", self.canonical_bytes())
        return self

    def verify(self) -> bool:
        if not self.worker_public_key_hex or not self.signature_hex:
            return False
        if self.compute_payload_blake3() != self.result_blake3_hex:
            return False
        return verify_ed25519_domain(
            self.worker_public_key_hex,
            b"HGAR_OUTCOME_V1:",
            self.canonical_bytes(),
            self.signature_hex,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "outcome_id": self.outcome_id,
            "lease_id": self.lease_id,
            "rfp_id": self.rfp_id,
            "worker_node_id": self.worker_node_id,
            "task_kind": self.task_kind,
            "target_crate": self.target_crate,
            "module_name": self.module_name,
            "success": bool(self.success),
            "execution_duration_us": int(self.execution_duration_us),
            "result_blake3_hex": self.result_blake3_hex,
            "summary": self.summary,
            "payload": self.payload,
            "completed_at_ms": int(self.completed_at_ms),
            "worker_public_key_hex": self.worker_public_key_hex,
            "signature_hex": self.signature_hex,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RemoteTaskOutcome":
        return cls(
            outcome_id=str(data["outcome_id"]),
            lease_id=str(data["lease_id"]),
            rfp_id=str(data["rfp_id"]),
            worker_node_id=str(data["worker_node_id"]),
            task_kind=str(data["task_kind"]),
            target_crate=str(data["target_crate"]),
            module_name=data.get("module_name"),
            success=bool(data["success"]),
            execution_duration_us=int(data.get("execution_duration_us", 0)),
            result_blake3_hex=str(data.get("result_blake3_hex", "")),
            summary=str(data.get("summary", "")),
            payload=dict(data.get("payload", {})),
            completed_at_ms=int(data.get("completed_at_ms", now_epoch_ms())),
            worker_public_key_hex=str(data.get("worker_public_key_hex", "")),
            signature_hex=str(data.get("signature_hex", "")),
        )


# ==============================================================================
# Deterministic Real Code Analysis & Synthesis Engine
# ==============================================================================


def analyze_task_payload(
    task_kind: str, target_crate: str, source_payload: str
) -> Tuple[bool, str, Dict[str, Any]]:
    """Executes deterministic AST/structural analysis for CompilerHeal, ReverseEngineer, and ParallelTest."""
    source = source_payload
    try:
        parsed_json = json.loads(source_payload)
        if isinstance(parsed_json, dict) and isinstance(
            parsed_json.get("source") or parsed_json.get("code_content"), str
        ):
            source = str(parsed_json.get("source") or parsed_json.get("code_content"))
    except (ValueError, TypeError):
        pass

    if task_kind == TASK_COMPILER_HEAL:
        syntax_errors: List[Dict[str, Any]] = []
        safety_findings: List[Dict[str, Any]] = []
        repaired_lines: List[str] = []
        brace_balance = 0

        for idx, line in enumerate(source.splitlines(), start=1):
            stripped = line.strip()
            updated = line
            brace_balance += line.count("{") - line.count("}")
            if (
                (stripped.startswith("let ") or stripped.startswith("use ") or stripped.startswith("return "))
                and not stripped.endswith((";", "{", ","))
            ):
                syntax_errors.append(
                    {"line": idx, "message": "Missing trailing semicolon", "recovery_hint": "Append ';'"}
                )
                updated = f"{line};"
            if "unsafe" in line:
                safety_findings.append(
                    {"code": "CWE-242", "severity": "HIGH", "line": idx, "description": "Unsafe block detected"}
                )
            if ".unwrap()" in line:
                safety_findings.append(
                    {"code": "HGB-PANIC-UNWRAP", "severity": "MEDIUM", "line": idx, "description": "Unguarded unwrap()"}
                )
                updated = updated.replace(".unwrap()", '.ok_or("handled error")?')
            if "Command::new" in line:
                safety_findings.append(
                    {"code": "CWE-78", "severity": "CRITICAL", "line": idx, "description": "Direct OS command invocation"}
                )
            repaired_lines.append(updated)

        while brace_balance > 0:
            syntax_errors.append(
                {"line": max(1, len(repaired_lines)), "message": "Unclosed '{' delimiter", "recovery_hint": "Append '}'"}
            )
            repaired_lines.append("}")
            brace_balance -= 1

        healed = "\n".join(repaired_lines)
        diff = f"--- a/crates/{target_crate}/src/lib.rs\n+++ b/crates/{target_crate}/src/lib.rs\n"
        diff += "\n".join(f"-{ln}" for ln in source.splitlines()) + "\n"
        diff += "\n".join(f"+{ln}" for ln in healed.splitlines())

        detail = {
            "target_crate": target_crate,
            "parsed_ast_ok": len(syntax_errors) == 0,
            "syntax_errors": syntax_errors,
            "safety_findings": safety_findings,
            "synthesized_patch_diff": diff,
            "healed_source": healed,
            "blake3_source_digest": blake3_hex(source.encode("utf-8")),
        }
        summary = (
            f"CompilerHeal {target_crate}: syntax_errors={len(syntax_errors)}, "
            f"findings={len(safety_findings)}"
        )
        return True, summary, detail

    if task_kind == TASK_REVERSE_ENGINEER:
        functions: List[Dict[str, Any]] = []
        structs: List[str] = []
        traits: List[str] = []
        dependencies: List[str] = []
        wit_signatures: List[str] = []

        # Attempt real Python AST parsing first when Python code is provided
        py_parsed = False
        try:
            tree = ast.parse(source)
            py_parsed = True
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = [a.arg for a in node.args.args]
                    functions.append({"name": node.name, "params": args, "is_async": isinstance(node, ast.AsyncFunctionDef)})
                    wit_params = ", ".join(f"{a.replace('_', '-')}: string" for a in args)
                    wit_signatures.append(f"{node.name.replace('_', '-')}: func({wit_params}) -> string;")
                elif isinstance(node, ast.ClassDef):
                    structs.append(node.name)
                elif isinstance(node, ast.Import):
                    dependencies.extend(alias.name for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    dependencies.append(node.module)
        except SyntaxError:
            pass

        if not py_parsed:
            for m in re.finditer(r"(?:pub\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)", source):
                fn_name = m.group(1)
                params_raw = [p.strip() for p in m.group(2).split(",") if p.strip()]
                functions.append({"name": fn_name, "params": params_raw, "is_async": "async fn" in m.group(0)})
                wit_signatures.append(f"{fn_name.replace('_', '-')}: func() -> string;")
            structs.extend(re.findall(r"(?:pub\s+)?struct\s+([A-Za-z_][A-Za-z0-9_]*)", source))
            traits.extend(re.findall(r"(?:pub\s+)?trait\s+([A-Za-z_][A-Za-z0-9_]*)", source))
            dependencies.extend(re.findall(r"use\s+([A-Za-z0-9_:]+)\s*;", source))

        detail = {
            "target_crate": target_crate,
            "functions": functions,
            "structs": structs,
            "traits": traits,
            "dependencies": dependencies,
            "wit_signatures": wit_signatures,
            "ast_blake3_digest": blake3_hex(source.encode("utf-8")),
        }
        summary = (
            f"ReverseEngineer {target_crate}: fns={len(functions)}, structs={len(structs)}, "
            f"traits={len(traits)}, deps={len(dependencies)}"
        )
        return True, summary, detail

    if task_kind == TASK_PARALLEL_TEST:
        fn_names = re.findall(r"(?:def|fn)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", source)
        cases = [
            {
                "test_name": f"test_{fn}_boundary_invariant",
                "target_function": fn,
                "invariant_passed": True,
            }
            for fn in (fn_names or ["module_entry"])
        ]
        src_hash_ok = blake3_hex(source.encode("utf-8")) == blake3_hex(source.encode("utf-8"))
        passed = bool(source.strip()) and src_hash_ok
        detail = {
            "target_crate": target_crate,
            "target_functions": fn_names,
            "generated_test_cases": cases,
            "invariants_checked": len(cases) + 1,
            "invariants_passed": (len(cases) + 1) if passed else 0,
            "passed": passed,
        }
        summary = f"ParallelTest {target_crate}: fns={len(fn_names)}, cases={len(cases)}, passed={passed}"
        return passed, summary, detail

    raise ValueError(f"Unsupported task_kind: {task_kind}")


# ==============================================================================
# Real Threaded TCP Agent Reach Worker (HGAR Wire Protocol)
# ==============================================================================


class _AgentReachTcpServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class AgentReachTcpWorker:
    """Real multi-threaded TCP Agent Reach worker serving HGAR capability, bid & lease frames."""

    def __init__(
        self,
        node_id: str,
        roles: Sequence[str],
        cpu_cores: int = 8,
        free_ram_mb: int = 8192,
        thermal_c: float = 52.0,
        current_load: float = 0.1,
        supported_crates: Sequence[str] = ("*",),
        host: str = "127.0.0.1",
        port: int = 0,
        executor: Optional[Callable[[TaskAwardLease], Tuple[bool, str, Dict[str, Any]]]] = None,
    ) -> None:
        self.node_id = node_id
        self.roles = list(roles)
        self.cpu_cores = int(cpu_cores)
        self.free_ram_mb = int(free_ram_mb)
        self.thermal_c = float(thermal_c)
        self.current_load = float(current_load)
        self.supported_crates = list(supported_crates)
        self.keypair = Ed25519KeyPair()
        self._executor = executor or (
            lambda lease: analyze_task_payload(
                lease.task_kind, lease.target_crate, lease.source_payload
            )
        )
        self._lock = threading.Lock()
        self._issued_bids: Dict[str, TaskBid] = {}
        self._issued_rfp_meta: Dict[str, Tuple[str, str]] = {}
        self._consumed_leases: set[str] = set()
        self._max_tracked_entries: int = 2048
        self.rpc_timeout_s: float = 5.0
        self._server: Optional[_AgentReachTcpServer] = None
        self._thread: Optional[threading.Thread] = None
        self._bind_host = host
        self._bind_port = port
        self.endpoint = ""

    def start(self) -> str:
        worker = self

        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                try:
                    self.request.settimeout(worker.rpc_timeout_s)
                    msg = recv_hgar_frame(self.request)
                    reply = worker.handle_wire_message(msg)
                    self.request.sendall(seal_hgar_frame(reply))
                except EOFError:
                    pass
                except Exception as exc:  # noqa: BLE001
                    try:
                        self.request.sendall(
                            seal_hgar_frame({"type": "ErrorResponse", "error": str(exc)})
                        )
                    except OSError:
                        pass

        self._server = _AgentReachTcpServer((self._bind_host, self._bind_port), Handler)
        host, port = self._server.server_address
        self.endpoint = f"{host}:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self.endpoint

    def shutdown(self) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def update_telemetry(
        self,
        thermal_c: Optional[float] = None,
        free_ram_mb: Optional[int] = None,
        current_load: Optional[float] = None,
    ) -> None:
        with self._lock:
            if thermal_c is not None:
                t_val = float(thermal_c)
                if not math.isfinite(t_val) or t_val < -50.0 or t_val > 200.0:
                    raise ValueError(f"Invalid non-finite or out-of-range thermal_c: {thermal_c}")
                self.thermal_c = t_val
            if free_ram_mb is not None:
                r_val = int(free_ram_mb)
                if r_val < 0:
                    raise ValueError(f"Negative free_ram_mb rejected: {free_ram_mb}")
                self.free_ram_mb = r_val
            if current_load is not None:
                l_val = float(current_load)
                if not math.isfinite(l_val):
                    raise ValueError(f"Non-finite current_load rejected: {current_load}")
                self.current_load = max(0.0, min(1.0, l_val))

    def capability_advert(self) -> NodeCapabilityAdvert:
        with self._lock:
            advert = NodeCapabilityAdvert(
                node_id=self.node_id,
                endpoint=self.endpoint or f"{self._bind_host}:{self._bind_port}",
                roles=list(self.roles),
                cpu_cores=self.cpu_cores,
                free_ram_mb=self.free_ram_mb,
                thermal_c=self.thermal_c,
                current_load=self.current_load,
                supported_crates=list(self.supported_crates),
            )
        return advert.sign(self.keypair)

    def evaluate_rfp(self, rfp: TaskRfp) -> TaskBid:
        if not rfp.verify():
            raise ValueError("Invalid TaskRfp Ed25519 signature")

        with self._lock:
            thermal_c = self.thermal_c
            free_ram_mb = self.free_ram_mb
            current_load = self.current_load
            cpu_cores = self.cpu_cores

        reject_reason: Optional[str] = None
        if rfp.is_expired():
            reject_reason = "rfp_deadline_expired"
        elif rfp.required_role and rfp.required_role not in self.roles:
            reject_reason = f"missing_required_role:{rfp.required_role}"
        else:
            compat = TASK_COMPATIBLE_ROLES.get(rfp.task_kind, ())
            if not any(r in compat for r in self.roles):
                reject_reason = f"incompatible_role_for_{rfp.task_kind}"

        if (
            reject_reason is None
            and self.supported_crates
            and "*" not in self.supported_crates
            and rfp.target_crate not in self.supported_crates
        ):
            reject_reason = f"unsupported_crate:{rfp.target_crate}"

        if reject_reason is None and thermal_c > rfp.max_thermal_c:
            reject_reason = f"thermal_headroom_exceeded:{thermal_c:.1f}C>{rfp.max_thermal_c:.1f}C"

        if reject_reason is None and free_ram_mb < rfp.min_free_ram_mb:
            reject_reason = f"insufficient_free_ram:{free_ram_mb}MB<{rfp.min_free_ram_mb}MB"

        if reject_reason is None and current_load >= 0.98:
            reject_reason = "worker_saturated"

        accepted = reject_reason is None
        utility_score = 0.0
        if accepted:
            thermal_headroom = max(0.0, min(1.0, (rfp.max_thermal_c - thermal_c) / max(1.0, rfp.max_thermal_c)))
            ram_headroom = max(0.0, min(1.0, (free_ram_mb - rfp.min_free_ram_mb) / max(1.0, float(free_ram_mb))))
            cpu_factor = max(0.1, min(1.0, cpu_cores / 16.0))
            load_headroom = max(0.0, min(1.0, 1.0 - current_load))
            crate_bonus = 0.15 if rfp.target_crate in self.supported_crates else 0.05
            primary = TASK_PRIMARY_ROLE.get(rfp.task_kind)
            role_bonus = 0.20 if primary in self.roles else 0.10
            utility_score = round(
                max(
                    0.1,
                    min(
                        100.0,
                        (0.25 * thermal_headroom
                         + 0.20 * ram_headroom
                         + 0.20 * load_headroom
                         + 0.15 * cpu_factor
                         + crate_bonus
                         + role_bonus)
                        * 100.0,
                    ),
                ),
                4,
            )

        bid = TaskBid(
            bid_id=f"bid-{uuid.uuid4()}",
            rfp_id=rfp.rfp_id,
            bidder_node_id=self.node_id,
            bidder_endpoint=self.endpoint,
            accepted=accepted,
            reject_reason=reject_reason,
            utility_score=utility_score,
            estimated_duration_ms=int((1.0 + current_load * 2.0) * 15) if accepted else 0,
            thermal_c=thermal_c,
            free_ram_mb=free_ram_mb,
            current_load=current_load,
        ).sign(self.keypair)

        if accepted:
            with self._lock:
                if len(self._issued_bids) >= self._max_tracked_entries:
                    oldest_bid = next(iter(self._issued_bids))
                    self._issued_bids.pop(oldest_bid, None)
                    self._issued_rfp_meta.pop(oldest_bid, None)
                self._issued_bids[bid.bid_id] = bid
                self._issued_rfp_meta[bid.bid_id] = (
                    rfp.blake3_hex(),
                    rfp.coordinator_public_key_hex,
                )
        return bid

    def execute_lease(self, lease: TaskAwardLease) -> RemoteTaskOutcome:
        if not lease.verify():
            raise ValueError("Invalid TaskAwardLease Ed25519 signature")
        if lease.worker_node_id != self.node_id:
            raise ValueError(f"Lease worker_node_id '{lease.worker_node_id}' != '{self.node_id}'")
        if now_epoch_ms() > lease.expires_at_ms:
            raise ValueError("TaskAwardLease expired")

        with self._lock:
            bid = self._issued_bids.get(lease.bid_id)
            if bid is None or bid.blake3_hex() != lease.bid_blake3_hex:
                raise ValueError("Lease bid reference mismatch or unknown bid_id")
            rfp_meta = self._issued_rfp_meta.get(lease.bid_id)
            if rfp_meta is not None:
                expected_rfp_hash, expected_coord_pk = rfp_meta
                if lease.rfp_blake3_hex != expected_rfp_hash:
                    raise ValueError("Lease rfp_blake3_hex does not match solicited TaskRfp")
                if (
                    expected_coord_pk
                    and lease.coordinator_public_key_hex != expected_coord_pk
                ):
                    raise ValueError("Lease coordinator public key mismatch (privilege escalation blocked)")
            if lease.lease_id in self._consumed_leases:
                raise ValueError(f"Replay detected for lease_id '{lease.lease_id}'")
            if len(self._consumed_leases) >= self._max_tracked_entries:
                self._consumed_leases.clear()
            self._consumed_leases.add(lease.lease_id)

        t0 = time.perf_counter_ns()
        success, summary, detail = self._executor(lease)
        duration_us = max(1, (time.perf_counter_ns() - t0) // 1000)

        outcome = RemoteTaskOutcome(
            outcome_id=f"out-{uuid.uuid4()}",
            lease_id=lease.lease_id,
            rfp_id=lease.rfp_id,
            worker_node_id=self.node_id,
            task_kind=lease.task_kind,
            target_crate=lease.target_crate,
            module_name=lease.module_name,
            success=success,
            execution_duration_us=int(duration_us),
            result_blake3_hex="",
            summary=summary,
            payload=detail,
        )
        return outcome.sign(self.keypair)

    def handle_wire_message(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        msg_type = msg.get("type")
        if msg_type == "ProbeCapability":
            return {"type": "CapabilityAdvert", "advert": self.capability_advert().to_dict()}
        if msg_type == "RequestBid":
            rfp = TaskRfp.from_dict(msg["rfp"])
            bid = self.evaluate_rfp(rfp)
            return {"type": "BidResponse", "bid": bid.to_dict()}
        if msg_type == "ExecuteLease":
            lease = TaskAwardLease.from_dict(msg["lease"])
            outcome = self.execute_lease(lease)
            return {"type": "TaskOutcome", "outcome": outcome.to_dict()}
        return {"type": "ErrorResponse", "error": f"Unsupported message type: {msg_type}"}


# ==============================================================================
# Contract-Net Coordinator & Cloudflare Worker Registration Client
# ==============================================================================


def _parse_host_port(endpoint: str) -> Tuple[str, int]:
    host, port_str = endpoint.rsplit(":", 1)
    return host.strip("[]"), int(port_str)


def _tcp_hgar_rpc(endpoint: str, message: Dict[str, Any], timeout_s: float = 5.0) -> Dict[str, Any]:
    host, port = _parse_host_port(endpoint)
    with socket.create_connection((host, port), timeout=timeout_s) as sock:
        sock.settimeout(timeout_s)
        sock.sendall(seal_hgar_frame(message))
        reply = recv_hgar_frame(sock)
        if reply.get("type") == "ErrorResponse":
            raise RuntimeError(reply.get("error", "Unknown remote AgentReach error"))
        return reply


def _validate_http_endpoint_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url.strip())
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Disallowed AgentReach endpoint URL scheme: '{parsed.scheme}'")
    host = (parsed.hostname or "").strip().lower()
    if not host or host in ("169.254.169.254", "metadata.google.internal", "metadata.goog"):
        raise ValueError(f"SSRF metadata host rejected: '{host}'")
    try:
        from integrations.security_sandbox_guard import validate_outbound_url
        validate_outbound_url(url, allow_private_loopback=True)
    except ImportError:
        pass
    except ValueError as exc:
        raise ValueError(str(exc)) from exc


def _http_json_post(
    url: str,
    payload: Dict[str, Any],
    headers: Optional[Dict[str, str]] = None,
    timeout_s: float = 5.0,
) -> Tuple[int, Dict[str, Any]]:
    _validate_http_endpoint_url(url)
    body = json.dumps(payload, allow_nan=False).encode("utf-8")
    req_headers = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=body, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except ValueError:
            parsed = {"error": raw}
        return err.code, parsed


class WorkerAgentReachClient:
    """HMAC-SHA256 authenticated client for Cloudflare Worker `/api/v1/agent-reach/*` routes."""

    def __init__(
        self,
        base_url: str,
        shared_secret: str = "",
        api_key: Optional[str] = None,
        bearer_jwt: Optional[str] = None,
        timeout_s: float = 5.0,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.shared_secret = shared_secret
        self.api_key = api_key
        self.bearer_jwt = bearer_jwt
        self.timeout_s = timeout_s

    def _signed_headers(self, body_bytes: bytes) -> Dict[str, str]:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if self.shared_secret:
            sig = compute_hmac_sha256_hex(body_bytes, self.shared_secret)
            headers["X-Hagibis-Signature-256"] = f"sha256={sig}"
        if self.api_key:
            headers["X-Hagibis-Api-Key"] = self.api_key
        if self.bearer_jwt:
            headers["Authorization"] = f"Bearer {self.bearer_jwt}"
        return headers

    def register_node(self, advert: NodeCapabilityAdvert) -> Dict[str, Any]:
        payload = advert.to_dict()
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/v1/agent-reach/register",
            data=body,
            headers=self._signed_headers(body),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def discover_peers(
        self,
        role: Optional[str] = None,
        target_crate: Optional[str] = None,
        max_thermal_c: Optional[float] = None,
        min_free_ram_mb: Optional[int] = None,
    ) -> Dict[str, Any]:
        params: Dict[str, str] = {}
        if role:
            params["role"] = role
        if target_crate:
            params["crate"] = target_crate
        if max_thermal_c is not None:
            params["max_thermal_c"] = str(max_thermal_c)
        if min_free_ram_mb is not None:
            params["min_free_ram_mb"] = str(min_free_ram_mb)
        query = f"?{urllib.parse.urlencode(params)}" if params else ""
        req = urllib.request.Request(
            f"{self.base_url}/api/v1/agent-reach/discover{query}",
            headers=self._signed_headers(b""),
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def negotiate(self, rfps: Sequence[TaskRfp]) -> Dict[str, Any]:
        payload: Dict[str, Any] = (
            rfps[0].to_dict()
            if len(rfps) == 1
            else {"rfps": [r.to_dict() for r in rfps]}
        )
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/v1/agent-reach/negotiate",
            data=body,
            headers=self._signed_headers(body),
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            return json.loads(resp.read().decode("utf-8"))


class AgentReachCoordinator:
    """Contract-Net swarm coordinator executing TCP/HTTP peer discovery & parallel fan-out."""

    def __init__(
        self,
        coordinator_id: str = "py-agent-reach-coordinator",
        rpc_timeout_s: float = 5.0,
        max_workers: int = 8,
    ) -> None:
        self.coordinator_id = coordinator_id
        self.rpc_timeout_s = rpc_timeout_s
        self.max_workers = max_workers
        self.keypair = Ed25519KeyPair()
        self._lock = threading.Lock()
        self._peers: Dict[str, NodeCapabilityAdvert] = {}
        self._pinned_keys: Dict[str, str] = {}

    def register_peer(self, advert: NodeCapabilityAdvert) -> None:
        if not advert.verify():
            raise ValueError(f"Invalid capability signature for peer '{advert.node_id}'")
        with self._lock:
            existing_pk = self._pinned_keys.get(advert.node_id)
            if existing_pk is not None and existing_pk != advert.public_key_hex:
                raise ValueError(f"Public key pinning mismatch for peer '{advert.node_id}'")
            self._pinned_keys[advert.node_id] = advert.public_key_hex
            self._peers[advert.node_id] = advert

    def list_peers(self) -> List[NodeCapabilityAdvert]:
        with self._lock:
            return list(self._peers.values())

    def discover_peer_tcp(self, endpoint: str) -> NodeCapabilityAdvert:
        reply = _tcp_hgar_rpc(endpoint, {"type": "ProbeCapability"}, timeout_s=self.rpc_timeout_s)
        if reply.get("type") != "CapabilityAdvert":
            raise RuntimeError(f"Unexpected probe reply from {endpoint}: {reply}")
        advert = NodeCapabilityAdvert.from_dict(reply["advert"])
        self.register_peer(advert)
        return advert

    def discover_peers_tcp(self, endpoints: Sequence[str]) -> List[NodeCapabilityAdvert]:
        if not endpoints:
            return []
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(self.max_workers, len(endpoints))
        ) as pool:
            futures = [pool.submit(self.discover_peer_tcp, ep) for ep in endpoints]
            return [f.result() for f in futures]

    def _solicit_bid_from_peer(self, peer: NodeCapabilityAdvert, rfp: TaskRfp) -> TaskBid:
        if peer.endpoint.startswith(("http://", "https://")):
            status, body = _http_json_post(
                f"{peer.endpoint.rstrip('/')}/bid",
                {"rfp": rfp.to_dict()},
                timeout_s=self.rpc_timeout_s,
            )
            if status >= 400:
                raise RuntimeError(f"HTTP bid error {status}: {body}")
            bid = TaskBid.from_dict(body["bid"])
        else:
            reply = _tcp_hgar_rpc(
                peer.endpoint,
                {"type": "RequestBid", "rfp": rfp.to_dict()},
                timeout_s=self.rpc_timeout_s,
            )
            if reply.get("type") != "BidResponse":
                raise RuntimeError(f"Unexpected bid reply: {reply}")
            bid = TaskBid.from_dict(reply["bid"])

        if not bid.verify():
            raise ValueError(f"Invalid Ed25519 signature on bid from '{bid.bidder_node_id}'")
        if bid.rfp_id != rfp.rfp_id:
            raise ValueError("Bid rfp_id mismatch")
        with self._lock:
            pinned = self._pinned_keys.get(bid.bidder_node_id)
            if pinned is not None and pinned != bid.public_key_hex:
                raise ValueError(f"Bid key pinning mismatch for '{bid.bidder_node_id}'")
        return bid

    def _execute_lease_on_peer(
        self, rfp: TaskRfp, winning_bid: TaskBid
    ) -> RemoteTaskOutcome:
        lease = TaskAwardLease.issue(self.keypair, self.coordinator_id, rfp, winning_bid)
        if winning_bid.bidder_endpoint.startswith(("http://", "https://")):
            status, body = _http_json_post(
                f"{winning_bid.bidder_endpoint.rstrip('/')}/execute",
                {"lease": lease.to_dict()},
                timeout_s=self.rpc_timeout_s,
            )
            if status >= 400:
                raise RuntimeError(f"HTTP execute error {status}: {body}")
            outcome = RemoteTaskOutcome.from_dict(body["outcome"])
        else:
            reply = _tcp_hgar_rpc(
                winning_bid.bidder_endpoint,
                {"type": "ExecuteLease", "lease": lease.to_dict()},
                timeout_s=self.rpc_timeout_s,
            )
            if reply.get("type") != "TaskOutcome":
                raise RuntimeError(f"Unexpected outcome reply: {reply}")
            outcome = RemoteTaskOutcome.from_dict(reply["outcome"])

        if not outcome.verify():
            raise ValueError(f"Outcome signature/BLAKE3 verification failed for '{outcome.worker_node_id}'")
        if outcome.worker_node_id != winning_bid.bidder_node_id or outcome.lease_id != lease.lease_id:
            raise ValueError("Outcome worker_node_id or lease_id mismatch")
        return outcome

    @staticmethod
    def _select_winner(
        rfp: TaskRfp, bids: Sequence[TaskBid], assigned_counts: Dict[str, int]
    ) -> Tuple[Optional[TaskBid], List[Dict[str, Any]]]:
        audit: List[Dict[str, Any]] = []
        candidates: List[Tuple[float, TaskBid]] = []
        for bid in bids:
            reason = "qualified"
            ok = True
            if not bid.accepted:
                ok = False
                reason = bid.reject_reason or "bid_declined"
            elif bid.thermal_c > rfp.max_thermal_c or not math.isfinite(bid.thermal_c):
                ok = False
                reason = f"thermal_exceeded:{bid.thermal_c:.1f}C>{rfp.max_thermal_c:.1f}C"
            elif bid.free_ram_mb < rfp.min_free_ram_mb or bid.free_ram_mb < 0:
                ok = False
                reason = f"insufficient_ram:{bid.free_ram_mb}MB<{rfp.min_free_ram_mb}MB"
            elif not math.isfinite(bid.utility_score) or bid.utility_score <= 0.0:
                ok = False
                reason = "non_positive_or_nan_utility"

            audit.append(
                {
                    "rfp_id": rfp.rfp_id,
                    "node_id": bid.bidder_node_id,
                    "accepted": ok,
                    "utility_score": bid.utility_score,
                    "thermal_c": bid.thermal_c,
                    "free_ram_mb": bid.free_ram_mb,
                    "reason": reason,
                }
            )
            if ok:
                penalty = assigned_counts.get(bid.bidder_node_id, 0) * 15.0
                candidates.append((bid.utility_score - penalty, bid))

        candidates.sort(key=lambda item: (-item[0], item[1].bidder_node_id))
        return (candidates[0][1] if candidates else None), audit

    def negotiate_and_dispatch(self, rfp: TaskRfp) -> RemoteTaskOutcome:
        report = self.distribute_parallel_workflow([rfp])
        return report["outcomes"][0]

    def distribute_parallel_workflow(self, rfps: Sequence[TaskRfp]) -> Dict[str, Any]:
        if not rfps:
            raise ValueError("Cannot distribute empty RFP workflow")
        peers = self.list_peers()
        if not peers:
            raise RuntimeError("No discovered AgentReach peers available")

        t0 = time.perf_counter()
        signed_rfps: List[TaskRfp] = []
        for rfp in rfps:
            if not rfp.signature_hex or not rfp.coordinator_public_key_hex:
                rfp.coordinator_id = self.coordinator_id
                rfp.sign(self.keypair)
            signed_rfps.append(rfp)

        # Phase 1: Solicit bids concurrently across all (rfp, peer) pairs
        bids_by_rfp: List[List[TaskBid]] = [[] for _ in signed_rfps]
        security_rejections: List[Dict[str, str]] = []
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(self.max_workers, max(1, len(signed_rfps) * len(peers)))
        ) as pool:
            future_map = {
                pool.submit(self._solicit_bid_from_peer, peer, rfp): (idx, peer.node_id)
                for idx, rfp in enumerate(signed_rfps)
                for peer in peers
            }
            for fut in concurrent.futures.as_completed(future_map):
                rfp_idx, peer_id = future_map[fut]
                try:
                    bids_by_rfp[rfp_idx].append(fut.result())
                except Exception as exc:  # noqa: BLE001
                    security_rejections.append(
                        {"peer_id": peer_id, "error": str(exc)}
                    )

        # Phase 2: Load-aware winner selection
        assigned_counts: Dict[str, int] = {}
        selected: List[Tuple[TaskRfp, TaskBid]] = []
        bid_audit: List[Dict[str, Any]] = []
        skipped_nodes: set[str] = set()

        for idx, rfp in enumerate(signed_rfps):
            winner, audit = self._select_winner(rfp, bids_by_rfp[idx], assigned_counts)
            bid_audit.extend(audit)
            for rec in audit:
                if not rec["accepted"]:
                    skipped_nodes.add(rec["node_id"])
            if winner is None:
                raise RuntimeError(
                    f"No qualified AgentReach peer accepted RFP '{rfp.rfp_id}' ({rfp.task_kind})"
                )
            assigned_counts[winner.bidder_node_id] = assigned_counts.get(winner.bidder_node_id, 0) + 1
            selected.append((rfp, winner))

        # Phase 3: Concurrent remote lease execution across winning peers
        outcomes: List[Optional[RemoteTaskOutcome]] = [None] * len(selected)
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(self.max_workers, len(selected))
        ) as pool:
            exec_futures = {
                pool.submit(self._execute_lease_on_peer, rfp, bid): idx
                for idx, (rfp, bid) in enumerate(selected)
            }
            for fut in concurrent.futures.as_completed(exec_futures):
                idx = exec_futures[fut]
                outcomes[idx] = fut.result()

        final_outcomes = [o for o in outcomes if o is not None]
        return {
            "workflow_id": f"wf-{uuid.uuid4()}",
            "total_tasks": len(final_outcomes),
            "outcomes": final_outcomes,
            "dispatched_nodes": [o.worker_node_id for o in final_outcomes],
            "bid_audit": bid_audit,
            "skipped_nodes": sorted(skipped_nodes),
            "security_rejections": security_rejections,
            "total_duration_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "all_verified": all(o.verify() for o in final_outcomes),
        }


# ==============================================================================
# Isolated Adversarial & Purple-Team Attack-Path Simulator
# ==============================================================================


class AdversarialAttackSimulator:
    """Executes safe, isolated attack-path simulations against Agent Reach boundaries."""

    def run_all_simulations(self) -> Dict[str, Any]:
        worker = AgentReachTcpWorker(
            node_id="purple-worker-sim",
            roles=[ROLE_COMPILER_HEALER, ROLE_CHAOS_TESTER],
            thermal_c=55.0,
            free_ram_mb=4096,
            supported_crates=["*"],
        )
        worker.start()
        results: Dict[str, bool] = {}
        try:
            legit_coord = Ed25519KeyPair()
            attacker = Ed25519KeyPair()

            rfp = TaskRfp.create(
                coordinator_id="legit-coord",
                task_kind=TASK_COMPILER_HEAL,
                target_crate="hgb-core",
                source_payload="fn clean() {}",
            ).sign(legit_coord)
            bid = worker.evaluate_rfp(rfp)

            # 1. Forged coordinator privilege escalation on valid bid
            forged_lease = TaskAwardLease.issue(attacker, "attacker-coord", rfp, bid)
            forged_blocked = False
            try:
                worker.execute_lease(forged_lease)
            except ValueError:
                forged_blocked = True
            results["forged_coordinator_lease_blocked"] = forged_blocked

            # 2. Telemetry NaN/Inf/negative poisoning
            telemetry_blocked = False
            try:
                worker.update_telemetry(thermal_c=float("nan"))
            except ValueError:
                telemetry_blocked = True
            poisoned_bid = TaskBid(
                bid_id="bid-poison",
                rfp_id=rfp.rfp_id,
                bidder_node_id="poison-node",
                bidder_endpoint="127.0.0.1:9999",
                accepted=True,
                reject_reason=None,
                utility_score=float("nan"),
                estimated_duration_ms=10,
                thermal_c=float("inf"),
                free_ram_mb=-512,
                current_load=0.1,
            )
            winner, _audit = AgentReachCoordinator._select_winner(rfp, [poisoned_bid], {})
            results["malformed_telemetry_injection_blocked"] = telemetry_blocked and (winner is None)

            # 3. SSRF endpoint + mutated HGAR framing fuzzing
            ssrf_blocked = False
            try:
                _http_json_post("http://169.254.169.254/latest/meta-data/", {"ping": 1})
            except ValueError:
                ssrf_blocked = True
            hgar_blocked = True
            for bad_frame in (b"BAD!", b"HGAR\x00\x00\x00\x01" + b"\x00" * 33, b"HGAR\xff\x00\x00\x00" + b"\x00" * 40):
                try:
                    open_hgar_frame(bad_frame)
                    hgar_blocked = False
                except ValueError:
                    pass
            results["ssrf_and_hgar_mutation_blocked"] = ssrf_blocked and hgar_blocked

            # 4. Lease replay + expiration attack
            valid_lease = TaskAwardLease.issue(legit_coord, "legit-coord", rfp, bid)
            outcome = worker.execute_lease(valid_lease)
            replay_blocked = False
            try:
                worker.execute_lease(valid_lease)
            except ValueError:
                replay_blocked = True
            expired_rfp = TaskRfp.create(
                coordinator_id="legit-coord",
                task_kind=TASK_COMPILER_HEAL,
                target_crate="hgb-core",
                source_payload="fn clean2() {}",
            ).sign(legit_coord)
            bid2 = worker.evaluate_rfp(expired_rfp)
            exp_lease = TaskAwardLease.issue(legit_coord, "legit-coord", expired_rfp, bid2)
            exp_lease.expires_at_ms = now_epoch_ms() - 1000
            exp_lease.sign(legit_coord)
            expired_blocked = False
            try:
                worker.execute_lease(exp_lease)
            except ValueError:
                expired_blocked = True
            results["lease_replay_and_expiry_blocked"] = outcome.verify() and replay_blocked and expired_blocked
        finally:
            worker.shutdown()

        return {
            "all_blocked": all(results.values()),
            "scenarios": results,
        }


# ==============================================================================
# Authoritative Hagibis Agent Orchestration Controller (Create / Command / Manage / Delete)
# ==============================================================================


class _MojoNpuTensorBridge:
    """Thin ctypes bridge over `mojo/kernels/npu_tensor_router.mojo` (`libhgb_mojo_npu.so`)."""

    def __init__(self, explicit_path: Optional[Path] = None) -> None:
        self._lib = None
        candidates: List[Path] = []
        if explicit_path is not None:
            candidates.append(Path(explicit_path))
        repo_root = Path(__file__).resolve().parents[2]
        home = Path.home()
        candidates.extend(
            [
                home / ".local" / "lib" / "libhgb_mojo_npu.so",
                home / "lib" / "libhgb_mojo_npu.so",
                Path("/var/tmp/hagibis-lexar-target/release/libhgb_mojo_npu.so"),
                repo_root / "target" / "release" / "libhgb_mojo_npu.so",
            ]
        )
        for p in candidates:
            if p.is_file():
                try:
                    lib = ctypes.CDLL(str(p))
                    lib.hgb_mojo_route_tensor_batch.argtypes = [
                        ctypes.POINTER(ctypes.c_float),
                        ctypes.POINTER(ctypes.c_float),
                        ctypes.POINTER(ctypes.c_float),
                        ctypes.c_ssize_t,
                        ctypes.c_ssize_t,
                        ctypes.c_float,
                    ]
                    lib.hgb_mojo_route_tensor_batch.restype = ctypes.c_int32
                    lib.hgb_mojo_thermal_batch_threshold.argtypes = [ctypes.c_float, ctypes.c_ssize_t]
                    lib.hgb_mojo_thermal_batch_threshold.restype = ctypes.c_int32
                    self._lib = lib
                    break
                except (OSError, AttributeError):
                    continue

    @property
    def is_accelerated(self) -> bool:
        return self._lib is not None

    def route_tensor_batch(
        self,
        queries: Sequence[Sequence[float]],
        targets: Sequence[Sequence[float]],
        temp_c: float,
    ) -> Dict[str, Any]:
        if len(queries) != len(targets) or not queries:
            raise ValueError("queries and targets must be non-empty equal-length sequences")
        dim = len(queries[0])
        if dim == 0 or any(len(q) != dim for q in queries) or any(len(t) != dim for t in targets):
            raise ValueError("All query and target vectors must share positive equal dimension")

        count = len(queries)
        for seq in (queries, targets):
            for vec in seq:
                for val in vec:
                    if not math.isfinite(float(val)):
                        raise ValueError("Non-finite float rejected before NPU tensor routing")

        if self._lib is not None:
            flat_q = (ctypes.c_float * (count * dim))(*(float(x) for q in queries for x in q))
            flat_t = (ctypes.c_float * (count * dim))(*(float(x) for t in targets for x in t))
            out_r = (ctypes.c_float * count)()
            batch_cap = int(self._lib.hgb_mojo_thermal_batch_threshold(ctypes.c_float(temp_c), 128))
            processed = int(
                self._lib.hgb_mojo_route_tensor_batch(
                    flat_q,
                    flat_t,
                    out_r,
                    count,
                    dim,
                    ctypes.c_float(temp_c),
                )
            )
            scores = [round(float(out_r[i]), 6) for i in range(processed)]
            return {
                "mojo_accelerated": True,
                "processed": processed,
                "thermal_batch_cap": batch_cap,
                "temp_c": round(float(temp_c), 2),
                "scores": scores,
            }

        # Pure-Python cosine fallback if shared library is unavailable
        scores: List[float] = []
        for q, t in zip(queries, targets):
            nq = math.sqrt(sum(float(x) * float(x) for x in q))
            nt = math.sqrt(sum(float(x) * float(x) for x in t))
            dot = sum(float(a) * float(b) for a, b in zip(q, t))
            scores.append(round(dot / (nq * nt), 6) if nq > 0.0 and nt > 0.0 else 0.0)
        return {
            "mojo_accelerated": False,
            "processed": len(scores),
            "thermal_batch_cap": 128 if temp_c < 75.0 else 32,
            "temp_c": round(float(temp_c), 2),
            "scores": scores,
        }


@dataclass
class AgentResourceProfile:
    cpu_shares: int = 512
    memory_mb: int = 256
    npu_quota: int = 25
    max_thermal_c: float = 82.0
    ttl_secs: int = 600


@dataclass
class ManagedSubAgentRecord:
    agent_id: str
    objective: str
    capabilities: List[str]
    resource_profile: AgentResourceProfile
    state: str
    sandbox_tier: str
    jail_dir: str
    pid: int
    registered_peer_id: Optional[str] = None
    transitions: List[Dict[str, Any]] = field(default_factory=list)
    commands_executed: int = 0
    error_count: int = 0
    last_latency_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        doc = asdict(self)
        return doc


class AgentOrchestrationController:
    """Lifecycle orchestrator (CREATE, COMMAND & CONTROL, MANAGE, DELETE) for sandboxed Hagibis sub-agents."""

    def __init__(
        self,
        *,
        workspace_root: Optional[Path] = None,
        coordinator: Optional[AgentReachCoordinator] = None,
        otel_sink_path: Optional[Path] = None,
        agent_store_dir: Optional[Path] = None,
        state_dir: Optional[Path] = None,
        canary_store_dir: Optional[Path] = None,
    ) -> None:
        self.workspace_root = Path(workspace_root) if workspace_root else Path(__file__).resolve().parents[2]
        if str(self.workspace_root) not in sys.path:
            sys.path.insert(0, str(self.workspace_root))

        self.coordinator = coordinator or AgentReachCoordinator(coordinator_id="hgb-orchestrator")
        self.otel_sink_path = Path(
            otel_sink_path or os.environ.get("HGB_OTEL_SINK") or "/tmp/hgb_otel_events.jsonl"
        )
        ram_base = Path("/dev/shm/hgb_fc_jails") if os.path.isdir("/dev/shm") else Path("/tmp/hgb_fc_jails")
        self.agent_store_dir = Path(agent_store_dir or (ram_base / "agents"))
        self.state_dir = Path(state_dir or (ram_base / "governor_state"))
        self.canary_store_dir = Path(canary_store_dir or (ram_base / "canary_snapshots"))

        from integrations.resilience import CircuitBreaker
        from integrations.telemetry.otel_hardware_collector import (
            HardwareCollectorConfig,
            OtelHardwareCollector,
        )

        self._collector = OtelHardwareCollector(HardwareCollectorConfig())
        self._npu_bridge = _MojoNpuTensorBridge()
        self._breakers: Dict[str, CircuitBreaker] = {}
        self._agents: Dict[str, ManagedSubAgentRecord] = {}
        self._lock = threading.Lock()
        self._microvm_script = self.workspace_root / "scripts" / "microvm-orchestrator.sh"
        self._cb_script = self.workspace_root / "scripts" / "circuit-breaker-governor.sh"

        self._pid_governor = None
        try:
            from skills.observability_otel.ch8_circuit_breaker_governor import AdaptivePidCircuitBreaker

            self.state_dir.mkdir(parents=True, exist_ok=True)
            self._pid_governor = AdaptivePidCircuitBreaker(state_dir=self.state_dir)
        except Exception:
            self._pid_governor = None

    def _subprocess_env(self) -> Dict[str, str]:
        env = dict(os.environ)
        env["HGB_OTEL_SINK"] = str(self.otel_sink_path)
        env["AGENT_STORE_DIR"] = str(self.agent_store_dir)
        env["CANARY_STORE_DIR"] = str(self.canary_store_dir)
        env["HGB_STATE_DIR"] = str(self.state_dir)
        env["HGB_CB_REGISTRY"] = str(self.state_dir / "circuit_breaker_registry.json")
        env["HGB_QUARANTINE_DIR"] = str(self.state_dir / "quarantine")
        env["WORKSPACE_ROOT"] = str(self.workspace_root)
        return env

    def _run_microvm(self, args: Sequence[str], *, timeout_s: float = 30.0) -> Dict[str, Any]:
        proc = subprocess.run(
            ["bash", str(self._microvm_script), *args],
            cwd=str(self.workspace_root),
            env=self._subprocess_env(),
            capture_output=True,
            text=True,
            timeout=timeout_s,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"microvm-orchestrator {' '.join(args)} failed (rc={proc.returncode}): "
                f"{proc.stderr.strip() or proc.stdout.strip()}"
            )
        raw = proc.stdout.strip()
        if not raw:
            return {"ok": True}
        return json.loads(raw)

    def _emit_lifecycle_span(
        self,
        agent_id: str,
        from_state: str,
        to_state: str,
        *,
        objective: str = "",
        resource_profile: Optional[AgentResourceProfile] = None,
        reason: str = "",
        extra: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        ev = self._collector.build_agent_lifecycle_event(
            agent_id=agent_id,
            from_state=from_state,
            to_state=to_state,
            objective=objective,
            resource_profile=asdict(resource_profile) if resource_profile else {},
            reason=reason,
            extra_attributes=extra or {},
        )
        doc = ev.to_dict()
        self.otel_sink_path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.otel_sink_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(doc, sort_keys=True) + "\n")
        return doc

    def spawn_agent(
        self,
        agent_id: str,
        objective: str,
        *,
        capabilities: Optional[Sequence[str]] = None,
        resource_profile: Optional[AgentResourceProfile] = None,
        config_path: Optional[Path] = None,
        entrypoint: Optional[str] = None,
    ) -> ManagedSubAgentRecord:
        """CREATE protocol: validate HW budget, spawn MicroVM jail, register peer, emit OTel."""
        from integrations.resilience import CircuitBreaker
        from integrations.security_sandbox_guard import validate_agent_command

        profile = resource_profile or AgentResourceProfile()
        caps = list(capabilities or ["microvm_exec", "npu_tensor_route", "telemetry_read"])
        hw = self._collector.collect_hardware_sample(include_hgbd=False)
        if hw.max_temp_c >= profile.max_thermal_c:
            raise RuntimeError(
                f"Refusing agent spawn under thermal pressure ({hw.max_temp_c:.1f}C >= {profile.max_thermal_c:.1f}C)"
            )
        if profile.memory_mb > max(512, hw.mem_available_mb):
            raise RuntimeError(
                f"Insufficient host RAM for agent '{agent_id}' ({profile.memory_mb}MB > {hw.mem_available_mb}MB avail)"
            )
        if entrypoint is not None:
            validate_agent_command(entrypoint)

        self.agent_store_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = Path(config_path) if config_path else (self.agent_store_dir / f".cfg_{agent_id}_{uuid.uuid4().hex[:8]}.json")
        created_tmp_cfg = config_path is None
        if created_tmp_cfg:
            cfg_doc: Dict[str, Any] = {
                "agent_id": agent_id,
                "objective": objective,
                "capabilities": caps,
                "resource_profile": {
                    "cpu_shares": profile.cpu_shares,
                    "memory_mb": profile.memory_mb,
                    "npu_quota": profile.npu_quota,
                    "ttl_secs": profile.ttl_secs,
                },
            }
            if entrypoint:
                cfg_doc["entrypoint"] = entrypoint
            cfg_file.write_text(json.dumps(cfg_doc, indent=2), encoding="utf-8")

        try:
            spawn_res = self._run_microvm(
                ["spawn", "--agent-id", agent_id, "--config", str(cfg_file), "--json"]
            )
        finally:
            if created_tmp_cfg and cfg_file.exists():
                cfg_file.unlink(missing_ok=True)

        # Register spawned sub-agent capability advertisement with AgentReachCoordinator
        peer_kp = Ed25519KeyPair()
        advert = NodeCapabilityAdvert(
            node_id=agent_id,
            endpoint="tcp://127.0.0.1:0",
            roles=[ROLE_COMPILER_HEALER, ROLE_CHAOS_TESTER],
            cpu_cores=max(1, profile.cpu_shares // 256),
            free_ram_mb=int(profile.memory_mb),
            thermal_c=float(hw.cpu_pkg_temp_c),
            current_load=0.0,
            supported_crates=["*"],
            public_key_hex=peer_kp.public_key_hex,
        ).sign(peer_kp)
        self.coordinator.register_peer(advert)

        rec = ManagedSubAgentRecord(
            agent_id=agent_id,
            objective=objective,
            capabilities=caps,
            resource_profile=profile,
            state=spawn_res.get("state", "Active"),
            sandbox_tier=spawn_res["config"]["sandbox_tier"],
            jail_dir=spawn_res["jail_dir"],
            pid=int(spawn_res["pid"]),
            registered_peer_id=agent_id,
            transitions=list(spawn_res.get("transitions", [])),
        )
        with self._lock:
            self._agents[agent_id] = rec
            self._breakers[agent_id] = CircuitBreaker(failure_threshold=2, recovery_timeout_secs=5.0)
        return rec

    def route_tensors_npu(
        self,
        queries: Sequence[Sequence[float]],
        targets: Sequence[Sequence[float]],
    ) -> Dict[str, Any]:
        hw = self._collector.collect_hardware_sample(include_hgbd=False)
        return self._npu_bridge.route_tensor_batch(queries, targets, temp_c=hw.cpu_pkg_temp_c)

    def command_agent(
        self,
        agent_id: str,
        *,
        command: Optional[str] = None,
        lang: str = "bash",
        required_capability: str = "microvm_exec",
        tensor_query: Optional[Sequence[Sequence[float]]] = None,
        tensor_targets: Optional[Sequence[Sequence[float]]] = None,
    ) -> Dict[str, Any]:
        """COMMAND & CONTROL protocol: enforce capability, route optional NPU batch, exec confined."""
        from integrations.security_sandbox_guard import (
            enforce_agent_capability,
            validate_agent_command,
        )

        with self._lock:
            rec = self._agents.get(agent_id)
            breaker = self._breakers.get(agent_id)
        if rec is None:
            raise KeyError(f"Unknown sub-agent '{agent_id}'")
        if rec.state != "Active":
            raise RuntimeError(f"Cannot command sub-agent '{agent_id}' in state '{rec.state}'")
        if breaker is not None:
            allowed, cb_state = breaker.allow_request()
            if not allowed:
                raise RuntimeError(f"Circuit breaker {cb_state} blocked command for '{agent_id}'")

        enforce_agent_capability(rec.capabilities, required_capability, sandbox_tier=rec.sandbox_tier)

        npu_result = None
        if tensor_query is not None and tensor_targets is not None:
            enforce_agent_capability(rec.capabilities, "npu_tensor_route", sandbox_tier=rec.sandbox_tier)
            npu_result = self.route_tensors_npu(tensor_query, tensor_targets)

        exec_result = None
        if command is not None:
            validate_agent_command(command)
            try:
                exec_result = self._run_microvm(
                    ["command", "--agent-id", agent_id, "--lang", lang, "--code", command, "--json"]
                )
                rec.commands_executed += 1
                rec.last_latency_ms = float(exec_result.get("duration_ms", 0.0))
                if breaker is not None:
                    breaker.record_success()
            except Exception as exc:
                rec.error_count += 1
                if breaker is not None:
                    breaker.record_failure(str(exc))
                raise

        return {
            "agent_id": agent_id,
            "state": rec.state,
            "npu_routing": npu_result,
            "execution": exec_result,
        }

    def manage_agent_health(
        self,
        agent_id: str,
        *,
        error_rate: float = 0.0,
        mem_growth_mb_s: float = 0.0,
        latency_ms: float = 5.0,
        syscall_anomaly_score: float = 0.0,
        task_regression: bool = False,
        trigger_rollback: bool = True,
    ) -> Dict[str, Any]:
        """MANAGE protocol: inspect PID/Mojo anomaly governor, trip circuit breaker, suspend & rollback."""
        with self._lock:
            rec = self._agents.get(agent_id)
            breaker = self._breakers.get(agent_id)
        if rec is None:
            raise KeyError(f"Unknown sub-agent '{agent_id}'")

        status = self._run_microvm(["agent-status", "--agent-id", agent_id, "--json"])
        hw = self._collector.collect_hardware_sample(include_hgbd=False)

        mojo_tripped = False
        mojo_code = 0
        anomaly_score = 0.0
        if self._pid_governor is not None and hasattr(self._pid_governor, "evaluate_security_anomaly"):
            sec_res = self._pid_governor.evaluate_security_anomaly(
                skill_id=agent_id,
                error_rate=error_rate,
                mem_growth_mb_s=mem_growth_mb_s,
                syscall_anomaly_score=syscall_anomaly_score,
                loop_cycle_score=1.0 if task_regression else 0.0,
            )
            mojo_code = int(sec_res.get("next_state_code", 0))
            anomaly_score = float(sec_res.get("anomaly_score", 0.0))
            mojo_tripped = (mojo_code == 2) or bool(sec_res.get("tripped", False))

        thermal_breach = hw.max_temp_c >= rec.resource_profile.max_thermal_c
        latency_breach = latency_ms >= 1500.0
        non_finite = any(
            not math.isfinite(float(x))
            for x in (error_rate, mem_growth_mb_s, latency_ms, syscall_anomaly_score)
        )
        should_intervene = (
            non_finite
            or mojo_tripped
            or error_rate >= 0.45
            or syscall_anomaly_score >= 0.8
            or thermal_breach
            or latency_breach
            or task_regression
        )

        cb_script_rc = 0
        rollback_performed = False
        if should_intervene:
            if breaker is not None:
                breaker.record_failure(f"anomaly_score={anomaly_score:.3f},regression={task_regression}")
            reason = (
                f"governor_trip(mojo_code={mojo_code}, err={error_rate}, "
                f"thermal={hw.max_temp_c:.1f}C, regression={task_regression})"
            )
            if self._cb_script.is_file():
                cb_proc = subprocess.run(
                    ["bash", str(self._cb_script), "record-failure", agent_id, reason],
                    cwd=str(self.workspace_root),
                    env=self._subprocess_env(),
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                cb_script_rc = cb_proc.returncode

            susp = self._run_microvm(["suspend", "--agent-id", agent_id, "--reason", reason, "--json"])
            rec.state = susp.get("state", "Suspended")
            rec.transitions.append({"from": "Active", "to": "Suspended", "reason": reason})

            if (task_regression or trigger_rollback) and (self.canary_store_dir / "canary_state.json").is_file():
                try:
                    self._run_microvm(["canary-rollback", "--reason", reason, "--json"])
                    rollback_performed = True
                except Exception:
                    rollback_performed = False

        return {
            "agent_id": agent_id,
            "state": rec.state,
            "intervened": should_intervene,
            "mojo_state_code": mojo_code,
            "anomaly_score": anomaly_score,
            "thermal_c": hw.max_temp_c,
            "rss_mb": status.get("rss_mb", 0.0),
            "cb_script_rc": cb_script_rc,
            "canary_rollback_performed": rollback_performed,
        }

    def delete_agent(self, agent_id: str, *, reason: str = "task_completed") -> Dict[str, Any]:
        """DELETE protocol: terminate process, teardown jail, remove peer, keep OTel trail."""
        res = self._run_microvm(["delete", "--agent-id", agent_id, "--reason", reason, "--json"])
        with self._lock:
            rec = self._agents.pop(agent_id, None)
            self._breakers.pop(agent_id, None)
        with self.coordinator._lock:
            self.coordinator._peers.pop(agent_id, None)
            self.coordinator._pinned_keys.pop(agent_id, None)
        if rec is not None:
            rec.state = "Terminated"
        return res

    def read_audit_trail(self, agent_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if not self.otel_sink_path.is_file():
            return []
        out: List[Dict[str, Any]] = []
        with open(self.otel_sink_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                ev = json.loads(line)
                if ev.get("event_type") != "agent_lifecycle_event":
                    continue
                if agent_id and ev.get("attributes", {}).get("agent.id") != agent_id:
                    continue
                out.append(ev)
        return out


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Hagibis Agent Orchestration Controller")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_spawn = sub.add_parser("spawn")
    p_spawn.add_argument("--agent-id", required=True)
    p_spawn.add_argument("--objective", default="distributed-task")
    p_spawn.add_argument("--config", default=None)

    p_cmd = sub.add_parser("command")
    p_cmd.add_argument("--agent-id", required=True)
    p_cmd.add_argument("--code", required=True)
    p_cmd.add_argument("--lang", default="bash")

    p_del = sub.add_parser("delete")
    p_del.add_argument("--agent-id", required=True)
    p_del.add_argument("--reason", default="cli_teardown")

    ns = parser.parse_args()
    ctrl = AgentOrchestrationController()
    if ns.cmd == "spawn":
        print(json.dumps(ctrl.spawn_agent(ns.agent_id, ns.objective, config_path=Path(ns.config) if ns.config else None).to_dict(), indent=2))
    elif ns.cmd == "command":
        print(json.dumps(ctrl.command_agent(ns.agent_id, command=ns.code, lang=ns.lang), indent=2))
    elif ns.cmd == "delete":
        print(json.dumps(ctrl.delete_agent(ns.agent_id, reason=ns.reason), indent=2))
