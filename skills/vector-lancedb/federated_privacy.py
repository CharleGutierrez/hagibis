#!/usr/bin/env python3
"""
federated_privacy.py - Differential Privacy & Bonawitz SMPC over GF(2^61 - 1)
================================================================================

Exact Python counterpart to Rust `hgb_mesh::federated_privacy`:
- Strict L2/L1 sensitivity clipping (`l2_clip_vector` / `l2_clip`, `l1_clip_vector`)
- Calibrated Gaussian (`sigma = sens * sqrt(2 * ln(1.25 / delta)) / epsilon`) &
  Laplace (`b = l1_sens / epsilon`) perturbation using OS CSPRNG (`secrets`)
- Rényi Differential Privacy (RDP) Moments Accountant over `alpha in 2..=128`
  with subsampling-safe SGM amplification and atomic `PrivacyBudgetExhausted` guard
- Overflow-free arithmetic over Mersenne prime `GF(2^61 - 1)` (`P = (1 << 61) - 1`)
  and signed fixed-point tensor quantization (`FIXED_POINT_SCALE = 1_000_000.0`)
- `t`-of-`n` Shamir Secret Sharing over `GF(2^61 - 1)` (CSPRNG degree-(t-1) polynomial
  + Lagrange interpolation at `x = 0`)
- Bonawitz Pairwise + Self Masking SMPC (`SmpcParticipantState`, `SmpcRoundCoordinator`)
  with dropout recovery, non-equivocation enforcement, SHA-256 counter-mode PRG,
  pure-Python BLAKE3 + RFC 8032 Ed25519 signatures, libp2p protobuf `PublicKey` /
  `PeerId`, JSON interoperability, and `HGBP` binary framing matching Rust byte-for-byte.
"""

from __future__ import annotations

import hashlib
import json
import math
import secrets
import struct
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

# ==============================================================================
# Protocol & Finite-Field Constants (1:1 parity with Rust federated_privacy.rs)
# ==============================================================================

MERSENNE_P: int = (1 << 61) - 1  # 2305843009213693951
P: int = MERSENNE_P
GF_HALF_P: int = (MERSENNE_P - 1) // 2
FIXED_POINT_SCALE: float = 1_000_000.0
MIN_RDP_ORDER: int = 2
MAX_RDP_ORDER: int = 128

HGB_PRIVACY_BINARY_MAGIC: bytes = b"HGBP"
HGB_PRIVACY_BINARY_VERSION: int = 1

DOMAIN_MASKED_SUBMISSION: bytes = b"HGB_SMPC_SUB_V1:"
DOMAIN_PAIRWISE_OFFER: bytes = b"HGB_SMPC_PAIR_OFFER_V1:"
DOMAIN_SEED_SHARE: bytes = b"HGB_SMPC_SEED_SHARE_V1:"
DOMAIN_UNMASK_RELEASE: bytes = b"HGB_SMPC_UNMASK_V1:"
DOMAIN_TELEMETRY_BUNDLE: bytes = b"HGB_DP_TELEMETRY_V1:"
PRG_PREFIX: bytes = b"HGB_SMPC_PRG_V1|"

_BASE58_ALPHABET: bytes = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _now_epoch_ms() -> int:
    return int(time.time() * 1000)


# ==============================================================================
# Exceptions
# ==============================================================================


class FederatedPrivacyError(Exception):
    """Base error for differential privacy, RDP accounting, and SMPC operations."""


class PrivacyBudgetExhausted(FederatedPrivacyError):
    """Raised atomically when a DP query would exceed `(max_epsilon, target_delta)`."""

    def __init__(self, projected_epsilon: float, max_epsilon: float, delta: float) -> None:
        self.projected_epsilon = projected_epsilon
        self.max_epsilon = max_epsilon
        self.delta = delta
        super().__init__(
            f"Differential privacy budget exhausted: projected epsilon "
            f"{projected_epsilon:.6f} exceeds ceiling {max_epsilon:.6f} at delta={delta:.3e}"
        )


class InsufficientSharesError(FederatedPrivacyError):
    """Raised when fewer than `threshold` shares or active participants are present."""

    def __init__(self, required: int, provided: int) -> None:
        self.required = required
        self.provided = provided
        super().__init__(
            f"Insufficient Shamir shares: required {required}, provided {provided}"
        )


class InvalidShareError(FederatedPrivacyError):
    """Raised for invalid, duplicate, or inconsistent Shamir shares."""


class SignatureVerificationError(FederatedPrivacyError):
    """Raised when Ed25519 signature or PeerId binding verification fails."""


class EquivocationDetectedError(FederatedPrivacyError):
    """Raised when a coordinator or peer attempts conflicting unmask requests."""


class ProtocolViolationError(FederatedPrivacyError):
    """Raised on invalid SMPC protocol transitions or message framing."""


# ==============================================================================
# Pure-Python Standard BLAKE3 (1:1 match with Rust `blake3::Hasher`)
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
_BLAKE3_PERMUTATION: Tuple[int, ...] = (
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
)
_B3_CHUNK_START = 1 << 0
_B3_CHUNK_END = 1 << 1
_B3_PARENT = 1 << 2
_B3_ROOT = 1 << 3
_B3_BLOCK_LEN = 64
_B3_CHUNK_LEN = 1024


def _rotr32(x: int, n: int) -> int:
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF


def _b3_g(state: List[int], a: int, b: int, c: int, d: int, mx: int, my: int) -> None:
    state[a] = (state[a] + state[b] + mx) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 16)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 12)
    state[a] = (state[a] + state[b] + my) & 0xFFFFFFFF
    state[d] = _rotr32(state[d] ^ state[a], 8)
    state[c] = (state[c] + state[d]) & 0xFFFFFFFF
    state[b] = _rotr32(state[b] ^ state[c], 7)


def _b3_compress(
    cv: Sequence[int], block_words: Sequence[int], counter: int, block_len: int, flags: int
) -> List[int]:
    state = [
        cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
        _BLAKE3_IV[0], _BLAKE3_IV[1], _BLAKE3_IV[2], _BLAKE3_IV[3],
        counter & 0xFFFFFFFF, (counter >> 32) & 0xFFFFFFFF, block_len, flags,
    ]
    m = list(block_words)
    for r in range(7):
        _b3_g(state, 0, 4, 8, 12, m[0], m[1])
        _b3_g(state, 1, 5, 9, 13, m[2], m[3])
        _b3_g(state, 2, 6, 10, 14, m[4], m[5])
        _b3_g(state, 3, 7, 11, 15, m[6], m[7])
        _b3_g(state, 0, 5, 10, 15, m[8], m[9])
        _b3_g(state, 1, 6, 11, 12, m[10], m[11])
        _b3_g(state, 2, 7, 8, 13, m[12], m[13])
        _b3_g(state, 3, 4, 9, 14, m[14], m[15])
        if r < 6:
            m = [m[i] for i in _BLAKE3_PERMUTATION]
    for i in range(8):
        state[i] ^= state[i + 8]
        state[i + 8] ^= cv[i]
    return state


def blake3_digest(data: bytes, out_len: int = 32) -> bytes:
    """Computes standard BLAKE3 digest compatible with Rust `blake3::Hasher`."""
    cv_stack: List[List[int]] = []
    chunk_cv = list(_BLAKE3_IV)
    chunk_counter = 0
    block = bytearray()
    blocks_compressed = 0

    def push_chunk(new_cv: List[int], total_chunks: int) -> None:
        while total_chunks & 1 == 0:
            left = cv_stack.pop()
            parent = _b3_compress(_BLAKE3_IV, left + new_cv, 0, _B3_BLOCK_LEN, _B3_PARENT)[:8]
            new_cv = parent
            total_chunks >>= 1
        cv_stack.append(new_cv)

    pos = 0
    while pos < len(data):
        if blocks_compressed * _B3_BLOCK_LEN + len(block) == _B3_CHUNK_LEN:
            bw = list(struct.unpack("<16I", bytes(block).ljust(_B3_BLOCK_LEN, b"\x00")))
            flags = (_B3_CHUNK_START if blocks_compressed == 0 else 0) | _B3_CHUNK_END
            finished = _b3_compress(chunk_cv, bw, chunk_counter, len(block), flags)[:8]
            chunk_counter += 1
            push_chunk(finished, chunk_counter)
            chunk_cv = list(_BLAKE3_IV)
            block.clear()
            blocks_compressed = 0

        if len(block) == _B3_BLOCK_LEN:
            bw = list(struct.unpack("<16I", bytes(block)))
            flags = _B3_CHUNK_START if blocks_compressed == 0 else 0
            chunk_cv = _b3_compress(chunk_cv, bw, chunk_counter, _B3_BLOCK_LEN, flags)[:8]
            blocks_compressed += 1
            block.clear()

        take = min(_B3_BLOCK_LEN - len(block), len(data) - pos)
        block.extend(data[pos : pos + take])
        pos += take

    bw = list(struct.unpack("<16I", bytes(block).ljust(_B3_BLOCK_LEN, b"\x00")))
    out_cv = chunk_cv
    out_bw = bw
    out_counter = chunk_counter
    out_len_blk = len(block)
    out_flags = (_B3_CHUNK_START if blocks_compressed == 0 else 0) | _B3_CHUNK_END

    for left in reversed(cv_stack):
        child_cv = _b3_compress(out_cv, out_bw, out_counter, out_len_blk, out_flags)[:8]
        out_cv = list(_BLAKE3_IV)
        out_bw = left + child_cv
        out_counter = 0
        out_len_blk = _B3_BLOCK_LEN
        out_flags = _B3_PARENT

    out = bytearray()
    ctr = 0
    while len(out) < out_len:
        words = _b3_compress(out_cv, out_bw, ctr, out_len_blk, out_flags | _B3_ROOT)
        for w in words:
            out.extend(struct.pack("<I", w))
        ctr += 1
    return bytes(out[:out_len])


# ==============================================================================
# Pure-Python RFC 8032 Ed25519 + libp2p Protobuf PublicKey & PeerId
# ==============================================================================

_ED_Q: int = (1 << 255) - 19
_ED_L: int = (1 << 252) + 27742317777372353535851937790883648493
_ED_D: int = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I: int = pow(2, (_ED_Q - 1) // 4, _ED_Q)


def _ed_xrecover(y: int) -> int:
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if x % 2 != 0:
        x = _ED_Q - x
    return x


_ED_BY: int = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_BX: int = _ed_xrecover(_ED_BY)
_ED_B: Tuple[int, int, int, int] = (_ED_BX, _ED_BY, 1, (_ED_BX * _ED_BY) % _ED_Q)
_ED_ID: Tuple[int, int, int, int] = (0, 1, 1, 0)


def _ed_point_add(
    p1: Tuple[int, int, int, int], p2: Tuple[int, int, int, int]
) -> Tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _ED_Q
    b = ((y1 + x1) * (y2 + x2)) % _ED_Q
    c = (2 * _ED_D * t1 * t2) % _ED_Q
    d = (2 * z1 * z2) % _ED_Q
    e = (b - a) % _ED_Q
    f = (d - c) % _ED_Q
    g = (d + c) % _ED_Q
    h = (b + a) % _ED_Q
    return ((e * f) % _ED_Q, (g * h) % _ED_Q, (f * g) % _ED_Q, (e * h) % _ED_Q)


def _ed_scalarmult(p: Tuple[int, int, int, int], e: int) -> Tuple[int, int, int, int]:
    acc = _ED_ID
    cur = p
    k = e
    while k > 0:
        if k & 1:
            acc = _ed_point_add(acc, cur)
        cur = _ed_point_add(cur, cur)
        k >>= 1
    return acc


def _ed_encode_point(p: Tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = p
    zi = pow(z, _ED_Q - 2, _ED_Q)
    ax = (x * zi) % _ED_Q
    ay = (y * zi) % _ED_Q
    out = bytearray(ay.to_bytes(32, "little"))
    out[31] |= (ax & 1) << 7
    return bytes(out)


def _ed_decode_point(s: bytes) -> Tuple[int, int, int, int]:
    if len(s) != 32:
        raise SignatureVerificationError("Ed25519 point must be 32 bytes")
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _ED_Q:
        raise SignatureVerificationError("Ed25519 y-coordinate out of field")
    sign = s[31] >> 7
    u = (y * y - 1) % _ED_Q
    v = (_ED_D * y * y + 1) % _ED_Q
    v3 = pow(v, 3, _ED_Q)
    v7 = (v3 * v3 * v) % _ED_Q
    x = (u * v3 * pow((u * v7) % _ED_Q, (_ED_Q - 5) // 8, _ED_Q)) % _ED_Q
    check = (v * x * x) % _ED_Q
    if check == u:
        pass
    elif check == (-u) % _ED_Q:
        x = (x * _ED_I) % _ED_Q
    else:
        raise SignatureVerificationError("Ed25519 point not on curve")
    if x == 0 and sign == 1:
        raise SignatureVerificationError("Invalid Ed25519 negative zero")
    if (x & 1) != sign:
        x = _ED_Q - x
    return (x, y, 1, (x * y) % _ED_Q)


def _ed_secret_to_scalar_and_prefix(seed32: bytes) -> Tuple[int, bytes]:
    if len(seed32) != 32:
        raise ValueError("Ed25519 private seed must be 32 bytes")
    h = hashlib.sha512(seed32).digest()
    a = bytearray(h[:32])
    a[0] &= 248
    a[31] &= 127
    a[31] |= 64
    return int.from_bytes(a, "little"), h[32:]


def ed25519_public_from_seed(seed32: bytes) -> bytes:
    a, _ = _ed_secret_to_scalar_and_prefix(seed32)
    return _ed_encode_point(_ed_scalarmult(_ED_B, a))


def ed25519_sign(seed32: bytes, message: bytes) -> bytes:
    a, prefix = _ed_secret_to_scalar_and_prefix(seed32)
    pk = _ed_encode_point(_ed_scalarmult(_ED_B, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED_L
    r_enc = _ed_encode_point(_ed_scalarmult(_ED_B, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pk + message).digest(), "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")


def ed25519_verify(public_key32: bytes, message: bytes, signature: bytes) -> None:
    if len(public_key32) != 32 or len(signature) != 64:
        raise SignatureVerificationError("Invalid Ed25519 public key or signature length")
    a_pt = _ed_decode_point(public_key32)
    r_enc = signature[:32]
    r_pt = _ed_decode_point(r_enc)
    s = int.from_bytes(signature[32:], "little")
    if s >= _ED_L:
        raise SignatureVerificationError("Ed25519 signature scalar S >= L")
    k = int.from_bytes(hashlib.sha512(r_enc + public_key32 + message).digest(), "little") % _ED_L
    lhs = _ed_scalarmult(_ED_B, s)
    rhs = _ed_point_add(r_pt, _ed_scalarmult(a_pt, k))
    # Cofactor-8 check: 8*(lhs - rhs) == identity prevents small-order torsion malleability.
    neg_rhs = ((-rhs[0]) % _ED_Q, rhs[1], rhs[2], (-rhs[3]) % _ED_Q)
    diff = _ed_point_add(lhs, neg_rhs)
    cof = _ed_scalarmult(diff, 8)
    if (cof[0] % _ED_Q) != 0 or ((cof[1] - cof[2]) % _ED_Q) != 0:
        raise SignatureVerificationError("Invalid Ed25519 digital signature")


def _base58_encode(data: bytes) -> str:
    leading_zeros = 0
    for b in data:
        if b == 0:
            leading_zeros += 1
        else:
            break
    n = int.from_bytes(data, "big")
    chars = bytearray()
    while n > 0:
        n, rem = divmod(n, 58)
        chars.append(_BASE58_ALPHABET[rem])
    chars.extend(b"1" * leading_zeros)
    return bytes(reversed(chars)).decode("ascii")


def encode_libp2p_ed25519_pubkey_proto(public_key32: bytes) -> bytes:
    if len(public_key32) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")
    return b"\x08\x01\x12\x20" + public_key32


def decode_libp2p_ed25519_pubkey_proto(pubkey_proto: bytes) -> bytes:
    if len(pubkey_proto) == 36 and pubkey_proto[:4] == b"\x08\x01\x12\x20":
        return pubkey_proto[4:]
    raise SignatureVerificationError("Expected 36-byte libp2p Ed25519 protobuf PublicKey")


def derive_libp2p_peer_id(pubkey_proto: bytes) -> str:
    if len(pubkey_proto) > 42:
        raise SignatureVerificationError("Unexpected libp2p public key protobuf length")
    multihash = bytes([0x00, len(pubkey_proto)]) + pubkey_proto
    return _base58_encode(multihash)


class NodeIdentity:
    """Ed25519 cryptographic node identity compatible with Rust `hgb_mesh::NodeIdentity`."""

    def __init__(self, seed32: bytes) -> None:
        if len(seed32) != 32:
            raise ValueError("NodeIdentity seed must be 32 bytes")
        self._seed = bytes(seed32)
        self._pubkey32 = ed25519_public_from_seed(self._seed)
        self._pubkey_proto = encode_libp2p_ed25519_pubkey_proto(self._pubkey32)
        self._peer_id = derive_libp2p_peer_id(self._pubkey_proto)

    @classmethod
    def generate(cls) -> "NodeIdentity":
        return cls(secrets.token_bytes(32))

    @classmethod
    def from_seed(cls, seed32: bytes) -> "NodeIdentity":
        return cls(seed32)

    def seed_bytes(self) -> bytes:
        return self._seed

    def public_key_bytes(self) -> bytes:
        return self._pubkey32

    def public_key_protobuf(self) -> bytes:
        return self._pubkey_proto

    def peer_id_string(self) -> str:
        return self._peer_id

    def sign(self, data: bytes) -> bytes:
        return ed25519_sign(self._seed, data)

    @staticmethod
    def verify_signature(pubkey_proto: bytes, data: bytes, signature: bytes) -> None:
        pk32 = decode_libp2p_ed25519_pubkey_proto(pubkey_proto)
        ed25519_verify(pk32, data, signature)


def _sign_domain_bytes(identity: NodeIdentity, domain: bytes, payload: bytes) -> bytes:
    digest = blake3_digest(domain + payload, 32)
    return identity.sign(digest)


def _verify_domain_bytes(
    domain: bytes,
    payload: bytes,
    sender_peer_id: str,
    sender_pubkey_proto: bytes,
    signature: bytes,
    pinned_pubkey_proto: Optional[bytes] = None,
) -> bytes:
    if not sender_peer_id or not sender_pubkey_proto or not signature:
        raise SignatureVerificationError(
            "Missing sender_peer_id, sender_pubkey_proto, or Ed25519 signature"
        )
    derived_peer_id = derive_libp2p_peer_id(sender_pubkey_proto)
    if derived_peer_id != sender_peer_id:
        raise SignatureVerificationError(
            f"PeerId mismatch: claimed {sender_peer_id}, derived {derived_peer_id}"
        )
    if pinned_pubkey_proto is not None and sender_pubkey_proto != pinned_pubkey_proto:
        raise SignatureVerificationError(
            f"Public key mismatch against pinned identity for {sender_peer_id}"
        )
    digest = blake3_digest(domain + payload, 32)
    NodeIdentity.verify_signature(sender_pubkey_proto, digest, signature)
    return sender_pubkey_proto


# ==============================================================================
# Differential Privacy Engine (L2/L1 Clipping, Gaussian, Laplace, RDP Accountant)
# ==============================================================================


def l2_norm(v: Sequence[float]) -> float:
    if not v:
        return 0.0
    max_abs = 0.0
    for x in v:
        xf = float(x)
        if not math.isfinite(xf):
            return math.nan
        ax = abs(xf)
        if ax > max_abs:
            max_abs = ax
    if max_abs == 0.0:
        return 0.0
    scaled_sq = sum((float(x) / max_abs) ** 2 for x in v)
    return max_abs * math.sqrt(scaled_sq)


def l1_norm(v: Sequence[float]) -> float:
    total = 0.0
    for x in v:
        xf = float(x)
        if not math.isfinite(xf):
            return math.nan
        total += abs(xf)
    return total


def l2_clip_vector(v: Sequence[float], max_l2_norm: float) -> List[float]:
    """Strictly bounds L2 norm `||clipped||_2 <= max_l2_norm` (fail-closed on invalid input)."""
    vals = [float(x) for x in v]
    if not math.isfinite(max_l2_norm) or max_l2_norm <= 0.0 or any(
        not math.isfinite(x) for x in vals
    ):
        return [0.0] * len(vals)
    norm = l2_norm(vals)
    if norm <= max_l2_norm:
        return vals
    scale = max_l2_norm / norm
    clipped = [x * scale for x in vals]
    tighten = 1.0 - 4.0 * sys.float_info.epsilon
    for _ in range(4):
        if l2_norm(clipped) <= max_l2_norm:
            break
        clipped = [c * tighten for c in clipped]
    return clipped


def l2_clip(v: Sequence[float], max_l2_norm: float) -> List[float]:
    """Alias for `l2_clip_vector`."""
    return l2_clip_vector(v, max_l2_norm)


def try_l2_clip_vector(v: Sequence[float], max_l2_norm: float) -> List[float]:
    if not math.isfinite(max_l2_norm) or max_l2_norm <= 0.0:
        raise FederatedPrivacyError(f"max_l2_norm must be finite and > 0, got {max_l2_norm}")
    vals = [float(x) for x in v]
    if any(not math.isfinite(x) for x in vals):
        raise FederatedPrivacyError("Input vector contains NaN or Inf")
    return l2_clip_vector(vals, max_l2_norm)


def l1_clip_vector(v: Sequence[float], max_l1_norm: float) -> List[float]:
    """Strictly bounds L1 norm `||clipped||_1 <= max_l1_norm`."""
    vals = [float(x) for x in v]
    if not math.isfinite(max_l1_norm) or max_l1_norm <= 0.0 or any(
        not math.isfinite(x) for x in vals
    ):
        return [0.0] * len(vals)
    norm = l1_norm(vals)
    if norm <= max_l1_norm:
        return vals
    scale = max_l1_norm / norm
    clipped = [x * scale for x in vals]
    tighten = 1.0 - 4.0 * sys.float_info.epsilon
    for _ in range(4):
        if l1_norm(clipped) <= max_l1_norm:
            break
        clipped = [c * tighten for c in clipped]
    return clipped


def calibrate_gaussian_sigma(sensitivity: float, epsilon: float, delta: float) -> float:
    """Computes `sigma = sensitivity * sqrt(2.0 * ln(1.25 / delta)) / epsilon`."""
    if not math.isfinite(sensitivity) or sensitivity < 0.0:
        raise FederatedPrivacyError(f"sensitivity must be finite and >= 0, got {sensitivity}")
    if not math.isfinite(epsilon) or epsilon <= 0.0:
        raise FederatedPrivacyError(f"epsilon must be finite and > 0, got {epsilon}")
    if not math.isfinite(delta) or delta <= 0.0 or delta >= 1.0:
        raise FederatedPrivacyError(f"delta must be in (0, 1), got {delta}")
    return sensitivity * math.sqrt(2.0 * math.log(1.25 / delta)) / epsilon


def calibrate_laplace_scale(l1_sensitivity: float, epsilon: float) -> float:
    """Computes Laplace scale `b = l1_sensitivity / epsilon`."""
    if not math.isfinite(l1_sensitivity) or l1_sensitivity < 0.0:
        raise FederatedPrivacyError(f"l1_sensitivity must be finite and >= 0, got {l1_sensitivity}")
    if not math.isfinite(epsilon) or epsilon <= 0.0:
        raise FederatedPrivacyError(f"epsilon must be finite and > 0, got {epsilon}")
    return l1_sensitivity / epsilon


def sample_gaussian_noise_vec(dim: int, sigma: float) -> List[float]:
    """Samples `dim` i.i.d. `N(0, sigma^2)` variates via `secrets` CSPRNG Box-Muller."""
    if not math.isfinite(sigma) or sigma < 0.0:
        raise FederatedPrivacyError(f"sigma must be finite and >= 0, got {sigma}")
    if dim == 0:
        return []
    if sigma == 0.0:
        return [0.0] * dim
    denom = float(1 << 53)
    two_pi = 2.0 * math.pi
    out: List[float] = []
    while len(out) < dim:
        u1 = (secrets.randbits(53) + 0.5) / denom
        u2 = (secrets.randbits(53) + 0.5) / denom
        r = math.sqrt(-2.0 * math.log(u1))
        theta = two_pi * u2
        out.append(sigma * r * math.cos(theta))
        if len(out) < dim:
            out.append(sigma * r * math.sin(theta))
    return out


def sample_laplace_noise_vec(dim: int, scale_b: float) -> List[float]:
    """Samples `dim` i.i.d. `Laplace(0, scale_b)` variates via `secrets` CSPRNG inverse-CDF."""
    if not math.isfinite(scale_b) or scale_b < 0.0:
        raise FederatedPrivacyError(f"scale_b must be finite and >= 0, got {scale_b}")
    if dim == 0:
        return []
    if scale_b == 0.0:
        return [0.0] * dim
    denom = float(1 << 53)
    min_pos = sys.float_info.min
    out: List[float] = []
    for _ in range(dim):
        u = ((secrets.randbits(53) + 0.5) / denom) - 0.5
        sign = -1.0 if u < 0.0 else 1.0
        arg = max(1.0 - 2.0 * abs(u), min_pos)
        out.append(-scale_b * sign * math.log(arg))
    return out


def add_gaussian_noise(v: Sequence[float], sigma: float) -> List[float]:
    vals = [float(x) for x in v]
    if any(not math.isfinite(x) for x in vals):
        raise FederatedPrivacyError("Input vector contains NaN or Inf")
    noise = sample_gaussian_noise_vec(len(vals), sigma)
    return [a + b for a, b in zip(vals, noise)]


def add_laplace_noise(v: Sequence[float], scale_b: float) -> List[float]:
    vals = [float(x) for x in v]
    if any(not math.isfinite(x) for x in vals):
        raise FederatedPrivacyError("Input vector contains NaN or Inf")
    noise = sample_laplace_noise_vec(len(vals), scale_b)
    return [a + b for a, b in zip(vals, noise)]


@dataclass
class GaussianMechanism:
    max_l2_norm: float
    epsilon: float
    delta: float
    sigma: float

    @classmethod
    def create(cls, max_l2_norm: float, epsilon: float, delta: float) -> "GaussianMechanism":
        if not math.isfinite(max_l2_norm) or max_l2_norm <= 0.0:
            raise FederatedPrivacyError(f"max_l2_norm must be > 0, got {max_l2_norm}")
        sigma = calibrate_gaussian_sigma(max_l2_norm, epsilon, delta)
        return cls(max_l2_norm=max_l2_norm, epsilon=epsilon, delta=delta, sigma=sigma)

    @classmethod
    def from_sigma(cls, max_l2_norm: float, sigma: float, delta: float) -> "GaussianMechanism":
        if not math.isfinite(max_l2_norm) or max_l2_norm <= 0.0:
            raise FederatedPrivacyError(f"max_l2_norm must be > 0, got {max_l2_norm}")
        if not math.isfinite(sigma) or sigma <= 0.0:
            raise FederatedPrivacyError(f"sigma must be > 0, got {sigma}")
        if not math.isfinite(delta) or delta <= 0.0 or delta >= 1.0:
            raise FederatedPrivacyError(f"delta must be in (0, 1), got {delta}")
        eps = max_l2_norm * math.sqrt(2.0 * math.log(1.25 / delta)) / sigma
        return cls(max_l2_norm=max_l2_norm, epsilon=eps, delta=delta, sigma=sigma)

    def perturb_vector(self, v: Sequence[float]) -> List[float]:
        clipped = try_l2_clip_vector(v, self.max_l2_norm)
        return add_gaussian_noise(clipped, self.sigma)

    def perturb_and_account(
        self,
        v: Sequence[float],
        accountant: "RdpPrivacyAccountant",
        sampling_rate_q: float = 1.0,
    ) -> Tuple[List[float], float]:
        eps_after = accountant.record_gaussian_step(self.max_l2_norm, self.sigma, sampling_rate_q)
        return self.perturb_vector(v), eps_after


@dataclass
class LaplaceMechanism:
    max_l1_norm: float
    epsilon: float
    scale_b: float

    @classmethod
    def create(cls, max_l1_norm: float, epsilon: float) -> "LaplaceMechanism":
        if not math.isfinite(max_l1_norm) or max_l1_norm <= 0.0:
            raise FederatedPrivacyError(f"max_l1_norm must be > 0, got {max_l1_norm}")
        scale_b = calibrate_laplace_scale(max_l1_norm, epsilon)
        return cls(max_l1_norm=max_l1_norm, epsilon=epsilon, scale_b=scale_b)

    def perturb_vector(self, v: Sequence[float]) -> List[float]:
        vals = [float(x) for x in v]
        if any(not math.isfinite(x) for x in vals):
            raise FederatedPrivacyError("Input vector contains NaN or Inf")
        clipped = l1_clip_vector(vals, self.max_l1_norm)
        return add_laplace_noise(clipped, self.scale_b)

    def perturb_and_account(
        self, v: Sequence[float], accountant: "RdpPrivacyAccountant"
    ) -> Tuple[List[float], float]:
        eps_after = accountant.record_laplace_step(self.max_l1_norm, self.scale_b)
        return self.perturb_vector(v), eps_after


# ==============================================================================
# Rényi Differential Privacy (RDP) Moments Accountant
# ==============================================================================


def gaussian_rdp_order(
    alpha: int, sensitivity: float, sigma: float, sampling_rate_q: float = 1.0
) -> float:
    if alpha < 2:
        raise FederatedPrivacyError(f"RDP order alpha must be >= 2, got {alpha}")
    if not math.isfinite(sensitivity) or sensitivity < 0.0:
        raise FederatedPrivacyError(f"sensitivity must be finite and >= 0, got {sensitivity}")
    if not math.isfinite(sigma) or sigma <= 0.0:
        raise FederatedPrivacyError(f"sigma must be finite and > 0, got {sigma}")
    if not math.isfinite(sampling_rate_q) or sampling_rate_q < 0.0 or sampling_rate_q > 1.0:
        raise FederatedPrivacyError(f"sampling_rate_q must be in [0, 1], got {sampling_rate_q}")
    if sampling_rate_q == 0.0 or sensitivity == 0.0:
        return 0.0

    af = float(alpha)
    z = sigma / sensitivity
    full_eps = af / (2.0 * z * z)
    if abs(sampling_rate_q - 1.0) <= 1e-15:
        return full_eps

    log_q = math.log(sampling_rate_q)
    log_1mq = math.log(1.0 - sampling_rate_q)
    denom_2z2 = 2.0 * z * z
    max_exp_arg = (af * (af - 1.0)) / denom_2z2

    if max_exp_arg <= 20.0:
        delta_sum = 0.0
        log_binom = 0.0
        for k in range(1, alpha + 1):
            kf = float(k)
            log_binom += math.log(af - kf + 1.0) - math.log(kf)
            if k >= 2:
                log_prob = log_binom + (af - kf) * log_1mq + kf * log_q
                exp_arg = (kf * (kf - 1.0)) / denom_2z2
                delta_sum += math.exp(log_prob) * math.expm1(exp_arg)
        sgm = math.log1p(delta_sum) / (af - 1.0)
        return max(0.0, min(sgm, full_eps))

    terms: List[float] = [af * log_1mq]
    log_binom = 0.0
    for k in range(1, alpha + 1):
        kf = float(k)
        log_binom += math.log(af - kf + 1.0) - math.log(kf)
        exp_arg = (kf * (kf - 1.0)) / denom_2z2
        terms.append(log_binom + (af - kf) * log_1mq + kf * log_q + exp_arg)
    max_t = max(terms)
    log_sum = max_t + math.log(sum(math.exp(t - max_t) for t in terms))
    sgm = max(0.0, log_sum / (af - 1.0))
    return min(sgm, full_eps)


def laplace_rdp_order(alpha: int, l1_sensitivity: float, scale_b: float) -> float:
    if alpha < 2:
        raise FederatedPrivacyError(f"RDP order alpha must be >= 2, got {alpha}")
    if not math.isfinite(l1_sensitivity) or l1_sensitivity < 0.0:
        raise FederatedPrivacyError(f"l1_sensitivity must be finite and >= 0, got {l1_sensitivity}")
    if not math.isfinite(scale_b) or scale_b <= 0.0:
        raise FederatedPrivacyError(f"scale_b must be finite and > 0, got {scale_b}")
    if l1_sensitivity == 0.0:
        return 0.0
    eps_pure = l1_sensitivity / scale_b
    af = float(alpha)
    denom = 2.0 * af - 1.0
    t1 = math.log(af / denom) + (af - 1.0) * eps_pure
    t2 = math.log((af - 1.0) / denom) - af * eps_pure
    max_t = max(t1, t2)
    log_sum = max_t + math.log(math.exp(t1 - max_t) + math.exp(t2 - max_t))
    return max(0.0, min(log_sum / (af - 1.0), eps_pure))


def convert_rdp_to_dp(
    orders: Sequence[int], rdp_totals: Sequence[float], target_delta: float
) -> Tuple[int, float]:
    if not orders or len(orders) != len(rdp_totals):
        raise FederatedPrivacyError("orders and rdp_totals must be non-empty and equal length")
    if not math.isfinite(target_delta) or target_delta <= 0.0 or target_delta >= 1.0:
        raise FederatedPrivacyError(f"target_delta must be in (0, 1), got {target_delta}")
    log_inv_delta = math.log(1.0 / target_delta)
    best_alpha = orders[0]
    best_eps = math.inf
    for alpha, rdp in zip(orders, rdp_totals):
        if alpha < 2 or not math.isfinite(rdp) or rdp < 0.0:
            raise FederatedPrivacyError(f"Invalid RDP state at alpha={alpha}: rdp={rdp}")
        candidate = rdp + log_inv_delta / float(alpha - 1)
        if candidate < best_eps:
            best_eps = candidate
            best_alpha = alpha
    return best_alpha, max(0.0, best_eps)


class RdpPrivacyAccountant:
    """Rényi Differential Privacy accountant enforcing `(max_epsilon, target_delta)`."""

    def __init__(self, max_epsilon: float, target_delta: float) -> None:
        if not math.isfinite(max_epsilon) or max_epsilon <= 0.0:
            raise FederatedPrivacyError(f"max_epsilon must be finite and > 0, got {max_epsilon}")
        if not math.isfinite(target_delta) or target_delta <= 0.0 or target_delta >= 1.0:
            raise FederatedPrivacyError(f"target_delta must be in (0, 1), got {target_delta}")
        self.orders: Tuple[int, ...] = tuple(range(MIN_RDP_ORDER, MAX_RDP_ORDER + 1))
        self.rdp_totals: List[float] = [0.0] * len(self.orders)
        self.max_epsilon: float = max_epsilon
        self.target_delta: float = target_delta
        self.rounds_recorded: int = 0

    def current_dp_guarantee(self) -> Tuple[int, float]:
        if self.rounds_recorded == 0 or all(v == 0.0 for v in self.rdp_totals):
            return MAX_RDP_ORDER, 0.0
        return convert_rdp_to_dp(self.orders, self.rdp_totals, self.target_delta)

    def current_epsilon(self) -> float:
        return self.current_dp_guarantee()[1]

    def remaining_budget(self) -> Tuple[float, float]:
        return max(0.0, self.max_epsilon - self.current_epsilon()), self.target_delta

    def record_gaussian_step(
        self, sensitivity: float, sigma: float, sampling_rate_q: float = 1.0
    ) -> float:
        projected = [
            cur + gaussian_rdp_order(alpha, sensitivity, sigma, sampling_rate_q)
            for alpha, cur in zip(self.orders, self.rdp_totals)
        ]
        projected_eps = (
            0.0
            if all(v == 0.0 for v in projected)
            else convert_rdp_to_dp(self.orders, projected, self.target_delta)[1]
        )
        if projected_eps > self.max_epsilon:
            raise PrivacyBudgetExhausted(projected_eps, self.max_epsilon, self.target_delta)
        self.rdp_totals = projected
        self.rounds_recorded += 1
        return projected_eps

    def record_laplace_step(self, l1_sensitivity: float, scale_b: float) -> float:
        projected = [
            cur + laplace_rdp_order(alpha, l1_sensitivity, scale_b)
            for alpha, cur in zip(self.orders, self.rdp_totals)
        ]
        projected_eps = (
            0.0
            if all(v == 0.0 for v in projected)
            else convert_rdp_to_dp(self.orders, projected, self.target_delta)[1]
        )
        if projected_eps > self.max_epsilon:
            raise PrivacyBudgetExhausted(projected_eps, self.max_epsilon, self.target_delta)
        self.rdp_totals = projected
        self.rounds_recorded += 1
        return projected_eps

    def can_afford_gaussian(
        self, sensitivity: float, sigma: float, sampling_rate_q: float = 1.0
    ) -> bool:
        projected = [
            cur + gaussian_rdp_order(alpha, sensitivity, sigma, sampling_rate_q)
            for alpha, cur in zip(self.orders, self.rdp_totals)
        ]
        projected_eps = (
            0.0
            if all(v == 0.0 for v in projected)
            else convert_rdp_to_dp(self.orders, projected, self.target_delta)[1]
        )
        return projected_eps <= self.max_epsilon


# ==============================================================================
# GF(2^61 - 1) Finite Field Arithmetic & Fixed-Point Encoding
# ==============================================================================


def gf_add(a: int, b: int) -> int:
    return ((a % MERSENNE_P) + (b % MERSENNE_P)) % MERSENNE_P


def gf_sub(a: int, b: int) -> int:
    return ((a % MERSENNE_P) - (b % MERSENNE_P)) % MERSENNE_P


def gf_neg(a: int) -> int:
    return (-a) % MERSENNE_P


def gf_mul(a: int, b: int) -> int:
    return ((a % MERSENNE_P) * (b % MERSENNE_P)) % MERSENNE_P


def gf_pow(base: int, exp: int) -> int:
    return pow(base % MERSENNE_P, exp, MERSENNE_P)


def gf_inv(a: int) -> int:
    a_mod = a % MERSENNE_P
    if a_mod == 0:
        raise FederatedPrivacyError("Division by zero in GF(2^61 - 1)")
    return pow(a_mod, MERSENNE_P - 2, MERSENNE_P)


def _round_half_away_from_zero(x: float) -> int:
    if x >= 0.0:
        return math.floor(x + 0.5)
    return -math.floor(-x + 0.5)


def encode_fixed_point(val: float, scale: float = FIXED_POINT_SCALE) -> int:
    val = float(val)
    if not math.isfinite(val):
        raise FederatedPrivacyError("Cannot encode NaN or Inf into GF(2^61 - 1)")
    if not math.isfinite(scale) or scale <= 0.0:
        raise FederatedPrivacyError(f"fixed_point_scale must be finite and > 0, got {scale}")
    scaled = _round_half_away_from_zero(val * scale)
    if abs(scaled) > GF_HALF_P:
        raise FederatedPrivacyError(f"Fixed-point value {val} * {scale} overflows GF(2^61 - 1)")
    return scaled % MERSENNE_P


def decode_fixed_point(elem: int, scale: float = FIXED_POINT_SCALE) -> float:
    x = elem % MERSENNE_P
    if x <= GF_HALF_P:
        return float(x) / scale
    return -float(MERSENNE_P - x) / scale


def encode_fixed_point_vec(
    vals: Sequence[float], scale: float = FIXED_POINT_SCALE
) -> List[int]:
    return [encode_fixed_point(v, scale) for v in vals]


def decode_fixed_point_vec(
    elems: Sequence[int], scale: float = FIXED_POINT_SCALE
) -> List[float]:
    return [decode_fixed_point(e, scale) for e in elems]


# ==============================================================================
# t-of-n Shamir Secret Sharing over GF(2^61 - 1) & Seed Expansion PRG
# ==============================================================================


def _csprng_gf_elem() -> int:
    while True:
        candidate = secrets.randbits(61)
        if candidate < MERSENNE_P:
            return candidate


@dataclass(frozen=True)
class ShamirShare:
    x: int
    y: int
    threshold: int
    peer_id: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "x": self.x,
            "y": self.y,
            "threshold": self.threshold,
            "peer_id": self.peer_id,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "ShamirShare":
        return cls(
            x=int(d["x"]),
            y=int(d["y"]),
            threshold=int(d["threshold"]),
            peer_id=d.get("peer_id"),
        )


@dataclass(frozen=True)
class Seed32Share:
    x: int
    threshold: int
    peer_id: Optional[str]
    y_chunks: Tuple[int, ...]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "x": self.x,
            "threshold": self.threshold,
            "peer_id": self.peer_id,
            "y_chunks": list(self.y_chunks),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "Seed32Share":
        chunks = tuple(int(c) for c in d["y_chunks"])
        if len(chunks) != 8:
            raise InvalidShareError("Seed32Share requires exactly 8 chunks")
        return cls(
            x=int(d["x"]),
            threshold=int(d["threshold"]),
            peer_id=d.get("peer_id"),
            y_chunks=chunks,
        )


def shamir_split(
    secret: int, threshold: int, peers: Union[int, Sequence[str]]
) -> List[ShamirShare]:
    """Splits scalar `secret in [0, P)` into `t`-of-`n` Shamir shares over `GF(2^61 - 1)`."""
    if isinstance(peers, int):
        num_peers = peers
        peer_ids: List[Optional[str]] = [None] * num_peers
    else:
        peer_ids = [str(p) for p in peers]
        num_peers = len(peer_ids)

    if num_peers <= 0:
        raise FederatedPrivacyError("num_peers must be >= 1")
    if threshold <= 0 or threshold > num_peers:
        raise FederatedPrivacyError(
            f"threshold must satisfy 1 <= threshold <= {num_peers}, got {threshold}"
        )
    if secret < 0 or secret >= MERSENNE_P:
        raise FederatedPrivacyError(f"secret {secret} must be in [0, {MERSENNE_P})")

    coeffs = [secret] + [_csprng_gf_elem() for _ in range(threshold - 1)]
    shares: List[ShamirShare] = []
    for idx, pid in enumerate(peer_ids):
        x = idx + 1
        y = 0
        for c in reversed(coeffs):
            y = gf_add(gf_mul(y, x), c)
        shares.append(ShamirShare(x=x, y=y, threshold=threshold, peer_id=pid))
    return shares


def lagrange_interpolate_at_zero(points: Sequence[Tuple[int, int]]) -> int:
    if not points:
        raise InsufficientSharesError(1, 0)
    seen_x = set()
    for x, y in points:
        if x <= 0 or x >= MERSENNE_P:
            raise InvalidShareError(f"Share x-coordinate {x} must be in [1, P)")
        if y < 0 or y >= MERSENNE_P:
            raise InvalidShareError(f"Share y-coordinate {y} must be in [0, P)")
        if x in seen_x:
            raise InvalidShareError(f"Duplicate share x-coordinate {x}")
        seen_x.add(x)

    secret = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = gf_mul(num, gf_neg(xj))
            den = gf_mul(den, gf_sub(xi, xj))
        basis = gf_mul(num, gf_inv(den))
        secret = gf_add(secret, gf_mul(yi, basis))
    return secret


def shamir_reconstruct(shares: Sequence[ShamirShare]) -> int:
    if not shares:
        raise InsufficientSharesError(1, 0)
    threshold = shares[0].threshold
    if threshold <= 0:
        raise InvalidShareError("Shamir threshold cannot be <= 0")
    for s in shares:
        if s.threshold != threshold:
            raise InvalidShareError(
                f"Inconsistent share threshold: expected {threshold}, got {s.threshold}"
            )
    if len(shares) < threshold:
        raise InsufficientSharesError(threshold, len(shares))
    pts = [(s.x, s.y) for s in shares]
    secret = lagrange_interpolate_at_zero(pts[:threshold])
    if len(pts) > threshold:
        full = lagrange_interpolate_at_zero(pts)
        if full != secret:
            raise InvalidShareError("Inconsistent Shamir shares detected during surplus verification")
    return secret


def shamir_split_seed32(
    seed: bytes, threshold: int, peer_ids: Sequence[str]
) -> List[Seed32Share]:
    if len(seed) != 32:
        raise FederatedPrivacyError("seed must be 32 bytes")
    n = len(peer_ids)
    if n == 0 or threshold <= 0 or threshold > n:
        raise FederatedPrivacyError(f"Invalid threshold {threshold} for {n} peers")
    chunk_shares: List[List[ShamirShare]] = []
    for c in range(8):
        word = int.from_bytes(seed[c * 4 : (c + 1) * 4], "little")
        chunk_shares.append(shamir_split(word, threshold, peer_ids))
    out: List[Seed32Share] = []
    for p_idx, pid in enumerate(peer_ids):
        y_chunks = tuple(chunk_shares[c][p_idx].y for c in range(8))
        out.append(
            Seed32Share(x=p_idx + 1, threshold=threshold, peer_id=pid, y_chunks=y_chunks)
        )
    return out


def shamir_reconstruct_seed32(shares: Sequence[Seed32Share]) -> bytes:
    if not shares:
        raise InsufficientSharesError(1, 0)
    seed = bytearray(32)
    for c in range(8):
        scalar_shares = [
            ShamirShare(x=s.x, y=s.y_chunks[c], threshold=s.threshold, peer_id=s.peer_id)
            for s in shares
        ]
        word = shamir_reconstruct(scalar_shares)
        if word > 0xFFFFFFFF:
            raise InvalidShareError(f"Reconstructed seed chunk {c} ({word}) exceeds u32 bounds")
        seed[c * 4 : (c + 1) * 4] = word.to_bytes(4, "little")
    return bytes(seed)


def expand_seed_to_field_vector(seed: bytes, domain: str, dim: int) -> List[int]:
    """Deterministic SHA-256 counter-mode PRG matching Rust `expand_seed_to_field_vector`."""
    if len(seed) != 32:
        raise FederatedPrivacyError("PRG seed must be 32 bytes")
    out: List[int] = []
    ctr = 0
    domain_bytes = domain.encode("utf-8")
    while len(out) < dim:
        digest = hashlib.sha256(
            PRG_PREFIX + domain_bytes + b"|" + seed + ctr.to_bytes(8, "little")
        ).digest()
        for off in range(0, 32, 8):
            word = int.from_bytes(digest[off : off + 8], "little") & MERSENNE_P
            if word < MERSENNE_P:
                out.append(word)
                if len(out) == dim:
                    break
        ctr += 1
    return out


# ==============================================================================
# Binary / JSON Framing Helpers
# ==============================================================================


def _write_len_bytes(buf: bytearray, data: bytes) -> None:
    buf.extend(struct.pack("<I", len(data)))
    buf.extend(data)


def _read_u32(data: bytes, cursor: int) -> Tuple[int, int]:
    if len(data) - cursor < 4:
        raise ProtocolViolationError("Unexpected EOF reading u32")
    return struct.unpack_from("<I", data, cursor)[0], cursor + 4


def _read_u64(data: bytes, cursor: int) -> Tuple[int, int]:
    if len(data) - cursor < 8:
        raise ProtocolViolationError("Unexpected EOF reading u64")
    return struct.unpack_from("<Q", data, cursor)[0], cursor + 8


def _read_f64(data: bytes, cursor: int) -> Tuple[float, int]:
    if len(data) - cursor < 8:
        raise ProtocolViolationError("Unexpected EOF reading f64")
    return struct.unpack_from("<d", data, cursor)[0], cursor + 8


def _read_len_bytes(data: bytes, cursor: int) -> Tuple[bytes, int]:
    ln, cursor = _read_u32(data, cursor)
    if ln > len(data) - cursor:
        raise ProtocolViolationError("Unexpected EOF reading byte slice")
    return data[cursor : cursor + ln], cursor + ln


def _read_len_str(data: bytes, cursor: int) -> Tuple[str, int]:
    raw, cursor = _read_len_bytes(data, cursor)
    try:
        return raw.decode("utf-8"), cursor
    except UnicodeDecodeError as exc:
        raise ProtocolViolationError(f"Invalid UTF-8 string: {exc}") from exc


def _coerce_bytes(val: Any) -> bytes:
    if isinstance(val, (bytes, bytearray)):
        return bytes(val)
    if isinstance(val, list):
        return bytes(int(x) & 0xFF for x in val)
    if isinstance(val, str):
        return bytes.fromhex(val)
    raise TypeError(f"Cannot coerce {type(val)} to bytes")


# ==============================================================================
# Bonawitz Pairwise Masking + Dropout-Resilient SMPC Protocol
# ==============================================================================


@dataclass
class SmpcRoundConfig:
    round_id: str
    vector_dim: int
    threshold: int
    participants: List[str]
    fixed_point_scale: float = FIXED_POINT_SCALE

    def __post_init__(self) -> None:
        if not self.round_id:
            raise FederatedPrivacyError("round_id must not be empty")
        if self.vector_dim <= 0:
            raise FederatedPrivacyError("vector_dim must be > 0")
        if not self.participants:
            raise FederatedPrivacyError("participants must not be empty")
        self.participants = sorted(set(self.participants))
        if self.threshold <= 0 or self.threshold > len(self.participants):
            raise FederatedPrivacyError(
                f"threshold must satisfy 1 <= threshold <= {len(self.participants)}, got {self.threshold}"
            )

    def participant_index(self, node_id: str) -> Optional[int]:
        try:
            return self.participants.index(node_id)
        except ValueError:
            return None


class SeedShareKind:
    SELF_MASK = "self_mask"
    PAIRWISE_RECOVERY = "pairwise_recovery"

    @staticmethod
    def tag_byte(kind: str) -> int:
        if kind == SeedShareKind.SELF_MASK:
            return 1
        if kind == SeedShareKind.PAIRWISE_RECOVERY:
            return 2
        raise InvalidShareError(f"Unknown SeedShareKind: {kind}")


@dataclass
class PairwiseSeedOffer:
    round_id: str
    from_node: str
    to_node: str
    seed: bytes
    sender_peer_id: str
    sender_pubkey_proto: bytes
    ed25519_signature: bytes

    def canonical_signable_bytes(self) -> bytes:
        buf = bytearray()
        _write_len_bytes(buf, self.round_id.encode("utf-8"))
        _write_len_bytes(buf, self.from_node.encode("utf-8"))
        _write_len_bytes(buf, self.to_node.encode("utf-8"))
        buf.extend(self.seed)
        _write_len_bytes(buf, self.sender_peer_id.encode("utf-8"))
        _write_len_bytes(buf, self.sender_pubkey_proto)
        return bytes(buf)

    def verify_signature(self, pinned_pubkey_proto: Optional[bytes] = None) -> bytes:
        return _verify_domain_bytes(
            DOMAIN_PAIRWISE_OFFER,
            self.canonical_signable_bytes(),
            self.sender_peer_id,
            self.sender_pubkey_proto,
            self.ed25519_signature,
            pinned_pubkey_proto,
        )


@dataclass
class SeedShareEnvelope:
    round_id: str
    owner_node: str
    partner_node: Optional[str]
    share_kind: str
    recipient_node: str
    share: Seed32Share
    owner_peer_id: str
    owner_pubkey_proto: bytes
    owner_signature: bytes

    def canonical_signable_bytes(self) -> bytes:
        buf = bytearray()
        _write_len_bytes(buf, self.round_id.encode("utf-8"))
        _write_len_bytes(buf, self.owner_node.encode("utf-8"))
        if self.partner_node is not None:
            buf.append(1)
            _write_len_bytes(buf, self.partner_node.encode("utf-8"))
        else:
            buf.append(0)
        buf.append(SeedShareKind.tag_byte(self.share_kind))
        _write_len_bytes(buf, self.recipient_node.encode("utf-8"))
        buf.extend(struct.pack("<Q", self.share.x))
        buf.extend(struct.pack("<I", self.share.threshold))
        for c in self.share.y_chunks:
            buf.extend(struct.pack("<Q", c))
        _write_len_bytes(buf, self.owner_peer_id.encode("utf-8"))
        _write_len_bytes(buf, self.owner_pubkey_proto)
        return bytes(buf)

    def verify_owner_signature(self, pinned_pubkey_proto: Optional[bytes] = None) -> bytes:
        return _verify_domain_bytes(
            DOMAIN_SEED_SHARE,
            self.canonical_signable_bytes(),
            self.owner_peer_id,
            self.owner_pubkey_proto,
            self.owner_signature,
            pinned_pubkey_proto,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "round_id": self.round_id,
            "owner_node": self.owner_node,
            "partner_node": self.partner_node,
            "share_kind": self.share_kind,
            "recipient_node": self.recipient_node,
            "share": self.share.to_dict(),
            "owner_peer_id": self.owner_peer_id,
            "owner_pubkey_proto": list(self.owner_pubkey_proto),
            "owner_signature": list(self.owner_signature),
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "SeedShareEnvelope":
        return cls(
            round_id=d["round_id"],
            owner_node=d["owner_node"],
            partner_node=d.get("partner_node"),
            share_kind=d["share_kind"],
            recipient_node=d["recipient_node"],
            share=Seed32Share.from_dict(d["share"]),
            owner_peer_id=d["owner_peer_id"],
            owner_pubkey_proto=_coerce_bytes(d["owner_pubkey_proto"]),
            owner_signature=_coerce_bytes(d["owner_signature"]),
        )


@dataclass
class RoundKeyDistribution:
    pairwise_offers: List[PairwiseSeedOffer]
    self_share_envelopes: List[SeedShareEnvelope]
    pairwise_share_envelopes: List[SeedShareEnvelope]


@dataclass
class MaskedSubmission:
    round_id: str
    sender_node_id: str
    sender_peer_id: str
    sender_pubkey_proto: bytes
    vector_dim: int
    masked_values: List[int]
    included_pairwise_peers: List[str]
    dp_epsilon_spent: float
    dp_delta: float
    timestamp_ms: int
    nonce: int
    ed25519_signature: bytes

    def canonical_signable_bytes(self) -> bytes:
        buf = bytearray()
        _write_len_bytes(buf, self.round_id.encode("utf-8"))
        _write_len_bytes(buf, self.sender_node_id.encode("utf-8"))
        _write_len_bytes(buf, self.sender_peer_id.encode("utf-8"))
        _write_len_bytes(buf, self.sender_pubkey_proto)
        buf.extend(struct.pack("<I", self.vector_dim))
        for v in self.masked_values:
            buf.extend(struct.pack("<Q", v))
        buf.extend(struct.pack("<I", len(self.included_pairwise_peers)))
        for p in self.included_pairwise_peers:
            _write_len_bytes(buf, p.encode("utf-8"))
        buf.extend(struct.pack("<d", self.dp_epsilon_spent))
        buf.extend(struct.pack("<d", self.dp_delta))
        buf.extend(struct.pack("<Q", self.timestamp_ms))
        buf.extend(struct.pack("<Q", self.nonce))
        return bytes(buf)

    def verify_signature(self, pinned_pubkey_proto: Optional[bytes] = None) -> bytes:
        return _verify_domain_bytes(
            DOMAIN_MASKED_SUBMISSION,
            self.canonical_signable_bytes(),
            self.sender_peer_id,
            self.sender_pubkey_proto,
            self.ed25519_signature,
            pinned_pubkey_proto,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "round_id": self.round_id,
            "sender_node_id": self.sender_node_id,
            "sender_peer_id": self.sender_peer_id,
            "sender_pubkey_proto": list(self.sender_pubkey_proto),
            "vector_dim": self.vector_dim,
            "masked_values": list(self.masked_values),
            "included_pairwise_peers": list(self.included_pairwise_peers),
            "dp_epsilon_spent": self.dp_epsilon_spent,
            "dp_delta": self.dp_delta,
            "timestamp_ms": self.timestamp_ms,
            "nonce": self.nonce,
            "ed25519_signature": list(self.ed25519_signature),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "MaskedSubmission":
        return cls(
            round_id=d["round_id"],
            sender_node_id=d["sender_node_id"],
            sender_peer_id=d["sender_peer_id"],
            sender_pubkey_proto=_coerce_bytes(d["sender_pubkey_proto"]),
            vector_dim=int(d["vector_dim"]),
            masked_values=[int(v) for v in d["masked_values"]],
            included_pairwise_peers=[str(p) for p in d["included_pairwise_peers"]],
            dp_epsilon_spent=float(d["dp_epsilon_spent"]),
            dp_delta=float(d["dp_delta"]),
            timestamp_ms=int(d["timestamp_ms"]),
            nonce=int(d["nonce"]),
            ed25519_signature=_coerce_bytes(d["ed25519_signature"]),
        )

    @classmethod
    def from_json(cls, payload: str) -> "MaskedSubmission":
        return cls.from_dict(json.loads(payload))

    def to_binary(self) -> bytes:
        unsigned = self.canonical_signable_bytes()
        out = bytearray()
        out.extend(HGB_PRIVACY_BINARY_MAGIC)
        out.append(HGB_PRIVACY_BINARY_VERSION)
        out.append(1)
        out.extend(unsigned)
        _write_len_bytes(out, self.ed25519_signature)
        return bytes(out)

    @classmethod
    def from_binary(cls, data: bytes) -> "MaskedSubmission":
        if len(data) < 6:
            raise ProtocolViolationError("HGBP frame too short")
        if data[:4] != HGB_PRIVACY_BINARY_MAGIC:
            raise ProtocolViolationError("Invalid HGBP magic header")
        if data[4] != HGB_PRIVACY_BINARY_VERSION or data[5] != 1:
            raise ProtocolViolationError(f"Unsupported HGBP version={data[4]} type={data[5]}")
        cur = 6
        round_id, cur = _read_len_str(data, cur)
        sender_node_id, cur = _read_len_str(data, cur)
        sender_peer_id, cur = _read_len_str(data, cur)
        sender_pubkey_proto, cur = _read_len_bytes(data, cur)
        vector_dim, cur = _read_u32(data, cur)
        if vector_dim > (len(data) - cur) // 8:
            raise ProtocolViolationError("vector_dim exceeds remaining HGBP payload bytes")
        masked_values: List[int] = []
        for _ in range(vector_dim):
            val, cur = _read_u64(data, cur)
            masked_values.append(val)
        peer_cnt, cur = _read_u32(data, cur)
        if peer_cnt > (len(data) - cur) // 4:
            raise ProtocolViolationError("included_pairwise_peers exceeds remaining bytes")
        included_pairwise_peers: List[str] = []
        for _ in range(peer_cnt):
            p, cur = _read_len_str(data, cur)
            included_pairwise_peers.append(p)
        dp_epsilon_spent, cur = _read_f64(data, cur)
        dp_delta, cur = _read_f64(data, cur)
        timestamp_ms, cur = _read_u64(data, cur)
        nonce, cur = _read_u64(data, cur)
        ed25519_signature, cur = _read_len_bytes(data, cur)
        if cur != len(data):
            raise ProtocolViolationError("Trailing bytes in HGBP frame")
        return cls(
            round_id=round_id,
            sender_node_id=sender_node_id,
            sender_peer_id=sender_peer_id,
            sender_pubkey_proto=sender_pubkey_proto,
            vector_dim=vector_dim,
            masked_values=masked_values,
            included_pairwise_peers=included_pairwise_peers,
            dp_epsilon_spent=dp_epsilon_spent,
            dp_delta=dp_delta,
            timestamp_ms=timestamp_ms,
            nonce=nonce,
            ed25519_signature=ed25519_signature,
        )


@dataclass
class UnmaskShareRelease:
    round_id: str
    holder_node_id: str
    holder_peer_id: str
    holder_pubkey_proto: bytes
    envelope: SeedShareEnvelope
    ed25519_signature: bytes

    def canonical_signable_bytes(self) -> bytes:
        buf = bytearray()
        _write_len_bytes(buf, self.round_id.encode("utf-8"))
        _write_len_bytes(buf, self.holder_node_id.encode("utf-8"))
        _write_len_bytes(buf, self.holder_peer_id.encode("utf-8"))
        _write_len_bytes(buf, self.holder_pubkey_proto)
        _write_len_bytes(buf, self.envelope.canonical_signable_bytes())
        _write_len_bytes(buf, self.envelope.owner_signature)
        return bytes(buf)

    def verify_signatures(
        self,
        pinned_holder_pubkey: Optional[bytes] = None,
        pinned_owner_pubkey: Optional[bytes] = None,
    ) -> Tuple[bytes, bytes]:
        if self.round_id != self.envelope.round_id:
            raise ProtocolViolationError("UnmaskShareRelease round_id mismatches envelope")
        if self.holder_node_id != self.envelope.recipient_node:
            raise ProtocolViolationError(
                f"Holder {self.holder_node_id} != share recipient {self.envelope.recipient_node}"
            )
        holder_pk = _verify_domain_bytes(
            DOMAIN_UNMASK_RELEASE,
            self.canonical_signable_bytes(),
            self.holder_peer_id,
            self.holder_pubkey_proto,
            self.ed25519_signature,
            pinned_holder_pubkey,
        )
        owner_pk = self.envelope.verify_owner_signature(pinned_owner_pubkey)
        return holder_pk, owner_pk

    def to_dict(self) -> Dict[str, Any]:
        return {
            "round_id": self.round_id,
            "holder_node_id": self.holder_node_id,
            "holder_peer_id": self.holder_peer_id,
            "holder_pubkey_proto": list(self.holder_pubkey_proto),
            "envelope": self.envelope.to_dict(),
            "ed25519_signature": list(self.ed25519_signature),
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict())

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "UnmaskShareRelease":
        return cls(
            round_id=d["round_id"],
            holder_node_id=d["holder_node_id"],
            holder_peer_id=d["holder_peer_id"],
            holder_pubkey_proto=_coerce_bytes(d["holder_pubkey_proto"]),
            envelope=SeedShareEnvelope.from_dict(d["envelope"]),
            ed25519_signature=_coerce_bytes(d["ed25519_signature"]),
        )


@dataclass
class SmpcAggregateResult:
    round_id: str
    active_participants: List[str]
    dropped_participants: List[str]
    vector_dim: int
    aggregate_sum: List[float]
    aggregate_mean: List[float]
    aggregate_field_elements: List[int]
    reconstructed_pairwise_pairs: List[Tuple[str, str]]


class SmpcParticipantState:
    """Participant state machine for Bonawitz pairwise + self-masked SMPC."""

    def __init__(
        self, node_id: str, identity: NodeIdentity, config: SmpcRoundConfig
    ) -> None:
        idx = config.participant_index(node_id)
        if idx is None:
            raise FederatedPrivacyError(
                f"Node {node_id} is not registered in round {config.round_id}"
            )
        self.node_id = node_id
        self.my_index = idx
        self.identity = identity
        self.config = config
        self.peer_pubkeys: Dict[str, bytes] = {}
        self._self_seed: Optional[bytes] = None
        self._pairwise_seeds: Dict[str, bytes] = {}
        self._received_self_shares: Dict[str, SeedShareEnvelope] = {}
        self._received_pairwise_shares: Dict[Tuple[str, str], SeedShareEnvelope] = {}
        self._unmask_released_kind: Dict[str, str] = {}

    def register_peer_pubkey(self, peer_node_id: str, pubkey_proto: bytes) -> None:
        self.peer_pubkeys[peer_node_id] = pubkey_proto

    def generate_round_keys(self) -> RoundKeyDistribution:
        self._self_seed = secrets.token_bytes(32)
        peer_id_str = self.identity.peer_id_string()
        pubkey_proto = self.identity.public_key_protobuf()

        self_shares = shamir_split_seed32(
            self._self_seed, self.config.threshold, self.config.participants
        )
        self_envelopes: List[SeedShareEnvelope] = []
        for s in self_shares:
            recipient = s.peer_id or ""
            env = SeedShareEnvelope(
                round_id=self.config.round_id,
                owner_node=self.node_id,
                partner_node=None,
                share_kind=SeedShareKind.SELF_MASK,
                recipient_node=recipient,
                share=s,
                owner_peer_id=peer_id_str,
                owner_pubkey_proto=pubkey_proto,
                owner_signature=b"",
            )
            env.owner_signature = _sign_domain_bytes(
                self.identity, DOMAIN_SEED_SHARE, env.canonical_signable_bytes()
            )
            if recipient == self.node_id:
                self._received_self_shares[self.node_id] = env
            self_envelopes.append(env)

        pairwise_offers: List[PairwiseSeedOffer] = []
        pairwise_envelopes: List[SeedShareEnvelope] = []
        for peer_idx in range(self.my_index + 1, len(self.config.participants)):
            partner_id = self.config.participants[peer_idx]
            p_seed = secrets.token_bytes(32)
            self._pairwise_seeds[partner_id] = p_seed

            offer = PairwiseSeedOffer(
                round_id=self.config.round_id,
                from_node=self.node_id,
                to_node=partner_id,
                seed=p_seed,
                sender_peer_id=peer_id_str,
                sender_pubkey_proto=pubkey_proto,
                ed25519_signature=b"",
            )
            offer.ed25519_signature = _sign_domain_bytes(
                self.identity, DOMAIN_PAIRWISE_OFFER, offer.canonical_signable_bytes()
            )
            pairwise_offers.append(offer)

            p_shares = shamir_split_seed32(
                p_seed, self.config.threshold, self.config.participants
            )
            for s in p_shares:
                recipient = s.peer_id or ""
                env = SeedShareEnvelope(
                    round_id=self.config.round_id,
                    owner_node=self.node_id,
                    partner_node=partner_id,
                    share_kind=SeedShareKind.PAIRWISE_RECOVERY,
                    recipient_node=recipient,
                    share=s,
                    owner_peer_id=peer_id_str,
                    owner_pubkey_proto=pubkey_proto,
                    owner_signature=b"",
                )
                env.owner_signature = _sign_domain_bytes(
                    self.identity, DOMAIN_SEED_SHARE, env.canonical_signable_bytes()
                )
                if recipient == self.node_id:
                    self._received_pairwise_shares[(self.node_id, partner_id)] = env
                pairwise_envelopes.append(env)

        return RoundKeyDistribution(
            pairwise_offers=pairwise_offers,
            self_share_envelopes=self_envelopes,
            pairwise_share_envelopes=pairwise_envelopes,
        )

    def receive_pairwise_offer(self, offer: PairwiseSeedOffer) -> None:
        if offer.round_id != self.config.round_id:
            raise ProtocolViolationError("Pairwise offer round mismatch")
        if offer.to_node != self.node_id:
            raise ProtocolViolationError("Pairwise offer addressed to different node")
        from_idx = self.config.participant_index(offer.from_node)
        if from_idx is None or from_idx >= self.my_index:
            raise ProtocolViolationError("Invalid pairwise offer sender index")
        offer.verify_signature(self.peer_pubkeys.get(offer.from_node))
        self._pairwise_seeds[offer.from_node] = offer.seed

    def receive_seed_share(self, envelope: SeedShareEnvelope) -> None:
        if envelope.round_id != self.config.round_id:
            raise ProtocolViolationError("Seed share round mismatch")
        if envelope.recipient_node != self.node_id:
            raise ProtocolViolationError("Seed share addressed to different node")
        if envelope.share.threshold != self.config.threshold:
            raise InvalidShareError("Share threshold mismatch")
        if envelope.share.x != self.my_index + 1:
            raise InvalidShareError("Share x-coordinate mismatch")
        envelope.verify_owner_signature(self.peer_pubkeys.get(envelope.owner_node))
        if envelope.share_kind == SeedShareKind.SELF_MASK:
            if envelope.partner_node is not None:
                raise InvalidShareError("SelfMask share must not set partner_node")
            self._received_self_shares[envelope.owner_node] = envelope
        elif envelope.share_kind == SeedShareKind.PAIRWISE_RECOVERY:
            if envelope.partner_node is None:
                raise InvalidShareError("PairwiseRecovery share missing partner_node")
            o_idx = self.config.participant_index(envelope.owner_node)
            p_idx = self.config.participant_index(envelope.partner_node)
            if o_idx is None or p_idx is None or o_idx >= p_idx:
                raise InvalidShareError("Invalid owner/partner ordering in PairwiseRecovery")
            self._received_pairwise_shares[(envelope.owner_node, envelope.partner_node)] = envelope
        else:
            raise InvalidShareError(f"Unknown share kind {envelope.share_kind}")

    def submit_dp_perturbed_vector(
        self,
        dp_vector: Sequence[float],
        dp_epsilon_spent: float = 0.0,
        dp_delta: float = 0.0,
        nonce: int = 1,
    ) -> MaskedSubmission:
        if self._self_seed is None:
            raise ProtocolViolationError("generate_round_keys must be called before masking")
        if len(dp_vector) != self.config.vector_dim:
            raise FederatedPrivacyError(
                f"Vector dim {len(dp_vector)} != configured {self.config.vector_dim}"
            )
        masked = encode_fixed_point_vec(dp_vector, self.config.fixed_point_scale)
        self_mask = expand_seed_to_field_vector(
            self._self_seed,
            f"self:{self.config.round_id}:{self.node_id}",
            self.config.vector_dim,
        )
        for k in range(self.config.vector_dim):
            masked[k] = gf_add(masked[k], self_mask[k])

        included_peers = sorted(self._pairwise_seeds.keys())
        for peer_id in included_peers:
            p_seed = self._pairwise_seeds[peer_id]
            p_idx = self.config.participant_index(peer_id)
            if p_idx is None:
                raise ProtocolViolationError(f"Unknown peer {peer_id}")
            lo, hi = (self.node_id, peer_id) if self.my_index < p_idx else (peer_id, self.node_id)
            p_mask = expand_seed_to_field_vector(
                p_seed,
                f"pair:{self.config.round_id}:{lo}:{hi}",
                self.config.vector_dim,
            )
            if self.my_index < p_idx:
                for k in range(self.config.vector_dim):
                    masked[k] = gf_add(masked[k], p_mask[k])
            else:
                for k in range(self.config.vector_dim):
                    masked[k] = gf_sub(masked[k], p_mask[k])

        sub = MaskedSubmission(
            round_id=self.config.round_id,
            sender_node_id=self.node_id,
            sender_peer_id=self.identity.peer_id_string(),
            sender_pubkey_proto=self.identity.public_key_protobuf(),
            vector_dim=self.config.vector_dim,
            masked_values=masked,
            included_pairwise_peers=included_peers,
            dp_epsilon_spent=dp_epsilon_spent,
            dp_delta=dp_delta,
            timestamp_ms=_now_epoch_ms(),
            nonce=nonce,
            ed25519_signature=b"",
        )
        sub.ed25519_signature = _sign_domain_bytes(
            self.identity, DOMAIN_MASKED_SUBMISSION, sub.canonical_signable_bytes()
        )
        return sub

    def clip_perturb_and_mask(
        self,
        raw_vector: Sequence[float],
        mechanism: GaussianMechanism,
        accountant: RdpPrivacyAccountant,
        sampling_rate_q: float = 1.0,
        nonce: int = 1,
    ) -> MaskedSubmission:
        dp_vec, eps_after = mechanism.perturb_and_account(raw_vector, accountant, sampling_rate_q)
        return self.submit_dp_perturbed_vector(
            dp_vec, eps_after, accountant.target_delta, nonce
        )

    def generate_unmask_shares(self, active_submitters: Sequence[str]) -> List[UnmaskShareRelease]:
        active_set = set(active_submitters)
        for a in active_set:
            if self.config.participant_index(a) is None:
                raise ProtocolViolationError(f"Unknown active submitter {a}")
        if len(active_set) < self.config.threshold:
            raise InsufficientSharesError(self.config.threshold, len(active_set))

        # Non-equivocation validation
        for p in self.config.participants:
            desired = SeedShareKind.SELF_MASK if p in active_set else SeedShareKind.PAIRWISE_RECOVERY
            prev = self._unmask_released_kind.get(p)
            if prev is not None and prev != desired:
                raise EquivocationDetectedError(
                    f"Peer {p}: refusing {desired} after already releasing {prev}"
                )
        for p in self.config.participants:
            self._unmask_released_kind[p] = (
                SeedShareKind.SELF_MASK if p in active_set else SeedShareKind.PAIRWISE_RECOVERY
            )

        holder_peer_id = self.identity.peer_id_string()
        holder_pubkey_proto = self.identity.public_key_protobuf()
        releases: List[UnmaskShareRelease] = []

        for active_id in sorted(active_set):
            env = self._received_self_shares.get(active_id)
            if env is not None:
                rel = UnmaskShareRelease(
                    round_id=self.config.round_id,
                    holder_node_id=self.node_id,
                    holder_peer_id=holder_peer_id,
                    holder_pubkey_proto=holder_pubkey_proto,
                    envelope=env,
                    ed25519_signature=b"",
                )
                rel.ed25519_signature = _sign_domain_bytes(
                    self.identity, DOMAIN_UNMASK_RELEASE, rel.canonical_signable_bytes()
                )
                releases.append(rel)

        for dropped_id in self.config.participants:
            if dropped_id in active_set:
                continue
            d_idx = self.config.participant_index(dropped_id)
            assert d_idx is not None
            for active_id in sorted(active_set):
                a_idx = self.config.participant_index(active_id)
                assert a_idx is not None
                key = (dropped_id, active_id) if d_idx < a_idx else (active_id, dropped_id)
                env = self._received_pairwise_shares.get(key)
                if env is not None:
                    rel = UnmaskShareRelease(
                        round_id=self.config.round_id,
                        holder_node_id=self.node_id,
                        holder_peer_id=holder_peer_id,
                        holder_pubkey_proto=holder_pubkey_proto,
                        envelope=env,
                        ed25519_signature=b"",
                    )
                    rel.ed25519_signature = _sign_domain_bytes(
                        self.identity, DOMAIN_UNMASK_RELEASE, rel.canonical_signable_bytes()
                    )
                    releases.append(rel)

        return releases


class SmpcRoundCoordinator:
    """Coordinator collecting masked submissions and dropout-resilient unmasking shares."""

    def __init__(self, config: SmpcRoundConfig) -> None:
        self.config = config
        self.peer_pubkeys: Dict[str, bytes] = {}
        self.submissions: Dict[str, MaskedSubmission] = {}
        self._self_shares: Dict[str, Dict[int, Seed32Share]] = {}
        self._pairwise_shares: Dict[Tuple[str, str], Dict[int, Seed32Share]] = {}
        self._released_kind_per_peer: Dict[str, str] = {}

    def register_peer_pubkey(self, node_id: str, pubkey_proto: bytes) -> None:
        self.peer_pubkeys[node_id] = pubkey_proto

    def submit_masked_vector(self, submission: MaskedSubmission) -> None:
        if submission.round_id != self.config.round_id:
            raise ProtocolViolationError("Submission round_id mismatch")
        if self.config.participant_index(submission.sender_node_id) is None:
            raise ProtocolViolationError(f"Unknown participant {submission.sender_node_id}")
        if submission.sender_node_id in self.submissions:
            raise ProtocolViolationError(f"Duplicate submission from {submission.sender_node_id}")
        if (
            submission.vector_dim != self.config.vector_dim
            or len(submission.masked_values) != self.config.vector_dim
        ):
            raise ProtocolViolationError("Submission vector dimension mismatch")
        if any(v < 0 or v >= MERSENNE_P for v in submission.masked_values):
            raise FederatedPrivacyError("Masked submission element out of GF(2^61 - 1) range")
        submission.verify_signature(self.peer_pubkeys.get(submission.sender_node_id))
        self.submissions[submission.sender_node_id] = submission

    def active_submitters(self) -> List[str]:
        return sorted(self.submissions.keys())

    def submit_unmask_shares(self, releases: Sequence[UnmaskShareRelease]) -> None:
        for rel in releases:
            if rel.round_id != self.config.round_id:
                raise ProtocolViolationError("Unmask release round_id mismatch")
            if self.config.participant_index(rel.holder_node_id) is None:
                raise ProtocolViolationError(f"Unknown holder {rel.holder_node_id}")
            rel.verify_signatures(
                self.peer_pubkeys.get(rel.holder_node_id),
                self.peer_pubkeys.get(rel.envelope.owner_node),
            )
            if rel.envelope.share_kind == SeedShareKind.SELF_MASK:
                owner = rel.envelope.owner_node
                prev = self._released_kind_per_peer.get(owner)
                if prev is not None and prev != SeedShareKind.SELF_MASK:
                    raise EquivocationDetectedError(
                        f"Peer {owner}: conflicting SelfMask and PairwiseRecovery releases"
                    )
                self._released_kind_per_peer[owner] = SeedShareKind.SELF_MASK
                self._self_shares.setdefault(owner, {})[rel.envelope.share.x] = rel.envelope.share
            elif rel.envelope.share_kind == SeedShareKind.PAIRWISE_RECOVERY:
                owner = rel.envelope.owner_node
                partner = rel.envelope.partner_node
                if partner is None:
                    raise InvalidShareError("PairwiseRecovery release missing partner_node")
                if owner not in self.submissions:
                    dropped = owner
                elif partner not in self.submissions:
                    dropped = partner
                else:
                    raise EquivocationDetectedError(
                        f"Refused pairwise recovery release between two active submitters ({owner}, {partner})"
                    )
                prev = self._released_kind_per_peer.get(dropped)
                if prev is not None and prev != SeedShareKind.PAIRWISE_RECOVERY:
                    raise EquivocationDetectedError(
                        f"Peer {dropped}: conflicting SelfMask and PairwiseRecovery releases"
                    )
                self._released_kind_per_peer[dropped] = SeedShareKind.PAIRWISE_RECOVERY
                self._pairwise_shares.setdefault((owner, partner), {})[
                    rel.envelope.share.x
                ] = rel.envelope.share
            else:
                raise InvalidShareError(f"Unknown share kind {rel.envelope.share_kind}")

    def finalize_aggregate(self) -> SmpcAggregateResult:
        if len(self.submissions) < self.config.threshold:
            raise InsufficientSharesError(self.config.threshold, len(self.submissions))

        active_participants = sorted(self.submissions.keys())
        active_set = set(active_participants)
        dropped_participants = [p for p in self.config.participants if p not in active_set]

        for a in active_participants:
            a_peers = set(self.submissions[a].included_pairwise_peers)
            for b in active_participants:
                if a != b and (b in a_peers) != (a in set(self.submissions[b].included_pairwise_peers)):
                    raise ProtocolViolationError(
                        f"Asymmetric pairwise mask inclusion between active peers {a} and {b}"
                    )

        dim = self.config.vector_dim
        agg = [0] * dim
        for a in active_participants:
            vals = self.submissions[a].masked_values
            for k in range(dim):
                agg[k] = gf_add(agg[k], vals[k])

        for a in active_participants:
            share_map = self._self_shares.get(a, {})
            shares = [share_map[x] for x in sorted(share_map.keys())]
            self_seed = shamir_reconstruct_seed32(shares)
            self_mask = expand_seed_to_field_vector(
                self_seed, f"self:{self.config.round_id}:{a}", dim
            )
            for k in range(dim):
                agg[k] = gf_sub(agg[k], self_mask[k])

        reconstructed_cache: Dict[Tuple[str, str], List[int]] = {}
        reconstructed_pairs: List[Tuple[str, str]] = []
        for a in active_participants:
            a_idx = self.config.participant_index(a)
            assert a_idx is not None
            for partner in self.submissions[a].included_pairwise_peers:
                if partner in active_set:
                    continue
                d_idx = self.config.participant_index(partner)
                if d_idx is None:
                    raise ProtocolViolationError(f"Unknown dropped peer {partner}")
                key = (a, partner) if a_idx < d_idx else (partner, a)
                if key not in reconstructed_cache:
                    share_map = self._pairwise_shares.get(key, {})
                    shares = [share_map[x] for x in sorted(share_map.keys())]
                    p_seed = shamir_reconstruct_seed32(shares)
                    reconstructed_cache[key] = expand_seed_to_field_vector(
                        p_seed, f"pair:{self.config.round_id}:{key[0]}:{key[1]}", dim
                    )
                    reconstructed_pairs.append(key)
                p_mask = reconstructed_cache[key]
                if a_idx < d_idx:
                    for k in range(dim):
                        agg[k] = gf_sub(agg[k], p_mask[k])
                else:
                    for k in range(dim):
                        agg[k] = gf_add(agg[k], p_mask[k])

        reconstructed_pairs.sort()
        agg_sum = decode_fixed_point_vec(agg, self.config.fixed_point_scale)
        denom = float(len(active_participants))
        agg_mean = [v / denom for v in agg_sum]
        return SmpcAggregateResult(
            round_id=self.config.round_id,
            active_participants=active_participants,
            dropped_participants=dropped_participants,
            vector_dim=dim,
            aggregate_sum=agg_sum,
            aggregate_mean=agg_mean,
            aggregate_field_elements=agg,
            reconstructed_pairwise_pairs=reconstructed_pairs,
        )


# ==============================================================================
# Mesh Integration Helper (Telemetry + AST Vector Weights)
# ==============================================================================


@dataclass
class MeshTelemetrySummary:
    node_id: str
    peer_id: str
    cpu_cores: float = 0.0
    free_ram_mb: float = 0.0
    thermal_c: float = 0.0
    current_load: float = 0.0
    active_tasks: float = 0.0
    lancedb_record_count: float = 0.0
    raft_commit_index: float = 0.0
    events_pushed: float = 0.0
    events_received: float = 0.0
    speedup_ratio: float = 1.0
    local_weights: List[float] = field(default_factory=list)

    def to_feature_vector(self) -> List[float]:
        return [
            self.cpu_cores,
            self.free_ram_mb,
            self.thermal_c,
            self.current_load,
            self.active_tasks,
            self.lancedb_record_count,
            self.raft_commit_index,
            self.events_pushed,
            self.events_received,
            self.speedup_ratio,
            *[float(w) for w in self.local_weights],
        ]


@dataclass
class PrivatizedMeshBundle:
    node_id: str
    peer_id: str
    pubkey_proto: bytes
    clipped_l2_norm: float
    sigma: float
    epsilon_spent: float
    delta: float
    dp_vector: List[float]
    timestamp_ms: int
    ed25519_signature: bytes

    def canonical_signable_bytes(self) -> bytes:
        buf = bytearray()
        _write_len_bytes(buf, self.node_id.encode("utf-8"))
        _write_len_bytes(buf, self.peer_id.encode("utf-8"))
        _write_len_bytes(buf, self.pubkey_proto)
        buf.extend(struct.pack("<d", self.clipped_l2_norm))
        buf.extend(struct.pack("<d", self.sigma))
        buf.extend(struct.pack("<d", self.epsilon_spent))
        buf.extend(struct.pack("<d", self.delta))
        buf.extend(struct.pack("<I", len(self.dp_vector)))
        for v in self.dp_vector:
            buf.extend(struct.pack("<d", v))
        buf.extend(struct.pack("<Q", self.timestamp_ms))
        return bytes(buf)

    def verify_signature(self, pinned_pubkey_proto: Optional[bytes] = None) -> bytes:
        return _verify_domain_bytes(
            DOMAIN_TELEMETRY_BUNDLE,
            self.canonical_signable_bytes(),
            self.peer_id,
            self.pubkey_proto,
            self.ed25519_signature,
            pinned_pubkey_proto,
        )


def privatize_telemetry_and_weights_for_mesh(
    identity: NodeIdentity,
    summary: MeshTelemetrySummary,
    mechanism: GaussianMechanism,
    accountant: RdpPrivacyAccountant,
    sampling_rate_q: float = 1.0,
) -> PrivatizedMeshBundle:
    raw_vec = summary.to_feature_vector()
    clipped_norm = l2_norm(try_l2_clip_vector(raw_vec, mechanism.max_l2_norm))
    dp_vector, eps_spent = mechanism.perturb_and_account(raw_vec, accountant, sampling_rate_q)
    bundle = PrivatizedMeshBundle(
        node_id=summary.node_id,
        peer_id=identity.peer_id_string(),
        pubkey_proto=identity.public_key_protobuf(),
        clipped_l2_norm=clipped_norm,
        sigma=mechanism.sigma,
        epsilon_spent=eps_spent,
        delta=accountant.target_delta,
        dp_vector=dp_vector,
        timestamp_ms=_now_epoch_ms(),
        ed25519_signature=b"",
    )
    bundle.ed25519_signature = _sign_domain_bytes(
        identity, DOMAIN_TELEMETRY_BUNDLE, bundle.canonical_signable_bytes()
    )
    return bundle
