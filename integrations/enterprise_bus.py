#!/usr/bin/env python3
"""Unified Enterprise Asynchronous Event Bus & Zero-Config Token Manager.

Unifies `integrations/erp_suite/`, `integrations/office365/`, and
`integrations/oracle_apex/` under:
1. `ZeroConfigTokenManager`: precedence-based resolution (explicit -> env vars
   -> local keystore `~/.hgb/tokens.json` -> deterministic scoped dev token)
   with TTL caching and rotation hooks.
2. `UnifiedEnterpriseEventBus`: async & sync pub/sub topic router (`erp.*`,
   `office365.*`, `oracle_apex.*`) that streams real-time OpenTelemetry events
   into `OtelSinkDaemon` and spills failed subscriber deliveries into
   `PersistentTransactionalOutbox`.
"""

from __future__ import annotations

import asyncio
import fnmatch
import hashlib
import inspect
import json
import os
import secrets
import socket
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, FrozenSet, Iterable, List, Optional, Sequence, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.resilient_outbox import PersistentTransactionalOutbox  # noqa: E402
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    EVENT_ERP_INTEGRATION,
    EVENT_OFFICE365_SYNC,
    OtelSinkEvent,
)


_PROVIDER_TOKEN_ENV_ALIASES: Dict[str, tuple[str, ...]] = {
    "office365": ("HGB_OFFICE_GRAPH_TOKEN", "HGB_TOKEN_OFFICE365", "MS_GRAPH_TOKEN"),
    "oracle_apex": ("HGB_ORACLE_ORDS_TOKEN", "HGB_TOKEN_ORACLE_APEX", "ORACLE_ORDS_TOKEN"),
    "power_automate": ("HGB_POWER_AUTOMATE_SECRET", "HGB_TOKEN_POWER_AUTOMATE"),
    "sap_s4hana": ("HGB_TOKEN_SAP_S4HANA", "HGB_SAP_BEARER_TOKEN", "SAP_BEARER_TOKEN"),
    "oracle_netsuite": ("HGB_TOKEN_ORACLE_NETSUITE", "NETSUITE_ACCESS_TOKEN"),
    "ms_dynamics365": ("HGB_TOKEN_MS_DYNAMICS365", "DYNAMICS_BEARER_TOKEN"),
    "odoo": ("HGB_TOKEN_ODOO", "ODOO_API_KEY"),
    "erpnext": ("HGB_TOKEN_ERPNEXT", "ERPNEXT_API_KEY"),
}


@dataclass
class ResolvedTokenBundle:
    provider: str
    bearer_token: Optional[str] = None
    api_key: Optional[str] = None
    hmac_secret: Optional[str] = None
    source: str = "none"
    resolved_at_epoch_s: float = field(default_factory=time.time)


class ZeroConfigTokenManager:
    """Thread-safe zero-config credential resolver across ERP, Office 365 & APEX."""

    def __init__(
        self,
        *,
        token_file: Optional[Path | str] = None,
        cache_ttl_secs: float = 300.0,
        allow_dev_ephemeral: Optional[bool] = None,
    ) -> None:
        env_file = os.environ.get("HGB_TOKEN_FILE", "").strip()
        if token_file is not None:
            self.token_file = Path(token_file)
        elif env_file:
            self.token_file = Path(env_file)
        else:
            self.token_file = Path.home() / ".hgb" / "tokens.json"

        self.cache_ttl_secs = max(1.0, float(cache_ttl_secs))
        if allow_dev_ephemeral is None:
            strict_no_dev = (
                os.environ.get("HGB_STRICT_NO_DEV_TOKENS", "").strip().lower() in ("1", "true", "yes")
                or os.environ.get("HGB_PRODUCTION_MODE", "").strip().lower() in ("1", "true", "yes")
            )
            self.allow_dev_ephemeral = not strict_no_dev
        else:
            self.allow_dev_ephemeral = bool(allow_dev_ephemeral)

        self._lock = threading.Lock()
        self._ephemeral_salt = secrets.token_bytes(32)
        self._cache: Dict[str, ResolvedTokenBundle] = {}
        self._ephemeral_overrides: Dict[str, ResolvedTokenBundle] = {}

    def _read_keystore(self) -> Dict[str, Any]:
        try:
            if self.token_file.is_symlink() or not self.token_file.is_file():
                return {}
            raw = json.loads(self.token_file.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else {}
        except Exception:
            return {}

    def register_token(
        self,
        provider: str,
        *,
        bearer_token: Optional[str] = None,
        api_key: Optional[str] = None,
        hmac_secret: Optional[str] = None,
    ) -> ResolvedTokenBundle:
        key = provider.strip().lower()
        bundle = ResolvedTokenBundle(
            provider=key,
            bearer_token=bearer_token,
            api_key=api_key,
            hmac_secret=hmac_secret,
            source="registered",
        )
        with self._lock:
            self._ephemeral_overrides[key] = bundle
            self._cache[key] = bundle
        return bundle

    def invalidate(self, provider: Optional[str] = None) -> None:
        with self._lock:
            if provider is None:
                self._cache.clear()
            else:
                self._cache.pop(provider.strip().lower(), None)

    def resolve(
        self,
        provider: str,
        *,
        explicit_bearer: Optional[str] = None,
        explicit_api_key: Optional[str] = None,
        explicit_hmac_secret: Optional[str] = None,
    ) -> ResolvedTokenBundle:
        key = provider.strip().lower()
        if explicit_bearer or explicit_api_key or explicit_hmac_secret:
            return ResolvedTokenBundle(
                provider=key,
                bearer_token=explicit_bearer,
                api_key=explicit_api_key,
                hmac_secret=explicit_hmac_secret,
                source="explicit",
            )

        now = time.time()
        with self._lock:
            ov = self._ephemeral_overrides.get(key)
            if ov is not None:
                return ov
            cached = self._cache.get(key)
            if cached is not None and (now - cached.resolved_at_epoch_s) < self.cache_ttl_secs:
                return cached

        # 1. Environment variables
        bearer: Optional[str] = None
        api_key: Optional[str] = None
        hmac_secret: Optional[str] = None
        source = "none"

        norm_upper = key.upper().replace("-", "_")
        candidate_bearer_vars = list(_PROVIDER_TOKEN_ENV_ALIASES.get(key, ())) + [
            f"HGB_TOKEN_{norm_upper}",
            f"HGB_{norm_upper}_BEARER_TOKEN",
        ]
        for env_name in candidate_bearer_vars:
            val = os.environ.get(env_name, "").strip()
            if val:
                bearer = val
                source = f"env:{env_name}"
                break

        api_key_env = os.environ.get(f"HGB_API_KEY_{norm_upper}", "").strip()
        if api_key_env:
            api_key = api_key_env
            if source == "none":
                source = f"env:HGB_API_KEY_{norm_upper}"

        hmac_env = (
            os.environ.get(f"HGB_HMAC_SECRET_{norm_upper}", "").strip()
            or os.environ.get("HGB_ENTERPRISE_HMAC_SECRET", "").strip()
        )
        if hmac_env:
            hmac_secret = hmac_env

        # 2. Local keystore (`~/.hgb/tokens.json`)
        if not bearer and not api_key:
            store = self._read_keystore()
            entry = store.get(key) or store.get(provider)
            if isinstance(entry, dict):
                bearer = str(entry.get("bearer_token") or "").strip() or None
                api_key = str(entry.get("api_key") or "").strip() or None
                hmac_secret = hmac_secret or (str(entry.get("hmac_secret") or "").strip() or None)
                if bearer or api_key:
                    source = f"keystore:{self.token_file}"
            elif isinstance(entry, str) and entry.strip():
                bearer = entry.strip()
                source = f"keystore:{self.token_file}"

        # 3. CSPRNG-salted zero-config local/dev fallback token (unforgeable from hostname alone)
        if not bearer and not api_key and self.allow_dev_ephemeral:
            digest = hashlib.blake2b(
                f"hagibis-zc:{key}".encode("utf-8"),
                key=self._ephemeral_salt,
                digest_size=16,
            ).hexdigest()
            hmac_digest = hashlib.blake2b(
                f"hagibis-zc-hmac:{key}".encode("utf-8"),
                key=self._ephemeral_salt,
                digest_size=32,
            ).hexdigest()
            bearer = f"hgb-zc-{key}-{digest}"
            hmac_secret = hmac_secret or f"hgb-zc-hmac-{hmac_digest}"
            source = "zero_config_ephemeral"

        bundle = ResolvedTokenBundle(
            provider=key,
            bearer_token=bearer,
            api_key=api_key,
            hmac_secret=hmac_secret,
            source=source,
            resolved_at_epoch_s=now,
        )
        with self._lock:
            self._cache[key] = bundle
        return bundle


_DEFAULT_TOKEN_MANAGER: Optional[ZeroConfigTokenManager] = None
_DEFAULT_TM_LOCK = threading.Lock()


def get_default_token_manager() -> ZeroConfigTokenManager:
    global _DEFAULT_TOKEN_MANAGER
    with _DEFAULT_TM_LOCK:
        if _DEFAULT_TOKEN_MANAGER is None:
            _DEFAULT_TOKEN_MANAGER = ZeroConfigTokenManager()
        return _DEFAULT_TOKEN_MANAGER


class CausalVectorClock:
    """Deterministic Lamport vector clock guaranteeing causal ordering across edge bus nodes."""

    def __init__(self, initial: Optional[Dict[str, int]] = None) -> None:
        self._clocks: Dict[str, int] = {str(k): int(v) for k, v in (initial or {}).items()}
        self._lock = threading.Lock()

    def tick(self, node_id: str) -> Dict[str, int]:
        with self._lock:
            self._clocks[node_id] = self._clocks.get(node_id, 0) + 1
            return dict(self._clocks)

    def merge(self, remote: Optional[Dict[str, int]]) -> Dict[str, int]:
        with self._lock:
            if remote:
                for node, ts in remote.items():
                    if int(ts) > self._clocks.get(node, 0):
                        self._clocks[node] = int(ts)
            return dict(self._clocks)

    def snapshot(self) -> Dict[str, int]:
        with self._lock:
            return dict(self._clocks)

    @staticmethod
    def compare(a: Dict[str, int], b: Dict[str, int]) -> str:
        keys = set(a.keys()) | set(b.keys())
        a_lt = any(a.get(k, 0) < b.get(k, 0) for k in keys)
        a_gt = any(a.get(k, 0) > b.get(k, 0) for k in keys)
        if not a_lt and not a_gt:
            return "equal"
        if a_lt and not a_gt:
            return "happens_before"
        if a_gt and not a_lt:
            return "happens_after"
        return "concurrent"


class RaftQuorumCoordinator:
    """Lightweight majority-quorum fencing guard preventing split-brain bus state sync."""

    def __init__(self, node_id: str, total_voters: int = 3, initial_term: int = 1) -> None:
        self.node_id = node_id
        self.total_voters = max(1, int(total_voters))
        self.current_term = int(initial_term)
        self.leader_id: Optional[str] = None
        self._acked: set[str] = set()
        self._lock = threading.Lock()

    @property
    def quorum_size(self) -> int:
        return (self.total_voters // 2) + 1

    def record_ack(self, voter_id: str, term: int) -> bool:
        with self._lock:
            if term < self.current_term:
                raise ValueError(f"Stale Raft term {term} < {self.current_term}")
            if term > self.current_term:
                self.current_term = term
                self._acked.clear()
                self.leader_id = None
            self._acked.add(voter_id)
            return len(self._acked) >= self.quorum_size

    def verify_leader(self, claimed_leader: str, term: int) -> None:
        with self._lock:
            if term < self.current_term:
                raise ValueError(f"Split-brain fenced: stale leader {claimed_leader} term={term}")
            if term > self.current_term:
                self.current_term = term
                self.leader_id = claimed_leader
                self._acked = {claimed_leader}
                return
            if self.leader_id is not None and self.leader_id != claimed_leader:
                raise ValueError(
                    f"Split-brain detected term={term}: active={self.leader_id} vs claimed={claimed_leader}"
                )
            self.leader_id = claimed_leader

    def authorize_commit(self, term: int) -> bool:
        with self._lock:
            return term == self.current_term and len(self._acked) >= self.quorum_size


class BusAtomicStateStore:
    """ACID SQLite WAL commit ledger with BLAKE2b hash-chaining for distributed bus events."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        import sqlite3

        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute("PRAGMA synchronous=FULL;")
        self._conn.execute("PRAGMA busy_timeout=5000;")
        self._lock = threading.RLock()
        self._last_hash = "0" * 64
        with self._conn:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bus_commit_ledger (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_id TEXT NOT NULL UNIQUE,
                    topic TEXT NOT NULL,
                    vector_clock_json TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    entry_hash TEXT NOT NULL,
                    ts_ns INTEGER NOT NULL
                )
                """
            )
            row = self._conn.execute(
                "SELECT entry_hash FROM bus_commit_ledger ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            if row:
                self._last_hash = str(row[0])

    def commit_event(self, event: "EnterpriseBusEvent") -> str:
        vc_json = json.dumps(event.vector_clock, sort_keys=True)
        p_json = json.dumps(event.payload, sort_keys=True, default=str)
        with self._lock:
            existing = self._conn.execute(
                "SELECT entry_hash FROM bus_commit_ledger WHERE event_id = ?",
                (event.event_id,),
            ).fetchone()
            if existing:
                return str(existing[0])
            material = f"{self._last_hash}|{event.event_id}|{event.topic}|{vc_json}|{p_json}"
            entry_hash = hashlib.blake2b(material.encode("utf-8"), digest_size=32).hexdigest()
            with self._conn:
                self._conn.execute(
                    """
                    INSERT INTO bus_commit_ledger
                        (event_id, topic, vector_clock_json, payload_json, prev_hash, entry_hash, ts_ns)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (event.event_id, event.topic, vc_json, p_json, self._last_hash, entry_hash, event.ts_ns),
                )
            self._last_hash = entry_hash
            return entry_hash

    def verify_chain(self) -> Dict[str, Any]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT event_id, topic, vector_clock_json, payload_json, prev_hash, entry_hash "
                "FROM bus_commit_ledger ORDER BY seq ASC"
            ).fetchall()
        expected_prev = "0" * 64
        for ev_id, topic, vc_json, p_json, prev_hash, entry_hash in rows:
            if prev_hash != expected_prev:
                return {"ok": False, "entries": len(rows), "broken_at": ev_id}
            material = f"{prev_hash}|{ev_id}|{topic}|{vc_json}|{p_json}"
            recomputed = hashlib.blake2b(material.encode("utf-8"), digest_size=32).hexdigest()
            if recomputed != entry_hash:
                return {"ok": False, "entries": len(rows), "broken_at": ev_id}
            expected_prev = entry_hash
        return {"ok": True, "entries": len(rows), "head_hash": expected_prev}

    def close(self) -> None:
        with self._lock:
            self._conn.close()


@dataclass
class EnterpriseBusEvent:
    topic: str
    domain: str
    provider: str
    operation: str
    entity_id: str
    status_ok: bool
    duration_ms: float
    traceparent: str
    payload: Dict[str, Any] = field(default_factory=dict)
    error_message: Optional[str] = None
    event_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    ts_ns: int = field(default_factory=time.time_ns)
    node_id: str = field(default_factory=socket.gethostname)
    vector_clock: Dict[str, int] = field(default_factory=dict)

    def to_otel_event(self) -> OtelSinkEvent:
        severity = "INFO" if self.status_ok else "WARN"
        if self.domain == "office365":
            evt_type = EVENT_OFFICE365_SYNC
        else:
            evt_type = EVENT_ERP_INTEGRATION

        parts = self.traceparent.split("-") if self.traceparent else []
        trace_id = parts[1] if len(parts) >= 3 and len(parts[1]) == 32 else uuid.uuid4().hex
        span_id = parts[2] if len(parts) >= 3 and len(parts[2]) == 16 else uuid.uuid4().hex[:16]
        now_ms = self.ts_ns // 1_000_000
        iso = datetime.fromtimestamp(self.ts_ns / 1_000_000_000, tz=timezone.utc).isoformat()

        return OtelSinkEvent(
            event_id=self.event_id,
            event_type=evt_type,
            tenant_id="enterprise",
            node_id=self.node_id,
            severity=severity,
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=self.ts_ns,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=self.traceparent or f"00-{trace_id}-{span_id}-01",
            summary=f"{self.topic} ({self.entity_id}) ok={self.status_ok} {self.duration_ms:.2f}ms",
            attributes={
                "enterprise.topic": self.topic,
                "enterprise.domain": self.domain,
                "enterprise.provider": self.provider,
                "enterprise.operation": self.operation,
                "enterprise.entity_id": self.entity_id,
                "enterprise.status_ok": self.status_ok,
                "enterprise.duration_ms": self.duration_ms,
                "traceparent": self.traceparent,
                **({"error": self.error_message} if self.error_message else {}),
            },
        )


class UnifiedEnterpriseEventBus:
    """Async/sync pub/sub bus connecting ERP, Office 365, Oracle APEX, OTel & Persistent Outbox."""

    def __init__(
        self,
        *,
        otel_daemon: Optional[Any] = None,
        fallback_outbox: Optional[PersistentTransactionalOutbox] = None,
        token_manager: Optional[ZeroConfigTokenManager] = None,
    ) -> None:
        self.otel_daemon = otel_daemon
        self.fallback_outbox = fallback_outbox
        self.token_manager = token_manager or get_default_token_manager()
        self.node_id = socket.gethostname()
        self.vector_clock = CausalVectorClock()
        self.quorum_guard = RaftQuorumCoordinator(node_id=self.node_id, total_voters=3, initial_term=1)
        self.state_store = BusAtomicStateStore()
        self._lock = threading.Lock()
        self._subscribers: List[tuple[str, Callable[[EnterpriseBusEvent], Any]]] = []
        self._history: List[EnterpriseBusEvent] = []
        self._cognitive_nodes: Dict[str, CognitiveEnterpriseNodeRegistration] = {}
        self._revoked_grants: set[str] = set()
        self.published_count = 0
        self.otel_forwarded_count = 0
        self.outbox_spilled_count = 0

    def subscribe(self, topic_pattern: str, handler: Callable[[EnterpriseBusEvent], Any]) -> None:
        with self._lock:
            self._subscribers.append((topic_pattern.strip(), handler))

    def recent_events(self, limit: int = 50) -> List[EnterpriseBusEvent]:
        with self._lock:
            return list(self._history[-max(1, int(limit)) :])

    def _emit_to_otel(self, event: EnterpriseBusEvent) -> None:
        if self.otel_daemon is None:
            return
        otel_ev = event.to_otel_event()
        if hasattr(self.otel_daemon, "enqueue_event"):
            if self.otel_daemon.enqueue_event(otel_ev, write_jsonl=True):
                with self._lock:
                    self.otel_forwarded_count += 1

    def _matching_handlers(self, topic: str) -> List[Callable[[EnterpriseBusEvent], Any]]:
        with self._lock:
            return [h for pat, h in self._subscribers if fnmatch.fnmatch(topic, pat)]

    def _spill_subscriber_failure(self, event: EnterpriseBusEvent, exc: Exception) -> None:
        if self.fallback_outbox is None:
            return
        idem = hashlib.blake2b(
            f"{event.event_id}:{event.topic}:{event.entity_id}".encode("utf-8"), digest_size=24
        ).hexdigest()
        self.fallback_outbox.enqueue(
            idempotency_key=f"bus:{idem}",
            channel=event.domain,
            operation=event.operation,
            entity_id=event.entity_id,
            payload={
                "topic": event.topic,
                "provider": event.provider,
                "traceparent": event.traceparent,
                "payload": event.payload,
            },
            reason=f"subscriber failure: {exc}",
            op_prefix="bus-op",
        )
        with self._lock:
            self.outbox_spilled_count += 1

    def publish_sync(self, event: EnterpriseBusEvent, *, emit_otel: bool = True) -> int:
        if event.vector_clock:
            self.vector_clock.merge(event.vector_clock)
        event.vector_clock = self.vector_clock.tick(event.node_id or self.node_id)
        self.state_store.commit_event(event)
        """Publishes an event synchronously from thread/sync code paths."""
        with self._lock:
            self._history.append(event)
            if len(self._history) > 512:
                self._history = self._history[-512:]
            self.published_count += 1

        if emit_otel:
            self._emit_to_otel(event)
        delivered = 0
        for handler in self._matching_handlers(event.topic):
            try:
                res = handler(event)
                if inspect.isawaitable(res):
                    try:
                        loop = asyncio.get_running_loop()
                        loop.create_task(res)
                    except RuntimeError:
                        asyncio.run(res)
                delivered += 1
            except Exception as exc:  # noqa: BLE001
                self._spill_subscriber_failure(event, exc)
        return delivered

    async def publish_async(self, event: EnterpriseBusEvent, *, emit_otel: bool = True) -> int:
        """Publishes an event asynchronously, awaiting async subscribers without blocking."""
        with self._lock:
            self._history.append(event)
            if len(self._history) > 512:
                self._history = self._history[-512:]
            self.published_count += 1

        if emit_otel:
            self._emit_to_otel(event)
        delivered = 0
        for handler in self._matching_handlers(event.topic):
            try:
                res = handler(event)
                if inspect.isawaitable(res):
                    await res
                delivered += 1
            except Exception as exc:  # noqa: BLE001
                self._spill_subscriber_failure(event, exc)
        return delivered

    # -------------------------------------------------------------------------
    # Phase 5: Active Cognitive Node Registry & Recursive Ed25519 Verification
    # -------------------------------------------------------------------------

    def register_cognitive_node(
        self,
        *,
        node_id: str,
        spiffe_id: str,
        environment: str,
        public_key_hex: str,
        capabilities: Sequence[str],
        handler: Optional[Callable[[EnterpriseBusEvent], Any]] = None,
    ) -> CognitiveEnterpriseNodeRegistration:
        # Validate Ed25519 public key format immediately on registration
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        reg = CognitiveEnterpriseNodeRegistration(
            node_id=node_id.strip(),
            spiffe_id=spiffe_id.strip(),
            environment=environment.strip().lower(),
            public_key_hex=public_key_hex.lower(),
            capabilities=tuple(sorted({c.strip().lower() for c in capabilities if c.strip()})),
        )
        with self._lock:
            self._cognitive_nodes[reg.node_id] = reg
        if handler is not None:
            self.subscribe(f"sovereign.{reg.environment}.*", handler)
            self.subscribe("sovereign.broadcast.*", handler)
        return reg

    def list_cognitive_nodes(self) -> List[CognitiveEnterpriseNodeRegistration]:
        with self._lock:
            return list(self._cognitive_nodes.values())

    def revoke_grant(self, grant_id: str) -> None:
        with self._lock:
            self._revoked_grants.add(grant_id.strip())

    def verify_recursive_grant(
        self,
        chain: RecursiveAuthorizationChain,
        *,
        required_action: str,
        required_environments: Iterable[str],
        financial_amount: float = 0.0,
        trusted_root_public_key_hex: Optional[str] = None,
        now_epoch_s: Optional[float] = None,
    ) -> Tuple[bool, str]:
        with self._lock:
            revoked = set(self._revoked_grants)
        return chain.verify(
            required_action=required_action,
            required_environments=required_environments,
            financial_amount=financial_amount,
            trusted_root_public_key_hex=trusted_root_public_key_hex,
            revoked_grant_ids=revoked,
            now_epoch_s=now_epoch_s,
        )


VALID_SOVEREIGN_ACTIONS: FrozenSet[str] = frozenset({"simulate", "test", "execute"})
VALID_SOVEREIGN_ENVIRONMENTS: FrozenSet[str] = frozenset(
    {
        "odoo",
        "sap_s4hana",
        "oracle_apex",
        "office365",
        "oracle_netsuite",
        "ms_dynamics365",
        "erpnext",
    }
)


@dataclass(frozen=True)
class CognitiveEnterpriseNodeRegistration:
    node_id: str
    spiffe_id: str
    environment: str
    public_key_hex: str
    capabilities: Tuple[str, ...]
    registered_at_epoch_s: float = field(default_factory=time.time)


@dataclass(frozen=True)
class RecursiveAuthorizationGrant:
    """Ed25519-signed capability delegation token supporting strict attenuation."""

    grant_id: str
    issuer_spiffe_id: str
    issuer_public_key_hex: str
    delegate_spiffe_id: str
    delegate_public_key_hex: str
    allowed_actions: Tuple[str, ...]
    allowed_environments: Tuple[str, ...]
    max_financial_amount: float
    max_recursion_depth: int
    issued_at_epoch_s: float
    expires_at_epoch_s: float
    parent_grant_sha256: str
    constraints: Dict[str, Any]
    grant_sha256: str
    ed25519_signature_hex: str

    @staticmethod
    def canonical_signing_bytes(
        *,
        grant_id: str,
        issuer_spiffe_id: str,
        issuer_public_key_hex: str,
        delegate_spiffe_id: str,
        delegate_public_key_hex: str,
        allowed_actions: Sequence[str],
        allowed_environments: Sequence[str],
        max_financial_amount: float,
        max_recursion_depth: int,
        issued_at_epoch_s: float,
        expires_at_epoch_s: float,
        parent_grant_sha256: str,
        constraints: Dict[str, Any],
    ) -> bytes:
        body = {
            "grant_id": grant_id,
            "issuer_spiffe_id": issuer_spiffe_id,
            "issuer_public_key_hex": issuer_public_key_hex.lower(),
            "delegate_spiffe_id": delegate_spiffe_id,
            "delegate_public_key_hex": delegate_public_key_hex.lower(),
            "allowed_actions": sorted(set(allowed_actions)),
            "allowed_environments": sorted(set(allowed_environments)),
            "max_financial_amount": round(float(max_financial_amount), 6),
            "max_recursion_depth": int(max_recursion_depth),
            "issued_at_epoch_s": round(float(issued_at_epoch_s), 6),
            "expires_at_epoch_s": round(float(expires_at_epoch_s), 6),
            "parent_grant_sha256": parent_grant_sha256,
            "constraints": constraints,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def verify_signature(self) -> bool:
        canonical = self.canonical_signing_bytes(
            grant_id=self.grant_id,
            issuer_spiffe_id=self.issuer_spiffe_id,
            issuer_public_key_hex=self.issuer_public_key_hex,
            delegate_spiffe_id=self.delegate_spiffe_id,
            delegate_public_key_hex=self.delegate_public_key_hex,
            allowed_actions=self.allowed_actions,
            allowed_environments=self.allowed_environments,
            max_financial_amount=self.max_financial_amount,
            max_recursion_depth=self.max_recursion_depth,
            issued_at_epoch_s=self.issued_at_epoch_s,
            expires_at_epoch_s=self.expires_at_epoch_s,
            parent_grant_sha256=self.parent_grant_sha256,
            constraints=self.constraints,
        )
        expected_hash = hashlib.sha256(canonical).hexdigest()
        if expected_hash != self.grant_sha256:
            return False
        try:
            pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(self.issuer_public_key_hex))
            pub.verify(bytes.fromhex(self.ed25519_signature_hex), canonical)
            return True
        except (ValueError, InvalidSignature):
            return False


class RecursiveAuthorizationAuthority:
    """Cryptographic Ed25519 authority capable of issuing root and attenuated child grants."""

    def __init__(
        self,
        spiffe_id: str,
        *,
        private_key: Optional[Ed25519PrivateKey] = None,
    ) -> None:
        self.spiffe_id = spiffe_id.strip()
        if not self.spiffe_id.startswith("spiffe://"):
            raise ValueError(f"Invalid SPIFFE ID: {self.spiffe_id!r}")
        self._priv = private_key or Ed25519PrivateKey.generate()
        self._pub = self._priv.public_key()
        self.public_key_hex = self._pub.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

    def sign_bytes(self, payload: bytes) -> str:
        return self._priv.sign(payload).hex()

    def issue_root_grant(
        self,
        *,
        delegate_spiffe_id: str,
        delegate_public_key_hex: str,
        allowed_actions: Iterable[str] = ("simulate", "test", "execute"),
        allowed_environments: Iterable[str] = ("odoo", "sap_s4hana", "oracle_apex", "office365"),
        max_financial_amount: float = 1_000_000.0,
        max_recursion_depth: int = 3,
        ttl_secs: float = 3600.0,
        constraints: Optional[Dict[str, Any]] = None,
    ) -> RecursiveAuthorizationGrant:
        actions = tuple(sorted({a.strip().lower() for a in allowed_actions}))
        envs = tuple(sorted({e.strip().lower() for e in allowed_environments}))
        if not actions or not set(actions).issubset(VALID_SOVEREIGN_ACTIONS):
            raise ValueError(f"Unsupported sovereign actions: {actions}")
        if not envs or not set(envs).issubset(VALID_SOVEREIGN_ENVIRONMENTS):
            raise ValueError(f"Unsupported sovereign environments: {envs}")
        now = round(time.time(), 6)
        exp = round(now + max(1.0, float(ttl_secs)), 6)
        grant_id = f"grant-{uuid.uuid4().hex[:16]}"
        clean_constraints = dict(constraints or {"require_balanced_ledger": True})
        parent_sha = "0" * 64
        canonical = RecursiveAuthorizationGrant.canonical_signing_bytes(
            grant_id=grant_id,
            issuer_spiffe_id=self.spiffe_id,
            issuer_public_key_hex=self.public_key_hex,
            delegate_spiffe_id=delegate_spiffe_id,
            delegate_public_key_hex=delegate_public_key_hex.lower(),
            allowed_actions=actions,
            allowed_environments=envs,
            max_financial_amount=max_financial_amount,
            max_recursion_depth=max_recursion_depth,
            issued_at_epoch_s=now,
            expires_at_epoch_s=exp,
            parent_grant_sha256=parent_sha,
            constraints=clean_constraints,
        )
        grant_sha = hashlib.sha256(canonical).hexdigest()
        sig_hex = self.sign_bytes(canonical)
        return RecursiveAuthorizationGrant(
            grant_id=grant_id,
            issuer_spiffe_id=self.spiffe_id,
            issuer_public_key_hex=self.public_key_hex,
            delegate_spiffe_id=delegate_spiffe_id,
            delegate_public_key_hex=delegate_public_key_hex.lower(),
            allowed_actions=actions,
            allowed_environments=envs,
            max_financial_amount=round(float(max_financial_amount), 6),
            max_recursion_depth=int(max_recursion_depth),
            issued_at_epoch_s=now,
            expires_at_epoch_s=exp,
            parent_grant_sha256=parent_sha,
            constraints=clean_constraints,
            grant_sha256=grant_sha,
            ed25519_signature_hex=sig_hex,
        )

    def delegate_child_grant(
        self,
        parent_grant: RecursiveAuthorizationGrant,
        *,
        delegate_spiffe_id: str,
        delegate_public_key_hex: str,
        allowed_actions: Optional[Iterable[str]] = None,
        allowed_environments: Optional[Iterable[str]] = None,
        max_financial_amount: Optional[float] = None,
        ttl_secs: Optional[float] = None,
        constraints: Optional[Dict[str, Any]] = None,
    ) -> RecursiveAuthorizationGrant:
        if parent_grant.delegate_spiffe_id != self.spiffe_id:
            raise PermissionError(
                f"Authority '{self.spiffe_id}' is not the delegate of parent grant '{parent_grant.grant_id}'"
            )
        if parent_grant.delegate_public_key_hex != self.public_key_hex:
            raise PermissionError("Delegate Ed25519 public key mismatch against parent grant")
        if parent_grant.max_recursion_depth <= 0:
            raise PermissionError("Parent grant recursion depth exhausted (max_recursion_depth <= 0)")

        actions = tuple(
            sorted(
                {a.strip().lower() for a in (allowed_actions or parent_grant.allowed_actions)}
            )
        )
        envs = tuple(
            sorted(
                {e.strip().lower() for e in (allowed_environments or parent_grant.allowed_environments)}
            )
        )
        if not set(actions).issubset(set(parent_grant.allowed_actions)):
            raise PermissionError("Child grant cannot escalate allowed_actions beyond parent grant")
        if not set(envs).issubset(set(parent_grant.allowed_environments)):
            raise PermissionError("Child grant cannot escalate allowed_environments beyond parent grant")

        cap = (
            parent_grant.max_financial_amount
            if max_financial_amount is None
            else round(float(max_financial_amount), 6)
        )
        if cap > parent_grant.max_financial_amount + 1e-9:
            raise PermissionError("Child grant cannot exceed parent max_financial_amount")

        now = round(time.time(), 6)
        exp = (
            parent_grant.expires_at_epoch_s
            if ttl_secs is None
            else min(parent_grant.expires_at_epoch_s, round(now + max(1.0, float(ttl_secs)), 6))
        )
        merged_constraints = {**parent_grant.constraints, **(constraints or {})}
        grant_id = f"grant-{uuid.uuid4().hex[:16]}"
        next_depth = parent_grant.max_recursion_depth - 1

        canonical = RecursiveAuthorizationGrant.canonical_signing_bytes(
            grant_id=grant_id,
            issuer_spiffe_id=self.spiffe_id,
            issuer_public_key_hex=self.public_key_hex,
            delegate_spiffe_id=delegate_spiffe_id,
            delegate_public_key_hex=delegate_public_key_hex.lower(),
            allowed_actions=actions,
            allowed_environments=envs,
            max_financial_amount=cap,
            max_recursion_depth=next_depth,
            issued_at_epoch_s=now,
            expires_at_epoch_s=exp,
            parent_grant_sha256=parent_grant.grant_sha256,
            constraints=merged_constraints,
        )
        grant_sha = hashlib.sha256(canonical).hexdigest()
        sig_hex = self.sign_bytes(canonical)
        return RecursiveAuthorizationGrant(
            grant_id=grant_id,
            issuer_spiffe_id=self.spiffe_id,
            issuer_public_key_hex=self.public_key_hex,
            delegate_spiffe_id=delegate_spiffe_id,
            delegate_public_key_hex=delegate_public_key_hex.lower(),
            allowed_actions=actions,
            allowed_environments=envs,
            max_financial_amount=cap,
            max_recursion_depth=next_depth,
            issued_at_epoch_s=now,
            expires_at_epoch_s=exp,
            parent_grant_sha256=parent_grant.grant_sha256,
            constraints=merged_constraints,
            grant_sha256=grant_sha,
            ed25519_signature_hex=sig_hex,
        )


@dataclass(frozen=True)
class RecursiveAuthorizationChain:
    """Ordered Ed25519 capability chain `[root_grant, ..., leaf_grant]`."""

    grants: Tuple[RecursiveAuthorizationGrant, ...]

    @property
    def leaf(self) -> RecursiveAuthorizationGrant:
        if not self.grants:
            raise ValueError("Empty RecursiveAuthorizationChain")
        return self.grants[-1]

    def verify(
        self,
        *,
        required_action: str,
        required_environments: Iterable[str],
        financial_amount: float = 0.0,
        trusted_root_public_key_hex: Optional[str] = None,
        revoked_grant_ids: Optional[Iterable[str]] = None,
        now_epoch_s: Optional[float] = None,
    ) -> Tuple[bool, str]:
        if not self.grants:
            return False, "Empty recursive authorization chain"

        now = float(now_epoch_s if now_epoch_s is not None else time.time())
        revoked = set(revoked_grant_ids or ())
        root = self.grants[0]

        if trusted_root_public_key_hex and root.issuer_public_key_hex.lower() != trusted_root_public_key_hex.lower():
            return False, "Untrusted root authority Ed25519 public key"
        if root.parent_grant_sha256 != "0" * 64:
            return False, "Root grant must have zero parent_grant_sha256"

        for idx, grant in enumerate(self.grants):
            if grant.grant_id in revoked:
                return False, f"Grant '{grant.grant_id}' has been revoked"
            if not grant.verify_signature():
                return False, f"Ed25519 signature verification failed at hop {idx} ('{grant.grant_id}')"
            if now > grant.expires_at_epoch_s:
                return False, f"Grant '{grant.grant_id}' expired at {grant.expires_at_epoch_s}"
            if idx > 0:
                prev = self.grants[idx - 1]
                if grant.parent_grant_sha256 != prev.grant_sha256:
                    return False, f"Broken parent_grant_sha256 linkage at hop {idx}"
                if (
                    grant.issuer_spiffe_id != prev.delegate_spiffe_id
                    or grant.issuer_public_key_hex != prev.delegate_public_key_hex
                ):
                    return False, f"Delegate->issuer identity mismatch at hop {idx}"
                if not set(grant.allowed_actions).issubset(set(prev.allowed_actions)):
                    return False, f"Action escalation detected at hop {idx}"
                if not set(grant.allowed_environments).issubset(set(prev.allowed_environments)):
                    return False, f"Environment escalation detected at hop {idx}"
                if grant.max_financial_amount > prev.max_financial_amount + 1e-9:
                    return False, f"Financial exposure cap escalation detected at hop {idx}"
                if grant.max_recursion_depth >= prev.max_recursion_depth:
                    return False, f"Non-decreasing recursion depth at hop {idx}"
                if grant.expires_at_epoch_s > prev.expires_at_epoch_s + 1e-6:
                    return False, f"Expiration horizon escalation at hop {idx}"

        leaf = self.leaf
        req_act = required_action.strip().lower()
        req_envs = {e.strip().lower() for e in required_environments}
        if req_act not in set(leaf.allowed_actions):
            return False, f"Leaf grant does not authorize action '{req_act}'"
        if not req_envs.issubset(set(leaf.allowed_environments)):
            missing = sorted(req_envs - set(leaf.allowed_environments))
            return False, f"Leaf grant missing environment authorization for {missing}"
        if float(financial_amount) > leaf.max_financial_amount + 1e-9:
            return (
                False,
                f"Workflow amount {financial_amount:.2f} exceeds leaf cap {leaf.max_financial_amount:.2f}",
            )
        return True, f"Verified {len(self.grants)}-hop Ed25519 recursive authorization chain"
