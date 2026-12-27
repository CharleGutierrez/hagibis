#!/usr/bin/env python3
"""Authenticated Session State Cloner for Hagibis-Firefox Symbiosis."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence
from urllib.parse import urlparse


class SessionSecurityError(PermissionError):
    """Raised when session storage violates filesystem or allowlist security policy."""


class SessionIntegrityError(ValueError):
    """Raised when an encrypted session snapshot fails HMAC-SHA256 verification."""


@dataclass
class CookieRecord:
    name: str
    value: str
    domain: str
    path: str = "/"
    secure: bool = False
    http_only: bool = False
    same_site: str = "Lax"
    expiry: Optional[int] = None


@dataclass
class SessionSnapshot:
    snapshot_name: str
    source_profile: str
    allowed_domains: List[str]
    cookies: List[Dict[str, Any]] = field(default_factory=list)
    local_storage: Dict[str, Dict[str, str]] = field(default_factory=dict)
    session_storage: Dict[str, Dict[str, str]] = field(default_factory=dict)
    indexed_db: Dict[str, Dict[str, Dict[str, List[Any]]]] = field(default_factory=dict)
    created_at_ms: int = field(default_factory=lambda: int(time.time() * 1000))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SessionSnapshot":
        return cls(
            snapshot_name=str(data.get("snapshot_name", "unnamed")),
            source_profile=str(data.get("source_profile", "default")),
            allowed_domains=[str(d) for d in data.get("allowed_domains", [])],
            cookies=list(data.get("cookies", [])),
            local_storage=dict(data.get("local_storage", {})),
            session_storage=dict(data.get("session_storage", {})),
            indexed_db=dict(data.get("indexed_db", {})),
            created_at_ms=int(data.get("created_at_ms", 0)),
        )


def is_domain_allowed(host_or_origin: str, allowed_domains: Sequence[str]) -> bool:
    if not allowed_domains:
        return False
    raw = (host_or_origin or "").strip().lower()
    host = (urlparse(raw).hostname or "").lower() if "://" in raw else raw.lstrip(".").split(":", 1)[0]
    if not host:
        return False
    for rule in allowed_domains:
        r = rule.strip().lower().lstrip(".")
        if r and (host == r or host.endswith("." + r)):
            return True
    return False


def build_storage_export_js() -> str:
    return (
        "return (async () => {"
        "  const ls = {}; for (let i = 0; i < localStorage.length; i++) {"
        "    const k = localStorage.key(i); ls[k] = localStorage.getItem(k);"
        "  }"
        "  const ss = {}; for (let i = 0; i < sessionStorage.length; i++) {"
        "    const k = sessionStorage.key(i); ss[k] = sessionStorage.getItem(k);"
        "  }"
        "  const idb = {};"
        "  if (typeof indexedDB !== 'undefined' && typeof indexedDB.databases === 'function') {"
        "    const dbs = await indexedDB.databases();"
        "    for (const info of dbs) {"
        "      if (!info.name) continue;"
        "      idb[info.name] = await new Promise((resolve) => {"
        "        const req = indexedDB.open(info.name);"
        "        req.onerror = () => resolve({});"
        "        req.onsuccess = () => {"
        "          const db = req.result; const stores = {};"
        "          const names = Array.from(db.objectStoreNames);"
        "          if (!names.length) { db.close(); resolve({}); return; }"
        "          const tx = db.transaction(names, 'readonly');"
        "          let rem = names.length;"
        "          names.forEach((sn) => {"
        "            const g = tx.objectStore(sn).getAll();"
        "            g.onsuccess = () => { stores[sn] = g.result || []; if (--rem === 0) { db.close(); resolve(stores); } };"
        "            g.onerror = () => { stores[sn] = []; if (--rem === 0) { db.close(); resolve(stores); } };"
        "          });"
        "        };"
        "      });"
        "    }"
        "  }"
        "  return { origin: window.location.origin, localStorage: ls, sessionStorage: ss, indexedDB: idb };"
        "})();"
    )


def build_storage_import_js(
    local_storage: Dict[str, str],
    session_storage: Dict[str, str],
    indexed_db: Optional[Dict[str, Dict[str, List[Any]]]] = None,
) -> str:
    payload = json.dumps(
        {
            "localStorage": local_storage,
            "sessionStorage": session_storage,
            "indexedDB": indexed_db or {},
        }
    )
    return (
        f"const __snap = {payload};"
        "return (async () => {"
        "  Object.entries(__snap.localStorage || {}).forEach(([k, v]) => localStorage.setItem(k, String(v)));"
        "  Object.entries(__snap.sessionStorage || {}).forEach(([k, v]) => sessionStorage.setItem(k, String(v)));"
        "  let idbRestored = 0;"
        "  if (typeof indexedDB !== 'undefined') {"
        "    for (const [dbName, stores] of Object.entries(__snap.indexedDB || {})) {"
        "      const storeNames = Object.keys(stores);"
        "      if (!storeNames.length) continue;"
        "      await new Promise((resolve) => {"
        "        const probe = indexedDB.open(dbName);"
        "        probe.onerror = () => resolve();"
        "        probe.onsuccess = () => {"
        "          const existingDb = probe.result;"
        "          const missing = storeNames.filter((sn) => !existingDb.objectStoreNames.contains(sn));"
        "          const nextVer = (existingDb.version || 1) + 1;"
        "          const writeStores = (db) => {"
        "            const valid = storeNames.filter((sn) => db.objectStoreNames.contains(sn));"
        "            if (!valid.length) { db.close(); resolve(); return; }"
        "            const tx = db.transaction(valid, 'readwrite');"
        "            valid.forEach((sn) => {"
        "              const st = tx.objectStore(sn);"
        "              (stores[sn] || []).forEach((rec) => { try { st.put(rec); idbRestored++; } catch (_) {} });"
        "            });"
        "            tx.oncomplete = () => { db.close(); resolve(); };"
        "            tx.onerror = () => { db.close(); resolve(); };"
        "          };"
        "          if (!missing.length) { writeStores(existingDb); return; }"
        "          existingDb.close();"
        "          const req = indexedDB.open(dbName, nextVer);"
        "          req.onupgradeneeded = () => {"
        "            const db = req.result;"
        "            missing.forEach((sn) => { if (!db.objectStoreNames.contains(sn)) db.createObjectStore(sn, { autoIncrement: true }); });"
        "          };"
        "          req.onerror = () => resolve();"
        "          req.onsuccess = () => writeStores(req.result);"
        "        };"
        "      });"
        "    }"
        "  }"
        "  return { restored: true, idbRestored };"
        "})();"
    )


def _derive_subkeys(master_key: bytes, salt: bytes) -> tuple[bytes, bytes]:
    enc_key = hmac.new(master_key, b"hgb-session-enc-v1|" + salt, hashlib.sha256).digest()
    mac_key = hmac.new(master_key, b"hgb-session-mac-v1|" + salt, hashlib.sha256).digest()
    return enc_key, mac_key


def _sha256_ctr_xor(key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    block_idx = 0
    pos = 0
    total = len(data)
    while pos < total:
        ks = hashlib.sha256(key + nonce + block_idx.to_bytes(8, "big")).digest()
        chunk_len = min(len(ks), total - pos)
        for i in range(chunk_len):
            out[pos + i] = data[pos + i] ^ ks[i]
        pos += chunk_len
        block_idx += 1
    return bytes(out)


class SessionStateCloner:
    """HMAC-authenticated, `0o600`-protected Firefox session state exporter/importer."""

    def __init__(
        self,
        store_dir: Optional[Path] = None,
        *,
        master_key: Optional[bytes] = None,
        allow_insecure_fs: bool = False,
    ) -> None:
        resolved = (store_dir or (Path.home() / ".hgb" / "browser_sessions")).resolve()
        if not allow_insecure_fs and (str(resolved).startswith("/media/") or str(resolved).startswith("/mnt/")):
            raise SessionSecurityError(
                f"Refusing to store authenticated browser sessions on non-POSIX/vfat mount: {resolved}"
            )
        self.store_dir = resolved
        self.store_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.store_dir, 0o700)
        except OSError:
            pass
        self._master_key = master_key or self._load_or_create_master_key()

    def _load_or_create_master_key(self) -> bytes:
        key_path = self.store_dir / ".session_master.key"
        if key_path.is_file():
            raw = key_path.read_bytes().strip()
            return base64.urlsafe_b64decode(raw)
        key = secrets.token_bytes(32)
        self._write_mode_600(key_path, base64.urlsafe_b64encode(key))
        return key

    @staticmethod
    def _write_mode_600(path: Path, data: bytes) -> None:
        tmp = path.parent / f".{path.name}.tmp_{secrets.token_hex(6)}"
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
            os.chmod(path, 0o600)
        except Exception:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
            raise

    @staticmethod
    def filter_snapshot_by_allowlist(
        snapshot: SessionSnapshot,
        allowed_domains: Sequence[str],
    ) -> SessionSnapshot:
        allow = [d.strip().lower() for d in allowed_domains if d.strip()]
        if not allow:
            raise SessionSecurityError("Explicit non-empty domain allowlist is required to clone session state")
        return SessionSnapshot(
            snapshot_name=snapshot.snapshot_name,
            source_profile=snapshot.source_profile,
            allowed_domains=allow,
            cookies=[c for c in snapshot.cookies if is_domain_allowed(str(c.get("domain", "")), allow)],
            local_storage={o: dict(v) for o, v in snapshot.local_storage.items() if is_domain_allowed(o, allow)},
            session_storage={o: dict(v) for o, v in snapshot.session_storage.items() if is_domain_allowed(o, allow)},
            indexed_db={o: d for o, d in snapshot.indexed_db.items() if is_domain_allowed(o, allow)},
            created_at_ms=snapshot.created_at_ms,
        )

    def save_snapshot(
        self,
        snapshot: SessionSnapshot,
        *,
        allowed_domains: Optional[Sequence[str]] = None,
    ) -> Path:
        eff_allow = list(allowed_domains) if allowed_domains is not None else list(snapshot.allowed_domains)
        filtered = self.filter_snapshot_by_allowlist(snapshot, eff_allow)
        safe_name = "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in filtered.snapshot_name)[:64]
        out_path = self.store_dir / f"{safe_name or 'session'}.hgb_session.json"

        plaintext = json.dumps(filtered.to_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(16)
        enc_key, mac_key = _derive_subkeys(self._master_key, salt)
        ciphertext = _sha256_ctr_xor(enc_key, nonce, plaintext)
        tag = hmac.new(mac_key, b"hgb-session-env-v1|" + salt + nonce + ciphertext, hashlib.sha256).hexdigest()

        envelope = {
            "version": "hgb-session-v1",
            "snapshot_name": filtered.snapshot_name,
            "allowed_domains": filtered.allowed_domains,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "nonce_b64": base64.b64encode(nonce).decode("ascii"),
            "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
            "hmac_sha256": tag,
        }
        self._write_mode_600(out_path, json.dumps(envelope, indent=2, sort_keys=True).encode("utf-8"))
        return out_path

    def load_snapshot(self, path: Path) -> SessionSnapshot:
        try:
            env = json.loads(path.read_bytes().decode("utf-8"))
            salt = base64.b64decode(env["salt_b64"])
            nonce = base64.b64decode(env["nonce_b64"])
            ciphertext = base64.b64decode(env["ciphertext_b64"])
            provided_tag = str(env["hmac_sha256"])
        except Exception as exc:
            raise SessionIntegrityError(f"Malformed session snapshot envelope: {exc}") from exc

        enc_key, mac_key = _derive_subkeys(self._master_key, salt)
        expected_tag = hmac.new(mac_key, b"hgb-session-env-v1|" + salt + nonce + ciphertext, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(provided_tag, expected_tag):
            raise SessionIntegrityError("Session snapshot HMAC-SHA256 verification failed (tampering detected)")

        plaintext = _sha256_ctr_xor(enc_key, nonce, ciphertext)
        return SessionSnapshot.from_dict(json.loads(plaintext.decode("utf-8")))

    def export_cookies_from_firefox_profile(
        self,
        profile_dir: Path,
        allowed_domains: Sequence[str],
    ) -> List[Dict[str, Any]]:
        db_src = profile_dir / "cookies.sqlite"
        if not db_src.is_file():
            return []
        allow = [d.strip().lower() for d in allowed_domains if d.strip()]
        if not allow:
            raise SessionSecurityError("Explicit domain allowlist required to export Firefox cookies")

        with tempfile.TemporaryDirectory(prefix="hgb-ff-cookies-") as tmp_dir:
            tmp_root = Path(tmp_dir)
            for fname in ("cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm"):
                src = profile_dir / fname
                if src.is_file():
                    shutil.copy2(src, tmp_root / fname)
            conn = sqlite3.connect(f"file:{tmp_root / 'cookies.sqlite'}?mode=ro", uri=True)
            try:
                cur = conn.execute(
                    "SELECT name, value, host, path, isSecure, isHttpOnly, sameSite, expiry FROM moz_cookies"
                )
                same_site_map = {0: "None", 1: "Lax", 2: "Strict"}
                out: List[Dict[str, Any]] = []
                for name, value, host, cpath, is_sec, is_http, ss, expiry in cur.fetchall():
                    if not is_domain_allowed(str(host), allow):
                        continue
                    out.append(
                        asdict(
                            CookieRecord(
                                name=str(name),
                                value=str(value),
                                domain=str(host),
                                path=str(cpath or "/"),
                                secure=bool(is_sec),
                                http_only=bool(is_http),
                                same_site=same_site_map.get(int(ss or 1), "Lax"),
                                expiry=int(expiry) if expiry else None,
                            )
                        )
                    )
                return out
            finally:
                conn.close()
