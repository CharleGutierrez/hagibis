#!/usr/bin/env python3
"""Office.js Web Host & Microsoft Graph v1.0 REST Client + Conflict Resolver."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional, Tuple


class OfficeApp(str, Enum):
    WORD = "word"
    EXCEL = "excel"
    POWERPOINT = "powerpoint"


class EditSurface(str, Enum):
    WEB_OFFICE_JS = "web_office_js"
    DESKTOP_HANDLER = "desktop_handler"
    OFFLINE_QUEUED = "offline_queued"
    COCKPIT_WASM = "cockpit_wasm"


class ConflictPolicy(str, Enum):
    PREFER_LATEST = "prefer_latest"
    KEEP_LOCAL = "keep_local"
    KEEP_REMOTE = "keep_remote"
    AUTO_MERGE_SECTIONS = "auto_merge_sections"


_MIME_MAP: Dict[str, str] = {
    OfficeApp.WORD.value: "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    OfficeApp.EXCEL.value: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    OfficeApp.POWERPOINT.value: "application/vnd.openxmlformats-officedocument.presentationml.presentation",
}


class GraphNetworkDropoutError(RuntimeError):
    """Raised when Graph connectivity fails or returns 429 / 5xx / timeout."""

    def __init__(self, message: str, *, retry_after_secs: Optional[float] = None, status_code: Optional[int] = None) -> None:
        super().__init__(message)
        self.retry_after_secs = retry_after_secs
        self.status_code = status_code
        self.retryable = True


class GraphConflictError(RuntimeError):
    """Raised on HTTP 412 ETag mismatch before conflict reconciliation."""

    def __init__(self, document_id: str, local_etag: str, remote_etag: str) -> None:
        super().__init__(f"ETag conflict on '{document_id}': local={local_etag} remote={remote_etag}")
        self.document_id = document_id
        self.local_etag = local_etag
        self.remote_etag = remote_etag


@dataclass
class OfficeDocumentRef:
    document_id: str
    title: str
    app: str = OfficeApp.WORD.value
    drive_id: str = "me"
    item_id: str = ""
    web_url: str = ""
    local_path: str = ""
    etag: str = ""
    version: int = 1
    content: str = ""


@dataclass
class OfficeJsCommand:
    """Message contract sent from Office.js add-in taskpane / WebSocket host."""

    document_id: str
    action: str
    app: str = OfficeApp.WORD.value
    content: str = ""
    base_etag: str = ""
    author: str = "hagibis-user"
    conflict_policy: str = ConflictPolicy.AUTO_MERGE_SECTIONS.value
    surface: str = EditSurface.WEB_OFFICE_JS.value
    item_id: str = ""
    drive_id: str = "me"
    title: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class OfficeGraphConfig:
    graph_base_url: str = os.environ.get("HGB_OFFICE_GRAPH_BASE_URL", "")
    bearer_token: Optional[str] = os.environ.get("HGB_OFFICE_GRAPH_TOKEN")
    drive_id: str = os.environ.get("HGB_OFFICE_DRIVE_ID", "me")
    timeout_s: float = 4.0
    force_offline: bool = False


def compute_incremental_diff(old_text: str, new_text: str) -> Tuple[int, int, str]:
    """Computes a compact deterministic line diff `(added, removed, unified_diff)`."""
    old_lines = old_text.splitlines()
    new_lines = new_text.splitlines()
    added = 0
    removed = 0
    chunks = []

    max_len = max(len(old_lines), len(new_lines))
    for i in range(max_len):
        o = old_lines[i] if i < len(old_lines) else None
        n = new_lines[i] if i < len(new_lines) else None
        if o == n:
            continue
        chunks.append(f"@@ line {i + 1} @@")
        if o is not None:
            removed += 1
            chunks.append(f"-{o}")
        if n is not None:
            added += 1
            chunks.append(f"+{n}")
    return added, removed, "\n".join(chunks)


def resolve_document_conflict(
    local_content: str,
    remote_content: str,
    policy: str = ConflictPolicy.AUTO_MERGE_SECTIONS.value,
) -> Tuple[str, str]:
    """Resolves diverged revisions according to configured conflict policy."""
    p = (policy or ConflictPolicy.AUTO_MERGE_SECTIONS.value).lower()
    if p in (ConflictPolicy.KEEP_LOCAL.value, ConflictPolicy.PREFER_LATEST.value):
        return local_content, "kept_local_revision"
    if p == ConflictPolicy.KEEP_REMOTE.value:
        return remote_content, "accepted_remote_revision"
    if local_content == remote_content:
        return local_content, "identical_content"

    merged = remote_content.splitlines()
    seen = set(merged)
    for line in local_content.splitlines():
        if line.strip() and line not in seen:
            merged.append(line)
            seen.add(line)
    return "\n".join(merged), "auto_merged_sections"


class OfficeGraphClient:
    """Microsoft Graph v1.0 & Office.js client with automatic 412 conflict reconciliation."""

    def __init__(self, config: Optional[OfficeGraphConfig] = None) -> None:
        from integrations.resilience import get_shared_circuit_breaker, get_shared_retry_policy

        self.config = config or OfficeGraphConfig()
        self._lock = threading.Lock()
        self._mirror: Dict[str, OfficeDocumentRef] = {}
        self.circuit_breaker = get_shared_circuit_breaker(
            "office365",
            failure_threshold=3,
            recovery_timeout_secs=15.0,
        )
        self.retry_policy = get_shared_retry_policy(
            "office365",
            max_attempts=3,
            base_delay_ms=50.0,
            max_delay_ms=5_000.0,
        )

    def set_force_offline(self, offline: bool) -> None:
        self.config.force_offline = bool(offline)

    def _validated_http_url(self, url: str) -> str:
        from integrations.resilience import validate_external_target_url_or_path

        ok, reason = validate_external_target_url_or_path(url, strict=True)
        if not ok:
            raise ValueError(f"Blocked unsafe Office Graph target URL ({reason}): {url}")
        lower = url.strip().lower()
        if not (lower.startswith("https://") or lower.startswith("http://")):
            raise ValueError(f"Unsupported Office Graph URL scheme: {url}")
        return url

    def _drive_prefix(self, drive_id: str) -> str:
        base = self.config.graph_base_url.rstrip("/")
        d = (drive_id or self.config.drive_id or "me").strip()
        return f"{base}/me/drive" if d == "me" else f"{base}/drives/{d}"

    def _auth_headers(self, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
        from integrations.enterprise_bus import get_default_token_manager

        headers = {"Accept": "application/json"}
        bundle = get_default_token_manager().resolve(
            "office365", explicit_bearer=self.config.bearer_token
        )
        if bundle.bearer_token:
            headers["Authorization"] = f"Bearer {bundle.bearer_token}"
        if extra:
            headers.update(extra)
        return headers

    def open_document(self, doc: OfficeDocumentRef) -> OfficeDocumentRef:
        if self.config.force_offline:
            raise GraphNetworkDropoutError("Office Graph client forced offline during open")

        if not self.config.graph_base_url.strip():
            with self._lock:
                existing = self._mirror.get(doc.document_id)
                if existing:
                    return existing
                if not doc.etag:
                    doc.etag = f'"{doc.document_id}-v{max(1, doc.version)}"'
                self._mirror[doc.document_id] = doc
                return doc

        item_id = doc.item_id or doc.document_id
        url = self._validated_http_url(f"{self._drive_prefix(doc.drive_id)}/items/{item_id}")
        req = urllib.request.Request(url, headers=self._auth_headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            if exc.code == 429 or exc.code >= 500:
                from integrations.erp_suite.resilience_guard import parse_retry_after_secs

                ra = parse_retry_after_secs(exc.headers.get("Retry-After") if exc.headers else None)
                raise GraphNetworkDropoutError(
                    f"Graph GET HTTP {exc.code}: {exc.reason}",
                    retry_after_secs=ra,
                    status_code=exc.code,
                ) from exc
            raise RuntimeError(f"Graph GET HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GraphNetworkDropoutError(f"Graph GET transport failure: {exc}") from exc

        doc.item_id = str(data.get("id", item_id))
        doc.etag = str(data.get("eTag", doc.etag))
        doc.title = str(data.get("name", doc.title or f"{doc.document_id}.docx"))
        doc.web_url = str(data.get("webUrl", doc.web_url))
        doc.version = int(data.get("version", max(1, doc.version)))
        if "content" in data and data["content"] is not None:
            doc.content = str(data["content"])

        with self._lock:
            self._mirror[doc.document_id] = doc
        return doc

    def save_document(self, cmd: OfficeJsCommand) -> Dict[str, Any]:
        if self.config.force_offline:
            raise GraphNetworkDropoutError("Office Graph client forced offline during save")

        if not self.config.graph_base_url.strip():
            return self._save_in_memory(cmd)

        item_id = cmd.item_id or cmd.document_id
        url = f"{self._drive_prefix(cmd.drive_id)}/items/{item_id}/content"
        try:
            return self._put_content(url, cmd, cmd.content, cmd.base_etag)
        except GraphConflictError as conflict:
            remote_content = self._get_remote_content(cmd.drive_id, item_id)
            merged, strategy = resolve_document_conflict(
                cmd.content, remote_content, cmd.conflict_policy
            )
            retried = self._put_content(url, cmd, merged, conflict.remote_etag)
            retried["conflict_detected"] = True
            retried["conflict_resolution"] = strategy
            return retried

    def _put_content(
        self, url: str, cmd: OfficeJsCommand, content: str, if_match: str
    ) -> Dict[str, Any]:
        url = self._validated_http_url(url)
        mime = _MIME_MAP.get(cmd.app, _MIME_MAP[OfficeApp.WORD.value])
        headers = self._auth_headers({"Content-Type": mime})
        if if_match:
            headers["If-Match"] = if_match
        req = urllib.request.Request(
            url, data=content.encode("utf-8"), headers=headers, method="PUT"
        )
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_s) as resp:
                resp_headers = dict(resp.headers.items())
                data = json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            remote_etag = exc.headers.get("ETag") or exc.headers.get("eTag") or ""
            if exc.code == 412:
                raise GraphConflictError(cmd.document_id, if_match, remote_etag) from exc
            if exc.code == 429 or exc.code >= 500:
                from integrations.erp_suite.resilience_guard import parse_retry_after_secs

                ra = parse_retry_after_secs(exc.headers.get("Retry-After") if exc.headers else None)
                raise GraphNetworkDropoutError(
                    f"Graph PUT HTTP {exc.code}: {exc.reason}",
                    retry_after_secs=ra,
                    status_code=exc.code,
                ) from exc
            raise RuntimeError(f"Graph PUT HTTP {exc.code}: {exc.read().decode('utf-8', 'replace')}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise GraphNetworkDropoutError(f"Graph PUT transport failure: {exc}") from exc

        etag = str(data.get("eTag") or resp_headers.get("ETag") or "")
        if not etag:
            digest = hashlib.blake2b(content.encode("utf-8"), digest_size=6).hexdigest()
            etag = f'"v1-{digest}"'
        version = int(data.get("version", 1))
        return {
            "etag": etag,
            "version": version,
            "content": content,
            "web_url": str(data.get("webUrl", "")),
            "conflict_detected": False,
            "conflict_resolution": "clean_commit",
        }

    def _get_remote_content(self, drive_id: str, item_id: str) -> str:
        url = self._validated_http_url(f"{self._drive_prefix(drive_id)}/items/{item_id}/content")
        req = urllib.request.Request(url, headers=self._auth_headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_s) as resp:
                return resp.read().decode("utf-8")
        except Exception as exc:  # noqa: BLE001
            raise GraphNetworkDropoutError(f"Failed fetching remote content: {exc}") from exc

    def _save_in_memory(self, cmd: OfficeJsCommand) -> Dict[str, Any]:
        with self._lock:
            existing = self._mirror.get(cmd.document_id)
            if existing and cmd.base_etag and existing.etag and cmd.base_etag != existing.etag:
                content, strategy = resolve_document_conflict(
                    cmd.content, existing.content, cmd.conflict_policy
                )
                conflict = True
                version = existing.version + 1
            elif existing:
                content, strategy, conflict = cmd.content, "clean_commit", False
                version = existing.version + 1
            else:
                content, strategy, conflict, version = cmd.content, "created", False, 1

            digest = hashlib.blake2b(content.encode("utf-8"), digest_size=6).hexdigest()
            etag = f'"v{version}-{digest}"'
            self._mirror[cmd.document_id] = OfficeDocumentRef(
                document_id=cmd.document_id,
                title=cmd.title or f"{cmd.document_id}.docx",
                app=cmd.app,
                drive_id=cmd.drive_id,
                item_id=cmd.item_id or cmd.document_id,
                web_url=f"https://onedrive.live.com/edit.aspx?doc={cmd.document_id}",
                etag=etag,
                version=version,
                content=content,
            )
            return {
                "etag": etag,
                "version": version,
                "content": content,
                "web_url": self._mirror[cmd.document_id].web_url,
                "conflict_detected": conflict,
                "conflict_resolution": strategy,
            }
