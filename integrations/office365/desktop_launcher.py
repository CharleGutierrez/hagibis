#!/usr/bin/env python3
"""Microsoft Office Desktop URI Protocol Handler & Handoff Launcher.

Supports `ms-word:ofe|u|...`, `ms-excel:ofe|u|...`, and `ms-powerpoint:ofe|u|...`
URIs across local `file://` files and OneDrive/SharePoint HTTPS URLs, optionally
delegating dispatch to `hgb-daemon` (`/api/v1/office365/desktop-launch`).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import quote, unquote

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.security_sandbox_guard import (  # noqa: E402
    confined_env,
    validate_outbound_url,
)

_FORBIDDEN_CHARS = ("\x00", "\r", "\n", ";", "`", "$", "|", "&")

_APP_SCHEMES: Dict[str, str] = {
    "word": "ms-word",
    "docx": "ms-word",
    "doc": "ms-word",
    "ms-word": "ms-word",
    "excel": "ms-excel",
    "xlsx": "ms-excel",
    "csv": "ms-excel",
    "ms-excel": "ms-excel",
    "powerpoint": "ms-powerpoint",
    "ppt": "ms-powerpoint",
    "pptx": "ms-powerpoint",
    "ms-powerpoint": "ms-powerpoint",
}

_SCHEME_TO_APP: Dict[str, str] = {
    "ms-word": "word",
    "ms-excel": "excel",
    "ms-powerpoint": "powerpoint",
}

_VALID_MODES: Dict[str, str] = {
    "edit": "ofe",
    "ofe": "ofe",
    "edit_ofe": "ofe",
    "view": "ofv",
    "ofv": "ofv",
    "view_ofv": "ofv",
    "template": "nft",
    "nft": "nft",
    "template_nft": "nft",
}


def resolve_office_scheme(app_or_ext: str) -> str:
    """Resolves application name or file extension into an Office URI scheme."""
    clean = (app_or_ext or "").strip().lower()
    if clean in _APP_SCHEMES:
        return _APP_SCHEMES[clean]
    ext = clean.rsplit(".", 1)[-1] if "." in clean else clean
    if ext in _APP_SCHEMES:
        return _APP_SCHEMES[ext]
    raise ValueError(f"Unsupported Microsoft Office app or extension '{app_or_ext}'")


def normalize_office_target(raw_target: str) -> str:
    """Validates and normalizes HTTP/HTTPS or local file targets for Office handoffs."""
    trimmed = (raw_target or "").strip()
    if not trimmed:
        raise ValueError("Target URI or local path cannot be empty")
    if any(ch in trimmed for ch in _FORBIDDEN_CHARS):
        raise ValueError("Target contains forbidden shell or control characters")
    if ".." in trimmed:
        raise ValueError("Path traversal segment '..' is forbidden")

    if trimmed.startswith(("https://", "http://")):
        validate_outbound_url(trimmed, allow_private_loopback=True)
        return trimmed
    if trimmed.startswith("file://"):
        rest = trimmed[len("file://") :]
        if not rest.startswith("/"):
            raise ValueError("file:// URI must specify an absolute path")
        return trimmed

    p = Path(trimmed)
    if not p.is_absolute():
        raise ValueError(f"Local target path must be absolute, got '{trimmed}'")
    return f"file://{p}"


def build_office_protocol_uri(
    app: str,
    target_uri_or_path: str,
    mode: str = "ofe",
) -> str:
    """Builds `ms-word:ofe|u|...`, `ms-excel:ofe|u|...`, or `ms-powerpoint:...` URI."""
    scheme = resolve_office_scheme(app)
    cmd = _VALID_MODES.get((mode or "ofe").strip().lower())
    if not cmd:
        raise ValueError(f"Unsupported Office open mode '{mode}'")
    normalized = normalize_office_target(target_uri_or_path)
    encoded = quote(normalized, safe=":/?=&+@~-._")
    return f"{scheme}:{cmd}|u|{encoded}"


def parse_office_protocol_uri(uri: str) -> Tuple[str, str, str]:
    """Parses `(app, command_mode, target)` from an Office desktop protocol URI."""
    clean = (uri or "").strip()
    if ":" not in clean:
        raise ValueError("Missing Office scheme ':' delimiter")
    scheme, rest = clean.split(":", 1)
    app = _SCHEME_TO_APP.get(scheme.lower())
    if not app:
        raise ValueError(f"Unsupported Office URI scheme '{scheme}'")
    if "|u|" not in rest:
        raise ValueError("Missing '|u|' URI payload delimiter")
    mode, encoded_target = rest.split("|u|", 1)
    cmd = _VALID_MODES.get(mode.lower())
    if not cmd or not encoded_target:
        raise ValueError(f"Malformed Office protocol URI '{uri}'")
    return app, cmd, unquote(encoded_target)


@dataclass
class DesktopLaunchReceipt:
    document_id: str
    app: str
    protocol_uri: str
    launched: bool
    pid: int
    via: str
    diagnostic: str


class DesktopProtocolLauncher:
    """Safely builds and launches Office Desktop URIs directly or via `hgbd`."""

    def __init__(self, hgbd_base_url: Optional[str] = None, opener_bin: Optional[str] = None) -> None:
        if hgbd_base_url:
            validate_outbound_url(hgbd_base_url, allow_private_loopback=True)
        self.hgbd_base_url = hgbd_base_url.rstrip("/") if hgbd_base_url else None
        if opener_bin:
            self.opener_bin = opener_bin
        elif sys.platform == "darwin":
            self.opener_bin = "open"
        elif os.name == "nt":
            self.opener_bin = "cmd"
        else:
            self.opener_bin = "xdg-open"

    def launch(
        self,
        document_id: str,
        app: str,
        target_uri_or_path: str,
        mode: str = "ofe",
        dry_run: bool = True,
        via_daemon: bool = False,
    ) -> DesktopLaunchReceipt:
        uri = build_office_protocol_uri(app=app, target_uri_or_path=target_uri_or_path, mode=mode)
        normalized_app, cmd_mode, _ = parse_office_protocol_uri(uri)

        if via_daemon and self.hgbd_base_url:
            from integrations.resilience import validate_external_target_url_or_path

            daemon_url = f"{self.hgbd_base_url.rstrip('/')}/api/v1/office365/desktop-launch"
            ok, reason = validate_external_target_url_or_path(daemon_url, strict=True)
            if not ok or not (daemon_url.lower().startswith("http://") or daemon_url.lower().startswith("https://")):
                raise ValueError(f"Blocked unsafe hgbd URL ({reason}): {daemon_url}")
            mode_enum = {
                "ofe": "edit_ofe",
                "ofv": "view_ofv",
                "nft": "template_nft",
            }[cmd_mode]
            body = json.dumps(
                {
                    "document_id": document_id,
                    "app": normalized_app,
                    "target_uri_or_path": target_uri_or_path,
                    "mode": mode_enum,
                    "dry_run": dry_run,
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                daemon_url,
                data=body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0) as resp:
                data: Dict[str, Any] = json.loads(resp.read().decode("utf-8"))
            receipt_data = data.get("receipt", data)
            return DesktopLaunchReceipt(
                document_id=str(receipt_data.get("document_id", document_id)),
                app=str(receipt_data.get("app", normalized_app)),
                protocol_uri=str(receipt_data.get("protocol_uri", uri)),
                launched=bool(receipt_data.get("launched", False)),
                pid=int(receipt_data.get("pid", 0)),
                via="hgbd",
                diagnostic=str(receipt_data.get("diagnostic", "delegated to hgbd")),
            )

        if dry_run:
            return DesktopLaunchReceipt(
                document_id=document_id,
                app=normalized_app,
                protocol_uri=uri,
                launched=False,
                pid=0,
                via="local_dry_run",
                diagnostic="dry_run URI validated",
            )

        args = ["/C", "start", "", uri] if os.name == "nt" else [uri]
        proc = subprocess.Popen(
            [self.opener_bin, *args],
            env=confined_env(enforce_seccomp=False),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return DesktopLaunchReceipt(
            document_id=document_id,
            app=normalized_app,
            protocol_uri=uri,
            launched=True,
            pid=proc.pid,
            via=self.opener_bin,
            diagnostic=f"launched via {self.opener_bin}",
        )
