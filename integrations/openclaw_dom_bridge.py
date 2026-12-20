#!/usr/bin/env python3
"""OpenClaw-Style Headless Browser & DOM Automation MCP Bridge.

Extracts structured DOM snapshots safely under `security_sandbox_guard.py` SSRF checks,
encodes DOM feature tensors into zero-copy `HGBF` FlatBuffers validated directly via
`libhgb_mojo_arrow_ipc.so` (`hgb_mojo_flatbuf_validate_bounded`), and exposes MCP tool
schemas compatible with `integrations/external_skill_mcp_bridge.py`.
"""

from __future__ import annotations

import ctypes
import hashlib
import re
import struct
import sys
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.security_sandbox_guard import (  # noqa: E402
    SandboxSecurityError,
    validate_outbound_url,
)


class _DomSummaryParser(HTMLParser):
    def __init__(self, max_elements: int = 256) -> None:
        super().__init__(convert_charrefs=True)
        self.max_elements = max_elements
        self.in_title = False
        self.title_parts: List[str] = []
        self._active_tag: Optional[str] = None
        self._active_attrs: Dict[str, str] = {}
        self._active_text: List[str] = []
        self.elements: List[Dict[str, Any]] = []

    def handle_starttag(self, tag: str, attrs: List[tuple[str, Optional[str]]]) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = True
        elif t in ("h1", "h2", "button", "a", "input") and len(self.elements) < self.max_elements:
            self._active_tag = t
            self._active_attrs = {k.lower(): (v or "") for k, v in attrs}
            self._active_text = []

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if t == "title":
            self.in_title = False
        elif self._active_tag == t:
            self.elements.append(
                {
                    "tag": t,
                    "id": self._active_attrs.get("id") or None,
                    "href": self._active_attrs.get("href") or None,
                    "text": " ".join("".join(self._active_text).split())[:256],
                }
            )
            self._active_tag = None
            self._active_attrs = {}
            self._active_text = []

    def handle_data(self, data: str) -> None:
        if self.in_title:
            self.title_parts.append(data)
        if self._active_tag is not None:
            self._active_text.append(data)


@dataclass
class OpenClawDomEnvelope:
    url: str
    title: str
    elements: List[Dict[str, Any]]
    flatbuf_bytes: bytes
    flatbuf_verified_by_mojo: bool
    flatbuf_elem_count: int
    payload_sha256: str
    captured_at_ms: int = field(default_factory=lambda: int(time.time() * 1000))


def encode_dom_hgbf_flatbuf(features: Sequence[float]) -> bytes:
    """Encodes float32 DOM features into canonical `HGBF` FlatBuffer format."""
    vals = [float(x) for x in features]
    header = struct.pack("<I4s", 16, b"HGBF")
    vtable = struct.pack("<HHHH", 6, 8, 4, 0)
    table = struct.pack("<iI", 8, 4)
    vec = struct.pack("<I", len(vals)) + struct.pack(f"<{len(vals)}f", *vals)
    return header + vtable + table + vec


class OpenClawDomAutomationBridge:
    """SSRF-guarded DOM parser streaming zero-copy `HGBF` FlatBuffers to Mojo IPC."""

    def __init__(self, mojo_arrow_lib_path: Optional[Path] = None) -> None:
        self._lib: Optional[ctypes.CDLL] = None
        lib_path = mojo_arrow_lib_path or (Path.home() / ".local" / "lib" / "libhgb_mojo_arrow_ipc.so")
        if lib_path.is_file():
            try:
                lib = ctypes.CDLL(str(lib_path))
                if hasattr(lib, "hgb_mojo_flatbuf_validate_bounded"):
                    lib.hgb_mojo_flatbuf_validate_bounded.argtypes = [
                        ctypes.c_void_p, ctypes.c_int64, ctypes.c_int32, ctypes.c_int32,
                        ctypes.POINTER(ctypes.c_int32),
                    ]
                    lib.hgb_mojo_flatbuf_validate_bounded.restype = ctypes.c_int32
                    self._lib = lib
            except OSError:
                self._lib = None

    def extract_and_stream_flatbuf(self, url: str, html: str) -> OpenClawDomEnvelope:
        lower = url.strip().lower()
        if not (lower.startswith("https://") or lower.startswith("http://")):
            raise SandboxSecurityError(f"Blocked unsafe browser URI scheme: {url!r}")
        validate_outbound_url(url)

        parser = _DomSummaryParser()
        parser.feed(html)
        title = " ".join("".join(parser.title_parts).split())[:256]

        links = sum(1 for e in parser.elements if e["tag"] == "a")
        buttons = sum(1 for e in parser.elements if e["tag"] == "button")
        headings = sum(1 for e in parser.elements if e["tag"] in ("h1", "h2"))
        text_len = sum(len(e["text"]) for e in parser.elements)
        features = [
            float(len(parser.elements)),
            float(links),
            float(buttons),
            float(headings),
            min(100.0, float(text_len) / 1024.0),
            float(len(title)),
            float(len(re.findall(r"<form\b", html, flags=re.IGNORECASE))),
            1.0,
        ]
        fb_bytes = encode_dom_hgbf_flatbuf(features)
        verified = False
        elem_cnt = len(features)
        if self._lib is not None:
            cbuf = ctypes.create_string_buffer(fb_bytes)
            out_cnt = ctypes.c_int32(0)
            rc = self._lib.hgb_mojo_flatbuf_validate_bounded(
                ctypes.addressof(cbuf), len(fb_bytes), 1, 1024, ctypes.byref(out_cnt)
            )
            verified = rc == 0
            if verified:
                elem_cnt = int(out_cnt.value)

        return OpenClawDomEnvelope(
            url=url,
            title=title,
            elements=parser.elements,
            flatbuf_bytes=fb_bytes,
            flatbuf_verified_by_mojo=verified,
            flatbuf_elem_count=elem_cnt,
            payload_sha256=hashlib.sha256(html.encode("utf-8", errors="replace")).hexdigest(),
        )

    @staticmethod
    def mcp_tool_schemas() -> List[Dict[str, Any]]:
        """Returns MCP tool definitions registered alongside `external_skill_mcp_bridge.py`."""
        return [
            {
                "name": "openclaw_dom_extract",
                "description": "Parse HTML DOM under SSRF guard and emit a Mojo-verified HGBF FlatBuffer envelope.",
                "inputSchema": {
                    "type": "object",
                    "required": ["url", "html"],
                    "properties": {
                        "url": {"type": "string"},
                        "html": {"type": "string"},
                    },
                },
            }
        ]
