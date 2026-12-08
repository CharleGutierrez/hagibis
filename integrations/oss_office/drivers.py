#!/usr/bin/env python3
"""Top 10 Open Source Office Productivity Drivers across 3 Unified Categories.

Categories:
1. Headless CLI / UNO (`headless_cli_uno`): LibreOffice, Calligra, Pandoc
2. Web / Wasm Containers (`web_wasm_container`): OnlyOffice, Collabora/Nextcloud, CryptPad, Etherpad, EtherCalc
3. Structured JSON / Markdown (`structured_json_markdown`): Joplin, Logseq
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.security_sandbox_guard import (  # noqa: E402
    run_confined_subprocess,
    validate_untrusted_payload,
)


class DriverCategory(str, Enum):
    HEADLESS_CLI_UNO = "headless_cli_uno"
    WEB_WASM_CONTAINER = "web_wasm_container"
    STRUCTURED_JSON_MARKDOWN = "structured_json_markdown"


@dataclass(frozen=True)
class OssDriverSpec:
    software_id: str
    display_name: str
    category: DriverCategory
    cli_or_endpoint: str
    default_format: str
    supported_formats: Tuple[str, ...]
    requires_microvm_sandbox: bool


TOP_10_OSS_SOFTWARES: Dict[str, OssDriverSpec] = {
    "libreoffice": OssDriverSpec(
        "libreoffice", "LibreOffice", DriverCategory.HEADLESS_CLI_UNO,
        "cli://soffice", "odt", ("odt", "ods", "odp", "docx", "xlsx", "csv", "html"), True,
    ),
    "calligra": OssDriverSpec(
        "calligra", "Calligra Suite", DriverCategory.HEADLESS_CLI_UNO,
        "cli://calligraconverter", "odt", ("odt", "ods", "odp", "html"), True,
    ),
    "pandoc": OssDriverSpec(
        "pandoc", "Pandoc", DriverCategory.HEADLESS_CLI_UNO,
        "cli://pandoc", "markdown", ("markdown", "docx", "html", "latex", "json_blocks"), True,
    ),
    "onlyoffice": OssDriverSpec(
        "onlyoffice", "ONLYOFFICE", DriverCategory.WEB_WASM_CONTAINER,
        "onlyoffice-docserver://wopi/jwt", "docx", ("docx", "xlsx", "pptx", "csv"), False,
    ),
    "collabora_nextcloud": OssDriverSpec(
        "collabora_nextcloud", "Collabora Online / Nextcloud Office", DriverCategory.WEB_WASM_CONTAINER,
        "collabora-wopi://coolwsd/loleaflet", "docx", ("odt", "ods", "docx", "xlsx"), False,
    ),
    "cryptpad": OssDriverSpec(
        "cryptpad", "CryptPad", DriverCategory.WEB_WASM_CONTAINER,
        "cryptpad-e2ee://chainpad/jsonpad", "json_blocks", ("json_blocks", "markdown", "csv"), False,
    ),
    "etherpad": OssDriverSpec(
        "etherpad", "Etherpad", DriverCategory.WEB_WASM_CONTAINER,
        "etherpad-http://api/1.2.15", "html", ("html", "markdown"), False,
    ),
    "ethercalc": OssDriverSpec(
        "ethercalc", "EtherCalc", DriverCategory.WEB_WASM_CONTAINER,
        "ethercalc-rest://_/csv-socialcalc", "socialcalc", ("socialcalc", "csv", "json_blocks"), False,
    ),
    "joplin": OssDriverSpec(
        "joplin", "Joplin", DriverCategory.STRUCTURED_JSON_MARKDOWN,
        "joplin-sqlite://webclipper/41184", "markdown", ("markdown", "json_blocks", "csv"), False,
    ),
    "logseq": OssDriverSpec(
        "logseq", "Logseq", DriverCategory.STRUCTURED_JSON_MARKDOWN,
        "logseq-graph://outliner/blocks", "markdown", ("markdown", "json_blocks", "csv"), False,
    ),
}


@dataclass
class OssDocument:
    document_id: str
    software: str
    category: str
    source_format: str
    title: str
    markdown_body: str
    sections: List[str]
    tabular_rows: List[List[str]]
    metadata: Dict[str, str] = field(default_factory=dict)
    sandbox_tier: str = "inline"
    blake3_digest: str = ""


def _strip_xml_tags(xml: str) -> str:
    cleaned = re.sub(r"<[^>]+>", " ", xml)
    return " ".join(cleaned.split())


def _parse_cell_coord(coord: str) -> Optional[Tuple[int, int]]:
    m = re.match(r"^([A-Za-z]+)(\d+)$", coord.strip())
    if not m:
        return None
    col_str, row_str = m.group(1).upper(), m.group(2)
    row_num = int(row_str)
    if row_num <= 0:
        return None
    col = 0
    for ch in col_str:
        col = col * 26 + (ord(ch) - ord("A") + 1)
    return col - 1, row_num - 1


def _parse_tabular_text(text: str) -> List[List[str]]:
    grid: Dict[Tuple[int, int], str] = {}
    csv_rows: List[List[str]] = []
    is_socialcalc = False
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("cell:"):
            is_socialcalc = True
            parts = s[5:].split(":", 2)
            if len(parts) >= 3:
                rc = _parse_cell_coord(parts[0])
                if rc is not None:
                    grid[rc[1], rc[0]] = parts[2]
        elif not is_socialcalc and "," in s:
            csv_rows.append([c.strip().strip('"') for c in s.split(",")])
    if is_socialcalc and grid:
        max_r = max(r for r, _ in grid)
        max_c = max(c for _, c in grid)
        return [[grid.get((r, c), "") for c in range(max_c + 1)] for r in range(max_r + 1)]
    return csv_rows


def _digest_bytes(raw: bytes) -> str:
    return hashlib.blake2b(raw, digest_size=32).hexdigest()


class BaseOssDriver:
    """Shared base enforcing consistent loading, exporting, and telemetry fields."""

    def __init__(self, spec: OssDriverSpec, repo_root: Optional[Path] = None) -> None:
        self.spec = spec
        self.repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[2]

    def _validate_untrusted_bytes(self, raw_bytes: bytes, max_bytes: int = 16 * 1024 * 1024) -> Dict[str, Any]:
        return validate_untrusted_payload(
            self.spec.software_id,
            raw_bytes,
            allowed_url="http://localhost:8085",
            allow_private_loopback=True,
            max_bytes=max_bytes,
        )

    def load(
        self,
        document_id: str,
        filename: str,
        raw_bytes: bytes,
        source_format: Optional[str] = None,
        metadata: Optional[Dict[str, str]] = None,
        sandbox_probe: bool = False,
    ) -> OssDocument:
        raise NotImplementedError

    def export(self, doc: OssDocument, target_format: str) -> bytes:
        fmt = (target_format or "markdown").lower()
        if fmt == "markdown":
            return doc.markdown_body.encode("utf-8")
        if fmt == "html":
            body = "\n".join(f"<section><p>{s}</p></section>" for s in doc.sections)
            return f"<!doctype html><html><body><h1>{doc.title}</h1>\n{body}\n</body></html>".encode("utf-8")
        if fmt == "csv":
            if doc.tabular_rows:
                return "\n".join(",".join(r) for r in doc.tabular_rows).encode("utf-8")
            return "\n".join(f'{i + 1},"{s}"' for i, s in enumerate(doc.sections)).encode("utf-8")
        if fmt == "socialcalc":
            lines = ["version:1.5"]
            for r_idx, row in enumerate(doc.tabular_rows):
                for c_idx, val in enumerate(row):
                    col_ch = chr(ord("A") + min(c_idx, 25))
                    lines.append(f"cell:{col_ch}{r_idx + 1}:t:{val}")
            return "\n".join(lines).encode("utf-8")
        return json.dumps(doc.__dict__, indent=2).encode("utf-8")


class HeadlessCliUnoDriver(BaseOssDriver):
    """Unified Headless CLI/UNO driver for LibreOffice, Calligra, and Pandoc."""

    def run_microvm_status_probe(self) -> Dict[str, Any]:
        script = self.repo_root / "scripts" / "microvm-orchestrator.sh"
        proc = run_confined_subprocess(
            ["bash", str(script), "status"],
            timeout=10.0,
            enforce_seccomp=False,
        )
        return {
            "returncode": proc.returncode,
            "tier": "firecracker_microvm_or_landlock_cow",
            "stdout_head": "\n".join(proc.stdout.splitlines()[:8]),
        }

    def load(
        self,
        document_id: str,
        filename: str,
        raw_bytes: bytes,
        source_format: Optional[str] = None,
        metadata: Optional[Dict[str, str]] = None,
        sandbox_probe: bool = False,
    ) -> OssDocument:
        meta = dict(metadata or {})
        meta["driver_endpoint"] = self.spec.cli_or_endpoint
        guard_rep = self._validate_untrusted_bytes(raw_bytes)
        meta["sandbox_validation_tier"] = str(guard_rep.get("sandbox_tier", "python_wit_parity_sandbox"))
        sandbox_tier = "landlock_cow_jail"
        if sandbox_probe:
            probe = self.run_microvm_status_probe()
            meta["microvm_probe_rc"] = str(probe["returncode"])
            sandbox_tier = probe["tier"]

        text = raw_bytes.decode("utf-8", errors="replace")
        fmt = source_format or self.spec.default_format
        cleaned = _strip_xml_tags(text) if text.lstrip().startswith("<") and fmt != "html" else text
        rows = _parse_tabular_text(cleaned)
        sections = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]
        return OssDocument(
            document_id=document_id,
            software=self.spec.software_id,
            category=self.spec.category.value,
            source_format=fmt,
            title=filename,
            markdown_body="\n\n".join(sections) if sections else cleaned,
            sections=sections,
            tabular_rows=rows,
            metadata=meta,
            sandbox_tier=sandbox_tier,
            blake3_digest=_digest_bytes(raw_bytes),
        )


class WebWasmContainerDriver(BaseOssDriver):
    """Unified Web/Wasm Container driver for OnlyOffice, Collabora, CryptPad, Etherpad, EtherCalc."""

    def load(
        self,
        document_id: str,
        filename: str,
        raw_bytes: bytes,
        source_format: Optional[str] = None,
        metadata: Optional[Dict[str, str]] = None,
        sandbox_probe: bool = False,
    ) -> OssDocument:
        meta = dict(metadata or {})
        meta["container_protocol"] = self.spec.cli_or_endpoint
        guard_rep = self._validate_untrusted_bytes(raw_bytes)
        meta["sandbox_validation_tier"] = str(guard_rep.get("sandbox_tier", "wasmtime_component_sandbox"))
        text = raw_bytes.decode("utf-8", errors="replace")
        fmt = source_format or self.spec.default_format

        sections: List[str] = []
        rows: List[List[str]] = []
        try:
            obj = json.loads(text)
        except json.JSONDecodeError:
            obj = None

        if isinstance(obj, dict):
            if isinstance(obj.get("sections"), list):
                sections = [str(s) for s in obj["sections"]]
            elif isinstance(obj.get("content"), str):
                sections = [obj["content"]]
            if isinstance(obj.get("rows"), list):
                rows = [[str(c) for c in r] for r in obj["rows"] if isinstance(r, list)]
            if not sections and text.strip():
                sections = [text.strip()]
        else:
            rows = _parse_tabular_text(text)
            cleaned = _strip_xml_tags(text) if text.lstrip().startswith("<") else text
            sections = [ln.strip() for ln in cleaned.splitlines() if ln.strip()]

        return OssDocument(
            document_id=document_id,
            software=self.spec.software_id,
            category=self.spec.category.value,
            source_format=fmt,
            title=filename,
            markdown_body="\n\n".join(sections),
            sections=sections,
            tabular_rows=rows,
            metadata=meta,
            sandbox_tier="wasmtime_component_sandbox",
            blake3_digest=_digest_bytes(raw_bytes),
        )


class StructuredJsonMarkdownDriver(BaseOssDriver):
    """Unified Structured JSON/Markdown adapter for Joplin and Logseq."""

    def load(
        self,
        document_id: str,
        filename: str,
        raw_bytes: bytes,
        source_format: Optional[str] = None,
        metadata: Optional[Dict[str, str]] = None,
        sandbox_probe: bool = False,
    ) -> OssDocument:
        meta = dict(metadata or {})
        meta["adapter_protocol"] = self.spec.cli_or_endpoint
        guard_rep = self._validate_untrusted_bytes(raw_bytes)
        meta["sandbox_validation_tier"] = str(guard_rep.get("sandbox_tier", "zero_copy_ast_inline"))
        text = raw_bytes.decode("utf-8", errors="replace")

        sections: List[str] = []
        rows: List[List[str]] = []
        in_fm = False
        for idx, line in enumerate(text.splitlines()):
            s = line.strip()
            if idx == 0 and s == "---":
                in_fm = True
                continue
            if in_fm:
                if s == "---":
                    in_fm = False
                    continue
                if ":" in s:
                    k, v = s.split(":", 1)
                    meta[k.strip()] = v.strip()
                continue
            if "::" in s:
                k, v = s.split("::", 1)
                meta[k.strip()] = v.strip()
            elif s:
                clean = s.lstrip("- ").strip()
                sections.append(clean)
                rows.append([self.spec.software_id, f"block_{len(sections)}", clean])

        title = meta.get("title") or filename
        return OssDocument(
            document_id=document_id,
            software=self.spec.software_id,
            category=self.spec.category.value,
            source_format=source_format or "markdown",
            title=title,
            markdown_body="\n".join(sections),
            sections=sections,
            tabular_rows=rows,
            metadata=meta,
            sandbox_tier="zero_copy_ast_inline",
            blake3_digest=_digest_bytes(raw_bytes),
        )


class OssOfficeRegistry:
    """Factory & catalog registering all Top 10 Open Source Office Productivity Softwares."""

    def __init__(self, repo_root: Optional[Path] = None) -> None:
        self.repo_root = Path(repo_root) if repo_root else Path(__file__).resolve().parents[2]
        self._drivers: Dict[str, BaseOssDriver] = {}
        cls_map = {
            DriverCategory.HEADLESS_CLI_UNO: HeadlessCliUnoDriver,
            DriverCategory.WEB_WASM_CONTAINER: WebWasmContainerDriver,
            DriverCategory.STRUCTURED_JSON_MARKDOWN: StructuredJsonMarkdownDriver,
        }
        for sw_id, spec in TOP_10_OSS_SOFTWARES.items():
            self._drivers[sw_id] = cls_map[spec.category](spec, repo_root=self.repo_root)

    def driver(self, software_id: str) -> BaseOssDriver:
        key = (software_id or "").strip().lower()
        if key not in self._drivers:
            raise KeyError(f"Unsupported OSS Office software '{software_id}'")
        return self._drivers[key]

    def catalog(self) -> List[OssDriverSpec]:
        return [self._drivers[k].spec for k in TOP_10_OSS_SOFTWARES]
