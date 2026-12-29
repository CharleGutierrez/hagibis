#!/usr/bin/env python3
"""Pure Python 3.12 stdlib validator & deterministic .xpi packager for the Hagibis Firefox MV3 Extension."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bridge import EXTENSION_ID, assert_posix_storage  # noqa: E402

DEFAULT_EXT_DIR = _REPO_ROOT / "bridge" / "extension"
DEFAULT_OUT_DIR = Path("/var/tmp/hagibis-builds/firefox-extension")
_SKIP_NAMES = frozenset({".DS_Store", "__pycache__", "Thumbs.db"})
_SKIP_SUFFIXES = frozenset({".pyc", ".pyo", ".tmp"})
_FIXED_ZIP_DATE = (2026, 1, 1, 0, 0, 0)


def _collect_manifest_refs(manifest: Dict[str, Any]) -> List[str]:
    refs: List[str] = []
    bg = manifest.get("background") or {}
    refs.extend(str(p) for p in (bg.get("scripts") or []))

    for cs in manifest.get("content_scripts") or []:
        refs.extend(str(p) for p in (cs.get("js") or []))
        refs.extend(str(p) for p in (cs.get("css") or []))

    action = manifest.get("action") or {}
    if action.get("default_popup"):
        refs.append(str(action["default_popup"]))
    for icon_path in (action.get("default_icon") or {}).values():
        refs.append(str(icon_path))

    sidebar = manifest.get("sidebar_action") or {}
    if sidebar.get("default_panel"):
        refs.append(str(sidebar["default_panel"]))
    for icon_path in (sidebar.get("default_icon") or {}).values():
        refs.append(str(icon_path))

    options = manifest.get("options_ui") or {}
    if options.get("page"):
        refs.append(str(options["page"]))

    if manifest.get("devtools_page"):
        refs.append(str(manifest["devtools_page"]))

    for icon_path in (manifest.get("icons") or {}).values():
        refs.append(str(icon_path))

    return sorted(set(refs))


def validate_extension_dir(ext_dir: Path = DEFAULT_EXT_DIR) -> Dict[str, Any]:
    """Validates MV3 manifest, referenced assets, and JS syntax (if node is available)."""
    manifest_path = ext_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing manifest.json at {manifest_path}")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("manifest_version") != 3:
        raise ValueError(f"Expected manifest_version=3, got {manifest.get('manifest_version')!r}")

    gecko = (manifest.get("browser_specific_settings") or {}).get("gecko") or {}
    ext_id = str(gecko.get("id", ""))
    if ext_id != EXTENSION_ID:
        raise ValueError(f"Expected gecko.id={EXTENSION_ID!r}, got {ext_id!r}")

    perms = list(manifest.get("permissions") or [])
    if "debugger" in perms:
        raise ValueError("Chrome-only 'debugger' permission is not supported in Firefox MV3")

    missing = [ref for ref in _collect_manifest_refs(manifest) if not (ext_dir / ref).is_file()]
    if missing:
        raise FileNotFoundError(f"Manifest references missing files: {missing}")

    js_files = sorted(p for p in ext_dir.rglob("*.js") if p.is_file())
    node_bin = shutil.which("node")
    js_checked = 0
    if node_bin and js_files:
        proc = subprocess.run(
            [node_bin, "--check", *(str(p) for p in js_files)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"node --check failed:\n{proc.stderr}")
        js_checked = len(js_files)

    return {
        "ok": True,
        "version": str(manifest.get("version", "0.0.0")),
        "extension_id": ext_id,
        "permissions": perms,
        "manifest_refs_count": len(_collect_manifest_refs(manifest)),
        "js_checked": js_checked,
    }


def _iter_extension_files(ext_dir: Path) -> List[Path]:
    files: List[Path] = []
    for p in ext_dir.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(ext_dir)
        if any(part in _SKIP_NAMES for part in rel.parts):
            continue
        if p.suffix.lower() in _SKIP_SUFFIXES:
            continue
        files.append(p)
    files.sort(key=lambda item: item.relative_to(ext_dir).as_posix())
    return files


def build_xpi(
    ext_dir: Path = DEFAULT_EXT_DIR,
    *,
    output_path: Optional[Path] = None,
    install_copy: bool = True,
) -> Dict[str, Any]:
    """Builds a deterministic unsigned .xpi archive from `ext_dir`."""
    info = validate_extension_dir(ext_dir)
    version = info["version"]
    out = output_path or (DEFAULT_OUT_DIR / f"hagibis-firefox-bridge-{version}.xpi")
    out.parent.mkdir(parents=True, exist_ok=True)

    files = _iter_extension_files(ext_dir)
    tmp_out = out.with_suffix(".xpi.tmp")
    with zipfile.ZipFile(tmp_out, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for fpath in files:
            arcname = fpath.relative_to(ext_dir).as_posix()
            zinfo = zipfile.ZipInfo(filename=arcname, date_time=_FIXED_ZIP_DATE)
            zinfo.compress_type = zipfile.ZIP_DEFLATED
            zinfo.external_attr = 0o644 << 16
            zf.writestr(zinfo, fpath.read_bytes())
    os.replace(tmp_out, out)

    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    installed_path: Optional[str] = None
    synced_profile_xpis: List[str] = []
    if install_copy:
        inst_dir = Path.home() / ".hgb" / "extensions"
        assert_posix_storage(inst_dir, "Firefox extension XPI directory")
        inst_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(inst_dir, 0o700)
        dest = inst_dir / "hagibis-firefox-bridge.xpi"
        shutil.copy2(out, dest)
        os.chmod(dest, 0o644)
        installed_path = str(dest)

        # Keep any already-installed Firefox profile copies in sync so restarts never load stale XPIs.
        for base in (Path.home() / ".config" / "mozilla" / "firefox", Path.home() / ".mozilla" / "firefox"):
            if not base.is_dir():
                continue
            for existing in sorted(base.glob(f"*/extensions/{EXTENSION_ID}.xpi")):
                if existing.is_file():
                    tmp_dest = existing.with_suffix(".xpi.tmp")
                    shutil.copy2(out, tmp_dest)
                    os.chmod(tmp_dest, 0o644)
                    os.replace(tmp_dest, existing)
                    synced_profile_xpis.append(str(existing))

    return {
        "ok": True,
        "version": version,
        "extension_id": info["extension_id"],
        "xpi_path": str(out),
        "installed_xpi_path": installed_path,
        "synced_profile_xpis": synced_profile_xpis,
        "file_count": len(files),
        "size_bytes": out.stat().st_size,
        "sha256": digest,
        "js_checked": info["js_checked"],
    }


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Validate & package the Hagibis Firefox MV3 Extension (.xpi)")
    ap.add_argument("--ext-dir", type=Path, default=DEFAULT_EXT_DIR)
    ap.add_argument("--output", type=Path, default=None)
    ap.add_argument("--no-install-copy", action="store_true")
    ap.add_argument("--validate-only", action="store_true")
    args = ap.parse_args(argv)

    if args.validate_only:
        res = validate_extension_dir(args.ext_dir)
    else:
        res = build_xpi(args.ext_dir, output_path=args.output, install_copy=not args.no_install_copy)
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
