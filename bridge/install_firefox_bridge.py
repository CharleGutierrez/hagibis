#!/usr/bin/env python3
"""Installs Hagibis Firefox Native Messaging Host manifest + POSIX executable wrapper."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from bridge import (  # noqa: E402
    EXTENSION_ID,
    NATIVE_HOST_NAME,
    assert_posix_storage,
    resolve_firefox_profile_dir,
    resolve_posix_runtime_dir,
)


def install_native_host(
    *,
    wrapper_path: Path | None = None,
    manifest_dir: Path | None = None,
    python_exe: str | None = None,
) -> dict[str, str]:
    py = python_exe or sys.executable or "/usr/bin/python3"
    host_script = (_REPO_ROOT / "bridge" / "native_messaging_host.py").resolve()
    template_path = (_REPO_ROOT / "bridge" / "firefox_native_host.json").resolve()

    wrapper = (wrapper_path or (Path.home() / ".local" / "bin" / "hagibis-firefox-native-host")).expanduser()
    assert_posix_storage(wrapper, "Native Messaging executable wrapper")
    wrapper.parent.mkdir(parents=True, exist_ok=True)
    wrapper_body = (
        "#!/bin/sh\n"
        "# Auto-generated POSIX wrapper (workspace lives on vfat where +x is unavailable)\n"
        "export PYTHONDONTWRITEBYTECODE=1\n"
        "export PYTHONPYCACHEPREFIX=/var/tmp/hagibis-builds/pycache\n"
        f'exec "{py}" -u "{host_script}" "$@"\n'
    )
    wrapper.write_text(wrapper_body, encoding="utf-8")
    os.chmod(wrapper, 0o755)

    mdir = (manifest_dir or (Path.home() / ".mozilla" / "native-messaging-hosts")).expanduser()
    assert_posix_storage(mdir, "Firefox native-messaging-hosts manifest directory")
    mdir.mkdir(parents=True, exist_ok=True)
    manifest_path = mdir / f"{NATIVE_HOST_NAME}.json"

    if template_path.is_file():
        manifest = json.loads(template_path.read_text(encoding="utf-8"))
    else:
        manifest = {
            "name": NATIVE_HOST_NAME,
            "description": "Hagibis Local Firefox Native Messaging Host",
            "type": "stdio",
            "allowed_extensions": [EXTENSION_ID],
        }
    manifest["name"] = NATIVE_HOST_NAME
    manifest["path"] = str(wrapper)
    manifest["allowed_extensions"] = [EXTENSION_ID]
    manifest_text = json.dumps(manifest, indent=2) + "\n"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    os.chmod(manifest_path, 0o644)

    runtime_dir = resolve_posix_runtime_dir()
    profile_dir = resolve_firefox_profile_dir("default")
    result: dict[str, str] = {
        "wrapper_path": str(wrapper),
        "manifest_path": str(manifest_path),
        "runtime_dir": str(runtime_dir),
        "profile_dir": str(profile_dir),
        "extension_id": EXTENSION_ID,
    }
    snap_common = Path.home() / "snap" / "firefox" / "common"
    if manifest_dir is None and snap_common.is_dir():
        snap_mdir = snap_common / ".mozilla" / "native-messaging-hosts"
        assert_posix_storage(snap_mdir, "Snap Firefox native-messaging-hosts manifest directory")
        snap_mdir.mkdir(parents=True, exist_ok=True)
        snap_manifest_path = snap_mdir / f"{NATIVE_HOST_NAME}.json"
        snap_manifest_path.write_text(manifest_text, encoding="utf-8")
        os.chmod(snap_manifest_path, 0o644)
        result["snap_manifest_path"] = str(snap_manifest_path)
    return result


def main() -> None:
    ap = argparse.ArgumentParser(description="Install Hagibis Firefox Native Messaging bridge")
    ap.add_argument("--wrapper", type=Path, default=None)
    ap.add_argument("--manifest-dir", type=Path, default=None)
    ap.add_argument("--python", type=str, default=None)
    args = ap.parse_args()
    info = install_native_host(wrapper_path=args.wrapper, manifest_dir=args.manifest_dir, python_exe=args.python)
    print(json.dumps(info, indent=2))


if __name__ == "__main__":
    main()
