"""Hagibis Firefox BiDi / Marionette / Native-Messaging Bridge (Python 3.12 stdlib only)."""

from __future__ import annotations

import os
import stat
from pathlib import Path

__version__ = "0.1.0"

NATIVE_HOST_NAME = "hagibis_firefox_bridge"
EXTENSION_ID = "hagibis-bridge@local.hagibis"
_NON_POSIX_FS = frozenset({"vfat", "msdos", "exfat", "fat", "ntfs", "fuseblk"})


def detect_mount_fstype(path: Path) -> str:
    """Returns Linux mount fstype for `path` by longest prefix match in `/proc/mounts`."""
    resolved = str(path.expanduser().resolve(strict=False))
    best_mount = ""
    best_fs = ""
    try:
        with open("/proc/mounts", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) < 3:
                    continue
                mnt = parts[1].replace(r"\040", " ")
                fstype = parts[2].lower()
                if (resolved == mnt or resolved.startswith(mnt.rstrip("/") + "/")) and len(mnt) >= len(best_mount):
                    best_mount = mnt
                    best_fs = fstype
    except OSError:
        return ""
    return best_fs


def assert_posix_storage(path: Path, purpose: str) -> Path:
    """Refuses to create Unix sockets or SQLite Firefox profiles on vfat/FAT mounts."""
    fstype = detect_mount_fstype(path)
    if fstype in _NON_POSIX_FS:
        raise RuntimeError(
            f"Refusing to place {purpose} at '{path}' on non-POSIX filesystem '{fstype}'"
        )
    return path


def resolve_posix_runtime_dir() -> Path:
    """Returns a 0o700 POSIX runtime directory for AF_UNIX sockets and bearer tokens."""
    uid = os.getuid()
    candidates = []
    xdg = os.environ.get("XDG_RUNTIME_DIR", "").strip()
    if xdg:
        xdg_path = Path(xdg)
        # Snap Firefox confines XDG_RUNTIME_DIR under /run/user/<uid>/snap.firefox;
        # prefer the shared host /run/user/<uid>/hagibis socket dir when present.
        if "snap." in xdg_path.name:
            candidates.append(Path(f"/run/user/{uid}/hagibis"))
        candidates.append(xdg_path / "hagibis")
    else:
        candidates.append(Path(f"/run/user/{uid}/hagibis"))
    candidates.append(Path(f"/tmp/hagibis-firefox-bridge-{uid}"))

    for cand in candidates:
        try:
            assert_posix_storage(cand, "IPC runtime directory")
            cand.mkdir(parents=True, exist_ok=True)
            os.chmod(cand, 0o700)
            st = cand.stat()
            if st.st_uid == uid and stat.S_ISDIR(st.st_mode):
                return cand
        except (OSError, RuntimeError):
            continue
    raise RuntimeError("No writable POSIX runtime directory available for Hagibis IPC sockets")


def resolve_firefox_profile_dir(name: str = "default") -> Path:
    """Returns persistent isolated Firefox profile dir on native POSIX storage (`~/.hgb/firefox_profile`)."""
    safe = "".join(c for c in name if c.isalnum() or c in ("-", "_")) or "default"
    prof = Path.home() / ".hgb" / "firefox_profile" / safe
    assert_posix_storage(prof, "Firefox profile")
    prof.mkdir(parents=True, exist_ok=True)
    os.chmod(prof, 0o700)
    return prof


def default_unix_socket_path() -> Path:
    return resolve_posix_runtime_dir() / "firefox_bridge.sock"


def default_token_path() -> Path:
    return resolve_posix_runtime_dir() / "bridge.token"


__all__ = [
    "__version__",
    "NATIVE_HOST_NAME",
    "EXTENSION_ID",
    "detect_mount_fstype",
    "assert_posix_storage",
    "resolve_posix_runtime_dir",
    "resolve_firefox_profile_dir",
    "default_unix_socket_path",
    "default_token_path",
]
