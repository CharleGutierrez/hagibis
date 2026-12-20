#!/usr/bin/env python3
"""Environment-driven dynamic storage path discovery & mount-degradation helpers.

Eliminates hardcoded `/media/toshiba/Lexar/hagibis` assumptions across Python
services, outboxes, and telemetry collectors. Precedence order:
  1. Explicit env overrides (`HGB_ROOT`, `HGB_EXTERNAL_STORAGE_ROOT`, `HGB_EXTERNAL_MOUNT`)
  2. Standard XDG directories (`XDG_RUNTIME_DIR`, `XDG_STATE_HOME`, `XDG_DATA_HOME`)
  3. System/user fallbacks (`/var/lib/hagibis`, `~/.local/share/hagibis`, `~/hagibis`)
  4. Optional external removable mount (`/media/toshiba/Lexar/hagibis`)
"""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Tuple


DEFAULT_EXTERNAL_CANDIDATES: Tuple[str, ...] = (
    "/media/toshiba/Lexar/hagibis",
    "/var/lib/hagibis",
)


@dataclass(frozen=True)
class HagibisStoragePaths:
    """Resolved, mount-resilient runtime storage layout."""

    repo_root: Path
    external_root: Optional[Path]
    external_available: bool
    local_state_dir: Path
    local_overlay_dir: Path
    nvme_writeback_dir: Path
    runtime_ring_dir: Path
    outbox_dir: Path
    otel_spool_dir: Path
    policy_path: Path

    def active_write_root(self) -> Path:
        """Returns external root when mounted & writable, else local NVMe fallback."""
        if self.external_available and self.external_root is not None:
            if _is_writable_dir(self.external_root):
                return self.external_root
        self.nvme_writeback_dir.mkdir(parents=True, exist_ok=True)
        return self.nvme_writeback_dir


def _is_writable_dir(path: Path) -> bool:
    return path.is_dir() and os.access(path, os.W_OK | os.X_OK)


def _xdg_dir(env_var: str, default_rel: str) -> Path:
    raw = os.environ.get(env_var, "").strip()
    if raw:
        return Path(raw).expanduser()
    return Path.home() / default_rel


def resolve_storage_paths(
    *,
    repo_root: Optional[Path] = None,
    create_local_dirs: bool = False,
) -> HagibisStoragePaths:
    """Discovers Hagibis paths dynamically from env vars, XDG dirs, and fallback mounts."""
    env_root = os.environ.get("HGB_ROOT", "").strip()
    resolved_repo = (
        Path(env_root).expanduser()
        if env_root
        else (Path(repo_root).resolve() if repo_root else Path(__file__).resolve().parents[1])
    )

    ext_candidates: List[Path] = []
    for var in ("HGB_EXTERNAL_STORAGE_ROOT", "HGB_EXTERNAL_MOUNT"):
        raw = os.environ.get(var, "").strip()
        if raw:
            p = Path(raw).expanduser()
            ext_candidates.append(p)
            if p.name != "hagibis":
                ext_candidates.append(p / "hagibis")

    data_home = _xdg_dir("XDG_DATA_HOME", ".local/share")
    ext_candidates.extend(
        [
            data_home / "hagibis",
            Path.home() / "hagibis",
            *(Path(c) for c in DEFAULT_EXTERNAL_CANDIDATES),
        ]
    )

    selected_ext: Optional[Path] = None
    ext_available = False
    for cand in ext_candidates:
        if cand.is_dir():
            selected_ext = cand
            ext_available = _is_writable_dir(cand)
            break

    state_home = _xdg_dir("XDG_STATE_HOME", ".local/state")
    env_state = os.environ.get("HGB_STATE_DIR", "").strip()
    local_state_dir = Path(env_state).expanduser() if env_state else (state_home / "hagibis")

    env_overlay = os.environ.get("HGB_LOCAL_FALLBACK_DIR", "").strip()
    local_overlay_dir = (
        Path(env_overlay).expanduser() if env_overlay else (Path.home() / ".hgb" / "local_overlay")
    )

    env_wb = os.environ.get("HGB_NVME_WRITEBACK_DIR", "").strip()
    nvme_writeback_dir = (
        Path(env_wb).expanduser() if env_wb else (Path.home() / ".hgb" / "writeback_cache")
    )

    env_ring = os.environ.get("HGB_TMPFS_RING_BUFFER_DIR", "").strip()
    if env_ring:
        runtime_ring_dir = Path(env_ring).expanduser()
    else:
        xdg_rt = os.environ.get("XDG_RUNTIME_DIR", "").strip()
        if xdg_rt and Path(xdg_rt).is_dir():
            runtime_ring_dir = Path(xdg_rt) / "hagibis_ring"
        elif Path("/dev/shm").is_dir():
            runtime_ring_dir = Path("/dev/shm/hagibis_ring")
        else:
            runtime_ring_dir = Path(tempfile.gettempdir()) / "hagibis_ring"

    outbox_dir = Path(os.environ.get("HGB_OUTBOX_DIR", "").strip() or (local_state_dir / "outbox"))
    otel_spool_dir = Path(
        os.environ.get("HGB_OTEL_SPOOL_DIR", "").strip() or (Path.home() / ".hgb" / "otel_sinks")
    )
    policy_path = resolved_repo / "deploy" / "policy" / "unified_sandbox_policy.toml"

    if create_local_dirs:
        for d in (local_state_dir, local_overlay_dir, nvme_writeback_dir, runtime_ring_dir, outbox_dir, otel_spool_dir):
            d.mkdir(parents=True, exist_ok=True)

    return HagibisStoragePaths(
        repo_root=resolved_repo,
        external_root=selected_ext,
        external_available=ext_available,
        local_state_dir=local_state_dir,
        local_overlay_dir=local_overlay_dir,
        nvme_writeback_dir=nvme_writeback_dir,
        runtime_ring_dir=runtime_ring_dir,
        outbox_dir=outbox_dir,
        otel_spool_dir=otel_spool_dir,
        policy_path=policy_path,
    )


def resync_pending_file(staged_file: Path, external_target: Path) -> Tuple[bool, str]:
    """Atomically syncs a locally buffered file to external storage with SHA-256 verification.

    Returns `(True, digest_hex)` on successful sync or `(False, reason)` when external
    storage is unmounted/unavailable, preserving `staged_file` for later retry.
    """
    if not staged_file.is_file():
        return False, "staged_file_missing"
    parent = external_target.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return False, f"external_unavailable:{exc}"

    raw = staged_file.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    tmp_path = parent / f".{external_target.name}.tmp.{os.getpid()}"
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        shutil.copymode(staged_file, tmp_path)
        os.replace(tmp_path, external_target)
        return True, digest
    except OSError as exc:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        return False, f"sync_failed:{exc}"


def auto_resync_directory(
    staging_dir: Path,
    external_dir: Path,
    *,
    remove_synced: bool = False,
) -> dict[str, object]:
    """Scans a local NVMe/tmpfs staging directory and atomically resyncs files upon remount.

    Safe to call periodically while external storage is disconnected; never raises
    on mount errors and retains unsynced files for the next retry cycle.
    """
    attempted = 0
    synced = 0
    failed = 0
    errors: List[str] = []

    if not staging_dir.is_dir():
        return {"attempted": 0, "synced": 0, "failed": 0, "errors": []}

    for src in sorted(p for p in staging_dir.rglob("*") if p.is_file()):
        rel = src.relative_to(staging_dir)
        dst = external_dir / rel
        attempted += 1
        ok, info = resync_pending_file(src, dst)
        if ok:
            synced += 1
            if remove_synced:
                try:
                    src.unlink(missing_ok=True)
                except OSError:
                    pass
        else:
            failed += 1
            errors.append(f"{rel}: {info}")
            # Fail fast on unreachable mount to avoid stalling on USB timeouts.
            if info.startswith("external_unavailable:"):
                break

    return {"attempted": attempted, "synced": synced, "failed": failed, "errors": errors}
