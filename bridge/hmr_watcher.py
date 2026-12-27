#!/usr/bin/env python3
"""Two-Way Debounced File Watcher & HMR Live-Reload Engine for Hagibis-Firefox Symbiosis."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Protocol, Tuple

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "target",
        ".hgb",
        ".hagibis",
        "__pycache__",
        "zig-out",
        ".zig-cache",
        "node_modules",
        ".venv",
        "venv",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        ".cargo",
        "dist-cache",
    }
)

DEFAULT_WATCHED_EXTS: frozenset[str] = frozenset(
    {
        ".css",
        ".scss",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".html",
        ".htm",
        ".svg",
        ".json",
        ".py",
    }
)

WEB_IDE_HTML_REL = "crates/hgb-nextgen/dist/index.html"
MAX_INLINE_HMR_BYTES = 512 * 1024


class IpcPublisherProtocol(Protocol):
    def publish(self, topic: str, payload: Dict[str, Any]) -> Any: ...


@dataclass(frozen=True)
class HmrEvent:
    event_type: str  # "css_hot_swap" | "js_reload" | "html_refresh" | "backend_change"
    rel_path: str
    abs_path: str
    change_kind: str  # "created" | "modified" | "deleted"
    sha256: str
    timestamp_ms: int
    is_web_ide_asset: bool = False
    inline_content: Optional[str] = None
    preserve_form_state: bool = True
    capture_state_js: str = ""
    restore_state_js: str = ""
    cache_bust_token: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def build_form_state_capture_js() -> str:
    return (
        "(() => {"
        "  const fields = [];"
        "  const nodes = document.querySelectorAll('input, textarea, select');"
        "  nodes.forEach((el, idx) => {"
        "    const tag = el.tagName.toLowerCase();"
        "    const type = (el.getAttribute('type') || '').toLowerCase();"
        "    if (tag === 'input' && (type === 'password' || type === 'file' || type === 'hidden')) return;"
        "    const key = el.id ? '#' + el.id : (el.name ? tag + '[name=\"' + el.name + '\"]' : tag + ':idx:' + idx);"
        "    fields.push({"
        "      key, tag, type,"
        "      value: el.value,"
        "      checked: (type === 'checkbox' || type === 'radio') ? !!el.checked : null,"
        "      selectedIndex: tag === 'select' ? el.selectedIndex : null"
        "    });"
        "  });"
        "  const active = document.activeElement;"
        "  const snap = {"
        "    scrollX: window.scrollX || 0,"
        "    scrollY: window.scrollY || 0,"
        "    bodyClasses: Array.from(document.body ? document.body.classList : []),"
        "    activeId: active && active.id ? active.id : null,"
        "    selectionStart: active && typeof active.selectionStart === 'number' ? active.selectionStart : null,"
        "    selectionEnd: active && typeof active.selectionEnd === 'number' ? active.selectionEnd : null,"
        "    fields,"
        "    ts: Date.now()"
        "  };"
        "  window.__HGB_HMR_STATE__ = snap;"
        "  try { sessionStorage.setItem('__hgb_hmr_state__', JSON.stringify(snap)); } catch (_) {}"
        "  return snap;"
        "})();"
    )


def build_form_state_restore_js() -> str:
    return (
        "(() => {"
        "  let snap = window.__HGB_HMR_STATE__;"
        "  if (!snap) {"
        "    try { snap = JSON.parse(sessionStorage.getItem('__hgb_hmr_state__') || 'null'); } catch (_) { snap = null; }"
        "  }"
        "  if (!snap) return false;"
        "  if (document.body && Array.isArray(snap.bodyClasses)) {"
        "    ['low-spec-mode', 'compact-density'].forEach((cls) => {"
        "      if (snap.bodyClasses.includes(cls)) document.body.classList.add(cls);"
        "    });"
        "  }"
        "  const allNodes = document.querySelectorAll('input, textarea, select');"
        "  (snap.fields || []).forEach((f) => {"
        "    let el = null;"
        "    if (f.key.startsWith('#')) el = document.getElementById(f.key.slice(1));"
        "    else if (f.key.includes(':idx:')) {"
        "      const idx = parseInt(f.key.split(':idx:')[1], 10);"
        "      el = allNodes[idx] || null;"
        "    } else {"
        "      try { el = document.querySelector(f.key); } catch (_) { el = null; }"
        "    }"
        "    if (!el) return;"
        "    if (f.checked !== null) el.checked = !!f.checked;"
        "    else if (f.selectedIndex !== null && f.tag === 'select') el.selectedIndex = f.selectedIndex;"
        "    else if (typeof f.value === 'string') el.value = f.value;"
        "  });"
        "  window.scrollTo(snap.scrollX || 0, snap.scrollY || 0);"
        "  if (snap.activeId) {"
        "    const ae = document.getElementById(snap.activeId);"
        "    if (ae && typeof ae.focus === 'function') {"
        "      ae.focus();"
        "      if (typeof snap.selectionStart === 'number' && typeof ae.setSelectionRange === 'function') {"
        "        try { ae.setSelectionRange(snap.selectionStart, snap.selectionEnd ?? snap.selectionStart); } catch (_) {}"
        "      }"
        "    }"
        "  }"
        "  return true;"
        "})();"
    )


def build_css_hot_swap_js(rel_path: str, css_text: str) -> str:
    style_id = "hgb-hmr-css-" + hashlib.sha256(rel_path.encode("utf-8")).hexdigest()[:16]
    return (
        "((id, css, rel) => {"
        "  let styleEl = document.getElementById(id);"
        "  if (!styleEl) {"
        "    styleEl = document.createElement('style');"
        "    styleEl.id = id;"
        "    styleEl.setAttribute('data-hgb-hmr-src', rel);"
        "    document.head.appendChild(styleEl);"
        "  }"
        "  styleEl.textContent = css;"
        "  document.querySelectorAll('link[rel=\"stylesheet\"]').forEach((lnk) => {"
        "    const href = lnk.getAttribute('href') || '';"
        "    if (href.endsWith(rel) || href.endsWith(rel.split('/').pop())) lnk.disabled = true;"
        "  });"
        "  return { swapped: true, id, bytes: css.length };"
        f"}})({json.dumps(style_id)}, {json.dumps(css_text)}, {json.dumps(rel_path)});"
    )


@dataclass
class _FileFingerprint:
    mtime_ns: int
    size: int
    sha256: str


@dataclass
class HmrWatcherConfig:
    root_dir: Path
    watch_subdirs: Tuple[str, ...] = ()
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS
    watched_extensions: frozenset[str] = DEFAULT_WATCHED_EXTS
    poll_interval_ms: int = 750
    debounce_ms: int = 75
    max_file_bytes: int = MAX_INLINE_HMR_BYTES
    vfat_content_hash: Optional[bool] = None
    content_hash_sweep_interval_s: float = 15.0
    topic: str = "hmr.update"


class HmrFileWatcher:
    """Low-overhead hybrid stat + content-hash debounced HMR watcher."""

    def __init__(
        self,
        config: HmrWatcherConfig,
        ipc_bus: Optional[Any] = None,
        on_event: Optional[Callable[[HmrEvent], None]] = None,
    ) -> None:
        self.config = config
        self.root = config.root_dir.resolve()
        self.ipc_bus = ipc_bus
        self._callbacks: List[Callable[[HmrEvent], None]] = []
        if on_event is not None:
            self._callbacks.append(on_event)

        if config.vfat_content_hash is None:
            root_s = str(self.root)
            self._use_content_hash = root_s.startswith("/media/") or root_s.startswith("/mnt/")
        else:
            self._use_content_hash = bool(config.vfat_content_hash)

        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._state: Dict[str, _FileFingerprint] = {}
        self._pending: Dict[str, Tuple[str, float]] = {}
        self._last_hash_sweep_monotonic: float = 0.0
        self._emitted_count = 0
        self._scan_count = 0
        self._capture_js = build_form_state_capture_js()
        self._restore_js = build_form_state_restore_js()

    def add_listener(self, callback: Callable[[HmrEvent], None]) -> None:
        with self._lock:
            self._callbacks.append(callback)

    def _iter_scan_roots(self) -> List[Path]:
        if not self.config.watch_subdirs:
            return [self.root]
        roots: List[Path] = []
        for sub in self.config.watch_subdirs:
            cand = (self.root / sub).resolve()
            try:
                cand.relative_to(self.root)
            except ValueError:
                continue
            if cand.exists():
                roots.append(cand)
        return roots

    def _compute_sha256(self, path: Path, size: int, mtime_ns: int = 0) -> str:
        if size > self.config.max_file_bytes:
            return f"oversize:{size}:{mtime_ns}"
        try:
            return hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            return ""

    def _scan_tree(self, *, force_hash_sweep: bool = False) -> Dict[str, _FileFingerprint]:
        snapshot: Dict[str, _FileFingerprint] = {}
        ignored = self.config.ignored_dirs
        exts = self.config.watched_extensions
        stack = self._iter_scan_roots()

        while stack:
            cur = stack.pop()
            if cur.is_file():
                self._record_file(cur, exts, snapshot, force_hash_sweep=force_hash_sweep)
                continue
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        name = entry.name
                        if entry.is_dir(follow_symlinks=False):
                            if name in ignored or name.startswith(".git"):
                                continue
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            self._record_entry(entry, exts, snapshot, force_hash_sweep=force_hash_sweep)
            except OSError:
                continue
        return snapshot

    def _record_file(
        self,
        path: Path,
        exts: frozenset[str],
        out: Dict[str, _FileFingerprint],
        *,
        force_hash_sweep: bool = False,
    ) -> None:
        if path.suffix.lower() not in exts:
            return
        try:
            st = path.stat()
            rel = path.relative_to(self.root).as_posix()
        except (OSError, ValueError):
            return
        prev = self._state.get(rel)
        if prev is not None and prev.mtime_ns == st.st_mtime_ns and prev.size == st.st_size:
            if not self._use_content_hash or not force_hash_sweep or st.st_size > self.config.max_file_bytes:
                out[rel] = prev
                return
        out[rel] = _FileFingerprint(st.st_mtime_ns, st.st_size, self._compute_sha256(path, st.st_size, st.st_mtime_ns))

    def _record_entry(
        self,
        entry: os.DirEntry[str],
        exts: frozenset[str],
        out: Dict[str, _FileFingerprint],
        *,
        force_hash_sweep: bool = False,
    ) -> None:
        p = Path(entry.path)
        if p.suffix.lower() not in exts:
            return
        try:
            st = entry.stat(follow_symlinks=False)
            rel = p.relative_to(self.root).as_posix()
        except (OSError, ValueError):
            return
        prev = self._state.get(rel)
        if prev is not None and prev.mtime_ns == st.st_mtime_ns and prev.size == st.st_size:
            if not self._use_content_hash or not force_hash_sweep or st.st_size > self.config.max_file_bytes:
                out[rel] = prev
                return
        out[rel] = _FileFingerprint(st.st_mtime_ns, st.st_size, self._compute_sha256(p, st.st_size, st.st_mtime_ns))

    def prime(self) -> int:
        snap = self._scan_tree(force_hash_sweep=True)
        with self._lock:
            self._state = snap
            self._last_hash_sweep_monotonic = time.monotonic()
        return len(snap)

    @staticmethod
    def classify_event_type(rel_path: str) -> str:
        ext = Path(rel_path).suffix.lower()
        if ext in (".css", ".scss"):
            return "css_hot_swap"
        if ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
            return "js_reload"
        if ext in (".html", ".htm", ".svg"):
            return "html_refresh"
        return "backend_change"

    def _build_event(self, rel_path: str, change_kind: str, fp: Optional[_FileFingerprint]) -> HmrEvent:
        abs_path = self.root / rel_path
        ev_type = self.classify_event_type(rel_path)
        inline_content: Optional[str] = None
        if change_kind != "deleted" and ev_type == "css_hot_swap":
            try:
                raw = abs_path.read_bytes()
                if len(raw) <= self.config.max_file_bytes:
                    inline_content = raw.decode("utf-8", errors="replace")
            except OSError:
                inline_content = None

        now_ms = int(time.time() * 1000)
        sha = fp.sha256 if fp is not None else ""
        return HmrEvent(
            event_type=ev_type,
            rel_path=rel_path,
            abs_path=str(abs_path),
            change_kind=change_kind,
            sha256=sha,
            timestamp_ms=now_ms,
            is_web_ide_asset=(rel_path == WEB_IDE_HTML_REL or rel_path.startswith("crates/hgb-nextgen/dist/")),
            inline_content=inline_content,
            preserve_form_state=(ev_type in ("js_reload", "html_refresh")),
            capture_state_js=self._capture_js if ev_type in ("js_reload", "html_refresh") else "",
            restore_state_js=self._restore_js if ev_type in ("js_reload", "html_refresh") else "",
            cache_bust_token=f"{now_ms}-{sha[:8]}",
        )

    def poll_once(self, *, flush_immediately: bool = False) -> List[HmrEvent]:
        now_mono = time.monotonic()
        force_sweep = (
            self._use_content_hash
            and (
                flush_immediately
                or (now_mono - self._last_hash_sweep_monotonic) >= max(1.0, float(self.config.content_hash_sweep_interval_s))
            )
        )
        current = self._scan_tree(force_hash_sweep=force_sweep)
        if force_sweep:
            self._last_hash_sweep_monotonic = now_mono
        ready_events: List[HmrEvent] = []

        with self._lock:
            self._scan_count += 1
            prev = self._state
            for rel, fp in current.items():
                old = prev.get(rel)
                if old is None:
                    self._pending[rel] = ("created", now_mono)
                elif old.sha256 != fp.sha256 or (not self._use_content_hash and (old.mtime_ns != fp.mtime_ns or old.size != fp.size)):
                    self._pending[rel] = ("modified", now_mono)
            for rel in list(prev.keys()):
                if rel not in current:
                    self._pending[rel] = ("deleted", now_mono)
            self._state = current

            debounce_s = max(0.0, float(self.config.debounce_ms) / 1000.0)
            to_emit: List[Tuple[str, str]] = []
            for rel, (kind, seen_at) in list(self._pending.items()):
                if flush_immediately or (now_mono - seen_at) >= debounce_s:
                    to_emit.append((rel, kind))
                    del self._pending[rel]

            for rel, kind in to_emit:
                ready_events.append(self._build_event(rel, kind, current.get(rel)))
            callbacks = list(self._callbacks)

        for ev in ready_events:
            self._dispatch_event(ev, callbacks)
        return ready_events

    def _dispatch_event(self, ev: HmrEvent, callbacks: Iterable[Callable[[HmrEvent], None]]) -> None:
        with self._lock:
            self._emitted_count += 1
        if self.ipc_bus is not None:
            try:
                if hasattr(self.ipc_bus, "publish_threadsafe"):
                    self.ipc_bus.publish_threadsafe(self.config.topic, ev.to_dict(), source="hmr_watcher")
                elif hasattr(self.ipc_bus, "publish"):
                    self.ipc_bus.publish(self.config.topic, ev.to_dict())
            except Exception:
                pass
        for cb in callbacks:
            try:
                cb(ev)
            except Exception:
                pass

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
        self.prime()

        def _loop() -> None:
            interval_s = max(0.02, float(self.config.poll_interval_ms) / 1000.0)
            while not self._stop_event.is_set():
                self.poll_once(flush_immediately=False)
                self._stop_event.wait(timeout=interval_s)

        self._thread = threading.Thread(target=_loop, name="hgb-hmr-watcher", daemon=True)
        self._thread.start()

    def stop(self, timeout_s: float = 2.0) -> None:
        self._stop_event.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=timeout_s)
        self._thread = None

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "root": str(self.root),
                "tracked_files": len(self._state),
                "pending_debounced": len(self._pending),
                "emitted_events": self._emitted_count,
                "scan_cycles": self._scan_count,
                "vfat_content_hash": self._use_content_hash,
            }
