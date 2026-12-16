#!/usr/bin/env python3
"""Unified Python Microsoft Office 365 Sync Coordinator.

Coordinates:
- Office.js / Microsoft Graph Web client + Desktop URI launcher
- Network-dropout resilience queue (`SpscMmapRingSpool` + SQLite WAL)
- Incremental diff snapshots + `skills/vector-lancedb/raft_lancedb_sync.py` indexing
- OpenTelemetry span emission via `integrations/otel_sink_daemon.py` & `OtelHardwareCollector`
- Circuit-breaker & PID governor feedback (`AutonomicCircuitBreakerGovernor`)
"""

from __future__ import annotations

import asyncio
import hashlib
import os
import sqlite3
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (
    _REPO_ROOT,
    _REPO_ROOT / "skills" / "vector-lancedb",
    _REPO_ROOT / "skills" / "observability-otel",
):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ch8_circuit_breaker_governor as cb  # noqa: E402
from raft_lancedb_sync import (  # noqa: E402
    AstOptimizationVectorRecord,
    EventDrivenRaftLanceCoordinator,
    LanceDbLocalDataset,
    compute_ast_embedding,
)
from integrations.office365.desktop_launcher import (  # noqa: E402
    DesktopLaunchReceipt,
    DesktopProtocolLauncher,
)
from integrations.office365.office_graph_client import (  # noqa: E402
    EditSurface,
    GraphNetworkDropoutError,
    OfficeApp,
    OfficeDocumentRef,
    OfficeGraphClient,
    OfficeGraphConfig,
    OfficeJsCommand,
    compute_incremental_diff,
)
from integrations.office365.offline_resilience import (  # noqa: E402
    OfficeOfflineResilienceQueue,
    ReplaySummary,
)
from integrations.enterprise_bus import (  # noqa: E402
    EnterpriseBusEvent,
    UnifiedEnterpriseEventBus,
)
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.security_sandbox_guard import run_confined_subprocess  # noqa: E402

OFFICE_LANCE_PARTITION = "office365_docs"
OFFICE_VECTOR_DIM = 32


@dataclass
class OfficeSyncConfig:
    runtime_dir: Path
    graph_config: OfficeGraphConfig = field(default_factory=OfficeGraphConfig)
    hgbd_base_url: Optional[str] = None
    vector_dim: int = OFFICE_VECTOR_DIM
    failure_trip_threshold: int = 3


@dataclass
class OfficeSyncResult:
    document_id: str
    new_etag: str
    version: int
    snapshot_id: str
    added_lines: int
    removed_lines: int
    unified_diff: str
    queued_offline: bool
    conflict_detected: bool
    conflict_resolution: str
    sync_latency_ms: float
    circuit_state: str
    traceparent: str
    resolved_content: str


class Office365SyncService:
    """High-level coordinator wiring Office 365 Web & Desktop operations to Hagibis subsystems."""

    def __init__(
        self,
        config: OfficeSyncConfig,
        otel_daemon: Optional[OtelSinkDaemon] = None,
        raft_coordinator: Optional[EventDrivenRaftLanceCoordinator] = None,
        event_bus: Optional[UnifiedEnterpriseEventBus] = None,
    ) -> None:
        self.config = config
        self.base_dir = Path(config.runtime_dir) / "office365"
        self.base_dir.mkdir(parents=True, exist_ok=True)

        self.graph = OfficeGraphClient(config.graph_config)
        self.launcher = DesktopProtocolLauncher(hgbd_base_url=config.hgbd_base_url)
        self.queue = OfficeOfflineResilienceQueue(self.base_dir)
        self.lance = LanceDbLocalDataset.open_or_create(
            self.base_dir / "lance_vectors", dimension=config.vector_dim
        )
        self.raft_coordinator = raft_coordinator
        self.otel_daemon = otel_daemon or OtelSinkDaemon(
            OtelSinkDaemonConfig(
                hgbd_url=config.hgbd_base_url,
                spool_dir=self.base_dir / "otel_spool",
            )
        )
        self.governor = cb.AutonomicCircuitBreakerGovernor(
            state_dir=self.base_dir / "cb_state",
            quarantine_dir=self.base_dir / "cb_quarantine",
            max_consecutive_failures=config.failure_trip_threshold,
        )
        self.breaker = self.governor.get_or_create_adaptive_breaker("office365-sync")

        self._lock = threading.Lock()
        self._snap_db_path = self.base_dir / "office_snapshots.db"
        self._snap_conn = sqlite3.connect(str(self._snap_db_path), check_same_thread=False)
        self._snap_conn.execute("PRAGMA journal_mode=WAL;")
        self._snap_conn.execute(
            """
            CREATE TABLE IF NOT EXISTS office_documents (
                document_id TEXT PRIMARY KEY,
                app TEXT NOT NULL,
                title TEXT NOT NULL,
                etag TEXT NOT NULL,
                version INTEGER NOT NULL,
                content TEXT NOT NULL,
                updated_at_ms INTEGER NOT NULL
            )
            """
        )
        self._snap_conn.execute(
            """
            CREATE TABLE IF NOT EXISTS office_diff_snapshots (
                snapshot_id TEXT PRIMARY KEY,
                document_id TEXT NOT NULL,
                app TEXT NOT NULL,
                base_version INTEGER NOT NULL,
                new_version INTEGER NOT NULL,
                added_lines INTEGER NOT NULL,
                removed_lines INTEGER NOT NULL,
                unified_diff TEXT NOT NULL,
                diff_hash TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL
            )
            """
        )
        self._snap_conn.commit()
        self.emitted_otel_events: List[Dict[str, Any]] = []
        self.event_bus = event_bus or UnifiedEnterpriseEventBus(
            otel_daemon=self.otel_daemon,
            fallback_outbox=self.queue.outbox,
        )

    def _emit_span(
        self,
        operation: str,
        document_id: str,
        app: str,
        surface: str,
        sync_latency_ms: float,
        conflict_resolved: bool = False,
        queued_offline: bool = False,
        status_ok: bool = True,
    ) -> Dict[str, Any]:
        circuit_state = self.breaker.state.value
        emitted = self.otel_daemon.emit_office365_span(
            operation=operation,
            document_id=document_id,
            app=app,
            surface=surface,
            sync_latency_ms=sync_latency_ms,
            conflict_resolved=conflict_resolved,
            queued_offline=queued_offline,
            status_ok=status_ok,
            circuit_state=circuit_state,
        )
        self.emitted_otel_events.append(emitted["event"])
        self.event_bus.publish_sync(
            EnterpriseBusEvent(
                topic=f"office365.{app}.{operation}",
                domain="office365",
                provider="office365",
                operation=operation,
                entity_id=document_id,
                status_ok=status_ok,
                duration_ms=sync_latency_ms,
                traceparent=emitted["event"]["traceparent"],
                payload={
                    "app": app,
                    "surface": surface,
                    "queued_offline": queued_offline,
                    "circuit_state": circuit_state,
                },
            ),
            emit_otel=False,
        )
        return emitted["event"]

    def _record_diff_and_index(
        self,
        document_id: str,
        app: str,
        title: str,
        etag: str,
        new_content: str,
        raft_loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> Dict[str, Any]:
        now_ms = int(time.time() * 1000)
        with self._lock:
            row = self._snap_conn.execute(
                "SELECT version, content FROM office_documents WHERE document_id = ?",
                (document_id,),
            ).fetchone()
            base_version, base_content = (int(row[0]), str(row[1])) if row else (0, "")
            new_version = base_version + 1
            added, removed, unified_diff = compute_incremental_diff(base_content, new_content)
            snapshot_id = f"snap-{document_id}-v{new_version}"
            diff_hash = hashlib.blake2b(new_content.encode("utf-8"), digest_size=32).hexdigest()

            self._snap_conn.execute(
                """
                INSERT INTO office_documents (document_id, app, title, etag, version, content, updated_at_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(document_id) DO UPDATE SET
                    app = excluded.app,
                    title = excluded.title,
                    etag = excluded.etag,
                    version = excluded.version,
                    content = excluded.content,
                    updated_at_ms = excluded.updated_at_ms
                """,
                (document_id, app, title, etag, new_version, new_content, now_ms),
            )
            self._snap_conn.execute(
                """
                INSERT INTO office_diff_snapshots
                (snapshot_id, document_id, app, base_version, new_version, added_lines, removed_lines, unified_diff, diff_hash, created_at_ms)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    document_id,
                    app,
                    base_version,
                    new_version,
                    added,
                    removed,
                    unified_diff,
                    diff_hash,
                    now_ms,
                ),
            )
            self._snap_conn.commit()

        vec_text = f"office365 {app} {title} v{new_version} {new_content} {unified_diff}"
        record = AstOptimizationVectorRecord(
            path_id=snapshot_id,
            ast_pattern=unified_diff or f"v{new_version}",
            optimization_pass=f"office365_{app}_sync",
            speedup_ratio=1.0,
            embedding=compute_ast_embedding(vec_text, self.config.vector_dim),
            partition=OFFICE_LANCE_PARTITION,
            source_node_id=document_id,
            timestamp_ms=now_ms,
        )
        self.lance.upsert([record])

        if self.raft_coordinator is not None and raft_loop is not None:
            fut = asyncio.run_coroutine_threadsafe(
                self.raft_coordinator.propose_vector(record), raft_loop
            )
            fut.result(timeout=5.0)

        return {
            "snapshot_id": snapshot_id,
            "version": new_version,
            "added_lines": added,
            "removed_lines": removed,
            "unified_diff": unified_diff,
        }

    def open_document(
        self, doc_ref: OfficeDocumentRef, surface: str = EditSurface.WEB_OFFICE_JS.value
    ) -> OfficeDocumentRef:
        t0 = time.perf_counter()
        try:
            opened = self.graph.open_document(doc_ref)
            lat_ms = (time.perf_counter() - t0) * 1000.0
            self.breaker.record_success()
            self._emit_span("document_open", opened.document_id, opened.app, surface, lat_ms)
            return opened
        except GraphNetworkDropoutError as exc:
            lat_ms = (time.perf_counter() - t0) * 1000.0
            self.breaker.record_failure(error_trace=str(exc), diagnostic_code="OFFICE365_DROPOUT")
            self._emit_span(
                "document_open",
                doc_ref.document_id,
                doc_ref.app,
                surface,
                lat_ms,
                queued_offline=True,
                status_ok=False,
            )
            raise

    def _spill_to_offline_outbox(
        self,
        cmd: OfficeJsCommand,
        title: str,
        reason: str,
        t0: float,
        raft_loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> OfficeSyncResult:
        queued = self.queue.enqueue(
            cmd.document_id,
            cmd.app,
            {
                "document_id": cmd.document_id,
                "app": cmd.app,
                "content": cmd.content,
                "base_etag": cmd.base_etag,
                "author": cmd.author,
                "conflict_policy": cmd.conflict_policy,
                "item_id": cmd.item_id,
                "drive_id": cmd.drive_id,
                "title": title,
            },
            reason=reason,
        )
        offline_etag = f'"offline-{queued.op_id}"'
        snap = self._record_diff_and_index(
            cmd.document_id,
            cmd.app,
            title,
            offline_etag,
            cmd.content,
            raft_loop=raft_loop,
        )
        lat_ms = (time.perf_counter() - t0) * 1000.0
        evt = self._emit_span(
            "document_save",
            cmd.document_id,
            cmd.app,
            EditSurface.OFFLINE_QUEUED.value,
            lat_ms,
            queued_offline=True,
            status_ok=False,
        )
        return OfficeSyncResult(
            document_id=cmd.document_id,
            new_etag=offline_etag,
            version=int(snap["version"]),
            snapshot_id=str(snap["snapshot_id"]),
            added_lines=int(snap["added_lines"]),
            removed_lines=int(snap["removed_lines"]),
            unified_diff=str(snap["unified_diff"]),
            queued_offline=True,
            conflict_detected=False,
            conflict_resolution=f"queued_offline:{queued.op_id}",
            sync_latency_ms=lat_ms,
            circuit_state=self.breaker.state.value,
            traceparent=evt["traceparent"],
            resolved_content=cmd.content,
        )

    def save_document(
        self,
        cmd: OfficeJsCommand,
        raft_loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> OfficeSyncResult:
        t0 = time.perf_counter()
        title = cmd.title or f"{cmd.document_id}.{ 'xlsx' if cmd.app == OfficeApp.EXCEL.value else 'docx' }"
        allowed, cb_reason = self.breaker.can_execute()
        if not allowed:
            return self._spill_to_offline_outbox(cmd, title, cb_reason, t0, raft_loop=raft_loop)
        try:
            commit = self.graph.save_document(cmd)
            self.breaker.record_success()
            self.breaker.evaluate_predictive_telemetry((time.perf_counter() - t0) * 100.0)
            snap = self._record_diff_and_index(
                cmd.document_id,
                cmd.app,
                title,
                commit["etag"],
                commit["content"],
                raft_loop=raft_loop,
            )
            lat_ms = (time.perf_counter() - t0) * 1000.0
            evt = self._emit_span(
                "document_save",
                cmd.document_id,
                cmd.app,
                cmd.surface,
                lat_ms,
                conflict_resolved=bool(commit["conflict_detected"]),
                queued_offline=False,
                status_ok=True,
            )
            return OfficeSyncResult(
                document_id=cmd.document_id,
                new_etag=commit["etag"],
                version=int(snap["version"]),
                snapshot_id=str(snap["snapshot_id"]),
                added_lines=int(snap["added_lines"]),
                removed_lines=int(snap["removed_lines"]),
                unified_diff=str(snap["unified_diff"]),
                queued_offline=False,
                conflict_detected=bool(commit["conflict_detected"]),
                conflict_resolution=str(commit["conflict_resolution"]),
                sync_latency_ms=lat_ms,
                circuit_state=self.breaker.state.value,
                traceparent=evt["traceparent"],
                resolved_content=commit["content"],
            )
        except GraphNetworkDropoutError as exc:
            self.breaker.record_failure(error_trace=str(exc), diagnostic_code="OFFICE365_DROPOUT")
            return self._spill_to_offline_outbox(cmd, title, str(exc), t0, raft_loop=raft_loop)

    def launch_desktop(
        self,
        document_id: str,
        app: str,
        target_uri_or_path: str,
        mode: str = "ofe",
        dry_run: bool = True,
        via_daemon: bool = False,
    ) -> DesktopLaunchReceipt:
        t0 = time.perf_counter()
        receipt = self.launcher.launch(
            document_id=document_id,
            app=app,
            target_uri_or_path=target_uri_or_path,
            mode=mode,
            dry_run=dry_run,
            via_daemon=via_daemon,
        )
        lat_ms = (time.perf_counter() - t0) * 1000.0
        self._emit_span(
            "desktop_handoff",
            document_id,
            receipt.app,
            EditSurface.DESKTOP_HANDLER.value,
            lat_ms,
        )
        return receipt

    def replay_offline_queue(
        self,
        max_batch: int = 32,
        raft_loop: Optional[asyncio.AbstractEventLoop] = None,
    ) -> ReplaySummary:
        def _apply(op: Any) -> None:
            p = op.payload
            cmd = OfficeJsCommand(
                document_id=p["document_id"],
                action="save",
                app=p["app"],
                content=p["content"],
                base_etag=p.get("base_etag", ""),
                author=p.get("author", "offline-replay"),
                conflict_policy=p.get("conflict_policy", "auto_merge_sections"),
                surface=EditSurface.OFFLINE_QUEUED.value,
                item_id=p.get("item_id", ""),
                drive_id=p.get("drive_id", "me"),
                title=p.get("title", ""),
            )
            commit = self.graph.save_document(cmd)
            self._record_diff_and_index(
                cmd.document_id,
                cmd.app,
                cmd.title or f"{cmd.document_id}.docx",
                commit["etag"],
                commit["content"],
                raft_loop=raft_loop,
            )
            self.breaker.record_success()
            self._emit_span(
                "offline_replay",
                cmd.document_id,
                cmd.app,
                EditSurface.OFFLINE_QUEUED.value,
                0.5,
                conflict_resolved=bool(commit["conflict_detected"]),
                queued_offline=False,
                status_ok=True,
            )

        summary = self.queue.drain(_apply, max_batch=max_batch, stop_on_error=True)
        if summary.replayed_count > 0 and self.queue.pending_count() == 0:
            self.breaker.reset()
        return summary

    def search_document_history(self, query_text: str, top_k: int = 5) -> List[Any]:
        return self.lance.query(
            query_text=query_text, top_k=top_k, partition=OFFICE_LANCE_PARTITION
        )

    def sync_circuit_breaker_script(
        self,
        command: str = "check",
        skill_id: str = "office365-sync",
        detail: Optional[str] = None,
    ) -> subprocess.CompletedProcess[str]:
        """Forwards Office 365 circuit health state to `scripts/circuit-breaker-governor.sh`."""
        script = _REPO_ROOT / "scripts" / "circuit-breaker-governor.sh"
        args = ["bash", str(script), command, skill_id]
        if detail is not None:
            args.append(detail)
        env = {
            **os.environ,
            "HGB_BRAIN_DIR": str(self.base_dir),
            "HGB_CB_STATE_DIR": str(self.governor.state_dir),
            "HGB_CB_REGISTRY": str(self.governor.registry_path),
            "WORKSPACE_ROOT": str(_REPO_ROOT),
        }
        return run_confined_subprocess(
            args,
            env=env,
            timeout=15.0,
            enforce_seccomp=False,
        )

    def close(self) -> None:
        self.queue.close()
        self.otel_daemon.close()
        with self._lock:
            self._snap_conn.close()
