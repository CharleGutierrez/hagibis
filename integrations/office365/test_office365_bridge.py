#!/usr/bin/env python3
"""Unit & integration tests for the Hagibis Microsoft Office 365 Python Bridge."""

from __future__ import annotations

import asyncio
import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
for _p in (_REPO_ROOT, _REPO_ROOT / "skills" / "vector-lancedb"):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from integrations.office365 import (  # noqa: E402
    DesktopProtocolLauncher,
    Office365SyncService,
    OfficeDocumentRef,
    OfficeGraphConfig,
    OfficeJsCommand,
    OfficeSyncConfig,
    build_office_protocol_uri,
    parse_office_protocol_uri,
)
from integrations.telemetry.otel_hardware_collector import EVENT_OFFICE365_SYNC  # noqa: E402


class _MockGraphState:
    def __init__(self) -> None:
        self.force_503 = False
        self.otel_events: list[dict] = []
        self.items = {
            "spec-1": {
                "id": "spec-1",
                "name": "ArchitectureSpec.docx",
                "eTag": '"v1"',
                "version": 1,
                "webUrl": "https://tenant.sharepoint.com/sites/eng/ArchitectureSpec.docx",
                "content": "# Spec\nInitial paragraph",
            }
        }


def _start_mock_servers(state: _MockGraphState):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, body: dict, headers: dict | None = None) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            if headers:
                for k, v in headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:  # noqa: N802
            if state.force_503:
                self._send_json(503, {"error": "injected outage"})
                return
            parts = self.path.split("/")
            if len(parts) >= 5 and parts[-1] == "content":
                item = state.items.get(parts[-2])
                if not item:
                    self._send_json(404, {"error": "not found"})
                    return
                raw = item["content"].encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            item = state.items.get(parts[-1])
            if not item:
                self._send_json(404, {"error": "not found"})
                return
            self._send_json(200, item)

        def do_PUT(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            payload = self.rfile.read(length).decode("utf-8")
            if state.force_503:
                self._send_json(503, {"error": "injected outage"})
                return
            parts = self.path.split("/")
            item_id = parts[-2]
            item = state.items.setdefault(
                item_id,
                {
                    "id": item_id,
                    "name": f"{item_id}.docx",
                    "eTag": '"v0"',
                    "version": 0,
                    "webUrl": f"https://tenant.sharepoint.com/{item_id}.docx",
                    "content": "",
                },
            )
            if_match = self.headers.get("If-Match", "")
            if if_match and if_match != item["eTag"]:
                self._send_json(412, {"error": "eTag mismatch"}, headers={"ETag": item["eTag"]})
                return
            item["version"] += 1
            item["eTag"] = f'"v{item["version"]}"'
            item["content"] = payload
            self._send_json(200, item, headers={"ETag": item["eTag"]})

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8")
            state.otel_events.append({"path": self.path, "body": json.loads(raw)})
            self._send_json(200, {"ok": True})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


class TestOffice365Integration(unittest.TestCase):
    def test_desktop_protocol_uri_builder_and_security(self) -> None:
        word_uri = build_office_protocol_uri(
            "word", "https://contoso.sharepoint.com/sites/eng/Tech Spec.docx", mode="ofe"
        )
        self.assertEqual(
            word_uri,
            "ms-word:ofe|u|https://contoso.sharepoint.com/sites/eng/Tech%20Spec.docx",
        )
        app, mode, target = parse_office_protocol_uri(word_uri)
        self.assertEqual((app, mode), ("word", "ofe"))
        self.assertIn("Tech Spec.docx", target)

        excel_uri = build_office_protocol_uri("excel", "/tmp/telemetry_budget.xlsx", mode="ofe")
        self.assertEqual(excel_uri, "ms-excel:ofe|u|file:///tmp/telemetry_budget.xlsx")

        with self.assertRaises(ValueError):
            build_office_protocol_uri("word", "/tmp/../etc/shadow")
        with self.assertRaises(ValueError):
            build_office_protocol_uri("word", "https://ok.com/a.docx;rm -rf /")

        launcher = DesktopProtocolLauncher()
        receipt = launcher.launch(
            "spec-1", "excel", "/tmp/telemetry_budget.xlsx", mode="ofe", dry_run=True
        )
        self.assertEqual(receipt.protocol_uri, excel_uri)
        self.assertFalse(receipt.launched)

    def test_graph_api_sync_conflict_resilience_lancedb_and_otel(self) -> None:
        state = _MockGraphState()
        server = _start_mock_servers(state)
        port = server.server_port
        try:
            with tempfile.TemporaryDirectory() as tmp:
                from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig

                otel_daemon = OtelSinkDaemon(
                    OtelSinkDaemonConfig(
                        apex_url=f"http://127.0.0.1:{port}",
                        spool_dir=Path(tmp) / "otel_spool",
                    )
                )
                service = Office365SyncService(
                    OfficeSyncConfig(
                        runtime_dir=Path(tmp),
                        graph_config=OfficeGraphConfig(
                            graph_base_url=f"http://127.0.0.1:{port}/v1.0",
                            bearer_token="unit-test-token",
                        ),
                        failure_trip_threshold=2,
                    ),
                    otel_daemon=otel_daemon,
                )
                try:
                    # 1. Open document handshake
                    opened = service.open_document(
                        OfficeDocumentRef(
                            document_id="spec-1",
                            title="ArchitectureSpec.docx",
                            app="word",
                            item_id="spec-1",
                        )
                    )
                    self.assertEqual(opened.etag, '"v1"')

                    # 2. Save document -> diff snapshot + LanceDB index + OTel span
                    res1 = service.save_document(
                        OfficeJsCommand(
                            document_id="spec-1",
                            action="save",
                            app="word",
                            title="ArchitectureSpec.docx",
                            item_id="spec-1",
                            content="# Spec\nInitial paragraph\nAdded Excel KPI telemetry binding",
                            base_etag='"v1"',
                        )
                    )
                    self.assertEqual(res1.new_etag, '"v2"')
                    self.assertFalse(res1.queued_offline)
                    self.assertFalse(res1.conflict_detected)
                    self.assertGreaterEqual(res1.added_lines, 2)
                    self.assertEqual(service.lance.count(), 1)

                    hits = service.search_document_history("Excel KPI telemetry binding", top_k=2)
                    self.assertGreaterEqual(len(hits), 1)
                    self.assertEqual(hits[0].path_id, res1.snapshot_id)

                    # 3. Conflict handling (stale eTag -> HTTP 412 -> auto_merge_sections -> retry)
                    res2 = service.save_document(
                        OfficeJsCommand(
                            document_id="spec-1",
                            action="save",
                            app="word",
                            title="ArchitectureSpec.docx",
                            item_id="spec-1",
                            content="Coauthor budget paragraph",
                            base_etag='"v1"',
                        )
                    )
                    self.assertTrue(res2.conflict_detected)
                    self.assertEqual(res2.conflict_resolution, "auto_merged_sections")
                    self.assertIn("Added Excel KPI telemetry binding", res2.resolved_content)
                    self.assertIn("Coauthor budget paragraph", res2.resolved_content)

                    # 4. Network dropout -> graceful queue into SPSC SHM + SQLite WAL + circuit breaker
                    state.force_503 = True
                    res_off1 = service.save_document(
                        OfficeJsCommand(
                            document_id="spec-1",
                            action="save",
                            app="word",
                            title="ArchitectureSpec.docx",
                            item_id="spec-1",
                            content="Offline draft while tunnel down 1",
                        )
                    )
                    res_off2 = service.save_document(
                        OfficeJsCommand(
                            document_id="spec-1",
                            action="save",
                            app="word",
                            title="ArchitectureSpec.docx",
                            item_id="spec-1",
                            content="Offline draft while tunnel down 2",
                        )
                    )
                    self.assertTrue(res_off1.queued_offline)
                    self.assertTrue(res_off2.queued_offline)
                    self.assertEqual(service.queue.pending_count(), 2)
                    self.assertEqual(service.breaker.state.value, "OPEN")

                    # 5. Recovery replay drains queue cleanly and resets breaker
                    state.force_503 = False
                    replay = service.replay_offline_queue()
                    self.assertEqual(replay.replayed_count, 2)
                    self.assertEqual(replay.failed_count, 0)
                    self.assertEqual(replay.remaining_depth, 0)
                    self.assertEqual(service.breaker.state.value, "CLOSED")

                    # 6. Verify OTel events delivered into OTelSinkDaemon / APEX streamer
                    office_events = [
                        e for e in service.emitted_otel_events if e["event_type"] == EVENT_OFFICE365_SYNC
                    ]
                    self.assertGreaterEqual(len(office_events), 5)
                    self.assertTrue(
                        any(
                            e["path"].endswith("/otel/office365-events")
                            for e in state.otel_events
                        )
                    )

                    # 7. Verify scripts/circuit-breaker-governor.sh integrates cleanly with OTel/workspace
                    cb_proc = service.sync_circuit_breaker_script("check", "office365-sync")
                    self.assertEqual(cb_proc.returncode, 0, msg=cb_proc.stderr)
                    cooldown_proc = service.sync_circuit_breaker_script(
                        "calculate-adaptive-cooldown", "office365-sync"
                    )
                    self.assertEqual(cooldown_proc.returncode, 0, msg=cooldown_proc.stderr)
                finally:
                    service.close()
        finally:
            server.shutdown()
            server.server_close()

    def test_raft_lancedb_cluster_replication_on_office_save(self) -> None:
        from raft_lancedb_sync import (
            EventDrivenRaftLanceCoordinator,
            LanceDbLocalDataset,
        )

        async def _run() -> None:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                service = Office365SyncService(
                    OfficeSyncConfig(runtime_dir=base / "office", vector_dim=32)
                )
                n1 = EventDrivenRaftLanceCoordinator(
                    "office-n1", LanceDbLocalDataset.open_or_create(base / "n1.lance", dimension=32)
                )
                n2 = EventDrivenRaftLanceCoordinator(
                    "office-n2", LanceDbLocalDataset.open_or_create(base / "n2.lance", dimension=32)
                )
                n3 = EventDrivenRaftLanceCoordinator(
                    "office-n3", LanceDbLocalDataset.open_or_create(base / "n3.lance", dimension=32)
                )
                ep1, ep2, ep3 = await n1.start(), await n2.start(), await n3.start()
                try:
                    n1.register_peer("office-n2", ep2)
                    n1.register_peer("office-n3", ep3)
                    n2.register_peer("office-n1", ep1)
                    n2.register_peer("office-n3", ep3)
                    n3.register_peer("office-n1", ep1)
                    n3.register_peer("office-n2", ep2)

                    await n1.elect_leader()
                    await n2.subscribe_to_peer("office-n1")
                    await n3.subscribe_to_peer("office-n1")

                    service.raft_coordinator = n1
                    loop = asyncio.get_running_loop()
                    res = await asyncio.to_thread(
                        service.save_document,
                        OfficeJsCommand(
                            document_id="raft-budget-sheet",
                            action="save",
                            app="excel",
                            title="Q4_Telemetry.xlsx",
                            content="Region,LatencyMs\nUS-East,4.2",
                        ),
                        loop,
                    )
                    self.assertFalse(res.queued_offline)
                    await asyncio.gather(
                        n2.wait_for_applied_index(1, timeout=3.0),
                        n3.wait_for_applied_index(1, timeout=3.0),
                    )
                    self.assertEqual(n1.dataset.count(), 1)
                    self.assertEqual(n2.dataset.count(), 1)
                    self.assertEqual(n3.dataset.count(), 1)
                finally:
                    service.close()
                    await n1.stop()
                    await n2.stop()
                    await n3.stop()

        asyncio.run(_run())

    def test_office_graph_rejects_ssrf_and_non_http_urls(self) -> None:
        from integrations.office365.office_graph_client import (
            OfficeDocumentRef,
            OfficeGraphClient,
            OfficeGraphConfig,
        )

        for bad_url in (
            "http://169.254.169.254/latest/meta-data",
            "http://[fd00:ec2::254]/latest/meta-data",
            "file:///etc/passwd",
        ):
            client = OfficeGraphClient(OfficeGraphConfig(graph_base_url=bad_url))
            with self.assertRaises(ValueError):
                client.open_document(OfficeDocumentRef(document_id="ssrf-doc", title="SSRF"))


if __name__ == "__main__":
    unittest.main()
