#!/usr/bin/env python3
"""Integration & verification tests for Top 10 Open Source Office Productivity Softwares,
Apache Arrow / Mojo zero-copy mmap IPC, Mojo PID Adaptive Governor, MicroVM Sandbox, and OTel.
"""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.oss_office import (  # noqa: E402
    DriverCategory,
    OssOfficeCoordinator,
    TOP_10_OSS_SOFTWARES,
)
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.telemetry.otel_hardware_collector import EVENT_OSS_OFFICE  # noqa: E402


def _start_otel_collector_http_server(captured: list):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            n = int(self.headers.get("Content-Length", "0"))
            payload = json.loads(self.rfile.read(n).decode("utf-8"))
            captured.append({"path": self.path, "payload": payload})
            raw = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


class TestTop10OssOfficeIntegration(unittest.TestCase):
    def test_top10_classification_and_catalog_completeness(self) -> None:
        self.assertEqual(len(TOP_10_OSS_SOFTWARES), 10)
        cats = {k: v.category for k, v in TOP_10_OSS_SOFTWARES.items()}
        self.assertEqual(cats["libreoffice"], DriverCategory.HEADLESS_CLI_UNO)
        self.assertEqual(cats["calligra"], DriverCategory.HEADLESS_CLI_UNO)
        self.assertEqual(cats["pandoc"], DriverCategory.HEADLESS_CLI_UNO)

        self.assertEqual(cats["onlyoffice"], DriverCategory.WEB_WASM_CONTAINER)
        self.assertEqual(cats["collabora_nextcloud"], DriverCategory.WEB_WASM_CONTAINER)
        self.assertEqual(cats["cryptpad"], DriverCategory.WEB_WASM_CONTAINER)
        self.assertEqual(cats["etherpad"], DriverCategory.WEB_WASM_CONTAINER)
        self.assertEqual(cats["ethercalc"], DriverCategory.WEB_WASM_CONTAINER)

        self.assertEqual(cats["joplin"], DriverCategory.STRUCTURED_JSON_MARKDOWN)
        self.assertEqual(cats["logseq"], DriverCategory.STRUCTURED_JSON_MARKDOWN)

    def test_top10_arrow_mojo_ipc_microvm_otel_and_pid_protection(self) -> None:
        captured: list = []
        srv = _start_otel_collector_http_server(captured)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                otel = OtelSinkDaemon(
                    OtelSinkDaemonConfig(
                        apex_url=f"http://127.0.0.1:{srv.server_port}",
                        spool_dir=base / "spool",
                    )
                )
                coord = OssOfficeCoordinator(runtime_dir=base, otel_daemon=otel, repo_root=_REPO_ROOT)
                try:
                    samples = [
                        ("libreoffice", "spec.odt", b"<doc><p>LibreOffice UNO text</p></doc>", "odt", "markdown"),
                        ("onlyoffice", "kpi.xlsx", b"Node,P99\nalpha,4.1\nbeta,5.2", "xlsx", "csv"),
                        ("cryptpad", "pad.json", b'{"sections":["Encrypted note 1","Encrypted note 2"]}', "json_blocks", "markdown"),
                        ("etherpad", "chat.html", b"<p>Etherpad live collaborative line</p>", "html", "markdown"),
                        ("joplin", "runbook.md", b"---\ntitle: Joplin Ops\n---\nRestart workers safely", "markdown", "html"),
                        ("logseq", "daily.md", b"topic:: hagibis\n- Wire Arrow IPC\n- Run tests", "markdown", "markdown"),
                        ("calligra", "slides.odt", b"<p>Calligra deck block</p>", "odt", "html"),
                        ("collabora_nextcloud", "wopi.docx", b"Nextcloud WOPI draft line", "docx", "markdown"),
                        ("ethercalc", "calc.sc", b"version:1.5\ncell:A1:t:Host\ncell:B1:t:TempC\ncell:A2:t:edge0\ncell:B2:v:54", "socialcalc", "csv"),
                        ("pandoc", "paper.md", b"# Pandoc Spec\nCross-format compiler", "markdown", "html"),
                    ]

                    for idx, (sw, fname, payload, src_fmt, exp_fmt) in enumerate(samples):
                        res = coord.process_document(
                            software=sw,
                            document_id=f"py-oss-{idx}-{sw}",
                            filename=fname,
                            raw_bytes=payload,
                            source_format=src_fmt,
                            export_format=exp_fmt,
                            mem_used_pct=38.0,
                            cpu_load_pct=22.0,
                            sandbox_probe=(sw == "libreoffice"),
                        )
                        pkt = res["arrow_packet"]
                        self.assertGreaterEqual(pkt.num_rows, 1)
                        self.assertGreater(len(pkt.arrow_ipc_bytes), 64)
                        self.assertEqual(pkt.flatbuf_hgbf_bytes[4:8], b"HGBF")
                        self.assertTrue(res["exported_bytes"])
                        if coord.arrow_mojo.mojo_bridge is not None:
                            self.assertTrue(pkt.mojo_accelerated)
                            self.assertEqual(len(pkt.mojo_cosine_scores), pkt.num_rows)

                    # Verify PID governor protects against runaway memory/CPU load
                    coord.governor.reset()
                    with self.assertRaises(RuntimeError) as ctx:
                        coord.process_document(
                            software="libreoffice",
                            document_id="runaway-doc",
                            filename="huge.odt",
                            raw_bytes=b"heavy job",
                            mem_used_pct=94.0,
                            cpu_load_pct=97.0,
                        )
                    self.assertIn("Runaway threshold", str(ctx.exception))

                    # Verify OTel sink captured OSS-Office spans including throttle rejection
                    oss_events = [
                        e for e in coord.emitted_spans if e["event_type"] == EVENT_OSS_OFFICE
                    ]
                    self.assertEqual(len(oss_events), 11)
                    self.assertTrue(
                        any(c["path"].endswith("/otel/oss-office-events") for c in captured)
                    )

                    # Verify Phase 2 v5.0 direct zero-copy OSS Office -> HGBCOG03 cognitive tensor fabric -> Mojo NPU
                    doc_obj = coord.registry.driver("onlyoffice").load(
                        document_id="oss-cog-fabric-01",
                        filename="kpi.xlsx",
                        raw_bytes=b"Node,P99\nalpha,4.1\nbeta,5.2",
                        source_format="xlsx",
                    )
                    prototypes = [
                        [1.0 if i == 0 else 0.0 for i in range(16)],
                        [0.25 for _ in range(16)],
                    ]
                    stream_rep = coord.arrow_mojo.stream_document_to_cognitive_fabric(
                        doc_obj,
                        base / "oss_cognitive_fabric.shm",
                        prototypes=prototypes,
                        cpu_temp_c=54.0,
                    )
                    self.assertEqual(stream_rep["fabric_magic"], "HGBCOG03")
                    self.assertGreaterEqual(len(stream_rep["slots_written"]), 1)
                    self.assertEqual(len(stream_rep["routed_receipts"]), len(stream_rep["slots_written"]))
                finally:
                    coord.close()
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
