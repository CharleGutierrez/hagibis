"""End-to-end integration tests for Hermes Reflection, OpenClaw DOM, JIT Wasm & Visual OTel."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.dynamic_wasm_jit_sandbox import (  # noqa: E402
    WasmJitSandboxError,
    build_arithmetic_or_transform_wat,
    register_jit_wasm_tool,
)
from integrations.hermes_reflection_bridge import HermesReflectionBridge  # noqa: E402
from integrations.openclaw_dom_bridge import OpenClawDomAutomationBridge  # noqa: E402
from integrations.planetary_ontology_graph import PlanetaryOntologyGraph  # noqa: E402
from integrations.security_sandbox_guard import SandboxSecurityError  # noqa: E402
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    EVENT_VISUAL_TELEMETRY,
    build_visual_telemetry_event,
)


class TestHermesOpenClawIntegration(unittest.TestCase):
    # 1. Hermes reflection -> Mojo NPU batch dot -> PlanetaryOntologyGraph memory
    def test_hermes_reflection_persists_to_ontology_and_uses_mojo(self) -> None:
        graph = PlanetaryOntologyGraph()  # in-memory SQLite WAL
        bridge = HermesReflectionBridge(graph, max_attempts=3)

        r_oauth = bridge.reflect_and_record(
            source_component="erp_suite",
            provider="microsoft_graph",
            operation="sync_calendar",
            error_message="401 Unauthorized: OAuth token expired",
            error_code=401,
            retryable=True,
            attempt=1,
            resolved_successfully=True,
        )
        self.assertEqual(r_oauth.action, "refresh_oauth_token")
        self.assertTrue(r_oauth.mojo_accelerated)
        self.assertIsNotNone(graph.get_node(r_oauth.failure_node_id))
        self.assertIsNotNone(graph.get_node(r_oauth.remediation_node_id))

        r_poison = bridge.reflect_and_record(
            source_component="erp_suite",
            provider="sap",
            operation="post_invoice",
            error_message="Invalid poisoned schema payload",
            error_code=422,
            retryable=False,
            attempt=1,
        )
        self.assertEqual(r_poison.action, "quarantine_dlq_and_alert")

        # Anti-loop escalation triggers after max_attempts
        for att in range(1, 5):
            r_loop = bridge.reflect_and_record(
                source_component="erp_suite",
                provider="odoo",
                operation="flaky_sync",
                error_message="503 timeout",
                error_code=503,
                retryable=True,
                attempt=att,
            )
        self.assertTrue(r_loop.escalated)
        self.assertEqual(r_loop.action, "quarantine_dlq_and_alert")

    # 2. OpenClaw DOM parser -> SSRF guard -> Mojo-verified HGBF FlatBuffer stream
    def test_openclaw_dom_bridge_ssrf_and_mojo_flatbuf_verification(self) -> None:
        dom = OpenClawDomAutomationBridge()
        html = (
            "<html><head><title>SAP Console</title></head>"
            "<body><h1>Active Orders</h1><form><input id='q'/><button id='go'>Search</button></form>"
            "<a id='exp' href='https://example.com/export'>Export</a></body></html>"
        )
        env = dom.extract_and_stream_flatbuf("https://example.com/orders", html)
        self.assertEqual(env.title, "SAP Console")
        self.assertTrue(env.flatbuf_verified_by_mojo)
        self.assertEqual(env.flatbuf_elem_count, 8)
        self.assertEqual(env.flatbuf_bytes[4:8], b"HGBF")
        self.assertGreaterEqual(len(env.elements), 3)

        # SSRF / unsafe scheme blocked
        with self.assertRaises(SandboxSecurityError):
            dom.extract_and_stream_flatbuf("http://169.254.169.254/latest/meta-data/", html)
        with self.assertRaises(SandboxSecurityError):
            dom.extract_and_stream_flatbuf("file:///etc/passwd", html)

    # 3. Dynamic JIT Wasm tool generation & eBPF W^X capability manifest
    def test_jit_wasm_tool_registration_and_forbidden_import_rejection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_wasm_jit_") as tmp:
            pdir = Path(tmp)
            wat = build_arithmetic_or_transform_wat("custom_fma_score", op="fma")
            art = register_jit_wasm_tool(
                "custom_fma_score",
                wat,
                plugins_dir=pdir,
                fuel_limit=200_000,
                max_memory_bytes=1_048_576,
            )
            self.assertTrue(art.wat_path.is_file())
            self.assertTrue(art.manifest_path.is_file())
            manifest = json.loads(art.manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["ebpf_sandbox"]["bpf_map"], "hgb_wasm_mem_regions")
            self.assertFalse(manifest["ebpf_sandbox"]["allow_exec"])
            self.assertTrue(manifest["ebpf_sandbox"]["enforce_wx"])
            self.assertEqual(manifest["allowed_network_hosts"], [])

            # Forbidden WASI socket import must be rejected
            bad_wat = '(module (import "wasi_snapshot_preview1" "sock_recv" (func)))'
            with self.assertRaises(WasmJitSandboxError):
                register_jit_wasm_tool("evil_sock_tool", bad_wat, plugins_dir=pdir)

            # Outbound network egress must be rejected
            with self.assertRaises(WasmJitSandboxError):
                register_jit_wasm_tool(
                    "net_tool", wat, plugins_dir=pdir, allowed_network_hosts=["example.com"]
                )

    # 4. Multi-modal visual screenshot & UI error telemetry ingestion
    def test_visual_telemetry_event_bundles_hardware_and_ui_errors(self) -> None:
        fake_png = b"\x89PNG\r\n\x1a\n" + b"\x40" * 128
        ev = build_visual_telemetry_event(
            image_bytes=fake_png,
            source="openclaw_headless",
            width=1280,
            height=720,
            ui_error_detected=True,
            detected_error_labels=["HTTP_500_BANNER", "MODAL_TIMEOUT"],
            include_thumbnail_b64=True,
        )
        self.assertEqual(ev.event_type, EVENT_VISUAL_TELEMETRY)
        self.assertEqual(ev.severity, "WARN")
        self.assertIsNotNone(ev.hardware_sample)
        self.assertTrue(ev.attributes["visual.ui_error_detected"])
        self.assertIn("HTTP_500_BANNER", ev.attributes["visual.detected_error_labels"])
        self.assertIn("visual.thumbnail_b64", ev.attributes)
        otlp = ev.to_otlp_envelope()
        self.assertIn("otlp_resource_spans", otlp)
        self.assertIn("otlp_resource_metrics", otlp)


if __name__ == "__main__":
    unittest.main()
