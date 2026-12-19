#!/usr/bin/env python3
"""End-to-end verification tests for Hagibis <-> Google Antigravity MCP Bridge."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.antigravity_mcp_bridge import (  # noqa: E402
    AntigravityBridgeConfig,
    AntigravityHagibisMcpBridge,
    MCP_PROTOCOL_VERSION,
)


class TestAntigravityHagibisMcpBridge(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = Path(self._tmp.name)
        self.cfg = AntigravityBridgeConfig(
            ext4_sandbox_root=self.tmp_dir / "sandbox",
            cognitive_shm_path=self.tmp_dir / "hgb_agy_cog.shm",
            outbox_db_path=self.tmp_dir / "outbox.db",
            otel_jsonl_path=self.tmp_dir / "otel.jsonl",
            allow_live_healer_subprocess=True,
        )
        self.bridge = AntigravityHagibisMcpBridge(self.cfg)

    def tearDown(self) -> None:
        self.bridge.close()
        self._tmp.cleanup()

    def test_mcp_initialize_and_tools_list_and_manifest_schema(self) -> None:
        init_resp = self.bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
        self.assertEqual(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)

        list_resp = self.bridge.handle_jsonrpc({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        names = {t["name"] for t in list_resp["result"]["tools"]}
        self.assertTrue(
            {
                "hagibis_mojo_npu_route",
                "hagibis_wasm_kernel_invoke",
                "hagibis_closed_loop_tune_and_heal",
                "hagibis_sandboxed_mutation_gate",
            }.issubset(names)
        )

        manifest_path = _REPO_ROOT / "integrations" / "antigravity_hagibis.mcp.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        self.assertTrue(manifest["vfat_safe_storage"])
        self.assertIn("hagibis-antigravity-bridge", manifest["mcpServers"])

    def test_zero_copy_arrow_shm_mojo_npu_routing_via_mcp(self) -> None:
        sample = [
            0.55, 0.58, 0.35, 0.25, 0.20, 0.05, 0.01, 0.04,
            0.65, 0.12, 0.18, 0.44, 0.30, 0.92, 0.0, 0.0,
        ]
        protos = [
            [1.0] + [0.0] * 15,
            sample,
            [(-0.5 if i % 2 == 0 else 0.5) for i in range(16)],
        ]
        resp = self.bridge.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {
                    "name": "hagibis_mojo_npu_route",
                    "arguments": {
                        "metrics": sample,
                        "prototypes": protos,
                        "cpu_temp_c": 52.0,
                        "npu_available": True,
                        "gpu_vram_free_mb": 2048.0,
                        "granted_capabilities": ["mojo:npu"],
                    },
                },
            }
        )
        self.assertFalse(resp["result"]["isError"], resp)
        sc = resp["result"]["structuredContent"]
        self.assertEqual(sc["best_prototype_idx"], 1)
        self.assertGreater(sc["cosine_similarity"], 0.95)
        self.assertTrue(sc["mojo_accelerated"])
        self.assertGreaterEqual(self.bridge.outbox.pending_count(channel="antigravity_bridge"), 1)

    def test_wasm_capability_manifest_enforcement_and_overbudget_denial(self) -> None:
        ok_resp = self.bridge.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "hagibis_wasm_kernel_invoke",
                    "arguments": {
                        "kernel": "arrow_vector_dot",
                        "args": {"a": [1.0, 2.0, 3.0], "b": [4.0, 5.0, 6.0]},
                        "requested_fuel": 500_000,
                        "granted_capabilities": ["wasm:invoke"],
                    },
                },
            }
        )
        self.assertFalse(ok_resp["result"]["isError"], ok_resp)
        sc = ok_resp["result"]["structuredContent"]
        self.assertAlmostEqual(sc["output"], 32.0, places=5)
        self.assertEqual(len(sc["manifest_attestation"]["artifact_sha256"]), 64)

        # Over-budget fuel MUST be rejected by plugins/wasm/arrow_vector_dot.capabilities.json
        deny_fuel = self.bridge.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "hagibis_wasm_kernel_invoke",
                    "arguments": {
                        "kernel": "arrow_vector_dot",
                        "args": {"a": [1.0], "b": [1.0]},
                        "requested_fuel": 99_000_000,
                        "granted_capabilities": ["wasm:invoke"],
                    },
                },
            }
        )
        self.assertTrue(deny_fuel["result"]["isError"])

        # Unauthorized network egress MUST be rejected
        deny_net = self.bridge.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "hagibis_wasm_kernel_invoke",
                    "arguments": {
                        "kernel": "calculator",
                        "args": {"a": 2, "b": 3},
                        "requested_network_hosts": ["169.254.169.254"],
                        "granted_capabilities": ["wasm:invoke"],
                    },
                },
            }
        )
        self.assertTrue(deny_net["result"]["isError"])

    def test_closed_loop_otel_mojo_pid_governor_and_healer_trigger(self) -> None:
        bus_events = []
        self.bridge.bus.subscribe("antigravity.closed_loop.*", lambda ev: bus_events.append(ev))

        resp = self.bridge.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "hagibis_closed_loop_tune_and_heal",
                    "arguments": {
                        "latency_ms": 145.0,
                        "failure_rate": 0.6,
                        "cpu_temp_c": 84.0,
                        "psi_mem_avg10": 22.0,
                        "compiler_error_code": "E0308",
                        "trigger_healer": True,
                        "granted_capabilities": ["governor:tune", "healer:invoke"],
                    },
                },
            }
        )
        self.assertFalse(resp["result"]["isError"], resp)
        sc = resp["result"]["structuredContent"]
        self.assertTrue(sc["governor"]["mojo_accelerated"])
        self.assertTrue(sc["healer"]["triggered"])
        self.assertEqual(sc["healer"]["exit_code"], 0)
        self.assertEqual(len(bus_events), 1)
        self.assertTrue(self.cfg.otel_jsonl_path.is_file())

    def test_sandboxed_mutation_gate_approves_clean_and_blocks_unsafe_code(self) -> None:
        clean = self.bridge.evaluate_mutation_gate(
            language="python",
            source_code="def dot(a, b):\n    return sum(x * y for x, y in zip(a, b))\n",
            granted_capabilities=("mutation:verify",),
        )
        self.assertTrue(clean.approved, clean.reasons)
        self.assertEqual(len(clean.code_sha256), 64)

        unsafe_py = self.bridge.evaluate_mutation_gate(
            language="python",
            source_code="import subprocess\nsubprocess.Popen(['id'])\n",
            outbound_urls=["http://169.254.169.254/latest/meta-data/"],
            granted_capabilities=("mutation:verify",),
        )
        self.assertFalse(unsafe_py.approved)
        self.assertTrue(any("ast_forbidden_import: subprocess" in r for r in unsafe_py.reasons))
        self.assertTrue(any("ssrf_guard:" in r for r in unsafe_py.reasons))

        unsafe_rs = self.bridge.evaluate_mutation_gate(
            language="rust",
            source_code='fn bad() { std::process::Command::new("sh").status().ok(); }',
            granted_capabilities=("mutation:verify",),
        )
        self.assertFalse(unsafe_rs.approved)
        self.assertTrue(any("rust_forbidden_token" in r for r in unsafe_rs.reasons))


if __name__ == "__main__":
    unittest.main()
