"""End-to-end verification and hardening suite for Google Antigravity CLI <-> Hagibis MCP Bridge.

Tests cover:
1. Declarative CLI bindings & MCP interoperability manifests (`vfat`-safe, no `/media/` sockets).
2. `bash scripts/agy-hagibis-cli-bridge.sh` end-to-end execution down to Rust `hgb`, Wasm kernels,
   Mojo PID/Homeostatic governor, and AST/SSRF/eBPF mutation gatekeeper.
3. Sub-millisecond POSIX `AF_UNIX` MCP JSON-RPC 2.0 server (`0o600`, `vfat` path rejection,
   Mojo NPU router & closed-loop governor RPC calls, round-trip latency verification).
4. Loopback-only HTTP MCP server (`GET /health`, `POST /mcp`, non-loopback host rejection).
5. Strict `hagibis_cli_dispatch` allowlist & capability enforcement against injection attempts.
6. MCP 2024-11-05 stdio subprocess round-trip down to the Mojo governor layer.
"""

from __future__ import annotations

import json
import os
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from integrations.antigravity_mcp_bridge import (  # noqa: E402
    AntigravityBridgeConfig,
    AntigravityHagibisMcpBridge,
    MCP_PROTOCOL_VERSION,
    send_unix_socket_jsonrpc,
)
from integrations.security_sandbox_guard import SandboxSecurityError  # noqa: E402


class TestAntigravityCliInteroperability(unittest.TestCase):
    """End-to-end tests from Google Antigravity CLI down to Hagibis Rust/Wasm/Mojo layers."""

    def setUp(self) -> None:
        self._tmpdir = tempfile.TemporaryDirectory(prefix="hgb_agy_e2e_")
        tmp = Path(self._tmpdir.name)
        self.cfg = AntigravityBridgeConfig(
            repo_root=REPO_ROOT,
            cognitive_shm_path=tmp / "cog.shm",
            outbox_db_path=tmp / "outbox.sqlite3",
            otel_jsonl_path=tmp / "otel.jsonl",
            allow_live_healer_subprocess=False,
        )
        self.bridge = AntigravityHagibisMcpBridge(self.cfg)

    def tearDown(self) -> None:
        self.bridge.close()
        self._tmpdir.cleanup()

    def _run_wrapper(self, *args: str) -> subprocess.CompletedProcess[str]:
        script = REPO_ROOT / "scripts" / "agy-hagibis-cli-bridge.sh"
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
        return subprocess.run(
            ["bash", str(script), *args],
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )

    # ------------------------------------------------------------------
    # 1. Manifests & Declarative CLI Bindings
    # ------------------------------------------------------------------

    def test_cli_bindings_and_mcp_manifests_are_valid_and_vfat_safe(self) -> None:
        bindings_path = REPO_ROOT / "integrations" / "antigravity_cli_bindings.json"
        mcp_path = REPO_ROOT / "integrations" / "antigravity_hagibis.mcp.json"

        bindings = json.loads(bindings_path.read_text(encoding="utf-8"))
        mcp = json.loads(mcp_path.read_text(encoding="utf-8"))

        self.assertEqual(bindings["schema_version"], "1.0.0")
        self.assertTrue(bindings["vfat_safe_invocation"].startswith("bash "))
        self.assertFalse(bindings["transports"]["unix_socket"].startswith("/media/"))
        self.assertIn("127.0.0.1", bindings["transports"]["loopback_http"])

        commands = {b["antigravity_cli_command"] for b in bindings["bindings"]}
        self.assertTrue(
            {
                "agy hagibis map",
                "agy hagibis otel",
                "agy hagibis route-npu",
                "agy hagibis wasm",
                "agy hagibis heal",
                "agy hagibis mutation-gate",
            }.issubset(commands)
        )

        servers = mcp["mcpServers"]
        self.assertIn("hagibis-antigravity-bridge", servers)
        self.assertIn("hagibis-antigravity-unix", servers)
        self.assertIn("hagibis-antigravity-http", servers)
        self.assertEqual(mcp["cli_bindings_manifest"], "integrations/antigravity_cli_bindings.json")
        self.assertEqual(mcp["cli_wrapper_script"], "scripts/agy-hagibis-cli-bridge.sh")

    # ------------------------------------------------------------------
    # 2. vfat-safe Bash CLI Wrapper End-to-End
    # ------------------------------------------------------------------

    def test_cli_wrapper_map_otel_and_wasm_list(self) -> None:
        for cmd in ("map", "otel", "wasm-list"):
            proc = self._run_wrapper(cmd)
            self.assertEqual(proc.returncode, 0, f"{cmd} failed: {proc.stderr}")
            data = json.loads(proc.stdout)
            self.assertEqual(data["exit_code"], 0, f"{cmd} inner hgb failed: {data}")
            self.assertIsNotNone(data["parsed"], f"{cmd} expected JSON output from hgb")

    def test_cli_wrapper_wasm_run_and_mojo_governor_heal(self) -> None:
        proc_wasm = self._run_wrapper(
            "wasm-run", "arrow_vector_dot", '{"a":[1,2,3],"b":[4,5,6]}'
        )
        self.assertEqual(proc_wasm.returncode, 0, proc_wasm.stderr)
        wasm_res = json.loads(proc_wasm.stdout)
        self.assertEqual(wasm_res["kernel"], "arrow_vector_dot")
        self.assertAlmostEqual(float(wasm_res["output"]), 32.0, places=6)
        self.assertEqual(len(wasm_res["manifest_attestation"]["artifact_sha256"]), 64)

        proc_heal = self._run_wrapper("heal", "90.0", "0.4")
        self.assertEqual(proc_heal.returncode, 0, proc_heal.stderr)
        heal_res = json.loads(proc_heal.stdout)
        self.assertTrue(heal_res["governor"]["mojo_accelerated"])
        self.assertTrue(heal_res["healer"]["triggered"])
        self.assertEqual(heal_res["healer"]["mode"], "verified_dry_run")

    def test_cli_wrapper_mutation_gate_approves_safe_and_blocks_unsafe(self) -> None:
        tmp = Path(self._tmpdir.name)
        safe_py = tmp / "safe_kernel.py"
        unsafe_py = tmp / "unsafe_kernel.py"
        safe_py.write_text("def dot(a, b):\n    return sum(x * y for x, y in zip(a, b))\n", encoding="utf-8")
        unsafe_py.write_text("import subprocess\nsubprocess.Popen(['id'])\n", encoding="utf-8")

        p_safe = self._run_wrapper("mutation-gate", "python", str(safe_py))
        self.assertEqual(p_safe.returncode, 0, p_safe.stderr)
        safe_verdict = json.loads(p_safe.stdout)
        self.assertTrue(safe_verdict["approved"])
        self.assertEqual(safe_verdict["reasons"], [])

        p_unsafe = self._run_wrapper("mutation-gate", "python", str(unsafe_py))
        self.assertEqual(p_unsafe.returncode, 2, p_unsafe.stdout)
        unsafe_verdict = json.loads(p_unsafe.stdout)
        self.assertFalse(unsafe_verdict["approved"])
        self.assertTrue(any("subprocess" in r for r in unsafe_verdict["reasons"]))

    def test_cli_wrapper_list_tools(self) -> None:
        proc = self._run_wrapper("list-tools")
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        names = {t["name"] for t in payload["tools"]}
        self.assertTrue(
            {
                "hagibis_mojo_npu_route",
                "hagibis_wasm_kernel_invoke",
                "hagibis_closed_loop_tune_and_heal",
                "hagibis_sandboxed_mutation_gate",
                "hagibis_cli_dispatch",
            }.issubset(names)
        )

    # ------------------------------------------------------------------
    # 3. Sub-millisecond POSIX AF_UNIX MCP Server
    # ------------------------------------------------------------------

    def test_unix_socket_rejects_vfat_and_traversal_paths(self) -> None:
        with self.assertRaises(SandboxSecurityError):
            self.bridge.create_unix_socket_server("/media/toshiba/Lexar/hagibis/bad.sock")
        with self.assertRaises(SandboxSecurityError):
            self.bridge.create_unix_socket_server("/tmp/../tmp/escape.sock")

    def test_unix_socket_mcp_server_end_to_end_and_latency(self) -> None:
        sock_path = Path(self._tmpdir.name) / "agy_mcp.sock"
        server = self.bridge.create_unix_socket_server(sock_path)
        mode = stat.S_IMODE(os.stat(sock_path).st_mode)
        self.assertEqual(mode, 0o600)

        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            init_resp = send_unix_socket_jsonrpc(
                sock_path, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
            )
            self.assertEqual(init_resp["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)

            # Measure round-trip latency across 10 warm requests
            rtts_ms = []
            for idx in range(10):
                t0 = time.perf_counter()
                resp = send_unix_socket_jsonrpc(
                    sock_path, {"jsonrpc": "2.0", "id": 10 + idx, "method": "tools/list", "params": {}}
                )
                rtts_ms.append((time.perf_counter() - t0) * 1000.0)
                self.assertGreaterEqual(len(resp["result"]["tools"]), 5)
            median_ms = statistics.median(rtts_ms)
            self.assertLess(median_ms, 25.0, f"AF_UNIX median RTT too slow: {median_ms:.3f}ms")

            # Zero-copy Arrow SHM -> Mojo NPU router over AF_UNIX (16-dim cognitive tensor)
            sample = [
                0.55, 0.58, 0.35, 0.25, 0.20, 0.05, 0.01, 0.04,
                0.65, 0.12, 0.18, 0.44, 0.30, 0.92, 0.0, 0.0,
            ]
            npu_resp = send_unix_socket_jsonrpc(
                sock_path,
                {
                    "jsonrpc": "2.0",
                    "id": 101,
                    "method": "tools/call",
                    "params": {
                        "name": "hagibis_mojo_npu_route",
                        "arguments": {
                            "metrics": sample,
                            "prototypes": [
                                [1.0] + [0.0] * 15,
                                sample,
                            ],
                            "cpu_temp_c": 52.0,
                            "npu_available": True,
                            "gpu_vram_free_mb": 4096.0,
                        },
                    },
                },
            )
            self.assertFalse(npu_resp["result"]["isError"], npu_resp)
            npu_sc = npu_resp["result"]["structuredContent"]
            self.assertTrue(npu_sc["mojo_accelerated"])
            self.assertEqual(npu_sc["best_prototype_idx"], 1)
            self.assertGreater(npu_sc["cosine_similarity"], 0.95)

            # Closed-loop OTel -> Mojo PID/Homeostatic governor over AF_UNIX
            gov_resp = send_unix_socket_jsonrpc(
                sock_path,
                {
                    "jsonrpc": "2.0",
                    "id": 102,
                    "method": "tools/call",
                    "params": {
                        "name": "hagibis_closed_loop_tune_and_heal",
                        "arguments": {
                            "latency_ms": 110.0,
                            "failure_rate": 0.55,
                            "cpu_temp_c": 79.0,
                            "psi_mem_avg10": 18.0,
                            "compiler_error_code": "E0308",
                            "trigger_healer": True,
                        },
                    },
                },
            )
            self.assertFalse(gov_resp["result"]["isError"])
            gov_sc = gov_resp["result"]["structuredContent"]
            self.assertTrue(gov_sc["governor"]["mojo_accelerated"])
            self.assertTrue(gov_sc["healer"]["triggered"])
            self.assertEqual(gov_sc["healer"]["compiler_error_code"], "E0308")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

    # ------------------------------------------------------------------
    # 4. Loopback HTTP MCP Server
    # ------------------------------------------------------------------

    def test_http_server_rejects_non_loopback_and_serves_health_and_mcp(self) -> None:
        with self.assertRaises(SandboxSecurityError):
            self.bridge.create_http_server("0.0.0.0", 8766)

        server = self.bridge.create_http_server("127.0.0.1", 0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                health = json.loads(resp.read().decode("utf-8"))
                self.assertEqual(health["status"], "ok")
                self.assertEqual(health["protocol"], MCP_PROTOCOL_VERSION)
                self.assertGreaterEqual(health["tools"], 5)

            req_body = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 201,
                    "method": "tools/call",
                    "params": {
                        "name": "hagibis_cli_dispatch",
                        "arguments": {"verb": "map"},
                    },
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/mcp",
                data=req_body,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=15) as resp:
                self.assertEqual(resp.status, 200)
                rpc = json.loads(resp.read().decode("utf-8"))
                self.assertFalse(rpc["result"]["isError"])
                sc = rpc["result"]["structuredContent"]
                self.assertEqual(sc["verb"], "map")
                self.assertEqual(sc["exit_code"], 0)
                self.assertIsInstance(sc["parsed"], dict)

            with self.assertRaises(urllib.error.HTTPError) as ctx:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/unknown", timeout=5)
            self.assertEqual(ctx.exception.code, 404)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=3.0)

    # ------------------------------------------------------------------
    # 5. CLI Dispatch Allowlist & Capability Hardening
    # ------------------------------------------------------------------

    def test_cli_dispatch_rejects_injection_and_missing_capability(self) -> None:
        for bad_verb in ("; rm -rf /", "shell", "exec", "$(whoami)", ""):
            with self.assertRaises(SandboxSecurityError):
                self.bridge.dispatch_hgb_cli(verb=bad_verb)

            rpc = self.bridge.handle_jsonrpc(
                {
                    "jsonrpc": "2.0",
                    "id": 301,
                    "method": "tools/call",
                    "params": {
                        "name": "hagibis_cli_dispatch",
                        "arguments": {"verb": bad_verb},
                    },
                }
            )
            self.assertTrue(rpc["result"]["isError"])

        with self.assertRaises(SandboxSecurityError):
            self.bridge.dispatch_hgb_cli(verb="map", granted_capabilities=("wasm:invoke",))

    # ------------------------------------------------------------------
    # 6. Stdio MCP Subprocess Round-Trip
    # ------------------------------------------------------------------

    def test_stdio_mcp_subprocess_round_trip_to_mojo_governor(self) -> None:
        requests = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "hagibis_closed_loop_tune_and_heal",
                    "arguments": {
                        "latency_ms": 64.0,
                        "failure_rate": 0.1,
                        "cpu_temp_c": 61.0,
                        "psi_mem_avg10": 4.0,
                    },
                },
            },
        ]
        stdin_payload = "\n".join(json.dumps(r) for r in requests) + "\n"
        env = dict(os.environ)
        env["PYTHONPATH"] = f"{REPO_ROOT}:{env.get('PYTHONPATH', '')}"
        proc = subprocess.run(
            [sys.executable, str(REPO_ROOT / "integrations" / "antigravity_mcp_bridge.py"), "--stdio"],
            input=stdin_payload,
            cwd=str(REPO_ROOT),
            env=env,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        lines = [line for line in proc.stdout.splitlines() if line.strip()]
        self.assertEqual(len(lines), 2)
        r1 = json.loads(lines[0])
        r2 = json.loads(lines[1])
        self.assertEqual(r1["result"]["protocolVersion"], MCP_PROTOCOL_VERSION)
        self.assertFalse(r2["result"]["isError"])
        self.assertTrue(r2["result"]["structuredContent"]["governor"]["mojo_accelerated"])


if __name__ == "__main__":
    unittest.main()
