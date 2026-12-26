#!/usr/bin/env python3
"""Unit tests for the Hagibis <-> Unsloth training, governor, IPC, OTel, and sandbox bridge."""

from __future__ import annotations

import http.server
import json
import struct
import tempfile
import threading
import unittest
from pathlib import Path

from integrations.security_sandbox_guard import SandboxSecurityError
from integrations.unsloth_hagibis_bridge import (
    AutonomousUnslothAdaptationLoop,
    GGUF_MAGIC,
    HostTelemetrySnapshot,
    MAX_SAFETENSORS_HEADER_BYTES,
    UnslothDatasetBuilder,
    UnslothGovernorPolicy,
    UnslothTrainerBridge,
    deploy_verified_adapter_to_hagibis,
    rollback_model_weights_in_daemon,
    verify_safetensors_adapter,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CASEBOOK_PATH = REPO_ROOT / "docs" / "training" / "01_FAILURE_CASEBOOK.md"


class TestUnslothHagibisBridge(unittest.TestCase):
    def test_dataset_builder_parses_all_6_casebook_entries(self) -> None:
        builder = UnslothDatasetBuilder()
        sft, dpo = builder.parse_casebook(CASEBOOK_PATH)
        self.assertEqual(len(sft), 6)
        self.assertEqual(len(dpo), 6)
        self.assertIn("Case 1", sft[0]["messages"][1]["content"])
        self.assertIn("vfat", sft[0]["messages"][2]["content"])

    def test_secret_redaction_and_extra_failure_logs(self) -> None:
        builder = UnslothDatasetBuilder()
        with tempfile.TemporaryDirectory() as tmp:
            sft_p, dpo_p, sft_n, dpo_n = builder.build_jsonl_datasets(
                CASEBOOK_PATH,
                Path(tmp),
                extra_failure_logs=[
                    {
                        "symptom": "Auth fail with sk-secret1234567890abcdef",
                        "fix": "Pass rotated key via HGB_API_KEY",
                    }
                ],
            )
            self.assertEqual(sft_n, 7)
            self.assertEqual(dpo_n, 7)
            content = sft_p.read_text(encoding="utf-8")
            self.assertNotIn("sk-secret1234567890abcdef", content)
            self.assertIn("[REDACTED_SECRET]", content)
            self.assertTrue(dpo_p.is_file())

    def test_governor_thermal_and_ram_guards(self) -> None:
        gov = UnslothGovernorPolicy(REPO_ROOT)

        hot_plan = gov.evaluate_training_plan(
            HostTelemetrySnapshot(cpu_temp_c=84.0, avail_ram_mb=4096, ac_connected=True, has_cuda_gpu=True)
        )
        self.assertFalse(hot_plan.admitted)
        self.assertEqual(hot_plan.mode, "thermal_paused")
        self.assertEqual(hot_plan.governor_profile, "powersave")

        oom_plan = gov.evaluate_training_plan(
            HostTelemetrySnapshot(cpu_temp_c=50.0, avail_ram_mb=900, ac_connected=True, has_cuda_gpu=False)
        )
        self.assertFalse(oom_plan.admitted)
        self.assertEqual(oom_plan.mode, "memory_paused")

        low_ram_plan = gov.evaluate_training_plan(
            HostTelemetrySnapshot(cpu_temp_c=52.0, avail_ram_mb=3000, ac_connected=True, has_cuda_gpu=False)
        )
        self.assertTrue(low_ram_plan.admitted)
        self.assertEqual(low_ram_plan.quant_method, "q2_k")
        self.assertEqual(low_ram_plan.env_overrides.get("OMP_NUM_THREADS"), "1")
        self.assertEqual(low_ram_plan.ebpf_enforce_mode, "ENFORCE_KILL")

    def test_ssrf_imds_model_url_blocked(self) -> None:
        with self.assertRaises(SandboxSecurityError):
            UnslothTrainerBridge.validate_model_source("http://169.254.169.254/latest/meta-data/")

    def test_full_autonomous_adaptation_cycle_dry_run_end_to_end(self) -> None:
        loop = AutonomousUnslothAdaptationLoop(REPO_ROOT)
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "cycle"
            otel_path = Path(tmp) / "otel.jsonl"
            receipt = loop.run_cycle(
                casebook_path=CASEBOOK_PATH,
                output_dir=out_dir,
                otel_jsonl_path=otel_path,
                snapshot_override=HostTelemetrySnapshot(
                    cpu_temp_c=51.0,
                    avail_ram_mb=4600,
                    ac_connected=True,
                    has_cuda_gpu=False,
                    governor_rules_present=True,
                ),
                dry_run=True,
            )
            self.assertTrue(receipt.ok)
            self.assertEqual(receipt.dataset_samples, 6)
            self.assertEqual(receipt.dpo_pairs, 6)
            self.assertTrue(receipt.arrow_ipc_verified)
            self.assertTrue(receipt.otel_event_written)
            self.assertEqual(receipt.ebpf_policy_profile, "sovereign-fail-closed")

            gguf_bytes = Path(receipt.gguf_path).read_bytes()
            magic, ver, tensors, kvs = struct.unpack("<4sIQQ", gguf_bytes[:24])
            self.assertEqual(magic, GGUF_MAGIC)
            self.assertEqual(ver, 3)
            self.assertEqual(tensors, 4)
            self.assertEqual(kvs, 3)

            manifest = json.loads(Path(receipt.manifest_path).read_text(encoding="utf-8"))
            self.assertEqual(manifest["blake3_hex"], receipt.blake3_hex)
            self.assertEqual(manifest["sha256_hex"], receipt.sha256_hex)
            self.assertEqual(manifest["ebpf_policy_profile"], "sovereign-fail-closed")
            self.assertEqual(manifest["safetensors_filename"], "lora_adapter/adapter_model.safetensors")
            self.assertEqual(manifest["safetensors_blake3_hex"], receipt.safetensors_blake3_hex)
            self.assertEqual(manifest["safetensors_tensor_count"], 2)
            self.assertTrue(Path(receipt.safetensors_path).is_file())
            self.assertEqual(receipt.safetensors_tensor_count, 2)
            self.assertIsNotNone(receipt.mesh_manifest)
            self.assertEqual(receipt.mesh_manifest["kind"], "safetensors_lora_delta")

            otel_line = json.loads(otel_path.read_text(encoding="utf-8").splitlines()[0])
            self.assertEqual(otel_line["event_type"], "unsloth_adaptation_cycle")
            self.assertEqual(otel_line["status"], "completed")

    def test_safetensors_security_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            adapter_dir = Path(tmp) / "adapter"
            adapter_dir.mkdir()
            header = json.dumps(
                {
                    "__metadata__": {"format": "pt"},
                    "t0": {"dtype": "F16", "shape": [2, 2], "data_offsets": [0, 8]},
                }
            ).encode("utf-8")
            (adapter_dir / "adapter_model.safetensors").write_bytes(
                struct.pack("<Q", len(header)) + header + b"\x00" * 8
            )
            (adapter_dir / "adapter_config.json").write_text(
                json.dumps({"peft_type": "LORA", "r": 8, "lora_alpha": 16}),
                encoding="utf-8",
            )
            # Valid passes
            verified = verify_safetensors_adapter(adapter_dir)
            self.assertEqual(verified.tensor_count, 1)

            # Pickle .bin forbidden
            bin_file = adapter_dir / "model.bin"
            bin_file.write_bytes(b"pickle")
            with self.assertRaises(SandboxSecurityError):
                verify_safetensors_adapter(adapter_dir)
            bin_file.unlink()

            # Pickle .pt forbidden
            pt_file = adapter_dir / "weights.pt"
            pt_file.write_bytes(b"pickle")
            with self.assertRaises(SandboxSecurityError):
                verify_safetensors_adapter(adapter_dir)
            pt_file.unlink()

            # OOB offsets rejected
            oob_hdr = json.dumps(
                {"t0": {"dtype": "F16", "shape": [2, 2], "data_offsets": [0, 9999]}}
            ).encode("utf-8")
            (adapter_dir / "adapter_model.safetensors").write_bytes(
                struct.pack("<Q", len(oob_hdr)) + oob_hdr + b"\x00" * 8
            )
            with self.assertRaises(SandboxSecurityError):
                verify_safetensors_adapter(adapter_dir)

            # Oversized header rejected
            (adapter_dir / "adapter_model.safetensors").write_bytes(
                struct.pack("<Q", MAX_SAFETENSORS_HEADER_BYTES + 1) + b"\x00" * 32
            )
            with self.assertRaises(SandboxSecurityError):
                verify_safetensors_adapter(adapter_dir)

            # Symlinked adapter file rejected
            real_target = Path(tmp) / "real.safetensors"
            real_target.write_bytes(struct.pack("<Q", len(header)) + header + b"\x00" * 8)
            st_path = adapter_dir / "adapter_model.safetensors"
            st_path.unlink()
            st_path.symlink_to(real_target)
            with self.assertRaises(SandboxSecurityError):
                verify_safetensors_adapter(adapter_dir)

    def test_continuous_otel_cursor_and_mesh_snapshot_ingestion(self) -> None:
        builder = UnslothDatasetBuilder()
        with tempfile.TemporaryDirectory() as tmp:
            otel_src = Path(tmp) / "otel_events.jsonl"
            cursor = Path(tmp) / "otel.cursor"
            otel_src.write_text(
                "\n".join(
                    [
                        json.dumps({"event_type": "ok_span", "status": "ok"}),
                        json.dumps(
                            {
                                "event_type": "ebpf_violation",
                                "status": "denied",
                                "ebpf_denied": True,
                                "error": "ptrace denied with sk-live1234567890abcdef",
                                "remediation": "Keep sandbox in ENFORCE_KILL mode",
                            }
                        ),
                    ]
                )
                + "\n",
                encoding="utf-8",
            )
            out1 = Path(tmp) / "ds1"
            sft1, _dpo1, n1, _d1 = builder.build_jsonl_datasets(
                CASEBOOK_PATH,
                out1,
                otel_source_jsonl=otel_src,
                otel_cursor_path=cursor,
                mesh_failure_snapshots=[
                    {
                        "error_signature": "E0308 type mismatch in router",
                        "immunity_patch": "Cast usize to u64 safely",
                    }
                ],
            )
            self.assertEqual(n1, 8)  # 6 casebook + 1 otel failure + 1 mesh snapshot
            text1 = sft1.read_text(encoding="utf-8")
            self.assertNotIn("sk-live1234567890abcdef", text1)
            self.assertIn("[REDACTED_SECRET]", text1)
            self.assertIn("otel_sink_daemon", text1)
            self.assertIn("cognition_mesh", text1)

            # Second run with same cursor yields no duplicate OTel entries
            out2 = Path(tmp) / "ds2"
            _sft2, _dpo2, n2, _d2 = builder.build_jsonl_datasets(
                CASEBOOK_PATH,
                out2,
                otel_source_jsonl=otel_src,
                otel_cursor_path=cursor,
            )
            self.assertEqual(n2, 6)

    def test_deploy_and_rollback_against_loopback_mock_server(self) -> None:
        captured = []

        class MockHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                captured.append((self.path, self.headers.get("Authorization"), body))
                resp = json.dumps({"ok": True, "path": self.path}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(resp)))
                self.end_headers()
                self.wfile.write(resp)

            def log_message(self, format: str, *args: object) -> None:  # noqa: A002
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockHandler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            loop = AutonomousUnslothAdaptationLoop(REPO_ROOT)
            with tempfile.TemporaryDirectory() as tmp:
                base_url = f"http://127.0.0.1:{port}"
                receipt = loop.run_cycle(
                    casebook_path=CASEBOOK_PATH,
                    output_dir=Path(tmp) / "cycle",
                    model_id="unsloth_test_lora",
                    deploy_daemon_url=base_url,
                    publish_ollama_url=base_url,
                    gatekeeper_token="tok-test-123",
                    snapshot_override=HostTelemetrySnapshot(
                        cpu_temp_c=50.0, avail_ram_mb=4600, ac_connected=True
                    ),
                    dry_run=True,
                )
                self.assertTrue(receipt.ok)
                self.assertIsNotNone(receipt.deployment_receipt)
                self.assertEqual(captured[0][0], "/api/cockpit/control")
                self.assertEqual(captured[0][1], "Bearer tok-test-123")
                self.assertEqual(captured[0][2]["action"], "hot_swap_model_weights")
                self.assertEqual(captured[0][2]["payload"]["blake3"], receipt.safetensors_blake3_hex)
                self.assertEqual(captured[1][0], "/api/create")
                self.assertIn("ADAPTER ", captured[1][2]["modelfile"])

                rb = rollback_model_weights_in_daemon(
                    daemon_url=base_url, gatekeeper_token="tok-test-123"
                )
                self.assertTrue(rb["ok"])
                self.assertEqual(captured[2][2]["action"], "rollback_model_weights")

                # Non-loopback and IMDS URLs must fail closed
                adapter = verify_safetensors_adapter(Path(receipt.safetensors_path).parent)
                with self.assertRaises(SandboxSecurityError):
                    deploy_verified_adapter_to_hagibis(
                        adapter,
                        "unsloth_test_lora",
                        "llama3",
                        daemon_url="http://169.254.169.254:8085",
                    )
                with self.assertRaises(SandboxSecurityError):
                    deploy_verified_adapter_to_hagibis(
                        adapter,
                        "unsloth_test_lora",
                        "llama3",
                        daemon_url="https://example.com:8085",
                    )

                # Promotion gate rejection blocks hot-swap before network call
                from integrations.cognitive_eval_gate import PromotionGateReport

                blocked_gate = PromotionGateReport(
                    approved=False,
                    suite_manifest_sha256="abc",
                    overall_score=0.5,
                    domain_scores={"safety_policy_compliance": 0.0},
                    regressed_domains=["safety_policy_compliance"],
                    reasons=["safety regression"],
                )
                with self.assertRaises(SandboxSecurityError):
                    deploy_verified_adapter_to_hagibis(
                        adapter,
                        "unsloth_test_lora",
                        "llama3",
                        daemon_url=base_url,
                        promotion_gate_report=blocked_gate,
                    )

                # Remote mesh GPU offload plan selected when no local CUDA GPU
                gov = UnslothGovernorPolicy()
                mesh_plan = gov.evaluate_training_plan(
                    HostTelemetrySnapshot(cpu_temp_c=52.0, avail_ram_mb=3200, ac_connected=True, has_cuda_gpu=False),
                    remote_mesh_peer="gpu-peer-1.mesh",
                )
                self.assertTrue(mesh_plan.admitted)
                self.assertEqual(mesh_plan.mode, "remote_mesh_gpu")
        finally:
            server.shutdown()
            server.server_close()

    def test_replay_buffer_mixes_history_into_sft_dataset(self) -> None:
        from integrations.cognitive_eval_gate import StratifiedReplayBuffer

        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            replay_path = td_path / "replay.jsonl"
            buf = StratifiedReplayBuffer(replay_path)
            buf.add_records(
                [
                    {
                        "id": "hist-safe-1",
                        "domain": "safety_policy_compliance",
                        "source": "safety_policy_compliance",
                        "messages": [
                            {"role": "user", "content": "check jail"},
                            {"role": "assistant", "content": "deny ../etc/passwd"},
                        ],
                    }
                ]
            )
            buf.save()

            cb = Path(__file__).resolve().parents[1] / "docs" / "training" / "01_FAILURE_CASEBOOK.md"
            builder = UnslothDatasetBuilder()
            sft_path, _dpo_path, sft_cnt, _dpo_cnt = builder.build_jsonl_datasets(
                cb, td_path / "out", replay_buffer_path=replay_path, replay_ratio=0.33
            )
            self.assertGreater(sft_cnt, 6)
            self.assertIn("hist-safe-1", sft_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
