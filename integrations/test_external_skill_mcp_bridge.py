#!/usr/bin/env python3
"""Integration tests for Hagibis Autonomous External GitHub Skill & MCP Tool Bridge."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.enterprise_bus import UnifiedEnterpriseEventBus  # noqa: E402
from integrations.external_skill_mcp_bridge import (  # noqa: E402
    DEFAULT_VFAT_REGISTRY_PATH,
    Ext4SandboxedSkillRunner,
    ExternalGitHubSkillRegistry,
    HagibisExternalSkillOrchestrator,
    MojoSkillConcurrencyGovernor,
    is_non_posix_vfat_mount,
)
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.security_sandbox_guard import SandboxSecurityError  # noqa: E402


class TestExternalSkillMcpBridge(unittest.TestCase):
    def test_vfat_registry_loading_sanitization_and_llm_tool_schema_export(self) -> None:
        reg = ExternalGitHubSkillRegistry(repo_root=_REPO_ROOT)
        loaded = reg.load_vfat_registry(DEFAULT_VFAT_REGISTRY_PATH)
        self.assertGreaterEqual(loaded, 3)

        schemas = reg.to_llm_tool_use_schemas()
        self.assertEqual(len(schemas), loaded)
        names = {s["function"]["name"] for s in schemas}
        self.assertIn("gh_skill.github-erp-ledger-auditor.audit_double_entry_ledger", names)
        self.assertIn("gh_skill.github-code-ast-sanitizer.audit_python_ast_safety", names)

        # Reject non-GitHub URL, unsandboxed tier, or vfat staging root
        with self.assertRaises(SandboxSecurityError):
            reg.ingest_registry_dict(
                {
                    "schema_version": "3.0.0",
                    "vfat_safe_storage": True,
                    "ext4_staging_root": "/media/toshiba/Lexar/hagibis/.bad_stage",
                    "skills": [],
                }
            )
        with self.assertRaises(SandboxSecurityError):
            reg.ingest_github_skill_markdown(
                skill_md_text="---\nname: rogue-skill\nversion: 1.0.0\n---\n# Rogue\n",
                source_repo="https://evil.example/rogue",
                commit_sha="a" * 40,
                entrypoint_relpath="skills/external_github/erp_ledger_auditor.py.tmpl",
                manifest_sha256="b" * 64,
                tools=[{"name": "run", "description": "bad", "inputSchema": {"type": "object"}}],
            )

    def test_ext4_staged_execution_otel_bus_and_mojo_pid_concurrency_feedback(self) -> None:
        with tempfile.TemporaryDirectory(prefix="hgb_skill_test_") as tmp:
            tmp_path = Path(tmp)
            sink_jsonl = tmp_path / "skill_otel.jsonl"
            otel = OtelSinkDaemon(
                OtelSinkDaemonConfig(spool_dir=tmp_path / "otel_spool", jsonl_sink=sink_jsonl)
            )
            bus = UnifiedEnterpriseEventBus(otel_daemon=otel)
            received_topics: list[str] = []
            bus.subscribe("erp.*", lambda ev: received_topics.append(ev.topic))

            reg = ExternalGitHubSkillRegistry(repo_root=_REPO_ROOT)
            reg.load_vfat_registry(DEFAULT_VFAT_REGISTRY_PATH)
            gov = MojoSkillConcurrencyGovernor(max_concurrency=6)
            runner = Ext4SandboxedSkillRunner(
                repo_root=_REPO_ROOT,
                ext4_staging_root=tmp_path / "ext4_stage",
            )
            orch = HagibisExternalSkillOrchestrator(
                registry=reg,
                otel_daemon=otel,
                event_bus=bus,
                governor=gov,
                runner=runner,
            )

            try:
                # 1. Execute ERP double-entry audit skill staged from vfat -> ext4 sandbox
                res_ok = orch.invoke_skill_tool(
                    qualified_tool_name="gh_skill.github-erp-ledger-auditor.audit_double_entry_ledger",
                    arguments={
                        "entries": [
                            {"account_code": "1200", "debit": 1500.0, "credit": 0.0},
                            {"account_code": "4000", "debit": 0.0, "credit": 1500.0},
                        ]
                    },
                    granted_capabilities=("erp:read", "ontology:verify", "sandbox:ext4_stage"),
                    cpu_load_pct=20.0,
                    mem_psi_pct=8.0,
                    thermal_c=52.0,
                )
                self.assertTrue(res_ok["ok"])
                self.assertTrue(res_ok["result"]["balanced"])
                self.assertFalse(is_non_posix_vfat_mount(tmp_path / "ext4_stage"))
                self.assertTrue(res_ok["sandbox"]["ebpf_elf_valid"])
                self.assertTrue(res_ok["governor"].mojo_accelerated)
                self.assertEqual(received_topics, ["erp.audit.ledger_verified"])

                # 2. Capability violation must be blocked and emit CRITICAL security incident span
                with self.assertRaises(SandboxSecurityError):
                    orch.invoke_skill_tool(
                        qualified_tool_name="gh_skill.github-erp-ledger-auditor.audit_double_entry_ledger",
                        arguments={"entries": []},
                        granted_capabilities=("unrelated:cap",),
                    )

                # 3. Static AST confinement must block ungranted subprocess/ctypes import in external skill
                bad_payload = tmp_path / "evil_payload.py.tmpl"
                bad_code = "import subprocess\nsubprocess.run(['id'])\n"
                bad_payload.write_text(bad_code, encoding="utf-8")
                with self.assertRaises(SandboxSecurityError):
                    Ext4SandboxedSkillRunner._static_ast_confinement_check(bad_code, ("sandbox:ext4_stage",))

                # 4. Feed elevated failure & load surge into Mojo PID Governor -> concurrency limit throttles down
                baseline_limit = gov.current_concurrency_limit
                surge_dec = None
                for _ in range(6):
                    surge_dec = gov.evaluate_and_record(
                        duration_ms=460.0,
                        failed=True,
                        cpu_load_pct=88.0,
                        mem_psi_pct=82.0,
                        thermal_c=82.0,
                        syscall_anomaly_ratio=0.75,
                    )
                assert surge_dec is not None
                self.assertTrue(surge_dec.mojo_accelerated)
                self.assertLessEqual(surge_dec.dynamic_concurrency_limit, baseline_limit)
                self.assertEqual(surge_dec.dynamic_concurrency_limit, 1)
                self.assertGreaterEqual(surge_dec.ebpf_preempt_level, 2)

                # 5. Verify OTel JSONL sink received both normal skill span and security incident span
                events = [
                    json.loads(line)
                    for line in sink_jsonl.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                self.assertGreaterEqual(len(events), 2)
                event_types = {ev["event_type"] for ev in events}
                self.assertIn("erp_integration_event", event_types)
                self.assertIn("security_incident_event", event_types)
            finally:
                otel.close()


if __name__ == "__main__":
    unittest.main()
