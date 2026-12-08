#!/usr/bin/env python3
"""Integration tests for Integration 4: Agent Reach distributed TCP & Contract-Net cluster swarm."""

import sys
import unittest
from pathlib import Path

_DIR = Path(__file__).resolve().parent
if str(_DIR) not in sys.path:
    sys.path.insert(0, str(_DIR))

from agent_reach_coordinator import (
    AdversarialAttackSimulator,
    AgentOrchestrationController,
    AgentReachCoordinator,
    AgentReachTcpWorker,
    AgentResourceProfile,
    Ed25519KeyPair,
    NodeCapabilityAdvert,
    TaskRfp,
)


class TestAgentReachCoordinator(unittest.TestCase):
    def test_tcp_discovery_signed_negotiation_and_parallel_fanout(self) -> None:
        coord = AgentReachCoordinator(coordinator_id="coord-alpha")

        w1 = AgentReachTcpWorker(
            node_id="edge-healer-1",
            roles=["CompilerHealer"],
            thermal_c=61.0,
            free_ram_mb=4096,
            supported_crates=["hgb-compiler", "hgb-storage"],
        )
        w2 = AgentReachTcpWorker(
            node_id="edge-rev-2",
            roles=["ReverseEngineer"],
            thermal_c=58.5,
            free_ram_mb=8192,
            supported_crates=["*"],
        )
        w3 = AgentReachTcpWorker(
            node_id="edge-test-3",
            roles=["ChaosTester"],
            thermal_c=64.0,
            free_ram_mb=4096,
            supported_crates=["*"],
        )

        w1.start()
        w2.start()
        w3.start()
        try:
            endpoints = [w.endpoint for w in (w1, w2, w3)]
            discovered = coord.discover_peers_tcp(endpoints)
            self.assertEqual(len(discovered), 3)
            self.assertTrue(all(ad.verify() for ad in discovered))

            # Tampered advert signature must fail verification
            tampered = NodeCapabilityAdvert.from_dict(discovered[0].to_dict())
            tampered.thermal_c = 12.0
            self.assertFalse(tampered.verify())

            # Parallel Contract-Net dispatch across all 3 heterogeneous tasks
            rfp_heal = TaskRfp.create(
                coordinator_id="coord-alpha",
                task_kind="CompilerHeal",
                target_crate="hgb-compiler",
                source_payload="error[E0425]: cannot find value `unslop_cfg` in this scope\nlet x = 1;",
                max_thermal_c=75.0,
                min_free_ram_mb=1024,
            )
            rfp_rev = TaskRfp.create(
                coordinator_id="coord-alpha",
                task_kind="ReverseEngineer",
                target_crate="hgb-mesh",
                source_payload="package hagibis:agent;\ninterface swarm { ping: func() -> u32; }",
                max_thermal_c=75.0,
                min_free_ram_mb=1024,
            )
            rfp_test = TaskRfp.create(
                coordinator_id="coord-alpha",
                task_kind="ParallelTest",
                target_crate="hgb-storage",
                source_payload="unit_suite=ponytail_goldfish",
                max_thermal_c=75.0,
                min_free_ram_mb=1024,
            )

            report = coord.distribute_parallel_workflow([rfp_heal, rfp_rev, rfp_test])
            self.assertEqual(report["total_tasks"], 3)
            self.assertTrue(report["all_verified"])
            outcomes = report["outcomes"]
            by_rfp = {o.rfp_id: o for o in outcomes}

            self.assertTrue(by_rfp[rfp_heal.rfp_id].success)
            self.assertEqual(by_rfp[rfp_heal.rfp_id].worker_node_id, "edge-healer-1")
            self.assertTrue(by_rfp[rfp_rev.rfp_id].success)
            self.assertEqual(by_rfp[rfp_rev.rfp_id].worker_node_id, "edge-rev-2")
            self.assertTrue(by_rfp[rfp_test.rfp_id].success)
            self.assertEqual(by_rfp[rfp_test.rfp_id].worker_node_id, "edge-test-3")

            # Strict thermal constraint rejection when max_thermal_c < all workers' thermals
            too_hot_rfp = TaskRfp.create(
                coordinator_id="coord-alpha",
                task_kind="CompilerHeal",
                target_crate="hgb-compiler",
                source_payload="fn main() {}",
                max_thermal_c=45.0,
                min_free_ram_mb=1024,
            )
            with self.assertRaises(RuntimeError):
                coord.negotiate_and_dispatch(too_hot_rfp)
        finally:
            w1.shutdown()
            w2.shutdown()
            w3.shutdown()

    def test_adversarial_attack_path_simulations(self) -> None:
        sim = AdversarialAttackSimulator()
        report = sim.run_all_simulations()
        self.assertTrue(report["all_blocked"], f"Adversarial scenario bypassed shield: {report}")
        for name, ok in report["scenarios"].items():
            self.assertTrue(ok, f"Attack path failed defense check: {name}")

    def test_orchestration_controller_full_lifecycle_npu_governor_and_audit(self) -> None:
        import json
        import shutil
        import subprocess
        import tempfile

        from integrations.security_sandbox_guard import SandboxSecurityError

        tmp = Path(tempfile.mkdtemp(prefix="hgb_orch_unit_"))
        try:
            ctrl = AgentOrchestrationController(
                otel_sink_path=tmp / "otel.jsonl",
                agent_store_dir=tmp / "agents",
                state_dir=tmp / "governor",
                canary_store_dir=tmp / "canary",
            )

            # Initialize and seal healthy v1 + candidate v2 snapshots so regression rollback is exercised end-to-end
            env = ctrl._subprocess_env()
            k1, r1 = tmp / "kernel_v1.img", tmp / "rootfs_v1.img"
            k2, r2 = tmp / "kernel_v2.img", tmp / "rootfs_v2.img"
            k1.write_bytes(b"HGB_KERNEL_V1")
            r1.write_bytes(b"HGB_ROOTFS_V1")
            k2.write_bytes(b"HGB_KERNEL_V2")
            r2.write_bytes(b"HGB_ROOTFS_V2")
            for sub in (
                ["canary-init", "--json"],
                ["canary-deploy", "--kernel", str(k1), "--rootfs", str(r1), "--boot-cmd", "true", "--window-secs", "1", "--json"],
                ["canary-deploy", "--kernel", str(k2), "--rootfs", str(r2), "--boot-cmd", "true", "--window-secs", "1", "--json"],
            ):
                subprocess.run(
                    ["bash", str(ctrl._microvm_script), *sub],
                    cwd=str(ctrl.workspace_root),
                    env=env,
                    check=True,
                    capture_output=True,
                    text=True,
                )

            # 1. CREATE: Spawn sandboxed agent and verify peer registration
            rec = ctrl.spawn_agent(
                "orch-agent-alpha",
                "verify-purple-orchestration",
                capabilities=["microvm_exec", "npu_tensor_route"],
                resource_profile=AgentResourceProfile(memory_mb=256, npu_quota=30, ttl_secs=30),
            )
            self.assertEqual(rec.state, "Active")
            self.assertIn("orch-agent-alpha", [p.node_id for p in ctrl.coordinator.list_peers()])
            self.assertTrue(Path(rec.jail_dir).is_dir())

            # 2. COMMAND & CONTROL: NPU tensor batch routing + confined execution + capability & escape blocking
            cmd_out = ctrl.command_agent(
                "orch-agent-alpha",
                command='python3 -c "print(6 * 7)"',
                lang="bash",
                required_capability="microvm_exec",
                tensor_query=[[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]],
                tensor_targets=[[1.0, 0.0, 0.0, 0.0], [0.0, 1.0, 0.0, 0.0]],
            )
            self.assertTrue(cmd_out["execution"]["ok"])
            self.assertEqual(cmd_out["execution"]["stdout"].strip(), "42")
            self.assertEqual(cmd_out["npu_routing"]["processed"], 2)
            self.assertAlmostEqual(cmd_out["npu_routing"]["scores"][0], 1.0, places=4)

            with self.assertRaises(SandboxSecurityError):
                ctrl.command_agent("orch-agent-alpha", command="sudo id")
            with self.assertRaises(SandboxSecurityError):
                ctrl.command_agent(
                    "orch-agent-alpha",
                    command="echo ok",
                    required_capability="forbidden_host_admin",
                )

            # 3. MANAGE: Simulate DoS/regression anomaly -> PID governor trips, suspends agent, triggers rollback
            mgr = ctrl.manage_agent_health(
                "orch-agent-alpha",
                error_rate=0.92,
                mem_growth_mb_s=48.0,
                latency_ms=2200.0,
                syscall_anomaly_score=0.95,
                task_regression=True,
                trigger_rollback=True,
            )
            self.assertTrue(mgr["intervened"])
            self.assertEqual(mgr["state"], "Suspended")
            self.assertTrue(mgr["canary_rollback_performed"])

            with self.assertRaises(RuntimeError):
                ctrl.command_agent("orch-agent-alpha", command="echo blocked_while_suspended")

            # 4. DELETE: Teardown agent, purge ephemeral jail, preserve full OTel Spawn->Active->Suspended->Terminated audit
            deleted = ctrl.delete_agent("orch-agent-alpha", reason="circuit_breaker_tripped_teardown")
            self.assertEqual(deleted["state"], "Terminated")
            self.assertFalse(Path(rec.jail_dir).exists())
            self.assertEqual(ctrl.coordinator.list_peers(), [])

            audit = ctrl.read_audit_trail("orch-agent-alpha")
            transitions = [ev["attributes"]["agent.transition"] for ev in audit]
            self.assertEqual(
                transitions,
                ["Spawn", "Spawn -> Active", "Active -> Suspended", "Suspended -> Terminated"],
            )
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
