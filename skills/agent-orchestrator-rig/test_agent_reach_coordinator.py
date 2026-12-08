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
    AgentReachCoordinator,
    AgentReachTcpWorker,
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


if __name__ == "__main__":
    unittest.main()
