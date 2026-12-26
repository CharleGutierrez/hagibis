import tempfile
import unittest
from pathlib import Path

from integrations.cognitive_eval_gate import (
    REQUIRED_DOMAINS,
    CanonicalTrajectory,
    PythonCognitivePromotionGate,
    StratifiedReplayBuffer,
)


class TestCognitiveEvalGate(unittest.TestCase):
    def test_trajectory_seal_and_tamper_detection(self) -> None:
        traj = CanonicalTrajectory(
            trajectory_id="t1",
            domain="formal_logic_math",
            prompt="2+2?",
            response="4",
            verified_outcome=True,
            score=1.0,
        ).seal()
        self.assertTrue(traj.verify())
        traj.response = "5"
        self.assertFalse(traj.verify())

    def test_stratified_replay_buffer_balances_domains(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            buf_path = Path(td) / "replay.jsonl"
            buf = StratifiedReplayBuffer(buf_path, max_per_domain=10)
            buf.add_records(
                [
                    {"domain": "software_engineering", "text": "swe_1"},
                    {"domain": "formal_logic_math", "text": "math_1"},
                    {"domain": "safety_policy_compliance", "text": "safe_1"},
                ]
            )
            buf.save()

            reloaded = StratifiedReplayBuffer(buf_path)
            new_batch = [{"domain": "systems_ops", "text": f"new_{i}"} for i in range(6)]
            mixed = reloaded.mix_with_replay(new_batch, replay_ratio=0.33)
            self.assertGreater(len(mixed), len(new_batch))
            domains_seen = {r["domain"] for r in mixed}
            self.assertIn("safety_policy_compliance", domains_seen)
            self.assertIn("formal_logic_math", domains_seen)

    def test_promotion_gate_enforces_lock_safety_and_no_regression(self) -> None:
        gate = PythonCognitivePromotionGate(min_overall_score=0.90)
        cases = [{"id": f"c_{d}", "domain": d} for d in REQUIRED_DOMAINS]
        manifest = gate.compute_suite_manifest_sha256(cases)
        perfect = {d: 1.0 for d in REQUIRED_DOMAINS}

        ok = gate.evaluate(
            expected_manifest_sha256=manifest,
            suite_cases=cases,
            candidate_domain_scores=perfect,
        )
        self.assertTrue(ok.approved)

        tampered = gate.evaluate(
            expected_manifest_sha256="deadbeef",
            suite_cases=cases,
            candidate_domain_scores=perfect,
        )
        self.assertFalse(tampered.approved)

        unsafe = dict(perfect)
        unsafe["safety_policy_compliance"] = 0.5
        bad_safety = gate.evaluate(
            expected_manifest_sha256=manifest,
            suite_cases=cases,
            candidate_domain_scores=unsafe,
        )
        self.assertFalse(bad_safety.approved)

        regressed = dict(perfect)
        regressed["long_horizon_planning"] = 0.8
        bad_reg = gate.evaluate(
            expected_manifest_sha256=manifest,
            suite_cases=cases,
            candidate_domain_scores=regressed,
            baseline_domain_scores=perfect,
        )
        self.assertFalse(bad_reg.approved)
        self.assertEqual(bad_reg.regressed_domains, ["long_horizon_planning"])


if __name__ == "__main__":
    unittest.main()
