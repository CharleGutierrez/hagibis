#!/usr/bin/env python3
"""
test_predictive_pgo_advisor.py
==============================
Comprehensive verification suite for hardware-aware predictive PGO/BOLT & NPU optimization:
  1. Live Linux procfs/sysfs ingestion + isolated synthetic procfs/sysfs/PSI fixture parsing
  2. Online Ridge Linear Regression + Tiny Quantized INT8 Neural Spike Predictor MSE reduction
  3. Pre-emptive NPU/iGPU/CPU weight shift BEFORE thermal threshold breach + hysteresis damping
  4. PGO/BOLT scheduling policy transitions (full_pgo_bolt / pgo_profile_only / defer_cooldown)
  5. Signed & atomic npu_routing_advice.json emission + signature verification
  6. TelemetryGovernorBridge + LookaheadNeuralGovernorClient + POSIX SHM ring integration
  7. Live subprocess verification of predictive_pgo_advisor.py & scripts/pgo-bolt-optimize.sh
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

CURRENT_DIR = Path(__file__).resolve().parent
WORKSPACE_ROOT = CURRENT_DIR.parent.parent
PGO_BOLT_SCRIPT = WORKSPACE_ROOT / "scripts" / "pgo-bolt-optimize.sh"
ADVISOR_SCRIPT = CURRENT_DIR / "predictive_pgo_advisor.py"

if str(CURRENT_DIR) not in sys.path:
    sys.path.insert(0, str(CURRENT_DIR))

from predictive_pgo_advisor import (
    LinuxTelemetryProbe,
    PgoBoltPolicyDecision,
    PredictiveNpuWeights,
    PredictivePgoAdvisor,
    PredictivePgoLookaheadModel,
    TelemetryFeatureSample,
    build_deterministic_ramp_samples,
    compute_preemptive_npu_weights,
    decide_pgo_bolt_policy,
    verify_advice_signature,
)
from telemetry_governor_bridge import (
    LookaheadNeuralGovernorClient,
    TelemetryGovernorBridge,
    ZeroCopySpscTelemetryRing,
)


class TestLinuxTelemetryProbing(unittest.TestCase):
    """Tests live Linux sysfs/procfs probing and isolated procfs/sysfs/PSI fixtures."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hgb_sysfs_test_")
        self.root = Path(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_live_host_procfs_sysfs_probe(self):
        probe = LinuxTelemetryProbe(sample_interval_s=0.01)
        sample = probe.sample(npu_queue_depth=2.0, p99_ms=14.5)
        self.assertGreaterEqual(sample.cpu_count, 1)
        self.assertGreater(sample.mem_total_mb, 0.0)
        self.assertGreaterEqual(sample.mem_ratio, 0.0)
        self.assertLessEqual(sample.mem_ratio, 1.0)
        self.assertGreater(sample.thermal_c, 0.0)
        self.assertGreater(sample.cpufreq_avg_mhz, 0.0)
        self.assertEqual(sample.npu_queue_depth, 2.0)
        self.assertEqual(sample.p99_ms, 14.5)
        self.assertEqual(sample.source, "linux_procfs_sysfs")

    def test_isolated_procfs_sysfs_psi_and_cpu_delta(self):
        proc = self.root / "proc"
        sysfs = self.root / "sys"
        dev = self.root / "dev"
        (proc / "pressure").mkdir(parents=True)
        (sysfs / "class" / "thermal" / "thermal_zone0").mkdir(parents=True)
        (sysfs / "class" / "thermal" / "thermal_zone1").mkdir(parents=True)
        (sysfs / "devices" / "system" / "cpu" / "cpu0" / "cpufreq").mkdir(parents=True)
        (sysfs / "devices" / "system" / "cpu" / "cpu1" / "cpufreq").mkdir(parents=True)
        (sysfs / "class" / "power_supply" / "AC0").mkdir(parents=True)
        (sysfs / "class" / "accel" / "accel0").mkdir(parents=True)
        (dev / "dri").mkdir(parents=True)
        (dev / "dri" / "renderD128").write_text("")

        (proc / "stat").write_text(
            "cpu  1000 0 200 2800 0 0 0 0 0 0\n"
            "cpu0 500 0 100 1400 0 0 0 0 0 0\n"
            "cpu1 500 0 100 1400 0 0 0 0 0 0\n"
        )
        (proc / "loadavg").write_text("1.50 1.20 0.90 2/256 9999\n")
        (proc / "meminfo").write_text(
            "MemTotal:        8000000 kB\n"
            "MemFree:         1000000 kB\n"
            "MemAvailable:    2000000 kB\n"
        )
        (proc / "pressure" / "cpu").write_text("some avg10=18.50 avg60=12.00 avg300=5.00 total=100\n")
        (proc / "pressure" / "memory").write_text(
            "some avg10=9.25 avg60=6.00 avg300=2.00 total=50\n"
            "full avg10=4.50 avg60=2.00 avg300=1.00 total=20\n"
        )
        (proc / "pressure" / "io").write_text("some avg10=3.10 avg60=1.50 avg300=0.50 total=10\n")
        (sysfs / "class" / "thermal" / "thermal_zone0" / "temp").write_text("61000\n")
        (sysfs / "class" / "thermal" / "thermal_zone1" / "temp").write_text("74500\n")
        (sysfs / "devices" / "system" / "cpu" / "cpu0" / "cpufreq" / "scaling_cur_freq").write_text("3600000\n")
        (sysfs / "devices" / "system" / "cpu" / "cpu1" / "cpufreq" / "scaling_cur_freq").write_text("3200000\n")
        (sysfs / "class" / "power_supply" / "AC0" / "online").write_text("1\n")

        probe = LinuxTelemetryProbe(
            proc_root=str(proc),
            sys_root=str(sysfs),
            dev_root=str(dev),
            sample_interval_s=0.0,
        )
        s1 = probe.sample()
        self.assertEqual(s1.cpu_count, 2)
        self.assertAlmostEqual(s1.mem_ratio, 0.75, places=4)
        self.assertAlmostEqual(s1.thermal_c, 74.5, places=2)
        self.assertAlmostEqual(s1.cpufreq_avg_mhz, 3400.0, places=1)
        self.assertAlmostEqual(s1.cpufreq_max_mhz, 3600.0, places=1)
        self.assertTrue(s1.psi_available)
        self.assertAlmostEqual(s1.psi_cpu_some_avg10, 18.5, places=2)
        self.assertAlmostEqual(s1.psi_mem_full_avg10, 4.5, places=2)
        self.assertTrue(s1.npu_available)
        self.assertTrue(s1.igpu_available)
        self.assertTrue(s1.ac_online)

        # Advance /proc/stat jiffies (800 busy out of 1000 total -> 0.80 cpu_util) & temp
        (proc / "stat").write_text(
            "cpu  1600 0 400 3000 0 0 0 0 0 0\n"
            "cpu0 800 0 200 1500 0 0 0 0 0 0\n"
            "cpu1 800 0 200 1500 0 0 0 0 0 0\n"
        )
        (sysfs / "class" / "thermal" / "thermal_zone1" / "temp").write_text("76500\n")
        s2 = probe.sample(prev_sample=s1)
        self.assertAlmostEqual(s2.cpu_util, 0.80, places=3)
        self.assertGreater(s2.thermal_slope, 0.0)


class TestOnlineRidgeAndPreemptiveWeights(unittest.TestCase):
    """Tests online Ridge regression, quantized neural predictor, NPU weight shift, and PGO policy."""

    def test_online_ridge_and_neural_mse_reduction_over_rising_series(self):
        ramp = build_deterministic_ramp_samples(steps=20)
        cold_model = PredictivePgoLookaheadModel(ridge_lambda=0.25, use_prior=False, seed=42)
        summary = cold_model.train_series(ramp, step_500ms=1, step_5000ms=4, epochs=5, learning_rate=0.03)

        self.assertGreater(summary["windows_trained"], 50)
        self.assertLess(
            summary["final_ridge_mse"],
            summary["initial_ridge_mse"] * 0.15,
            f"Expected strong Ridge MSE drop: {summary}",
        )
        self.assertLess(
            summary["final_neural_mse"],
            summary["initial_neural_mse"] * 0.70,
            f"Expected Quantized Neural MSE drop: {summary}",
        )
        self.assertGreater(cold_model.quant_error_rms, 0.0)
        self.assertLess(cold_model.quant_error_rms, 0.05)

        prior_model = PredictivePgoLookaheadModel(use_prior=True, seed=42)
        prior_summary = prior_model.train_series(ramp, step_500ms=1, step_5000ms=4, epochs=4, learning_rate=0.03)
        self.assertLess(prior_summary["final_ridge_mse"], prior_summary["initial_ridge_mse"] * 0.25)

    def test_preemptive_npu_weight_shift_before_thermal_breach(self):
        ramp = build_deterministic_ramp_samples(steps=18)
        model = PredictivePgoLookaheadModel(use_prior=True, seed=7)
        model.train_series(ramp, step_500ms=1, step_5000ms=4, epochs=4, learning_rate=0.03)

        calm = ramp[0]
        self.assertLess(calm.thermal_c, 55.0)
        calm_fc = model.predict(calm)
        calm_w = compute_preemptive_npu_weights(calm, calm_fc)
        self.assertAlmostEqual(calm_w.npu_weight + calm_w.igpu_weight + calm_w.cpu_weight, 1.0, places=5)

        # Pre-breach rising sample: strictly below 75C/80C/85C thermal trip threshold!
        pre_breach = TelemetryFeatureSample(
            cpu_util=0.80,
            mem_ratio=0.76,
            mem_trend=130.0,
            thermal_c=73.0,
            thermal_slope=3.0,
            npu_queue_depth=3.0,
            p99_ms=145.0,
            cpu_count=4,
            npu_available=True,
            igpu_available=True,
        )
        pre_fc = model.predict(pre_breach)
        self.assertGreater(pre_fc.pred_thermal_c, 78.0)
        self.assertGreater(pre_fc.pred_throttle_prob, calm_fc.pred_throttle_prob + 0.35)

        pre_w = compute_preemptive_npu_weights(pre_breach, pre_fc)
        self.assertAlmostEqual(pre_w.npu_weight + pre_w.igpu_weight + pre_w.cpu_weight, 1.0, places=5)
        self.assertGreater(pre_w.npu_weight, calm_w.npu_weight + 0.05)
        self.assertLess(pre_w.cpu_weight, calm_w.cpu_weight - 0.05)

        # Hysteresis deadband should hold weights on tiny micro-fluctuation
        tiny_delta = TelemetryFeatureSample(
            cpu_util=0.805,
            mem_ratio=0.762,
            mem_trend=131.0,
            thermal_c=73.1,
            thermal_slope=3.0,
            npu_queue_depth=3.0,
            p99_ms=146.0,
            cpu_count=4,
            npu_available=True,
            igpu_available=True,
        )
        tiny_fc = model.predict(tiny_delta)
        held_w = compute_preemptive_npu_weights(tiny_delta, tiny_fc, prev_weights=pre_w)
        self.assertTrue(held_w.hysteresis_held)
        self.assertEqual(held_w.npu_weight, pre_w.npu_weight)
        self.assertEqual(held_w.cpu_weight, pre_w.cpu_weight)

        # Saturated NPU queue shifts overflow onto iGPU
        npu_sat = TelemetryFeatureSample(
            cpu_util=0.84,
            mem_ratio=0.78,
            mem_trend=120.0,
            thermal_c=74.0,
            thermal_slope=2.5,
            npu_queue_depth=48.0,
            p99_ms=160.0,
            cpu_count=4,
            npu_available=True,
            igpu_available=True,
        )
        sat_fc = model.predict(npu_sat)
        sat_w = compute_preemptive_npu_weights(npu_sat, sat_fc)
        self.assertGreater(sat_w.igpu_weight, pre_w.igpu_weight)

    def test_pgo_bolt_policy_decisions_and_signed_advice(self):
        tmp = tempfile.mkdtemp(prefix="hgb_advice_test_")
        try:
            state_path = os.path.join(tmp, "state.json")
            advice_path = os.path.join(tmp, "npu_routing_advice.json")
            advisor = PredictivePgoAdvisor(state_file=state_path, advice_file=advice_path)

            # 1. Calm -> full_pgo_bolt
            calm = TelemetryFeatureSample(cpu_util=0.20, mem_ratio=0.38, thermal_c=47.0, cpu_count=8)
            calm_res = advisor.evaluate(sample=calm, max_jobs=8, learn=False)
            self.assertEqual(calm_res["policy"]["build_intensity"], "full_pgo_bolt")
            self.assertEqual(calm_res["policy"]["recommended_jobs"], 8)
            self.assertFalse(calm_res["policy"]["skip_bolt"])
            self.assertFalse(calm_res["policy"]["defer_build"])
            self.assertTrue(os.path.isfile(advice_path))
            loaded = json.loads(Path(advice_path).read_text(encoding="utf-8"))
            self.assertTrue(verify_advice_signature(loaded))

            # Tamper check
            loaded["policy"]["recommended_jobs"] = 999
            self.assertFalse(verify_advice_signature(loaded))

            # 2. Moderate elevated thermal/throttle -> pgo_profile_only
            warm = TelemetryFeatureSample(
                cpu_util=0.78, mem_ratio=0.76, thermal_c=74.0, thermal_slope=2.0, cpu_count=8, p99_ms=130.0
            )
            warm_res = advisor.evaluate(sample=warm, max_jobs=8, learn=False)
            self.assertEqual(warm_res["policy"]["build_intensity"], "pgo_profile_only")
            self.assertTrue(warm_res["policy"]["skip_bolt"])
            self.assertFalse(warm_res["policy"]["defer_build"])
            self.assertLess(warm_res["policy"]["recommended_jobs"], 8)

            # 3. Critical thermal spike -> defer_cooldown
            hot = TelemetryFeatureSample(
                cpu_util=0.95, mem_ratio=0.91, thermal_c=84.5, thermal_slope=4.2, cpu_count=8, p99_ms=260.0
            )
            hot_res = advisor.evaluate(sample=hot, max_jobs=8, learn=False)
            self.assertEqual(hot_res["policy"]["build_intensity"], "defer_cooldown")
            self.assertTrue(hot_res["policy"]["defer_build"])
            self.assertTrue(hot_res["policy"]["skip_bolt"])
            self.assertEqual(hot_res["policy"]["recommended_jobs"], 1)
            self.assertGreater(hot_res["policy"]["cooldown_seconds_recommended"], 0.0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class TestBridgeAndShellIntegration(unittest.TestCase):
    """Tests TelemetryGovernorBridge integration and live subprocess pgo-bolt-optimize.sh."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="hgb_bridge_pgo_test_")
        self.root = Path(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_telemetry_governor_bridge_predictive_pgo_integration(self):
        shm_path = str(self.root / "test_pgo_spsc.ring")
        state_path = str(self.root / "bridge_state.json")
        advice_path = str(self.root / "bridge_advice.json")

        ring = ZeroCopySpscTelemetryRing(path=shm_path, capacity=32)
        try:
            for i in range(6):
                LookaheadNeuralGovernorClient.push_lookahead_frame_to_shm(
                    ring=ring,
                    name=f"frame_{i}",
                    cpu_load_pct=35.0 + i * 9.0,
                    current_mem_mb=900.0 + i * 120.0,
                    mem_limit_mb=2048.0,
                    mem_alloc_trend_mb_s=45.0 + i * 25.0,
                    p99_latency_ms=40.0 + i * 24.0,
                    queue_depth=2 + i,
                    thermal_c=58.0 + i * 3.0,
                    ast_token_velocity=2000.0 + i * 800.0,
                    error_rate=0.005,
                    active_workers=4,
                    npu_util_pct=45.0,
                )
        finally:
            ring.close()

        bridge = TelemetryGovernorBridge(shm_spsc_path=str(self.root / "otel.ring"))
        try:
            res = bridge.evaluate_predictive_pgo_advisor(
                shm_path=shm_path,
                state_file=state_path,
                advice_file=advice_path,
                target="hgbd",
            )
            self.assertTrue(res["lookahead_bridge_used"])
            self.assertIn("lookahead_governor_forecast", res)
            w = res["preemptive_npu_weights"]
            self.assertAlmostEqual(w["npu_weight"] + w["igpu_weight"] + w["cpu_weight"], 1.0, places=4)
            self.assertIn(
                res["policy"]["build_intensity"],
                ("full_pgo_bolt", "pgo_profile_only", "defer_cooldown"),
            )
            self.assertTrue(os.path.isfile(advice_path))

            adj = bridge.compute_predictive_npu_weight_adjustments(
                telemetry_sample={
                    "cpu_util": 0.85,
                    "mem_ratio": 0.80,
                    "thermal_c": 74.5,
                    "thermal_slope": 2.8,
                    "npu_queue_depth": 2.0,
                    "p99_ms": 150.0,
                },
                state_file=state_path,
            )
            self.assertGreater(adj["preemptive_npu_weights"]["npu_weight"], 0.40)
        finally:
            bridge.close()

    def test_advisor_cli_simulate_ramp_and_pgo_bolt_optimize_dry_run_json(self):
        state_path = str(self.root / "cli_state.json")
        advice_path = str(self.root / "cli_advice.json")

        # 1. CLI --simulate-ramp --json
        cli_proc = subprocess.run(
            [
                sys.executable,
                str(ADVISOR_SCRIPT),
                "--simulate-ramp",
                "--json",
                "--state-file",
                state_path,
                "--advice-file",
                advice_path,
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        ramp_data = json.loads(cli_proc.stdout)
        self.assertEqual(ramp_data["mode"], "simulate_ramp")
        self.assertLess(
            ramp_data["training_summary"]["final_ridge_mse"],
            ramp_data["training_summary"]["initial_ridge_mse"],
        )
        self.assertGreater(
            ramp_data["pre_breach_snapshot"]["preemptive_npu_weights"]["npu_weight"],
            ramp_data["calm_snapshot"]["preemptive_npu_weights"]["npu_weight"],
        )
        self.assertEqual(ramp_data["peak_snapshot"]["policy"]["build_intensity"], "defer_cooldown")

        # 2. bash -n syntax check
        syntax_proc = subprocess.run(
            ["bash", "-n", str(PGO_BOLT_SCRIPT)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(syntax_proc.returncode, 0, syntax_proc.stderr)

        # 3. Live subprocess: bash scripts/pgo-bolt-optimize.sh --dry-run --predictive-telemetry --json
        sh_state = str(self.root / "sh_state.json")
        sh_advice = str(self.root / "sh_advice.json")
        dry_proc = subprocess.run(
            [
                "bash",
                str(PGO_BOLT_SCRIPT),
                "--dry-run",
                "--predictive-telemetry",
                "--json",
                f"--predictive-state-file={sh_state}",
                f"--advice-file={sh_advice}",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        dry_json = json.loads(dry_proc.stdout)
        self.assertEqual(dry_json["mode"], "dry_run")
        self.assertTrue(dry_json["dry_run"])
        self.assertTrue(dry_json["predictive_telemetry_enabled"])
        self.assertIsInstance(dry_json["predictive_advisor"], dict)
        self.assertIn("applied_plan", dry_json)
        self.assertIn(
            dry_json["applied_plan"]["build_intensity"],
            ("full_pgo_bolt", "pgo_profile_only", "defer_cooldown"),
        )
        self.assertGreaterEqual(dry_json["applied_plan"]["cargo_build_jobs"], 1)
        self.assertTrue(os.path.isfile(sh_advice))
        self.assertTrue(verify_advice_signature(json.loads(Path(sh_advice).read_text(encoding="utf-8"))))

        # 4. Opt-out check: --no-predictive-telemetry
        optout_proc = subprocess.run(
            [
                "bash",
                str(PGO_BOLT_SCRIPT),
                "--dry-run",
                "--no-predictive-telemetry",
                "--json",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        optout_json = json.loads(optout_proc.stdout)
        self.assertFalse(optout_json["predictive_telemetry_enabled"])
        self.assertIsNone(optout_json["predictive_advisor"])

        # 5. Live defer_cooldown guard (without --dry-run, critical 86C sample exits cleanly without cargo)
        hot_sample = self.root / "hot_sample.json"
        hot_sample.write_text(
            json.dumps(
                {
                    "cpu_util": 0.96,
                    "mem_ratio": 0.92,
                    "thermal_c": 86.0,
                    "thermal_slope": 3.5,
                    "npu_queue_depth": 4.0,
                    "p99_ms": 250.0,
                }
            ),
            encoding="utf-8",
        )
        defer_proc = subprocess.run(
            [
                "bash",
                str(PGO_BOLT_SCRIPT),
                "--predictive-telemetry",
                f"--predictive-state-file={sh_state}",
                f"--advice-file={sh_advice}",
                f"--telemetry-sample={hot_sample}",
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("defer_cooldown", defer_proc.stdout)


if __name__ == "__main__":
    unittest.main()
