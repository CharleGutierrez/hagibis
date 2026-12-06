#!/usr/bin/env python3
"""
predictive_pgo_advisor.py - Hardware-Aware Predictive PGO/BOLT & NPU Optimization Advisor
==========================================================================================
Ingests live Linux telemetry (/proc/stat, /proc/loadavg, /proc/meminfo, /proc/pressure/*,
/sys/devices/system/cpu/*/cpufreq/scaling_cur_freq, /sys/class/thermal/thermal_zone*/temp,
and optional POSIX SHM SPSC telemetry rings via telemetry_governor_bridge.py), runs an online
Ridge Linear Regression + Tiny Quantized INT8 Neural Spike Predictor (PredictivePgoLookaheadModel)
to forecast t+500ms & t+5000ms thermal ceiling, CPU throttling risk, and workload burst velocity
BEFORE thermal or CPU throttling occurs, and emits pre-emptive NPU/iGPU/CPU weights plus
explicit PGO/BOLT scheduling policy.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import math
import os
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)


def _clamp(val: float, lo: float, hi: float) -> float:
    return lo if val < lo else (hi if val > hi else val)


def _sigmoid(val: float) -> float:
    x = _clamp(float(val), -40.0, 40.0)
    return 1.0 / (1.0 + math.exp(-x))


def _canonical_json_bytes(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def sign_advice_payload(
    payload: Dict[str, Any],
    signing_key: Optional[Union[str, bytes]] = None,
) -> Tuple[str, str]:
    """Computes deterministic HMAC-SHA256 (if key provided) or SHA-256 signature."""
    body = {k: v for k, v in payload.items() if k not in ("sha256_signature", "signature_alg")}
    raw = _canonical_json_bytes(body)
    key = signing_key if signing_key is not None else os.environ.get("HGB_ADVICE_SIGNING_KEY")
    if key:
        key_bytes = key.encode("utf-8") if isinstance(key, str) else key
        digest = hmac.new(key_bytes, raw, hashlib.sha256).hexdigest()
        return digest, "hmac-sha256"
    return hashlib.sha256(raw).hexdigest(), "sha256"


def verify_advice_signature(
    advice: Dict[str, Any],
    signing_key: Optional[Union[str, bytes]] = None,
) -> bool:
    """Verifies the signature embedded in an emitted npu_routing_advice.json payload."""
    recorded = advice.get("sha256_signature")
    if not isinstance(recorded, str) or not recorded:
        return False
    alg = advice.get("signature_alg", "sha256")
    key = signing_key if signing_key is not None else os.environ.get("HGB_ADVICE_SIGNING_KEY")
    if alg == "hmac-sha256" and not key:
        return False
    expected, _ = sign_advice_payload(advice, signing_key=key if alg == "hmac-sha256" else None)
    return hmac.compare_digest(recorded, expected)


def atomic_write_json(path: str, payload: Dict[str, Any]) -> None:
    """Atomically writes JSON to `path` via temp file in same directory + os.replace."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".hgb_advice_", suffix=".tmp", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
        except OSError:
            pass
        raise


@dataclass
class TelemetryFeatureSample:
    """Unified telemetry snapshot with the 7 core predictive features plus hardware context."""

    cpu_util: float = 0.25
    mem_ratio: float = 0.40
    mem_trend: float = 0.0
    thermal_c: float = 45.0
    thermal_slope: float = 0.0
    npu_queue_depth: float = 0.0
    p99_ms: float = 10.0

    psi_cpu_some_avg10: float = 0.0
    psi_mem_some_avg10: float = 0.0
    psi_mem_full_avg10: float = 0.0
    psi_io_some_avg10: float = 0.0
    psi_available: bool = False

    load_1m: float = 0.25
    load_5m: float = 0.25
    load_15m: float = 0.25
    cpu_count: int = 4
    cpufreq_avg_mhz: float = 2000.0
    cpufreq_max_mhz: float = 2000.0

    mem_total_mb: float = 8192.0
    mem_available_mb: float = 4915.2
    mem_used_mb: float = 3276.8

    npu_available: bool = False
    igpu_available: bool = False
    ac_online: bool = True

    cpu_stat_total_jiffies: int = 0
    cpu_stat_busy_jiffies: int = 0
    timestamp: float = field(default_factory=time.time)
    source: str = "linux_procfs_sysfs"

    def to_features(self) -> List[float]:
        """Normalized 8-D feature vector [bias, cpu_util, mem_ratio, mem_trend, thermal, slope, npu_q, p99]."""
        return [
            1.0,
            _clamp(float(self.cpu_util), 0.0, 2.0),
            _clamp(float(self.mem_ratio), 0.0, 1.5),
            _clamp(float(self.mem_trend) / 256.0, -2.0, 4.0),
            _clamp((float(self.thermal_c) - 45.0) / 45.0, -0.5, 2.0),
            _clamp(float(self.thermal_slope) / 5.0, -2.0, 3.0),
            _clamp(float(self.npu_queue_depth) / 32.0, 0.0, 4.0),
            _clamp(float(self.p99_ms) / 200.0, 0.0, 5.0),
        ]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TelemetryFeatureSample":
        """Coerces dict telemetry payload (advisor schema or bridge schema) into a sample."""
        mem_total = float(data.get("mem_total_mb", data.get("mem_limit_mb", 8192.0)))
        mem_used = float(data.get("mem_used_mb", data.get("current_mem_mb", mem_total * 0.4)))
        if "mem_ratio" in data:
            mem_ratio = float(data["mem_ratio"])
        elif "memory_utilization_pct" in data:
            mem_ratio = float(data["memory_utilization_pct"]) / 100.0
        else:
            mem_ratio = mem_used / max(1.0, mem_total)

        if "cpu_util" in data:
            cpu_util = float(data["cpu_util"])
        elif "cpu_load_pct" in data:
            cpu_util = float(data["cpu_load_pct"]) / 100.0
        else:
            cpu_util = float(data.get("cpu_load", 0.25))

        return cls(
            cpu_util=_clamp(cpu_util, 0.0, 2.0),
            mem_ratio=_clamp(mem_ratio, 0.0, 1.0),
            mem_trend=float(data.get("mem_trend", data.get("mem_alloc_trend_mb_s", 0.0))),
            thermal_c=float(data.get("thermal_c", data.get("cpu_temp_c", 45.0))),
            thermal_slope=float(data.get("thermal_slope", data.get("dthermal_dt", 0.0))),
            npu_queue_depth=float(data.get("npu_queue_depth", data.get("queue_depth", 0.0))),
            p99_ms=float(data.get("p99_ms", data.get("p99_latency_ms", 10.0))),
            psi_cpu_some_avg10=float(data.get("psi_cpu_some_avg10", 0.0)),
            psi_mem_some_avg10=float(data.get("psi_mem_some_avg10", 0.0)),
            psi_mem_full_avg10=float(data.get("psi_mem_full_avg10", 0.0)),
            psi_io_some_avg10=float(data.get("psi_io_some_avg10", 0.0)),
            psi_available=bool(data.get("psi_available", False)),
            load_1m=float(data.get("load_1m", cpu_util * max(1, int(data.get("cpu_count", 4))))),
            load_5m=float(data.get("load_5m", 0.25)),
            load_15m=float(data.get("load_15m", 0.25)),
            cpu_count=max(1, int(data.get("cpu_count", os.cpu_count() or 4))),
            cpufreq_avg_mhz=float(data.get("cpufreq_avg_mhz", 2000.0)),
            cpufreq_max_mhz=float(data.get("cpufreq_max_mhz", 2000.0)),
            mem_total_mb=mem_total,
            mem_available_mb=float(data.get("mem_available_mb", max(0.0, mem_total - mem_used))),
            mem_used_mb=mem_used,
            npu_available=bool(data.get("npu_available", False)),
            igpu_available=bool(data.get("igpu_available", False)),
            ac_online=bool(data.get("ac_online", True)),
            cpu_stat_total_jiffies=int(data.get("cpu_stat_total_jiffies", 0)),
            cpu_stat_busy_jiffies=int(data.get("cpu_stat_busy_jiffies", 0)),
            timestamp=float(data.get("timestamp", time.time())),
            source=str(data.get("source", "explicit_sample")),
        )

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class LinuxTelemetryProbe:
    """Reads live Linux procfs/sysfs hardware telemetry with configurable roots for test isolation."""

    def __init__(
        self,
        proc_root: str = "/proc",
        sys_root: str = "/sys",
        dev_root: str = "/dev",
        sample_interval_s: float = 0.02,
    ):
        self.proc_root = proc_root
        self.sys_root = sys_root
        self.dev_root = dev_root
        self.sample_interval_s = max(0.0, float(sample_interval_s))

    def _read_proc_stat(self) -> Tuple[int, int, int]:
        """Returns (total_jiffies, busy_jiffies, cpu_count)."""
        stat_path = os.path.join(self.proc_root, "stat")
        total = 0
        busy = 0
        cpu_cores = 0
        try:
            with open(stat_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split()
                    if not parts:
                        continue
                    if parts[0] == "cpu":
                        vals = [int(x) for x in parts[1:] if x.isdigit()]
                        if len(vals) >= 4:
                            total = sum(vals)
                            idle = vals[3] + (vals[4] if len(vals) > 4 else 0)
                            busy = max(0, total - idle)
                    elif parts[0].startswith("cpu") and parts[0][3:].isdigit():
                        cpu_cores += 1
        except OSError:
            pass
        if cpu_cores <= 0:
            cpu_cores = max(1, os.cpu_count() or 1)
        return total, busy, cpu_cores

    def _read_loadavg(self) -> Tuple[float, float, float]:
        path = os.path.join(self.proc_root, "loadavg")
        try:
            with open(path, "r", encoding="utf-8") as fh:
                parts = fh.read().strip().split()
                if len(parts) >= 3:
                    return float(parts[0]), float(parts[1]), float(parts[2])
        except (OSError, ValueError):
            pass
        return 0.0, 0.0, 0.0

    def _read_meminfo(self) -> Tuple[float, float, float, float]:
        """Returns (mem_total_mb, mem_available_mb, mem_used_mb, mem_ratio)."""
        path = os.path.join(self.proc_root, "meminfo")
        vals_kb: Dict[str, float] = {}
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    if ":" not in line:
                        continue
                    key, rest = line.split(":", 1)
                    nums = rest.strip().split()
                    if nums:
                        try:
                            vals_kb[key.strip()] = float(nums[0])
                        except ValueError:
                            pass
        except OSError:
            pass

        total_kb = vals_kb.get("MemTotal", 0.0)
        if total_kb <= 0.0:
            return 8192.0, 4915.2, 3276.8, 0.40

        if "MemAvailable" in vals_kb:
            avail_kb = vals_kb["MemAvailable"]
        else:
            avail_kb = (
                vals_kb.get("MemFree", 0.0)
                + vals_kb.get("Buffers", 0.0)
                + vals_kb.get("Cached", 0.0)
            )
        avail_kb = _clamp(avail_kb, 0.0, total_kb)
        used_kb = max(0.0, total_kb - avail_kb)
        return (
            round(total_kb / 1024.0, 2),
            round(avail_kb / 1024.0, 2),
            round(used_kb / 1024.0, 2),
            round(_clamp(used_kb / total_kb, 0.0, 1.0), 6),
        )

    @staticmethod
    def _parse_psi_file(path: str) -> Tuple[float, float, bool]:
        """Parses Linux PSI file returning (some_avg10, full_avg10, ok)."""
        if not os.path.isfile(path):
            return 0.0, 0.0, False
        some_avg10 = 0.0
        full_avg10 = 0.0
        parsed_any = False
        try:
            with open(path, "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.strip().split()
                    if not parts:
                        continue
                    kind = parts[0]
                    for tok in parts[1:]:
                        if tok.startswith("avg10="):
                            val = float(tok.split("=", 1)[1])
                            if kind == "some":
                                some_avg10 = val
                                parsed_any = True
                            elif kind == "full":
                                full_avg10 = val
                                parsed_any = True
        except (OSError, ValueError):
            return 0.0, 0.0, False
        return some_avg10, full_avg10, parsed_any

    def _read_pressure(self) -> Dict[str, Any]:
        """Reads /proc/pressure/{cpu,memory,io} gracefully when kernel omits PSI."""
        pressure_dir = os.path.join(self.proc_root, "pressure")
        if not os.path.isdir(pressure_dir):
            return {
                "psi_cpu_some_avg10": 0.0,
                "psi_mem_some_avg10": 0.0,
                "psi_mem_full_avg10": 0.0,
                "psi_io_some_avg10": 0.0,
                "psi_available": False,
            }
        cpu_some, _, ok_cpu = self._parse_psi_file(os.path.join(pressure_dir, "cpu"))
        mem_some, mem_full, ok_mem = self._parse_psi_file(os.path.join(pressure_dir, "memory"))
        io_some, _, ok_io = self._parse_psi_file(os.path.join(pressure_dir, "io"))
        return {
            "psi_cpu_some_avg10": cpu_some,
            "psi_mem_some_avg10": mem_some,
            "psi_mem_full_avg10": mem_full,
            "psi_io_some_avg10": io_some,
            "psi_available": ok_cpu or ok_mem or ok_io,
        }

    def _read_cpufreq_mhz(self) -> Tuple[float, float]:
        cpu_dir = os.path.join(self.sys_root, "devices", "system", "cpu")
        freqs_khz: List[float] = []
        try:
            if os.path.isdir(cpu_dir):
                for entry in sorted(os.listdir(cpu_dir)):
                    if not (entry.startswith("cpu") and entry[3:].isdigit()):
                        continue
                    freq_path = os.path.join(cpu_dir, entry, "cpufreq", "scaling_cur_freq")
                    if os.path.isfile(freq_path):
                        with open(freq_path, "r", encoding="utf-8") as fh:
                            val = float(fh.read().strip())
                            if val > 0.0:
                                freqs_khz.append(val)
        except (OSError, ValueError):
            pass
        if not freqs_khz:
            return 2000.0, 2000.0
        avg_mhz = sum(freqs_khz) / len(freqs_khz) / 1000.0
        max_mhz = max(freqs_khz) / 1000.0
        return round(avg_mhz, 2), round(max_mhz, 2)

    def _read_thermal_c(self) -> float:
        thermal_dir = os.path.join(self.sys_root, "class", "thermal")
        temps: List[float] = []
        try:
            if os.path.isdir(thermal_dir):
                for entry in sorted(os.listdir(thermal_dir)):
                    if not entry.startswith("thermal_zone"):
                        continue
                    t_path = os.path.join(thermal_dir, entry, "temp")
                    if os.path.isfile(t_path):
                        with open(t_path, "r", encoding="utf-8") as fh:
                            raw = float(fh.read().strip())
                        c_val = raw / 1000.0 if raw > 250.0 else raw
                        if -20.0 <= c_val <= 150.0:
                            temps.append(c_val)
        except (OSError, ValueError):
            pass
        return round(max(temps), 2) if temps else 45.0

    def _probe_accelerators_and_power(self) -> Tuple[bool, bool, bool]:
        npu_avail = False
        igpu_avail = False
        ac_online = True

        accel_sys = os.path.join(self.sys_root, "class", "accel")
        if os.path.isdir(accel_sys) and os.listdir(accel_sys):
            npu_avail = True
        accel_dev = os.path.join(self.dev_root, "accel")
        if os.path.isdir(accel_dev) and os.listdir(accel_dev):
            npu_avail = True
        if os.path.isdir(self.dev_root):
            try:
                for entry in os.listdir(self.dev_root):
                    if entry.startswith("accel"):
                        npu_avail = True
            except OSError:
                pass
        if not npu_avail:
            repo_root = os.path.abspath(os.path.join(SCRIPT_DIR, "..", ".."))
            for cand in (
                "/var/tmp/hagibis-target/release/libhgb_mojo_npu.so",
                os.path.join(repo_root, "target", "release", "libhgb_mojo_npu.so"),
            ):
                if os.path.exists(cand):
                    npu_avail = True
                    break

        dri_dev = os.path.join(self.dev_root, "dri")
        if os.path.isdir(dri_dev):
            try:
                for entry in os.listdir(dri_dev):
                    if entry.startswith(("renderD", "card")):
                        igpu_avail = True
                        break
            except OSError:
                pass

        ps_dir = os.path.join(self.sys_root, "class", "power_supply")
        if os.path.isdir(ps_dir):
            try:
                for entry in os.listdir(ps_dir):
                    if entry.startswith(("AC", "ADP")):
                        online_path = os.path.join(ps_dir, entry, "online")
                        if os.path.isfile(online_path):
                            with open(online_path, "r", encoding="utf-8") as fh:
                                ac_online = fh.read().strip() == "1"
                            break
            except OSError:
                pass

        return npu_avail, igpu_avail, ac_online

    def sample(
        self,
        prev_sample: Optional[TelemetryFeatureSample] = None,
        npu_queue_depth: float = 0.0,
        p99_ms: float = 10.0,
        shm_path: Optional[str] = None,
    ) -> TelemetryFeatureSample:
        """Samples live Linux procfs/sysfs and optionally enriches queue/latency from SHM."""
        now = time.time()
        total_j1, busy_j1, cpu_count = self._read_proc_stat()
        load_1m, load_5m, load_15m = self._read_loadavg()
        mem_total_mb, mem_avail_mb, mem_used_mb, mem_ratio = self._read_meminfo()
        psi = self._read_pressure()
        avg_mhz, max_mhz = self._read_cpufreq_mhz()
        thermal_c = self._read_thermal_c()
        npu_avail, igpu_avail, ac_online = self._probe_accelerators_and_power()

        cpu_util: Optional[float] = None
        if prev_sample is not None and prev_sample.cpu_stat_total_jiffies > 0 and total_j1 > prev_sample.cpu_stat_total_jiffies:
            dt_tot = total_j1 - prev_sample.cpu_stat_total_jiffies
            dt_busy = max(0, busy_j1 - prev_sample.cpu_stat_busy_jiffies)
            if dt_tot > 0:
                cpu_util = _clamp(dt_busy / float(dt_tot), 0.0, 1.5)
        elif total_j1 > 0 and self.sample_interval_s > 0.0:
            time.sleep(self.sample_interval_s)
            total_j2, busy_j2, _ = self._read_proc_stat()
            if total_j2 > total_j1:
                cpu_util = _clamp(max(0, busy_j2 - busy_j1) / float(total_j2 - total_j1), 0.0, 1.5)
                total_j1, busy_j1 = total_j2, busy_j2

        if cpu_util is None:
            load_util = load_1m / float(max(1, cpu_count))
            if total_j1 > 0:
                cum_util = busy_j1 / float(total_j1)
                cpu_util = _clamp(max(load_util, 0.5 * cum_util + 0.5 * load_util), 0.0, 1.5)
            else:
                cpu_util = _clamp(load_util, 0.0, 1.5)

        mem_trend = 0.0
        thermal_slope = 0.0
        if prev_sample is not None:
            dt = max(0.05, now - prev_sample.timestamp)
            mem_trend = (mem_used_mb - prev_sample.mem_used_mb) / dt
            thermal_slope = (thermal_c - prev_sample.thermal_c) / dt

        eff_queue = float(npu_queue_depth)
        eff_p99 = float(p99_ms)
        source = "linux_procfs_sysfs"

        if shm_path and os.path.isfile(shm_path):
            shm_stats = _read_latest_shm_stats(shm_path, mem_limit_mb=mem_total_mb)
            if shm_stats is not None:
                eff_queue = float(shm_stats.get("queue_depth", eff_queue))
                eff_p99 = float(shm_stats.get("p99_latency_ms", eff_p99))
                if shm_stats.get("mem_alloc_trend_mb_s") is not None:
                    mem_trend = float(shm_stats["mem_alloc_trend_mb_s"])
                source = "linux_procfs_sysfs+shm_ring"

        return TelemetryFeatureSample(
            cpu_util=round(cpu_util, 6),
            mem_ratio=mem_ratio,
            mem_trend=round(mem_trend, 4),
            thermal_c=thermal_c,
            thermal_slope=round(thermal_slope, 4),
            npu_queue_depth=eff_queue,
            p99_ms=eff_p99,
            psi_cpu_some_avg10=psi["psi_cpu_some_avg10"],
            psi_mem_some_avg10=psi["psi_mem_some_avg10"],
            psi_mem_full_avg10=psi["psi_mem_full_avg10"],
            psi_io_some_avg10=psi["psi_io_some_avg10"],
            psi_available=psi["psi_available"],
            load_1m=load_1m,
            load_5m=load_5m,
            load_15m=load_15m,
            cpu_count=cpu_count,
            cpufreq_avg_mhz=avg_mhz,
            cpufreq_max_mhz=max_mhz,
            mem_total_mb=mem_total_mb,
            mem_available_mb=mem_avail_mb,
            mem_used_mb=mem_used_mb,
            npu_available=npu_avail,
            igpu_available=igpu_avail,
            ac_online=ac_online,
            cpu_stat_total_jiffies=total_j1,
            cpu_stat_busy_jiffies=busy_j1,
            timestamp=now,
            source=source,
        )


def _read_latest_shm_stats(shm_path: str, mem_limit_mb: float = 8192.0) -> Optional[Dict[str, Any]]:
    try:
        from telemetry_governor_bridge import LookaheadNeuralGovernorClient

        samples = LookaheadNeuralGovernorClient._read_shm_samples(
            shm_path, mem_limit_mb=max(1.0, mem_limit_mb), unread_only=False
        )
        if samples:
            return samples[-1]
    except Exception:
        pass
    return None


def _push_advice_to_shm(
    shm_path: str,
    sample: TelemetryFeatureSample,
    forecast: "HardwareThermalForecast",
    weights: "PredictiveNpuWeights",
) -> bool:
    """Optionally writes a telemetry+advice frame into POSIX SHM SPSC ring via telemetry_governor_bridge."""
    try:
        from telemetry_governor_bridge import LookaheadNeuralGovernorClient, ZeroCopySpscTelemetryRing

        ring = ZeroCopySpscTelemetryRing(path=shm_path, capacity=64)
        try:
            seq = LookaheadNeuralGovernorClient.push_lookahead_frame_to_shm(
                ring=ring,
                name="predictive_pgo_advice",
                cpu_load_pct=sample.cpu_util * 100.0,
                current_mem_mb=sample.mem_used_mb,
                mem_limit_mb=max(1.0, sample.mem_total_mb),
                mem_alloc_trend_mb_s=sample.mem_trend,
                p99_latency_ms=sample.p99_ms,
                queue_depth=int(round(sample.npu_queue_depth)),
                thermal_c=forecast.pred_thermal_c,
                ast_token_velocity=max(0.0, forecast.burst_velocity * 1000.0),
                error_rate=_clamp(forecast.pred_throttle_prob * 0.1, 0.0, 1.0),
                active_workers=max(1, sample.cpu_count),
                npu_util_pct=weights.npu_weight * 100.0,
            )
            return seq is not None
        finally:
            ring.close()
    except Exception:
        return False


def _solve_multi_rhs(a_mat: List[List[float]], b_cols: List[List[float]]) -> List[List[float]]:
    """Solves A * W_k = B_k simultaneously via partial-pivoted Gaussian elimination (d=8)."""
    d = len(a_mat)
    k_cnt = len(b_cols)
    mat = [list(a_mat[r]) + [b_cols[k][r] for k in range(k_cnt)] for r in range(d)]

    for col in range(d):
        pivot_row = max(range(col, d), key=lambda r: abs(mat[r][col]))
        if pivot_row != col:
            mat[col], mat[pivot_row] = mat[pivot_row], mat[col]
        diag = mat[col][col]
        if abs(diag) < 1e-12:
            diag = 1e-12 if diag >= 0.0 else -1e-12
            mat[col][col] = diag
        inv_diag = 1.0 / diag
        for j in range(col, d + k_cnt):
            mat[col][j] *= inv_diag
        for r in range(d):
            if r == col:
                continue
            factor = mat[r][col]
            if factor == 0.0:
                continue
            for j in range(col, d + k_cnt):
                mat[r][j] -= factor * mat[col][j]

    return [[mat[r][d + k] for r in range(d)] for k in range(k_cnt)]


def _default_ridge_prior() -> List[List[float]]:
    """Physics-grounded Bayesian prior for [therm_500ms, therm_5000ms, cpu_500ms, burst_vel]."""
    return [
        [0.0, 0.02, 0.01, 0.01, 0.99, 0.055, 0.01, 0.01],
        [0.0, 0.06, 0.02, 0.02, 0.96, 0.45, 0.03, 0.02],
        [0.02, 0.88, 0.03, 0.04, 0.02, 0.04, 0.10, 0.06],
        [-0.05, 0.35, 0.10, 0.35, 0.05, 0.55, 0.30, 0.25],
    ]


@dataclass
class HardwareThermalForecast:
    pred_thermal_c_500ms: float
    pred_thermal_c_5000ms: float
    pred_thermal_c: float
    pred_cpu_util_500ms: float
    pred_throttle_prob: float
    burst_velocity: float
    ridge_mse: float
    neural_mse: float
    quant_error_rms: float
    lead_time_ms: float
    updates_count: int

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PredictiveNpuWeights:
    npu_weight: float
    igpu_weight: float
    cpu_weight: float
    hysteresis_held: bool = False
    regime: str = "nominal"
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PgoBoltPolicyDecision:
    build_intensity: str  # full_pgo_bolt | pgo_profile_only | defer_cooldown
    recommended_jobs: int
    profile_workload_focus: str
    preemptive_npu_weights: PredictiveNpuWeights
    skip_bolt: bool = False
    defer_build: bool = False
    cooldown_seconds_recommended: float = 0.0
    reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["preemptive_npu_weights"] = self.preemptive_npu_weights.to_dict()
        return d


class PredictivePgoLookaheadModel:
    """
    Online Ridge Linear Regression + Tiny Quantized INT8 Neural Spike Predictor (8 -> 8 -> 3).
    Predicts t+500ms & t+5000ms thermal ceiling, CPU throttling risk, and workload burst velocity
    before thermal or CPU throttling occurs.
    """

    FEAT_DIM = 8
    HIDDEN_DIM = 8
    OUT_DIM = 3
    RIDGE_TARGETS = 4

    def __init__(
        self,
        ridge_lambda: float = 0.35,
        forgetting_factor: float = 0.985,
        use_prior: bool = True,
        seed: int = 42,
        smoothing_alpha: float = 0.35,
        hysteresis_deadband: float = 0.025,
    ):
        self.ridge_lambda = max(1e-4, float(ridge_lambda))
        self.forgetting_factor = _clamp(float(forgetting_factor), 0.70, 1.0)
        self.use_prior = bool(use_prior)
        self.seed = int(seed)
        self.smoothing_alpha = _clamp(float(smoothing_alpha), 0.05, 1.0)
        self.hysteresis_deadband = max(0.0, float(hysteresis_deadband))

        self.prior_weights = _default_ridge_prior() if self.use_prior else [[0.0] * 8 for _ in range(4)]
        self.a_prior = [[0.0] * 8 for _ in range(8)]
        for i in range(8):
            self.a_prior[i][i] = min(0.08, self.ridge_lambda) if i == 0 else self.ridge_lambda
        self.b_prior = [
            [self.a_prior[r][r] * self.prior_weights[k][r] for r in range(8)]
            for k in range(4)
        ]

        self.a_mat = [list(row) for row in self.a_prior]
        self.b_vecs = [list(row) for row in self.b_prior]
        self.ridge_weights = [list(row) for row in self.prior_weights]

        self.w1_master: List[float] = [0.0] * (self.HIDDEN_DIM * self.FEAT_DIM)
        self.b1_master: List[float] = [0.0] * self.HIDDEN_DIM
        self.w2_master: List[float] = [0.0] * (self.OUT_DIM * self.HIDDEN_DIM)
        self.b2_master: List[float] = [0.0] * self.OUT_DIM

        self.w1_q: List[int] = [0] * len(self.w1_master)
        self.w1_scales: List[float] = [1.0] * self.HIDDEN_DIM
        self.w2_q: List[int] = [0] * len(self.w2_master)
        self.w2_scales: List[float] = [1.0] * self.OUT_DIM

        total_params = len(self.w1_master) + len(self.b1_master) + len(self.w2_master) + len(self.b2_master)
        self._adam_m: List[float] = [0.0] * total_params
        self._adam_v: List[float] = [0.0] * total_params
        self._adam_t: int = 0

        self.quant_error_rms: float = 0.0
        self.updates_count: int = 0
        self.last_ridge_mse: float = 0.0
        self.last_neural_mse: float = 0.0
        self.ridge_ema_mse: float = 0.0
        self.neural_ema_mse: float = 0.0
        self.prev_weights: Optional[PredictiveNpuWeights] = None

        self._init_neural_weights(self.seed)

    def _init_neural_weights(self, seed: int) -> None:
        state = (seed ^ 0x517CC1B727220A95) & 0xFFFFFFFFFFFFFFFF

        def next_sym(amp: float) -> float:
            nonlocal state
            state = (state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
            z = ((state ^ (state >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
            z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
            z = z ^ (z >> 31)
            u = float(z >> 11) / float(1 << 53)
            return (2.0 * u - 1.0) * amp

        for r in range(self.HIDDEN_DIM):
            for c in range(self.FEAT_DIM):
                diag = 0.45 if r == c else 0.0
                self.w1_master[r * self.FEAT_DIM + c] = diag + next_sym(0.18)
            self.b1_master[r] = -0.10 if r > 0 else 0.0

        for r in range(self.OUT_DIM):
            for c in range(self.HIDDEN_DIM):
                prior = 0.35 if (r < 2 and c in (1, 4, 5, 6, 7)) else (0.28 if (r == 2 and c in (1, 3, 5)) else 0.10)
                self.w2_master[r * self.HIDDEN_DIM + c] = (prior if self.use_prior else 0.0) + next_sym(0.12)
        self.b2_master = [-0.95, -0.85, 0.0] if self.use_prior else [0.0, 0.0, 0.0]
        self._quantize_neural_weights()

    def _quantize_neural_weights(self) -> float:
        sq_err = 0.0
        n_weights = len(self.w1_master) + len(self.w2_master)

        for r in range(self.HIDDEN_DIM):
            off = r * self.FEAT_DIM
            row = self.w1_master[off:off + self.FEAT_DIM]
            scale = max(1e-8, max(abs(v) for v in row) / 127.0)
            self.w1_scales[r] = scale
            for c in range(self.FEAT_DIM):
                qi = int(round(_clamp(row[c] / scale, -127.0, 127.0)))
                self.w1_q[off + c] = qi
                diff = row[c] - qi * scale
                sq_err += diff * diff

        for r in range(self.OUT_DIM):
            off = r * self.HIDDEN_DIM
            row = self.w2_master[off:off + self.HIDDEN_DIM]
            scale = max(1e-8, max(abs(v) for v in row) / 127.0)
            self.w2_scales[r] = scale
            for c in range(self.HIDDEN_DIM):
                qi = int(round(_clamp(row[c] / scale, -127.0, 127.0)))
                self.w2_q[off + c] = qi
                diff = row[c] - qi * scale
                sq_err += diff * diff

        self.quant_error_rms = math.sqrt(sq_err / max(1, n_weights))
        return self.quant_error_rms

    @staticmethod
    def _quantize_act8(vec: Sequence[float]) -> Tuple[List[int], float]:
        max_abs = max(abs(float(v)) for v in vec)
        if max_abs < 1e-12:
            return [0] * len(vec), 0.0
        scale = max_abs / 127.0
        return [int(round(_clamp(float(v) / scale, -127.0, 127.0))) for v in vec], scale

    def _neural_forward_int8(self, x: Sequence[float]) -> Tuple[List[float], List[float]]:
        qx, sx = self._quantize_act8(x)
        hidden: List[float] = []
        for r in range(self.HIDDEN_DIM):
            off = r * self.FEAT_DIM
            dot_i32 = sum(qx[c] * self.w1_q[off + c] for c in range(self.FEAT_DIM))
            z = dot_i32 * sx * self.w1_scales[r] + self.b1_master[r]
            hidden.append(math.tanh(_clamp(z, -20.0, 20.0)))

        qh, sh = self._quantize_act8(hidden)
        out: List[float] = []
        for r in range(self.OUT_DIM):
            off = r * self.HIDDEN_DIM
            dot_i32 = sum(qh[c] * self.w2_q[off + c] for c in range(self.HIDDEN_DIM))
            out.append(dot_i32 * sh * self.w2_scales[r] + self.b2_master[r])
        return hidden, out

    @staticmethod
    def _sample_targets(
        cur: TelemetryFeatureSample,
        fut_500: TelemetryFeatureSample,
        fut_5000: TelemetryFeatureSample,
    ) -> Tuple[List[float], List[float]]:
        ridge_y = [
            (float(fut_500.thermal_c) - 45.0) / 45.0,
            (float(fut_5000.thermal_c) - 45.0) / 45.0,
            _clamp(float(fut_500.cpu_util), 0.0, 2.0),
            _clamp(
                0.55 * (float(fut_500.thermal_c) - float(cur.thermal_c))
                + 1.60 * (float(fut_500.cpu_util) - float(cur.cpu_util))
                + 0.40 * (float(fut_500.npu_queue_depth) - float(cur.npu_queue_depth)) / 16.0
                + 0.25 * float(fut_500.thermal_slope) / 2.0,
                -2.0,
                5.0,
            ),
        ]
        spike_500 = (
            1.0
            if (
                fut_500.thermal_c >= 78.0
                or fut_500.cpu_util >= 0.88
                or fut_500.p99_ms >= 180.0
                or fut_500.mem_ratio >= 0.88
            )
            else 0.0
        )
        spike_5000 = (
            1.0
            if (
                fut_5000.thermal_c >= 80.0
                or fut_5000.cpu_util >= 0.90
                or fut_5000.p99_ms >= 190.0
                or fut_5000.mem_ratio >= 0.90
            )
            else 0.0
        )
        neural_y = [spike_500, spike_5000, ridge_y[3]]
        return ridge_y, neural_y

    def _ridge_predict_raw(self, x: Sequence[float]) -> List[float]:
        return [
            sum(self.ridge_weights[k][i] * x[i] for i in range(self.FEAT_DIM))
            for k in range(self.RIDGE_TARGETS)
        ]

    def observe_and_train(
        self,
        current: TelemetryFeatureSample,
        future_500ms: TelemetryFeatureSample,
        future_5000ms: TelemetryFeatureSample,
        learning_rate: float = 0.025,
    ) -> Dict[str, float]:
        """Updates both Online Ridge Regression and Tiny Quantized INT8 Neural Spike Predictor."""
        x = current.to_features()
        ridge_y, neural_y = self._sample_targets(current, future_500ms, future_5000ms)

        pre_r = self._ridge_predict_raw(x)
        ridge_mse_before = sum((pre_r[k] - ridge_y[k]) ** 2 for k in range(self.RIDGE_TARGETS)) / self.RIDGE_TARGETS

        g = self.forgetting_factor
        one_minus_g = 1.0 - g
        for r in range(self.FEAT_DIM):
            xr = x[r]
            for c in range(self.FEAT_DIM):
                self.a_mat[r][c] = g * self.a_mat[r][c] + one_minus_g * self.a_prior[r][c] + xr * x[c]
            for k in range(self.RIDGE_TARGETS):
                self.b_vecs[k][r] = g * self.b_vecs[k][r] + one_minus_g * self.b_prior[k][r] + xr * ridge_y[k]

        self.ridge_weights = _solve_multi_rhs(self.a_mat, self.b_vecs)
        post_r = self._ridge_predict_raw(x)
        ridge_mse_after = sum((post_r[k] - ridge_y[k]) ** 2 for k in range(self.RIDGE_TARGETS)) / self.RIDGE_TARGETS

        h, raw_n = self._neural_forward_int8(x)
        p0 = _sigmoid(raw_n[0])
        p1 = _sigmoid(raw_n[1])
        neural_mse_before = (
            (p0 - neural_y[0]) ** 2 + (p1 - neural_y[1]) ** 2 + (raw_n[2] - neural_y[2]) ** 2
        ) / 3.0

        d_out = [p0 - neural_y[0], p1 - neural_y[1], raw_n[2] - neural_y[2]]
        n1 = len(self.w1_master)
        nb1 = len(self.b1_master)
        n2 = len(self.w2_master)
        nb2 = len(self.b2_master)
        grads = [0.0] * (n1 + nb1 + n2 + nb2)

        off_b1 = n1
        off_w2 = off_b1 + nb1
        off_b2 = off_w2 + n2

        for r in range(self.OUT_DIM):
            grads[off_b2 + r] = d_out[r]
            for c in range(self.HIDDEN_DIM):
                grads[off_w2 + r * self.HIDDEN_DIM + c] = d_out[r] * h[c] + 1e-4 * self.w2_master[r * self.HIDDEN_DIM + c]

        dh = [
            sum(self.w2_q[r * self.HIDDEN_DIM + c] * self.w2_scales[r] * d_out[r] for r in range(self.OUT_DIM))
            for c in range(self.HIDDEN_DIM)
        ]
        for r in range(self.HIDDEN_DIM):
            dz = dh[r] * (1.0 - h[r] * h[r])
            grads[off_b1 + r] = dz
            for c in range(self.FEAT_DIM):
                grads[r * self.FEAT_DIM + c] = dz * x[c] + 1e-4 * self.w1_master[r * self.FEAT_DIM + c]

        grad_norm = math.sqrt(sum(v * v for v in grads))
        clip = min(1.0, 2.0 / max(grad_norm, 1e-12))
        lr = max(1e-4, float(learning_rate))
        self._adam_t += 1
        b1, b2 = 0.9, 0.999
        b1c = max(1e-6, 1.0 - b1 ** self._adam_t)
        b2c = max(1e-6, 1.0 - b2 ** self._adam_t)

        params = self.w1_master + self.b1_master + self.w2_master + self.b2_master
        for idx in range(len(params)):
            gi = grads[idx] * clip
            m = b1 * self._adam_m[idx] + (1.0 - b1) * gi
            v = b2 * self._adam_v[idx] + (1.0 - b2) * gi * gi
            self._adam_m[idx] = m
            self._adam_v[idx] = v
            params[idx] = _clamp(params[idx] - lr * (m / b1c) / (math.sqrt(v / b2c) + 1e-8), -6.0, 6.0)

        self.w1_master = params[:off_b1]
        self.b1_master = params[off_b1:off_w2]
        self.w2_master = params[off_w2:off_b2]
        self.b2_master = params[off_b2:]
        self._quantize_neural_weights()

        _, post_n = self._neural_forward_int8(x)
        np0 = _sigmoid(post_n[0])
        np1 = _sigmoid(post_n[1])
        neural_mse_after = (
            (np0 - neural_y[0]) ** 2 + (np1 - neural_y[1]) ** 2 + (post_n[2] - neural_y[2]) ** 2
        ) / 3.0

        self.updates_count += 1
        self.last_ridge_mse = ridge_mse_after
        self.last_neural_mse = neural_mse_after
        self.ridge_ema_mse = (
            ridge_mse_after if self.updates_count == 1 else (0.85 * self.ridge_ema_mse + 0.15 * ridge_mse_after)
        )
        self.neural_ema_mse = (
            neural_mse_after if self.updates_count == 1 else (0.85 * self.neural_ema_mse + 0.15 * neural_mse_after)
        )

        return {
            "ridge_mse_before": ridge_mse_before,
            "ridge_mse_after": ridge_mse_after,
            "neural_mse_before": neural_mse_before,
            "neural_mse_after": neural_mse_after,
            "quant_error_rms": self.quant_error_rms,
            "updates_count": float(self.updates_count),
        }

    def train_series(
        self,
        series: Sequence[TelemetryFeatureSample],
        step_500ms: int = 1,
        step_5000ms: int = 4,
        epochs: int = 4,
        learning_rate: float = 0.03,
    ) -> Dict[str, float]:
        """Trains online across a telemetry trajectory and returns initial/final MSE diagnostics."""
        if len(series) <= step_500ms:
            return {
                "windows_trained": 0,
                "initial_ridge_mse": self.last_ridge_mse,
                "final_ridge_mse": self.last_ridge_mse,
                "initial_neural_mse": self.last_neural_mse,
                "final_neural_mse": self.last_neural_mse,
            }

        n = len(series)
        base_r: List[float] = []
        base_n: List[float] = []
        for idx in range(n - step_500ms):
            x = series[idx].to_features()
            f500 = series[idx + step_500ms]
            f5000 = series[min(n - 1, idx + step_5000ms)]
            ry, ny = self._sample_targets(series[idx], f500, f5000)
            pr = self._ridge_predict_raw(x)
            _, pn = self._neural_forward_int8(x)
            base_r.append(sum((pr[k] - ry[k]) ** 2 for k in range(self.RIDGE_TARGETS)) / self.RIDGE_TARGETS)
            base_n.append(
                ((_sigmoid(pn[0]) - ny[0]) ** 2 + (_sigmoid(pn[1]) - ny[1]) ** 2 + (pn[2] - ny[2]) ** 2) / 3.0
            )

        windows = 0
        last_r_list: List[float] = []
        last_n_list: List[float] = []
        for ep in range(max(1, int(epochs))):
            ep_lr = learning_rate / (1.0 + 0.15 * ep)
            ep_r: List[float] = []
            ep_n: List[float] = []
            for idx in range(n - step_500ms):
                f500 = series[idx + step_500ms]
                f5000 = series[min(n - 1, idx + step_5000ms)]
                res = self.observe_and_train(series[idx], f500, f5000, learning_rate=ep_lr)
                ep_r.append(res["ridge_mse_after"])
                ep_n.append(res["neural_mse_after"])
                windows += 1
            last_r_list = ep_r
            last_n_list = ep_n

        eval_r: List[float] = []
        eval_n: List[float] = []
        for idx in range(n - step_500ms):
            x = series[idx].to_features()
            f500 = series[idx + step_500ms]
            f5000 = series[min(n - 1, idx + step_5000ms)]
            ry, ny = self._sample_targets(series[idx], f500, f5000)
            pr = self._ridge_predict_raw(x)
            _, pn = self._neural_forward_int8(x)
            eval_r.append(sum((pr[k] - ry[k]) ** 2 for k in range(self.RIDGE_TARGETS)) / self.RIDGE_TARGETS)
            eval_n.append(
                ((_sigmoid(pn[0]) - ny[0]) ** 2 + (_sigmoid(pn[1]) - ny[1]) ** 2 + (pn[2] - ny[2]) ** 2) / 3.0
            )

        return {
            "windows_trained": windows,
            "initial_ridge_mse": sum(base_r) / max(1, len(base_r)),
            "final_ridge_mse": sum(eval_r) / max(1, len(eval_r)),
            "initial_neural_mse": sum(base_n) / max(1, len(base_n)),
            "final_neural_mse": sum(eval_n) / max(1, len(eval_n)),
            "last_epoch_ridge_mse": sum(last_r_list) / max(1, len(last_r_list)),
            "last_epoch_neural_mse": sum(last_n_list) / max(1, len(last_n_list)),
        }

    def predict(
        self,
        sample: TelemetryFeatureSample,
        lookahead_forecast: Optional[Dict[str, Any]] = None,
    ) -> HardwareThermalForecast:
        """Forecasts t+500ms & t+5000ms thermal ceiling, CPU throttle risk, and burst velocity."""
        x = sample.to_features()
        raw_r = self._ridge_predict_raw(x)
        _, raw_n = self._neural_forward_int8(x)

        pred_therm_500 = _clamp(45.0 + 45.0 * raw_r[0], -10.0, 130.0)
        pred_therm_5000 = _clamp(45.0 + 45.0 * raw_r[1], -10.0, 130.0)
        pred_cpu_500 = _clamp(raw_r[2], 0.0, 2.0)
        ridge_burst = _clamp(raw_r[3], -2.0, 5.0)

        neural_spike_500 = _sigmoid(raw_n[0])
        neural_spike_5000 = _sigmoid(raw_n[1])
        neural_burst = _clamp(raw_n[2], -2.0, 5.0)

        ext_spike = 0.0
        if lookahead_forecast:
            ext_spike = _clamp(float(lookahead_forecast.get("spike_prob_500ms", 0.0)), 0.0, 1.0)

        kinematic_500 = _clamp(sample.thermal_c + 0.5 * sample.thermal_slope, -10.0, 130.0)
        kinematic_5000 = _clamp(
            sample.thermal_c + 5.0 * max(0.0, sample.thermal_slope) + 4.0 * max(0.0, sample.cpu_util - 0.6),
            -10.0,
            130.0,
        )
        if self.updates_count < 2:
            pred_therm_500 = 0.65 * pred_therm_500 + 0.35 * kinematic_500
            pred_therm_5000 = 0.65 * pred_therm_5000 + 0.35 * kinematic_5000
        pred_therm_ceiling = max(pred_therm_500, pred_therm_5000, sample.thermal_c)

        therm_risk_500 = _sigmoid((pred_therm_500 - 76.0) / 3.2)
        therm_risk_5000 = _sigmoid((pred_therm_5000 - 78.0) / 3.2)
        cpu_risk = _sigmoid((max(sample.cpu_util, pred_cpu_500) - 0.84) / 0.08)
        mem_risk = _sigmoid((sample.mem_ratio - 0.85) / 0.05)
        psi_risk = _clamp(max(sample.psi_cpu_some_avg10, sample.psi_mem_some_avg10) / 35.0, 0.0, 1.0)

        ridge_risk = max(therm_risk_500, therm_risk_5000, cpu_risk, mem_risk, psi_risk)
        neural_risk = max(neural_spike_500, neural_spike_5000, ext_spike)
        pred_throttle_prob = _clamp(0.62 * ridge_risk + 0.38 * neural_risk, 0.0, 1.0)

        burst_velocity = round(0.65 * ridge_burst + 0.35 * neural_burst, 4)

        if sample.thermal_slope > 0.05 and sample.thermal_c < 85.0:
            lead_ms = _clamp(((85.0 - sample.thermal_c) / sample.thermal_slope) * 1000.0, 120.0, 10000.0)
        elif pred_throttle_prob >= 0.75:
            lead_ms = 350.0
        else:
            lead_ms = 5000.0 * (1.0 - 0.7 * pred_throttle_prob)

        return HardwareThermalForecast(
            pred_thermal_c_500ms=round(pred_therm_500, 3),
            pred_thermal_c_5000ms=round(pred_therm_5000, 3),
            pred_thermal_c=round(pred_therm_ceiling, 3),
            pred_cpu_util_500ms=round(pred_cpu_500, 4),
            pred_throttle_prob=round(pred_throttle_prob, 4),
            burst_velocity=burst_velocity,
            ridge_mse=round(self.ridge_ema_mse, 6),
            neural_mse=round(self.neural_ema_mse, 6),
            quant_error_rms=round(self.quant_error_rms, 6),
            lead_time_ms=round(lead_ms, 2),
            updates_count=self.updates_count,
        )

    def to_state_dict(self) -> Dict[str, Any]:
        return {
            "ridge_lambda": self.ridge_lambda,
            "forgetting_factor": self.forgetting_factor,
            "use_prior": self.use_prior,
            "seed": self.seed,
            "smoothing_alpha": self.smoothing_alpha,
            "hysteresis_deadband": self.hysteresis_deadband,
            "a_mat": self.a_mat,
            "b_vecs": self.b_vecs,
            "ridge_weights": self.ridge_weights,
            "w1_master": self.w1_master,
            "b1_master": self.b1_master,
            "w2_master": self.w2_master,
            "b2_master": self.b2_master,
            "adam_m": self._adam_m,
            "adam_v": self._adam_v,
            "adam_t": self._adam_t,
            "updates_count": self.updates_count,
            "last_ridge_mse": self.last_ridge_mse,
            "last_neural_mse": self.last_neural_mse,
            "ridge_ema_mse": self.ridge_ema_mse,
            "neural_ema_mse": self.neural_ema_mse,
            "prev_weights": self.prev_weights.to_dict() if self.prev_weights else None,
        }

    @classmethod
    def from_state_dict(cls, data: Dict[str, Any]) -> "PredictivePgoLookaheadModel":
        model = cls(
            ridge_lambda=float(data.get("ridge_lambda", 0.35)),
            forgetting_factor=float(data.get("forgetting_factor", 0.985)),
            use_prior=bool(data.get("use_prior", True)),
            seed=int(data.get("seed", 42)),
            smoothing_alpha=float(data.get("smoothing_alpha", 0.35)),
            hysteresis_deadband=float(data.get("hysteresis_deadband", 0.025)),
        )
        if "a_mat" in data and len(data["a_mat"]) == 8:
            model.a_mat = [[float(v) for v in row] for row in data["a_mat"]]
        if "b_vecs" in data and len(data["b_vecs"]) == 4:
            model.b_vecs = [[float(v) for v in row] for row in data["b_vecs"]]
        if "ridge_weights" in data and len(data["ridge_weights"]) == 4:
            model.ridge_weights = [[float(v) for v in row] for row in data["ridge_weights"]]
        for attr in ("w1_master", "b1_master", "w2_master", "b2_master"):
            if attr in data and len(data[attr]) == len(getattr(model, attr)):
                setattr(model, attr, [float(v) for v in data[attr]])
        if "adam_m" in data and len(data["adam_m"]) == len(model._adam_m):
            model._adam_m = [float(v) for v in data["adam_m"]]
        if "adam_v" in data and len(data["adam_v"]) == len(model._adam_v):
            model._adam_v = [float(v) for v in data["adam_v"]]
        model._adam_t = int(data.get("adam_t", 0))
        model.updates_count = int(data.get("updates_count", 0))
        model.last_ridge_mse = float(data.get("last_ridge_mse", 0.0))
        model.last_neural_mse = float(data.get("last_neural_mse", 0.0))
        model.ridge_ema_mse = float(data.get("ridge_ema_mse", 0.0))
        model.neural_ema_mse = float(data.get("neural_ema_mse", 0.0))
        pw = data.get("prev_weights")
        if isinstance(pw, dict):
            model.prev_weights = PredictiveNpuWeights(**pw)
        model._quantize_neural_weights()
        return model


def compute_preemptive_npu_weights(
    sample: TelemetryFeatureSample,
    forecast: HardwareThermalForecast,
    prev_weights: Optional[PredictiveNpuWeights] = None,
    smoothing_alpha: float = 0.35,
    hysteresis_deadband: float = 0.025,
    lookahead_forecast: Optional[Dict[str, Any]] = None,
) -> PredictiveNpuWeights:
    """
    Smoothly shifts (npu_weight, igpu_weight, cpu_weight) away from thermal/CPU-saturated
    execution units onto cool accelerators BEFORE thermal trip occurs, with exponential smoothing
    and anti-oscillation hysteresis.
    """
    npu_congestion = _clamp(sample.npu_queue_depth / 32.0, 0.0, 1.5)
    mem_pressure = _clamp((sample.mem_ratio - 0.65) / 0.30, 0.0, 1.5)
    thermal_stress = _clamp((forecast.pred_thermal_c - 64.0) / 22.0, 0.0, 1.5)
    cpu_excess = _clamp((max(sample.cpu_util, forecast.pred_cpu_util_500ms) - 0.45) / 0.50, 0.0, 1.3)
    gate_bonus = 0.0
    if lookahead_forecast:
        gate_bonus = _clamp(float(lookahead_forecast.get("npu_clock_gate_pct", 0.0)) / 100.0, 0.0, 1.0) * 0.15

    preemptive_shift = _clamp(
        0.50 * forecast.pred_throttle_prob + 0.30 * thermal_stress + 0.20 * cpu_excess + gate_bonus,
        0.0,
        1.0,
    )

    base_npu = 0.40 + (0.04 if sample.npu_available else 0.0)
    base_igpu = 0.25 + (0.03 if sample.igpu_available else 0.0)
    base_cpu = 0.35

    raw_cpu = max(0.05, base_cpu * (1.0 - 0.82 * preemptive_shift) - 0.04 * mem_pressure)
    npu_headroom = max(0.15, 1.0 - 0.72 * min(1.2, npu_congestion))
    raw_npu = base_npu + 0.40 * preemptive_shift * npu_headroom
    raw_igpu = base_igpu + 0.24 * preemptive_shift * (0.35 + 0.65 * min(1.0, npu_congestion))

    if npu_congestion >= 0.70:
        displace = min(0.28, (npu_congestion - 0.65) * 0.45)
        raw_npu = max(0.12, raw_npu - displace)
        raw_igpu += displace

    if not sample.ac_online:
        raw_npu *= 1.12
        raw_cpu *= 0.85

    total = max(1e-9, raw_npu + raw_igpu + raw_cpu)
    tgt_npu = raw_npu / total
    tgt_igpu = raw_igpu / total
    tgt_cpu = raw_cpu / total

    if forecast.pred_throttle_prob >= 0.75 or forecast.pred_thermal_c >= 82.0:
        regime = "preemptive_critical_offload"
    elif preemptive_shift >= 0.35:
        regime = "preemptive_thermal_shift"
    else:
        regime = "nominal_balanced"

    if prev_weights is not None:
        alpha = _clamp(smoothing_alpha, 0.05, 1.0)
        s_npu = prev_weights.npu_weight + alpha * (tgt_npu - prev_weights.npu_weight)
        s_igpu = prev_weights.igpu_weight + alpha * (tgt_igpu - prev_weights.igpu_weight)
        s_cpu = prev_weights.cpu_weight + alpha * (tgt_cpu - prev_weights.cpu_weight)
        s_tot = max(1e-9, s_npu + s_igpu + s_cpu)
        s_npu, s_igpu, s_cpu = s_npu / s_tot, s_igpu / s_tot, s_cpu / s_tot

        max_delta = max(
            abs(s_npu - prev_weights.npu_weight),
            abs(s_igpu - prev_weights.igpu_weight),
            abs(s_cpu - prev_weights.cpu_weight),
        )
        if max_delta < hysteresis_deadband and regime == prev_weights.regime:
            return PredictiveNpuWeights(
                npu_weight=prev_weights.npu_weight,
                igpu_weight=prev_weights.igpu_weight,
                cpu_weight=prev_weights.cpu_weight,
                hysteresis_held=True,
                regime=regime,
                reason=f"Hysteresis deadband hold (delta={max_delta:.4f} < {hysteresis_deadband:.4f})",
            )
        tgt_npu, tgt_igpu, tgt_cpu = s_npu, s_igpu, s_cpu

    w_npu = round(tgt_npu, 6)
    w_igpu = round(tgt_igpu, 6)
    w_cpu = round(max(0.0, 1.0 - w_npu - w_igpu), 6)
    reason = (
        f"regime={regime}, preemptive_shift={preemptive_shift:.3f}, "
        f"pred_temp={forecast.pred_thermal_c:.1f}C, throttle_prob={forecast.pred_throttle_prob:.3f}, "
        f"npu_q={sample.npu_queue_depth:.1f}"
    )
    return PredictiveNpuWeights(
        npu_weight=w_npu,
        igpu_weight=w_igpu,
        cpu_weight=w_cpu,
        hysteresis_held=False,
        regime=regime,
        reason=reason,
    )


def decide_pgo_bolt_policy(
    sample: TelemetryFeatureSample,
    forecast: HardwareThermalForecast,
    weights: PredictiveNpuWeights,
    target: str = "all",
    max_jobs: Optional[int] = None,
) -> PgoBoltPolicyDecision:
    """Computes explicit PGO/BOLT scheduling policy (`full_pgo_bolt` / `pgo_profile_only` / `defer_cooldown`)."""
    cores = max(1, int(max_jobs if max_jobs is not None else sample.cpu_count))

    defer_trigger = (
        sample.thermal_c >= 82.0
        or forecast.pred_thermal_c_500ms >= 84.0
        or forecast.pred_thermal_c >= 87.5
        or forecast.pred_throttle_prob >= 0.78
        or sample.mem_ratio >= 0.90
        or sample.psi_mem_full_avg10 >= 25.0
    )
    profile_only_trigger = (
        sample.thermal_c >= 72.0
        or forecast.pred_thermal_c >= 76.0
        or forecast.pred_throttle_prob >= 0.45
        or sample.cpu_util >= 0.78
        or sample.mem_ratio >= 0.80
        or not sample.ac_online
    )

    if defer_trigger:
        cooldown_s = round(_clamp(30.0 + 90.0 * forecast.pred_throttle_prob, 30.0, 120.0), 1)
        return PgoBoltPolicyDecision(
            build_intensity="defer_cooldown",
            recommended_jobs=1,
            profile_workload_focus="cooldown_npu_presummary_defer_compile",
            preemptive_npu_weights=weights,
            skip_bolt=True,
            defer_build=True,
            cooldown_seconds_recommended=cooldown_s,
            reason=(
                f"Deferring heavy PGO/BOLT: thermal={sample.thermal_c:.1f}C, "
                f"pred_ceiling={forecast.pred_thermal_c:.1f}C, throttle_prob={forecast.pred_throttle_prob:.3f}, "
                f"mem_ratio={sample.mem_ratio:.3f}"
            ),
        )

    if profile_only_trigger:
        pressure = max(forecast.pred_throttle_prob, sample.cpu_util, sample.mem_ratio)
        scale = _clamp(1.0 - 0.65 * pressure, 0.25, 0.75)
        jobs = max(1, min(cores, int(round(cores * scale))))
        if cores > 1 and jobs >= cores:
            jobs = cores - 1
        if weights.npu_weight >= 0.50:
            focus = "npu_offload_embedding_kernels"
        elif weights.igpu_weight >= 0.36:
            focus = "igpu_simd_vector_kernels"
        else:
            focus = "low_thermal_wasm_simd_lite"
        return PgoBoltPolicyDecision(
            build_intensity="pgo_profile_only",
            recommended_jobs=jobs,
            profile_workload_focus=focus,
            preemptive_npu_weights=weights,
            skip_bolt=True,
            defer_build=False,
            cooldown_seconds_recommended=0.0,
            reason=(
                f"Throttled PGO profile-only pass (jobs={jobs}/{cores}): "
                f"pred_ceiling={forecast.pred_thermal_c:.1f}C, throttle_prob={forecast.pred_throttle_prob:.3f}"
            ),
        )

    if sample.cpu_util < 0.45 and sample.thermal_c < 65.0 and sample.mem_ratio < 0.70:
        jobs = cores
    else:
        jobs = max(1, cores - 1) if cores > 1 else 1

    norm_target = target.strip().lower()
    if norm_target in ("hgb-wasm-kernel", "wasm-kernel", "wasm_kernel", "wasm", "kernel"):
        focus = "wasm_simd_kernel_full_bolt"
    elif norm_target in ("hgbd", "daemon"):
        focus = "daemon_npu_router_full_bolt"
    elif norm_target in ("hgb", "cli"):
        focus = "cli_branch_layout_full_bolt"
    elif sample.npu_queue_depth >= 8.0 or weights.npu_weight >= 0.52:
        focus = "npu_offload_embedding_kernels"
    else:
        focus = "all_targets_masterclass_full_bolt"

    return PgoBoltPolicyDecision(
        build_intensity="full_pgo_bolt",
        recommended_jobs=jobs,
        profile_workload_focus=focus,
        preemptive_npu_weights=weights,
        skip_bolt=False,
        defer_build=False,
        cooldown_seconds_recommended=0.0,
        reason=(
            f"Full PGO+BOLT headroom healthy (jobs={jobs}/{cores}, "
            f"pred_ceiling={forecast.pred_thermal_c:.1f}C, throttle_prob={forecast.pred_throttle_prob:.3f})"
        ),
    )


def build_deterministic_ramp_samples(steps: int = 18) -> List[TelemetryFeatureSample]:
    """Builds a deterministic rising thermal/workload ramp trajectory for testing and --simulate-ramp."""
    samples: List[TelemetryFeatureSample] = []
    n = max(6, int(steps))
    t0 = 1700000000.0
    for i in range(n):
        frac = i / float(n - 1)
        thermal_c = 46.0 + 38.0 * (frac ** 1.25)  # 46C -> 84C
        thermal_slope = 0.2 + 3.4 * frac
        cpu_util = 0.18 + 0.80 * frac
        mem_ratio = 0.35 + 0.56 * frac
        mem_trend = 4.0 + 190.0 * (frac ** 1.4)
        npu_q = 1.0 + 6.0 * (frac ** 1.5)
        p99_ms = 12.0 + 215.0 * (frac ** 1.6)
        samples.append(
            TelemetryFeatureSample(
                cpu_util=round(cpu_util, 4),
                mem_ratio=round(mem_ratio, 4),
                mem_trend=round(mem_trend, 2),
                thermal_c=round(thermal_c, 2),
                thermal_slope=round(thermal_slope, 3),
                npu_queue_depth=round(npu_q, 2),
                p99_ms=round(p99_ms, 2),
                load_1m=round(cpu_util * 4.0, 2),
                cpu_count=4,
                npu_available=True,
                igpu_available=True,
                timestamp=t0 + i * 0.5,
                source="synthetic_ramp",
            )
        )
    return samples


class PredictivePgoAdvisor:
    """High-level coordinator managing persistent online state, telemetry ingestion, and signed advice."""

    DEFAULT_STATE_FILE = "/tmp/hgb_predictive_pgo_state.json"
    DEFAULT_ADVICE_FILE = "/tmp/npu_routing_advice.json"

    def __init__(
        self,
        state_file: Optional[str] = None,
        advice_file: Optional[str] = None,
        proc_root: str = "/proc",
        sys_root: str = "/sys",
        dev_root: str = "/dev",
        sample_interval_s: float = 0.02,
    ):
        self.state_file = state_file
        self.advice_file = advice_file
        self.probe = LinuxTelemetryProbe(
            proc_root=proc_root,
            sys_root=sys_root,
            dev_root=dev_root,
            sample_interval_s=sample_interval_s,
        )
        self.model = PredictivePgoLookaheadModel()
        self.history: List[TelemetryFeatureSample] = []
        if self.state_file and os.path.isfile(self.state_file):
            self._load_state(self.state_file)

    def _load_state(self, path: str) -> None:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data.get("model"), dict):
                self.model = PredictivePgoLookaheadModel.from_state_dict(data["model"])
            raw_hist = data.get("history", [])
            if isinstance(raw_hist, list):
                self.history = [
                    TelemetryFeatureSample.from_dict(item)
                    for item in raw_hist[-32:]
                    if isinstance(item, dict)
                ]
        except Exception:
            pass

    def save_state(self, path: Optional[str] = None) -> None:
        target_path = path or self.state_file
        if not target_path:
            return
        payload = {
            "schema_version": "1.0",
            "saved_at": time.time(),
            "model": self.model.to_state_dict(),
            "history": [s.to_dict() for s in self.history[-32:]],
        }
        atomic_write_json(target_path, payload)

    def evaluate(
        self,
        sample: Optional[TelemetryFeatureSample] = None,
        target: str = "all",
        max_jobs: Optional[int] = None,
        shm_path: Optional[str] = None,
        update_shm: bool = False,
        lookahead_forecast: Optional[Dict[str, Any]] = None,
        advice_file: Optional[str] = None,
        persist_state: bool = True,
        learn: bool = True,
    ) -> Dict[str, Any]:
        prev_sample = self.history[-1] if self.history else None
        cur = self.probe.sample(prev_sample=prev_sample, shm_path=shm_path) if sample is None else sample

        if learn:
            self.history.append(cur)
            if len(self.history) > 32:
                self.history.pop(0)
            if len(self.history) >= 3:
                self.model.observe_and_train(self.history[-3], self.history[-2], self.history[-1])

        forecast = self.model.predict(cur, lookahead_forecast=lookahead_forecast)
        weights = compute_preemptive_npu_weights(
            cur,
            forecast,
            prev_weights=self.model.prev_weights,
            smoothing_alpha=self.model.smoothing_alpha,
            hysteresis_deadband=self.model.hysteresis_deadband,
            lookahead_forecast=lookahead_forecast,
        )
        self.model.prev_weights = weights
        policy = decide_pgo_bolt_policy(cur, forecast, weights, target=target, max_jobs=max_jobs)

        shm_updated = False
        if update_shm and shm_path:
            shm_updated = _push_advice_to_shm(shm_path, cur, forecast, weights)

        out_advice_path = advice_file if advice_file is not None else self.advice_file
        result: Dict[str, Any] = {
            "schema_version": "1.0",
            "timestamp": cur.timestamp,
            "generated_at_iso": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(cur.timestamp)),
            "target": target,
            "telemetry": cur.to_dict(),
            "forecast": forecast.to_dict(),
            "preemptive_npu_weights": weights.to_dict(),
            "policy": policy.to_dict(),
            "lookahead_bridge_used": bool(lookahead_forecast is not None),
            "shm_updated": shm_updated,
            "advice_file": out_advice_path,
        }
        sig, alg = sign_advice_payload(result)
        result["sha256_signature"] = sig
        result["signature_alg"] = alg

        if out_advice_path:
            atomic_write_json(out_advice_path, result)
        if persist_state:
            self.save_state()
        return result

    def run_simulated_ramp(
        self,
        steps: int = 18,
        target: str = "all",
        max_jobs: Optional[int] = None,
        advice_file: Optional[str] = None,
    ) -> Dict[str, Any]:
        ramp = build_deterministic_ramp_samples(steps=steps)
        train_summary = self.model.train_series(ramp, step_500ms=1, step_5000ms=4, epochs=4, learning_rate=0.03)
        self.model.prev_weights = None
        calm_eval = self.evaluate(sample=ramp[0], target=target, max_jobs=max_jobs, persist_state=False, learn=False)
        pre_breach_idx = max(2, min(len(ramp) - 2, int(round(len(ramp) * 0.72))))
        for idx in range(max(1, pre_breach_idx - 2), pre_breach_idx):
            self.evaluate(sample=ramp[idx], target=target, max_jobs=max_jobs, persist_state=False, learn=False)
        pre_breach_eval = self.evaluate(
            sample=ramp[pre_breach_idx],
            target=target,
            max_jobs=max_jobs,
            advice_file=advice_file,
            persist_state=False,
            learn=False,
        )
        for idx in range(pre_breach_idx + 1, len(ramp) - 1):
            self.evaluate(sample=ramp[idx], target=target, max_jobs=max_jobs, persist_state=False, learn=False)
        peak_eval = self.evaluate(sample=ramp[-1], target=target, max_jobs=max_jobs, persist_state=False, learn=False)
        self.history = list(ramp[-16:])
        self.save_state()
        return {
            "mode": "simulate_ramp",
            "steps": len(ramp),
            "training_summary": train_summary,
            "calm_snapshot": calm_eval,
            "pre_breach_snapshot": pre_breach_eval,
            "peak_snapshot": peak_eval,
            "forecast": pre_breach_eval["forecast"],
            "preemptive_npu_weights": pre_breach_eval["preemptive_npu_weights"],
            "policy": pre_breach_eval["policy"],
            "telemetry": pre_breach_eval["telemetry"],
            "sha256_signature": pre_breach_eval["sha256_signature"],
            "signature_alg": pre_breach_eval["signature_alg"],
        }


def _load_telemetry_sample_arg(raw_arg: str) -> Union[Dict[str, Any], List[Dict[str, Any]]]:
    if os.path.isfile(raw_arg):
        with open(raw_arg, "r", encoding="utf-8") as fh:
            return json.load(fh)
    return json.loads(raw_arg)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hagibis Hardware-Aware Predictive PGO/BOLT & NPU Optimization Advisor"
    )
    parser.add_argument(
        "--telemetry-sample",
        default=None,
        help="JSON string or path to JSON file containing a telemetry sample or list of samples",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output")
    parser.add_argument(
        "--state-file",
        default=PredictivePgoAdvisor.DEFAULT_STATE_FILE,
        help="Path to persistent online Ridge/neural model state JSON file",
    )
    parser.add_argument(
        "--advice-file",
        default=os.environ.get("HGB_NPU_ROUTING_ADVICE_FILE", PredictivePgoAdvisor.DEFAULT_ADVICE_FILE),
        help="Path to emit signed atomic npu_routing_advice.json (pass empty string to skip)",
    )
    parser.add_argument("--shm-path", default=None, help="Optional POSIX SPSC telemetry SHM ring path")
    parser.add_argument("--update-shm", action="store_true", help="Push advice telemetry frame to --shm-path")
    parser.add_argument("--target", default="all", help="Optimization target (all, hgb, hgbd, hgb-wasm-kernel)")
    parser.add_argument("--max-jobs", type=int, default=None, help="Override detected CPU job cap")
    parser.add_argument(
        "--simulate-ramp",
        action="store_true",
        help="Run deterministic rising thermal/workload ramp validation and print report",
    )

    args = parser.parse_args(argv)
    advice_path = args.advice_file if args.advice_file else None
    advisor = PredictivePgoAdvisor(state_file=args.state_file, advice_file=advice_path)

    if args.simulate_ramp:
        report = advisor.run_simulated_ramp(
            target=args.target,
            max_jobs=args.max_jobs,
            advice_file=advice_path,
        )
    else:
        sample_obj: Optional[TelemetryFeatureSample] = None
        if args.telemetry_sample:
            parsed = _load_telemetry_sample_arg(args.telemetry_sample)
            if isinstance(parsed, list):
                samples = [TelemetryFeatureSample.from_dict(item) for item in parsed]
                if len(samples) >= 2:
                    advisor.model.train_series(samples, step_500ms=1, step_5000ms=min(4, len(samples) - 1), epochs=2)
                sample_obj = samples[-1] if samples else None
            elif isinstance(parsed, dict):
                sample_obj = TelemetryFeatureSample.from_dict(parsed)
        report = advisor.evaluate(
            sample=sample_obj,
            target=args.target,
            max_jobs=args.max_jobs,
            shm_path=args.shm_path,
            update_shm=args.update_shm,
            advice_file=advice_path,
        )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        pol = report["policy"]
        fc = report["forecast"]
        w = report["preemptive_npu_weights"]
        print(
            f"[PredictivePGOAdvisor] intensity={pol['build_intensity']} jobs={pol['recommended_jobs']} "
            f"focus={pol['profile_workload_focus']} | pred_temp={fc['pred_thermal_c']:.1f}C "
            f"throttle_prob={fc['pred_throttle_prob']:.3f} burst={fc['burst_velocity']:+.3f} | "
            f"weights=(npu={w['npu_weight']:.3f}, igpu={w['igpu_weight']:.3f}, cpu={w['cpu_weight']:.3f})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
