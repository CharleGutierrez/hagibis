#!/usr/bin/env python3
"""Hagibis Host Integration & Control Pipeline Controller.

Bridges `/media/toshiba/Lexar/hagibis` with the host Linux operating system:
1. Mount-safe daemon loop (gracefully shuts down if `/media/toshiba/Lexar` is unmounted).
2. Live hardware telemetry (`OtelHardwareCollector`) + `hgbd` runtime snapshots.
3. Zero-copy Apache Arrow IPC + HGBF FlatBuffers transport over POSIX `/dev/shm` mmap
   verified through `mojo/ipc/arrow_flatbuffers_bridge.mojo` (`libhgb_mojo_arrow_ipc.so`).
4. PID Adaptive Governor hysteresis (`mojo/governance/pid_adaptive_governor.mojo` via
   `libhgb_mojo_governor.so`) + Circuit Breaker protection (`integrations/resilience.py`).
5. Dynamic host process modulation using user-space systemd cgroup v2 controls
   (`CPUWeight`, `CPUQuota`, `MemoryHigh`) and `scripts/cpu-governor.sh` sysfs hooks.
"""

from __future__ import annotations

import argparse
import array as py_array
import json
import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
_OTEL_SKILL = _REPO_ROOT / "skills" / "observability-otel"
for _p in (_REPO_ROOT, _OTEL_SKILL):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import arrow_flatbuffers_ipc as afb  # noqa: E402
from integrations.oss_office.arrow_mojo_ipc import (  # noqa: E402
    EMBED_DIM,
    deterministic_row_embedding,
)
from integrations.oss_office.governor_otel_connector import MojoPidGovernorClient  # noqa: E402
from integrations.resilience import CB_CLOSED, CircuitBreaker  # noqa: E402
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    HardwareCollectorConfig,
    HardwareTelemetrySample,
    OtelHardwareCollector,
)

DEFAULT_LEXAR_MOUNT = Path("/media/toshiba/Lexar")
DEFAULT_STATE_FILE = Path("/tmp/hgb_host_control_state.json")
DEFAULT_ARROW_SHM = Path("/dev/shm/hgb_host_control_arrow.mmap")
DEFAULT_OTEL_SINK = Path("/tmp/hgb_otel_events.jsonl")

PROFILE_CGROUP_POLICIES: Dict[str, Dict[str, str]] = {
    "performance": {
        "CPUWeight": "120",
        "CPUQuota": "100%",
        "MemoryHigh": "768M",
    },
    "balanced": {
        "CPUWeight": "100",
        "CPUQuota": "90%",
        "MemoryHigh": "768M",
    },
    "powersave": {
        "CPUWeight": "60",
        "CPUQuota": "65%",
        "MemoryHigh": "512M",
    },
}

OLLAMA_UNIT = "ollama.service"
FIREFOX_BRIDGE_UNIT = "hgb-firefox-bridge.service"


@dataclass
class HostArrowTelemetryFrame:
    arrow_bytes_len: int
    flatbuf_bytes_len: int
    mojo_accelerated: bool
    cosine_score: float
    flatbuf_sum_f32: float
    shm_path: str


class HostArrowIpcBridge:
    """Publishes host telemetry into a zero-copy Apache Arrow + HGBF FlatBuffers
    POSIX `MAP_SHARED` `/dev/shm` region verified by `libhgb_mojo_arrow_ipc.so`."""

    def __init__(self, shm_path: Path = DEFAULT_ARROW_SHM) -> None:
        self.shm_path = Path(shm_path)
        self.mojo_bridge: Optional[afb.MojoArrowIpcBridge] = None
        try:
            self.mojo_bridge = afb.MojoArrowIpcBridge()
        except Exception:  # noqa: BLE001
            self.mojo_bridge = None

    def publish_sample(
        self,
        sample: HardwareTelemetrySample,
        profile: str,
        pid_output: float,
    ) -> HostArrowTelemetryFrame:
        summary_row = json.dumps(
            {
                "node_id": sample.node_id,
                "ts_ms": sample.timestamp_unix_ms,
                "temp_c": sample.cpu_pkg_temp_c,
                "mem_used_pct": sample.mem_used_pct,
                "load_1m": sample.load_1m,
                "psi_mem_some": sample.psi_memory.some_avg10,
                "profile": profile,
                "pid_output": round(pid_output, 4),
            },
            sort_keys=True,
        )
        embed = deterministic_row_embedding(summary_row, EMBED_DIM)
        fields = [
            afb.ArrowIpcFieldSpec(name="seq", kind="u32", nullable=False),
            afb.ArrowIpcFieldSpec(name="host_telemetry_json", kind="utf8", nullable=False),
            afb.ArrowIpcFieldSpec(
                name="embedding_f32",
                kind="fixed_list_f32",
                list_size=EMBED_DIM,
                nullable=False,
            ),
        ]
        arrow_bytes = afb.build_arrow_ipc_stream(fields, [[1], [summary_row], embed], 1)
        env = afb.AstVectorEnvelope(
            symbol_name=f"host:{sample.node_id}",
            file_path=str(self.shm_path),
            dim=EMBED_DIM,
            num_vectors=1,
            vectors=embed,
        )
        flatbuf_bytes = afb.build_ast_vector_envelope(env)

        decoded_fields, batches = afb.parse_arrow_ipc_stream_metadata(arrow_bytes)
        if len(decoded_fields) != 3 or batches[0].num_rows != 1:
            raise RuntimeError("Host Arrow IPC metadata roundtrip mismatch")
        afb.verify_and_read_ast_vector_envelope(flatbuf_bytes)

        cosine = 1.0
        fb_sum = float(sum(embed))
        mojo_ok = False
        if self.mojo_bridge is not None:
            need = max(65_536, afb.align_up(len(arrow_bytes) + len(flatbuf_bytes) + 4096, 4096))
            with afb.PosixMmapArrowIpcRegion(str(self.shm_path), need, create=True) as region:
                q_off = 0
                k_off = afb.align_up(len(embed) * 4, 64)
                fb_off = afb.align_up(k_off + len(embed) * 4, 64)
                raw_vec = py_array.array("f", embed).tobytes()
                region.write_bytes_at(q_off, raw_vec)
                region.write_bytes_at(k_off, raw_vec)
                region.write_bytes_at(fb_off, flatbuf_bytes)

                q_arr, k_arr = afb.ArrowArray(), afb.ArrowArray()
                q_bufs = (afb.ctypes.c_void_p * 2)(0, region.base_address(q_off))
                k_bufs = (afb.ctypes.c_void_p * 2)(0, region.base_address(k_off))
                q_arr.length, q_arr.n_buffers, q_arr.buffers = EMBED_DIM, 2, q_bufs
                k_arr.length, k_arr.n_buffers, k_arr.buffers = EMBED_DIM, 2, k_bufs

                scores = self.mojo_bridge.arrow_cosine_batch(q_arr, k_arr, 1, EMBED_DIM)
                cosine = float(scores[0]) if scores else 1.0
                _, fb_sum = self.mojo_bridge.flatbuf_verify_and_sum_f32_mmap(
                    region.mm, offset=fb_off, length=len(flatbuf_bytes)
                )
                mojo_ok = True

        return HostArrowTelemetryFrame(
            arrow_bytes_len=len(arrow_bytes),
            flatbuf_bytes_len=len(flatbuf_bytes),
            mojo_accelerated=mojo_ok,
            cosine_score=round(cosine, 6),
            flatbuf_sum_f32=round(float(fb_sum), 6),
            shm_path=str(self.shm_path),
        )


def _sysfs_cpufreq_writable() -> bool:
    cand = Path("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor")
    return cand.exists() and os.access(cand, os.W_OK)


def apply_host_modulation(
    profile: str,
    target_units: Tuple[str, ...] = ("hgbd.service",),
    repo_root: Path = _REPO_ROOT,
) -> Dict[str, Any]:
    """Safely modulates user systemd cgroup v2 parameters and optional kernel cpufreq."""
    if profile not in PROFILE_CGROUP_POLICIES:
        raise ValueError(f"Unsupported modulation profile '{profile}' (expected performance|balanced|powersave)")

    policy = PROFILE_CGROUP_POLICIES[profile]
    cgroup_results: Dict[str, Any] = {}
    for unit in target_units:
        args = [
            "systemctl",
            "--user",
            "set-property",
            unit,
            f"CPUWeight={policy['CPUWeight']}",
            f"CPUQuota={policy['CPUQuota']}",
            f"MemoryHigh={policy['MemoryHigh']}",
        ]
        proc = subprocess.run(args, capture_output=True, text=True, timeout=5)
        show = subprocess.run(
            [
                "systemctl",
                "--user",
                "show",
                unit,
                "-p",
                "CPUWeight",
                "-p",
                "CPUQuotaPerSecUSec",
                "-p",
                "MemoryHigh",
                "-p",
                "ControlGroup",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        props: Dict[str, str] = {}
        for line in show.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                props[k] = v
        cgroup_results[unit] = {
            "set_ok": proc.returncode == 0,
            "stderr": proc.stderr.strip(),
            "properties": props,
        }

    sysfs_applied = False
    gov_script = repo_root / "scripts" / "cpu-governor.sh"
    if gov_script.is_file() and _sysfs_cpufreq_writable():
        cmd_arg = profile
        sp = subprocess.run(["bash", str(gov_script), cmd_arg], capture_output=True, text=True, timeout=5)
        sysfs_applied = sp.returncode == 0
    return {
        "profile": profile,
        "cgroup_applied": all(v["set_ok"] for v in cgroup_results.values()),
        "sysfs_cpufreq_writable": _sysfs_cpufreq_writable(),
        "sysfs_applied": sysfs_applied,
        "units": cgroup_results,
    }


def apply_thermal_downclock(
    max_freq_pct: int,
    target_workers: int,
    target_units: Tuple[str, ...] = ("hgbd.service",),
    repo_root: Path = _REPO_ROOT,
) -> Dict[str, Any]:
    """Enforces hardware frequency downclocking and systemd cgroup task shedding on thermal alert."""
    pct = max(30, min(100, int(max_freq_pct)))
    quota = f"{max(25, pct)}%" if pct < 100 else "100%"
    weight = "40" if pct <= 50 else ("60" if pct < 100 else "100")
    mem_high = "512M" if pct < 100 else "768M"
    cgroup_ok = True
    for unit in target_units:
        proc = subprocess.run(
            [
                "systemctl",
                "--user",
                "set-property",
                unit,
                f"CPUWeight={weight}",
                f"CPUQuota={quota}",
                f"MemoryHigh={mem_high}",
            ],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if proc.returncode != 0:
            cgroup_ok = False

    # Best-effort companion throttling for Ollama and Firefox Bridge during thermal/RAM pressure
    aux_policies = (
        (OLLAMA_UNIT, "85%" if pct < 100 else "140%", "2816M" if pct < 100 else "3072M"),
        (FIREFOX_BRIDGE_UNIT, "15%" if pct < 100 else "30%", "128M" if pct < 100 else "256M"),
    )
    aux_throttled: Dict[str, bool] = {}
    for aux_unit, aux_quota, aux_mem in aux_policies:
        try:
            ap = subprocess.run(
                [
                    "systemctl",
                    "--user",
                    "set-property",
                    aux_unit,
                    f"CPUQuota={aux_quota}",
                    f"MemoryHigh={aux_mem}",
                ],
                capture_output=True,
                text=True,
                timeout=5,
            )
            aux_throttled[aux_unit] = ap.returncode == 0
        except (OSError, subprocess.SubprocessError):
            aux_throttled[aux_unit] = False

    sysfs_downclocked = False
    gov_script = repo_root / "scripts" / "cpu-governor.sh"
    if gov_script.is_file() and _sysfs_cpufreq_writable():
        if pct < 100:
            sp = subprocess.run(
                ["bash", str(gov_script), "downclock", str(pct)],
                capture_output=True,
                text=True,
                timeout=5,
            )
            sysfs_downclocked = sp.returncode == 0
    return {
        "max_freq_pct": pct,
        "target_workers": max(1, int(target_workers)),
        "cgroup_shed_applied": cgroup_ok,
        "aux_units_throttled": aux_throttled,
        "sysfs_downclock_applied": sysfs_downclocked,
    }


def select_adaptive_profile(sample: HardwareTelemetrySample, pid_output: float) -> str:
    """Maps live host hardware sample and Mojo PID hysteresis scalar to safe operating profile.
    Never boosts into `performance` while RAM, temperature, or 2-core load is already elevated."""
    if sample.cpu_pkg_temp_c >= 72.0 or sample.mem_used_pct >= 80.0:
        return "powersave"
    if (
        sample.cpu_pkg_temp_c < 68.0
        and sample.mem_used_pct < 75.0
        and sample.load_1m < 2.0
        and (
            (sample.hgbd_snapshot and sample.hgbd_snapshot.mpmc_depth > 4)
            or pid_output >= 1.25
        )
    ):
        return "performance"
    if sample.load_1m < 0.35 and sample.mem_used_pct < 55.0:
        return "powersave"
    return "balanced"


class HagibisHostController:
    """Coordinated host monitor, Mojo PID + Arrow IPC bridge, and cgroup/OTel controller."""

    def __init__(
        self,
        hgbd_url: Optional[str] = "http://127.0.0.1:8085",
        otel_sink: Path = DEFAULT_OTEL_SINK,
        state_file: Path = DEFAULT_STATE_FILE,
        lexar_mount: Path = DEFAULT_LEXAR_MOUNT,
    ) -> None:
        self.hgbd_url = hgbd_url
        self.otel_sink = Path(otel_sink)
        self.state_file = Path(state_file)
        self.lexar_mount = Path(lexar_mount)
        self.collector = OtelHardwareCollector(
            HardwareCollectorConfig(hgbd_base_url=hgbd_url)
        )
        self.pid_client = MojoPidGovernorClient()
        self.arrow_bridge = HostArrowIpcBridge()
        self.circuit = CircuitBreaker(failure_threshold=3, recovery_timeout_secs=10.0)
        self._stop_event = threading.Event()
        self._last_profile = "balanced"
        self._thermal_shed_active = True

    def lexar_mounted(self) -> bool:
        return os.path.ismount(self.lexar_mount) and (_REPO_ROOT / "Cargo.toml").is_file()

    def run_tick(self, requested_profile: Optional[str] = None) -> Dict[str, Any]:
        sample = self.collector.collect_hardware_sample(include_hgbd=bool(self.hgbd_url))
        snap = sample.hgbd_snapshot
        hgbd_ok = bool(snap and snap.available)
        if not hgbd_ok and self.hgbd_url:
            cb_state = self.circuit.record_failure(snap.error if snap and snap.error else "hgbd unreachable")
        else:
            cb_state = self.circuit.record_success()

        err_scalar = (
            max(0.0, sample.mem_used_pct - 70.0) / 30.0
            + max(0.0, sample.cpu_pkg_temp_c - 65.0) / 20.0
            + max(0.0, sample.load_1m - 1.5) / 2.5
        )
        lib = getattr(self.pid_client, "_lib", None)
        if lib is not None:
            pid_output = float(lib.hgb_mojo_pid_hysteresis_step(float(err_scalar), 1.0))
            pid_state = int(lib.hgb_mojo_pid_get_state()) if hasattr(lib, "hgb_mojo_pid_get_state") else 0
        else:
            pid_output = err_scalar * 1.5
            pid_state = 0

        thermal_prot = self.pid_client.evaluate_thermal_protection(
            cpu_temp_c=sample.cpu_pkg_temp_c,
            gpu_temp_c=0.0,
            mem_used_pct=sample.mem_used_pct,
            thermal_warn_c=75.0,
            thermal_crit_c=84.0,
            current_workers=4,
        )

        profile = requested_profile or select_adaptive_profile(sample, pid_output)
        if not requested_profile and thermal_prot["action_code"] >= 1:
            profile = "powersave"
        modulation: Optional[Dict[str, Any]] = None
        if requested_profile or profile != self._last_profile:
            modulation = apply_host_modulation(profile)
            self._last_profile = profile
        if thermal_prot["action_code"] >= 1:
            thermal_shed = apply_thermal_downclock(
                thermal_prot["max_freq_pct"],
                thermal_prot["target_workers"],
            )
            self._thermal_shed_active = True
            modulation = {**(modulation or {}), "thermal_shed": thermal_shed}
        elif self._thermal_shed_active and sample.cpu_pkg_temp_c < 70.0 and sample.mem_used_pct < 78.0:
            thermal_restore = apply_thermal_downclock(100, 4)
            self._thermal_shed_active = False
            modulation = {**(modulation or {}), "thermal_restore": thermal_restore}

        arrow_frame = self.arrow_bridge.publish_sample(sample, profile, pid_output)

        event = self.collector.build_node_health_event(
            sample=sample,
            extra_attributes={
                "host_control.profile": profile,
                "host_control.pid_output": round(pid_output, 4),
                "host_control.pid_state": pid_state,
                "host_control.thermal_action": thermal_prot["action"],
                "host_control.thermal_max_freq_pct": thermal_prot["max_freq_pct"],
                "host_control.thermal_target_workers": thermal_prot["target_workers"],
                "host_control.pid_mojo_accelerated": self.pid_client.is_accelerated,
                "host_control.arrow_mojo_accelerated": arrow_frame.mojo_accelerated,
                "host_control.arrow_ipc_bytes": arrow_frame.arrow_bytes_len,
                "host_control.circuit_state": cb_state,
                "host_control.lexar_mounted": self.lexar_mounted(),
            },
        )
        self.otel_sink.parent.mkdir(parents=True, exist_ok=True)
        try:
            if self.otel_sink.exists() and self.otel_sink.stat().st_size >= 5 * 1024 * 1024:
                self.otel_sink.replace(self.otel_sink.with_name(f"{self.otel_sink.name}.1"))
        except OSError:
            pass
        with self.otel_sink.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")

        mojo_spsc = bool(
            snap
            and isinstance(snap.ring_metrics_raw, dict)
            and snap.ring_metrics_raw.get("shm_mojo_spsc", {}).get("executed_with_mojo", False)
        )
        report = {
            "timestamp_iso": sample.timestamp_iso,
            "node_id": sample.node_id,
            "lexar_mounted": self.lexar_mounted(),
            "hgbd_available": hgbd_ok,
            "hgbd_mojo_spsc": mojo_spsc,
            "cpu_pkg_temp_c": sample.cpu_pkg_temp_c,
            "mem_used_pct": sample.mem_used_pct,
            "load_1m": sample.load_1m,
            "active_governor": sample.active_governor,
            "selected_profile": profile,
            "pid_output": round(pid_output, 4),
            "pid_state": pid_state,
            "pid_mojo_accelerated": self.pid_client.is_accelerated,
            "arrow_ipc": arrow_frame.__dict__,
            "circuit_state": cb_state or CB_CLOSED,
            "modulation": modulation,
        }
        tmp = self.state_file.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(report, indent=2, sort_keys=True), encoding="utf-8")
        tmp.replace(self.state_file)
        return report

    def run_daemon(self, interval_secs: float = 15.0) -> None:
        while not self._stop_event.is_set():
            if not self.lexar_mounted():
                print("[hagibis-host] Lexar drive unmounted; exiting gracefully.", flush=True)
                break
            try:
                self.run_tick()
            except Exception as exc:  # noqa: BLE001
                print(f"[hagibis-host] Tick warning: {exc}", file=sys.stderr, flush=True)
            self._stop_event.wait(timeout=max(2.0, float(interval_secs)))

    def stop(self) -> None:
        self._stop_event.set()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Hagibis Host Integration & Control Controller")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_daemon = sub.add_parser("daemon", help="Run continuous host control & telemetry loop")
    p_daemon.add_argument("--hgbd-url", default=os.environ.get("HGB_DAEMON_URL", "http://127.0.0.1:8085"))
    p_daemon.add_argument("--interval-secs", type=float, default=15.0)
    p_daemon.add_argument("--otel-sink", default=str(DEFAULT_OTEL_SINK))

    p_tick = sub.add_parser("tick", help="Run single host telemetry + Arrow IPC + PID step")
    p_tick.add_argument("--hgbd-url", default=os.environ.get("HGB_DAEMON_URL", "http://127.0.0.1:8085"))
    p_tick.add_argument("--json", action="store_true")

    p_mod = sub.add_parser("modulate", help="Safely modulate host cgroup/governor profile")
    p_mod.add_argument("profile", choices=("performance", "balanced", "powersave", "auto"))
    p_mod.add_argument("--json", action="store_true")

    p_ver = sub.add_parser("verify", help="Verify host daemon, Arrow IPC, Mojo PID, and OTel integration")
    p_ver.add_argument("--hgbd-url", default=os.environ.get("HGB_DAEMON_URL", "http://127.0.0.1:8085"))
    p_ver.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    hgbd_url = getattr(args, "hgbd_url", "http://127.0.0.1:8085")
    otel_sink = Path(getattr(args, "otel_sink", DEFAULT_OTEL_SINK))
    ctrl = HagibisHostController(hgbd_url=hgbd_url, otel_sink=otel_sink)

    def _on_sig(_s: int, _f: Any) -> None:
        ctrl.stop()

    signal.signal(signal.SIGINT, _on_sig)
    signal.signal(signal.SIGTERM, _on_sig)

    if args.cmd == "daemon":
        ctrl.run_daemon(interval_secs=args.interval_secs)
        return 0
    if args.cmd == "tick":
        rep = ctrl.run_tick()
        print(json.dumps(rep, indent=2))
        return 0
    if args.cmd == "modulate":
        req = None if args.profile == "auto" else args.profile
        rep = ctrl.run_tick(requested_profile=req)
        print(json.dumps(rep, indent=2))
        return 0
    if args.cmd == "verify":
        rep = ctrl.run_tick(requested_profile="balanced")
        ok = (
            rep["lexar_mounted"]
            and rep["hgbd_available"]
            and rep["arrow_ipc"]["mojo_accelerated"]
            and rep["pid_mojo_accelerated"]
            and rep["modulation"]["cgroup_applied"]
        )
        rep["verify_ok"] = bool(ok)
        print(json.dumps(rep, indent=2))
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
