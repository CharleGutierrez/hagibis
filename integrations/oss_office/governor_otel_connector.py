#!/usr/bin/env python3
"""PID Adaptive Governor (`libhgb_mojo_governor.so`) & OTel Sink Daemon Connector
protecting host CPU/memory against runaway OSS Office runtimes.
"""

from __future__ import annotations

import ctypes
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.oss_office.arrow_mojo_ipc import (  # noqa: E402
    ArrowInterchangePacket,
    OssArrowMojoConnector,
)
from integrations.oss_office.drivers import (  # noqa: E402
    DriverCategory,
    OssDocument,
    OssOfficeRegistry,
)
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402


@dataclass
class MojoPidBudgetDecision:
    allow_execution: bool
    circuit_state: str
    pid_output: float
    mojo_accelerated: bool
    mojo_version: str
    reason: str


class MojoPidGovernorClient:
    """C-FFI wrapper for `mojo/governance/pid_adaptive_governor.mojo` (`libhgb_mojo_governor.so`)."""

    def __init__(self, lib_path: Optional[str] = None) -> None:
        self._lib = None
        self._version = "python-fallback"
        self._state_buf = (ctypes.c_double * 16)()
        self._has_isolated_buf = False
        candidates = [
            p
            for p in (
                lib_path,
                str(Path.home() / ".local" / "lib" / "libhgb_mojo_governor.so"),
                "/var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so",
                str(Path.home() / ".cargo" / "bin" / "libhgb_mojo_governor.so"),
                str(_REPO_ROOT / "mojo" / "build" / "libhgb_mojo_governor.so"),
                "/usr/local/lib/libhgb_mojo_governor.so",
            )
            if p and Path(p).is_file()
        ]
        for cand in candidates:
            try:
                lib = ctypes.CDLL(cand)
                lib.hgb_mojo_pid_hysteresis_step.argtypes = [ctypes.c_double, ctypes.c_double]
                lib.hgb_mojo_pid_hysteresis_step.restype = ctypes.c_double
                lib.hgb_mojo_governor_version.restype = ctypes.c_char_p
                lib.hgb_mojo_pid_reset.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]
                lib.hgb_mojo_pid_reset.restype = ctypes.c_int32
                if hasattr(lib, "hgb_mojo_pid_init_buffer") and hasattr(
                    lib, "hgb_mojo_pid_hysteresis_step_at_ptr"
                ):
                    lib.hgb_mojo_pid_init_buffer.argtypes = [
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                    ]
                    lib.hgb_mojo_pid_init_buffer.restype = ctypes.c_int32
                    lib.hgb_mojo_pid_hysteresis_step_at_ptr.argtypes = [
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.c_double,
                        ctypes.c_double,
                    ]
                    lib.hgb_mojo_pid_hysteresis_step_at_ptr.restype = ctypes.c_double
                    lib.hgb_mojo_pid_init_buffer(self._state_buf, 2.0, 0.5, 1.0)
                    self._has_isolated_buf = True
                if hasattr(lib, "hgb_mojo_thermal_protection_step"):
                    lib.hgb_mojo_thermal_protection_step.argtypes = [
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_int32,
                        ctypes.POINTER(ctypes.c_int32),
                        ctypes.POINTER(ctypes.c_int32),
                        ctypes.POINTER(ctypes.c_int32),
                    ]
                    lib.hgb_mojo_thermal_protection_step.restype = ctypes.c_int32
                self._lib = lib
                ver = lib.hgb_mojo_governor_version()
                self._version = ver.decode("utf-8") if ver else "mojo-unknown"
                break
            except Exception:  # noqa: BLE001
                self._lib = None

    @property
    def is_accelerated(self) -> bool:
        return self._lib is not None

    def reset(self, kp: float = 2.0, ki: float = 0.5, kd: float = 1.0) -> None:
        if self._lib is not None:
            if self._has_isolated_buf:
                self._lib.hgb_mojo_pid_init_buffer(self._state_buf, float(kp), float(ki), float(kd))
            else:
                self._lib.hgb_mojo_pid_reset(float(kp), float(ki), float(kd))

    def evaluate_thermal_protection(
        self,
        cpu_temp_c: float,
        gpu_temp_c: float = 0.0,
        mem_used_pct: float = 0.0,
        thermal_warn_c: float = 75.0,
        thermal_crit_c: float = 84.0,
        current_workers: int = 4,
    ) -> Dict[str, Any]:
        base_workers = max(1, int(current_workers))
        if self._lib is not None and hasattr(self._lib, "hgb_mojo_thermal_protection_step"):
            act_c = ctypes.c_int32(0)
            freq_c = ctypes.c_int32(100)
            wrk_c = ctypes.c_int32(base_workers)
            self._lib.hgb_mojo_thermal_protection_step(
                float(cpu_temp_c),
                float(gpu_temp_c),
                float(mem_used_pct),
                float(thermal_warn_c),
                float(thermal_crit_c),
                base_workers,
                ctypes.byref(act_c),
                ctypes.byref(freq_c),
                ctypes.byref(wrk_c),
            )
            action = int(act_c.value)
            max_freq_pct = int(freq_c.value)
            target_workers = int(wrk_c.value)
        else:
            peak_c = max(float(cpu_temp_c), float(gpu_temp_c))
            if peak_c >= thermal_crit_c or mem_used_pct >= 92.0:
                action, max_freq_pct, target_workers = 2, 50, 1
            elif peak_c >= thermal_warn_c or mem_used_pct >= 85.0:
                action, max_freq_pct, target_workers = 1, 75, max(1, base_workers // 2)
            else:
                action, max_freq_pct, target_workers = 0, 100, base_workers
        labels = {0: "NOMINAL", 1: "DOWNCLOCK_WARN", 2: "THERMAL_SHED_CRITICAL"}
        return {
            "action_code": action,
            "action": labels.get(action, "THERMAL_SHED_CRITICAL"),
            "max_freq_pct": max_freq_pct,
            "target_workers": target_workers,
        }

    def evaluate(
        self,
        category: str,
        mem_used_pct: float,
        cpu_load_pct: float,
        payload_bytes: int,
    ) -> MojoPidBudgetDecision:
        err = (
            max(0.0, mem_used_pct - 72.0) / 28.0
            + max(0.0, cpu_load_pct - 75.0) / 25.0
            + float(payload_bytes) / (64.0 * 1024.0 * 1024.0)
        )
        if self._lib is not None:
            if self._has_isolated_buf:
                pid_out = float(
                    self._lib.hgb_mojo_pid_hysteresis_step_at_ptr(self._state_buf, err, 0.1)
                )
            else:
                pid_out = float(self._lib.hgb_mojo_pid_hysteresis_step(err, 0.1))
        else:
            pid_out = err * 1.25

        is_heavy = category == DriverCategory.HEADLESS_CLI_UNO.value
        if mem_used_pct >= 92.0 or cpu_load_pct >= 96.0:
            return MojoPidBudgetDecision(
                allow_execution=False,
                circuit_state="OPEN",
                pid_output=pid_out,
                mojo_accelerated=self.is_accelerated,
                mojo_version=self._version,
                reason=f"Runaway threshold exceeded (mem={mem_used_pct:.1f}%, cpu={cpu_load_pct:.1f}%)",
            )
        if is_heavy and (mem_used_pct >= 84.0 or pid_out >= 2.2):
            return MojoPidBudgetDecision(
                allow_execution=False,
                circuit_state="HALF_OPEN",
                pid_output=pid_out,
                mojo_accelerated=self.is_accelerated,
                mojo_version=self._version,
                reason=f"PID throttling heavy CLI worker under headroom load (pid={pid_out:.2f})",
            )
        return MojoPidBudgetDecision(
            allow_execution=True,
            circuit_state="CLOSED",
            pid_output=pid_out,
            mojo_accelerated=self.is_accelerated,
            mojo_version=self._version,
            reason="Headroom nominal",
        )


class OssOfficeCoordinator:
    """High-level Python orchestrator integrating Top 10 OSS drivers, Mojo Arrow IPC,
    Mojo PID Governance, and OpenTelemetry sink daemon telemetry."""

    def __init__(
        self,
        runtime_dir: Path | str,
        otel_daemon: Optional[OtelSinkDaemon] = None,
        repo_root: Optional[Path] = None,
    ) -> None:
        self.runtime_dir = Path(runtime_dir)
        self.runtime_dir.mkdir(parents=True, exist_ok=True)
        self.registry = OssOfficeRegistry(repo_root=repo_root)
        self.arrow_mojo = OssArrowMojoConnector()
        self.governor = MojoPidGovernorClient()
        self.otel_daemon = otel_daemon or OtelSinkDaemon(
            OtelSinkDaemonConfig(spool_dir=self.runtime_dir / "otel_spool")
        )
        self.emitted_spans: List[Dict[str, Any]] = []

    def process_document(
        self,
        software: str,
        document_id: str,
        filename: str,
        raw_bytes: bytes,
        source_format: Optional[str] = None,
        export_format: str = "markdown",
        mem_used_pct: Optional[float] = None,
        cpu_load_pct: Optional[float] = None,
        sandbox_probe: bool = False,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        drv = self.registry.driver(software)
        sample = self.otel_daemon.collector.collect_hardware_sample(include_hgbd=False)
        eff_mem = sample.mem_used_pct if mem_used_pct is None else float(mem_used_pct)
        eff_cpu = min(100.0, sample.load_1m * 15.0) if cpu_load_pct is None else float(cpu_load_pct)

        budget = self.governor.evaluate(
            drv.spec.category.value, eff_mem, eff_cpu, len(raw_bytes)
        )
        if not budget.allow_execution:
            dur_ms = (time.perf_counter() - t0) * 1000.0
            span_res = self.otel_daemon.emit_oss_office_span(
                software=drv.spec.software_id,
                category=drv.spec.category.value,
                operation="resource_shed",
                document_id=document_id,
                duration_ms=dur_ms,
                sandbox_tier="governor_rejected",
                circuit_state=budget.circuit_state,
                throttled=True,
                status_ok=False,
                extra_attributes={"pid_output": budget.pid_output, "reason": budget.reason},
            )
            self.emitted_spans.append(span_res["event"])
            raise RuntimeError(budget.reason)

        doc: OssDocument = drv.load(
            document_id=document_id,
            filename=filename,
            raw_bytes=raw_bytes,
            source_format=source_format,
            sandbox_probe=sandbox_probe,
        )
        arrow_pkt: ArrowInterchangePacket = self.arrow_mojo.encode_and_verify(
            doc, shm_dir=self.runtime_dir / "arrow_shm"
        )
        exported_bytes = drv.export(doc, export_format)
        dur_ms = (time.perf_counter() - t0) * 1000.0

        span_res = self.otel_daemon.emit_oss_office_span(
            software=doc.software,
            category=doc.category,
            operation="load_arrow_export",
            document_id=doc.document_id,
            duration_ms=dur_ms,
            sandbox_tier=doc.sandbox_tier,
            circuit_state=budget.circuit_state,
            throttled=False,
            status_ok=True,
            extra_attributes={
                "mojo_arrow": arrow_pkt.mojo_accelerated,
                "mojo_pid": budget.mojo_accelerated,
                "arrow_rows": arrow_pkt.num_rows,
            },
        )
        self.emitted_spans.append(span_res["event"])
        return {
            "document": doc,
            "arrow_packet": arrow_pkt,
            "exported_bytes": exported_bytes,
            "budget": budget,
            "otel_event": span_res["event"],
        }

    def close(self) -> None:
        self.otel_daemon.close()
