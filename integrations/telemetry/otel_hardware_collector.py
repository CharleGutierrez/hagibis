#!/usr/bin/env python3
"""Real-time Linux sysfs/procfs hardware & hgbd OpenTelemetry collector.

Reads live kernel telemetry from:
- /sys/class/thermal/thermal_zone*/temp (+ type)
- /proc/meminfo
- /proc/loadavg
- /proc/pressure/memory
- /proc/pressure/cpu
- /sys/devices/system/cpu/cpufreq/ (and /proc/cpuinfo fallback)
- Optional hgbd HTTP endpoints:
    GET /api/v1/telemetry/ring/metrics
    GET /api/v1/microvm/canary/status

Normalizes observations into OTLP-compatible `HardwareTelemetrySample` and
`OtelSinkEvent` records (`node_health`, `microvm_canary_rollback`,
`autonomous_healing_event`).
"""

from __future__ import annotations

import http.client
import json
import os
import re
import socket
import threading
import time
import uuid
from collections import deque
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

EVENT_NODE_HEALTH = "node_health"
EVENT_CANARY_ROLLBACK = "microvm_canary_rollback"
EVENT_AUTONOMOUS_HEALING = "autonomous_healing_event"
EVENT_OFFICE365_SYNC = "office365_sync_event"
EVENT_OSS_OFFICE = "oss_office_event"
EVENT_ERP_INTEGRATION = "erp_integration_event"
EVENT_SECURITY_INCIDENT = "security_incident_event"
EVENT_AGENT_LIFECYCLE = "agent_lifecycle_event"
VALID_EVENT_TYPES = (
    EVENT_NODE_HEALTH,
    EVENT_CANARY_ROLLBACK,
    EVENT_AUTONOMOUS_HEALING,
    EVENT_OFFICE365_SYNC,
    EVENT_OSS_OFFICE,
    EVENT_ERP_INTEGRATION,
    EVENT_SECURITY_INCIDENT,
    EVENT_AGENT_LIFECYCLE,
)


def _utc_now_parts() -> Tuple[str, int, int]:
    now_ns = time.time_ns()
    now_ms = now_ns // 1_000_000
    iso = datetime.fromtimestamp(now_ns / 1_000_000_000, tz=timezone.utc).isoformat()
    return iso, now_ms, now_ns


def _new_trace_id() -> str:
    return uuid.uuid4().hex


def _new_span_id() -> str:
    return uuid.uuid4().hex[:16]


def _otlp_attr(key: str, value: Any) -> Dict[str, Any]:
    if isinstance(value, bool):
        return {"key": key, "value": {"boolValue": value}}
    if isinstance(value, int):
        return {"key": key, "value": {"intValue": str(value)}}
    if isinstance(value, float):
        return {"key": key, "value": {"doubleValue": value}}
    return {"key": key, "value": {"stringValue": str(value)}}


@dataclass
class HardwareCollectorConfig:
    node_id: str = field(default_factory=socket.gethostname)
    tenant_id: str = "default"
    thermal_sysfs_base: Path = Path("/sys/class/thermal")
    cpufreq_sysfs_base: Path = Path("/sys/devices/system/cpu")
    meminfo_path: Path = Path("/proc/meminfo")
    loadavg_path: Path = Path("/proc/loadavg")
    psi_memory_path: Path = Path("/proc/pressure/memory")
    psi_cpu_path: Path = Path("/proc/pressure/cpu")
    cpuinfo_path: Path = Path("/proc/cpuinfo")
    hgbd_base_url: Optional[str] = None
    hgbd_timeout_secs: float = 1.5
    thermal_spike_c: float = 75.0
    thermal_critical_c: float = 82.0
    psi_mem_spike_avg10: float = 10.0
    psi_cpu_spike_avg10: float = 25.0
    mem_used_spike_pct: float = 85.0
    sample_cache_ttl_ms: float = 0.0


@dataclass
class ThermalZoneSample:
    name: str
    zone_type: str
    temp_c: float


@dataclass
class PsiPressureSample:
    available: bool = False
    some_avg10: float = 0.0
    some_avg60: float = 0.0
    some_avg300: float = 0.0
    some_total_us: int = 0
    full_avg10: float = 0.0
    full_avg60: float = 0.0
    full_avg300: float = 0.0
    full_total_us: int = 0


@dataclass
class HgbdRuntimeSnapshot:
    available: bool = False
    mpmc_depth: int = 0
    mpmc_pushed: int = 0
    mpmc_popped: int = 0
    mpmc_full_drops: int = 0
    shm_zero_copy_latency_us: float = 0.0
    canary_status_label: Optional[str] = None
    canary_active_sha256: Optional[str] = None
    canary_last_healthy_sha256: Optional[str] = None
    canary_failed_sha256: Optional[str] = None
    canary_deploy_count: int = 0
    canary_rollback_count: int = 0
    canary_last_rollback_reason: Optional[str] = None
    canary_last_boot_duration_ms: int = 0
    ring_metrics_raw: Optional[Dict[str, Any]] = None
    canary_status_raw: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


@dataclass
class HardwareTelemetrySample:
    node_id: str
    tenant_id: str
    timestamp_iso: str
    timestamp_unix_ms: int
    timestamp_unix_nano: int
    cpu_count: int
    cpu_frequencies_mhz: List[float]
    cpu_avg_freq_mhz: float
    active_governor: str
    thermal_available: bool
    thermal_zones: List[ThermalZoneSample]
    cpu_pkg_temp_c: float
    max_temp_c: float
    mem_total_mb: int
    mem_available_mb: int
    mem_used_mb: int
    mem_used_pct: float
    load_1m: float
    load_5m: float
    load_15m: float
    running_threads: int
    total_threads: int
    psi_memory: PsiPressureSample
    psi_cpu: PsiPressureSample
    is_thermal_throttled: bool
    is_memory_pressured: bool
    is_cpu_pressured: bool
    hgbd_snapshot: Optional[HgbdRuntimeSnapshot] = None
    inference_p50_ms: float = 0.0
    inference_p95_ms: float = 0.0
    inference_p99_ms: float = 0.0
    inference_tokens_per_sec: float = 0.0
    inference_total_tokens: int = 0
    inference_sample_count: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    def to_otlp_resource_metrics(self) -> Dict[str, Any]:
        ts_ns = str(self.timestamp_unix_nano)
        metrics: List[Dict[str, Any]] = [
            self._gauge("system.cpu.count", "{cpu}", float(self.cpu_count), ts_ns),
            self._gauge("system.cpu.frequency.avg_mhz", "MHz", self.cpu_avg_freq_mhz, ts_ns),
            self._gauge("system.load_average.1m", "1", self.load_1m, ts_ns),
            self._gauge("system.load_average.5m", "1", self.load_5m, ts_ns),
            self._gauge("system.load_average.15m", "1", self.load_15m, ts_ns),
            self._gauge("system.memory.total_mb", "MiBy", float(self.mem_total_mb), ts_ns),
            self._gauge("system.memory.available_mb", "MiBy", float(self.mem_available_mb), ts_ns),
            self._gauge("system.memory.used_mb", "MiBy", float(self.mem_used_mb), ts_ns),
            self._gauge("system.memory.utilization_pct", "%", self.mem_used_pct, ts_ns),
            self._gauge("system.thermal.cpu_pkg_temp_c", "Cel", self.cpu_pkg_temp_c, ts_ns),
            self._gauge("system.thermal.max_temp_c", "Cel", self.max_temp_c, ts_ns),
            self._gauge("system.psi.memory.some.avg10", "%", self.psi_memory.some_avg10, ts_ns),
            self._gauge("system.psi.memory.full.avg10", "%", self.psi_memory.full_avg10, ts_ns),
            self._gauge("system.psi.cpu.some.avg10", "%", self.psi_cpu.some_avg10, ts_ns),
            self._gauge("hagibis.inference.latency.p50_ms", "ms", self.inference_p50_ms, ts_ns),
            self._gauge("hagibis.inference.latency.p95_ms", "ms", self.inference_p95_ms, ts_ns),
            self._gauge("hagibis.inference.latency.p99_ms", "ms", self.inference_p99_ms, ts_ns),
            self._gauge("hagibis.inference.tokens_per_sec", "{token}/s", self.inference_tokens_per_sec, ts_ns),
            self._gauge("hagibis.inference.tokens_total", "{token}", float(self.inference_total_tokens), ts_ns),
        ]
        if self.hgbd_snapshot and self.hgbd_snapshot.available:
            metrics.extend(
                [
                    self._gauge("hagibis.ring.mpmc_depth", "1", float(self.hgbd_snapshot.mpmc_depth), ts_ns),
                    self._gauge(
                        "hagibis.ring.shm_zero_copy_latency_us",
                        "us",
                        self.hgbd_snapshot.shm_zero_copy_latency_us,
                        ts_ns,
                    ),
                    self._gauge(
                        "hagibis.microvm.canary_rollback_count",
                        "1",
                        float(self.hgbd_snapshot.canary_rollback_count),
                        ts_ns,
                    ),
                ]
            )

        return {
            "resourceMetrics": [
                {
                    "resource": {
                        "attributes": [
                            _otlp_attr("service.name", "hagibis-otel-hardware-collector"),
                            _otlp_attr("host.name", self.node_id),
                            _otlp_attr("hagibis.tenant_id", self.tenant_id),
                            _otlp_attr("hagibis.cpu.governor", self.active_governor),
                        ]
                    },
                    "scopeMetrics": [
                        {
                            "scope": {"name": "hagibis.telemetry.hardware", "version": "1.0.0"},
                            "metrics": metrics,
                        }
                    ],
                }
            ]
        }

    @staticmethod
    def _gauge(name: str, unit: str, value: float, ts_ns: str) -> Dict[str, Any]:
        return {
            "name": name,
            "unit": unit,
            "gauge": {
                "dataPoints": [
                    {
                        "timeUnixNano": ts_ns,
                        "asDouble": round(float(value), 4),
                    }
                ]
            },
        }


@dataclass
class OtelSinkEvent:
    event_id: str
    event_type: str
    tenant_id: str
    node_id: str
    severity: str
    timestamp_iso: str
    timestamp_unix_ms: int
    timestamp_unix_nano: int
    trace_id: str
    span_id: str
    traceparent: str
    summary: str
    hardware_sample: Optional[HardwareTelemetrySample] = None
    attributes: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.event_type not in VALID_EVENT_TYPES:
            raise ValueError(
                f"Unsupported event_type '{self.event_type}'; expected one of {VALID_EVENT_TYPES}"
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "tenant_id": self.tenant_id,
            "node_id": self.node_id,
            "severity": self.severity,
            "timestamp_iso": self.timestamp_iso,
            "timestamp_unix_ms": self.timestamp_unix_ms,
            "timestamp_unix_nano": self.timestamp_unix_nano,
            "trace_id": self.trace_id,
            "span_id": self.span_id,
            "traceparent": self.traceparent,
            "summary": self.summary,
            "attributes": self.attributes,
            "hardware_sample": self.hardware_sample.to_dict() if self.hardware_sample else None,
        }

    def to_otlp_resource_spans(self) -> Dict[str, Any]:
        span_attrs = [
            _otlp_attr("hagibis.event_id", self.event_id),
            _otlp_attr("hagibis.event_type", self.event_type),
            _otlp_attr("hagibis.severity", self.severity),
            _otlp_attr("hagibis.tenant_id", self.tenant_id),
        ]
        for k, v in sorted(self.attributes.items()):
            if v is not None:
                span_attrs.append(_otlp_attr(f"hagibis.attr.{k}", v))
        if self.hardware_sample is not None:
            span_attrs.extend(
                [
                    _otlp_attr("host.cpu_pkg_temp_c", self.hardware_sample.cpu_pkg_temp_c),
                    _otlp_attr("host.mem_used_pct", self.hardware_sample.mem_used_pct),
                    _otlp_attr("host.load_1m", self.hardware_sample.load_1m),
                    _otlp_attr("host.psi_mem_some_avg10", self.hardware_sample.psi_memory.some_avg10),
                ]
            )

        status_code = 2 if self.severity == "CRITICAL" else 1
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            _otlp_attr("service.name", "hagibis-enterprise-otel-sink"),
                            _otlp_attr("host.name", self.node_id),
                            _otlp_attr("hagibis.tenant_id", self.tenant_id),
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "hagibis.otel.events", "version": "1.0.0"},
                            "spans": [
                                {
                                    "traceId": self.trace_id,
                                    "spanId": self.span_id,
                                    "name": f"hagibis.{self.event_type}",
                                    "kind": 1,
                                    "startTimeUnixNano": str(self.timestamp_unix_nano),
                                    "endTimeUnixNano": str(self.timestamp_unix_nano + 1_000_000),
                                    "attributes": span_attrs,
                                    "status": {
                                        "code": status_code,
                                        "message": self.summary,
                                    },
                                }
                            ],
                        }
                    ],
                }
            ]
        }

    def to_otlp_envelope(self) -> Dict[str, Any]:
        payload = self.to_dict()
        payload["otlp_resource_spans"] = self.to_otlp_resource_spans()
        if self.hardware_sample is not None:
            payload["otlp_resource_metrics"] = self.hardware_sample.to_otlp_resource_metrics()
        return payload


class OtelHardwareCollector:
    """Collects real Linux procfs/sysfs hardware metrics and optional hgbd HTTP state."""

    def __init__(self, config: Optional[HardwareCollectorConfig] = None) -> None:
        self.config = config or HardwareCollectorConfig()
        self._cache_lock = threading.RLock()
        self._cached_sample: Optional[HardwareTelemetrySample] = None
        self._cached_at_monotonic: float = 0.0
        self._refresh_inflight: bool = False
        self._inference_lock = threading.Lock()
        self._inference_latencies_ms: deque[float] = deque(maxlen=1024)
        self._inference_token_window: deque[Tuple[float, int, float]] = deque(maxlen=1024)
        self._inference_total_tokens: int = 0

    def record_inference_latency(self, latency_ms: float, tokens_generated: int = 0) -> None:
        """Records an inference latency observation and generated token count for rolling P50/P95/P99 & throughput."""
        clean_lat = max(0.0, float(latency_ms))
        clean_toks = max(0, int(tokens_generated))
        now = time.monotonic()
        with self._inference_lock:
            self._inference_latencies_ms.append(clean_lat)
            self._inference_token_window.append((now, clean_toks, clean_lat))
            self._inference_total_tokens += clean_toks

    def get_inference_throughput_stats(self) -> Dict[str, Any]:
        with self._inference_lock:
            lats = sorted(self._inference_latencies_ms)
            window = list(self._inference_token_window)
            total_toks = self._inference_total_tokens
        if not lats:
            return {
                "sample_count": 0,
                "p50_ms": 0.0,
                "p95_ms": 0.0,
                "p99_ms": 0.0,
                "tokens_per_sec": 0.0,
                "total_tokens": total_toks,
            }
        n = len(lats)
        p50 = lats[(50 * (n - 1)) // 100]
        p95 = lats[(95 * (n - 1)) // 100]
        p99 = lats[(99 * (n - 1)) // 100]
        win_toks = sum(item[1] for item in window)
        win_lat_s = sum(item[2] for item in window) / 1000.0
        if len(window) >= 2 and (window[-1][0] - window[0][0]) > 1e-3:
            wall_s = window[-1][0] - window[0][0]
            tps = win_toks / max(wall_s, win_lat_s, 1e-6)
        else:
            tps = (win_toks / win_lat_s) if win_lat_s > 1e-6 else 0.0
        return {
            "sample_count": n,
            "p50_ms": round(p50, 4),
            "p95_ms": round(p95, 4),
            "p99_ms": round(p99, 4),
            "tokens_per_sec": round(tps, 2),
            "total_tokens": total_toks,
        }

    def evaluate_cognitive_governor_feedback(
        self, sample: Optional[HardwareTelemetrySample] = None
    ) -> Dict[str, Any]:
        """Produces autonomous cognitive-loop directives from live hardware, thermal, and P99 metrics."""
        hw = sample or self.collect_hardware_sample_nonblocking(include_hgbd=False)
        thermal_high = hw.thermal_available and hw.max_temp_c >= self.config.thermal_spike_c
        mem_pressured = hw.is_memory_pressured
        p99_breach = hw.inference_p99_ms >= 25.0 and hw.inference_sample_count > 0

        if thermal_high or hw.max_temp_c >= self.config.thermal_critical_c:
            action = "THERMAL_NPU_OFFLOAD_AND_THROTTLE"
            npu_w, igpu_w, cpu_w = 0.72, 0.18, 0.10
            throttle_batch = True
            trigger_pgo = False
            reason = f"thermal_spike={hw.max_temp_c:.1f}C"
        elif p99_breach or mem_pressured:
            action = "AUTOPOIETIC_PGO_REOPTIMIZE"
            npu_w, igpu_w, cpu_w = 0.52, 0.30, 0.18
            throttle_batch = bool(mem_pressured)
            trigger_pgo = bool(p99_breach)
            reason = f"p99_ms={hw.inference_p99_ms:.2f},mem_pct={hw.mem_used_pct:.1f}"
        else:
            action = "NOMINAL_PEAK_THROUGHPUT"
            npu_w, igpu_w, cpu_w = 0.45, 0.35, 0.20
            throttle_batch = False
            trigger_pgo = False
            reason = f"nominal_tps={hw.inference_tokens_per_sec:.1f}"

        return {
            "action": action,
            "npu_weight": npu_w,
            "igpu_weight": igpu_w,
            "cpu_weight": cpu_w,
            "throttle_batch": throttle_batch,
            "trigger_pgo_reoptimize": trigger_pgo,
            "reason": reason,
            "observed": {
                "max_temp_c": hw.max_temp_c,
                "mem_used_pct": hw.mem_used_pct,
                "inference_p99_ms": hw.inference_p99_ms,
                "inference_tokens_per_sec": hw.inference_tokens_per_sec,
            },
        }

    def read_thermal_zones(self) -> Tuple[bool, List[ThermalZoneSample], float, float]:
        zones: List[ThermalZoneSample] = []
        base = self.config.thermal_sysfs_base
        if base.is_dir():
            entries = sorted(
                (p for p in base.iterdir() if p.name.startswith("thermal_zone")),
                key=lambda p: p.name,
            )
            for zone_dir in entries:
                try:
                    raw_temp = (zone_dir / "temp").read_text(encoding="utf-8").strip()
                    milli_c = int(raw_temp)
                except (OSError, ValueError):
                    continue
                temp_c = round(milli_c / 1000.0, 2)
                if temp_c < -40.0 or temp_c > 150.0:
                    continue
                try:
                    zone_type = (zone_dir / "type").read_text(encoding="utf-8").strip() or "unknown"
                except OSError:
                    zone_type = "unknown"
                zones.append(ThermalZoneSample(name=zone_dir.name, zone_type=zone_type, temp_c=temp_c))

        if not zones:
            return False, [], 0.0, 0.0

        pkg_temp: Optional[float] = None
        for preferred in ("x86_pkg_temp", "cpu-thermal", "k10temp", "acpitz"):
            for z in zones:
                if z.zone_type == preferred and 0.0 < z.temp_c < 125.0:
                    pkg_temp = z.temp_c
                    break
            if pkg_temp is not None:
                break

        max_temp = max(z.temp_c for z in zones)
        if pkg_temp is None:
            pkg_temp = max_temp
        return True, zones, round(pkg_temp, 2), round(max_temp, 2)

    def read_meminfo(self) -> Tuple[int, int, int, float]:
        total_kb = available_kb = free_kb = buffers_kb = cached_kb = 0
        try:
            content = self.config.meminfo_path.read_text(encoding="utf-8")
        except OSError:
            return 0, 0, 0, 0.0

        for line in content.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            key = parts[0].rstrip(":")
            try:
                val = int(parts[1])
            except ValueError:
                continue
            if key == "MemTotal":
                total_kb = val
            elif key == "MemAvailable":
                available_kb = val
            elif key == "MemFree":
                free_kb = val
            elif key == "Buffers":
                buffers_kb = val
            elif key == "Cached":
                cached_kb = val

        if available_kb == 0 and total_kb > 0:
            available_kb = free_kb + buffers_kb + cached_kb

        total_mb = total_kb // 1024
        available_mb = available_kb // 1024
        used_mb = max(0, total_mb - available_mb)
        used_pct = round(((total_kb - available_kb) / total_kb) * 100.0, 2) if total_kb > 0 else 0.0
        return total_mb, available_mb, used_mb, max(0.0, min(100.0, used_pct))

    def read_loadavg(self) -> Tuple[float, float, float, int, int]:
        try:
            parts = self.config.loadavg_path.read_text(encoding="utf-8").strip().split()
            run_s, tot_s = parts[3].split("/", 1)
            return float(parts[0]), float(parts[1]), float(parts[2]), int(run_s), int(tot_s)
        except (OSError, ValueError, IndexError):
            return 0.0, 0.0, 0.0, 0, 0

    @staticmethod
    def parse_psi_content(content: str) -> PsiPressureSample:
        psi = PsiPressureSample(available=True)
        for line in content.splitlines():
            parts = line.split()
            if not parts:
                continue
            kind = parts[0]
            kv: Dict[str, float] = {}
            for token in parts[1:]:
                if "=" in token:
                    k, v = token.split("=", 1)
                    try:
                        kv[k] = float(v)
                    except ValueError:
                        pass
            if kind == "some":
                psi.some_avg10 = kv.get("avg10", 0.0)
                psi.some_avg60 = kv.get("avg60", 0.0)
                psi.some_avg300 = kv.get("avg300", 0.0)
                psi.some_total_us = int(kv.get("total", 0.0))
            elif kind == "full":
                psi.full_avg10 = kv.get("avg10", 0.0)
                psi.full_avg60 = kv.get("avg60", 0.0)
                psi.full_avg300 = kv.get("avg300", 0.0)
                psi.full_total_us = int(kv.get("total", 0.0))
        return psi

    def read_psi_memory(self) -> PsiPressureSample:
        try:
            return self.parse_psi_content(self.config.psi_memory_path.read_text(encoding="utf-8"))
        except OSError:
            return PsiPressureSample(available=False)

    def read_psi_cpu(self) -> PsiPressureSample:
        try:
            return self.parse_psi_content(self.config.psi_cpu_path.read_text(encoding="utf-8"))
        except OSError:
            return PsiPressureSample(available=False)

    def read_cpu_frequencies_and_governor(self) -> Tuple[List[float], float, str]:
        freqs: List[float] = []
        base = self.config.cpufreq_sysfs_base
        governor = "unknown"

        cpufreq_dir = base / "cpufreq"
        if cpufreq_dir.is_dir():
            for policy in sorted(
                (p for p in cpufreq_dir.iterdir() if p.name.startswith("policy")),
                key=lambda p: p.name,
            ):
                try:
                    khz = float((policy / "scaling_cur_freq").read_text(encoding="utf-8").strip())
                    freqs.append(round(khz / 1000.0, 2))
                except (OSError, ValueError):
                    pass
                if governor == "unknown":
                    try:
                        governor = (policy / "scaling_governor").read_text(encoding="utf-8").strip() or "unknown"
                    except OSError:
                        pass

        if not freqs and base.is_dir():
            cpu_dirs = sorted(
                (p for p in base.iterdir() if re.match(r"^cpu\d+$", p.name)),
                key=lambda p: int(p.name[3:]),
            )
            for cpu_dir in cpu_dirs:
                try:
                    khz = float((cpu_dir / "cpufreq" / "scaling_cur_freq").read_text(encoding="utf-8").strip())
                    freqs.append(round(khz / 1000.0, 2))
                except (OSError, ValueError):
                    pass
                if governor == "unknown":
                    try:
                        governor = (cpu_dir / "cpufreq" / "scaling_governor").read_text(encoding="utf-8").strip() or "unknown"
                    except OSError:
                        pass

        if not freqs:
            try:
                for line in self.config.cpuinfo_path.read_text(encoding="utf-8").splitlines():
                    if line.lower().startswith("cpu mhz"):
                        _, val = line.split(":", 1)
                        freqs.append(round(float(val.strip()), 2))
            except (OSError, ValueError):
                pass

        avg_freq = round(sum(freqs) / len(freqs), 2) if freqs else 0.0
        return freqs, avg_freq, governor

    def fetch_hgbd_snapshot(self) -> Optional[HgbdRuntimeSnapshot]:
        if not self.config.hgbd_base_url:
            return None

        parsed = urlparse(self.config.hgbd_base_url)
        if not parsed.hostname:
            return HgbdRuntimeSnapshot(available=False, error="Invalid hgbd_base_url")

        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        base_path = parsed.path.rstrip("/")

        def make_conn() -> http.client.HTTPConnection:
            if parsed.scheme == "https":
                return http.client.HTTPSConnection(parsed.hostname, port, timeout=self.config.hgbd_timeout_secs)
            return http.client.HTTPConnection(parsed.hostname, port, timeout=self.config.hgbd_timeout_secs)

        conn: Optional[http.client.HTTPConnection] = None
        try:
            conn = make_conn()
            ring_raw, will_close = self._get_json(conn, f"{base_path}/api/v1/telemetry/ring/metrics")
            if will_close:
                conn.close()
                conn = make_conn()
            canary_raw, _ = self._get_json(conn, f"{base_path}/api/v1/microvm/canary/status")

            mpmc = (ring_raw or {}).get("mpmc_stats") or {}
            shm = (ring_raw or {}).get("shm_mojo_spsc") or {}
            canary = canary_raw or {}

            return HgbdRuntimeSnapshot(
                available=(ring_raw is not None or canary_raw is not None),
                mpmc_depth=int(mpmc.get("depth", 0)),
                mpmc_pushed=int(mpmc.get("pushed", 0)),
                mpmc_popped=int(mpmc.get("popped", 0)),
                mpmc_full_drops=int(mpmc.get("full_drops", 0)),
                shm_zero_copy_latency_us=float(shm.get("latency_us", 0.0)),
                canary_status_label=canary.get("status"),
                canary_active_sha256=canary.get("active_sha256"),
                canary_last_healthy_sha256=canary.get("last_healthy_sha256"),
                canary_failed_sha256=canary.get("failed_sha256"),
                canary_deploy_count=int(canary.get("deploy_count", 0)),
                canary_rollback_count=int(canary.get("rollback_count", 0)),
                canary_last_rollback_reason=canary.get("last_rollback_reason"),
                canary_last_boot_duration_ms=int(canary.get("last_boot_duration_ms", 0)),
                ring_metrics_raw=ring_raw,
                canary_status_raw=canary_raw,
            )
        except Exception as exc:
            return HgbdRuntimeSnapshot(available=False, error=str(exc))
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    @staticmethod
    def _get_json(conn: http.client.HTTPConnection, path: str) -> Tuple[Optional[Dict[str, Any]], bool]:
        conn.request("GET", path, headers={"Accept": "application/json", "Connection": "keep-alive"})
        resp = conn.getresponse()
        body = resp.read()
        will_close = bool(resp.will_close)
        if 200 <= resp.status < 300 and body:
            decoded = json.loads(body.decode("utf-8"))
            if isinstance(decoded, dict):
                return decoded, will_close
        return None, will_close

    def collect_hardware_sample(
        self,
        include_hgbd: bool = True,
        max_cache_age_ms: Optional[float] = None,
    ) -> HardwareTelemetrySample:
        ttl_ms = (
            float(self.config.sample_cache_ttl_ms)
            if max_cache_age_ms is None
            else float(max_cache_age_ms)
        )
        if ttl_ms > 0.0:
            now_mono = time.monotonic()
            with self._cache_lock:
                if self._cached_sample is not None:
                    age_ms = (now_mono - self._cached_at_monotonic) * 1000.0
                    has_hgbd = self._cached_sample.hgbd_snapshot is not None
                    if age_ms <= ttl_ms and (not include_hgbd or has_hgbd):
                        return self._cached_sample

        iso, now_ms, now_ns = _utc_now_parts()
        cpu_count = os.cpu_count() or 1
        freqs, avg_freq, governor = self.read_cpu_frequencies_and_governor()
        thermal_avail, zones, pkg_temp, max_temp = self.read_thermal_zones()
        mem_total, mem_avail, mem_used, mem_used_pct = self.read_meminfo()
        load_1m, load_5m, load_15m, running_threads, total_threads = self.read_loadavg()
        psi_mem = self.read_psi_memory()
        psi_cpu = self.read_psi_cpu()
        hgbd_snap = self.fetch_hgbd_snapshot() if include_hgbd else None

        is_thermal_throttled = thermal_avail and (
            pkg_temp >= self.config.thermal_spike_c or max_temp >= self.config.thermal_spike_c
        )
        is_memory_pressured = (
            psi_mem.available and psi_mem.some_avg10 >= self.config.psi_mem_spike_avg10
        ) or mem_used_pct >= self.config.mem_used_spike_pct
        is_cpu_pressured = (
            psi_cpu.available and psi_cpu.some_avg10 >= self.config.psi_cpu_spike_avg10
        ) or load_1m >= (cpu_count * 0.90)
        inf_stats = self.get_inference_throughput_stats()

        sample = HardwareTelemetrySample(
            node_id=self.config.node_id,
            tenant_id=self.config.tenant_id,
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            cpu_count=cpu_count,
            cpu_frequencies_mhz=freqs,
            cpu_avg_freq_mhz=avg_freq,
            active_governor=governor,
            thermal_available=thermal_avail,
            thermal_zones=zones,
            cpu_pkg_temp_c=pkg_temp,
            max_temp_c=max_temp,
            mem_total_mb=mem_total,
            mem_available_mb=mem_avail,
            mem_used_mb=mem_used,
            mem_used_pct=mem_used_pct,
            load_1m=load_1m,
            load_5m=load_5m,
            load_15m=load_15m,
            running_threads=running_threads,
            total_threads=total_threads,
            psi_memory=psi_mem,
            psi_cpu=psi_cpu,
            is_thermal_throttled=is_thermal_throttled,
            is_memory_pressured=is_memory_pressured,
            is_cpu_pressured=is_cpu_pressured,
            hgbd_snapshot=hgbd_snap,
            inference_p50_ms=inf_stats["p50_ms"],
            inference_p95_ms=inf_stats["p95_ms"],
            inference_p99_ms=inf_stats["p99_ms"],
            inference_tokens_per_sec=inf_stats["tokens_per_sec"],
            inference_total_tokens=inf_stats["total_tokens"],
            inference_sample_count=inf_stats["sample_count"],
        )
        with self._cache_lock:
            self._cached_sample = sample
            self._cached_at_monotonic = time.monotonic()
        return sample

    def _trigger_background_refresh(self, include_hgbd: bool = True) -> None:
        with self._cache_lock:
            if self._refresh_inflight:
                return
            self._refresh_inflight = True

        def _worker() -> None:
            try:
                self.collect_hardware_sample(include_hgbd=include_hgbd, max_cache_age_ms=0.0)
            except Exception:
                pass
            finally:
                with self._cache_lock:
                    self._refresh_inflight = False

        threading.Thread(target=_worker, name="hgb-hw-telemetry-refresh", daemon=True).start()

    def collect_hardware_sample_nonblocking(
        self,
        include_hgbd: bool = True,
        max_stale_ms: float = 2000.0,
    ) -> HardwareTelemetrySample:
        """Returns cached sample in O(1) while asynchronously refreshing stale hardware snapshots."""
        now_mono = time.monotonic()
        with self._cache_lock:
            if self._cached_sample is not None:
                age_ms = (now_mono - self._cached_at_monotonic) * 1000.0
                if age_ms <= max_stale_ms:
                    if age_ms >= max(50.0, max_stale_ms * 0.5):
                        self._trigger_background_refresh(include_hgbd=include_hgbd)
                    return self._cached_sample
        # Cold start: collect procfs/sysfs without blocking on HTTP hgbd socket, then trigger async hgbd refresh
        sample = self.collect_hardware_sample(include_hgbd=False, max_cache_age_ms=0.0)
        if include_hgbd and self.config.hgbd_base_url:
            self._trigger_background_refresh(include_hgbd=True)
        return sample

    def build_node_health_event(
        self,
        sample: Optional[HardwareTelemetrySample] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        hw = sample or self.collect_hardware_sample(include_hgbd=True)
        trace_id = _new_trace_id()
        span_id = _new_span_id()

        if hw.thermal_available and hw.max_temp_c >= self.config.thermal_critical_c:
            severity = "CRITICAL"
        elif hw.is_thermal_throttled or hw.is_memory_pressured or hw.is_cpu_pressured:
            severity = "WARN"
        else:
            severity = "INFO"

        attrs: Dict[str, Any] = {
            "cpu_count": hw.cpu_count,
            "cpu_pkg_temp_c": hw.cpu_pkg_temp_c,
            "max_temp_c": hw.max_temp_c,
            "mem_used_pct": hw.mem_used_pct,
            "mem_available_mb": hw.mem_available_mb,
            "load_1m": hw.load_1m,
            "psi_mem_some_avg10": hw.psi_memory.some_avg10,
            "psi_cpu_some_avg10": hw.psi_cpu.some_avg10,
            "active_governor": hw.active_governor,
            "inference_p50_ms": hw.inference_p50_ms,
            "inference_p95_ms": hw.inference_p95_ms,
            "inference_p99_ms": hw.inference_p99_ms,
            "inference_tokens_per_sec": hw.inference_tokens_per_sec,
            "inference_total_tokens": hw.inference_total_tokens,
        }
        if hw.hgbd_snapshot and hw.hgbd_snapshot.available:
            attrs["ring_mpmc_depth"] = hw.hgbd_snapshot.mpmc_depth
            attrs["shm_zero_copy_latency_us"] = hw.hgbd_snapshot.shm_zero_copy_latency_us
            attrs["canary_rollback_count"] = hw.hgbd_snapshot.canary_rollback_count
        if extra_attributes:
            attrs.update(extra_attributes)

        summary = (
            f"Node {hw.node_id} health ({severity}): temp={hw.cpu_pkg_temp_c:.1f}C, "
            f"mem={hw.mem_used_pct:.1f}% ({hw.mem_available_mb}MB free), "
            f"load1m={hw.load_1m:.2f}, psi_mem10={hw.psi_memory.some_avg10:.2f}"
        )
        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_NODE_HEALTH,
            tenant_id=hw.tenant_id,
            node_id=hw.node_id,
            severity=severity,
            timestamp_iso=hw.timestamp_iso,
            timestamp_unix_ms=hw.timestamp_unix_ms,
            timestamp_unix_nano=hw.timestamp_unix_nano,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=f"00-{trace_id}-{span_id}-01",
            summary=summary,
            hardware_sample=hw,
            attributes=attrs,
        )

    def build_canary_rollback_event(
        self,
        vm_id: str,
        failed_sha256: str,
        restored_sha256: str,
        reason: str,
        boot_duration_ms: float = 0.0,
        rollback_count: int = 1,
        sample: Optional[HardwareTelemetrySample] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        hw = sample or self.collect_hardware_sample(include_hgbd=False)
        iso, now_ms, now_ns = _utc_now_parts()
        trace_id = _new_trace_id()
        span_id = _new_span_id()

        attrs: Dict[str, Any] = {
            "vm_id": vm_id,
            "failed_sha256": failed_sha256,
            "restored_sha256": restored_sha256,
            "rollback_reason": reason,
            "boot_duration_ms": round(float(boot_duration_ms), 2),
            "rollback_count": int(rollback_count),
        }
        if extra_attributes:
            attrs.update(extra_attributes)

        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_CANARY_ROLLBACK,
            tenant_id=self.config.tenant_id,
            node_id=self.config.node_id,
            severity="CRITICAL",
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=f"00-{trace_id}-{span_id}-01",
            summary=f"MicroVM canary rollback on {vm_id}: {failed_sha256[:12]} -> {restored_sha256[:12]} ({reason})",
            hardware_sample=hw,
            attributes=attrs,
        )

    def build_autonomous_healing_event(
        self,
        target_crate: str,
        target_file: str,
        diagnostic_code: str,
        patch_blake3: str,
        healing_duration_ms: float,
        first_green: bool = True,
        compiler_backend: str = "intent-to-wit",
        sample: Optional[HardwareTelemetrySample] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        hw = sample or self.collect_hardware_sample(include_hgbd=False)
        iso, now_ms, now_ns = _utc_now_parts()
        trace_id = _new_trace_id()
        span_id = _new_span_id()

        attrs: Dict[str, Any] = {
            "target_crate": target_crate,
            "target_file": target_file,
            "diagnostic_code": diagnostic_code,
            "patch_blake3": patch_blake3,
            "healing_duration_ms": round(float(healing_duration_ms), 2),
            "first_green": bool(first_green),
            "compiler_backend": compiler_backend,
        }
        if extra_attributes:
            attrs.update(extra_attributes)

        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_AUTONOMOUS_HEALING,
            tenant_id=self.config.tenant_id,
            node_id=self.config.node_id,
            severity="INFO" if first_green else "WARN",
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=f"00-{trace_id}-{span_id}-01",
            summary=(
                f"Autonomous healing {'first-green' if first_green else 'repaired'} "
                f"{target_crate} ({diagnostic_code}) via {compiler_backend} in {healing_duration_ms:.1f}ms"
            ),
            hardware_sample=hw,
            attributes=attrs,
        )

    def build_office365_event(
        self,
        operation: str,
        document_id: str,
        app: str,
        surface: str,
        sync_latency_ms: float,
        conflict_resolved: bool = False,
        queued_offline: bool = False,
        status_ok: bool = True,
        circuit_state: str = "CLOSED",
        sample: Optional[HardwareTelemetrySample] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        """Builds a structured OpenTelemetry span event for Microsoft Office 365 activity."""
        hw = sample or self.collect_hardware_sample(include_hgbd=False)
        iso, now_ms, now_ns = _utc_now_parts()
        trace_id = _new_trace_id()
        span_id = _new_span_id()

        if not status_ok and not queued_offline:
            severity = "CRITICAL"
        elif queued_offline or conflict_resolved or not status_ok:
            severity = "WARN"
        else:
            severity = "INFO"

        attrs: Dict[str, Any] = {
            "office.operation": operation,
            "office.document_id": document_id,
            "office.app": app,
            "office.surface": surface,
            "office.sync_latency_ms": round(float(sync_latency_ms), 3),
            "office.conflict_resolved": bool(conflict_resolved),
            "office.queued_offline": bool(queued_offline),
            "office.status_ok": bool(status_ok),
            "office.circuit_state": circuit_state,
        }
        if extra_attributes:
            attrs.update(extra_attributes)

        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_OFFICE365_SYNC,
            tenant_id=self.config.tenant_id,
            node_id=self.config.node_id,
            severity=severity,
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=f"00-{trace_id}-{span_id}-01",
            summary=(
                f"Office365 {operation} [{app}/{surface}] doc={document_id} "
                f"latency={sync_latency_ms:.2f}ms conflict={conflict_resolved} "
                f"offline_queued={queued_offline} circuit={circuit_state}"
            ),
            hardware_sample=hw,
            attributes=attrs,
        )

    def build_oss_office_event(
        self,
        software: str,
        category: str,
        operation: str,
        document_id: str,
        duration_ms: float,
        sandbox_tier: str = "inline",
        circuit_state: str = "CLOSED",
        throttled: bool = False,
        status_ok: bool = True,
        sample: Optional[HardwareTelemetrySample] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        """Builds an OpenTelemetry span event for any Top 10 Open Source Office integration."""
        hw = sample or self.collect_hardware_sample(include_hgbd=False)
        iso, now_ms, now_ns = _utc_now_parts()
        trace_id = _new_trace_id()
        span_id = _new_span_id()

        if not status_ok and not throttled:
            severity = "CRITICAL"
        elif throttled or not status_ok:
            severity = "WARN"
        else:
            severity = "INFO"

        attrs: Dict[str, Any] = {
            "oss_office.software": software,
            "oss_office.category": category,
            "oss_office.operation": operation,
            "oss_office.document_id": document_id,
            "oss_office.duration_ms": round(float(duration_ms), 3),
            "oss_office.sandbox_tier": sandbox_tier,
            "oss_office.circuit_state": circuit_state,
            "oss_office.throttled": bool(throttled),
            "oss_office.status_ok": bool(status_ok),
        }
        if extra_attributes:
            attrs.update(extra_attributes)

        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_OSS_OFFICE,
            tenant_id=self.config.tenant_id,
            node_id=self.config.node_id,
            severity=severity,
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=f"00-{trace_id}-{span_id}-01",
            summary=(
                f"OSS-Office {operation} [{software}/{category}] doc={document_id} "
                f"dur={duration_ms:.2f}ms sandbox={sandbox_tier} circuit={circuit_state}"
            ),
            hardware_sample=hw,
            attributes=attrs,
        )

    def build_erp_event(
        self,
        provider: str,
        protocol: str,
        operation: str,
        entity_id: str,
        idempotency_key: str,
        duration_ms: float,
        circuit_state: str = "CLOSED",
        pid_output: float = 0.0,
        wasm_sandbox_tier: str = "wasmtime_component_sandbox",
        arrow_rows: int = 0,
        queued_offline: bool = False,
        throttled: bool = False,
        status_ok: bool = True,
        traceparent: Optional[str] = None,
        error_message: Optional[str] = None,
        sample: Optional[HardwareTelemetrySample] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        """Builds an OpenTelemetry span event for Enterprise ERP Suite operations."""
        hw = sample or self.collect_hardware_sample(include_hgbd=False)
        iso, now_ms, now_ns = _utc_now_parts()
        trace_id = _new_trace_id()
        span_id = _new_span_id()
        resolved_traceparent = traceparent or f"00-{trace_id}-{span_id}-01"
        if traceparent and len(traceparent.split("-")) == 4:
            parts = traceparent.split("-")
            if len(parts[1]) == 32 and len(parts[2]) == 16:
                trace_id = parts[1].lower()
                span_id = parts[2].lower()

        if not status_ok and not queued_offline:
            severity = "CRITICAL"
        elif queued_offline or throttled or not status_ok:
            severity = "WARN"
        else:
            severity = "INFO"

        attrs: Dict[str, Any] = {
            "erp.provider": provider,
            "erp.protocol": protocol,
            "erp.operation": operation,
            "erp.entity_id": entity_id,
            "erp.idempotency_key": idempotency_key,
            "erp.duration_ms": round(float(duration_ms), 3),
            "erp.circuit_state": circuit_state,
            "erp.pid_output": round(float(pid_output), 4),
            "erp.wasm_sandbox_tier": wasm_sandbox_tier,
            "erp.arrow_rows": int(arrow_rows),
            "erp.queued_offline": bool(queued_offline),
            "erp.throttled": bool(throttled),
            "erp.status_ok": bool(status_ok),
        }
        if error_message:
            attrs["erp.error_message"] = str(error_message)
        if extra_attributes:
            attrs.update(extra_attributes)

        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_ERP_INTEGRATION,
            tenant_id=self.config.tenant_id,
            node_id=self.config.node_id,
            severity=severity,
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=resolved_traceparent,
            summary=(
                f"ERP {operation} [{provider}/{protocol}] id={entity_id} "
                f"dur={duration_ms:.2f}ms arrow_rows={arrow_rows} "
                f"offline={queued_offline} circuit={circuit_state}"
            ),
            hardware_sample=hw,
            attributes=attrs,
        )

    def build_security_incident_event(
        self,
        incident_kind: str,
        component: str,
        target: str,
        blocked: bool = True,
        action_taken: str = "quarantined",
        severity: str = "CRITICAL",
        threat_score: float = 1.0,
        circuit_state: str = "OPEN",
        evidence_hash: str = "",
        traceparent: Optional[str] = None,
        sample: Optional[HardwareTelemetrySample] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        """Builds a normalized OpenTelemetry security incident / purple-team defense event."""
        hw = sample or self.collect_hardware_sample(include_hgbd=False)
        iso, now_ms, now_ns = _utc_now_parts()
        trace_id = _new_trace_id()
        span_id = _new_span_id()
        resolved_traceparent = traceparent or f"00-{trace_id}-{span_id}-01"
        if traceparent and len(traceparent.split("-")) == 4:
            parts = traceparent.split("-")
            if len(parts[1]) == 32 and len(parts[2]) == 16:
                trace_id = parts[1].lower()
                span_id = parts[2].lower()

        norm_sev = (severity or ("CRITICAL" if blocked else "WARN")).upper()
        attrs: Dict[str, Any] = {
            "security.incident_kind": incident_kind,
            "security.component": component,
            "security.target": target,
            "security.blocked": bool(blocked),
            "security.action_taken": action_taken,
            "security.threat_score": round(float(threat_score), 4),
            "security.circuit_state": circuit_state,
            "security.evidence_hash": evidence_hash,
        }
        if extra_attributes:
            attrs.update(extra_attributes)

        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_SECURITY_INCIDENT,
            tenant_id=self.config.tenant_id,
            node_id=self.config.node_id,
            severity=norm_sev,
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=resolved_traceparent,
            summary=(
                f"Security {incident_kind} [{component}] target={target} "
                f"blocked={blocked} action={action_taken} circuit={circuit_state}"
            ),
            hardware_sample=hw,
            attributes=attrs,
        )

    def build_agent_lifecycle_event(
        self,
        agent_id: str,
        from_state: str,
        to_state: str,
        *,
        objective: str = "",
        sandbox_tier: str = "microvm_seccomp_execve",
        resource_profile: Optional[Dict[str, Any]] = None,
        reason: str = "",
        traceparent: Optional[str] = None,
        sample: Optional[HardwareTelemetrySample] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        """Builds an OpenTelemetry agent lifecycle transition span event."""
        hw = sample or self.collect_hardware_sample(include_hgbd=False)
        iso, now_ms, now_ns = _utc_now_parts()
        trace_id = _new_trace_id()
        span_id = _new_span_id()
        resolved_traceparent = traceparent or f"00-{trace_id}-{span_id}-01"
        if traceparent and len(traceparent.split("-")) == 4:
            parts = traceparent.split("-")
            if len(parts[1]) == 32 and len(parts[2]) == 16:
                trace_id = parts[1].lower()
                span_id = parts[2].lower()

        transition = f"{from_state} -> {to_state}" if from_state else to_state
        sev = "WARN" if to_state in ("Suspended", "Terminated") and reason else "INFO"
        attrs: Dict[str, Any] = {
            "agent.id": str(agent_id),
            "agent.from_state": str(from_state),
            "agent.to_state": str(to_state),
            "agent.transition": transition,
            "agent.objective": str(objective),
            "agent.sandbox_tier": str(sandbox_tier),
            "agent.reason": str(reason),
            "agent.resource_profile": dict(resource_profile or {}),
        }
        if extra_attributes:
            attrs.update(extra_attributes)

        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_AGENT_LIFECYCLE,
            tenant_id=self.config.tenant_id,
            node_id=self.config.node_id,
            severity=sev,
            timestamp_iso=iso,
            timestamp_unix_ms=now_ms,
            timestamp_unix_nano=now_ns,
            trace_id=trace_id,
            span_id=span_id,
            traceparent=resolved_traceparent,
            summary=(
                f"Agent [{agent_id}] lifecycle {transition}"
                + (f" ({reason})" if reason else "")
            ),
            hardware_sample=hw,
            attributes=attrs,
        )


_DEFAULT_COLLECTOR: Optional[OtelHardwareCollector] = None


def _get_default_collector() -> OtelHardwareCollector:
    global _DEFAULT_COLLECTOR
    if _DEFAULT_COLLECTOR is None:
        _DEFAULT_COLLECTOR = OtelHardwareCollector(HardwareCollectorConfig())
    return _DEFAULT_COLLECTOR


def build_agent_lifecycle_event(
    agent_id: str,
    from_state: str,
    to_state: str,
    **kwargs: Any,
) -> Dict[str, Any]:
    """Convenience module helper returning a serialized `agent_lifecycle_event` dict."""
    ev = _get_default_collector().build_agent_lifecycle_event(
        agent_id=agent_id,
        from_state=from_state,
        to_state=to_state,
        **kwargs,
    )
    return ev.to_dict()


def build_security_incident_event(
    *,
    component: str = "hagibis",
    incident_type: str = "security_incident",
    severity: str = "CRITICAL",
    target: str = "",
    mitigation: str = "quarantine",
    reason: str = "",
    details: Optional[Dict[str, Any]] = None,
    trace_source: str = "",
) -> Dict[str, Any]:
    """Convenience module helper returning a serialized `security_incident_event` dict."""
    ev = _get_default_collector().build_security_incident_event(
        incident_kind=incident_type,
        component=component,
        target=target or component,
        blocked=True,
        action_taken=mitigation,
        severity=severity,
        extra_attributes={"reason": reason, "trace_source": trace_source, "details": details or {}},
    )
    doc = ev.to_dict()
    doc["component"] = component
    doc["incident_type"] = incident_type
    doc["target"] = target
    doc["mitigation"] = mitigation
    doc["reason"] = reason
    doc["details"] = details or {}
    doc["trace_source"] = trace_source
    doc["timestamp"] = doc["timestamp_iso"]
    doc["unix_ms"] = doc["timestamp_unix_ms"]
    return doc
