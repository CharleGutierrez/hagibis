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
EVENT_AI_INFERENCE = "ai_inference_event"
EVENT_VISUAL_TELEMETRY = "visual_telemetry_event"
EVENT_SWARM_COGNITIVE = "swarm_cognitive_event"
EVENT_WEB_CRAWLER = "web_crawler_event"
VALID_EVENT_TYPES = (
    EVENT_NODE_HEALTH,
    EVENT_CANARY_ROLLBACK,
    EVENT_AUTONOMOUS_HEALING,
    EVENT_OFFICE365_SYNC,
    EVENT_OSS_OFFICE,
    EVENT_ERP_INTEGRATION,
    EVENT_SECURITY_INCIDENT,
    EVENT_AGENT_LIFECYCLE,
    EVENT_AI_INFERENCE,
    EVENT_VISUAL_TELEMETRY,
    EVENT_SWARM_COGNITIVE,
    EVENT_WEB_CRAWLER,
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
    powercap_sysfs_base: Path = Path("/sys/class/powercap")
    hwmon_sysfs_base: Path = Path("/sys/class/hwmon")
    drm_sysfs_base: Path = Path("/sys/class/drm")
    accel_sysfs_base: Path = Path("/sys/class/accel")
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
class AiPowerDrawSample:
    cpu_power_w: float = 0.0
    gpu_power_w: float = 0.0
    npu_power_w: float = 0.0
    total_power_w: float = 0.0
    source: str = "unknown"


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
    ai_ttft_last_ms: float = 0.0
    ai_ttft_p50_ms: float = 0.0
    ai_ttft_p95_ms: float = 0.0
    ai_ttft_p99_ms: float = 0.0
    ai_cpu_power_w: float = 0.0
    ai_gpu_power_w: float = 0.0
    ai_npu_power_w: float = 0.0
    ai_total_power_w: float = 0.0
    ai_power_source: str = "unknown"
    model_cache_hits: int = 0
    model_cache_misses: int = 0
    model_cache_hit_ratio: float = 0.0
    model_cache_swaps: int = 0
    model_active_models: int = 0
    model_resident_mb: float = 0.0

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
            self._gauge("hagibis.ai.ttft.last_ms", "ms", self.ai_ttft_last_ms, ts_ns),
            self._gauge("hagibis.ai.ttft.p50_ms", "ms", self.ai_ttft_p50_ms, ts_ns),
            self._gauge("hagibis.ai.ttft.p95_ms", "ms", self.ai_ttft_p95_ms, ts_ns),
            self._gauge("hagibis.ai.ttft.p99_ms", "ms", self.ai_ttft_p99_ms, ts_ns),
            self._gauge("hagibis.ai.tokens_per_sec", "{token}/s", self.inference_tokens_per_sec, ts_ns),
            self._gauge("hagibis.ai.power.cpu_w", "W", self.ai_cpu_power_w, ts_ns),
            self._gauge("hagibis.ai.power.gpu_w", "W", self.ai_gpu_power_w, ts_ns),
            self._gauge("hagibis.ai.power.npu_w", "W", self.ai_npu_power_w, ts_ns),
            self._gauge("hagibis.ai.power.total_w", "W", self.ai_total_power_w, ts_ns),
            self._gauge("hagibis.ai.model_cache.hit_ratio", "1", self.model_cache_hit_ratio, ts_ns),
            self._gauge("hagibis.ai.model_cache.hits", "{hit}", float(self.model_cache_hits), ts_ns),
            self._gauge("hagibis.ai.model_cache.misses", "{miss}", float(self.model_cache_misses), ts_ns),
            self._gauge("hagibis.ai.model_cache.swaps", "{swap}", float(self.model_cache_swaps), ts_ns),
            self._gauge("hagibis.ai.model_cache.active_models", "{model}", float(self.model_active_models), ts_ns),
            self._gauge("hagibis.ai.model_cache.resident_mb", "MiBy", self.model_resident_mb, ts_ns),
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
        self._inference_ttft_ms: deque[float] = deque(maxlen=1024)
        self._inference_last_ttft_ms: float = 0.0
        self._inference_token_window: deque[Tuple[float, int, float]] = deque(maxlen=1024)
        self._inference_total_tokens: int = 0
        self._model_cache_hits: int = 0
        self._model_cache_misses: int = 0
        self._model_cache_swaps: int = 0
        self._model_active_models: int = 0
        self._model_resident_mb: float = 0.0
        self._power_override_w: Optional[Tuple[float, float, float]] = None
        self._rapl_prev_uj: Dict[str, Tuple[int, float]] = {}

    @staticmethod
    def _percentile_sorted(sorted_vals: List[float], pct: int) -> float:
        if not sorted_vals:
            return 0.0
        idx = (pct * (len(sorted_vals) - 1)) // 100
        return round(float(sorted_vals[idx]), 4)

    def record_inference_latency(self, latency_ms: float, tokens_generated: int = 0) -> None:
        """Records an inference latency observation and generated token count for rolling P50/P95/P99 & throughput."""
        clean_lat = max(0.0, float(latency_ms))
        clean_toks = max(0, int(tokens_generated))
        now = time.monotonic()
        with self._inference_lock:
            self._inference_latencies_ms.append(clean_lat)
            self._inference_token_window.append((now, clean_toks, clean_lat))
            self._inference_total_tokens += clean_toks

    def record_ai_inference_telemetry(
        self,
        *,
        ttft_ms: float,
        total_latency_ms: float,
        tokens_generated: int = 0,
        cache_hit: Optional[bool] = None,
        swap_occurred: bool = False,
        active_models: Optional[int] = None,
        resident_mb: Optional[float] = None,
        cpu_power_w: Optional[float] = None,
        gpu_power_w: Optional[float] = None,
        npu_power_w: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Records real-time AI inference telemetry (TTFT, throughput, model cache efficiency, and power draw)."""
        clean_ttft = max(0.0, float(ttft_ms))
        clean_lat = max(clean_ttft, float(total_latency_ms))
        clean_toks = max(0, int(tokens_generated))
        now = time.monotonic()
        with self._inference_lock:
            self._inference_latencies_ms.append(clean_lat)
            self._inference_ttft_ms.append(clean_ttft)
            self._inference_last_ttft_ms = clean_ttft
            self._inference_token_window.append((now, clean_toks, clean_lat))
            self._inference_total_tokens += clean_toks
            if cache_hit is True:
                self._model_cache_hits += 1
            elif cache_hit is False:
                self._model_cache_misses += 1
            if swap_occurred:
                self._model_cache_swaps += 1
            if active_models is not None:
                self._model_active_models = max(0, int(active_models))
            if resident_mb is not None:
                self._model_resident_mb = max(0.0, float(resident_mb))
            if cpu_power_w is not None or gpu_power_w is not None or npu_power_w is not None:
                prev_c, prev_g, prev_n = self._power_override_w or (0.0, 0.0, 0.0)
                self._power_override_w = (
                    float(prev_c if cpu_power_w is None else cpu_power_w),
                    float(prev_g if gpu_power_w is None else gpu_power_w),
                    float(prev_n if npu_power_w is None else npu_power_w),
                )
        return self.get_inference_throughput_stats()

    def get_inference_throughput_stats(self) -> Dict[str, Any]:
        with self._inference_lock:
            lats = sorted(self._inference_latencies_ms)
            ttfts = sorted(self._inference_ttft_ms)
            last_ttft = self._inference_last_ttft_ms
            window = list(self._inference_token_window)
            total_toks = self._inference_total_tokens
            cache_hits = self._model_cache_hits
            cache_misses = self._model_cache_misses
            cache_swaps = self._model_cache_swaps
            active_models = self._model_active_models
            resident_mb = self._model_resident_mb

        total_lookups = cache_hits + cache_misses
        hit_ratio = round(cache_hits / total_lookups, 4) if total_lookups > 0 else 0.0
        if not lats:
            return {
                "sample_count": 0,
                "p50_ms": 0.0,
                "p95_ms": 0.0,
                "p99_ms": 0.0,
                "ttft_last_ms": 0.0,
                "ttft_p50_ms": 0.0,
                "ttft_p95_ms": 0.0,
                "ttft_p99_ms": 0.0,
                "tokens_per_sec": 0.0,
                "total_tokens": total_toks,
                "model_cache_hits": cache_hits,
                "model_cache_misses": cache_misses,
                "model_cache_hit_ratio": hit_ratio,
                "model_cache_swaps": cache_swaps,
                "model_active_models": active_models,
                "model_resident_mb": round(resident_mb, 2),
            }

        win_toks = sum(item[1] for item in window)
        win_lat_s = sum(item[2] for item in window) / 1000.0
        if len(window) >= 2 and (window[-1][0] - window[0][0]) > 1e-3:
            wall_s = window[-1][0] - window[0][0]
            tps = win_toks / max(wall_s, win_lat_s, 1e-6)
        else:
            tps = (win_toks / win_lat_s) if win_lat_s > 1e-6 else 0.0
        return {
            "sample_count": len(lats),
            "p50_ms": self._percentile_sorted(lats, 50),
            "p95_ms": self._percentile_sorted(lats, 95),
            "p99_ms": self._percentile_sorted(lats, 99),
            "ttft_last_ms": round(last_ttft, 4),
            "ttft_p50_ms": self._percentile_sorted(ttfts, 50),
            "ttft_p95_ms": self._percentile_sorted(ttfts, 95),
            "ttft_p99_ms": self._percentile_sorted(ttfts, 99),
            "tokens_per_sec": round(tps, 2),
            "total_tokens": total_toks,
            "model_cache_hits": cache_hits,
            "model_cache_misses": cache_misses,
            "model_cache_hit_ratio": hit_ratio,
            "model_cache_swaps": cache_swaps,
            "model_active_models": active_models,
            "model_resident_mb": round(resident_mb, 2),
        }

    def read_power_draw_watts(
        self,
        *,
        cpu_avg_freq_mhz: float = 0.0,
        load_1m: float = 0.0,
        cpu_count: int = 1,
    ) -> AiPowerDrawSample:
        """Reads CPU/GPU/NPU power draw (W) from Linux RAPL, hwmon, or hardware overrides."""
        with self._inference_lock:
            override = self._power_override_w
        if override is not None:
            c_w, g_w, n_w = override
            return AiPowerDrawSample(
                cpu_power_w=round(c_w, 3),
                gpu_power_w=round(g_w, 3),
                npu_power_w=round(n_w, 3),
                total_power_w=round(c_w + g_w + n_w, 3),
                source="recorded_override",
            )

        cpu_w = 0.0
        gpu_w = 0.0
        npu_w = 0.0
        source = "estimated_tdp"

        # 1. Check hwmon / power*_input|power*_average sensors (microwatts -> watts)
        for sensor_root, kind in (
            (self.config.hwmon_sysfs_base, "hwmon"),
            (self.config.drm_sysfs_base, "gpu"),
            (self.config.accel_sysfs_base, "npu"),
        ):
            if not sensor_root.is_dir():
                continue
            for p_file in sorted(sensor_root.glob("**/power*_input")) + sorted(
                sensor_root.glob("**/power*_average")
            ):
                try:
                    uw = float(p_file.read_text(encoding="utf-8").strip())
                    watts = uw / 1_000_000.0 if uw > 1000.0 else uw
                    name_hint = ""
                    name_path = p_file.parent / "name"
                    if name_path.is_file():
                        name_hint = name_path.read_text(encoding="utf-8").strip().lower()
                    if kind == "gpu" or any(k in name_hint for k in ("amdgpu", "nvidia", "i915", "xe", "gpu")):
                        gpu_w += watts
                    elif kind == "npu" or any(k in name_hint for k in ("npu", "ivpu", "intel_vpu")):
                        npu_w += watts
                    elif cpu_w == 0.0:
                        cpu_w += watts
                    source = "hwmon_sysfs"
                except (OSError, ValueError):
                    continue

        # 2. Check Intel RAPL energy_uj deltas (/sys/class/powercap/intel-rapl*)
        if cpu_w == 0.0 and self.config.powercap_sysfs_base.is_dir():
            now_mono = time.monotonic()
            for zone in sorted(self.config.powercap_sysfs_base.glob("intel-rapl*")):
                energy_file = zone / "energy_uj"
                name_file = zone / "name"
                if not energy_file.is_file():
                    continue
                try:
                    cur_uj = int(energy_file.read_text(encoding="utf-8").strip())
                    zone_name = name_file.read_text(encoding="utf-8").strip().lower() if name_file.is_file() else zone.name
                except (OSError, ValueError):
                    continue
                key = str(zone)
                prev = self._rapl_prev_uj.get(key)
                self._rapl_prev_uj[key] = (cur_uj, now_mono)
                if prev is not None and now_mono > prev[1] and cur_uj >= prev[0]:
                    watts = (cur_uj - prev[0]) / 1_000_000.0 / (now_mono - prev[1])
                    if "uncore" in zone_name or "gpu" in zone_name:
                        gpu_w = max(gpu_w, watts)
                    else:
                        cpu_w += watts
                    source = "rapl_sysfs"

        # 3. Bounded CPU frequency/load fallback when RAPL is root-restricted
        if cpu_w == 0.0:
            freq_scale = (cpu_avg_freq_mhz / 2400.0) if cpu_avg_freq_mhz > 0 else 0.75
            util_scale = min(1.0, max(0.15, load_1m / max(1, cpu_count)))
            cpu_w = 5.0 + 18.0 * freq_scale * util_scale
            if source == "estimated_tdp":
                npu_w = npu_w or 0.0

        total_w = cpu_w + gpu_w + npu_w
        return AiPowerDrawSample(
            cpu_power_w=round(cpu_w, 3),
            gpu_power_w=round(gpu_w, 3),
            npu_power_w=round(npu_w, 3),
            total_power_w=round(total_w, 3),
            source=source,
        )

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
        pwr = self.read_power_draw_watts(
            cpu_avg_freq_mhz=avg_freq,
            load_1m=load_1m,
            cpu_count=cpu_count,
        )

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
            ai_ttft_last_ms=inf_stats["ttft_last_ms"],
            ai_ttft_p50_ms=inf_stats["ttft_p50_ms"],
            ai_ttft_p95_ms=inf_stats["ttft_p95_ms"],
            ai_ttft_p99_ms=inf_stats["ttft_p99_ms"],
            ai_cpu_power_w=pwr.cpu_power_w,
            ai_gpu_power_w=pwr.gpu_power_w,
            ai_npu_power_w=pwr.npu_power_w,
            ai_total_power_w=pwr.total_power_w,
            ai_power_source=pwr.source,
            model_cache_hits=inf_stats["model_cache_hits"],
            model_cache_misses=inf_stats["model_cache_misses"],
            model_cache_hit_ratio=inf_stats["model_cache_hit_ratio"],
            model_cache_swaps=inf_stats["model_cache_swaps"],
            model_active_models=inf_stats["model_active_models"],
            model_resident_mb=inf_stats["model_resident_mb"],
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
            "ai_ttft_p50_ms": hw.ai_ttft_p50_ms,
            "ai_ttft_p99_ms": hw.ai_ttft_p99_ms,
            "ai_total_power_w": hw.ai_total_power_w,
            "model_cache_hit_ratio": hw.model_cache_hit_ratio,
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

    def build_ai_inference_event(
        self,
        *,
        model_id: str,
        backend: str,
        ttft_ms: float,
        total_latency_ms: float,
        tokens_generated: int,
        cache_hit: bool = True,
        swap_occurred: bool = False,
        active_models: int = 1,
        resident_mb: float = 0.0,
        cpu_power_w: Optional[float] = None,
        gpu_power_w: Optional[float] = None,
        npu_power_w: Optional[float] = None,
        traceparent: Optional[str] = None,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> OtelSinkEvent:
        """Records live AI token/power/cache metrics and emits an OTel-compliant `ai_inference_event`."""
        stats = self.record_ai_inference_telemetry(
            ttft_ms=ttft_ms,
            total_latency_ms=total_latency_ms,
            tokens_generated=tokens_generated,
            cache_hit=cache_hit,
            swap_occurred=swap_occurred,
            active_models=active_models,
            resident_mb=resident_mb,
            cpu_power_w=cpu_power_w,
            gpu_power_w=gpu_power_w,
            npu_power_w=npu_power_w,
        )
        hw = self.collect_hardware_sample(include_hgbd=False)
        iso, now_ms, now_ns = _utc_now_parts()
        trace_id = _new_trace_id()
        span_id = _new_span_id()
        resolved_traceparent = traceparent or f"00-{trace_id}-{span_id}-01"

        tps_single = (
            round((tokens_generated / max(total_latency_ms / 1000.0, 1e-6)), 2)
            if tokens_generated > 0
            else 0.0
        )
        attrs: Dict[str, Any] = {
            "ai.model_id": str(model_id),
            "ai.backend": str(backend),
            "ai.ttft_ms": round(float(ttft_ms), 4),
            "ai.total_latency_ms": round(float(total_latency_ms), 4),
            "ai.tokens_generated": int(tokens_generated),
            "ai.tokens_per_sec": tps_single,
            "ai.rolling_tokens_per_sec": stats["tokens_per_sec"],
            "ai.ttft_p99_ms": stats["ttft_p99_ms"],
            "ai.cache_hit": bool(cache_hit),
            "ai.cache_hit_ratio": stats["model_cache_hit_ratio"],
            "ai.swap_occurred": bool(swap_occurred),
            "ai.active_models": hw.model_active_models,
            "ai.resident_mb": hw.model_resident_mb,
            "ai.power_cpu_w": hw.ai_cpu_power_w,
            "ai.power_gpu_w": hw.ai_gpu_power_w,
            "ai.power_npu_w": hw.ai_npu_power_w,
            "ai.power_total_w": hw.ai_total_power_w,
        }
        if extra_attributes:
            attrs.update(extra_attributes)

        severity = "WARN" if ttft_ms >= 250.0 or hw.is_thermal_throttled else "INFO"
        return OtelSinkEvent(
            event_id=str(uuid.uuid4()),
            event_type=EVENT_AI_INFERENCE,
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
                f"AI inference [{model_id}@{backend}] ttft={ttft_ms:.2f}ms "
                f"tps={tps_single:.1f} cache_hit={cache_hit} power={hw.ai_total_power_w:.2f}W"
            ),
            hardware_sample=hw,
            attributes=attrs,
        )

    def build_ide_telemetry_ingest_payload(
        self,
        *,
        sample: Optional[HardwareTelemetrySample] = None,
        include_hgbd: bool = True,
        ebpf_status: Optional[Dict[str, Any]] = None,
        deleted_mojo_libs_count: Optional[int] = None,
        recommended_concurrency: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Builds a unified HW + OTLP + eBPF telemetry ingest packet for VisualIdeServer."""
        hw = sample if sample is not None else self.collect_hardware_sample(include_hgbd=include_hgbd)
        resolved_ebpf = ebpf_status
        if resolved_ebpf is None:
            try:
                from integrations.security_sandbox_guard import get_kernel_ebpf_sandbox_status

                resolved_ebpf = get_kernel_ebpf_sandbox_status()
            except Exception:
                resolved_ebpf = {"bpf_elf_valid": False, "bpf_lsm_active": False}

        deleted_cnt = deleted_mojo_libs_count
        if deleted_cnt is None:
            deleted_cnt = 0
            try:
                maps_text = Path("/proc/self/maps").read_text(encoding="utf-8", errors="ignore")
                for line in maps_text.splitlines():
                    if "libhgb_mojo" in line and "(deleted)" in line:
                        deleted_cnt += 1
            except OSError:
                pass

        if recommended_concurrency is None:
            pressure = max(
                hw.psi_memory.some_avg10 / 100.0,
                hw.mem_used_pct / 100.0 * 0.65,
                1.0 if hw.is_thermal_throttled else 0.0,
            )
            eff_conc = max(1, min(8, int(round(8 * (1.0 - min(0.85, pressure))))))
        else:
            eff_conc = max(1, int(recommended_concurrency))

        node_ev = self.build_node_health_event(sample=hw)
        return {
            "source": "otel_hardware_collector",
            "node_id": self.config.node_id,
            "tenant_id": self.config.tenant_id,
            "timestamp_unix_ms": hw.timestamp_unix_ms,
            "hardware_sample": hw.to_dict(),
            "hardware_pressure": {
                "psi_mem_some_avg10": hw.psi_memory.some_avg10,
                "psi_mem_full_avg10": hw.psi_memory.full_avg10,
                "psi_cpu_some_avg10": hw.psi_cpu.some_avg10,
                "cpu_frequencies_mhz": [int(round(f)) for f in hw.cpu_frequencies_mhz],
                "mem_used_pct": hw.mem_used_pct,
                "cpu_pkg_temp_c": hw.cpu_pkg_temp_c,
                "active_governor": hw.active_governor,
                "is_thermal_throttled": hw.is_thermal_throttled,
                "is_memory_pressured": hw.is_memory_pressured,
                "recommended_concurrency": eff_conc,
                "deleted_mojo_libs_count": deleted_cnt,
            },
            "ebpf_status": resolved_ebpf,
            "otlp_resource_metrics": hw.to_otlp_resource_metrics(),
            "otlp_resource_spans": node_ev.to_otlp_resource_spans(),
        }

    def push_sample_to_ide(
        self,
        ide_base_url: str = "",
        *,
        include_hgbd: bool = True,
        push_otlp_traces: bool = True,
        bearer_token: Optional[str] = None,
        timeout_secs: Optional[float] = None,
        sample: Optional[HardwareTelemetrySample] = None,
        ebpf_status: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Pushes live HW + OTLP + eBPF telemetry directly into the Hagibis Visual IDE."""
        resolved_base = (ide_base_url or os.environ.get("HGB_IDE_URL") or "http://127.0.0.1:4173").strip()
        clean_url = resolved_base.rstrip("/")
        try:
            from integrations.security_sandbox_guard import validate_outbound_url

            validate_outbound_url(clean_url, allow_private_loopback=True)
        except ImportError:
            parsed_chk = urlparse(clean_url)
            if parsed_chk.scheme not in ("http", "https") or not parsed_chk.hostname:
                raise ValueError(f"Invalid IDE URL: {ide_base_url!r}")

        parsed = urlparse(clean_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        base_path = parsed.path.rstrip("/")
        eff_timeout = float(timeout_secs if timeout_secs is not None else self.config.hgbd_timeout_secs)

        payload = self.build_ide_telemetry_ingest_payload(
            sample=sample,
            include_hgbd=include_hgbd,
            ebpf_status=ebpf_status,
        )
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        token = (bearer_token or os.environ.get("HGB_AUTH_TOKEN", "")).strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"

        def _post_json(path_suffix: str, doc: Dict[str, Any]) -> Tuple[int, Dict[str, Any]]:
            conn = (
                http.client.HTTPSConnection(host, port, timeout=eff_timeout)
                if parsed.scheme == "https"
                else http.client.HTTPConnection(host, port, timeout=eff_timeout)
            )
            try:
                body = json.dumps(doc).encode("utf-8")
                conn.request("POST", f"{base_path}{path_suffix}", body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read().decode("utf-8", errors="replace")
                try:
                    parsed_resp = json.loads(raw) if raw.strip() else {}
                except json.JSONDecodeError:
                    parsed_resp = {"raw": raw[:512]}
                return int(resp.status), parsed_resp if isinstance(parsed_resp, dict) else {"value": parsed_resp}
            finally:
                conn.close()

        try:
            ingest_status, ingest_resp = _post_json("/api/ide/telemetry_ingest", payload)
            traces_status: Optional[int] = None
            if push_otlp_traces:
                traces_status, _ = _post_json("/v1/traces", payload["otlp_resource_spans"])
            return {
                "ok": 200 <= ingest_status < 400,
                "ide_url": clean_url,
                "ingest_status": ingest_status,
                "traces_status": traces_status,
                "sample_ts_ms": payload["timestamp_unix_ms"],
                "hardware_pressure": payload["hardware_pressure"],
                "response": ingest_resp,
            }
        except OSError as exc:
            return {
                "ok": False,
                "ide_url": clean_url,
                "ingest_status": 0,
                "traces_status": None,
                "sample_ts_ms": payload["timestamp_unix_ms"],
                "hardware_pressure": payload["hardware_pressure"],
                "error": str(exc),
            }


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


def build_visual_telemetry_event(
    *,
    image_bytes: bytes,
    source: str = "openclaw_headless",
    mime_type: str = "image/png",
    width: int = 1280,
    height: int = 720,
    ui_error_detected: bool = False,
    detected_error_labels: Optional[List[str]] = None,
    summary: Optional[str] = None,
    include_thumbnail_b64: bool = False,
    max_thumbnail_bytes: int = 65_536,
    traceparent: Optional[str] = None,
    collector: Optional[OtelHardwareCollector] = None,
) -> OtelSinkEvent:
    """Ingests a UI screenshot/visual error state alongside live hardware telemetry into an OTel event."""
    import base64
    import hashlib

    coll = collector or _get_default_collector()
    hw = coll.collect_hardware_sample(include_hgbd=False)
    iso, now_ms, now_ns = _utc_now_parts()
    digest = hashlib.sha256(image_bytes).hexdigest()
    frame_id = f"vis-{digest[:12]}"
    thumb: Optional[str] = None
    if include_thumbnail_b64 and len(image_bytes) <= max_thumbnail_bytes:
        thumb = base64.b64encode(image_bytes).decode("ascii")
    dominant_luma = round(sum(image_bytes[:256]) / max(1, len(image_bytes[:256])) / 255.0, 4)

    frame = VisualTelemetryFrame(
        frame_id=frame_id,
        source=source,
        mime_type=mime_type,
        width=max(1, int(width)),
        height=max(1, int(height)),
        sha256=digest,
        byte_size=len(image_bytes),
        ui_error_detected=bool(ui_error_detected),
        detected_error_labels=list(detected_error_labels or []),
        dominant_luma=dominant_luma,
        thumbnail_b64=thumb,
    )
    trace_id = _new_trace_id()
    span_id = _new_span_id()
    eff_tp = traceparent or f"00-{trace_id}-{span_id}-01"
    severity = "WARN" if ui_error_detected else "INFO"
    eff_summary = summary or (
        f"Visual telemetry frame {frame_id} from {source} "
        f"({frame.width}x{frame.height}, ui_error={ui_error_detected})"
    )
    return OtelSinkEvent(
        event_id=f"evt-{uuid.uuid4().hex[:12]}",
        event_type=EVENT_VISUAL_TELEMETRY,
        tenant_id=coll.config.tenant_id,
        node_id=coll.config.node_id,
        severity=severity,
        timestamp_iso=iso,
        timestamp_unix_ms=now_ms,
        timestamp_unix_nano=now_ns,
        trace_id=trace_id,
        span_id=span_id,
        traceparent=eff_tp,
        summary=eff_summary,
        hardware_sample=hw,
        attributes={
            "visual.frame_id": frame.frame_id,
            "visual.source": frame.source,
            "visual.mime_type": frame.mime_type,
            "visual.width": frame.width,
            "visual.height": frame.height,
            "visual.sha256": frame.sha256,
            "visual.byte_size": frame.byte_size,
            "visual.ui_error_detected": frame.ui_error_detected,
            "visual.detected_error_labels": ",".join(frame.detected_error_labels),
            "visual.dominant_luma": frame.dominant_luma,
            **({"visual.thumbnail_b64": frame.thumbnail_b64} if frame.thumbnail_b64 else {}),
        },
    )


def build_swarm_cognitive_event(
    *,
    goal: str,
    active_peers: int,
    token_budget: int,
    max_freq_hz: float,
    throttled: bool,
    reflections_triggered: int = 0,
    tasks_count: int = 0,
    collector: Optional[OtelHardwareCollector] = None,
) -> OtelSinkEvent:
    """Emits Hermes multi-agent swarm cognitive telemetry into the OTel sink pipeline."""
    coll = collector or _get_default_collector()
    hw = coll.collect_hardware_sample(include_hgbd=False)
    iso, now_ms, now_ns = _utc_now_parts()
    trace_id, span_id = _new_trace_id(), _new_span_id()
    return OtelSinkEvent(
        event_id=f"swm-{uuid.uuid4().hex[:12]}",
        event_type=EVENT_SWARM_COGNITIVE,
        tenant_id=coll.config.tenant_id,
        node_id=coll.config.node_id,
        severity="WARN" if throttled else "INFO",
        timestamp_iso=iso,
        timestamp_unix_ms=now_ms,
        timestamp_unix_nano=now_ns,
        trace_id=trace_id,
        span_id=span_id,
        traceparent=f"00-{trace_id}-{span_id}-01",
        summary=f"Swarm cognitive cycle: peers={active_peers}, tasks={tasks_count}, budget={token_budget}, throttled={throttled}",
        hardware_sample=hw,
        attributes={
            "swarm.goal_preview": goal[:128],
            "swarm.active_peers": int(active_peers),
            "swarm.token_budget": int(token_budget),
            "swarm.max_freq_hz": round(float(max_freq_hz), 3),
            "swarm.throttled": bool(throttled),
            "swarm.reflections_triggered": int(reflections_triggered),
            "swarm.tasks_count": int(tasks_count),
        },
    )


def build_web_crawler_event(
    *,
    url: str,
    elements_count: int,
    healed_count: int,
    flatbuf_verified: bool,
    blocked_by_challenge: bool = False,
    elapsed_ms: float = 0.0,
    collector: Optional[OtelHardwareCollector] = None,
) -> OtelSinkEvent:
    """Emits OpenClaw web-crawler scraping & DOM healing telemetry into the OTel sink."""
    coll = collector or _get_default_collector()
    hw = coll.collect_hardware_sample(include_hgbd=False)
    iso, now_ms, now_ns = _utc_now_parts()
    trace_id, span_id = _new_trace_id(), _new_span_id()
    return OtelSinkEvent(
        event_id=f"web-{uuid.uuid4().hex[:12]}",
        event_type=EVENT_WEB_CRAWLER,
        tenant_id=coll.config.tenant_id,
        node_id=coll.config.node_id,
        severity="WARN" if blocked_by_challenge else "INFO",
        timestamp_iso=iso,
        timestamp_unix_ms=now_ms,
        timestamp_unix_nano=now_ns,
        trace_id=trace_id,
        span_id=span_id,
        traceparent=f"00-{trace_id}-{span_id}-01",
        summary=f"Web-agent crawl: elements={elements_count}, healed={healed_count}, mojo_fb={flatbuf_verified}",
        hardware_sample=hw,
        attributes={
            "web.url": url[:256],
            "web.elements_count": int(elements_count),
            "web.healed_selectors_count": int(healed_count),
            "web.flatbuf_verified_by_mojo": bool(flatbuf_verified),
            "web.blocked_by_challenge": bool(blocked_by_challenge),
            "web.elapsed_ms": round(float(elapsed_ms), 3),
        },
    )


class AsyncWriteBackCache:
    """Asynchronous local NVMe/RAMFS write-back cache preventing USB/Lexar I/O starvation.

    Accepts high-frequency telemetry JSONL records into a local fast staging directory
    and periodically flushes them asynchronously with BLAKE2b integrity metadata to the
    target external volume without stalling producers.
    """

    def __init__(
        self,
        *,
        local_stage_dir: Path | str,
        external_target_path: Optional[Path | str] = None,
        sync_interval_s: float = 30.0,
        max_stage_bytes: int = 33_554_432,
    ) -> None:
        self.local_stage_dir = Path(local_stage_dir)
        self.local_stage_dir.mkdir(parents=True, exist_ok=True)
        self.stage_file = self.local_stage_dir / "telemetry_writeback.jsonl"
        self.external_target_path = Path(external_target_path) if external_target_path else None
        self.sync_interval_s = max(0.05, float(sync_interval_s))
        self.max_stage_bytes = max(4096, int(max_stage_bytes))
        self._lock = threading.Lock()
        self._staged_count = 0
        self._flushed_count = 0
        self._last_sync_error: Optional[str] = None
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def stage_record(self, record: Dict[str, Any]) -> bool:
        import hashlib

        body = json.dumps(record, sort_keys=True, default=str)
        digest = hashlib.blake2b(body.encode("utf-8"), digest_size=16).hexdigest()
        line = json.dumps({"blake2b_16": digest, "record": record}, sort_keys=True, default=str) + "\n"
        encoded = line.encode("utf-8")
        with self._lock:
            cur_sz = self.stage_file.stat().st_size if self.stage_file.exists() else 0
            if cur_sz + len(encoded) > self.max_stage_bytes:
                return False
            with self.stage_file.open("a", encoding="utf-8", buffering=65536) as fh:
                fh.write(line)
            self._staged_count += 1
            return True

    def sync_to_external(self) -> int:
        if self.external_target_path is None:
            return 0
        with self._lock:
            if not self.stage_file.exists():
                return 0
            pending = self.stage_file.read_text(encoding="utf-8")
            lines = [ln for ln in pending.splitlines() if ln.strip()]
            if not lines:
                return 0
            try:
                self.external_target_path.parent.mkdir(parents=True, exist_ok=True)
                with self.external_target_path.open("a", encoding="utf-8", buffering=65536) as fh:
                    fh.write("\n".join(lines) + "\n")
                    fh.flush()
                self.stage_file.unlink(missing_ok=True)
                self._flushed_count += len(lines)
                self._last_sync_error = None
                return len(lines)
            except OSError as exc:
                self._last_sync_error = str(exc)
                return 0

    def start_background_sync(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()

        def _loop() -> None:
            while not self._stop.wait(timeout=self.sync_interval_s):
                self.sync_to_external()

        self._thread = threading.Thread(target=_loop, name="hgb-wb-sync", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "staged_count": self._staged_count,
                "flushed_count": self._flushed_count,
                "stage_bytes": self.stage_file.stat().st_size if self.stage_file.exists() else 0,
                "last_sync_error": self._last_sync_error,
            }


@dataclass
class VisualTelemetryFrame:
    """Multi-modal UI screenshot & visual error-state telemetry attachment."""

    frame_id: str
    source: str
    mime_type: str
    width: int
    height: int
    sha256: str
    byte_size: int
    ui_error_detected: bool = False
    detected_error_labels: List[str] = field(default_factory=list)
    dominant_luma: float = 0.0
    thumbnail_b64: Optional[str] = None


class AdaptiveTelemetrySampler:
    """Dynamically modulates telemetry sampling cadence to cut CPU/I/O overhead during heavy NPU workloads.

    - Under heavy sustained NPU/compute load (high power/load, nominal thermals/memory), scales up
      the interval smoothly to avoid observer overhead.
    - Under thermal throttling or memory PSI spikes, tightens cadence up to `min_interval_ms` so
      governor safety loops react immediately.
    """

    def __init__(
        self,
        *,
        base_interval_ms: int = 1500,
        min_interval_ms: int = 500,
        max_interval_ms: int = 10_000,
        heavy_npu_power_w: float = 6.0,
        thermal_alert_c: float = 78.0,
        psi_alert_avg10: float = 10.0,
    ) -> None:
        self.base_interval_ms = max(50, int(base_interval_ms))
        self.min_interval_ms = max(50, min(self.base_interval_ms, int(min_interval_ms)))
        self.max_interval_ms = max(self.base_interval_ms, int(max_interval_ms))
        self.heavy_npu_power_w = float(heavy_npu_power_w)
        self.thermal_alert_c = float(thermal_alert_c)
        self.psi_alert_avg10 = float(psi_alert_avg10)
        self.current_interval_ms = self.base_interval_ms

    def compute_next_interval_ms(self, sample: HardwareTelemetrySample) -> int:
        critical = (
            sample.is_thermal_throttled
            or sample.is_memory_pressured
            or (sample.thermal_available and sample.max_temp_c >= self.thermal_alert_c)
            or sample.psi_memory.some_avg10 >= self.psi_alert_avg10
        )
        if critical:
            self.current_interval_ms = max(
                self.min_interval_ms,
                int(self.current_interval_ms * 0.6),
            )
            return self.current_interval_ms

        norm_load = sample.load_1m / max(1.0, float(sample.cpu_count))
        heavy_npu = sample.ai_npu_power_w >= self.heavy_npu_power_w
        if heavy_npu or norm_load >= 0.85:
            # Reduce telemetry CPU/I/O overhead during sustained NPU or saturated CPU bursts.
            self.current_interval_ms = min(
                self.max_interval_ms,
                int(max(self.base_interval_ms, self.current_interval_ms * 1.5)),
            )
        elif norm_load <= 0.35:
            # Gradually relax back toward base interval when system settles.
            self.current_interval_ms = int(0.7 * self.current_interval_ms + 0.3 * self.base_interval_ms)
            self.current_interval_ms = max(self.min_interval_ms, min(self.max_interval_ms, self.current_interval_ms))
        return self.current_interval_ms


class BoundedTelemetryRingBuffer:
    """Lock-free style bounded ring buffer (`collections.deque`) for low-overhead batched OTel export."""

    def __init__(self, capacity: int = 2048) -> None:
        self.capacity = max(16, int(capacity))
        self._buf: deque[Any] = deque(maxlen=self.capacity)
        self._pushed = 0
        self._dropped = 0
        self._drained = 0

    def push_nowait(self, item: Any) -> bool:
        was_full = len(self._buf) >= self.capacity
        self._buf.append(item)
        self._pushed += 1
        if was_full:
            self._dropped += 1
            return False
        return True

    def drain_batch(self, max_items: int = 64) -> List[Any]:
        batch: List[Any] = []
        limit = max(1, int(max_items))
        for _ in range(limit):
            try:
                batch.append(self._buf.popleft())
            except IndexError:
                break
        self._drained += len(batch)
        return batch

    def __len__(self) -> int:
        return len(self._buf)

    def stats(self) -> Dict[str, int]:
        return {
            "capacity": self.capacity,
            "depth": len(self._buf),
            "pushed": self._pushed,
            "dropped": self._dropped,
            "drained": self._drained,
        }


_TRING_MAGIC = b"HGBTRNG1"
_TRING_HEADER_BYTES = 64


class MmapTelemetryRingStager:
    """Memory-mapped local ring buffer decoupling telemetry staging from USB/external I/O.

    Uses a 64-byte header (`magic`, `write_head`, `read_head`, `capacity`, `dropped`)
    backed by local RAMFS/NVMe so high-frequency governor loops never block on slow storage.
    """

    def __init__(self, ring_path: Optional[Path] = None, capacity_bytes: int = 262_144) -> None:
        import mmap as _mmap
        import struct as _struct

        self._struct = _struct
        self._mmap_mod = _mmap
        if ring_path is None:
            from integrations.storage_paths import resolve_storage_paths

            paths = resolve_storage_paths(create_local_dirs=True)
            ring_path = paths.runtime_ring_dir / f"telemetry_stage_{os.getpid()}.mmap"
        self.ring_path = Path(ring_path)
        self.ring_path.parent.mkdir(parents=True, exist_ok=True)
        self.capacity = max(4096, int(capacity_bytes))
        total = _TRING_HEADER_BYTES + self.capacity
        self._fh = open(self.ring_path, "a+b")
        self._fh.seek(0, 2)
        if self._fh.tell() < total:
            self._fh.truncate(total)
        self._mm = _mmap.mmap(self._fh.fileno(), total)
        self._lock = threading.Lock()
        if self._mm[:8] != _TRING_MAGIC:
            hdr = _struct.pack("<8sQQQQ", _TRING_MAGIC, 0, 0, self.capacity, 0)
            self._mm[: len(hdr)] = hdr

    def _read_header(self) -> Tuple[int, int, int, int]:
        _, w, r, cap, dropped = self._struct.unpack("<8sQQQQ", self._mm[:40])
        return int(w), int(r), int(cap), int(dropped)

    def stage(self, record: Dict[str, Any]) -> bool:
        payload = json.dumps(record, separators=(",", ":"), sort_keys=True, default=str).encode("utf-8")
        frame = self._struct.pack("<I", len(payload)) + payload
        if len(frame) > self.capacity:
            return False
        with self._lock:
            w, r, cap, dropped = self._read_header()
            if (w - r) + len(frame) > cap:
                self._struct.pack_into("<Q", self._mm, 32, dropped + 1)
                return False
            start = w % cap
            first = min(len(frame), cap - start)
            self._mm[_TRING_HEADER_BYTES + start : _TRING_HEADER_BYTES + start + first] = frame[:first]
            if first < len(frame):
                rem = len(frame) - first
                self._mm[_TRING_HEADER_BYTES : _TRING_HEADER_BYTES + rem] = frame[first:]
            self._struct.pack_into("<Q", self._mm, 8, w + len(frame))
            return True

    def drain(self, max_records: int = 128) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        limit = max(1, int(max_records))
        with self._lock:
            w, r, cap, _ = self._read_header()
            while len(out) < limit and (w - r) >= 4:
                pos = r % cap
                first = min(4, cap - pos)
                hdr = self._mm[_TRING_HEADER_BYTES + pos : _TRING_HEADER_BYTES + pos + first]
                if first < 4:
                    hdr += self._mm[_TRING_HEADER_BYTES : _TRING_HEADER_BYTES + (4 - first)]
                msg_len = self._struct.unpack("<I", hdr)[0]
                if msg_len == 0 or (w - r) < 4 + msg_len:
                    break
                ppos = (r + 4) % cap
                pfirst = min(msg_len, cap - ppos)
                raw = self._mm[_TRING_HEADER_BYTES + ppos : _TRING_HEADER_BYTES + ppos + pfirst]
                if pfirst < msg_len:
                    raw += self._mm[_TRING_HEADER_BYTES : _TRING_HEADER_BYTES + (msg_len - pfirst)]
                r += 4 + msg_len
                self._struct.pack_into("<Q", self._mm, 16, r)
                try:
                    out.append(json.loads(raw.decode("utf-8")))
                except Exception:
                    continue
        return out

    def stats(self) -> Dict[str, int]:
        with self._lock:
            w, r, cap, dropped = self._read_header()
            return {"capacity_bytes": cap, "unread_bytes": max(0, w - r), "dropped": dropped}

    def close(self) -> None:
        with self._lock:
            if getattr(self, "_mm", None) is not None:
                self._mm.close()
                self._mm = None  # type: ignore[assignment]
            if getattr(self, "_fh", None) is not None:
                self._fh.close()
                self._fh = None  # type: ignore[assignment]


class AsyncBatchedTelemetrySink:
    """Asynchronous batched writer decoupling high-frequency producers from JSONL/OTel sinks."""

    def __init__(
        self,
        sink_path: Path,
        *,
        ring_capacity: int = 4096,
        batch_size: int = 64,
        flush_interval_s: float = 0.25,
        mmap_stager: Optional[MmapTelemetryRingStager] = None,
    ) -> None:
        self.sink_path = Path(sink_path)
        self.ring = BoundedTelemetryRingBuffer(capacity=ring_capacity)
        self.batch_size = max(1, int(batch_size))
        self.flush_interval_s = max(0.02, float(flush_interval_s))
        self.mmap_stager = mmap_stager
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._flushed = 0
        self._errors = 0
        self._lock = threading.Lock()

    def submit_nowait(self, record: Dict[str, Any]) -> bool:
        ok = self.ring.push_nowait(record)
        if not ok and self.mmap_stager is not None:
            return self.mmap_stager.stage(record)
        return ok

    def flush_once(self) -> int:
        batch = self.ring.drain_batch(max_items=self.batch_size)
        if self.mmap_stager is not None and len(batch) < self.batch_size:
            batch.extend(self.mmap_stager.drain(max_records=self.batch_size - len(batch)))
        if not batch:
            return 0
        lines = "".join(
            json.dumps(item, separators=(",", ":"), sort_keys=True, default=str) + "\n"
            for item in batch
        )
        try:
            self.sink_path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.sink_path, "a", encoding="utf-8") as fh:
                fh.write(lines)
                fh.flush()
            with self._lock:
                self._flushed += len(batch)
            return len(batch)
        except OSError:
            with self._lock:
                self._errors += 1
            return 0

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()

        def _worker() -> None:
            while not self._stop.is_set():
                self.flush_once()
                self._stop.wait(self.flush_interval_s)
            self.flush_once()

        self._thread = threading.Thread(target=_worker, name="hgb-otel-batch", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=3.0)
        self.flush_once()

    def stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "flushed": self._flushed,
                "errors": self._errors,
                "ring": self.ring.stats(),
                "mmap": self.mmap_stager.stats() if self.mmap_stager is not None else None,
            }


class LockFreeMetricsRing:
    """Single-producer fixed-slot metrics ring eliminating jitter under thermal/power bursts.

    Stores `(ts_ns, temp_c, power_w, mem_psi_pct, load_norm)` tuples in a pre-allocated
    power-of-two array and flags overshoot when consecutive samples exceed thresholds.
    """

    def __init__(
        self,
        capacity: int = 1024,
        *,
        thermal_limit_c: float = 78.0,
        power_limit_w: float = 15.0,
        psi_limit_pct: float = 10.0,
    ) -> None:
        # Round up to next power of two for branchless bitmask indexing.
        cap = 16
        target = max(16, int(capacity))
        while cap < target:
            cap <<= 1
        self.capacity = cap
        self._mask = cap - 1
        self._slots: List[Optional[Tuple[int, float, float, float, float]]] = [None] * cap
        self._seq = 0
        self._read_seq = 0
        self.thermal_limit_c = float(thermal_limit_c)
        self.power_limit_w = float(power_limit_w)
        self.psi_limit_pct = float(psi_limit_pct)
        self.burst_overshoots = 0

    def push_metric(
        self,
        temp_c: float,
        power_w: float,
        mem_psi_pct: float,
        load_norm: float,
        *,
        ts_ns: Optional[int] = None,
    ) -> bool:
        t = time.time_ns() if ts_ns is None else int(ts_ns)
        seq = self._seq
        self._slots[seq & self._mask] = (t, float(temp_c), float(power_w), float(mem_psi_pct), float(load_norm))
        self._seq = seq + 1
        overshoot = (
            temp_c >= self.thermal_limit_c
            or power_w >= self.power_limit_w
            or mem_psi_pct >= self.psi_limit_pct
        )
        if overshoot:
            self.burst_overshoots += 1
        return overshoot

    def drain_metrics(self, max_items: int = 128) -> List[Tuple[int, float, float, float, float]]:
        out: List[Tuple[int, float, float, float, float]] = []
        avail_start = max(self._read_seq, self._seq - self.capacity)
        end = min(self._seq, avail_start + max(1, int(max_items)))
        for idx in range(avail_start, end):
            slot = self._slots[idx & self._mask]
            if slot is not None:
                out.append(slot)
        self._read_seq = end
        return out

    def check_burst_overshoot(self, window: int = 4) -> Dict[str, Any]:
        w = max(1, min(int(window), self.capacity))
        start = max(0, self._seq - w)
        recent = [self._slots[i & self._mask] for i in range(start, self._seq)]
        vals = [r for r in recent if r is not None]
        if not vals:
            return {"overshoot": False, "max_temp_c": 0.0, "max_power_w": 0.0, "burst_overshoots": self.burst_overshoots}
        max_temp = max(r[1] for r in vals)
        max_pwr = max(r[2] for r in vals)
        max_psi = max(r[3] for r in vals)
        return {
            "overshoot": max_temp >= self.thermal_limit_c or max_pwr >= self.power_limit_w or max_psi >= self.psi_limit_pct,
            "max_temp_c": max_temp,
            "max_power_w": max_pwr,
            "max_psi_pct": max_psi,
            "burst_overshoots": self.burst_overshoots,
        }


def push_ide_telemetry_once(
    ide_base_url: str = "",
    *,
    include_hgbd: bool = True,
    push_otlp_traces: bool = True,
    bearer_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Module helper pushing one live HW + eBPF + OTLP sample to `VisualIdeServer`."""
    target_url = ide_base_url or os.environ.get("HGB_IDE_URL", "http://127.0.0.1:4173")
    return _get_default_collector().push_sample_to_ide(
        ide_base_url=target_url,
        include_hgbd=include_hgbd,
        push_otlp_traces=push_otlp_traces,
        bearer_token=bearer_token,
    )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Hagibis Real-Time OTel Hardware Collector")
    parser.add_argument("--push-ide", type=str, default="", help="IDE base URL (e.g. http://127.0.0.1:4173)")
    parser.add_argument("--no-hgbd", action="store_true", help="Skip hgbd daemon HTTP probe")
    parser.add_argument("--json", action="store_true", help="Print JSON telemetry output")
    args = parser.parse_args()

    collector = OtelHardwareCollector(HardwareCollectorConfig())
    if args.push_ide:
        res = collector.push_sample_to_ide(args.push_ide, include_hgbd=not args.no_hgbd)
        print(json.dumps(res, indent=2))
        raise SystemExit(0 if res.get("ok") else 1)

    sample = collector.collect_hardware_sample(include_hgbd=not args.no_hgbd)
    print(json.dumps(sample.to_dict(), indent=2))
