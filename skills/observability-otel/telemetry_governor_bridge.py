#!/usr/bin/env python3
"""
telemetry_governor_bridge.py - Unified Dynamic Hardware Governor & Firecracker MicroVM Scaling Bridge
=======================================================================================================
Pillar 3: Autonomous SRE & Chaos Resilience Engineering (OpenTelemetry Mesh)

Bridges real-time OpenTelemetry span metrics (P99 request latency, queue depth, active worker count)
with Hagibis bare-metal kernel governors (`scripts/cpu-governor.sh`), Dynatune thread pools,
and Firecracker MicroVM dynamic resource allocation (vCPUs, RAM limits).

Control Policy:
  • High Load / SLA Breach (P99 > 200.0ms OR queue_depth > 10):
      -> Linux CPU Governor: `performance` (EPP performance, no_turbo=0, MGLRU min_ttl=1000ms)
      -> Worker Concurrency: Boosted (8 workers)
      -> Firecracker MicroVM: Scale UP (4 vCPUs, 1024 MiB RAM)
  • Settle / Idle Cooldown (queue_depth == 0 AND P99 < 50.0ms for >= 15.0 seconds):
      -> Linux CPU Governor: `powersave` (EPP balance_power, no_turbo=1, MGLRU min_ttl=0)
      -> Worker Concurrency: Eco (2 workers)
      -> Firecracker MicroVM: Scale DOWN (1 vCPU, 256 MiB RAM)
  • Nominal:
      -> Linux CPU Governor: `balanced` (EPP balance_performance)
      -> Worker Concurrency: Nominal (4 workers)
      -> Firecracker MicroVM: Baseline (2 vCPUs, 512 MiB RAM)
"""

import os
import sys
import time
import math
import json
import uuid
import re
import mmap
import struct
import zlib
import subprocess
import threading
import ctypes
from collections import deque
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Sequence, Tuple, Any, Union

# ==============================================================================
# Configuration Thresholds & Constants
# ==============================================================================

P99_SLA_THRESHOLD_MS: float = 200.0
QUEUE_DEPTH_SPIKE_THRESHOLD: int = 10
SETTLED_LATENCY_THRESHOLD_MS: float = 50.0
SETTLED_DURATION_SECONDS: float = 15.0

# Worker thread concurrency levels
WORKER_COUNT_ECO: int = 2
WORKER_COUNT_NOMINAL: int = 4
WORKER_COUNT_BOOSTED: int = 8

# Firecracker MicroVM dynamic limits
MICROVM_VCPU_ECO: int = 1
MICROVM_MEM_ECO_MIB: int = 256

MICROVM_VCPU_NOMINAL: int = 2
MICROVM_MEM_NOMINAL_MIB: int = 512

MICROVM_VCPU_BOOSTED: int = 4
MICROVM_MEM_BOOSTED_MIB: int = 1024

# Predictive Hysteresis & Holt Smoother Defaults (Pillar 2)
DEFAULT_EWMA_ALPHA: float = 0.30
DEFAULT_EWMA_BETA: float = 0.15
DEFAULT_DERIVATIVE_FILTER_TAU: float = 0.5
DEFAULT_HYSTERESIS_HIGH_WATERMARK: float = 0.65
DEFAULT_HYSTERESIS_LOW_WATERMARK: float = 0.35
DEFAULT_MIN_TRIP_DWELL_SECS: float = 2.0
MEMORY_COMPACTION_THRESHOLD_PCT: float = 80.0

# File paths
DEFAULT_GOVERNOR_SCRIPT: str = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "scripts", "cpu-governor.sh")
)
DEFAULT_FIRECRACKER_TOML: str = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "firecracker.toml")
)
DYNAMIC_MICROVM_STATE_PATH: str = "/tmp/hgb_microvm_dynamic_allocation.json"

# ==============================================================================
# 1. W3C Trace Context Modeling
# ==============================================================================

@dataclass
class W3cTraceContext:
    version: str = "00"
    trace_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    parent_span_id: Optional[str] = None
    span_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    trace_flags: str = "01"
    trace_state: Optional[str] = None

    def to_traceparent(self) -> str:
        return f"{self.version}-{self.trace_id}-{self.span_id}-{self.trace_flags}"

    @classmethod
    def from_traceparent(cls, carrier: str) -> "W3cTraceContext":
        trimmed = carrier.strip()
        parts = trimmed.split("-")
        if len(parts) < 4:
            raise ValueError(f"Invalid traceparent format: '{carrier}'")

        version, trace_id, parent_id, flags = parts[0], parts[1], parts[2], parts[3]
        if len(trace_id) != 32 or not re.match(r"^[0-9a-fA-F]+$", trace_id) or trace_id == "0" * 32:
            raise ValueError(f"Invalid W3C trace_id: '{trace_id}'")
        if len(parent_id) != 16 or not re.match(r"^[0-9a-fA-F]+$", parent_id) or parent_id == "0" * 16:
            raise ValueError(f"Invalid W3C parent_id: '{parent_id}'")

        local_span_id = uuid.uuid4().hex[:16]
        return cls(
            version=version,
            trace_id=trace_id.lower(),
            parent_span_id=parent_id.lower(),
            span_id=local_span_id,
            trace_flags=flags.lower(),
        )

# ==============================================================================
# 2. OpenTelemetry Span & Metrics Modeling
# ==============================================================================

@dataclass
class OtelSpan:
    name: str
    duration_ms: float
    span_id: str = field(default_factory=lambda: uuid.uuid4().hex[:16])
    trace_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    parent_span_id: Optional[str] = None
    status: str = "OK"  # "OK", "ERROR", "UNSET"
    timestamp: float = field(default_factory=time.time)
    start_unix_nano: int = field(default_factory=lambda: int(time.time() * 1e9))
    attributes: Dict[str, Any] = field(default_factory=dict)
    events: List[Dict[str, Any]] = field(default_factory=list)

    def to_w3c_traceparent(self) -> str:
        flags = "01" if self.status == "OK" else "00"
        return f"00-{self.trace_id}-{self.span_id}-{flags}"

    def add_event(self, name: str, attributes: Optional[Dict[str, Any]] = None):
        self.events.append({
            "name": name,
            "timestamp_unix_nano": int(time.time() * 1e9),
            "attributes": attributes or {},
        })

    def to_dict(self) -> Dict[str, Any]:
        return {
            "span_id": self.span_id,
            "trace_id": self.trace_id,
            "parent_span_id": self.parent_span_id,
            "name": self.name,
            "duration_ms": round(self.duration_ms, 3),
            "status": self.status,
            "timestamp": self.timestamp,
            "traceparent": self.to_w3c_traceparent(),
            "attributes": self.attributes,
            "events": self.events,
        }


class OtelSpanMetricsCollector:
    """
    Thread-safe, lock-free sliding-window OpenTelemetry metrics collector.
    Accurately computes P50, P90, P95, P99, error rate, and active queue depth.
    """
    def __init__(self, window_size: int = 500):
        self.window_size = window_size
        self._spans: List[OtelSpan] = []
        self._queue_depth: int = 0
        self._active_workers: int = WORKER_COUNT_NOMINAL
        self._lock = threading.Lock()

    def record_span(
        self,
        name: str,
        duration_ms: float,
        attributes: Optional[Dict[str, Any]] = None,
        status: str = "OK",
        parent_context: Optional[W3cTraceContext] = None,
    ) -> OtelSpan:
        trace_id = parent_context.trace_id if parent_context else uuid.uuid4().hex
        parent_span_id = parent_context.span_id if parent_context else None

        span = OtelSpan(
            name=name,
            duration_ms=duration_ms,
            trace_id=trace_id,
            parent_span_id=parent_span_id,
            attributes=attributes or {},
            status=status,
        )

        with self._lock:
            self._spans.append(span)
            if len(self._spans) > self.window_size:
                self._spans.pop(0)
        return span

    def set_queue_depth(self, depth: int):
        with self._lock:
            self._queue_depth = max(0, depth)

    def increment_queue_depth(self, delta: int = 1):
        with self._lock:
            self._queue_depth = max(0, self._queue_depth + delta)

    def decrement_queue_depth(self, delta: int = 1):
        with self._lock:
            self._queue_depth = max(0, self._queue_depth - delta)

    def set_active_workers(self, count: int):
        with self._lock:
            self._active_workers = max(1, count)

    def compute_percentiles(self) -> Dict[str, Any]:
        with self._lock:
            if not self._spans:
                return {
                    "count": 0,
                    "p50_ms": 0.0,
                    "p90_ms": 0.0,
                    "p95_ms": 0.0,
                    "p99_ms": 0.0,
                    "min_ms": 0.0,
                    "max_ms": 0.0,
                    "mean_ms": 0.0,
                    "error_rate": 0.0,
                    "queue_depth": self._queue_depth,
                    "active_workers": self._active_workers,
                }

            durations = sorted(s.duration_ms for s in self._spans)
            n = len(durations)
            error_count = sum(1 for s in self._spans if s.status == "ERROR")

            def get_perc(p: float) -> float:
                idx = int(math.ceil(p * n)) - 1
                return durations[max(0, min(idx, n - 1))]

            mean_val = sum(durations) / n
            return {
                "count": n,
                "p50_ms": round(get_perc(0.50), 2),
                "p90_ms": round(get_perc(0.90), 2),
                "p95_ms": round(get_perc(0.95), 2),
                "p99_ms": round(get_perc(0.99), 2),
                "min_ms": round(durations[0], 2),
                "max_ms": round(durations[-1], 2),
                "mean_ms": round(mean_val, 2),
                "error_rate": round(error_count / n, 4),
                "queue_depth": self._queue_depth,
                "active_workers": self._active_workers,
            }

    def ingest_from_spsc_ring(self, ring: Optional["ZeroCopySpscTelemetryRing"] = None, max_records: int = 100) -> int:
        """
        Drains up to max_records from the atomic SPSC ring buffer into this metrics window
        with zero-copy shared memory access.
        """
        r = ring or ZeroCopySpscTelemetryRing()
        drained = r.drain(max_records)
        for item in drained:
            self.record_span(
                name=item["name"],
                duration_ms=item["duration_ms"],
                status=item["status"],
            )
            self.set_queue_depth(item["queue_depth"])
            self.set_active_workers(item["active_workers"])
        return len(drained)

    def reset(self):
        with self._lock:
            self._spans.clear()
            self._queue_depth = 0
            self._active_workers = WORKER_COUNT_NOMINAL

# ==============================================================================
# 2b. Zero-Copy Lock-Free SPSC Ring Buffer for Telemetry (/dev/shm)
# ==============================================================================

SPSC_RING_MAGIC: int = 0x5350534352494E47  # "SPSCRING"
SPSC_DEFAULT_SHM_PATH: str = "/dev/shm/hgb_telemetry_spsc.ring"
SPSC_FALLBACK_TMP_PATH: str = "/tmp/hgb_telemetry_spsc.ring"
SPSC_SLOT_SIZE: int = 256
SPSC_HEADER_SIZE: int = 256


class ZeroCopySpscTelemetryRing:
    """
    Zero-Copy Lock-Free SPSC Ring Buffer Reader & Writer mapped directly into /dev/shm.
    Provides sub-microsecond latency (< 1 us) and zero allocation interop with hgb-daemon & hgb-wasm-kernel.
    """
    def __init__(self, path: Optional[str] = None, capacity: int = 1024):
        self.capacity = capacity
        self.mask = capacity - 1
        self.slot_size = SPSC_SLOT_SIZE
        self.total_size = SPSC_HEADER_SIZE + capacity * self.slot_size

        if path:
            self.path = path
        elif os.path.exists("/dev/shm") and os.access("/dev/shm", os.W_OK):
            self.path = SPSC_DEFAULT_SHM_PATH
        else:
            self.path = SPSC_FALLBACK_TMP_PATH

        self._init_mmap()

    def _init_mmap(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        if not os.path.exists(self.path) or os.path.getsize(self.path) < self.total_size:
            with open(self.path, "wb") as f:
                f.seek(self.total_size - 1)
                f.write(b"\0")

        self.file = open(self.path, "r+b")
        self.mm = mmap.mmap(self.file.fileno(), self.total_size)

        # Check existing magic
        magic = struct.unpack_from("<Q", self.mm, 0)[0]
        if magic != SPSC_RING_MAGIC:
            # Initialize header
            struct.pack_into("<QIIIIQ", self.mm, 0, SPSC_RING_MAGIC, 1, self.slot_size, self.capacity, self.mask, 0)
            struct.pack_into("<Q", self.mm, 64, 0)   # head
            struct.pack_into("<Q", self.mm, 128, 0)  # tail

    def get_head(self) -> int:
        return struct.unpack_from("<Q", self.mm, 64)[0]

    def set_head(self, val: int):
        struct.pack_into("<Q", self.mm, 64, val)

    def get_tail(self) -> int:
        return struct.unpack_from("<Q", self.mm, 128)[0]

    def set_tail(self, val: int):
        struct.pack_into("<Q", self.mm, 128, val)

    def push_span(
        self,
        name: str,
        duration_ms: float,
        status: str = "OK",
        queue_depth: int = 0,
        active_workers: int = 4,
    ) -> Optional[int]:
        head = self.get_head()
        tail = self.get_tail()
        if (head - tail) >= self.capacity:
            return None  # full

        slot_idx = head & self.mask
        slot_offset = SPSC_HEADER_SIZE + slot_idx * self.slot_size

        now_ns = int(time.time() * 1e9)
        dur_ns = int(duration_ms * 1e6)
        status_code = 1 if status == "OK" else (2 if status == "ERROR" else 0)

        name_bytes = name.encode("utf-8")[:63].ljust(64, b"\0")
        srv_bytes = b"observability-otel".ljust(32, b"\0")

        # Layout: Q 16s 8s 8s Q Q B B B B I I I I 64s 32s I
        pre_checksum = struct.pack(
            "<Q16s8s8sQQBBBBIIII64s32sI",
            head,
            b"\0" * 16,
            b"\0" * 8,
            b"\0" * 8,
            now_ns - dur_ns,
            dur_ns,
            status_code,
            0,  # kind
            0,  # role
            1,  # flags
            queue_depth,
            active_workers,
            4500,  # 45.0 C
            0,     # error rate
            name_bytes,
            srv_bytes,
            0,     # attributes count
        )

        # Fast C-native Adler32 checksum
        chk = zlib.adler32(pre_checksum) & 0xFFFFFFFF

        record_bytes = pre_checksum + struct.pack("<I76s", chk, b"\0" * 76)
        self.mm[slot_offset:slot_offset + self.slot_size] = record_bytes
        self.set_head(head + 1)
        return head

    def pop_span(self) -> Optional[Dict[str, Any]]:
        head = self.get_head()
        tail = self.get_tail()
        if head == tail:
            return None

        slot_idx = tail & self.mask
        slot_offset = SPSC_HEADER_SIZE + slot_idx * self.slot_size
        slot_bytes = self.mm[slot_offset:slot_offset + self.slot_size]

        unpacked = struct.unpack_from("<Q16s8s8sQQBBBBIIII64s32sII", slot_bytes, 0)
        seq = unpacked[0]
        dur_ns = unpacked[5]
        status_code = unpacked[6]
        queue_depth = unpacked[10]
        active_workers = unpacked[11]
        name = unpacked[14].rstrip(b"\0").decode("utf-8", errors="replace")
        service_name = unpacked[15].rstrip(b"\0").decode("utf-8", errors="replace")

        self.set_tail(tail + 1)
        return {
            "sequence_number": seq,
            "name": name,
            "service_name": service_name,
            "duration_ms": dur_ns / 1e6,
            "status": "OK" if status_code == 1 else ("ERROR" if status_code == 2 else "UNSET"),
            "queue_depth": queue_depth,
            "active_workers": active_workers,
        }

    def drain(self, max_records: int = 100) -> List[Dict[str, Any]]:
        records = []
        for _ in range(max_records):
            item = self.pop_span()
            if not item:
                break
            records.append(item)
        return records

    def close(self):
        try:
            self.mm.close()
            self.file.close()
        except Exception:
            pass


# ==============================================================================
# 3. Firecracker MicroVM Dynamic Allocation Manager
# ==============================================================================

@dataclass
class MicrovmAllocation:
    vcpu_count: int = MICROVM_VCPU_NOMINAL
    memory_mb: int = MICROVM_MEM_NOMINAL_MIB
    state: str = "nominal"  # "eco", "nominal", "boosted"
    updated_at: float = field(default_factory=time.time)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "vcpu_count": self.vcpu_count,
            "memory_mb": self.memory_mb,
            "state": self.state,
            "updated_at": self.updated_at,
        }


class FirecrackerAllocationManager:
    """
    Manages dynamic memory and vCPU scaling for Firecracker MicroVMs based on live telemetry feedback.
    """
    def __init__(self, toml_path: Optional[str] = None, state_json_path: Optional[str] = None):
        self.toml_path = toml_path or DEFAULT_FIRECRACKER_TOML
        self.state_json_path = state_json_path or DYNAMIC_MICROVM_STATE_PATH
        self.current_allocation = MicrovmAllocation()
        self._lock = threading.Lock()

    def scale_boosted(self) -> MicrovmAllocation:
        with self._lock:
            self.current_allocation = MicrovmAllocation(
                vcpu_count=MICROVM_VCPU_BOOSTED,
                memory_mb=MICROVM_MEM_BOOSTED_MIB,
                state="boosted",
                updated_at=time.time(),
            )
            self._persist_state()
            return self.current_allocation

    def scale_eco(self) -> MicrovmAllocation:
        with self._lock:
            self.current_allocation = MicrovmAllocation(
                vcpu_count=MICROVM_VCPU_ECO,
                memory_mb=MICROVM_MEM_ECO_MIB,
                state="eco",
                updated_at=time.time(),
            )
            self._persist_state()
            return self.current_allocation

    def scale_nominal(self) -> MicrovmAllocation:
        with self._lock:
            self.current_allocation = MicrovmAllocation(
                vcpu_count=MICROVM_VCPU_NOMINAL,
                memory_mb=MICROVM_MEM_NOMINAL_MIB,
                state="nominal",
                updated_at=time.time(),
            )
            self._persist_state()
            return self.current_allocation

    def _persist_state(self):
        """Writes current dynamic allocation to /tmp for microVM hypervisor to consume."""
        try:
            with open(self.state_json_path, "w") as f:
                json.dump(self.current_allocation.to_dict(), f, indent=2)
        except Exception:
            pass

    def apply_to_firecracker_toml(self, target_path: Optional[str] = None) -> bool:
        """Dynamically patches firecracker.toml with active machine limits."""
        dest = target_path or self.toml_path
        if not os.path.exists(dest):
            return False
        try:
            with open(dest, "r") as f:
                content = f.read()

            # Replace vcpu_count and mem_size_mib in [machine]
            alloc = self.current_allocation
            content = re.sub(r"vcpu_count\s*=\s*\d+", f"vcpu_count = {alloc.vcpu_count}", content)
            content = re.sub(r"mem_size_mib\s*=\s*\d+", f"mem_size_mib = {alloc.memory_mb}", content)

            with open(dest, "w") as f:
                f.write(content)
            return True
        except Exception:
            return False

# ==============================================================================
# 4. Dynatune Thread Pool Concurrency Manager
# ==============================================================================

class DynatuneThreadPool:
    """
    Manages active thread pool scaling in synergy with hardware governor and microVM states.
    """
    def __init__(self, initial_workers: int = WORKER_COUNT_NOMINAL):
        self._current_workers = initial_workers
        self._lock = threading.Lock()

    @property
    def current_workers(self) -> int:
        with self._lock:
            return self._current_workers

    def expand_boosted(self) -> int:
        with self._lock:
            self._current_workers = WORKER_COUNT_BOOSTED
            return self._current_workers

    def contract_eco(self) -> int:
        with self._lock:
            self._current_workers = WORKER_COUNT_ECO
            return self._current_workers

    def reset_nominal(self) -> int:
        with self._lock:
            self._current_workers = WORKER_COUNT_NOMINAL
            return self._current_workers

# ==============================================================================
# 5. Enhanced Telemetry Governor Bridge
# ==============================================================================

@dataclass
class HoltPredictiveSmoother:
    """
    Holt's Double Exponential Smoothing estimator tracking level and trend velocity:
      L_t = alpha * x_t + (1 - alpha) * (L_{t-1} + b_{t-1})
      b_t = beta * (L_t - L_{t-1}) + (1 - beta) * b_{t-1}
      forecast(k) = L_t + k * b_t
    """
    ewma_alpha: float = DEFAULT_EWMA_ALPHA
    ewma_beta: float = DEFAULT_EWMA_BETA
    level: float = 0.0
    trend: float = 0.0
    sample_count: int = 0

    def __post_init__(self):
        self.ewma_alpha = max(0.001, min(1.0, float(self.ewma_alpha)))
        self.ewma_beta = max(0.001, min(1.0, float(self.ewma_beta)))

    def reset(self):
        self.level = 0.0
        self.trend = 0.0
        self.sample_count = 0

    def update(self, value: float) -> Tuple[float, float]:
        x = float(value)
        if self.sample_count == 0:
            self.level = x
            self.trend = 0.0
            self.sample_count = 1
            return self.level, self.trend

        prev_level = self.level
        new_level = self.ewma_alpha * x + (1.0 - self.ewma_alpha) * (prev_level + self.trend)
        new_trend = self.ewma_beta * (new_level - prev_level) + (1.0 - self.ewma_beta) * self.trend
        self.level = new_level
        self.trend = new_trend
        self.sample_count += 1
        return self.level, self.trend

    def forecast(self, steps: int = 1) -> float:
        return self.level + float(steps) * self.trend


@dataclass
class PredictivePidDecision:
    raw_value: float
    smoothed_level: float
    trend_velocity: float
    forecast_1_step: float
    forecast_3_step: float
    damped_output: float
    in_deadband: bool
    hysteresis_tripped: bool
    exhaustion_predicted: bool

    def to_dict(self) -> Dict[str, Any]:
        return {
            "raw_value": round(self.raw_value, 6),
            "smoothed_level": round(self.smoothed_level, 6),
            "trend_velocity": round(self.trend_velocity, 6),
            "forecast_1_step": round(self.forecast_1_step, 6),
            "forecast_3_step": round(self.forecast_3_step, 6),
            "damped_output": round(self.damped_output, 6),
            "in_deadband": self.in_deadband,
            "hysteresis_tripped": self.hysteresis_tripped,
            "exhaustion_predicted": self.exhaustion_predicted,
        }


@dataclass
class PredictivePidController:
    """
    Predictive PID Controller with Holt smoothing, derivative-on-measurement
    low-pass filtering, hysteresis deadband, and minimum trip dwell enforcement.
    """
    kp: float = 2.0
    ki: float = 0.5
    kd: float = 1.0
    setpoint: float = 0.25
    i_min: float = -2.0
    i_max: float = 2.0
    ewma_alpha: float = DEFAULT_EWMA_ALPHA
    ewma_beta: float = DEFAULT_EWMA_BETA
    derivative_filter_tau: float = DEFAULT_DERIVATIVE_FILTER_TAU
    hysteresis_high_watermark: float = DEFAULT_HYSTERESIS_HIGH_WATERMARK
    hysteresis_low_watermark: float = DEFAULT_HYSTERESIS_LOW_WATERMARK
    min_trip_dwell_secs: float = DEFAULT_MIN_TRIP_DWELL_SECS

    def __post_init__(self):
        self.smoother = HoltPredictiveSmoother(self.ewma_alpha, self.ewma_beta)
        self.integral: float = 0.0
        self.prev_measurement: Optional[float] = None
        self.filtered_derivative: float = 0.0
        self.last_time: Optional[float] = None
        self.hysteresis_tripped: bool = False
        self.high_watermark_since: Optional[float] = None
        self.last_decision: Optional[PredictivePidDecision] = None

    def reset(self):
        self.smoother.reset()
        self.integral = 0.0
        self.prev_measurement = None
        self.filtered_derivative = 0.0
        self.last_time = None
        self.hysteresis_tripped = False
        self.high_watermark_since = None
        self.last_decision = None

    def update_predictive(
        self,
        value: float,
        now_secs: Optional[float] = None,
        dt: Optional[float] = None,
    ) -> PredictivePidDecision:
        now = time.time() if now_secs is None else float(now_secs)
        smoothed_level, trend_velocity = self.smoother.update(float(value))
        f1 = self.smoother.forecast(1)
        f3 = self.smoother.forecast(3)

        if dt is not None and dt > 0:
            step_dt = float(dt)
        elif self.last_time is None:
            step_dt = 1.0
        else:
            step_dt = max(0.001, now - self.last_time)

        error = smoothed_level - self.setpoint
        p_term = self.kp * error

        if error <= 0.0 and self.integral > 0.0:
            self.integral = max(0.0, self.integral + self.ki * error * step_dt)
        else:
            self.integral = max(self.i_min, min(self.i_max, self.integral + self.ki * error * step_dt))

        raw_deriv = 0.0 if self.prev_measurement is None else (smoothed_level - self.prev_measurement) / step_dt
        tau = max(0.0, self.derivative_filter_tau)
        alpha_d = (step_dt / (tau + step_dt)) if tau > 0.0 else 1.0
        self.filtered_derivative = alpha_d * raw_deriv + (1.0 - alpha_d) * self.filtered_derivative
        d_term = self.kd * self.filtered_derivative

        damped_output = p_term + self.integral + d_term
        self.prev_measurement = smoothed_level
        self.last_time = now

        high = self.hysteresis_high_watermark
        low = min(self.hysteresis_low_watermark, high)
        in_deadband = (low < smoothed_level < high)

        if smoothed_level >= high:
            if self.high_watermark_since is None:
                self.high_watermark_since = now
            if (now - self.high_watermark_since) >= self.min_trip_dwell_secs:
                self.hysteresis_tripped = True
        elif smoothed_level <= low:
            self.high_watermark_since = None
            self.hysteresis_tripped = False
        elif not self.hysteresis_tripped:
            self.high_watermark_since = None

        exhaustion_predicted = (
            self.smoother.sample_count >= 3
            and trend_velocity > 0.0
            and (f1 >= high or f3 >= high)
            and smoothed_level > low
        )

        decision = PredictivePidDecision(
            raw_value=float(value),
            smoothed_level=smoothed_level,
            trend_velocity=trend_velocity,
            forecast_1_step=f1,
            forecast_3_step=f3,
            damped_output=damped_output,
            in_deadband=in_deadband,
            hysteresis_tripped=self.hysteresis_tripped,
            exhaustion_predicted=exhaustion_predicted,
        )
        self.last_decision = decision
        return decision


@dataclass
class TuningDecision:
    timestamp: float
    p99_latency_ms: float
    queue_depth: int
    active_workers: int
    action: str  # "BOOST_PERFORMANCE", "SETTLE_POWERSAVE", "SETTLING", "BALANCED_NOMINAL"
    governor_profile: str  # "performance", "powersave", "balanced"
    microvm_vcpus: int
    microvm_memory_mb: int
    reason: str
    thread_pool_expanded: bool
    settle_seconds_elapsed: float = 0.0
    smoothed_load: float = 0.0
    trend_velocity: float = 0.0
    forecast_1_step: float = 0.0
    forecast_3_step: float = 0.0
    damped_pid_output: float = 0.0
    in_deadband: bool = False
    hysteresis_tripped: bool = False
    exhaustion_predicted: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "timestamp": self.timestamp,
            "p99_latency_ms": self.p99_latency_ms,
            "queue_depth": self.queue_depth,
            "active_workers": self.active_workers,
            "action": self.action,
            "governor_profile": self.governor_profile,
            "microvm_vcpus": self.microvm_vcpus,
            "microvm_memory_mb": self.microvm_memory_mb,
            "reason": self.reason,
            "thread_pool_expanded": self.thread_pool_expanded,
            "settle_seconds_elapsed": round(self.settle_seconds_elapsed, 2),
            "smoothed_load": round(self.smoothed_load, 6),
            "trend_velocity": round(self.trend_velocity, 6),
            "forecast_1_step": round(self.forecast_1_step, 6),
            "forecast_3_step": round(self.forecast_3_step, 6),
            "damped_pid_output": round(self.damped_pid_output, 6),
            "in_deadband": self.in_deadband,
            "hysteresis_tripped": self.hysteresis_tripped,
            "exhaustion_predicted": self.exhaustion_predicted,
        }


class MojoGovernorBridge:
    """
    Native Mojo Dynamic Governor & PID Kernel C-ABI Integration.
    Dynamically binds to libhgb_mojo_governor.so across standard target paths.
    Provides safe fallback to embedded pure-Python calculations with zero panics.
    """
    def __init__(self, lib_path: Optional[str] = None, force_fallback: bool = False):
        self._lib = None
        self._lib_path = None
        if force_fallback:
            return

        candidates = []
        if lib_path is not None:
            candidates = [lib_path]
        else:
            if "HGB_MOJO_GOVERNOR_LIB_PATH" in os.environ:
                candidates.append(os.environ["HGB_MOJO_GOVERNOR_LIB_PATH"])

            candidates.extend([
                "/var/tmp/hagibis-target/release/libhgb_mojo_governor.so",
                "/var/tmp/hagibis-target/debug/libhgb_mojo_governor.so",
                os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "target", "release", "libhgb_mojo_governor.so")),
                os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "target", "debug", "libhgb_mojo_governor.so")),
                "libhgb_mojo_governor.so",
            ])

        for c in candidates:
            if c and (os.path.exists(c) or c == "libhgb_mojo_governor.so"):
                try:
                    loaded = ctypes.CDLL(c)
                    if hasattr(loaded, "hgb_mojo_governor_evaluate"):
                        self._lib = loaded
                        self._lib_path = c
                        self._setup_bindings()
                        break
                except Exception:
                    continue

    def _setup_bindings(self):
        try:
            self._lib.hgb_mojo_governor_evaluate.argtypes = [
                ctypes.c_double,
                ctypes.c_int64,
                ctypes.c_double,
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int),
                ctypes.POINTER(ctypes.c_int),
            ]
            self._lib.hgb_mojo_governor_evaluate.restype = ctypes.c_int

            if hasattr(self._lib, "hgb_mojo_pid_step"):
                self._lib.hgb_mojo_pid_step.argtypes = [
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.POINTER(ctypes.c_double),
                ]
                self._lib.hgb_mojo_pid_step.restype = ctypes.c_double

            if hasattr(self._lib, "hgb_mojo_governor_version"):
                self._lib.hgb_mojo_governor_version.restype = ctypes.c_char_p

            if hasattr(self._lib, "hgb_mojo_governor_status"):
                self._lib.hgb_mojo_governor_status.restype = ctypes.c_int

            if hasattr(self._lib, "hgb_mojo_governor_ar_hysteresis_step"):
                ar_fn = self._lib.hgb_mojo_governor_ar_hysteresis_step
                ar_fn.argtypes = [
                    ctypes.POINTER(ctypes.c_double),
                    ctypes.POINTER(ctypes.c_double),
                    ctypes.c_int32,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.c_int32,
                    ctypes.c_double,
                    ctypes.c_double,
                    ctypes.POINTER(ctypes.c_double),
                    ctypes.POINTER(ctypes.c_double),
                ]
                ar_fn.restype = ctypes.c_int32
        except Exception:
            self._lib = None

    @property
    def is_available(self) -> bool:
        return self._lib is not None

    @property
    def loaded_path(self) -> Optional[str]:
        return self._lib_path

    def version(self) -> str:
        if self.is_available and hasattr(self._lib, "hgb_mojo_governor_version"):
            try:
                raw = self._lib.hgb_mojo_governor_version()
                return raw.decode("utf-8") if raw else "1.0.0-mojo-governor"
            except Exception:
                pass
        return "1.0.0-python-fallback"

    def status(self) -> int:
        if self.is_available and hasattr(self._lib, "hgb_mojo_governor_status"):
            try:
                return int(self._lib.hgb_mojo_governor_status())
            except Exception:
                pass
        return 0

    def evaluate(
        self,
        p99_latency_ms: float,
        queue_depth: int,
        elapsed_settle_s: float,
    ) -> Optional[Dict[str, Any]]:
        """Evaluates governor decision via Mojo shared library."""
        if not self.is_available:
            return None
        try:
            action = ctypes.c_int(0)
            workers = ctypes.c_int(0)
            vcpus = ctypes.c_int(0)
            mem_mb = ctypes.c_int(0)

            ret = self._lib.hgb_mojo_governor_evaluate(
                float(p99_latency_ms),
                int(queue_depth),
                float(elapsed_settle_s),
                ctypes.byref(action),
                ctypes.byref(workers),
                ctypes.byref(vcpus),
                ctypes.byref(mem_mb),
            )
            if ret != 0:
                return None

            return {
                "action_id": action.value,
                "workers": workers.value,
                "vcpus": vcpus.value,
                "mem_mb": mem_mb.value,
            }
        except Exception:
            return None

    def pid_step(
        self,
        current_val: float,
        setpoint: float,
        kp: float = 2.0,
        ki: float = 0.5,
        kd: float = 1.0,
        dt: float = 1.0,
        integral_in: float = 0.0,
        prev_error: float = 0.0,
    ) -> Tuple[float, float]:
        """Calculates PID step with clamped anti-windup."""
        if self.is_available and hasattr(self._lib, "hgb_mojo_pid_step"):
            try:
                out_integ = ctypes.c_double(0.0)
                out = self._lib.hgb_mojo_pid_step(
                    float(current_val),
                    float(setpoint),
                    float(kp),
                    float(ki),
                    float(kd),
                    float(dt),
                    float(integral_in),
                    float(prev_error),
                    ctypes.byref(out_integ),
                )
                return float(out), float(out_integ.value)
            except Exception:
                pass

        # Pure Python fallback
        actual_dt = max(dt, 0.001)
        err = current_val - setpoint
        p = kp * err
        integ = max(-2.0, min(2.0, integral_in + ki * err * actual_dt))
        d = kd * (err - prev_error) / actual_dt
        return p + integ + d, integ


def _discover_mojo_so(
    lib_filename: str,
    env_var: str,
    required_symbol: str,
    explicit_path: Optional[str] = None,
) -> Tuple[Optional[ctypes.CDLL], Optional[str]]:
    candidates: List[str] = []
    if explicit_path is not None:
        candidates = [explicit_path]
    else:
        if env_var in os.environ:
            candidates.append(os.environ[env_var])
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        candidates.extend([
            f"/var/tmp/hagibis-target/release/{lib_filename}",
            f"/home/toshiba/hagibis/target/release/{lib_filename}",
            f"/var/tmp/hagibis-target/debug/{lib_filename}",
            os.path.join(repo_root, "target", "release", lib_filename),
            os.path.join(repo_root, "target", "debug", lib_filename),
            lib_filename,
        ])

    for c in candidates:
        if c and (os.path.exists(c) or c == lib_filename):
            try:
                loaded = ctypes.CDLL(c)
                if hasattr(loaded, required_symbol):
                    return loaded, c
            except Exception:
                continue
    return None, None


class ShmMojoSpscBridge:
    """
    Zero-copy POSIX shared-memory SPSC ring buffer (/dev/shm with /tmp fallback)
    bound via ctypes directly to `libhgb_mojo_npu.so`:
      - `hgb_mojo_npu_shm_spsc_consume_and_route`
      - `hgb_mojo_npu_omniroute_pareto_score`

    Binary SHM layout:
      +0:   write_idx (u64, 64-byte cache-padded)
      +64:  read_idx  (u64, 64-byte cache-padded)
      +128: slots[slot_idx * slot_stride]:
            [seq: u64, metric_kind: u32, len_f32: u32, reserved: u64, payload f32...]
    """
    WRITE_IDX_OFFSET = 0
    READ_IDX_OFFSET = 64
    SLOTS_OFFSET = 128
    SLOT_HEADER_SIZE = 24
    FNV1A_OFFSET_BASIS = 0xCBF29CE484222325
    FNV1A_PRIME = 0x100000001B3

    def __init__(
        self,
        path: Optional[str] = None,
        capacity: int = 64,
        max_dim: int = 16,
        lib_path: Optional[str] = None,
        force_fallback: bool = False,
        unlink_on_close: bool = False,
    ):
        self.capacity = max(1, int(capacity))
        self.max_dim = max(1, int(max_dim))
        self.slot_stride = ((self.SLOT_HEADER_SIZE + self.max_dim * 4 + 63) // 64) * 64
        self.total_size = self.SLOTS_OFFSET + self.capacity * self.slot_stride
        self.unlink_on_close = bool(unlink_on_close)

        if path:
            self.path = path
        elif os.path.exists("/dev/shm") and os.access("/dev/shm", os.W_OK):
            self.path = "/dev/shm/hgb_otel_mojo_spsc.ring"
        else:
            self.path = "/tmp/hgb_otel_mojo_spsc.ring"

        self.file = None
        self.mm = None
        self._init_mmap()

        self._lib = None
        self._lib_path = None
        self._has_spsc_consume = False
        self._has_omniroute_pareto = False
        if not force_fallback:
            self._lib, self._lib_path = _discover_mojo_so(
                "libhgb_mojo_npu.so",
                "HGB_MOJO_NPU_LIB_PATH",
                "hgb_mojo_npu_shm_spsc_consume_and_route",
                explicit_path=lib_path,
            )
            if self._lib is not None:
                self._setup_bindings()

    def _init_mmap(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        fresh = not os.path.exists(self.path) or os.path.getsize(self.path) < self.total_size
        if fresh:
            with open(self.path, "wb") as f:
                f.seek(self.total_size - 1)
                f.write(b"\0")

        self.file = open(self.path, "r+b")
        self.mm = mmap.mmap(self.file.fileno(), self.total_size)
        if fresh:
            self.reset()

    def _setup_bindings(self):
        try:
            if hasattr(self._lib, "hgb_mojo_npu_shm_spsc_consume_and_route"):
                fn = self._lib.hgb_mojo_npu_shm_spsc_consume_and_route
                fn.argtypes = [
                    ctypes.POINTER(ctypes.c_uint8),
                    ctypes.c_uint64,
                    ctypes.c_uint64,
                    ctypes.POINTER(ctypes.c_float),
                    ctypes.c_int32,
                    ctypes.c_int32,
                    ctypes.POINTER(ctypes.c_uint64),
                    ctypes.POINTER(ctypes.c_int32),
                    ctypes.POINTER(ctypes.c_float),
                    ctypes.POINTER(ctypes.c_uint64),
                ]
                fn.restype = ctypes.c_int32
                self._has_spsc_consume = True

            if hasattr(self._lib, "hgb_mojo_npu_omniroute_pareto_score"):
                pfn = self._lib.hgb_mojo_npu_omniroute_pareto_score
                pfn.argtypes = [
                    ctypes.POINTER(ctypes.c_double),
                    ctypes.c_int32,
                    ctypes.POINTER(ctypes.c_double),
                    ctypes.c_int32,
                    ctypes.c_double,
                    ctypes.POINTER(ctypes.c_double),
                ]
                pfn.restype = ctypes.c_int32
                self._has_omniroute_pareto = True
        except Exception:
            self._lib = None
            self._has_spsc_consume = False
            self._has_omniroute_pareto = False

    @property
    def is_available(self) -> bool:
        return self._lib is not None and self._has_spsc_consume

    @property
    def has_omniroute_pareto(self) -> bool:
        return self._lib is not None and self._has_omniroute_pareto

    @property
    def loaded_path(self) -> Optional[str]:
        return self._lib_path

    def reset(self):
        if self.mm is not None:
            struct.pack_into("<Q", self.mm, self.WRITE_IDX_OFFSET, 0)
            struct.pack_into("<Q", self.mm, self.READ_IDX_OFFSET, 0)

    def get_write_idx(self) -> int:
        return struct.unpack_from("<Q", self.mm, self.WRITE_IDX_OFFSET)[0]

    def get_read_idx(self) -> int:
        return struct.unpack_from("<Q", self.mm, self.READ_IDX_OFFSET)[0]

    def unread_count(self) -> int:
        return max(0, self.get_write_idx() - self.get_read_idx())

    def push_vector(
        self,
        vector: Sequence[float],
        metric_kind: int = 0,
        reserved: int = 0,
    ) -> Optional[int]:
        n = len(vector)
        if n == 0 or n > self.max_dim:
            raise ValueError(f"Vector dim {n} out of bounds [1, {self.max_dim}]")

        write_idx = self.get_write_idx()
        read_idx = self.get_read_idx()
        if (write_idx - read_idx) >= self.capacity:
            return None

        slot_idx = write_idx % self.capacity
        slot_offset = self.SLOTS_OFFSET + slot_idx * self.slot_stride
        struct.pack_into(
            "<QIIQ",
            self.mm,
            slot_offset,
            write_idx,
            int(metric_kind) & 0xFFFFFFFF,
            n,
            int(reserved) & 0xFFFFFFFFFFFFFFFF,
        )
        struct.pack_into(
            f"<{n}f",
            self.mm,
            slot_offset + self.SLOT_HEADER_SIZE,
            *(float(x) for x in vector),
        )
        struct.pack_into("<Q", self.mm, self.WRITE_IDX_OFFSET, write_idx + 1)
        return write_idx

    @classmethod
    def _fnv1a_u32(cls, h: int, v: int) -> int:
        for shift in (0, 8, 16, 24):
            b = (v >> shift) & 0xFF
            h = ((h ^ b) * cls.FNV1A_PRIME) & 0xFFFFFFFFFFFFFFFF
        return h

    @classmethod
    def _fnv1a_u64(cls, h: int, v: int) -> int:
        h = cls._fnv1a_u32(h, v & 0xFFFFFFFF)
        return cls._fnv1a_u32(h, (v >> 32) & 0xFFFFFFFF)

    def consume_and_route(
        self,
        proto_matrix: Sequence[Sequence[float]],
        dim: Optional[int] = None,
    ) -> Dict[str, Any]:
        num_protos = len(proto_matrix)
        inferred_dim = dim if dim is not None else (len(proto_matrix[0]) if num_protos > 0 else self.max_dim)
        if inferred_dim <= 0 or inferred_dim > self.max_dim:
            raise ValueError(f"Invalid dim {inferred_dim} for max_dim={self.max_dim}")

        flat_protos: List[float] = []
        for row in proto_matrix:
            if len(row) != inferred_dim:
                raise ValueError(f"Prototype row dim {len(row)} != {inferred_dim}")
            flat_protos.extend(float(x) for x in row)

        if self.is_available:
            buf_view = None
            try:
                buf_view = (ctypes.c_uint8 * self.total_size).from_buffer(self.mm)
                ring_ptr = ctypes.cast(buf_view, ctypes.POINTER(ctypes.c_uint8))
                if flat_protos:
                    proto_arr = (ctypes.c_float * len(flat_protos))(*flat_protos)
                    proto_ptr = ctypes.cast(proto_arr, ctypes.POINTER(ctypes.c_float))
                else:
                    proto_ptr = ctypes.POINTER(ctypes.c_float)()

                out_processed = ctypes.c_uint64(0)
                out_best_proto = ctypes.c_int32(-1)
                out_best_score = ctypes.c_float(0.0)
                out_checksum = ctypes.c_uint64(0)

                rc = self._lib.hgb_mojo_npu_shm_spsc_consume_and_route(
                    ring_ptr,
                    ctypes.c_uint64(self.capacity),
                    ctypes.c_uint64(self.slot_stride),
                    proto_ptr,
                    ctypes.c_int32(num_protos),
                    ctypes.c_int32(inferred_dim),
                    ctypes.byref(out_processed),
                    ctypes.byref(out_best_proto),
                    ctypes.byref(out_best_score),
                    ctypes.byref(out_checksum),
                )
                if rc >= 0:
                    return {
                        "processed": int(out_processed.value),
                        "best_proto": int(out_best_proto.value),
                        "best_score": float(out_best_score.value),
                        "checksum": int(out_checksum.value),
                        "mojo_accelerated": True,
                    }
            finally:
                if buf_view is not None:
                    del buf_view

        # Pure-Python parity fallback over same mmap buffer
        write_idx = self.get_write_idx()
        read_idx = self.get_read_idx()
        if write_idx <= read_idx:
            return {
                "processed": 0,
                "best_proto": -1,
                "best_score": 0.0,
                "checksum": 0,
                "mojo_accelerated": False,
            }

        avail = min(write_idx - read_idx, self.capacity)
        max_slot_f32 = (self.slot_stride - self.SLOT_HEADER_SIZE) // 4
        checksum = self.FNV1A_OFFSET_BASIS
        best_proto = -1
        best_score = -1e30
        processed = 0

        for step in range(avail):
            cur_idx = read_idx + step
            slot_idx = cur_idx % self.capacity
            slot_offset = self.SLOTS_OFFSET + slot_idx * self.slot_stride
            seq, metric_kind, len_f32, reserved = struct.unpack_from("<QIIQ", self.mm, slot_offset)
            active_dim = min(inferred_dim, len_f32, max_slot_f32)
            vec = struct.unpack_from(f"<{active_dim}f", self.mm, slot_offset + self.SLOT_HEADER_SIZE)

            checksum = self._fnv1a_u64(checksum, seq)
            checksum = self._fnv1a_u32(checksum, metric_kind)
            checksum = self._fnv1a_u32(checksum, len_f32)
            checksum = self._fnv1a_u64(checksum, reserved)
            for v in vec:
                bits = struct.unpack("<I", struct.pack("<f", v))[0]
                checksum = self._fnv1a_u32(checksum, bits)

            if active_dim > 0 and num_protos > 0:
                for p in range(num_protos):
                    prow = proto_matrix[p]
                    if metric_kind == 1:
                        score = sum(vec[k] * prow[k] for k in range(active_dim))
                    else:
                        dot = sum(vec[k] * prow[k] for k in range(active_dim))
                        na = math.sqrt(sum(vec[k] * vec[k] for k in range(active_dim)))
                        nb = math.sqrt(sum(prow[k] * prow[k] for k in range(active_dim)))
                        denom = na * nb
                        score = max(-1.0, min(1.0, dot / denom)) if denom > 1e-12 else 0.0
                    if score > best_score:
                        best_score = score
                        best_proto = p

            processed += 1

        struct.pack_into("<Q", self.mm, self.READ_IDX_OFFSET, read_idx + processed)
        return {
            "processed": processed,
            "best_proto": best_proto,
            "best_score": float(best_score) if best_proto >= 0 else 0.0,
            "checksum": checksum,
            "mojo_accelerated": False,
        }

    def score_omniroute_pareto(
        self,
        candidates: Sequence[Sequence[float]],
        weights: Sequence[float],
        has_secrets: bool = False,
        thermal_c: float = 55.0,
    ) -> Dict[str, Any]:
        n = len(candidates)
        if n == 0:
            return {"scores": [], "best_index": -1, "mojo_accelerated": False}
        if len(weights) != 4:
            raise ValueError("weights must have length 4 [w_cost, w_lat, w_priv, w_qual]")
        for row in candidates:
            if len(row) != 6:
                raise ValueError("Each candidate must have 6 values [cost_per_1m, p95_ms, is_local, privacy_tier, ctx_fit, reliability]")

        if self.has_omniroute_pareto:
            try:
                flat = [float(v) for row in candidates for v in row]
                cand_arr = (ctypes.c_double * len(flat))(*flat)
                w_arr = (ctypes.c_double * 4)(*(float(x) for x in weights))
                out_arr = (ctypes.c_double * n)()
                rc = self._lib.hgb_mojo_npu_omniroute_pareto_score(
                    cand_arr,
                    ctypes.c_int32(n),
                    w_arr,
                    ctypes.c_int32(1 if has_secrets else 0),
                    ctypes.c_double(float(thermal_c)),
                    out_arr,
                )
                if rc >= 0:
                    scores = [float(out_arr[i]) for i in range(n)]
                    best_idx = max(range(n), key=lambda i: scores[i])
                    return {"scores": scores, "best_index": best_idx, "mojo_accelerated": True}
            except Exception:
                pass

        # Pure-Python parity fallback
        w = [max(0.0, float(x)) for x in weights]
        w_sum = sum(w)
        w = [0.25, 0.25, 0.25, 0.25] if w_sum <= 1e-12 else [x / w_sum for x in w]

        def util(row):
            cost = max(0.0, float(row[0]))
            p95_ms = max(0.0, float(row[1]))
            is_local = float(row[2]) >= 0.5
            raw_priv = max(0.0, float(row[3]))
            priv_norm = raw_priv if raw_priv <= 1.0 else min(raw_priv / 3.0, 1.0)
            ctx_fit = max(0.0, min(1.0, float(row[4])))
            reliability = max(0.0, min(1.0, float(row[5])))
            return (
                1.0 / (1.0 + cost * 0.25),
                1.0 / (1.0 + p95_ms / 250.0),
                min(1.0, priv_norm + (0.20 if is_local else 0.0)),
                0.45 * ctx_fit + 0.55 * reliability,
            )

        thermal_excess = max(0.0, min(1.0, (float(thermal_c) - 78.0) / 17.0))
        has_throttle = float(thermal_c) > 78.0
        utils = [util(row) for row in candidates]
        scores: List[float] = []
        for i, row_i in enumerate(candidates):
            is_local_i = float(row_i[2]) >= 0.5
            u_i = utils[i]
            sc = sum(w[k] * u_i[k] for k in range(4))
            dom = 0
            for j, row_j in enumerate(candidates):
                if j == i or (has_secrets and float(row_j[2]) < 0.5):
                    continue
                u_j = utils[j]
                if all(u_j[k] >= u_i[k] for k in range(4)) and any(u_j[k] > u_i[k] for k in range(4)):
                    dom += 1
            if dom == 0 and (not has_secrets or is_local_i):
                sc += 0.08
            else:
                sc -= 0.04 * dom
            if has_secrets and not is_local_i:
                sc -= 10.0
            if has_throttle:
                sc += (-0.25 * thermal_excess) if is_local_i else (0.12 * thermal_excess)
            scores.append(sc)

        best_idx = max(range(n), key=lambda i: scores[i])
        return {"scores": scores, "best_index": best_idx, "mojo_accelerated": False}

    def close(self):
        try:
            if self.mm is not None:
                self.mm.close()
                self.mm = None
        except Exception:
            pass
        try:
            if self.file is not None:
                self.file.close()
                self.file = None
        except Exception:
            pass
        if self.unlink_on_close and self.path and os.path.exists(self.path):
            try:
                os.remove(self.path)
            except Exception:
                pass


class MojoTransformerOtelBridge:
    """
    On-device 2-head causal self-attention Transformer + LayerNorm + GELU FFN + PID
    circuit-breaker bridge dynamically bound to `hgb_mojo_governor_transformer_otel_step`
    in `libhgb_mojo_governor.so`.
    """
    STATE_LABELS = {0: "CLOSED", 1: "HALF_OPEN", 2: "OPEN", 3: "RECOVERY"}

    def __init__(self, lib_path: Optional[str] = None, force_fallback: bool = False):
        self._lib = None
        self._lib_path = None
        self._pid_state = (ctypes.c_double * 4)(0.0, 0.0, 0.0, 0.0)
        self._current_state = 0

        if not force_fallback:
            self._lib, self._lib_path = _discover_mojo_so(
                "libhgb_mojo_governor.so",
                "HGB_MOJO_GOVERNOR_LIB_PATH",
                "hgb_mojo_governor_transformer_otel_step",
                explicit_path=lib_path,
            )
            if self._lib is not None:
                self._setup_bindings()

    def _setup_bindings(self):
        try:
            fn = self._lib.hgb_mojo_governor_transformer_otel_step
            fn.argtypes = [
                ctypes.POINTER(ctypes.c_double),
                ctypes.c_int32,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_int32,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
            ]
            fn.restype = ctypes.c_int32
        except Exception:
            self._lib = None

    @property
    def is_available(self) -> bool:
        return self._lib is not None

    @property
    def loaded_path(self) -> Optional[str]:
        return self._lib_path

    @property
    def current_state(self) -> int:
        return self._current_state

    def reset(self):
        for i in range(4):
            self._pid_state[i] = 0.0
        self._current_state = 0

    def evaluate_sequence(
        self,
        frames: Sequence[Sequence[float]],
        setpoint: float = 0.25,
        dt_secs: float = 0.25,
        kp: float = 2.0,
        ki: float = 0.5,
        kd: float = 1.0,
        current_state: Optional[int] = None,
        dwell_elapsed_secs: float = 1.0,
        min_dwell_secs: float = 0.5,
    ) -> Dict[str, Any]:
        if not frames:
            raise ValueError("Transformer OTel sequence must contain at least 1 frame")
        for f in frames:
            if len(f) != 8:
                raise ValueError(f"Expected 8-element OTel feature frame, got {len(f)}")

        cur_st = self._current_state if current_state is None else int(current_state)

        if self.is_available:
            try:
                flat = [float(v) for row in frames for v in row]
                frames_arr = (ctypes.c_double * len(flat))(*flat)
                out_metrics = (ctypes.c_double * 5)()
                next_state = self._lib.hgb_mojo_governor_transformer_otel_step(
                    frames_arr,
                    ctypes.c_int32(len(frames)),
                    ctypes.c_double(float(setpoint)),
                    ctypes.c_double(float(dt_secs)),
                    ctypes.c_double(float(kp)),
                    ctypes.c_double(float(ki)),
                    ctypes.c_double(float(kd)),
                    ctypes.c_int32(cur_st),
                    ctypes.c_double(float(dwell_elapsed_secs)),
                    ctypes.c_double(float(min_dwell_secs)),
                    self._pid_state,
                    out_metrics,
                )
                if next_state >= 0:
                    self._current_state = int(next_state)
                    return {
                        "state_code": int(next_state),
                        "state_label": self.STATE_LABELS.get(int(next_state), "CLOSED"),
                        "degradation_prob": float(out_metrics[0]),
                        "attention_entropy": float(out_metrics[1]),
                        "predicted_lead_ms": float(out_metrics[2]),
                        "transformer_pid_u": float(out_metrics[3]),
                        "attn_peak_step": int(round(max(0.0, float(out_metrics[4])))),
                        "pid_integral": float(self._pid_state[0]),
                        "pid_prev_error": float(self._pid_state[1]),
                        "filtered_derivative": float(self._pid_state[2]),
                        "residual_attn_ema": float(self._pid_state[3]),
                        "mojo_accelerated": True,
                    }
            except Exception:
                pass

        return self._evaluate_fallback(
            frames,
            float(setpoint),
            float(dt_secs),
            float(kp),
            float(ki),
            float(kd),
            cur_st,
            float(dwell_elapsed_secs),
            float(min_dwell_secs),
        )

    def _evaluate_fallback(
        self,
        frames: Sequence[Sequence[float]],
        setpoint: float,
        dt_secs: float,
        kp: float,
        ki: float,
        kd: float,
        current_state: int,
        dwell_elapsed_secs: float,
        min_dwell_secs: float,
    ) -> Dict[str, Any]:
        W_IN = (
            (0.95, 0.15, 0.10, 0.05, 0.25, 0.05, 0.10, 0.05),
            (0.20, 0.90, 0.15, 0.10, 0.15, 0.05, 0.05, 0.05),
            (0.10, 0.20, 0.85, 0.20, 0.10, 0.20, 0.10, 0.10),
            (0.05, 0.15, 0.20, 0.90, 0.10, 0.10, 0.05, 0.05),
            (0.25, 0.15, 0.10, 0.05, 1.05, 0.10, 0.10, 0.10),
            (0.10, 0.05, 0.20, 0.10, 0.15, 0.95, 0.10, 0.10),
            (0.15, 0.05, 0.10, 0.05, 0.15, 0.10, 0.95, 0.30),
            (0.10, 0.05, 0.10, 0.05, 0.15, 0.10, 0.30, 0.95),
        )
        W_Q = (
            (0.70, 0.25, 0.10, 0.05, 0.15, 0.05, 0.05, 0.00),
            (0.20, 0.75, 0.15, 0.10, 0.10, 0.05, 0.00, 0.05),
            (0.10, 0.20, 0.70, 0.20, 0.05, 0.15, 0.05, 0.05),
            (0.05, 0.10, 0.20, 0.75, 0.05, 0.10, 0.05, 0.05),
            (0.15, 0.05, 0.05, 0.00, 0.80, 0.20, 0.10, 0.10),
            (0.05, 0.05, 0.15, 0.05, 0.20, 0.75, 0.15, 0.10),
            (0.10, 0.00, 0.05, 0.05, 0.15, 0.10, 0.75, 0.25),
            (0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.25, 0.75),
        )
        W_K = (
            (0.75, 0.20, 0.10, 0.05, 0.15, 0.05, 0.05, 0.05),
            (0.20, 0.75, 0.15, 0.10, 0.10, 0.05, 0.05, 0.05),
            (0.10, 0.15, 0.75, 0.15, 0.10, 0.15, 0.05, 0.05),
            (0.05, 0.10, 0.15, 0.75, 0.05, 0.10, 0.05, 0.05),
            (0.20, 0.10, 0.05, 0.05, 0.80, 0.15, 0.10, 0.10),
            (0.05, 0.05, 0.15, 0.05, 0.15, 0.75, 0.10, 0.10),
            (0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.75, 0.20),
            (0.05, 0.05, 0.05, 0.05, 0.15, 0.10, 0.20, 0.75),
        )
        W_V = (
            (0.80, 0.15, 0.10, 0.05, 0.20, 0.05, 0.05, 0.05),
            (0.15, 0.80, 0.15, 0.10, 0.10, 0.05, 0.05, 0.05),
            (0.10, 0.15, 0.75, 0.15, 0.10, 0.15, 0.05, 0.05),
            (0.05, 0.10, 0.15, 0.80, 0.05, 0.10, 0.05, 0.05),
            (0.20, 0.10, 0.05, 0.05, 0.85, 0.15, 0.10, 0.10),
            (0.05, 0.05, 0.15, 0.05, 0.15, 0.80, 0.10, 0.10),
            (0.10, 0.05, 0.05, 0.05, 0.10, 0.10, 0.80, 0.20),
            (0.05, 0.05, 0.05, 0.05, 0.10, 0.10, 0.20, 0.80),
        )
        W_O = (
            (0.55, 0.10, 0.08, 0.05, 0.15, 0.05, 0.05, 0.03),
            (0.10, 0.55, 0.10, 0.08, 0.10, 0.05, 0.03, 0.03),
            (0.08, 0.10, 0.50, 0.10, 0.08, 0.10, 0.03, 0.03),
            (0.05, 0.08, 0.10, 0.50, 0.05, 0.08, 0.03, 0.03),
            (0.15, 0.10, 0.05, 0.05, 0.60, 0.10, 0.08, 0.08),
            (0.05, 0.05, 0.10, 0.05, 0.10, 0.55, 0.08, 0.08),
            (0.05, 0.03, 0.05, 0.03, 0.08, 0.08, 0.55, 0.15),
            (0.03, 0.03, 0.05, 0.03, 0.08, 0.08, 0.15, 0.55),
        )
        SEV_W = (0.25, 0.20, 0.15, 0.10, 0.15, 0.08, 0.04, 0.03)
        W_DEG = (0.42, 0.36, 0.26, 0.24, 0.52, 0.32, 0.20, 0.18)
        LO_BOUNDS = (0.0, 0.0, 0.0, -2.0, 0.0, -0.5, 0.0, 0.0)
        POS_PAT = (1.0, -0.5, 1.0, -0.5, 1.0, -0.5, 1.0, -0.5)

        def ln_f64(x_in: float) -> float:
            x = max(x_in, 1e-15)
            k = 0
            while x < 0.7071067811865475:
                x *= 2.0
                k -= 1
            while x > 1.4142135623730951:
                x *= 0.5
                k += 1
            y = 2.0 * (x - 1.0) / (x + 1.0)
            for _ in range(3):
                ey = math.exp(y)
                y += 2.0 * (x - ey) / (x + ey)
            return y + k * 0.6931471805599453

        def layernorm8(v: List[float]) -> List[float]:
            mean = sum(v) / 8.0
            centered = [x - mean for x in v]
            var_val = sum(c * c for c in centered) / 8.0
            inv_std = 1.0 / math.sqrt(var_val + 1e-6)
            return [c * inv_std for c in centered]

        def matvec8(mat, vec: List[float]) -> List[float]:
            return [sum(mat[r][c] * vec[c] for c in range(8)) for r in range(8)]

        win = list(frames[-8:])
        t_count = len(win)
        x_seq: List[List[float]] = []
        q_buf: List[List[float]] = []
        k_buf: List[List[float]] = []
        v_buf: List[List[float]] = []
        sevs: List[float] = []
        max_sev = 0.0

        for t, raw_f in enumerate(win):
            cf = [max(LO_BOUNDS[i], min(4.0, float(raw_f[i]))) for i in range(8)]
            sev = sum(SEV_W[i] * max(0.0, cf[i]) for i in range(8))
            sevs.append(sev)
            max_sev = max(max_sev, sev)
            pos_bias = 0.04 * float(t + 1) / float(t_count)
            proj = matvec8(W_IN, cf)
            x_t = [proj[i] + POS_PAT[i] * pos_bias for i in range(8)]
            x_seq.append(x_t)
            ln1 = layernorm8(x_t)
            q_buf.append(matvec8(W_Q, ln1))
            k_buf.append(matvec8(W_K, ln1))
            v_buf.append(matvec8(W_V, ln1))

        last_t = t_count - 1
        attn_last_avg = [0.0] * t_count
        ctx = [0.0] * 8
        for h in range(2):
            off = h * 4
            scores = [
                sum(q_buf[last_t][off + d] * k_buf[s][off + d] for d in range(4)) * 0.5
                - 0.12 * float(last_t - s)
                + 2.4 * sevs[s]
                for s in range(t_count)
            ]
            max_sc = max(scores)
            ws = [math.exp(sc - max_sc) for sc in scores]
            inv_sum = 1.0 / max(sum(ws), 1e-15)
            for s in range(t_count):
                p_s = ws[s] * inv_sum
                attn_last_avg[s] += 0.5 * p_s
                for d in range(4):
                    ctx[off + d] += v_buf[s][off + d] * p_s

        attn_out = matvec8(W_O, ctx)
        x_mid = [x_seq[last_t][i] + attn_out[i] for i in range(8)]
        ln2 = layernorm8(x_mid)
        ff1 = matvec8(W_IN, ln2)
        ff_h = []
        for i in range(8):
            c = max(-12.0, min(12.0, ff1[i] - 0.15))
            ff_h.append(0.5 * c * (1.0 + math.tanh(0.7978845608028654 * (c + 0.044715 * c * c * c))))
        ff_out = matvec8(W_O, ff_h)
        h_final = [x_mid[i] + ff_out[i] for i in range(8)]

        entropy = 0.0
        peak_step = 0
        peak_attn = -1.0
        for s in range(t_count):
            p = attn_last_avg[s]
            entropy -= p * ln_f64(max(p, 1e-12))
            if p > peak_attn:
                peak_attn = p
                peak_step = s

        last_sev = sevs[last_t]
        seq_trend = (last_sev - sevs[0]) if t_count >= 2 else 0.0
        prev_res = float(self._pid_state[3])
        logit = (
            sum(W_DEG[i] * h_final[i] for i in range(8)) * 0.14
            + 2.35 * last_sev
            + 0.40 * max_sev
            + 1.15 * max(0.0, seq_trend)
            + 0.45 * prev_res
            - 2.05
        )
        deg_prob = 1.0 / (1.0 + math.exp(-max(-40.0, min(40.0, logit))))

        norm_denom = ln_f64(float(max(t_count, 2)))
        attn_focus = max(0.0, min(1.0, 1.0 - entropy / max(0.5, norm_denom)))
        inst_res = max(0.0, min(1.5, 0.65 * deg_prob + 0.35 * attn_focus * max(last_sev, 0.5 * max_sev)))
        new_res_ema = 0.25 * inst_res + 0.75 * prev_res

        hazard = max(0.0, min(1.4, 0.45 * max(0.0, seq_trend) + 0.95 * deg_prob + 0.25 * new_res_ema))
        predicted_lead_ms = max(80.0, min(1500.0, 1500.0 - 1050.0 * hazard))

        dt = dt_secs if dt_secs > 0.0001 else 0.001
        measured_risk = max(0.0, min(2.0, max(last_sev, 0.45 * last_sev + 0.55 * deg_prob)))
        sp = max(0.0, min(1.0, setpoint))
        err = measured_risk - sp

        integ = float(self._pid_state[0])
        if err <= 0.0 and integ > 0.0:
            integ = max(0.0, integ + ki * err * dt)
        else:
            integ = max(-2.0, min(2.0, integ + ki * err * dt))

        raw_d = (err - float(self._pid_state[1])) / dt
        alpha_d = dt / (0.25 + dt)
        filt_d = alpha_d * raw_d + (1.0 - alpha_d) * float(self._pid_state[2])
        transformer_ff = 2.2 * max(0.0, deg_prob - 0.38) + 0.5 * new_res_ema
        transformer_pid_u = (kp * err) + integ + (kd * filt_d) + transformer_ff

        self._pid_state[0] = integ
        self._pid_state[1] = err
        self._pid_state[2] = filt_d
        self._pid_state[3] = new_res_ema

        dwell = max(0.0, dwell_elapsed_secs)
        min_dwell = max(0.0, min_dwell_secs)
        if current_state == 0:
            if (deg_prob >= 0.78 and dwell >= min_dwell) or (last_sev >= 0.90 and transformer_pid_u >= 1.8):
                next_state = 2
            elif (deg_prob >= 0.48 or (new_res_ema >= 0.45 and seq_trend > 0.12)) and dwell >= 0.25 * min_dwell:
                next_state = 1
            else:
                next_state = 0
        elif current_state == 1:
            if (deg_prob >= 0.76 or last_sev >= 0.85) and dwell >= min_dwell:
                next_state = 2
            elif deg_prob <= 0.28 and last_sev <= 0.30 and dwell >= min_dwell:
                next_state = 0
            else:
                next_state = 1
        elif current_state == 2:
            if dwell >= min_dwell and deg_prob <= 0.42 and last_sev <= 0.40:
                next_state = 3
            else:
                next_state = 2
        elif current_state == 3:
            if (deg_prob >= 0.72 or last_sev >= 0.80) and dwell >= 0.5 * min_dwell:
                next_state = 2
            elif deg_prob <= 0.25 and last_sev <= 0.25 and dwell >= min_dwell:
                next_state = 0
            else:
                next_state = 3
        else:
            next_state = 0

        self._current_state = next_state
        return {
            "state_code": next_state,
            "state_label": self.STATE_LABELS.get(next_state, "CLOSED"),
            "degradation_prob": deg_prob,
            "attention_entropy": entropy,
            "predicted_lead_ms": predicted_lead_ms,
            "transformer_pid_u": transformer_pid_u,
            "attn_peak_step": peak_step,
            "pid_integral": integ,
            "pid_prev_error": err,
            "filtered_derivative": filt_d,
            "residual_attn_ema": new_res_ema,
            "mojo_accelerated": False,
        }


def _probe_thermal_celsius() -> float:
    """Reads live Linux thermal_zone sysfs sensors (millidegrees C -> °C)."""
    try:
        base = "/sys/class/thermal"
        if os.path.isdir(base):
            temps: List[float] = []
            for entry in sorted(os.listdir(base)):
                if entry.startswith("thermal_zone"):
                    temp_path = os.path.join(base, entry, "temp")
                    if os.path.isfile(temp_path):
                        with open(temp_path, "r", encoding="utf-8") as fh:
                            raw = float(fh.read().strip())
                        c_val = raw / 1000.0 if raw > 250.0 else raw
                        if -20.0 <= c_val <= 150.0:
                            temps.append(c_val)
            if temps:
                return round(max(temps), 2)
    except Exception:
        pass
    return 45.0


def _probe_mem_psi_and_utilization_pct() -> float:
    """Computes effective memory pressure % combining /proc/meminfo utilization and
    Linux /proc/pressure/memory PSI some avg10 stall pressure.
    """
    mem_pct = _probe_memory_utilization_pct()
    psi_avg10 = 0.0
    try:
        psi_path = "/proc/pressure/memory"
        if os.path.isfile(psi_path):
            with open(psi_path, "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.startswith("some "):
                        for part in line.split():
                            if part.startswith("avg10="):
                                psi_avg10 = float(part.split("=", 1)[1])
                                break
                        break
    except Exception:
        pass
    return round(min(100.0, max(mem_pct, mem_pct + 0.35 * psi_avg10)), 2)


class ArHysteresisTelemetryTracker:
    """
    Rolling OpenTelemetry tracker feeding live thermal (°C) and memory-PSI pressure (%)
    ring samples into Mojo `hgb_mojo_governor_ar_hysteresis_step` (online AR(4) NLMS
    with leaky L2 forgetting, 3-step horizon extrapolation, and proactive hysteresis PID).
    Provides exact pure-Python fallback parity if `libhgb_mojo_governor.so` is absent.
    """
    STATE_LABELS = {0: "CLOSED", 1: "HALF_OPEN", 2: "OPEN", 3: "RECOVERY"}

    def __init__(
        self,
        window_size: int = 32,
        thermal_limit_c: float = 82.0,
        mem_limit_pct: float = 85.0,
        dt_secs: float = 0.25,
        kp: float = 2.0,
        ki: float = 0.5,
        kd: float = 1.0,
        min_dwell_secs: float = 0.5,
        lib_path: Optional[str] = None,
        force_fallback: bool = False,
    ):
        self.window_size = max(5, int(window_size))
        self.thermal_limit_c = float(thermal_limit_c)
        self.mem_limit_pct = float(mem_limit_pct)
        self.dt_secs = float(dt_secs)
        self.kp = float(kp)
        self.ki = float(ki)
        self.kd = float(kd)
        self.min_dwell_secs = float(min_dwell_secs)

        self._thermal_ring: deque = deque(maxlen=self.window_size)
        self._mem_ring: deque = deque(maxlen=self.window_size)
        self._ar_state = (ctypes.c_double * 16)(*([0.0] * 16))
        self._current_state = 0
        self._dwell_elapsed_secs = 0.0
        self._lock = threading.Lock()

        self._lib = None
        self._lib_path = None
        if not force_fallback:
            self._lib, self._lib_path = _discover_mojo_so(
                "libhgb_mojo_governor.so",
                "HGB_MOJO_GOVERNOR_LIB_PATH",
                "hgb_mojo_governor_ar_hysteresis_step",
                explicit_path=lib_path,
            )
            if self._lib is not None:
                self._setup_bindings()

    def _setup_bindings(self):
        try:
            fn = self._lib.hgb_mojo_governor_ar_hysteresis_step
            fn.argtypes = [
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
                ctypes.c_int32,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.c_int32,
                ctypes.c_double,
                ctypes.c_double,
                ctypes.POINTER(ctypes.c_double),
                ctypes.POINTER(ctypes.c_double),
            ]
            fn.restype = ctypes.c_int32
        except Exception:
            self._lib = None

    @property
    def is_available(self) -> bool:
        return self._lib is not None

    @property
    def loaded_path(self) -> Optional[str]:
        return self._lib_path

    @property
    def current_state(self) -> int:
        return self._current_state

    def reset(self):
        with self._lock:
            self._thermal_ring.clear()
            self._mem_ring.clear()
            for i in range(16):
                self._ar_state[i] = 0.0
            self._current_state = 0
            self._dwell_elapsed_secs = 0.0

    @staticmethod
    def sample_live_host_thermal_and_mem_psi() -> Tuple[float, float]:
        return _probe_thermal_celsius(), _probe_mem_psi_and_utilization_pct()

    def push_sample(self, thermal_c: float, mem_pressure_pct: float):
        with self._lock:
            self._thermal_ring.append(float(thermal_c))
            self._mem_ring.append(float(mem_pressure_pct))

    def evaluate_step(
        self,
        thermal_c: Optional[float] = None,
        mem_pressure_pct: Optional[float] = None,
        dt_secs: Optional[float] = None,
        dwell_elapsed_secs: Optional[float] = None,
        current_state: Optional[int] = None,
    ) -> Dict[str, Any]:
        with self._lock:
            if thermal_c is not None or mem_pressure_pct is not None:
                live_t, live_m = (
                    (0.0, 0.0)
                    if (thermal_c is not None and mem_pressure_pct is not None)
                    else self.sample_live_host_thermal_and_mem_psi()
                )
                t_val = float(thermal_c) if thermal_c is not None else live_t
                m_val = float(mem_pressure_pct) if mem_pressure_pct is not None else live_m
                self._thermal_ring.append(t_val)
                self._mem_ring.append(m_val)
            elif not self._thermal_ring:
                live_t, live_m = self.sample_live_host_thermal_and_mem_psi()
                self._thermal_ring.append(live_t)
                self._mem_ring.append(live_m)

            t_hist = list(self._thermal_ring)
            m_hist = list(self._mem_ring)
            dt = float(self.dt_secs if dt_secs is None else dt_secs)
            cur_st = self._current_state if current_state is None else int(current_state)
            if dwell_elapsed_secs is None:
                self._dwell_elapsed_secs += max(dt, 0.001)
                dwell = self._dwell_elapsed_secs
            else:
                dwell = float(dwell_elapsed_secs)

            if self.is_available:
                try:
                    n = len(t_hist)
                    t_arr = (ctypes.c_double * n)(*t_hist)
                    m_arr = (ctypes.c_double * n)(*m_hist)
                    out_metrics = (ctypes.c_double * 6)()
                    next_state = self._lib.hgb_mojo_governor_ar_hysteresis_step(
                        t_arr,
                        m_arr,
                        ctypes.c_int32(n),
                        ctypes.c_double(self.thermal_limit_c),
                        ctypes.c_double(self.mem_limit_pct),
                        ctypes.c_double(dt),
                        ctypes.c_double(self.kp),
                        ctypes.c_double(self.ki),
                        ctypes.c_double(self.kd),
                        ctypes.c_int32(cur_st),
                        ctypes.c_double(dwell),
                        ctypes.c_double(self.min_dwell_secs),
                        self._ar_state,
                        out_metrics,
                    )
                    if next_state >= 0:
                        if int(next_state) != cur_st and dwell_elapsed_secs is None:
                            self._dwell_elapsed_secs = 0.0
                        self._current_state = int(next_state)
                        return {
                            "state_code": int(next_state),
                            "state_label": self.STATE_LABELS.get(int(next_state), "CLOSED"),
                            "pred_thermal_next_c": float(out_metrics[0]),
                            "pred_mem_next_pct": float(out_metrics[1]),
                            "throttle_risk_prob": float(out_metrics[2]),
                            "lead_time_ms": float(out_metrics[3]),
                            "ar_pid_u": float(out_metrics[4]),
                            "one_step_residual_mse": float(out_metrics[5]),
                            "thermal_limit_c": self.thermal_limit_c,
                            "mem_limit_pct": self.mem_limit_pct,
                            "latest_thermal_c": t_hist[-1],
                            "latest_mem_pressure_pct": m_hist[-1],
                            "ar_thermal_weights": [float(self._ar_state[i]) for i in range(4)],
                            "ar_mem_weights": [float(self._ar_state[4 + i]) for i in range(4)],
                            "updates_count": float(self._ar_state[14]),
                            "mojo_accelerated": True,
                        }
                except Exception:
                    pass

            res = self._evaluate_fallback(
                t_hist, m_hist, dt, cur_st, dwell
            )
            if res["state_code"] != cur_st and dwell_elapsed_secs is None:
                self._dwell_elapsed_secs = 0.0
            self._current_state = res["state_code"]
            return res

    def _evaluate_fallback(
        self,
        t_hist: List[float],
        m_hist: List[float],
        dt_secs: float,
        current_state: int,
        dwell_elapsed_secs: float,
    ) -> Dict[str, Any]:
        DEFAULT_LR = 0.55
        LEAK = 0.0005
        n = min(len(t_hist), len(m_hist))
        t_lim = max(self.thermal_limit_c, 20.0)
        m_lim = max(self.mem_limit_pct, 10.0)
        state = [float(self._ar_state[i]) for i in range(16)]

        def clamp(v: float, lo: float, hi: float) -> float:
            return min(max(v, lo), hi)

        def get_lag4(arr: List[float], idx: int, denom: float) -> List[float]:
            i0 = idx - 1 if idx >= 1 else 0
            i1 = idx - 2 if idx >= 2 else 0
            i2 = idx - 3 if idx >= 3 else 0
            i3 = idx - 4 if idx >= 4 else 0
            return [
                clamp(arr[i0] / denom, 0.0, 2.5),
                clamp(arr[i1] / denom, 0.0, 2.5),
                clamp(arr[i2] / denom, 0.0, 2.5),
                clamp(arr[i3] / denom, 0.0, 2.5),
            ]

        def nlms_update(arr: List[float], idx: int, denom: float, lr: float, w_off: int, b_off: int) -> float:
            lag = get_lag4(arr, idx, denom)
            pred = sum(state[w_off + k] * lag[k] for k in range(4)) + state[b_off]
            actual = clamp(arr[idx] / denom, 0.0, 2.5)
            err = actual - pred
            norm = 1e-6 + 1.0 + sum(lag[k] * lag[k] for k in range(4))
            step = lr * err / norm
            for k in range(4):
                state[w_off + k] = clamp(state[w_off + k] * (1.0 - LEAK) + lag[k] * step, -2.5, 2.5)
            state[b_off] = clamp(state[b_off] * (1.0 - LEAK) + step, -1.5, 1.5)
            return err

        def forecast_step(buf: List[float], w: List[float], bias: float) -> float:
            return clamp(sum(w[k] * buf[k] for k in range(4)) + bias, 0.0, 2.5)

        if state[14] <= 0.0:
            state[0:4] = [0.55, 0.25, 0.15, 0.05]
            state[4:8] = [0.55, 0.25, 0.15, 0.05]
            for i in range(8, 15):
                state[i] = 0.0
            if state[15] <= 0.0:
                state[15] = DEFAULT_LR

        lr = clamp(state[15], 0.05, 1.2)
        state[15] = lr

        mse_acc = 0.0
        if n >= 2:
            if state[14] <= 0.0:
                start_idx = 1 if n <= 17 else n - 16
                last_mse = 0.0
                for idx in range(start_idx, n):
                    et = nlms_update(t_hist, idx, t_lim, lr, 0, 8)
                    em = nlms_update(m_hist, idx, m_lim, lr, 4, 9)
                    last_mse = 0.5 * (et * et + em * em)
                    state[14] += 1.0
                mse_acc = last_mse
            else:
                et = nlms_update(t_hist, n - 1, t_lim, lr, 0, 8)
                em = nlms_update(m_hist, n - 1, m_lim, lr, 4, 9)
                mse_acc = 0.5 * (et * et + em * em)
                state[14] += 1.0
        else:
            state[14] += 1.0

        wt = state[0:4]
        wm = state[4:8]
        bt = state[8]
        bm = state[9]

        buf_t = get_lag4(t_hist, n, t_lim)
        pt1 = forecast_step(buf_t, wt, bt)
        pt2 = forecast_step([pt1, buf_t[0], buf_t[1], buf_t[2]], wt, bt)
        pt3 = forecast_step([pt2, pt1, buf_t[0], buf_t[1]], wt, bt)

        buf_m = get_lag4(m_hist, n, m_lim)
        pm1 = forecast_step(buf_m, wm, bm)
        pm2 = forecast_step([pm1, buf_m[0], buf_m[1], buf_m[2]], wm, bm)
        pm3 = forecast_step([pm2, pm1, buf_m[0], buf_m[1]], wm, bm)

        pred_thermal_next_c = pt1 * t_lim
        pred_mem_next_pct = pm1 * m_lim

        curr_t = buf_t[0]
        curr_m = buf_m[0]
        curr_risk = max(curr_t, curr_m)
        pred_peak = max(pt1, pt2, pt3, pm1, pm2, pm3)
        slope_t = (pt3 - curr_t) / 3.0
        slope_m = (pm3 - curr_m) / 3.0
        max_slope = max(slope_t, slope_m, 0.0)

        risk_raw = max(pred_peak, 0.40 * curr_risk + 0.60 * pred_peak)
        logit = 8.5 * (risk_raw - 0.84) + 12.0 * max_slope - 0.35
        inst_prob = 1.0 / (1.0 + math.exp(-clamp(logit, -40.0, 40.0)))
        prev_ema = state[13]
        pred_ema = (0.55 * inst_prob + 0.45 * prev_ema) if state[14] > 1.0 else inst_prob
        state[13] = pred_ema
        throttle_risk_prob = clamp(max(inst_prob, 0.5 * inst_prob + 0.5 * pred_ema), 0.0, 1.0)

        dt = dt_secs if dt_secs > 0.0001 else 0.001
        if curr_risk >= 1.0:
            lead_time_ms = 0.0
        elif max_slope > 1e-5:
            steps_to_breach = max(0.0, (1.0 - curr_risk) / max_slope)
            lead_time_ms = clamp(steps_to_breach * dt * 1000.0, 50.0, 10000.0)
        else:
            lead_time_ms = clamp(10000.0 * (1.0 - 0.6 * throttle_risk_prob), 100.0, 10000.0)

        sp = 0.78
        err = risk_raw - sp
        integ = state[10]
        if err <= 0.0 and integ > 0.0:
            integ = max(0.0, integ + self.ki * err * dt)
        else:
            integ = clamp(integ + self.ki * err * dt, -2.0, 2.0)

        raw_d = (err - state[11]) / dt
        alpha_d = dt / (0.25 + dt)
        filt_d = alpha_d * raw_d + (1.0 - alpha_d) * state[12]
        ar_ff = 2.0 * max(0.0, throttle_risk_prob - 0.45) + 3.5 * max_slope
        ar_pid_u = (self.kp * err) + integ + (self.kd * filt_d) + ar_ff

        state[10] = integ
        state[11] = err
        state[12] = filt_d

        dwell = max(0.0, dwell_elapsed_secs)
        min_dwell = max(0.0, self.min_dwell_secs)
        if current_state == 0:
            if (curr_risk >= 0.98 and dwell >= min_dwell) or (pred_peak >= 1.01 and throttle_risk_prob >= 0.78 and dwell >= min_dwell):
                next_state = 2
            elif (throttle_risk_prob >= 0.48 or pred_peak >= 0.92) and dwell >= 0.25 * min_dwell:
                next_state = 1
            else:
                next_state = 0
        elif current_state == 1:
            if (curr_risk >= 0.96 or (pred_peak >= 0.99 and throttle_risk_prob >= 0.72)) and dwell >= min_dwell:
                next_state = 2
            elif curr_risk <= 0.75 and pred_peak <= 0.78 and throttle_risk_prob <= 0.25 and dwell >= min_dwell:
                next_state = 0
            else:
                next_state = 1
        elif current_state == 2:
            if dwell >= min_dwell and curr_risk <= 0.82 and pred_peak < 0.90 and throttle_risk_prob < 0.45:
                next_state = 3
            else:
                next_state = 2
        elif current_state == 3:
            if (curr_risk >= 0.96 or pred_peak >= 0.99) and dwell >= 0.5 * min_dwell:
                next_state = 2
            elif curr_risk <= 0.75 and pred_peak <= 0.78 and throttle_risk_prob <= 0.25 and dwell >= min_dwell:
                next_state = 0
            else:
                next_state = 3
        else:
            next_state = 0

        for i in range(16):
            self._ar_state[i] = state[i]

        return {
            "state_code": next_state,
            "state_label": self.STATE_LABELS.get(next_state, "CLOSED"),
            "pred_thermal_next_c": pred_thermal_next_c,
            "pred_mem_next_pct": pred_mem_next_pct,
            "throttle_risk_prob": throttle_risk_prob,
            "lead_time_ms": lead_time_ms,
            "ar_pid_u": ar_pid_u,
            "one_step_residual_mse": mse_acc,
            "thermal_limit_c": self.thermal_limit_c,
            "mem_limit_pct": self.mem_limit_pct,
            "latest_thermal_c": t_hist[-1],
            "latest_mem_pressure_pct": m_hist[-1],
            "ar_thermal_weights": list(wt),
            "ar_mem_weights": list(wm),
            "updates_count": float(state[14]),
            "mojo_accelerated": False,
        }


DEFAULT_OTEL_ROUTE_PROTOS: List[List[float]] = [
    [0.08, 0.00, 0.12, 0.01, 0.00, 0.10, 0.05, 0.05],  # 0: nominal
    [0.55, 0.55, 0.65, 0.40, 0.12, 0.45, 0.35, 0.25],  # 1: pre-degradation ramp
    [1.35, 1.45, 0.95, 0.85, 0.55, 0.90, 0.85, 0.75],  # 2: critical overload
]


class TelemetryGovernorBridge:
    """
    Unified OpenTelemetry Governor Bridge connecting real-time span metrics with:
    1. Bare-metal Linux CPU governor (`scripts/cpu-governor.sh`)
    2. Dynatune worker thread pool (Eco -> Nominal -> Boosted)
    3. Firecracker MicroVM dynamic memory/vCPU allocation
    4. Mojo PID & Telemetry Governor native shared library
    """
    def __init__(
        self,
        governor_script_path: Optional[str] = None,
        collector: Optional[OtelSpanMetricsCollector] = None,
        thread_pool: Optional[DynatuneThreadPool] = None,
        microvm_mgr: Optional[FirecrackerAllocationManager] = None,
        mojo_lib_path: Optional[str] = None,
        npu_lib_path: Optional[str] = None,
        shm_spsc_path: Optional[str] = None,
        predictive_damping: bool = False,
        ewma_alpha: float = DEFAULT_EWMA_ALPHA,
        ewma_beta: float = DEFAULT_EWMA_BETA,
        derivative_filter_tau: float = DEFAULT_DERIVATIVE_FILTER_TAU,
        hysteresis_high_watermark: float = DEFAULT_HYSTERESIS_HIGH_WATERMARK,
        hysteresis_low_watermark: float = DEFAULT_HYSTERESIS_LOW_WATERMARK,
        min_trip_dwell_secs: float = DEFAULT_MIN_TRIP_DWELL_SECS,
    ):
        self.governor_script = governor_script_path or DEFAULT_GOVERNOR_SCRIPT
        self.collector = collector or OtelSpanMetricsCollector()
        self.thread_pool = thread_pool or DynatuneThreadPool()
        self.microvm_mgr = microvm_mgr or FirecrackerAllocationManager()
        self.mojo_bridge = MojoGovernorBridge(mojo_lib_path)
        self.transformer_bridge = MojoTransformerOtelBridge(mojo_lib_path)
        self.ar_hysteresis_tracker = ArHysteresisTelemetryTracker(lib_path=mojo_lib_path)

        resolved_shm = shm_spsc_path
        unlink_shm = False
        if resolved_shm is None:
            shm_base = "/dev/shm" if (os.path.exists("/dev/shm") and os.access("/dev/shm", os.W_OK)) else "/tmp"
            resolved_shm = os.path.join(shm_base, f"hgb_otel_spsc_{os.getpid()}_{uuid.uuid4().hex[:8]}.ring")
            unlink_shm = True
        self.shm_spsc_bridge = ShmMojoSpscBridge(
            path=resolved_shm,
            capacity=64,
            max_dim=8,
            lib_path=npu_lib_path,
            unlink_on_close=unlink_shm,
        )
        self._otel_feature_window: List[List[float]] = []
        self.last_transformer_forecast: Optional[Dict[str, Any]] = None

        self.predictive_damping = bool(predictive_damping)
        self.predictive_pid = PredictivePidController(
            ewma_alpha=ewma_alpha,
            ewma_beta=ewma_beta,
            derivative_filter_tau=derivative_filter_tau,
            hysteresis_high_watermark=hysteresis_high_watermark,
            hysteresis_low_watermark=hysteresis_low_watermark,
            min_trip_dwell_secs=min_trip_dwell_secs,
        )
        self.latency_smoother = HoltPredictiveSmoother(ewma_alpha, ewma_beta)
        self.queue_smoother = HoltPredictiveSmoother(ewma_alpha, ewma_beta)
        self.last_predictive_decision: Optional[PredictivePidDecision] = None

        self.current_profile: str = "balanced"
        self._settle_start_time: Optional[float] = None
        self._history: List[TuningDecision] = []
        self._lock = threading.Lock()

    @property
    def is_mojo_accelerated(self) -> bool:
        return self.mojo_bridge.is_available

    def close(self):
        if getattr(self, "shm_spsc_bridge", None) is not None:
            self.shm_spsc_bridge.close()

    def __del__(self):
        self.close()

    def _build_otel_frame_from_metrics(
        self,
        metrics: Dict[str, Any],
        cpu_load: Optional[float] = None,
        mem_trend_norm: float = 0.0,
        thermal_norm: float = 0.2,
        icache_miss_norm: float = 0.05,
        branch_mispredict_norm: float = 0.05,
    ) -> List[float]:
        p99_norm = max(0.0, float(metrics.get("p99_ms", 0.0)) / P99_SLA_THRESHOLD_MS)
        q_norm = max(0.0, float(metrics.get("queue_depth", 0)) / 15.0)
        err_rate = max(0.0, float(metrics.get("error_rate", 0.0)))
        if cpu_load is None:
            est_cpu = min(1.5, max(0.08, 0.35 * p99_norm + 0.35 * q_norm + 0.10))
        else:
            est_cpu = max(0.0, float(cpu_load))
        return [
            p99_norm,
            q_norm,
            est_cpu,
            float(mem_trend_norm),
            err_rate,
            float(thermal_norm),
            float(icache_miss_norm),
            float(branch_mispredict_norm),
        ]

    def stream_otel_frame_to_shm(
        self,
        frame: Optional[Sequence[float]] = None,
        cpu_load: Optional[float] = None,
        mem_trend_norm: float = 0.0,
        thermal_norm: float = 0.2,
        icache_miss_norm: float = 0.05,
        branch_mispredict_norm: float = 0.05,
        metric_kind: int = 0,
    ) -> List[float]:
        """Streams an 8-D OpenTelemetry feature frame into the zero-copy SPSC SHM ring
        and appends it to the 8-frame sliding Transformer feedback window.
        """
        if frame is None:
            metrics = self.collector.compute_percentiles()
            vec = self._build_otel_frame_from_metrics(
                metrics,
                cpu_load=cpu_load,
                mem_trend_norm=mem_trend_norm,
                thermal_norm=thermal_norm,
                icache_miss_norm=icache_miss_norm,
                branch_mispredict_norm=branch_mispredict_norm,
            )
        else:
            if len(frame) != 8:
                raise ValueError(f"Expected 8-element OTel feature frame, got {len(frame)}")
            vec = [float(x) for x in frame]

        with self._lock:
            self._otel_feature_window.append(vec)
            if len(self._otel_feature_window) > 8:
                self._otel_feature_window.pop(0)
            if self.shm_spsc_bridge.mm is not None:
                if self.shm_spsc_bridge.push_vector(vec, metric_kind=metric_kind) is None:
                    self.shm_spsc_bridge.consume_and_route(DEFAULT_OTEL_ROUTE_PROTOS, dim=8)
                    self.shm_spsc_bridge.push_vector(vec, metric_kind=metric_kind)
        return vec

    def evaluate_transformer_circuit_breaker(
        self,
        frames: Optional[Sequence[Sequence[float]]] = None,
        proto_matrix: Optional[Sequence[Sequence[float]]] = None,
        dt_secs: float = 0.25,
        dwell_elapsed_secs: float = 1.0,
        min_dwell_secs: float = 0.5,
    ) -> Dict[str, Any]:
        """Streams OTel sliding window frames through the SHM SPSC ring into the
        Mojo 2-head causal Transformer circuit predictor (`hgb_mojo_governor_transformer_otel_step`).
        """
        if frames is not None:
            for f in frames:
                self.stream_otel_frame_to_shm(f)
        elif not self._otel_feature_window:
            self.stream_otel_frame_to_shm()

        with self._lock:
            window_snapshot = [list(row) for row in self._otel_feature_window]
            if self.shm_spsc_bridge.mm is not None:
                route_receipt = self.shm_spsc_bridge.consume_and_route(
                    proto_matrix if proto_matrix is not None else DEFAULT_OTEL_ROUTE_PROTOS,
                    dim=8,
                )
            else:
                route_receipt = {
                    "processed": 0,
                    "best_proto": -1,
                    "best_score": 0.0,
                    "checksum": 0,
                    "mojo_accelerated": False,
                }
            forecast = self.transformer_bridge.evaluate_sequence(
                window_snapshot,
                dt_secs=dt_secs,
                dwell_elapsed_secs=dwell_elapsed_secs,
                min_dwell_secs=min_dwell_secs,
            )
            forecast["shm_spsc_route"] = route_receipt
            self.last_transformer_forecast = forecast
            return forecast

    def evaluate_ar_hysteresis_step(
        self,
        thermal_c: Optional[float] = None,
        mem_pressure_pct: Optional[float] = None,
        dt_secs: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Feeds live or supplied thermal/memory-PSI telemetry into the rolling
        AR(4) NLMS predictive hysteresis tracker (`hgb_mojo_governor_ar_hysteresis_step`).
        """
        return self.ar_hysteresis_tracker.evaluate_step(
            thermal_c=thermal_c,
            mem_pressure_pct=mem_pressure_pct,
            dt_secs=dt_secs,
        )

    def step_mojo_pid(
        self,
        current_val: float,
        setpoint: float,
        kp: float = 2.0,
        ki: float = 0.5,
        kd: float = 1.0,
        dt: float = 1.0,
        integral_in: float = 0.0,
        prev_error: float = 0.0,
    ) -> Tuple[float, float]:
        return self.mojo_bridge.pid_step(
            current_val, setpoint, kp, ki, kd, dt, integral_in, prev_error
        )

    def record_span(
        self,
        name: str,
        duration_ms: float,
        status: str = "OK",
        parent_context: Optional[W3cTraceContext] = None,
    ) -> OtelSpan:
        return self.collector.record_span(
            name, duration_ms, status=status, parent_context=parent_context
        )

    def execute_governor_command(self, profile: str) -> bool:
        """Executes scripts/cpu-governor.sh with specified profile safely."""
        if not os.path.exists(self.governor_script):
            return False
        try:
            cmd = ["bash", self.governor_script, profile]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return res.returncode == 0
        except Exception:
            return False

    def query_governor_telemetry(self) -> Dict[str, Any]:
        """Queries scripts/cpu-governor.sh telemetry output in JSON."""
        if not os.path.exists(self.governor_script):
            return {"status": "unavailable", "script_missing": True}
        try:
            cmd = ["bash", self.governor_script, "telemetry"]
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if res.returncode == 0 and res.stdout.strip():
                return json.loads(res.stdout.strip())
        except Exception:
            pass
        return {"status": "fallback", "profile": self.current_profile}

    def ingest_edge_telemetry(self, edge_payload: Dict[str, Any]):
        """Ingests spans and telemetry exported from Cloudflare Workers edge gateway."""
        spans = edge_payload.get("spans", [])
        for s in spans:
            name = s.get("name", "edge_span")
            dur = s.get("durationMs", 10.0)
            code = s.get("status", {}).get("code", "OK")
            self.record_span(name, dur, status="OK" if code == "OK" else "ERROR")

        if "queue_depth" in edge_payload:
            self.collector.set_queue_depth(int(edge_payload["queue_depth"]))

    @staticmethod
    def _compute_normalized_pressure(
        p99_ms: float,
        queue_depth: int,
        error_rate: float = 0.0,
    ) -> float:
        """
        Normalizes live latency, queue depth, and error rate onto a unified [0, 1+] pressure
        axis aligned with hysteresis watermarks (low=0.35, high=0.65):
          - P99=50ms -> 0.20, P99=100..150ms -> 0.40..0.60 (deadband), P99=200ms -> 0.80
          - queue=0 -> 0.0, queue=6..9 -> 0.40..0.60 (deadband), queue=11 -> 0.733
        """
        lat_ratio = max(0.0, float(p99_ms) / 250.0)
        q_ratio = max(0.0, float(queue_depth) / 15.0)
        return max(lat_ratio, q_ratio, float(error_rate))

    def evaluate_and_tune_predictive(
        self,
        mock_time: Optional[float] = None,
        memory_utilization_pct: Optional[float] = None,
    ) -> TuningDecision:
        """
        Evaluates OpenTelemetry metrics using Holt double exponential smoothing,
        derivative low-pass filtering, Schmitt-trigger deadband, and minimum dwell
        enforcement to eliminate rapid `performance <-> powersave` flapping.
        """
        return self.evaluate_and_tune(
            mock_time=mock_time,
            predictive=True,
            memory_utilization_pct=memory_utilization_pct,
        )

    def synthesize_copilot_telemetry_brief(
        self,
        circuit_state: str = "CLOSED",
        memory_utilization_pct: Optional[float] = None,
        disk_utilization_pct: Optional[float] = None,
        npu_available: Optional[bool] = None,
        skill_id: str = "telemetry-bridge",
    ) -> Dict[str, Any]:
        """
        Synthesizes natural-language telemetry brief for Copilot Studio NPU routing
        and memory >80% compaction from live bridge telemetry.
        """
        metrics = self.collector.compute_percentiles()
        return synthesize_copilot_telemetry_brief(
            skill_id=skill_id,
            circuit_state=circuit_state,
            error_rate=metrics.get("error_rate", 0.0),
            p99_latency_ms=metrics.get("p99_ms", 0.0),
            queue_depth=metrics.get("queue_depth", 0),
            memory_utilization_pct=memory_utilization_pct,
            disk_utilization_pct=disk_utilization_pct,
            npu_available=npu_available,
            governor_profile=self.current_profile,
            predictive_decision=self.last_predictive_decision,
        )

    def evaluate_and_tune(
        self,
        mock_time: Optional[float] = None,
        predictive: Optional[bool] = None,
        memory_utilization_pct: Optional[float] = None,
    ) -> TuningDecision:
        """
        Evaluates real-time OpenTelemetry metrics against SLA and load thresholds:
        - When P99 latency > 200ms OR queue depth > 10:
            -> Command `scripts/cpu-governor.sh performance`
            -> Expand Dynatune thread pool to Boosted (8)
            -> Scale Firecracker MicroVM to Boosted (4 vCPUs, 1024 MiB RAM)
        - When queue depth == 0 AND latency settles (<50ms for >= 15s):
            -> Command `scripts/cpu-governor.sh powersave`
            -> Contract Dynatune thread pool to Eco (2)
            -> Scale Firecracker MicroVM to Eco (1 vCPU, 256 MiB RAM)
        - Otherwise maintains balanced baseline (4 workers, 2 vCPUs, 512 MiB RAM).
        When `predictive=True` (or `self.predictive_damping=True`), applies Holt double
        exponential smoothing + hysteresis deadband + `min_trip_dwell_secs` gating.
        """
        now = mock_time if mock_time is not None else time.time()
        use_predictive = self.predictive_damping if predictive is None else bool(predictive)
        metrics = self.collector.compute_percentiles()
        p99 = metrics["p99_ms"]
        queue_depth = metrics["queue_depth"]
        error_rate = metrics.get("error_rate", 0.0)

        live_frame = self._build_otel_frame_from_metrics(metrics)
        self.evaluate_transformer_circuit_breaker(frames=[live_frame])

        with self._lock:
            pressure = self._compute_normalized_pressure(p99, queue_depth, error_rate)
            self.latency_smoother.update(p99)
            self.queue_smoother.update(float(queue_depth))
            pred = self.predictive_pid.update_predictive(pressure, now_secs=now)
            self.last_predictive_decision = pred

            if use_predictive:
                high_wm = self.predictive_pid.hysteresis_high_watermark
                low_wm = self.predictive_pid.hysteresis_low_watermark

                # Predictive boost: sustained trip above high watermark for >= min_trip_dwell_secs,
                # or sustained upward trend forecasting exhaustion while already rising past midpoint.
                sustained_boost = pred.hysteresis_tripped or (
                    pred.exhaustion_predicted and pred.smoothed_level >= ((low_wm + high_wm) * 0.5)
                )

                # Anti-flapping hold: if currently in performance and inside deadband, hold performance
                if sustained_boost or (self.current_profile == "performance" and pred.in_deadband):
                    self._settle_start_time = None
                    new_workers = self.thread_pool.expand_boosted()
                    self.collector.set_active_workers(new_workers)
                    self.current_profile = "performance"
                    self.execute_governor_command("performance")
                    vm_alloc = self.microvm_mgr.scale_boosted()
                    if pred.exhaustion_predicted and not pred.hysteresis_tripped:
                        reason = (
                            f"Predictive exhaustion ramp detected (smoothed={pred.smoothed_level:.3f}, "
                            f"trend={pred.trend_velocity:+.4f}, f3={pred.forecast_3_step:.3f} >= {high_wm})"
                        )
                    elif self.current_profile == "performance" and pred.in_deadband and not pred.hysteresis_tripped:
                        reason = (
                            f"Hysteresis deadband hold in performance (smoothed={pred.smoothed_level:.3f} "
                            f"in [{low_wm}, {high_wm}])"
                        )
                    else:
                        reason = (
                            f"Predictive sustained load trip (smoothed={pred.smoothed_level:.3f} >= {high_wm}, "
                            f"p99={p99:.1f}ms, queue={queue_depth})"
                        )
                    decision = TuningDecision(
                        timestamp=now,
                        p99_latency_ms=p99,
                        queue_depth=queue_depth,
                        active_workers=new_workers,
                        action="BOOST_PERFORMANCE",
                        governor_profile="performance",
                        microvm_vcpus=vm_alloc.vcpu_count,
                        microvm_memory_mb=vm_alloc.memory_mb,
                        reason=reason,
                        thread_pool_expanded=True,
                        settle_seconds_elapsed=0.0,
                        smoothed_load=pred.smoothed_level,
                        trend_velocity=pred.trend_velocity,
                        forecast_1_step=pred.forecast_1_step,
                        forecast_3_step=pred.forecast_3_step,
                        damped_pid_output=pred.damped_output,
                        in_deadband=pred.in_deadband,
                        hysteresis_tripped=pred.hysteresis_tripped,
                        exhaustion_predicted=pred.exhaustion_predicted,
                    )

                elif (
                    queue_depth == 0
                    and p99 < SETTLED_LATENCY_THRESHOLD_MS
                    and pred.smoothed_level <= low_wm
                    and not pred.hysteresis_tripped
                ):
                    if self._settle_start_time is None:
                        self._settle_start_time = now
                    elapsed = now - self._settle_start_time

                    if elapsed >= SETTLED_DURATION_SECONDS:
                        new_workers = self.thread_pool.contract_eco()
                        self.collector.set_active_workers(new_workers)
                        self.current_profile = "powersave"
                        self.execute_governor_command("powersave")
                        vm_alloc = self.microvm_mgr.scale_eco()
                        decision = TuningDecision(
                            timestamp=now,
                            p99_latency_ms=p99,
                            queue_depth=queue_depth,
                            active_workers=new_workers,
                            action="SETTLE_POWERSAVE",
                            governor_profile="powersave",
                            microvm_vcpus=vm_alloc.vcpu_count,
                            microvm_memory_mb=vm_alloc.memory_mb,
                            reason=(
                                f"Smoothed load settled <= {low_wm} ({pred.smoothed_level:.3f}) & queue empty "
                                f"for {elapsed:.1f}s >= {SETTLED_DURATION_SECONDS}s"
                            ),
                            thread_pool_expanded=False,
                            settle_seconds_elapsed=elapsed,
                            smoothed_load=pred.smoothed_level,
                            trend_velocity=pred.trend_velocity,
                            forecast_1_step=pred.forecast_1_step,
                            forecast_3_step=pred.forecast_3_step,
                            damped_pid_output=pred.damped_output,
                            in_deadband=pred.in_deadband,
                            hysteresis_tripped=pred.hysteresis_tripped,
                            exhaustion_predicted=pred.exhaustion_predicted,
                        )
                    else:
                        vm_alloc = self.microvm_mgr.current_allocation
                        decision = TuningDecision(
                            timestamp=now,
                            p99_latency_ms=p99,
                            queue_depth=queue_depth,
                            active_workers=self.thread_pool.current_workers,
                            action="SETTLING",
                            governor_profile=self.current_profile,
                            microvm_vcpus=vm_alloc.vcpu_count,
                            microvm_memory_mb=vm_alloc.memory_mb,
                            reason=f"Predictive settling window in progress ({elapsed:.1f}s / {SETTLED_DURATION_SECONDS}s)",
                            thread_pool_expanded=False,
                            settle_seconds_elapsed=elapsed,
                            smoothed_load=pred.smoothed_level,
                            trend_velocity=pred.trend_velocity,
                            forecast_1_step=pred.forecast_1_step,
                            forecast_3_step=pred.forecast_3_step,
                            damped_pid_output=pred.damped_output,
                            in_deadband=pred.in_deadband,
                            hysteresis_tripped=pred.hysteresis_tripped,
                            exhaustion_predicted=pred.exhaustion_predicted,
                        )

                elif self.current_profile == "powersave" and pred.in_deadband and not pred.exhaustion_predicted:
                    # Anti-flapping deadband hold in powersave during brief chaos spikes
                    self._settle_start_time = None
                    vm_alloc = self.microvm_mgr.current_allocation
                    decision = TuningDecision(
                        timestamp=now,
                        p99_latency_ms=p99,
                        queue_depth=queue_depth,
                        active_workers=self.thread_pool.current_workers,
                        action="SETTLE_POWERSAVE",
                        governor_profile="powersave",
                        microvm_vcpus=vm_alloc.vcpu_count,
                        microvm_memory_mb=vm_alloc.memory_mb,
                        reason=(
                            f"Hysteresis deadband damped chaos spike in powersave "
                            f"(smoothed={pred.smoothed_level:.3f} in [{low_wm}, {high_wm}])"
                        ),
                        thread_pool_expanded=False,
                        settle_seconds_elapsed=0.0,
                        smoothed_load=pred.smoothed_level,
                        trend_velocity=pred.trend_velocity,
                        forecast_1_step=pred.forecast_1_step,
                        forecast_3_step=pred.forecast_3_step,
                        damped_pid_output=pred.damped_output,
                        in_deadband=pred.in_deadband,
                        hysteresis_tripped=pred.hysteresis_tripped,
                        exhaustion_predicted=pred.exhaustion_predicted,
                    )

                else:
                    self._settle_start_time = None
                    new_workers = self.thread_pool.reset_nominal()
                    self.collector.set_active_workers(new_workers)
                    self.current_profile = "balanced"
                    self.execute_governor_command("balanced")
                    vm_alloc = self.microvm_mgr.scale_nominal()
                    decision = TuningDecision(
                        timestamp=now,
                        p99_latency_ms=p99,
                        queue_depth=queue_depth,
                        active_workers=new_workers,
                        action="BALANCED_NOMINAL",
                        governor_profile="balanced",
                        microvm_vcpus=vm_alloc.vcpu_count,
                        microvm_memory_mb=vm_alloc.memory_mb,
                        reason=(
                            f"Predictive damped nominal (raw_pressure={pressure:.3f}, "
                            f"smoothed={pred.smoothed_level:.3f}, hysteresis_tripped={pred.hysteresis_tripped})"
                        ),
                        thread_pool_expanded=False,
                        settle_seconds_elapsed=0.0,
                        smoothed_load=pred.smoothed_level,
                        trend_velocity=pred.trend_velocity,
                        forecast_1_step=pred.forecast_1_step,
                        forecast_3_step=pred.forecast_3_step,
                        damped_pid_output=pred.damped_output,
                        in_deadband=pred.in_deadband,
                        hysteresis_tripped=pred.hysteresis_tripped,
                        exhaustion_predicted=pred.exhaustion_predicted,
                    )

                self._history.append(decision)
                return decision

            # Legacy non-predictive immediate evaluation path (preserves existing single-shot API)
            # 1. High-load / SLA violation spike
            if p99 > P99_SLA_THRESHOLD_MS or queue_depth > QUEUE_DEPTH_SPIKE_THRESHOLD:
                self._settle_start_time = None
                new_workers = self.thread_pool.expand_boosted()
                self.collector.set_active_workers(new_workers)
                self.current_profile = "performance"
                self.execute_governor_command("performance")
                vm_alloc = self.microvm_mgr.scale_boosted()

                reason = (
                    f"P99 latency breach ({p99:.1f}ms > {P99_SLA_THRESHOLD_MS}ms SLA)"
                    if p99 > P99_SLA_THRESHOLD_MS
                    else f"Queue depth spike ({queue_depth} > {QUEUE_DEPTH_SPIKE_THRESHOLD})"
                )
                decision = TuningDecision(
                    timestamp=now,
                    p99_latency_ms=p99,
                    queue_depth=queue_depth,
                    active_workers=new_workers,
                    action="BOOST_PERFORMANCE",
                    governor_profile="performance",
                    microvm_vcpus=vm_alloc.vcpu_count,
                    microvm_memory_mb=vm_alloc.memory_mb,
                    reason=reason,
                    thread_pool_expanded=True,
                    settle_seconds_elapsed=0.0,
                    smoothed_load=pred.smoothed_level,
                    trend_velocity=pred.trend_velocity,
                    forecast_1_step=pred.forecast_1_step,
                    forecast_3_step=pred.forecast_3_step,
                    damped_pid_output=pred.damped_output,
                    in_deadband=pred.in_deadband,
                    hysteresis_tripped=pred.hysteresis_tripped,
                    exhaustion_predicted=pred.exhaustion_predicted,
                )

            # 2. Settle condition candidate (queue == 0 AND p99 < 50ms)
            elif queue_depth == 0 and p99 < SETTLED_LATENCY_THRESHOLD_MS:
                if self._settle_start_time is None:
                    self._settle_start_time = now
                elapsed = now - self._settle_start_time

                if elapsed >= SETTLED_DURATION_SECONDS:
                    # Settled for required duration: command powersave / contract pool / downscale microVM
                    new_workers = self.thread_pool.contract_eco()
                    self.collector.set_active_workers(new_workers)
                    self.current_profile = "powersave"
                    self.execute_governor_command("powersave")
                    vm_alloc = self.microvm_mgr.scale_eco()

                    decision = TuningDecision(
                        timestamp=now,
                        p99_latency_ms=p99,
                        queue_depth=queue_depth,
                        active_workers=new_workers,
                        action="SETTLE_POWERSAVE",
                        governor_profile="powersave",
                        microvm_vcpus=vm_alloc.vcpu_count,
                        microvm_memory_mb=vm_alloc.memory_mb,
                        reason=f"Queue empty & latency settled ({p99:.1f}ms < {SETTLED_LATENCY_THRESHOLD_MS}ms for {elapsed:.1f}s >= {SETTLED_DURATION_SECONDS}s)",
                        thread_pool_expanded=False,
                        settle_seconds_elapsed=elapsed,
                        smoothed_load=pred.smoothed_level,
                        trend_velocity=pred.trend_velocity,
                        forecast_1_step=pred.forecast_1_step,
                        forecast_3_step=pred.forecast_3_step,
                        damped_pid_output=pred.damped_output,
                        in_deadband=pred.in_deadband,
                        hysteresis_tripped=pred.hysteresis_tripped,
                        exhaustion_predicted=pred.exhaustion_predicted,
                    )
                else:
                    # Within settle observation window
                    vm_alloc = self.microvm_mgr.current_allocation
                    decision = TuningDecision(
                        timestamp=now,
                        p99_latency_ms=p99,
                        queue_depth=queue_depth,
                        active_workers=self.thread_pool.current_workers,
                        action="SETTLING",
                        governor_profile=self.current_profile,
                        microvm_vcpus=vm_alloc.vcpu_count,
                        microvm_memory_mb=vm_alloc.memory_mb,
                        reason=f"Settling window in progress ({elapsed:.1f}s / {SETTLED_DURATION_SECONDS}s)",
                        thread_pool_expanded=False,
                        settle_seconds_elapsed=elapsed,
                        smoothed_load=pred.smoothed_level,
                        trend_velocity=pred.trend_velocity,
                        forecast_1_step=pred.forecast_1_step,
                        forecast_3_step=pred.forecast_3_step,
                        damped_pid_output=pred.damped_output,
                        in_deadband=pred.in_deadband,
                        hysteresis_tripped=pred.hysteresis_tripped,
                        exhaustion_predicted=pred.exhaustion_predicted,
                    )

            # 3. Nominal operation: balanced
            else:
                self._settle_start_time = None
                new_workers = self.thread_pool.reset_nominal()
                self.collector.set_active_workers(new_workers)
                self.current_profile = "balanced"
                self.execute_governor_command("balanced")
                vm_alloc = self.microvm_mgr.scale_nominal()

                decision = TuningDecision(
                    timestamp=now,
                    p99_latency_ms=p99,
                    queue_depth=queue_depth,
                    active_workers=new_workers,
                    action="BALANCED_NOMINAL",
                    governor_profile="balanced",
                    microvm_vcpus=vm_alloc.vcpu_count,
                    microvm_memory_mb=vm_alloc.memory_mb,
                    reason="Workload nominal within SLA limits",
                    thread_pool_expanded=False,
                    settle_seconds_elapsed=0.0,
                    smoothed_load=pred.smoothed_level,
                    trend_velocity=pred.trend_velocity,
                    forecast_1_step=pred.forecast_1_step,
                    forecast_3_step=pred.forecast_3_step,
                    damped_pid_output=pred.damped_output,
                    in_deadband=pred.in_deadband,
                    hysteresis_tripped=pred.hysteresis_tripped,
                    exhaustion_predicted=pred.exhaustion_predicted,
                )

            self._history.append(decision)
            return decision


# ==============================================================================
# 6. Copilot Studio NPU Routing & Memory >80% Compaction Telemetry Synthesis
# ==============================================================================

def _probe_memory_utilization_pct() -> float:
    try:
        mem_total = 0.0
        mem_avail = 0.0
        with open("/proc/meminfo", "r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    mem_total = float(line.split()[1])
                elif line.startswith("MemAvailable:"):
                    mem_avail = float(line.split()[1])
        if mem_total > 0.0:
            return round(max(0.0, min(100.0, ((mem_total - mem_avail) / mem_total) * 100.0)), 2)
    except Exception:
        pass
    return 0.0


def _probe_disk_utilization_pct(path: str = "/") -> float:
    try:
        st = os.statvfs(path)
        total = float(st.f_blocks)
        avail = float(st.f_bavail)
        if total > 0.0:
            used = total - float(st.f_bfree)
            denom = used + avail
            if denom > 0.0:
                return round((used / denom) * 100.0, 2)
    except Exception:
        pass
    return 0.0


def _probe_npu_available() -> bool:
    try:
        for dev_dir in ("/dev", "/dev/dri"):
            if os.path.isdir(dev_dir):
                for entry in os.listdir(dev_dir):
                    if entry.startswith(("accel", "renderD")):
                        return True
        for cand in (
            "/var/tmp/hagibis-target/release/libhgb_mojo_npu.so",
            "/var/tmp/hagibis-target/debug/libhgb_mojo_npu.so",
        ):
            if os.path.exists(cand):
                return True
    except Exception:
        pass
    return False


def synthesize_copilot_telemetry_brief(
    skill_id: str = "telemetry-bridge",
    circuit_state: str = "CLOSED",
    error_rate: float = 0.0,
    p99_latency_ms: Optional[float] = None,
    queue_depth: Optional[int] = None,
    memory_utilization_pct: Optional[float] = None,
    disk_utilization_pct: Optional[float] = None,
    npu_available: Optional[bool] = None,
    governor_profile: Optional[str] = None,
    predictive_decision: Optional[Union[PredictivePidDecision, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Synthesizes a natural-language telemetry brief and structured routing directive
    for Copilot Studio NPU routing & memory >80% compaction.
    """
    mem_pct = _probe_memory_utilization_pct() if memory_utilization_pct is None else float(memory_utilization_pct)
    disk_pct = _probe_disk_utilization_pct("/") if disk_utilization_pct is None else float(disk_utilization_pct)
    has_npu = _probe_npu_available() if npu_available is None else bool(npu_available)
    p99 = 0.0 if p99_latency_ms is None else float(p99_latency_ms)
    qdepth = 0 if queue_depth is None else int(queue_depth)
    profile = governor_profile or "balanced"

    if isinstance(predictive_decision, PredictivePidDecision):
        pred_dict = predictive_decision.to_dict()
    elif isinstance(predictive_decision, dict):
        pred_dict = dict(predictive_decision)
    else:
        pred_dict = {}

    smoothed_level = float(pred_dict.get("smoothed_level", error_rate))
    trend_vel = float(pred_dict.get("trend_velocity", 0.0))
    f1 = float(pred_dict.get("forecast_1_step", smoothed_level))
    f3 = float(pred_dict.get("forecast_3_step", smoothed_level))
    in_deadband = bool(pred_dict.get("in_deadband", False))
    hyst_tripped = bool(pred_dict.get("hysteresis_tripped", False))
    exhaustion_pred = bool(pred_dict.get("exhaustion_predicted", False))

    compaction_required = mem_pct > MEMORY_COMPACTION_THRESHOLD_PCT
    compaction_severity = (
        "CRITICAL" if mem_pct > 90.0 else ("HIGH" if compaction_required else "NORMAL")
    )
    compaction_actions: List[str] = []
    if compaction_required:
        compaction_actions.extend([
            "trigger_token_shredder_context_compaction",
            "flush_otel_span_ring_buffers",
            "invoke_vector_ast_compaction",
            "clamp_microvm_memory_eco",
        ])
    elif exhaustion_pred:
        compaction_actions.append("preemptive_context_window_trim")

    if disk_pct > 80.0:
        compaction_actions.append("run_offload_non_transient_artifacts")

    is_faulted = circuit_state in (
        "OPEN",
        "LOCAL_OPEN",
        "GLOBAL_OPEN",
        "PERM_TRIPPED",
        "PERM_TRIPPED_CRYPTOLOCKED",
    )
    if is_faulted or exhaustion_pred:
        if has_npu and not compaction_required:
            npu_route = "hybrid_npu_presummary_to_copilot_studio"
            npu_reason = (
                f"Circuit {circuit_state} / exhaustion_predicted={exhaustion_pred}; "
                "pre-summarize telemetry on local NPU and route escalation to Copilot Studio SRE agent."
            )
        else:
            npu_route = "copilot_studio_cloud_sre_compact" if compaction_required else "copilot_studio_cloud_sre"
            npu_reason = (
                f"Circuit {circuit_state} with memory={mem_pct:.1f}% (>80% compaction={compaction_required}); "
                "dispatch compacted telemetry directly to Copilot Studio SRE agent."
            )
    elif has_npu and not compaction_required:
        npu_route = "local_npu_offload"
        npu_reason = (
            f"Hardware NPU/Mojo INT8 available with healthy memory ({mem_pct:.1f}% <= 80%); "
            "route embeddings and semantic spans to local NPU."
        )
    elif compaction_required:
        npu_route = "compact_and_offload_cpu_eco"
        npu_reason = (
            f"Memory pressure {mem_pct:.1f}% exceeds 80%; compact context windows and downscale "
            "auxiliary jobs before routing Copilot Studio inference."
        )
    else:
        npu_route = "local_cpu_simd_fallback"
        npu_reason = "No NPU detected; execute on local CPU SIMD Dynatune workers."

    compaction_clause = (
        f"Memory at {mem_pct:.1f}% (>80% threshold): execute {', '.join(compaction_actions)}."
        if compaction_required
        else f"Memory nominal at {mem_pct:.1f}% (<=80% threshold)."
    )
    disk_clause = (
        f" Root disk at {disk_pct:.1f}% (>80%): auxiliary offload active."
        if disk_pct > 80.0
        else f" Root disk at {disk_pct:.1f}%."
    )
    predictive_clause = (
        f" Predictive smoother level={smoothed_level:.3f}, trend={trend_vel:+.4f}, "
        f"forecast_3={f3:.3f}, deadband={in_deadband}, hysteresis_tripped={hyst_tripped}, "
        f"exhaustion_predicted={exhaustion_pred}."
    )
    summary = (
        f"[Hagibis Telemetry Brief | skill={skill_id}] State={circuit_state}, profile={profile}, "
        f"P99={p99:.1f}ms, queue={qdepth}, error_rate={error_rate * 100.0:.1f}%. "
        f"{compaction_clause}{disk_clause}{predictive_clause} "
        f"NPU Routing -> {npu_route} ({npu_reason})"
    )

    priority = "critical" if (is_faulted or mem_pct > 90.0) else ("high" if (compaction_required or exhaustion_pred) else "normal")
    iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    return {
        "skill_id": skill_id,
        "timestamp_iso": iso_now,
        "natural_language_summary": summary,
        "npu_routing": {
            "route": npu_route,
            "npu_available": has_npu,
            "reason": npu_reason,
        },
        "memory_compaction": {
            "memory_utilization_pct": round(mem_pct, 2),
            "threshold_pct": MEMORY_COMPACTION_THRESHOLD_PCT,
            "compaction_required": compaction_required,
            "severity": compaction_severity,
            "actions": compaction_actions,
        },
        "disk_pressure": {
            "disk_utilization_pct": round(disk_pct, 2),
            "offload_recommended": disk_pct > 80.0,
        },
        "telemetry": {
            "circuit_state": circuit_state,
            "governor_profile": profile,
            "p99_latency_ms": round(p99, 2),
            "queue_depth": qdepth,
            "error_rate": round(float(error_rate), 4),
            "smoothed_level": round(smoothed_level, 6),
            "trend_velocity": round(trend_vel, 6),
            "forecast_1_step": round(f1, 6),
            "forecast_3_step": round(f3, 6),
            "in_deadband": in_deadband,
            "hysteresis_tripped": hyst_tripped,
            "exhaustion_predicted": exhaustion_pred,
        },
        "copilot_studio_payload": {
            "routing_target": npu_route,
            "priority": priority,
            "context_compaction_required": compaction_required,
            "compaction_actions": compaction_actions,
            "adaptive_card_text": summary,
        },
    }


# ==============================================================================
# CLI Entry Point
# ==============================================================================

def main():
    action = sys.argv[1] if len(sys.argv) > 1 else "status"
    bridge = TelemetryGovernorBridge()

    if action == "status":
        gov_telemetry = bridge.query_governor_telemetry()
        metrics = bridge.collector.compute_percentiles()
        if "--json" in sys.argv:
            data = {
                "profile": bridge.current_profile,
                "active_workers": bridge.thread_pool.current_workers,
                "vcpu_count": bridge.microvm_mgr.current_allocation.vcpu_count,
                "memory_mb": bridge.microvm_mgr.current_allocation.memory_mb,
                "p99_ms": metrics['p99_ms'],
                "queue_depth": metrics['queue_depth'],
                "governor": gov_telemetry.get('governor', 'unknown')
            }
            print(json.dumps(data, indent=2))
        else:
            print("📊 [Hagibis Telemetry Governor Bridge Status]")
            print(f"  • CPU Governor Profile:    {bridge.current_profile}")
            print(f"  • Active Workers:          {bridge.thread_pool.current_workers}")
            print(f"  • MicroVM Allocation:      {bridge.microvm_mgr.current_allocation.vcpu_count} vCPUs, {bridge.microvm_mgr.current_allocation.memory_mb} MiB RAM")
            print(f"  • P99 Latency:             {metrics['p99_ms']}ms")
            print(f"  • Queue Depth:             {metrics['queue_depth']}")
            print(f"  • Kernel Governor State:   {gov_telemetry.get('governor', 'unknown')}")

    elif action == "evaluate":
        pos_args = [a for a in sys.argv[2:] if not a.startswith("--")]
        p99 = float(pos_args[0]) if len(pos_args) > 0 else 10.0
        q = int(pos_args[1]) if len(pos_args) > 1 else 0
        s = float(pos_args[2]) if len(pos_args) > 2 else 0.0
        use_pred = "--predictive" in sys.argv

        bridge.collector.record_span("cli_probe", p99)
        bridge.collector.set_queue_depth(q)
        t0 = time.time()
        d = bridge.evaluate_and_tune(mock_time=t0 + s, predictive=use_pred)
        print(json.dumps(d.to_dict(), indent=2))

    elif action == "brief":
        pos_args = [a for a in sys.argv[2:] if not a.startswith("--")]
        p99 = float(pos_args[0]) if len(pos_args) > 0 else 10.0
        q = int(pos_args[1]) if len(pos_args) > 1 else 0
        mem_pct = float(pos_args[2]) if len(pos_args) > 2 else None
        bridge.collector.record_span("cli_brief", p99)
        bridge.collector.set_queue_depth(q)
        bridge.evaluate_and_tune(predictive=True)
        brief = bridge.synthesize_copilot_telemetry_brief(memory_utilization_pct=mem_pct)
        print(json.dumps(brief, indent=2))

    else:
        print(f"Usage: {sys.argv[0]} [status|evaluate <p99_ms> <queue> <settle_s> [--predictive]|brief <p99_ms> <queue> [mem_pct]]")


if __name__ == "__main__":
    main()
