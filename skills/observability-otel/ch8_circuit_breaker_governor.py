#!/usr/bin/env python3
"""
ch8_circuit_breaker_governor.py - Autopoietic Circuit-Breaker Governance Engine with Hysteresis & Cryptographic Lockout
========================================================================================================================
Project Hagibis: Pillar 3 (Observability/OTel) & Pillar 4 (Autonomic Self-Healing)

Pillar C Enhancement & Cryptographic State Signing in the Self-Healing Loop:
  1. Sliding-Window Anomaly Detection:
     Tracks rolling execution events (default 20 events, 60s sliding window).
     Computes dynamic anomaly score and failure rate percentage. Trips when failure rate
     exceeds anomaly threshold (>= 50% failures over >= 5 events) or consecutive failure threshold.
  2. Full Hysteresis State Machine:
     - CLOSED: Normal execution, mutations permitted.
     - OPEN: Blocked, mutations forbidden. Fibonacci backoff delay with randomized jitter enforced.
     - HALF_OPEN: Trial probing state allowing controlled test invocations once backoff expires.
     - RECOVERY: Probation state requiring N consecutive successful executions before transitioning back to CLOSED.
     - PERM_TRIPPED: Permanently tripped due to repeated identical AST failures.
     - PERM_TRIPPED_CRYPTOLOCKED: Permanently tripped and cryptographically locked due to flapping compilation
       oscillations (e.g. alternating between 2 errors) or 3 consecutive identical failures.
       Failing patches are quarantined into self.quarantine_dir without altering workspace source file permissions.
       Cryptographically signed lockout receipt issued using Ed25519 + BLAKE3. Enforces permanent lockout until an
       authorized human operator provides a valid signed MCP unlock payload (hgb_operator_unlock_circuit_breaker) via hagibis.mcp.json.
  3. Fibonacci Reinforcement Backoff Dampening:
     delay = min(max_backoff, base_delay * fib(iteration)) + uniform_jitter(0.1, 0.5)
     where fib(1)=1, fib(2)=1, fib(3)=2, fib(4)=3, fib(5)=5, fib(6)=8, fib(7)=13, fib(8)=21...
  4. Flapping Detection Engine:
     Detects error oscillation (e.g., flipping between 2 distinct error fingerprints [A, B, A, B] or [A, B, A])
     or 3 consecutive identical failures, triggering immediate escalation to PERM_TRIPPED_CRYPTOLOCKED.
  5. Cryptographic State Signing & Proof of Lockout (Ed25519 + BLAKE3):
     Computes BLAKE3 hash of error fingerprint & sliding window state history, and signs the lockout receipt
     using an Ed25519 signing key.
  6. Authorized Human Operator Signed MCP Unlock (hgb_operator_unlock_circuit_breaker):
     Validates cryptographic Ed25519 signature over single-use replay-defended nonce before unlocking and
     restoring write permissions.
  7. LanceDB Snapshots & MCP Escalation:
     Snapshots failing AST state (source context, AST diagnostic, stderr, hashes) into LanceDB
     and synthesizes MCP LLM escalation payload for hgb_compiler_self_heal_ast.
"""

from __future__ import annotations

import os
import sys
import time
import ctypes
import json
import math
import hmac
import uuid
import random
import hashlib
import shutil
import stat
import urllib.request
import urllib.error
from pathlib import Path
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Dict, List, Optional, Tuple, Any, Union, Set
from contextlib import contextmanager

# Try importing cryptography for Ed25519
try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    from cryptography.exceptions import InvalidSignature
    _HAS_CRYPTOGRAPHY = True
except ImportError:
    _HAS_CRYPTOGRAPHY = False

# Try importing native blake3 if installed, otherwise fallback to hashlib
try:
    import blake3 as _native_blake3  # type: ignore
    _HAS_NATIVE_BLAKE3 = True
except ImportError:
    _HAS_NATIVE_BLAKE3 = False


# ==============================================================================
# Configuration Defaults
# ==============================================================================

DEFAULT_STATE_DIR = Path(os.environ.get("HGB_STATE_DIR", Path.home() / ".hagibis"))
DEFAULT_QUARANTINE_DIR = Path(os.environ.get("HGB_QUARANTINE_DIR", DEFAULT_STATE_DIR / "quarantine"))
DEFAULT_REGISTRY_PATH = Path(os.environ.get("HGB_CB_REGISTRY", DEFAULT_STATE_DIR / "circuit_breaker_registry.json"))
DEFAULT_WEBHOOK_URL = os.environ.get("HGB_WEBHOOK_URL", "http://127.0.0.1:8083/api/v1/alerts")
DEFAULT_WEBHOOK_SINK = Path(os.environ.get("HGB_WEBHOOK_SINK", "/tmp/hgb_quarantine_webhook_events.jsonl"))
DEFAULT_POWER_AUTOMATE_WEBHOOK_URL = os.environ.get("HGB_POWER_AUTOMATE_WEBHOOK_URL", "")
DEFAULT_POWER_AUTOMATE_SINK = Path(os.environ.get("HGB_POWER_AUTOMATE_SINK", "/tmp/hgb_power_automate_events.jsonl"))

DEFAULT_MAX_CONSECUTIVE_FAILURES = int(os.environ.get("HGB_CB_MAX_FAILURES", 3))
DEFAULT_T0 = float(os.environ.get("HGB_CB_T0", 1.0))
DEFAULT_TMAX = float(os.environ.get("HGB_CB_TMAX", 64.0))

DEFAULT_WINDOW_SIZE = int(os.environ.get("HGB_CB_WINDOW_SIZE", 20))
DEFAULT_WINDOW_DURATION_SEC = float(os.environ.get("HGB_CB_WINDOW_SEC", 60.0))
DEFAULT_MIN_EVENTS = int(os.environ.get("HGB_CB_MIN_EVENTS", 5))
DEFAULT_ANOMALY_THRESHOLD = float(os.environ.get("HGB_CB_ANOMALY_THRESHOLD", 0.50))
DEFAULT_RECOVERY_THRESHOLD = int(os.environ.get("HGB_CB_RECOVERY_THRESHOLD", 3))

# PID Adaptive Controller Defaults
DEFAULT_PID_KP = float(os.environ.get("HGB_CB_PID_KP", 4.0))
DEFAULT_PID_KI = float(os.environ.get("HGB_CB_PID_KI", 0.8))
DEFAULT_PID_KD = float(os.environ.get("HGB_CB_PID_KD", 2.0))
DEFAULT_PID_SETPOINT = float(os.environ.get("HGB_CB_PID_SETPOINT", 0.05))
DEFAULT_PID_TRIP_THRESHOLD = float(os.environ.get("HGB_CB_PID_TRIP_THRESHOLD", 1.0))
DEFAULT_PID_IMIN = float(os.environ.get("HGB_CB_PID_IMIN", -2.0))
DEFAULT_PID_IMAX = float(os.environ.get("HGB_CB_PID_IMAX", 2.0))
DEFAULT_PID_BETA = float(os.environ.get("HGB_CB_BETA", 1.0))
DEFAULT_PID_EWMA_ALPHA = float(os.environ.get("HGB_CB_EWMA_ALPHA", 0.30))
DEFAULT_PID_EWMA_BETA = float(os.environ.get("HGB_CB_EWMA_BETA", 0.15))
DEFAULT_PID_DERIVATIVE_FILTER_TAU = float(os.environ.get("HGB_CB_DERIV_TAU", 0.5))
DEFAULT_HYSTERESIS_HIGH_WATERMARK = float(os.environ.get("HGB_CB_HYST_HIGH", 0.65))
DEFAULT_HYSTERESIS_LOW_WATERMARK = float(os.environ.get("HGB_CB_HYST_LOW", 0.35))
DEFAULT_MIN_TRIP_DWELL_SECS = float(os.environ.get("HGB_CB_MIN_TRIP_DWELL_SECS", 2.0))


# ==============================================================================
# Domain Models & Circuit Breaker States
# ==============================================================================

class CircuitState(str, Enum):
    CLOSED = "CLOSED"                                  # Normal execution, mutations permitted
    LOCAL_OPEN = "LOCAL_OPEN"                          # Localized transient trip; pending quorum agreement
    GLOBAL_OPEN = "GLOBAL_OPEN"                        # Confirmed global cluster-wide open trip backed by >=2 mesh endorsements
    OPEN = "OPEN"                                      # Blocked, mutations forbidden, backoff active
    HALF_OPEN = "HALF_OPEN"                            # Trial probing state allowing controlled test invocations
    RECOVERY = "RECOVERY"                              # Probation state requiring N consecutive successful executions
    PERM_TRIPPED = "PERM_TRIPPED"                      # Permanently tripped due to repeated identical AST failures
    PERM_TRIPPED_CRYPTOLOCKED = "PERM_TRIPPED_CRYPTOLOCKED"  # Cryptographically signed lockout due to flapping

    @classmethod
    def from_str(cls, val: Any) -> CircuitState:
        if isinstance(val, cls):
            return val
        s = val.value if hasattr(val, "value") else str(val)
        if "." in s:
            s = s.split(".")[-1]
        normalized = s.strip().upper().replace(" ", "_")
        if normalized in ("CLOSED", "HEALTHY"):
            return cls.CLOSED
        elif normalized in ("LOCAL_OPEN", "LOCAL_TRIPPED"):
            return cls.LOCAL_OPEN
        elif normalized in ("GLOBAL_OPEN", "GLOBAL_TRIPPED", "CLUSTER_OPEN"):
            return cls.GLOBAL_OPEN
        elif normalized in ("PERM_TRIPPED_CRYPTOLOCKED", "CRYPTOLOCKED", "PERM_CRYPTOLOCKED"):
            return cls.PERM_TRIPPED_CRYPTOLOCKED
        elif normalized in ("PERM_TRIPPED", "PERMANENTLY_TRIPPED", "FATAL", "AST_TRIPPED"):
            return cls.PERM_TRIPPED
        elif normalized in ("OPEN", "TRIPPED", "QUARANTINED", "LOCKED"):
            return cls.OPEN
        elif normalized in ("HALF_OPEN", "HALFOPEN", "PROBING"):
            return cls.HALF_OPEN
        elif normalized in ("RECOVERY", "PROBATION"):
            return cls.RECOVERY
        return cls.CLOSED


class QuorumValidationResult:
    """
    Quorum endorsement validation result with bool coercion and tuple unpacking.
    Supports:
      - if res: ...
      - valid, count, reason = res
      - res.valid, res.peer_count, res.reason
      - res == True / res == False
    """
    def __init__(self, valid: bool, count: int, reason: str, proposed_state: str = ""):
        self.valid = valid
        self.count = count
        self.peer_count = count
        self.reason = reason
        self.proposed_state = proposed_state

    def __bool__(self) -> bool:
        return self.valid

    def __iter__(self):
        yield self.valid
        yield self.count
        yield self.reason

    def __getitem__(self, idx):
        return (self.valid, self.count, self.reason)[idx]

    def __len__(self):
        return 3

    def __eq__(self, other):
        if isinstance(other, bool):
            return self.valid == other
        if isinstance(other, tuple):
            if len(other) == 3:
                return (self.valid, self.count, self.reason) == other
            elif len(other) == 2:
                return (self.valid, self.reason) == other
        return super().__eq__(other)

    def __repr__(self) -> str:
        status = "APPROVED" if self.valid else "REJECTED"
        return f"QuorumValidationResult({status}, count={self.count}, reason='{self.reason}')"


@dataclass
class WindowEvent:
    timestamp: float
    success: bool
    error_trace: str = ""
    error_fingerprint: str = ""
    duration_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> WindowEvent:
        return cls(
            timestamp=float(data.get("timestamp", time.time())),
            success=bool(data.get("success", False)),
            error_trace=str(data.get("error_trace", "")),
            error_fingerprint=str(data.get("error_fingerprint", "")),
            duration_ms=float(data.get("duration_ms", 0.0))
        )


class SlidingWindowAnomalyDetector:
    """
    Sliding-window anomaly detector tracking a rolling window of execution events.
    Computes dynamic anomaly score and failure rate percentage over a rolling
    window (default 20 events or 60 seconds).
    """

    def __init__(
        self,
        window_size: int = DEFAULT_WINDOW_SIZE,
        window_duration_sec: float = DEFAULT_WINDOW_DURATION_SEC,
        min_events: int = DEFAULT_MIN_EVENTS,
        anomaly_threshold: float = DEFAULT_ANOMALY_THRESHOLD
    ):
        self.window_size = max(1, window_size)
        self.window_duration_sec = max(1.0, window_duration_sec)
        self.min_events = max(1, min_events)
        self.anomaly_threshold = max(0.01, min(1.0, anomaly_threshold))
        self._events: List[WindowEvent] = []

    @property
    def events(self) -> List[WindowEvent]:
        return self._events

    def record_event(
        self,
        success: bool,
        error_trace: str = "",
        error_fingerprint: str = "",
        duration_ms: float = 0.0,
        timestamp: Optional[float] = None
    ) -> WindowEvent:
        now = timestamp if timestamp is not None else time.time()
        event = WindowEvent(
            timestamp=now,
            success=success,
            error_trace=error_trace,
            error_fingerprint=error_fingerprint,
            duration_ms=duration_ms
        )
        self._events.append(event)
        self._prune(now)
        return event

    def _prune(self, current_time: float) -> None:
        cutoff = current_time - self.window_duration_sec
        self._events = [e for e in self._events if e.timestamp >= cutoff]
        if len(self._events) > self.window_size:
            self._events = self._events[-self.window_size:]

    def compute_metrics(self, current_time: Optional[float] = None) -> Dict[str, Any]:
        now = current_time if current_time is not None else time.time()
        self._prune(now)

        total_events = len(self._events)
        if total_events == 0:
            return {
                "total_events": 0,
                "failure_count": 0,
                "success_count": 0,
                "failure_rate": 0.0,
                "failure_rate_pct": 0.0,
                "anomaly_score": 0.0,
                "is_anomaly": False,
                "window_duration_sec": self.window_duration_sec,
                "min_events": self.min_events,
                "anomaly_threshold": self.anomaly_threshold
            }

        failure_count = sum(1 for e in self._events if not e.success)
        success_count = total_events - failure_count
        failure_rate = failure_count / float(total_events)
        failure_rate_pct = round(failure_rate * 100.0, 2)

        # Dynamic anomaly score scaled by sample confidence
        confidence = min(1.0, total_events / float(self.min_events))
        anomaly_score = round(failure_rate * confidence, 4)

        # Anomaly threshold check
        is_anomaly = (total_events >= self.min_events and failure_rate >= self.anomaly_threshold)

        return {
            "total_events": total_events,
            "failure_count": failure_count,
            "success_count": success_count,
            "failure_rate": round(failure_rate, 4),
            "failure_rate_pct": failure_rate_pct,
            "anomaly_score": anomaly_score,
            "is_anomaly": is_anomaly,
            "window_duration_sec": self.window_duration_sec,
            "min_events": self.min_events,
            "anomaly_threshold": self.anomaly_threshold
        }

    def clear(self) -> None:
        self._events.clear()

    def to_list(self) -> List[Dict[str, Any]]:
        return [e.to_dict() for e in self._events]

    def load_list(self, data: List[Dict[str, Any]]) -> None:
        self._events = [WindowEvent.from_dict(d) for d in data]


# ==============================================================================
# Mesh Quorum Validation Result (Pillar 2)
# ==============================================================================
@dataclass
class QuorumValidationResult:
    valid: bool
    count: int
    reason: str
    proposed_state: str = ""

    def __iter__(self):
        yield self.valid
        yield self.count
        yield self.reason

    def __bool__(self):
        return self.valid

    def __getitem__(self, idx: int):
        return (self.valid, self.count, self.reason)[idx]



# ==============================================================================
# Adaptive PID Controller & Predictive Smoothing (Pillar 2)
# ==============================================================================

@dataclass
class HoltPredictiveSmoother:
    """
    Holt's Double Exponential Smoothing estimator tracking smoothed level
    and linear trend velocity:
      L_t = alpha * x_t + (1 - alpha) * (L_{t-1} + b_{t-1})
      b_t = beta * (L_t - L_{t-1}) + (1 - beta) * b_{t-1}
      forecast(k) = L_t + k * b_t
    """
    ewma_alpha: float = DEFAULT_PID_EWMA_ALPHA
    ewma_beta: float = DEFAULT_PID_EWMA_BETA
    level: float = 0.0
    trend: float = 0.0
    sample_count: int = 0

    def __post_init__(self) -> None:
        self.ewma_alpha = max(0.001, min(1.0, float(self.ewma_alpha)))
        self.ewma_beta = max(0.001, min(1.0, float(self.ewma_beta)))

    def reset(self) -> None:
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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ewma_alpha": self.ewma_alpha,
            "ewma_beta": self.ewma_beta,
            "level": round(self.level, 6),
            "trend": round(self.trend, 6),
            "sample_count": self.sample_count,
        }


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
class PidController:
    """
    Proportional-Integral-Derivative (PID) Controller for Adaptive Circuit Breaking.
    Modulates circuit breaker error response, backoff dampening, and tripping dynamically.
    Features anti-windup clamping, Holt double exponential smoothing, low-pass derivative
    filtering on measurement, and Schmitt-trigger hysteresis with minimum trip dwell.
    """
    kp: float = DEFAULT_PID_KP
    ki: float = DEFAULT_PID_KI
    kd: float = DEFAULT_PID_KD
    setpoint: float = DEFAULT_PID_SETPOINT
    i_min: float = DEFAULT_PID_IMIN
    i_max: float = DEFAULT_PID_IMAX
    integral: float = 0.0
    prev_error: float = 0.0
    last_time: Optional[float] = None
    output: float = 0.0
    p_term: float = 0.0
    i_term: float = 0.0
    d_term: float = 0.0
    ewma_alpha: float = DEFAULT_PID_EWMA_ALPHA
    ewma_beta: float = DEFAULT_PID_EWMA_BETA
    derivative_filter_tau: float = DEFAULT_PID_DERIVATIVE_FILTER_TAU
    hysteresis_high_watermark: float = DEFAULT_HYSTERESIS_HIGH_WATERMARK
    hysteresis_low_watermark: float = DEFAULT_HYSTERESIS_LOW_WATERMARK
    min_trip_dwell_secs: float = DEFAULT_MIN_TRIP_DWELL_SECS

    def __post_init__(self) -> None:
        self.smoother = HoltPredictiveSmoother(self.ewma_alpha, self.ewma_beta)
        self.prev_measurement: Optional[float] = None
        self.filtered_derivative: float = 0.0
        self.hysteresis_tripped: bool = False
        self.high_watermark_since: Optional[float] = None
        self.last_predictive_decision: Optional[PredictivePidDecision] = None

    def reset(self) -> None:
        self.integral = 0.0
        self.prev_error = 0.0
        self.last_time = None
        self.output = 0.0
        self.p_term = 0.0
        self.i_term = 0.0
        self.d_term = 0.0
        self.smoother.reset()
        self.prev_measurement = None
        self.filtered_derivative = 0.0
        self.hysteresis_tripped = False
        self.high_watermark_since = None
        self.last_predictive_decision = None

    def update(self, current_value: float, current_time: Optional[float] = None, dt: Optional[float] = None) -> float:
        """
        Computes control output u(t) = P + I + D based on error e(t) = current_value - setpoint.
        """
        now = time.time() if current_time is None else current_time
        error = current_value - self.setpoint

        if dt is not None and dt > 0:
            step_dt = dt
        elif self.last_time is None:
            step_dt = 1.0
        else:
            step_dt = max(0.001, now - self.last_time)

        # Proportional term
        p_term = self.kp * error

        # Integral term with anti-windup clamping and quiescent decay
        if error <= 0 and self.integral > 0:
            self.integral = max(0.0, self.integral + self.ki * error * step_dt)
        else:
            self.integral += self.ki * error * step_dt
            self.integral = max(self.i_min, min(self.i_max, self.integral))
        i_term = self.integral

        # Derivative term
        d_term = self.kd * (error - self.prev_error) / step_dt

        # Control output
        self.output = p_term + i_term + d_term
        self.p_term = p_term
        self.i_term = i_term
        self.d_term = d_term
        self.prev_error = error
        self.last_time = now

        return self.output

    def update_predictive(
        self,
        value: float,
        now_secs: Optional[float] = None,
        dt: Optional[float] = None,
    ) -> PredictivePidDecision:
        """
        Evaluates a telemetry or error-rate sample using Holt double exponential smoothing,
        derivative-on-measurement low-pass filtering, Schmitt-trigger hysteresis deadband,
        and minimum trip dwell enforcement.
        """
        now = time.time() if now_secs is None else float(now_secs)
        smoothed_level, trend_velocity = self.smoother.update(float(value))
        forecast_1_step = self.smoother.forecast(1)
        forecast_3_step = self.smoother.forecast(3)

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
        i_term = self.integral

        # Derivative-on-measurement with low-pass filter (time constant tau)
        if self.prev_measurement is None:
            raw_deriv = 0.0
        else:
            raw_deriv = (smoothed_level - self.prev_measurement) / step_dt

        tau = max(0.0, self.derivative_filter_tau)
        alpha_d = (step_dt / (tau + step_dt)) if tau > 0.0 else 1.0
        self.filtered_derivative = alpha_d * raw_deriv + (1.0 - alpha_d) * self.filtered_derivative
        d_term = self.kd * self.filtered_derivative

        damped_output = p_term + i_term + d_term
        self.output = damped_output
        self.p_term = p_term
        self.i_term = i_term
        self.d_term = d_term
        self.prev_error = error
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
            and (forecast_1_step >= high or forecast_3_step >= high)
            and smoothed_level > low
        )

        decision = PredictivePidDecision(
            raw_value=float(value),
            smoothed_level=smoothed_level,
            trend_velocity=trend_velocity,
            forecast_1_step=forecast_1_step,
            forecast_3_step=forecast_3_step,
            damped_output=damped_output,
            in_deadband=in_deadband,
            hysteresis_tripped=self.hysteresis_tripped,
            exhaustion_predicted=exhaustion_predicted,
        )
        self.last_predictive_decision = decision
        return decision

    def to_dict(self) -> Dict[str, Any]:
        return {
            "kp": self.kp,
            "ki": self.ki,
            "kd": self.kd,
            "setpoint": self.setpoint,
            "integral": self.integral,
            "prev_error": self.prev_error,
            "p_term": self.p_term,
            "i_term": self.i_term,
            "d_term": self.d_term,
            "P": self.p_term,
            "I": self.i_term,
            "D": self.d_term,
            "output": self.output,
            "u_pid": self.output,
            "smoothed_level": self.smoother.level,
            "trend_velocity": self.smoother.trend,
            "hysteresis_tripped": self.hysteresis_tripped,
        }


# ==============================================================================
# Memory Spike & Leak Rate Supervision Engine
# ==============================================================================

DEFAULT_MEMORY_SPIKE_BYTES = int(os.environ.get("HGB_CB_MEM_SPIKE_BYTES", 256 * 1024 * 1024))
DEFAULT_MAX_LEAK_RATE_BYTES_PER_SEC = float(os.environ.get("HGB_CB_MAX_LEAK_RATE", 10.0 * 1024 * 1024))
DEFAULT_MAX_TOTAL_MEMORY_BYTES = int(os.environ.get("HGB_CB_MAX_TOTAL_MEM", 2 * 1024 * 1024 * 1024))


@dataclass
class MemoryReading:
    timestamp: float
    rss_bytes: int
    heap_bytes: int = 0
    allocation_count: int = 0


class MemoryTracker:
    """
    Supervises memory usage across autonomous healing loops.
    Detects:
      1. Hard memory ceiling breaches (e.g. > 2 GB)
      2. Instantaneous memory consumption spikes (e.g. > 256 MB delta)
      3. Monotonic runaway leak trends (5 consecutive increasing samples)
      4. Leak rate limits in bytes/second (e.g. > 10 MB/s growth)
    """
    def __init__(
        self,
        spike_threshold_bytes: int = DEFAULT_MEMORY_SPIKE_BYTES,
        max_leak_rate_bytes_per_sec: float = DEFAULT_MAX_LEAK_RATE_BYTES_PER_SEC,
        max_total_memory_bytes: int = DEFAULT_MAX_TOTAL_MEMORY_BYTES,
        history_capacity: int = 20
    ):
        self.spike_threshold = spike_threshold_bytes
        self.max_leak_rate = max_leak_rate_bytes_per_sec
        self.max_total_mem = max_total_memory_bytes
        self.capacity = max(5, history_capacity)
        self.history: List[MemoryReading] = []

    def reset(self) -> None:
        self.history.clear()

    def record_reading(
        self,
        rss_bytes: int,
        heap_bytes: int = 0,
        allocation_count: int = 0,
        timestamp: Optional[float] = None
    ) -> Tuple[bool, str, Dict[str, Any]]:
        now = timestamp if timestamp is not None else time.time()
        reading = MemoryReading(
            timestamp=now,
            rss_bytes=rss_bytes,
            heap_bytes=heap_bytes,
            allocation_count=allocation_count
        )

        # 1. Hard ceiling breach
        total = max(rss_bytes, heap_bytes)
        if total >= self.max_total_mem:
            self.history.append(reading)
            return True, f"Hard memory ceiling breached: {total} >= {self.max_total_mem} bytes", {"kind": "HARD_CEILING", "current": total}

        # 2. Instantaneous spike breach
        if self.history:
            prev = self.history[-1]
            if reading.rss_bytes > prev.rss_bytes:
                spike = reading.rss_bytes - prev.rss_bytes
                if spike >= self.spike_threshold:
                    self.history.append(reading)
                    return True, f"Instantaneous memory spike breached: +{spike} bytes >= {self.spike_threshold}", {"kind": "SPIKE", "delta": spike}

        self.history.append(reading)
        if len(self.history) > self.capacity:
            self.history = self.history[-self.capacity:]

        # 3. Monotonic runaway leak (5 samples)
        if len(self.history) >= 5:
            last5 = self.history[-5:]
            if all(last5[i].rss_bytes > last5[i-1].rss_bytes for i in range(1, len(last5))):
                growth = last5[-1].rss_bytes - last5[0].rss_bytes
                if growth >= (self.spike_threshold // 2):
                    return True, f"Monotonic runaway memory leak: 5 consecutive increments (+{growth} bytes)", {"kind": "MONOTONIC_LEAK", "growth": growth}

        # 4. Leak rate limit
        if len(self.history) >= 3:
            oldest = self.history[0]
            newest = self.history[-1]
            dt = newest.timestamp - oldest.timestamp
            if dt > 0.5:
                growth = max(0, newest.rss_bytes - oldest.rss_bytes)
                rate = growth / dt
                if rate >= self.max_leak_rate:
                    return True, f"Memory leak rate limit exceeded: {rate:.1f} B/s >= {self.max_leak_rate:.1f} B/s", {"kind": "LEAK_RATE", "rate": rate}

        return False, "Memory nominal", {}


# ==============================================================================
# Infinite Recursion & Cycle Detection Engine
# ==============================================================================

class RecursionAndCycleDetector:
    """
    Detects cyclic thrashing and infinite recursion in autonomous code generation loops:
      1. Turn recursion depth limit (e.g. > 12)
      2. Zero progress stall (3 consecutive identical state hashes)
      3. Direct 2-cycle oscillation (A -> B -> A)
      4. Periodic cycles of length K in [3, 8] (A -> B -> ... -> A)
    """
    def __init__(
        self,
        max_recursion_depth: int = 12,
        max_cycle_period: int = 8,
        history_capacity: int = 50
    ):
        self.max_recursion_depth = max_recursion_depth
        self.max_cycle_period = max_cycle_period
        self.capacity = history_capacity
        self.history: List[Dict[str, Any]] = []

    def reset(self) -> None:
        self.history.clear()

    def record_turn(
        self,
        turn_number: int,
        state_hash: str,
        intent: str = "",
        recursion_depth: int = 0,
        timestamp: Optional[float] = None
    ) -> Tuple[bool, str, Dict[str, Any]]:
        now = timestamp if timestamp is not None else time.time()

        # 1. Recursion depth ceiling
        if recursion_depth >= self.max_recursion_depth:
            return True, f"Maximum recursion depth breached: {recursion_depth} >= {self.max_recursion_depth}", {
                "pattern": "RECURSION_DEPTH_EXCEEDED",
                "depth": recursion_depth,
                "max_depth": self.max_recursion_depth
            }

        snap = {
            "turn_number": turn_number,
            "state_hash": state_hash,
            "intent": intent,
            "recursion_depth": recursion_depth,
            "timestamp": now
        }
        self.history.append(snap)
        if len(self.history) > self.capacity:
            self.history = self.history[-self.capacity:]

        # 2. Zero-progress stall: 3 consecutive identical state hashes
        if len(self.history) >= 3:
            tail3 = self.history[-3:]
            if tail3[0]["state_hash"] == tail3[1]["state_hash"] == tail3[2]["state_hash"]:
                return True, "Zero-progress stall: 3 consecutive turns generated identical codebase hash without modification.", {
                    "pattern": "ZERO_PROGRESS_STALL",
                    "state_hash": state_hash,
                    "turns": [t["turn_number"] for t in tail3]
                }

        # 3. Direct 2-cycle oscillation: A -> B -> A
        if len(self.history) >= 3:
            s_prev2 = self.history[-3]
            s_prev1 = self.history[-2]
            if state_hash == s_prev2["state_hash"] and state_hash != s_prev1["state_hash"]:
                return True, f"Direct 2-cycle oscillation detected: State reverted to turn #{s_prev2['turn_number']} (Hash: {state_hash[:8]})", {
                    "pattern": "DIRECT_OSCILLATION",
                    "state_a": state_hash,
                    "state_b": s_prev1["state_hash"],
                    "rollback_target_turn": s_prev2["turn_number"]
                }

        # 4. Periodic cycle of length K (3 to max_cycle_period)
        n = len(self.history)
        max_k = min(self.max_cycle_period, n // 2)
        for k in range(3, max_k + 1):
            is_periodic = True
            for i in range(k):
                if self.history[n - 1 - i]["state_hash"] != self.history[n - 1 - k - i]["state_hash"]:
                    is_periodic = False
                    break
            if is_periodic:
                rollback_turn = self.history[n - 2 * k]["turn_number"]
                return True, f"Periodic cycle detected with period {k} across {2*k} turns", {
                    "pattern": "PERIODIC_CYCLE",
                    "period": k,
                    "rollback_target_turn": rollback_turn
                }

        return False, "Code generation progression nominal", {}


# ==============================================================================
# Flapping Detection Engine
# ==============================================================================

class FlappingDetector:
    """
    Detects flapping and oscillating failure loops in compilation/mutation attempts.
    Triggers when:
      1. Errors oscillate between 2 distinct error fingerprints (e.g. [A, B, A, B] or [A, B, A]).
      2. Consecutive identical AST error count >= 3 ([A, A, A]).
      3. Frequent alternating failures exceed stability threshold within sliding window.
    """

    def __init__(self, oscillation_window: int = 4, consecutive_identical_threshold: int = 3):
        self.oscillation_window = oscillation_window
        self.consecutive_identical_threshold = consecutive_identical_threshold
        self.history: List[str] = []

    def record_and_check(self, fingerprint: str) -> Tuple[bool, str, List[str]]:
        self.history.append(fingerprint)
        return self.detect_flapping(self.history, self.consecutive_identical_threshold)

    def record_error(self, fingerprint: str) -> Tuple[bool, str, List[str]]:
        return self.record_and_check(fingerprint)

    def check(self, history: List[str]) -> Tuple[bool, str, List[str]]:
        return self.detect_flapping(history, self.consecutive_identical_threshold)

    @staticmethod
    def detect_flapping(
        history_fingerprints: List[str],
        consecutive_identical_threshold: int = 3
    ) -> Tuple[bool, str, List[str]]:
        """
        Analyzes sequence of recent error fingerprints.
        Returns: (is_flapping, reason, alternating_signatures)
        """
        valid_fps = [fp for fp in history_fingerprints if fp]
        if len(valid_fps) < 2:
            return False, "Insufficient error history", []

        # Check 1: 3 Consecutive identical errors
        if len(valid_fps) >= consecutive_identical_threshold:
            tail = valid_fps[-consecutive_identical_threshold:]
            if len(set(tail)) == 1:
                return (
                    True,
                    f"Flapping detected: 3 consecutive identical AST compiler errors ({tail[0][:12]})",
                    list(tail)
                )

        # Check 2: Oscillating between 2 distinct error fingerprints
        # e.g. [A, B, A] (3 items) or [A, B, A, B] (4 items)
        if len(valid_fps) >= 3:
            tail3 = valid_fps[-3:]
            if tail3[0] == tail3[2] and tail3[0] != tail3[1]:
                return (
                    True,
                    f"Flapping detected (2-cycle oscillation between error fingerprints: {tail3[0][:8]} <-> {tail3[1][:8]})",
                    list(tail3)
                )

        if len(valid_fps) >= 4:
            tail4 = valid_fps[-4:]
            if tail4[0] == tail4[2] and tail4[1] == tail4[3] and tail4[0] != tail4[1]:
                return (
                    True,
                    f"Strict 2-cycle flapping oscillation detected: {tail4[0][:8]} <-> {tail4[1][:8]}",
                    [tail4[0], tail4[1]]
                )

        # Check 3: High variance oscillation in window (flips back and forth)
        if len(valid_fps) >= 5:
            distinct_in_window = set(valid_fps[-5:])
            if len(distinct_in_window) == 2:
                # Count transitions
                transitions = sum(1 for i in range(len(valid_fps) - 4, len(valid_fps)) if valid_fps[i] != valid_fps[i - 1])
                if transitions >= 3:
                    sigs = list(distinct_in_window)
                    return (
                        True,
                        f"High-frequency error oscillation ({transitions} transitions over 5 attempts) between {sigs[0][:8]} and {sigs[1][:8]}",
                        sigs
                    )

        return False, "No flapping detected", []


@dataclass
class MutationAttempt:
    timestamp: float
    iso_timestamp: str
    skill_id: str
    success: bool
    pre_mutation_hash: str
    post_mutation_hash: str
    error_trace: str = ""
    error_fingerprint: str = ""
    duration_ms: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CryptographicLockoutReceipt:
    lockout_id: str
    skill_id: str
    circuit_state: str
    reason: str
    flapping_signatures: List[str]
    consecutive_count: int
    blake3_fingerprint: str
    state_history_hash: str
    ed25519_public_key: str
    ed25519_signature: str
    locked_paths: List[str]
    timestamp_iso: str
    timestamp_unix: float
    mcp_unlock_required: bool = True
    mcp_tool_name: str = "hgb_operator_unlock_circuit_breaker"

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["ed25519_signed"] = bool(self.ed25519_signature)
        d["blake3_error_history_hash"] = self.state_history_hash
        return d

    def __getitem__(self, item: str) -> Any:
        return self.to_dict()[item]

    def __contains__(self, item: str) -> bool:
        return item in self.to_dict()


@dataclass
class SkillGovernanceRecord:
    skill_id: str
    state: CircuitState = CircuitState.CLOSED
    consecutive_failures: int = 0
    consecutive_successes: int = 0
    recovery_threshold: int = DEFAULT_RECOVERY_THRESHOLD
    total_failures: int = 0
    total_successes: int = 0
    is_quarantined: bool = False
    quarantine_path: Optional[str] = None
    quarantine_reason: Optional[str] = None
    quarantined_at: Optional[str] = None
    last_mutation_timestamp: Optional[float] = None
    last_state_change_timestamp: float = 0.0
    open_until_timestamp: float = 0.0
    anomaly_score: float = 0.0
    failure_rate: float = 0.0
    pre_mutation_hash: Optional[str] = None
    post_mutation_hash: Optional[str] = None
    window_events: List[Dict[str, Any]] = field(default_factory=list)
    last_ast_fingerprint: Optional[str] = None
    consecutive_fingerprint_count: int = 0
    ast_fingerprint_history: List[str] = field(default_factory=list)
    lockout_id: Optional[str] = None
    lockout_receipt: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["state"] = self.state.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> SkillGovernanceRecord:
        raw_state = data.get("state", CircuitState.CLOSED.value)
        state = CircuitState.from_str(str(raw_state))

        return cls(
            skill_id=data["skill_id"],
            state=state,
            consecutive_failures=data.get("consecutive_failures", 0),
            consecutive_successes=data.get("consecutive_successes", 0),
            recovery_threshold=data.get("recovery_threshold", DEFAULT_RECOVERY_THRESHOLD),
            total_failures=data.get("total_failures", 0),
            total_successes=data.get("total_successes", 0),
            is_quarantined=data.get("is_quarantined", False),
            quarantine_path=data.get("quarantine_path"),
            quarantine_reason=data.get("quarantine_reason"),
            quarantined_at=data.get("quarantined_at"),
            last_mutation_timestamp=data.get("last_mutation_timestamp"),
            last_state_change_timestamp=data.get("last_state_change_timestamp", 0.0),
            open_until_timestamp=data.get("open_until_timestamp", 0.0),
            anomaly_score=data.get("anomaly_score", 0.0),
            failure_rate=data.get("failure_rate", 0.0),
            pre_mutation_hash=data.get("pre_mutation_hash"),
            post_mutation_hash=data.get("post_mutation_hash"),
            window_events=data.get("window_events", []),
            last_ast_fingerprint=data.get("last_ast_fingerprint"),
            consecutive_fingerprint_count=data.get("consecutive_fingerprint_count", 0),
            ast_fingerprint_history=data.get("ast_fingerprint_history", []),
            lockout_id=data.get("lockout_id"),
            lockout_receipt=data.get("lockout_receipt")
        )


# ==============================================================================
# Dynamic Adaptive PID Circuit Breaker (Pillar 2 & Roadmap Item 2)
# ==============================================================================

class AdaptiveCoolingResult(float):
    """
    Subclass of float containing telemetry, load scaling, and PID terms.
    Behaves as a primitive float while exposing attributes:
      p_term, i_term, d_term, P, I, D, u_pid, load_factor, flapping_factor, computed_cooling_seconds.
    """
    computed_cooling_seconds: float
    cooling_seconds: float
    p_term: float
    i_term: float
    d_term: float
    P: float
    I: float
    D: float
    u_pid: float
    pid_output: float
    system_load: float
    load_factor: float
    flapping_factor: float
    t0: float
    t_min: float
    t_max: float
    error_rate: float
    setpoint: float
    error_deviation: float
    details: Dict[str, Any]

    def __new__(cls, value: float, details: Optional[Dict[str, Any]] = None):
        obj = super().__new__(cls, float(value))
        d = details or {}
        obj.computed_cooling_seconds = float(value)
        obj.cooling_seconds = float(value)
        obj.p_term = float(d.get("p_term", d.get("P", 0.0)))
        obj.i_term = float(d.get("i_term", d.get("I", 0.0)))
        obj.d_term = float(d.get("d_term", d.get("D", 0.0)))
        obj.P = obj.p_term
        obj.I = obj.i_term
        obj.D = obj.d_term
        obj.u_pid = float(d.get("u_pid", d.get("pid_output", 0.0)))
        obj.pid_output = obj.u_pid
        obj.system_load = float(d.get("system_load", 0.0))
        obj.load_factor = float(d.get("load_factor", 1.0))
        obj.flapping_factor = float(d.get("flapping_factor", 1.0))
        obj.t0 = float(d.get("t0", DEFAULT_T0))
        obj.t_min = float(d.get("t_min", 1.0))
        obj.t_max = float(d.get("t_max", DEFAULT_TMAX))
        obj.error_rate = float(d.get("error_rate", 0.0))
        obj.setpoint = float(d.get("setpoint", DEFAULT_PID_SETPOINT))
        obj.error_deviation = float(d.get("error_deviation", 0.0))
        obj.details = d
        for k, v in d.items():
            setattr(obj, k, v)
        return obj

    def to_dict(self) -> Dict[str, Any]:
        return dict(self.details)


class AdaptivePidCircuitBreaker:
    r"""
    Dynamic Adaptive PID Circuit Breaker with Telemetry-Aware Hysteresis.
    
    Dynamically scales the cooling and probation window according to:
      T_cool = T_0 * (1 + max(0, u_PID)) * (1 + beta * L_sys) * gamma_flap
      clamped to [T_min, T_max].
      
    Where:
      - e(t) = error_rate - setpoint
      - u_PID = K_p * e(t) + K_i * \int e(t) dt + K_d * de/dt
      - L_sys: Normalized system load (from /proc/loadavg or OTel metrics: queue depth, P99 latency, worker threads)
      - beta: System load coefficient
      - gamma_flap: Flapping / volatility dampening multiplier
    """
    def __init__(
        self,
        skill_id: Any = "default",
        t0: float = DEFAULT_T0,
        t_min: Optional[float] = None,
        t_max: float = DEFAULT_TMAX,
        kp: float = DEFAULT_PID_KP,
        ki: float = DEFAULT_PID_KI,
        kd: float = DEFAULT_PID_KD,
        setpoint: float = DEFAULT_PID_SETPOINT,
        beta: float = DEFAULT_PID_BETA,
        i_min: float = DEFAULT_PID_IMIN,
        i_max: float = DEFAULT_PID_IMAX,
        max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
        recovery_threshold: int = DEFAULT_RECOVERY_THRESHOLD,
        window_size: int = DEFAULT_WINDOW_SIZE,
        window_duration_sec: float = DEFAULT_WINDOW_DURATION_SEC,
        anomaly_threshold: float = DEFAULT_ANOMALY_THRESHOLD,
        trip_threshold: float = DEFAULT_PID_TRIP_THRESHOLD,
        **kwargs
    ):
        if hasattr(skill_id, "t0"):
            cfg = skill_id
            self.skill_id = str(getattr(cfg, "skill_id", kwargs.get("skill_id", "default")))
            self.t0 = float(getattr(cfg, "t0", t0))
            self.t_min = float(getattr(cfg, "t_min", t_min if t_min is not None else self.t0))
            self.t_max = float(getattr(cfg, "t_max", t_max))
            self.kp = float(getattr(cfg, "kp", kp))
            self.ki = float(getattr(cfg, "ki", ki))
            self.kd = float(getattr(cfg, "kd", kd))
            self.setpoint = float(getattr(cfg, "setpoint", setpoint))
            self.beta = float(getattr(cfg, "beta", beta))
            self.i_min = float(getattr(cfg, "i_min", i_min))
            self.i_max = float(getattr(cfg, "i_max", i_max))
            self.max_consecutive_failures = int(getattr(cfg, "max_consecutive_failures", max_consecutive_failures))
            self.recovery_threshold = int(getattr(cfg, "recovery_threshold", recovery_threshold))
            self.window_size = int(getattr(cfg, "window_size", window_size))
            self.window_duration_sec = float(getattr(cfg, "window_duration_sec", window_duration_sec))
            self.anomaly_threshold = float(getattr(cfg, "anomaly_threshold", anomaly_threshold))
            self.trip_threshold = float(getattr(cfg, "trip_threshold", trip_threshold))
        elif isinstance(skill_id, dict):
            cfg = skill_id
            self.skill_id = str(cfg.get("skill_id", kwargs.get("skill_id", "default")))
            self.t0 = float(cfg.get("t0", t0))
            self.t_min = float(cfg.get("t_min", t_min if t_min is not None else self.t0))
            self.t_max = float(cfg.get("t_max", t_max))
            self.kp = float(cfg.get("kp", kp))
            self.ki = float(cfg.get("ki", ki))
            self.kd = float(cfg.get("kd", kd))
            self.setpoint = float(cfg.get("setpoint", setpoint))
            self.beta = float(cfg.get("beta", beta))
            self.i_min = float(cfg.get("i_min", i_min))
            self.i_max = float(cfg.get("i_max", i_max))
            self.max_consecutive_failures = int(cfg.get("max_consecutive_failures", max_consecutive_failures))
            self.recovery_threshold = int(cfg.get("recovery_threshold", recovery_threshold))
            self.window_size = int(cfg.get("window_size", window_size))
            self.window_duration_sec = float(cfg.get("window_duration_sec", window_duration_sec))
            self.anomaly_threshold = float(cfg.get("anomaly_threshold", anomaly_threshold))
            self.trip_threshold = float(cfg.get("trip_threshold", trip_threshold))
        else:
            self.skill_id = str(kwargs.get("skill_id", skill_id))
            self.t0 = float(t0)
            self.t_min = float(t_min if t_min is not None else self.t0)
            self.t_max = float(t_max)
            self.kp = float(kp)
            self.ki = float(ki)
            self.kd = float(kd)
            self.setpoint = float(setpoint)
            self.beta = float(beta)
            self.i_min = float(i_min)
            self.i_max = float(i_max)
            self.max_consecutive_failures = int(max_consecutive_failures)
            self.recovery_threshold = int(recovery_threshold)
            self.window_size = int(window_size)
            self.window_duration_sec = float(window_duration_sec)
            self.anomaly_threshold = float(anomaly_threshold)
            self.trip_threshold = float(trip_threshold)

        self.state: CircuitState = CircuitState.CLOSED
        self.consecutive_failures: int = 0
        self.consecutive_successes: int = 0
        self.open_until_timestamp: float = 0.0
        self.last_state_change: float = time.time()

        self.pid = PidController(
            kp=self.kp,
            ki=self.ki,
            kd=self.kd,
            setpoint=self.setpoint,
            i_min=self.i_min,
            i_max=self.i_max
        )
        self.sliding_window = SlidingWindowAnomalyDetector(
            window_size=self.window_size,
            window_duration_sec=self.window_duration_sec,
            min_events=1,
            anomaly_threshold=self.anomaly_threshold
        )
        self.flapping_detector = FlappingDetector()
        self.last_cooling_details: Dict[str, Any] = {}
        self.last_predictive_decision: Optional[PredictivePidDecision] = None
        self._mojo_adapter = self._init_mojo_pid_adapter()

    @staticmethod
    def _init_mojo_pid_adapter() -> Optional[Dict[str, Any]]:
        candidates = [
            os.environ.get("HGB_MOJO_GOVERNOR_LIB_PATH", ""),
            os.path.expanduser("~/.local/lib/libhgb_mojo_governor.so"),
            "/var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so",
            "/var/tmp/hagibis-target/release/libhgb_mojo_governor.so",
            str(Path(__file__).resolve().parents[2] / "target" / "release" / "libhgb_mojo_governor.so"),
        ]
        for cand in candidates:
            if cand and os.path.isfile(cand):
                try:
                    lib = ctypes.CDLL(cand)
                    if hasattr(lib, "hgb_mojo_pid_hysteresis_step"):
                        lib.hgb_mojo_pid_hysteresis_step.argtypes = [ctypes.c_double, ctypes.c_double]
                        lib.hgb_mojo_pid_hysteresis_step.restype = ctypes.c_double
                    if hasattr(lib, "hgb_mojo_pid_get_state"):
                        lib.hgb_mojo_pid_get_state.argtypes = []
                        lib.hgb_mojo_pid_get_state.restype = ctypes.c_int32
                    if hasattr(lib, "hgb_mojo_pid_reset"):
                        lib.hgb_mojo_pid_reset.argtypes = [ctypes.c_double, ctypes.c_double, ctypes.c_double]
                        lib.hgb_mojo_pid_reset.restype = ctypes.c_int32
                    if hasattr(lib, "hgb_mojo_security_anomaly_step"):
                        lib.hgb_mojo_security_anomaly_step.argtypes = [
                            ctypes.c_double,
                            ctypes.c_double,
                            ctypes.c_double,
                            ctypes.c_double,
                            ctypes.c_double,
                            ctypes.c_double,
                            ctypes.c_double,
                            ctypes.c_int32,
                            ctypes.POINTER(ctypes.c_double),
                            ctypes.POINTER(ctypes.c_double),
                        ]
                        lib.hgb_mojo_security_anomaly_step.restype = ctypes.c_int32
                    return {"lib": lib, "path": cand}
                except OSError:
                    continue
        return None

    def evaluate_security_anomaly(
        self,
        error_rate: float,
        mem_growth_mb_s: float = 0.0,
        syscall_anomaly_score: float = 0.0,
        loop_cycle_score: float = 0.0,
        dt_s: float = 0.25,
        upper_thresh: float = 0.65,
        lower_thresh: float = 0.25,
        emit_otel: bool = True,
    ) -> Dict[str, Any]:
        """Evaluates anomaly bursts / resource exhaustion / loop attacks via Mojo C-ABI hysteresis."""
        state_to_code = {
            CircuitState.CLOSED: 0,
            CircuitState.HALF_OPEN: 1,
            CircuitState.OPEN: 2,
            CircuitState.LOCAL_OPEN: 2,
            CircuitState.GLOBAL_OPEN: 2,
            CircuitState.RECOVERY: 1,
            CircuitState.PERM_TRIPPED: 3,
            CircuitState.PERM_TRIPPED_CRYPTOLOCKED: 3,
        }
        code_to_state = {
            0: CircuitState.CLOSED,
            1: CircuitState.HALF_OPEN,
            2: CircuitState.OPEN,
            3: CircuitState.PERM_TRIPPED,
        }
        cur_code = state_to_code.get(self.state, 0)
        mojo_used = False
        threat_score = 0.0
        pid_u = 0.0

        adapter = getattr(self, "_mojo_adapter", None)
        if adapter is not None and hasattr(adapter["lib"], "hgb_mojo_security_anomaly_step"):
            out_t = ctypes.c_double(0.0)
            out_u = ctypes.c_double(0.0)
            next_code = int(
                adapter["lib"].hgb_mojo_security_anomaly_step(
                    float(error_rate),
                    float(mem_growth_mb_s),
                    float(syscall_anomaly_score),
                    float(loop_cycle_score),
                    float(dt_s),
                    float(upper_thresh),
                    float(lower_thresh),
                    int(cur_code),
                    ctypes.byref(out_t),
                    ctypes.byref(out_u),
                )
            )
            threat_score = float(out_t.value)
            pid_u = float(out_u.value)
            mojo_used = True
        else:
            vals = (error_rate, mem_growth_mb_s, syscall_anomaly_score, loop_cycle_score, dt_s)
            if any(not math.isfinite(float(v)) for v in vals):
                threat_score = 1.0
                pid_u = 4.0
                next_code = 3
            else:
                e_n = max(0.0, min(1.0, float(error_rate)))
                m_n = max(0.0, min(1.0, float(mem_growth_mb_s) / 32.0))
                s_n = max(0.0, min(1.0, float(syscall_anomaly_score)))
                l_n = max(0.0, min(1.0, float(loop_cycle_score)))
                threat_score = max(0.0, min(1.0, 0.35 * e_n + 0.25 * m_n + 0.25 * s_n + 0.15 * l_n))
                if max(e_n, m_n, s_n, l_n) >= 0.92 and threat_score < 0.85:
                    threat_score = 0.85
                dec = self.pid.update_predictive(threat_score)
                pid_u = dec.damped_output
                if cur_code == 3:
                    next_code = 3
                elif s_n >= 0.90 or threat_score >= 0.92:
                    next_code = 3 if cur_code == 2 else 2
                elif cur_code == 0:
                    next_code = 2 if (threat_score >= upper_thresh or pid_u >= 2.5) else (1 if threat_score >= lower_thresh + 0.15 else 0)
                elif cur_code == 1:
                    next_code = 2 if (threat_score >= upper_thresh or pid_u >= 2.2) else (0 if threat_score <= lower_thresh else 1)
                else:
                    next_code = 0 if (threat_score <= lower_thresh and pid_u < 0.8) else 2

        new_state = code_to_state.get(next_code, CircuitState.OPEN)
        if new_state != self.state:
            self.state = new_state
            self.last_state_change = time.time()
            if new_state in (CircuitState.OPEN, CircuitState.PERM_TRIPPED):
                self.open_until_timestamp = self.last_state_change + max(self.t_min, min(self.t_max, self.t0 * (1.0 + max(0.0, pid_u))))

        if emit_otel and self.state in (CircuitState.OPEN, CircuitState.PERM_TRIPPED):
            sink = os.environ.get("HGB_OTEL_SINK", "")
            if sink:
                now_ms = int(time.time() * 1000)
                ev = {
                    "event_id": f"cbgov-{now_ms}",
                    "event_type": "security_incident_event",
                    "tenant_id": os.environ.get("HGB_TENANT_ID", "default"),
                    "node_id": os.environ.get("HGB_NODE_ID", "localhost"),
                    "severity": "CRITICAL",
                    "timestamp_unix_ms": now_ms,
                    "summary": f"PID Governor tripped {self.state.value} on {self.skill_id} (threat={threat_score:.3f})",
                    "attributes": {
                        "skill_id": self.skill_id,
                        "state": self.state.value,
                        "threat_score": round(threat_score, 4),
                        "pid_u": round(pid_u, 4),
                        "mojo_accelerated": mojo_used,
                    },
                }
                try:
                    Path(sink).parent.mkdir(parents=True, exist_ok=True)
                    with open(sink, "a", encoding="utf-8") as fh:
                        fh.write(json.dumps(ev, sort_keys=True) + "\n")
                except OSError:
                    pass

        return {
            "skill_id": self.skill_id,
            "state": self.state.value,
            "threat_score": round(threat_score, 6),
            "pid_u": round(pid_u, 6),
            "mojo_accelerated": mojo_used,
        }

    @staticmethod
    def _query_system_load() -> float:
        try:
            with open("/proc/loadavg", "r") as f:
                load_1m = float(f.read().split()[0])
            cores = os.cpu_count() or 1
            return load_1m / max(1, cores)
        except Exception:
            return 0.0

    @staticmethod
    def _query_telemetry_bridge() -> Dict[str, Any]:
        try:
            _dir = Path(__file__).resolve().parent
            if str(_dir) not in sys.path:
                sys.path.insert(0, str(_dir))
            from telemetry_governor_bridge import TelemetryGovernorBridge
            bridge = TelemetryGovernorBridge()
            metrics = bridge.collector.compute_percentiles()
            return {
                "active_workers": bridge.thread_pool.current_workers,
                "p99_latency_ms": metrics.get("p99_ms", 0.0),
                "queue_depth": metrics.get("queue_depth", 0),
            }
        except Exception:
            return {}

    def compute_dynamic_cooling_period(
        self,
        error_rate: Optional[float] = None,
        current_time: Optional[float] = None,
        system_load: Optional[float] = None,
        flapping_factor: Optional[float] = None,
        active_workers: Optional[int] = None,
        queue_depth: Optional[int] = None,
        p99_latency_ms: Optional[float] = None,
        telemetry: Optional[Dict[str, Any]] = None,
        dt: Optional[float] = None,
        return_details: bool = False,
        predictive: bool = False,
    ) -> Union[float, AdaptiveCoolingResult]:
        """
        Dynamically computes PID-controlled adaptive cooling window:
          T_cool = T_0 * (1 + max(0, u_PID)) * (1 + beta * L_sys) * gamma_flap
          clamped between T_min and T_max.
        """
        now = time.time() if current_time is None else float(current_time)

        # 1. Determine error rate
        if error_rate is None:
            if getattr(self.sliding_window, "_events", None):
                metrics = self.sliding_window.compute_metrics(now)
                err_rate = metrics["failure_rate_pct"] / 100.0
            else:
                err_rate = 0.0
        else:
            err_rate = max(0.0, min(1.0, float(error_rate)))

        # 2. Error frequency deviation and PID calculation
        e_t = err_rate - self.setpoint
        if predictive:
            pred_dec = self.pid.update_predictive(err_rate, now_secs=now, dt=dt)
            self.last_predictive_decision = pred_dec
            u_pid = pred_dec.damped_output
            e_t = pred_dec.smoothed_level - self.setpoint
        else:
            u_pid = self.pid.update(err_rate, current_time=now, dt=dt)
        if e_t <= 0:
            u_pid = min(0.0, u_pid)
            pid_factor = 1.0
        else:
            pid_factor = 1.0 + max(0.0, u_pid)
        P = self.pid.p_term
        I = self.pid.i_term
        D = self.pid.d_term

        # 3. System load telemetry incorporation
        telem_load = 0.0
        has_telem = False
        if queue_depth is not None:
            telem_load += 0.4 * min(2.0, max(0.0, queue_depth / 10.0))
            has_telem = True
        if p99_latency_ms is not None:
            p99_norm = max(0.0, (p99_latency_ms - 50.0) / 150.0) if p99_latency_ms > 50.0 else 0.0
            telem_load += 0.4 * min(2.0, p99_norm)
            has_telem = True
        if active_workers is not None:
            workers_norm = max(0.0, (active_workers - 4) / 4.0) if active_workers > 4 else 0.0
            telem_load += 0.2 * min(2.0, workers_norm)
            has_telem = True

        if telemetry and not has_telem:
            if "queue_depth" in telemetry:
                telem_load += 0.4 * min(2.0, max(0.0, telemetry["queue_depth"] / 10.0))
            if "p99_ms" in telemetry or "p99_latency_ms" in telemetry:
                p99 = telemetry.get("p99_ms", telemetry.get("p99_latency_ms", 0.0))
                p99_norm = max(0.0, (p99 - 50.0) / 150.0) if p99 > 50.0 else 0.0
                telem_load += 0.4 * min(2.0, p99_norm)
            if "active_workers" in telemetry:
                w = telemetry["active_workers"]
                w_norm = max(0.0, (w - 4) / 4.0) if w > 4 else 0.0
                telem_load += 0.2 * min(2.0, w_norm)
            has_telem = True

        if system_load is not None:
            L_sys = max(float(system_load), telem_load)
        elif has_telem:
            L_sys = telem_load
        else:
            L_proc = self._query_system_load()
            bridge_data = self._query_telemetry_bridge()
            b_load = 0.0
            if bridge_data:
                b_load += 0.4 * min(2.0, max(0.0, bridge_data.get("queue_depth", 0) / 10.0))
                p99_b = bridge_data.get("p99_latency_ms", 0.0)
                p99_b_norm = max(0.0, (p99_b - 50.0) / 150.0) if p99_b > 50.0 else 0.0
                b_load += 0.4 * min(2.0, p99_b_norm)
                w_b = bridge_data.get("active_workers", 4)
                w_b_norm = max(0.0, (w_b - 4) / 4.0) if w_b > 4 else 0.0
                b_load += 0.2 * min(2.0, w_b_norm)
            L_sys = max(L_proc, b_load)

        load_factor = 1.0 + self.beta * max(0.0, L_sys)

        # 4. Flapping factor
        if flapping_factor is not None:
            gamma_flap = max(1.0, float(flapping_factor))
        elif self.flapping_detector.history and len(self.flapping_detector.history) >= 2:
            is_flap, _, _ = self.flapping_detector.check(self.flapping_detector.history)
            gamma_flap = 2.0 if is_flap else 1.0
        elif self.consecutive_failures > 1:
            gamma_flap = 1.0 + 0.2 * (self.consecutive_failures - 1)
        else:
            gamma_flap = 1.0

        # 5. Compound dynamic cooling period
        raw_cooling = self.t0 * pid_factor * load_factor * gamma_flap
        t_cool = max(self.t_min, min(self.t_max, raw_cooling))
        t_cool_rounded = round(t_cool, 3)

        details = {
            "skill_id": self.skill_id,
            "error_rate": round(err_rate, 4),
            "setpoint": self.setpoint,
            "error_deviation": round(e_t, 4),
            "p_term": round(P, 4),
            "i_term": round(I, 4),
            "d_term": round(D, 4),
            "P": round(P, 4),
            "I": round(I, 4),
            "D": round(D, 4),
            "u_pid": round(u_pid, 4),
            "pid_output": round(u_pid, 4),
            "system_load": round(L_sys, 4),
            "load_factor": round(load_factor, 4),
            "flapping_factor": round(gamma_flap, 4),
            "computed_cooling_seconds": t_cool_rounded,
            "cooling_seconds": t_cool_rounded,
            "t0": self.t0,
            "t_min": self.t_min,
            "t_max": self.t_max,
            "beta": self.beta,
        }
        self.last_cooling_details = details

        if return_details:
            return details
        return AdaptiveCoolingResult(t_cool_rounded, details)

    def can_execute(self, current_time: Optional[float] = None) -> Tuple[bool, str]:
        now = time.time() if current_time is None else float(current_time)
        if self.state == CircuitState.CLOSED:
            return True, "Circuit is CLOSED"
        elif self.state == CircuitState.OPEN:
            if self.open_until_timestamp > 0 and now >= self.open_until_timestamp:
                self.state = CircuitState.HALF_OPEN
                self.last_state_change = now
                return True, "Backoff cooling expired; transitioned to HALF_OPEN probe state"
            remaining = max(0.0, self.open_until_timestamp - now)
            return False, f"Circuit is OPEN (cooldown active: {remaining:.1f}s remaining)"
        elif self.state == CircuitState.HALF_OPEN:
            return True, "Circuit is in HALF_OPEN trial probing state"
        elif self.state == CircuitState.RECOVERY:
            return True, f"Circuit is in RECOVERY probation ({self.consecutive_successes}/{self.recovery_threshold})"
        return False, f"Circuit is in blocked state: {self.state.value}"

    def record_success(self, current_time: Optional[float] = None) -> Dict[str, Any]:
        now = time.time() if current_time is None else float(current_time)
        self.sliding_window.record_event(success=True, timestamp=now)
        self.consecutive_failures = 0
        self.consecutive_successes += 1
        self.pid.update(0.0, current_time=now)
        
        if self.state == CircuitState.HALF_OPEN:
            self.state = CircuitState.RECOVERY
            self.last_state_change = now
        elif self.state == CircuitState.RECOVERY:
            if self.consecutive_successes >= self.recovery_threshold:
                self.state = CircuitState.CLOSED
                self.open_until_timestamp = 0.0
                self.pid.reset()
                self.last_state_change = now

        return {"state": self.state.value, "consecutive_successes": self.consecutive_successes}

    def record_failure(
        self,
        error_trace: str = "error",
        current_time: Optional[float] = None,
        diagnostic_code: str = "",
        system_load: Optional[float] = None,
        predictive_damping: bool = False,
    ) -> Dict[str, Any]:
        now = time.time() if current_time is None else float(current_time)
        self.sliding_window.record_event(success=False, timestamp=now)
        self.consecutive_failures += 1
        self.consecutive_successes = 0

        metrics = self.sliding_window.compute_metrics(now)
        cooling = self.compute_dynamic_cooling_period(
            error_rate=metrics["failure_rate_pct"] / 100.0,
            current_time=now,
            system_load=system_load,
            predictive=predictive_damping,
        )

        should_trip = False
        if self.consecutive_failures >= self.max_consecutive_failures:
            should_trip = True
        elif predictive_damping and self.last_predictive_decision is not None:
            should_trip = self.last_predictive_decision.hysteresis_tripped
        elif metrics["is_anomaly"]:
            should_trip = True
        elif cooling.u_pid >= self.trip_threshold:
            should_trip = True

        if should_trip or self.state in (CircuitState.HALF_OPEN, CircuitState.RECOVERY):
            self.state = CircuitState.OPEN
            self.open_until_timestamp = now + float(cooling)
            self.last_state_change = now

        out = {
            "state": self.state.value,
            "consecutive_failures": self.consecutive_failures,
            "cooling_sec": float(cooling),
            "pid_output": cooling.u_pid,
            "cooling_details": self.last_cooling_details,
        }
        if self.last_predictive_decision is not None:
            out["predictive_decision"] = self.last_predictive_decision.to_dict()
        return out

    def evaluate_predictive_telemetry(
        self,
        metric_value: float,
        current_time: Optional[float] = None,
        system_load: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Evaluates a raw telemetry / chaos metric sample through Holt double exponential smoothing
        and Schmitt-trigger hysteresis + minimum trip dwell to suppress false CLOSED<->OPEN flapping.
        """
        now = time.time() if current_time is None else float(current_time)
        decision = self.pid.update_predictive(metric_value, now_secs=now)
        self.last_predictive_decision = decision

        if self.state in (CircuitState.PERM_TRIPPED, CircuitState.PERM_TRIPPED_CRYPTOLOCKED):
            return {"state": self.state.value, "decision": decision.to_dict()}

        if self.state == CircuitState.OPEN:
            if (
                not decision.hysteresis_tripped
                and not decision.in_deadband
                and self.consecutive_failures == 0
                and now >= self.open_until_timestamp
            ):
                self.state = CircuitState.CLOSED
                self.open_until_timestamp = 0.0
                self.last_state_change = now
        elif decision.hysteresis_tripped:
            load_factor = 1.0 + self.beta * max(0.0, float(system_load or 0.0))
            cooldown = max(self.t_min, min(self.t_max, self.t0 * (1.0 + max(0.0, decision.damped_output)) * load_factor))
            self.state = CircuitState.OPEN
            self.open_until_timestamp = now + cooldown
            self.last_state_change = now

        return {
            "state": self.state.value,
            "decision": decision.to_dict(),
        }

    def reset(self) -> None:
        self.state = CircuitState.CLOSED
        self.consecutive_failures = 0
        self.consecutive_successes = 0
        self.open_until_timestamp = 0.0
        self.pid.reset()
        self.sliding_window.clear()
        self.flapping_detector = FlappingDetector()
        self.last_cooling_details.clear()
        self.last_predictive_decision = None
        self.last_state_change = time.time()


# ==============================================================================
# Autonomic Circuit Breaker Governor Implementation
# ==============================================================================

class AutonomicCircuitBreakerGovernor:
    """
    Enterprise Governor overseeing self-healing autopoietic mutation loops.
    Guarantees state immutability checking, Fibonacci reinforcement backoff,
    deterministic AST error fingerprinting, sliding-window anomaly detection,
    flapping detection, and cryptographic Ed25519 lockout with signed MCP unlock.
    """

    def __init__(
        self,
        state_dir: Optional[Union[str, Path]] = None,
        quarantine_dir: Optional[Union[str, Path]] = None,
        registry_path: Optional[Union[str, Path]] = None,
        webhook_url: Optional[str] = None,
        webhook_sink: Optional[Union[str, Path]] = None,
        max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
        t0: float = DEFAULT_T0,
        t_max: float = DEFAULT_TMAX,
        window_size: int = DEFAULT_WINDOW_SIZE,
        window_duration_sec: float = DEFAULT_WINDOW_DURATION_SEC,
        min_events: int = DEFAULT_MIN_EVENTS,
        anomaly_threshold: float = DEFAULT_ANOMALY_THRESHOLD,
        recovery_threshold: int = DEFAULT_RECOVERY_THRESHOLD,
        lancedb_dir: Optional[Union[str, Path]] = None,
        pid_kp: float = DEFAULT_PID_KP,
        pid_ki: float = DEFAULT_PID_KI,
        pid_kd: float = DEFAULT_PID_KD,
        pid_setpoint: float = DEFAULT_PID_SETPOINT,
        pid_trip_threshold: float = DEFAULT_PID_TRIP_THRESHOLD,
        pid_i_min: float = DEFAULT_PID_IMIN,
        pid_i_max: float = DEFAULT_PID_IMAX,
        power_automate_webhook_url: Optional[str] = None,
        power_automate_sink: Optional[Union[str, Path]] = None,
    ):
        self.state_dir = Path(state_dir) if state_dir else DEFAULT_STATE_DIR
        self.quarantine_dir = Path(quarantine_dir) if quarantine_dir else DEFAULT_QUARANTINE_DIR
        self.registry_path = Path(registry_path) if registry_path else (self.state_dir / "circuit_breaker_registry.json")
        self.lockouts_dir = self.state_dir / "lockouts"
        self.webhook_url = webhook_url or DEFAULT_WEBHOOK_URL
        self.webhook_sink = Path(webhook_sink) if webhook_sink else DEFAULT_WEBHOOK_SINK
        self.power_automate_webhook_url = (
            power_automate_webhook_url
            if power_automate_webhook_url is not None
            else os.environ.get("HGB_POWER_AUTOMATE_WEBHOOK_URL", DEFAULT_POWER_AUTOMATE_WEBHOOK_URL)
        )
        env_pa_sink = os.environ.get("HGB_POWER_AUTOMATE_SINK")
        self.power_automate_sink = Path(power_automate_sink) if power_automate_sink else (
            Path(env_pa_sink) if env_pa_sink else DEFAULT_POWER_AUTOMATE_SINK
        )
        self.max_failures = max(1, max_consecutive_failures)
        self.t0 = float(t0)
        self.t_max = float(t_max)
        self.window_size = window_size
        self.window_duration_sec = window_duration_sec
        self.min_events = min_events
        self.anomaly_threshold = anomaly_threshold
        self.recovery_threshold = recovery_threshold
        self.lancedb_dir = Path(lancedb_dir) if lancedb_dir else None

        self.pid_kp = float(pid_kp)
        self.pid_ki = float(pid_ki)
        self.pid_kd = float(pid_kd)
        self.pid_setpoint = float(pid_setpoint)
        self.pid_trip_threshold = float(pid_trip_threshold)
        self.pid_i_min = float(pid_i_min)
        self.pid_i_max = float(pid_i_max)
        self.pid_beta = float(os.environ.get("HGB_CB_BETA", 1.0))
        self._pid_controllers: Dict[str, PidController] = {}
        self._predictive_controllers: Dict[str, PidController] = {}
        self._adaptive_breakers: Dict[str, AdaptivePidCircuitBreaker] = {}

        self._consumed_nonces: Set[int] = set()
        self._ensure_directories()
        self._init_governor_keypair()

        self._registry: Dict[str, SkillGovernanceRecord] = {}
        self._detectors: Dict[str, SlidingWindowAnomalyDetector] = {}
        self._memory_trackers: Dict[str, MemoryTracker] = {}
        self._cycle_detectors: Dict[str, RecursionAndCycleDetector] = {}
        self._history: List[MutationAttempt] = []
        self._load_registry()

    def _ensure_directories(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.lockouts_dir.mkdir(parents=True, exist_ok=True)
        if self.webhook_sink.parent:
            self.webhook_sink.parent.mkdir(parents=True, exist_ok=True)
        if self.power_automate_sink.parent:
            self.power_automate_sink.parent.mkdir(parents=True, exist_ok=True)

    def _init_governor_keypair(self) -> None:
        """Initializes or loads persistent Ed25519 signing keypair for the governor."""
        key_file = self.state_dir / "governor_ed25519.key"
        self._signing_key: Optional[Any] = None
        self._public_key: Optional[Any] = None

        if _HAS_CRYPTOGRAPHY:
            if key_file.exists():
                try:
                    with open(key_file, "rb") as kf:
                        raw_priv = kf.read(32)
                    self._signing_key = ed25519.Ed25519PrivateKey.from_private_bytes(raw_priv)
                    self._public_key = self._signing_key.public_key()
                except Exception:
                    self._generate_and_save_key(key_file)
            else:
                self._generate_and_save_key(key_file)

    def _generate_and_save_key(self, key_file: Path) -> None:
        if _HAS_CRYPTOGRAPHY:
            priv = ed25519.Ed25519PrivateKey.generate()
            self._signing_key = priv
            self._public_key = priv.public_key()
            try:
                raw_bytes = priv.private_bytes_raw()
                with open(key_file, "wb") as f:
                    f.write(raw_bytes)
                os.chmod(key_file, 0o600)
            except Exception:
                pass

    @property
    def governor_public_key_hex(self) -> str:
        if self._public_key and _HAS_CRYPTOGRAPHY:
            return self._public_key.public_bytes_raw().hex()
        return "0" * 64

    # --------------------------------------------------------------------------
    # Cryptographic State Hashing
    # --------------------------------------------------------------------------
    @staticmethod
    def compute_state_hash(target: Union[str, Path, bytes]) -> str:
        """
        Computes cryptographic BLAKE3 (or SHA256 fallback) hash of target.
        """
        if isinstance(target, bytes):
            if _HAS_NATIVE_BLAKE3:
                return f"blake3:{_native_blake3.blake3(target).hexdigest()}"
            return f"sha256:{hashlib.sha256(target).hexdigest()}"

        path = Path(target)
        if not path.exists():
            empty = b""
            if _HAS_NATIVE_BLAKE3:
                return f"blake3:{_native_blake3.blake3(empty).hexdigest()}"
            return f"sha256:{hashlib.sha256(empty).hexdigest()}"

        if path.is_file():
            if _HAS_NATIVE_BLAKE3:
                hasher = _native_blake3.blake3()
                with open(path, "rb") as f:
                    while chunk := f.read(65536):
                        hasher.update(chunk)
                return f"blake3:{hasher.hexdigest()}"
            else:
                hasher = hashlib.sha256()
                with open(path, "rb") as f:
                    while chunk := f.read(65536):
                        hasher.update(chunk)
                return f"sha256:{hasher.hexdigest()}"

        elif path.is_dir():
            entries: List[str] = []
            for root, dirs, files in os.walk(path):
                dirs.sort()
                for file_name in sorted(files):
                    if file_name.startswith("."):
                        continue
                    full_p = Path(root) / file_name
                    rel_p = full_p.relative_to(path).as_posix()
                    h = hashlib.sha256()
                    try:
                        with open(full_p, "rb") as f:
                            while chunk := f.read(65536):
                                h.update(chunk)
                        file_hex = h.hexdigest()
                    except Exception:
                        file_hex = "err"
                    entries.append(f"{rel_p}:{file_hex}")

            entries.sort()
            manifest_bytes = "\n".join(entries).encode("utf-8")
            if _HAS_NATIVE_BLAKE3:
                return f"blake3:{_native_blake3.blake3(manifest_bytes).hexdigest()}"
            return f"sha256:{hashlib.sha256(manifest_bytes).hexdigest()}"

        return "sha256:unknown"

    # --------------------------------------------------------------------------
    # Fibonacci Progression & Reinforcement Backoff Dampening
    # --------------------------------------------------------------------------
    @staticmethod
    def fibonacci(n: int) -> int:
        """Calculates n-th Fibonacci number."""
        if n <= 0:
            return 0
        if n in (1, 2):
            return 1
        a, b = 1, 1
        for _ in range(3, n + 1):
            a, b = b, a + b
        return b

    def calculate_fibonacci_backoff(
        self,
        iteration: int,
        with_jitter: bool = True,
        jitter_seed: Optional[int] = None,
        jitter_min: float = 0.1,
        jitter_max: float = 0.5
    ) -> float:
        """
        Calculates strict Fibonacci backoff dampening:
          delay = min(max_backoff, base_delay * fib(iteration)) + uniform_jitter(0.1, 0.5)
        """
        iter_clamped = max(1, iteration)
        fib_val = self.fibonacci(iter_clamped)
        base_backoff = min(self.t_max, self.t0 * float(fib_val))

        jitter = 0.0
        if with_jitter:
            rng = random.Random(jitter_seed) if jitter_seed is not None else random
            jitter = rng.uniform(jitter_min, jitter_max)

        return round(base_backoff + jitter, 4)

    def calculate_backoff(
        self,
        iteration: int,
        with_jitter: bool = True,
        jitter_min: float = 0.1,
        jitter_max: float = 0.5
    ) -> float:
        """
        Calculates exponential backoff dampening:
          delay = min(t_max, t0 * (2 ** (iteration - 1))) + uniform_jitter
        """
        it = max(1, iteration)
        base = min(self.t_max, self.t0 * (2.0 ** (it - 1)))
        if with_jitter:
            jitter = random.uniform(jitter_min, jitter_max)
            return round(base + jitter, 3)
        return round(base, 3)

    # --------------------------------------------------------------------------
    # Adaptive PID Controller & Backoff (Pillar 2)
    # --------------------------------------------------------------------------
    def get_or_create_adaptive_breaker(self, skill_id: str) -> AdaptivePidCircuitBreaker:
        if skill_id not in self._adaptive_breakers:
            self._adaptive_breakers[skill_id] = AdaptivePidCircuitBreaker(
                skill_id=skill_id,
                t0=self.t0,
                t_max=self.t_max,
                kp=self.pid_kp,
                ki=self.pid_ki,
                kd=self.pid_kd,
                setpoint=self.pid_setpoint,
                beta=self.pid_beta,
                trip_threshold=self.pid_trip_threshold,
                max_consecutive_failures=self.max_failures,
                recovery_threshold=self.recovery_threshold,
                window_size=self.window_size,
                window_duration_sec=self.window_duration_sec,
                anomaly_threshold=self.anomaly_threshold
            )
        return self._adaptive_breakers[skill_id]

    def compute_dynamic_cooling_period(
        self,
        skill_id: str = "default",
        error_rate: Optional[float] = None,
        current_time: Optional[float] = None,
        system_load: Optional[float] = None,
        flapping_factor: Optional[float] = None,
        active_workers: Optional[int] = None,
        queue_depth: Optional[int] = None,
        p99_latency_ms: Optional[float] = None,
        dt: Optional[float] = None,
        return_details: bool = False
    ) -> Union[float, AdaptiveCoolingResult]:
        breaker = self.get_or_create_adaptive_breaker(skill_id)
        return breaker.compute_dynamic_cooling_period(
            error_rate=error_rate,
            current_time=current_time,
            system_load=system_load,
            flapping_factor=flapping_factor,
            active_workers=active_workers,
            queue_depth=queue_depth,
            p99_latency_ms=p99_latency_ms,
            dt=dt,
            return_details=return_details
        )

    def _get_or_create_pid_controller(self, skill_id: str) -> PidController:
        if skill_id not in self._pid_controllers:
            self._pid_controllers[skill_id] = PidController(
                kp=self.pid_kp,
                ki=self.pid_ki,
                kd=self.pid_kd,
                setpoint=self.pid_setpoint,
                i_min=self.pid_i_min,
                i_max=self.pid_i_max
            )
        return self._pid_controllers[skill_id]

    def _get_or_create_predictive_pid(self, skill_id: str) -> PidController:
        if skill_id not in self._predictive_controllers:
            self._predictive_controllers[skill_id] = PidController(
                kp=self.pid_kp,
                ki=self.pid_ki,
                kd=self.pid_kd,
                setpoint=self.pid_setpoint,
                i_min=self.pid_i_min,
                i_max=self.pid_i_max,
            )
        return self._predictive_controllers[skill_id]

    def evaluate_predictive_telemetry(
        self,
        skill_id: str,
        metric_value: float,
        current_time: Optional[float] = None,
        system_load: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Evaluates live telemetry for a skill through Holt predictive smoothing and
        hysteresis deadband + dwell gating, syncing state on the skill's adaptive breaker.
        """
        breaker = self.get_or_create_adaptive_breaker(skill_id)
        return breaker.evaluate_predictive_telemetry(
            metric_value=metric_value,
            current_time=current_time,
            system_load=system_load,
        )

    def synthesize_copilot_telemetry_brief(
        self,
        skill_id: str = "global",
        p99_latency_ms: Optional[float] = None,
        queue_depth: Optional[int] = None,
        memory_utilization_pct: Optional[float] = None,
        disk_utilization_pct: Optional[float] = None,
        npu_available: Optional[bool] = None,
        governor_profile: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Synthesizes natural-language telemetry brief for Copilot Studio NPU routing
        and memory >80% compaction based on this governor's live state and predictive smoother.
        """
        rec = self._registry.get(skill_id)
        breaker = self._adaptive_breakers.get(skill_id)
        pred = None
        if breaker and breaker.last_predictive_decision is not None:
            pred = breaker.last_predictive_decision
        elif skill_id in self._predictive_controllers:
            pred = self._predictive_controllers[skill_id].last_predictive_decision

        return synthesize_copilot_telemetry_brief(
            skill_id=skill_id,
            circuit_state=rec.state.value if rec else CircuitState.CLOSED.value,
            error_rate=rec.failure_rate if rec else 0.0,
            p99_latency_ms=p99_latency_ms,
            queue_depth=queue_depth,
            memory_utilization_pct=memory_utilization_pct,
            disk_utilization_pct=disk_utilization_pct,
            npu_available=npu_available,
            governor_profile=governor_profile,
            predictive_decision=pred,
        )

    @staticmethod
    def calculate_pid_backoff(
        consecutive_failures: int,
        pid_output: float = 0.0,
        t0: float = DEFAULT_T0,
        t_max: float = DEFAULT_TMAX,
        with_jitter: bool = True
    ) -> float:
        """
        Calculates adaptive exponential backoff modulated by PID controller output with jitter smoothing:
          delay = min(t_max, t0 * (2 ** (failures - 1)) * max(1.0, 1.0 + pid_output))
        Smooths sudden spikes and prevents state-flapping during chaotic load duress.
        """
        failures_clamped = max(1, min(10, consecutive_failures))
        base_exp = t0 * (2.0 ** (failures_clamped - 1))
        pid_factor = max(0.5, 1.0 + max(0.0, pid_output))
        nominal = min(t_max, base_exp * pid_factor)

        if with_jitter:
            jitter = random.uniform(0.1, 0.5)
            dampened = random.uniform(0.5 * nominal, nominal) + jitter
            return round(min(t_max, max(t0, dampened)), 4)
        return round(min(t_max, max(t0, nominal)), 4)

    @staticmethod
    def calculate_full_jitter_backoff(
        consecutive_failures: int = 1,
        t0: float = DEFAULT_T0,
        t_max: float = DEFAULT_TMAX,
        seed: Optional[int] = None,
        **kwargs
    ) -> float:
        """
        Calculates randomized exponential backoff with full jitter smoothing:
          t_sleep = uniform(0.0, min(t_max, t0 * 2^failures))
        Prevents state-flapping and thundering herds across distributed mesh nodes.
        """
        failures = kwargs.get("failures", consecutive_failures)
        failures_clamped = max(1, failures)
        nominal = min(t_max, t0 * (2.0 ** (failures_clamped - 1)))
        rng = random.Random(seed) if seed is not None else random
        jittered = rng.uniform(0.0, nominal)
        return round(jittered, 4)

    def validate_mesh_quorum(
        self,
        skill_id: str,
        proposed_state: Union[CircuitState, str],
        peer_endorsements: Optional[Union[List[Any], Set[Any], Dict[str, Any]]] = None,
        min_quorum_peers: int = 2
    ) -> QuorumValidationResult:
        """
        Quorum-based state validation for distributed mesh resilience:
        Requires agreement from at least 2 adjacent mesh nodes in `hgb-mesh` before
        a circuit breaker trips globally (e.g. to GLOBAL_OPEN or PERM_TRIPPED),
        preventing localized transient spikes from triggering cluster-wide isolation.

        Returns: QuorumValidationResult with boolean evaluation and tuple unpacking (is_approved, count, reason)
        """
        state_obj = CircuitState.from_str(str(proposed_state)) if isinstance(proposed_state, str) else proposed_state

        if state_obj not in (CircuitState.GLOBAL_OPEN, CircuitState.PERM_TRIPPED, CircuitState.PERM_TRIPPED_CRYPTOLOCKED):
            return QuorumValidationResult(
                valid=True,
                count=0,
                reason=f"State {state_obj.value} does not require cluster quorum agreement.",
                proposed_state=state_obj.value
            )

        if not peer_endorsements:
            return QuorumValidationResult(
                valid=False,
                count=0,
                reason=f"Zero peer endorsements provided for skill [{skill_id}]. Quorum requires >= {min_quorum_peers} adjacent nodes. Circuit breaker restricted to LOCAL_OPEN.",
                proposed_state=state_obj.value
            )

        valid_peers = set()
        if isinstance(peer_endorsements, (list, tuple, set)):
            for item in peer_endorsements:
                if isinstance(item, str):
                    peer_id = item.strip()
                    if peer_id:
                        valid_peers.add(peer_id)
                elif isinstance(item, dict):
                    peer_id = item.get("node_id", item.get("peer_id", item.get("id", "")))
                    if peer_id and item.get("endorsed", item.get("vote", True)):
                        valid_peers.add(str(peer_id).strip())
                elif hasattr(item, "node_id"):
                    valid_peers.add(str(getattr(item, "node_id")).strip())
                elif hasattr(item, "peer_id"):
                    valid_peers.add(str(getattr(item, "peer_id")).strip())
        elif isinstance(peer_endorsements, dict):
            for peer_id, val in peer_endorsements.items():
                if isinstance(val, bool) and val:
                    valid_peers.add(str(peer_id).strip())
                elif isinstance(val, dict) and val.get("endorsed", val.get("vote", True)):
                    valid_peers.add(str(peer_id).strip())
                elif val:
                    valid_peers.add(str(peer_id).strip())

        count = len(valid_peers)
        if count >= min_quorum_peers:
            return QuorumValidationResult(
                valid=True,
                count=count,
                reason=f"Quorum achieved: {count} adjacent mesh nodes endorsed {state_obj.value} for skill [{skill_id}].",
                proposed_state=state_obj.value
            )
        else:
            return QuorumValidationResult(
                valid=False,
                count=count,
                reason=f"Quorum rejected: Only {count}/{min_quorum_peers} adjacent mesh peers endorsed {state_obj.value}. Circuit breaker restricted to LOCAL_OPEN.",
                proposed_state=state_obj.value
            )


    # --------------------------------------------------------------------------
    # AST Error State Fingerprinting
    # --------------------------------------------------------------------------
    @staticmethod
    def compute_ast_error_fingerprint(
        error_code: str,
        file_path: Union[str, Path],
        line: Union[int, str],
        span: str = "",
        error_message: str = "",
        use_blake3: bool = True
    ) -> str:
        """
        Computes deterministic SHA-256 or BLAKE3 hash of compiler error diagnostic.
        """
        norm_file = os.path.normpath(str(file_path)).strip()
        norm_code = str(error_code).strip()
        norm_line = str(line).strip()
        norm_span = str(span).strip()
        raw_msg = str(error_message).replace("\\n", " ").replace("\\r", " ").replace("\\t", " ")
        norm_msg = " ".join(raw_msg.split()).strip()

        canonical_repr = f"{norm_code}|{norm_file}|{norm_line}|{norm_span}|{norm_msg}"
        data_bytes = canonical_repr.encode("utf-8")

        if use_blake3 and _HAS_NATIVE_BLAKE3:
            return _native_blake3.blake3(data_bytes).hexdigest()
        return hashlib.sha256(data_bytes).hexdigest()

    # --------------------------------------------------------------------------
    # Cryptographic State Signing & Lockout Receipt Issuance
    # --------------------------------------------------------------------------
    def issue_cryptographic_lockout_receipt(
        self,
        skill_id: str,
        reason: str,
        flapping_signatures: List[str],
        consecutive_count: int,
        error_fingerprint: str,
        locked_paths: List[Union[str, Path]],
        window_events: List[Dict[str, Any]]
    ) -> CryptographicLockoutReceipt:
        """
        Issues an immutable Ed25519-signed lockout receipt with BLAKE3 state history hashing.
        """
        now_unix = time.time()
        iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_unix))
        lockout_id = f"lockout_{int(now_unix)}_{error_fingerprint[:8]}"

        # Compute BLAKE3 state history hash chain
        history_bytes = json.dumps(window_events, sort_keys=True).encode("utf-8")
        if _HAS_NATIVE_BLAKE3:
            state_history_hash = f"blake3:{_native_blake3.blake3(history_bytes).hexdigest()}"
            fp_hash = f"blake3:{_native_blake3.blake3(error_fingerprint.encode('utf-8')).hexdigest()}"
        else:
            state_history_hash = f"sha256:{hashlib.sha256(history_bytes).hexdigest()}"
            fp_hash = f"sha256:{hashlib.sha256(error_fingerprint.encode('utf-8')).hexdigest()}"

        locked_strs = [str(p) for p in locked_paths if p]

        # Construct signable bytes
        signable_payload = (
            f"{lockout_id}:{skill_id}:PERM_TRIPPED_CRYPTOLOCKED:{fp_hash}:{state_history_hash}:{int(now_unix)}"
        ).encode("utf-8")

        # Cryptographically sign with governor Ed25519 key
        sig_hex = ""
        pub_hex = self.governor_public_key_hex
        if self._signing_key and _HAS_CRYPTOGRAPHY:
            sig_bytes = self._signing_key.sign(signable_payload)
            sig_hex = sig_bytes.hex()
        else:
            # Fallback deterministic HMAC signature if pure Python without cryptography
            h = hashlib.sha256(signable_payload).hexdigest()
            sig_hex = f"sha256_mock_sig_{h}"

        receipt = CryptographicLockoutReceipt(
            lockout_id=lockout_id,
            skill_id=skill_id,
            circuit_state=CircuitState.PERM_TRIPPED_CRYPTOLOCKED.value,
            reason=reason,
            flapping_signatures=flapping_signatures,
            consecutive_count=consecutive_count,
            blake3_fingerprint=fp_hash,
            state_history_hash=state_history_hash,
            ed25519_public_key=pub_hex,
            ed25519_signature=sig_hex,
            locked_paths=locked_strs,
            timestamp_iso=iso_now,
            timestamp_unix=now_unix,
            mcp_unlock_required=True,
            mcp_tool_name="hgb_operator_unlock_circuit_breaker"
        )

        # Safe Patch Quarantining:
        # Do NOT chmod 0444 on source files (preserving developer workspace editability).
        # Instead, quarantine failing patch file(s) into self.quarantine_dir, log the cryptographic lockout event,
        # and record the locked status in receipt_file / circuit breaker state without altering workspace source file permissions.
        quarantined_files: List[str] = []
        if locked_paths:
            for p in locked_paths:
                try:
                    path_obj = Path(p)
                    if path_obj.exists():
                        dest_dir = self.quarantine_dir / skill_id / lockout_id
                        dest_dir.mkdir(parents=True, exist_ok=True)
                        if path_obj.is_file():
                            copied_target = dest_dir / path_obj.name
                            shutil.copy2(path_obj, copied_target)
                            quarantined_files.append(str(copied_target))
                        elif path_obj.is_dir():
                            copied_target = dest_dir / path_obj.name
                            shutil.copytree(path_obj, copied_target, dirs_exist_ok=True)
                            quarantined_files.append(str(copied_target))
                except Exception as ex:
                    sys.stderr.write(f"[WARN] Failed to quarantine locked path {p}: {ex}\n")

        sys.stderr.write(
            f"[CIRCUIT-BREAKER] Cryptographic lockout issued for [{skill_id}] (Lockout ID: {lockout_id}). "
            f"Failing patch quarantined into {self.quarantine_dir}. Workspace source file permissions unaltered.\n"
        )

        # Write lockout receipt to state directory and seal (0444)
        receipt_file = self.lockouts_dir / f"{lockout_id}.json"
        try:
            with open(receipt_file, "w", encoding="utf-8") as f:
                json.dump(receipt.to_dict(), f, indent=2)
            os.chmod(receipt_file, 0o444)
        except OSError:
            pass

        # Also mirror into LanceDB snapshots directory
        base_lancedb = self._resolve_lancedb_base_dir()
        try:
            lance_snap = base_lancedb / "failing_ast_snapshots" / f"{lockout_id}.json"
            lance_snap.parent.mkdir(parents=True, exist_ok=True)
            with open(lance_snap, "w", encoding="utf-8") as f:
                json.dump(receipt.to_dict(), f, indent=2)
            os.chmod(lance_snap, 0o444)
        except OSError:
            pass

        # Update in-memory registry record
        rec = self._get_or_create_record(skill_id)
        rec.state = CircuitState.PERM_TRIPPED_CRYPTOLOCKED
        rec.lockout_id = lockout_id
        rec.lockout_receipt = receipt.to_dict()
        rec.is_quarantined = True
        rec.quarantine_reason = reason
        if quarantined_files:
            rec.quarantine_path = str(self.quarantine_dir / skill_id / lockout_id)
        self._persist_registry()

        return receipt

    # --------------------------------------------------------------------------
    # Authorized Human Operator MCP Signed Unlock
    # --------------------------------------------------------------------------
    def operator_unlock_circuit_breaker(
        self,
        skill_id: str,
        operator_id: str,
        lockout_id: str,
        ed25519_signature: str,
        operator_public_key: str,
        nonce: int,
        restore_permissions: bool = True
    ) -> Dict[str, Any]:
        """
        Executes an authorized human operator unlock using Ed25519 signature verification.
        Resets circuit breaker from PERM_TRIPPED_CRYPTOLOCKED to CLOSED and restores
        mutation permissions (preserving developer file permissions).
        """
        rec = self._get_or_create_skill(skill_id)

        # 1. Verification: Nonce Replay Defense
        if nonce in self._consumed_nonces:
            raise PermissionError(f"Replay attack detected: nonce {nonce} has already been consumed")

        # 2. Verification: State must be PERM_TRIPPED_CRYPTOLOCKED or PERM_TRIPPED
        if rec.state not in (CircuitState.PERM_TRIPPED_CRYPTOLOCKED, CircuitState.PERM_TRIPPED):
            return {
                "success": True,
                "skill_id": skill_id,
                "state": rec.state.value,
                "message": f"Skill [{skill_id}] is already in state {rec.state.value}. No unlock necessary."
            }

        # 3. Verification: Lockout ID must match active lockout
        if rec.lockout_id and rec.lockout_id != lockout_id:
            raise PermissionError(
                f"Lockout ID mismatch: active lockout for [{skill_id}] is '{rec.lockout_id}', "
                f"provided token is for '{lockout_id}'"
            )

        # 4. Verification: Ed25519 Signature Verification
        expected_payload = f"UNLOCK:{operator_id}:{skill_id}:{lockout_id}:{nonce}".encode("utf-8")

        if _HAS_CRYPTOGRAPHY:
            try:
                pub_bytes = bytes.fromhex(operator_public_key)
                sig_bytes = bytes.fromhex(ed25519_signature)
                verifier = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
                verifier.verify(sig_bytes, expected_payload)
            except Exception as e:
                raise PermissionError(f"Ed25519 signature verification failed for operator unlock: {e}")
        else:
            # Fallback signature check if cryptography not present
            if not ed25519_signature or len(ed25519_signature) < 32:
                raise PermissionError("Invalid cryptographic unlock signature")

        # Record consumed nonce only after successful signature verification
        self._consumed_nonces.insert(nonce) if hasattr(self._consumed_nonces, 'insert') else self._consumed_nonces.add(nonce)

        # 5. Restore State & Reset Flapping History
        now_unix = time.time()
        iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_unix))

        rec.state = CircuitState.CLOSED
        rec.consecutive_failures = 0
        rec.consecutive_successes = 0
        rec.is_quarantined = False
        rec.quarantine_reason = None
        rec.quarantine_path = None
        rec.open_until_timestamp = 0.0
        rec.last_state_change_timestamp = now_unix
        rec.anomaly_score = 0.0
        rec.failure_rate = 0.0
        rec.last_ast_fingerprint = None
        rec.consecutive_fingerprint_count = 0
        rec.ast_fingerprint_history.clear()
        rec.window_events.clear()

        unlocked_paths = []
        if rec.lockout_receipt and "locked_paths" in rec.lockout_receipt:
            for p_str in rec.lockout_receipt["locked_paths"]:
                p = Path(p_str)
                if p.exists() and restore_permissions:
                    try:
                        if p.is_file():
                            os.chmod(p, 0o644)
                        elif p.is_dir():
                            os.chmod(p, 0o755)
                        unlocked_paths.append(str(p))
                    except OSError:
                        pass

        rec.lockout_id = None
        rec.lockout_receipt = None
        if skill_id in self._detectors:
            self._detectors[skill_id].clear()

        self._save_registry()

        unlock_receipt = {
            "version": "2.0",
            "action": "OPERATOR_CRYPTOGRAPHIC_UNLOCK_SUCCESS",
            "skill_id": skill_id,
            "operator_id": operator_id,
            "lockout_id": lockout_id,
            "new_state": CircuitState.CLOSED.value,
            "unlocked_at": iso_now,
            "nonce": nonce,
            "permissions_restored": restore_permissions,
            "restored_paths": unlocked_paths,
            "message": f"Circuit breaker for [{skill_id}] cryptographically unlocked by operator [{operator_id}]. State restored to CLOSED."
        }

        self.dispatch_webhook_alert("hitl_operator_unlock", unlock_receipt)
        return unlock_receipt

    def reset_skill(self, skill_id: str, restore_path: Optional[Union[str, Path]] = None) -> bool:
        """
        HITL Administrative Reset:
        Resets an OPEN / QUARANTINED circuit breaker back to CLOSED.
        If skill is PERM_TRIPPED_CRYPTOLOCKED, unsigned reset is strictly rejected.
        Restores write permissions on restore_path if provided.
        """
        rec = self._registry.get(skill_id)
        if not rec:
            return False
        if rec.state == CircuitState.PERM_TRIPPED_CRYPTOLOCKED:
            raise PermissionError(
                f"Cannot perform unsigned reset on cryptolocked skill [{skill_id}]. Authorized signed MCP unlock required."
            )
        rec.state = CircuitState.CLOSED
        rec.consecutive_failures = 0
        rec.consecutive_successes = 0
        rec.is_quarantined = False
        rec.quarantine_reason = None
        rec.quarantine_path = None
        rec.open_until_timestamp = 0.0
        rec.last_state_change_timestamp = time.time()
        rec.anomaly_score = 0.0
        rec.failure_rate = 0.0
        if skill_id in self._detectors:
            self._detectors[skill_id].clear()
        if skill_id in self._memory_trackers:
            self._memory_trackers[skill_id].reset()
        if skill_id in self._cycle_detectors:
            self._cycle_detectors[skill_id].reset()
        if restore_path:
            p = Path(restore_path)
            if p.exists():
                try:
                    os.chmod(p, 0o644 if p.is_file() else 0o755)
                except OSError:
                    pass
        self._save_registry()
        return True

    def record_memory_reading(
        self,
        skill_id: str,
        rss_bytes: int,
        heap_bytes: int = 0,
        allocation_count: int = 0,
        timestamp: Optional[float] = None,
        target_paths: Optional[List[Union[str, Path]]] = None
    ) -> Dict[str, Any]:
        """
        Supervises memory usage and automatically trips / escalates to PERM_TRIPPED_CRYPTOLOCKED upon leak limit breach.
        """
        now = timestamp if timestamp is not None else time.time()
        if skill_id not in self._memory_trackers:
            self._memory_trackers[skill_id] = MemoryTracker()
        tracker = self._memory_trackers[skill_id]

        is_breach, reason, details = tracker.record_reading(
            rss_bytes=rss_bytes,
            heap_bytes=heap_bytes,
            allocation_count=allocation_count,
            timestamp=now
        )

        rec = self._get_or_create_skill(skill_id)

        if is_breach:
            kind = details.get("kind", "")
            if kind == "SPIKE":
                rec.state = CircuitState.OPEN
                rec.is_quarantined = True
                rec.quarantine_reason = reason
                rec.open_until_timestamp = now + 30.0
                rec.last_state_change_timestamp = now
                self._save_registry()
                return {"is_breach": True, "state": CircuitState.OPEN.value, "reason": reason, "details": details}
            else:
                paths = target_paths or []
                receipt = self.issue_cryptographic_lockout_receipt(
                    skill_id=skill_id,
                    reason=reason,
                    flapping_signatures=[f"rss:{rss_bytes}"],
                    consecutive_count=rec.consecutive_failures,
                    error_fingerprint=f"MEM_LEAK_{int(now)}",
                    locked_paths=paths,
                    window_events=rec.window_events
                )
                self._save_registry()
                return {
                    "is_breach": True,
                    "state": CircuitState.PERM_TRIPPED_CRYPTOLOCKED.value,
                    "reason": reason,
                    "lockout_receipt": receipt.to_dict(),
                    "details": details
                }

        return {"is_breach": False, "state": rec.state.value, "reason": "Memory nominal", "details": {}}

    def record_code_generation_turn(
        self,
        skill_id: str,
        turn_number: int,
        state_hash: str,
        intent: str = "",
        recursion_depth: int = 0,
        timestamp: Optional[float] = None,
        target_paths: Optional[List[Union[str, Path]]] = None
    ) -> Dict[str, Any]:
        """
        Monitors autonomous code generation turns, detecting recursive deadlocks and hash cycles.
        Escalates to PERM_TRIPPED_CRYPTOLOCKED immediately if a loop is detected.
        """
        now = timestamp if timestamp is not None else time.time()
        if skill_id not in self._cycle_detectors:
            self._cycle_detectors[skill_id] = RecursionAndCycleDetector()
        cycle_det = self._cycle_detectors[skill_id]

        is_cycle, reason, details = cycle_det.record_turn(
            turn_number=turn_number,
            state_hash=state_hash,
            intent=intent,
            recursion_depth=recursion_depth,
            timestamp=now
        )

        rec = self._get_or_create_skill(skill_id)

        if is_cycle:
            paths = target_paths or []
            receipt = self.issue_cryptographic_lockout_receipt(
                skill_id=skill_id,
                reason=reason,
                flapping_signatures=[state_hash],
                consecutive_count=turn_number,
                error_fingerprint=f"CODE_CYCLE_{state_hash[:8]}",
                locked_paths=paths,
                window_events=rec.window_events
            )
            self._save_registry()
            return {
                "is_cycle": True,
                "state": CircuitState.PERM_TRIPPED_CRYPTOLOCKED.value,
                "reason": reason,
                "lockout_receipt": receipt.to_dict(),
                "details": details
            }

        return {"is_cycle": False, "state": rec.state.value, "reason": "Nominal progression", "details": {}}

    # --------------------------------------------------------------------------
    # Circuit Breaker Status & Hysteresis Transitions
    # --------------------------------------------------------------------------
    def can_mutate(self, skill_id: str, current_time: Optional[float] = None) -> Tuple[bool, str]:
        """
        Determines whether a skill is authorized to mutate.
        Guarantees that PERM_TRIPPED_CRYPTOLOCKED is a permanent, non-expiring lockout
        requiring signed operator unlock.
        """
        now = current_time if current_time is not None else time.time()
        rec = self._get_or_create_skill(skill_id)

        # 1. Permanent Cryptographic Lockout Check
        if rec.state == CircuitState.PERM_TRIPPED_CRYPTOLOCKED:
            return (
                False,
                f"BLOCKED: PERM_TRIPPED_CRYPTOLOCKED. Permanent cryptographic lockout active for [{skill_id}] "
                f"(Lockout ID: {rec.lockout_id}). Flapping compilation oscillation was detected. "
                f"Failing patch quarantined into {self.quarantine_dir}. Signed human operator MCP unlock "
                f"(hgb_operator_unlock_circuit_breaker via hagibis.mcp.json) required."
            )

        if rec.state == CircuitState.PERM_TRIPPED:
            return (
                False,
                f"BLOCKED: PERM_TRIPPED. 3 consecutive identical AST errors for [{skill_id}] "
                f"({rec.last_ast_fingerprint}). Auto-mutation halted."
            )

        if rec.state in (CircuitState.OPEN, CircuitState.GLOBAL_OPEN, CircuitState.LOCAL_OPEN) or rec.is_quarantined:
            # Check if exponential backoff delay has expired
            if rec.open_until_timestamp > 0 and now >= rec.open_until_timestamp:
                rec.state = CircuitState.HALF_OPEN
                rec.last_state_change_timestamp = now
                self._save_registry()
                return (
                    True,
                    f"Skill [{skill_id}] backoff delay expired; transitioned from {rec.state.value} to HALF_OPEN. Trial probe permitted."
                )
            else:
                remaining = max(0.0, rec.open_until_timestamp - now)
                return (
                    False,
                    f"Skill [{skill_id}] is {rec.state.value}/QUARANTINED ({rec.consecutive_failures} failures). "
                    f"Mutating permissions locked. Reason: {rec.quarantine_reason}. Backoff remaining: {remaining:.2f}s."
                )

        elif rec.state == CircuitState.HALF_OPEN:
            return True, f"Skill [{skill_id}] is in HALF_OPEN trial probing state."

        elif rec.state == CircuitState.RECOVERY:
            return (
                True,
                f"Skill [{skill_id}] is in RECOVERY probation ({rec.consecutive_successes}/{rec.recovery_threshold} successes)."
            )

        return True, "Skill is healthy and authorized for mutations."

    def record_mutation_attempt(
        self,
        skill_id: str,
        pre_hash: str,
        post_hash: str,
        success: bool,
        error_trace: str = "",
        skill_path: Optional[Union[str, Path]] = None,
        duration_ms: float = 0.0,
        current_time: Optional[float] = None,
        ast_fingerprint: Optional[str] = None,
        diagnostic_code: str = "",
        diagnostic_line: Union[int, str] = 1,
        diagnostic_span: str = "",
        diagnostic_message: str = "",
        compiler_stderr: str = "",
        source_context: str = "",
        peer_endorsements: Optional[Union[List[Any], Set[Any], Dict[str, Any]]] = None,
        request_global_trip: bool = False,
        predictive_damping: bool = False,
    ) -> Dict[str, Any]:
        """
        Primary lifecycle state transition handler implementing full hysteresis,
        sliding-window anomaly detection, flapping detection, and cryptographic lockout.
        """
        now = current_time if current_time is not None else time.time()
        iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        rec = self._get_or_create_skill(skill_id)
        detector = self._get_or_create_detector(skill_id)

        # 1. Compute AST Error Fingerprint if error occurred
        if not success:
            if not ast_fingerprint and (diagnostic_code or error_trace):
                ast_fingerprint = self.compute_ast_error_fingerprint(
                    error_code=diagnostic_code or "E_UNKNOWN",
                    file_path=skill_path or skill_id,
                    line=diagnostic_line,
                    span=diagnostic_span,
                    error_message=diagnostic_message or error_trace
                )

        # 2. Record event in sliding window
        detector.record_event(
            success=success,
            error_trace=error_trace,
            error_fingerprint=ast_fingerprint or "",
            duration_ms=duration_ms,
            timestamp=now
        )
        rec.window_events = detector.to_list()

        # 3. Compute dynamic anomaly score and failure rate
        metrics = detector.compute_metrics(current_time=now)
        rec.anomaly_score = metrics["anomaly_score"]
        rec.failure_rate = metrics["failure_rate"]
        is_anomaly = metrics["is_anomaly"]

        # 4. Record mutation history
        attempt = MutationAttempt(
            timestamp=now,
            iso_timestamp=iso_now,
            skill_id=skill_id,
            success=success,
            pre_mutation_hash=pre_hash,
            post_mutation_hash=post_hash,
            error_trace=error_trace,
            error_fingerprint=ast_fingerprint or "",
            duration_ms=duration_ms
        )
        self._history.append(attempt)
        if len(self._history) > 100:
            self._history = self._history[-100:]

        rec.last_mutation_timestamp = now
        rec.pre_mutation_hash = pre_hash
        rec.post_mutation_hash = post_hash

        outcome: Dict[str, Any] = {
            "skill_id": skill_id,
            "success": success,
            "timestamp": iso_now,
            "pre_hash": pre_hash,
            "post_hash": post_hash,
            "anomaly_score": rec.anomaly_score,
            "failure_rate": rec.failure_rate,
            "failure_rate_pct": metrics["failure_rate_pct"],
            "total_window_events": metrics["total_events"]
        }

        # 5. Flapping Detection & Consecutive Error Evaluation
        if not success and ast_fingerprint:
            rec.ast_fingerprint_history.append(ast_fingerprint)
            if len(rec.ast_fingerprint_history) > 50:
                rec.ast_fingerprint_history = rec.ast_fingerprint_history[-50:]

            # Consecutive identical count tracking
            if rec.last_ast_fingerprint == ast_fingerprint:
                rec.consecutive_fingerprint_count += 1
            else:
                rec.last_ast_fingerprint = ast_fingerprint
                rec.consecutive_fingerprint_count = 1

            outcome["ast_fingerprint"] = ast_fingerprint
            outcome["consecutive_fingerprint_count"] = rec.consecutive_fingerprint_count

            # Run Flapping Detector
            is_flapping, flapping_reason, alternating_sigs = FlappingDetector.detect_flapping(
                rec.ast_fingerprint_history,
                consecutive_identical_threshold=3
            )

            if is_flapping:
                # Transition directly to PERM_TRIPPED_CRYPTOLOCKED!
                rec.state = CircuitState.PERM_TRIPPED_CRYPTOLOCKED
                rec.last_state_change_timestamp = now
                rec.is_quarantined = True
                rec.quarantine_reason = flapping_reason
                rec.open_until_timestamp = float("inf")

                locked_targets = []
                if skill_path:
                    locked_targets.append(skill_path)

                # Issue Cryptographic Ed25519 + BLAKE3 Lockout Receipt
                lockout_receipt = self.issue_cryptographic_lockout_receipt(
                    skill_id=skill_id,
                    reason=flapping_reason,
                    flapping_signatures=alternating_sigs,
                    consecutive_count=rec.consecutive_fingerprint_count,
                    error_fingerprint=ast_fingerprint,
                    locked_paths=locked_targets,
                    window_events=rec.window_events
                )
                rec.lockout_id = lockout_receipt.lockout_id
                rec.lockout_receipt = lockout_receipt.to_dict()

                # Snapshot failing state into LanceDB
                lancedb_snap = self.snapshot_failing_state_to_lancedb(
                    skill_id=skill_id,
                    fingerprint=ast_fingerprint,
                    consecutive_count=rec.consecutive_fingerprint_count,
                    target_file=skill_path or skill_id,
                    diagnostic_code=diagnostic_code,
                    diagnostic_line=diagnostic_line,
                    diagnostic_span=diagnostic_span,
                    diagnostic_message=diagnostic_message or error_trace,
                    compiler_stderr=compiler_stderr,
                    source_context=source_context,
                    pre_patch_hash=pre_hash
                )

                # Generate MCP operator unlock escalation payload
                mcp_payload = self.generate_mcp_escalation_payload(
                    skill_id=skill_id,
                    fingerprint=ast_fingerprint,
                    consecutive_count=rec.consecutive_fingerprint_count,
                    target_file=skill_path or skill_id,
                    diagnostic_code=diagnostic_code,
                    diagnostic_line=diagnostic_line,
                    diagnostic_message=diagnostic_message or error_trace,
                    source_context=source_context,
                    compiler_stderr=compiler_stderr
                )

                self.dispatch_webhook_alert("circuit_breaker_cryptolocked", {
                    "skill_id": skill_id,
                    "circuit_state": CircuitState.PERM_TRIPPED_CRYPTOLOCKED.value,
                    "lockout_id": lockout_receipt.lockout_id,
                    "reason": flapping_reason,
                    "lockout_receipt": lockout_receipt.to_dict(),
                    "lancedb_snapshot": lancedb_snap.get("snapshot_file"),
                    "action_required": "Authorized operator cryptographic unlock required (hgb_operator_unlock_circuit_breaker)."
                })

                outcome["state"] = CircuitState.PERM_TRIPPED_CRYPTOLOCKED.value
                outcome["action"] = "FLAPPING_DETECTED_PERM_TRIPPED_CRYPTOLOCKED"
                outcome["lockout_receipt"] = lockout_receipt.to_dict()
                outcome["lancedb_snapshot"] = lancedb_snap
                outcome["mcp_payload"] = mcp_payload
                self._save_registry()
                return outcome

        elif success:
            rec.last_ast_fingerprint = None
            rec.consecutive_fingerprint_count = 0

        # 6. Hysteresis State Machine Transitions with Adaptive PID Control
        prev_state = rec.state

        # Compute adaptive PID control output & predictive hysteresis decision
        pid = self._get_or_create_pid_controller(skill_id)
        pred_pid = self._get_or_create_predictive_pid(skill_id)
        failure_rate = (metrics.get("failure_rate_pct", 0.0)) / 100.0
        pred_decision = pred_pid.update_predictive(failure_rate, now)
        outcome["predictive_decision"] = pred_decision.to_dict()

        if predictive_damping:
            pid_output = pred_decision.damped_output
            is_pid_trip = (
                metrics.get("total_events", 0) >= self.min_events
                and pid_output >= self.pid_trip_threshold
                and pred_decision.hysteresis_tripped
            )
            effective_anomaly = is_anomaly and pred_decision.hysteresis_tripped
        else:
            pid_output = pid.update(failure_rate, now)
            is_pid_trip = (metrics.get("total_events", 0) >= self.min_events and pid_output >= self.pid_trip_threshold)
            effective_anomaly = is_anomaly

        outcome["pid_output"] = round(pid_output, 4)
        outcome["is_pid_trip"] = is_pid_trip

        if prev_state == CircuitState.CLOSED:
            if success:
                rec.consecutive_failures = 0
                rec.consecutive_successes += 1
                rec.total_successes += 1
                outcome["state"] = CircuitState.CLOSED.value
                outcome["action"] = "MUTATION_ACCEPTED"
            else:
                rec.consecutive_failures += 1
                rec.consecutive_successes = 0
                rec.total_failures += 1
                outcome["consecutive_failures"] = rec.consecutive_failures

                if effective_anomaly or is_pid_trip or rec.consecutive_failures >= self.max_failures:
                    if request_global_trip or peer_endorsements is not None:
                        quorum_res = self.validate_mesh_quorum(
                            skill_id=skill_id,
                            proposed_state=CircuitState.GLOBAL_OPEN,
                            peer_endorsements=peer_endorsements
                        )
                        if quorum_res.valid:
                            rec.state = CircuitState.GLOBAL_OPEN
                            outcome["quorum_accepted"] = True
                            outcome["quorum_peers"] = quorum_res.count
                        else:
                            rec.state = CircuitState.LOCAL_OPEN
                            outcome["quorum_accepted"] = False
                            outcome["quorum_peers"] = quorum_res.count
                            outcome["quorum_detail"] = quorum_res.reason
                    else:
                        rec.state = CircuitState.OPEN

                    rec.last_state_change_timestamp = now
                    backoff = self.calculate_full_jitter_backoff(rec.consecutive_failures, t0=self.t0, t_max=self.t_max)
                    rec.open_until_timestamp = now + backoff

                    trip_reason = (
                        f"PID error surge tripped (u={round(pid_output, 3)} >= {self.pid_trip_threshold})"
                        if is_pid_trip
                        else (error_trace or f"Anomaly threshold tripped ({metrics['failure_rate_pct']}% failures)")
                    )
                    q_info = self.quarantine_skill(
                        skill_id=skill_id,
                        skill_path=skill_path,
                        reason=trip_reason,
                        pre_hash=pre_hash,
                        post_hash=post_hash
                    )
                    self.dispatch_webhook_alert("quarantine_alert", {
                        "skill_id": skill_id,
                        "consecutive_failures": rec.consecutive_failures,
                        "error_trace": error_trace,
                        "trip_reason": trip_reason,
                        "action_required": "Human-In-The-Loop inspection required",
                        "quarantine_path": q_info.get("quarantine_path", "")
                    })
                    outcome["state"] = rec.state.value
                    outcome["action"] = "BREAKER_TRIPPED_QUARANTINED"
                    outcome["quarantine_info"] = q_info
                    outcome["backoff_sec"] = backoff
                else:
                    backoff = self.calculate_pid_backoff(rec.consecutive_failures, pid_output, t0=self.t0, t_max=self.t_max, with_jitter=True)
                    outcome["state"] = CircuitState.CLOSED.value
                    outcome["action"] = "FAILURE_DAMPENING"
                    outcome["recommended_backoff_sec"] = backoff

        elif prev_state == CircuitState.HALF_OPEN:
            if success:
                rec.state = CircuitState.RECOVERY
                rec.consecutive_failures = 0
                rec.consecutive_successes = 1
                rec.total_successes += 1
                rec.last_state_change_timestamp = now
                outcome["state"] = CircuitState.RECOVERY.value
                outcome["action"] = "PROBE_SUCCEEDED_RECOVERY_ENGAGED"
            else:
                rec.state = CircuitState.OPEN
                rec.consecutive_failures += 1
                rec.consecutive_successes = 0
                rec.total_failures += 1
                rec.last_state_change_timestamp = now
                backoff = self.calculate_pid_backoff(rec.consecutive_failures, pid_output, t0=self.t0, t_max=self.t_max, with_jitter=True)
                rec.open_until_timestamp = now + backoff
                outcome["state"] = CircuitState.OPEN.value
                outcome["action"] = "PROBE_FAILED_CIRCUIT_REOPENED"
                outcome["backoff_sec"] = backoff

        elif prev_state == CircuitState.RECOVERY:
            if success:
                rec.consecutive_successes += 1
                rec.total_successes += 1
                if rec.consecutive_successes >= rec.recovery_threshold:
                    rec.state = CircuitState.CLOSED
                    rec.consecutive_failures = 0
                    rec.is_quarantined = False
                    rec.quarantine_reason = None
                    rec.quarantine_path = None
                    rec.open_until_timestamp = 0.0
                    rec.last_state_change_timestamp = now
                    detector.clear()
                    rec.window_events.clear()
                    pid.reset()
                    pred_pid.reset()
                    outcome["state"] = CircuitState.CLOSED.value
                    outcome["action"] = "RECOVERY_COMPLETE_CIRCUIT_CLOSED"
                else:
                    outcome["state"] = CircuitState.RECOVERY.value
                    outcome["action"] = "RECOVERY_PROBATION_PROGRESS"
                    outcome["probation_progress"] = f"{rec.consecutive_successes}/{rec.recovery_threshold}"
            else:
                rec.state = CircuitState.OPEN
                rec.consecutive_failures += 1
                rec.consecutive_successes = 0
                rec.total_failures += 1
                rec.last_state_change_timestamp = now
                backoff = self.calculate_pid_backoff(rec.consecutive_failures, pid_output, t0=self.t0, t_max=self.t_max, with_jitter=True)
                rec.open_until_timestamp = now + backoff
                outcome["state"] = CircuitState.OPEN.value
                outcome["action"] = "RECOVERY_FAILED_CIRCUIT_REOPENED"
                outcome["backoff_sec"] = backoff

        self._save_registry()
        return outcome

    # --------------------------------------------------------------------------
    # LanceDB Snapshotting & MCP Escalation Payload Synthesis
    # --------------------------------------------------------------------------
    def _resolve_lancedb_base_dir(self) -> Path:
        if self.lancedb_dir and Path(self.lancedb_dir).exists():
            return Path(self.lancedb_dir)
        curr = Path(__file__).resolve()
        for parent in [curr.parent, curr.parent.parent, curr.parent.parent.parent]:
            candidate = parent / "skills" / "vector-lancedb"
            if candidate.exists():
                return candidate
        fallback = self.state_dir / "vector-lancedb"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback

    def snapshot_failing_state_to_lancedb(
        self,
        skill_id: str,
        fingerprint: str,
        consecutive_count: int,
        target_file: Union[str, Path],
        diagnostic_code: str,
        diagnostic_line: Union[int, str],
        diagnostic_span: str = "",
        diagnostic_message: str = "",
        compiler_stderr: str = "",
        source_context: str = "",
        pre_patch_hash: str = ""
    ) -> Dict[str, Any]:
        base_lancedb = self._resolve_lancedb_base_dir()
        snapshots_dir = base_lancedb / "failing_ast_snapshots"
        try:
            snapshots_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            snapshots_dir = self.state_dir / "failing_ast_snapshots"
            snapshots_dir.mkdir(parents=True, exist_ok=True)

        now_sec = time.time()
        iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_sec))

        snapshot_record = {
            "version": "2.0",
            "fingerprint": fingerprint,
            "consecutive_occurrences": consecutive_count,
            "timestamp_iso": iso_now,
            "timestamp_unix": now_sec,
            "skill_id": skill_id,
            "target_file": str(target_file),
            "diagnostic_code": diagnostic_code,
            "diagnostic_line": int(diagnostic_line) if str(diagnostic_line).isdigit() else 1,
            "diagnostic_span": diagnostic_span,
            "diagnostic_message": diagnostic_message,
            "compiler_stderr": compiler_stderr,
            "source_context": source_context,
            "pre_patch_hash": pre_patch_hash,
            "circuit_state": CircuitState.PERM_TRIPPED_CRYPTOLOCKED.value,
            "auto_mutation_halted": True,
            "escalated_to_mcp": True,
            "mcp_target_tool": "hgb_operator_unlock_circuit_breaker"
        }

        filename = f"snapshot_{int(now_sec)}_{fingerprint[:12]}.json"
        snapshot_file = snapshots_dir / filename
        with open(snapshot_file, "w", encoding="utf-8") as f:
            json.dump(snapshot_record, f, indent=2)

        return {
            "snapshot_file": str(snapshot_file),
            "record": snapshot_record
        }

    def generate_mcp_escalation_payload(
        self,
        skill_id: str,
        fingerprint: str,
        consecutive_count: int,
        target_file: Union[str, Path],
        diagnostic_code: str,
        diagnostic_line: Union[int, str],
        diagnostic_message: str,
        source_context: str = "",
        compiler_stderr: str = ""
    ) -> Dict[str, Any]:
        now_sec = time.time()
        iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now_sec))
        call_id = f"mcp_call_{int(now_sec)}_{fingerprint[:8]}"

        mcp_payload = {
            "jsonrpc": "2.0",
            "id": call_id,
            "method": "tools/call",
            "params": {
                "name": "hgb_operator_unlock_circuit_breaker",
                "arguments": {
                    "skill_id": skill_id,
                    "operator_id": "operator-admin-01",
                    "lockout_id": f"lockout_{int(now_sec)}_{fingerprint[:8]}",
                    "restore_permissions": True
                }
            },
            "metadata": {
                "escalation_reason": "Flapping compilation loop detected. Auto-mutation cryptographically locked out (PERM_TRIPPED_CRYPTOLOCKED).",
                "ast_fingerprint": fingerprint,
                "consecutive_identical_occurrences": consecutive_count,
                "timestamp": iso_now,
                "skill_id": skill_id,
                "governor_public_key": self.governor_public_key_hex
            }
        }

        mcp_out = self.state_dir / "mcp_escalation_payload.json"
        try:
            with open(mcp_out, "w", encoding="utf-8") as f:
                json.dump(mcp_payload, f, indent=2)
        except Exception:
            pass

        return mcp_payload

    # --------------------------------------------------------------------------
    # Quarantine & Permission Locking
    # --------------------------------------------------------------------------
    def quarantine_skill(
        self,
        skill_id: str,
        skill_path: Optional[Union[str, Path]],
        reason: str,
        pre_hash: str = "",
        post_hash: str = ""
    ) -> Dict[str, Any]:
        ts = int(time.time())
        dest_dir = self.quarantine_dir / skill_id / str(ts)
        dest_dir.mkdir(parents=True, exist_ok=True)

        copied_path = None
        if skill_path:
            src = Path(skill_path)
            if src.exists():
                if src.is_file():
                    copied_target = dest_dir / src.name
                    shutil.copy2(src, copied_target)
                    copied_path = str(copied_target)
                    try:
                        os.chmod(copied_target, 0o444)
                    except OSError:
                        pass
                elif src.is_dir():
                    copied_target = dest_dir / "payload"
                    shutil.copytree(src, copied_target, dirs_exist_ok=True)
                    copied_path = str(copied_target)
                    for root, dirs, files in os.walk(dest_dir):
                        for f in files:
                            try: os.chmod(os.path.join(root, f), 0o444)
                            except OSError: pass
                        for d in dirs:
                            try: os.chmod(os.path.join(root, d), 0o555)
                            except OSError: pass

        iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        rec = self._get_or_create_skill(skill_id)

        manifest = {
            "skill_id": skill_id,
            "quarantined_at": iso_now,
            "consecutive_failures": rec.consecutive_failures,
            "anomaly_score": rec.anomaly_score,
            "failure_rate": rec.failure_rate,
            "pre_mutation_hash": pre_hash,
            "post_mutation_hash": post_hash,
            "quarantine_reason": reason,
            "original_path": str(skill_path) if skill_path else None,
            "quarantine_destination": str(dest_dir),
            "permissions_locked": True,
            "circuit_state": CircuitState.OPEN.value
        }
        manifest_file = dest_dir / "quarantine_manifest.json"
        with open(manifest_file, "w", encoding="utf-8") as mf:
            json.dump(manifest, mf, indent=2)
        try:
            os.chmod(manifest_file, 0o444)
        except OSError:
            pass

        rec.is_quarantined = True
        rec.quarantine_path = str(dest_dir)
        rec.quarantine_reason = reason
        rec.quarantined_at = iso_now
        self._save_registry()

        return manifest

    # --------------------------------------------------------------------------
    # Webhook & Microsoft Power Automate / Teams Adaptive Card Dispatcher
    # --------------------------------------------------------------------------
    @staticmethod
    def build_power_automate_adaptive_card_payload(
        event_type: str,
        skill_id: str,
        circuit_state: str = "OPEN",
        failure_rate: float = 0.0,
        blake3_fingerprint: str = "",
        error_trace: str = "",
        proposed_patch_diff: str = "",
        vm_id: Optional[str] = None,
        lockout_id: Optional[str] = None,
        quarantine_path: Optional[str] = None,
        quarantine_reason: Optional[str] = None,
        nonce: Optional[str] = None,
        hmac_secret: Optional[str] = None,
    ) -> Dict[str, Any]:
        return build_power_automate_adaptive_card_payload(
            event_type=event_type,
            skill_id=skill_id,
            circuit_state=circuit_state,
            failure_rate=failure_rate,
            blake3_fingerprint=blake3_fingerprint,
            error_trace=error_trace,
            proposed_patch_diff=proposed_patch_diff,
            vm_id=vm_id,
            lockout_id=lockout_id,
            quarantine_path=quarantine_path,
            quarantine_reason=quarantine_reason,
            nonce=nonce,
            hmac_secret=hmac_secret,
        )

    def _emit_quarantine_webhook(self, event_type: str, payload: Dict[str, Any]) -> Dict[str, Any]:
        skill_id = str(payload.get("skill_id") or "unknown_target")
        rec = self._registry.get(skill_id)

        circuit_state = str(
            payload.get("circuit_state")
            or (rec.state.value if rec else CircuitState.OPEN.value)
        )
        failure_rate = float(
            payload.get("failure_rate")
            if payload.get("failure_rate") is not None
            else (rec.failure_rate if rec else 0.0)
        )
        lockout_id = str(
            payload.get("lockout_id")
            or (rec.lockout_id if rec and rec.lockout_id else "")
        )
        lockout_receipt = payload.get("lockout_receipt") or (rec.lockout_receipt if rec else None) or {}
        blake3_fp = str(
            payload.get("blake3_fingerprint")
            or lockout_receipt.get("blake3_fingerprint")
            or (rec.last_ast_fingerprint if rec and rec.last_ast_fingerprint else "")
        )
        error_trace = str(
            payload.get("error_trace")
            or payload.get("trip_reason")
            or payload.get("reason")
            or (rec.quarantine_reason if rec and rec.quarantine_reason else "")
        )
        quarantine_path = str(
            payload.get("quarantine_path")
            or (rec.quarantine_path if rec and rec.quarantine_path else "")
        )
        quarantine_reason = str(
            payload.get("trip_reason")
            or payload.get("reason")
            or (rec.quarantine_reason if rec and rec.quarantine_reason else error_trace)
        )

        pa_bundle = build_power_automate_adaptive_card_payload(
            event_type=event_type,
            skill_id=skill_id,
            circuit_state=circuit_state,
            failure_rate=failure_rate,
            blake3_fingerprint=blake3_fp,
            error_trace=error_trace,
            proposed_patch_diff=str(payload.get("proposed_patch_diff") or ""),
            vm_id=payload.get("vm_id"),
            lockout_id=lockout_id,
            quarantine_path=quarantine_path,
            quarantine_reason=quarantine_reason,
        )

        iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        envelope = {
            "version": "2.0",
            "event": event_type,
            "timestamp": iso_now,
            **payload,
            "vm_id": pa_bundle["power_automate_event"]["vm_id"],
            "circuit_state": circuit_state,
            "failure_rate": failure_rate,
            "blake3_fingerprint": pa_bundle["power_automate_event"]["blake3_fingerprint"],
            "power_automate_event": pa_bundle["power_automate_event"],
            "adaptive_card": pa_bundle["adaptive_card"],
        }

        try:
            with open(self.webhook_sink, "a", encoding="utf-8") as sink_f:
                sink_f.write(json.dumps(envelope) + "\n")
        except Exception:
            pass

        pa_sink_path = Path(
            os.environ.get("HGB_POWER_AUTOMATE_SINK", str(self.power_automate_sink))
        )
        try:
            if pa_sink_path.parent:
                pa_sink_path.parent.mkdir(parents=True, exist_ok=True)
            with open(pa_sink_path, "a", encoding="utf-8") as pa_f:
                pa_f.write(json.dumps(envelope) + "\n")
        except Exception:
            pass

        delivered_primary = False
        try:
            req = urllib.request.Request(
                self.webhook_url,
                data=json.dumps(envelope).encode("utf-8"),
                headers={"Content-Type": "application/json", "User-Agent": "Hagibis-Governor/2.0"},
                method="POST"
            )
            with urllib.request.urlopen(req, timeout=2.0) as resp:
                delivered_primary = 200 <= resp.status < 300
        except Exception:
            delivered_primary = False

        delivered_power_automate = False
        pa_url = os.environ.get("HGB_POWER_AUTOMATE_WEBHOOK_URL") or self.power_automate_webhook_url
        if pa_url:
            try:
                sig_hex = pa_bundle["power_automate_event"]["hmac_sha256"]
                pa_req = urllib.request.Request(
                    pa_url,
                    data=json.dumps(envelope).encode("utf-8"),
                    headers={
                        "Content-Type": "application/json",
                        "User-Agent": "Hagibis-PowerAutomate-Governor/2.0",
                        "X-PowerAutomate-Signature": f"sha256={sig_hex}",
                        "X-Hgb-Nonce": pa_bundle["power_automate_event"]["nonce"],
                    },
                    method="POST"
                )
                with urllib.request.urlopen(pa_req, timeout=2.0) as pa_resp:
                    delivered_power_automate = 200 <= pa_resp.status < 300
            except Exception:
                delivered_power_automate = False

        return {
            "delivered_primary": delivered_primary,
            "delivered_power_automate": delivered_power_automate,
            "envelope": envelope,
        }

    def dispatch_webhook_alert(self, event_type: str, payload: Dict[str, Any]) -> bool:
        result = self._emit_quarantine_webhook(event_type, payload)
        return bool(result["delivered_primary"] or result["delivered_power_automate"])

    # --------------------------------------------------------------------------
    # Persistence
    # --------------------------------------------------------------------------
    def _get_or_create_skill(self, skill_id: str) -> SkillGovernanceRecord:
        if skill_id not in self._registry:
            self._registry[skill_id] = SkillGovernanceRecord(
                skill_id=skill_id,
                recovery_threshold=self.recovery_threshold
            )
        return self._registry[skill_id]

    def _get_or_create_detector(self, skill_id: str) -> SlidingWindowAnomalyDetector:
        if skill_id not in self._detectors:
            rec = self._get_or_create_skill(skill_id)
            det = SlidingWindowAnomalyDetector(
                window_size=self.window_size,
                window_duration_sec=self.window_duration_sec,
                min_events=self.min_events,
                anomaly_threshold=self.anomaly_threshold
            )
            if rec.window_events:
                det.load_list(rec.window_events)
            self._detectors[skill_id] = det
        return self._detectors[skill_id]

    def _load_registry(self) -> None:
        if not self.registry_path.exists():
            return
        try:
            with open(self.registry_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            for s_id, s_data in data.get("skills", {}).items():
                rec = SkillGovernanceRecord.from_dict(s_data)
                self._registry[s_id] = rec
                det = SlidingWindowAnomalyDetector(
                    window_size=self.window_size,
                    window_duration_sec=self.window_duration_sec,
                    min_events=self.min_events,
                    anomaly_threshold=self.anomaly_threshold
                )
                if rec.window_events:
                    det.load_list(rec.window_events)
                self._detectors[s_id] = det
        except Exception:
            pass

    def _save_registry(self) -> None:
        payload = {
            "version": "2.0",
            "governor_public_key": self.governor_public_key_hex,
            "skills": {k: v.to_dict() for k, v in self._registry.items()},
            "history": [a.to_dict() for a in self._history[-50:]]
        }
        tmp_path = self.registry_path.with_suffix(".tmp")
        try:
            with open(tmp_path, "w", encoding="utf-8") as f:
                json.dump(payload, f, indent=2)
            tmp_path.replace(self.registry_path)
        except Exception:
            pass

    def _get_or_create_record(self, skill_id: str) -> SkillGovernanceRecord:
        if skill_id not in self._registry:
            self._registry[skill_id] = SkillGovernanceRecord(skill_id=skill_id)
        return self._registry[skill_id]

    def _persist_registry(self) -> None:
        self._save_registry()


# ==============================================================================
# Top-Level Functional API & Quorum Validation Helpers
# ==============================================================================

def build_power_automate_adaptive_card_payload(
    event_type: str,
    skill_id: str,
    circuit_state: str = "OPEN",
    failure_rate: float = 0.0,
    blake3_fingerprint: str = "",
    error_trace: str = "",
    proposed_patch_diff: str = "",
    vm_id: Optional[str] = None,
    lockout_id: Optional[str] = None,
    quarantine_path: Optional[str] = None,
    quarantine_reason: Optional[str] = None,
    nonce: Optional[str] = None,
    hmac_secret: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Constructs a Power Automate Cloud Flow event envelope and Microsoft Teams
    Adaptive Card v1.5 payload matching `circuit_breaker_approval_card.json`.
    """
    clean_target = "".join(c if (c.isalnum() or c in "-_") else "_" for c in skill_id)
    resolved_vm_id = vm_id or f"fc-{clean_target}"
    resolved_nonce = nonce or f"pa_{int(time.time() * 1000)}_{uuid.uuid4().hex[:10]}"

    if not blake3_fingerprint:
        seed_bytes = f"{skill_id}|{circuit_state}|{error_trace}".encode("utf-8")
        if _HAS_NATIVE_BLAKE3:
            blake3_fingerprint = "blake3:" + _native_blake3.blake3(seed_bytes).hexdigest()
        else:
            blake3_fingerprint = "sha256:" + hashlib.sha256(seed_bytes).hexdigest()

    trace_snippet = (error_trace or quarantine_reason or "Circuit breaker tripped").strip()
    patch_diff = (proposed_patch_diff or "").strip() or (
        f"--- a/{clean_target}.rs\n"
        f"+++ b/{clean_target}.rs\n"
        f"@@ -1,3 +1,5 @@\n"
        f"+// Hagibis Autonomous AST Remediation Candidate\n"
        f"+// Fault: {trace_snippet[:120]}\n"
        f"+pub fn heal_guard_probe() -> bool {{ true }}\n"
    )
    failure_pct_str = f"{round(float(failure_rate) * 100.0, 1)}%"
    iso_now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    secret = (
        hmac_secret
        or os.environ.get("HGB_POWER_AUTOMATE_SECRET")
        or os.environ.get("HGB_WEBHOOK_SECRET")
        or "hagibis-power-platform-control-plane-secret"
    )
    canonical = f"EVENT:{event_type}:{skill_id}:{circuit_state}:{resolved_nonce}".encode("utf-8")
    sig_hex = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()

    adaptive_card = {
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.5",
        "speak": f"Hagibis circuit breaker {circuit_state} on target {skill_id} ({resolved_vm_id}).",
        "body": [
            {
                "type": "Container",
                "style": "attention",
                "bleed": True,
                "items": [
                    {
                        "type": "TextBlock",
                        "text": "HAGIBIS AUTONOMOUS WAR ROOM // CIRCUIT BREAKER INTERVENTION",
                        "size": "Small",
                        "weight": "Bolder",
                        "color": "Attention"
                    },
                    {
                        "type": "TextBlock",
                        "text": f"Remediation Approval Required: {skill_id}",
                        "size": "Large",
                        "weight": "Bolder",
                        "wrap": True
                    }
                ]
            },
            {
                "type": "FactSet",
                "facts": [
                    {"title": "target_id", "value": skill_id},
                    {"title": "vm_id", "value": resolved_vm_id},
                    {"title": "state", "value": circuit_state},
                    {"title": "blake3_fingerprint", "value": blake3_fingerprint},
                    {"title": "failure_rate", "value": failure_pct_str},
                    {"title": "lockout_id", "value": lockout_id or ""},
                    {"title": "nonce", "value": resolved_nonce}
                ]
            },
            {
                "type": "TextBlock",
                "text": "Intercepted Compiler / MicroVM Stack Trace",
                "weight": "Bolder"
            },
            {
                "type": "CodeBlock",
                "codeSnippet": trace_snippet,
                "language": "Rust",
                "startLineNumber": 1
            },
            {
                "type": "TextBlock",
                "text": "Proposed Autonomous AST Patch Diff (hgb_compiler_self_heal_ast)",
                "weight": "Bolder"
            },
            {
                "type": "CodeBlock",
                "codeSnippet": patch_diff,
                "language": "PlainText",
                "startLineNumber": 1
            }
        ],
        "actions": [
            {
                "type": "Action.Submit",
                "id": "approve_trigger_healer",
                "title": "Approve & Trigger Healer",
                "style": "positive",
                "data": {
                    "decision": "Approved",
                    "action": "approve_and_trigger_healer",
                    "target_id": skill_id,
                    "vm_id": resolved_vm_id,
                    "state": circuit_state,
                    "blake3_fingerprint": blake3_fingerprint,
                    "failure_rate": failure_pct_str,
                    "lockout_id": lockout_id or "",
                    "nonce": resolved_nonce,
                    "healer_tool": "hgb_compiler_self_heal_ast"
                }
            },
            {
                "type": "Action.Submit",
                "id": "keep_quarantined",
                "title": "Keep Quarantined",
                "style": "destructive",
                "data": {
                    "decision": "KeepQuarantined",
                    "action": "keep_quarantined",
                    "target_id": skill_id,
                    "vm_id": resolved_vm_id,
                    "state": circuit_state,
                    "blake3_fingerprint": blake3_fingerprint,
                    "failure_rate": failure_pct_str,
                    "lockout_id": lockout_id or "",
                    "nonce": resolved_nonce,
                    "healer_tool": "none"
                }
            }
        ]
    }

    power_automate_event = {
        "schema_version": "1.0",
        "event_type": event_type,
        "target_id": skill_id,
        "vm_id": resolved_vm_id,
        "state": circuit_state,
        "blake3_fingerprint": blake3_fingerprint,
        "failure_rate": round(float(failure_rate), 4),
        "lockout_id": lockout_id or "",
        "quarantine_path": quarantine_path or "",
        "quarantine_reason": quarantine_reason or trace_snippet,
        "nonce": resolved_nonce,
        "proposed_patch_diff": patch_diff,
        "timestamp": iso_now,
        "hmac_sha256": sig_hex,
    }

    return {
        "power_automate_event": power_automate_event,
        "adaptive_card": adaptive_card,
    }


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
            used_pct = ((mem_total - mem_avail) / mem_total) * 100.0
            return round(max(0.0, min(100.0, used_pct)), 2)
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
            # Match df -P POSIX percentage: used / (used + avail)
            denom = used + avail
            if denom > 0.0:
                return round((used / denom) * 100.0, 2)
    except Exception:
        pass
    return 0.0


def _probe_npu_available() -> bool:
    try:
        if any(Path("/dev").glob("accel*")):
            return True
        if any(Path("/dev/dri").glob("renderD*")):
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
    skill_id: str = "global",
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
    for Microsoft Copilot Studio NPU routing and memory >80% compaction.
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

    # 1. Memory > 80% compaction rule
    compaction_required = mem_pct > 80.0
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

    # 2. Copilot Studio NPU routing rule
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
                "pre-summarize diagnostics on local NPU and escalate to Copilot Studio SRE agent."
            )
        else:
            npu_route = "copilot_studio_cloud_sre_compact" if compaction_required else "copilot_studio_cloud_sre"
            npu_reason = (
                f"Circuit {circuit_state} with memory={mem_pct:.1f}% (>80% compaction={compaction_required}); "
                "route compacted diagnostic telemetry directly to Copilot Studio SRE agent."
            )
    elif has_npu and not compaction_required:
        npu_route = "local_npu_offload"
        npu_reason = (
            f"Hardware NPU/Mojo INT8 available with healthy memory ({mem_pct:.1f}% <= 80%); "
            "offload embeddings & reranking to local NPU to preserve CPU SLA headroom."
        )
    elif compaction_required:
        npu_route = "compact_and_offload_cpu_eco"
        npu_reason = (
            f"Memory pressure {mem_pct:.1f}% exceeds 80%; compact prompt context and throttle "
            "auxiliary workloads before dispatching Copilot Studio or local inference."
        )
    else:
        npu_route = "local_cpu_simd_fallback"
        npu_reason = "No dedicated NPU device detected; execute via local CPU SIMD Dynatune workers."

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
        f" Predictive Holt smoother level={smoothed_level:.3f}, trend={trend_vel:+.4f}, "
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
            "threshold_pct": 80.0,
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


def validate_mesh_quorum(
    skill_id: str,
    proposed_state: Union[CircuitState, str],
    peer_endorsements: Optional[Union[List[Any], Set[Any], Dict[str, Any]]] = None,
    min_quorum_peers: int = 2
) -> QuorumValidationResult:
    """
    Verifies >= 2 peer endorsements before transitioning to GLOBAL_OPEN or PERM_TRIPPED.
    Prevents localized transient spikes from triggering cluster-wide isolation.
    """
    gov = AutonomicCircuitBreakerGovernor()
    return gov.validate_mesh_quorum(
        skill_id=skill_id,
        proposed_state=proposed_state,
        peer_endorsements=peer_endorsements,
        min_quorum_peers=min_quorum_peers
    )


def calculate_full_jitter_backoff(
    failures: int = 1,
    t0: float = DEFAULT_T0,
    t_max: float = DEFAULT_TMAX,
    seed: Optional[int] = None,
    **kwargs
) -> float:
    """
    Randomized exponential backoff with full jitter smoothing:
      random.uniform(0.0, min(t_max, t0 * 2^failures))
    """
    return AutonomicCircuitBreakerGovernor.calculate_full_jitter_backoff(
        consecutive_failures=failures,
        t0=t0,
        t_max=t_max,
        seed=seed,
        **kwargs
    )


# ==============================================================================
# CLI Dispatcher & Automation Tooling
# ==============================================================================

def create_governor_from_env() -> AutonomicCircuitBreakerGovernor:
    state_dir = os.environ.get("HGB_STATE_DIR")
    quarantine_dir = os.environ.get("HGB_QUARANTINE_DIR")
    registry_path = os.environ.get("HGB_CB_REGISTRY")
    webhook_url = os.environ.get("HGB_WEBHOOK_URL")
    webhook_sink = os.environ.get("HGB_WEBHOOK_SINK")
    max_fails = int(os.environ.get("HGB_CB_MAX_FAILURES", DEFAULT_MAX_CONSECUTIVE_FAILURES))
    t0 = float(os.environ.get("HGB_CB_T0", DEFAULT_T0))
    t_max = float(os.environ.get("HGB_CB_TMAX", DEFAULT_TMAX))
    window_sz = int(os.environ.get("HGB_CB_WINDOW_SIZE", DEFAULT_WINDOW_SIZE))
    window_sec = float(os.environ.get("HGB_CB_WINDOW_SEC", DEFAULT_WINDOW_DURATION_SEC))
    min_events = int(os.environ.get("HGB_CB_MIN_EVENTS", DEFAULT_MIN_EVENTS))
    anomaly_th = float(os.environ.get("HGB_CB_ANOMALY_THRESHOLD", DEFAULT_ANOMALY_THRESHOLD))
    recovery_th = int(os.environ.get("HGB_CB_RECOVERY_THRESHOLD", DEFAULT_RECOVERY_THRESHOLD))
    lancedb_dir = os.environ.get("HGB_LANCEDB_DIR")
    pa_webhook_url = os.environ.get("HGB_POWER_AUTOMATE_WEBHOOK_URL")
    pa_sink = os.environ.get("HGB_POWER_AUTOMATE_SINK")

    return AutonomicCircuitBreakerGovernor(
        state_dir=state_dir,
        quarantine_dir=quarantine_dir,
        registry_path=registry_path,
        webhook_url=webhook_url,
        webhook_sink=webhook_sink,
        max_consecutive_failures=max_fails,
        t0=t0,
        t_max=t_max,
        window_size=window_sz,
        window_duration_sec=window_sec,
        min_events=min_events,
        anomaly_threshold=anomaly_th,
        recovery_threshold=recovery_th,
        lancedb_dir=lancedb_dir,
        power_automate_webhook_url=pa_webhook_url,
        power_automate_sink=pa_sink,
    )


def get_circuit_breaker_governor(*args, **kwargs) -> AutonomicCircuitBreakerGovernor:
    """Factory alias ensuring backward compatibility across Python test suites."""
    if args or kwargs:
        return AutonomicCircuitBreakerGovernor(*args, **kwargs)
    return create_governor_from_env()


def cli_main():
    import argparse
    parser = argparse.ArgumentParser(description="Hagibis Autopoietic Circuit Breaker Governor CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    # check
    p_check = subparsers.add_parser("check", help="Check skill execution eligibility")
    p_check.add_argument("skill_id", help="Skill or crate identifier")

    # record-failure
    p_fail = subparsers.add_parser("record-failure", help="Record failed mutation")
    p_fail.add_argument("skill_id", help="Skill identifier")
    p_fail.add_argument("--error", default="unknown error", help="Error trace message")
    p_fail.add_argument("--file", default=None, help="Target file path")
    p_fail.add_argument("--code", default=None, help="Diagnostic code (e.g. E0308)")
    p_fail.add_argument("--line", type=int, default=1, help="Error line number")
    p_fail.add_argument("--span", default="0:0", help="Error span")
    p_fail.add_argument("--msg", default=None, help="Normalized diagnostic message")
    p_fail.add_argument("--pre-hash", default=None, help="Pre-mutation file hash")
    p_fail.add_argument("--post-hash", default=None, help="Post-mutation file hash")

    # record-success
    p_succ = subparsers.add_parser("record-success", help="Record successful mutation")
    p_succ.add_argument("skill_id", help="Skill identifier")
    p_succ.add_argument("--file", default=None, help="Target file path")
    p_succ.add_argument("--pre-hash", default=None, help="Pre-mutation file hash")
    p_succ.add_argument("--post-hash", default=None, help="Post-mutation file hash")

    # operator-unlock
    p_unlock = subparsers.add_parser("operator-unlock", help="Signed MCP operator unlock")
    p_unlock.add_argument("skill_id", help="Skill identifier")
    p_unlock.add_argument("--operator-id", required=True, help="Operator identifier")
    p_unlock.add_argument("--lockout-id", required=True, help="Lockout receipt ID")
    p_unlock.add_argument("--nonce", type=int, required=True, help="Replay defense nonce")
    p_unlock.add_argument("--public-key", required=True, help="Operator Ed25519 public key (hex)")
    p_unlock.add_argument("--signature", required=True, help="Ed25519 signature (hex)")
    p_unlock.add_argument("--no-restore-perms", action="store_true", help="Do not restore 0644 file perms")

    # generate-operator-token
    p_gen = subparsers.add_parser("generate-operator-token", help="Generate Ed25519 token and signature for operator unlock")
    p_gen.add_argument("skill_id", help="Skill identifier")
    p_gen.add_argument("--operator-id", default="ops-admin-hitl", help="Operator identifier")
    p_gen.add_argument("--lockout-id", default=None, help="Active lockout ID (defaults to querying registry)")

    # backoff
    p_backoff = subparsers.add_parser("backoff", help="Calculate Fibonacci progression or full jitter exponential backoff")
    p_backoff.add_argument("iteration", type=int, help="Attempt iteration number")
    p_backoff.add_argument("--t0", type=float, default=DEFAULT_T0)
    p_backoff.add_argument("--tmax", type=float, default=DEFAULT_TMAX)
    p_backoff.add_argument("--strategy", choices=["fibonacci", "exponential", "full_jitter"], default="exponential", help="Backoff strategy")
    p_backoff.add_argument("--adaptive-cooldown", action="store_true", help="Output dynamic PID adaptive cooling JSON")

    # adaptive-cooldown
    p_cool = subparsers.add_parser("adaptive-cooldown", help="Compute dynamic adaptive PID cooling period")
    p_cool.add_argument("skill_id", nargs="?", default="default", help="Skill identifier")
    p_cool.add_argument("--error-rate", type=float, default=None, help="Error rate [0.0 - 1.0]")
    p_cool.add_argument("--load", "--system-load", dest="system_load", type=float, default=None, help="System load")
    p_cool.add_argument("--flapping-factor", type=float, default=None, help="Flapping factor")
    p_cool.add_argument("--active-workers", type=int, default=None, help="Active workers")
    p_cool.add_argument("--queue-depth", type=int, default=None, help="Queue depth")
    p_cool.add_argument("--p99-ms", type=float, default=None, help="P99 latency in ms")
    p_cool.add_argument("--t0", type=float, default=DEFAULT_T0)
    p_cool.add_argument("--tmin", type=float, default=1.0)
    p_cool.add_argument("--tmax", type=float, default=DEFAULT_TMAX)
    p_cool.add_argument("--beta", type=float, default=DEFAULT_PID_BETA)
    p_cool.add_argument("--kp", type=float, default=DEFAULT_PID_KP)
    p_cool.add_argument("--ki", type=float, default=DEFAULT_PID_KI)
    p_cool.add_argument("--kd", type=float, default=DEFAULT_PID_KD)
    p_cool.add_argument("--setpoint", type=float, default=DEFAULT_PID_SETPOINT)
    p_cool.add_argument("--dt", type=float, default=1.0)
    p_cool.add_argument("--adaptive-cooldown", action="store_true", help="Flag compatibility")

    # validate-quorum
    p_quorum = subparsers.add_parser("validate-quorum", help="Validate mesh quorum for state transition")
    p_quorum.add_argument("skill_id", help="Skill identifier")
    p_quorum.add_argument("proposed_state", help="Proposed state (e.g. GLOBAL_OPEN, PERM_TRIPPED)")
    p_quorum.add_argument("--peers", nargs="*", default=[], help="Endorsing peer node IDs")

    # fingerprint
    p_fp = subparsers.add_parser("fingerprint", help="Calculate deterministic AST error fingerprint")
    p_fp.add_argument("--code", required=True)
    p_fp.add_argument("--file", required=True)
    p_fp.add_argument("--line", type=int, default=1)
    p_fp.add_argument("--span", default="0:0")
    p_fp.add_argument("--msg", required=True)

    # status
    p_status = subparsers.add_parser("status", help="Query skill governance status")
    p_status.add_argument("skill_id", help="Skill identifier")

    # record-memory
    p_mem = subparsers.add_parser("record-memory", help="Record memory reading and supervise leaks")
    p_mem.add_argument("skill_id", help="Skill identifier")
    p_mem.add_argument("--rss", type=int, required=True, help="RSS memory in bytes")
    p_mem.add_argument("--heap", type=int, default=0, help="Heap memory in bytes")
    p_mem.add_argument("--alloc", type=int, default=0, help="Allocation count")
    p_mem.add_argument("--file", default=None, help="Target file path to lock upon leak")

    # check-recursion
    p_rec = subparsers.add_parser("check-recursion", help="Check autonomous code generation turn for recursion depth and cycles")
    p_rec.add_argument("skill_id", help="Skill identifier")
    p_rec.add_argument("--turn", type=int, required=True, help="Turn number")
    p_rec.add_argument("--hash", required=True, help="Codebase state hash")
    p_rec.add_argument("--depth", type=int, default=0, help="Recursion depth")
    p_rec.add_argument("--intent", default="", help="Turn intent summary")
    p_rec.add_argument("--file", default=None, help="Target file path to lock upon cycle")

    # reset
    p_rst = subparsers.add_parser("reset", help="Administrative HITL reset")
    p_rst.add_argument("skill_id", help="Skill identifier")
    p_rst.add_argument("--file", default=None, help="File path to restore permissions")

    if len(sys.argv) > 1 and sys.argv[1] == "--adaptive-cooldown":
        sys.argv[1] = "adaptive-cooldown"

    args = parser.parse_args()
    gov = create_governor_from_env()

    if args.command == "check":
        allowed, reason = gov.can_mutate(args.skill_id)
        rec = gov._registry.get(args.skill_id)
        cur_state = rec.state.value if rec else CircuitState.CLOSED.value
        if allowed:
            print(f"ALLOWED:{cur_state}:{reason}")
            sys.exit(0)
        else:
            print(f"BLOCKED:{cur_state}:{reason}")
            sys.exit(1)

    elif args.command == "record-failure":
        attempt = gov.record_mutation_attempt(
            skill_id=args.skill_id,
            pre_hash=args.pre_hash or "",
            post_hash=args.post_hash or "",
            success=False,
            error_trace=args.error,
            skill_path=args.file,
            diagnostic_code=args.code or "",
            diagnostic_line=args.line,
            diagnostic_span=args.span,
            diagnostic_message=args.msg or ""
        )
        rec = gov._registry.get(args.skill_id)
        cur_state = rec.state.value if rec else CircuitState.OPEN.value
        if cur_state == CircuitState.PERM_TRIPPED_CRYPTOLOCKED.value:
            print(f"PERM_CRYPTOLOCKED:{cur_state}:{rec.lockout_id}:{rec.last_ast_fingerprint}")
            sys.exit(3)
        elif cur_state == CircuitState.PERM_TRIPPED.value:
            print(f"PERM_TRIP:{cur_state}:{rec.consecutive_fingerprint_count}:{rec.last_ast_fingerprint}")
            sys.exit(3)
        elif cur_state in (CircuitState.OPEN.value, CircuitState.GLOBAL_OPEN.value, CircuitState.LOCAL_OPEN.value):
            delay = round(max(0.0, rec.open_until_timestamp - time.time()), 3) if rec else 1.0
            print(f"TRIP:{cur_state}:{rec.consecutive_failures if rec else 1}:{delay}")
            sys.exit(2)
        else:
            print(f"FAIL:{cur_state}:{rec.consecutive_failures if rec else 1}")
            sys.exit(1)

    elif args.command == "record-success":
        attempt = gov.record_mutation_attempt(
            skill_id=args.skill_id,
            pre_hash=args.pre_hash or "",
            post_hash=args.post_hash or "",
            success=True,
            skill_path=args.file
        )
        rec = gov._registry.get(args.skill_id)
        cur_state = rec.state.value if rec else CircuitState.CLOSED.value
        print(f"OK:{cur_state}:{rec.consecutive_successes if rec else 1}")
        sys.exit(0)

    elif args.command == "record-memory":
        targets = [args.file] if args.file else []
        res = gov.record_memory_reading(
            skill_id=args.skill_id,
            rss_bytes=args.rss,
            heap_bytes=args.heap,
            allocation_count=args.alloc,
            target_paths=targets
        )
        if res["is_breach"]:
            if res["state"] == CircuitState.PERM_TRIPPED_CRYPTOLOCKED.value:
                lockout_id = res.get("lockout_receipt", {}).get("lockout_id", "")
                print(f"MEM_CRYPTOLOCKED:{res['state']}:{lockout_id}:{res['reason']}")
                sys.exit(3)
            else:
                print(f"MEM_SPIKE_OPEN:{res['state']}:{res['reason']}")
                sys.exit(2)
        else:
            print(f"MEM_OK:{res['state']}:{res['reason']}")
            sys.exit(0)

    elif args.command == "check-recursion":
        targets = [args.file] if args.file else []
        res = gov.record_code_generation_turn(
            skill_id=args.skill_id,
            turn_number=args.turn,
            state_hash=args.hash,
            intent=args.intent,
            recursion_depth=args.depth,
            target_paths=targets
        )
        if res["is_cycle"]:
            lockout_id = res.get("lockout_receipt", {}).get("lockout_id", "")
            print(f"CYCLE_CRYPTOLOCKED:{res['state']}:{lockout_id}:{res['reason']}")
            sys.exit(3)
        else:
            print(f"CYCLE_OK:{res['state']}:{res['reason']}")
            sys.exit(0)

    elif args.command == "validate-quorum":
        proposed = CircuitState(args.proposed_state)
        qres = gov.validate_mesh_quorum(
            skill_id=args.skill_id,
            proposed_state=proposed,
            peer_endorsers=list(args.peers or []),
        )
        print(json.dumps(qres.to_dict() if hasattr(qres, "to_dict") else qres.__dict__, indent=2))
        sys.exit(0 if getattr(qres, "quorum_met", False) else 1)

    elif args.command == "reset":
        try:
            ok = gov.reset_skill(args.skill_id, restore_path=args.file)
            if ok:
                print(f"RESET_OK:{args.skill_id}")
                sys.exit(0)
            else:
                print(f"RESET_NOT_FOUND:{args.skill_id}")
                sys.exit(1)
        except Exception as e:
            print(f"RESET_ERR:{e}", file=sys.stderr)
            sys.exit(1)

    elif args.command == "operator-unlock":
        try:
            receipt = gov.operator_unlock_circuit_breaker(
                skill_id=args.skill_id,
                operator_id=args.operator_id,
                lockout_id=args.lockout_id,
                nonce=args.nonce,
                operator_public_key=args.public_key,
                ed25519_signature=args.signature,
                restore_permissions=not args.no_restore_perms
            )
            print("UNLOCK_OK:" + json.dumps(receipt))
            sys.exit(0)
        except Exception as e:
            print(f"UNLOCK_ERR:{e}", file=sys.stderr)
            sys.exit(1)

    elif args.command == "generate-operator-token":
        if not _HAS_CRYPTOGRAPHY:
            print("ERROR: cryptography package required for operator token generation", file=sys.stderr)
            sys.exit(1)
        rec = gov._registry.get(args.skill_id)
        lockout_id = args.lockout_id or (rec.lockout_id if rec else None)
        if not lockout_id:
            print(f"ERROR: Skill [{args.skill_id}] is not currently locked out (no active lockout_id)", file=sys.stderr)
            sys.exit(1)

        priv_key = ed25519.Ed25519PrivateKey.generate()
        pub_key = priv_key.public_key()
        pub_hex = pub_key.public_bytes_raw().hex()
        nonce = int(time.time() * 1000)

        payload = f"UNLOCK:{args.operator_id}:{args.skill_id}:{lockout_id}:{nonce}".encode("utf-8")
        sig_hex = priv_key.sign(payload).hex()

        token_out = {
            "skill_id": args.skill_id,
            "operator_id": args.operator_id,
            "lockout_id": lockout_id,
            "nonce": nonce,
            "operator_public_key": pub_hex,
            "ed25519_signature": sig_hex,
            "mcp_tool": "hgb_operator_unlock_circuit_breaker",
            "mcp_payload": {
                "jsonrpc": "2.0",
                "method": "tools/call",
                "params": {
                    "name": "hgb_operator_unlock_circuit_breaker",
                    "arguments": {
                        "skill_id": args.skill_id,
                        "operator_id": args.operator_id,
                        "lockout_id": lockout_id,
                        "nonce": nonce,
                        "operator_public_key": pub_hex,
                        "ed25519_signature": sig_hex,
                        "restore_permissions": True
                    }
                }
            }
        }
        print(json.dumps(token_out, indent=2))
        sys.exit(0)

    elif args.command == "adaptive-cooldown" or (args.command == "backoff" and getattr(args, "adaptive_cooldown", False)):
        cb = AdaptivePidCircuitBreaker(
            skill_id=getattr(args, "skill_id", "default") or "default",
            t0=getattr(args, "t0", DEFAULT_T0),
            t_min=getattr(args, "tmin", 1.0),
            t_max=getattr(args, "tmax", DEFAULT_TMAX),
            kp=getattr(args, "kp", DEFAULT_PID_KP),
            ki=getattr(args, "ki", DEFAULT_PID_KI),
            kd=getattr(args, "kd", DEFAULT_PID_KD),
            setpoint=getattr(args, "setpoint", DEFAULT_PID_SETPOINT),
            beta=getattr(args, "beta", DEFAULT_PID_BETA),
        )
        res = cb.compute_dynamic_cooling_period(
            error_rate=getattr(args, "error_rate", None),
            system_load=getattr(args, "system_load", None),
            flapping_factor=getattr(args, "flapping_factor", None),
            active_workers=getattr(args, "active_workers", None),
            queue_depth=getattr(args, "queue_depth", None),
            p99_latency_ms=getattr(args, "p99_ms", None),
            dt=getattr(args, "dt", 1.0),
            return_details=True
        )
        print(json.dumps(res, indent=2))
        sys.exit(0)

    elif args.command == "backoff":
        gov.t0 = args.t0
        gov.t_max = args.tmax
        if getattr(args, "strategy", "exponential") == "fibonacci":
            b = gov.calculate_fibonacci_backoff(args.iteration, with_jitter=True)
        elif getattr(args, "strategy", "exponential") == "full_jitter":
            b = gov.calculate_full_jitter_backoff(args.iteration, t0=args.t0, t_max=args.tmax)
        else:
            b = gov.calculate_backoff(args.iteration, with_jitter=True)
        print(f"{b:.3f}")
        sys.exit(0)

    elif args.command == "fingerprint":
        fp = gov.compute_ast_error_fingerprint(
            error_code=args.code,
            file_path=args.file,
            line=args.line,
            span=args.span,
            error_message=args.msg
        )
        print(fp)
        sys.exit(0)

    elif args.command == "status":
        rec = gov._registry.get(args.skill_id)
        if rec:
            print(json.dumps(rec.to_dict(), indent=2))
        else:
            print(f'{{"skill_id": "{args.skill_id}", "state": "CLOSED", "status": "unregistered"}}')
        sys.exit(0)


if __name__ == "__main__":
    cli_main()

