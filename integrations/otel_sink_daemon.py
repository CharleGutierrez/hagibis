#!/usr/bin/env python3
"""Unified real-time OpenTelemetry sink daemon for Oracle APEX ORDS & Power Automate.

Combines:
- OtelHardwareCollector (Linux sysfs/procfs + optional hgbd HTTP snapshot)
- ApexOtelStreamer (batched HTTP keep-alive ORDS streamer + dynamic cadence + SQLite spool)
- PowerAutomateOtelSink (HMAC-SHA256 signed Adaptive Card v1.5 webhooks + circuit breaker)
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import signal
import socket
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
_OTEL_SKILL_DIR = _REPO_ROOT / "skills" / "observability-otel"
for _sp in (_REPO_ROOT, _OTEL_SKILL_DIR):
    if str(_sp) not in sys.path:
        sys.path.insert(0, str(_sp))

import arrow_flatbuffers_ipc as afb  # noqa: E402

from integrations.oracle_apex.apex_otel_streamer import ApexOtelStreamer, ApexStreamerConfig  # noqa: E402
from integrations.power_platform.power_automate_otel_sink import (  # noqa: E402
    PowerAutomateConfig,
    PowerAutomateOtelSink,
)
from integrations.telemetry.otel_hardware_collector import (  # noqa: E402
    EVENT_SECURITY_INCIDENT,
    AdaptiveTelemetrySampler,
    BoundedTelemetryRingBuffer,
    HardwareCollectorConfig,
    OtelHardwareCollector,
    OtelSinkEvent,
)


@dataclass
class OtelSinkDaemonConfig:
    apex_url: Optional[str] = None
    apex_token: Optional[str] = None
    power_webhook_url: Optional[str] = None
    hmac_secret: str = "hagibis-enterprise-otel-hmac-secret"
    hgbd_url: Optional[str] = None
    spool_dir: Path = Path(".hgb/otel_sinks")
    interval_ms: int = 1500
    fixed_interval: bool = False
    temp_threshold_c: float = 78.0
    psi_threshold: float = 10.0
    node_id: str = socket.gethostname()
    tenant_id: str = "default"
    jsonl_sink: Optional[Path] = None
    unix_socket_sink: Optional[Path] = None
    export_batch_size: int = 32
    async_export: bool = False
    max_queue_size: int = 2048
    hardware_cache_ttl_ms: float = 0.0
    cognitive_shm_path: Optional[Path] = None
    cognitive_tensor_dim: int = 16
    cognitive_capacity_slots: int = 64


class OtelSinkDaemon:
    """Threaded real-time OTel collector, APEX streamer, and Power Automate webhook daemon."""

    def __init__(self, config: OtelSinkDaemonConfig) -> None:
        self.config = config
        self._stop_event = threading.Event()
        self._last_canary_rollback_count: Optional[int] = None
        self._jsonl_lock = threading.Lock()
        self._worker_lock = threading.Lock()
        self._export_queue: "queue.Queue[Optional[Tuple[OtelSinkEvent, bool]]]" = queue.Queue(
            maxsize=max(16, int(config.max_queue_size))
        )
        self._telemetry_ring = BoundedTelemetryRingBuffer(capacity=max(16, int(config.max_queue_size)))
        self._adaptive_sampler = AdaptiveTelemetrySampler(
            base_interval_ms=config.interval_ms,
            thermal_alert_c=config.temp_threshold_c,
            psi_alert_avg10=config.psi_threshold,
        )
        self._unix_sock_path: Optional[Path] = None
        if config.unix_socket_sink is not None:
            cand = Path(config.unix_socket_sink)
            if not str(cand).startswith("/media/") and ".." not in cand.parts:
                self._unix_sock_path = cand
        self._worker_thread: Optional[threading.Thread] = None
        self._enqueued_count = 0
        self._exported_count = 0
        self._dropped_count = 0
        self._cognitive_seq = 0
        self._cognitive_lock = threading.Lock()
        self.cognitive_fabric: Optional[afb.UnifiedCognitiveTensorFabric] = None
        eff_cog_shm = config.cognitive_shm_path
        if eff_cog_shm is None:
            env_cog = os.environ.get("HGB_COGNITIVE_SHM_PATH", "").strip()
            if env_cog:
                eff_cog_shm = Path(env_cog)
        if eff_cog_shm is not None:
            self.cognitive_fabric = afb.UnifiedCognitiveTensorFabric(
                eff_cog_shm,
                capacity_slots=config.cognitive_capacity_slots,
                tensor_dim=config.cognitive_tensor_dim,
                create_if_missing=True,
            )

        self.collector = OtelHardwareCollector(
            HardwareCollectorConfig(
                node_id=config.node_id,
                tenant_id=config.tenant_id,
                hgbd_base_url=config.hgbd_url,
                thermal_spike_c=config.temp_threshold_c,
                psi_mem_spike_avg10=config.psi_threshold,
                sample_cache_ttl_ms=config.hardware_cache_ttl_ms,
            )
        )
        self.apex_streamer: Optional[ApexOtelStreamer] = None
        if config.apex_url:
            self.apex_streamer = ApexOtelStreamer(
                ApexStreamerConfig(
                    base_url=config.apex_url,
                    bearer_token=config.apex_token,
                    hmac_secret=config.hmac_secret,
                    spool_db_path=config.spool_dir / "apex_otel_spool.db",
                    base_interval_ms=config.interval_ms,
                    thermal_spike_c=config.temp_threshold_c,
                    psi_spike_avg10=config.psi_threshold,
                )
            )

        self.power_sink: Optional[PowerAutomateOtelSink] = None
        if config.power_webhook_url:
            self.power_sink = PowerAutomateOtelSink(
                PowerAutomateConfig(
                    webhook_url=config.power_webhook_url,
                    hmac_secret=config.hmac_secret,
                    spool_db_path=config.spool_dir / "power_automate_spool.db",
                    temp_threshold_c=config.temp_threshold_c,
                    psi_mem_threshold_avg10=config.psi_threshold,
                )
            )

    def run_once(self, flush_batch: bool = True, replay_spool: bool = True) -> Dict[str, Any]:
        sample = self.collector.collect_hardware_sample(include_hgbd=bool(self.config.hgbd_url))
        health_event = self.collector.build_node_health_event(sample=sample)

        canary_event = None
        snap = sample.hgbd_snapshot
        if snap and snap.available:
            prev = self._last_canary_rollback_count
            self._last_canary_rollback_count = snap.canary_rollback_count
            if (prev is not None and snap.canary_rollback_count > prev) or (
                prev is None and snap.canary_rollback_count > 0 and snap.canary_failed_sha256
            ):
                canary_event = self.collector.build_canary_rollback_event(
                    vm_id="hgbd-canary-vm",
                    failed_sha256=snap.canary_failed_sha256 or "unknown",
                    restored_sha256=snap.canary_last_healthy_sha256 or snap.canary_active_sha256 or "unknown",
                    reason=snap.canary_last_rollback_reason or "canary_boot_failure",
                    boot_duration_ms=float(snap.canary_last_boot_duration_ms),
                    rollback_count=snap.canary_rollback_count,
                    sample=sample,
                )

        apex_result: Optional[Dict[str, Any]] = None
        apex_replay: Optional[Dict[str, Any]] = None
        if self.apex_streamer is not None:
            self.apex_streamer.update_cadence(sample)
            if flush_batch:
                batch_events = [health_event] + ([canary_event] if canary_event else [])
                apex_result = self.apex_streamer.send_batch(batch_events)
            else:
                apex_result = self.apex_streamer.enqueue(health_event)
                if canary_event is not None:
                    self.apex_streamer.enqueue(canary_event)
            if replay_spool and self.apex_streamer.pending_spool_count() > 0:
                apex_replay = self.apex_streamer.flush_spool()

        power_health: Optional[Dict[str, Any]] = None
        power_canary: Optional[Dict[str, Any]] = None
        power_replay: Optional[Dict[str, Any]] = None
        if self.power_sink is not None:
            power_health = self.power_sink.evaluate_and_dispatch_health(sample, collector=self.collector)
            if canary_event is not None:
                power_canary = self.power_sink.dispatch_event(canary_event)
            if replay_spool and self.power_sink.pending_spool_count() > 0:
                power_replay = self.power_sink.flush_spool()

        next_interval_ms = self.config.interval_ms
        if not self.config.fixed_interval:
            next_interval_ms = self._adaptive_sampler.compute_next_interval_ms(sample)
            if self.apex_streamer is not None:
                next_interval_ms = min(next_interval_ms, self.apex_streamer.cadence.interval_ms)

        events_to_write = [health_event] + ([canary_event] if canary_event is not None else [])
        for ev in events_to_write:
            self._telemetry_ring.push_nowait(ev)
        if flush_batch or len(self._telemetry_ring) >= max(1, int(self.config.export_batch_size)):
            self.flush_ring_batch(max_items=max(1, int(self.config.export_batch_size)))
        cognitive_slot = self.stream_sample_to_cognitive_fabric(sample)

        return {
            "node_id": sample.node_id,
            "timestamp_iso": sample.timestamp_iso,
            "cpu_pkg_temp_c": sample.cpu_pkg_temp_c,
            "mem_used_pct": sample.mem_used_pct,
            "load_1m": sample.load_1m,
            "psi_mem_some_avg10": sample.psi_memory.some_avg10,
            "ai_ttft_p99_ms": sample.ai_ttft_p99_ms,
            "ai_tokens_per_sec": sample.inference_tokens_per_sec,
            "ai_total_power_w": sample.ai_total_power_w,
            "model_cache_hit_ratio": sample.model_cache_hit_ratio,
            "next_interval_ms": next_interval_ms,
            "cognitive_fabric_slot": cognitive_slot,
            "apex_result": apex_result,
            "apex_replay": apex_replay,
            "power_health_alert": power_health,
            "power_canary_alert": power_canary,
            "power_replay": power_replay,
        }

    def stream_sample_to_cognitive_fabric(self, sample: Any) -> Optional[int]:
        """Streams a hardware & AI telemetry sample directly into zero-copy `HGBCOG03` shared memory."""
        if self.cognitive_fabric is None:
            return None
        metrics_16 = [
            float(sample.cpu_pkg_temp_c) / 100.0,
            float(sample.max_temp_c) / 100.0,
            float(sample.mem_used_pct) / 100.0,
            float(sample.load_1m) / max(1.0, float(sample.cpu_count)),
            float(sample.load_5m) / max(1.0, float(sample.cpu_count)),
            float(sample.psi_memory.some_avg10) / 100.0,
            float(sample.psi_memory.full_avg10) / 100.0,
            float(sample.psi_cpu.some_avg10) / 100.0,
            float(sample.cpu_avg_freq_mhz) / 5000.0,
            float(sample.ai_ttft_p99_ms) / 200.0,
            float(sample.inference_p99_ms) / 500.0,
            float(sample.inference_tokens_per_sec) / 200.0,
            float(sample.ai_total_power_w) / 150.0,
            float(sample.model_cache_hit_ratio),
            1.0 if sample.is_thermal_throttled else 0.0,
            1.0 if sample.is_memory_pressured else 0.0,
        ]
        with self._cognitive_lock:
            self._cognitive_seq += 1
            seq = self._cognitive_seq
            try:
                return self.cognitive_fabric.ingest_otel_metrics_zero_copy(
                    metrics_16,
                    source_kind=1,
                    seq=seq,
                    timestamp_ns=int(sample.timestamp_unix_nano),
                )
            except BufferError:
                return None

    def route_cognitive_tensors_npu(
        self,
        prototypes: Sequence[Sequence[float]],
        *,
        cpu_temp_c: float = 55.0,
        npu_available: bool = True,
        gpu_vram_free_mb: float = 1024.0,
        max_items: int = 32,
    ) -> List[Dict[str, Any]]:
        """Routes pending zero-copy SHM cognitive tensors directly via `npu_tensor_router.mojo`."""
        if self.cognitive_fabric is None:
            return []
        with self._cognitive_lock:
            return self.cognitive_fabric.route_pending_npu_zero_copy(
                prototypes,
                cpu_temp_c=cpu_temp_c,
                npu_available=npu_available,
                gpu_vram_free_mb=gpu_vram_free_mb,
                max_items=max_items,
            )

    def emit_self_evolution_milestone_span(
        self,
        *,
        phase: str,
        milestone: str,
        target_component: str,
        target_file: str,
        artifact_digest: str,
        duration_ms: float = 1.0,
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Logs a v3.0 Super Intelligence architectural self-evolution milestone to the OpenTelemetry sink."""
        attrs = {
            "hagibis.evolution.version": "3.0-SUPERINTELLIGENCE-AUTONOMOUS",
            "hagibis.evolution.phase": phase,
            "hagibis.evolution.milestone": milestone,
            **(extra_attributes or {}),
        }
        return self.emit_autonomous_healing_span(
            target_crate=target_component,
            target_file=target_file,
            diagnostic_code=f"EVOLUTION_{phase.upper().replace(' ', '_')}",
            patch_blake3=artifact_digest,
            healing_duration_ms=duration_ms,
            first_green=True,
            compiler_backend="hagibis-v3-autopoietic-core",
            extra_attributes=attrs,
        )

    def flush_ring_batch(self, max_items: int = 32) -> int:
        """Drains a batch from the lock-free style ring buffer to JSONL and optional AF_UNIX stream."""
        batch = self._telemetry_ring.drain_batch(max_items=max_items)
        if not batch:
            return 0
        self._write_jsonl_events(batch)
        if self._unix_sock_path is not None and self._unix_sock_path.exists():
            payload = "".join(json.dumps(ev.to_dict(), sort_keys=True) + "\n" for ev in batch).encode("utf-8")
            try:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                    sock.settimeout(0.25)
                    sock.connect(str(self._unix_sock_path))
                    sock.sendall(payload)
            except OSError:
                pass
        return len(batch)

    def ring_stats(self) -> Dict[str, Any]:
        return {
            **self._telemetry_ring.stats(),
            "current_interval_ms": self._adaptive_sampler.current_interval_ms,
        }

    def _write_jsonl_events(self, events: list[OtelSinkEvent]) -> None:
        if self.config.jsonl_sink is None or not events:
            return
        with self._jsonl_lock:
            self.config.jsonl_sink.parent.mkdir(parents=True, exist_ok=True)
            with self.config.jsonl_sink.open("a", encoding="utf-8") as fh:
                for ev in events:
                    fh.write(json.dumps(ev.to_dict(), sort_keys=True) + "\n")

    def start_async_worker(self) -> None:
        """Starts the non-blocking background OTel exporter worker thread idempotently."""
        with self._worker_lock:
            if self._worker_thread is not None and self._worker_thread.is_alive():
                return

            def _worker() -> None:
                while True:
                    item = self._export_queue.get()
                    try:
                        if item is None:
                            return
                        ev, write_jsonl = item
                        try:
                            self._deliver_event_sync(ev, write_jsonl=write_jsonl)
                            with self._worker_lock:
                                self._exported_count += 1
                        except Exception:
                            pass
                    finally:
                        self._export_queue.task_done()

            self._worker_thread = threading.Thread(
                target=_worker, name="hgb-otel-async-exporter", daemon=True
            )
            self._worker_thread.start()

    def enqueue_event(self, event: OtelSinkEvent, write_jsonl: bool = True) -> bool:
        """Queues an OTel event for non-blocking background export without stalling callers."""
        self.start_async_worker()
        try:
            self._export_queue.put_nowait((event, write_jsonl))
            with self._worker_lock:
                self._enqueued_count += 1
            return True
        except queue.Full:
            with self._worker_lock:
                self._dropped_count += 1
            return False

    def flush_async(self, timeout_secs: float = 5.0) -> int:
        """Waits up to `timeout_secs` for all queued background OTel events to export."""
        deadline = time.monotonic() + max(0.05, float(timeout_secs))
        while self._export_queue.unfinished_tasks > 0 and time.monotonic() < deadline:
            time.sleep(0.01)
        with self._worker_lock:
            return self._export_queue.unfinished_tasks

    def async_stats(self) -> Dict[str, int]:
        with self._worker_lock:
            return {
                "enqueued": self._enqueued_count,
                "exported": self._exported_count,
                "dropped": self._dropped_count,
                "queue_depth": self._export_queue.qsize(),
            }

    def _deliver_event_sync(self, event: OtelSinkEvent, write_jsonl: bool = False) -> Dict[str, Any]:
        apex_result = self.apex_streamer.send_batch([event]) if self.apex_streamer is not None else None
        power_result = self.power_sink.dispatch_event(event) if self.power_sink is not None else None
        if write_jsonl:
            self._write_jsonl_events([event])
        return {
            "event": event.to_dict(),
            "apex_result": apex_result,
            "power_result": power_result,
        }

    def _forward_event(self, event: OtelSinkEvent, write_jsonl: bool = False) -> Dict[str, Any]:
        """Forwards a normalized OTel event to APEX ORDS, Power Automate, and optional JSONL sink."""
        if self.config.async_export:
            queued = self.enqueue_event(event, write_jsonl=write_jsonl)
            return {
                "event": event.to_dict(),
                "queued_async": queued,
                "apex_result": None,
                "power_result": None,
            }
        return self._deliver_event_sync(event, write_jsonl=write_jsonl)

    def emit_office365_span(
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
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Builds an Office 365 OTel span and forwards it to configured APEX / Power Automate sinks."""
        event: OtelSinkEvent = self.collector.build_office365_event(
            operation=operation,
            document_id=document_id,
            app=app,
            surface=surface,
            sync_latency_ms=sync_latency_ms,
            conflict_resolved=conflict_resolved,
            queued_offline=queued_offline,
            status_ok=status_ok,
            circuit_state=circuit_state,
            extra_attributes=extra_attributes,
        )
        return self._forward_event(event, write_jsonl=True)

    def emit_oss_office_span(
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
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Builds an OSS Office OTel span and forwards it to configured APEX / Power Automate sinks."""
        event: OtelSinkEvent = self.collector.build_oss_office_event(
            software=software,
            category=category,
            operation=operation,
            document_id=document_id,
            duration_ms=duration_ms,
            sandbox_tier=sandbox_tier,
            circuit_state=circuit_state,
            throttled=throttled,
            status_ok=status_ok,
            extra_attributes=extra_attributes,
        )
        return self._forward_event(event)

    def emit_erp_span(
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
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Builds an ERP integration OTel span and forwards it to configured sinks and JSONL log."""
        event: OtelSinkEvent = self.collector.build_erp_event(
            provider=provider,
            protocol=protocol,
            operation=operation,
            entity_id=entity_id,
            idempotency_key=idempotency_key,
            duration_ms=duration_ms,
            circuit_state=circuit_state,
            pid_output=pid_output,
            wasm_sandbox_tier=wasm_sandbox_tier,
            arrow_rows=arrow_rows,
            queued_offline=queued_offline,
            throttled=throttled,
            status_ok=status_ok,
            traceparent=traceparent,
            error_message=error_message,
            extra_attributes=extra_attributes,
        )
        return self._forward_event(event, write_jsonl=True)

    def emit_autonomous_healing_span(
        self,
        target_crate: str,
        target_file: str,
        diagnostic_code: str,
        patch_blake3: str,
        healing_duration_ms: float,
        first_green: bool = True,
        compiler_backend: str = "autonomous-compiler-healer",
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Builds an autonomous compiler/canister healing event and forwards it."""
        event = self.collector.build_autonomous_healing_event(
            target_crate=target_crate,
            target_file=target_file,
            diagnostic_code=diagnostic_code,
            patch_blake3=patch_blake3,
            healing_duration_ms=healing_duration_ms,
            first_green=first_green,
            compiler_backend=compiler_backend,
            extra_attributes=extra_attributes,
        )
        return self._forward_event(event, write_jsonl=True)

    def emit_security_incident_span(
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
        extra_attributes: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Builds a normalized security incident OTel span and forwards it to sinks & JSONL."""
        event = self.collector.build_security_incident_event(
            incident_kind=incident_kind,
            component=component,
            target=target,
            blocked=blocked,
            action_taken=action_taken,
            severity=severity,
            threat_score=threat_score,
            circuit_state=circuit_state,
            evidence_hash=evidence_hash,
            traceparent=traceparent,
            extra_attributes=extra_attributes,
        )
        return self._forward_event(event, write_jsonl=True)

    def emit_ai_inference_span(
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
    ) -> Dict[str, Any]:
        """Captures TTFT, TPS, power draw, & model cache metrics and forwards an OTel `ai_inference_event`."""
        event = self.collector.build_ai_inference_event(
            model_id=model_id,
            backend=backend,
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
            traceparent=traceparent,
            extra_attributes=extra_attributes,
        )
        return self._forward_event(event, write_jsonl=True)

    def read_recent_security_events(self, limit: int = 50) -> list[Dict[str, Any]]:
        """Reads recent `security_incident_event` entries from the JSONL sink tail."""
        if self.config.jsonl_sink is None or not self.config.jsonl_sink.is_file():
            return []
        out: list[Dict[str, Any]] = []
        try:
            with self.config.jsonl_sink.open("r", encoding="utf-8", errors="replace") as fh:
                for line in fh.readlines()[-max(limit * 4, 200) :]:
                    s = line.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                    except ValueError:
                        continue
                    if obj.get("event_type") == EVENT_SECURITY_INCIDENT:
                        out.append(obj)
        except OSError:
            return []
        return out[-limit:]

    def run_forever(self, max_cycles: Optional[int] = None) -> None:
        if self.config.async_export:
            self.start_async_worker()
        cycles = 0
        while not self._stop_event.is_set():
            report = self.run_once(flush_batch=False, replay_spool=True)
            cycles += 1
            if max_cycles is not None and cycles >= max_cycles:
                break
            sleep_secs = max(0.05, float(report["next_interval_ms"]) / 1000.0)
            self._stop_event.wait(timeout=sleep_secs)

        if self.config.async_export:
            self.flush_async(timeout_secs=3.0)
        if self.apex_streamer is not None:
            self.apex_streamer.flush()

    def stop(self) -> None:
        self._stop_event.set()

    def close(self) -> None:
        self.stop()
        # Flush any buffered telemetry ring events cleanly before shutdown.
        self.flush_ring_batch(max_items=max(64, len(self._telemetry_ring) or 1))
        if self._worker_thread is not None and self._worker_thread.is_alive():
            self.flush_async(timeout_secs=3.0)
            try:
                self._export_queue.put_nowait(None)
            except queue.Full:
                pass
            self._worker_thread.join(timeout=2.0)
        if self.apex_streamer is not None:
            self.apex_streamer.close()
        if self.power_sink is not None:
            self.power_sink.close()
        if self.cognitive_fabric is not None:
            self.cognitive_fabric.close()
            self.cognitive_fabric = None


def parse_args(argv: Optional[list[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Hagibis Enterprise OpenTelemetry Sink Daemon")
    parser.add_argument("--apex-url", default=os.environ.get("HGB_ORACLE_ORDS_URL"))
    parser.add_argument("--apex-token", default=os.environ.get("HGB_ORACLE_ORDS_TOKEN"))
    parser.add_argument("--power-webhook-url", default=os.environ.get("HGB_POWER_AUTOMATE_WEBHOOK_URL"))
    parser.add_argument(
        "--hmac-secret",
        default=(
            os.environ.get("HGB_POWER_AUTOMATE_SECRET")
            or os.environ.get("HGB_ORACLE_HMAC_SECRET")
            or "hagibis-enterprise-otel-hmac-secret"
        ),
    )
    parser.add_argument("--hgbd-url", default=os.environ.get("HGB_DAEMON_URL"))
    parser.add_argument("--spool-dir", default=".hgb/otel_sinks")
    parser.add_argument(
        "--jsonl-sink",
        default=os.environ.get("HGB_OTEL_SINK"),
        help="Optional JSONL sink path to append emitted OTel events",
    )
    parser.add_argument(
        "--unix-socket-sink",
        default=os.environ.get("HGB_OTEL_UNIX_SOCKET"),
        help="Optional non-vfat POSIX AF_UNIX stream socket for low-overhead batched OTel exports",
    )
    parser.add_argument("--export-batch-size", type=int, default=32, help="Batch size for ring-buffer exports")
    parser.add_argument("--once", action="store_true", help="Run a single telemetry cycle and exit")
    parser.add_argument("--interval-ms", type=int, default=1500, help="Base collection interval in ms")
    parser.add_argument("--fixed-interval", action="store_true", help="Disable dynamic cadence modulation")
    parser.add_argument("--temp-threshold-c", type=float, default=78.0)
    parser.add_argument("--psi-threshold", type=float, default=10.0)
    parser.add_argument("--node-id", default=os.environ.get("HGB_NODE_ID") or socket.gethostname())
    parser.add_argument("--tenant-id", default=os.environ.get("HGB_TENANT_ID") or "default")
    parser.add_argument("--async-export", action="store_true", help="Enable non-blocking async OTel sink queue")
    parser.add_argument("--cache-ttl-ms", type=float, default=0.0, help="Hardware sample cache TTL in ms")
    parser.add_argument("--json-status", action="store_true", help="Emit JSON report to stdout")
    return parser.parse_args(argv)


def main(argv: Optional[list[str]] = None) -> int:
    args = parse_args(argv)
    daemon = OtelSinkDaemon(
        OtelSinkDaemonConfig(
            apex_url=args.apex_url,
            apex_token=args.apex_token,
            power_webhook_url=args.power_webhook_url,
            hmac_secret=args.hmac_secret,
            hgbd_url=args.hgbd_url,
            spool_dir=Path(args.spool_dir),
            interval_ms=args.interval_ms,
            fixed_interval=args.fixed_interval,
            temp_threshold_c=args.temp_threshold_c,
            psi_threshold=args.psi_threshold,
            node_id=args.node_id,
            tenant_id=args.tenant_id,
            jsonl_sink=Path(args.jsonl_sink) if args.jsonl_sink else None,
            unix_socket_sink=Path(args.unix_socket_sink) if args.unix_socket_sink else None,
            export_batch_size=args.export_batch_size,
            async_export=args.async_export,
            hardware_cache_ttl_ms=args.cache_ttl_ms,
        )
    )

    def _handle_signal(_signum: int, _frame: Any) -> None:
        daemon.stop()

    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    try:
        if args.once:
            report = daemon.run_once(flush_batch=True, replay_spool=True)
            if args.json_status:
                print(json.dumps(report, indent=2))
            else:
                print(
                    f"[otel_sink_daemon] node={report['node_id']} temp={report['cpu_pkg_temp_c']:.1f}C "
                    f"mem={report['mem_used_pct']:.1f}% load1m={report['load_1m']:.2f} "
                    f"next_interval_ms={report['next_interval_ms']}"
                )
        else:
            daemon.run_forever()
    finally:
        daemon.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
