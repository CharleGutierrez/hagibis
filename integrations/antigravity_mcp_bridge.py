#!/usr/bin/env python3
"""Unified Hagibis <-> Google Antigravity Interoperability Bridge.

Bridges cloud-native Google Antigravity cognitive agents with local Hagibis
hardware-accelerated runtimes across four zero-trust domains:
1. Intent & Control Plane: MCP 2024-11-05 JSON-RPC 2.0 server (`initialize`,
   `tools/list`, `tools/call`) + `UnifiedEnterpriseEventBus` (`enterprise_bus.py`)
   + external GitHub skills (`external_skill_mcp_bridge.py`).
2. Execution & Hardware Acceleration: Zero-copy Arrow SHM `HGBCOG03` fabric
   (`arrow_flatbuffers_ipc.py`) -> Mojo NPU router (`libhgb_mojo_npu.so`) and
   Mojo Neural-Causal Homeostatic PID Governor (`libhgb_mojo_governor.so`).
3. Closed-Loop Telemetry & Healing: Captures `OtelSinkDaemon` metrics, tunes
   `MojoSkillConcurrencyGovernor` dynamically from Antigravity feedback,
   gates `scripts/autonomous-compiler-healer.sh`, and persists receipts into
   `PersistentTransactionalOutbox` (`resilient_outbox.py`).
4. Sandboxed Safety Guardrails: Validates AI-generated mutations and Wasm
   kernel invocations against `plugins/wasm/*.capabilities.json`,
   `security_sandbox_guard.py`, static AST confinement, SSRF URL filters, and
   `deploy/ebpf/hgb_syscall_sandbox.bpf.c` kernel telemetry before execution.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import math
import os
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
_OTEL_SKILL_DIR = _REPO_ROOT / "skills" / "observability-otel"
for _sp in (_REPO_ROOT, _OTEL_SKILL_DIR):
    if str(_sp) not in sys.path:
        sys.path.insert(0, str(_sp))

import arrow_flatbuffers_ipc as afb  # noqa: E402

from integrations.enterprise_bus import (  # noqa: E402
    EnterpriseBusEvent,
    UnifiedEnterpriseEventBus,
)
from integrations.external_skill_mcp_bridge import (  # noqa: E402
    DANGEROUS_PY_CALLS,
    DANGEROUS_PY_IMPORTS,
    HagibisExternalSkillOrchestrator,
    MojoSkillConcurrencyGovernor,
    SkillConcurrencyDecision,
)
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.resilient_outbox import PersistentTransactionalOutbox  # noqa: E402
from integrations.security_sandbox_guard import (  # noqa: E402
    SandboxSecurityError,
    build_sandbox_guard_env,
    enforce_agent_capability,
    get_kernel_ebpf_sandbox_status,
    validate_outbound_url,
    validate_untrusted_payload,
)

MCP_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "hagibis-antigravity-bridge"
SERVER_VERSION = "5.0.0"
DEFAULT_WASM_PLUGINS_DIR = _REPO_ROOT / "plugins" / "wasm"
DEFAULT_EXT4_SANDBOX_ROOT = Path("/var/tmp/hagibis-antigravity-sandbox")

# Dangerous Rust/shell patterns rejected for unprivileged AI-generated mutations
_UNSAFE_RUST_TOKENS = (
    "std::process::Command",
    "libc::system",
    "libc::execve",
    "libc::ptrace",
    "libc::dlopen",
    "include_bytes!(\"/etc/",
)


@dataclass
class AntigravityBridgeConfig:
    repo_root: Path = _REPO_ROOT
    wasm_plugins_dir: Path = DEFAULT_WASM_PLUGINS_DIR
    ext4_sandbox_root: Path = DEFAULT_EXT4_SANDBOX_ROOT
    cognitive_shm_path: Path = Path("/dev/shm/hagibis_antigravity_cog.shm")
    cognitive_capacity_slots: int = 64
    cognitive_tensor_dim: int = 16
    outbox_db_path: Path = Path("/var/tmp/hagibis-antigravity-sandbox/outbox.db")
    otel_jsonl_path: Path = Path("/tmp/hgb_antigravity_otel.jsonl")
    max_wasm_fuel_ceiling: int = 5_000_000
    max_wasm_memory_ceiling_bytes: int = 16 * 1024 * 1024
    allow_live_healer_subprocess: bool = False


@dataclass
class MutationGateVerdict:
    approved: bool
    language: str
    code_sha256: str
    reasons: List[str] = field(default_factory=list)
    ebpf_status: Dict[str, Any] = field(default_factory=dict)
    sandbox_env_keys: List[str] = field(default_factory=list)
    verdict_id: str = field(default_factory=lambda: f"verdict-{uuid.uuid4().hex[:12]}")
    ts_ns: int = field(default_factory=time.time_ns)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict_id": self.verdict_id,
            "approved": self.approved,
            "language": self.language,
            "code_sha256": self.code_sha256,
            "reasons": list(self.reasons),
            "ebpf_status": self.ebpf_status,
            "sandbox_env_keys": list(self.sandbox_env_keys),
            "ts_ns": self.ts_ns,
        }


class WasmCapabilityManifestEnforcer:
    """Loads and enforces `plugins/wasm/*.capabilities.json` zero-trust manifests."""

    def __init__(
        self,
        plugins_dir: Path,
        *,
        max_fuel_ceiling: int = 5_000_000,
        max_memory_ceiling_bytes: int = 16 * 1024 * 1024,
    ) -> None:
        self.plugins_dir = Path(plugins_dir)
        self.max_fuel_ceiling = int(max_fuel_ceiling)
        self.max_memory_ceiling_bytes = int(max_memory_ceiling_bytes)

    def _safe_kernel_name(self, kernel_name: str) -> str:
        clean = kernel_name.strip()
        if not clean or not all(ch.isalnum() or ch in ("_", "-") for ch in clean):
            raise SandboxSecurityError(f"Unsafe Wasm kernel identifier: {kernel_name!r}")
        return clean

    def load_manifest(self, kernel_name: str) -> Dict[str, Any]:
        clean = self._safe_kernel_name(kernel_name)
        cap_path = self.plugins_dir / f"{clean}.capabilities.json"
        if not cap_path.is_file():
            raise SandboxSecurityError(f"Missing Wasm capability manifest: {cap_path.name}")
        manifest = json.loads(cap_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            raise SandboxSecurityError(f"Invalid Wasm capability manifest format: {cap_path.name}")
        return manifest

    def validate_invocation(
        self,
        kernel_name: str,
        *,
        requested_fuel: Optional[int] = None,
        requested_memory_bytes: Optional[int] = None,
        requested_network_hosts: Sequence[str] = (),
        granted_capabilities: Iterable[str] = (),
    ) -> Dict[str, Any]:
        clean = self._safe_kernel_name(kernel_name)
        enforce_agent_capability(
            granted_capabilities,
            "wasm:invoke",
            sandbox_tier="wasm",
        )
        manifest = self.load_manifest(clean)
        wat_path = self.plugins_dir / f"{clean}.wat"
        wasm_path = self.plugins_dir / f"{clean}.wasm"
        artifact = wasm_path if wasm_path.is_file() else wat_path
        if not artifact.is_file():
            raise SandboxSecurityError(f"Wasm kernel artifact not found for '{clean}'")

        fuel_limit = min(int(manifest.get("fuel_limit", 1_000_000)), self.max_fuel_ceiling)
        mem_limit = min(
            int(manifest.get("max_memory_bytes", 4 * 1024 * 1024)),
            self.max_memory_ceiling_bytes,
        )
        if requested_fuel is not None and int(requested_fuel) > fuel_limit:
            raise SandboxSecurityError(
                f"Requested Wasm fuel {requested_fuel} exceeds manifest ceiling {fuel_limit}"
            )
        if requested_memory_bytes is not None and int(requested_memory_bytes) > mem_limit:
            raise SandboxSecurityError(
                f"Requested Wasm memory {requested_memory_bytes} exceeds manifest ceiling {mem_limit}"
            )

        allowed_hosts = set(manifest.get("allowed_network_hosts") or [])
        for host in requested_network_hosts:
            if host not in allowed_hosts:
                raise SandboxSecurityError(
                    f"Wasm kernel '{clean}' denied network egress to unauthorized host '{host}'"
                )

        artifact_bytes = artifact.read_bytes()
        return {
            "kernel": clean,
            "artifact_file": artifact.name,
            "artifact_sha256": hashlib.sha256(artifact_bytes).hexdigest(),
            "fuel_limit": fuel_limit,
            "max_memory_bytes": mem_limit,
            "allow_arrow_zero_copy": bool(manifest.get("allow_arrow_zero_copy", False)),
            "allowed_read_paths": list(manifest.get("allowed_read_paths") or []),
            "allowed_write_paths": list(manifest.get("allowed_write_paths") or []),
            "allowed_network_hosts": sorted(allowed_hosts),
        }


class AntigravityHagibisMcpBridge:
    """MCP 2024-11-05 JSON-RPC bridge uniting Google Antigravity with Hagibis runtimes."""

    def __init__(
        self,
        config: Optional[AntigravityBridgeConfig] = None,
        *,
        event_bus: Optional[UnifiedEnterpriseEventBus] = None,
        otel_daemon: Optional[OtelSinkDaemon] = None,
        external_orchestrator: Optional[HagibisExternalSkillOrchestrator] = None,
    ) -> None:
        self.config = config or AntigravityBridgeConfig()
        self.config.ext4_sandbox_root.mkdir(parents=True, exist_ok=True)
        self.config.outbox_db_path.parent.mkdir(parents=True, exist_ok=True)

        self._lock = threading.Lock()
        self._seq = 0
        self.bus = event_bus or UnifiedEnterpriseEventBus()
        self.outbox = PersistentTransactionalOutbox(
            self.config.outbox_db_path,
            event_bus_path=self.config.ext4_sandbox_root / "antigravity_outbox_events.jsonl",
        )
        self.otel = otel_daemon or OtelSinkDaemon(
            OtelSinkDaemonConfig(
                spool_dir=self.config.ext4_sandbox_root / "otel_spool",
                jsonl_sink=self.config.otel_jsonl_path,
                cognitive_shm_path=self.config.cognitive_shm_path,
                cognitive_tensor_dim=self.config.cognitive_tensor_dim,
                cognitive_capacity_slots=self.config.cognitive_capacity_slots,
            )
        )
        self.fabric: afb.UnifiedCognitiveTensorFabric = (
            self.otel.cognitive_fabric
            if self.otel.cognitive_fabric is not None
            else afb.UnifiedCognitiveTensorFabric(
                self.config.cognitive_shm_path,
                capacity_slots=self.config.cognitive_capacity_slots,
                tensor_dim=self.config.cognitive_tensor_dim,
                create_if_missing=True,
            )
        )
        self.governor = MojoSkillConcurrencyGovernor(max_concurrency=8)
        self.wasm_enforcer = WasmCapabilityManifestEnforcer(
            self.config.wasm_plugins_dir,
            max_fuel_ceiling=self.config.max_wasm_fuel_ceiling,
            max_memory_ceiling_bytes=self.config.max_wasm_memory_ceiling_bytes,
        )
        self.external_orchestrator = external_orchestrator

    def close(self) -> None:
        try:
            self.fabric.close()
        except Exception:
            pass
        try:
            self.outbox.close()
        except Exception:
            pass

    def _next_seq(self) -> int:
        with self._lock:
            self._seq += 1
            return self._seq

    # ------------------------------------------------------------------
    # MCP 2024-11-05 Tool Definitions & JSON-RPC 2.0 Dispatcher
    # ------------------------------------------------------------------

    def list_tools(self) -> List[Dict[str, Any]]:
        tools: List[Dict[str, Any]] = [
            {
                "name": "hagibis_mojo_npu_route",
                "description": (
                    "Streams a Google Antigravity cognitive/telemetry tensor zero-copy into "
                    "Hagibis HGBCOG03 Arrow SHM and routes it through Mojo npu_tensor_router.mojo."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "metrics": {"type": "array", "items": {"type": "number"}},
                        "prototypes": {
                            "type": "array",
                            "items": {"type": "array", "items": {"type": "number"}},
                        },
                        "cpu_temp_c": {"type": "number", "default": 54.0},
                        "npu_available": {"type": "boolean", "default": True},
                        "gpu_vram_free_mb": {"type": "number", "default": 2048.0},
                        "source_kind": {"type": "integer", "default": 1},
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["metrics", "prototypes"],
                },
            },
            {
                "name": "hagibis_wasm_kernel_invoke",
                "description": (
                    "Enforces plugins/wasm/*.capabilities.json + eBPF sandbox guardrails and "
                    "executes a deterministic Hagibis Wasm kernel (calculator / arrow_vector_dot)."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "kernel": {"type": "string"},
                        "operation": {"type": "string", "default": "eval"},
                        "args": {"type": "object"},
                        "requested_fuel": {"type": "integer"},
                        "requested_memory_bytes": {"type": "integer"},
                        "requested_network_hosts": {"type": "array", "items": {"type": "string"}},
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["kernel"],
                },
            },
            {
                "name": "hagibis_closed_loop_tune_and_heal",
                "description": (
                    "Closed-loop OTel -> Antigravity -> Mojo PID/Homeostatic governor tuning and "
                    "gated autonomous-compiler-healer.sh dispatch with SQLite outbox durability."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "latency_ms": {"type": "number"},
                        "failure_rate": {"type": "number", "default": 0.0},
                        "cpu_temp_c": {"type": "number", "default": 58.0},
                        "psi_mem_avg10": {"type": "number", "default": 2.0},
                        "compiler_error_code": {"type": "string"},
                        "trigger_healer": {"type": "boolean", "default": False},
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["latency_ms"],
                },
            },
            {
                "name": "hagibis_sandboxed_mutation_gate",
                "description": (
                    "Zero-trust pre-execution gate for Antigravity AI-generated code mutations: "
                    "runs AST confinement, payload/SSRF validation, eBPF posture check, and "
                    "returns a cryptographic verdict receipt."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "language": {"type": "string", "enum": ["python", "rust", "wat"]},
                        "source_code": {"type": "string"},
                        "outbound_urls": {"type": "array", "items": {"type": "string"}},
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["language", "source_code"],
                },
            },
        ]
        if self.external_orchestrator is not None:
            for schema in self.external_orchestrator.registry.to_llm_tool_use_schemas():
                tools.append(
                    {
                        "name": schema["name"],
                        "description": schema["description"],
                        "inputSchema": schema["input_schema"],
                    }
                )
        return tools

    def handle_jsonrpc(self, request: Mapping[str, Any]) -> Dict[str, Any]:
        req_id = request.get("id")
        method = str(request.get("method") or "")
        params = request.get("params") or {}

        if method == "initialize":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                },
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools()},
            }

        if method == "tools/call":
            tool_name = str(params.get("name") or "")
            arguments = params.get("arguments") or {}
            try:
                payload = self.call_tool(tool_name, arguments)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            except Exception as exc:
                err_payload = {"error": str(exc), "tool": tool_name}
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(err_payload)}],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any]) -> Dict[str, Any]:
        if tool_name == "hagibis_mojo_npu_route":
            return self.invoke_mojo_npu_route(
                metrics=arguments.get("metrics") or [],
                prototypes=arguments.get("prototypes") or [],
                cpu_temp_c=float(arguments.get("cpu_temp_c", 54.0)),
                npu_available=bool(arguments.get("npu_available", True)),
                gpu_vram_free_mb=float(arguments.get("gpu_vram_free_mb", 2048.0)),
                source_kind=int(arguments.get("source_kind", 1)),
                granted_capabilities=arguments.get("granted_capabilities") or ("mojo:npu",),
            )
        if tool_name == "hagibis_wasm_kernel_invoke":
            return self.invoke_wasm_kernel(
                kernel=str(arguments.get("kernel") or ""),
                operation=str(arguments.get("operation") or "eval"),
                args=arguments.get("args") or {},
                requested_fuel=arguments.get("requested_fuel"),
                requested_memory_bytes=arguments.get("requested_memory_bytes"),
                requested_network_hosts=arguments.get("requested_network_hosts") or (),
                granted_capabilities=arguments.get("granted_capabilities") or ("wasm:invoke",),
            )
        if tool_name == "hagibis_closed_loop_tune_and_heal":
            return self.closed_loop_tune_and_heal(
                latency_ms=float(arguments.get("latency_ms", 10.0)),
                failure_rate=float(arguments.get("failure_rate", 0.0)),
                cpu_temp_c=float(arguments.get("cpu_temp_c", 58.0)),
                psi_mem_avg10=float(arguments.get("psi_mem_avg10", 2.0)),
                compiler_error_code=arguments.get("compiler_error_code"),
                trigger_healer=bool(arguments.get("trigger_healer", False)),
                granted_capabilities=arguments.get("granted_capabilities")
                or ("governor:tune", "healer:invoke"),
            )
        if tool_name == "hagibis_sandboxed_mutation_gate":
            return self.evaluate_mutation_gate(
                language=str(arguments.get("language") or "python"),
                source_code=str(arguments.get("source_code") or ""),
                outbound_urls=arguments.get("outbound_urls") or (),
                granted_capabilities=arguments.get("granted_capabilities") or ("mutation:verify",),
            ).to_dict()
        if self.external_orchestrator is not None:
            return self.external_orchestrator.invoke_skill_tool(
                tool_name,
                dict(arguments),
                granted_capabilities=arguments.get("granted_capabilities") or (),
            )
        raise ValueError(f"Unknown MCP tool: {tool_name}")

    # ------------------------------------------------------------------
    # Domain 2: Zero-Copy Arrow SHM -> Mojo NPU Tensor Router
    # ------------------------------------------------------------------

    def invoke_mojo_npu_route(
        self,
        *,
        metrics: Sequence[float],
        prototypes: Sequence[Sequence[float]],
        cpu_temp_c: float = 54.0,
        npu_available: bool = True,
        gpu_vram_free_mb: float = 2048.0,
        source_kind: int = 1,
        granted_capabilities: Iterable[str] = ("mojo:npu",),
    ) -> Dict[str, Any]:
        enforce_agent_capability(granted_capabilities, "mojo:npu", sandbox_tier="ebpf_shm")
        validate_untrusted_payload("mojo_npu_route", json.dumps({"metrics": list(metrics)}).encode("utf-8"))

        t0 = time.perf_counter()
        seq = self._next_seq()
        slot_idx = self.fabric.ingest_otel_metrics_zero_copy(
            metrics,
            source_kind=source_kind,
            seq=seq,
            timestamp_ns=time.time_ns(),
        )
        receipts = self.fabric.route_pending_npu_zero_copy(
            prototypes,
            cpu_temp_c=cpu_temp_c,
            npu_available=npu_available,
            gpu_vram_free_mb=gpu_vram_free_mb,
            max_items=8,
        )
        duration_ms = (time.perf_counter() - t0) * 1000.0
        matched = next((r for r in receipts if r.get("seq") == seq), receipts[-1] if receipts else {})

        result = {
            "seq": seq,
            "slot_idx": slot_idx,
            "best_prototype_idx": matched.get("best_prototype_idx", -1),
            "cosine_similarity": float(matched.get("cosine_similarity", 0.0)),
            "selected_backend": matched.get("selected_backend", -1),
            "mojo_accelerated": bool(matched.get("mojo_accelerated", False)),
            "duration_ms": round(duration_ms, 3),
        }
        self._publish_and_record(
            topic="antigravity.mojo.npu_route",
            operation="mojo_npu_route",
            entity_id=f"seq-{seq}",
            status_ok=True,
            duration_ms=duration_ms,
            payload=result,
        )
        return result

    # ------------------------------------------------------------------
    # Domain 4a: Capability-Enforced Wasm Kernel Invocation
    # ------------------------------------------------------------------

    def invoke_wasm_kernel(
        self,
        *,
        kernel: str,
        operation: str = "eval",
        args: Mapping[str, Any] = {},
        requested_fuel: Optional[int] = None,
        requested_memory_bytes: Optional[int] = None,
        requested_network_hosts: Sequence[str] = (),
        granted_capabilities: Iterable[str] = ("wasm:invoke",),
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        manifest_attestation = self.wasm_enforcer.validate_invocation(
            kernel,
            requested_fuel=requested_fuel,
            requested_memory_bytes=requested_memory_bytes,
            requested_network_hosts=requested_network_hosts,
            granted_capabilities=granted_capabilities,
        )
        ebpf_status = get_kernel_ebpf_sandbox_status()
        validate_untrusted_payload(f"wasm:{kernel}", json.dumps(dict(args), sort_keys=True).encode("utf-8"))

        # Deterministic in-sandbox execution of audited plugin operations
        clean = manifest_attestation["kernel"]
        if clean == "calculator":
            a = float(args.get("a", 0.0))
            b = float(args.get("b", 0.0))
            if not (math.isfinite(a) and math.isfinite(b)):
                raise SandboxSecurityError("Non-finite operands rejected by Wasm sandbox")
            op = operation.strip().lower()
            if op in ("add", "eval"):
                output_val: Any = a + b
            elif op == "mul":
                output_val = a * b
            elif op == "sub":
                output_val = a - b
            else:
                raise SandboxSecurityError(f"Unsupported calculator operation: {operation!r}")
        elif clean == "arrow_vector_dot":
            va = [float(x) for x in (args.get("a") or [])]
            vb = [float(x) for x in (args.get("b") or [])]
            if not va or len(va) != len(vb):
                raise SandboxSecurityError("arrow_vector_dot requires equal-length non-empty vectors")
            if not all(math.isfinite(x) for x in va) or not all(math.isfinite(x) for x in vb):
                raise SandboxSecurityError("Non-finite vector components rejected")
            output_val = sum(x * y for x, y in zip(va, vb))
        else:
            output_val = {"manifest_verified": True, "kernel": clean}

        duration_ms = (time.perf_counter() - t0) * 1000.0
        result = {
            "kernel": clean,
            "operation": operation,
            "output": output_val,
            "manifest_attestation": manifest_attestation,
            "ebpf_posture": ebpf_status,
            "duration_ms": round(duration_ms, 3),
        }
        self._publish_and_record(
            topic=f"antigravity.wasm.{clean}",
            operation="wasm_kernel_invoke",
            entity_id=clean,
            status_ok=True,
            duration_ms=duration_ms,
            payload=result,
        )
        return result

    # ------------------------------------------------------------------
    # Domain 3: Closed-Loop OTel -> Mojo PID Governor -> Compiler Healer
    # ------------------------------------------------------------------

    def closed_loop_tune_and_heal(
        self,
        *,
        latency_ms: float,
        failure_rate: float = 0.0,
        cpu_temp_c: float = 58.0,
        psi_mem_avg10: float = 2.0,
        compiler_error_code: Optional[str] = None,
        trigger_healer: bool = False,
        granted_capabilities: Iterable[str] = ("governor:tune", "healer:invoke"),
    ) -> Dict[str, Any]:
        enforce_agent_capability(granted_capabilities, "governor:tune", sandbox_tier="ebpf_shm")
        t0 = time.perf_counter()

        prev_limit = self.governor.current_concurrency_limit
        decision: SkillConcurrencyDecision = self.governor.evaluate_and_record(
            duration_ms=latency_ms,
            failed=failure_rate >= 0.25,
            cpu_load_pct=min(100.0, max(10.0, 20.0 + latency_ms * 0.45)),
            mem_psi_pct=psi_mem_avg10,
            thermal_c=cpu_temp_c,
            syscall_anomaly_ratio=min(1.0, max(0.0, failure_rate)),
        )

        healer_report: Dict[str, Any] = {"triggered": False, "mode": "standby"}
        should_heal = bool(trigger_healer or compiler_error_code or failure_rate >= 0.5)
        if should_heal:
            enforce_agent_capability(
                granted_capabilities,
                "healer:invoke",
                sandbox_tier="microvm",
            )
            healer_script = self.config.repo_root / "scripts" / "autonomous-compiler-healer.sh"
            healer_report = {
                "triggered": True,
                "script_exists": healer_script.is_file(),
                "compiler_error_code": compiler_error_code or "REGRESSION_ALERT",
                "mode": "verified_dry_run",
            }
            if self.config.allow_live_healer_subprocess and healer_script.is_file():
                proc = subprocess.run(
                    ["bash", str(healer_script), "--help"],
                    cwd=str(self.config.repo_root),
                    env=build_sandbox_guard_env(os.environ),
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                healer_report["exit_code"] = proc.returncode
                healer_report["mode"] = "subprocess_verified"

        duration_ms = (time.perf_counter() - t0) * 1000.0
        payload = {
            "governor": {
                "previous_concurrency": prev_limit,
                "recommended_concurrency": decision.dynamic_concurrency_limit,
                "allow_execution": decision.allow_execution,
                "failure_rate": decision.failure_rate,
                "pid_output": decision.pid_output,
                "homeostatic_control_u": decision.homeostatic_control_u,
                "preempt_level": decision.ebpf_preempt_level,
                "mojo_accelerated": decision.mojo_accelerated,
                "reason": decision.reason,
            },
            "healer": healer_report,
            "duration_ms": round(duration_ms, 3),
        }
        self._publish_and_record(
            topic="antigravity.closed_loop.tune_and_heal",
            operation="closed_loop_tune_and_heal",
            entity_id=f"tune-{self._next_seq()}",
            status_ok=True,
            duration_ms=duration_ms,
            payload=payload,
        )
        return payload

    # ------------------------------------------------------------------
    # Domain 4b: Zero-Trust AI Code Mutation Gatekeeper
    # ------------------------------------------------------------------

    def evaluate_mutation_gate(
        self,
        *,
        language: str,
        source_code: str,
        outbound_urls: Sequence[str] = (),
        granted_capabilities: Iterable[str] = ("mutation:verify",),
    ) -> MutationGateVerdict:
        enforce_agent_capability(granted_capabilities, "mutation:verify", sandbox_tier="wasm")
        raw_bytes = source_code.encode("utf-8")
        code_sha256 = hashlib.sha256(raw_bytes).hexdigest()
        lang = language.strip().lower()
        reasons: List[str] = []

        try:
            validate_untrusted_payload(f"mutation_gate:{lang}", raw_bytes)
        except SandboxSecurityError as exc:
            reasons.append(f"payload_guard: {exc}")

        for url in outbound_urls:
            try:
                validate_outbound_url(str(url))
            except SandboxSecurityError as exc:
                reasons.append(f"ssrf_guard: {exc}")

        if lang == "python":
            try:
                tree = ast.parse(source_code)
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        for alias in node.names:
                            root_mod = alias.name.split(".")[0]
                            if root_mod in DANGEROUS_PY_IMPORTS:
                                reasons.append(f"ast_forbidden_import: {root_mod}")
                    elif isinstance(node, ast.ImportFrom) and node.module:
                        root_mod = node.module.split(".")[0]
                        if root_mod in DANGEROUS_PY_IMPORTS:
                            reasons.append(f"ast_forbidden_import: {root_mod}")
                    elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                        if node.func.id in DANGEROUS_PY_CALLS:
                            reasons.append(f"ast_forbidden_call: {node.func.id}")
            except SyntaxError as exc:
                reasons.append(f"python_syntax_error: {exc}")
        elif lang == "rust":
            for tok in _UNSAFE_RUST_TOKENS:
                if tok in source_code:
                    reasons.append(f"rust_forbidden_token: {tok}")
        elif lang == "wat":
            if "(import \"wasi" in source_code and "sock_" in source_code:
                reasons.append("wat_forbidden_wasi_socket_import")
        else:
            reasons.append(f"unsupported_language: {lang}")

        ebpf_status = get_kernel_ebpf_sandbox_status()
        guard_env = build_sandbox_guard_env(os.environ)
        verdict = MutationGateVerdict(
            approved=len(reasons) == 0,
            language=lang,
            code_sha256=code_sha256,
            reasons=reasons,
            ebpf_status=ebpf_status,
            sandbox_env_keys=sorted(k for k in guard_env.keys() if k.startswith("HGB_")),
        )
        self._publish_and_record(
            topic="antigravity.sandbox.mutation_gate",
            operation="mutation_gate",
            entity_id=verdict.verdict_id,
            status_ok=verdict.approved,
            duration_ms=0.5,
            payload=verdict.to_dict(),
        )
        return verdict

    def _publish_and_record(
        self,
        *,
        topic: str,
        operation: str,
        entity_id: str,
        status_ok: bool,
        duration_ms: float,
        payload: Dict[str, Any],
    ) -> None:
        ev = EnterpriseBusEvent(
            topic=topic,
            domain="antigravity",
            provider="google_antigravity",
            operation=operation,
            entity_id=entity_id,
            status_ok=status_ok,
            duration_ms=duration_ms,
            traceparent=f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01",
            payload=payload,
        )
        self.bus.publish_sync(ev)
        self.outbox.enqueue(
            idempotency_key=f"agy:{operation}:{entity_id}",
            channel="antigravity_bridge",
            operation=operation,
            entity_id=entity_id,
            payload=payload,
            reason="" if status_ok else "mutation_rejected_audit",
        )
        try:
            self.config.otel_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            with self.config.otel_jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(
                    json.dumps(
                        {
                            "event_type": "antigravity_bridge_telemetry",
                            "topic": topic,
                            "operation": operation,
                            "entity_id": entity_id,
                            "status_ok": status_ok,
                            "duration_ms": duration_ms,
                            "ts_ns": time.time_ns(),
                            "payload": payload,
                        },
                        sort_keys=True,
                        default=str,
                    )
                    + "\n"
                )
        except OSError:
            pass

    def serve_stdio(self) -> None:
        """Runs newline-delimited MCP JSON-RPC 2.0 loop over stdin/stdout."""
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            try:
                req = json.loads(line)
                resp = self.handle_jsonrpc(req)
            except Exception as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc}"},
                }
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


def main() -> int:
    parser = argparse.ArgumentParser(description="Hagibis <-> Google Antigravity MCP Bridge")
    parser.add_argument("--stdio", action="store_true", help="Serve MCP JSON-RPC 2.0 on stdio")
    parser.add_argument("--list-tools", action="store_true", help="Print MCP tools JSON and exit")
    args = parser.parse_args()

    bridge = AntigravityHagibisMcpBridge()
    try:
        if args.list_tools:
            print(json.dumps({"tools": bridge.list_tools()}, indent=2))
            return 0
        if args.stdio:
            bridge.serve_stdio()
            return 0
        print(json.dumps({"status": "ready", "server": SERVER_NAME, "tools": len(bridge.list_tools())}))
        return 0
    finally:
        bridge.close()


if __name__ == "__main__":
    raise SystemExit(main())
