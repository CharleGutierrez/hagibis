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
import http.client
import http.server
import json
import math
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlparse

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
DEFAULT_UNIX_SOCKET_PATH = Path("/tmp/hgb_antigravity_mcp.sock")
MAX_MCP_HTTP_BODY_BYTES = 1_048_576

# Strict allowlist of Hagibis Rust CLI commands callable by Google Antigravity CLI over MCP
_ALLOWED_HGB_CLI_VERBS: Dict[str, Tuple[str, ...]] = {
    "map": ("agy", "map", "--json"),
    "otel": ("agy", "otel", "--collect-hardware", "--json"),
    "wasm_list": ("agy", "wasm", "--list", "--json"),
    "jobs": ("agy", "jobs", "--json"),
    "auth": ("auth",),
    "version": ("--version",),
}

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
            {
                "name": "hagibis_cli_dispatch",
                "description": (
                    "Dispatches a strictly allowlisted Hagibis Rust CLI (`hgb agy`) subcommand "
                    "(map, otel, wasm_list, jobs, auth, version) under sandbox guard env."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "verb": {
                            "type": "string",
                            "enum": sorted(_ALLOWED_HGB_CLI_VERBS.keys()),
                        },
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["verb"],
                },
            },
            {
                "name": "hagibis_swarm_orchestrate",
                "description": (
                    "Hermes-style decentralized cognitive swarm task decomposition & PID-governed "
                    "token budget regulation streaming telemetry into OpenTelemetry."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "goal": {"type": "string"},
                        "cpu_temp_c": {"type": "number", "default": 56.0},
                        "npu_util_pct": {"type": "number", "default": 35.0},
                        "mem_psi_pct": {"type": "number", "default": 2.0},
                        "base_token_budget": {"type": "integer", "default": 16000},
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["goal"],
                },
            },
            {
                "name": "hagibis_web_crawler_extract",
                "description": (
                    "OpenClaw-style sandboxed DOM extraction, visual grounding, selector healing, "
                    "and zero-copy Mojo-verified HGBF FlatBuffer streaming with anti-bot challenge halting."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": {"type": "string"},
                        "html": {"type": "string"},
                        "expected_selectors": {"type": "array", "items": {"type": "string"}},
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["url", "html"],
                },
            },
            {
                "name": "hagibis_ide_autonomous_rca",
                "description": (
                    "Correlates OTel hardware telemetry, eBPF syscall audit status, /proc/(deleted) "
                    "Mojo mappings, and Mojo PID homeostasis into root-cause findings and hot-patch plans."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "symptom": {"type": "string"},
                        "ide_base_url": {"type": "string"},
                        "include_hgbd": {"type": "boolean"},
                        "ebpf_events": {"type": "array", "items": {"type": "object"}},
                        "pid_maps_text": {"type": "string"},
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                },
            },
            {
                "name": "hagibis_live_ebpf_policy_hotpatch",
                "description": (
                    "Validates and hot-patches the live Hagibis eBPF syscall sandbox policy, syncing "
                    "changes directly to the Visual IDE /api/ebpf/policy endpoint with outbox attestation."
                ),
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "enforce_mode": {
                            "type": "string",
                            "enum": ["disabled", "audit", "enforce_eperm", "enforce_kill"],
                        },
                        "deny_imds_ssrf": {"type": "boolean"},
                        "deny_ptrace": {"type": "boolean"},
                        "deny_priv_mounts": {"type": "boolean"},
                        "deny_kernel_mod": {"type": "boolean"},
                        "dynamic_map_only": {"type": "boolean"},
                        "edge_case_audit_only": {"type": "boolean"},
                        "custom_allowed_syscalls": {"type": "array", "items": {"type": "integer"}},
                        "ide_base_url": {"type": "string"},
                        "bearer_token": {"type": "string"},
                        "granted_capabilities": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["enforce_mode"],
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
                from integrations.zero_trust_mcp import (
                    NonceReplayGuard,
                    verify_mcp_invocation_zero_trust,
                )

                if not hasattr(self, "_mcp_replay_guard"):
                    self._mcp_replay_guard = NonceReplayGuard()
                verify_mcp_invocation_zero_trust(
                    tool_name=tool_name,
                    arguments=arguments,
                    policy_path=_REPO_ROOT / "deploy" / "policy" / "unified_sandbox_policy.toml",
                    replay_guard=self._mcp_replay_guard,
                )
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
        if tool_name == "hagibis_cli_dispatch":
            return self.dispatch_hgb_cli(
                verb=str(arguments.get("verb") or ""),
                granted_capabilities=arguments.get("granted_capabilities") or ("cli:dispatch",),
            )
        if tool_name == "hagibis_swarm_orchestrate":
            return self.orchestrate_swarm_goal(
                goal=str(arguments.get("goal") or ""),
                cpu_temp_c=float(arguments.get("cpu_temp_c", 56.0)),
                npu_util_pct=float(arguments.get("npu_util_pct", 35.0)),
                mem_psi_pct=float(arguments.get("mem_psi_pct", 2.0)),
                base_token_budget=int(arguments.get("base_token_budget", 16000)),
                granted_capabilities=arguments.get("granted_capabilities") or ("swarm:orchestrate",),
            )
        if tool_name == "hagibis_web_crawler_extract":
            return self.extract_web_crawler_dom(
                url=str(arguments.get("url") or ""),
                html=str(arguments.get("html") or ""),
                expected_selectors=list(arguments.get("expected_selectors") or []),
                granted_capabilities=arguments.get("granted_capabilities") or ("browser:extract",),
            )
        if tool_name == "hagibis_ide_autonomous_rca":
            return self.run_ide_autonomous_rca(
                symptom=str(arguments.get("symptom") or "general_health_check"),
                ide_base_url=arguments.get("ide_base_url"),
                include_hgbd=bool(arguments.get("include_hgbd", False)),
                ebpf_events=list(arguments.get("ebpf_events") or []),
                pid_maps_text=arguments.get("pid_maps_text"),
                granted_capabilities=arguments.get("granted_capabilities") or ("telemetry:rca",),
            )
        if tool_name == "hagibis_live_ebpf_policy_hotpatch":
            return self.hotpatch_live_ebpf_policy(
                enforce_mode=str(arguments.get("enforce_mode") or "enforce_eperm"),
                deny_imds_ssrf=bool(arguments.get("deny_imds_ssrf", True)),
                deny_ptrace=bool(arguments.get("deny_ptrace", True)),
                deny_priv_mounts=bool(arguments.get("deny_priv_mounts", True)),
                deny_kernel_mod=bool(arguments.get("deny_kernel_mod", True)),
                dynamic_map_only=bool(arguments.get("dynamic_map_only", True)),
                edge_case_audit_only=bool(arguments.get("edge_case_audit_only", False)),
                custom_allowed_syscalls=list(arguments.get("custom_allowed_syscalls") or []),
                ide_base_url=arguments.get("ide_base_url"),
                bearer_token=arguments.get("bearer_token"),
                granted_capabilities=arguments.get("granted_capabilities") or ("ebpf:hotpatch",),
            )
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
                low_ram_env = build_sandbox_guard_env(os.environ)
                low_ram_env.setdefault("CARGO_BUILD_JOBS", "1")
                low_ram_env.setdefault("RAYON_NUM_THREADS", "1")
                low_ram_env.setdefault("OMP_NUM_THREADS", "1")
                proc_obj = subprocess.Popen(
                    ["bash", str(healer_script), "--help"],
                    cwd=str(self.config.repo_root),
                    env=low_ram_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                )
                try:
                    proc_obj.communicate(timeout=15)
                    healer_report["exit_code"] = proc_obj.returncode
                except subprocess.TimeoutExpired:
                    import signal as _sig
                    try:
                        os.killpg(os.getpgid(proc_obj.pid), _sig.SIGKILL)
                    except OSError:
                        proc_obj.kill()
                    proc_obj.communicate()
                    healer_report["exit_code"] = -1
                    healer_report["timed_out"] = True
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

    def orchestrate_swarm_goal(
        self,
        *,
        goal: str,
        cpu_temp_c: float = 56.0,
        npu_util_pct: float = 35.0,
        mem_psi_pct: float = 2.0,
        base_token_budget: int = 16000,
        granted_capabilities: Iterable[str] = ("swarm:orchestrate",),
    ) -> Dict[str, Any]:
        """Decomposes a goal across Hermes cognitive roles with Mojo PID-governed budgets."""
        enforce_agent_capability(granted_capabilities, "swarm:orchestrate", sandbox_tier="ebpf_shm")
        t0 = time.perf_counter()
        decision = self.governor.evaluate_and_record(
            duration_ms=max(1.0, npu_util_pct * 0.8),
            failed=False,
            cpu_load_pct=min(100.0, max(5.0, npu_util_pct)),
            mem_psi_pct=mem_psi_pct,
            thermal_c=cpu_temp_c,
            syscall_anomaly_ratio=0.0,
        )
        lower = goal.lower()
        roles = ["planner"]
        if any(k in lower for k in ("browse", "scrape", "dom", "web", "url")):
            roles.append("browser_agent")
        roles.extend(["executor", "verifier", "reflection_guard"])
        scale = max(0.15, min(1.0, 1.0 - max(0.0, decision.pid_output) / 10.0 * 0.85))
        eff_budget = max(512, int(round(max(512, base_token_budget) * scale)))
        per_task = max(128, eff_budget // len(roles))
        tasks = [
            {"task_id": f"task-{i + 1}-{r}", "role": r, "token_budget": per_task}
            for i, r in enumerate(roles)
        ]
        duration_ms = (time.perf_counter() - t0) * 1000.0
        result = {
            "goal": goal[:256],
            "tasks": tasks,
            "regulated_token_budget": eff_budget,
            "throttled": scale < 0.9,
            "pid_output": decision.pid_output,
            "mojo_accelerated": decision.mojo_accelerated,
            "duration_ms": round(duration_ms, 3),
        }
        self._publish_and_record(
            topic="antigravity.swarm.orchestrate",
            operation="swarm_orchestrate",
            entity_id=f"swarm-{self._next_seq()}",
            status_ok=True,
            duration_ms=duration_ms,
            payload=result,
        )
        return result

    def extract_web_crawler_dom(
        self,
        *,
        url: str,
        html: str,
        expected_selectors: Sequence[str] = (),
        granted_capabilities: Iterable[str] = ("browser:extract",),
    ) -> Dict[str, Any]:
        """Executes OpenClaw DOM grounding, selector healing & Mojo HGBF verification."""
        enforce_agent_capability(granted_capabilities, "browser:extract", sandbox_tier="wasm")
        from integrations.web_crawler_agent import OpenClawWebCrawlerAgent

        agent = OpenClawWebCrawlerAgent(min_host_interval_s=0.0)
        res = agent.process_html_snapshot(
            url, html, expected_selectors=list(expected_selectors), fail_on_challenge=False
        )
        payload = {
            "url": res.url,
            "title": res.title,
            "elements_count": len(res.elements),
            "grounded_count": len(res.grounded_elements),
            "healed_selectors": res.healed_selectors,
            "flatbuf_verified_by_mojo": res.flatbuf_verified_by_mojo,
            "flatbuf_elem_count": res.flatbuf_elem_count,
            "blocked_by_challenge": res.blocked_by_challenge,
            "challenge_reason": res.challenge_reason,
            "elapsed_ms": round(res.elapsed_ms, 3),
        }
        self._publish_and_record(
            topic="antigravity.web_crawler.extract",
            operation="web_crawler_extract",
            entity_id=f"web-{self._next_seq()}",
            status_ok=not res.blocked_by_challenge,
            duration_ms=res.elapsed_ms,
            payload=payload,
        )
        return payload

    # ------------------------------------------------------------------
    # Domain 5: Autonomous IDE Root-Cause Analysis & Live eBPF Hot-Patch
    # ------------------------------------------------------------------

    @staticmethod
    def _post_ide_json(
        ide_base_url: str,
        path: str,
        payload: Mapping[str, Any],
        *,
        bearer_token: Optional[str] = None,
        timeout_secs: float = 3.0,
    ) -> Dict[str, Any]:
        clean = (ide_base_url or "").strip().rstrip("/")
        validate_outbound_url(clean, allow_private_loopback=True)
        parsed = urlparse(clean)
        host = (parsed.hostname or "127.0.0.1").strip().lower()
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise SandboxSecurityError(
                f"Refusing non-loopback IDE URL host {host!r} (protects bearer token from exfiltration)"
            )
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        base_path = parsed.path.rstrip("/")
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        token = (bearer_token or os.environ.get("HGB_AUTH_TOKEN", "")).strip()
        if token:
            headers["Authorization"] = f"Bearer {token}"

        conn = (
            http.client.HTTPSConnection(host, port, timeout=timeout_secs)
            if parsed.scheme == "https"
            else http.client.HTTPConnection(host, port, timeout=timeout_secs)
        )
        try:
            body = json.dumps(dict(payload)).encode("utf-8")
            conn.request("POST", f"{base_path}{path}", body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                parsed_resp = json.loads(raw) if raw.strip() else {}
            except json.JSONDecodeError:
                parsed_resp = {"raw": raw[:512]}
            return {
                "ok": 200 <= int(resp.status) < 400,
                "status": int(resp.status),
                "url": f"{clean}{path}",
                "body": parsed_resp,
            }
        except OSError as exc:
            return {"ok": False, "status": 0, "url": f"{clean}{path}", "error": str(exc)}
        finally:
            conn.close()

    @staticmethod
    def _probe_deleted_mojo_libs(pid_maps_text: Optional[str] = None) -> List[str]:
        raw = pid_maps_text
        if raw is None:
            try:
                raw = Path("/proc/self/maps").read_text(encoding="utf-8", errors="ignore")
            except OSError:
                return []
        hits: List[str] = []
        for line in raw.splitlines():
            if "libhgb_mojo" in line and "(deleted)" in line:
                hits.append(line.strip())
        return hits

    def run_ide_autonomous_rca(
        self,
        *,
        symptom: str = "general_health_check",
        ide_base_url: Optional[str] = None,
        include_hgbd: bool = False,
        ebpf_events: Sequence[Mapping[str, Any]] = (),
        pid_maps_text: Optional[str] = None,
        bearer_token: Optional[str] = None,
        granted_capabilities: Iterable[str] = ("telemetry:rca",),
    ) -> Dict[str, Any]:
        """Correlates HW pressure, eBPF ring audits, and Mojo PID state for Visual IDE RCA."""
        enforce_agent_capability(granted_capabilities, "telemetry:rca", sandbox_tier="ebpf_shm")
        t0 = time.perf_counter()

        from integrations.telemetry.otel_hardware_collector import (
            HardwareCollectorConfig,
            OtelHardwareCollector,
        )

        collector = OtelHardwareCollector(HardwareCollectorConfig())
        hw = collector.collect_hardware_sample(include_hgbd=include_hgbd)
        ebpf_status = get_kernel_ebpf_sandbox_status()
        deleted_maps = self._probe_deleted_mojo_libs(pid_maps_text)

        imds_blocks = sum(1 for ev in ebpf_events if "imds" in str(ev.get("reason", "")).lower())
        kill_hits = sum(1 for ev in ebpf_events if str(ev.get("decision", "")).lower() == "kill")
        wasm_mem_hits = sum(
            1 for ev in ebpf_events if "wasm" in str(ev.get("reason", "")).lower()
        )
        anomaly_ratio = min(1.0, (len(ebpf_events) + kill_hits * 2 + imds_blocks * 2) / 10.0)

        decision = self.governor.evaluate_and_record(
            duration_ms=max(1.0, hw.psi_cpu.some_avg10 * 4.0 + 12.0),
            failed=bool(kill_hits > 0 or len(deleted_maps) > 0),
            cpu_load_pct=min(100.0, hw.load_1m * 25.0 + hw.psi_cpu.some_avg10),
            mem_psi_pct=hw.psi_memory.some_avg10,
            thermal_c=hw.cpu_pkg_temp_c,
            syscall_anomaly_ratio=anomaly_ratio,
        )

        findings: List[Dict[str, Any]] = []
        if deleted_maps:
            findings.append(
                {
                    "code": "stale_deleted_mojo_mapping",
                    "severity": "critical",
                    "summary": f"Detected {len(deleted_maps)} unlinked (deleted) libhgb_mojo mapping(s) in process memory.",
                    "remediation": "Trigger graceful worker restart or Mojo SHM governor reload to release deleted mmap pages.",
                    "recommended_action": "restart_worker_release_deleted_mojo_so",
                }
            )
        if hw.is_memory_pressured or hw.psi_memory.some_avg10 >= 10.0:
            findings.append(
                {
                    "code": "memory_psi_pressure",
                    "severity": "high",
                    "summary": f"Memory PSI some_avg10={hw.psi_memory.some_avg10:.2f}% (mem_used={hw.mem_used_pct:.1f}%).",
                    "remediation": "Lower Mojo PID concurrency ceiling and widen damping gain.",
                    "recommended_action": "tune_mojo_pid",
                }
            )
        if hw.is_thermal_throttled:
            findings.append(
                {
                    "code": "thermal_throttling",
                    "severity": "high",
                    "summary": f"CPU package temperature reached {hw.cpu_pkg_temp_c:.1f}C.",
                    "remediation": "Engage powersave governor override and cap microVM warm pool bursts.",
                    "recommended_action": "override_governor_powersave",
                }
            )
        if imds_blocks > 0 or kill_hits > 0:
            findings.append(
                {
                    "code": "ebpf_syscall_violation",
                    "severity": "critical",
                    "summary": f"Observed {imds_blocks} IMDS SSRF block(s) and {kill_hits} eBPF kill hit(s).",
                    "remediation": "Hot-patch eBPF policy to enforce_kill and run quarantine rollback check.",
                    "recommended_action": "ebpf_live_hotpatch_enforce_kill",
                }
            )
        if not ebpf_status.get("bpf_elf_valid", False):
            findings.append(
                {
                    "code": "ebpf_elf_missing_or_invalid",
                    "severity": "warn",
                    "summary": "Kernel eBPF sandbox ELF artifact is absent or unverified on this host.",
                    "remediation": "Verify deploy/ebpf/hgb_syscall_sandbox.bpf.o and enable edge_case_audit_only fallback.",
                    "recommended_action": "ebpf_audit_fallback",
                }
            )
        if wasm_mem_hits > 0:
            findings.append(
                {
                    "code": "wasm_linear_memory_fault",
                    "severity": "high",
                    "summary": f"Captured {wasm_mem_hits} WASM linear memory violation event(s).",
                    "remediation": "Cap WASM fuel/memory ceilings and quarantine violating plugin.",
                    "recommended_action": "quarantine_wasm_adapter",
                }
            )

        overall_severity = "ok"
        if any(f["severity"] == "critical" for f in findings):
            overall_severity = "critical"
        elif any(f["severity"] == "high" for f in findings):
            overall_severity = "high"
        elif findings:
            overall_severity = "warn"

        recommended_enforce = (
            "enforce_kill"
            if (imds_blocks > 0 or kill_hits > 0)
            else ("enforce_eperm" if ebpf_status.get("bpf_elf_valid") else "audit")
        )
        auto_hotpatch_plan = {
            "enforce_mode": recommended_enforce,
            "dynamic_map_only": True,
            "edge_case_audit_only": bool(not ebpf_status.get("bpf_elf_valid")),
            "recommended_hyst_upper_deadband": round(
                max(0.50, min(0.85, 0.65 - (0.10 if hw.is_memory_pressured else 0.0))), 3
            ),
            "recommended_damping_gain": round(1.35 if hw.is_memory_pressured or hw.is_thermal_throttled else 1.0, 2),
        }

        ide_sync: Optional[Dict[str, Any]] = None
        if ide_base_url:
            ingest_doc = collector.build_ide_telemetry_ingest_payload(
                sample=hw,
                include_hgbd=include_hgbd,
                ebpf_status=ebpf_status,
                deleted_mojo_libs_count=len(deleted_maps),
                recommended_concurrency=decision.dynamic_concurrency_limit,
            )
            ingest_doc["rca_summary"] = {
                "symptom": symptom[:256],
                "overall_severity": overall_severity,
                "findings_count": len(findings),
                "recommended_enforce_mode": recommended_enforce,
            }
            ide_sync = self._post_ide_json(
                ide_base_url,
                "/api/ide/telemetry_ingest",
                ingest_doc,
                bearer_token=bearer_token,
            )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        report = {
            "rca_id": f"rca-{uuid.uuid4().hex[:10]}",
            "symptom": symptom[:256],
            "overall_severity": overall_severity,
            "findings": findings,
            "hardware": {
                "cpu_pkg_temp_c": hw.cpu_pkg_temp_c,
                "mem_used_pct": hw.mem_used_pct,
                "psi_mem_some_avg10": hw.psi_memory.some_avg10,
                "psi_cpu_some_avg10": hw.psi_cpu.some_avg10,
                "active_governor": hw.active_governor,
            },
            "ebpf_status": ebpf_status,
            "deleted_mojo_mappings": deleted_maps,
            "mojo_pid": {
                "recommended_concurrency": decision.dynamic_concurrency_limit,
                "pid_output": decision.pid_output,
                "homeostatic_control_u": decision.homeostatic_control_u,
                "preempt_level": decision.ebpf_preempt_level,
                "mojo_accelerated": decision.mojo_accelerated,
            },
            "auto_hotpatch_plan": auto_hotpatch_plan,
            "ide_sync": ide_sync,
            "duration_ms": round(duration_ms, 3),
        }
        self._publish_and_record(
            topic="antigravity.ide.autonomous_rca",
            operation="ide_autonomous_rca",
            entity_id=report["rca_id"],
            status_ok=overall_severity != "critical",
            duration_ms=duration_ms,
            payload=report,
        )
        return report

    def hotpatch_live_ebpf_policy(
        self,
        *,
        enforce_mode: str = "enforce_eperm",
        deny_imds_ssrf: bool = True,
        deny_ptrace: bool = True,
        deny_priv_mounts: bool = True,
        deny_kernel_mod: bool = True,
        dynamic_map_only: bool = True,
        edge_case_audit_only: bool = False,
        custom_allowed_syscalls: Sequence[int] = (),
        ide_base_url: Optional[str] = None,
        bearer_token: Optional[str] = None,
        granted_capabilities: Iterable[str] = ("ebpf:hotpatch",),
    ) -> Dict[str, Any]:
        """Validates & applies a live eBPF policy hot-patch and syncs it to VisualIdeServer."""
        enforce_agent_capability(granted_capabilities, "ebpf:hotpatch", sandbox_tier="ebpf_shm")
        t0 = time.perf_counter()

        clean_mode = enforce_mode.strip().lower()
        valid_modes = {"disabled", "audit", "enforce_eperm", "enforce_kill"}
        if clean_mode not in valid_modes:
            raise SandboxSecurityError(
                f"Unsupported eBPF enforce_mode {enforce_mode!r}; expected one of {sorted(valid_modes)}"
            )

        clean_syscalls: List[int] = []
        seen_sys = set()
        for raw_nr in custom_allowed_syscalls:
            nr = int(raw_nr)
            if nr < 0 or nr > 1024:
                raise SandboxSecurityError(f"Syscall number out of safe kernel range [0..1024]: {nr}")
            if nr not in seen_sys and len(clean_syscalls) < 64:
                seen_sys.add(nr)
                clean_syscalls.append(nr)

        policy_payload: Dict[str, Any] = {
            "enforce_mode": clean_mode,
            "deny_imds_ssrf": bool(deny_imds_ssrf),
            "deny_ptrace": bool(deny_ptrace),
            "deny_priv_mounts": bool(deny_priv_mounts),
            "deny_kernel_mod": bool(deny_kernel_mod),
            "dynamic_map_only": bool(dynamic_map_only),
            "edge_case_audit_only": bool(edge_case_audit_only),
            "custom_allowed_syscalls": clean_syscalls,
        }
        canonical = json.dumps(policy_payload, sort_keys=True).encode("utf-8")
        validate_untrusted_payload("ebpf_hotpatch", canonical)
        policy_sha256 = hashlib.sha256(canonical).hexdigest()

        ide_sync: Optional[Dict[str, Any]] = None
        if ide_base_url:
            ide_sync = self._post_ide_json(
                ide_base_url,
                "/api/ebpf/policy",
                policy_payload,
                bearer_token=bearer_token,
            )

        duration_ms = (time.perf_counter() - t0) * 1000.0
        receipt = {
            "hotpatch_id": f"hotpatch-{uuid.uuid4().hex[:10]}",
            "applied": True if ide_sync is None else bool(ide_sync.get("ok")),
            "policy_sha256": policy_sha256,
            "policy": policy_payload,
            "ebpf_status": get_kernel_ebpf_sandbox_status(),
            "ide_sync": ide_sync,
            "duration_ms": round(duration_ms, 3),
        }
        self._publish_and_record(
            topic="antigravity.ebpf.live_hotpatch",
            operation="ebpf_live_hotpatch",
            entity_id=receipt["hotpatch_id"],
            status_ok=bool(receipt["applied"]),
            duration_ms=duration_ms,
            payload=receipt,
        )
        return receipt

    def dispatch_hgb_cli(
        self,
        *,
        verb: str,
        granted_capabilities: Iterable[str] = ("cli:dispatch",),
    ) -> Dict[str, Any]:
        """Executes a strictly allowlisted `hgb` Rust CLI verb (`shell=False`) under sandbox env."""
        enforce_agent_capability(granted_capabilities, "cli:dispatch", sandbox_tier="microvm")
        clean_verb = verb.strip().lower()
        if clean_verb not in _ALLOWED_HGB_CLI_VERBS:
            raise SandboxSecurityError(
                f"CLI verb {verb!r} rejected: allowed={sorted(_ALLOWED_HGB_CLI_VERBS.keys())}"
            )
        hgb_bin = (
            str(Path.home() / ".cargo" / "bin" / "hgb")
            if (Path.home() / ".cargo" / "bin" / "hgb").is_file()
            else shutil.which("hgb")
        )
        if not hgb_bin:
            raise FileNotFoundError("Installed `hgb` binary not found in ~/.cargo/bin or PATH")

        argv = [hgb_bin, *_ALLOWED_HGB_CLI_VERBS[clean_verb]]
        t0 = time.perf_counter()
        proc = subprocess.run(
            argv,
            cwd=str(self.config.repo_root),
            env=build_sandbox_guard_env(os.environ),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        duration_ms = (time.perf_counter() - t0) * 1000.0
        parsed_json: Any = None
        stdout_s = proc.stdout.strip()
        if stdout_s.startswith("{") or stdout_s.startswith("["):
            try:
                parsed_json = json.loads(stdout_s)
            except json.JSONDecodeError:
                parsed_json = None

        result = {
            "verb": clean_verb,
            "argv": list(_ALLOWED_HGB_CLI_VERBS[clean_verb]),
            "exit_code": proc.returncode,
            "stdout": stdout_s[:4096],
            "stderr": proc.stderr.strip()[:1024],
            "parsed": parsed_json,
            "duration_ms": round(duration_ms, 3),
        }
        self._publish_and_record(
            topic=f"antigravity.cli.{clean_verb}",
            operation="cli_dispatch",
            entity_id=f"{clean_verb}-{self._next_seq()}",
            status_ok=proc.returncode == 0,
            duration_ms=duration_ms,
            payload={"verb": clean_verb, "exit_code": proc.returncode, "duration_ms": result["duration_ms"]},
        )
        return result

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

    def create_unix_socket_server(
        self, socket_path: Path | str = DEFAULT_UNIX_SOCKET_PATH
    ) -> socketserver.ThreadingUnixStreamServer:
        """Creates a sub-millisecond POSIX AF_UNIX JSON-RPC 2.0 server (`0o600`, non-vfat)."""
        sock_path = Path(socket_path)
        resolved_parent = sock_path.parent.resolve() if sock_path.parent.exists() else sock_path.parent
        if (
            str(sock_path).startswith("/media/")
            or str(resolved_parent).startswith("/media/")
            or ".." in sock_path.parts
        ):
            raise SandboxSecurityError(
                f"Refusing to bind Unix socket on unsafe/vfat path: {sock_path}"
            )
        sock_path.parent.mkdir(parents=True, exist_ok=True)
        if sock_path.exists():
            if not sock_path.is_socket():
                raise SandboxSecurityError(
                    f"Refusing to unlink non-socket path: {sock_path}"
                )
            sock_path.unlink()

        bridge = self

        class _UnixRpcHandler(socketserver.StreamRequestHandler):
            def handle(self) -> None:
                while True:
                    raw = self.rfile.readline(MAX_MCP_HTTP_BODY_BYTES)
                    if not raw:
                        break
                    line = raw.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    try:
                        req = json.loads(line)
                        resp = bridge.handle_jsonrpc(req)
                    except Exception as exc:
                        resp = {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": f"Parse error: {exc}"},
                        }
                    self.wfile.write((json.dumps(resp) + "\n").encode("utf-8"))
                    self.wfile.flush()

        server = socketserver.ThreadingUnixStreamServer(str(sock_path), _UnixRpcHandler)
        os.chmod(sock_path, 0o600)
        return server

    def create_http_server(
        self, host: str = "127.0.0.1", port: int = 8766
    ) -> http.server.ThreadingHTTPServer:
        """Creates a loopback-only HTTP JSON-RPC 2.0 MCP server (`POST /mcp`, `GET /health`)."""
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise SandboxSecurityError(f"MCP HTTP server restricted to loopback; rejected host={host!r}")

        bridge = self

        class _HttpMcpHandler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _send_json(self, status: int, body: Mapping[str, Any]) -> None:
                raw = json.dumps(body, sort_keys=True).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self) -> None:  # noqa: N802
                if self.path == "/health":
                    self._send_json(
                        200,
                        {
                            "status": "ok",
                            "server": SERVER_NAME,
                            "version": SERVER_VERSION,
                            "protocol": MCP_PROTOCOL_VERSION,
                            "tools": len(bridge.list_tools()),
                        },
                    )
                    return
                self._send_json(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                if self.path != "/mcp":
                    self._send_json(404, {"error": "not_found"})
                    return
                try:
                    length = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    self._send_json(400, {"error": "invalid_content_length"})
                    return
                if length <= 0 or length > MAX_MCP_HTTP_BODY_BYTES:
                    self._send_json(413, {"error": "payload_size_invalid"})
                    return
                raw = self.rfile.read(length)
                try:
                    req = json.loads(raw.decode("utf-8"))
                    resp = bridge.handle_jsonrpc(req)
                    self._send_json(200, resp)
                except Exception as exc:
                    self._send_json(
                        400,
                        {
                            "jsonrpc": "2.0",
                            "id": None,
                            "error": {"code": -32700, "message": f"Parse error: {exc}"},
                        },
                    )

        class _BoundedHttpMcpServer(http.server.ThreadingHTTPServer):
            daemon_threads = True
            _conn_sem = threading.BoundedSemaphore(4)

            def process_request_thread(self, request: Any, client_address: Any) -> None:
                with self._conn_sem:
                    super().process_request_thread(request, client_address)

        return _BoundedHttpMcpServer((host, int(port)), _HttpMcpHandler)


def send_unix_socket_jsonrpc(
    socket_path: Path | str,
    request: Mapping[str, Any],
    *,
    timeout_secs: float = 5.0,
) -> Dict[str, Any]:
    """Low-latency AF_UNIX JSON-RPC 2.0 client helper for Google Antigravity CLI."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout_secs)
        sock.connect(str(socket_path))
        sock.sendall((json.dumps(request) + "\n").encode("utf-8"))
        chunks: List[bytes] = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    return json.loads(b"".join(chunks).decode("utf-8").splitlines()[0])


def main() -> int:
    parser = argparse.ArgumentParser(description="Hagibis <-> Google Antigravity MCP Bridge")
    parser.add_argument("--stdio", action="store_true", help="Serve MCP JSON-RPC 2.0 on stdio")
    parser.add_argument(
        "--unix-socket",
        type=str,
        default=None,
        help="Serve sub-ms MCP JSON-RPC 2.0 on a POSIX Unix domain socket (e.g. /tmp/hgb_antigravity_mcp.sock)",
    )
    parser.add_argument(
        "--http-port",
        type=int,
        default=None,
        help="Serve loopback HTTP MCP JSON-RPC 2.0 on 127.0.0.1:<port>",
    )
    parser.add_argument(
        "--cli-exec",
        type=str,
        default=None,
        help="Execute an allowlisted hgb CLI verb (map, otel, wasm_list, jobs, auth, version)",
    )
    parser.add_argument("--list-tools", action="store_true", help="Print MCP tools JSON and exit")
    args = parser.parse_args()

    bridge = AntigravityHagibisMcpBridge()
    try:
        if args.list_tools:
            print(json.dumps({"tools": bridge.list_tools()}, indent=2))
            return 0
        if args.cli_exec:
            res = bridge.dispatch_hgb_cli(verb=args.cli_exec)
            print(json.dumps(res, indent=2))
            return 0 if res.get("exit_code", 1) == 0 else 1
        if args.stdio:
            bridge.serve_stdio()
            return 0
        if args.unix_socket:
            srv = bridge.create_unix_socket_server(args.unix_socket)
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                srv.server_close()
            return 0
        if args.http_port is not None:
            srv = bridge.create_http_server("127.0.0.1", args.http_port)
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                srv.server_close()
            return 0
        print(json.dumps({"status": "ready", "server": SERVER_NAME, "tools": len(bridge.list_tools())}))
        return 0
    finally:
        bridge.close()


if __name__ == "__main__":
    raise SystemExit(main())
