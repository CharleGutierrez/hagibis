#!/usr/bin/env python3
"""Dynamic JIT WebAssembly Tool Generator & eBPF-Shackled Sandbox Registrar.

Allows Hagibis AI agents to draft, statically audit, register, and materialize custom
WebAssembly plugins inside `plugins/wasm/` (`vfat`-safe: `.wat` + `.capabilities.json`,
no POSIX `+x` required) with strict least-privilege capability limits and explicit
`hgb_wasm_mem_regions` eBPF W^X memory-region binding metadata.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence

_REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_PLUGINS_WASM_DIR = _REPO_ROOT / "plugins" / "wasm"
_SAFE_TOOL_NAME_RE = re.compile(r"^[a-z][a-z0-9_-]{1,48}$")
_FORBIDDEN_WAT_IMPORTS = (
    "sock_",
    "proc_exit",
    "environ_",
    "path_open",
    "fd_write",
    "wasi_http",
)


class WasmJitSandboxError(RuntimeError):
    """Raised when a dynamically generated Wasm tool violates security or sandbox policies."""


@dataclass(frozen=True)
class JitWasmToolArtifact:
    tool_name: str
    wat_path: Path
    manifest_path: Path
    artifact_sha256: str
    fuel_limit: int
    max_memory_bytes: int
    ebpf_mem_region_policy: Dict[str, object]


def audit_wat_source(wat_source: str) -> List[str]:
    """Static zero-trust audit rejecting dangerous host imports and unbalanced WAT modules."""
    violations: List[str] = []
    stripped = wat_source.strip()
    non_comment = "\n".join(
        ln for ln in stripped.splitlines() if not ln.lstrip().startswith(";;")
    ).lstrip()
    if not non_comment.startswith("(module"):
        violations.append("WAT source must begin with '(module'")
    if stripped.count("(") != stripped.count(")"):
        violations.append("Unbalanced parentheses in WAT source")
    lower = stripped.lower()
    for bad in _FORBIDDEN_WAT_IMPORTS:
        if bad in lower:
            violations.append(f"Forbidden host/WASI capability reference in WAT: '{bad}'")
    if len(stripped.encode("utf-8")) > 262_144:
        violations.append("Generated WAT exceeds 256 KiB safety limit")
    return violations


def build_arithmetic_or_transform_wat(
    tool_name: str,
    op: str = "fma",
) -> str:
    """Synthesizes a pure, zero-import WebAssembly text module for safe sandbox execution."""
    if op == "fma":
        body = "(f32.add (f32.mul (local.get $a) (local.get $b)) (local.get $c))"
        params = "(param $a f32) (param $b f32) (param $c f32) (result f32)"
    elif op == "scale_clamp":
        body = (
            "(f32.min (local.get $hi) "
            "(f32.max (local.get $lo) (f32.mul (local.get $x) (local.get $scale))))"
        )
        params = "(param $x f32) (param $scale f32) (param $lo f32) (param $hi f32) (result f32)"
    else:
        raise WasmJitSandboxError(f"Unsupported safe WAT synthesis op: {op!r}")
    return (
        f";; Auto-generated Hagibis JIT Wasm tool: {tool_name}\n"
        f"(module\n"
        f'  (memory (export "memory") 1 4)\n'
        f'  (func (export "{tool_name}") {params}\n'
        f"    {body}\n"
        f"  )\n"
        f")\n"
    )


def register_jit_wasm_tool(
    tool_name: str,
    wat_source: str,
    *,
    plugins_dir: Path = DEFAULT_PLUGINS_WASM_DIR,
    fuel_limit: int = 250_000,
    max_memory_bytes: int = 1_048_576,
    allowed_network_hosts: Sequence[str] = (),
    description: str = "Dynamically synthesized eBPF-shackled Wasm plugin",
) -> JitWasmToolArtifact:
    """Validates and registers a dynamic Wasm tool + least-privilege capability manifest."""
    clean_name = tool_name.strip().lower()
    if not _SAFE_TOOL_NAME_RE.match(clean_name):
        raise WasmJitSandboxError(f"Invalid dynamic Wasm tool name: {tool_name!r}")
    if allowed_network_hosts:
        raise WasmJitSandboxError("Dynamic JIT Wasm tools default to zero-network egress")
    if fuel_limit <= 0 or fuel_limit > 2_000_000:
        raise WasmJitSandboxError(f"fuel_limit out of safe range [1, 2000000]: {fuel_limit}")
    if max_memory_bytes <= 0 or max_memory_bytes > 16 * 1024 * 1024:
        raise WasmJitSandboxError(f"max_memory_bytes out of safe range: {max_memory_bytes}")

    violations = audit_wat_source(wat_source)
    if violations:
        raise WasmJitSandboxError("WAT sandbox audit failed: " + "; ".join(violations))

    plugins_dir.mkdir(parents=True, exist_ok=True)
    wat_bytes = wat_source.encode("utf-8")
    digest = hashlib.sha256(wat_bytes).hexdigest()

    wat_path = plugins_dir / f"{clean_name}.wat"
    manifest_path = plugins_dir / f"{clean_name}.capabilities.json"
    ebpf_policy = {
        "bpf_program": "deploy/ebpf/hgb_syscall_sandbox.bpf.c",
        "bpf_map": "hgb_wasm_mem_regions",
        "allow_exec": False,
        "enforce_wx": True,
        "enforce_kill": True,
        "max_linear_mem_bytes": int(max_memory_bytes),
    }
    manifest = {
        "kernel": clean_name,
        "description": description,
        "artifact": wat_path.name,
        "artifact_sha256": digest,
        "fuel_limit": int(fuel_limit),
        "max_memory_bytes": int(max_memory_bytes),
        "allowed_network_hosts": [],
        "required_capabilities": ["wasm:invoke"],
        "ebpf_sandbox": ebpf_policy,
    }
    wat_path.write_text(wat_source, encoding="utf-8")
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    return JitWasmToolArtifact(
        tool_name=clean_name,
        wat_path=wat_path,
        manifest_path=manifest_path,
        artifact_sha256=digest,
        fuel_limit=int(fuel_limit),
        max_memory_bytes=int(max_memory_bytes),
        ebpf_mem_region_policy=ebpf_policy,
    )
