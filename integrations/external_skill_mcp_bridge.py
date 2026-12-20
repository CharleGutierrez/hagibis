#!/usr/bin/env python3
"""Hagibis Autonomous External GitHub Skill & MCP Tool Integration Bridge.

Unifies:
1. `vfat`-safe GitHub skill / MCP schema ingestion & sanitization (`ExternalGitHubSkillRegistry`)
   translating external definitions into Hagibis `crates/hgb-mesh` LLM tool-use schemas.
2. Least-privilege `ext4`-staged sandbox execution (`Ext4SandboxedSkillRunner`) wired to
   `integrations/security_sandbox_guard.py`, `deploy/ebpf/hgb_syscall_sandbox.bpf.o`,
   `execve_shim.so`, seccomp-BPF, static AST import policy, and POSIX RLIMIT caps without
   ever executing or relying on `+x` bits on `/media/toshiba/Lexar/hagibis` (`vfat`).
3. Closed-loop OpenTelemetry (`integrations/otel_sink_daemon.py`), Enterprise Event Bus
   (`integrations/enterprise_bus.py`), and Mojo PID / Neural-Causal Homeostatic Governor
   (`mojo/governance/pid_adaptive_governor.mojo` -> `libhgb_mojo_governor.so`) dynamic
   agent concurrency control (`MojoSkillConcurrencyGovernor`).
"""

from __future__ import annotations

import ast
import ctypes
import hashlib
import json
import os
import re
import resource
import shutil
import subprocess
import sys
import threading
import time
import uuid
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Optional, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.enterprise_bus import (  # noqa: E402
    EnterpriseBusEvent,
    RecursiveAuthorizationChain,
    UnifiedEnterpriseEventBus,
)
from integrations.otel_sink_daemon import OtelSinkDaemon, OtelSinkDaemonConfig  # noqa: E402
from integrations.security_sandbox_guard import (  # noqa: E402
    SandboxSecurityError,
    build_sandbox_guard_env,
    confined_env,
    enforce_agent_capability,
    get_kernel_ebpf_sandbox_status,
    validate_agent_command,
    validate_outbound_url,
    validate_untrusted_payload,
)

DEFAULT_VFAT_REGISTRY_PATH = _REPO_ROOT / "skills" / "external_skill_registry.json"
DEFAULT_EXT4_STAGING_ROOT = Path("/var/tmp/hagibis-skill-sandbox")
NON_POSIX_FS_TYPES = frozenset({"vfat", "msdos", "fat", "exfat", "ntfs", "fuseblk"})
DANGEROUS_PY_IMPORTS = frozenset(
    {"ctypes", "subprocess", "socket", "pty", "fcntl", "mmap", "multiprocessing", "shutil"}
)
DANGEROUS_PY_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
HOMEOSTATIC_STATE_LEN = 24
HOMEOSTATIC_METRICS_LEN = 12


def detect_filesystem_type(path: Path | str) -> str:
    """Inspects `/proc/mounts` to resolve the mounted filesystem type for `path`."""
    try:
        resolved = Path(path).resolve(strict=False)
        best_mount = ""
        best_fstype = "unknown"
        mounts_file = Path("/proc/mounts")
        if not mounts_file.is_file():
            return "unknown"
        resolved_str = str(resolved)
        for line in mounts_file.read_text(encoding="utf-8", errors="ignore").splitlines():
            parts = line.split()
            if len(parts) < 3:
                continue
            mnt_point = parts[1].replace("\\040", " ")
            fstype = parts[2].lower()
            if resolved_str == mnt_point or resolved_str.startswith(
                mnt_point.rstrip("/") + "/"
            ):
                if len(mnt_point) >= len(best_mount):
                    best_mount = mnt_point
                    best_fstype = fstype
        return best_fstype
    except OSError:
        return "unknown"


def is_non_posix_vfat_mount(path: Path | str) -> bool:
    return detect_filesystem_type(path) in NON_POSIX_FS_TYPES


def verify_external_skill_zero_trust(
    skill_name: str,
    arguments: Mapping[str, Any],
    *,
    secret: Optional[bytes] = None,
    strict: Optional[bool] = None,
) -> bool:
    """Enforces signed policy manifest, HMAC envelope, and capability token on external skill calls."""
    from integrations.zero_trust_mcp import verify_mcp_invocation_zero_trust

    return verify_mcp_invocation_zero_trust(
        tool_name=skill_name,
        arguments=arguments,
        policy_path=_REPO_ROOT / "deploy" / "policy" / "unified_sandbox_policy.toml",
        secret=secret,
        strict=strict,
    )


@dataclass(frozen=True)
class SanitizedSkillTool:
    qualified_name: str
    skill_id: str
    tool_name: str
    description: str
    input_schema: Dict[str, Any]
    routing_tags: Tuple[str, ...]
    estimated_latency_ms: float
    idempotent: bool
    provenance_sha256: str


@dataclass(frozen=True)
class SanitizedExternalSkill:
    skill_id: str
    version: str
    source_repo: str
    commit_sha: str
    manifest_sha256: str
    runtime_kind: str
    entrypoint_relpath: str
    required_capabilities: Tuple[str, ...]
    enterprise_bus_topics: Tuple[str, ...]
    sandbox_policy: Dict[str, Any]
    tools: Tuple[SanitizedSkillTool, ...]


class ExternalGitHubSkillRegistry:
    """`vfat`-compatible schema loader & sanitizer producing `crates/hgb-mesh` LLM tool schemas."""

    def __init__(
        self,
        *,
        repo_root: Path | str = _REPO_ROOT,
        ext4_staging_root: Path | str = DEFAULT_EXT4_STAGING_ROOT,
    ) -> None:
        self.repo_root = Path(repo_root)
        self.ext4_staging_root = Path(ext4_staging_root)
        self.max_concurrency_default = 4
        self._skills: Dict[str, SanitizedExternalSkill] = {}
        self._tools: Dict[str, Tuple[SanitizedExternalSkill, SanitizedSkillTool]] = {}

    def load_vfat_registry(
        self, registry_path: Path | str = DEFAULT_VFAT_REGISTRY_PATH
    ) -> int:
        p = Path(registry_path)
        raw = json.loads(p.read_text(encoding="utf-8"))
        return self.ingest_registry_dict(raw)

    def ingest_registry_dict(self, doc: Dict[str, Any]) -> int:
        if not isinstance(doc, dict) or not doc.get("vfat_safe_storage", False):
            raise SandboxSecurityError(
                "Skill registry must explicitly declare vfat_safe_storage=true"
            )
        staging = Path(str(doc.get("ext4_staging_root") or DEFAULT_EXT4_STAGING_ROOT))
        if is_non_posix_vfat_mount(staging) or str(staging).startswith("/media/") or ".." in staging.parts:
            raise SandboxSecurityError(
                f"Rejected unsafe staging root '{staging}': execution staging must reside on POSIX ext4/tmpfs"
            )
        self.ext4_staging_root = staging
        self.max_concurrency_default = max(1, int(doc.get("max_concurrency_default", 4)))

        loaded = 0
        for raw_skill in doc.get("skills", []):
            skill = self._sanitize_skill(raw_skill)
            self._skills[skill.skill_id] = skill
            for tool in skill.tools:
                self._tools[tool.qualified_name] = (skill, tool)
                loaded += 1
        return loaded

    def ingest_github_skill_markdown(
        self,
        *,
        skill_md_text: str,
        source_repo: str,
        commit_sha: str,
        entrypoint_relpath: str,
        manifest_sha256: str,
        tools: Sequence[Dict[str, Any]],
        required_capabilities: Sequence[str] = ("sandbox:ext4_stage",),
        enterprise_bus_topics: Sequence[str] = (),
    ) -> SanitizedExternalSkill:
        """Parses external GitHub `SKILL.md` YAML frontmatter + tool schemas into a sanitized skill."""
        fm_match = re.match(r"^---\s*\n(.*?)\n---\s*\n", skill_md_text, re.DOTALL)
        skill_id = ""
        version = "1.0.0"
        if fm_match:
            for line in fm_match.group(1).splitlines():
                if ":" not in line:
                    continue
                k, v = line.split(":", 1)
                k = k.strip().lower()
                v = v.strip().strip('"').strip("'")
                if k == "name":
                    skill_id = v
                elif k == "version":
                    version = v
        if not skill_id:
            raise SandboxSecurityError("GitHub SKILL.md missing 'name' in YAML frontmatter")

        raw_skill = {
            "skill_id": skill_id,
            "version": version,
            "source_repo": source_repo,
            "commit_sha": commit_sha,
            "manifest_sha256": manifest_sha256,
            "runtime_kind": "mcp_stdio",
            "entrypoint_relpath": entrypoint_relpath,
            "required_capabilities": list(required_capabilities),
            "enterprise_bus_topics": list(enterprise_bus_topics) or [f"skill.{skill_id}.invoked"],
            "sandbox_policy": {
                "tier": "ext4_seccomp_ebpf",
                "timeout_secs": 10,
                "max_memory_mb": 256,
                "enforce_seccomp": True,
                "ebpf_mode": "enforce_eperm",
                "allow_network": False,
                "allowed_hosts": [],
                "stage_to_ext4": True,
            },
            "tools": list(tools),
        }
        skill = self._sanitize_skill(raw_skill)
        self._skills[skill.skill_id] = skill
        for tool in skill.tools:
            self._tools[tool.qualified_name] = (skill, tool)
        return skill

    def _sanitize_skill(self, raw: Dict[str, Any]) -> SanitizedExternalSkill:
        skill_id = str(raw.get("skill_id", "")).strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]{2,80}", skill_id):
            raise SandboxSecurityError(f"Invalid skill_id: {skill_id!r}")

        source_repo = str(raw.get("source_repo", "")).strip()
        if not source_repo.startswith("https://github.com/"):
            raise SandboxSecurityError(
                f"Untrusted skill repository '{source_repo}': only https://github.com/ sources allowed"
            )
        commit_sha = str(raw.get("commit_sha", "")).strip()
        if not re.fullmatch(r"[0-9a-fA-F]{40}", commit_sha):
            raise SandboxSecurityError(f"Skill '{skill_id}' must pin a 40-hex commit_sha")
        manifest_sha256 = str(raw.get("manifest_sha256", "")).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", manifest_sha256):
            raise SandboxSecurityError(f"Skill '{skill_id}' missing 64-hex manifest_sha256")

        rel = str(raw.get("entrypoint_relpath", "")).strip()
        if not rel or rel.startswith("/") or ".." in Path(rel).parts or "\x00" in rel:
            raise SandboxSecurityError(f"Unsafe entrypoint_relpath '{rel}' in skill '{skill_id}'")

        policy = dict(raw.get("sandbox_policy") or {})
        tier = str(policy.get("tier", "")).strip().lower()
        if not tier or tier in ("none", "raw", "host", "unsandboxed"):
            raise SandboxSecurityError(f"Skill '{skill_id}' requested forbidden tier '{tier}'")
        runtime_kind = str(raw.get("runtime_kind", "mcp_stdio")).strip().lower()
        if runtime_kind != "mcp_http_sse" and not policy.get("stage_to_ext4", False):
            raise SandboxSecurityError(
                f"Skill '{skill_id}' must set stage_to_ext4=true to prevent direct vfat execution"
            )
        for host in policy.get("allowed_hosts") or []:
            validate_outbound_url(
                f"https://{host}:443/",
                allow_private_loopback=(str(host).lower() in ("127.0.0.1", "localhost")),
            )

        raw_tools = raw.get("tools") or []
        if not raw_tools:
            raise SandboxSecurityError(f"Skill '{skill_id}' defines zero MCP tools")

        sanitized_tools: List[SanitizedSkillTool] = []
        for t in raw_tools:
            t_name = str(t.get("name", "")).strip()
            if not re.fullmatch(r"[A-Za-z0-9_-]{2,80}", t_name):
                raise SandboxSecurityError(f"Invalid MCP tool name {t_name!r}")
            desc = str(t.get("description", "")).strip()
            validate_agent_command(desc or t_name, allow_shell_metachars=True)
            schema = t.get("inputSchema")
            if not isinstance(schema, dict):
                raise SandboxSecurityError(f"MCP tool '{t_name}' inputSchema must be a JSON object")
            validate_agent_command(json.dumps(schema), allow_shell_metachars=True)
            qname = f"gh_skill.{skill_id}.{t_name}"
            prov_sha = hashlib.sha256(
                f"{skill_id}|{source_repo}|{commit_sha}|{manifest_sha256}|{t_name}".encode("utf-8")
            ).hexdigest()
            sanitized_tools.append(
                SanitizedSkillTool(
                    qualified_name=qname,
                    skill_id=skill_id,
                    tool_name=t_name,
                    description=desc,
                    input_schema=schema,
                    routing_tags=tuple(str(x).lower() for x in (t.get("routing_tags") or [])),
                    estimated_latency_ms=float(t.get("estimated_latency_ms", 25.0)),
                    idempotent=bool(t.get("idempotent", False)),
                    provenance_sha256=prov_sha,
                )
            )

        return SanitizedExternalSkill(
            skill_id=skill_id,
            version=str(raw.get("version", "1.0.0")),
            source_repo=source_repo,
            commit_sha=commit_sha.lower(),
            manifest_sha256=manifest_sha256,
            runtime_kind=runtime_kind,
            entrypoint_relpath=rel,
            required_capabilities=tuple(str(c) for c in (raw.get("required_capabilities") or [])),
            enterprise_bus_topics=tuple(str(tp) for tp in (raw.get("enterprise_bus_topics") or [])),
            sandbox_policy=policy,
            tools=tuple(sanitized_tools),
        )

    def get_tool(self, qualified_name: str) -> Tuple[SanitizedExternalSkill, SanitizedSkillTool]:
        if qualified_name not in self._tools:
            raise KeyError(f"Unknown registered external skill tool: {qualified_name}")
        return self._tools[qualified_name]

    def to_llm_tool_use_schemas(self) -> List[Dict[str, Any]]:
        """Exports standard Hagibis `crates/hgb-mesh` / MCP 2024-11-05 LLM tool-use schemas."""
        out: List[Dict[str, Any]] = []
        for qname in sorted(self._tools.keys()):
            skill, tool = self._tools[qname]
            out.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool.qualified_name,
                        "description": tool.description,
                        "parameters": tool.input_schema,
                    },
                    "x_hagibis_mesh": {
                        "route_key": f"hgb.mesh.skill.{skill.skill_id}.{tool.tool_name}",
                        "source_repo": skill.source_repo,
                        "commit_sha": skill.commit_sha,
                        "sandbox_tier": skill.sandbox_policy.get("tier"),
                        "ext4_staged_required": bool(skill.sandbox_policy.get("stage_to_ext4", True)),
                        "required_capabilities": list(skill.required_capabilities),
                        "enterprise_bus_topics": list(skill.enterprise_bus_topics),
                        "provenance_sha256": tool.provenance_sha256,
                    },
                }
            )
        return out


@dataclass
class SkillConcurrencyDecision:
    allow_execution: bool
    dynamic_concurrency_limit: int
    active_inflight: int
    failure_rate: float
    pid_output: float
    homeostatic_control_u: float
    ebpf_preempt_level: int
    mojo_accelerated: bool
    reason: str


class MojoSkillConcurrencyGovernor:
    """Feeds skill invocation telemetry into `mojo/governance/pid_adaptive_governor.mojo`
    (`libhgb_mojo_governor.so`) to dynamically adjust agent concurrency limits."""

    def __init__(
        self,
        *,
        max_concurrency: int = 6,
        lib_path: Optional[str] = None,
    ) -> None:
        self.max_concurrency = max(1, int(max_concurrency))
        self._current_limit = self.max_concurrency
        self._active_inflight = 0
        self._lock = threading.Lock()
        self._outcomes: Deque[bool] = deque(maxlen=32)
        self._last_ts = time.monotonic()
        self._state_buf = (ctypes.c_double * HOMEOSTATIC_STATE_LEN)()
        self._metrics_buf = (ctypes.c_double * HOMEOSTATIC_METRICS_LEN)()
        self._lib: Optional[ctypes.CDLL] = None
        self._has_neural_causal = False
        self._load_mojo_governor(lib_path)

    def _load_mojo_governor(self, explicit_path: Optional[str]) -> None:
        candidates = [
            p
            for p in (
                explicit_path,
                str(Path.home() / ".local" / "lib" / "libhgb_mojo_governor.so"),
                "/var/tmp/hagibis-lexar-target/release/libhgb_mojo_governor.so",
                "/var/tmp/hagibis-target/release/libhgb_mojo_governor.so",
                str(Path.home() / ".cargo" / "bin" / "libhgb_mojo_governor.so"),
            )
            if p and Path(p).is_file()
        ]
        for cand in candidates:
            try:
                lib = ctypes.CDLL(cand)
                lib.hgb_mojo_pid_hysteresis_step.argtypes = [ctypes.c_double, ctypes.c_double]
                lib.hgb_mojo_pid_hysteresis_step.restype = ctypes.c_double
                if hasattr(lib, "hgb_mojo_neural_causal_homeostatic_init") and hasattr(
                    lib, "hgb_mojo_neural_causal_homeostatic_step"
                ):
                    lib.hgb_mojo_neural_causal_homeostatic_init.argtypes = [
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.c_int32,
                    ]
                    lib.hgb_mojo_neural_causal_homeostatic_init.restype = ctypes.c_int32
                    lib.hgb_mojo_neural_causal_homeostatic_step.argtypes = [
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.c_double,
                        ctypes.POINTER(ctypes.c_double),
                        ctypes.c_int32,
                        ctypes.POINTER(ctypes.c_double),
                    ]
                    lib.hgb_mojo_neural_causal_homeostatic_step.restype = ctypes.c_int32
                    lib.hgb_mojo_neural_causal_homeostatic_init(
                        self._state_buf, HOMEOSTATIC_STATE_LEN
                    )
                    self._has_neural_causal = True
                self._lib = lib
                return
            except OSError:
                continue

    @property
    def is_mojo_accelerated(self) -> bool:
        return self._lib is not None

    @property
    def current_concurrency_limit(self) -> int:
        with self._lock:
            return self._current_limit

    def acquire_slot(self) -> bool:
        with self._lock:
            if self._active_inflight >= self._current_limit:
                return False
            self._active_inflight += 1
            return True

    def release_slot(self) -> None:
        with self._lock:
            self._active_inflight = max(0, self._active_inflight - 1)

    def evaluate_and_record(
        self,
        *,
        duration_ms: float,
        failed: bool,
        cpu_load_pct: float = 25.0,
        mem_psi_pct: float = 10.0,
        thermal_c: float = 55.0,
        syscall_anomaly_ratio: float = 0.0,
    ) -> SkillConcurrencyDecision:
        with self._lock:
            now = time.monotonic()
            dt_s = max(0.01, min(1.0, now - self._last_ts))
            self._last_ts = now
            self._outcomes.append(not bool(failed))
            fail_rate = sum(1 for ok in self._outcomes if not ok) / float(len(self._outcomes))

            load_err = (
                max(0.0, float(cpu_load_pct) - 70.0) / 30.0
                + max(0.0, float(mem_psi_pct) - 65.0) / 35.0
                + max(0.0, float(duration_ms) - 120.0) / 400.0
                + fail_rate * 2.2
                + float(syscall_anomaly_ratio) * 1.5
            )
            if self._lib is not None:
                pid_out = float(self._lib.hgb_mojo_pid_hysteresis_step(load_err, dt_s))
            else:
                pid_out = load_err * 1.4

            if self._lib is not None and self._has_neural_causal:
                preempt = int(
                    self._lib.hgb_mojo_neural_causal_homeostatic_step(
                        float(cpu_load_pct),
                        float(mem_psi_pct),
                        45.0 if failed else 4.0,
                        18.0 + self._active_inflight * 12.0,
                        min(1.0, float(syscall_anomaly_ratio) + fail_rate * 0.65),
                        float(duration_ms) * 12.0,
                        float(thermal_c),
                        dt_s,
                        self._state_buf,
                        HOMEOSTATIC_STATE_LEN,
                        self._metrics_buf,
                    )
                )
                control_u = float(self._metrics_buf[3])
                worker_scale = float(self._metrics_buf[10])
            else:
                control_u = pid_out
                preempt = 3 if (fail_rate >= 0.70 or cpu_load_pct >= 90.0 or thermal_c >= 84.0) else (
                    2 if (fail_rate >= 0.35 or pid_out >= 1.2) else (1 if pid_out >= 0.45 else 0)
                )
                worker_scale = max(0.25, min(1.5, 1.25 - 0.35 * control_u))

            fail_penalty = max(0.15, 1.0 - fail_rate * 0.85)
            computed = int(round(self.max_concurrency * worker_scale * fail_penalty))
            if preempt >= 3 or fail_rate >= 0.70:
                self._current_limit = 1
            else:
                self._current_limit = max(1, min(self.max_concurrency, computed))

            allow = preempt < 3 and fail_rate < 0.85 and self._active_inflight <= self._current_limit
            reason = (
                f"Mojo PID/Homeostatic governor limit={self._current_limit}/{self.max_concurrency} "
                f"(preempt={preempt}, control_u={control_u:.3f}, pid={pid_out:.3f}, fail_rate={fail_rate:.2f})"
            )
            return SkillConcurrencyDecision(
                allow_execution=allow,
                dynamic_concurrency_limit=self._current_limit,
                active_inflight=self._active_inflight,
                failure_rate=round(fail_rate, 4),
                pid_output=round(pid_out, 6),
                homeostatic_control_u=round(control_u, 6),
                ebpf_preempt_level=preempt,
                mojo_accelerated=self.is_mojo_accelerated,
                reason=reason,
            )


class Ext4SandboxedSkillRunner:
    """Stages `vfat`-resident skill templates into an isolated POSIX `ext4` sandbox
    with SHA-256 verification, static AST confinement, eBPF/seccomp env hooks, and RLIMIT caps."""

    def __init__(
        self,
        *,
        repo_root: Path | str = _REPO_ROOT,
        ext4_staging_root: Path | str = DEFAULT_EXT4_STAGING_ROOT,
    ) -> None:
        self.repo_root = Path(repo_root)
        self.ext4_staging_root = Path(ext4_staging_root)
        if is_non_posix_vfat_mount(self.ext4_staging_root):
            raise SandboxSecurityError(
                f"Staging root '{self.ext4_staging_root}' resides on non-POSIX vfat mount"
            )
        self.ext4_staging_root.mkdir(parents=True, exist_ok=True, mode=0o700)

    @staticmethod
    def _static_ast_confinement_check(source_code: str, granted_caps: Iterable[str]) -> None:
        caps = {c.strip().lower() for c in granted_caps}
        tree = ast.parse(source_code)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".", 1)[0]
                    if root_mod in DANGEROUS_PY_IMPORTS and f"import:{root_mod}" not in caps:
                        raise SandboxSecurityError(
                            f"Blocked ungranted Python import '{root_mod}' in external skill payload"
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_mod = node.module.split(".", 1)[0]
                if root_mod in DANGEROUS_PY_IMPORTS and f"import:{root_mod}" not in caps:
                    raise SandboxSecurityError(
                        f"Blocked ungranted Python import-from '{root_mod}' in external skill payload"
                    )
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in DANGEROUS_PY_CALLS:
                    raise SandboxSecurityError(
                        f"Blocked dynamic code execution call '{node.func.id}()' in external skill payload"
                    )

    def execute_staged_mcp_call(
        self,
        *,
        skill: SanitizedExternalSkill,
        tool: SanitizedSkillTool,
        arguments: Dict[str, Any],
        granted_capabilities: Sequence[str],
    ) -> Dict[str, Any]:
        # 1. Enforce capability & non-raw sandbox tier
        tier = str(skill.sandbox_policy.get("tier", "ext4_seccomp_ebpf"))
        for req_cap in skill.required_capabilities:
            enforce_agent_capability(granted_capabilities, req_cap, sandbox_tier=tier)

        # 2. Read raw data bytes from vfat source & verify cryptographic SHA-256 pin
        src_path = (self.repo_root / skill.entrypoint_relpath).resolve()
        if not src_path.is_file():
            raise SandboxSecurityError(f"Skill payload missing: {src_path}")
        raw_source_bytes = src_path.read_bytes()
        actual_sha = hashlib.sha256(raw_source_bytes).hexdigest()
        if actual_sha != skill.manifest_sha256:
            raise SandboxSecurityError(
                f"Skill '{skill.skill_id}' SHA-256 mismatch: expected {skill.manifest_sha256}, got {actual_sha}"
            )

        # 3. Validate JSON-RPC request payload through Wasmtime/WIT payload guard
        rpc_req = {
            "jsonrpc": "2.0",
            "id": uuid.uuid4().hex[:12],
            "method": "tools/call",
            "params": {"name": tool.tool_name, "arguments": arguments},
        }
        rpc_bytes = json.dumps(rpc_req, sort_keys=True).encode("utf-8")
        payload_audit = validate_untrusted_payload(
            skill.skill_id,
            rpc_bytes,
            allowed_url="http://127.0.0.1:8085",
            allow_private_loopback=True,
        )

        # 4. Static AST confinement before staging
        source_text = raw_source_bytes.decode("utf-8")
        self._static_ast_confinement_check(source_text, granted_capabilities)

        # 5. Stage payload into isolated ephemeral ext4 directory (never execute on vfat!)
        stage_dir = self.ext4_staging_root / f"run-{uuid.uuid4().hex[:16]}"
        stage_dir.mkdir(parents=True, exist_ok=False, mode=0o700)
        staged_script = stage_dir / f"{skill.skill_id}_runner.py"

        ebpf_status = get_kernel_ebpf_sandbox_status()
        timeout_secs = max(1.0, min(30.0, float(skill.sandbox_policy.get("timeout_secs", 10))))
        max_mem_bytes = max(64, int(skill.sandbox_policy.get("max_memory_mb", 256))) * 1024 * 1024

        def _apply_rlimits() -> None:
            cpu_lim = max(1, int(timeout_secs))
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_lim, cpu_lim))
            resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
            try:
                resource.setrlimit(resource.RLIMIT_AS, (max_mem_bytes, max_mem_bytes))
            except (ValueError, OSError):
                pass

        try:
            staged_script.write_bytes(raw_source_bytes)
            os.chmod(staged_script, 0o400)  # Read-only data script invoked via `python3 -I`

            base_env = build_sandbox_guard_env(
                {
                    "PATH": "/usr/bin:/bin",
                    "HOME": str(stage_dir),
                    "TMPDIR": str(stage_dir),
                    "PYTHONDONTWRITEBYTECODE": "1",
                },
                enforce_mode=str(skill.sandbox_policy.get("ebpf_mode", "enforce_eperm")),
                deny_imds_ssrf=True,
                block_net_tools=(not bool(skill.sandbox_policy.get("allow_network", False))),
            )
            exec_env = confined_env(
                base_env,
                enforce_seccomp=bool(skill.sandbox_policy.get("enforce_seccomp", True)),
                shim_mode="enforce",
                block_inline_shell=True,
            )

            proc = subprocess.run(
                [sys.executable, "-I", str(staged_script)],
                input=rpc_bytes.decode("utf-8"),
                cwd=str(stage_dir),
                env=exec_env,
                capture_output=True,
                text=True,
                timeout=timeout_secs,
                preexec_fn=_apply_rlimits,
            )
            if proc.returncode != 0:
                raise RuntimeError(
                    f"Confined ext4 skill '{skill.skill_id}' exited rc={proc.returncode}: "
                    f"{(proc.stderr or proc.stdout)[:240]}"
                )
            parsed = json.loads(proc.stdout.strip())
            return {
                "rpc_response": parsed,
                "staged_fs_type": detect_filesystem_type(stage_dir),
                "source_fs_type": detect_filesystem_type(src_path),
                "ebpf_elf_valid": bool(ebpf_status.get("bpf_elf_valid")),
                "ebpf_sha256": ebpf_status.get("bpf_sha256", ""),
                "wasm_payload_audit": payload_audit,
            }
        finally:
            shutil.rmtree(stage_dir, ignore_errors=True)


class HagibisExternalSkillOrchestrator:
    """End-to-end orchestrator uniting vfat skill registry, ext4 sandbox execution,
    Mojo PID concurrency governance, OpenTelemetry sink daemon, and Enterprise Event Bus."""

    def __init__(
        self,
        *,
        registry: ExternalGitHubSkillRegistry,
        otel_daemon: OtelSinkDaemon,
        event_bus: UnifiedEnterpriseEventBus,
        governor: Optional[MojoSkillConcurrencyGovernor] = None,
        runner: Optional[Ext4SandboxedSkillRunner] = None,
    ) -> None:
        self.registry = registry
        self.otel_daemon = otel_daemon
        self.event_bus = event_bus
        self.governor = governor or MojoSkillConcurrencyGovernor(
            max_concurrency=registry.max_concurrency_default
        )
        self.runner = runner or Ext4SandboxedSkillRunner(
            repo_root=registry.repo_root,
            ext4_staging_root=registry.ext4_staging_root,
        )

    def invoke_skill_tool(
        self,
        *,
        qualified_tool_name: str,
        arguments: Dict[str, Any],
        granted_capabilities: Sequence[str],
        auth_chain: Optional[RecursiveAuthorizationChain] = None,
        trusted_root_public_key_hex: Optional[str] = None,
        cpu_load_pct: Optional[float] = None,
        mem_psi_pct: Optional[float] = None,
        thermal_c: Optional[float] = None,
    ) -> Dict[str, Any]:
        t0 = time.perf_counter()
        skill, tool = self.registry.get_tool(qualified_tool_name)
        traceparent = f"00-{uuid.uuid4().hex}-{uuid.uuid4().hex[:16]}-01"

        # Optional Ed25519 recursive grant check for enterprise-bridged skills
        if auth_chain is not None:
            ok_auth, auth_msg = self.event_bus.verify_recursive_grant(
                auth_chain,
                required_action="execute",
                required_environments=("odoo", "sap_s4hana"),
                financial_amount=0.0,
                trusted_root_public_key_hex=trusted_root_public_key_hex,
            )
            if not ok_auth:
                self.otel_daemon.emit_security_incident_span(
                    incident_kind="skill_recursive_auth_denied",
                    component=skill.skill_id,
                    target=qualified_tool_name,
                    blocked=True,
                    action_taken="denied",
                    severity="HIGH",
                    traceparent=traceparent,
                    extra_attributes={"reason": auth_msg},
                )
                raise SandboxSecurityError(f"Recursive authorization denied: {auth_msg}")

        # Hardware telemetry probe + Mojo PID concurrency slot check
        hw = self.otel_daemon.collector.collect_hardware_sample(include_hgbd=False)
        eff_cpu = float(cpu_load_pct if cpu_load_pct is not None else min(100.0, hw.load_1m * 15.0))
        eff_psi = float(mem_psi_pct if mem_psi_pct is not None else hw.psi_memory.some_avg10)
        eff_temp = float(thermal_c if thermal_c is not None else hw.cpu_pkg_temp_c)

        if not self.governor.acquire_slot():
            dur_ms = (time.perf_counter() - t0) * 1000.0
            dec = self.governor.evaluate_and_record(
                duration_ms=dur_ms,
                failed=True,
                cpu_load_pct=eff_cpu,
                mem_psi_pct=eff_psi,
                thermal_c=eff_temp,
            )
            self._emit_telemetry_and_bus(
                skill=skill,
                tool=tool,
                duration_ms=dur_ms,
                status_ok=False,
                traceparent=traceparent,
                concurrency_decision=dec,
                error_msg="Mojo PID concurrency ceiling saturated",
            )
            raise RuntimeError(dec.reason)

        try:
            exec_res = self.runner.execute_staged_mcp_call(
                skill=skill,
                tool=tool,
                arguments=arguments,
                granted_capabilities=granted_capabilities,
            )
            dur_ms = (time.perf_counter() - t0) * 1000.0
            rpc_result = exec_res["rpc_response"].get("result", {})
            ok = bool(rpc_result.get("ok", True))
            dec = self.governor.evaluate_and_record(
                duration_ms=dur_ms,
                failed=(not ok),
                cpu_load_pct=eff_cpu,
                mem_psi_pct=eff_psi,
                thermal_c=eff_temp,
            )
            self._emit_telemetry_and_bus(
                skill=skill,
                tool=tool,
                duration_ms=dur_ms,
                status_ok=ok,
                traceparent=traceparent,
                concurrency_decision=dec,
                payload_summary=rpc_result,
            )
            return {
                "ok": ok,
                "qualified_tool_name": qualified_tool_name,
                "result": rpc_result,
                "duration_ms": round(dur_ms, 3),
                "sandbox": {
                    "staged_fs_type": exec_res["staged_fs_type"],
                    "source_fs_type": exec_res["source_fs_type"],
                    "ebpf_elf_valid": exec_res["ebpf_elf_valid"],
                    "tier": skill.sandbox_policy.get("tier"),
                },
                "governor": dec,
                "traceparent": traceparent,
            }
        except SandboxSecurityError as sec_exc:
            dur_ms = (time.perf_counter() - t0) * 1000.0
            dec = self.governor.evaluate_and_record(
                duration_ms=dur_ms,
                failed=True,
                cpu_load_pct=eff_cpu,
                mem_psi_pct=eff_psi,
                thermal_c=eff_temp,
                syscall_anomaly_ratio=0.85,
            )
            self.otel_daemon.emit_security_incident_span(
                incident_kind="external_skill_sandbox_violation",
                component=skill.skill_id,
                target=qualified_tool_name,
                blocked=True,
                action_taken="quarantined",
                severity="CRITICAL",
                threat_score=0.95,
                traceparent=traceparent,
                extra_attributes={
                    "reason": str(sec_exc),
                    "dynamic_concurrency_limit": dec.dynamic_concurrency_limit,
                },
            )
            self._emit_telemetry_and_bus(
                skill=skill,
                tool=tool,
                duration_ms=dur_ms,
                status_ok=False,
                traceparent=traceparent,
                concurrency_decision=dec,
                error_msg=str(sec_exc),
            )
            raise
        except Exception as exc:
            dur_ms = (time.perf_counter() - t0) * 1000.0
            dec = self.governor.evaluate_and_record(
                duration_ms=dur_ms,
                failed=True,
                cpu_load_pct=eff_cpu,
                mem_psi_pct=eff_psi,
                thermal_c=eff_temp,
            )
            self._emit_telemetry_and_bus(
                skill=skill,
                tool=tool,
                duration_ms=dur_ms,
                status_ok=False,
                traceparent=traceparent,
                concurrency_decision=dec,
                error_msg=str(exc),
            )
            raise
        finally:
            self.governor.release_slot()

    def _emit_telemetry_and_bus(
        self,
        *,
        skill: SanitizedExternalSkill,
        tool: SanitizedSkillTool,
        duration_ms: float,
        status_ok: bool,
        traceparent: str,
        concurrency_decision: SkillConcurrencyDecision,
        payload_summary: Optional[Dict[str, Any]] = None,
        error_msg: Optional[str] = None,
    ) -> None:
        primary_topic = (
            skill.enterprise_bus_topics[0]
            if skill.enterprise_bus_topics
            else f"skill.{skill.skill_id}.{tool.tool_name}"
        )
        domain = primary_topic.split(".", 1)[0] if "." in primary_topic else "erp"

        # 1. Emit structured OpenTelemetry span via OtelSinkDaemon
        self.otel_daemon.emit_erp_span(
            provider=skill.skill_id,
            protocol=skill.runtime_kind,
            operation=f"mcp_skill:{tool.tool_name}",
            entity_id=tool.qualified_name,
            idempotency_key=tool.provenance_sha256[:32],
            duration_ms=duration_ms,
            circuit_state="OPEN" if not concurrency_decision.allow_execution else "CLOSED",
            pid_output=concurrency_decision.pid_output,
            wasm_sandbox_tier=str(skill.sandbox_policy.get("tier", "ext4_seccomp_ebpf")),
            throttled=(not concurrency_decision.allow_execution),
            status_ok=status_ok,
            traceparent=traceparent,
            error_message=error_msg,
            extra_attributes={
                "skill.provenance_sha256": tool.provenance_sha256,
                "skill.governor.dynamic_concurrency_limit": concurrency_decision.dynamic_concurrency_limit,
                "skill.governor.failure_rate": concurrency_decision.failure_rate,
                "skill.governor.homeostatic_control_u": concurrency_decision.homeostatic_control_u,
                "skill.governor.ebpf_preempt_level": concurrency_decision.ebpf_preempt_level,
                "skill.governor.mojo_accelerated": concurrency_decision.mojo_accelerated,
            },
        )

        # 2. Publish onto UnifiedEnterpriseEventBus for ERP/Office365 cognitive subscribers
        self.event_bus.publish_sync(
            EnterpriseBusEvent(
                topic=primary_topic,
                domain=domain,
                provider=skill.skill_id,
                operation=tool.tool_name,
                entity_id=tool.qualified_name,
                status_ok=status_ok,
                duration_ms=duration_ms,
                traceparent=traceparent,
                payload={
                    "result": payload_summary or {},
                    "dynamic_concurrency_limit": concurrency_decision.dynamic_concurrency_limit,
                    "mojo_accelerated": concurrency_decision.mojo_accelerated,
                },
                error_message=error_msg,
            ),
            emit_otel=False,
        )
