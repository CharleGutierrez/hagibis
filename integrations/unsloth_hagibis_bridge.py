#!/usr/bin/env python3
"""Hagibis <-> Unsloth Hardware-Accelerated Self-Adaptation & Edge Export Bridge.

Connects:
- `docs/training/01_FAILURE_CASEBOOK.md` & `ch8_autonomous_loops.py` failure logs
- `deploy/host/99-hagibis-hardware-governor.rules` (thermal/RAM/ACL governor admission)
- `deploy/policy/unified_sandbox_policy.toml` & `deploy/ebpf/hgb_syscall_sandbox.bpf.c`
- `integrations/oss_office/arrow_mojo_ipc.py` (zero-copy Apache Arrow + HGBF FlatBuffers IPC)
- `integrations/otel_sink_daemon.py` (structured JSONL / OTel adaptation cycle spans)
- `crates/hgb-compiler/src/unsloth_gguf_ingestor.rs` (`unsloth_export_manifest.json` + GGUF v3)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
import time
import urllib.request
from urllib.parse import urlparse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from integrations.oss_office.arrow_mojo_ipc import OssArrowMojoConnector  # noqa: E402
from integrations.oss_office.drivers import OssDocument  # noqa: E402
from integrations.security_sandbox_guard import (  # noqa: E402
    SandboxSecurityError,
    build_sandbox_guard_env,
    get_kernel_ebpf_sandbox_status,
    validate_outbound_url,
    validate_untrusted_payload,
)
from integrations.unified_sandbox_policy import (  # noqa: E402
    load_unified_policy,
    verify_cross_runtime_parity,
)
from integrations.cognitive_eval_gate import (  # noqa: E402
    PromotionGateReport,
    StratifiedReplayBuffer,
)

GGUF_MAGIC = b"GGUF"
UNSLOTH_EXPORT_MANIFEST_NAME = "unsloth_export_manifest.json"
MAX_SAFETENSORS_HEADER_BYTES = 10 * 1024 * 1024  # 10 MiB hard cap against OOM bombs
ALLOWED_SAFETENSORS_DTYPES = frozenset(
    {"F16", "BF16", "F32", "I8", "U8", "I16", "I32", "F8_E4M3", "F8_E5M2"}
)
_FORBIDDEN_PICKLE_EXTS = frozenset({".bin", ".pt", ".pkl"})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
DEFAULT_BASE_MODEL = "unsloth/Llama-3.2-1B-Instruct-bnb-4bit"
DEFAULT_THERMAL_PAUSE_C = 78.0
DEFAULT_THERMAL_WARM_C = 70.0
DEFAULT_MIN_AVAIL_RAM_MB = 1500
DEFAULT_FULL_PRECISION_RAM_MB = 4096

_SECRET_REDACT_PATTERNS = (
    re.compile(r"(sk-[A-Za-z0-9_-]{12,})"),
    re.compile(r"(ghp_[A-Za-z0-9]{16,})"),
    re.compile(r"(AIza[0-9A-Za-z_-]{20,})"),
    re.compile(r"(Bearer\s+[A-Za-z0-9._-]{16,})", re.IGNORECASE),
    re.compile(r"(x-hgb-token['\"]?\s*[:=]\s*['\"]?[A-Za-z0-9._-]{8,})", re.IGNORECASE),
)


def _redact_secrets(text: str) -> str:
    cleaned = text
    for pat in _SECRET_REDACT_PATTERNS:
        cleaned = pat.sub("[REDACTED_SECRET]", cleaned)
    return cleaned


def _compute_stream_digests(path: Path) -> Tuple[str, str]:
    """Compute SHA-256 and BLAKE2b-256/BLAKE3 digests without buffering huge weights in RAM."""
    sha = hashlib.sha256()
    b3_hex = ""
    try:
        import blake3  # type: ignore

        b3 = blake3.blake3()
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                sha.update(chunk)
                b3.update(chunk)
        b3_hex = b3.hexdigest()
    except ImportError:
        b2 = hashlib.blake2b(digest_size=32)
        with path.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                sha.update(chunk)
                b2.update(chunk)
        b3_hex = b2.hexdigest()
    return sha.hexdigest(), b3_hex


@dataclass
class HostTelemetrySnapshot:
    cpu_temp_c: float = 48.0
    avail_ram_mb: int = 4096
    psi_mem_some_avg10: float = 0.0
    ac_connected: bool = True
    has_cuda_gpu: bool = False
    governor_rules_present: bool = False


@dataclass
class UnslothTrainingPlan:
    admitted: bool
    mode: str
    quant_method: str
    lora_r: int
    lora_alpha: int
    max_seq_len: int
    batch_size: int
    grad_accum: int
    governor_profile: str
    ebpf_enforce_mode: str
    wasm_linear_mem_limit_bytes: int
    reason: str
    env_overrides: Dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class VerifiedSafeTensorsArtifact:
    path: Path
    size_bytes: int
    tensor_count: int
    sha256_hex: str
    blake3_hex: str
    adapter_config: Dict[str, Any]


def verify_safetensors_adapter(
    adapter_dir: Path,
    max_adapter_bytes: int = 256 * 1024 * 1024,
) -> VerifiedSafeTensorsArtifact:
    """Fail-closed binary verification of Unsloth-exported LoRA .safetensors + adapter_config.json."""
    st_path = adapter_dir / "adapter_model.safetensors"
    cfg_path = adapter_dir / "adapter_config.json"

    for p in (adapter_dir, st_path, cfg_path):
        if p.is_symlink() or not p.exists():
            raise SandboxSecurityError(f"Rejected missing or symlinked artifact path: {p}")

    for child in adapter_dir.rglob("*"):
        if child.is_symlink():
            raise SandboxSecurityError(f"Symlinked file forbidden inside adapter directory: {child}")
        if child.suffix.lower() in _FORBIDDEN_PICKLE_EXTS:
            raise SandboxSecurityError(
                f"Pickle weight file forbidden by zero-trust policy: {child.name}"
            )

    size_bytes = st_path.stat().st_size
    if size_bytes < 16 or size_bytes > max_adapter_bytes:
        raise SandboxSecurityError(
            f"SafeTensors size {size_bytes} outside allowed [16, {max_adapter_bytes}]"
        )

    with st_path.open("rb") as fh:
        raw_len = fh.read(8)
        header_len = struct.unpack("<Q", raw_len)[0]
        if (
            header_len == 0
            or header_len > MAX_SAFETENSORS_HEADER_BYTES
            or (8 + header_len) > size_bytes
        ):
            raise SandboxSecurityError(
                f"Invalid SafeTensors header_len={header_len} for size={size_bytes}"
            )
        header_bytes = fh.read(header_len)

    validate_untrusted_payload("unsloth_safetensors_header", header_bytes)
    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SandboxSecurityError(f"Malformed SafeTensors JSON header: {exc}") from exc

    if not isinstance(header, dict):
        raise SandboxSecurityError("SafeTensors header must be a JSON object")

    data_region_len = size_bytes - (8 + header_len)
    tensor_count = 0
    intervals: List[Tuple[int, int]] = []
    _dtype_bytes = {"F32": 4, "I32": 4, "F16": 2, "BF16": 2, "I16": 2, "I8": 1, "U8": 1, "F8_E4M3": 1, "F8_E5M2": 1}
    for name, meta in header.items():
        if name == "__metadata__":
            continue
        if not isinstance(meta, dict) or meta.get("dtype") not in ALLOWED_SAFETENSORS_DTYPES:
            raise SandboxSecurityError(f"Disallowed dtype for tensor {name!r}: {meta}")
        offsets = meta.get("data_offsets")
        if (
            not isinstance(offsets, list)
            or len(offsets) != 2
            or not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0 for x in offsets)
            or offsets[0] > offsets[1]
            or offsets[1] > data_region_len
        ):
            raise SandboxSecurityError(f"Out-of-bounds tensor offsets for {name!r}: {offsets}")
        shape = meta.get("shape")
        if isinstance(shape, list):
            if not all(isinstance(d, int) and not isinstance(d, bool) and d >= 0 for d in shape):
                raise SandboxSecurityError(f"Invalid shape for tensor {name!r}: {shape}")
            elems = 1
            for d in shape:
                elems *= d
            expected_bytes = elems * _dtype_bytes[meta["dtype"]]
            if (offsets[1] - offsets[0]) != expected_bytes:
                raise SandboxSecurityError(
                    f"Tensor {name!r} byte span {offsets[1] - offsets[0]} != shape*dtype {expected_bytes}"
                )
        intervals.append((offsets[0], offsets[1]))
        tensor_count += 1

    if tensor_count == 0:
        raise SandboxSecurityError("SafeTensors adapter contains zero tensors")
    intervals.sort()
    for (s0, e0), (s1, e1) in zip(intervals, intervals[1:]):
        if e0 > s1:
            raise SandboxSecurityError(f"Overlapping tensor intervals [{s0}, {e0}] and [{s1}, {e1}]")

    sha256_hex, blake3_hex = _compute_stream_digests(st_path)
    cfg_raw = cfg_path.read_bytes()
    validate_untrusted_payload("unsloth_adapter_config", cfg_raw)
    adapter_cfg = json.loads(cfg_raw.decode("utf-8"))
    if not isinstance(adapter_cfg, dict):
        raise SandboxSecurityError("adapter_config.json must be a JSON object")

    return VerifiedSafeTensorsArtifact(
        path=st_path.resolve(),
        size_bytes=size_bytes,
        tensor_count=tensor_count,
        sha256_hex=sha256_hex,
        blake3_hex=blake3_hex,
        adapter_config=adapter_cfg,
    )


def _assert_loopback_policy_url(url: str, label: str) -> str:
    validate_outbound_url(url, allow_private_loopback=True)
    parsed = urlparse(url)
    host = (parsed.hostname or "").strip().lower()
    if host not in _LOOPBACK_HOSTS:
        raise SandboxSecurityError(
            f"Refusing non-loopback {label} URL host {host!r} under zero-trust policy"
        )
    return url.rstrip("/")


def _verify_policy_allows_hotswap(repo_root: Path = _REPO_ROOT) -> Dict[str, Any]:
    policy = load_unified_policy(repo_root / "deploy" / "policy" / "unified_sandbox_policy.toml")
    ebpf_mode = str(policy.get("syscalls", {}).get("ebpf_enforce_mode", ""))
    if ebpf_mode != "ENFORCE_KILL":
        raise SandboxSecurityError(
            f"Refusing model hot-swap while eBPF sandbox mode is {ebpf_mode!r} (expected 'ENFORCE_KILL')"
        )
    if bool(policy.get("memory", {}).get("allow_wx_pages", False)):
        raise SandboxSecurityError("Refusing model hot-swap while allow_wx_pages is enabled")
    return policy


def build_mesh_lora_broadcast_manifest(
    artifact: VerifiedSafeTensorsArtifact,
    *,
    model_id: str,
    base_model: str,
) -> Dict[str, Any]:
    """Builds a compact BLAKE3-addressed LoRA delta manifest for hgb-mesh peer sync."""
    return {
        "schema_version": "1.0.0",
        "kind": "safetensors_lora_delta",
        "model_id": model_id,
        "base_model": base_model,
        "blake3_hex": artifact.blake3_hex,
        "sha256_hex": artifact.sha256_hex,
        "size_bytes": artifact.size_bytes,
        "tensor_count": artifact.tensor_count,
        "lora_r": int(artifact.adapter_config.get("r", 8)),
        "lora_alpha": int(artifact.adapter_config.get("lora_alpha", 16)),
        "privacy_mode": "lora_delta_only_no_prompts",
        "consensus": "pbft_canary_required",
    }


def deploy_verified_adapter_to_hagibis(
    artifact: VerifiedSafeTensorsArtifact,
    model_id: str,
    base_model_tag: str,
    *,
    daemon_url: str = "http://127.0.0.1:8085",
    ollama_url: Optional[str] = None,
    gatekeeper_token: str = "",
    repo_root: Path = _REPO_ROOT,
    promotion_gate_report: Optional[PromotionGateReport] = None,
    post_swap_health_ok: bool = True,
) -> Dict[str, Any]:
    """Validates unified_sandbox_policy.toml and deploys verified LoRA weights atomically."""
    if promotion_gate_report is not None and not promotion_gate_report.approved:
        raise SandboxSecurityError(
            "Promotion gate rejected adapter deployment: "
            + "; ".join(promotion_gate_report.reasons)
        )
    _verify_policy_allows_hotswap(repo_root)
    clean_daemon_url = _assert_loopback_policy_url(daemon_url, "daemon")

    for label, val in (("model_id", model_id), ("base_model_tag", base_model_tag)):
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in val):
            raise SandboxSecurityError(f"Control characters rejected in {label}: {val!r}")

    daemon_payload = json.dumps(
        {
            "action": "hot_swap_model_weights",
            "adapter_id": model_id,
            "payload": {
                "model_id": model_id,
                "format": "safetensors_lora",
                "artifact_path": str(artifact.path),
                "blake3": artifact.blake3_hex,
                "sha256": artifact.sha256_hex,
                "size_bytes": artifact.size_bytes,
                "lora_r": int(artifact.adapter_config.get("r", 8)),
                "lora_alpha": int(artifact.adapter_config.get("lora_alpha", 16)),
            },
        }
    ).encode("utf-8")

    headers = {"Content-Type": "application/json"}
    if gatekeeper_token:
        headers["Authorization"] = f"Bearer {gatekeeper_token}"

    req = urllib.request.Request(
        f"{clean_daemon_url}/api/cockpit/control",
        data=daemon_payload,
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        daemon_result = json.loads(resp.read().decode("utf-8"))

    auto_rollback: Optional[Dict[str, Any]] = None
    if not post_swap_health_ok:
        auto_rollback = rollback_model_weights_in_daemon(
            daemon_url=clean_daemon_url,
            gatekeeper_token=gatekeeper_token,
        )
        return {
            "daemon": daemon_result,
            "ollama": None,
            "auto_rollback": auto_rollback,
            "rolled_back": True,
            "blake3_hex": artifact.blake3_hex,
            "sha256_hex": artifact.sha256_hex,
        }

    ollama_result: Optional[Dict[str, Any]] = None
    if ollama_url:
        clean_ollama_url = _assert_loopback_policy_url(ollama_url, "ollama")
        modelfile = f"FROM {base_model_tag}\nADAPTER {artifact.path.parent}\n"
        ollama_payload = json.dumps(
            {
                "name": f"{model_id}:latest",
                "modelfile": modelfile,
                "stream": False,
            }
        ).encode("utf-8")
        oreq = urllib.request.Request(
            f"{clean_ollama_url}/api/create",
            data=ollama_payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(oreq, timeout=30) as oresp:
            ollama_result = json.loads(oresp.read().decode("utf-8"))

    return {
        "daemon": daemon_result,
        "ollama": ollama_result,
        "blake3_hex": artifact.blake3_hex,
        "sha256_hex": artifact.sha256_hex,
    }


def rollback_model_weights_in_daemon(
    *,
    daemon_url: str = "http://127.0.0.1:8085",
    thermal_limit_c: float = DEFAULT_THERMAL_PAUSE_C,
    gatekeeper_token: str = "",
    repo_root: Path = _REPO_ROOT,
) -> Dict[str, Any]:
    """Requests atomic generation rollback of resident model weights in hgb-daemon."""
    _verify_policy_allows_hotswap(repo_root)
    clean_daemon_url = _assert_loopback_policy_url(daemon_url, "daemon")
    payload = json.dumps(
        {
            "action": "rollback_model_weights",
            "payload": {
                "thermal_limit_c": float(thermal_limit_c),
            },
        }
    ).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if gatekeeper_token:
        headers["Authorization"] = f"Bearer {gatekeeper_token}"
    req = urllib.request.Request(
        f"{clean_daemon_url}/api/cockpit/control",
        data=payload,
        headers=headers,
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read().decode("utf-8"))


@dataclass
class UnslothAdaptationReceipt:
    ok: bool
    cycle_id: str
    mode: str
    dataset_samples: int
    dpo_pairs: int
    export_dir: str
    gguf_path: str
    manifest_path: str
    quant_method: str
    blake3_hex: str
    sha256_hex: str
    arrow_ipc_verified: bool
    ebpf_policy_profile: str
    otel_event_written: bool
    plan: UnslothTrainingPlan
    safetensors_path: str = ""
    safetensors_blake3_hex: str = ""
    safetensors_sha256_hex: str = ""
    safetensors_tensor_count: int = 0
    mesh_manifest: Optional[Dict[str, Any]] = None
    deployment_receipt: Optional[Dict[str, Any]] = None


class UnslothDatasetBuilder:
    """Parses `docs/training/01_FAILURE_CASEBOOK.md` and failure logs into ChatML/DPO datasets."""

    _CASE_SPLIT_RE = re.compile(r"^##\s+(Case\s+\d+.*?)$", re.MULTILINE)

    @classmethod
    def _extract_section(cls, body: str, label: str) -> str:
        pat = re.compile(
            rf"-\s+\*\*{re.escape(label)}[^*]*\*\*\s*(.*?)(?=\n-\s+\*\*|\Z)",
            re.DOTALL,
        )
        m = pat.search(body)
        return m.group(1).strip() if m else ""

    def parse_casebook(self, casebook_path: Path) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
        if casebook_path.is_symlink():
            raise SandboxSecurityError(f"Refusing symlinked casebook: {casebook_path}")
        raw = casebook_path.read_text(encoding="utf-8")
        raw = _redact_secrets(raw)
        # Validate payload through Hagibis security guard
        validate_untrusted_payload("unsloth_casebook", raw.encode("utf-8"))

        matches = list(self._CASE_SPLIT_RE.finditer(raw))
        sft_records: List[Dict[str, Any]] = []
        dpo_records: List[Dict[str, Any]] = []

        for idx, m in enumerate(matches):
            title = m.group(1).strip()
            start = m.end()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
            body = raw[start:end]

            broken = (
                self._extract_section(body, "Broken Output")
                or self._extract_section(body, "Broken Symptom")
                or self._extract_section(body, "Log Output")
            )
            healthy = (
                self._extract_section(body, "Healthy Output")
                or self._extract_section(body, "Healthy State")
                or self._extract_section(body, "Healthy Behavior")
                or self._extract_section(body, "Verification Command")
            )
            root_cause = self._extract_section(body, "Root Cause")
            exact_fix = self._extract_section(body, "Exact Fix")

            user_prompt = (
                f"Diagnose and fix Hagibis failure '{title}'.\n"
                f"Observed symptom:\n{broken}"
            )
            assistant_resp = (
                f"Root Cause: {root_cause}\n"
                f"Healthy State:\n{healthy}\n"
                f"Exact Fix: {exact_fix}"
            )
            sft_records.append(
                {
                    "id": f"casebook-{idx + 1}",
                    "source": str(casebook_path.name),
                    "messages": [
                        {
                            "role": "system",
                            "content": "You are the Hagibis sovereign SRE & autonomous self-healing agent.",
                        },
                        {"role": "user", "content": user_prompt},
                        {"role": "assistant", "content": assistant_resp},
                    ],
                }
            )
            dpo_records.append(
                {
                    "id": f"casebook-dpo-{idx + 1}",
                    "prompt": user_prompt,
                    "chosen": assistant_resp,
                    "rejected": broken or "Ignore the error and retry with unbounded concurrency.",
                }
            )
        return sft_records, dpo_records

    def ingest_otel_jsonl(
        self,
        otel_path: Path,
        cursor_path: Optional[Path] = None,
    ) -> List[Dict[str, str]]:
        """Cursor-resuming tailer for `otel_sink_daemon.py` failure/rollback/eBPF-denial spans."""
        if otel_path.is_symlink():
            raise SandboxSecurityError(f"Refusing symlinked OTel JSONL source: {otel_path}")
        if not otel_path.is_file():
            return []

        file_size = otel_path.stat().st_size
        offset = 0
        if cursor_path is not None:
            if cursor_path.is_symlink():
                raise SandboxSecurityError(f"Refusing symlinked OTel cursor file: {cursor_path}")
            if cursor_path.is_file():
                try:
                    saved = int(cursor_path.read_text(encoding="utf-8").strip())
                    if 0 <= saved <= file_size:
                        offset = saved
                except ValueError:
                    offset = 0

        entries: List[Dict[str, str]] = []
        with otel_path.open("rb") as fh:
            fh.seek(offset)
            for raw_line in fh:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    span = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(span, dict):
                    continue
                status = str(span.get("status", "")).strip().lower()
                is_failure = (
                    status in {"error", "failed", "denied", "rolled_back"}
                    or bool(span.get("ebpf_denied"))
                    or bool(span.get("error"))
                )
                if not is_failure:
                    continue
                symptom_raw = (
                    span.get("error")
                    or span.get("reason")
                    or span.get("symptom")
                    or f"OTel span failure ({span.get('event_type', 'unknown')})"
                )
                fix_raw = (
                    span.get("remediation")
                    or span.get("fix")
                    or "Isolate offending task in sandbox, inspect eBPF audit log, and roll back to previous verified generation."
                )
                symptom = _redact_secrets(str(symptom_raw))
                fix = _redact_secrets(str(fix_raw))
                validate_untrusted_payload(
                    "unsloth_otel_span",
                    json.dumps({"symptom": symptom, "fix": fix}).encode("utf-8"),
                )
                entries.append(
                    {"symptom": symptom, "fix": fix, "source": "otel_sink_daemon"}
                )
            new_offset = fh.tell()

        if cursor_path is not None:
            cursor_path.parent.mkdir(parents=True, exist_ok=True)
            cursor_path.write_text(str(new_offset), encoding="utf-8")
        return entries

    def ingest_mesh_failure_snapshots(
        self,
        snapshots: Sequence[Mapping[str, Any]],
    ) -> List[Dict[str, str]]:
        """Normalizes `hgb-mesh` `FailureSnapshotPayload` and rollback diffs into SFT/DPO entries."""
        entries: List[Dict[str, str]] = []
        for snap in snapshots:
            symptom_raw = (
                snap.get("error_signature")
                or snap.get("rejected_patch")
                or snap.get("symptom")
                or ""
            )
            fix_raw = (
                snap.get("immunity_patch")
                or snap.get("chosen_patch")
                or snap.get("fix")
                or ""
            )
            symptom = _redact_secrets(str(symptom_raw).strip())
            fix = _redact_secrets(str(fix_raw).strip())
            if not symptom or not fix:
                continue
            validate_untrusted_payload(
                "unsloth_mesh_snapshot",
                json.dumps({"symptom": symptom, "fix": fix}).encode("utf-8"),
            )
            entries.append(
                {"symptom": symptom, "fix": fix, "source": "cognition_mesh"}
            )
        return entries

    def build_jsonl_datasets(
        self,
        casebook_path: Path,
        output_dir: Path,
        extra_failure_logs: Optional[Sequence[Mapping[str, Any]]] = None,
        otel_source_jsonl: Optional[Path] = None,
        otel_cursor_path: Optional[Path] = None,
        mesh_failure_snapshots: Optional[Sequence[Mapping[str, Any]]] = None,
        replay_buffer_path: Optional[Path] = None,
        replay_ratio: float = 0.30,
    ) -> Tuple[Path, Path, int, int]:
        if output_dir.is_symlink():
            raise SandboxSecurityError(f"Refusing symlinked dataset directory: {output_dir}")
        output_dir.mkdir(parents=True, exist_ok=True)
        sft_records, dpo_records = self.parse_casebook(casebook_path)

        combined_logs: List[Mapping[str, Any]] = list(extra_failure_logs or [])
        if otel_source_jsonl is not None:
            combined_logs.extend(self.ingest_otel_jsonl(otel_source_jsonl, otel_cursor_path))
        if mesh_failure_snapshots:
            combined_logs.extend(self.ingest_mesh_failure_snapshots(mesh_failure_snapshots))

        if combined_logs:
            for idx, entry in enumerate(combined_logs):
                symptom = _redact_secrets(str(entry.get("symptom", "")))
                fix = _redact_secrets(str(entry.get("fix", "")))
                source = str(entry.get("source", "ch8_autonomous_loops"))
                if not symptom or not fix:
                    continue
                payload_str = json.dumps({"symptom": symptom, "fix": fix})
                validate_untrusted_payload("unsloth_agent_log", payload_str.encode("utf-8"))
                sft_records.append(
                    {
                        "id": f"agent-log-{idx + 1}",
                        "source": source,
                        "messages": [
                            {
                                "role": "system",
                                "content": "You are the Hagibis sovereign SRE & autonomous self-healing agent.",
                            },
                            {"role": "user", "content": f"Resolve autonomous loop failure:\n{symptom}"},
                            {"role": "assistant", "content": fix},
                        ],
                    }
                )
                dpo_records.append(
                    {
                        "id": f"agent-dpo-{idx + 1}",
                        "prompt": f"Resolve autonomous loop failure:\n{symptom}",
                        "chosen": fix,
                        "rejected": symptom,
                    }
                )

        if replay_buffer_path is not None and sft_records:
            buf = StratifiedReplayBuffer(replay_buffer_path)
            fresh_records = [
                {
                    "id": r.get("id", ""),
                    "domain": r.get("source", "general"),
                    "source": r.get("source", "general"),
                    "messages": r.get("messages", []),
                }
                for r in sft_records
                if isinstance(r, dict)
            ]
            sft_records = buf.mix_with_replay(sft_records, replay_ratio=replay_ratio)
            # Only add newly generated records to the buffer (never re-insert replayed history).
            buf.add_records(fresh_records)
            buf.save(replay_buffer_path)

        sft_path = output_dir / "unsloth_sft_chatml.jsonl"
        dpo_path = output_dir / "unsloth_dpo_pairs.jsonl"
        sft_path.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in sft_records) + ("\n" if sft_records else ""),
            encoding="utf-8",
        )
        dpo_path.write_text(
            "\n".join(json.dumps(r, sort_keys=True) for r in dpo_records) + ("\n" if dpo_records else ""),
            encoding="utf-8",
        )
        return sft_path, dpo_path, len(sft_records), len(dpo_records)


class UnslothGovernorPolicy:
    """Enforces host resource rules (`99-hagibis-hardware-governor.rules`) & unified sandbox policy."""

    def __init__(self, repo_root: Path = _REPO_ROOT) -> None:
        self.repo_root = Path(repo_root)

    def probe_host_telemetry(self) -> HostTelemetrySnapshot:
        cpu_temp_c = 48.0
        temps: List[float] = []
        tz_root = Path("/sys/class/thermal")
        if tz_root.is_dir():
            for tz in tz_root.glob("thermal_zone*/temp"):
                try:
                    val = float(tz.read_text(encoding="utf-8").strip())
                    if val > 1000.0:
                        val /= 1000.0
                    if 0.0 < val < 130.0:
                        temps.append(val)
                except OSError:
                    continue
        if temps:
            cpu_temp_c = max(temps)

        avail_ram_mb = 4096
        meminfo = Path("/proc/meminfo")
        if meminfo.is_file():
            try:
                for line in meminfo.read_text(encoding="utf-8").splitlines():
                    if line.startswith("MemAvailable:"):
                        avail_ram_mb = int(line.split()[1]) // 1024
                        break
            except (OSError, ValueError):
                pass

        psi_mem = 0.0
        psi_path = Path("/proc/pressure/memory")
        if psi_path.is_file():
            try:
                m = re.search(r"avg10=([0-9.]+)", psi_path.read_text(encoding="utf-8"))
                if m:
                    psi_mem = float(m.group(1))
            except (OSError, ValueError):
                pass

        ac_connected = True
        for ac_path in Path("/sys/class/power_supply").glob("A*/online") if Path("/sys/class/power_supply").is_dir() else []:
            try:
                ac_connected = ac_path.read_text(encoding="utf-8").strip() == "1"
                break
            except OSError:
                continue

        has_cuda = False
        try:
            import torch  # type: ignore

            has_cuda = bool(torch.cuda.is_available())
        except Exception:
            has_cuda = False

        gov_rules = (self.repo_root / "deploy" / "host" / "99-hagibis-hardware-governor.rules").is_file()
        return HostTelemetrySnapshot(
            cpu_temp_c=cpu_temp_c,
            avail_ram_mb=avail_ram_mb,
            psi_mem_some_avg10=psi_mem,
            ac_connected=ac_connected,
            has_cuda_gpu=has_cuda,
            governor_rules_present=gov_rules,
        )

    def evaluate_training_plan(
        self,
        snapshot: HostTelemetrySnapshot,
        *,
        thermal_pause_c: float = DEFAULT_THERMAL_PAUSE_C,
        min_avail_ram_mb: int = DEFAULT_MIN_AVAIL_RAM_MB,
        remote_mesh_peer: Optional[str] = None,
    ) -> UnslothTrainingPlan:
        policy = load_unified_policy(self.repo_root / "deploy" / "policy" / "unified_sandbox_policy.toml")
        wasm_limit = int(policy.get("memory", {}).get("wasm_max_linear_memory_bytes", 268_435_456))
        ebpf_mode = str(policy.get("syscalls", {}).get("ebpf_enforce_mode", "ENFORCE_KILL"))

        full_guard_env = build_sandbox_guard_env(os.environ)
        env_overrides = {
            k: v
            for k, v in full_guard_env.items()
            if k.startswith(("HGB_", "OMP_", "RAYON_", "CARGO_BUILD_"))
        }
        env_overrides.update(
            {
                "HGB_SANDBOX_ENFORCE": "1",
                "HGB_SECCOMP_ENFORCE": "1",
                "HGB_SHIM_MODE": "enforce",
                "OMP_NUM_THREADS": "1",
                "RAYON_NUM_THREADS": "1",
                "CARGO_BUILD_JOBS": "1",
                "TOKENIZERS_PARALLELISM": "false",
            }
        )

        if snapshot.cpu_temp_c >= thermal_pause_c or snapshot.psi_mem_some_avg10 >= 15.0:
            return UnslothTrainingPlan(
                admitted=False,
                mode="thermal_paused",
                quant_method="q2_k",
                lora_r=0,
                lora_alpha=0,
                max_seq_len=0,
                batch_size=0,
                grad_accum=0,
                governor_profile="powersave",
                ebpf_enforce_mode=ebpf_mode,
                wasm_linear_mem_limit_bytes=wasm_limit,
                reason=(
                    f"Thermal/PSI safeguard triggered (temp={snapshot.cpu_temp_c:.1f}C "
                    f"limit={thermal_pause_c:.1f}C, psi={snapshot.psi_mem_some_avg10:.2f})"
                ),
                env_overrides=env_overrides,
            )

        if snapshot.avail_ram_mb < min_avail_ram_mb:
            return UnslothTrainingPlan(
                admitted=False,
                mode="memory_paused",
                quant_method="q2_k",
                lora_r=0,
                lora_alpha=0,
                max_seq_len=0,
                batch_size=0,
                grad_accum=0,
                governor_profile="powersave",
                ebpf_enforce_mode=ebpf_mode,
                wasm_linear_mem_limit_bytes=wasm_limit,
                reason=(
                    f"Memory safety floor triggered (avail={snapshot.avail_ram_mb}MB "
                    f"< min={min_avail_ram_mb}MB)"
                ),
                env_overrides=env_overrides,
            )

        if snapshot.avail_ram_mb < DEFAULT_FULL_PRECISION_RAM_MB or not snapshot.ac_connected:
            quant_method = "q2_k"
        elif snapshot.cpu_temp_c < DEFAULT_THERMAL_WARM_C:
            quant_method = "q8_0"
        else:
            quant_method = "q4_k_m"

        if snapshot.has_cuda_gpu:
            warm = snapshot.cpu_temp_c >= DEFAULT_THERMAL_WARM_C
            return UnslothTrainingPlan(
                admitted=True,
                mode="gpu_4bit_qlora",
                quant_method=quant_method,
                lora_r=16 if not warm else 8,
                lora_alpha=32 if not warm else 16,
                max_seq_len=2048 if not warm else 1024,
                batch_size=2 if (not warm and snapshot.avail_ram_mb >= 4096) else 1,
                grad_accum=4,
                governor_profile="performance" if (snapshot.ac_connected and not warm) else "balanced",
                ebpf_enforce_mode=ebpf_mode,
                wasm_linear_mem_limit_bytes=wasm_limit,
                reason=f"CUDA 4-bit QLoRA admitted (quant={quant_method})",
                env_overrides=env_overrides,
            )

        if remote_mesh_peer and (not snapshot.has_cuda_gpu or snapshot.avail_ram_mb < DEFAULT_FULL_PRECISION_RAM_MB):
            return UnslothTrainingPlan(
                admitted=True,
                mode="remote_mesh_gpu",
                quant_method=quant_method,
                lora_r=16,
                lora_alpha=32,
                max_seq_len=2048,
                batch_size=2,
                grad_accum=4,
                governor_profile="balanced",
                ebpf_enforce_mode=ebpf_mode,
                wasm_linear_mem_limit_bytes=wasm_limit,
                reason=f"Offloading LoRA replay training to remote mesh GPU peer: {remote_mesh_peer}",
                env_overrides=env_overrides,
            )

        return UnslothTrainingPlan(
            admitted=True,
            mode="cpu_single_thread_dry_run",
            quant_method=quant_method,
            lora_r=8,
            lora_alpha=16,
            max_seq_len=512,
            batch_size=1,
            grad_accum=4,
            governor_profile="balanced" if snapshot.ac_connected else "powersave",
            ebpf_enforce_mode=ebpf_mode,
            wasm_linear_mem_limit_bytes=wasm_limit,
            reason=f"No CUDA GPU detected; single-threaded safe mode (quant={quant_method})",
            env_overrides=env_overrides,
        )


class UnslothTrainerBridge:
    """Executes Unsloth LoRA/QLoRA fine-tuning or deterministic GGUF v3 dry-run export."""

    def __init__(self, repo_root: Path = _REPO_ROOT) -> None:
        self.repo_root = Path(repo_root)

    @staticmethod
    def validate_model_source(model_id_or_url: str) -> None:
        if model_id_or_url.startswith(("http://", "https://")):
            validate_outbound_url(model_id_or_url)

    def _write_dry_run_gguf_v3(
        self,
        gguf_path: Path,
        *,
        base_model: str,
        quant_method: str,
        dataset_samples: int,
    ) -> None:
        header = struct.pack("<4sIQQ", GGUF_MAGIC, 3, 4, 3)
        meta_payload = json.dumps(
            {
                "producer": "unsloth_hagibis_bridge",
                "dry_run": True,
                "base_model": base_model,
                "quantization_method": quant_method,
                "dataset_samples": dataset_samples,
            },
            sort_keys=True,
        ).encode("utf-8")
        # Pad deterministically to >= 4096 bytes for realistic header/page routing tests
        pad = b"\x00" * max(0, 4096 - len(header) - len(meta_payload))
        gguf_path.write_bytes(header + meta_payload + pad)

    def _write_dry_run_safetensors_adapter(
        self,
        adapter_dir: Path,
        *,
        base_model: str,
        plan: UnslothTrainingPlan,
        dataset_samples: int,
    ) -> Path:
        if adapter_dir.is_symlink():
            raise SandboxSecurityError(f"Refusing symlinked adapter directory: {adapter_dir}")
        adapter_dir.mkdir(parents=True, exist_ok=True)
        lora_r = max(1, int(plan.lora_r or 8))
        elems_per_tensor = lora_r * 4
        tensor_bytes = elems_per_tensor * 2  # F16
        header = {
            "__metadata__": {
                "format": "pt",
                "producer": "unsloth_hagibis_bridge",
                "dry_run": "true",
                "base_model": base_model,
                "dataset_samples": str(dataset_samples),
            },
            "base_model.model.layers.0.self_attn.q_proj.lora_A.weight": {
                "dtype": "F16",
                "shape": [lora_r, 4],
                "data_offsets": [0, tensor_bytes],
            },
            "base_model.model.layers.0.self_attn.q_proj.lora_B.weight": {
                "dtype": "F16",
                "shape": [4, lora_r],
                "data_offsets": [tensor_bytes, tensor_bytes * 2],
            },
        }
        header_bytes = json.dumps(header, sort_keys=True).encode("utf-8")
        st_path = adapter_dir / "adapter_model.safetensors"
        st_path.write_bytes(
            struct.pack("<Q", len(header_bytes))
            + header_bytes
            + (b"\x00\x3c" * (elems_per_tensor * 2))
        )
        cfg_path = adapter_dir / "adapter_config.json"
        cfg_path.write_text(
            json.dumps(
                {
                    "peft_type": "LORA",
                    "base_model_name_or_path": base_model,
                    "r": lora_r,
                    "lora_alpha": max(1, int(plan.lora_alpha or 16)),
                    "target_modules": [
                        "q_proj", "k_proj", "v_proj", "o_proj",
                        "gate_proj", "up_proj", "down_proj",
                    ],
                },
                indent=2,
                sort_keys=True,
            )
            + "\n",
            encoding="utf-8",
        )
        return st_path

    def run_and_export_bundle(
        self,
        *,
        base_model: str,
        sft_jsonl_path: Path,
        export_dir: Path,
        plan: UnslothTrainingPlan,
        dataset_samples: int,
        dry_run: bool = False,
    ) -> Tuple[Path, Path, str, str, VerifiedSafeTensorsArtifact]:
        self.validate_model_source(base_model)
        if export_dir.is_symlink():
            raise SandboxSecurityError(f"Refusing symlinked export directory: {export_dir}")
        export_dir.mkdir(parents=True, exist_ok=True)
        gguf_filename = f"hagibis-adapted-{plan.quant_method}.gguf"
        gguf_path = export_dir / gguf_filename
        if gguf_path.is_symlink():
            raise SandboxSecurityError(f"Refusing symlinked GGUF output path: {gguf_path}")
        adapter_dir = export_dir / "lora_adapter"

        use_live_unsloth = (not dry_run) and plan.mode == "gpu_4bit_qlora"
        if use_live_unsloth:
            try:
                from datasets import load_dataset  # type: ignore
                from trl import SFTTrainer  # type: ignore
                from transformers import TrainingArguments  # type: ignore
                from unsloth import FastLanguageModel  # type: ignore

                model, tokenizer = FastLanguageModel.from_pretrained(
                    model_name=base_model,
                    max_seq_length=plan.max_seq_len,
                    dtype=None,
                    load_in_4bit=True,
                )
                model = FastLanguageModel.get_peft_model(
                    model,
                    r=plan.lora_r,
                    target_modules=[
                        "q_proj", "k_proj", "v_proj", "o_proj",
                        "gate_proj", "up_proj", "down_proj",
                    ],
                    lora_alpha=plan.lora_alpha,
                    lora_dropout=0,
                    bias="none",
                    use_gradient_checkpointing="unsloth",
                    random_state=3407,
                )
                ds = load_dataset("json", data_files=str(sft_jsonl_path), split="train")

                def _fmt(batch: Mapping[str, Any]) -> Dict[str, List[str]]:
                    texts = []
                    for msgs in batch["messages"]:
                        texts.append(
                            "\n".join(f"<|{m['role']}|>\n{m['content']}" for m in msgs)
                        )
                    return {"text": texts}

                ds = ds.map(_fmt, batched=True)
                trainer = SFTTrainer(
                    model=model,
                    tokenizer=tokenizer,
                    train_dataset=ds,
                    dataset_text_field="text",
                    max_seq_length=plan.max_seq_len,
                    args=TrainingArguments(
                        per_device_train_batch_size=plan.batch_size,
                        gradient_accumulation_steps=plan.grad_accum,
                        warmup_steps=2,
                        max_steps=max(4, min(60, dataset_samples * 2)),
                        learning_rate=2e-4,
                        fp16=True,
                        logging_steps=1,
                        output_dir=str(export_dir / "checkpoints"),
                        report_to="none",
                    ),
                )
                trainer.train()
                adapter_dir.mkdir(parents=True, exist_ok=True)
                model.save_pretrained(str(adapter_dir), safe_serialization=True)
                model.save_pretrained_gguf(
                    str(export_dir / "gguf_out"),
                    tokenizer,
                    quantization_method=plan.quant_method,
                )
                exported = next((export_dir / "gguf_out").glob("*.gguf"), None)
                if exported is None:
                    raise RuntimeError("Unsloth save_pretrained_gguf produced no .gguf artifact")
                gguf_filename = exported.name
                gguf_path = export_dir / gguf_filename
                import shutil
                shutil.copyfile(exported, gguf_path)
            except ImportError as exc:
                raise RuntimeError(
                    "Unsloth runtime is not installed in this Python environment; re-run with dry_run=True for synthetic validation."
                ) from exc
        else:
            self._write_dry_run_gguf_v3(
                gguf_path,
                base_model=base_model,
                quant_method=plan.quant_method,
                dataset_samples=dataset_samples,
            )
            self._write_dry_run_safetensors_adapter(
                adapter_dir,
                base_model=base_model,
                plan=plan,
                dataset_samples=dataset_samples,
            )

        verified_adapter = verify_safetensors_adapter(adapter_dir)
        sha256_hex, blake3_hex = _compute_stream_digests(gguf_path)
        manifest_path = export_dir / UNSLOTH_EXPORT_MANIFEST_NAME
        manifest = {
            "schema_version": "1.0.0",
            "base_model": base_model,
            "quantization_method": plan.quant_method,
            "gguf_filename": gguf_filename,
            "blake3_hex": blake3_hex,
            "sha256_hex": sha256_hex,
            "dataset_samples": dataset_samples,
            "lora_r": plan.lora_r,
            "ebpf_policy_profile": "sovereign-fail-closed",
            "wasm_linear_mem_limit_bytes": plan.wasm_linear_mem_limit_bytes,
            "safetensors_filename": "lora_adapter/adapter_model.safetensors",
            "safetensors_blake3_hex": verified_adapter.blake3_hex,
            "safetensors_sha256_hex": verified_adapter.sha256_hex,
            "safetensors_tensor_count": verified_adapter.tensor_count,
        }
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        return gguf_path, manifest_path, blake3_hex, sha256_hex, verified_adapter

    def run_and_export(
        self,
        *,
        base_model: str,
        sft_jsonl_path: Path,
        export_dir: Path,
        plan: UnslothTrainingPlan,
        dataset_samples: int,
        dry_run: bool = False,
    ) -> Tuple[Path, Path, str, str]:
        gguf_path, manifest_path, blake3_hex, sha256_hex, _adapter = self.run_and_export_bundle(
            base_model=base_model,
            sft_jsonl_path=sft_jsonl_path,
            export_dir=export_dir,
            plan=plan,
            dataset_samples=dataset_samples,
            dry_run=dry_run,
        )
        return gguf_path, manifest_path, blake3_hex, sha256_hex


class UnslothIpcTelemetryEmitter:
    """Encodes training metadata via zero-copy Arrow/FlatBuffers IPC and emits OTel JSONL spans."""

    def __init__(self, otel_jsonl_path: Optional[Path] = None) -> None:
        self.otel_jsonl_path = otel_jsonl_path
        self.arrow_connector = OssArrowMojoConnector()

    def encode_dataset_arrow_ipc(self, cycle_id: str, sft_rows: Sequence[Mapping[str, Any]]) -> bool:
        table_rows = [
            [str(r.get("id", "")), str(r.get("source", ""))]
            for r in sft_rows
        ] or [["empty", "none"]]
        doc = OssDocument(
            document_id=f"unsloth:{cycle_id}",
            software="unsloth",
            category="structured_json_markdown",
            source_format="jsonl",
            title=f"Unsloth Adaptation Dataset ({cycle_id})",
            markdown_body=f"{len(table_rows)} instruction samples",
            sections=[r[0] for r in table_rows],
            tabular_rows=table_rows,
        )
        packet = self.arrow_connector.encode_and_verify(doc, query_text="failure_casebook")
        return bool(packet.verify_integrity())

    def emit_otel_span(self, event: Mapping[str, Any]) -> bool:
        if self.otel_jsonl_path is None:
            return False
        if str(self.otel_jsonl_path).startswith("/media/") and self.otel_jsonl_path.suffix == ".sock":
            raise SandboxSecurityError("Refusing Unix socket on vfat /media mount")
        self.otel_jsonl_path.parent.mkdir(parents=True, exist_ok=True)
        record = {
            "event_type": "unsloth_adaptation_cycle",
            "ts_ns": time.time_ns(),
            "service.name": "hagibis-unsloth-bridge",
            **dict(event),
        }
        with self.otel_jsonl_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
        return True


class AutonomousUnslothAdaptationLoop:
    """Closed-loop adaptation linking `ch8_autonomous_loops.py` failure logs to Unsloth exports."""

    def __init__(self, repo_root: Path = _REPO_ROOT) -> None:
        self.repo_root = Path(repo_root)
        self.dataset_builder = UnslothDatasetBuilder()
        self.governor = UnslothGovernorPolicy(self.repo_root)
        self.trainer = UnslothTrainerBridge(self.repo_root)

    def run_cycle(
        self,
        *,
        casebook_path: Path,
        output_dir: Path,
        base_model: str = DEFAULT_BASE_MODEL,
        extra_failure_logs: Optional[Sequence[Mapping[str, Any]]] = None,
        otel_source_jsonl: Optional[Path] = None,
        otel_cursor_path: Optional[Path] = None,
        mesh_failure_snapshots: Optional[Sequence[Mapping[str, Any]]] = None,
        otel_jsonl_path: Optional[Path] = None,
        snapshot_override: Optional[HostTelemetrySnapshot] = None,
        deploy_daemon_url: Optional[str] = None,
        publish_ollama_url: Optional[str] = None,
        model_id: str = "unsloth_lora_active",
        gatekeeper_token: str = "",
        dry_run: bool = True,
    ) -> UnslothAdaptationReceipt:
        cycle_id = f"unsloth-{int(time.time())}"
        parity = verify_cross_runtime_parity(self.repo_root)
        ebpf_status = get_kernel_ebpf_sandbox_status()
        snapshot = snapshot_override or self.governor.probe_host_telemetry()
        plan = self.governor.evaluate_training_plan(snapshot)

        if not plan.admitted:
            emitter = UnslothIpcTelemetryEmitter(otel_jsonl_path)
            wrote = emitter.emit_otel_span(
                {
                    "cycle_id": cycle_id,
                    "status": "paused",
                    "reason": plan.reason,
                    "cpu_temp_c": snapshot.cpu_temp_c,
                    "avail_ram_mb": snapshot.avail_ram_mb,
                    "ebpf_ready": bool(ebpf_status.get("bpf_elf_valid", False)),
                }
            )
            return UnslothAdaptationReceipt(
                ok=False,
                cycle_id=cycle_id,
                mode=plan.mode,
                dataset_samples=0,
                dpo_pairs=0,
                export_dir=str(output_dir),
                gguf_path="",
                manifest_path="",
                quant_method=plan.quant_method,
                blake3_hex="",
                sha256_hex="",
                arrow_ipc_verified=False,
                ebpf_policy_profile=parity.profile,
                otel_event_written=wrote,
                plan=plan,
            )

        ds_dir = output_dir / "datasets"
        exp_dir = output_dir / "export"
        sft_path, _dpo_path, sft_count, dpo_count = self.dataset_builder.build_jsonl_datasets(
            casebook_path,
            ds_dir,
            extra_failure_logs=extra_failure_logs,
            otel_source_jsonl=otel_source_jsonl,
            otel_cursor_path=otel_cursor_path,
            mesh_failure_snapshots=mesh_failure_snapshots,
        )
        sft_rows = [
            json.loads(line)
            for line in sft_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

        gguf_path, manifest_path, blake3_hex, sha256_hex, adapter = self.trainer.run_and_export_bundle(
            base_model=base_model,
            sft_jsonl_path=sft_path,
            export_dir=exp_dir,
            plan=plan,
            dataset_samples=sft_count,
            dry_run=dry_run,
        )

        mesh_manifest = build_mesh_lora_broadcast_manifest(
            adapter,
            model_id=model_id,
            base_model=base_model,
        )
        deployment_receipt: Optional[Dict[str, Any]] = None
        if deploy_daemon_url:
            deployment_receipt = deploy_verified_adapter_to_hagibis(
                adapter,
                model_id=model_id,
                base_model_tag=base_model,
                daemon_url=deploy_daemon_url,
                ollama_url=publish_ollama_url,
                gatekeeper_token=gatekeeper_token,
                repo_root=self.repo_root,
            )

        emitter = UnslothIpcTelemetryEmitter(otel_jsonl_path)
        arrow_ok = emitter.encode_dataset_arrow_ipc(cycle_id, sft_rows)
        otel_ok = emitter.emit_otel_span(
            {
                "cycle_id": cycle_id,
                "status": "completed",
                "mode": plan.mode,
                "quant_method": plan.quant_method,
                "dataset_samples": sft_count,
                "dpo_pairs": dpo_count,
                "blake3_hex": blake3_hex,
                "sha256_hex": sha256_hex,
                "safetensors_blake3_hex": adapter.blake3_hex,
                "safetensors_tensor_count": adapter.tensor_count,
                "arrow_ipc_verified": arrow_ok,
                "ebpf_policy_profile": parity.profile,
                "parity_ok": parity.ok,
            }
        )

        return UnslothAdaptationReceipt(
            ok=True,
            cycle_id=cycle_id,
            mode=plan.mode,
            dataset_samples=sft_count,
            dpo_pairs=dpo_count,
            export_dir=str(exp_dir),
            gguf_path=str(gguf_path),
            manifest_path=str(manifest_path),
            quant_method=plan.quant_method,
            blake3_hex=blake3_hex,
            sha256_hex=sha256_hex,
            arrow_ipc_verified=arrow_ok,
            ebpf_policy_profile=parity.profile,
            otel_event_written=otel_ok,
            plan=plan,
            safetensors_path=str(adapter.path),
            safetensors_blake3_hex=adapter.blake3_hex,
            safetensors_sha256_hex=adapter.sha256_hex,
            safetensors_tensor_count=adapter.tensor_count,
            mesh_manifest=mesh_manifest,
            deployment_receipt=deployment_receipt,
        )


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Hagibis <-> Unsloth Training & Edge Export Bridge")
    parser.add_argument(
        "--casebook",
        type=Path,
        default=_REPO_ROOT / "docs" / "training" / "01_FAILURE_CASEBOOK.md",
    )
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--base-model", type=str, default=DEFAULT_BASE_MODEL)
    parser.add_argument("--model-id", type=str, default="unsloth_lora_active")
    parser.add_argument("--otel-jsonl", type=Path, default=None)
    parser.add_argument("--otel-source-jsonl", type=Path, default=None)
    parser.add_argument("--otel-cursor", type=Path, default=None)
    parser.add_argument("--deploy-daemon-url", type=str, default=None)
    parser.add_argument("--publish-ollama-url", type=str, default=None)
    parser.add_argument("--gatekeeper-token", type=str, default="")
    parser.add_argument("--dry-run", action="store_true", help="Export deterministic GGUF v3 + SafeTensors without GPU training")
    args = parser.parse_args(argv)

    loop = AutonomousUnslothAdaptationLoop(_REPO_ROOT)
    receipt = loop.run_cycle(
        casebook_path=args.casebook,
        output_dir=args.output_dir,
        base_model=args.base_model,
        otel_source_jsonl=args.otel_source_jsonl,
        otel_cursor_path=args.otel_cursor,
        otel_jsonl_path=args.otel_jsonl,
        deploy_daemon_url=args.deploy_daemon_url,
        publish_ollama_url=args.publish_ollama_url,
        model_id=args.model_id,
        gatekeeper_token=args.gatekeeper_token,
        dry_run=args.dry_run,
    )
    print(json.dumps(asdict(receipt), indent=2, sort_keys=True))
    return 0 if receipt.ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
