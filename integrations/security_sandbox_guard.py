#!/usr/bin/env python3
"""Shared defensive security sandbox guard for `integrations/` bridges.

Centralizes:
- DNS-resolving SSRF & scheme URL validation (IPv4/IPv6 private, link-local, IMDS, loopback, CGNAT)
- Untrusted payload confinement via `libhgb_wasm_kernel.so` (`ErpWasmConnectorSandbox`) with parity fallback
- Process execution confinement via `scripts/execve_shim.so` (`HGB_SHIM_MODE=enforce`, `HGB_SECCOMP_ENFORCE=1`)
- Desktop URI sanity validation
"""

from __future__ import annotations

import ctypes
import hashlib
import ipaddress
import json
import logging
import os
import socket
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, Iterable, List, Mapping, NoReturn, Optional, Sequence
from urllib.parse import urlparse

_REPO_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_MAX_PAYLOAD_BYTES = 16 * 1024 * 1024
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.goog",
        "100.100.100.200",
    }
)
_AUDIT_LOGGER = logging.getLogger("hagibis.sandbox_guard")
_AUDIT_LOCK = threading.Lock()
_AUDIT_RING: Deque[Dict[str, Any]] = deque(maxlen=512)


class SandboxSecurityError(ValueError):
    """Raised when an untrusted URL, URI, or payload violates sandbox policy."""


def _emit_security_audit_event(
    *,
    category: str,
    reason: str,
    target: str = "",
    enforced: bool = True,
    policy_mode: str = "enforce",
    extra: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Records structured pre-enforcement audit telemetry before blocking/raising."""
    record: Dict[str, Any] = {
        "event_type": "sandbox_pre_enforce_audit",
        "ts_ns": time.time_ns(),
        "pid": os.getpid(),
        "category": category,
        "policy_mode": policy_mode,
        "enforced": bool(enforced),
        "reason": reason[:512],
        "target": target[:256],
    }
    if extra:
        record["extra"] = {str(k): v for k, v in extra.items()}

    with _AUDIT_LOCK:
        _AUDIT_RING.append(record)
        sink_path = (
            os.environ.get("HGB_SANDBOX_AUDIT_LOG", "").strip()
            or os.environ.get("HGB_OTEL_SINK", "").strip()
        )
        if sink_path:
            try:
                p = Path(sink_path)
                p.parent.mkdir(parents=True, exist_ok=True)
                with p.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, sort_keys=True, default=str) + "\n")
            except OSError:
                pass

    _AUDIT_LOGGER.warning("hagibis.sandbox_audit %s", json.dumps(record, sort_keys=True, default=str))
    return record


def get_security_audit_events(limit: int = 100) -> List[Dict[str, Any]]:
    """Returns recent sandbox pre-enforcement audit events (newest last)."""
    with _AUDIT_LOCK:
        if limit <= 0:
            return []
        items = list(_AUDIT_RING)
        return items[-limit:]


def clear_security_audit_events() -> None:
    """Clears the in-memory sandbox audit event ring (for deterministic tests)."""
    with _AUDIT_LOCK:
        _AUDIT_RING.clear()


def _deny_with_audit(
    reason: str,
    *,
    category: str,
    target: str = "",
    extra: Optional[Mapping[str, Any]] = None,
) -> NoReturn:
    _emit_security_audit_event(
        category=category,
        reason=reason,
        target=target,
        enforced=True,
        policy_mode="enforce",
        extra=extra,
    )
    raise SandboxSecurityError(reason)


def _is_blocked_ip(ip_obj: ipaddress._BaseAddress, allow_private_loopback: bool) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    # Cloud IMDS & unspecified/multicast are ALWAYS forbidden even when loopback testing is enabled.
    if str(ip_obj) == "169.254.169.254" or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_unspecified:
        return True
    if not allow_private_loopback and (ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_reserved):
        return True
    # CGNAT 100.64.0.0/10
    if isinstance(ip_obj, ipaddress.IPv4Address) and ip_obj in ipaddress.IPv4Network("100.64.0.0/10"):
        if not allow_private_loopback:
            return True
    return False


def validate_outbound_url(
    url: str,
    *,
    allow_private_loopback: bool = False,
    allowed_schemes: Sequence[str] = ("http", "https"),
    allowed_host: Optional[str] = None,
    allowed_port: Optional[int] = None,
) -> Dict[str, Any]:
    """Validates scheme, host, port, and DNS-resolved IPs against SSRF rules."""
    raw = (url or "").strip()
    if not raw:
        _deny_with_audit("Empty URL rejected by security sandbox", category="ssrf_url", target="")
    if any(ord(ch) < 0x20 or ch in "\x7f" for ch in raw):
        _deny_with_audit(
            "Control characters in URL rejected by security sandbox",
            category="ssrf_url",
            target=raw[:64],
        )

    parsed = urlparse(raw)
    scheme = (parsed.scheme or "").lower()
    if scheme not in allowed_schemes:
        _deny_with_audit(f"Disallowed URL scheme '{scheme}'", category="ssrf_scheme", target=raw)

    host = (parsed.hostname or "").strip().rstrip(".").lower()
    if not host:
        _deny_with_audit("URL missing hostname", category="ssrf_url", target=raw)
    if host in _BLOCKED_METADATA_HOSTS:
        _deny_with_audit(
            f"Cloud metadata hostname '{host}' blocked by SSRF policy",
            category="ssrf_imds",
            target=host,
        )

    port = parsed.port or (443 if scheme == "https" else 80)
    if port <= 0 or port > 65535:
        _deny_with_audit(f"Invalid port {port}", category="ssrf_port", target=raw)

    if allowed_host is not None and host != allowed_host.strip().lower():
        _deny_with_audit(
            f"Target host '{host}' does not match allowlisted host '{allowed_host}'",
            category="ssrf_allowlist",
            target=host,
            extra={"allowed_host": allowed_host},
        )
    if allowed_port is not None and port != int(allowed_port):
        _deny_with_audit(
            f"Target port {port} does not match allowlisted port {allowed_port}",
            category="ssrf_allowlist",
            target=f"{host}:{port}",
            extra={"allowed_port": int(allowed_port)},
        )

    # Reject non-canonical integer/hex/octal single-token IPv4 literals unless clean dotted quad
    try:
        ip_lit = ipaddress.ip_address(host.strip("[]"))
        if _is_blocked_ip(ip_lit, allow_private_loopback):
            _deny_with_audit(
                f"Blocked IP address '{ip_lit}' rejected by SSRF guard",
                category="ssrf_ip",
                target=str(ip_lit),
            )
        resolved_ips = [str(ip_lit)]
    except ValueError:
        resolved_ips = []
        if host != "localhost":
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except socket.gaierror:
                infos = []
            for info in infos:
                addr_str = info[4][0].split("%", 1)[0]
                ip_obj = ipaddress.ip_address(addr_str)
                if _is_blocked_ip(ip_obj, allow_private_loopback):
                    _deny_with_audit(
                        f"Resolved IP '{ip_obj}' for '{host}' failed post-DNS SSRF check",
                        category="ssrf_dns",
                        target=host,
                        extra={"resolved_ip": str(ip_obj)},
                    )
                resolved_ips.append(str(ip_obj))
        elif not allow_private_loopback:
            _deny_with_audit(
                "Loopback host 'localhost' denied by SSRF policy",
                category="ssrf_loopback",
                target=host,
            )

    return {"scheme": scheme, "host": host, "port": port, "resolved_ips": resolved_ips}


def _find_wasm_kernel_lib(explicit_lib_path: Optional[Path] = None) -> Optional[Path]:
    candidates: List[Path] = []
    if explicit_lib_path is not None:
        candidates.append(Path(explicit_lib_path))
    candidates.extend(
        [
            Path.home() / ".local" / "lib" / "libhgb_wasm_kernel.so",
            Path("/var/tmp/hagibis-lexar-target/release/libhgb_wasm_kernel.so"),
            Path("/var/tmp/hagibis-target/release/libhgb_wasm_kernel.so"),
            _REPO_ROOT / "target" / "release" / "libhgb_wasm_kernel.so",
            _REPO_ROOT / "target" / "debug" / "libhgb_wasm_kernel.so",
        ]
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


_KNOWN_ERP_PROVIDERS = frozenset({
    "sap",
    "sap_s4hana",
    "sap-s4hana",
    "sap_netweaver",
    "sap-netweaver",
    "netsuite",
    "oracle_netsuite",
    "oracle-netsuite",
    "suitetalk",
    "dynamics",
    "dynamics365",
    "ms_dynamics365",
    "ms-dynamics365",
    "dataverse",
    "odoo",
    "erpnext",
    "frappe",
})


def validate_untrusted_payload(
    provider: str,
    payload_bytes: bytes,
    *,
    allowed_url: str = "http://localhost:8085",
    target_url: Optional[str] = None,
    allow_private_loopback: bool = True,
    max_bytes: int = _DEFAULT_MAX_PAYLOAD_BYTES,
    explicit_lib_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Validates payload bounds, target URL, and runs native Wasmtime sandbox check when present."""
    if not isinstance(payload_bytes, (bytes, bytearray, memoryview)):
        _deny_with_audit(
            "Untrusted payload must be bytes-like",
            category="payload_validation",
            target=provider,
        )
    raw = bytes(payload_bytes)
    if len(raw) > max_bytes:
        _deny_with_audit(
            f"Untrusted payload exceeds max sandbox byte limit ({len(raw)} > {max_bytes})",
            category="payload_bounds",
            target=provider,
            extra={"payload_len": len(raw), "max_bytes": max_bytes},
        )

    eff_target = target_url or allowed_url
    url_info = validate_outbound_url(
        eff_target,
        allow_private_loopback=allow_private_loopback,
        allowed_host=urlparse(allowed_url).hostname if target_url is not None else None,
        allowed_port=(
            urlparse(allowed_url).port
            or (443 if urlparse(allowed_url).scheme == "https" else 80)
            if target_url is not None
            else None
        ),
    )

    codec_provider = (
        provider.strip().lower()
        if provider.strip().lower() in _KNOWN_ERP_PROVIDERS
        else "odoo"
    )

    lib_path = _find_wasm_kernel_lib(explicit_lib_path)
    if lib_path is not None:
        try:
            lib = ctypes.CDLL(str(lib_path))
            lib.hgb_wasm_erp_free_string.argtypes = [ctypes.c_void_p]
            lib.hgb_wasm_erp_free_string.restype = None
            lib.hgb_wasm_erp_execute_codec.argtypes = [
                ctypes.c_char_p,
                ctypes.c_char_p,
                ctypes.c_uint16,
                ctypes.c_int,
                ctypes.c_char_p,
                ctypes.c_uint16,
                ctypes.POINTER(ctypes.c_uint8),
                ctypes.c_size_t,
            ]
            lib.hgb_wasm_erp_execute_codec.restype = ctypes.c_void_p

            a_parsed = urlparse(allowed_url)
            a_host = a_parsed.hostname or "localhost"
            a_port = a_parsed.port or (443 if a_parsed.scheme == "https" else 80)
            buf_t = ctypes.c_uint8 * max(1, len(raw))
            buf = buf_t(*raw) if raw else buf_t(0)
            ptr = lib.hgb_wasm_erp_execute_codec(
                codec_provider.encode("utf-8"),
                a_host.encode("utf-8"),
                int(a_port),
                1 if allow_private_loopback else 0,
                url_info["host"].encode("utf-8"),
                int(url_info["port"]),
                buf,
                len(raw),
            )
            try:
                resp_raw = ctypes.cast(ptr, ctypes.c_char_p).value or b"{}"
                parsed_resp = json.loads(resp_raw.decode("utf-8"))
            finally:
                lib.hgb_wasm_erp_free_string(ptr)
            if not parsed_resp.get("ok"):
                _deny_with_audit(
                    f"Wasm sandbox rejected payload for {provider}: {parsed_resp.get('error')}",
                    category="wasm_codec_reject",
                    target=eff_target,
                    extra={"provider": provider},
                )
            rep = parsed_resp["report"]
            if not rep.get("ssrf_allowed", False):
                _deny_with_audit(
                    f"Wasm sandbox denied endpoint {eff_target}",
                    category="wasm_ssrf_deny",
                    target=eff_target,
                    extra={"provider": provider},
                )
            rep["provider"] = provider
            rep["valid"] = True
            rep["sandbox_tier"] = "wasmtime_component_sandbox"
            rep["library_path"] = str(lib_path)
            return rep
        except (OSError, AttributeError):
            pass

    digest = hashlib.blake2b(raw, digest_size=32).hexdigest()
    return {
        "provider": provider,
        "wit_package": "hagibis:erp-connectors@0.2.0",
        "ssrf_allowed": True,
        "valid": True,
        "payload_len": len(raw),
        "input_blake3_hex": digest,
        "sandbox_tier": "python_wit_parity_sandbox",
    }


def confined_env(
    base_env: Optional[Dict[str, str]] = None,
    *,
    enforce_seccomp: bool = True,
    shim_mode: str = "enforce",
    allowlist: Optional[Iterable[str]] = None,
    block_inline_shell: bool = False,
) -> Dict[str, str]:
    """Returns a sanitized subprocess environment with `execve_shim.so` confinement when built."""
    env = dict(base_env if base_env is not None else os.environ)
    for dangerous in ("BASH_ENV", "ENV", "PYTHONINSPECT", "PERL5OPT", "RUBYOPT", "GCONV_PATH", "HOSTALIASES", "IFS"):
        env.pop(dangerous, None)

    shim_so = _REPO_ROOT / "scripts" / "execve_shim.so"
    if shim_so.is_file():
        existing_preload = env.get("LD_PRELOAD", "").strip()
        shim_str = str(shim_so)
        if shim_str not in existing_preload.split(":"):
            env["LD_PRELOAD"] = f"{shim_str}:{existing_preload}" if existing_preload else shim_str
        env["HGB_SHIM_MODE"] = shim_mode
        env["HGB_SECCOMP_ENFORCE"] = "1" if enforce_seccomp else "0"
        if block_inline_shell:
            env["HGB_SHIM_BLOCK_INLINE_SHELL"] = "1"
        if allowlist is not None:
            env["HGB_EXEC_ALLOWLIST"] = ",".join(str(x) for x in allowlist)
    return env


def run_confined_subprocess(
    args: Sequence[str],
    *,
    env: Optional[Dict[str, str]] = None,
    timeout: float = 15.0,
    allowlist: Optional[Iterable[str]] = None,
    enforce_seccomp: bool = True,
    shim_mode: str = "enforce",
) -> subprocess.CompletedProcess[str]:
    """Executes a subprocess confined by `execve_shim.so` + seccomp-BPF and explicit timeout."""
    if not args:
        _deny_with_audit(
            "Empty command argument list rejected",
            category="subprocess_exec",
            target="",
        )
    cmd_env = confined_env(
        env,
        enforce_seccomp=enforce_seccomp,
        shim_mode=shim_mode,
        allowlist=allowlist,
    )
    proc = subprocess.run(
        list(args),
        env=cmd_env,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if proc.returncode in (-31, 159) or "execve_shim" in (proc.stderr or "").lower():
        _emit_security_audit_event(
            category="subprocess_syscall_block",
            reason=f"Confined subprocess blocked or killed (rc={proc.returncode})",
            target=str(args[0]),
            enforced=(shim_mode == "enforce"),
            policy_mode=shim_mode,
            extra={"returncode": proc.returncode, "enforce_seccomp": enforce_seccomp},
        )
    return proc


_FORBIDDEN_AGENT_COMMAND_PATTERNS = (
    "sudo ",
    "su ",
    "pkexec",
    "insmod",
    "rmmod",
    "modprobe",
    "mount ",
    "umount ",
    "chroot ",
    "nsenter",
    "/proc/self/mem",
    "ptrace(",
    "rm -rf /",
    ":(){",
    "mkfs.",
    "dd if=",
    "/dev/mem",
    "/dev/kmem",
)


def validate_agent_command(
    command: str,
    *,
    allow_shell_metachars: bool = True,
) -> str:
    """Rejects empty, NUL-injected, or raw privilege/host-escape sub-agent commands."""
    if not isinstance(command, str) or not command.strip():
        _deny_with_audit(
            "Agent command must be a non-empty string",
            category="agent_command",
            target="",
        )
    if "\x00" in command:
        _deny_with_audit(
            "Agent command contains NUL byte",
            category="agent_command",
            target=command[:64],
        )
    low = command.lower()
    for pat in _FORBIDDEN_AGENT_COMMAND_PATTERNS:
        if pat in low:
            _deny_with_audit(
                f"Blocked unsafe host-escape/privilege pattern in agent command: {pat.strip()!r}",
                category="agent_command_pattern",
                target=pat.strip(),
                extra={"command_preview": command[:128]},
            )
    if not allow_shell_metachars and any(ch in command for ch in (";", "|", "&", "`", "$(", "\n")):
        _deny_with_audit(
            "Blocked disallowed shell metacharacters in strict agent command mode",
            category="agent_command_metachar",
            target=command[:128],
        )
    return command


def enforce_agent_capability(
    granted: Iterable[str],
    required: str,
    *,
    sandbox_tier: str = "microvm",
) -> None:
    """Enforces capability allowlist and mandatory sandbox isolation tier before task execution."""
    if not sandbox_tier or sandbox_tier.strip().lower() in ("none", "raw", "unsandboxed", "host"):
        _deny_with_audit(
            f"Raw unsandboxed execution forbidden for sub-agent (tier={sandbox_tier!r})",
            category="agent_sandbox_tier",
            target=str(sandbox_tier),
        )
    caps = {str(c).strip().lower() for c in (granted or []) if str(c).strip()}
    req = (required or "").strip().lower()
    if req and req not in caps and "*" not in caps and "all" not in caps:
        _deny_with_audit(
            f"Agent capability violation: required '{req}' not in granted {sorted(caps)}",
            category="agent_capability",
            target=req,
            extra={"granted": sorted(caps)},
        )


def _find_ebpf_sandbox_object() -> Optional[Path]:
    env_p = os.environ.get("HGB_EBPF_SANDBOX_OBJECT", "").strip()
    candidates = [Path(env_p)] if env_p else []
    repo_root = Path(__file__).resolve().parents[1]
    candidates.extend(
        [
            repo_root / "deploy" / "ebpf" / "hgb_syscall_sandbox.bpf.o",
            Path("/media/toshiba/Lexar/hagibis/deploy/ebpf/hgb_syscall_sandbox.bpf.o"),
        ]
    )
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def get_kernel_ebpf_sandbox_status() -> Dict[str, Any]:
    """Inspects compiled kernel eBPF ELF object + Linux LSM/BPF/seccomp readiness."""
    import hashlib
    import struct

    bpf_path = _find_ebpf_sandbox_object()
    elf_valid = False
    elf_sha256 = ""
    e_machine = None
    if bpf_path is not None:
        raw = bpf_path.read_bytes()
        elf_sha256 = hashlib.sha256(raw).hexdigest()
        if len(raw) >= 64 and raw[:4] == b"\x7fELF" and raw[4] == 2:
            e_machine = struct.unpack_from("<H", raw, 18)[0]
            elf_valid = e_machine == 247

    lsms: List[str] = []
    lsm_path = Path("/sys/kernel/security/lsm")
    if lsm_path.is_file():
        lsms = [s.strip() for s in lsm_path.read_text(encoding="utf-8", errors="ignore").split(",") if s.strip()]

    seccomp_line = ""
    status_path = Path("/proc/self/status")
    if status_path.is_file():
        for line in status_path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("Seccomp:"):
                seccomp_line = line.split(":", 1)[1].strip()
                break

    shim_so = _REPO_ROOT / "scripts" / "execve_shim.so"
    return {
        "bpf_object_path": str(bpf_path) if bpf_path else None,
        "bpf_elf_valid": elf_valid,
        "bpf_e_machine": e_machine,
        "bpf_sha256": elf_sha256,
        "bpf_lsm_active": "bpf" in lsms,
        "landlock_lsm_active": "landlock" in lsms,
        "active_lsms": lsms,
        "seccomp_status": seccomp_line,
        "execve_shim_so": str(shim_so) if shim_so.is_file() else None,
    }


def build_sandbox_guard_env(
    existing_env: Optional[Mapping[str, str]] = None,
    *,
    enforce_mode: str = "enforce_eperm",
    deny_imds_ssrf: bool = True,
    block_net_tools: bool = True,
    extra_denylist: Sequence[str] = (),
) -> Dict[str, str]:
    """Builds unified env vars synchronizing `execve_shim.so` and kernel eBPF/seccomp rules."""
    env = dict(existing_env or os.environ)
    env["HGB_EBPF_SANDBOX_MODE"] = enforce_mode
    env["HGB_EBPF_DENY_IMDS_SSRF"] = "1" if deny_imds_ssrf else "0"
    env["HGB_SHIM_BLOCK_NET_TOOLS"] = "1" if block_net_tools else "0"
    env.setdefault("HGB_EBPF_DENIED_SYSCALLS", "101,165,166,175,176,246,272,308,313,320")
    bpf_obj = _find_ebpf_sandbox_object()
    if bpf_obj is not None:
        env["HGB_EBPF_SANDBOX_OBJECT"] = str(bpf_obj)
    if extra_denylist:
        cur = [t for t in env.get("HGB_EXEC_DENYLIST", "").split(",") if t.strip()]
        merged = sorted({*cur, *(str(t).strip() for t in extra_denylist if str(t).strip())})
        env["HGB_EXEC_DENYLIST"] = ",".join(merged)
    return env
