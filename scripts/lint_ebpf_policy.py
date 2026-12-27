#!/usr/bin/env python3
"""Hagibis eBPF Sandbox Policy, ABI, Map, Systemd & Artifact Freshness Linter.

Pure Python 3.11+ stdlib (`tomllib`, `struct`, `re`, `json`, `subprocess`).
Cross-references:
  1. `deploy/policy/unified_sandbox_policy.toml` (declarative schema & invariants)
  2. `deploy/ebpf/hgb_syscall_sandbox.bpf.c` + local headers (macros, 13 maps, 4 progs, C structs)
  3. `.bpf.o` object (default: `deploy/ebpf/hgb_syscall_sandbox.bpf.o` or `--object <path>`)
  4. `crates/hgb-core/src/ebpf_syscall_sandbox.rs` (32B ABI serialization, constants, map refs)
  5. `crates/hgb-core/firecracker.toml` (cross-runtime memory/vCPU/Landlock/eBPF parity)
  6. `deploy/systemd/*.service` & hardening `*.conf` drop-ins (cgroup MemoryMax & SystemCallFilter)
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import struct
import subprocess
import sys
import tomllib
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

ELF_EM_BPF = 247
ELF_CLASS_64 = 2
ELF_DATA_LE = 1

X86_64_SYSCALLS: Dict[str, int] = {
    "mmap": 9,
    "mprotect": 10,
    "brk": 12,
    "madvise": 28,
    "clone": 56,
    "ptrace": 101,
    "pivot_root": 155,
    "chroot": 161,
    "mount": 165,
    "umount2": 166,
    "swapon": 167,
    "swapoff": 168,
    "reboot": 169,
    "init_module": 175,
    "delete_module": 176,
    "kexec_load": 246,
    "keyctl": 250,
    "unshare": 272,
    "perf_event_open": 298,
    "open_by_handle_at": 304,
    "setns": 308,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "finit_module": 313,
    "kexec_file_load": 320,
    "bpf": 321,
    "userfaultfd": 323,
    "io_uring_setup": 425,
    "open_tree": 428,
    "move_mount": 429,
    "fsopen": 430,
    "fsmount": 432,
    "clone3": 435,
    "pidfd_getfd": 438,
}
X86_64_NR_TO_NAME: Dict[int, str] = {v: k for k, v in X86_64_SYSCALLS.items()}

REQUIRED_BPF_MAPS: Tuple[str, ...] = (
    "hgb_policy_map",
    "hgb_allowed_syscalls",
    "hgb_cgroup_syscall_rules",
    "hgb_syscall_category_map",
    "hgb_denied_syscalls",
    "hgb_wasm_mem_regions",
    "hgb_sandboxed_pids",
    "hgb_sandboxed_cgroups",
    "hgb_sandbox_counters",
    "hgb_homeostatic_map",
    "hgb_pid_velocity_map",
    "hgb_sandbox_events",
    "hgb_pid_governor_map",
)

VALID_ENFORCE_MODES = frozenset({"DISABLED", "AUDIT", "ENFORCE_KILL", "ENFORCE_EPERM"})

C_SCALAR_SIZES: Dict[str, int] = {
    "char": 1,
    "__u8": 1,
    "__s8": 1,
    "uint8_t": 1,
    "int8_t": 1,
    "__u16": 2,
    "__s16": 2,
    "uint16_t": 2,
    "int16_t": 2,
    "__u32": 4,
    "__s32": 4,
    "uint32_t": 4,
    "int32_t": 4,
    "int": 4,
    "__u64": 8,
    "__s64": 8,
    "uint64_t": 8,
    "int64_t": 8,
    "long": 8,
    "unsigned long": 8,
}


@dataclass(frozen=True)
class Finding:
    severity: str  # "ERROR" | "WARNING"
    code: str
    file: str
    message: str
    remediation: str = ""


def _strip_c_comments(src: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", src, flags=re.S)
    return re.sub(r"//[^\n]*", "", no_block)


def _fmt_ts(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).isoformat()


def _parse_c_struct_layout(body: str) -> Tuple[List[Tuple[str, str, int]], int]:
    fields: List[Tuple[str, str, int]] = []
    offset = 0
    max_align = 1
    for raw_stmt in body.split(";"):
        stmt = " ".join(raw_stmt.strip().split())
        if not stmt:
            continue
        m = re.match(
            r"^(?P<ctype>(?:unsigned\s+)?[A-Za-z_][A-Za-z0-9_]*)\s+"
            r"(?P<fname>[A-Za-z_][A-Za-z0-9_]*)(?:\[(?P<arr>\d+)\])?$",
            stmt,
        )
        if not m:
            continue
        ctype = m.group("ctype")
        fname = m.group("fname")
        arr = int(m.group("arr")) if m.group("arr") else 1
        elem_sz = C_SCALAR_SIZES.get(ctype, 4)
        align = elem_sz
        max_align = max(max_align, align)
        if offset % align != 0:
            offset += align - (offset % align)
        field_sz = elem_sz * arr
        fields.append((fname, ctype, field_sz))
        offset += field_sz
    if offset % max_align != 0:
        offset += max_align - (offset % max_align)
    return fields, offset


def collect_ebpf_sources(ebpf_dir: Path, entry_c: Path) -> List[Path]:
    sources: List[Path] = []
    seen: Set[Path] = set()

    def _visit(path: Path) -> None:
        rp = path.resolve()
        if rp in seen or not path.is_file():
            return
        seen.add(rp)
        sources.append(path)
        text = path.read_text(encoding="utf-8", errors="replace")
        for inc in re.findall(r'^\s*#include\s+"([^"]+)"', text, flags=re.M):
            cand = path.parent / inc
            if cand.is_file():
                _visit(cand)

    _visit(entry_c)
    if ebpf_dir.is_dir():
        for hdr in sorted(ebpf_dir.glob("*.h")):
            _visit(hdr)
    return sources


def parse_ebpf_c(sources: Sequence[Path]) -> Dict[str, Any]:
    combined_raw = "\n".join(p.read_text(encoding="utf-8") for p in sources)
    clean = _strip_c_comments(combined_raw)

    nr_macros: Dict[str, int] = {}
    for name, val_str in re.findall(
        r"^\s*#define\s+(HGB_NR_[A-Z0-9_]+)\s+(0x[0-9a-fA-F]+|\d+)(?:U|UL|ULL)?\b",
        clean,
        flags=re.M,
    ):
        nr_macros[name] = int(val_str, 0)

    maps: Dict[str, Dict[str, str]] = {}
    for m in re.finditer(
        r'struct\s*\{(?P<body>[^}]*)\}\s*(?P<name>[A-Za-z_][A-Za-z0-9_]*)\s+SEC\(\s*"\.maps"\s*\)\s*;',
        clean,
        flags=re.S,
    ):
        body = m.group("body")
        name = m.group("name")

        def _extract(pat: str) -> str:
            hit = re.search(pat, body)
            return " ".join(hit.group(1).strip().split()) if hit else ""

        maps[name] = {
            "type": _extract(r"__uint\(\s*type\s*,\s*([^)]+)\)"),
            "max_entries": _extract(r"__uint\(\s*max_entries\s*,\s*([^)]+)\)"),
            "key": _extract(r"__type\(\s*key\s*,\s*([^)]+)\)"),
            "value": _extract(r"__type\(\s*value\s*,\s*([^)]+)\)"),
        }

    programs: Dict[str, str] = {}
    for sec, fn_name in re.findall(
        r'SEC\(\s*"([^"]+)"\s*\)\s*(?:static\s+)?int\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(',
        clean,
        flags=re.S,
    ):
        programs[sec] = fn_name

    lic_match = re.search(r'SEC\(\s*"license"\s*\)\s*=\s*"([^"]+)"', clean)
    license_str = lic_match.group(1) if lic_match else ""

    structs: Dict[str, Dict[str, Any]] = {}
    for m in re.finditer(
        r"struct\s+(?P<name>hgb_[A-Za-z0-9_]+)\s*\{(?P<body>[^}]*)\}\s*;",
        clean,
        flags=re.S,
    ):
        fields, size_bytes = _parse_c_struct_layout(m.group("body"))
        structs[m.group("name")] = {
            "fields": [f[0] for f in fields],
            "field_count": len(fields),
            "size_bytes": size_bytes,
        }

    category_macros: Dict[str, Set[str]] = {
        "deny_ptrace": set(),
        "deny_priv_mounts": set(),
        "deny_kernel_mod": set(),
    }
    for cat in category_macros:
        pat = re.compile(rf"pol\.{cat}\s*&&\s*\((?P<cond>[^)]+)\)", flags=re.S)
        m = pat.search(clean)
        if m:
            category_macros[cat] = set(re.findall(r"\b(HGB_NR_[A-Z0-9_]+)\b", m.group("cond")))

    counter_indices = sorted({int(x) for x in re.findall(r"\bbump_counter\(\s*(\d+)\s*\)", clean)})

    return {
        "nr_macros": nr_macros,
        "maps": maps,
        "programs": programs,
        "license": license_str,
        "structs": structs,
        "category_macros": {k: sorted(v) for k, v in category_macros.items()},
        "counter_indices": counter_indices,
        "has_fail_closed_guard": "FAIL-CLOSED" in combined_raw and "HGB_POLICY_ENFORCE_KILL" in clean,
        "has_wx_guard": "HGB_PROT_WRITE" in clean and "HGB_PROT_EXEC" in clean and "HGB_ACT_WASM_MEM_DENY" in clean,
    }


def parse_rust_sandbox(rust_path: Path) -> Dict[str, Any]:
    src = rust_path.read_text(encoding="utf-8")

    scalar_consts: Dict[str, int] = {}
    for name, val in re.findall(
        r"pub\s+const\s+(DEFAULT_[A-Z0-9_]+_X86_64)\s*:\s*u32\s*=\s*(\d+)\s*;",
        src,
    ):
        scalar_consts[name] = int(val)

    slice_consts: Dict[str, List[int]] = {}
    for name, body in re.findall(
        r"pub\s+const\s+(DEFAULT_[A-Z0-9_]+_X86_64)\s*:\s*&\[u32\]\s*=\s*&\[([^\]]+)\]\s*;",
        src,
        flags=re.S,
    ):
        body_clean = re.sub(r"//[^\n]*", "", body)
        slice_consts[name] = [int(x) for x in re.findall(r"\b(\d+)\b", body_clean)]

    pol_bytes_size: Optional[int] = None
    pol_word_count: Optional[int] = None
    deny_nested_bpf_strict: Optional[bool] = None
    pol_impl = re.search(r"impl\s+EbpfSyscallPolicy\s*\{(?P<body>.*?)^\}", src, flags=re.S | re.M)
    if pol_impl:
        body = pol_impl.group("body")
        m_sig = re.search(r"pub\s+fn\s+to_bpf_map_value_bytes\(&self\)\s*->\s*\[u8;\s*(\d+)\]", body)
        if m_sig:
            pol_bytes_size = int(m_sig.group(1))
        m_words = re.search(r"let\s+words\s*=\s*\[([^\]]+)\];", body, flags=re.S)
        if m_words:
            items = [x.strip() for x in m_words.group(1).split(",") if x.strip()]
            pol_word_count = len(items)
        m_strict = re.search(r"pub\s+fn\s+strict\(\).*?deny_nested_bpf:\s*(true|false)", body, flags=re.S)
        if m_strict:
            deny_nested_bpf_strict = m_strict.group(1) == "true"

    homeo_bytes_size: Optional[int] = None
    homeo_impl = re.search(r"impl\s+HomeostaticEbpfForecast\s*\{(?P<body>.*?)^\}", src, flags=re.S | re.M)
    if homeo_impl:
        m_sig = re.search(
            r"pub\s+fn\s+to_bpf_map_value_bytes\(&self\)\s*->\s*\[u8;\s*(\d+)\]",
            homeo_impl.group("body"),
        )
        if m_sig:
            homeo_bytes_size = int(m_sig.group(1))

    ver_fn = re.search(r"pub\s+fn\s+verify_bpf_elf_object\([^)]*\)[^{]*\{(?P<body>.*?)^\}", src, flags=re.S | re.M)
    referenced_maps: List[str] = []
    verified_sections: List[str] = []
    if ver_fn:
        vbody = ver_fn.group("body")
        referenced_maps = sorted(set(re.findall(r'b"(hgb_[a-z0-9_]+)"', vbody)))
        verified_sections = sorted(set(re.findall(r's\s*==\s*"([^"]+)"', vbody)))

    counter_fields: List[str] = []
    m_cnt = re.search(r"pub\s+struct\s+EbpfSandboxCounters\s*\{(?P<body>[^}]*)\}", src, flags=re.S)
    if m_cnt:
        counter_fields = re.findall(r"pub\s+([a-z0-9_]+)\s*:\s*u64", m_cnt.group("body"))

    strict_denied: Set[int] = set()
    if "DEFAULT_PTRACE_SYSCALL_X86_64" in scalar_consts:
        strict_denied.add(scalar_consts["DEFAULT_PTRACE_SYSCALL_X86_64"])
    if "DEFAULT_KEYCTL_SYSCALL_X86_64" in scalar_consts:
        strict_denied.add(scalar_consts["DEFAULT_KEYCTL_SYSCALL_X86_64"])
    for nrs in slice_consts.values():
        strict_denied.update(nrs)
    if deny_nested_bpf_strict and "DEFAULT_BPF_SYSCALL_X86_64" in scalar_consts:
        strict_denied.add(scalar_consts["DEFAULT_BPF_SYSCALL_X86_64"])

    return {
        "scalar_consts": scalar_consts,
        "slice_consts": slice_consts,
        "policy_map_bytes": pol_bytes_size,
        "policy_map_words": pol_word_count,
        "homeostatic_map_bytes": homeo_bytes_size,
        "referenced_maps": referenced_maps,
        "verified_sections": verified_sections,
        "counter_fields": counter_fields,
        "deny_nested_bpf_strict": deny_nested_bpf_strict,
        "strict_denied_nrs": sorted(strict_denied),
    }


def parse_bpf_elf(obj_path: Path) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    raw = obj_path.read_bytes()
    if len(raw) < 64:
        return None, f"ELF object too small ({len(raw)} bytes < 64)"
    if raw[:4] != b"\x7fELF" or raw[4] != ELF_CLASS_64 or raw[5] != ELF_DATA_LE:
        return None, "invalid ELF64 little-endian header magic"

    e_machine = struct.unpack_from("<H", raw, 18)[0]
    if e_machine != ELF_EM_BPF:
        return None, f"unexpected e_machine={e_machine} (expected EM_BPF={ELF_EM_BPF})"

    e_shoff = struct.unpack_from("<Q", raw, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", raw, 58)
    if e_shentsize < 64 or e_shnum == 0 or e_shstrndx >= e_shnum:
        return None, "malformed ELF section header table"
    if e_shoff + e_shentsize * e_shnum > len(raw):
        return None, "ELF section header table exceeds file size"

    shstr_hdr = e_shoff + e_shstrndx * e_shentsize
    shstr_off, shstr_sz = struct.unpack_from("<QQ", raw, shstr_hdr + 24)
    if shstr_off + shstr_sz > len(raw):
        return None, "ELF .shstrtab out of bounds"
    shstr = raw[shstr_off : shstr_off + shstr_sz]

    sections: List[str] = []
    license_bytes = b""
    for idx in range(e_shnum):
        hdr = e_shoff + idx * e_shentsize
        name_off = struct.unpack_from("<I", raw, hdr)[0]
        if name_off < len(shstr):
            end = shstr.find(b"\x00", name_off)
            sec_name = shstr[name_off : end if end != -1 else len(shstr)].decode("utf-8", errors="replace")
            if sec_name:
                sections.append(sec_name)
                if sec_name == "license":
                    off, sz = struct.unpack_from("<QQ", raw, hdr + 24)
                    license_bytes = raw[off : off + sz]

    return {
        "size_bytes": len(raw),
        "e_machine": e_machine,
        "sections": sections,
        "license": license_bytes.rstrip(b"\x00").decode("utf-8", errors="replace"),
        "raw_bytes": raw,
    }, None


def _parse_systemd_memory_mb(val: str) -> Optional[float]:
    v = val.strip().upper()
    if v in ("INFINITY", "MAX"):
        return float("inf")
    m = re.match(r"^(\d+(?:\.\d+)?)([KMGT]?)(?:I?B)?$", v)
    if not m:
        return None
    num = float(m.group(1))
    unit = m.group(2)
    scale = {"": 1.0 / (1024 * 1024), "K": 1.0 / 1024.0, "M": 1.0, "G": 1024.0, "T": 1024.0 * 1024.0}
    return num * scale[unit]


def parse_systemd_unit(path: Path) -> Dict[str, List[str]]:
    in_service = False
    props: Dict[str, List[str]] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_service = line == "[Service]"
            continue
        if in_service and "=" in line:
            k, v = line.split("=", 1)
            props.setdefault(k.strip(), []).append(v.strip())
    return props


def _git_commit_ts(repo_root: Path, rel_path: Path) -> Optional[int]:
    try:
        proc = subprocess.run(
            ["git", "log", "-1", "--format=%ct", "--", str(rel_path)],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        out = proc.stdout.strip()
        return int(out) if proc.returncode == 0 and out.isdigit() else None
    except (OSError, subprocess.SubprocessError):
        return None


def run_lint(
    repo_root: Path,
    *,
    object_path: Optional[Path] = None,
    require_bpf_obj: bool = False,
    skip_bpf_mtime: bool = False,
    check_git_timestamps: bool = False,
    strict_parity: bool = False,
) -> Dict[str, Any]:
    findings: List[Finding] = []

    def add(severity: str, code: str, file_rel: str, msg: str, rem: str = "") -> None:
        eff_sev = "ERROR" if (strict_parity and severity == "WARNING") else severity
        findings.append(Finding(eff_sev, code, file_rel, msg, rem))

    policy_rel = Path("deploy/policy/unified_sandbox_policy.toml")
    bpf_c_rel = Path("deploy/ebpf/hgb_syscall_sandbox.bpf.c")
    bpf_o_rel = Path("deploy/ebpf/hgb_syscall_sandbox.bpf.o")
    rust_rel = Path("crates/hgb-core/src/ebpf_syscall_sandbox.rs")
    systemd_dir_rel = Path("deploy/systemd")

    policy_path = repo_root / policy_rel
    bpf_c_path = repo_root / bpf_c_rel
    bpf_o_path = object_path.resolve() if object_path is not None else (repo_root / bpf_o_rel)
    bpf_o_label = str(bpf_o_path) if object_path is not None else str(bpf_o_rel)
    rust_path = repo_root / rust_rel
    systemd_dir = repo_root / systemd_dir_rel

    policy: Dict[str, Any] = {}
    if not policy_path.is_file():
        add("ERROR", "TOML_POLICY_MISSING", str(policy_rel), "Unified policy file does not exist.")
    else:
        try:
            with policy_path.open("rb") as fh:
                policy = tomllib.load(fh)
        except Exception as exc:  # noqa: BLE001
            add("ERROR", "TOML_PARSE_ERROR", str(policy_rel), f"Invalid TOML syntax: {exc}")

    for sec in ("meta", "memory", "syscalls", "firecracker", "wasm"):
        if policy and not isinstance(policy.get(sec), dict):
            add("ERROR", "TOML_MISSING_SECTION", str(policy_rel), f"Required section [{sec}] missing.")

    meta = policy.get("meta", {}) if isinstance(policy.get("meta"), dict) else {}
    mem = policy.get("memory", {}) if isinstance(policy.get("memory"), dict) else {}
    sc_pol = policy.get("syscalls", {}) if isinstance(policy.get("syscalls"), dict) else {}
    fc_pol = policy.get("firecracker", {}) if isinstance(policy.get("firecracker"), dict) else {}
    wasm_pol = policy.get("wasm", {}) if isinstance(policy.get("wasm"), dict) else {}

    if policy:
        if meta.get("fail_closed") is not True:
            add(
                "ERROR",
                "TOML_FAIL_CLOSED_VIOLATION",
                str(policy_rel),
                f"meta.fail_closed must be true (got {meta.get('fail_closed')!r}).",
                "Set fail_closed = true under [meta].",
            )
        if mem.get("allow_wx_pages") is not False:
            add(
                "ERROR",
                "TOML_WX_PAGES_VIOLATION",
                str(policy_rel),
                f"memory.allow_wx_pages must be false (got {mem.get('allow_wx_pages')!r}).",
                "Set allow_wx_pages = false under [memory].",
            )
        enforce_mode = str(sc_pol.get("ebpf_enforce_mode", ""))
        if enforce_mode not in VALID_ENFORCE_MODES:
            add(
                "ERROR",
                "TOML_INVALID_ENFORCE_MODE",
                str(policy_rel),
                f"syscalls.ebpf_enforce_mode={enforce_mode!r} not in {sorted(VALID_ENFORCE_MODES)}.",
            )
        elif meta.get("fail_closed") is True and enforce_mode == "DISABLED":
            add(
                "ERROR",
                "TOML_FAIL_CLOSED_DISABLED_MODE",
                str(policy_rel),
                "syscalls.ebpf_enforce_mode cannot be DISABLED when meta.fail_closed = true.",
            )

    denied_list = sc_pol.get("denied_syscalls", [])
    allowed_list = sc_pol.get("allowed_syscalls", [])
    if policy and (not isinstance(denied_list, list) or not denied_list):
        add("ERROR", "TOML_EMPTY_DENIED_SYSCALLS", str(policy_rel), "syscalls.denied_syscalls must be non-empty.")
        denied_list = []

    seen_denied: Set[str] = set()
    for name in denied_list:
        if not isinstance(name, str) or name not in X86_64_SYSCALLS:
            add("ERROR", "TOML_UNKNOWN_SYSCALL", str(policy_rel), f"Unknown x86_64 syscall {name!r} in syscalls.denied_syscalls.")
        if name in seen_denied:
            add("ERROR", "TOML_DUPLICATE_SYSCALL", str(policy_rel), f"Duplicate syscall {name!r} in syscalls.denied_syscalls.")
        seen_denied.add(name)

    overlap = sorted(seen_denied.intersection(set(allowed_list) if isinstance(allowed_list, list) else set()))
    if overlap:
        add("ERROR", "TOML_SYSCALL_ALLOW_DENY_CONFLICT", str(policy_rel), f"Syscalls present in both allowed and denied lists: {overlap}.")

    ebpf_info: Dict[str, Any] = {}
    ebpf_sources: List[Path] = []
    if not bpf_c_path.is_file():
        add("ERROR", "BPF_SOURCE_MISSING", str(bpf_c_rel), "eBPF C source file missing.")
    else:
        ebpf_sources = collect_ebpf_sources(repo_root / "deploy/ebpf", bpf_c_path)
        ebpf_info = parse_ebpf_c(ebpf_sources)

        for req_map in REQUIRED_BPF_MAPS:
            if req_map not in ebpf_info["maps"]:
                add("ERROR", "BPF_MISSING_REQUIRED_MAP", str(bpf_c_rel), f"Required BPF map '{req_map}' missing from SEC(\".maps\").")

        ebpf_toml = policy.get("ebpf", {})
        if isinstance(ebpf_toml, dict):
            declared_maps = ebpf_toml.get("maps", {})
            map_names = list(declared_maps.keys()) if isinstance(declared_maps, dict) else (
                list(declared_maps) if isinstance(declared_maps, list) else []
            )
            for mname in map_names:
                if mname not in ebpf_info["maps"]:
                    add(
                        "ERROR",
                        "TOML_UNKNOWN_BPF_MAP",
                        str(policy_rel),
                        f"TOML [ebpf.maps] declares '{mname}' which does not exist in {bpf_c_rel}.",
                    )

        req_progs = ["tracepoint/raw_syscalls/sys_enter", "tracepoint/sched/sched_process_exec"]
        if sc_pol.get("deny_imds_ssrf"):
            req_progs.extend(["cgroup/connect4", "cgroup/connect6"])
        for sec in req_progs:
            if sec not in ebpf_info["programs"]:
                add("ERROR", "BPF_MISSING_REQUIRED_PROGRAM", str(bpf_c_rel), f"Required BPF program section '{sec}' missing.")

        if "GPL" not in ebpf_info.get("license", ""):
            add("ERROR", "BPF_INVALID_LICENSE", str(bpf_c_rel), f"BPF license must be GPL-compatible (got {ebpf_info.get('license')!r}).")

        if meta.get("fail_closed") is True and not ebpf_info.get("has_fail_closed_guard"):
            add("ERROR", "BPF_MISSING_FAIL_CLOSED", str(bpf_c_rel), "eBPF source missing FAIL-CLOSED / HGB_POLICY_ENFORCE_KILL guard.")

        if (mem.get("allow_wx_pages") is False or wasm_pol.get("enforce_linear_memory_bounds") is True) and not ebpf_info.get("has_wx_guard"):
            add("ERROR", "BPF_MISSING_WX_GUARD", str(bpf_c_rel), "eBPF source missing W^X / HGB_ACT_WASM_MEM_DENY enforcement.")

        enforced_macros: Set[str] = set()
        for flag, cat_macros in ebpf_info["category_macros"].items():
            if sc_pol.get(flag, True):
                enforced_macros.update(cat_macros)

        for sc_name in denied_list:
            expected_nr = X86_64_SYSCALLS.get(sc_name)
            if expected_nr is None:
                continue
            macro = f"HGB_NR_{sc_name.upper()}"
            actual_nr = ebpf_info["nr_macros"].get(macro)
            if actual_nr is None:
                add(
                    "ERROR",
                    "BPF_MISSING_SYSCALL_MACRO",
                    str(bpf_c_rel),
                    f"TOML denied syscall '{sc_name}' ({expected_nr}) has no #define {macro} in {bpf_c_rel}.",
                    f"Add `#define {macro} {expected_nr}` and enforce it in hgb_tp_sys_enter_sandbox.",
                )
            elif actual_nr != expected_nr:
                add("ERROR", "BPF_WRONG_SYSCALL_NR", str(bpf_c_rel), f"{macro} defined as {actual_nr}, expected {expected_nr}.")
            elif macro not in enforced_macros:
                add("ERROR", "BPF_SYSCALL_NOT_ENFORCED", str(bpf_c_rel), f"TOML denied syscall '{sc_name}' ({macro}) not enforced in static fallback.")

        toml_macros = {f"HGB_NR_{s.upper()}" for s in seen_denied}
        extra_c_macros = sorted(enforced_macros - toml_macros)
        if extra_c_macros:
            extra_names = [m.removeprefix("HGB_NR_").lower() for m in extra_c_macros]
            add(
                "WARNING",
                "TOML_UNLISTED_BPF_FALLBACK_SYSCALLS",
                str(policy_rel),
                f"BPF C static fallback enforces {len(extra_names)} syscalls not listed in TOML denied_syscalls: {extra_names}.",
            )

    if not rust_path.is_file():
        add("ERROR", "RUST_SANDBOX_MISSING", str(rust_rel), "Rust eBPF sandbox module missing.")
    else:
        rust_info = parse_rust_sandbox(rust_path)
        if ebpf_info:
            pol_struct = ebpf_info["structs"].get("hgb_sandbox_policy")
            if pol_struct:
                if rust_info["policy_map_bytes"] != pol_struct["size_bytes"] or rust_info["policy_map_words"] != pol_struct["field_count"]:
                    add(
                        "ERROR",
                        "ABI_POLICY_STRUCT_MISMATCH",
                        str(rust_rel),
                        f"struct hgb_sandbox_policy ({pol_struct['size_bytes']}B, {pol_struct['field_count']} fields) "
                        f"!= Rust ({rust_info['policy_map_bytes']}B, {rust_info['policy_map_words']} words).",
                    )
            homeo_struct = ebpf_info["structs"].get("hgb_homeostatic_forecast")
            if homeo_struct and rust_info["homeostatic_map_bytes"] != homeo_struct["size_bytes"]:
                add(
                    "ERROR",
                    "ABI_HOMEOSTATIC_STRUCT_MISMATCH",
                    str(rust_rel),
                    f"struct hgb_homeostatic_forecast ({homeo_struct['size_bytes']}B) != Rust ({rust_info['homeostatic_map_bytes']}B).",
                )
            for rmap in rust_info["referenced_maps"]:
                if rmap not in ebpf_info["maps"]:
                    add("ERROR", "RUST_UNKNOWN_BPF_MAP", str(rust_rel), f"Rust references absent map '{rmap}'.")
            for rsec in rust_info["verified_sections"]:
                if rsec != ".maps" and rsec not in ebpf_info["programs"]:
                    add("ERROR", "RUST_UNKNOWN_BPF_SECTION", str(rust_rel), f"Rust expects absent section '{rsec}'.")

            c_nr_values = set(ebpf_info["nr_macros"].values())
            all_rust_nrs = set(rust_info["scalar_consts"].values())
            for arr in rust_info["slice_consts"].values():
                all_rust_nrs.update(arr)
            for nr in sorted(all_rust_nrs):
                if nr not in c_nr_values:
                    add("ERROR", "RUST_SYSCALL_NR_MISMATCH", str(rust_rel), f"Rust syscall NR {nr} missing in BPF C.")

            toml_nrs = {X86_64_SYSCALLS[s] for s in seen_denied if s in X86_64_SYSCALLS}
            missing_in_rust = sorted(toml_nrs - set(rust_info["strict_denied_nrs"]))
            if missing_in_rust:
                names = [f"{X86_64_NR_TO_NAME.get(n, str(n))}({n})" for n in missing_in_rust]
                add("WARNING", "RUST_SECCOMP_SYSCALL_GAP", str(rust_rel), f"TOML denied_syscalls missing from Rust strict(): {names}.")

            if len(ebpf_info["counter_indices"]) != len(rust_info["counter_fields"]):
                add(
                    "WARNING",
                    "RUST_COUNTER_SLOT_OMISSION",
                    str(rust_rel),
                    f"BPF C has {len(ebpf_info['counter_indices'])} counter slots vs Rust {len(rust_info['counter_fields'])} fields.",
                )

            unverified_maps = sorted(set(ebpf_info["maps"].keys()) - set(rust_info["referenced_maps"]))
            if unverified_maps:
                add(
                    "WARNING",
                    "RUST_ELF_MAP_COVERAGE",
                    str(rust_rel),
                    f"Rust verify_bpf_elf_object checks {len(rust_info['referenced_maps'])}/{len(ebpf_info['maps'])} BPF maps (omits {unverified_maps}).",
                )

    fc_cfg_rel = Path(str(fc_pol.get("config_path", "crates/hgb-core/firecracker.toml")))
    fc_cfg_path = repo_root / fc_cfg_rel
    if fc_pol:
        if not fc_cfg_path.is_file():
            add("ERROR", "FIRECRACKER_CONFIG_MISSING", str(fc_cfg_rel), f"Firecracker config missing at {fc_cfg_rel}.")
        else:
            with fc_cfg_path.open("rb") as fh:
                fc_cfg = tomllib.load(fh)
            machine = fc_cfg.get("machine", {})
            ll = fc_cfg.get("landlock_fallback", {})
            if machine.get("mem_size_mib") != mem.get("firecracker_mem_size_mib"):
                add("ERROR", "FIRECRACKER_MEM_DRIFT", str(fc_cfg_rel), f"mem_size_mib={machine.get('mem_size_mib')} != policy {mem.get('firecracker_mem_size_mib')}.")
            if machine.get("vcpu_count") != fc_pol.get("vcpu_count"):
                add("ERROR", "FIRECRACKER_VCPU_DRIFT", str(fc_cfg_rel), f"vcpu_count={machine.get('vcpu_count')} != policy {fc_pol.get('vcpu_count')}.")
            if machine.get("smt") != fc_pol.get("smt"):
                add("ERROR", "FIRECRACKER_SMT_DRIFT", str(fc_cfg_rel), f"smt={machine.get('smt')} != policy {fc_pol.get('smt')}.")
            if fc_pol.get("landlock_strict") and ll.get("isolation_level") != "strict":
                add("ERROR", "FIRECRACKER_LANDLOCK_DRIFT", str(fc_cfg_rel), "landlock_fallback.isolation_level must be 'strict'.")
            if fc_pol.get("ebpf_cgroup_enforced") and not ll.get("ebpf_cgroup_enforced"):
                add("ERROR", "FIRECRACKER_EBPF_CGROUP_DRIFT", str(fc_cfg_rel), "landlock_fallback.ebpf_cgroup_enforced must be true.")

    systemd_checked: List[str] = []
    max_cgroup_mb = float(mem.get("host_cgroup_memory_max_mb", 0) or 0)
    if systemd_dir.is_dir():
        for ufile in sorted(list(systemd_dir.glob("*.service")) + list(systemd_dir.glob("*.conf"))):
            props = parse_systemd_unit(ufile)
            is_hardening = ufile.suffix == ".service" or any(
                k in props for k in ("MemoryAccounting", "MemoryMax", "SystemCallFilter", "NoNewPrivileges")
            )
            if not is_hardening:
                continue
            rel_u = str(ufile.relative_to(repo_root))
            systemd_checked.append(rel_u)

            def _last(k: str) -> str:
                vals = props.get(k, [])
                return vals[-1] if vals else ""

            for req_bool in ("MemoryAccounting", "NoNewPrivileges", "RestrictSUIDSGID", "LockPersonality", "RestrictRealtime"):
                if _last(req_bool).lower() not in ("yes", "true", "1"):
                    add("ERROR", "SYSTEMD_HARDENING_MISSING", rel_u, f"Missing or disabled {req_bool}=yes.")

            if _last("SystemCallArchitectures") != "native":
                add("ERROR", "SYSTEMD_SYSCALL_ARCH_DRIFT", rel_u, f"SystemCallArchitectures must be 'native' (got {_last('SystemCallArchitectures')!r}).")

            tasks_val = _last("TasksMax")
            if not tasks_val or tasks_val.lower() == "infinity":
                add("ERROR", "SYSTEMD_TASKS_MAX_UNBOUNDED", rel_u, f"TasksMax must be bounded (got {tasks_val!r}).")

            mem_max_raw = _last("MemoryMax")
            mem_max_mb = _parse_systemd_memory_mb(mem_max_raw) if mem_max_raw else None
            if mem_max_mb is None or mem_max_mb == float("inf"):
                add("ERROR", "SYSTEMD_MEMORY_MAX_MISSING", rel_u, f"MemoryMax must be a finite bound (got {mem_max_raw!r}).")
            elif max_cgroup_mb > 0 and mem_max_mb > max_cgroup_mb:
                add(
                    "ERROR",
                    "SYSTEMD_MEMORY_MAX_EXCEEDS_POLICY",
                    rel_u,
                    f"MemoryMax={mem_max_raw} ({mem_max_mb:.1f} MiB) exceeds policy host_cgroup_memory_max_mb={max_cgroup_mb:.0f} MiB.",
                )

            af_raw = _last("RestrictAddressFamilies")
            if not af_raw:
                add("ERROR", "SYSTEMD_ADDRESS_FAMILIES_MISSING", rel_u, "RestrictAddressFamilies directive missing.")
            elif "AF_PACKET" in af_raw.split():
                add("ERROR", "SYSTEMD_AF_PACKET_FORBIDDEN", rel_u, "RestrictAddressFamilies must not allow raw AF_PACKET.")

            scf_lines = props.get("SystemCallFilter", [])
            if not scf_lines:
                add("ERROR", "SYSTEMD_SYSCALL_FILTER_MISSING", rel_u, "SystemCallFilter directive missing.")
            else:
                req_denied_groups: Set[str] = set()
                if sc_pol.get("deny_priv_mounts"):
                    req_denied_groups.add("@mount")
                if sc_pol.get("deny_kernel_mod"):
                    req_denied_groups.update({"@module", "@reboot"})
                if sc_pol.get("deny_ptrace"):
                    req_denied_groups.add("@debug")

                has_allowlist = any(not line.startswith("~") for line in scf_lines)
                if has_allowlist:
                    allowed_tokens = {tok for line in scf_lines if not line.startswith("~") for tok in line.split()}
                    bad = sorted(allowed_tokens.intersection(req_denied_groups | {"@privileged", "@raw-io"}))
                    if bad:
                        add("ERROR", "SYSTEMD_SYSCALL_FILTER_DRIFT", rel_u, f"Allowlist permits dangerous groups: {bad}.")
                else:
                    denied_tokens = {tok.lstrip("~") for line in scf_lines if line.startswith("~") for tok in line.split()}
                    missing_groups = sorted(req_denied_groups - denied_tokens)
                    if missing_groups:
                        add("ERROR", "SYSTEMD_SYSCALL_FILTER_DRIFT", rel_u, f"Denylist missing required policy groups: {missing_groups}.")
    else:
        add("ERROR", "SYSTEMD_DIR_MISSING", str(systemd_dir_rel), "deploy/systemd directory missing.")

    bpf_obj_report: Dict[str, Any] = {"path": bpf_o_label, "exists": bpf_o_path.is_file()}
    if not bpf_o_path.is_file():
        if require_bpf_obj:
            add("ERROR", "BPF_OBJ_MISSING", bpf_o_label, "Compiled eBPF object missing (--require-bpf-obj set).", "Run `make ebpf`.")
    else:
        elf_info, elf_err = parse_bpf_elf(bpf_o_path)
        if elf_err or elf_info is None:
            add("ERROR", "BPF_OBJ_INVALID_ELF", bpf_o_label, f"Invalid eBPF ELF object: {elf_err}.")
        else:
            bpf_obj_report["size_bytes"] = elf_info["size_bytes"]
            bpf_obj_report["e_machine"] = elf_info["e_machine"]
            bpf_obj_report["license"] = elf_info["license"]
            bpf_obj_report["sections"] = elf_info["sections"]
            if "GPL" not in elf_info["license"]:
                add("ERROR", "BPF_OBJ_INVALID_LICENSE", bpf_o_label, f"Compiled ELF license not GPL-compatible: {elf_info['license']!r}.")
            if ebpf_info:
                sec_set = set(elf_info["sections"])
                for req_sec in (".maps", *ebpf_info["programs"].keys()):
                    if req_sec not in sec_set:
                        add("ERROR", "BPF_OBJ_MISSING_SECTION", bpf_o_label, f"Compiled ELF missing section '{req_sec}'.")
                for mname in ebpf_info["maps"]:
                    if mname.encode("utf-8") not in elf_info["raw_bytes"]:
                        add("ERROR", "BPF_OBJ_MISSING_MAP_SYMBOL", bpf_o_label, f"Compiled ELF missing map symbol '{mname}'.")

        obj_mtime = bpf_o_path.stat().st_mtime
        bpf_obj_report["mtime_utc"] = _fmt_ts(obj_mtime)
        if not skip_bpf_mtime:
            for src_file in ebpf_sources:
                src_mtime = src_file.stat().st_mtime
                if obj_mtime < src_mtime:
                    delta = src_mtime - obj_mtime
                    rel_src = str(src_file.relative_to(repo_root))
                    add(
                        "ERROR",
                        "BPF_OBJ_STALE",
                        bpf_o_label,
                        f"{bpf_o_label} (mtime={_fmt_ts(obj_mtime)}) is older than {rel_src} (mtime={_fmt_ts(src_mtime)}) by {delta:.2f}s.",
                        "Recompile eBPF object with `make ebpf`.",
                    )

        if check_git_timestamps and object_path is None:
            obj_git_ts = _git_commit_ts(repo_root, bpf_o_rel)
            if obj_git_ts is not None:
                for src_file in ebpf_sources:
                    rel_src = src_file.relative_to(repo_root)
                    src_git_ts = _git_commit_ts(repo_root, rel_src)
                    if src_git_ts is not None and obj_git_ts < src_git_ts:
                        add(
                            "ERROR",
                            "BPF_OBJ_STALE_GIT",
                            bpf_o_label,
                            f"Git commit timestamp of {bpf_o_label} ({obj_git_ts}) is older than {rel_src} ({src_git_ts}).",
                            "Recompile with `make ebpf`.",
                        )

    errors = [asdict(f) for f in findings if f.severity == "ERROR"]
    warnings = [asdict(f) for f in findings if f.severity == "WARNING"]
    ok = len(errors) == 0

    return {
        "ok": ok,
        "exit_code": 0 if ok else 1,
        "repo_root": str(repo_root),
        "strict_parity": strict_parity,
        "summary": {
            "errors": len(errors),
            "warnings": len(warnings),
            "bpf_maps_discovered": len(ebpf_info.get("maps", {})),
            "bpf_programs_discovered": len(ebpf_info.get("programs", {})),
            "toml_denied_syscalls": len(denied_list),
            "systemd_units_checked": len(systemd_checked),
        },
        "discovered": {
            "bpf_maps": sorted(ebpf_info.get("maps", {}).keys()),
            "bpf_programs": ebpf_info.get("programs", {}),
            "systemd_units": systemd_checked,
            "bpf_object": bpf_obj_report,
        },
        "errors": errors,
        "warnings": warnings,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(description="Lint Hagibis eBPF policy, C/Rust maps & ABI, systemd hardening, and .bpf.o freshness.")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1], help="Repository root directory")
    ap.add_argument("--object", type=Path, default=None, help="Explicit path to compiled .bpf.o (e.g., out-of-tree /var/tmp/hagibis-builds/ebpf/hgb_syscall_sandbox.bpf.o)")
    ap.add_argument("--require-bpf-obj", action="store_true", help="Fail if .bpf.o object is absent")
    ap.add_argument("--skip-bpf-mtime", action="store_true", help="Skip filesystem mtime freshness check on .bpf.o")
    ap.add_argument("--check-git-timestamps", action="store_true", help="Also verify git commit timestamps of .bpf.o >= .bpf.c/headers")
    ap.add_argument("--strict-parity", action="store_true", help="Promote Rust/TOML parity warnings to hard errors")
    ap.add_argument("--json", action="store_true", help="Emit machine-readable JSON report")
    args = ap.parse_args(argv)

    report = run_lint(
        args.root.resolve(),
        object_path=args.object,
        require_bpf_obj=args.require_bpf_obj,
        skip_bpf_mtime=args.skip_bpf_mtime,
        check_git_timestamps=args.check_git_timestamps,
        strict_parity=args.strict_parity,
    )

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        s = report["summary"]
        status = "PASS" if report["ok"] else "FAIL"
        print(
            f"[eBPF Policy Lint: {status}] maps={s['bpf_maps_discovered']} "
            f"progs={s['bpf_programs_discovered']} toml_denied={s['toml_denied_syscalls']} "
            f"systemd={s['systemd_units_checked']} errors={s['errors']} warnings={s['warnings']}"
        )
        for err in report["errors"]:
            print(f"  [ERROR] {err['code']} ({err['file']}): {err['message']}", file=sys.stderr)
        for warn in report["warnings"]:
            print(f"  [WARN]  {warn['code']} ({warn['file']}): {warn['message']}")

    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
