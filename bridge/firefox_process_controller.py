#!/usr/bin/env python3
"""Real Linux /proc Firefox process tree inspector & safe child-process controller.

Pure Python 3.12 stdlib only. Strictly enforces UID ownership and refuses to
terminate the main Firefox browser process, Socket/GPU/WebExtensions processes,
or any non-Firefox PID.
"""

from __future__ import annotations

import os
import signal
from pathlib import Path
from typing import Any, Dict, List, Optional

SAFE_CHILD_CONTENT_ROLES = frozenset({
    "web_content",
    "isolated_web_content",
    "rdd",
    "utility",
    "privileged_content",
})

_FIREFOX_BIN_NAMES = frozenset({
    "firefox",
    "firefox-bin",
    "firefox-esr",
    "firefox-trunk",
    "librewolf",
})


def read_mem_available_mb() -> float:
    """Returns host MemAvailable in MiB from /proc/meminfo."""
    try:
        with open("/proc/meminfo", "r", encoding="utf-8", errors="ignore") as fh:
            for line in fh:
                if line.startswith("MemAvailable:"):
                    parts = line.split()
                    if len(parts) >= 2:
                        return round(int(parts[1]) / 1024.0, 1)
    except (OSError, ValueError):
        pass
    return 0.0


def classify_firefox_role(comm: str, cmdline: str) -> Optional[str]:
    """Classifies a Linux process into a Firefox/Gecko role, or None if not Firefox."""
    c = (comm or "").strip().lower()
    cmd = (cmdline or "").strip().lower()

    if not c and not cmd:
        return None

    is_ff_cmd = any(tok in cmd for tok in ("/firefox", "firefox-bin", "firefox-esr", "firefox.real", "librewolf"))

    # Identify Gecko child process labels from Linux prctl(PR_SET_NAME) comm (only when cmdline confirms Firefox)
    if is_ff_cmd:
        if c.startswith("isolated web co"):
            return "isolated_web_content"
        if c.startswith("privileged cont"):
            return "privileged_content"
        if c.startswith("webextensions"):
            return "webextensions"
        if c.startswith("web content"):
            return "web_content"
        if c.startswith("socket process"):
            return "socket"
        if c.startswith("rdd process"):
            return "rdd"
        if c.startswith("utility process"):
            return "utility"
        if c.startswith("gpu process"):
            return "gpu"
        if c.startswith("fork server"):
            return "fork_server"

    # Identify Gecko child process by -contentproc cmdline tail arg
    if "-contentproc" in cmd and is_ff_cmd:
        tokens = cmd.split()
        tail = tokens[-1] if tokens else ""
        if tail == "socket":
            return "socket"
        if tail == "rdd":
            return "rdd"
        if tail == "utility":
            return "utility"
        if tail == "gpu":
            return "gpu"
        if tail == "forkserver":
            return "fork_server"
        return "web_content"

    if c in _FIREFOX_BIN_NAMES or (c == "mainthread" and is_ff_cmd):
        return "main"
    if is_ff_cmd and ("--marionette" in cmd or "--profile" in cmd or "snap/firefox" in cmd or c.startswith("firefox")):
        return "main"
    return None


def is_safe_child_content_role(role: str) -> bool:
    """Returns True ONLY for disposable Gecko child content/utility processes."""
    return (role or "").strip().lower() in SAFE_CHILD_CONTENT_ROLES


def _read_proc_file(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return ""


def _read_pss_and_status(pid_dir: Path) -> Dict[str, Any]:
    ppid = 0
    threads = 1
    rss_kb = 0
    for line in _read_proc_file(pid_dir / "status").splitlines():
        if line.startswith("PPid:"):
            try:
                ppid = int(line.split()[1])
            except (IndexError, ValueError):
                pass
        elif line.startswith("Threads:"):
            try:
                threads = int(line.split()[1])
            except (IndexError, ValueError):
                pass
        elif line.startswith("VmRSS:"):
            try:
                rss_kb = int(line.split()[1])
            except (IndexError, ValueError):
                pass

    pss_kb = 0
    for line in _read_proc_file(pid_dir / "smaps_rollup").splitlines():
        if line.startswith("Pss:"):
            try:
                pss_kb = int(line.split()[1])
            except (IndexError, ValueError):
                pass
            break
    if pss_kb == 0:
        pss_kb = rss_kb

    nice = 0
    cpu_ticks = 0
    stat_raw = _read_proc_file(pid_dir / "stat")
    rparen = stat_raw.rfind(")")
    if rparen != -1:
        fields = stat_raw[rparen + 2 :].split()
        # fields[0] = state (field 3), utime=field 14 (idx 11), stime=field 15 (idx 12), nice=field 19 (idx 16)
        if len(fields) > 16:
            try:
                cpu_ticks = int(fields[11]) + int(fields[12])
                nice = int(fields[16])
            except ValueError:
                pass

    fd_count = 0
    try:
        fd_count = len(os.listdir(pid_dir / "fd"))
    except OSError:
        pass

    return {
        "ppid": ppid,
        "threads": threads,
        "rss_mb": round(rss_kb / 1024.0, 1),
        "pss_mb": round(pss_kb / 1024.0, 1),
        "nice": nice,
        "cpu_ticks": cpu_ticks,
        "fd_count": fd_count,
    }


def _inspect_single_pid(pid: int, *, uid: int) -> Optional[Dict[str, Any]]:
    if pid <= 1:
        return None
    pid_dir = Path(f"/proc/{pid}")
    try:
        st = pid_dir.stat()
    except OSError:
        return None
    if st.st_uid != uid:
        return None

    comm = _read_proc_file(pid_dir / "comm").strip()
    raw_cmd = ""
    try:
        raw_cmd = (pid_dir / "cmdline").read_bytes().replace(b"\x00", b" ").decode("utf-8", errors="ignore").strip()
    except OSError:
        return None

    role = classify_firefox_role(comm, raw_cmd)
    if role is None:
        return None

    metrics = _read_pss_and_status(pid_dir)
    return {
        "pid": pid,
        "ppid": metrics["ppid"],
        "role": role,
        "comm": comm,
        "safe_to_terminate": is_safe_child_content_role(role),
        "pss_mb": metrics["pss_mb"],
        "rss_mb": metrics["rss_mb"],
        "threads": metrics["threads"],
        "fd_count": metrics["fd_count"],
        "nice": metrics["nice"],
        "cpu_ticks": metrics["cpu_ticks"],
        "cmdline_preview": raw_cmd[:180],
    }


def list_firefox_processes(uid: Optional[int] = None) -> Dict[str, Any]:
    """Enumerates all Firefox/Gecko processes owned by `uid` with real /proc metrics."""
    eff_uid = os.getuid() if uid is None else int(uid)
    procs: List[Dict[str, Any]] = []
    try:
        entries = os.listdir("/proc")
    except OSError as exc:
        return {"ok": False, "error": f"proc_unreadable: {exc}", "processes": []}

    for name in entries:
        if not name.isdigit():
            continue
        info = _inspect_single_pid(int(name), uid=eff_uid)
        if info is not None:
            procs.append(info)

    procs.sort(key=lambda item: (-float(item["pss_mb"]), int(item["pid"])))
    total_pss = round(sum(float(p["pss_mb"]) for p in procs), 1)
    total_rss = round(sum(float(p["rss_mb"]) for p in procs), 1)
    return {
        "ok": True,
        "uid": eff_uid,
        "count": len(procs),
        "total_pss_mb": total_pss,
        "total_rss_mb": total_rss,
        "host_mem_available_mb": read_mem_available_mb(),
        "processes": procs,
    }


def set_process_nice(pid: int, nice_value: int, *, uid: Optional[int] = None) -> Dict[str, Any]:
    """Safely renices a verified Firefox process owned by `uid` (clamped 0..19)."""
    eff_uid = os.getuid() if uid is None else int(uid)
    if pid <= 1:
        return {"ok": False, "error": "invalid_pid", "pid": pid}
    info = _inspect_single_pid(int(pid), uid=eff_uid)
    if info is None:
        return {"ok": False, "error": "not_a_firefox_process_or_wrong_uid", "pid": pid}

    clamped = max(0, min(19, int(nice_value)))
    try:
        os.setpriority(os.PRIO_PROCESS, int(pid), clamped)
    except OSError as exc:
        return {"ok": False, "error": f"setpriority_failed: {exc}", "pid": pid, "role": info["role"]}
    return {
        "ok": True,
        "pid": int(pid),
        "role": info["role"],
        "nice": clamped,
        "previous_nice": info["nice"],
    }


def terminate_content_process(
    pid: int,
    *,
    force: bool = False,
    uid: Optional[int] = None,
) -> Dict[str, Any]:
    """Terminates a verified disposable Gecko child content/utility process only."""
    eff_uid = os.getuid() if uid is None else int(uid)
    if pid <= 1:
        return {"ok": False, "error": "invalid_pid", "pid": pid}
    info = _inspect_single_pid(int(pid), uid=eff_uid)
    if info is None:
        return {"ok": False, "error": "not_a_firefox_process_or_wrong_uid", "pid": pid}
    if not is_safe_child_content_role(info["role"]):
        return {
            "ok": False,
            "error": "refused_non_content_process",
            "pid": int(pid),
            "role": info["role"],
            "reason": "Main browser, Socket, GPU, and WebExtensions processes cannot be killed via child terminator.",
        }

    sig = signal.SIGKILL if force else signal.SIGTERM
    try:
        os.kill(int(pid), sig)
    except ProcessLookupError:
        return {"ok": False, "error": "process_already_exited", "pid": int(pid)}
    except OSError as exc:
        return {"ok": False, "error": f"kill_failed: {exc}", "pid": int(pid)}

    return {
        "ok": True,
        "pid": int(pid),
        "role": info["role"],
        "signal": "SIGKILL" if force else "SIGTERM",
        "reclaimed_approx_pss_mb": info["pss_mb"],
    }


def inspect_memory_pressure(uid: Optional[int] = None, *, heavy_pss_mb: float = 180.0) -> Dict[str, Any]:
    """Computes real Firefox memory pressure & recommended 8 GB reclamation action."""
    snap = list_firefox_processes(uid=uid)
    if not snap.get("ok"):
        return snap
    mem_avail = float(snap["host_mem_available_mb"])
    total_pss = float(snap["total_pss_mb"])
    heavy = [
        {
            "pid": p["pid"],
            "role": p["role"],
            "pss_mb": p["pss_mb"],
            "safe_to_terminate": p["safe_to_terminate"],
        }
        for p in snap["processes"]
        if float(p["pss_mb"]) >= heavy_pss_mb
    ]
    if mem_avail > 0 and (mem_avail < 1200.0 or total_pss > 2200.0):
        recommendation = "throttle_and_discard"
    elif mem_avail > 0 and (mem_avail < 2000.0 or total_pss > 1400.0 or len(heavy) >= 2):
        recommendation = "discard_idle_tabs"
    else:
        recommendation = "ok"
    return {
        "ok": True,
        "host_mem_available_mb": mem_avail,
        "firefox_process_count": snap["count"],
        "firefox_total_pss_mb": total_pss,
        "firefox_total_rss_mb": snap["total_rss_mb"],
        "heavy_processes": heavy,
        "recommendation": recommendation,
        "advice": recommendation,
    }


__all__ = [
    "SAFE_CHILD_CONTENT_ROLES",
    "classify_firefox_role",
    "is_safe_child_content_role",
    "read_mem_available_mb",
    "list_firefox_processes",
    "set_process_nice",
    "terminate_content_process",
    "inspect_memory_pressure",
]
