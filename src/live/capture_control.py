"""capture_control.py - Pure-Python live capture subprocess & PID lifecycle helpers.

Shared by both Home Protection and Live Monitoring dashboard pages without
triggering Streamlit page execution on import.
"""

from __future__ import annotations

import ctypes
import importlib.util
import os
import signal
import sqlite3
import subprocess
import sys
import time
from datetime import datetime, timezone
from typing import List, Optional, Tuple

_THIS_FILE = os.path.abspath(__file__)
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(_THIS_FILE)))
DEFAULT_PID_FILE = os.path.join(_PROJECT_ROOT, "reports_friday", "live_capture.pid")

MODE_DEMO = "Demo (10 s)"
MODE_STANDARD = "Standard (120 s)"
MODE_PARAMS = {
    MODE_DEMO: {"timeout": "10", "ml_min_packets": "2"},
    MODE_STANDARD: {"timeout": "120", "ml_min_packets": "5"},
}


def is_admin() -> bool:
    """Return True if running as Windows Administrator (or non-Windows)."""
    if sys.platform != "win32":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _format_iface_label(iface: dict) -> str:
    base = iface.get("name", iface.get("sniff_id", ""))
    if "_ips" not in iface:
        return base
    win_name = iface.get("_win_name", "")
    ips = [ip for ip in (iface.get("_ips") or []) if ip]
    routable = [ip for ip in ips if not ip.startswith("169.254.") and not ip.lower().startswith("fe80:") and ip not in ("127.0.0.1", "::1")]
    if routable:
        ipv4 = [ip for ip in routable if ":" not in ip]
        primary_ip = ipv4[0] if ipv4 else routable[0]
        tag = f"{win_name} • {primary_ip}" if win_name else primary_ip
        return f"{base} [{tag}]"
    if iface.get("_is_up") is False:
        tag = f"{win_name} • Disconnected" if win_name else "Disconnected"
        return f"{base} [{tag}]"
    return f"{base} [{win_name}]" if win_name else base


def build_interface_options() -> Tuple[List[str], List[Optional[str]]]:
    """Return (display_names, sniff_ids) with 'Auto-detect' at index 0."""
    display_names = ["Auto-detect"]
    sniff_ids: List[Optional[str]] = [None]
    try:
        from src.live.capturer import list_interfaces
        ifaces = list_interfaces()
        seen_sniff = set()
        for iface in ifaces:
            sid = iface.get("sniff_id", "")
            if sid and sid not in seen_sniff:
                seen_sniff.add(sid)
                display_names.append(_format_iface_label(iface))
                sniff_ids.append(sid)
    except Exception:
        pass
    return display_names, sniff_ids


def wifi_default_index(display_names: List[str]) -> int:
    """Return index of active physical Wi-Fi adapter (skipping virtual/disconnected), or 0."""
    wifi_kw = ("wi-fi", "wifi", "wireless")
    virt_kw = ("virtual", "direct", "loopback", "pseudo", "debug", "tap", "tun", "vpn", "disconnected")
    for i, name in enumerate(display_names[1:], start=1):
        lower = name.lower()
        if any(k in lower for k in wifi_kw) and not any(v in lower for v in virt_kw):
            return i
    for i, name in enumerate(display_names[1:], start=1):
        if any(k in name.lower() for k in wifi_kw):
            return i
    return 0


def read_pid(pid_file: str = DEFAULT_PID_FILE) -> Optional[int]:
    try:
        with open(pid_file, "r", encoding="utf-8") as fh:
            return int(fh.read().strip())
    except Exception:
        return None


def write_pid(pid: int, pid_file: str = DEFAULT_PID_FILE) -> None:
    os.makedirs(os.path.dirname(pid_file), exist_ok=True)
    with open(pid_file, "w", encoding="utf-8") as fh:
        fh.write(str(pid))


def delete_pid_file(pid_file: str = DEFAULT_PID_FILE) -> None:
    try:
        os.remove(pid_file)
    except FileNotFoundError:
        pass


def capture_is_running(pid_file: str = DEFAULT_PID_FILE) -> bool:
    """Return True if *pid_file* holds a live process PID; cleans up stale files."""
    pid = read_pid(pid_file)
    if pid is None:
        return False
    if importlib.util.find_spec("psutil") is not None:
        try:
            import psutil
            proc = psutil.Process(pid)
            return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
        except Exception:
            delete_pid_file(pid_file)
            return False
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, OSError):
        delete_pid_file(pid_file)
        return False


def mark_stopped_in_db() -> None:
    try:
        from src.live.event_store import resolve_db_path
        db = resolve_db_path()
        if not os.path.exists(db):
            return
        now = datetime.now(timezone.utc).isoformat()
        con = sqlite3.connect(db, timeout=3)
        try:
            con.execute(
                "UPDATE capture_status SET is_running=0, last_updated=? WHERE id=1",
                (now,),
            )
            con.commit()
        finally:
            con.close()
    except Exception:
        pass


def start_capture(
    sniff_id: Optional[str],
    mode: str,
    pid_file: str = DEFAULT_PID_FILE,
    project_root: str = _PROJECT_ROOT,
    sys_module=sys,
) -> None:
    """Launch `python -m src.live.monitor` in the background and record its PID."""
    params = MODE_PARAMS.get(mode, MODE_PARAMS[MODE_DEMO])
    cmd = [
        sys_module.executable, "-m", "src.live.monitor",
        "--ml",
        "--timeout", params["timeout"],
        "--ml-min-packets", params["ml_min_packets"],
        "--refresh", "2",
    ]
    if sniff_id is not None:
        cmd += ["--interface", sniff_id]

    log_dir = os.path.join(project_root, "reports_friday")
    os.makedirs(log_dir, exist_ok=True)
    log_fh = open(os.path.join(log_dir, "live_monitor.log"), "a", encoding="utf-8", errors="replace")
    pkw = {
        "cwd": project_root,
        "stdin": subprocess.DEVNULL,
        "stdout": log_fh,
        "stderr": subprocess.STDOUT,
    }
    if sys_module.platform == "win32":
        pkw["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        pkw["close_fds"] = True
    try:
        proc = subprocess.Popen(cmd, **pkw)
    finally:
        try:
            log_fh.close()
        except Exception:
            pass
    write_pid(proc.pid, pid_file=pid_file)


def stop_capture(
    pid_file: str = DEFAULT_PID_FILE,
    mark_stopped_fn=mark_stopped_in_db,
) -> None:
    """Terminate the live capture subprocess and clean up the PID file."""
    pid = read_pid(pid_file)
    if pid is None:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except (ProcessLookupError, OSError):
        pass
    time.sleep(0.5)
    mark_stopped_fn()
    delete_pid_file(pid_file)
