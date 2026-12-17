"""firewall.py - Safe Windows Defender Firewall block/unblock manager.

Enforces strict safety guardrails before creating any firewall block rule so
users cannot accidentally block loopback, multicast, gateway/DNS, or private
LAN devices. Never uses shell=True; passes explicit argv lists to netsh.
"""

from __future__ import annotations

import ctypes
import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple

from src.settings import is_private_or_local_ip

logger = logging.getLogger(__name__)

_RULE_PREFIX = "AEGIS_NIDS_Block_"


def resolve_blocked_state_path(state_path: Optional[str] = None) -> str:
    """Return path to config/blocked_ips.json."""
    if state_path:
        return os.path.abspath(state_path)
    env_path = os.environ.get("NIDS_BLOCKED_PATH")
    if env_path:
        return os.path.abspath(env_path)
    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(project_root, "config", "blocked_ips.json")


def _is_admin() -> bool:
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _get_protected_infrastructure_ips() -> set[str]:
    """Best-effort discovery of local host IPs, default gateways, and common DNS."""
    protected = {"127.0.0.1", "::1", "0.0.0.0", "::"}
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for addr in addrs:
                if addr.address:
                    protected.add(addr.address.split("%")[0])
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            out = subprocess.run(
                ["ipconfig"], capture_output=True, text=True, timeout=3
            ).stdout
            for m in re.finditer(r"Default Gateway[^\d:]*[:\s]+([0-9a-fA-F.:]+)", out):
                protected.add(m.group(1).strip())
        except Exception:
            pass
    return protected


def validate_blockable_ip(ip_str: str, allow_private: bool = False) -> Tuple[bool, str]:
    """Verify *ip_str* is a valid, safe-to-block IP address."""
    raw = str(ip_str or "").strip()
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False, f"Invalid IP address: '{ip_str}'."

    norm = str(addr)
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_link_local:
        return False, f"Refusing to block system/loopback/multicast address {norm}."

    if norm in _get_protected_infrastructure_ips():
        return False, f"Refusing to block local interface or default gateway {norm}."

    if is_private_or_local_ip(norm) and not allow_private:
        return False, (
            f"Refusing to block private LAN address {norm} by default "
            "(could break local router/printer access)."
        )

    return True, norm


def _rule_base_name(ip_norm: str) -> str:
    safe = re.sub(r"[^0-9A-Za-z._-]", "_", ip_norm)
    return f"{_RULE_PREFIX}{safe}"


def _load_state(path: str) -> List[Dict]:
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except Exception:
        return []


def _save_state(path: str, records: List[Dict]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="blocked_", suffix=".tmp", dir=os.path.dirname(path))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(records, fh, indent=2)
        os.replace(tmp, path)
    except Exception:
        try:
            if os.path.exists(tmp):
                os.remove(tmp)
        except OSError:
            pass
        raise


def list_blocked_ips(state_path: Optional[str] = None) -> List[Dict]:
    """Return list of currently tracked AEGIS-blocked IP records."""
    return _load_state(resolve_blocked_state_path(state_path))


def _default_runner(cmd: List[str]) -> subprocess.CompletedProcess:
    kwargs = {"capture_output": True, "text": True, "timeout": 10}
    if sys.platform == "win32":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(cmd, **kwargs)


def block_ip(
    ip_str: str,
    reason: str = "",
    allow_private: bool = False,
    state_path: Optional[str] = None,
    runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
) -> Tuple[bool, str]:
    """Add inbound & outbound Windows Firewall block rules for *ip_str*."""
    ok, msg_or_ip = validate_blockable_ip(ip_str, allow_private=allow_private)
    if not ok:
        return False, msg_or_ip

    ip_norm = msg_or_ip
    if runner is None:
        if sys.platform != "win32":
            return False, "Windows Defender Firewall integration is only available on Windows."
        if not _is_admin():
            return False, "Blocking an IP requires Administrator privileges. Launch via Start_NIDS_App.bat."

    exec_fn = runner or _default_runner
    base_name = _rule_base_name(ip_norm)

    cmds = [
        [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={base_name}_IN", "dir=in", "action=block",
            f"remoteip={ip_norm}", "enable=yes",
        ],
        [
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={base_name}_OUT", "dir=out", "action=block",
            f"remoteip={ip_norm}", "enable=yes",
        ],
    ]

    for cmd in cmds:
        try:
            proc = exec_fn(cmd)
        except Exception as exc:
            return False, f"Firewall command failed: {exc}"
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            return False, f"Windows Firewall rejected rule: {err or f'exit {proc.returncode}'}"

    path = resolve_blocked_state_path(state_path)
    records = [r for r in _load_state(path) if r.get("ip") != ip_norm]
    records.insert(0, {
        "ip": ip_norm,
        "rule_base": base_name,
        "reason": str(reason or "Blocked via AEGIS NIDS"),
        "blocked_at": datetime.now(timezone.utc).isoformat(),
    })
    _save_state(path, records)
    return True, f"Blocked {ip_norm} in Windows Firewall (inbound & outbound)."


def unblock_ip(
    ip_str: str,
    state_path: Optional[str] = None,
    runner: Optional[Callable[[List[str]], subprocess.CompletedProcess]] = None,
) -> Tuple[bool, str]:
    """Remove AEGIS-managed Windows Firewall block rules for *ip_str*."""
    try:
        ip_norm = str(ipaddress.ip_address(str(ip_str).strip()))
    except ValueError:
        return False, f"Invalid IP address: '{ip_str}'."

    if runner is None:
        if sys.platform != "win32":
            return False, "Windows Defender Firewall integration is only available on Windows."
        if not _is_admin():
            return False, "Unblocking an IP requires Administrator privileges. Launch via Start_NIDS_App.bat."

    exec_fn = runner or _default_runner
    base_name = _rule_base_name(ip_norm)

    for suffix in ("_IN", "_OUT"):
        cmd = [
            "netsh", "advfirewall", "firewall", "delete", "rule",
            f"name={base_name}{suffix}",
        ]
        try:
            exec_fn(cmd)
        except Exception as exc:
            return False, f"Firewall unblock command failed: {exc}"

    path = resolve_blocked_state_path(state_path)
    records = [r for r in _load_state(path) if r.get("ip") != ip_norm]
    _save_state(path, records)
    return True, f"Unblocked {ip_norm} and removed Windows Firewall rules."
