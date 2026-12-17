"""connection_monitor.py - Lightweight non-Admin / no-Npcap connection monitor.

Uses psutil.net_connections() + ThreatIntelEngine + ProcessResolver so users
without Npcap or Windows Administrator privileges can still inspect active
outbound connections and catch known malicious hosts or risky ports.
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from src.live.detection_history import Detection_Event, assign_severity
from src.live.enrichment import HostResolver, ProcessResolver
from src.live.threat_intel import ThreatIntelEngine
from src.settings import (
    AppSettings,
    is_ip_allowlisted,
    is_private_or_local_ip,
    is_process_allowlisted,
    load_settings,
)

logger = logging.getLogger(__name__)

# Ports commonly targeted or abused on exposed external connections
_RISKY_EXTERNAL_PORTS = frozenset({22, 23, 445, 3389, 4444, 5555, 6667})


def scan_active_connections(
    threat_intel: Optional[ThreatIntelEngine] = None,
    proc_resolver: Optional[ProcessResolver] = None,
    host_resolver: Optional[HostResolver] = None,
    settings: Optional[AppSettings] = None,
) -> Tuple[List[dict], List[Detection_Event]]:
    """Inspect active OS TCP/UDP connections without raw packet capture.

    Returns:
        (connections_summary, detection_events)
    """
    try:
        import psutil
    except ImportError:
        return [], []

    cfg = settings or load_settings()
    ti = threat_intel or ThreatIntelEngine()
    pr = proc_resolver or ProcessResolver()
    hr = host_resolver or HostResolver()

    connections: List[dict] = []
    events: List[Detection_Event] = []
    now = datetime.now(timezone.utc)

    try:
        raw_conns = psutil.net_connections(kind="inet")
    except Exception as exc:
        logger.warning("psutil.net_connections failed: %s", exc)
        return [], []

    pid_cache: Dict[int, str] = {}
    for conn in raw_conns:
        laddr = getattr(conn, "laddr", None)
        raddr = getattr(conn, "raddr", None)
        if not laddr or not raddr:
            continue

        src_ip = str(getattr(laddr, "ip", ""))
        src_port = int(getattr(laddr, "port", 0) or 0)
        dst_ip = str(getattr(raddr, "ip", ""))
        dst_port = int(getattr(raddr, "port", 0) or 0)
        proto = 6 if str(getattr(conn, "type", "")).endswith("SOCK_STREAM") else 17

        pid = getattr(conn, "pid", None)
        proc_name = None
        if pid:
            proc_name = pid_cache.get(pid)
            if proc_name is None:
                try:
                    proc_name = psutil.Process(pid).name()
                    pid_cache[pid] = proc_name
                except Exception:
                    proc_name = None
        if proc_name is None:
            proc_name = pr.lookup(src_ip, src_port, dst_ip, dst_port)

        remote_host = hr.resolve(dst_ip)
        is_external = not is_private_or_local_ip(dst_ip)
        status_str = str(getattr(conn, "status", ""))

        # Check allowlist
        if is_ip_allowlisted(dst_ip, cfg.allowlist_ips) or is_process_allowlisted(proc_name, cfg.allowlist_processes):
            connections.append({
                "Process": proc_name or "System",
                "PID": pid or 0,
                "Local": f"{src_ip}:{src_port}",
                "Remote IP": dst_ip,
                "Remote Host": remote_host or "—",
                "Port": dst_port,
                "Status": status_str,
                "Risk": "Trusted",
            })
            continue

        risk = "Normal"
        ti_hit = ti.check_flow(src_ip, dst_ip, remote_host) if cfg.threat_intel_enabled else None
        if ti_hit is not None:
            risk = f"Threat Intel ({ti_hit.category})"
            events.append(Detection_Event(
                source="threat_intel",
                model_name="threat_intel",
                label="Threat Intel Match",
                is_attack=True,
                severity=assign_severity("Threat Intel Match"),
                flow_key=(src_ip, dst_ip, src_port, dst_port, proto),
                detected_at=now,
                source_ip=src_ip,
                destination_ip=dst_ip,
                destination_port=dst_port,
                protocol=proto,
                total_packets=1,
                flow_duration_us=0.0,
                rule_name=ti_hit.category,
                confidence=1.0,
                process_name=proc_name,
                remote_host=remote_host,
            ))
        elif is_external and dst_port in _RISKY_EXTERNAL_PORTS:
            risk = "Sensitive External Port"
            events.append(Detection_Event(
                source="rule",
                model_name="connection_watch",
                label="Sensitive Port Access",
                is_attack=True,
                severity=assign_severity("Sensitive Port Access"),
                flow_key=(src_ip, dst_ip, src_port, dst_port, proto),
                detected_at=now,
                source_ip=src_ip,
                destination_ip=dst_ip,
                destination_port=dst_port,
                protocol=proto,
                total_packets=1,
                flow_duration_us=0.0,
                rule_name="Sensitive Port Access",
                confidence=1.0,
                process_name=proc_name,
                remote_host=remote_host,
            ))

        connections.append({
            "Process": proc_name or "System",
            "PID": pid or 0,
            "Local": f"{src_ip}:{src_port}",
            "Remote IP": dst_ip,
            "Remote Host": remote_host or "—",
            "Port": dst_port,
            "Status": status_str,
            "Risk": risk,
        })

    return connections, events
