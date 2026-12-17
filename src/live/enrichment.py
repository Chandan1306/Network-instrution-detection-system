"""enrichment.py - Process-name and hostname enrichment for live flows.

Maps local ports/IPs to OS process names via psutil (with graceful fallback
when psutil is absent or access is denied) and resolves remote IPs to cached
hostnames or common service labels without blocking the capture loop.
"""

from __future__ import annotations

import dataclasses
import socket
import threading
import time
from typing import Dict, Optional, Tuple

from src.settings import is_private_or_local_ip

_SERVICE_PORTS: Dict[int, str] = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    123: "NTP",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    587: "SMTP-TLS",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
}


def service_name_for_port(port: Optional[int]) -> str:
    """Return friendly service name for well-known ports, or empty string."""
    if not port:
        return ""
    return _SERVICE_PORTS.get(int(port), "")


class ProcessResolver:
    """Maps local socket endpoints to running process names using psutil."""

    def __init__(self, cache_ttl: float = 2.0) -> None:
        self._cache_ttl = cache_ttl
        self._lock = threading.Lock()
        self._last_refresh = 0.0
        self._by_endpoint: Dict[Tuple[str, int], str] = {}
        self._by_port: Dict[int, str] = {}
        self._pid_names: Dict[int, str] = {}

    def _refresh_locked(self) -> None:
        try:
            import psutil
        except ImportError:
            return

        by_endpoint: Dict[Tuple[str, int], str] = {}
        by_port: Dict[int, str] = {}
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            return

        for conn in conns:
            laddr = getattr(conn, "laddr", None)
            pid = getattr(conn, "pid", None)
            if not laddr or not pid:
                continue
            proc_name = self._pid_names.get(pid)
            if proc_name is None:
                try:
                    proc_name = psutil.Process(pid).name()
                    self._pid_names[pid] = proc_name
                except Exception:
                    continue
            ip_str = getattr(laddr, "ip", None)
            port = getattr(laddr, "port", None)
            if ip_str and port:
                by_endpoint[(ip_str, int(port))] = proc_name
            if port:
                by_port.setdefault(int(port), proc_name)

        if len(self._pid_names) > 4096:
            self._pid_names.clear()
        self._by_endpoint = by_endpoint
        self._by_port = by_port
        self._last_refresh = time.monotonic()

    def lookup(
        self,
        src_ip: Optional[str],
        src_port: Optional[int],
        dst_ip: Optional[str] = None,
        dst_port: Optional[int] = None,
    ) -> Optional[str]:
        """Return the OS process name owning either endpoint of a flow, if known."""
        with self._lock:
            now = time.monotonic()
            if (now - self._last_refresh) >= self._cache_ttl:
                self._refresh_locked()

            for ip_val, port_val in ((src_ip, src_port), (dst_ip, dst_port)):
                if ip_val and port_val:
                    hit = self._by_endpoint.get((str(ip_val), int(port_val)))
                    if hit:
                        return hit
            for port_val in (src_port, dst_port):
                if port_val:
                    hit = self._by_port.get(int(port_val))
                    if hit:
                        return hit
        return None


class HostResolver:
    """Non-blocking cached reverse-DNS resolver for external IP addresses."""

    def __init__(self, max_cache: int = 2048, async_lookup: bool = True) -> None:
        self._max_cache = max_cache
        self._async_lookup = async_lookup
        self._lock = threading.Lock()
        self._cache: Dict[str, Optional[str]] = {}
        self._pending: set[str] = set()

    def resolve(self, ip_str: Optional[str]) -> Optional[str]:
        """Return cached hostname or schedule non-blocking lookup."""
        if not ip_str or is_private_or_local_ip(ip_str):
            return None
        key = str(ip_str).strip()
        with self._lock:
            if key in self._cache:
                return self._cache[key]
            if not self._async_lookup:
                host = self._do_lookup(key)
                self._store_locked(key, host)
                return host
            if key not in self._pending:
                self._pending.add(key)
                t = threading.Thread(
                    target=self._worker, args=(key,), daemon=True, name="dns-enrich"
                )
                t.start()
        return None

    def _do_lookup(self, ip_str: str) -> Optional[str]:
        try:
            host, _, _ = socket.gethostbyaddr(ip_str)
            if host and host != ip_str:
                return host
        except Exception:
            pass
        return None

    def _store_locked(self, key: str, host: Optional[str]) -> None:
        if len(self._cache) >= self._max_cache:
            self._cache.clear()
        self._cache[key] = host

    def _worker(self, ip_str: str) -> None:
        host = self._do_lookup(ip_str)
        with self._lock:
            self._pending.discard(ip_str)
            self._store_locked(ip_str, host)


def enrich_event(
    event,
    proc_resolver: Optional[ProcessResolver] = None,
    host_resolver: Optional[HostResolver] = None,
):
    """Return a copy of Detection_Event populated with process_name & remote_host."""
    flow_key = getattr(event, "flow_key", ())
    src_port = flow_key[2] if len(flow_key) >= 3 else 0
    dst_port = getattr(event, "destination_port", 0)
    src_ip = getattr(event, "source_ip", None)
    dst_ip = getattr(event, "destination_ip", None)

    proc_name = getattr(event, "process_name", None)
    if proc_name is None and proc_resolver is not None:
        proc_name = proc_resolver.lookup(src_ip, src_port, dst_ip, dst_port)

    remote_host = getattr(event, "remote_host", None)
    if remote_host is None and host_resolver is not None:
        remote_ip = dst_ip if not is_private_or_local_ip(dst_ip) else src_ip
        remote_host = host_resolver.resolve(remote_ip)

    if proc_name == getattr(event, "process_name", None) and remote_host == getattr(event, "remote_host", None):
        return event
    return dataclasses.replace(event, process_name=proc_name, remote_host=remote_host)
