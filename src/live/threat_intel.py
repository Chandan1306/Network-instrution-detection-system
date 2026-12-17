"""threat_intel.py - Local IP/CIDR and domain threat intelligence engine.

Works completely offline using a local blocklist file (<project_root>/config/blocklist.txt)
with optional feed updates triggered explicitly by the user. Private, loopback,
and link-local IP addresses are never flagged.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import tempfile
import threading
import urllib.request
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Set, Tuple

from src.settings import is_private_or_local_ip

logger = logging.getLogger(__name__)

# Curated non-routing / documented test indicator (RFC 5737 TEST-NET-3)
# so threat-intel simulation works safely without blocking real sites.
DEFAULT_BLOCKLIST_LINES: Tuple[str, ...] = (
    "# AEGIS NIDS Local Threat Intelligence Blocklist",
    "# One IPv4/IPv6 address, CIDR range, or domain per line.",
    "# Optional category suffix after '#': e.g. 203.0.113.99 # Test C2 Indicator",
    "203.0.113.99 # Test Threat-Intel Indicator (RFC 5737)",
    "malware-test.invalid # Test Malicious Domain",
)

# Public plain-text IP threat feeds (fetched ONLY when user requests update)
PUBLIC_THREAT_FEEDS: Dict[str, str] = {
    "Feodo Tracker (Botnet C2 IPs)": "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    "Spamhaus DROP (CIDR)": "https://www.spamhaus.org/drop/drop.txt",
}


@dataclass(frozen=True)
class ThreatMatch:
    """Represents a threat-intelligence indicator hit."""

    indicator: str
    match_type: str   # "ip" | "cidr" | "domain"
    category: str
    direction: str    # "outbound" | "inbound"


def resolve_blocklist_path(blocklist_path: Optional[str] = None) -> str:
    """Return path to config/blocklist.txt."""
    if blocklist_path:
        return os.path.abspath(blocklist_path)
    env_path = os.environ.get("NIDS_BLOCKLIST_PATH")
    if env_path:
        return os.path.abspath(env_path)
    project_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(project_root, "config", "blocklist.txt")


class ThreatIntelEngine:
    """Fast in-memory matcher for malicious IPs, CIDRs, and domains."""

    def __init__(self, blocklist_path: Optional[str] = None) -> None:
        self._path = resolve_blocklist_path(blocklist_path)
        self._lock = threading.RLock()
        self._exact_ips: Dict[str, str] = {}
        self._cidrs: List[Tuple[ipaddress._BaseNetwork, str, str]] = []
        self._domains: Dict[str, str] = {}
        self.reload()

    @property
    def indicator_count(self) -> int:
        with self._lock:
            return len(self._exact_ips) + len(self._cidrs) + len(self._domains)

    @property
    def blocklist_path(self) -> str:
        return self._path

    def reload(self) -> int:
        """Load indicators from disk (creating default seed file if missing)."""
        if not os.path.exists(self._path):
            try:
                os.makedirs(os.path.dirname(self._path), exist_ok=True)
                with open(self._path, "w", encoding="utf-8") as fh:
                    fh.write("\n".join(DEFAULT_BLOCKLIST_LINES) + "\n")
            except OSError as exc:
                logger.warning("Could not create default blocklist at %s: %s", self._path, exc)

        exact_ips: Dict[str, str] = {}
        cidrs: List[Tuple[ipaddress._BaseNetwork, str, str]] = []
        domains: Dict[str, str] = {}

        if os.path.exists(self._path):
            try:
                with open(self._path, "r", encoding="utf-8", errors="replace") as fh:
                    for raw_line in fh:
                        self._parse_line(raw_line, exact_ips, cidrs, domains)
            except OSError as exc:
                logger.warning("Failed to read blocklist %s: %s", self._path, exc)

        with self._lock:
            self._exact_ips = exact_ips
            self._cidrs = cidrs
            self._domains = domains
            return len(exact_ips) + len(cidrs) + len(domains)

    def _parse_line(
        self,
        raw_line: str,
        exact_ips: Dict[str, str],
        cidrs: List[Tuple[ipaddress._BaseNetwork, str, str]],
        domains: Dict[str, str],
    ) -> None:
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            return

        category = "Known Malicious Indicator"
        # Support "indicator ; comment" (Spamhaus) or "indicator # comment"
        for sep in ("#", ";"):
            if sep in line:
                left, right = line.split(sep, 1)
                line = left.strip()
                if right.strip():
                    category = right.strip()
                break

        if not line:
            return

        # Strip optional inline whitespace tokens
        token = line.split()[0].strip().lower()
        if "/" in token:
            try:
                net = ipaddress.ip_network(token, strict=False)
                cidrs.append((net, token, category))
                return
            except ValueError:
                pass
        else:
            try:
                addr = ipaddress.ip_address(token)
                exact_ips[str(addr)] = category
                return
            except ValueError:
                pass

        # Treat remaining valid hostnames as domain indicator
        if "." in token and not token.startswith("."):
            domains[token.rstrip(".")] = category

    def check_ip(self, ip_str: Optional[str], direction: str = "outbound") -> Optional[ThreatMatch]:
        """Check an IP address against exact IPs and CIDR ranges."""
        if not ip_str or is_private_or_local_ip(ip_str):
            return None
        try:
            addr = ipaddress.ip_address(str(ip_str).strip())
        except ValueError:
            return None

        addr_str = str(addr)
        with self._lock:
            if addr_str in self._exact_ips:
                return ThreatMatch(
                    indicator=addr_str,
                    match_type="ip",
                    category=self._exact_ips[addr_str],
                    direction=direction,
                )
            for net, raw_cidr, cat in self._cidrs:
                if addr.version == net.version and addr in net:
                    return ThreatMatch(
                        indicator=raw_cidr,
                        match_type="cidr",
                        category=cat,
                        direction=direction,
                    )
        return None

    def check_domain(self, host: Optional[str], direction: str = "outbound") -> Optional[ThreatMatch]:
        """Check a hostname (exact or subdomain suffix match) against domain blocklist."""
        if not host:
            return None
        clean = str(host).strip().lower().rstrip(".")
        if not clean:
            return None
        with self._lock:
            if clean in self._domains:
                return ThreatMatch(
                    indicator=clean,
                    match_type="domain",
                    category=self._domains[clean],
                    direction=direction,
                )
            parts = clean.split(".")
            for idx in range(1, len(parts) - 1):
                suffix = ".".join(parts[idx:])
                if suffix in self._domains:
                    return ThreatMatch(
                        indicator=suffix,
                        match_type="domain",
                        category=self._domains[suffix],
                        direction=direction,
                    )
        return None

    def check_flow(
        self,
        src_ip: Optional[str],
        dst_ip: Optional[str],
        remote_host: Optional[str] = None,
    ) -> Optional[ThreatMatch]:
        """Check source IP, destination IP, and optional resolved hostname."""
        hit = self.check_ip(dst_ip, direction="outbound")
        if hit is not None:
            return hit
        hit = self.check_ip(src_ip, direction="inbound")
        if hit is not None:
            return hit
        return self.check_domain(remote_host, direction="outbound")

    def add_indicator(self, indicator: str, category: str = "User Blocklist") -> bool:
        """Append a single IP, CIDR, or domain indicator to blocklist.txt and reload."""
        clean = str(indicator).strip()
        if not clean:
            return False
        os.makedirs(os.path.dirname(self._path), exist_ok=True)
        existing = ""
        if os.path.exists(self._path):
            with open(self._path, "r", encoding="utf-8", errors="replace") as fh:
                existing = fh.read()
        with open(self._path, "a", encoding="utf-8") as fh:
            if existing and not existing.endswith("\n"):
                fh.write("\n")
            fh.write(f"{clean} # {category}\n")
        self.reload()
        return True

    def update_from_feeds(
        self,
        feed_urls: Optional[Dict[str, str]] = None,
        timeout: int = 10,
    ) -> Tuple[bool, str]:
        """Download public threat feeds and merge with seed/user indicators."""
        feeds = feed_urls or PUBLIC_THREAT_FEEDS
        collected: List[str] = list(DEFAULT_BLOCKLIST_LINES)
        seen: Set[str] = set()
        fetched_count = 0

        for feed_name, url in feeds.items():
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "AEGIS-NIDS/2.0"}
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    text = resp.read().decode("utf-8", errors="replace")
                for raw in text.splitlines():
                    s = raw.strip()
                    if not s or s.startswith("#") or s.startswith(";"):
                        continue
                    token = s.split(";")[0].split("#")[0].split()[0].strip().lower()
                    if token and token not in seen:
                        seen.add(token)
                        collected.append(f"{token} # {feed_name}")
                        fetched_count += 1
            except Exception as exc:
                logger.warning("Threat feed '%s' failed: %s", feed_name, exc)

        if fetched_count == 0:
            return False, "No threat feed entries could be downloaded (check internet connection)."

        os.makedirs(os.path.dirname(self._path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix="blocklist_", suffix=".tmp", dir=os.path.dirname(self._path))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write("\n".join(collected) + "\n")
            os.replace(tmp, self._path)
        except Exception as exc:
            try:
                if os.path.exists(tmp):
                    os.remove(tmp)
            except OSError:
                pass
            return False, f"Failed writing blocklist: {exc}"

        total = self.reload()
        return True, f"Updated threat feeds: {total:,} active indicators."
