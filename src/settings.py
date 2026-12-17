"""settings.py - Persistent user configuration, detection profiles, and allowlists.

Stores settings in <project_root>/config/settings.json (or an explicit path).
Pure Python with zero Streamlit or Scapy imports so it can be used by the CLI
monitor, dashboard UI, system tray, and unit tests alike.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import tempfile
import threading
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

logger = logging.getLogger(__name__)

_SETTINGS_LOCK = threading.Lock()

# ---------------------------------------------------------------------------
# Calibrated detection threshold profiles
# ---------------------------------------------------------------------------

PROFILE_THRESHOLDS: Dict[str, Dict[str, Any]] = {
    "home": {
        "max_flow_duration": 300_000_000,         # 5 minutes in microseconds
        "high_traffic_bytes_per_sec": 25_000_000, # 25 MB/s (~200 Mbps)
        "high_packet_rate": 25_000,               # packets/s
        "syn_flag_threshold": 15,
        "short_duration_threshold": 500_000,      # 0.5 s in microseconds
        "sensitive_ports": [22, 23, 445, 3389],
        "ignore_private_sensitive_ports": True,
        "ml_confidence_threshold": 0.80,
    },
    "balanced": {
        "max_flow_duration": 180_000_000,         # 3 minutes in microseconds
        "high_traffic_bytes_per_sec": 10_000_000, # 10 MB/s (~80 Mbps)
        "high_packet_rate": 15_000,
        "syn_flag_threshold": 10,
        "short_duration_threshold": 500_000,
        "sensitive_ports": [22, 23, 445, 3389],
        "ignore_private_sensitive_ports": True,
        "ml_confidence_threshold": 0.70,
    },
    "strict": {
        # Matches src/config.py CIC-IDS2017 lab thresholds
        "max_flow_duration": 120_000_000,
        "high_traffic_bytes_per_sec": 1_000_000,
        "high_packet_rate": 10_000,
        "syn_flag_threshold": 5,
        "short_duration_threshold": 500_000,
        "sensitive_ports": [22, 23, 445, 3389],
        "ignore_private_sensitive_ports": False,
        "ml_confidence_threshold": 0.50,
    },
}

VALID_PROFILES = tuple(PROFILE_THRESHOLDS.keys())
VALID_UI_MODES = ("home", "soc")


@dataclass
class AppSettings:
    """User-configurable runtime settings for AEGIS NIDS."""

    ui_mode: str = "home"
    profile: str = "home"
    allowlist_ips: List[str] = field(default_factory=list)
    allowlist_processes: List[str] = field(default_factory=list)
    retention_days: int = 30
    max_db_rows: int = 100_000
    active_flow_ml_interval: float = 10.0
    incident_window_seconds: float = 60.0
    notifications_enabled: bool = True
    threat_intel_enabled: bool = True
    minimize_to_tray: bool = True
    custom_thresholds: Dict[str, Any] = field(default_factory=dict)

    def normalized(self) -> "AppSettings":
        """Clamp and sanitize fields to safe valid ranges."""
        ui_mode = self.ui_mode if self.ui_mode in VALID_UI_MODES else "home"
        profile = self.profile if self.profile in VALID_PROFILES else "home"

        clean_ips: List[str] = []
        seen_ips = set()
        for raw in self.allowlist_ips or []:
            s = str(raw).strip()
            if s and s not in seen_ips and is_valid_ip_or_cidr(s):
                seen_ips.add(s)
                clean_ips.append(s)

        clean_procs: List[str] = []
        seen_procs = set()
        for raw in self.allowlist_processes or []:
            s = str(raw).strip()
            if s and s.lower() not in seen_procs:
                seen_procs.add(s.lower())
                clean_procs.append(s)

        retention_days = max(1, min(3650, int(self.retention_days or 30)))
        max_db_rows = max(100, min(5_000_000, int(self.max_db_rows or 100_000)))
        active_interval = max(1.0, min(300.0, float(self.active_flow_ml_interval or 10.0)))
        incident_win = max(0.0, min(3600.0, float(self.incident_window_seconds if self.incident_window_seconds is not None else 60.0)))

        return AppSettings(
            ui_mode=ui_mode,
            profile=profile,
            allowlist_ips=clean_ips,
            allowlist_processes=clean_procs,
            retention_days=retention_days,
            max_db_rows=max_db_rows,
            active_flow_ml_interval=active_interval,
            incident_window_seconds=incident_win,
            notifications_enabled=bool(self.notifications_enabled),
            threat_intel_enabled=bool(self.threat_intel_enabled),
            minimize_to_tray=bool(self.minimize_to_tray),
            custom_thresholds=dict(self.custom_thresholds or {}),
        )


def resolve_settings_path(settings_path: Optional[str] = None) -> str:
    """Return the absolute path to config/settings.json."""
    if settings_path:
        return os.path.abspath(settings_path)
    env_path = os.environ.get("NIDS_SETTINGS_PATH")
    if env_path:
        return os.path.abspath(env_path)
    project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(project_root, "config", "settings.json")


def load_settings(settings_path: Optional[str] = None) -> AppSettings:
    """Load settings from JSON, falling back to safe defaults on missing/bad file."""
    path = resolve_settings_path(settings_path)
    if not os.path.exists(path):
        return AppSettings()
    try:
        with _SETTINGS_LOCK:
            with open(path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)
        if not isinstance(raw, dict):
            return AppSettings()
        defaults = asdict(AppSettings())
        merged = {k: raw.get(k, v) for k, v in defaults.items()}
        return AppSettings(**merged).normalized()
    except Exception as exc:
        logger.warning("Failed to load settings from %s: %s; using defaults.", path, exc)
        return AppSettings()


def save_settings(settings: AppSettings, settings_path: Optional[str] = None) -> str:
    """Persist normalized settings atomically to JSON and return the path."""
    path = resolve_settings_path(settings_path)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    clean = settings.normalized()
    payload = asdict(clean)
    with _SETTINGS_LOCK:
        fd, tmp_path = tempfile.mkstemp(prefix="settings_", suffix=".tmp", dir=os.path.dirname(path))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2)
            os.replace(tmp_path, path)
        except Exception:
            try:
                if os.path.exists(tmp_path):
                    os.remove(tmp_path)
            except OSError:
                pass
            raise
    return path


def get_effective_thresholds(
    settings: Optional[AppSettings] = None,
    profile_override: Optional[str] = None,
) -> Dict[str, Any]:
    """Return effective rule/ML thresholds combining profile defaults + overrides."""
    s = settings or load_settings()
    prof = profile_override if profile_override in VALID_PROFILES else s.profile
    base = dict(PROFILE_THRESHOLDS.get(prof, PROFILE_THRESHOLDS["home"]))
    for key, val in (s.custom_thresholds or {}).items():
        if key in base:
            base[key] = val
    return base


# ---------------------------------------------------------------------------
# IP / Process allowlist helpers
# ---------------------------------------------------------------------------

def is_valid_ip_or_cidr(entry: str) -> bool:
    """Return True if *entry* is a valid IPv4/IPv6 address or CIDR network."""
    try:
        ipaddress.ip_network(entry.strip(), strict=False)
        return True
    except ValueError:
        return False


_LOCAL_V4_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
)
_LOCAL_V6_NETS = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
)


def is_private_or_local_ip(ip_str: Optional[str]) -> bool:
    """Return True for RFC1918/ULA private, CGNAT, loopback, or link-local addresses.

    Uses explicit local address ranges instead of Python's `addr.is_private` so
    RFC 5737 test/documentation IPs (e.g. 203.0.113.0/24) are treated as external.
    """
    if not ip_str:
        return False
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
        if addr.version == 4:
            return any(addr in net for net in _LOCAL_V4_NETS)
        return any(addr in net for net in _LOCAL_V6_NETS)
    except ValueError:
        return False


def is_ip_allowlisted(ip_str: Optional[str], allowlist_ips: List[str]) -> bool:
    """Return True if *ip_str* matches any IP or CIDR in *allowlist_ips*."""
    if not ip_str or not allowlist_ips:
        return False
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    for entry in allowlist_ips:
        try:
            net = ipaddress.ip_network(str(entry).strip(), strict=False)
            if addr.version == net.version and addr in net:
                return True
        except ValueError:
            continue
    return False


def is_process_allowlisted(proc_name: Optional[str], allowlist_processes: List[str]) -> bool:
    """Case-insensitive process-name match against *allowlist_processes*."""
    if not proc_name or not allowlist_processes:
        return False
    needle = str(proc_name).strip().lower()
    return any(str(p).strip().lower() == needle for p in allowlist_processes)


def add_allowlist_ip(ip_or_cidr: str, settings_path: Optional[str] = None) -> AppSettings:
    """Add an IP/CIDR to the persistent allowlist if valid."""
    entry = str(ip_or_cidr).strip()
    if not is_valid_ip_or_cidr(entry):
        raise ValueError(f"Invalid IP or CIDR: '{ip_or_cidr}'")
    settings = load_settings(settings_path)
    if entry not in settings.allowlist_ips:
        settings.allowlist_ips.append(entry)
        save_settings(settings, settings_path)
    return settings.normalized()


def remove_allowlist_ip(ip_or_cidr: str, settings_path: Optional[str] = None) -> AppSettings:
    """Remove an IP/CIDR from the persistent allowlist."""
    entry = str(ip_or_cidr).strip()
    settings = load_settings(settings_path)
    settings.allowlist_ips = [x for x in settings.allowlist_ips if x != entry]
    save_settings(settings, settings_path)
    return settings.normalized()
