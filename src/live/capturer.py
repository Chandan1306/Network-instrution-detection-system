# capturer.py - Live packet capture using Scapy.
#
# INTERFACE RESOLUTION (Windows)
# ================================
# get_windows_if_list() returns dicts with:
#   "name"        -- Windows connection name (e.g. "WiFi", "Ethernet")
#   "description" -- hardware description (e.g. "Intel(R) Wireless-AC 9560 160MHz")
#   "guid"        -- bare GUID with braces (e.g. "{F297249D-...}")
#
# scapy.all.get_if_list() returns NPF device paths:
#   r"\Device\NPF_{F297249D-...}"
#
# sniff(iface=...) accepts the NPF path form.
# The fix: build r"\Device\NPF_<guid>" from each entry's guid field.
#
# list_interfaces() exposes a list of dicts:
#   "name"        -- human-readable display label
#                    (description if available, else connection name)
#   "sniff_id"    -- the string to pass to sniff(iface=...)
#
# Packet_Capturer._resolve_interface() matches user input against both
# "name" and "sniff_id" (case-insensitive) and returns the sniff_id.

import logging
import socket
import sys
import threading
from typing import Callable, List, Optional

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Lazy Scapy import helper
# ---------------------------------------------------------------------------

def _import_scapy():
    """Return scapy.all, raising RuntimeError if Scapy is not installed."""
    try:
        import scapy.all as scapy_all
        return scapy_all
    except ImportError:
        raise RuntimeError(
            "Scapy is not installed. Run: pip install scapy"
        )


def _get_windows_if_list():
    """
    Return raw interface dicts from scapy.arch.windows.get_windows_if_list().
    Falls back to [] if unavailable.
    """
    try:
        from scapy.arch.windows import get_windows_if_list
        return get_windows_if_list()
    except Exception:
        return []


def _guid_to_npf(guid: str) -> str:
    """
    Convert a bare Windows GUID to the NPF device path expected by sniff().

    "{ F297249D-...}" -> Device/NPF_{F297249D-...} (NPF device path)
    Already-formatted paths are returned unchanged.
    """
    g = guid.strip()
    if g.lower().startswith(r"\device\npf_"):
        return g
    # Ensure braces
    if not g.startswith("{"):
        g = "{" + g
    if not g.endswith("}"):
        g = g + "}"
    return r"\Device\NPF_" + g


def _normalise_guid(guid: str) -> str:
    """Return uppercase, brace-stripped GUID for comparison."""
    g = guid.strip().upper()
    # Strip NPF prefix if present
    prefix = r"\DEVICE\NPF_"
    if g.startswith(prefix):
        g = g[len(prefix):]
    # Strip braces
    return g.strip("{}")


def _default_outbound_ip() -> Optional[str]:
    """Return the local IP used for default outbound traffic, or None."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return None


def _is_routable_ip(ip_str: str) -> bool:
    """Return True if *ip_str* is an active non-APIPA, non-link-local, non-loopback IP."""
    s = str(ip_str or "").strip()
    if not s or s.startswith("169.254.") or s.startswith("127.") or s == "0.0.0.0":
        return False
    low = s.lower()
    if low == "::1" or low.startswith("fe80:"):
        return False
    return True


def _is_virtual_adapter(name: str, desc: str) -> bool:
    text = f"{name} {desc}".lower()
    return any(
        kw in text
        for kw in ("virtual", "virtualbox", "vmware", "hyper-v", "vpn", "wan miniport", "pseudo", "loopback", "tap", "tun", "direct", "kernel debug")
    )


# ---------------------------------------------------------------------------
# Public helper: enumerate interfaces
# ---------------------------------------------------------------------------

def list_interfaces() -> List[dict]:
    """
    Return available capture interfaces as a list of dicts, each with:
        "name"      -- human-readable label (description or connection name)
        "sniff_id"  -- string to pass to scapy sniff(iface=...)

    On Windows, interfaces are sorted so active, connected physical adapters
    (especially the adapter carrying the default outbound IP) appear first,
    preventing disconnected/APIPA clones (169.254.x.x) from being selected.

    Raises RuntimeError if Scapy is not installed (via _import_scapy).
    """
    _import_scapy()   # raises RuntimeError if Scapy absent

    if sys.platform == "win32":
        raw = _get_windows_if_list()
        # Build set of valid NPF paths from scapy for validation
        try:
            import scapy.all as sa
            valid_npf = set(sa.get_if_list())
        except Exception:
            valid_npf = set()

        try:
            import psutil
            if_stats = psutil.net_if_stats()
        except Exception:
            if_stats = {}

        default_ip = _default_outbound_ip()

        def _build_entries(entries):
            built = []
            for iface in entries:
                guid = iface.get("guid", "")
                if not guid:
                    continue
                npf = _guid_to_npf(guid)
                if valid_npf and npf not in valid_npf:
                    continue
                win_name = iface.get("name", "")
                desc = (iface.get("description") or "").strip()
                display = (desc or win_name or guid).strip()
                ips = [str(ip) for ip in (iface.get("ips") or []) if ip]
                stat = if_stats.get(win_name)
                is_up = bool(stat.isup) if stat is not None else True
                has_def = bool(default_ip and default_ip in ips)
                has_routable = any(_is_routable_ip(ip) for ip in ips)
                is_virt = _is_virtual_adapter(win_name, desc)
                built.append({
                    "name": display,
                    "sniff_id": npf,
                    "_win_name": win_name,
                    "_win_guid": guid,
                    "_ips": ips,
                    "_is_up": is_up,
                    "_has_default_ip": has_def,
                    "_has_routable_ip": has_routable,
                    "_is_virtual": is_virt,
                })
            return built

        result = _build_entries(raw)
        if not result and valid_npf:
            # Fallback if NPF filter matched nothing
            valid_npf = set()
            result = _build_entries(raw)

        # Stable sort: active default-route adapter first, disconnected/virtual last
        result.sort(key=lambda e: (
            not e["_has_default_ip"],
            not (e["_is_up"] and e["_has_routable_ip"] and not e["_is_virtual"]),
            not (e["_is_up"] and e["_has_routable_ip"]),
            not e["_has_routable_ip"],
            e["_is_virtual"],
        ))
        return result

    else:
        # POSIX: interface names are used directly
        import scapy.all as sa
        return [{"name": n, "sniff_id": n, "_win_name": n, "_win_guid": n}
                for n in sa.get_if_list()]


# ---------------------------------------------------------------------------
# Packet_Capturer
# ---------------------------------------------------------------------------

class Packet_Capturer:
    """
    Captures live IPv4 packets from a network interface using Scapy.

    Parameters:
        interface   -- interface identifier (friendly name, connection name,
                       bare GUID, or NPF path).  Pass None to use the first
                       available interface (prompt is handled in monitor.py).
        stop_event  -- threading.Event; when set, capture stops within ~2 s.
        callback    -- callable(pkt) called for each IPv4 packet.
                       Callback exceptions are logged; capture continues.

    Raises:
        RuntimeError -- Scapy not installed, Npcap missing, or no interfaces.
        ValueError   -- specified interface not found in available list.
    """

    def __init__(
        self,
        interface: Optional[str],
        stop_event: threading.Event,
        callback: Callable,
    ) -> None:
        sa = _import_scapy()
        self._stop_event = stop_event
        self._callback = callback
        self._interface = self._resolve_interface(interface)
        self._sa = sa

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def start(self) -> None:
        """
        Begin capturing.  Blocks until stop_event is set.

        Raises:
            RuntimeError -- on PermissionError / OSError (insufficient
                            privileges or Npcap not installed).
        """
        logger.info("Packet_Capturer: starting on %s", self._interface)
        try:
            # Loop with 3s slice so stop_event is respected without reopening Npcap every 1s
            while not self._stop_event.is_set():
                self._sa.sniff(
                    iface=self._interface,
                    prn=self._handle_packet,
                    store=False,
                    stop_filter=lambda _p: self._stop_event.is_set(),
                    timeout=3,
                    count=0,
                )
        except PermissionError as exc:
            raise RuntimeError(
                f"Insufficient privileges to capture on '{self._interface}'. "
                "Run as Administrator and verify Npcap is installed "
                "(https://npcap.com)."
            ) from exc
        except OSError as exc:
            raise RuntimeError(
                f"Failed to open interface '{self._interface}': {exc}. "
                "Run as Administrator and verify Npcap is installed "
                "(https://npcap.com)."
            ) from exc
        finally:
            logger.info("Packet_Capturer: stopped on %s", self._interface)

    def stop(self) -> None:
        """Signal the capture loop to stop."""
        self._stop_event.set()

    @property
    def interface(self) -> str:
        """The resolved sniff_id used for capture."""
        return self._interface

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _handle_packet(self, pkt) -> None:
        """Deliver IPv4 and IPv6 packets to callback; log and discard callback errors."""
        try:
            has_ip = pkt.haslayer(self._sa.IP)
            if not has_ip:
                ipv6_cls = getattr(self._sa, "IPv6", None)
                if ipv6_cls is None or not pkt.haslayer(ipv6_cls):
                    return
            self._callback(pkt)
        except Exception as exc:
            logger.warning(
                "Packet_Capturer: callback raised %s: %s", type(exc).__name__, exc
            )

    def _resolve_interface(self, interface: Optional[str]) -> str:
        """
        Return the sniff_id for the requested interface.

        Matching order (case-insensitive):
          1. hardware description  ("name" in list_interfaces())
          2. Windows connection name ("_win_name")
          3. bare GUID             ("_win_guid", with/without braces)
          4. sniff_id / NPF path   ("sniff_id")

        Returns the sniff_id of the matched entry.

        Raises:
            RuntimeError -- no interfaces available at all.
            ValueError   -- interface string not matched.
        """
        available = list_interfaces()
        if not available:
            raise RuntimeError(
                "No capturable network interfaces were found. "
                "Ensure Npcap is installed and run as Administrator."
            )

        if interface is None:
            return available[0]["sniff_id"]

        needle = interface.strip()
        needle_lower = needle.lower()
        needle_norm_guid = _normalise_guid(needle)

        for entry in available:
            if entry["name"].lower() == needle_lower:
                return entry["sniff_id"]
            if entry.get("_win_name", "").lower() == needle_lower:
                return entry["sniff_id"]
            if _normalise_guid(entry.get("_win_guid", "")) == needle_norm_guid:
                return entry["sniff_id"]
            if entry["sniff_id"].lower() == needle_lower:
                return entry["sniff_id"]

        # Build a useful error listing
        lines = [
            f"  [{i+1}] {e['name']}  (sniff_id: {e['sniff_id']})"
            for i, e in enumerate(available)
        ]
        raise ValueError(
            f"Interface '{interface}' not found.\n"
            "Available interfaces:\n" + "\n".join(lines)
        )
