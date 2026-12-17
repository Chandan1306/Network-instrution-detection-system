#!/usr/bin/env python
"""diag_send_v3.py - Portable SYN burst diagnostic sender.

Reads router MAC from the OS ARP cache and dynamically detects the active
interface and local IP unless overridden via CLI flags. Requires Administrator.
"""

import argparse
import re
import socket
import subprocess
import sys
import time


def _default_iface() -> str:
    try:
        from src.live.capturer import list_interfaces
        ifaces = list_interfaces()
        for entry in ifaces:
            name = entry.get("name", "").lower()
            if ("wi-fi" in name or "wifi" in name or "wireless" in name) and "virtual" not in name:
                return entry["sniff_id"]
        if ifaces:
            return ifaces[0]["sniff_id"]
    except Exception:
        pass
    from scapy.all import get_if_list
    ifaces = get_if_list()
    if not ifaces:
        sys.exit("No capture interfaces available.")
    return ifaces[0]


def _default_src_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def main() -> None:
    parser = argparse.ArgumentParser(description="Send synthetic diagnostic TCP SYN packets.")
    parser.add_argument("--iface", default=None, help="Interface name or NPF path")
    parser.add_argument("--src-ip", default=None, help="Source IP")
    parser.add_argument("--dst-ip", default="192.168.1.1", help="Destination/router IP")
    parser.add_argument("--sport", type=int, default=45679, help="Source TCP port")
    parser.add_argument("--dport", type=int, default=9999, help="Destination TCP port")
    parser.add_argument("--count", type=int, default=7, help="Number of SYN packets")
    parser.add_argument("--inter", type=float, default=0.05, help="Interval in seconds")
    args = parser.parse_args()

    try:
        from scapy.all import Ether, IP, TCP, sendp, get_if_hwaddr
    except ImportError:
        sys.exit("Scapy not installed: pip install scapy")

    iface = args.iface or _default_iface()
    src_ip = args.src_ip or _default_src_ip()
    dst_ip = args.dst_ip

    try:
        my_mac = get_if_hwaddr(iface)
    except Exception as e:
        sys.exit("Cannot get local MAC: " + str(e))

    out = subprocess.run(["arp", "-a", dst_ip], capture_output=True, text=True, timeout=5)
    match = re.search(
        r"(\d+\.\d+\.\d+\.\d+)\s+([\da-fA-F]{2}[-:][\da-fA-F]{2}[-:][\da-fA-F]{2}"
        r"[-:][\da-fA-F]{2}[-:][\da-fA-F]{2}[-:][\da-fA-F]{2})",
        out.stdout,
    )
    if not match:
        sys.exit(f"Router MAC not found in ARP cache for {dst_ip}. Try: ping -n 1 {dst_ip}")
    router_mac = match.group(2).replace("-", ":")

    pkt = Ether(src=my_mac, dst=router_mac) / IP(src=src_ip, dst=dst_ip) / TCP(
        sport=args.sport, dport=args.dport, flags="S"
    )
    t_start = time.perf_counter()
    sendp(pkt, iface=iface, count=args.count, inter=args.inter, verbose=False)
    elapsed = time.perf_counter() - t_start
    print(f"Sent {args.count} SYN packets on {iface} in {elapsed:.4f}s")


if __name__ == "__main__":
    main()
