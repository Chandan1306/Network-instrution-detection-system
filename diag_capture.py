#!/usr/bin/env python
"""diag_capture.py - Portable live-capture diagnostic for verifying TCP SYN timing.

Dynamically discovers the primary interface (or accepts --iface) and local IP
without hardcoded developer paths or adapter GUIDs. Run as Administrator.
"""

import argparse
import socket
import sys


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
    parser = argparse.ArgumentParser(description="Capture diagnostic TCP packets.")
    parser.add_argument("--iface", default=None, help="Interface name or NPF path")
    parser.add_argument("--src-ip", default=None, help="Source IP filter")
    parser.add_argument("--dst-ip", default="192.168.1.1", help="Destination IP filter")
    parser.add_argument("--sport", type=int, default=45679, help="Source TCP port")
    parser.add_argument("--dport", type=int, default=9999, help="Destination TCP port")
    parser.add_argument("--timeout", type=int, default=20, help="Capture timeout in seconds")
    args = parser.parse_args()

    try:
        from scapy.all import sniff, IP, TCP
    except ImportError:
        sys.exit("pip install scapy")

    iface = args.iface or _default_iface()
    src_ip = args.src_ip or _default_src_ip()
    dst_ip = args.dst_ip

    matched = []
    print("Diagnostic capture started. Interface:", iface)
    print(f"Waiting for TCP packets between {src_ip}:{args.sport} and {dst_ip}:{args.dport} for {args.timeout}s...\n")
    hdr = "%3s  %18s  %12s  %21s  %21s  %s"
    print(hdr % ("#", "Npcap_timestamp", "Offset_from_1st", "Source", "Destination", "Flags"))
    print("-" * 100)

    def _flag_str(f: int) -> str:
        s = ""
        if f & 0x02:
            s += "SYN "
        if f & 0x10:
            s += "ACK "
        if f & 0x04:
            s += "RST "
        if f & 0x01:
            s += "FIN "
        return s.strip() or hex(f)

    def _handle(pkt) -> None:
        if not (pkt.haslayer(IP) and pkt.haslayer(TCP)):
            return
        ip = pkt[IP]
        tcp = pkt[TCP]
        fwd = ip.src == src_ip and ip.dst == dst_ip and tcp.sport == args.sport and tcp.dport == args.dport
        rev = ip.src == dst_ip and ip.dst == src_ip and tcp.sport == args.dport and tcp.dport == args.sport
        if not (fwd or rev):
            return
        ts = float(pkt.time)
        matched.append(ts)
        off = ts - matched[0] if len(matched) > 1 else 0.0
        row = "%3d  %18.6f  %+11.3fs  %21s  %21s  %s"
        print(row % (len(matched), ts, off, f"{ip.src}:{tcp.sport}", f"{ip.dst}:{tcp.dport}", _flag_str(int(tcp.flags))))

    sniff(iface=iface, prn=_handle, store=False, timeout=args.timeout, filter=f"tcp and port {args.dport}")
    print("\n=== SUMMARY ===")
    n = len(matched)
    print("Total matching packets:", n)
    if n >= 2:
        span = matched[-1] - matched[0]
        print(f"Span       : {span:.6f}s = {span * 1e6:.0f} us")
        print("500000 us threshold satisfied:", span * 1e6 < 500000)


if __name__ == "__main__":
    main()
