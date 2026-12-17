"""explainer.py - Plain-English threat explanations and remediation advice.

Translates technical ML predictions, heuristic rule labels, and Threat-Intel
matches into human-readable summaries for non-technical users.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from src.live.enrichment import service_name_for_port


@dataclass(frozen=True)
class ThreatExplanation:
    """Human-readable explanation card for a detection event."""

    title: str
    what_happened: str
    why_it_matters: str
    what_to_do: str
    confidence_text: str


def _get(obj: Any, *keys: str, default: Any = None) -> Any:
    if isinstance(obj, Mapping):
        for k in keys:
            if k in obj and obj[k] is not None:
                return obj[k]
        return default
    for k in keys:
        val = getattr(obj, k, None)
        if val is not None:
            return val
    return default


def explain_detection(event_or_row: Any) -> ThreatExplanation:
    """Return a plain-English ThreatExplanation for a Detection_Event or DB dict."""
    label = str(_get(event_or_row, "label", "attack_type", default="Unknown Alert")).strip()
    clean_label = label[len("[ML-SIM] "):].strip() if label.startswith("[ML-SIM] ") else label

    src_ip = str(_get(event_or_row, "source_ip", default="an unknown device"))
    dst_ip = str(_get(event_or_row, "dest_ip", "destination_ip", default="another host"))
    dst_port = int(_get(event_or_row, "dest_port", "destination_port", default=0) or 0)
    pkts = int(_get(event_or_row, "total_pkts", "total_packets", default=0) or 0)
    proc = _get(event_or_row, "process_name", default=None)
    host = _get(event_or_row, "remote_host", default=None)
    conf = _get(event_or_row, "confidence", default=None)
    hits = int(_get(event_or_row, "hit_count", default=1) or 1)
    rule_detail = _get(event_or_row, "rule_name", default=None)

    svc = service_name_for_port(dst_port)
    port_desc = f"port {dst_port} ({svc})" if svc else (f"port {dst_port}" if dst_port else "unknown port")
    target_desc = f"{host} ({dst_ip})" if host else dst_ip
    app_desc = f" via app `{proc}`" if proc else ""
    repeat_note = f" (repeated {hits} times)" if hits > 1 else ""

    conf_text = ""
    if conf is not None:
        try:
            conf_text = f"{float(conf) * 100:.0f}% model confidence"
        except (TypeError, ValueError):
            conf_text = ""

    up = clean_label.upper()

    if clean_label == "Threat Intel Match" or "THREAT INTEL" in up:
        cat = str(rule_detail or "known malicious list")
        return ThreatExplanation(
            title="Connection to Known Malicious Host",
            what_happened=(
                f"Traffic{app_desc} connected between {src_ip} and {target_desc} on {port_desc}, "
                f"which matches a threat-intelligence blocklist ({cat}){repeat_note}."
            ),
            why_it_matters="Known bad servers are often linked to malware command-and-control, phishing, or credential theft.",
            what_to_do="Click 'Block IP' right away if you don't recognize this connection, and run a Windows Security scan.",
            confidence_text=conf_text or "Blocklist match",
        )

    if clean_label == "Potential SYN Scan":
        return ThreatExplanation(
            title="Rapid Port Scanning Detected",
            what_happened=(
                f"{src_ip} sent {pkts or 'multiple'} rapid TCP connection probes toward {target_desc} "
                f"on {port_desc}{repeat_note}."
            ),
            why_it_matters="Attackers scan ports quickly to map out open services and find weak entry points.",
            what_to_do="If this is not your router or a diagnostic tool you ran, block the source IP in Windows Firewall.",
            confidence_text=conf_text or "Heuristic rule",
        )

    if clean_label == "Sensitive Port Access":
        return ThreatExplanation(
            title="Sensitive Service Port Accessed",
            what_happened=(
                f"Connection{app_desc} between {src_ip} and {target_desc} used {port_desc}{repeat_note}."
            ),
            why_it_matters="Ports like SSH (22), Telnet (23), SMB (445), and Remote Desktop (3389) are common remote-access targets.",
            what_to_do="If you were connecting to your own server or NAS, click 'Trust IP'. Otherwise block the external IP.",
            confidence_text=conf_text or "Port rule",
        )

    if clean_label == "High Traffic Volume":
        return ThreatExplanation(
            title="Heavy Data Transfer Spike",
            what_happened=(
                f"A flow{app_desc} between {src_ip} and {target_desc} transferred data faster than your configured threshold{repeat_note}."
            ),
            why_it_matters="Usually caused by video streaming, game downloads, or backups—but unexpected spikes can mean data exfiltration.",
            what_to_do="If you are streaming or downloading updates, trust the app or switch to the 'Home' profile to reduce noise.",
            confidence_text=conf_text or "Bandwidth threshold",
        )

    if clean_label == "High Packet Rate":
        return ThreatExplanation(
            title="Rapid Packet Burst",
            what_happened=(
                f"High packets-per-second burst{app_desc} detected between {src_ip} and {target_desc} ({port_desc}){repeat_note}."
            ),
            why_it_matters="Sudden packet bursts can indicate denial-of-service floods or aggressive network scanning.",
            what_to_do="Check if a game/torrent/speedtest is running. If unexpected from an external IP, block that IP.",
            confidence_text=conf_text or "Packet-rate rule",
        )

    if clean_label == "Anomalous Duration":
        return ThreatExplanation(
            title="Unusually Long Connection",
            what_happened=(
                f"A connection{app_desc} between {src_ip} and {target_desc} stayed open longer than your threshold{repeat_note}."
            ),
            why_it_matters="Long-lived idle or persistent connections can occur with VPNs/chat apps, or covert backdoor tunnels.",
            what_to_do="Trust the IP/app if it is a known VPN or messaging app; investigate if the remote host is unfamiliar.",
            confidence_text=conf_text or "Duration rule",
        )

    if clean_label == "DDoS" or clean_label.startswith("DoS"):
        return ThreatExplanation(
            title="Denial-of-Service (Flood) Pattern",
            what_happened=(
                f"The ML engine flagged traffic{app_desc} between {src_ip} and {target_desc} as {clean_label}{repeat_note}."
            ),
            why_it_matters="Flooding traffic tries to overwhelm a device or network bandwidth so normal apps stop working.",
            what_to_do="Block the external source IP if it is inbound/unrecognized, or pause suspicious background apps.",
            confidence_text=conf_text or "ML classifier",
        )

    if "PORTSCAN" in up:
        return ThreatExplanation(
            title="Automated Port Sweep Pattern",
            what_happened=(
                f"The ML engine detected PortScan behavior{app_desc} between {src_ip} and {target_desc}{repeat_note}."
            ),
            why_it_matters="Port sweeps are used to discover running services before attempting an intrusion.",
            what_to_do="Block the external IP unless you intentionally ran a network scanner.",
            confidence_text=conf_text or "ML classifier",
        )

    if clean_label == "Bot":
        return ThreatExplanation(
            title="Automated Bot-Like Traffic",
            what_happened=(
                f"The ML engine observed automated beacon/bot traffic{app_desc} between {src_ip} and {target_desc}{repeat_note}."
            ),
            why_it_matters="Bot patterns can indicate background malware checking in with a remote server.",
            what_to_do="Verify the app or remote host. If unrecognized, block the remote IP and scan your PC with antivirus.",
            confidence_text=conf_text or "ML classifier",
        )

    return ThreatExplanation(
        title=f"Security Alert: {clean_label}",
        what_happened=(
            f"Suspicious network activity{app_desc} detected between {src_ip} and {target_desc} ({port_desc}){repeat_note}."
        ),
        why_it_matters="This traffic pattern deviated from normal baseline behavior.",
        what_to_do="Review the source/destination details and block unknown external IPs or trust known apps.",
        confidence_text=conf_text or "Hybrid NIDS",
    )
