"""severity.py - Shared severity classification definitions for offline and live NIDS.

Provides canonical attack-category mappings covering CIC-IDS2017 multi-day labels,
rule-engine labels, and Threat Intelligence hits while preserving backward-compatible
APIs for both the offline Alert_Manager and live Detection_History modules.
"""

from __future__ import annotations

SEVERITY_NONE = "none"
SEVERITY_LOW = "low"
SEVERITY_MEDIUM = "medium"
SEVERITY_HIGH = "high"

# Full CIC-IDS2017 + live high-severity attack labels
HIGH_SEVERITY_ATTACK_TYPES = frozenset({
    "DDoS",
    "DoS Slowloris",
    "DoS Slowhttptest",
    "DoS Hulk",
    "DoS GoldenEye",
    "Heartbleed",
    "Infiltration",
    "Threat Intel Match",
})

# Live-mode high-severity labels (includes Bot and Potential SYN Scan)
_LIVE_HIGH_LABELS = HIGH_SEVERITY_ATTACK_TYPES | frozenset({
    "Bot",
    "Potential SYN Scan",
})

_LIVE_MEDIUM_LABELS = frozenset({
    "PortScan",
    "High Traffic Volume",
    "High Packet Rate",
    "Anomalous Duration",
    "FTP-Patator",
    "SSH-Patator",
})

_LIVE_LOW_LABELS = frozenset({
    "Sensitive Port Access",
})


def assign_live_severity(label: str) -> str:
    """Map a live detection label to lowercase 'high' | 'medium' | 'low' | 'none'."""
    if not label:
        return SEVERITY_LOW
    clean = str(label).strip()
    # Strip optional ML-SIM prefix if evaluating stored display labels
    if clean.startswith("[ML-SIM] "):
        clean = clean[len("[ML-SIM] "):].strip()

    up = clean.upper()
    if up in ("BENIGN", "NORMAL"):
        return SEVERITY_NONE
    if clean in _LIVE_HIGH_LABELS or "THREAT INTEL" in up:
        return SEVERITY_HIGH
    if (
        clean in _LIVE_MEDIUM_LABELS
        or "PORTSCAN" in up
        or "BRUTE FORCE" in up
        or "PATATOR" in up
        or "WEB ATTACK" in up
    ):
        return SEVERITY_MEDIUM
    if clean in _LIVE_LOW_LABELS:
        return SEVERITY_LOW
    return SEVERITY_LOW


def assign_offline_severity(attack_type: str, rule_alert: str) -> str:
    """Determine offline Alert_Manager severity ('High' | 'Medium' | 'Low')."""
    at = str(attack_type or "")
    ra = str(rule_alert or "")
    if at in HIGH_SEVERITY_ATTACK_TYPES or ra == "Potential SYN Scan":
        return "High"
    up = at.upper()
    if (
        "PORTSCAN" in up
        or "BRUTE FORCE" in up
        or "PATATOR" in up
        or "WEB ATTACK" in up
        or ra == "High Packet Rate"
    ):
        return "Medium"
    return "Low"
