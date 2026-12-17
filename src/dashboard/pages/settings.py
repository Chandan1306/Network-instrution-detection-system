"""settings.py - User Settings, Sensitivity Profiles, Allowlists & Threat Feeds UI."""

from __future__ import annotations

import streamlit as st

from src.dashboard.theme import inject_soc_css
from src.live.firewall import list_blocked_ips, unblock_ip
from src.live.threat_intel import ThreatIntelEngine
from src.settings import (
    PROFILE_THRESHOLDS,
    VALID_PROFILES,
    load_settings,
    save_settings,
)

inject_soc_css()
st.title("⚙️ Settings & Protection Controls")

settings = load_settings()

# ---------------------------------------------------------------------------
# 1. Profile & UI Mode
# ---------------------------------------------------------------------------
st.subheader("1. Interface & Detection Sensitivity")

ui_choice = st.radio(
    "Dashboard experience",
    options=["home", "soc"],
    format_func=lambda m: "🏠 Home Protection (Simple, Plain-English)" if m == "home" else "🛡️ SOC Analyst (Full ML, Flows & Metrics)",
    index=0 if settings.ui_mode == "home" else 1,
    horizontal=True,
    key="set_ui_mode",
)

profile_desc = {
    "home": "Home — Quietest (25 MB/s volume threshold, ignores LAN SMB/RDP, requires ≥80% ML confidence)",
    "balanced": "Balanced — Moderate (10 MB/s volume threshold, ignores LAN SMB/RDP, requires ≥70% ML confidence)",
    "strict": "Strict / Lab — Original CIC-IDS2017 thresholds (1 MB/s volume threshold, all ports, ≥50% ML confidence)",
}

prof_choice = st.selectbox(
    "Detection Sensitivity Profile",
    options=list(VALID_PROFILES),
    format_func=lambda p: profile_desc.get(p, p),
    index=list(VALID_PROFILES).index(settings.profile),
    key="set_profile",
)

with st.expander("Preview Active Profile Thresholds", expanded=False):
    st.json(PROFILE_THRESHOLDS[prof_choice])

# ---------------------------------------------------------------------------
# 2. Live Engine & Retention Settings
# ---------------------------------------------------------------------------
st.subheader("2. Live Monitoring & Storage")
c1, c2 = st.columns(2)
with c1:
    active_ml_interval = st.number_input(
        "Active-flow ML check interval (seconds)",
        min_value=2.0,
        max_value=300.0,
        value=float(settings.active_flow_ml_interval),
        step=1.0,
    )
    incident_win = st.number_input(
        "Incident grouping window (seconds)",
        min_value=0.0,
        max_value=3600.0,
        value=float(settings.incident_window_seconds),
        step=5.0,
    )
with c2:
    retention_days = st.number_input(
        "Alert retention (days)",
        min_value=1,
        max_value=3650,
        value=int(settings.retention_days),
        step=1,
    )
    max_db_rows = st.number_input(
        "Max stored alert rows",
        min_value=500,
        max_value=1_000_000,
        value=int(settings.max_db_rows),
        step=1000,
    )

t1, t2, t3 = st.columns(3)
threat_intel_enabled = t1.checkbox("Enable Threat-Intel Blocklist", value=bool(settings.threat_intel_enabled))
notifications_enabled = t2.checkbox("Desktop High-Risk Notifications", value=bool(settings.notifications_enabled))
minimize_to_tray = t3.checkbox("Minimize Desktop App to System Tray", value=bool(settings.minimize_to_tray))

# ---------------------------------------------------------------------------
# 3. Allowlists (Trusted IPs / Apps)
# ---------------------------------------------------------------------------
st.subheader("3. Trusted Allowlists")
al1, al2 = st.columns(2)
with al1:
    allow_ips_text = st.text_area(
        "Trusted IPs / CIDR networks (one per line)",
        value="\n".join(settings.allowlist_ips),
        height=120,
        help="Example: 192.168.1.1 or 10.0.0.0/8",
    )
with al2:
    allow_procs_text = st.text_area(
        "Trusted App / Process names (one per line)",
        value="\n".join(settings.allowlist_processes),
        height=120,
        help="Example: steam.exe or onedrive.exe",
    )

if st.button("💾 Save Settings", type="primary", key="btn_save_settings"):
    settings.ui_mode = ui_choice
    settings.profile = prof_choice
    settings.active_flow_ml_interval = float(active_ml_interval)
    settings.incident_window_seconds = float(incident_win)
    settings.retention_days = int(retention_days)
    settings.max_db_rows = int(max_db_rows)
    settings.threat_intel_enabled = bool(threat_intel_enabled)
    settings.notifications_enabled = bool(notifications_enabled)
    settings.minimize_to_tray = bool(minimize_to_tray)
    settings.allowlist_ips = [x.strip() for x in allow_ips_text.splitlines() if x.strip()]
    settings.allowlist_processes = [x.strip() for x in allow_procs_text.splitlines() if x.strip()]

    saved_path = save_settings(settings)
    st.session_state["ui_mode_override"] = ui_choice
    st.success(f"Settings saved to `{saved_path}`.")
    st.rerun()

st.divider()

# ---------------------------------------------------------------------------
# 4. Threat Intelligence Feeds
# ---------------------------------------------------------------------------
st.subheader("4. Threat Intelligence Blocklist")
ti = ThreatIntelEngine()
st.caption(f"Blocklist file: `{ti.blocklist_path}` — **{ti.indicator_count:,}** active indicators loaded.")

ti_c1, ti_c2 = st.columns([3, 2])
with ti_c1:
    new_indicator = st.text_input("Add custom malicious IP, CIDR, or domain", placeholder="e.g. 203.0.113.55 or bad-host.example")
    if st.button("➕ Add Blocklist Indicator", key="btn_add_ti"):
        if new_indicator.strip():
            ti.add_indicator(new_indicator.strip(), category="User Custom Blocklist")
            st.success(f"Added `{new_indicator.strip()}` to threat-intel blocklist.")
            st.rerun()
with ti_c2:
    st.write("")
    st.write("")
    if st.button("🔄 Update Public Threat Feeds", key="btn_update_ti"):
        with st.spinner("Downloading Feodo Tracker & Spamhaus DROP lists..."):
            ok, msg = ti.update_from_feeds()
        if ok:
            st.success(msg)
            st.rerun()
        else:
            st.warning(msg)

st.divider()

# ---------------------------------------------------------------------------
# 5. Windows Firewall Blocked IPs
# ---------------------------------------------------------------------------
st.subheader("5. Windows Firewall Blocked IPs")
blocked = list_blocked_ips()
if not blocked:
    st.caption("No IPs are currently blocked by AEGIS NIDS.")
else:
    for idx, rec in enumerate(blocked):
        ip_val = rec.get("ip", "")
        bc1, bc2, bc3 = st.columns([2, 6, 2])
        bc1.markdown(f"`{ip_val}`")
        bc2.caption(f"{rec.get('reason', '')} ({rec.get('blocked_at', '')})")
        if bc3.button("Unblock", key=f"set_unblk_{idx}_{ip_val}"):
            ok, msg = unblock_ip(ip_val)
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)
