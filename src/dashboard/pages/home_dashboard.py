"""home_dashboard.py - Everyday Home Protection view for non-technical users.

Provides:
  - Simple Protected / Attention Needed / Action Recommended health banner
  - One-click Start/Stop live protection (or Non-Admin App Connection Watch fallback)
  - Plain-English alert cards with one-click Block IP (Windows Firewall) & Trust IP
  - Blocked IPs management & quick unblock
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.dashboard.theme import compute_threat_score, inject_soc_css, render_animated_table
from src.live.capture_control import (
    MODE_DEMO as _MODE_DEMO,
    build_interface_options as _build_interface_options,
    capture_is_running as _capture_is_running,
    is_admin as _is_admin,
    start_capture as _start_capture,
    stop_capture as _stop_capture,
    wifi_default_index as _wifi_default_index,
)
from src.live.connection_monitor import scan_active_connections
from src.live.event_reader import Live_Event_Reader
from src.live.event_store import Live_Event_Store
from src.live.explainer import explain_detection
from src.live.firewall import block_ip, list_blocked_ips, unblock_ip
from src.settings import (
    add_allowlist_ip,
    is_private_or_local_ip,
    load_settings,
)

_REAL_STREAMLIT = isinstance(getattr(st, "__version__", None), str)


def _cache_data_if_real(**cache_kwargs):
    def _decorator(fn):
        return st.cache_data(**cache_kwargs)(fn) if _REAL_STREAMLIT else fn

    return _decorator


def _cache_resource_if_real(fn):
    return st.cache_resource(fn) if _REAL_STREAMLIT else fn


@_cache_data_if_real(ttl=30, show_spinner=False)
def _cached_interface_options(_fn_id: int):
    return _build_interface_options()


@_cache_resource_if_real
def _get_connection_resolvers():
    from src.live.enrichment import HostResolver, ProcessResolver
    from src.live.threat_intel import ThreatIntelEngine

    return ThreatIntelEngine(), ProcessResolver(), HostResolver()

inject_soc_css()
st.title("🏠 Home Network Protection")

settings = load_settings()
reader = Live_Event_Reader()
admin_ok = _is_admin()
capture_running = _capture_is_running() or reader.is_monitor_running()

# ---------------------------------------------------------------------------
# 1. Health Posture Banner
# ---------------------------------------------------------------------------
recent_sev = reader.get_recent_severity_counts(limit=50)
total_det = reader.get_total_detection_count()
score, level = compute_threat_score(recent_sev, total_det)

if level == "CRITICAL":
    st.error(
        f"🔴 **Action Recommended** — High-risk network alerts detected (Posture Score: {score}/100). "
        "Review the alert cards below."
    )
elif level == "ELEVATED":
    st.warning(
        f"🟠 **Attention Needed** — Some unusual traffic activity noticed (Posture Score: {score}/100)."
    )
else:
    st.success(
        f"🟢 **Protected** — Your network looks healthy (Posture Score: {score}/100)."
    )

# ---------------------------------------------------------------------------
# 2. Protection Controls (Full Npcap Mode OR Non-Admin Connection Watch)
# ---------------------------------------------------------------------------
col_ctrl1, col_ctrl2, col_ctrl3 = st.columns([2, 3, 2])
with col_ctrl1:
    st.metric("Protection Profile", settings.profile.title())
with col_ctrl2:
    st.metric("Mode", "Deep Packet" if admin_ok else "App Watch")
with col_ctrl3:
    status_label = "🟢 Active" if capture_running else "⚪ Standby"
    st.metric("Live Sensor", status_label)

if admin_ok:
    display_names, sniff_ids = _cached_interface_options(id(_build_interface_options))
    default_idx = _wifi_default_index(display_names)
    selected_name = st.selectbox(
        "Network Adapter",
        options=display_names,
        index=default_idx,
        key="home_iface_select",
    )
    sel_idx = display_names.index(selected_name) if selected_name in display_names else 0
    sel_sniff_id = sniff_ids[sel_idx]

    b1, b2, _ = st.columns([2, 2, 6])
    with b1:
        if st.button("▶ Turn On Live Protection", disabled=capture_running, key="home_start"):
            _start_capture(sel_sniff_id, _MODE_DEMO)
            st.success("Live protection started.")
            st.rerun()
    with b2:
        if st.button("⏹ Turn Off Protection", disabled=not capture_running, key="home_stop"):
            _stop_capture()
            st.info("Live protection stopped.")
            st.rerun()
else:
    st.info(
        "Running in **Standard User Mode** (no Administrator privileges). "
        "You can scan all running apps and external connections right now without Npcap or Admin rights, "
        "or launch `Start_NIDS_App.bat` for full packet-level protection."
    )

# Always allow instant App Connection Watch scan (works Admin or Non-Admin)
if st.button("🔍 Check Active Apps & Connections Now", key="home_conn_scan"):
    with st.spinner("Scanning active OS network connections..."):
        _ti, _pr, _hr = _get_connection_resolvers()
        conns, conn_events = scan_active_connections(
            threat_intel=_ti,
            proc_resolver=_pr,
            host_resolver=_hr,
            settings=settings,
        )
        st.session_state["home_last_conns"] = conns
        if conn_events:
            store = Live_Event_Store(
                aggregate_incidents=True,
                incident_window_seconds=settings.incident_window_seconds,
            )
            store.initialize()
            store.write_events(conn_events)
            st.warning(f"Found {len(conn_events)} suspicious connection(s). See alerts below.")
        else:
            st.success(f"Scanned {len(conns)} active connection(s) — no suspicious endpoints found.")

conns_cached = st.session_state.get("home_last_conns")
if conns_cached:
    with st.expander(f"🌐 Active App Connections ({len(conns_cached)})", expanded=False):
        _conn_df = pd.DataFrame(conns_cached)
        _flagged = sum(1 for c in conns_cached if c.get("Risk") not in ("Normal", "Trusted"))
        _ncols = len(_conn_df.columns)
        _footer = (
            [(f"Active connections: {len(_conn_df)}", max(1, _ncols - 1)), (f"Flagged: {_flagged}", 1, True)]
            if _ncols >= 2 else [(f"Active connections: {len(_conn_df)}", 1)]
        )
        render_animated_table(
            _conn_df,
            caption="Live OS sockets mapped to running applications and Threat-Intel reputation.",
            footer_cells=_footer,
            right_align_cols={"PID", "Port"},
            max_rows=100,
        )

st.divider()

# ---------------------------------------------------------------------------
# 3. Plain-English Alert Cards with 1-Click Block & Allowlist
# ---------------------------------------------------------------------------
st.subheader("Recent Security Alerts (Plain English)")
rows = reader.get_recent_detections(limit=15)

if not rows:
    st.info("No security alerts recorded right now. You are all clear!")
else:
    sev_icon = {"high": "🔴", "medium": "🟠", "low": "🟡"}
    for idx, row in enumerate(rows):
        exp = explain_detection(row)
        sev = str(row.get("severity", "low")).lower()
        icon = sev_icon.get(sev, "⚪")
        row_id = row.get("id", idx)

        # Pick the external IP candidate to block/trust
        src_ip = str(row.get("source_ip") or "")
        dst_ip = str(row.get("dest_ip") or "")
        action_ip = dst_ip if (dst_ip and not is_private_or_local_ip(dst_ip)) else src_ip

        with st.container(border=True):
            c_head, c_conf = st.columns([4, 1])
            c_head.markdown(f"### {icon} {exp.title}")
            c_conf.caption(f"`{sev.upper()}` · {exp.confidence_text}")

            st.markdown(f"**What happened:** {exp.what_happened}")
            st.markdown(f"**Why it matters:** {exp.why_it_matters}")
            st.markdown(f"**What to do:** {exp.what_to_do}")

            if action_ip:
                ac1, ac2, _ = st.columns([2, 2, 6])
                if ac1.button(f"🛡️ Block {action_ip}", key=f"blk_{row_id}_{idx}"):
                    ok, msg = block_ip(action_ip, reason=exp.title)
                    if ok:
                        st.success(msg)
                    else:
                        st.error(msg)
                if ac2.button(f"✅ Trust {action_ip}", key=f"trust_{row_id}_{idx}"):
                    try:
                        add_allowlist_ip(action_ip)
                        st.success(f"Added {action_ip} to your trusted allowlist.")
                    except ValueError as err:
                        st.error(str(err))

st.divider()

# ---------------------------------------------------------------------------
# 4. Blocked IPs Manager
# ---------------------------------------------------------------------------
blocked = list_blocked_ips()
st.subheader(f"🛡️ Blocked IPs ({len(blocked)})")
if not blocked:
    st.caption("No IPs are currently blocked by AEGIS NIDS.")
else:
    for b_idx, rec in enumerate(blocked):
        ip_val = rec.get("ip", "")
        bc1, bc2, bc3 = st.columns([2, 6, 2])
        bc1.markdown(f"`{ip_val}`")
        bc2.caption(f"{rec.get('reason', '')} — blocked at {rec.get('blocked_at', '')}")
        if bc3.button("Unblock", key=f"home_unblk_{b_idx}_{ip_val}"):
            ok, msg = unblock_ip(ip_val)
            if ok:
                st.success(msg)
                st.rerun()
            else:
                st.error(msg)
