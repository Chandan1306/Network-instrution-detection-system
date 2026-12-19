# live_monitoring.py - Live NIDS monitoring Streamlit page.
#
# Reads from the SQLite database written by python -m src.live.monitor.
# Never starts a packet capture process.
#
# DB path resolution:
#   1. Environment variable NIDS_LIVE_DB
#   2. Default: <project_root>/reports_friday/live_detections.db

import os
import signal
import subprocess
import sys
import time
import sqlite3
from datetime import datetime, timedelta, timezone

_IST = timezone(timedelta(hours=5, minutes=30))


def _format_ist(ts_str):
    if not ts_str:
        return str(ts_str) if ts_str is not None else "\u2014"
    try:
        dt = datetime.fromisoformat(str(ts_str))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(_IST).strftime("%Y-%m-%d %H:%M:%S IST (UTC+05:30)")
    except Exception:
        return str(ts_str)


def _mark_stopped_in_db():
    try:
        from src.live.event_store import resolve_db_path
        db = resolve_db_path()
        if not os.path.exists(db):
            return
        now = datetime.now(timezone.utc).isoformat()
        import sqlite3 as _sq
        con = _sq.connect(db, timeout=3)
        try:
            con.execute(
                "UPDATE capture_status SET is_running=0, last_updated=? WHERE id=1",
                (now,)
            )
            con.commit()
        finally:
            con.close()
    except Exception:
        pass

import pandas as pd
import plotly.graph_objects as go
import streamlit as st
from src.dashboard.theme import inject_soc_css, style_plotly_fig, compute_threat_score, build_threat_gauge, generate_soc_report_html, render_soc_banner, render_animated_table


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------
REFRESH_INTERVAL_S = 5    # auto-refresh interval while monitor is running
HISTORY_LIMIT = 100       # most-recent events to display

# Map severity to a hex colour for the Severity column
_SEV_COLOURS = {
    "high":   "background-color:#cc0000;color:#ffffff",
    "medium": "background-color:#cc6600;color:#ffffff",
    "low":    "background-color:#997700;color:#ffffff",
}

# Preferred display order and short labels for the severity bar chart
_SEV_ORDER = ["High", "Medium", "Low"]

# ---------------------------------------------------------------------------
# Reader setup
# ---------------------------------------------------------------------------
_db_path = os.environ.get("NIDS_LIVE_DB") or None

try:
    from src.live.event_reader import Live_Event_Reader
    _reader = Live_Event_Reader(db_path=_db_path)
    _reader_ok = True
except Exception as _e:
    _reader_ok = False
    _reader_error = str(_e)

# ---------------------------------------------------------------------------
# Styling helper (pandas >= 2.1 uses Styler.map, not applymap)
# ---------------------------------------------------------------------------

def _apply_severity_style(df: pd.DataFrame):
    """
    Return a Styler with the Severity column colour-coded.
    Uses Styler.map (pandas >= 2.1) with a fallback to applymap for older versions.
    """
    def _colour(val: str) -> str:
        return _SEV_COLOURS.get(str(val).lower(), "")

    styler = df.style
    if "Severity" in df.columns:
        try:
            styler = styler.map(_colour, subset=["Severity"])
        except AttributeError:
            # pandas < 2.1 fallback
            styler = styler.applymap(_colour, subset=["Severity"])  # type: ignore[attr-defined]
    return styler

# ---------------------------------------------------------------------------
# Control bar — project root and path constants
# ---------------------------------------------------------------------------
import ctypes
import importlib.util

_THIS_FILE    = os.path.abspath(__file__)
_PAGES_DIR    = os.path.dirname(_THIS_FILE)
_DASH_DIR     = os.path.dirname(_PAGES_DIR)
_SRC_DIR      = os.path.dirname(_DASH_DIR)
_PROJECT_ROOT = os.path.dirname(_SRC_DIR)
_PID_FILE     = os.path.join(_PROJECT_ROOT, "reports_friday", "live_capture.pid")

_MODE_DEMO     = "Demo (10 s)"
_MODE_STANDARD = "Standard (120 s)"
_MODE_PARAMS   = {
    _MODE_DEMO:     {"timeout": "10",  "ml_min_packets": "2"},
    _MODE_STANDARD: {"timeout": "120", "ml_min_packets": "5"},
}

# ---------------------------------------------------------------------------
# Control bar — helper functions
# ---------------------------------------------------------------------------

from src.live.capture_control import (
    MODE_DEMO as _MODE_DEMO,
    MODE_STANDARD as _MODE_STANDARD,
    MODE_PARAMS as _MODE_PARAMS,
    build_interface_options as _build_interface_options,
    capture_is_running as _capture_is_running_impl,
    delete_pid_file as _delete_pid_file_impl,
    is_admin as _is_admin,
    mark_stopped_in_db as _mark_stopped_in_db,
    read_pid as _read_pid_impl,
    start_capture as _start_capture_impl,
    stop_capture as _stop_capture_impl,
    wifi_default_index as _wifi_default_index,
    write_pid as _write_pid_impl,
)

def _read_pid() -> "int | None":
    return _read_pid_impl(_PID_FILE)


def _write_pid(pid: int) -> None:
    _write_pid_impl(pid, pid_file=_PID_FILE)


def _delete_pid_file() -> None:
    _delete_pid_file_impl(_PID_FILE)


def _capture_is_running() -> bool:
    return _capture_is_running_impl(_PID_FILE)


def _start_capture(sniff_id: "str | None", mode: str) -> None:
    _start_capture_impl(
        sniff_id, mode, pid_file=_PID_FILE, project_root=_PROJECT_ROOT, sys_module=sys
    )


def _stop_capture() -> None:
    _stop_capture_impl(pid_file=_PID_FILE, mark_stopped_fn=_mark_stopped_in_db)


_REAL_STREAMLIT = isinstance(getattr(st, "__version__", None), str)


def _cached_interface_options(_fn_id: int):
    return _build_interface_options()


if _REAL_STREAMLIT and hasattr(st, "cache_data"):
    _cached_interface_options = st.cache_data(ttl=30, show_spinner=False)(
        _cached_interface_options
    )


def _render_control_bar() -> None:
    """
    Render the in-app live capture control bar at the top of the page.

    Shows:
    - Admin privilege warning (Windows only, if not admin)
    - Network interface selector (populated from list_interfaces())
    - Capture mode radio (Demo / Standard)
    - Start Live Capture button (disabled when capture is running)
    - Stop Live Capture button (disabled when capture is not running)
    """
    with st.expander("▶ Live Capture Controls", expanded=True):
        # Admin warning
        if not _is_admin():
            st.warning(
                "⚠️ Not running as Administrator. "
                "Live packet capture requires Administrator privileges and Npcap "
                "(https://npcap.com). "
                "Offline and simulation pages work normally without Administrator."
            )

        # Interface selector
        display_names, sniff_ids = _cached_interface_options(id(_build_interface_options))
        default_idx = _wifi_default_index(display_names)
        selected_name = st.selectbox(
            "Network interface",
            options=display_names,
            index=default_idx,
            key="cb_interface",
        )
        # Map selected display name back to sniff_id
        try:
            selected_idx = display_names.index(selected_name)
            selected_sniff_id = sniff_ids[selected_idx]  # None == Auto-detect
        except (ValueError, IndexError):
            selected_sniff_id = None

        # Mode radio
        mode = st.radio(
            "Capture mode",
            options=[_MODE_DEMO, _MODE_STANDARD],
            index=0,
            horizontal=True,
            key="cb_mode",
        )

        # Button states
        is_running = _capture_is_running()
        c1, c2, c3 = st.columns([2, 2, 6])

        with c1:
            start_disabled = is_running
            if st.button("▶ Start Live Capture", disabled=start_disabled, key="cb_start"):
                if not _is_admin():
                    st.error(
                        "Cannot start live capture: not running as Administrator. "
                        "Re-launch via Start_NIDS_App.bat or run as Administrator."
                    )
                else:
                    _start_capture(selected_sniff_id, mode)
                    st.success("Live capture started.")
                    st.rerun()

        with c2:
            stop_disabled = not is_running
            if st.button("⏹ Stop Live Capture", disabled=stop_disabled, key="cb_stop"):
                _stop_capture()
                st.info("Live capture stopped.")
                st.rerun()

        # Status indicator
        with c3:
            if is_running:
                st.success("🟢 Capture running")
            else:
                st.info("⚪ Capture stopped")

        # Reset Alert History
        st.divider()
        _rc1, _rc2 = st.columns([2, 8])
        with _rc1:
            if st.button("🗑️ Reset Alert History", key="cb_reset"):
                try:
                    from src.live.event_store import resolve_db_path as _rdb
                    _hdb = _rdb()
                    if os.path.exists(_hdb):
                        import sqlite3 as _sq
                        _hcon = _sq.connect(_hdb, timeout=3)
                        try:
                            _hcon.execute("DELETE FROM detections")
                            _hcon.commit()
                        finally:
                            _hcon.close()
                    st.success("✔ Alert history cleared. Gauge and counts reset to 0.")
                    st.rerun()
                except Exception as _re:
                    st.error(f"Reset failed: {_re}")
        with _rc2:
            st.caption("⚠️ Deletes all detection rows (not reversible). Capture status is preserved.")

# ---------------------------------------------------------------------------
# Page
# ---------------------------------------------------------------------------

st.title("🔴 Live NIDS Monitoring")
inject_soc_css()


# ---------------------------------------------------------------------------
# In-app capture control bar
# ---------------------------------------------------------------------------
_render_control_bar()

st.divider()

if not _reader_ok:
    st.error(f"Cannot load live monitoring module: {_reader_error}")
    st.stop()

if not _reader.db_exists():
    st.info(
        "No live monitor database found.  "
        "Start the monitor with:\n\n"
        "`\npython -m src.live.monitor --ml\n`"
    )
    st.stop()

def _render_live_telemetry(_auto_poll: bool = False) -> None:
    # ---------------------------------------------------------------------------
    # Capture status
    # ---------------------------------------------------------------------------
    status = _reader.get_capture_status()

    if status is None:
        st.warning("Database exists but capture status is not yet written.")
        return

    running = bool(status.get("is_running")) and not status.get("is_stale", False)
    stale   = status.get("is_stale", False)

    if _auto_poll and not (running or _capture_is_running()):
        try:
            st.rerun(scope="app")
        except TypeError:
            st.rerun()

    render_soc_banner(engine_active=running or _capture_is_running())

    col_banner, col_btn = st.columns([4, 1])
    with col_banner:
        if running:
            st.success("Monitor: **RUNNING**")
        elif _capture_is_running() and not running:
            # PID file exists (process launched) but SQLite not yet updated ?
            # the child is still importing scikit-learn / loading .joblib models.
            st.info(
                "⏳ Monitor: **STARTING** — loading ML models & initialising Npcap capture..."
            )
        elif stale:
            st.warning(
                f"Monitor: **STALE** — last update: {_format_ist(status.get('last_updated', '?'))}.  "
                "The monitor may have crashed."
            )
        else:
            st.info(f"Monitor: **STOPPED** — {_format_ist(status.get('last_updated', '?'))}")
    with col_btn:
        st.write("")   # spacer so button aligns vertically
        if st.button("⟳ Refresh"):
            st.rerun()

    st.divider()

    # ---------------------------------------------------------------------------
    # Capture metrics — 5 columns with explicit, non-clipping labels
    # ---------------------------------------------------------------------------
    m1, m2, m3, m4, m5 = st.columns(5)

    # Resolve raw NPF path to a human-readable adapter name (via cached list)
    _raw_iface = status.get("interface") or ""
    _friendly_iface = _raw_iface
    if _raw_iface.startswith(r"\Device\NPF_"):
        try:
            _disp_names, _sniff_ids = _cached_interface_options(id(_build_interface_options))
            for _dn, _sid in zip(_disp_names, _sniff_ids):
                if _sid == _raw_iface:
                    _friendly_iface = _dn.split("[", 1)[1].rstrip("]") if "[" in _dn else _dn
                    break
        except Exception:
            pass
    elif _raw_iface.startswith("\\Device\\NPF_"):
        # already-escaped form
        _friendly_iface = _raw_iface.split("{")[1].rstrip("}") if "{" in _raw_iface else _raw_iface
    _friendly_iface = _friendly_iface or "—"

    m1.metric("Interface", _friendly_iface)
    m2.metric("Packets",      f"{status.get('total_packets', 0):,}")
    m3.metric("Bytes",        f"{status.get('total_bytes', 0):,}")
    m4.metric("Active flows", f"{status.get('active_flows', 0):,}")

    started = status.get("started_at", "")
    elapsed_str = "—"
    if started:
        try:
            start_dt = datetime.fromisoformat(started)
            if running:
                # Monitor is live: show time since session start (increases each refresh)
                ref_dt = datetime.now(timezone.utc)
            else:
                # Monitor is stopped: show the frozen duration of the completed session
                last_upd = status.get("last_updated", "")
                ref_dt = datetime.fromisoformat(last_upd) if last_upd else datetime.now(timezone.utc)
            elapsed_s = int((ref_dt - start_dt).total_seconds())
            h, rem = divmod(elapsed_s, 3600)
            mi, s = divmod(rem, 60)
            elapsed_str = f"{h:02d}:{mi:02d}:{s:02d}"
        except Exception:
            pass
    m5.metric("Elapsed", elapsed_str)

    st.divider()

    # ---------------------------------------------------------------------------
    # Severity distribution
    # ---------------------------------------------------------------------------
    severity_counts = _reader.get_severity_counts()
    total_detections = _reader.get_total_detection_count()

    st.subheader("Detection summary")

    # ?? Threat Posture Gauge + KPI row ??????????????????????????????????????????
    # Gauge uses recent window (last 100 events) for session-aware posture
    _recent_sev = _reader.get_recent_severity_counts(limit=HISTORY_LIMIT)
    _score, _level = compute_threat_score(_recent_sev, total_detections)
    _gauge_col, _kpi_col = st.columns([1, 2])
    with _gauge_col:
        _gauge_fig = build_threat_gauge(_score, _level)
        if _gauge_fig is not None:
            st.plotly_chart(_gauge_fig, use_container_width=True, config={"displayModeBar": False})

    with _kpi_col:
        sm1, sm2, sm3, sm4 = st.columns(4)
        sm1.metric("🔴 High",   severity_counts.get("high",   0))
        sm2.metric("🟠 Medium", severity_counts.get("medium", 0))
        sm3.metric("🟡 Low",    severity_counts.get("low",    0))
        sm4.metric("Total",     total_detections)

        # Engine split KPIs ? full-DB counts so they match the Total number
        _src_counts = _reader.get_source_counts()
        _rule_count = _src_counts.get("rule", 0)
        _ml_count   = sum(v for k, v in _src_counts.items() if k not in ("rule", "ml_sim"))
        _sim_count  = _src_counts.get("ml_sim", 0)
        ec1, ec2, ec3 = st.columns(3)
        ec1.metric("Rule Engine",     _rule_count)
        ec2.metric("ML Engine",       _ml_count)
        ec3.metric("Simulated",       _sim_count)

    # ?? Plotly severity breakdown chart ?????????????????????????????????????????
    if severity_counts:
        _sev_fig_rows = []
        for _lbl in _SEV_ORDER:
            _k = _lbl.lower()
            if _k in severity_counts:
                _sev_fig_rows.append({"Severity": _lbl, "Detections": severity_counts[_k]})
        if _sev_fig_rows:
            _sev_colors = {"High": "#FF4D6D", "Medium": "#FFB703", "Low": "#00F5D4"}
            _sev_fig = go.Figure(go.Bar(
                y=[r["Severity"]  for r in _sev_fig_rows],
                x=[r["Detections"] for r in _sev_fig_rows],
                orientation="h",
                marker_color=[_sev_colors.get(r["Severity"], "#00F5D4") for r in _sev_fig_rows],
                hovertemplate="%{y}: %{x}<extra></extra>",
            ))
            _sev_fig.update_layout(title_text="Severity Distribution", height=160)
            style_plotly_fig(_sev_fig)
            st.plotly_chart(_sev_fig, use_container_width=True, config={"displayModeBar": False})
    else:
        st.info("No detections yet. Start live capture or run Attack Simulation.")

    # ?? Top Attack Labels breakdown + shared recent query (single SQLite roundtrip)
    _det_rows = _reader.get_recent_detections(limit=HISTORY_LIMIT)
    if _det_rows:
        import collections as _coll
        _label_counts = _coll.Counter(r.get("label", "unknown") for r in _det_rows)
        _top_labels   = _label_counts.most_common(10)
        _lbl_fig = go.Figure(go.Bar(
            y=[l for l, _ in _top_labels],
            x=[c for _, c in _top_labels],
            orientation="h",
            marker_color="#00F5D4",
            hovertemplate="%{y}: %{x}<extra></extra>",
        ))
        _lbl_fig.update_layout(title_text=f"Top Attack Labels (last {HISTORY_LIMIT} events)", height=max(160, len(_top_labels)*32))
        style_plotly_fig(_lbl_fig)
        st.plotly_chart(_lbl_fig, use_container_width=True, config={"displayModeBar": False})

    st.divider()

    # ---------------------------------------------------------------------------
    # Recent detections table
    # ---------------------------------------------------------------------------
    st.subheader(f"Recent detections (last {HISTORY_LIMIT})")

    rows = _det_rows

    if not rows:
        st.info("No detections recorded yet.")
    else:
        _col_map = {
            "detected_at":  "Detected at",
            "source":       "Source",
            "model_name":   "Model",
            "label":        "Label",
            "severity":     "Severity",
            "confidence":   "Conf",
            "hit_count":    "Hits",
            "process_name": "App",
            "remote_host":  "Remote Host",
            "source_ip":    "Src IP",
            "dest_ip":      "Dst IP",
            "dest_port":    "Dst Port",
            "total_pkts":   "Packets",
        }
        df = pd.DataFrame(rows)
        # Convert UTC detected_at timestamps to IST for display
        if "detected_at" in df.columns:
            df["detected_at"] = df["detected_at"].apply(_format_ist)
        if "confidence" in df.columns:
            df["confidence"] = df["confidence"].apply(
                lambda v: f"{float(v)*100:.0f}%" if pd.notna(v) else "—"
            )
        # Keep only columns that exist in the data, in display order
        keep = [c for c in _col_map if c in df.columns]
        df = df[keep].rename(columns=_col_map)

        if not df.empty:
            _total_pkts = int(pd.to_numeric(df["Packets"], errors="coerce").fillna(0).sum()) if "Packets" in df.columns else 0
            _ncols = len(df.columns)
            if _ncols >= 2 and "Packets" in df.columns:
                _footer = [(f"Total ({len(df)} shown)", _ncols - 1), (f"{_total_pkts:,}", 1, True)]
            else:
                _footer = [(f"Showing {len(df)} recent detection(s)", _ncols)]
            render_animated_table(
                df,
                caption=f"Recent detections captured on monitor (up to {HISTORY_LIMIT}).",
                footer_cells=_footer,
                right_align_cols={"Conf", "Hits", "Dst Port", "Packets"},
                max_rows=HISTORY_LIMIT,
            )
        else:
            st.info("No detections recorded yet.")

    # ---------------------------------------------------------------------------
    # SOC Incident Report download
    # ---------------------------------------------------------------------------
    _gen_ts = datetime.now(_IST).strftime("%Y-%m-%d %H:%M:%S IST (UTC+05:30)")
    _report_html = generate_soc_report_html(
        status=status,
        severity_counts=severity_counts,
        rows=[{k: (str(v) if not isinstance(v, str) else v) for k, v in r.items()} for r in _det_rows[:100]],
        generated_at_ist=_gen_ts,
    )
    _report_save_path = os.path.join(_PROJECT_ROOT, "reports_friday", "soc_incident_report.html")
    _report_saved_ok = os.path.exists(_report_save_path)
    if st.session_state.get("_last_report_det_count") != total_detections:
        try:
            os.makedirs(os.path.dirname(_report_save_path), exist_ok=True)
            with open(_report_save_path, "w", encoding="utf-8") as _rpf:
                _rpf.write(_report_html)
            st.session_state["_last_report_det_count"] = total_detections
            _report_saved_ok = True
        except Exception:
            _report_saved_ok = False

    _dl_col, _info_col = st.columns([3, 7])
    with _dl_col:
        st.download_button(
            label="🔥 Download SOC Incident Report (.html)",
            data=_report_html,
            file_name=f"NIDS_SOC_Report_{datetime.now(_IST).strftime('%Y%m%d_%H%M%S')}.html",
            mime="text/html",
            help="Self-contained dark HTML report with IST timestamps, capture stats, and recent detections.",
        )
    with _info_col:
        if _report_saved_ok:
            st.caption(f"💾 Also saved to: `{_report_save_path}`")


# ---------------------------------------------------------------------------
# Non-blocking telemetry fragment (auto-polls in-place every REFRESH_INTERVAL_S
# only while live capture is starting or running — no time.sleep / full rerun).
# ---------------------------------------------------------------------------
_live_active = _capture_is_running()
if not _live_active:
    try:
        _st0 = _reader.get_capture_status()
        _live_active = bool(_st0 and _st0.get("is_running") and not _st0.get("is_stale", False))
    except Exception:
        _live_active = False

if _REAL_STREAMLIT and hasattr(st, "fragment") and _live_active:
    @st.fragment(run_every=REFRESH_INTERVAL_S)
    def _live_telemetry_fragment() -> None:
        _render_live_telemetry(_auto_poll=True)

    _live_telemetry_fragment()
else:
    _render_live_telemetry(_auto_poll=False)
