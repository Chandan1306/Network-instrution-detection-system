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
from src.dashboard.theme import inject_soc_css, style_plotly_fig, compute_threat_score, build_threat_gauge, generate_soc_report_html, render_soc_banner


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

def _is_admin() -> bool:
    """Return True if running as Windows Administrator (or non-Windows)."""
    if sys.platform != "win32":
        return True
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _build_interface_options() -> "tuple[list[str], list[str]]":
    """
    Return (display_names, sniff_ids) with 'Auto-detect' at index 0.
    Calls list_interfaces() from src.live.capturer; returns only Auto-detect
    if Scapy is absent or the call fails.
    Deduplicates by sniff_id before building the lists.
    """
    display_names = ["Auto-detect"]
    sniff_ids: list = [None]
    try:
        from src.live.capturer import list_interfaces
        ifaces = list_interfaces()
        seen_sniff = set()
        for iface in ifaces:
            sid = iface.get("sniff_id", "")
            if sid and sid not in seen_sniff:
                seen_sniff.add(sid)
                display_names.append(iface.get("name", sid))
                sniff_ids.append(sid)
    except Exception:
        pass
    return display_names, sniff_ids


def _wifi_default_index(display_names):
    _WIFI_KEYWORDS = ("wi-fi", "wifi", "wireless")
    _VIRT = ("virtual", "direct", "loopback", "pseudo", "debug", "tap", "tun", "vpn")
    def is_virt(n): return any(k in n.lower() for k in _VIRT)
    for i, name in enumerate(display_names[1:], start=1):
        lower = name.lower()
        if any(k in lower for k in _WIFI_KEYWORDS) and not is_virt(name):
            return i
    for i, name in enumerate(display_names[1:], start=1):
        if any(k in name.lower() for k in _WIFI_KEYWORDS):
            return i
    return 0


def _read_pid() -> "int | None":
    """Read integer PID from _PID_FILE; return None on any error."""
    try:
        with open(_PID_FILE, "r") as fh:
            return int(fh.read().strip())
    except Exception:
        return None


def _write_pid(pid: int) -> None:
    """Write integer PID as decimal text to _PID_FILE."""
    os.makedirs(os.path.dirname(_PID_FILE), exist_ok=True)
    with open(_PID_FILE, "w") as fh:
        fh.write(str(pid))


def _delete_pid_file() -> None:
    """Delete _PID_FILE, ignoring FileNotFoundError."""
    try:
        os.remove(_PID_FILE)
    except FileNotFoundError:
        pass


def _capture_is_running() -> bool:
    """
    Return True if _PID_FILE exists and the recorded process is alive.
    Cleans up the PID file if the process is dead.
    """
    pid = _read_pid()
    if pid is None:
        return False
    # Try psutil first
    if importlib.util.find_spec("psutil") is not None:
        try:
            import psutil
            proc = psutil.Process(pid)
            return proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            _delete_pid_file()
            return False
    # Fall back to os.kill(pid, 0)
    try:
        os.kill(pid, 0)
        return True
    except (ProcessLookupError, OSError):
        _delete_pid_file()
        return False


def _start_capture(sniff_id: "str | None", mode: str) -> None:
    """
    Spawn python -m src.live.monitor with --ml, timeout, ml-min-packets, refresh.
    Appends --interface sniff_id only when sniff_id is not None.
    Writes child PID to _PID_FILE.
    """
    params = _MODE_PARAMS.get(mode, _MODE_PARAMS[_MODE_DEMO])
    cmd = [
        sys.executable, "-m", "src.live.monitor",
        "--ml",
        "--timeout",        params["timeout"],
        "--ml-min-packets", params["ml_min_packets"],
        "--refresh",        "2",
    ]
    if sniff_id is not None:
        cmd += ["--interface", sniff_id]
    import os as _os2
    _log_dir = _os2.path.join(_PROJECT_ROOT, "reports_friday")
    _os2.makedirs(_log_dir, exist_ok=True)
    _log_fh = open(_os2.path.join(_log_dir, "live_monitor.log"), "w", encoding="utf-8", errors="replace")
    _pkw = {"cwd": _PROJECT_ROOT, "stdin": subprocess.DEVNULL, "stdout": _log_fh, "stderr": subprocess.STDOUT}
    if sys.platform == "win32":
        _pkw["creationflags"] = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        _pkw["close_fds"] = True
    proc = subprocess.Popen(cmd, **_pkw)
    _write_pid(proc.pid)


def _stop_capture() -> None:
    """
    Read PID from _PID_FILE, send SIGTERM, delete the file.
    Silently ignores errors if the process is already gone.
    """
    pid = _read_pid()
    if pid is None:
        return
    try:
        os.kill(pid, signal.SIGTERM)
    except (ProcessLookupError, OSError):
        pass
    # Give the monitor ~0.5 s to call its own mark_stopped(),
    # then write STOPPED ourselves so the UI never shows STALE.
    import time as _t; _t.sleep(0.5)
    _mark_stopped_in_db()
    _delete_pid_file()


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
        display_names, sniff_ids = _build_interface_options()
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

# ---------------------------------------------------------------------------
# Capture status
# ---------------------------------------------------------------------------
status = _reader.get_capture_status()

if status is None:
    st.warning("Database exists but capture status is not yet written.")
    st.stop()

running = bool(status.get("is_running")) and not status.get("is_stale", False)
stale   = status.get("is_stale", False)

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

# Resolve raw NPF path to a human-readable adapter name
_raw_iface = status.get("interface") or ""
_friendly_iface = _raw_iface
if _raw_iface.startswith(r"\Device\NPF_"):
    try:
        from src.live.capturer import list_interfaces as _li
        for _if in _li():
            if _if.get("sniff_id", "") == _raw_iface:
                _friendly_iface = _if.get("name", _raw_iface)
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

# ?? Top Attack Labels breakdown ??????????????????????????????????????????????
_all_rows = _reader.get_recent_detections(limit=HISTORY_LIMIT)
if _all_rows:
    import collections as _coll
    _label_counts = _coll.Counter(r.get("label", "unknown") for r in _all_rows)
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

rows = _reader.get_recent_detections(limit=HISTORY_LIMIT)

if not rows:
    st.info("No detections recorded yet.")
else:
    _col_map = {
        "detected_at": "Detected at",
        "source":      "Source",
        "model_name":  "Model",
        "label":       "Label",
        "severity":    "Severity",
        "source_ip":   "Src IP",
        "dest_ip":     "Dst IP",
        "dest_port":   "Dst Port",
        "total_pkts":  "Packets",
    }
    df = pd.DataFrame(rows)
    # Convert UTC detected_at timestamps to IST for display
    if "detected_at" in df.columns:
        df["detected_at"] = df["detected_at"].apply(_format_ist)
    # Keep only columns that exist in the data, in display order
    keep = [c for c in _col_map if c in df.columns]
    df = df[keep].rename(columns=_col_map)

    if not df.empty:
        st.dataframe(
            _apply_severity_style(df),
            use_container_width=True,
            hide_index=True,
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
    rows=[{k: (str(v) if not isinstance(v, str) else v) for k, v in r.items()} for r in _reader.get_recent_detections(limit=100)],
    generated_at_ist=_gen_ts,
)
_report_save_path = os.path.join(_PROJECT_ROOT, "reports_friday", "soc_incident_report.html")
try:
    os.makedirs(os.path.dirname(_report_save_path), exist_ok=True)
    with open(_report_save_path, "w", encoding="utf-8") as _rpf:
        _rpf.write(_report_html)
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
# Auto-refresh while monitor is running or starting up.
#
# Two conditions that both need periodic polling:
#   - _capture_is_running(): PID file exists (process alive) ? covers the
#     3-5 s startup window before SQLite capture_status.is_running flips to 1.
#   - running: SQLite says the monitor is live (normal running state).
#
# Stop is clean because _stop_capture() deletes the PID file AND sets
# is_running=0 in SQLite, so both conditions become False immediately.
# ---------------------------------------------------------------------------
if running or _capture_is_running():
    time.sleep(REFRESH_INTERVAL_S)
    st.rerun()
