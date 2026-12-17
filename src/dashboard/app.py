"""
Dashboard entry-point for the NIDS pipeline.

Launch with:
    streamlit run src/dashboard/app.py

Architecture (design.md):
  - Three pages wired via st.navigation / st.Page (Streamlit >= 1.31).
  - The sidebar is rendered here (common across all pages) and holds:
      * the data-source radio button (Requirement 6.1)
      * the page navigation widget
  - Data-source selection is stored in st.session_state so that each page
    module can read it without duplicating sidebar logic.

Shared state keys written by app.py:
    st.session_state["data_source"]  : str  — "Use Preprocessed Data" or
                                              "Upload CSV File"
    st.session_state["uploaded_file"]: UploadedFile | None  — set only when
                                       "Upload CSV File" is selected; None
                                       otherwise.

Page modules (implemented separately) read these keys and handle all
data-loading, validation, and display logic themselves.
"""

import os
import streamlit as st
from src.dashboard.theme import inject_soc_css
from src.settings import load_settings, save_settings

# ---------------------------------------------------------------------------
# Page configuration — must be the first Streamlit call in the script
# ---------------------------------------------------------------------------
st.set_page_config(
    page_title="AEGIS NIDS | SOC Command Center",
    page_icon="🛡️",
    layout="wide",
)
inject_soc_css()   # global SOC theme ? injected once, applies to all pages

# ---------------------------------------------------------------------------
# Define the three pages (Requirement 6.1 / design.md navigation table)
# ---------------------------------------------------------------------------
_pages_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "pages")

page_home      = st.Page(
    os.path.join(_pages_dir, "home_dashboard.py"),
    title="Home Protection",
    icon="🏠",
)
page_traffic   = st.Page(
    os.path.join(_pages_dir, "traffic_overview.py"),
    title="Traffic Overview",
    icon="📊",
)
page_model     = st.Page(
    os.path.join(_pages_dir, "model_performance.py"),
    title="Model Performance",
    icon="🤖",
)
page_alerts    = st.Page(
    os.path.join(_pages_dir, "alerts.py"),
    title="Security Alerts",
    icon="🚨",
)
page_live      = st.Page(
    os.path.join(_pages_dir, "live_monitoring.py"),
    title="Live Monitoring",
    icon="🔴",
)
page_sim       = st.Page(
    os.path.join(_pages_dir, "attack_simulation.py"),
    title="Attack Simulation",
    icon="🎯",
)
page_settings  = st.Page(
    os.path.join(_pages_dir, "settings.py"),
    title="Settings",
    icon="⚙️",
)

# ---------------------------------------------------------------------------
# Sidebar — mode switcher & data-source selector (Requirement 6.1)
# Rendered before st.navigation so it is visible on every page.
# ---------------------------------------------------------------------------
_app_settings = load_settings()

with st.sidebar:
    st.caption("🛡️ **AEGIS NIDS // SOC** | Autonomous Hybrid IDS")

    _mode_labels = {"home": "🏠 Home Protection", "soc": "🛡️ SOC Analyst"}
    _default_mode = st.session_state.get("ui_mode_override", _app_settings.ui_mode)
    _selected_mode = st.radio(
        "View Mode",
        options=["home", "soc"],
        format_func=lambda m: _mode_labels[m],
        index=0 if _default_mode == "home" else 1,
        key="ui_mode_radio",
        horizontal=True,
    )
    if _selected_mode != _app_settings.ui_mode:
        _app_settings.ui_mode = _selected_mode
        save_settings(_app_settings)
    st.session_state["ui_mode_override"] = _selected_mode
    st.divider()

    if _selected_mode == "soc":
        data_source: str = st.radio(
            "Data source",
            options=["Use Preprocessed Data", "Upload CSV File"],
            key="data_source",
        )

        if data_source == "Upload CSV File":
            uploaded_file = st.file_uploader(
                "Upload a CSV file",
                type=["csv"],
                key="uploaded_file",
            )
        else:
            st.session_state["uploaded_file"] = None
    else:
        st.session_state.setdefault("data_source", "Use Preprocessed Data")
        st.session_state["uploaded_file"] = None


    # Live capture status pill (read-only PID-file check)
    try:
        import os as _osp, signal as _osig
        _ppid = _osp.path.normpath(_osp.path.join(
            _osp.path.dirname(_osp.path.abspath(__file__)),
            "..", "..", "reports_friday", "live_capture.pid"))
        _alive = False
        if _osp.path.exists(_ppid):
            try:
                _osp.kill(int(open(_ppid).read().strip()), 0)
                _alive = True
            except Exception:
                pass
        _scls = "sidebar-status-active" if _alive else "sidebar-status-standby"
        _slbl = "\u25cf CAPTURE ACTIVE" if _alive else "\u25cb ENGINE STANDBY"
        st.markdown(f'<div class="{_scls}">{_slbl}</div>', unsafe_allow_html=True)
    except Exception:
        pass
    st.divider()

# ---------------------------------------------------------------------------
# Navigation — renders the page navigation widget and runs the selected page
# ---------------------------------------------------------------------------
if st.session_state.get("ui_mode_override", "home") == "home":
    _nav_pages = [page_home, page_live, page_sim, page_settings]
else:
    _nav_pages = [
        page_home, page_traffic, page_model, page_alerts,
        page_live, page_sim, page_settings,
    ]

pg = st.navigation(
    pages=_nav_pages,
    position="sidebar",
)
pg.run()
