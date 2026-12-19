"""
Security Alerts page for the NIDS dashboard (Task 12.1).

All data-loading, filtering, and chart-building logic lives in
src.dashboard.utils.alerts_utils so it can be unit-tested independently.
This module contains only Streamlit rendering calls.

Requirements covered: 8.1, 8.2, 8.3, 8.4, 8.5, 8.6, 8.7
"""

import os

import streamlit as st
import src.config as _cfg
from src.dashboard.theme import inject_soc_css, style_plotly_fig, render_animated_table

from src.dashboard.utils.alerts_utils import (
    MSG_NO_ALERTS,
    MSG_NO_MATCH,
    load_alerts,
    get_distinct_values,
    apply_filters,
    build_severity_pie,
    build_attack_type_bar,
)

_REAL_STREAMLIT = isinstance(getattr(st, "__version__", None), str)


def _alerts_cache_key() -> tuple:
    alerts_path = os.path.join(os.path.abspath(_cfg.REPORTS_DIR), "alerts.csv")
    try:
        st_res = os.stat(alerts_path)
        sig = (alerts_path, st_res.st_mtime_ns, st_res.st_size)
    except OSError:
        sig = (alerts_path, None, None)
    return (sig, id(load_alerts), id(get_distinct_values))


def _load_alerts_cached(_cache_key: tuple):
    df, err = load_alerts()
    if err is not None or df is None:
        return None, [], [], err
    return (
        df,
        get_distinct_values(df, "severity"),
        get_distinct_values(df, "attack_type"),
        None,
    )


def _filtered_artifacts_cached(
    _cache_key: tuple,
    sevs: tuple[str, ...],
    atts: tuple[str, ...],
):
    df, _, _, err = _load_alerts_cached(_cache_key)
    if err is not None or df is None:
        return 0, 0, 0, 0, None, None, None, b""
    df_f = apply_filters(df, list(sevs), list(atts))
    if df_f.empty:
        return 0, 0, 0, 0, df_f, None, None, b""
    if "severity" in df_f.columns:
        sev_lower = df_f["severity"].astype(str).str.lower()
        high_n = int((sev_lower == "high").sum())
        med_n = int((sev_lower == "medium").sum())
        low_n = int((sev_lower == "low").sum())
    else:
        high_n = med_n = low_n = 0
    fig_pie = style_plotly_fig(build_severity_pie(df_f))
    fig_bar = style_plotly_fig(build_attack_type_bar(df_f))
    csv_bytes = df_f.to_csv(index=False).encode()
    return len(df_f), high_n, med_n, low_n, df_f.head(100), fig_pie, fig_bar, csv_bytes


if _REAL_STREAMLIT and hasattr(st, "cache_data"):
    _load_alerts_cached = st.cache_data(ttl=120, show_spinner="Loading security alerts...")(
        _load_alerts_cached
    )
    _filtered_artifacts_cached = st.cache_data(
        ttl=120, max_entries=8, show_spinner="Filtering alerts..."
    )(_filtered_artifacts_cached)

inject_soc_css()
st.header("Security Alerts")

# ---------------------------------------------------------------------------
# Step 1: Load alerts (Requirement 8.7)
# ---------------------------------------------------------------------------
_alerts_key = _alerts_cache_key()
df_full, all_severities, all_attack_types, error = _load_alerts_cached(_alerts_key)

if error is not None:
    st.info(error)
    st.stop()

# df_full is guaranteed non-None and non-empty past this point

# ---------------------------------------------------------------------------
# Step 2: Multiselect filter controls (Requirements 8.2, 8.5)
# Pre-select all distinct values so all records are shown on first load.
# ---------------------------------------------------------------------------

col_sev, col_att = st.columns(2)

selected_severities = col_sev.multiselect(
    "Severity",
    options=all_severities,
    default=all_severities,
    key="filter_severity",
)
selected_attack_types = col_att.multiselect(
    "Attack Type",
    options=all_attack_types,
    default=all_attack_types,
    key="filter_attack_type",
)

# ---------------------------------------------------------------------------
# Step 3-6: Apply filters, render table & charts (cached per filter combo)
# ---------------------------------------------------------------------------
_total_n, _high_n, _med_n, _low_n, _head_df, _fig_pie, _fig_bar, _csv_bytes = _filtered_artifacts_cached(
    _alerts_key,
    tuple(selected_severities),
    tuple(selected_attack_types),
)

if _total_n == 0 or _head_df is None or _head_df.empty:
    st.warning(MSG_NO_MATCH)
    st.stop()

_ncols = len(_head_df.columns)
_summary_txt = f"High: {_high_n:,} · Medium: {_med_n:,} · Low: {_low_n:,}"
_footer = (
    [(f"Filtered Total: {_total_n:,}", max(1, _ncols - 1)), (_summary_txt, 1, True)]
    if _ncols >= 2 else [(f"Filtered Total: {_total_n:,}", 1)]
)
render_animated_table(
    _head_df,
    caption=f"Showing top {min(100, _total_n):,} of {_total_n:,} matching security alerts.",
    footer_cells=_footer,
    right_align_cols={"destination_port"},
    max_rows=100,
)
st.download_button(
    "📥 Download Filtered Alerts (.csv)",
    data=_csv_bytes,
    file_name="filtered_security_alerts.csv",
    mime="text/csv",
)

chart_col1, chart_col2 = st.columns(2)

chart_col1.plotly_chart(
    _fig_pie, use_container_width=True, config={"displayModeBar": False}
)
chart_col2.plotly_chart(
    _fig_bar, use_container_width=True, config={"displayModeBar": False}
)
