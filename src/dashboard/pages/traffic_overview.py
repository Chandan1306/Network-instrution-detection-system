"""
Traffic Overview page for the NIDS dashboard (Task 10.1).

Reads the shared session state written by app.py:
    st.session_state["data_source"]   : "Use Preprocessed Data" | "Upload CSV File"
    st.session_state["uploaded_file"] : UploadedFile | None

All data-loading, validation, and chart-building logic lives in
src.dashboard.utils.traffic_utils so it can be unit-tested independently.
This module contains only Streamlit rendering calls.

Requirements covered: 6.1 (via app.py), 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 6.8, 6.9
"""

import os

import streamlit as st
import src.config as _cfg
from src.dashboard.theme import inject_soc_css, style_plotly_fig

from src.dashboard.utils.traffic_utils import (
    MSG_NO_SOURCE,
    MSG_FILES_MISSING,
    MSG_MISALIGNED,
    MSG_BAD_UPLOAD,
    MSG_NO_LABEL,
    load_preprocessed_data,
    load_uploaded_data,
    find_label_column,
    find_timestamp_column,
    compute_traffic_metrics,
    build_class_bar_chart,
    build_timeline_chart,
)

_REAL_STREAMLIT = isinstance(getattr(st, "__version__", None), str)


def _preprocessed_cache_key() -> tuple:
    pdir = os.path.abspath(_cfg.PROCESSED_DIR)
    mdir = os.path.abspath(_cfg.MODELS_DIR)
    sig = []
    for path in (
        os.path.join(pdir, "X_processed.csv"),
        os.path.join(pdir, "y_processed.csv"),
        os.path.join(pdir, "metadata.csv"),
        os.path.join(mdir, "label_encoder.joblib"),
    ):
        try:
            st_res = os.stat(path)
            sig.append((path, st_res.st_mtime_ns, st_res.st_size))
        except OSError:
            sig.append((path, None, None))
    return (
        tuple(sig),
        id(load_preprocessed_data),
        id(find_label_column),
        id(compute_traffic_metrics),
        id(build_class_bar_chart),
        id(find_timestamp_column),
        id(build_timeline_chart),
    )


def _build_preprocessed_bundle(_cache_key: tuple):
    df, error = load_preprocessed_data()
    if error is not None or df is None:
        return None, None, None, None, error
    label_col = find_label_column(df)
    if label_col is None:
        return None, None, None, None, MSG_NO_LABEL
    metrics = compute_traffic_metrics(df, label_col)
    fig_class = style_plotly_fig(build_class_bar_chart(df, label_col))
    ts_col = find_timestamp_column(df)
    fig_timeline = style_plotly_fig(build_timeline_chart(df, ts_col)) if ts_col is not None else None
    return metrics, fig_class, fig_timeline, label_col, None


if _REAL_STREAMLIT and hasattr(st, "cache_data"):
    _build_preprocessed_bundle = st.cache_data(
        ttl=300,
        show_spinner="Loading preprocessed traffic dataset...",
    )(_build_preprocessed_bundle)

inject_soc_css()
st.header("Traffic Overview")

# ---------------------------------------------------------------------------
# Step 1: Determine data source from shared session state
# ---------------------------------------------------------------------------
data_source = st.session_state.get("data_source", "Use Preprocessed Data")

# Requirement 6.5 — no source selected yet
if not data_source:
    st.info(MSG_NO_SOURCE)
    st.stop()

# ---------------------------------------------------------------------------
# Step 2: Load data according to selected source
# ---------------------------------------------------------------------------
df = None
if data_source == "Use Preprocessed Data":
    metrics, fig_class, fig_timeline, _label_col, error = _build_preprocessed_bundle(_preprocessed_cache_key())
    if error is not None:
        st.error(error)
        st.stop()
    elif metrics is not None:
        col1, col2, col3, col4 = st.columns(4)
        col1.metric("Total Flows",       f"{metrics['total_flows']:,}")
        col2.metric("Distinct Classes",  str(metrics["distinct_classes"]))
        col3.metric("Benign Flows",      f"{metrics['benign_count']:,}")
        col4.metric("Non-Benign Flows",  f"{metrics['non_benign_count']:,}")

        st.plotly_chart(fig_class, use_container_width=True, config={"displayModeBar": False})
        if fig_timeline is not None:
            st.plotly_chart(fig_timeline, use_container_width=True, config={"displayModeBar": False})
    st.stop()
else:
    # "Upload CSV File"
    uploaded_file = st.session_state.get("uploaded_file", None)
    if uploaded_file is None:
        # Uploader is visible in the sidebar; nothing uploaded yet
        st.info(MSG_NO_SOURCE)
        st.stop()
    df, error = load_uploaded_data(uploaded_file)

# Surface any loading / alignment error and stop (Req 6.6, 6.7, 6.8)
if error is not None or df is None:
    if error is not None:
        st.error(error)
    st.stop()

# df is guaranteed non-None past this point
assert df is not None

# ---------------------------------------------------------------------------
# Step 3: Validate Label column (Requirement 6.9)
# ---------------------------------------------------------------------------
label_col = find_label_column(df)
if label_col is None:
    st.error(MSG_NO_LABEL)
    st.stop()

# ---------------------------------------------------------------------------
# Step 4: Four metric cards (Requirement 6.2)
# ---------------------------------------------------------------------------
metrics = compute_traffic_metrics(df, label_col)

col1, col2, col3, col4 = st.columns(4)
col1.metric("Total Flows",       f"{metrics['total_flows']:,}")
col2.metric("Distinct Classes",  str(metrics["distinct_classes"]))
col3.metric("Benign Flows",      f"{metrics['benign_count']:,}")
col4.metric("Non-Benign Flows",  f"{metrics['non_benign_count']:,}")

# ---------------------------------------------------------------------------
# Step 5: Flow Count by Attack Class bar chart (Requirement 6.3)
# ---------------------------------------------------------------------------
st.plotly_chart(
    style_plotly_fig(build_class_bar_chart(df, label_col)),
    use_container_width=True,
    config={"displayModeBar": False},
)

# ---------------------------------------------------------------------------
# Step 6: Traffic Volume Over Time line chart (Requirement 6.4)
# Silently omit when Timestamp column is absent or unparseable.
# ---------------------------------------------------------------------------
ts_col = find_timestamp_column(df)
if ts_col is not None:
    fig_timeline = build_timeline_chart(df, ts_col)
    if fig_timeline is not None:
        st.plotly_chart(style_plotly_fig(fig_timeline), use_container_width=True, config={"displayModeBar": False})
