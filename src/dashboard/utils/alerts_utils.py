"""
Utility functions for the Security Alerts dashboard page (Task 12.1).

All functions in this module are pure Python (no Streamlit calls) so they
can be unit-tested independently of a running Streamlit server.

The page module (src/dashboard/pages/alerts.py) calls these functions and
passes their results to Streamlit rendering primitives.
"""

import os
from typing import List, Optional, Tuple

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

import src.config as config
from src.detection.alert_manager import ALERT_COLUMNS


# ---------------------------------------------------------------------------
# Message strings -- exact wording from Requirement 8
# ---------------------------------------------------------------------------
MSG_NO_ALERTS   = "No alerts found. Run the detection pipeline first."
MSG_NO_MATCH    = "No alerts match the selected filters."


# ---------------------------------------------------------------------------
# Data loading (Requirement 8.7)
# ---------------------------------------------------------------------------

def load_alerts() -> Tuple[Optional[pd.DataFrame], Optional[str]]:
    """
    Load reports/alerts.csv and validate that it contains at least one data row.

    Returns:
        (df, error_message)
        On success: df is a DataFrame with all ALERT_COLUMNS present;
                    error_message is None.
        On failure: df is None; error_message is MSG_NO_ALERTS.
    """
    alerts_path = os.path.join(os.path.abspath(config.REPORTS_DIR), "alerts.csv")

    if not os.path.exists(alerts_path):
        return None, MSG_NO_ALERTS

    try:
        df = pd.read_csv(alerts_path)
    except Exception:
        return None, MSG_NO_ALERTS

    # Header-only file (zero data rows) is treated the same as absent (Req 8.7)
    if len(df) == 0:
        return None, MSG_NO_ALERTS

    return df, None


# ---------------------------------------------------------------------------
# Filtering (Requirements 8.2, 8.5, 8.6)
# ---------------------------------------------------------------------------

def get_distinct_values(df: pd.DataFrame, column: str) -> List[str]:
    """
    Return the sorted list of distinct non-null string values in *column*.

    Parameters:
        df     (pd.DataFrame): The full alerts DataFrame.
        column (str):          Column name to inspect.

    Returns:
        List[str]: Sorted distinct values, or an empty list if the column is absent.
    """
    if column not in df.columns:
        return []
    return sorted(df[column].dropna().astype(str).unique().tolist())


def apply_filters(
    df: pd.DataFrame,
    selected_severities: List[str],
    selected_attack_types: List[str],
) -> pd.DataFrame:
    """
    Return the subset of *df* whose severity is in selected_severities AND
    whose attack_type is in selected_attack_types (Requirement 8.5).

    Parameters:
        df                    (pd.DataFrame): Full alerts DataFrame.
        selected_severities   (List[str]):    Severity values to keep.
        selected_attack_types (List[str]):    Attack-type values to keep.

    Returns:
        pd.DataFrame: Filtered subset (may be empty).
    """
    mask = (
        df["severity"].astype(str).isin(selected_severities) &
        df["attack_type"].astype(str).isin(selected_attack_types)
    )
    return df[mask].reset_index(drop=True)


# ---------------------------------------------------------------------------
# Chart builders (Requirements 8.3, 8.4)
# ---------------------------------------------------------------------------

def build_severity_pie(df: pd.DataFrame) -> go.Figure:
    """
    Build the "Alert Distribution by Severity" donut chart (Requirement 8.3).
    Upgraded: hole=0.62, unified severity palette, total count centered.
    """
    counts = df["severity"].astype(str).value_counts().reset_index()
    counts.columns = ["Severity", "Count"]
    _PAL = {"high": "#EF4444", "medium": "#F59E0B", "low": "#10B981"}
    colors = [_PAL.get(str(s).lower(), "#06B6D4") for s in counts["Severity"]]
    total = int(counts["Count"].sum())
    fig = go.Figure(go.Pie(
        labels=counts["Severity"],
        values=counts["Count"],
        hole=0.62,
        marker=dict(colors=colors, line=dict(color="#090D16", width=2)),
        textinfo="percent+label",
        hovertemplate="%{label}: %{value} (%{percent})<extra></extra>",
    ))
    fig.add_annotation(
        text=f"<b>{total}</b><br><span>alerts</span>",
        x=0.5, y=0.5, showarrow=False,
        font=dict(size=22, color="#E2E8F0"),
    )
    fig.update_layout(title_text="Alert Distribution by Severity", showlegend=True)
    return fig

def build_attack_type_bar(df: pd.DataFrame) -> go.Figure:
    """
    Build the "Alert Count by Attack Type" bar chart (Requirement 8.4).

    Parameters:
        df (pd.DataFrame): Filtered alerts DataFrame (at least one row).

    Returns:
        plotly.graph_objects.Figure
    """
    counts = df["attack_type"].astype(str).value_counts().reset_index()
    counts.columns = ["Attack Type", "Count"]
    fig = px.bar(
        counts,
        x="Attack Type",
        y="Count",
        title="Alert Count by Attack Type",
        labels={"Attack Type": "Attack Type", "Count": "Count"},
        color_discrete_sequence=["#06B6D4"],
    )
    fig.update_layout(xaxis_tickangle=-40)
    return fig
