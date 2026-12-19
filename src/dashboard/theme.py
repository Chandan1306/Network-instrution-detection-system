"""
theme.py - Cyber-SOC dark theme helpers for the NIDS dashboard.

Provides:
  inject_soc_css()      - injects CSS for dark KPI cards, severity pills,
                          sidebar branding, and hides Streamlit chrome.
  style_plotly_fig(fig) - applies a unified dark transparent layout to any
                          Plotly Figure so all charts match the SOC aesthetic.
  compute_threat_score(severity_counts, total_detections)
                        - returns (score 0-100, level str) for the gauge.
  generate_soc_report_html(status, severity_counts, rows, generated_at_ist)
                        - builds a self-contained dark HTML incident report.
"""

from __future__ import annotations
import html as _html
from datetime import datetime, timedelta, timezone
from typing import Optional

# ---------------------------------------------------------------------------
# IST helper (duplicated here so theme.py has zero project-import deps
# and can be tested without Streamlit or Scapy installed)
# ---------------------------------------------------------------------------
_IST = timezone(timedelta(hours=5, minutes=30))

def _to_ist(ts_str: str) -> str:
    if not ts_str:
        return str(ts_str) if ts_str is not None else "\u2014"
    try:
        dt = datetime.fromisoformat(str(ts_str))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(_IST).strftime("%Y-%m-%d %H:%M:%S IST (UTC+05:30)")
    except Exception:
        return str(ts_str)


# ---------------------------------------------------------------------------
# CSS injection
# ---------------------------------------------------------------------------
_DRAFTING_SVG = (
    "data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 1000 1000' preserveAspectRatio='none'%3E"
    "%3Cg stroke='%23dce6f5' stroke-opacity='0.11' stroke-width='1' fill='none' vector-effect='non-scaling-stroke'%3E"
    "%3Cline x1='370' y1='0' x2='370' y2='1000'/%3E"
    "%3Cline x1='632' y1='0' x2='632' y2='1000'/%3E"
    "%3Cline x1='0' y1='252' x2='1000' y2='252'/%3E"
    "%3Cline x1='0' y1='745' x2='1000' y2='745'/%3E"
    "%3Cline x1='0' y1='757' x2='1000' y2='757'/%3E"
    "%3Cline x1='0' y1='826' x2='1000' y2='826'/%3E"
    "%3C/g%3E"
    "%3C/svg%3E"
)

_CIRCLES_SVG = (
    "data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 1000 1000' preserveAspectRatio='xMidYMid slice'%3E"
    "%3Cg stroke='%23dce6f5' stroke-opacity='0.095' stroke-width='1' fill='none' vector-effect='non-scaling-stroke'%3E"
    "%3Ccircle cx='350' cy='500' r='300'/%3E"
    "%3Ccircle cx='650' cy='500' r='300'/%3E"
    "%3C/g%3E"
    "%3C/svg%3E"
)

_GRAIN_SVG = (
    "data:image/svg+xml,"
    "%3Csvg xmlns='http://www.w3.org/2000/svg' width='256' height='256'%3E"
    "%3Cfilter id='n'%3E%3CfeTurbulence type='fractalNoise' baseFrequency='0.8' numOctaves='2' stitchTiles='stitch'/%3E%3C/filter%3E"
    "%3Crect width='256' height='256' filter='url(%23n)' opacity='0.045'/%3E"
    "%3C/svg%3E"
)

_SOC_CSS = f"""
<style>
/* -- Hide Streamlit chrome (keep stToolbar & stExpandSidebarButton!) -- */
#MainMenu, .stDeployButton, [data-testid="stAppDeployButton"],
[data-testid="stToolbarActions"], [data-testid="stMainMenu"],
footer, [data-testid="stDecoration"] {{
    display: none !important;
    visibility: hidden !important;
}}
[data-testid="stHeader"] {{
    background: transparent !important;
    pointer-events: none !important;
}}
[data-testid="stToolbar"] {{
    background: transparent !important;
    display: flex !important;
    visibility: visible !important;
    pointer-events: none !important;
}}
[data-testid="stExpandSidebarButton"],
[data-testid="stSidebarCollapsedControl"] {{
    display: flex !important;
    visibility: visible !important;
    pointer-events: auto !important;
    background: rgba(11, 17, 32, 0.94) !important;
    border: 1px solid rgba(6, 182, 212, 0.45) !important;
    border-radius: 8px !important;
    color: #06B6D4 !important;
}}
[data-testid="stExpandSidebarButton"]:hover,
[data-testid="stSidebarCollapsedControl"]:hover {{
    background: rgba(6, 182, 212, 0.20) !important;
    border-color: #06B6D4 !important;
}}
/* -- Meridian Mist animated mesh + drafting overlay + grain -------- */
@keyframes meridianMistDrift {{
    0% {{
        transform: translate3d(0, 0, 0) scale(1);
    }}
    50% {{
        transform: translate3d(-1.5%, 1.2%, 0) scale(1.03);
    }}
    100% {{
        transform: translate3d(1.2%, -1.0%, 0) scale(1.015);
    }}
}}
[data-testid="stAppViewContainer"] {{
    background-color: #090D16 !important;
    position: relative !important;
}}
[data-testid="stAppViewContainer"]::before {{
    content: "";
    position: fixed;
    inset: -4%;
    pointer-events: none;
    z-index: 0;
    background:
        radial-gradient(28% 22% at 6% 13%, rgba(6, 182, 212, 0.24) 0%, transparent 100%),
        radial-gradient(30% 20% at 86% 96%, rgba(108, 173, 240, 0.22) 0%, transparent 100%),
        radial-gradient(46% 32% at 44% 55%, rgba(47, 100, 207, 0.30) 0%, transparent 100%),
        radial-gradient(26% 18% at 84% 64%, rgba(116, 128, 192, 0.18) 0%, transparent 100%),
        radial-gradient(56% 44% at 4% 96%, rgba(20, 48, 107, 0.48) 0%, rgba(13, 28, 60, 0.35) 55%, transparent 100%),
        radial-gradient(70% 50% at 96% 4%, rgba(143, 161, 186, 0.10) 0%, transparent 100%),
        #090D16;
    animation: meridianMistDrift 1.2s ease-out 1 both;
}}
[data-testid="stAppViewContainer"]::after {{
    content: "";
    position: fixed;
    inset: 0;
    pointer-events: none;
    z-index: 0;
    background-image:
        url("{_GRAIN_SVG}"),
        url("{_CIRCLES_SVG}"),
        url("{_DRAFTING_SVG}");
    background-repeat: repeat, no-repeat, no-repeat;
    background-size: 256px 256px, cover, 100% 100%;
    background-position: 0 0, center center, 0 0;
}}
@media (prefers-reduced-motion: reduce) {{
    [data-testid="stAppViewContainer"]::before {{
        animation: none !important;
    }}
}}
[data-testid="stAppViewContainer"] > .main,
[data-testid="stMain"] {{
    background: transparent !important;
    position: relative;
    z-index: 1;
}}
/* -- Sidebar -------------------------------------------------------- */
[data-testid="stSidebar"] {{
    background: rgba(11, 17, 32, 0.94) !important;
    border-right: 1px solid rgba(220, 230, 245, 0.14) !important;
}}
/* -- Block container padding --------------------------------------- */
.block-container {{
    padding-top: 2.75rem !important;
    padding-bottom: 2rem !important;
    max-width: 100% !important;
}}
/* -- Glassmorphism metric cards & alert containers ----------------- */
[data-testid="stMetric"],
[data-testid="stVerticalBlockBorderWrapper"] {{
    background: rgba(11, 17, 32, 0.88) !important;
    border: 1px solid rgba(220, 230, 245, 0.14) !important;
    border-radius: 10px !important;
}}
[data-testid="stMetric"] {{
    border-left: 3px solid #06B6D4 !important;
    padding: 0.75rem 1rem !important;
    transition: border-color 0.2s ease, box-shadow 0.2s ease !important;
}}
[data-testid="stMetric"]:hover {{
    border-color: rgba(6, 182, 212, 0.55) !important;
    box-shadow: 0 0 14px rgba(6, 182, 212, 0.14) !important;
}}
[data-testid="stMetricLabel"] > div {{
    font-size: 0.72rem !important;
    letter-spacing: 0.08em !important;
    color: #94A3B8 !important;
    text-transform: uppercase !important;
}}
[data-testid="stMetricValue"] > div {{
    font-size: clamp(0.85rem, 1.4vw, 1.5rem) !important;
    font-weight: 700 !important;
    color: #E2E8F0 !important;
    font-family: "JetBrains Mono", "Fira Code", "Consolas", monospace !important;
    font-variant-numeric: tabular-nums !important;
    overflow: hidden !important;
    text-overflow: ellipsis !important;
    white-space: nowrap !important;
}}
/* -- Tables: monospace numbers ------------------------------------- */
[data-testid="stDataFrame"] td {{
    font-family: "JetBrains Mono", "Fira Code", "Consolas", monospace !important;
    font-variant-numeric: tabular-nums !important;
    font-size: 0.82rem !important;
}}
/* -- Severity badges ----------------------------------------------- */
.sev-high   {{ background: #EF4444; color: #fff;  padding: 2px 9px;
               border-radius: 12px; font-size: 0.75rem; font-weight: 600; }}
.sev-medium {{ background: #F59E0B; color: #111; padding: 2px 9px;
               border-radius: 12px; font-size: 0.75rem; font-weight: 600; }}
.sev-low    {{ background: #10B981; color: #111; padding: 2px 9px;
               border-radius: 12px; font-size: 0.75rem; font-weight: 600; }}
/* -- SOC command banner -------------------------------------------- */
.soc-banner {{
    background: rgba(11, 17, 32, 0.88);
    backdrop-filter: blur(8px);
    border: 1px solid rgba(220, 230, 245, 0.14);
    border-radius: 8px;
    padding: 0.45rem 1rem;
    margin-bottom: 0.6rem;
    display: flex;
    align-items: center;
    gap: 1.5rem;
    font-size: 0.75rem;
    color: #94A3B8;
    letter-spacing: 0.05em;
}}
.soc-banner .engine-active  {{ color: #06B6D4; font-weight: 700; }}
.soc-banner .engine-standby {{ color: #475569; }}
.soc-banner .pipeline-label {{ color: #E2E8F0; font-weight: 600; }}
/* -- Expander ------------------------------------------------------- */
[data-testid="stExpander"] {{
    background: rgba(11, 17, 32, 0.88) !important;
    border: 1px solid rgba(220, 230, 245, 0.14) !important;
    border-radius: 8px !important;
}}
/* -- Buttons -------------------------------------------------------- */
[data-testid="stButton"] > button {{
    border: 1px solid rgba(6, 182, 212, 0.35) !important;
    border-radius: 6px !important;
    background: rgba(6, 182, 212, 0.09) !important;
    color: #E2E8F0 !important;
    font-weight: 600 !important;
    letter-spacing: 0.03em !important;
    transition: all 0.15s ease !important;
}}
[data-testid="stButton"] > button:hover {{
    background: rgba(6, 182, 212, 0.18) !important;
    border-color: rgba(6, 182, 212, 0.65) !important;
    box-shadow: 0 0 10px rgba(6, 182, 212, 0.22) !important;
}}
/* -- Selectbox ------------------------------------------------------ */
[data-testid="stSelectbox"] > div > div {{
    background: rgba(11, 17, 32, 0.88) !important;
    border-color: rgba(6, 182, 212, 0.25) !important;
    border-radius: 6px !important;
}}
/* -- Dividers ------------------------------------------------------- */
hr {{ border-color: rgba(220, 230, 245, 0.12) !important; }}
/* -- Sidebar status pill -------------------------------------------- */
.sidebar-status-active  {{ color: #10B981; font-size: 0.78rem; font-weight: 600; }}
.sidebar-status-standby {{ color: #475569; font-size: 0.78rem; }}
/* -- Animated Table (shadcn / framer-motion parity) ---------------- */
@keyframes aegisRowSlideIn {{
    from {{
        opacity: 0;
        transform: translateX(-20px);
    }}
    to {{
        opacity: 1;
        transform: translateX(0);
    }}
}}
.aegis-table-wrap {{
    position: relative;
    width: 100%;
    overflow-x: auto;
    border: 1px solid rgba(220, 230, 245, 0.14);
    border-radius: 10px;
    background: rgba(11, 17, 32, 0.88);
    margin-bottom: 0.75rem;
}}
.aegis-table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.84rem;
    caption-side: bottom;
}}
.aegis-table caption {{
    padding: 0.65rem 1rem;
    font-size: 0.78rem;
    color: #94A3B8;
    text-align: left;
}}
.aegis-table thead tr {{
    border-bottom: 1px solid rgba(220, 230, 245, 0.16);
}}
.aegis-table th {{
    height: 44px;
    padding: 0 14px;
    text-align: left;
    vertical-align: middle;
    font-size: 0.74rem;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #94A3B8;
    white-space: nowrap;
}}
.aegis-table tbody tr {{
    border-bottom: 1px solid rgba(220, 230, 245, 0.09);
    transition: background-color 0.18s ease;
    animation: aegisRowSlideIn 0.4s cubic-bezier(0.22, 1, 0.36, 1) both;
}}
.aegis-table tbody tr:last-child {{
    border-bottom: 0;
}}
.aegis-table tbody tr:hover {{
    background-color: rgba(6, 182, 212, 0.09);
}}
.aegis-table td {{
    padding: 10px 14px;
    vertical-align: middle;
    color: #E2E8F0;
    font-family: "JetBrains Mono", "Fira Code", "Consolas", monospace;
    font-variant-numeric: tabular-nums;
    white-space: nowrap;
}}
.aegis-table th.num,
.aegis-table td.num {{
    text-align: right;
}}
.aegis-table tfoot tr {{
    border-top: 1px solid rgba(220, 230, 245, 0.16);
    background: rgba(17, 24, 39, 0.68);
    font-weight: 600;
    color: #E2E8F0;
}}
.aegis-table tfoot td {{
    padding: 10px 14px;
    font-family: "JetBrains Mono", "Fira Code", "Consolas", monospace;
    font-variant-numeric: tabular-nums;
}}
@media (prefers-reduced-motion: reduce) {{
    .aegis-table tbody tr {{
        animation: none !important;
    }}
}}
</style>
"""


def inject_soc_css() -> None:
    """Inject Cyber-SOC custom CSS.  Call once per page at the top."""
    try:
        import streamlit as st
        st.markdown(_SOC_CSS, unsafe_allow_html=True)
    except ImportError:
        pass   # allow import in non-Streamlit test contexts


def render_soc_banner(engine_active: bool = False) -> None:
    """
    Render a slim command-center banner line:
      ? ENGINE ACTIVE | Hybrid Pipeline: 5-Rule Heuristic + RF/DT | AEGIS NIDS v2
    When engine_active=False shows ? ENGINE STANDBY instead.
    """
    try:
        import streamlit as st
        status_cls  = "engine-active"  if engine_active else "engine-standby"
        status_dot  = "●" if engine_active else "○"
        status_txt  = "ENGINE ACTIVE" if engine_active else "ENGINE STANDBY"
        html = (
            f'<div class="soc-banner">'
            f'<span class="{status_cls}">{status_dot} {status_txt}</span>'
            f'<span>|</span>'
            f'<span class="pipeline-label">Hybrid Pipeline: 5-Rule Heuristic + RF/DT</span>'
            f'<span>|</span>'
            f'<span>AEGIS NIDS v2</span>'
            f'</div>'
        )
        st.markdown(html, unsafe_allow_html=True)
    except ImportError:
        pass


# ---------------------------------------------------------------------------
# Animated Table renderer (shadcn/framer-motion visual parity for Streamlit)
# ---------------------------------------------------------------------------
def build_animated_table_html(
    df,
    caption: str = "",
    footer_cells: Optional[list] = None,
    right_align_cols: Optional[set] = None,
    severity_cols: tuple = ("Severity", "severity", "Risk"),
    max_rows: int = 100,
) -> str:
    """
    Build an HTML table with staggered slide-in row animations, hover states,
    severity pills, optional caption, and optional footer summary cells.

    Each item in *footer_cells* is either (text, colspan) or (text, colspan, is_numeric).
    """
    if df is None or len(df) == 0 or len(df.columns) == 0:
        return ""

    cols = list(df.columns)
    right_cols = set(right_align_cols or ())
    for col in cols:
        dtype_kind = getattr(getattr(df[col], "dtype", None), "kind", "")
        if dtype_kind in ("i", "u", "f"):
            right_cols.add(col)

    head_html = "".join(
        f'<th class="{"num" if c in right_cols else ""}">{_html.escape(str(c), quote=True)}</th>'
        for c in cols
    )

    body_rows = []
    subset = df.head(max_rows)
    for idx, (_, row) in enumerate(subset.iterrows()):
        delay = min(idx, 18) * 0.05
        cells = []
        for col in cols:
            val = row[col]
            is_missing = val is None or (isinstance(val, float) and str(val) == "nan")
            text_val = "—" if is_missing else str(val)
            escaped = _html.escape(text_val, quote=True)
            cls_attr = ' class="num"' if col in right_cols else ""

            if col in severity_cols:
                low_v = text_val.strip().lower()
                if (
                    low_v == "high"
                    or "threat intel" in low_v
                    or low_v in ("ddos", "bot", "potential syn scan")
                    or low_v.startswith("dos ")
                ):
                    escaped = f'<span class="sev-high">{escaped}</span>'
                elif (
                    low_v == "medium"
                    or "portscan" in low_v
                    or "brute force" in low_v
                    or low_v in (
                        "high traffic volume",
                        "high packet rate",
                        "anomalous duration",
                        "sensitive external port",
                    )
                ):
                    escaped = f'<span class="sev-medium">{escaped}</span>'
                elif low_v in ("low", "trusted", "sensitive port access"):
                    escaped = f'<span class="sev-low">{escaped}</span>'

            cells.append(f"<td{cls_attr}>{escaped}</td>")
        body_rows.append(
            f'<tr style="animation-delay:{delay:.2f}s">{"".join(cells)}</tr>'
        )

    caption_html = (
        f"<caption>{_html.escape(caption, quote=True)}</caption>"
        if caption else ""
    )

    footer_html = ""
    if footer_cells:
        f_tds = []
        for item in footer_cells:
            if len(item) == 3:
                txt, span, is_num = item
            else:
                txt, span = item
                is_num = False
            cls_attr = ' class="num"' if is_num else ""
            span_attr = f' colspan="{int(span)}"' if int(span) > 1 else ""
            f_tds.append(
                f"<td{span_attr}{cls_attr}>{_html.escape(str(txt), quote=True)}</td>"
            )
        footer_html = f"<tfoot><tr>{''.join(f_tds)}</tr></tfoot>"

    return (
        '<div class="aegis-table-wrap">'
        '<table class="aegis-table">'
        f"{caption_html}"
        f"<thead><tr>{head_html}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        f"{footer_html}"
        "</table></div>"
    )


def render_animated_table(
    df,
    caption: str = "",
    footer_cells: Optional[list] = None,
    right_align_cols: Optional[set] = None,
    severity_cols: tuple = ("Severity", "severity", "Risk"),
    max_rows: int = 100,
) -> None:
    """Render an animated table inside Streamlit if available."""
    html_table = build_animated_table_html(
        df,
        caption=caption,
        footer_cells=footer_cells,
        right_align_cols=right_align_cols,
        severity_cols=severity_cols,
        max_rows=max_rows,
    )
    if not html_table:
        return
    try:
        import streamlit as st
        st.markdown(html_table, unsafe_allow_html=True)
    except ImportError:
        pass


# ---------------------------------------------------------------------------
# Plotly dark-SOC figure styling
# ---------------------------------------------------------------------------
_DARK_GRID = "#1E293B"
_FONT_COL  = "#E5E7EB"

def style_plotly_fig(fig) -> None:  # mutates in-place, also returns fig
    """
    Apply a unified dark-transparent Cyber-SOC layout to *fig*.
    Mutates the figure in-place and returns it for chaining.
    """
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(17,24,39,0.65)",
        font=dict(color=_FONT_COL, family="Inter, ui-sans-serif, sans-serif"),
        title_font=dict(color=_FONT_COL, size=15),
        legend=dict(
            bgcolor="rgba(17,24,39,0.6)",
            bordercolor="rgba(0,245,212,0.2)",
            borderwidth=1,
            font=dict(color=_FONT_COL),
        ),
        xaxis=dict(
            gridcolor=_DARK_GRID,
            zerolinecolor=_DARK_GRID,
            tickfont=dict(color=_FONT_COL),
            title_font=dict(color=_FONT_COL),
        ),
        yaxis=dict(
            gridcolor=_DARK_GRID,
            zerolinecolor=_DARK_GRID,
            tickfont=dict(color=_FONT_COL),
            title_font=dict(color=_FONT_COL),
        ),
        margin=dict(l=20, r=20, t=50, b=20),
    )
    return fig


# ---------------------------------------------------------------------------
# Threat score / level calculation
# ---------------------------------------------------------------------------
def compute_threat_score(
    severity_counts: dict,
    total_detections: int,
) -> tuple[int, str]:
    """
    Compute a 0-100 threat posture score from severity counts and total events.

    Weights:
        high   = 10 pts each (capped at 50)
        medium =  3 pts each (capped at 30)
        low    =  1 pt  each (capped at 20)
    Then clamp to [0, 100].

    Returns:
        (score: int, level: str)  level in {"SECURE", "ELEVATED", "CRITICAL"}
    """
    high   = int(severity_counts.get("high",   0))
    medium = int(severity_counts.get("medium", 0))
    low    = int(severity_counts.get("low",    0))

    score = min(high * 10, 60) + min(medium * 3, 30) + min(low * 1, 10)
    score = min(score, 100)

    if score >= 60:
        level = "CRITICAL"
    elif score >= 25:
        level = "ELEVATED"
    else:
        level = "SECURE"

    return score, level


def build_threat_gauge(score: int, level: str):
    """
    Return a Plotly Figure with a dark radial Threat Posture Gauge.
    Score 0-100; colour driven by level.
    """
    try:
        import plotly.graph_objects as go
    except ImportError:
        return None

    colour = {"SECURE": "#00F5D4", "ELEVATED": "#FFB703", "CRITICAL": "#FF4D6D"}.get(
        level, "#00F5D4"
    )
    fig = go.Figure(
        go.Indicator(
            mode="gauge+number+delta",
            value=score,
            title={"text": f"Threat Posture: <b>{level}</b>",
                   "font": {"color": colour, "size": 14}},
            gauge={
                "axis": {"range": [0, 100],
                         "tickcolor": "#9CA3AF",
                         "tickfont": {"color": "#9CA3AF"}},
                "bar":  {"color": colour, "thickness": 0.3},
                "bgcolor": "rgba(17,24,39,0.8)",
                "bordercolor": "rgba(0,245,212,0.2)",
                "steps": [
                    {"range": [0,  25], "color": "rgba(0,245,212,0.08)"},
                    {"range": [25, 60], "color": "rgba(255,183,3,0.08)"},
                    {"range": [60,100], "color": "rgba(255,77,109,0.08)"},
                ],
                "threshold": {
                    "line": {"color": colour, "width": 2},
                    "thickness": 0.75,
                    "value": score,
                },
            },
            number={"font": {"color": colour, "size": 28}, "suffix": " / 100"},
        )
    )
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        height=220,
        margin=dict(l=20, r=20, t=40, b=10),
    )
    return fig


# ---------------------------------------------------------------------------
# SOC Incident Report HTML generator
# ---------------------------------------------------------------------------
def generate_soc_report_html(
    status: Optional[dict],
    severity_counts: dict,
    rows: list,
    generated_at_ist: str,
) -> str:
    """
    Build a self-contained dark-printable HTML SOC Incident Report.

    Parameters
    ----------
    status          : capture_status dict (or None)
    severity_counts : {severity: count}
    rows            : list of detection dicts (detected_at already in IST)
    generated_at_ist: pre-formatted IST generation timestamp string

    Returns
    -------
    str : complete HTML document
    """
    high   = severity_counts.get("high",   0)
    medium = severity_counts.get("medium", 0)
    low    = severity_counts.get("low",    0)
    total  = high + medium + low

    iface_raw = (status or {}).get("interface", "—") or "—"
    iface     = _html.escape(str(iface_raw), quote=True)
    gen_ist   = _html.escape(str(generated_at_ist), quote=True)
    packets   = int((status or {}).get("total_packets", 0) or 0)
    b_bytes   = int((status or {}).get("total_bytes", 0) or 0)

    # Build rows HTML (escape all untrusted network/device values)
    row_html = ""
    for r in rows[:100]:           # cap at 100 in the report
        det_at  = _html.escape(str(r.get("detected_at", "—")), quote=True)
        label   = _html.escape(str(r.get("label",    r.get("Label",   "—"))), quote=True)
        sev_raw = str(r.get("severity", r.get("Severity", "—"))).lower()
        src_ip  = _html.escape(str(r.get("source_ip", r.get("Src IP", "—"))), quote=True)
        sev_cls = {"high": "sev-high", "medium": "sev-medium", "low": "sev-low"}.get(
            sev_raw, ""
        )
        sev_disp = _html.escape(sev_raw.upper() if sev_raw != "—" else "—", quote=True)
        row_html += (
            f"<tr><td>{det_at}</td><td>{label}</td>"
            f"<td><span class='{sev_cls}'>{sev_disp}</span></td>"
            f"<td>{src_ip}</td></tr>\n"
        )

    if not row_html:
        row_html = "<tr><td colspan='4' style='text-align:center;color:#9CA3AF'>No detections recorded.</td></tr>"

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AEGIS NIDS – SOC Incident Report</title>
<style>
  body {{ background:#0A0E17; color:#E5E7EB; font-family:Inter,sans-serif; margin:0; padding:2rem; }}
  h1   {{ color:#00F5D4; letter-spacing:.08em; margin-bottom:.25rem; }}
  h2   {{ color:#00F5D4; font-size:1rem; letter-spacing:.06em; border-bottom:1px solid rgba(0,245,212,.22);
           padding-bottom:.4rem; margin-top:2rem; }}
  .meta {{ font-size:.85rem; color:#9CA3AF; margin-bottom:1.5rem; }}
  .kpi-row {{ display:flex; gap:1rem; flex-wrap:wrap; margin:1rem 0; }}
  .kpi {{ background:linear-gradient(145deg,#111827,#0D1320);
           border:1px solid rgba(0,245,212,.22); border-radius:10px;
           padding:.75rem 1.25rem; min-width:120px; }}
  .kpi-label {{ font-size:.7rem; text-transform:uppercase; letter-spacing:.05em; color:#9CA3AF; }}
  .kpi-value {{ font-size:1.4rem; font-weight:700; color:#E5E7EB; margin-top:.2rem; }}
  table {{ width:100%; border-collapse:collapse; font-size:.85rem; margin-top:.75rem; }}
  th    {{ background:#111827; color:#9CA3AF; text-align:left; padding:.5rem .75rem;
           text-transform:uppercase; font-size:.72rem; letter-spacing:.05em; }}
  td    {{ padding:.45rem .75rem; border-bottom:1px solid rgba(255,255,255,.06); }}
  tr:hover td {{ background:rgba(0,245,212,.04); }}
  .sev-high   {{ background:#FF4D6D; color:#fff; padding:1px 7px; border-radius:10px; font-size:.78rem; }}
  .sev-medium {{ background:#FFB703; color:#111; padding:1px 7px; border-radius:10px; font-size:.78rem; }}
  .sev-low    {{ background:#00F5D4; color:#111; padding:1px 7px; border-radius:10px; font-size:.78rem; }}
  @media print {{ body {{ background:#fff; color:#000; }} h1,h2 {{ color:#000; }} }}
</style>
</head>
<body>
<h1>🛡️ AEGIS NIDS — SOC Incident Report</h1>
<p class="meta">Generated: {gen_ist} &nbsp;|&nbsp; Interface: {iface}</p>

<h2>CAPTURE SUMMARY</h2>
<div class="kpi-row">
  <div class="kpi"><div class="kpi-label">Total Packets</div><div class="kpi-value">{packets:,}</div></div>
  <div class="kpi"><div class="kpi-label">Total Bytes</div><div class="kpi-value">{b_bytes:,}</div></div>
  <div class="kpi"><div class="kpi-label">🔴 High</div><div class="kpi-value">{high}</div></div>
  <div class="kpi"><div class="kpi-label">🟠 Medium</div><div class="kpi-value">{medium}</div></div>
  <div class="kpi"><div class="kpi-label">🟡 Low</div><div class="kpi-value">{low}</div></div>
  <div class="kpi"><div class="kpi-label">Total Alerts</div><div class="kpi-value">{total}</div></div>
</div>

<h2>RECENT DETECTIONS (up to 100)</h2>
<table>
<thead><tr><th>Detected At (IST)</th><th>Label</th><th>Severity</th><th>Source IP</th></tr></thead>
<tbody>
{row_html}</tbody>
</table>

<p class="meta" style="margin-top:2rem;font-size:.75rem;">
  CONFIDENTIAL — AEGIS NIDS automated SOC report. All timestamps in IST (UTC+05:30).
</p>
</body>
</html>"""
    return html
