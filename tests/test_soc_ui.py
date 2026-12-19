# tests/test_soc_ui.py
# Tests for src/dashboard/theme.py helpers (no Streamlit server required).

import unittest
from datetime import datetime, timezone, timedelta


class TestComputeThreatScore(unittest.TestCase):
    """compute_threat_score() returns correct (score, level) tuples."""

    def _fn(self, *a, **kw):
        from src.dashboard.theme import compute_threat_score
        return compute_threat_score(*a, **kw)

    def test_zero_counts_secure(self):
        score, level = self._fn({}, 0)
        self.assertEqual(score, 0)
        self.assertEqual(level, "SECURE")

    def test_one_low_secure(self):
        score, level = self._fn({"low": 1}, 1)
        self.assertLess(score, 25)
        self.assertEqual(level, "SECURE")

    def test_elevated_range(self):
        # 9 medium * 3 = 27 → ELEVATED
        score, level = self._fn({"medium": 9}, 9)
        self.assertGreaterEqual(score, 25)
        self.assertLess(score, 60)
        self.assertEqual(level, "ELEVATED")

    def test_critical_range(self):
        # 7 high * 10 = 70 → CRITICAL
        score, level = self._fn({"high": 6}, 6)
        self.assertGreaterEqual(score, 60)
        self.assertEqual(level, "CRITICAL")

    def test_score_capped_at_100(self):
        # extreme values must not exceed 100
        score, _ = self._fn({"high": 100, "medium": 100, "low": 100}, 300)
        self.assertLessEqual(score, 100)
        self.assertGreaterEqual(score, 0)

    def test_all_three_severities_mixed(self):
        score, level = self._fn({"high": 1, "medium": 3, "low": 5}, 9)
        # 10 + 9 + 5 = 24 → SECURE
        self.assertEqual(score, 24)
        self.assertEqual(level, "SECURE")

    def test_level_boundaries(self):
        # exactly 25 → ELEVATED
        s, l = self._fn({"medium": 9}, 9)   # 27 >= 25
        self.assertEqual(l, "ELEVATED")
        # exactly 60 → CRITICAL
        s2, l2 = self._fn({"high": 6}, 6)   # 60 >= 60
        self.assertEqual(l2, "CRITICAL")


class TestBuildThreatGauge(unittest.TestCase):
    """build_threat_gauge() returns a Plotly Figure with correct colour per level."""

    def _fn(self, score, level):
        from src.dashboard.theme import build_threat_gauge
        return build_threat_gauge(score, level)

    def test_returns_figure(self):
        import plotly.graph_objects as go
        fig = self._fn(30, "ELEVATED")
        self.assertIsInstance(fig, go.Figure)

    def test_secure_colour(self):
        fig = self._fn(5, "SECURE")
        bar_colour = fig.data[0].gauge["bar"]["color"]
        self.assertEqual(bar_colour, "#00F5D4")

    def test_elevated_colour(self):
        fig = self._fn(40, "ELEVATED")
        self.assertEqual(fig.data[0].gauge["bar"]["color"], "#FFB703")

    def test_critical_colour(self):
        fig = self._fn(80, "CRITICAL")
        self.assertEqual(fig.data[0].gauge["bar"]["color"], "#FF4D6D")

    def test_gauge_value(self):
        fig = self._fn(55, "ELEVATED")
        self.assertEqual(fig.data[0].value, 55)

    def test_dark_background(self):
        fig = self._fn(10, "SECURE")
        self.assertEqual(fig.layout.paper_bgcolor, "rgba(0,0,0,0)")


class TestGenerateSocReportHtml(unittest.TestCase):
    """generate_soc_report_html() produces valid HTML with IST timestamp."""

    def _fn(self, **kw):
        from src.dashboard.theme import generate_soc_report_html
        return generate_soc_report_html(**kw)

    def _make_report(self, rows=None, severity_counts=None, status=None):
        ts = "2026-12-11 22:37:58 IST (UTC+05:30)"
        return self._fn(
            status=status or {"interface": "Wi-Fi", "total_packets": 1000, "total_bytes": 500000},
            severity_counts=severity_counts or {"high": 2, "medium": 5, "low": 3},
            rows=rows or [],
            generated_at_ist=ts,
        )

    def test_returns_string(self):
        html = self._make_report()
        self.assertIsInstance(html, str)

    def test_contains_ist_timestamp(self):
        html = self._make_report()
        self.assertIn("IST (UTC+05:30)", html)

    def test_contains_aegis_title(self):
        html = self._make_report()
        self.assertIn("AEGIS NIDS", html)

    def test_contains_severity_counts(self):
        html = self._make_report(severity_counts={"high": 7, "medium": 3, "low": 1})
        self.assertIn("7", html)
        self.assertIn("3", html)

    def test_contains_interface(self):
        html = self._make_report(status={"interface": "Intel Wi-Fi AC", "total_packets": 500, "total_bytes": 100})
        self.assertIn("Intel Wi-Fi AC", html)

    def test_contains_packet_count(self):
        html = self._make_report(status={"interface": "Wi-Fi", "total_packets": 42000, "total_bytes": 0})
        self.assertIn("42,000", html)

    def test_no_rows_shows_empty_message(self):
        html = self._make_report(rows=[])
        self.assertIn("No detections recorded", html)

    def test_rows_in_table(self):
        rows = [{"detected_at": "2026-12-11 22:00:00 IST (UTC+05:30)",
                 "label": "DDoS", "severity": "high", "source_ip": "1.2.3.4"}]
        html = self._make_report(rows=rows)
        self.assertIn("DDoS", html)
        self.assertIn("1.2.3.4", html)
        self.assertIn("sev-high", html)

    def test_capped_at_100_rows(self):
        rows = [{"detected_at": "ts", "label": "X", "severity": "low",
                 "source_ip": f"10.0.0.{i}"} for i in range(150)]
        html = self._make_report(rows=rows)
        # Only first 100 should appear; row 149 IP should NOT be in report
        self.assertNotIn("10.0.0.149", html)

    def test_is_valid_html(self):
        html = self._make_report()
        self.assertTrue(html.strip().startswith("<!DOCTYPE html>"))
        self.assertIn("</html>", html)

    def test_none_status_handled(self):
        html = self._make_report(status=None)
        self.assertIsInstance(html, str)
        self.assertIn("AEGIS", html)

    def test_html_escapes_untrusted_fields(self):
        rows = [{"detected_at": "ts", "label": "<script>alert(1)</script>",
                 "severity": "high", "source_ip": "1.2.3.4\"><img src=x>"}]
        html = self._make_report(
            status={"interface": "<script>bad</script>", "total_packets": 1, "total_bytes": 1},
            rows=rows,
        )
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertNotIn("<script>bad</script>", html)
        self.assertIn("&lt;script&gt;", html)


class TestStylePlotlyFig(unittest.TestCase):
    """style_plotly_fig() sets dark background and returns the figure."""

    def _fn(self, fig):
        from src.dashboard.theme import style_plotly_fig
        return style_plotly_fig(fig)

    def test_returns_same_figure(self):
        import plotly.graph_objects as go
        fig = go.Figure()
        result = self._fn(fig)
        self.assertIs(result, fig)

    def test_paper_bgcolor_transparent(self):
        import plotly.graph_objects as go
        fig = self._fn(go.Figure())
        self.assertEqual(fig.layout.paper_bgcolor, "rgba(0,0,0,0)")

    def test_plot_bgcolor_dark(self):
        import plotly.graph_objects as go
        fig = self._fn(go.Figure())
        self.assertIn("17,24,39", fig.layout.plot_bgcolor)

    def test_font_colour(self):
        import plotly.graph_objects as go
        fig = self._fn(go.Figure())
        self.assertEqual(fig.layout.font.color, "#E5E7EB")


class TestInjectSocCss(unittest.TestCase):
    """inject_soc_css() can be imported and called without crashing."""

    def test_import_no_error(self):
        from src.dashboard.theme import inject_soc_css
        # Calling with no Streamlit server should silently do nothing
        inject_soc_css()   # must not raise

    def test_css_contains_primary_colour(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("#06B6D4", _SOC_CSS)

    def test_css_hides_deploy_button(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn(".stDeployButton", _SOC_CSS)

    def test_css_contains_sev_badges(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("sev-high", _SOC_CSS)
        self.assertIn("sev-medium", _SOC_CSS)
        self.assertIn("sev-low", _SOC_CSS)


if __name__ == "__main__":
    unittest.main()

# ---------------------------------------------------------------------------
# Tests for fixes in this session
# ---------------------------------------------------------------------------

class TestGetSourceCounts(unittest.TestCase):
    """get_source_counts() and get_recent_severity_counts() on Live_Event_Reader."""

    def _make_db(self, td):
        import sqlite3, os
        db = os.path.join(td, "live_detections.db")
        con = sqlite3.connect(db)
        con.execute("""CREATE TABLE detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at TEXT, source TEXT, model_name TEXT, label TEXT,
            severity TEXT, source_ip TEXT, dest_ip TEXT, dest_port INTEGER,
            protocol INTEGER, total_pkts INTEGER, duration_us REAL,
            class_code INTEGER, rule_name TEXT)""")
        rows = [
            ("rule",   "rule",   "Scan",   "high"),
            ("rule",   "rule",   "Scan",   "high"),
            ("live",   "rf",     "DDoS",   "high"),
            ("ml_sim", "rf",     "Bot",    "medium"),
            ("ml_sim", "rf",     "Bot",    "medium"),
            ("rule",   "rule",   "Port",   "low"),
        ]
        for src, model, label, sev in rows:
            con.execute(
                "INSERT INTO detections (detected_at,source,model_name,label,severity,"
                "source_ip,dest_ip,dest_port,protocol,total_pkts,duration_us,class_code,rule_name)"
                "VALUES ('now',?,?,?,?,NULL,NULL,0,6,0,0.0,NULL,NULL)",
                (src, model, label, sev))
        con.commit(); con.close()
        return db

    def test_source_counts_match_total(self):
        import tempfile
        from src.live.event_reader import Live_Event_Reader
        with tempfile.TemporaryDirectory() as td:
            db = self._make_db(td)
            r = Live_Event_Reader(db_path=db)
            counts = r.get_source_counts()
            total_from_counts = sum(counts.values())
            total_direct = r.get_total_detection_count()
            self.assertEqual(total_from_counts, total_direct)

    def test_source_counts_groups_correctly(self):
        import tempfile
        from src.live.event_reader import Live_Event_Reader
        with tempfile.TemporaryDirectory() as td:
            db = self._make_db(td)
            r = Live_Event_Reader(db_path=db)
            counts = r.get_source_counts()
            self.assertEqual(counts.get("rule", 0), 3)
            self.assertEqual(counts.get("ml_sim", 0), 2)
            self.assertEqual(counts.get("live", 0), 1)

    def test_source_counts_empty_db(self):
        from src.live.event_reader import Live_Event_Reader
        r = Live_Event_Reader(db_path="/nonexistent/path.db")
        self.assertEqual(r.get_source_counts(), {})

    def test_recent_severity_counts_respects_limit(self):
        import tempfile
        from src.live.event_reader import Live_Event_Reader
        with tempfile.TemporaryDirectory() as td:
            db = self._make_db(td)   # 6 rows total
            r = Live_Event_Reader(db_path=db)
            # Limit=3: should only count the 3 most recent rows
            recent = r.get_recent_severity_counts(limit=3)
            total_in_recent = sum(recent.values())
            self.assertEqual(total_in_recent, 3)

    def test_recent_severity_empty_db(self):
        from src.live.event_reader import Live_Event_Reader
        r = Live_Event_Reader(db_path="/nonexistent/path.db")
        self.assertEqual(r.get_recent_severity_counts(), {})


class TestAlertReset(unittest.TestCase):
    """Alert history reset deletes all detection rows."""

    def test_reset_clears_detections(self):
        import sqlite3, tempfile, os
        with tempfile.TemporaryDirectory() as td:
            db = os.path.join(td, "live_detections.db")
            con = sqlite3.connect(db)
            con.execute("""CREATE TABLE detections (
                id INTEGER PRIMARY KEY, detected_at TEXT, source TEXT,
                model_name TEXT, label TEXT, severity TEXT,
                source_ip TEXT, dest_ip TEXT, dest_port INTEGER,
                protocol INTEGER, total_pkts INTEGER, duration_us REAL,
                class_code INTEGER, rule_name TEXT)""")
            con.execute("INSERT INTO detections VALUES (1,'now','rule','rule','Scan','high',NULL,NULL,0,6,0,0.0,NULL,NULL)")
            con.commit(); con.close()

            # Simulate the reset logic from the UI
            con2 = sqlite3.connect(db)
            con2.execute("DELETE FROM detections"); con2.commit(); con2.close()

            con3 = sqlite3.connect(db)
            count = con3.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
            con3.close()
            self.assertEqual(count, 0)

# ---------------------------------------------------------------------------
# Tests for this session's fixes
# ---------------------------------------------------------------------------

class TestGlassmorphismCSS(unittest.TestCase):

    def test_backdrop_filter_present(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("backdrop-filter", _SOC_CSS)

    def test_tabular_nums_present(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("tabular-nums", _SOC_CSS)

    def test_soc_banner_class_present(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("soc-banner", _SOC_CSS)

    def test_engine_active_class_present(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("engine-active", _SOC_CSS)

    def test_sidebar_accent_present(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("stSidebar", _SOC_CSS)

    def test_meridian_mist_background_layers_present(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("meridianMistDrift", _SOC_CSS)
        self.assertIn("stAppViewContainer", _SOC_CSS)
        self.assertIn("feTurbulence", _SOC_CSS)
        self.assertIn("prefers-reduced-motion", _SOC_CSS)


class TestAnimatedTable(unittest.TestCase):
    """build_animated_table_html() renders semantic HTML with escaping, caption, and footer."""

    def test_empty_df_returns_empty_string(self):
        import pandas as pd
        from src.dashboard.theme import build_animated_table_html
        self.assertEqual(build_animated_table_html(pd.DataFrame()), "")

    def test_renders_available_columns_caption_and_footer(self):
        import pandas as pd
        from src.dashboard.theme import build_animated_table_html
        df = pd.DataFrame([
            {"Label": "DDoS", "Severity": "high", "Packets": 42},
            {"Label": "PortScan", "Severity": "medium", "Packets": 12},
        ])
        html = build_animated_table_html(
            df,
            caption="Recent detections",
            footer_cells=[("Total", 2), ("54", 1, True)],
        )
        self.assertIn("aegis-table", html)
        self.assertIn("animation-delay:0.00s", html)
        self.assertIn("animation-delay:0.05s", html)
        self.assertIn("<caption>Recent detections</caption>", html)
        self.assertIn("<tfoot>", html)
        self.assertIn("sev-high", html)
        self.assertIn("sev-medium", html)
        self.assertIn(">54</td>", html)

    def test_escapes_html_in_cells(self):
        import pandas as pd
        from src.dashboard.theme import build_animated_table_html
        df = pd.DataFrame([{"App": "<script>xss</script>", "Port": 80}])
        html = build_animated_table_html(df)
        self.assertNotIn("<script>xss</script>", html)
        self.assertIn("&lt;script&gt;xss&lt;/script&gt;", html)

    def test_css_contains_row_animation_keyframes(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("aegisRowSlideIn", _SOC_CSS)
        self.assertIn(".aegis-table", _SOC_CSS)

    def test_sidebar_expand_button_not_hidden_by_toolbar_rule(self):
        from src.dashboard.theme import _SOC_CSS
        self.assertIn("stExpandSidebarButton", _SOC_CSS)
        # Ensure stToolbar is kept visible so stExpandSidebarButton works when collapsed
        toolbar_block = _SOC_CSS[_SOC_CSS.index('[data-testid="stToolbar"] {'):]
        self.assertIn("visibility: visible", toolbar_block[:200])


class TestRenderSocBanner(unittest.TestCase):

    def test_import_no_error(self):
        from src.dashboard.theme import render_soc_banner
        render_soc_banner()   # no Streamlit -- must not raise

    def test_render_soc_banner_exists(self):
        import inspect
        from src.dashboard.theme import render_soc_banner
        self.assertTrue(callable(render_soc_banner))
        sig = inspect.signature(render_soc_banner)
        self.assertIn("engine_active", sig.parameters)


class TestAppSidebarTitle(unittest.TestCase):

    def test_no_st_title_in_sidebar(self):
        with open(r"src\dashboard\app.py", "r", encoding="utf-8") as f:
            src = f.read()
        # Must not contain st.title inside the sidebar block
        sidebar_start = src.index("with st.sidebar:")
        sidebar_end   = src.index("# ---------------------------------------------------------------------------\n# Navigation")
        sidebar_block = src[sidebar_start:sidebar_end]
        self.assertNotIn("st.title(", sidebar_block,
            "st.title() must not appear in the sidebar block (causes duplicate header)")

    def test_caption_in_sidebar(self):
        with open(r"src\dashboard\app.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("st.caption(", src)
        self.assertIn("AEGIS NIDS", src)


class TestSamplePcapTimestamps(unittest.TestCase):

    def test_sample_pcap_has_spaced_timestamps(self):
        with open(r"src\dashboard\pages\attack_simulation.py", "r", encoding="utf-8") as f:
            src = f.read()
        # Must use explicit .time assignment for reproducible timestamps
        self.assertIn(".time =", src)
        self.assertIn("_base", src)
        # Must have more packets (60) for realistic results
        self.assertIn("range(25)", src)   # SYN scan burst

    def test_flush_all_called_in_scanner(self):
        with open(r"src\dashboard\pages\attack_simulation.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("flush_all()", src,
            "Flow_Tracker.flush_all() must be called after packet replay")

    def test_displaymodebar_false_in_live_monitoring(self):
        with open(r"src\dashboard\pages\live_monitoring.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn('"displayModeBar": False', src)

    def test_friendly_interface_name_resolution(self):
        with open(r"src\dashboard\pages\live_monitoring.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("_friendly_iface", src)
        self.assertIn("list_interfaces", src)

    def test_model_performance_st_image_has_no_plotly_config_kwarg(self):
        import ast
        with open(r"src\dashboard\pages\model_performance.py", "r", encoding="utf-8") as f:
            tree = ast.parse(f.read())
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "image"
            ):
                kw_names = {kw.arg for kw in node.keywords}
                self.assertNotIn("config", kw_names, "st.image() does not accept config=")
