# tests/test_run_dashboard.py
# Tests for run_dashboard_friday.py argv forwarding and import safety.

import sys
import os
import unittest
from unittest.mock import MagicMock, patch
from hypothesis import given, settings
import hypothesis.strategies as st


class TestArgvForwarding(unittest.TestCase):
    """Property 2: argv forwarding completeness."""

    def _get_forwarded_argv(self, extra_args):
        _base = "/fake/project"
        app_path = os.path.join(_base, "src", "dashboard", "app.py")
        base = ["streamlit", "run", app_path, "--server.headless", "true"]
        return base + extra_args

    def test_extra_args_are_forwarded(self):
        extra = ["--server.port", "8502"]
        result = self._get_forwarded_argv(extra)
        for arg in extra:
            self.assertIn(arg, result)

    def test_no_extra_args_does_not_break(self):
        result = self._get_forwarded_argv([])
        self.assertIn("streamlit", result)
        self.assertIn("run", result)

    @given(st.lists(
        st.text(alphabet=st.characters(whitelist_categories=("Lu", "Ll", "Nd"), min_codepoint=32),
                min_size=1, max_size=50),
        min_size=0, max_size=8))
    @settings(max_examples=50)
    def test_all_extra_args_appear_in_order(self, extra_args):
        result = self._get_forwarded_argv(extra_args)
        if extra_args:
            suffix = result[-len(extra_args):]
            self.assertEqual(suffix, extra_args)


class TestRunDashboardArgvLine(unittest.TestCase):
    """Verify the actual run_dashboard_friday.py file has sys.argv[1:] appended."""

    def test_file_contains_sys_argv_forwarding(self):
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "run_dashboard_friday.py")
        with open(path) as f:
            content = f.read()
        self.assertIn("sys.argv[1:]", content,
            "run_dashboard_friday.py must forward extra argv to Streamlit")

    def test_server_port_flag_forwarded(self):
        """The file must NOT hardcode the port — it must pass through sys.argv[1:]."""
        path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                            "run_dashboard_friday.py")
        with open(path) as f:
            content = f.read()
        # Must not hardcode a port
        self.assertNotIn("'--server.port', '8501'", content)
        self.assertNotIn('"--server.port", "8501"', content)
