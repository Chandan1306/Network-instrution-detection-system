# tests/test_launch_app.py
# Tests for launch_app.py helpers.
# All tests use mocks — no real processes or long-running operations.
#
# **Validates: Requirements 1.4**

import socket
import unittest
from unittest.mock import MagicMock, patch

from hypothesis import given, settings
import hypothesis.strategies as st


# ---------------------------------------------------------------------------
# Property 1: find_free_port always returns a port in [1024, 65535]
# ---------------------------------------------------------------------------

class TestFindFreePort(unittest.TestCase):

    def test_returns_8501_when_free(self):
        """When 8501 is available, find_free_port returns 8501."""
        import launch_app

        mock_sock = MagicMock()
        mock_sock.__enter__ = lambda s: s
        mock_sock.__exit__ = MagicMock(return_value=False)
        mock_sock.bind.return_value = None  # bind succeeds

        with patch("launch_app.socket.socket", return_value=mock_sock):
            port = launch_app.find_free_port()

        self.assertEqual(port, 8501)
        self.assertGreaterEqual(port, 1024)
        self.assertLessEqual(port, 65535)

    def test_fallback_port_in_range_when_8501_busy(self):
        """When 8501 is busy, the fallback OS-assigned port is in [1024, 65535]."""
        import launch_app

        mock_sock_8501 = MagicMock()
        mock_sock_8501.__enter__ = lambda s: s
        mock_sock_8501.__exit__ = MagicMock(return_value=False)
        mock_sock_8501.bind.side_effect = OSError("address in use")

        mock_sock_ephemeral = MagicMock()
        mock_sock_ephemeral.__enter__ = lambda s: s
        mock_sock_ephemeral.__exit__ = MagicMock(return_value=False)
        mock_sock_ephemeral.getsockname.return_value = ("", 54321)

        call_count = [0]

        def mock_socket_constructor(*args, **kwargs):
            call_count[0] += 1
            return mock_sock_8501 if call_count[0] == 1 else mock_sock_ephemeral

        with patch("launch_app.socket.socket", side_effect=mock_socket_constructor):
            port = launch_app.find_free_port()

        self.assertEqual(port, 54321)
        self.assertGreaterEqual(port, 1024)
        self.assertLessEqual(port, 65535)

    def test_port_range_invariant_always_holds(self):
        """
        Parametric check: regardless of which path is taken,
        find_free_port() always returns a value in [1024, 65535].
        """
        import launch_app

        # Test both: 8501-free path and busy-with-fallback path
        for mock_port in [8501, 49152, 65000, 1024, 65535]:
            mock_sock_primary = MagicMock()
            mock_sock_primary.__enter__ = lambda s: s
            mock_sock_primary.__exit__ = MagicMock(return_value=False)

            if mock_port == 8501:
                # Simulate 8501 free: first socket bind succeeds
                mock_sock_primary.bind.return_value = None
                with patch("launch_app.socket.socket", return_value=mock_sock_primary):
                    port = launch_app.find_free_port()
                self.assertEqual(port, 8501)
            else:
                # Simulate 8501 busy, fallback returns mock_port
                mock_sock_primary.bind.side_effect = OSError

                mock_sock_fallback = MagicMock()
                mock_sock_fallback.__enter__ = lambda s: s
                mock_sock_fallback.__exit__ = MagicMock(return_value=False)
                mock_sock_fallback.getsockname.return_value = ("", mock_port)

                call_count = [0]

                def side_effect(*args, **kwargs):
                    call_count[0] += 1
                    return mock_sock_primary if call_count[0] == 1 else mock_sock_fallback

                with patch("launch_app.socket.socket", side_effect=side_effect):
                    port = launch_app.find_free_port()

                self.assertEqual(port, mock_port)

            self.assertGreaterEqual(
                port, 1024,
                msg=f"Port {port} is below 1024 for mock_port={mock_port}"
            )
            self.assertLessEqual(
                port, 65535,
                msg=f"Port {port} is above 65535 for mock_port={mock_port}"
            )


# ---------------------------------------------------------------------------
# Hypothesis property test: port range invariant over arbitrary fallback ports
# ---------------------------------------------------------------------------

class TestFindFreePortHypothesis(unittest.TestCase):

    @given(st.integers(min_value=1024, max_value=65535))
    @settings(max_examples=50)
    def test_fallback_port_always_in_valid_range(self, mock_port: int):
        """
        **Validates: Requirements 1.4**

        For any OS-assigned port in [1024, 65535], find_free_port() returns
        a value that satisfies the same range invariant regardless of the
        internal path taken (8501 free vs busy).
        """
        import launch_app

        mock_sock_8501 = MagicMock()
        mock_sock_8501.__enter__ = lambda s: s
        mock_sock_8501.__exit__ = MagicMock(return_value=False)
        mock_sock_8501.bind.side_effect = OSError("address in use")

        mock_sock_fallback = MagicMock()
        mock_sock_fallback.__enter__ = lambda s: s
        mock_sock_fallback.__exit__ = MagicMock(return_value=False)
        mock_sock_fallback.getsockname.return_value = ("", mock_port)

        call_count = [0]

        def socket_factory(*args, **kwargs):
            call_count[0] += 1
            return mock_sock_8501 if call_count[0] == 1 else mock_sock_fallback

        with patch("launch_app.socket.socket", side_effect=socket_factory):
            port = launch_app.find_free_port()

        assert 1024 <= port <= 65535, (
            f"find_free_port() returned {port}, which is outside [1024, 65535]"
        )
        assert port == mock_port, (
            f"Expected fallback port {mock_port} but got {port}"
        )


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# Additional imports needed by tasks 8.2–8.5
# ---------------------------------------------------------------------------
import os
import signal
import subprocess
import tempfile


# ---------------------------------------------------------------------------
# Task 8.2: wait_for_server unit tests
# ---------------------------------------------------------------------------

class TestWaitForServer(unittest.TestCase):

    def test_returns_true_on_first_200(self):
        """Returns True immediately when first HTTP 200 response arrives."""
        import launch_app

        mock_resp = MagicMock()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_resp.status = 200

        with patch("launch_app.urllib.request.urlopen", return_value=mock_resp):
            with patch("launch_app.time.sleep"):
                result = launch_app.wait_for_server(8501, timeout=5)

        self.assertTrue(result)

    def test_returns_false_after_all_attempts_fail(self):
        """Returns False when all poll attempts raise exceptions."""
        import launch_app

        with patch("launch_app.urllib.request.urlopen",
                   side_effect=OSError("refused")):
            with patch("launch_app.time.sleep"):
                result = launch_app.wait_for_server(8501, timeout=3)

        self.assertFalse(result)

    def test_retries_on_non_200(self):
        """Returns False if server always returns a non-200 status."""
        import launch_app

        mock_resp = MagicMock()
        mock_resp.__enter__ = lambda s: s
        mock_resp.__exit__ = MagicMock(return_value=False)
        mock_resp.status = 503

        with patch("launch_app.urllib.request.urlopen", return_value=mock_resp):
            with patch("launch_app.time.sleep"):
                result = launch_app.wait_for_server(8501, timeout=2)

        self.assertFalse(result)


# ---------------------------------------------------------------------------
# Task 8.3: start_streamlit unit tests
# ---------------------------------------------------------------------------

class TestStartStreamlit(unittest.TestCase):

    def test_builds_correct_argv(self):
        """start_streamlit passes the right args including --server.port."""
        import launch_app

        mock_proc = MagicMock()
        with patch("launch_app.subprocess.Popen", return_value=mock_proc) as mock_popen:
            proc = launch_app.start_streamlit(8502)

        args_called = mock_popen.call_args[0][0]
        self.assertIn("--server.port", args_called)
        port_idx = args_called.index("--server.port")
        self.assertEqual(args_called[port_idx + 1], "8502")
        self.assertIn("--server.address", args_called)
        self.assertIn("127.0.0.1", args_called)
        self.assertIn("--server.headless", args_called)
        self.assertIn("--browser.gatherUsageStats", args_called)

    def test_uses_create_no_window_on_windows(self):
        """On Windows, CREATE_NO_WINDOW creationflag is set."""
        import launch_app

        mock_proc = MagicMock()
        with patch("launch_app.subprocess.Popen", return_value=mock_proc) as mock_popen:
            with patch("launch_app.sys.platform", "win32"):
                launch_app.start_streamlit(8501)

        kwargs = mock_popen.call_args[1]
        self.assertIn("creationflags", kwargs)
        self.assertEqual(kwargs["creationflags"], subprocess.CREATE_NO_WINDOW)

    def test_stores_proc_in_global(self):
        """The returned Popen object is stored in launch_app._STREAMLIT_PROC."""
        import launch_app

        mock_proc = MagicMock()
        with patch("launch_app.subprocess.Popen", return_value=mock_proc):
            launch_app.start_streamlit(8501)

        self.assertIs(launch_app._STREAMLIT_PROC, mock_proc)


# ---------------------------------------------------------------------------
# Task 8.4: _shutdown unit tests
# ---------------------------------------------------------------------------

class TestShutdown(unittest.TestCase):

    def setUp(self):
        import launch_app
        # Reset global state before each test
        launch_app._STREAMLIT_PROC = None

    def test_terminates_running_streamlit_proc(self):
        """_shutdown calls terminate() on a running Streamlit process."""
        import launch_app

        mock_proc = MagicMock()
        mock_proc.poll.return_value = None   # process is alive
        launch_app._STREAMLIT_PROC = mock_proc

        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("launch_app._PID_FILE", pid_path):
                launch_app._shutdown()

        mock_proc.terminate.assert_called_once()
        self.assertIsNone(launch_app._STREAMLIT_PROC)

    def test_does_not_terminate_stopped_proc(self):
        """_shutdown does not call terminate() on an already-stopped process."""
        import launch_app

        mock_proc = MagicMock()
        mock_proc.poll.return_value = 0   # process already exited
        launch_app._STREAMLIT_PROC = mock_proc

        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("launch_app._PID_FILE", pid_path):
                launch_app._shutdown()

        mock_proc.terminate.assert_not_called()

    def test_kills_capture_pid_and_removes_file(self):
        """_shutdown kills the capture PID and deletes the PID file."""
        import launch_app

        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with open(pid_path, "w") as f:
                f.write("77777")
            killed = []
            with patch("launch_app._PID_FILE", pid_path):
                with patch("launch_app.os.kill",
                           side_effect=lambda pid, sig: killed.append((pid, sig))):
                    launch_app._shutdown()

            self.assertIn((77777, signal.SIGTERM), killed)
            self.assertFalse(os.path.exists(pid_path))


# ---------------------------------------------------------------------------
# Task 8.5: Import smoke test
# ---------------------------------------------------------------------------

class TestLaunchAppImport(unittest.TestCase):

    def test_import_does_not_spawn_process(self):
        """Importing launch_app must not spawn any subprocess or open any window."""
        # Already imported — verify no subprocess was spawned at module level
        import launch_app
        self.assertIsNone(launch_app._STREAMLIT_PROC)

    def test_module_has_expected_symbols(self):
        """launch_app exports the expected public API."""
        import launch_app
        for sym in ["find_free_port", "start_streamlit", "wait_for_server",
                    "_shutdown", "main", "_STREAMLIT_PROC", "_PID_FILE",
                    "_DASHBOARD_SCRIPT", "_PROJECT_ROOT"]:
            self.assertTrue(hasattr(launch_app, sym),
                f"launch_app missing expected symbol: {sym}")

    def test_pid_file_path_inside_reports_friday(self):
        """_PID_FILE is under reports_friday/ in the project root."""
        import launch_app
        self.assertIn("reports_friday", launch_app._PID_FILE)
        self.assertTrue(launch_app._PID_FILE.endswith("live_capture.pid"))

    def test_dashboard_script_exists(self):
        """_DASHBOARD_SCRIPT points to an existing run_dashboard_friday.py."""
        import launch_app
        self.assertTrue(os.path.isfile(launch_app._DASHBOARD_SCRIPT),
            f"Dashboard script not found: {launch_app._DASHBOARD_SCRIPT}")

# ---------------------------------------------------------------------------
# Tests for ALLOW_DOWNLOADS fix
# ---------------------------------------------------------------------------

class TestAllowDownloads(unittest.TestCase):

    def test_allow_downloads_set_before_start(self):
        """ALLOW_DOWNLOADS must be set in settings before webview.start() is called."""
        import launch_app
        with open(r"launch_app.py", "r", encoding="utf-8") as f:
            src = f.read()
        # Verify the key is set
        self.assertIn('webview.settings["ALLOW_DOWNLOADS"]', src)
        # Verify it comes before webview.start()
        idx_setting = src.index('webview.settings["ALLOW_DOWNLOADS"]')
        idx_start   = src.index("webview.start()")
        self.assertLess(idx_setting, idx_start,
            "ALLOW_DOWNLOADS must be set before webview.start()")

    def test_allow_downloads_guarded_by_try_except(self):
        """The settings assignment is wrapped in try/except for older pywebview."""
        with open(r"launch_app.py", "r", encoding="utf-8") as f:
            src = f.read()
        # Find block around the setting
        idx = src.index('webview.settings["ALLOW_DOWNLOADS"]')
        context = src[max(0, idx-50):idx+80]
        self.assertIn("try:", context)
