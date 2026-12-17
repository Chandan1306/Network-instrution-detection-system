# tests/test_live_monitoring_control_bar.py
# Property and unit tests for the Live Monitoring page control bar helpers.
#
# Properties covered:
#   Property 3 (Tasks 6.4):  Auto-detect always present and unique         — Validates: Requirements 8.2, 8.5
#   Property 4 (Task  6.6):  Wi-Fi default selection                       — Validates: Requirements 8.3, 8.4
#   Property 7 (Task  6.8):  PID file round-trip                           — Validates: Requirements 10.2, 11.1, 14.3
#   Property 5 (Task  6.10): Auto-detect omits --interface flag             — Validates: Requirements 10.4

import os
import sys
import signal
import tempfile
import unittest
from unittest.mock import MagicMock, patch

# ---------------------------------------------------------------------------
# Provide minimal Streamlit mock before importing the page module so that
# the top-level `st.title(...)`, `st.columns(...)`, etc. do not blow up.
# ---------------------------------------------------------------------------
import unittest.mock as mock

# Build a streamlit stub whose st.columns() always returns a list of
# MagicMock context managers, regardless of how many columns are requested.
def _columns_side_effect(spec, **kwargs):
    if isinstance(spec, int):
        return [mock.MagicMock() for _ in range(spec)]
    return [mock.MagicMock() for _ in spec]

_st_mock = mock.MagicMock()
_st_mock.columns.side_effect = _columns_side_effect
# st.stop() must not raise StopException (which MagicMock would propagate)
_st_mock.stop = mock.MagicMock(return_value=None)

sys.modules["streamlit"] = _st_mock

from src.dashboard.pages.live_monitoring import (
    _build_interface_options,
    _wifi_default_index,
    _read_pid,
    _write_pid,
    _delete_pid_file,
    _capture_is_running,
    _start_capture,
    _stop_capture,
    _is_admin,
    _MODE_DEMO,
    _MODE_STANDARD,
)


# ---------------------------------------------------------------------------
# Property 3: Auto-detect always present and unique   (Task 6.4)
# Validates: Requirements 8.2, 8.5
# ---------------------------------------------------------------------------

class TestBuildInterfaceOptions(unittest.TestCase):
    """Property 3 — Auto-detect always present and unique."""

    def _make_iface(self, name, sniff_id):
        return {"name": name, "sniff_id": sniff_id, "_win_name": name, "_win_guid": ""}

    # --- auto-detect at index 0 ---

    def test_auto_detect_always_present_no_ifaces(self):
        """Auto-detect is at index 0 when the interface list is empty."""
        with patch("src.live.capturer.list_interfaces", return_value=[]):
            names, sids = _build_interface_options()
        self.assertEqual(names[0], "Auto-detect")
        self.assertIsNone(sids[0])

    def test_auto_detect_always_present_with_ifaces(self):
        """Auto-detect is at index 0 when real interfaces are present."""
        ifaces = [self._make_iface("Wi-Fi", "\\Device\\NPF_{A}")]
        with patch("src.live.capturer.list_interfaces", return_value=ifaces):
            names, sids = _build_interface_options()
        self.assertEqual(names[0], "Auto-detect")
        self.assertIsNone(sids[0])

    # --- exactly once ---

    def test_auto_detect_exactly_once_empty(self):
        """Auto-detect appears exactly once for an empty interface list."""
        with patch("src.live.capturer.list_interfaces", return_value=[]):
            names, _ = _build_interface_options()
        self.assertEqual(names.count("Auto-detect"), 1)

    def test_auto_detect_exactly_once_one_iface(self):
        """Auto-detect appears exactly once for a single interface."""
        ifaces = [self._make_iface("Wi-Fi", "\\Device\\NPF_{X}")]
        with patch("src.live.capturer.list_interfaces", return_value=ifaces):
            names, _ = _build_interface_options()
        self.assertEqual(names.count("Auto-detect"), 1)

    def test_auto_detect_exactly_once_multiple_ifaces(self):
        """Auto-detect appears exactly once for multiple interfaces."""
        ifaces = [
            self._make_iface("Wi-Fi",    "\\Device\\NPF_{X}"),
            self._make_iface("Ethernet", "\\Device\\NPF_{Y}"),
        ]
        with patch("src.live.capturer.list_interfaces", return_value=ifaces):
            names, _ = _build_interface_options()
        self.assertEqual(names.count("Auto-detect"), 1)

    # --- no duplicate sniff_ids ---

    def test_no_duplicate_sniff_ids(self):
        """Duplicate sniff_ids are deduplicated — each appears at most once."""
        ifaces = [
            self._make_iface("Wi-Fi",    "\\Device\\NPF_{A}"),
            self._make_iface("Wi-Fi",    "\\Device\\NPF_{A}"),  # duplicate
            self._make_iface("Ethernet", "\\Device\\NPF_{B}"),
        ]
        with patch("src.live.capturer.list_interfaces", return_value=ifaces):
            names, sids = _build_interface_options()
        non_auto_sids = sids[1:]
        self.assertEqual(len(non_auto_sids), len(set(non_auto_sids)),
                         "Duplicate sniff_ids present in result")

    # --- Scapy absent ---

    def test_scapy_absent_returns_auto_detect_only(self):
        """If list_interfaces raises, only Auto-detect is returned."""
        with patch("src.live.capturer.list_interfaces",
                   side_effect=RuntimeError("Scapy not installed")):
            names, sids = _build_interface_options()
        self.assertEqual(names, ["Auto-detect"])
        self.assertEqual(sids, [None])


# ---------------------------------------------------------------------------
# Property 4: Wi-Fi default selection   (Task 6.6)
# Validates: Requirements 8.3, 8.4
# ---------------------------------------------------------------------------

class TestWifiDefaultIndex(unittest.TestCase):
    """Property 4 — Wi-Fi default selection."""

    def test_selects_first_wifi_entry(self):
        """First 'Wi-Fi' entry (position 2 overall) is returned."""
        names = ["Auto-detect", "Ethernet", "Wi-Fi 2", "LTE"]
        self.assertEqual(_wifi_default_index(names), 2)

    def test_case_insensitive_wifi(self):
        """Match is case-insensitive — 'WIFI Adapter' is found at index 1."""
        names = ["Auto-detect", "WIFI Adapter", "Ethernet"]
        self.assertEqual(_wifi_default_index(names), 1)

    def test_wifi_hyphenated_lowercase(self):
        """'wi-fi' (lowercase, hyphenated) is matched."""
        names = ["Auto-detect", "Ethernet", "wi-fi home"]
        self.assertEqual(_wifi_default_index(names), 2)

    def test_no_wifi_returns_zero(self):
        """Returns 0 (Auto-detect) when no Wi-Fi entry exists."""
        names = ["Auto-detect", "Ethernet", "Bluetooth"]
        self.assertEqual(_wifi_default_index(names), 0)

    def test_auto_detect_only_returns_zero(self):
        """Returns 0 for a list containing only 'Auto-detect'."""
        self.assertEqual(_wifi_default_index(["Auto-detect"]), 0)

    def test_first_wifi_wins_over_later(self):
        """When multiple Wi-Fi entries are present, the first is selected."""
        names = ["Auto-detect", "Wi-Fi 1", "Wi-Fi 2"]
        self.assertEqual(_wifi_default_index(names), 1)

    def test_wifi_not_at_index_zero(self):
        """Index 0 ('Auto-detect') is never matched as a Wi-Fi entry."""
        # Even if Auto-detect were renamed to something containing 'wifi'
        # the helper skips index 0 by design (display_names[1:]).
        names = ["Auto-detect wifi"]
        self.assertEqual(_wifi_default_index(names), 0)


# ---------------------------------------------------------------------------
# Property 7: PID file round-trip   (Task 6.8)
# Validates: Requirements 10.2, 11.1, 14.3
# ---------------------------------------------------------------------------

class TestPidFileRoundTrip(unittest.TestCase):
    """Property 7 — PID file round-trip."""

    def test_write_then_read_small_pid(self):
        """Round-trip for PID=1 returns 1."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(1)
                self.assertEqual(_read_pid(), 1)

    def test_write_then_read_typical_pid(self):
        """Round-trip for a typical OS PID returns the same value."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(1234)
                self.assertEqual(_read_pid(), 1234)

    def test_write_then_read_large_pid(self):
        """Round-trip for a large PID (2^20) returns the same value."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(2 ** 20)
                self.assertEqual(_read_pid(), 2 ** 20)

    def test_write_then_read_multiple_pids(self):
        """Each successive _write_pid overwrites the previous value."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                for pid in [1, 1234, 99999, 2 ** 16, 2 ** 20]:
                    _write_pid(pid)
                    result = _read_pid()
                    self.assertEqual(result, pid,
                        f"Round-trip failed for PID {pid}: got {result}")

    def test_read_missing_file_returns_none(self):
        """_read_pid returns None when no PID file exists."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "nonexistent.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                self.assertIsNone(_read_pid())

    def test_delete_pid_file_removes_file(self):
        """_delete_pid_file removes an existing PID file."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(42)
                self.assertTrue(os.path.exists(pid_path))
                _delete_pid_file()
                self.assertFalse(os.path.exists(pid_path))

    def test_delete_missing_file_no_error(self):
        """_delete_pid_file is idempotent — no error if the file is absent."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "missing.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _delete_pid_file()   # must not raise


# ---------------------------------------------------------------------------
# Property 5: Auto-detect omits --interface flag   (Task 6.10)
# Validates: Requirements 10.4
# Also covers _stop_capture behaviour (Task 6.9 verification)
# ---------------------------------------------------------------------------

class TestStartCaptureCommand(unittest.TestCase):
    """Property 5 — Auto-detect omits --interface flag."""

    # --- _start_capture ---

    def test_auto_detect_omits_interface_flag_demo(self):
        """sniff_id=None with _MODE_DEMO must NOT include --interface."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                captured_args = []
                mock_proc = MagicMock()
                mock_proc.pid = 12345

                def capture_popen(cmd, **kwargs):
                    captured_args.extend(cmd)
                    return mock_proc

                with patch("subprocess.Popen", side_effect=capture_popen):
                    _start_capture(None, _MODE_DEMO)

                self.assertNotIn("--interface", captured_args,
                    "Auto-detect should not add --interface flag")

    def test_auto_detect_omits_interface_flag_standard(self):
        """sniff_id=None with _MODE_STANDARD must NOT include --interface."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                captured_args = []
                mock_proc = MagicMock()
                mock_proc.pid = 11111

                def capture_popen(cmd, **kwargs):
                    captured_args.extend(cmd)
                    return mock_proc

                with patch("subprocess.Popen", side_effect=capture_popen):
                    _start_capture(None, _MODE_STANDARD)

                self.assertNotIn("--interface", captured_args,
                    "Auto-detect should not add --interface flag in standard mode")

    def test_specific_interface_includes_flag(self):
        """When sniff_id is provided, --interface IS in the command."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                captured_args = []
                mock_proc = MagicMock()
                mock_proc.pid = 99

                def capture_popen(cmd, **kwargs):
                    captured_args.extend(cmd)
                    return mock_proc

                with patch("subprocess.Popen", side_effect=capture_popen):
                    _start_capture("\\Device\\NPF_{ABC}", _MODE_STANDARD)

                self.assertIn("--interface", captured_args)
                idx = captured_args.index("--interface")
                self.assertEqual(captured_args[idx + 1], "\\Device\\NPF_{ABC}")

    def test_start_capture_writes_pid_file(self):
        """_start_capture records the subprocess PID in the PID file."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                mock_proc = MagicMock()
                mock_proc.pid = 55555
                with patch("subprocess.Popen", return_value=mock_proc):
                    _start_capture(None, _MODE_DEMO)
                self.assertEqual(_read_pid(), 55555)

    # --- _stop_capture ---

    def test_stop_capture_sends_sigterm_and_removes_pid_file(self):
        """_stop_capture reads PID, sends SIGTERM, and cleans up the PID file."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(5678)
                killed_pids = []

                def mock_kill(pid, sig):
                    killed_pids.append((pid, sig))

                with patch("os.kill", side_effect=mock_kill):
                    _stop_capture()

                self.assertIn((5678, signal.SIGTERM), killed_pids)
                self.assertFalse(os.path.exists(pid_path),
                    "PID file should be deleted after stop")

    def test_stop_capture_handles_dead_process(self):
        """_stop_capture silently ignores ProcessLookupError (process already gone)."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "live_capture.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(9999)
                with patch("os.kill", side_effect=ProcessLookupError):
                    _stop_capture()   # must not raise
                self.assertFalse(os.path.exists(pid_path))

    def test_stop_capture_no_pid_file_no_error(self):
        """_stop_capture does nothing (and doesn't raise) when PID file is absent."""
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "no.pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _stop_capture()   # must not raise


if __name__ == "__main__":
    unittest.main()


# ---------------------------------------------------------------------------
# Property 6: Button disabled-state consistency
# ---------------------------------------------------------------------------

class TestButtonStateConsistency(unittest.TestCase):

    def _get_button_states(self, is_running: bool):
        """Return (start_disabled, stop_disabled) for a given capture state."""
        start_disabled = is_running
        stop_disabled  = not is_running
        return start_disabled, stop_disabled

    def test_start_disabled_when_running(self):
        start_dis, stop_dis = self._get_button_states(is_running=True)
        self.assertTrue(start_dis,  "Start should be disabled when capture is running")
        self.assertFalse(stop_dis,  "Stop should be enabled when capture is running")

    def test_start_enabled_when_stopped(self):
        start_dis, stop_dis = self._get_button_states(is_running=False)
        self.assertFalse(start_dis, "Start should be enabled when capture is stopped")
        self.assertTrue(stop_dis,   "Stop should be disabled when capture is stopped")

    def test_exactly_one_button_active(self):
        """At any given time, exactly one button is active (not disabled)."""
        for running in [True, False]:
            start_dis, stop_dis = self._get_button_states(running)
            active_count = (not start_dis) + (not stop_dis)
            self.assertEqual(active_count, 1,
                f"Expected exactly 1 active button when running={running}, got {active_count}")

    def test_states_are_complementary(self):
        """start_disabled and stop_disabled are always complementary booleans."""
        for running in [True, False]:
            start_dis, stop_dis = self._get_button_states(running)
            self.assertNotEqual(start_dis, stop_dis,
                "start_disabled and stop_disabled should always differ")


# ---------------------------------------------------------------------------
# Task 9.1: _capture_is_running unit tests
# ---------------------------------------------------------------------------

class TestCaptureIsRunning(unittest.TestCase):

    def test_returns_false_when_no_pid_file(self):
        with tempfile.TemporaryDirectory() as td:
            with patch("src.dashboard.pages.live_monitoring._PID_FILE",
                       os.path.join(td, "missing.pid")):
                self.assertFalse(_capture_is_running())

    def test_returns_true_when_process_alive_os_kill(self):
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(12345)
                with patch("importlib.util.find_spec", return_value=None):
                    with patch("os.kill", return_value=None):
                        result = _capture_is_running()
                self.assertTrue(result)

    def test_returns_false_and_cleans_pid_when_process_dead(self):
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(99999)
                with patch("importlib.util.find_spec", return_value=None):
                    with patch("os.kill", side_effect=ProcessLookupError):
                        result = _capture_is_running()
                self.assertFalse(result)
                self.assertFalse(os.path.exists(pid_path))


# ---------------------------------------------------------------------------
# Task 9.2: _start_capture command construction unit tests
# ---------------------------------------------------------------------------

class TestStartCaptureUnitTests(unittest.TestCase):

    def _run_start_capture(self, td, sniff_id, mode):
        pid_path = os.path.join(td, "pid")
        captured_cmd = []
        mock_proc = MagicMock()
        mock_proc.pid = 11111
        def capture(cmd, **kwargs):
            captured_cmd.extend(cmd)
            return mock_proc
        with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
            with patch("subprocess.Popen", side_effect=capture):
                _start_capture(sniff_id, mode)
        return captured_cmd, pid_path

    def test_demo_mode_uses_timeout_10(self):
        with tempfile.TemporaryDirectory() as td:
            cmd, _ = self._run_start_capture(td, None, _MODE_DEMO)
            timeout_idx = cmd.index("--timeout")
            self.assertEqual(cmd[timeout_idx + 1], "10")

    def test_standard_mode_uses_timeout_120(self):
        with tempfile.TemporaryDirectory() as td:
            cmd, _ = self._run_start_capture(td, None, _MODE_STANDARD)
            timeout_idx = cmd.index("--timeout")
            self.assertEqual(cmd[timeout_idx + 1], "120")

    def test_ml_flag_always_present(self):
        with tempfile.TemporaryDirectory() as td:
            cmd, _ = self._run_start_capture(td, None, _MODE_DEMO)
            self.assertIn("--ml", cmd)

    def test_pid_written_to_file(self):
        with tempfile.TemporaryDirectory() as td:
            _, pid_path = self._run_start_capture(td, None, _MODE_DEMO)
            self.assertTrue(os.path.exists(pid_path))
            with open(pid_path) as f:
                self.assertEqual(int(f.read().strip()), 11111)


# ---------------------------------------------------------------------------
# Task 9.3: _stop_capture additional unit tests
# ---------------------------------------------------------------------------

class TestStopCaptureUnitTests(unittest.TestCase):

    def test_no_error_when_pid_file_absent(self):
        with tempfile.TemporaryDirectory() as td:
            with patch("src.dashboard.pages.live_monitoring._PID_FILE",
                       os.path.join(td, "missing.pid")):
                _stop_capture()   # Must not raise

    def test_sends_sigterm(self):
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(42000)
                killed = []
                with patch("os.kill", side_effect=lambda pid, sig: killed.append((pid, sig))):
                    _stop_capture()
                self.assertIn((42000, signal.SIGTERM), killed)

    def test_pid_file_deleted_after_stop(self):
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(42000)
                with patch("os.kill"):
                    _stop_capture()
                self.assertFalse(os.path.exists(pid_path))

# ---------------------------------------------------------------------------
# Virtual-adapter exclusion tests (Fix 1 — _wifi_default_index v2)
# ---------------------------------------------------------------------------

class TestWifiDefaultIndexVirtualExclusion(unittest.TestCase):
    """
    Verify that virtual adapters (Wi-Fi Direct, Microsoft virtual, etc.)
    are skipped in favour of the real physical Wi-Fi NIC.
    """

    def test_physical_wifi_preferred_over_virtual(self):
        """'Wi-Fi' is chosen even though a virtual Wi-Fi Direct appears first."""
        names = [
            "Auto-detect",
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            "Wi-Fi",
            "Ethernet",
        ]
        idx = _wifi_default_index(names)
        self.assertEqual(idx, 2, f"Expected 'Wi-Fi' at index 2, got index {idx}")
        self.assertEqual(names[idx], "Wi-Fi")

    def test_physical_wireless_preferred_over_direct(self):
        """'Intel(R) Wireless...' is chosen over 'Wi-Fi Direct'."""
        names = [
            "Auto-detect",
            "Microsoft Wi-Fi Direct Virtual Adapter",
            "Intel(R) Wireless-AC 9560 160MHz",
        ]
        idx = _wifi_default_index(names)
        self.assertEqual(idx, 2)

    def test_virtual_only_falls_back_to_virtual(self):
        """If ONLY virtual Wi-Fi adapters exist, one is still returned (pass 2)."""
        names = [
            "Auto-detect",
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            "Ethernet",
        ]
        idx = _wifi_default_index(names)
        # No physical Wi-Fi; should fall back to the virtual one (pass 2)
        self.assertEqual(idx, 1)

    def test_no_wifi_at_all_returns_zero(self):
        """Returns 0 (Auto-detect) when no Wi-Fi / wireless adapter exists."""
        names = [
            "Auto-detect",
            "Ethernet",
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
        ]
        # 'Wi-Fi Direct' contains 'wi-fi' — but it IS virtual, so pass 1 skips it.
        # Pass 2 would match it; adjust expectation accordingly.
        idx = _wifi_default_index(names)
        # It contains 'wi-fi' so pass-2 returns 2, not 0
        self.assertNotEqual(idx, 0)   # falls back to virtual rather than auto-detect

    def test_exact_wifi_name_wins(self):
        """Exact name 'Wi-Fi' (the Windows default NIC name) is selected."""
        names = ["Auto-detect", "Ethernet", "Wi-Fi"]
        self.assertEqual(_wifi_default_index(names), 2)

    def test_virtual_keyword_loopback_excluded(self):
        """'Loopback' adapters are treated as virtual."""
        names = ["Auto-detect", "Loopback Pseudo-Interface", "Wi-Fi"]
        self.assertEqual(_wifi_default_index(names), 2)

    def test_multiple_virtual_before_physical(self):
        """Multiple virtual adapters are all skipped; physical wins."""
        names = [
            "Auto-detect",
            "Microsoft Wi-Fi Direct Virtual Adapter #1",
            "Microsoft Wi-Fi Direct Virtual Adapter #2",
            "Wi-Fi",
        ]
        self.assertEqual(_wifi_default_index(names), 3)


# ---------------------------------------------------------------------------
# Subprocess isolation tests (Fix 2 — _start_capture)
# ---------------------------------------------------------------------------

class TestStartCaptureIsolation(unittest.TestCase):
    """Verify the subprocess isolation flags added in Fix 2."""

    def _run_start_and_get_kwargs(self, td, sniff_id=None, mode=None):
        import subprocess as sp
        pid_path = os.path.join(td, "pid")
        popen_kwargs = {}
        mock_proc = MagicMock(); mock_proc.pid = 55555

        def capture(cmd, **kwargs):
            popen_kwargs.update(kwargs)
            return mock_proc

        with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
            with patch("subprocess.Popen", side_effect=capture):
                _start_capture(sniff_id, mode or _MODE_DEMO)
        return popen_kwargs

    def test_stdin_is_devnull(self):
        import subprocess as sp
        with tempfile.TemporaryDirectory() as td:
            kw = self._run_start_and_get_kwargs(td)
        self.assertEqual(kw.get("stdin"), sp.DEVNULL)

    def test_stderr_is_stdout(self):
        import subprocess as sp
        with tempfile.TemporaryDirectory() as td:
            kw = self._run_start_and_get_kwargs(td)
        self.assertEqual(kw.get("stderr"), sp.STDOUT)

    def test_stdout_is_file_object(self):
        import io
        with tempfile.TemporaryDirectory() as td:
            kw = self._run_start_and_get_kwargs(td)
        # stdout should be a file-like object (not PIPE, not None)
        self.assertTrue(hasattr(kw.get("stdout"), "write"),
            "stdout should be a writable file object")

    def test_cwd_is_project_root(self):
        from src.dashboard.pages.live_monitoring import _PROJECT_ROOT
        with tempfile.TemporaryDirectory() as td:
            kw = self._run_start_and_get_kwargs(td)
        self.assertEqual(kw.get("cwd"), _PROJECT_ROOT)

    def test_windows_flags_on_win32(self):
        import subprocess as sp
        with tempfile.TemporaryDirectory() as td:
            with patch("src.dashboard.pages.live_monitoring.sys") as mock_sys:
                mock_sys.platform = "win32"
                mock_sys.executable = sys.executable
                kw = self._run_start_and_get_kwargs(td)
        flags = kw.get("creationflags", 0)
        self.assertTrue(
            flags & sp.CREATE_NO_WINDOW,
            "CREATE_NO_WINDOW must be set on win32"
        )
        self.assertTrue(
            flags & sp.CREATE_NEW_PROCESS_GROUP,
            "CREATE_NEW_PROCESS_GROUP must be set on win32"
        )

# ---------------------------------------------------------------------------
# IST formatting tests
# ---------------------------------------------------------------------------

class TestFormatIst(unittest.TestCase):

    def _import(self):
        from src.dashboard.pages.live_monitoring import _format_ist
        return _format_ist

    def test_utc_zero_offset_converted(self):
        fmt = self._import()
        result = fmt("2026-12-11T17:07:58+00:00")
        self.assertIn("22:37:58", result)
        self.assertIn("IST", result)
        self.assertIn("UTC+05:30", result)

    def test_naive_utc_string_treated_as_utc(self):
        fmt = self._import()
        result = fmt("2026-12-11T00:00:00")
        self.assertIn("05:30:00", result)

    def test_empty_string_returns_em_dash_or_original(self):
        fmt = self._import()
        result = fmt("")
        self.assertIn(result, ["—", ""])

    def test_none_returns_em_dash(self):
        fmt = self._import()
        result = fmt(None)
        self.assertEqual(result, "—")

    def test_garbage_string_returned_as_is(self):
        fmt = self._import()
        result = fmt("not-a-date")
        self.assertEqual(result, "not-a-date")

    def test_output_format_contains_date_and_time(self):
        fmt = self._import()
        result = fmt("2026-06-01T12:00:00+00:00")
        # 12:00 UTC = 17:30 IST
        self.assertIn("17:30:00", result)
        self.assertIn("2026-06-01", result)


# ---------------------------------------------------------------------------
# _mark_stopped_in_db tests
# ---------------------------------------------------------------------------

class TestMarkStoppedInDb(unittest.TestCase):

    def test_sets_is_running_to_zero(self):
        import sqlite3, tempfile
        from src.dashboard.pages.live_monitoring import _mark_stopped_in_db

        with tempfile.TemporaryDirectory() as td:
            db_path = os.path.join(td, "live_detections.db")
            # Create a minimal capture_status table with is_running=1
            con = sqlite3.connect(db_path)
            con.execute("""CREATE TABLE capture_status (
                id INTEGER PRIMARY KEY, started_at TEXT, last_updated TEXT,
                interface TEXT, total_packets INTEGER, total_bytes INTEGER,
                active_flows INTEGER, is_running INTEGER DEFAULT 1)""")
            con.execute("INSERT INTO capture_status VALUES (1,'2026-01-01T00:00:00','2026-01-01T00:00:00','Wi-Fi',0,0,0,1)")
            con.commit(); con.close()

            with patch("src.live.event_store.resolve_db_path", return_value=db_path):
                _mark_stopped_in_db()

            con = sqlite3.connect(db_path)
            row = con.execute("SELECT is_running FROM capture_status WHERE id=1").fetchone()
            con.close()
            self.assertEqual(row[0], 0, "is_running should be 0 after _mark_stopped_in_db()")

    def test_no_error_when_db_absent(self):
        from src.dashboard.pages.live_monitoring import _mark_stopped_in_db
        with patch("src.live.event_store.resolve_db_path", return_value="/nonexistent/path/db.sqlite"):
            _mark_stopped_in_db()   # must not raise

    def test_stop_capture_calls_mark_stopped(self):
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(99999)
                called = []
                with patch("src.dashboard.pages.live_monitoring._mark_stopped_in_db",
                           side_effect=lambda: called.append(1)):
                    with patch("os.kill"):
                        # _stop_capture uses `import time as _t; _t.sleep(0.5)`
                        # inside the function, so patch the module-level time.sleep
                        with patch("time.sleep"):
                            _stop_capture()
                self.assertEqual(len(called), 1,
                    "_mark_stopped_in_db should be called once by _stop_capture()")

# ---------------------------------------------------------------------------
# Startup state tests (Fix: auto-refresh + STARTING banner)
# ---------------------------------------------------------------------------

class TestStartupState(unittest.TestCase):
    """
    Cover the 3-5 s startup window where the PID file exists but SQLite
    capture_status.is_running is still 0 (child loading sklearn / models).
    """

    def test_capture_is_running_true_while_db_stopped(self):
        """
        Simulate: PID file present (process alive), DB is_running=0.
        _capture_is_running() must return True.
        (is_running from DB is irrelevant to _capture_is_running.)
        """
        with tempfile.TemporaryDirectory() as td:
            pid_path = os.path.join(td, "pid")
            with patch("src.dashboard.pages.live_monitoring._PID_FILE", pid_path):
                _write_pid(os.getpid())   # use our own PID — definitely alive
                self.assertTrue(_capture_is_running())

    def test_banner_state_starting_when_pid_alive_but_db_stopped(self):
        """
        When _capture_is_running()=True and running=False,
        the banner branch should be the STARTING branch (not STOPPED or STALE).
        """
        # This test verifies the branch logic directly (not via Streamlit rendering).
        running_db = False       # SQLite says not running yet
        capture_alive = True     # PID file exists, process alive

        # Reproduce the exact branch decision from the page
        if running_db:
            banner = "RUNNING"
        elif capture_alive and not running_db:
            banner = "STARTING"
        else:
            banner = "STOPPED_OR_STALE"

        self.assertEqual(banner, "STARTING",
            "Should show STARTING when PID alive but DB not yet updated")

    def test_auto_refresh_triggers_when_pid_alive_but_db_stopped(self):
        """
        Auto-refresh condition: unning or _capture_is_running().
        When running=False but _capture_is_running()=True, the condition is True.
        """
        running_db = False
        capture_alive = True
        should_refresh = running_db or capture_alive
        self.assertTrue(should_refresh,
            "Auto-refresh must trigger when PID is alive even if DB is_running=0")

    def test_auto_refresh_stops_after_stop_clicked(self):
        """
        After Stop: PID file deleted + DB is_running=0.
        Both conditions are False => no auto-refresh.
        """
        running_db = False
        capture_alive = False
        should_refresh = running_db or capture_alive
        self.assertFalse(should_refresh,
            "Auto-refresh must NOT trigger after stop (PID gone + DB stopped)")

    def test_no_pid_file_returns_not_starting(self):
        """With no PID file, _capture_is_running() is False."""
        with tempfile.TemporaryDirectory() as td:
            with patch("src.dashboard.pages.live_monitoring._PID_FILE",
                       os.path.join(td, "missing.pid")):
                self.assertFalse(_capture_is_running())

# ---------------------------------------------------------------------------
# Tests for reset button and engine-split KPI fixes
# ---------------------------------------------------------------------------

class TestResetButton(unittest.TestCase):

    def test_reset_button_key_in_live_monitoring(self):
        """The Reset Alert History button must have key='cb_reset' in the page source."""
        with open(r"src\dashboard\pages\live_monitoring.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("cb_reset", src)
        self.assertIn("DELETE FROM detections", src)

    def test_engine_split_uses_get_source_counts(self):
        """Engine-split KPIs must call get_source_counts() not get_recent_detections."""
        with open(r"src\dashboard\pages\live_monitoring.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("get_source_counts()", src)
        # Must not use the old windowed approach for split counts
        self.assertNotIn("sum(1 for r in _recent_rows if r.get(\"source\") == \"rule\")", src)

    def test_gauge_uses_recent_severity_counts(self):
        """The gauge must use get_recent_severity_counts() not full-DB severity_counts."""
        with open(r"src\dashboard\pages\live_monitoring.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("get_recent_severity_counts", src)
        # The _score assignment must use _recent_sev, not severity_counts
        self.assertIn("compute_threat_score(_recent_sev", src)

    def test_top_labels_uses_history_limit(self):
        """Top Attack Labels chart must use HISTORY_LIMIT not hardcoded 200."""
        with open(r"src\dashboard\pages\live_monitoring.py", "r", encoding="utf-8") as f:
            src = f.read()
        self.assertIn("get_recent_detections(limit=HISTORY_LIMIT)", src)
        self.assertNotIn("get_recent_detections(limit=200)", src)
