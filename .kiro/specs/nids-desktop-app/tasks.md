# Implementation Plan: NIDS Desktop App

## Overview

Convert the existing NIDS Streamlit dashboard into a native Windows desktop application using pywebview. The plan follows a bottom-up dependency order: dependency setup → argv fix → launcher helpers → launcher main → BAT file → control bar helpers → control bar rendering → tests → docs → final verification.

## Tasks

- [x] 1. Install pywebview and update requirements.txt
  - Add `pywebview` as the only new entry in `requirements.txt`
  - Run `pip install pywebview` in the project venv to confirm installation succeeds
  - _Requirements: 15.1_

- [x] 2. Fix `run_dashboard_friday.py` argv forwarding
  - Replace the hardcoded `sys.argv` assignment with one that appends `sys.argv[1:]`
  - Change: `sys.argv = ['streamlit', 'run', app_path, '--server.headless', 'true']`
  - To: `sys.argv = ['streamlit', 'run', app_path, '--server.headless', 'true'] + sys.argv[1:]`
  - _Requirements: 3.1_

- [x] 3. Implement `launch_app.py` core helpers
  - [x] 3.1 Implement `find_free_port()`
    - Attempt TCP bind on 127.0.0.1:8501; return 8501 if free
    - On `OSError` bind to `('', 0)` and return OS-assigned port
    - Ensure returned port is always in [1024, 65535]
    - _Requirements: 1.1, 1.2, 1.3, 1.4_

  - [x] 3.2 Write property test for `find_free_port` port range invariant
    - **Property 1: Port range invariant**
    - **Validates: Requirements 1.4**
    - Use Hypothesis; mock socket to exercise both the 8501-free and fallback branches; assert returned value satisfies `1024 <= port <= 65535`

  - [x] 3.3 Implement `start_streamlit(port)`
    - Build argv list: `[sys.executable, 'run_dashboard_friday.py', '--server.port', str(port), '--server.address', '127.0.0.1', '--server.headless', 'true', '--browser.gatherUsageStats', 'false']`
    - Spawn with `creationflags=subprocess.CREATE_NO_WINDOW` on Windows
    - Store result in `_STREAMLIT_PROC` and return it
    - _Requirements: 2.1, 2.2, 2.3_

  - [x] 3.4 Implement `wait_for_server(port, timeout=30)`
    - Poll `http://127.0.0.1:<port>/_stcore/health` with `urllib.request.urlopen(timeout=1)` at 1-second intervals
    - Return `True` on first HTTP 200; return `False` after all attempts fail
    - Treat any exception during polling as "not ready" and continue
    - _Requirements: 4.1, 4.2, 4.3, 4.4_

  - [x] 3.5 Implement `_shutdown()`
    - Terminate `_STREAMLIT_PROC` if alive
    - If `reports_friday/live_capture.pid` exists, read PID, send SIGTERM, delete PID file
    - Silently ignore `FileNotFoundError` and `ProcessLookupError`
    - _Requirements: 6.1, 6.2, 6.3_

- [x] 4. Implement `launch_app.py` `main()` and pywebview window
  - Call `find_free_port()`, then `start_streamlit(port)`
  - Register `_shutdown` with `atexit`
  - Call `wait_for_server(port)`; on failure show `tkinter.messagebox.showerror`, call `_shutdown()`, and `sys.exit(1)`
  - Create pywebview window: title "Intelligent NIDS — Security Operations Centre", width 1360, height 860, min size 1024×680
  - Call `webview.start()` with no explicit `gui=` override
  - Add module-level guard: `if __name__ == '__main__': main()`
  - _Requirements: 4.3, 5.1, 5.2, 5.3, 5.4, 5.5, 15.3_

- [x] 5. Create `Start_NIDS_App.bat`
  - Detect admin status with `net session`
  - If not admin, re-launch elevated via `PowerShell Start-Process -FilePath '%~dp0Start_NIDS_App.bat' -Verb RunAs` and exit
  - If admin, `cd /d "%~dp0"` and execute `.\venv\Scripts\python.exe launch_app.py`
  - Use `%~dp0` for all path references; do not modify `start_dashboard.bat`
  - _Requirements: 13.1, 13.2, 13.3, 13.4, 13.5_

- [x] 6. Implement control bar helpers in `src/dashboard/pages/live_monitoring.py`
  - [x] 6.1 Add project-root path constants at module top
    - Compute `_THIS_FILE`, `_PAGES_DIR`, `_DASH_DIR`, `_SRC_DIR`, `_PROJECT_ROOT` via three-level `os.path.dirname` ascent
    - Set `_PID_FILE = os.path.join(_PROJECT_ROOT, 'reports_friday', 'live_capture.pid')`
    - _Requirements: 10.1, 11.1_

  - [x] 6.2 Implement `_is_admin()`
    - On non-Windows return `True`; on Windows call `ctypes.windll.shell32.IsUserAnAdmin()`, return `False` on exception
    - _Requirements: 7.1, 7.2, 7.3_

  - [x] 6.3 Implement `_build_interface_options()`
    - Call `src.live.capturer.list_interfaces()`; deduplicate with a set; prepend `"Auto-detect"` / `None` sentinel
    - Wrap in `try/except` so absent Scapy returns `(['Auto-detect'], [None])`
    - _Requirements: 8.1, 8.2, 8.5_

  - [x] 6.4 Write property test for Auto-detect presence and no-duplicate invariant
    - **Property 3: Auto-detect always present and unique**
    - **Validates: Requirements 8.2, 8.5**
    - Generate arbitrary interface name lists (including lists already containing "Auto-detect"); assert result list contains "Auto-detect" exactly once and has no duplicates

  - [x] 6.5 Implement `_wifi_default_index(display_names)`
    - Return index of first entry containing "wi-fi" or "wifi" (case-insensitive) in `display_names[1:]`, offset by 1
    - Return 0 if no such entry exists
    - _Requirements: 8.3, 8.4_

  - [x] 6.6 Write property test for Wi-Fi default selection
    - **Property 4: Wi-Fi default selection**
    - **Validates: Requirements 8.3, 8.4**
    - Generate name lists with/without wi-fi entries; assert returned index points to the first wi-fi match or 0

  - [x] 6.7 Implement PID file helpers: `_read_pid`, `_write_pid`, `_delete_pid_file`, `_capture_is_running`
    - `_read_pid`: read integer from `_PID_FILE`; return `None` on any error
    - `_write_pid`: write decimal PID text to `_PID_FILE`
    - `_delete_pid_file`: delete `_PID_FILE`, ignore `FileNotFoundError`
    - `_capture_is_running`: check PID file exists and process alive (psutil if available, else `os.kill(pid, 0)`); clean up stale PID file
    - _Requirements: 10.2, 11.1, 11.2, 11.3, 12.1, 12.2, 15.2_

  - [x] 6.8 Write property test for PID file round-trip
    - **Property 7: PID file round-trip**
    - **Validates: Requirements 10.2, 11.1, 14.3**
    - Use `tmp_path` fixture; generate arbitrary non-negative integer PIDs; assert `_read_pid()` returns the same value after `_write_pid()`

  - [x] 6.9 Implement `_start_capture(sniff_id, mode)` and `_stop_capture()`
    - `_start_capture`: build command with `--ml`, mode flags, optional `--interface sniff_id`, `--refresh 2`; spawn with `cwd=_PROJECT_ROOT`; write PID file
    - `_stop_capture`: read PID from file, send SIGTERM, delete PID file; ignore `ProcessLookupError`
    - _Requirements: 10.1, 10.2, 10.3, 10.4, 11.1, 11.2, 11.3, 9.2, 9.3_

  - [x] 6.10 Write property test for Auto-detect omits --interface flag
    - **Property 5: Auto-detect omits interface flag**
    - **Validates: Requirements 10.4**
    - Generate `mode` values; call `_start_capture(None, mode)` with mocked `subprocess.Popen`; assert `"--interface"` is absent from the captured argv

- [x] 7. Implement `_render_control_bar()` and wire it into `live_monitoring.py`
  - [x] 7.1 Implement `_render_control_bar()`
    - Admin check → `st.warning` if not admin on Windows
    - Build interface options → `st.selectbox` with correct default index
    - Mode radio → `st.radio` with "Demo (10 s)" and "Standard (120 s)"
    - Derive disabled states from `_capture_is_running()`
    - Start button (disabled if running) → call `_start_capture()` or `st.error` if not admin
    - Stop button (disabled if not running) → call `_stop_capture()`
    - _Requirements: 7.1, 7.2, 8.1, 8.2, 8.3, 8.4, 9.1, 10.1, 10.3, 11.1, 12.1, 12.2_

  - [x] 7.2 Write property test for button disabled-state consistency
    - **Property 6: Button disabled state is consistent with capture state**
    - **Validates: Requirements 12.1, 12.2**
    - Generate combinations of PID-file existence and process liveness; assert Start disabled ↔ capture running and Stop disabled ↔ capture not running

  - [x] 7.3 Prepend `_render_control_bar()` call in `live_monitoring.py`
    - Insert the call at the top of the page script, before any existing reader/status display code
    - _Requirements: 7.1, 8.1, 9.1, 10.1, 11.1, 12.1_

- [x] 8. Write tests for `launch_app.py` in `tests/test_launch_app.py`
  - [x] 8.1 Unit test: `find_free_port` success path (8501 free) and fallback path (OSError → OS port)
    - _Requirements: 14.1, 1.2, 1.3_

  - [x] 8.2 Unit test: `wait_for_server` success path (HTTP 200 on first poll) and timeout path (all 30 polls fail → returns False)
    - _Requirements: 14.2, 4.2, 4.3_

  - [x] 8.3 Unit test: `start_streamlit` constructs correct argv and passes `CREATE_NO_WINDOW`
    - _Requirements: 2.1, 2.2_

  - [x] 8.4 Unit test: `_shutdown` terminates Streamlit proc and cleans up PID file
    - _Requirements: 6.1, 6.2, 6.3_

  - [x] 8.5 Import smoke test: import `launch_app` with mocked `webview` and `tkinter`; verify no side effects (no process spawned)
    - _Requirements: 14.5_

- [x] 9. Write tests for control bar logic in `tests/test_live_monitoring_control_bar.py`
  - [x] 9.1 Unit test: `_capture_is_running` returns True with live process (psutil path) and False with dead process (cleans PID file)
    - _Requirements: 12.1, 12.2_

  - [x] 9.2 Unit test: `_start_capture` with specific interface builds correct full command
    - _Requirements: 10.1_

  - [x] 9.3 Unit test: `_stop_capture` sends SIGTERM and deletes PID file; handles already-dead process gracefully
    - _Requirements: 11.1, 11.2, 11.3_

- [x] 10. Write smoke test for `run_dashboard_friday.py` in `tests/test_run_dashboard.py`
  - [x] 10.1 Write property test for argv forwarding completeness
    - **Property 2: argv forwarding completeness**
    - **Validates: Requirements 3.1**
    - Generate lists of extra flag strings; mock `sys.argv`; execute the argv assignment; assert all generated flags appear in result, in order

  - [x] 10.2 Import smoke test: import `run_dashboard_friday` with mocked `streamlit` and `subprocess`; verify no process spawned on import
    - _Requirements: 14.5_

- [x] 11. Update README.md Quick Start section
  - Add a "Desktop App" subsection after the existing Quick Start entry
  - Document: install pywebview, run `Start_NIDS_App.bat` (or `python launch_app.py` directly), note that Administrator privileges are required for live capture
  - _Requirements: 13.1, 13.3_

- [x] 12. Final checkpoint — run full test suite and verify baseline
  - Run `pytest` and confirm all pre-existing 759 tests plus new tests pass without modification to pre-existing tests
  - Ensure all tests pass, ask the user if questions arise.
  - _Requirements: 14.6_

## Notes

- Tasks marked with `*` are optional and can be skipped for faster MVP
- Each task references specific requirements for traceability
- Checkpoints ensure incremental validation
- Property tests validate universal correctness properties from the design
- Unit tests validate specific examples and edge cases
- `psutil` is treated as optional throughout; fall back to `os.kill(pid, 0)` when absent

## Task Dependency Graph

```json
{
  "waves": [
    { "id": 0, "tasks": ["1"] },
    { "id": 1, "tasks": ["2"] },
    { "id": 2, "tasks": ["3.1", "3.3", "3.4", "3.5"] },
    { "id": 3, "tasks": ["3.2", "4"] },
    { "id": 4, "tasks": ["5", "6.1"] },
    { "id": 5, "tasks": ["6.2", "6.3", "6.5", "6.7"] },
    { "id": 6, "tasks": ["6.4", "6.6", "6.8", "6.9"] },
    { "id": 7, "tasks": ["6.10", "7.1"] },
    { "id": 8, "tasks": ["7.2", "7.3"] },
    { "id": 9, "tasks": ["8.1", "8.2", "8.3", "8.4", "8.5", "9.1", "9.2", "9.3", "10.1", "10.2"] },
    { "id": 10, "tasks": ["11"] },
    { "id": 11, "tasks": ["12"] }
  ]
}
```
