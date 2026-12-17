# Requirements Document

## Introduction

This feature converts the existing NIDS Streamlit dashboard into a native Windows desktop application. A `pywebview` launcher wraps the Streamlit server inside an Edge WebView2 window, eliminating the need to open a browser manually. A portable BAT file provides one-click launch with automatic Administrator elevation. The live monitoring page gains an in-app control bar for starting and stopping network packet capture, including interface selection, mode toggle, admin-status detection, and clean PID-based process management. No new mandatory runtime dependencies beyond `pywebview` are introduced.

## Glossary

- **Launcher**: `launch_app.py` — the Python entry point that starts Streamlit, waits for readiness, and opens the pywebview window.
- **Desktop Window**: The native OS window created by pywebview that embeds the Streamlit UI via WebView2.
- **Streamlit Server**: The local HTTP server started by `run_dashboard_friday.py` on a loopback address.
- **Health Endpoint**: `http://127.0.0.1:<port>/_stcore/health` — the URL the Launcher polls to confirm the Streamlit Server is accepting requests.
- **PID File**: `reports_friday/live_capture.pid` — a text file containing the integer process ID of the running capture subprocess.
- **Capture Subprocess**: The process spawned by `python -m src.live.monitor` to perform live packet capture.
- **Control Bar**: The UI section prepended to `src/dashboard/pages/live_monitoring.py` that exposes capture controls.
- **Admin Check**: A call to `ctypes.windll.shell32.IsUserAnAdmin()` on Windows to determine whether the process has Administrator privileges.
- **BAT Launcher**: `Start_NIDS_App.bat` — the portable Windows batch file that elevates privileges and starts the Launcher.
- **Free Port**: A TCP port in the range [1024, 65535] on which no other process is currently listening.
- **Demo Mode**: Capture configuration using `--timeout 10 --ml-min-packets 2`.
- **Standard Mode**: Capture configuration using `--timeout 120 --ml-min-packets 5`.
- **Project Root**: The directory containing `launch_app.py`, resolved at runtime as the parent directory of `launch_app.py`.

## Requirements

### Requirement 1: Port Discovery

**User Story:** As a developer launching the desktop app, I want the Launcher to automatically find a free local port, so that the app starts without manual port configuration even when 8501 is in use.

#### Acceptance Criteria

1. WHEN the Launcher starts, THE Launcher SHALL attempt a TCP bind on port 8501 to determine whether it is free.
2. WHEN port 8501 is free, THE Launcher SHALL use port 8501 for the Streamlit Server.
3. WHEN port 8501 is already in use, THE Launcher SHALL bind to port 0 and use the OS-assigned ephemeral port as the Streamlit Server port.
4. THE Launcher SHALL return a port number in the integer range [1024, 65535] inclusive.

### Requirement 2: Streamlit Subprocess Launch

**User Story:** As a user opening the desktop app, I want the Streamlit Server to start automatically in the background, so that I do not need to open a terminal.

#### Acceptance Criteria

1. WHEN the Launcher starts the Streamlit Server, THE Launcher SHALL execute `run_dashboard_friday.py` as a subprocess with arguments `--server.port <port> --server.address 127.0.0.1 --server.headless true --browser.gatherUsageStats false`.
2. WHILE running on Windows, THE Launcher SHALL pass `creationflags=subprocess.CREATE_NO_WINDOW` when spawning the Streamlit subprocess so no console window appears.
3. THE Launcher SHALL start the Streamlit subprocess before polling the Health Endpoint.

### Requirement 3: sys.argv Forwarding

**User Story:** As a developer integrating the launcher, I want `run_dashboard_friday.py` to forward command-line flags to Streamlit, so that ports and other options set by the Launcher reach the Streamlit CLI.

#### Acceptance Criteria

1. WHEN `run_dashboard_friday.py` constructs the Streamlit argv, THE Streamlit Runner SHALL append `sys.argv[1:]` to the base Streamlit argument list so all flags passed to `run_dashboard_friday.py` reach Streamlit.

### Requirement 4: Health Check and Timeout

**User Story:** As a user launching the desktop app, I want to see an error dialog if the server fails to start, so that I am not left waiting indefinitely on a blank window.

#### Acceptance Criteria

1. WHEN the Launcher polls for server readiness, THE Launcher SHALL send HTTP GET requests to the Health Endpoint at 1-second intervals.
2. WHEN the Health Endpoint returns HTTP 200, THE Launcher SHALL proceed to open the Desktop Window.
3. IF the Health Endpoint does not return HTTP 200 within 30 seconds, THEN THE Launcher SHALL display an error dialog using `tkinter.messagebox` and terminate the Streamlit subprocess.
4. THE Launcher SHALL wait at least 1 second between successive Health Endpoint polls.

### Requirement 5: Desktop Window

**User Story:** As a user, I want the NIDS dashboard to open as a native desktop window rather than a browser tab, so that it behaves like a standalone application.

#### Acceptance Criteria

1. WHEN the Streamlit Server passes the health check, THE Launcher SHALL create a pywebview window pointed at `http://127.0.0.1:<port>`.
2. THE Desktop Window SHALL have the title "Intelligent NIDS — Security Operations Centre".
3. THE Desktop Window SHALL have an initial width of 1360 pixels and an initial height of 860 pixels.
4. THE Desktop Window SHALL enforce a minimum size of 1024 pixels wide by 680 pixels tall.
5. THE Launcher SHALL use the pywebview default backend (Edge WebView2 on Windows) with no explicit `gui=` override.

### Requirement 6: Clean Shutdown

**User Story:** As a user, I want all background processes to stop when I close the desktop window, so that no orphaned processes consume system resources.

#### Acceptance Criteria

1. WHEN the Desktop Window closes, THE Launcher SHALL terminate the Streamlit subprocess.
2. WHEN the Desktop Window closes, IF `reports_friday/live_capture.pid` exists, THEN THE Launcher SHALL read the PID from the PID File and terminate that process.
3. WHEN the Desktop Window closes and the PID File contains a PID for a process that is no longer running, THE Launcher SHALL delete the PID File without raising an error.

### Requirement 7: Admin Warning on Live Monitoring Page

**User Story:** As a user without Administrator privileges, I want a clear warning on the live monitoring page, so that I understand why capture is unavailable and can still use offline features.

#### Acceptance Criteria

1. WHEN the live monitoring page loads on Windows and the current process does not have Administrator privileges, THE Control Bar SHALL display an `st.warning` message stating that live capture requires Administrator privileges and Npcap but offline pages work normally.
2. WHEN the live monitoring page loads on Windows and the current process has Administrator privileges, THE Control Bar SHALL not display the admin warning.
3. WHEN the live monitoring page loads on a non-Windows platform, THE Control Bar SHALL skip the Admin Check entirely.

### Requirement 8: Interface Selector

**User Story:** As a user starting a live capture, I want to select a network interface from a dropdown, so that I can target the correct adapter for packet capture.

#### Acceptance Criteria

1. WHEN the live monitoring page loads, THE Control Bar SHALL call `src.live.capturer.list_interfaces()` to retrieve available network interfaces.
2. THE Control Bar SHALL prepend "Auto-detect" to the list returned by `list_interfaces()` and display it as a `st.selectbox`.
3. WHEN at least one interface name contains "wi-fi" or "wifi" (case-insensitive), THE Control Bar SHALL set the default `st.selectbox` selection to the first such interface.
4. WHEN no interface name contains "wi-fi" or "wifi" (case-insensitive), THE Control Bar SHALL set the default `st.selectbox` selection to "Auto-detect".
5. THE Control Bar SHALL produce an interface list that contains "Auto-detect" exactly once and contains no duplicate entries.

### Requirement 9: Capture Mode Toggle

**User Story:** As a user, I want to choose between a quick demo capture and a full standard capture, so that I can test the system without committing to a two-minute session.

#### Acceptance Criteria

1. THE Control Bar SHALL display a `st.radio` widget offering exactly two options: "Demo (10 s)" and "Standard (120 s)".
2. WHEN "Demo (10 s)" is selected, THE Control Bar SHALL use `--timeout 10 --ml-min-packets 2` when constructing the Capture Subprocess command.
3. WHEN "Standard (120 s)" is selected, THE Control Bar SHALL use `--timeout 120 --ml-min-packets 5` when constructing the Capture Subprocess command.

### Requirement 10: Start Capture

**User Story:** As an Administrator user, I want to start live capture with one click, so that I can begin monitoring network traffic without using the command line.

#### Acceptance Criteria

1. WHEN the user clicks "Start Live Capture" and the current process has Administrator privileges, THE Control Bar SHALL spawn `python -m src.live.monitor --ml --interface <sniff_id> --timeout <t> --ml-min-packets <n> --refresh 2` as a background subprocess with `cwd` set to the Project Root.
2. WHEN the Capture Subprocess is spawned, THE Control Bar SHALL write the subprocess PID as a decimal integer to the PID File.
3. WHEN the user clicks "Start Live Capture" and the current process does not have Administrator privileges, THE Control Bar SHALL display an `st.error` message and SHALL NOT spawn the Capture Subprocess.
4. WHEN the selected interface is "Auto-detect", THE Control Bar SHALL omit the `--interface` flag from the Capture Subprocess command.

### Requirement 11: Stop Capture

**User Story:** As a user, I want to stop an in-progress live capture at any time, so that I can end monitoring before the timeout expires.

#### Acceptance Criteria

1. WHEN the user clicks "Stop Live Capture" and the PID File exists, THE Control Bar SHALL read the PID from the PID File and send SIGTERM to that process using `os.kill(pid, signal.SIGTERM)`.
2. WHEN the Stop action completes, THE Control Bar SHALL delete the PID File.
3. IF the process identified by the PID in the PID File is no longer running when "Stop Live Capture" is clicked, THEN THE Control Bar SHALL delete the PID File without raising an error.

### Requirement 12: Button State Management

**User Story:** As a user, I want the Start and Stop buttons to reflect the current capture state, so that I cannot accidentally start a duplicate capture or stop a non-existent one.

#### Acceptance Criteria

1. WHEN the PID File exists and the process identified by the PID is alive, THE Control Bar SHALL render the "Start Live Capture" button in a disabled state.
2. WHEN the PID File does not exist or the process identified by the PID is no longer running, THE Control Bar SHALL render the "Stop Live Capture" button in a disabled state.

### Requirement 13: Portable BAT Launcher

**User Story:** As a Windows user, I want a double-clickable BAT file that handles elevation automatically, so that I can launch the NIDS desktop app without opening a terminal or understanding Python commands.

#### Acceptance Criteria

1. THE BAT Launcher SHALL use `%~dp0` to construct all paths so it works from any directory on any machine.
2. WHEN the BAT Launcher is executed without Administrator privileges, THE BAT Launcher SHALL re-launch itself elevated using `PowerShell Start-Process -Verb RunAs`.
3. WHEN the BAT Launcher is executed with Administrator privileges, THE BAT Launcher SHALL execute `.\venv\Scripts\python.exe launch_app.py`.
4. THE BAT Launcher SHALL detect Administrator status using `net session`.
5. THE BAT Launcher SHALL be named `Start_NIDS_App.bat` and SHALL NOT modify or replace `start_dashboard.bat`.

### Requirement 14: Test Coverage

**User Story:** As a developer, I want automated tests for the new launcher logic and capture controls, so that regressions are caught without manual testing.

#### Acceptance Criteria

1. THE test suite SHALL include unit tests for the port-finding function verifying it returns an integer in the range [1024, 65535].
2. THE test suite SHALL include unit tests for the Health Endpoint polling logic covering both the success path and the 30-second timeout path.
3. THE test suite SHALL include unit tests for PID File write and read verifying that the PID read back matches the PID written.
4. THE test suite SHALL include unit tests for PID-based start and stop flows in the Control Bar.
5. THE test suite SHALL include an import smoke test for `launch_app.py` verifying the module can be imported without side effects.
6. WHEN the full test suite is executed, THE test suite SHALL pass all pre-existing 759 tests without modification to those tests.

### Requirement 15: Dependency Constraints

**User Story:** As a system administrator deploying this tool, I want the dependency footprint to remain minimal, so that installation is straightforward and does not conflict with existing packages.

#### Acceptance Criteria

1. THE project SHALL add `pywebview` as the only new entry in `requirements.txt`.
2. THE Launcher SHALL treat `psutil` as an optional dependency and SHALL function without it, using an alternative process-alive check when `psutil` is unavailable.
3. THE Launcher SHALL use only `tkinter` from the Python standard library for error dialogs, with no additional GUI toolkit dependency.
