# Design Document

## Overview

This design converts the existing NIDS Streamlit dashboard into a native Windows desktop application. Three files are created or modified: `launch_app.py` (new), `run_dashboard_friday.py` (one-line change), and `src/dashboard/pages/live_monitoring.py` (control bar prepended). A portable `Start_NIDS_App.bat` provides one-click elevated launch. The pywebview library wraps the Streamlit server in an Edge WebView2 window; no other new mandatory runtime dependencies are introduced.

---

## Architecture

```
┌────────────────────────────────────────────────────────┐
│  Start_NIDS_App.bat  (elevation + python invocation)   │
└──────────────────────────┬─────────────────────────────┘
                           │ spawns
                           ▼
┌─────────────────────────────────────────────────────────┐
│  launch_app.py  (Launcher)                              │
│  ┌──────────────┐  ┌─────────────────┐  ┌───────────┐  │
│  │ find_free_   │  │ wait_for_server  │  │ pywebview │  │
│  │ port()       │  │ (health-check   │  │ window    │  │
│  └──────┬───────┘  │  loop)          │  └─────┬─────┘  │
│         │          └────────┬────────┘        │        │
│         │ port              │ 200 OK          │        │
│         ▼                   ▼                 │        │
│  subprocess.Popen ──► run_dashboard_friday.py │        │
│  (_STREAMLIT_PROC)          │                 │        │
│                             └────► opens ─────┘        │
└─────────────────────────────────────────────────────────┘
                           │ atexit / window closed
                           ▼
                  _shutdown() terminates
                  Streamlit proc + capture proc (via PID file)

┌─────────────────────────────────────────────────────────┐
│  src/dashboard/pages/live_monitoring.py                 │
│  ┌──────────────────────────────────────────────────┐   │
│  │  Control Bar (prepended section)                 │   │
│  │  - Admin check  - Interface selectbox            │   │
│  │  - Mode radio   - Start / Stop buttons           │   │
│  │  - PID file management                           │   │
│  └──────────────────────────────────────────────────┘   │
│  ┌──────────────────────────────────────────────────┐   │
│  │  Existing reader / status / table display        │   │
│  └──────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────┘
```

---

## Components and Interfaces

### 1. `launch_app.py`

**Responsibilities:** port discovery, Streamlit subprocess management, health-check polling, pywebview window creation, clean shutdown.

**Module-level globals:**

```python
_STREAMLIT_PROC: subprocess.Popen | None = None   # the Streamlit subprocess
```

**Key functions:**

```python
def find_free_port() -> int:
    """
    Try to bind 127.0.0.1:8501.
    If the bind succeeds the port is free — close the socket and return 8501.
    If the bind raises OSError, bind to ('', 0) to let the OS pick;
    read getsockname()[1], close, return that port.
    Returns an integer in [1024, 65535].
    """

def start_streamlit(port: int) -> subprocess.Popen:
    """
    Build the argv list:
      [sys.executable, 'run_dashboard_friday.py',
       '--server.port', str(port),
       '--server.address', '127.0.0.1',
       '--server.headless', 'true',
       '--browser.gatherUsageStats', 'false']
    Spawn with creationflags=subprocess.CREATE_NO_WINDOW on Windows.
    Store result in _STREAMLIT_PROC and return it.
    """

def wait_for_server(port: int, timeout: int = 30) -> bool:
    """
    Poll http://127.0.0.1:<port>/_stcore/health with urllib.request.urlopen
    (timeout=1) at 1-second intervals up to `timeout` iterations.
    Return True on first HTTP 200; return False after all attempts fail.
    """

def _shutdown() -> None:
    """
    Terminate _STREAMLIT_PROC if alive.
    If reports_friday/live_capture.pid exists, read the PID and send
    SIGTERM via os.kill(). Delete the PID file (ignore FileNotFoundError
    and ProcessLookupError).
    """

def main() -> None:
    """
    1. find_free_port()
    2. start_streamlit(port)
    3. atexit.register(_shutdown)
    4. wait_for_server(port) — on failure show tkinter.messagebox.showerror
       and call _shutdown(), sys.exit(1)
    5. webview.create_window(...)
    6. webview.start()
    """
```

**Imports (stdlib + pywebview only):**

```python
import atexit, os, signal, socket, subprocess, sys, time, tkinter, tkinter.messagebox, urllib.request
import webview  # pywebview
```

---

### 2. `run_dashboard_friday.py` (one-line change)

Replace the hardcoded `sys.argv` assignment:

```python
# Before:
sys.argv = ['streamlit', 'run', app_path, '--server.headless', 'true']

# After:
sys.argv = ['streamlit', 'run', app_path, '--server.headless', 'true'] + sys.argv[1:]
```

This forwards any flags the Launcher passes (`--server.port`, `--server.address`, etc.) to Streamlit's CLI parser.

---

### 3. `src/dashboard/pages/live_monitoring.py` — Control Bar

The control bar is inserted at the top of the file, before the existing reader/status display code, using a `with st.expander("▶ Capture Controls", expanded=True):` block or plain `st.columns`.

**Project root detection (3-level ascent from this file):**

```python
_THIS_FILE   = os.path.abspath(__file__)          # …/src/dashboard/pages/live_monitoring.py
_PAGES_DIR   = os.path.dirname(_THIS_FILE)         # …/src/dashboard/pages/
_DASH_DIR    = os.path.dirname(_PAGES_DIR)          # …/src/dashboard/
_SRC_DIR     = os.path.dirname(_DASH_DIR)           # …/src/
_PROJECT_ROOT = os.path.dirname(_SRC_DIR)           # …/ (project root)
_PID_FILE    = os.path.join(_PROJECT_ROOT, 'reports_friday', 'live_capture.pid')
```

**Admin check:**

```python
def _is_admin() -> bool:
    if sys.platform != 'win32':
        return True   # skip check on non-Windows
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False
```

**Interface list construction:**

```python
def _build_interface_options() -> tuple[list[str], list[str]]:
    """
    Returns (display_names, sniff_ids) with 'Auto-detect' prepended.
    display_names[0] == 'Auto-detect', sniff_ids[0] == None sentinel.
    Wrapped in try/except so absent Scapy returns (['Auto-detect'], [None]).
    Deduplication: build from set to remove any duplicates before prepending.
    """
```

**Default interface index:**

```python
def _wifi_default_index(display_names: list[str]) -> int:
    """
    Return the index of the first entry whose name contains 'wi-fi' or 'wifi'
    (case-insensitive) in display_names[1:], offset by 1.
    If none found, return 0 (selects 'Auto-detect').
    """
```

**PID file helpers:**

```python
def _read_pid() -> int | None:
    """Read integer PID from _PID_FILE; return None on any error."""

def _write_pid(pid: int) -> None:
    """Write integer PID as decimal text to _PID_FILE."""

def _delete_pid_file() -> None:
    """Delete _PID_FILE, ignoring FileNotFoundError."""

def _capture_is_running() -> bool:
    """
    Return True if _PID_FILE exists and the process with that PID is alive.
    Process-alive check:
      1. Try psutil if available (importlib.util.find_spec('psutil')).
      2. Fall back to os.kill(pid, 0) which raises ProcessLookupError if dead.
    Delete the PID file and return False if process is not alive.
    """
```

**Start capture:**

```python
def _start_capture(sniff_id: str | None, mode: str) -> None:
    """
    Build command:
      [sys.executable, '-m', 'src.live.monitor', '--ml',
       '--timeout', <t>, '--ml-min-packets', <n>, '--refresh', '2']
    Append ['--interface', sniff_id] only when sniff_id is not None.
    Spawn with cwd=_PROJECT_ROOT, store PID to _PID_FILE.
    """
```

**Stop capture:**

```python
def _stop_capture() -> None:
    """
    Read PID from _PID_FILE.
    Send SIGTERM via os.kill(pid, signal.SIGTERM).
    Delete PID file. Ignore ProcessLookupError (process already dead).
    """
```

**Control bar render (called at top of page):**

```python
def _render_control_bar() -> None:
    """
    1. Admin check → st.warning if not admin on Windows
    2. Build interface options → st.selectbox
    3. Mode radio → st.radio
    4. _capture_is_running() → derive button disabled states
    5. Start button (disabled if running) → _start_capture()
    6. Stop button (disabled if not running) → _stop_capture()
    """
```

---

### 4. `Start_NIDS_App.bat`

```bat
@echo off
setlocal

:: Detect admin using net session
net session >nul 2>&1
if %errorLevel% neq 0 (
    :: Re-launch elevated
    powershell -Command "Start-Process -FilePath '%~dp0Start_NIDS_App.bat' -Verb RunAs"
    exit /b
)

:: Already admin — launch Launcher
cd /d "%~dp0"
.\venv\Scripts\python.exe launch_app.py
```

All paths use `%~dp0` to remain portable across machines.

---

## Data Models

### PID File

Plain text file at `reports_friday/live_capture.pid`. Content: a single decimal integer (the subprocess PID), no trailing newline required. Created on `Start Live Capture`, deleted on `Stop Live Capture` or at Launcher shutdown. Read by both the Control Bar (to check/stop capture) and `_shutdown()` (to clean up on window close).

### Port Selection

No persistent state. `find_free_port()` returns an `int` used only within the Launcher process lifetime.

### Interface Option Lists

Two parallel `list[str]` values: `display_names` and `sniff_ids`. Index 0 of each is `'Auto-detect'` / `None`. All other indices correspond 1-to-1 to entries returned by `src.live.capturer.list_interfaces()` after deduplication.

### Component Interfaces

**`launch_app.py` → `run_dashboard_friday.py`:** `subprocess.Popen` with argv arguments `--server.port <port> --server.address 127.0.0.1 --server.headless true --browser.gatherUsageStats false`.

**`launch_app.py` → Health Endpoint:** `urllib.request.urlopen('http://127.0.0.1:<port>/_stcore/health', timeout=1)` — standard Streamlit readiness endpoint.

**Control Bar → Capture Subprocess:** `subprocess.Popen([sys.executable, '-m', 'src.live.monitor', '--ml', '--interface', sniff_id, '--timeout', t, '--ml-min-packets', n, '--refresh', '2'], cwd=_PROJECT_ROOT)` — PID stored to file.

**Control Bar → PID File:** File I/O on `reports_friday/live_capture.pid`. Read at every Streamlit page render (Streamlit re-runs the script on each interaction).

---

## Error Handling

| Scenario | Handling |
|---|---|
| Port 8501 occupied | Fallback bind to `('', 0)`; OS assigns ephemeral port |
| Streamlit server not ready within 30 s | `tkinter.messagebox.showerror`, subprocess terminated, `sys.exit(1)` |
| `urllib.request.urlopen` raises any exception during polling | Treated as "not ready"; loop continues |
| PID file missing on Stop | `FileNotFoundError` silently ignored |
| Process already dead on Stop/Shutdown | `ProcessLookupError` silently ignored |
| Scapy absent (non-Windows clone) | `list_interfaces()` returns `[]`; control bar shows "Auto-detect" only |
| `psutil` absent | Fall back to `os.kill(pid, 0)` for process-alive check |
| `IsUserAnAdmin()` raises | Treated as non-admin (safe default) |
| Duplicate interface entries from Scapy | Deduplicated before building selectbox options |

---

## Testing Strategy

All tests live in an existing or new `tests/` subdirectory and use `unittest.mock.patch`. No real processes, sockets, or files are created.

**Unit tests** cover specific examples, edge cases, and error branches (success paths, timeout paths, stale PID cleanup). **Property-based tests** (Hypothesis) validate universal invariants across generated inputs — port range, argv completeness, interface list deduplication, default selection logic, button state consistency, and PID round-trip. The two approaches are complementary: unit tests verify the happy path and known error branches; property tests explore edge cases across broad input spaces.

| Test file | Approach | Coverage |
|---|---|---|
| `tests/test_launch_app.py` | Property + unit | `find_free_port` range invariant (property); success and fallback paths (unit); `wait_for_server` success and timeout; `start_streamlit` args and creationflags; `_shutdown` proc+PID cleanup |
| `tests/test_live_monitoring_control_bar.py` | Property + unit | PID round-trip (property); `_capture_is_running` with/without psutil; `_start_capture` command construction; Auto-detect omits `--interface` (property); `_wifi_default_index` logic (property); button state consistency (property) |
| `tests/test_run_dashboard.py` | Property + smoke | Import smoke test; argv forwarding completeness (property) |

---

## Correctness Properties

*A property is a characteristic or behavior that should hold true across all valid executions of a system — essentially, a formal statement about what the system should do. Properties serve as the bridge between human-readable specifications and machine-verifiable correctness guarantees.*

### Property 1: Port range invariant

*For any* invocation of `find_free_port()`, regardless of whether port 8501 is free or the OS assigns an ephemeral port, the returned integer SHALL satisfy `1024 <= port <= 65535`.

**Validates: Requirements 1.4**

---

### Property 2: argv forwarding completeness

*For any* list of extra command-line arguments passed to `run_dashboard_friday.py`, after the `sys.argv` assignment executes, every element of `sys.argv[1:]` SHALL appear in the final `sys.argv` list passed to Streamlit, in the same order and without omission.

**Validates: Requirements 3.1**

---

### Property 3: Auto-detect always present and unique

*For any* list of network interfaces returned by `list_interfaces()` (including an empty list or a list that already contains a string "Auto-detect"), the interface options list produced by the Control Bar SHALL contain the string `"Auto-detect"` exactly once and SHALL contain no duplicate entries.

**Validates: Requirements 8.2, 8.5**

---

### Property 4: Wi-Fi default selection

*For any* list of interface display names, the default selectbox index SHALL point to the first entry whose name contains `"wi-fi"` or `"wifi"` (case-insensitive) if one exists, and SHALL point to index 0 (`"Auto-detect"`) if no such entry exists.

**Validates: Requirements 8.3, 8.4**

---

### Property 5: Auto-detect omits interface flag

*For any* capture command constructed by `_start_capture()` when the selected interface is `"Auto-detect"` (sniff_id is `None`), the resulting argument list SHALL NOT contain the string `"--interface"`.

**Validates: Requirements 10.4**

---

### Property 6: Button disabled state is consistent with capture state

*For any* combination of PID-file existence and process liveness, the Start button SHALL be disabled if and only if a capture is currently running (PID file exists and process is alive), and the Stop button SHALL be disabled if and only if no capture is currently running.

**Validates: Requirements 12.1, 12.2**

---

### Property 7: PID file round-trip

*For any* integer PID written to the PID file by `_write_pid(pid)`, a subsequent call to `_read_pid()` SHALL return the same integer value.

**Validates: Requirements 10.2, 11.1, 14.3**
