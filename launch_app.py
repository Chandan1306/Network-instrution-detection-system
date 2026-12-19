# launch_app.py
# Native Windows desktop launcher for the NIDS Streamlit dashboard.
# Opens the Streamlit server in a background subprocess, waits for it
# to become ready, then presents it in a pywebview Edge WebView2 window.
#
# Usage:
#   python launch_app.py
#   (or double-click Start_NIDS_App.bat for auto-elevated launch)

import atexit
import os
import signal
import socket
import subprocess
import sys
import time
import urllib.request

# pywebview is a mandatory runtime dependency (pip install pywebview)
import webview

# ---------------------------------------------------------------------------
# Project paths
# ---------------------------------------------------------------------------
_PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
_DASHBOARD_SCRIPT = os.path.join(_PROJECT_ROOT, "run_dashboard_friday.py")
_PID_FILE = os.path.join(_PROJECT_ROOT, "reports_friday", "live_capture.pid")

# ---------------------------------------------------------------------------
# Module-level state
# ---------------------------------------------------------------------------
_STREAMLIT_PROC: "subprocess.Popen | None" = None

# ---------------------------------------------------------------------------
# Port discovery
# ---------------------------------------------------------------------------

def find_free_port() -> int:
    """
    Try to bind 127.0.0.1:8501.
    If the bind succeeds the port is free â€” close the socket and return 8501.
    If the bind raises OSError, bind to ('', 0) to let the OS pick;
    read getsockname()[1], close, return that port.
    Returns an integer in [1024, 65535].
    """
    preferred = 8501
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind(("127.0.0.1", preferred))
            return preferred
        except OSError:
            pass
    # Port 8501 is in use â€” ask OS for a free ephemeral port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("", 0))
        port = s.getsockname()[1]
    return port


# ---------------------------------------------------------------------------
# Streamlit subprocess
# ---------------------------------------------------------------------------

def start_streamlit(port: int) -> subprocess.Popen:
    """
    Build the argv list:
      [sys.executable, _DASHBOARD_SCRIPT,
       '--server.port', str(port),
       '--server.address', '127.0.0.1',
       '--server.headless', 'true',
       '--browser.gatherUsageStats', 'false']
    Spawn with creationflags=subprocess.CREATE_NO_WINDOW on Windows (use 0 on other platforms).
    Store result in global _STREAMLIT_PROC and return it.
    """
    global _STREAMLIT_PROC
    argv = [
        sys.executable, _DASHBOARD_SCRIPT,
        "--server.port", str(port),
        "--server.address", "127.0.0.1",
        "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
    ]
    creation_flags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    _STREAMLIT_PROC = subprocess.Popen(argv, creationflags=creation_flags)
    return _STREAMLIT_PROC


# ---------------------------------------------------------------------------
# Health-check
# ---------------------------------------------------------------------------

def wait_for_server(port: int, timeout: int = 30, poll_interval: float = 1.0) -> bool:
    """
    Poll http://127.0.0.1:<port>/_stcore/health with urllib.request.urlopen
    (timeout=1) up to `timeout` seconds.
    Catch ALL exceptions (urllib.error.URLError, OSError, etc.) and treat as
    "not ready yet" (continue loop).
    Return True on first HTTP 200; return False after all attempts fail.
    """
    url = f"http://127.0.0.1:{port}/_stcore/health"
    interval = max(0.05, float(poll_interval))
    attempts = max(1, int(round(timeout / interval)))
    for _ in range(attempts):
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            pass
        time.sleep(interval)
    return False


# ---------------------------------------------------------------------------
# Shutdown
# ---------------------------------------------------------------------------

def _shutdown() -> None:
    """
    Terminate _STREAMLIT_PROC if alive (check .poll() is None, then .terminate()).
    If _PID_FILE exists, read the PID and send os.kill(pid, signal.SIGTERM).
    Delete the PID file (ignore FileNotFoundError and ProcessLookupError and OSError).
    """
    global _STREAMLIT_PROC
    if _STREAMLIT_PROC is not None and _STREAMLIT_PROC.poll() is None:
        _STREAMLIT_PROC.terminate()
    _STREAMLIT_PROC = None

    if os.path.exists(_PID_FILE):
        try:
            with open(_PID_FILE, "r") as fh:
                pid = int(fh.read().strip())
            os.kill(pid, signal.SIGTERM)
        except (FileNotFoundError, ProcessLookupError, OSError):
            pass

    try:
        os.remove(_PID_FILE)
    except (FileNotFoundError, OSError):
        pass


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main() -> None:
    """
    Entry point for the NIDS Desktop App launcher.

    1. Find a free port (prefers 8501)
    2. Start Streamlit as a hidden background subprocess
    3. Register _shutdown() with atexit for clean exit
    4. Poll the health endpoint until ready (up to 30 s)
       â€” on timeout: show tkinter error dialog, terminate, exit(1)
    5. Create a pywebview window and start the event loop
    """
    port = find_free_port()

    print(f"[NIDS Launcher] Starting Streamlit on port {port}...")
    start_streamlit(port)
    atexit.register(_shutdown)

    print(f"[NIDS Launcher] Waiting for Streamlit server...")
    ready = wait_for_server(port, timeout=30, poll_interval=0.25)
    if not ready:
        # Show error before giving up (lazy import keeps normal startup fast)
        import tkinter
        import tkinter.messagebox

        root = tkinter.Tk()
        root.withdraw()
        tkinter.messagebox.showerror(
            "NIDS Launcher",
            f"Streamlit server did not start within 30 seconds on port {port}.\n"
            "Please check that all dependencies are installed:\n"
            "  pip install -r requirements.txt"
        )
        root.destroy()
        _shutdown()
        sys.exit(1)

    print(f"[NIDS Launcher] Server ready. Opening desktop window...")
    tray = None
    try:
        from src.settings import load_settings
        if load_settings().minimize_to_tray and "--no-tray" not in sys.argv:
            import webbrowser
            from src.live.tray import TrayController
            url = f"http://127.0.0.1:{port}"
            tray = TrayController(
                on_open_dashboard=lambda: webbrowser.open(url),
                on_exit=_shutdown,
            )
            tray.start()
    except Exception:
        tray = None

    window = webview.create_window(
        "Intelligent NIDS \u2014 Security Operations Centre",
        f"http://127.0.0.1:{port}",
        width=1360,
        height=860,
        min_size=(1024, 680),
    )
    # Allow st.download_button to save files in the Edge WebView2 window.
    try:
        webview.settings["ALLOW_DOWNLOADS"] = True
    except (KeyError, TypeError, AttributeError):
        pass   # older pywebview versions may not support this key
    webview.start()
    # webview.start() blocks until the window is closed
    if tray is not None:
        tray.stop()
    _shutdown()


if __name__ == "__main__":
    main()
