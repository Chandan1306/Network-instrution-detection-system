"""tray.py - System tray icon and desktop alert notifications for AEGIS NIDS.

Allows the desktop launcher to stay active in the Windows system tray and
surface native notifications when high-severity threats are detected.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Callable, Optional

logger = logging.getLogger(__name__)


def build_tray_image(size: int = 64):
    """Generate an AEGIS NIDS shield icon image in memory using Pillow."""
    from PIL import Image, ImageDraw

    img = Image.new("RGBA", (size, size), (9, 13, 22, 0))
    draw = ImageDraw.Draw(img)
    margin = max(4, size // 10)
    shield = [
        (size // 2, margin),
        (size - margin, margin + size // 6),
        (size - margin, size // 2 + size // 10),
        (size // 2, size - margin),
        (margin, size // 2 + size // 10),
        (margin, margin + size // 6),
    ]
    draw.polygon(shield, fill=(6, 182, 212, 255), outline=(226, 232, 240, 255))
    inner = [
        (size // 2, margin + size // 8),
        (size - margin - size // 8, margin + size // 4),
        (size - margin - size // 8, size // 2),
        (size // 2, size - margin - size // 8),
        (margin + size // 8, size // 2),
        (margin + size // 8, margin + size // 4),
    ]
    draw.polygon(inner, fill=(11, 17, 32, 255))
    return img


class TrayController:
    """Manages the background pystray icon and high-severity alert poller."""

    def __init__(
        self,
        on_open_dashboard: Optional[Callable[[], None]] = None,
        on_exit: Optional[Callable[[], None]] = None,
        poll_interval_s: float = 5.0,
    ) -> None:
        self._on_open_dashboard = on_open_dashboard
        self._on_exit = on_exit
        self._poll_interval_s = max(1.0, float(poll_interval_s))
        self._stop_event = threading.Event()
        self._icon = None
        self._thread: Optional[threading.Thread] = None
        self._poll_thread: Optional[threading.Thread] = None
        self._last_seen_id = 0

    def start(self) -> bool:
        """Start the system tray icon and alert-notification watcher."""
        try:
            import pystray
        except ImportError:
            logger.info("pystray not installed; system tray disabled.")
            return False

        try:
            image = build_tray_image()
            menu = pystray.Menu(
                pystray.MenuItem("Open AEGIS Dashboard", self._handle_open, default=True),
                pystray.MenuItem("Stop Live Protection", self._handle_stop_capture),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Exit AEGIS NIDS", self._handle_exit),
            )
            self._icon = pystray.Icon("AEGIS_NIDS", image, "AEGIS NIDS Protection", menu)
        except Exception as exc:
            logger.warning("Failed to initialize system tray icon: %s", exc)
            return False

        self._init_last_seen_id()
        self._thread = threading.Thread(target=self._run_icon, daemon=True, name="aegis-tray")
        self._thread.start()

        self._poll_thread = threading.Thread(
            target=self._poll_high_alerts, daemon=True, name="aegis-notify"
        )
        self._poll_thread.start()
        return True

    def stop(self) -> None:
        """Stop tray icon and watcher threads."""
        self._stop_event.set()
        if self._icon is not None:
            try:
                self._icon.stop()
            except Exception:
                pass

    def _run_icon(self) -> None:
        try:
            if self._icon is not None:
                self._icon.run()
        except Exception as exc:
            logger.debug("Tray run loop exited: %s", exc)

    def _init_last_seen_id(self) -> None:
        try:
            from src.live.event_reader import Live_Event_Reader
            rows = Live_Event_Reader().get_recent_detections(limit=1)
            if rows:
                self._last_seen_id = int(rows[0].get("id", 0))
        except Exception:
            self._last_seen_id = 0

    def _poll_high_alerts(self) -> None:
        from src.live.event_reader import Live_Event_Reader
        from src.live.explainer import explain_detection
        from src.settings import load_settings

        reader = Live_Event_Reader()
        while not self._stop_event.is_set():
            try:
                cfg = load_settings()
                if cfg.notifications_enabled and self._icon is not None:
                    new_rows = reader.get_detections_since(self._last_seen_id)
                    for row in new_rows:
                        rid = int(row.get("id", 0))
                        if rid > self._last_seen_id:
                            self._last_seen_id = rid
                        if str(row.get("severity", "")).lower() == "high":
                            exp = explain_detection(row)
                            try:
                                self._icon.notify(exp.what_happened[:200], f"AEGIS Alert: {exp.title}")
                            except Exception:
                                pass
            except Exception:
                pass
            self._stop_event.wait(self._poll_interval_s)

    def _handle_open(self, icon=None, item=None) -> None:
        if self._on_open_dashboard is not None:
            try:
                self._on_open_dashboard()
            except Exception:
                pass

    def _handle_stop_capture(self, icon=None, item=None) -> None:
        try:
            from src.live.capture_control import stop_capture
            stop_capture()
        except Exception:
            pass

    def _handle_exit(self, icon=None, item=None) -> None:
        self.stop()
        if self._on_exit is not None:
            try:
                self._on_exit()
            except Exception:
                pass
