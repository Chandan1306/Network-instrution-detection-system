# event_store.py - SQLite writer for live detection events and capture status.
#
# Live_Event_Store writes Detection_Event objects and capture-status snapshots
# to a SQLite database in WAL mode so the Streamlit dashboard can read the
# same file without blocking packet capture.
#
# Rule-event deduplication:
#   An in-memory dict[(flow_key, label)] -> last_write_time prevents the same
#   rule alert from being inserted more than once per RULE_ALERT_DEDUP_SECONDS.
#   This is NOT a database constraint; it lives only in this process.
#
# Stale monitor detection:
#   capture_status.last_updated is updated every refresh cycle.  If the monitor
#   crashes, the dashboard detects staleness by comparing last_updated against
#   the current wall clock (threshold: CAPTURE_STALE_SECONDS).
#
# Schema:
#   detections      -- one row per Detection_Event (is_attack=True only)
#   capture_status  -- single row (id=1) updated each cycle; upserted

import logging
import os
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from typing import Iterable, Optional

from src.live.detection_history import Detection_Event
from src.live.live_config import RULE_ALERT_DEDUP_SECONDS, CAPTURE_STALE_SECONDS

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Schema DDL
# ---------------------------------------------------------------------------

_DDL_DETECTIONS = """
CREATE TABLE IF NOT EXISTS detections (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    detected_at  TEXT    NOT NULL,
    source       TEXT    NOT NULL,
    model_name   TEXT    NOT NULL,
    label        TEXT    NOT NULL,
    severity     TEXT    NOT NULL,
    source_ip    TEXT,
    dest_ip      TEXT,
    dest_port    INTEGER,
    protocol     INTEGER,
    total_pkts   INTEGER,
    duration_us  REAL,
    class_code   INTEGER,
    rule_name    TEXT,
    confidence   REAL,
    process_name TEXT,
    remote_host  TEXT,
    hit_count    INTEGER DEFAULT 1,
    last_seen    TEXT
)
"""

_EXTRA_DETECTION_COLUMNS = (
    ("confidence", "REAL"),
    ("process_name", "TEXT"),
    ("remote_host", "TEXT"),
    ("hit_count", "INTEGER DEFAULT 1"),
    ("last_seen", "TEXT"),
)

_DDL_INDEXES = (
    "CREATE INDEX IF NOT EXISTS idx_detections_detected_at ON detections(detected_at)",
    "CREATE INDEX IF NOT EXISTS idx_detections_severity ON detections(severity)",
    "CREATE INDEX IF NOT EXISTS idx_detections_source ON detections(source)",
)

_DDL_STATUS = """
CREATE TABLE IF NOT EXISTS capture_status (
    id            INTEGER PRIMARY KEY CHECK (id = 1),
    started_at    TEXT    NOT NULL,
    last_updated  TEXT    NOT NULL,
    interface     TEXT,
    total_packets INTEGER DEFAULT 0,
    total_bytes   INTEGER DEFAULT 0,
    active_flows  INTEGER DEFAULT 0,
    is_running    INTEGER DEFAULT 1
)
"""

_INSERT_DETECTION = """
INSERT INTO detections
    (detected_at, source, model_name, label, severity,
     source_ip, dest_ip, dest_port, protocol,
     total_pkts, duration_us, class_code, rule_name,
     confidence, process_name, remote_host, hit_count, last_seen)
VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
"""

_UPSERT_STATUS = """
INSERT INTO capture_status
    (id, started_at, last_updated, interface,
     total_packets, total_bytes, active_flows, is_running)
VALUES (1,?,?,?,?,?,?,?)
ON CONFLICT(id) DO UPDATE SET
    started_at    = excluded.started_at,
    last_updated  = excluded.last_updated,
    interface     = excluded.interface,
    total_packets = excluded.total_packets,
    total_bytes   = excluded.total_bytes,
    active_flows  = excluded.active_flows,
    is_running    = excluded.is_running
"""


def resolve_db_path(db_path: Optional[str] = None) -> str:
    """
    Return an absolute path for the SQLite database.

    If db_path is supplied and not empty, return it as-is (resolve to absolute).
    Otherwise build the default path: <project_root>/reports_friday/live_detections.db
    where project_root is the directory two levels above this file
    (src/live/event_store.py -> src/live -> src -> project_root).
    """
    if db_path:
        return os.path.abspath(db_path)
    here = os.path.dirname(os.path.abspath(__file__))   # src/live
    project_root = os.path.dirname(os.path.dirname(here))  # project root
    from src.live.live_config import DEFAULT_DB_SUBDIR, DEFAULT_DB_FILENAME
    return os.path.join(project_root, DEFAULT_DB_SUBDIR, DEFAULT_DB_FILENAME)


class Live_Event_Store:
    """
    Writes Detection_Events and capture-status snapshots to SQLite (WAL mode).

    Parameters:
        db_path -- absolute or relative path to the SQLite file.
                   Pass None to use the default (reports_friday/live_detections.db).
    """

    def __init__(
        self,
        db_path: Optional[str] = None,
        aggregate_incidents: bool = False,
        incident_window_seconds: float = 60.0,
    ) -> None:
        self._db_path: str = resolve_db_path(db_path)
        self._started_at: str = datetime.now(timezone.utc).isoformat()
        self._aggregate_incidents = aggregate_incidents
        self._incident_window_seconds = float(incident_window_seconds)
        # In-memory dedup dict for rule alerts: (flow_key, label) -> monotonic time
        self._rule_last_written: dict = {}
        logger.info("Live_Event_Store: db_path=%s", self._db_path)

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def initialize(self) -> None:
        """Create tables, migrate missing columns/indexes, enable WAL mode."""
        os.makedirs(os.path.dirname(self._db_path), exist_ok=True)
        con = sqlite3.connect(self._db_path, timeout=10)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute(_DDL_DETECTIONS)
            con.execute(_DDL_STATUS)
            existing_cols = {
                row[1] for row in con.execute("PRAGMA table_info(detections)").fetchall()
            }
            for col_name, col_type in _EXTRA_DETECTION_COLUMNS:
                if col_name not in existing_cols:
                    con.execute(f"ALTER TABLE detections ADD COLUMN {col_name} {col_type}")
            for idx_sql in _DDL_INDEXES:
                con.execute(idx_sql)
            con.commit()
        finally:
            con.close()
        logger.info("Live_Event_Store: initialized %s", self._db_path)

    def close(self) -> None:
        """No persistent connection to close; placeholder for symmetry."""
        pass

    # ------------------------------------------------------------------
    # Write
    # ------------------------------------------------------------------

    def write_event(self, event: Detection_Event) -> None:
        """
        Insert one detection event.

        Rule events are subject to per-(flow_key, label) cooldown:
        the same alert is not written more than once per RULE_ALERT_DEDUP_SECONDS.
        ML events are written unconditionally (Prediction_Store already deduplicates
        them upstream).
        """
        if not event.is_attack:
            return

        # Rule-event dedup: in-memory cooldown
        if event.source == "rule":
            dedup_key = (event.flow_key, event.label)
            now_mono = time.monotonic()
            last = self._rule_last_written.get(dedup_key, 0.0)
            if (now_mono - last) < RULE_ALERT_DEDUP_SECONDS:
                return
            self._rule_last_written[dedup_key] = now_mono

        self._insert(event)

    def write_events(self, events: Iterable[Detection_Event]) -> None:
        """Write multiple events; each is subject to its own dedup logic."""
        for evt in events:
            self.write_event(evt)

    def update_status(
        self,
        interface: str,
        total_packets: int,
        total_bytes: int,
        active_flows: int,
        is_running: bool = True,
    ) -> None:
        """Upsert the single-row capture_status record."""
        now = datetime.now(timezone.utc).isoformat()
        try:
            con = sqlite3.connect(self._db_path, timeout=5)
            try:
                con.execute(_UPSERT_STATUS, (
                    self._started_at,
                    now,
                    interface,
                    total_packets,
                    total_bytes,
                    active_flows,
                    1 if is_running else 0,
                ))
                con.commit()
            finally:
                con.close()
        except Exception as exc:
            logger.warning("Live_Event_Store: status update failed: %s", exc)

    def mark_stopped(self) -> None:
        """Set is_running=0 on clean shutdown."""
        self.update_status(
            interface="",
            total_packets=0,
            total_bytes=0,
            active_flows=0,
            is_running=False,
        )

    # ------------------------------------------------------------------
    # Private
    # ------------------------------------------------------------------

    def prune_old_events(self, retention_days: int = 30, max_rows: int = 100_000) -> int:
        """Delete expired rows older than *retention_days* and cap total rows to *max_rows*."""
        if not os.path.exists(self._db_path):
            return 0
        deleted = 0
        cutoff_iso = (datetime.now(timezone.utc) - timedelta(days=max(1, retention_days))).isoformat()
        try:
            con = sqlite3.connect(self._db_path, timeout=5)
            try:
                cur = con.execute("DELETE FROM detections WHERE detected_at < ?", (cutoff_iso,))
                deleted += cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
                total = con.execute("SELECT COUNT(*) FROM detections").fetchone()[0]
                if total > max_rows:
                    excess = total - max_rows
                    cur2 = con.execute(
                        "DELETE FROM detections WHERE id IN ("
                        "  SELECT id FROM detections ORDER BY id ASC LIMIT ?"
                        ")",
                        (excess,),
                    )
                    deleted += cur2.rowcount if cur2.rowcount and cur2.rowcount > 0 else 0
                con.commit()
            finally:
                con.close()
        except Exception as exc:
            logger.warning("Live_Event_Store: prune failed: %s", exc)
        return deleted

    def _insert(self, event: Detection_Event) -> None:
        now_iso = event.detected_at.isoformat()
        conf_val = getattr(event, "confidence", None)
        proc_val = getattr(event, "process_name", None)
        host_val = getattr(event, "remote_host", None)
        try:
            con = sqlite3.connect(self._db_path, timeout=5)
            try:
                if self._aggregate_incidents and self._incident_window_seconds > 0:
                    cutoff_iso = (
                        event.detected_at - timedelta(seconds=self._incident_window_seconds)
                    ).isoformat()
                    row = con.execute(
                        "SELECT id FROM detections "
                        "WHERE source=? AND label=? AND COALESCE(source_ip,'')=? "
                        "AND COALESCE(last_seen, detected_at) >= ? "
                        "ORDER BY id DESC LIMIT 1",
                        (event.source, event.label, str(event.source_ip or ""), cutoff_iso),
                    ).fetchone()
                    if row is not None:
                        con.execute(
                            "UPDATE detections SET "
                            "hit_count = COALESCE(hit_count, 1) + 1, "
                            "last_seen = ?, "
                            "total_pkts = MAX(COALESCE(total_pkts, 0), ?), "
                            "process_name = COALESCE(process_name, ?), "
                            "remote_host = COALESCE(remote_host, ?) "
                            "WHERE id = ?",
                            (now_iso, event.total_packets, proc_val, host_val, row[0]),
                        )
                        con.commit()
                        return

                con.execute(_INSERT_DETECTION, (
                    now_iso,
                    event.source,
                    event.model_name,
                    event.label,
                    event.severity,
                    event.source_ip,
                    event.destination_ip,
                    event.destination_port,
                    event.protocol,
                    event.total_packets,
                    event.flow_duration_us,
                    event.class_code,
                    event.rule_name,
                    conf_val,
                    proc_val,
                    host_val,
                    1,
                    now_iso,
                ))
                con.commit()
            finally:
                con.close()
        except Exception as exc:
            logger.warning("Live_Event_Store: insert failed: %s", exc)
