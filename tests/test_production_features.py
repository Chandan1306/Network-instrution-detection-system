"""tests/test_production_features.py - Unit tests for production & consumer UX upgrades."""

from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import numpy as np
import pandas as pd
import pytest

from src.detection.rule_engine import Rule_Engine
from src.live.connection_monitor import scan_active_connections
from src.live.detection_history import Detection_Event, SEVERITY_HIGH
from src.live.enrichment import HostResolver, ProcessResolver, enrich_event, service_name_for_port
from src.live.event_reader import Live_Event_Reader
from src.live.event_store import Live_Event_Store
from src.live.explainer import explain_detection
from src.live.feature_constants import ALL_69_FEATURES
from src.live.firewall import block_ip, list_blocked_ips, unblock_ip, validate_blockable_ip
from src.live.inference import Live_Inferencer
from src.live.live_rule_engine import Live_Rule_Engine
from src.live.threat_intel import ThreatIntelEngine
from src.live.tray import build_tray_image
from src.settings import (
    AppSettings,
    add_allowlist_ip,
    get_effective_thresholds,
    is_ip_allowlisted,
    is_private_or_local_ip,
    is_process_allowlisted,
    load_settings,
    remove_allowlist_ip,
    save_settings,
)
from src.severity import assign_live_severity, assign_offline_severity


# ---------------------------------------------------------------------------
# Settings & Profiles
# ---------------------------------------------------------------------------

class TestSettingsAndProfiles:

    def test_defaults_when_file_missing(self, tmp_path):
        cfg = load_settings(str(tmp_path / "missing.json"))
        assert cfg.ui_mode == "home"
        assert cfg.profile == "home"
        assert cfg.retention_days == 30

    def test_corrupt_json_falls_back_to_defaults(self, tmp_path):
        p = tmp_path / "bad.json"
        p.write_text("{not valid json", encoding="utf-8")
        cfg = load_settings(str(p))
        assert cfg.profile == "home"

    def test_save_and_load_round_trip(self, tmp_path):
        p = str(tmp_path / "settings.json")
        s = AppSettings(
            ui_mode="soc",
            profile="balanced",
            allowlist_ips=["192.168.1.1", "10.0.0.0/8", "invalid-ip"],
            allowlist_processes=["steam.exe", "STEAM.EXE"],
            retention_days=45,
        )
        save_settings(s, p)
        loaded = load_settings(p)
        assert loaded.ui_mode == "soc"
        assert loaded.profile == "balanced"
        assert loaded.allowlist_ips == ["192.168.1.1", "10.0.0.0/8"]
        assert loaded.allowlist_processes == ["steam.exe"]
        assert loaded.retention_days == 45

    def test_allowlist_add_remove_and_match(self, tmp_path):
        p = str(tmp_path / "settings.json")
        add_allowlist_ip("10.20.0.0/16", p)
        cfg = load_settings(p)
        assert is_ip_allowlisted("10.20.5.99", cfg.allowlist_ips)
        assert not is_ip_allowlisted("8.8.8.8", cfg.allowlist_ips)
        remove_allowlist_ip("10.20.0.0/16", p)
        assert load_settings(p).allowlist_ips == []

    def test_process_allowlist_case_insensitive(self):
        assert is_process_allowlisted("Chrome.exe", ["chrome.exe"])
        assert not is_process_allowlisted("powershell.exe", ["chrome.exe"])

    def test_profile_thresholds_differ(self):
        home = get_effective_thresholds(profile_override="home")
        strict = get_effective_thresholds(profile_override="strict")
        assert home["high_traffic_bytes_per_sec"] > strict["high_traffic_bytes_per_sec"]
        assert home["ml_confidence_threshold"] > strict["ml_confidence_threshold"]
        assert home["ignore_private_sensitive_ports"] is True
        assert strict["ignore_private_sensitive_ports"] is False


# ---------------------------------------------------------------------------
# Rule Engine Profile Calibration & Severity
# ---------------------------------------------------------------------------

class TestProfilesAndSeverity:

    def test_home_profile_ignores_normal_streaming_bandwidth(self):
        engine = Live_Rule_Engine(profile="home")
        row = {col: 0.0 for col in ALL_69_FEATURES}
        row.update({
            "Source IP": "192.168.1.10",
            "Destination IP": "142.250.1.1",
            "Destination Port": 443.0,
            "Flow Duration": 5_000_000.0,
            "Flow Bytes/s": 4_000_000.0,  # 4 MB/s — triggers strict (1 MB/s) but not home (25 MB/s)
        })
        res = engine.analyze(pd.DataFrame([row]))
        assert res.iloc[0]["rule_alert"] == "Normal"

    def test_home_profile_ignores_private_lan_smb_port(self):
        engine = Live_Rule_Engine(profile="home")
        row = {col: 0.0 for col in ALL_69_FEATURES}
        row.update({
            "Source IP": "192.168.1.10",
            "Destination IP": "192.168.1.20",
            "Destination Port": 445.0,
            "Flow Duration": 100_000.0,
        })
        res = engine.analyze(pd.DataFrame([row]))
        assert res.iloc[0]["rule_alert"] == "Normal"

    def test_home_profile_still_flags_external_sensitive_port(self):
        engine = Live_Rule_Engine(profile="home")
        row = {col: 0.0 for col in ALL_69_FEATURES}
        row.update({
            "Source IP": "192.168.1.10",
            "Destination IP": "198.51.100.5",
            "Destination Port": 22.0,
            "Flow Duration": 100_000.0,
        })
        res = engine.analyze(pd.DataFrame([row]))
        assert res.iloc[0]["rule_alert"] == "Sensitive Port Access"

    def test_shared_severity_multiday_and_threat_intel(self):
        assert assign_live_severity("Threat Intel Match") == "high"
        assert assign_live_severity("Heartbleed") == "high"
        assert assign_live_severity("Web Attack - XSS") == "medium"
        assert assign_offline_severity("Infiltration", "Normal") == "High"
        assert assign_offline_severity("SSH-Patator", "Normal") == "Medium"


# ---------------------------------------------------------------------------
# Confidence Thresholding in Live_Inferencer
# ---------------------------------------------------------------------------

class TestInferenceConfidence:

    def test_low_confidence_attack_suppressed(self):
        classes = np.array(["BENIGN", "Bot", "DDoS", "PortScan"])
        mock_scaler = MagicMock()
        mock_scaler.n_features_in_ = 69
        mock_scaler.transform.side_effect = lambda X: X

        mock_le = MagicMock()
        mock_le.classes_ = classes
        mock_le.inverse_transform.side_effect = lambda codes: np.array([classes[c] for c in codes])

        mock_rf = MagicMock()
        mock_rf.classes_ = np.array([0, 1, 2, 3])
        mock_rf.predict.return_value = np.array([2])  # DDoS
        mock_rf.predict_proba.return_value = np.array([[0.40, 0.05, 0.55, 0.00]])  # 55% conf

        def _load(path):
            fname = os.path.basename(path)
            if fname == "scaler.joblib":
                return mock_scaler
            if fname == "label_encoder.joblib":
                return mock_le
            return mock_rf

        with patch("src.live.inference._joblib_load", side_effect=_load):
            inf = Live_Inferencer(
                algorithms=("random_forest",),
                min_packets=1,
                confidence_threshold=0.80,
            )

        row = {f: 1.0 for f in ALL_69_FEATURES}
        row.update({
            "Source IP": "10.0.0.5",
            "Destination IP": "198.51.100.1",
            "Source Port": 5000,
            "Destination Port": 80,
            "Protocol": 6,
            "Total Fwd Packets": 10.0,
            "Total Backward Packets": 5.0,
        })
        preds = inf.predict_batch(pd.DataFrame([row]))
        assert len(preds) == 1
        assert preds[0].label == "DDoS"
        assert preds[0].confidence == pytest.approx(0.55)
        assert preds[0].low_confidence is True
        assert preds[0].is_attack is False


# ---------------------------------------------------------------------------
# Threat Intelligence & Enrichment
# ---------------------------------------------------------------------------

class TestThreatIntelAndEnrichment:

    def test_exact_ip_cidr_and_domain_matching(self, tmp_path):
        bl = tmp_path / "blocklist.txt"
        bl.write_text(
            "# sample\n"
            "203.0.113.99 # Test C2\n"
            "198.51.100.0/24 ; Test CIDR\n"
            "evil.example # Phishing\n",
            encoding="utf-8",
        )
        ti = ThreatIntelEngine(str(bl))
        assert ti.indicator_count == 3

        hit_ip = ti.check_ip("203.0.113.99")
        assert hit_ip is not None and hit_ip.category == "Test C2"

        hit_cidr = ti.check_ip("198.51.100.42")
        assert hit_cidr is not None and hit_cidr.match_type == "cidr"

        hit_dom = ti.check_domain("sub.evil.example")
        assert hit_dom is not None and hit_dom.indicator == "evil.example"

        # Private IPs never flagged even if queried
        assert ti.check_ip("192.168.1.50") is None

    def test_enrichment_service_and_event(self):
        assert service_name_for_port(443) == "HTTPS"
        assert service_name_for_port(22) == "SSH"

        evt = Detection_Event(
            source="rule",
            model_name="rule_engine",
            label="Sensitive Port Access",
            is_attack=True,
            severity=SEVERITY_HIGH,
            flow_key=("192.168.1.5", "203.0.113.10", 51234, 22, 6),
            detected_at=datetime.now(timezone.utc),
            source_ip="192.168.1.5",
            destination_ip="203.0.113.10",
            destination_port=22,
            protocol=6,
            total_packets=5,
            flow_duration_us=1000.0,
        )
        mock_pr = MagicMock()
        mock_pr.lookup.return_value = "ssh.exe"
        mock_hr = MagicMock()
        mock_hr.resolve.return_value = "remote.host.example"
        enriched = enrich_event(evt, proc_resolver=mock_pr, host_resolver=mock_hr)
        assert enriched.process_name == "ssh.exe"
        assert enriched.remote_host == "remote.host.example"


# ---------------------------------------------------------------------------
# Event Store Incident Aggregation, Migration & Retention
# ---------------------------------------------------------------------------

class TestEventStoreProductionHardening:

    def test_incident_aggregation_merges_repeats(self, tmp_path):
        db = str(tmp_path / "agg.db")
        store = Live_Event_Store(db_path=db, aggregate_incidents=True, incident_window_seconds=60.0)
        store.initialize()
        now = datetime.now(timezone.utc)
        for i in range(4):
            evt = Detection_Event(
                source="ml",
                model_name="random_forest",
                label="PortScan",
                is_attack=True,
                severity="medium",
                flow_key=("198.51.100.7", "192.168.1.5", 40000 + i, 80 + i, 6),
                detected_at=now + timedelta(seconds=i),
                source_ip="198.51.100.7",
                destination_ip="192.168.1.5",
                destination_port=80 + i,
                protocol=6,
                total_packets=5 + i,
                flow_duration_us=1000.0,
                confidence=0.92,
                process_name="nmap.exe",
            )
            store.write_event(evt)

        reader = Live_Event_Reader(db_path=db)
        rows = reader.get_recent_detections(limit=10)
        assert len(rows) == 1
        assert rows[0]["hit_count"] == 4
        assert rows[0]["process_name"] == "nmap.exe"
        assert rows[0]["confidence"] == pytest.approx(0.92)

    def test_prune_old_events_respects_days_and_max_rows(self, tmp_path):
        db = str(tmp_path / "prune.db")
        store = Live_Event_Store(db_path=db)
        store.initialize()
        old_ts = datetime.now(timezone.utc) - timedelta(days=60)
        new_ts = datetime.now(timezone.utc)
        for idx, ts in enumerate([old_ts, old_ts, new_ts, new_ts, new_ts]):
            store.write_event(Detection_Event(
                source="ml",
                model_name="rf",
                label="DDoS",
                is_attack=True,
                severity="high",
                flow_key=("1.1.1.1", "2.2.2.2", 1000 + idx, 80, 6),
                detected_at=ts,
                source_ip="1.1.1.1",
                destination_ip="2.2.2.2",
                destination_port=80,
                protocol=6,
                total_packets=10,
                flow_duration_us=1000.0,
            ))

        deleted = store.prune_old_events(retention_days=30, max_rows=2)
        assert deleted >= 3
        assert Live_Event_Reader(db_path=db).get_total_detection_count() == 2

    def test_schema_migration_adds_indexes_and_columns(self, tmp_path):
        db = str(tmp_path / "legacy.db")
        con = sqlite3.connect(db)
        con.execute("""CREATE TABLE detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            detected_at TEXT NOT NULL, source TEXT NOT NULL,
            model_name TEXT NOT NULL, label TEXT NOT NULL,
            severity TEXT NOT NULL, source_ip TEXT, dest_ip TEXT,
            dest_port INTEGER, protocol INTEGER, total_pkts INTEGER,
            duration_us REAL, class_code INTEGER, rule_name TEXT
        )""")
        con.commit()
        con.close()

        store = Live_Event_Store(db_path=db)
        store.initialize()

        con = sqlite3.connect(db)
        cols = {r[1] for r in con.execute("PRAGMA table_info(detections)").fetchall()}
        idxs = {r[1] for r in con.execute("PRAGMA index_list(detections)").fetchall()}
        con.close()
        assert {"confidence", "process_name", "remote_host", "hit_count", "last_seen"}.issubset(cols)
        assert "idx_detections_detected_at" in idxs


# ---------------------------------------------------------------------------
# Explainer, Firewall Guardrails, Non-Admin Watch & Tray Icon
# ---------------------------------------------------------------------------

class TestExplainerFirewallAndFallback:

    def test_explainer_produces_friendly_guidance(self):
        exp = explain_detection({
            "label": "Potential SYN Scan",
            "source_ip": "198.51.100.8",
            "dest_ip": "192.168.1.5",
            "dest_port": 22,
            "total_pkts": 25,
            "hit_count": 3,
        })
        assert "Port Scanning" in exp.title
        assert "198.51.100.8" in exp.what_happened
        assert "repeated 3 times" in exp.what_happened
        assert "Block" in exp.what_to_do or "block" in exp.what_to_do

    def test_firewall_guardrails_reject_unsafe_ips(self):
        for bad_ip in ["127.0.0.1", "::1", "0.0.0.0", "224.0.0.1", "192.168.1.1", "not-an-ip"]:
            ok, msg = validate_blockable_ip(bad_ip)
            assert ok is False, f"{bad_ip} should be blocked by guardrail"

    def test_firewall_block_and_unblock_with_mock_runner(self, tmp_path):
        state = str(tmp_path / "blocked.json")
        calls = []

        def fake_runner(cmd):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="Ok.", stderr="")

        ok, msg = block_ip("203.0.113.77", reason="Port Scan", state_path=state, runner=fake_runner)
        assert ok is True
        assert len(calls) == 2  # inbound + outbound netsh rule
        assert len(list_blocked_ips(state)) == 1

        ok_u, _ = unblock_ip("203.0.113.77", state_path=state, runner=fake_runner)
        assert ok_u is True
        assert list_blocked_ips(state) == []

    def test_non_admin_connection_watch_detects_threat_intel(self, tmp_path):
        bl = tmp_path / "bl.txt"
        bl.write_text("203.0.113.99 # Malicious C2\n", encoding="utf-8")
        ti = ThreatIntelEngine(str(bl))

        fake_conn = MagicMock()
        fake_conn.laddr = MagicMock(ip="192.168.1.5", port=55000)
        fake_conn.raddr = MagicMock(ip="203.0.113.99", port=443)
        fake_conn.type = "SocketKind.SOCK_STREAM"
        fake_conn.pid = 4242
        fake_conn.status = "ESTABLISHED"

        fake_proc = MagicMock()
        fake_proc.name.return_value = "curl.exe"

        with patch("psutil.net_connections", return_value=[fake_conn]), \
             patch("psutil.Process", return_value=fake_proc):
            conns, events = scan_active_connections(
                threat_intel=ti,
                host_resolver=HostResolver(async_lookup=False),
                settings=AppSettings(threat_intel_enabled=True),
            )

        assert len(conns) == 1
        assert conns[0]["Process"] == "curl.exe"
        assert len(events) == 1
        assert events[0].label == "Threat Intel Match"
        assert events[0].severity == "high"

    def test_tray_image_builds_cleanly(self):
        img = build_tray_image(64)
        assert img.size == (64, 64)

    def test_ipv6_packet_accepted_by_capturer_and_callback(self):
        from src.live.capturer import Packet_Capturer
        from src.live.monitor import _make_packet_callback
        import threading

        with patch("src.live.capturer._import_scapy") as mock_imp, \
             patch("src.live.capturer.list_interfaces", return_value=[{"name": "Wi-Fi", "sniff_id": "wifi", "_win_name": "Wi-Fi", "_win_guid": ""}]):
            mock_sa = MagicMock()
            mock_sa.IP = type("IP", (), {})
            mock_sa.IPv6 = type("IPv6", (), {})
            mock_sa.TCP = type("TCP", (), {})
            mock_sa.UDP = type("UDP", (), {})
            mock_imp.return_value = mock_sa

            cb = MagicMock()
            cap = Packet_Capturer("wifi", threading.Event(), cb)
            cap._sa = mock_sa

            pkt = MagicMock()
            pkt.haslayer.side_effect = lambda layer: layer is mock_sa.IPv6
            cap._handle_packet(pkt)
            cb.assert_called_once_with(pkt)

        from scapy.all import IPv6 as ScapyIPv6, TCP as ScapyTCP
        tracker = MagicMock()
        pkt_cb = _make_packet_callback(tracker)
        pkt6 = ScapyIPv6(src="2001:db8::1", dst="2001:db8::2") / ScapyTCP(sport=12345, dport=443, flags="S")
        pkt6.time = 1700000000.0
        pkt_cb(pkt6)
        tracker.update.assert_called_once()
        assert tracker.update.call_args[0][0] == "2001:db8::1"
        assert tracker.update.call_args[0][1] == "2001:db8::2"
        assert tracker.update.call_args[0][3] == 443

    def test_pcap_flow_dataframe_scores_cleanly_with_predict_batch(self):
        from src.live.flow_tracker import Flow_Tracker
        tracker = Flow_Tracker(max_flows=100, flow_timeout=300)
        for i in range(5):
            tracker.update("10.0.0.5", "192.168.1.1", 12345, 20 + i, 6, 60, 40, 0x02, 1700000000.0 + i * 0.01)
        rows = tracker.flush_all()
        snap = pd.DataFrame(rows)
        for col in ALL_69_FEATURES:
            if col not in snap.columns:
                snap[col] = 0.0
        snap = snap.fillna(0.0)

        inf = Live_Inferencer(min_packets=1)
        preds = inf.predict_batch(snap)
        assert len(preds) == len(snap) * len(inf.loaded_algorithms)

    def test_run_dashboard_binds_localhost_by_default(self):
        with open("run_dashboard_friday.py", "r", encoding="utf-8") as fh:
            src = fh.read()
        assert "127.0.0.1" in src
        assert "--server.address" in src
