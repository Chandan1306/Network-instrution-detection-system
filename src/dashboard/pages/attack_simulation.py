# attack_simulation.py - Attack Simulation Panel for NIDS demonstration.
# Passes synthetic flows through the REAL rule engine and event store.
# No real network traffic is generated.
import streamlit as st
from datetime import timezone
from src.dashboard.theme import inject_soc_css, style_plotly_fig, render_animated_table

inject_soc_css()
st.title("🎯 Attack Simulation Panel")
st.caption(
    "Demonstrates all five rule-based detection scenarios. "
    "Each button injects a **synthetic flow** (TEST-NET addresses, RFC 5737) "
    "through the **actual rule engine and SQLite event store**. "
    "No real packets are sent."
)

try:
    from src.live.attack_simulator import (
        simulate_port_scan,
        simulate_sensitive_port,
        simulate_high_traffic,
        simulate_high_packet_rate,
        simulate_anomalous_duration,
    )
    _ok = True
except Exception as _e:
    st.error(f"Cannot load attack simulator: {_e}")
    _ok = False

SCENARIOS = [
    ("sim_port_scan",     "🔍 Simulate Port Scan",         simulate_port_scan      if _ok else None,
     "SYN Flag Count > 5  AND  Flow Duration < 0.5 s",   "Potential SYN Scan",    "high"),
    ("sim_sensitive",     "🔑 Simulate Sensitive Port Access", simulate_sensitive_port if _ok else None,
     "Destination Port ∈ {22, 23, 445, 3389}",           "Sensitive Port Access", "low"),
    ("sim_high_traffic",  "📈 Simulate High Traffic Volume",  simulate_high_traffic   if _ok else None,
     "Flow Bytes/s > 1,000,000  (~1 MB/s)",              "High Traffic Volume",   "medium"),
    ("sim_high_pkt",      "⚡ Simulate High Packet Rate",     simulate_high_packet_rate if _ok else None,
     "Fwd Packets/s > 10,000",                           "High Packet Rate",      "medium"),
    ("sim_anomalous",     "⏱️ Simulate Anomalous Duration",   simulate_anomalous_duration if _ok else None,
     "Flow Duration > 120 s",                            "Anomalous Duration",    "medium"),
]

SEV_COLOUR = {"high": "🔴", "medium": "🟠", "low": "🟡"}

st.divider()

for key, label, fn, condition, expected_label, expected_sev in SCENARIOS:
    with st.expander(label, expanded=False):
        st.markdown(f"**Rule condition:** `{condition}`")
        st.markdown(f"**Expected alert:** `{expected_label}` &nbsp; {SEV_COLOUR.get(expected_sev,'')} `{expected_sev}`")
        st.caption("Source: 192.0.2.100  →  Destination: 192.0.2.1  (TEST-NET RFC 5737, synthetic only)")

        col_btn, col_clear = st.columns([2, 1])
        run   = col_btn.button(f"▶ Run {expected_label}", key=f"btn_{key}")
        clear = col_clear.button("✕ Clear", key=f"clr_{key}")

        if clear:
            st.session_state.pop(key, None)

        if run and _ok:
            with st.spinner("Running simulation…"):
                res = fn()
            st.session_state[key] = res

        result = st.session_state.get(key)
        if result is None:
            st.info("Click the button above to run this simulation.")
            continue

        if not result.success:
            st.error(f"❌ Simulation did not fire: {result.error or result.alert_label}")
            continue

        evt = result.event
        st.success(f"✅ **SIMULATED DETECTION** — `{result.alert_label}`")

        ts_str = evt.detected_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        rows = [
            ("Label",             f"`{evt.label}`"),
            ("Severity",          f"{SEV_COLOUR.get(evt.severity,'')} `{evt.severity}`"),
            ("Source IP",         f"`{evt.source_ip}`  *(TEST-NET)*"),
            ("Destination IP",    f"`{evt.destination_ip}`  *(TEST-NET)*"),
            ("Destination Port",  f"`{evt.destination_port}`"),
            ("Total Packets",     f"`{evt.total_packets}`"),
            ("Flow Duration",     f"`{evt.flow_duration_us:,.0f} µs`"),
            ("Detected at",       f"`{ts_str}`"),
            ("SQLite row ID",     f"`{result.sqlite_id}`"),
        ]
        for field, value in rows:
            st.markdown(f"&nbsp;&nbsp;**{field}:** {value}")

        st.caption("⚠️ SIMULATED event — not from live network capture.")


st.divider()
st.header("🤖 ML Model Simulation")
st.markdown(
    "Uses **genuine held-out test-set examples** (80/20 stratified split, "
    "RANDOM_STATE=42) passed through the existing scaler, Random Forest and "
    "Decision Tree.  "
    "**This is an offline dataset simulation — not live captured traffic.**"
)

try:
    from src.live.ml_simulator import simulate_ml_class, _last_written as _ml_dedup
    _ml_ok = True
except Exception as _mle:
    st.error(f"Cannot load ML simulator: {_mle}")
    _ml_ok = False

ML_CLASSES = [
    ("ml_benign",   "🟢 Simulate BENIGN Traffic",   "BENIGN"),
    ("ml_ddos",     "🔴 Simulate DDoS Traffic",     "DDoS"),
    ("ml_portscan", "🟠 Simulate PortScan Traffic",  "PortScan"),
    ("ml_bot",      "🟡 Simulate Bot Traffic",       "Bot"),
]

SEV_ICON  = {"high": "🔴", "medium": "🟠", "low": "🟡"}
PRED_ICON = {"BENIGN": "🟢", "DDoS": "🔴", "PortScan": "🟠", "Bot": "🟡"}

for key, label, cls in ML_CLASSES:
    with st.expander(label, expanded=False):
        st.caption(f"Ground-truth class: **{cls}** — held-out test set, orig split RANDOM_STATE=42")

        col_btn, col_clr = st.columns([2, 1])
        run_ml   = col_btn.button(f"▶ Run {cls}", key=f"btn_{key}")
        clear_ml = col_clr.button("✕ Clear", key=f"clr_{key}")

        if clear_ml:
            st.session_state.pop(key, None)

        if run_ml and _ml_ok:
            with st.spinner("Loading sample and running inference…"):
                res = simulate_ml_class(cls)
            st.session_state[key] = res

        ml_res = st.session_state.get(key)
        if ml_res is None:
            st.info("Click the button above to run this ML simulation.")
            continue

        if not ml_res.success:
            st.error(f"❌ {ml_res.error}")
            continue

        # Agreement badge
        agree_txt = "✅ Both models agree" if ml_res.agree else "⚠️ Models disagree"
        st.success(f"**HELD-OUT DATASET SIMULATION** — {agree_txt}")

        # Side-by-side model results
        col_rf, col_dt = st.columns(2)
        with col_rf:
            icon = PRED_ICON.get(ml_res.rf_prediction, "⬜")
            st.metric("Random Forest", f"{icon} {ml_res.rf_prediction}")
            if ml_res.rf_probabilities:
                st.caption("RF probabilities:")
                for lbl, prob in sorted(ml_res.rf_probabilities.items(),
                                        key=lambda x: -x[1]):
                    bar = "█" * int(prob * 20)
                    st.caption(f"  {lbl:<12} {prob:.3f}  {bar}")

        with col_dt:
            icon = PRED_ICON.get(ml_res.dt_prediction, "⬜")
            st.metric("Decision Tree", f"{icon} {ml_res.dt_prediction}")
            if ml_res.dt_probabilities:
                st.caption("DT probabilities:")
                for lbl, prob in sorted(ml_res.dt_probabilities.items(),
                                        key=lambda x: -x[1]):
                    bar = "█" * int(prob * 20)
                    st.caption(f"  {lbl:<12} {prob:.3f}  {bar}")

        st.divider()
        st.markdown(
            f"**Ground-truth label:** `{ml_res.true_label}`  "
            f"| **Dataset row:** `{ml_res.orig_dataset_index}`"
        )

        if ml_res.persisted:
            st.info(
                f"💾 Attack prediction written to SQLite as row **{ml_res.sqlite_id}** "
                f"with `source='ml_sim'` — distinguishable from live detections."
            )
        elif cls == "BENIGN":
            st.caption("ℹ️ BENIGN predictions are never stored as attack events.")
        else:
            st.caption("ℹ️ No new SQLite row (models predicted BENIGN or write was skipped).")

        st.caption("⚠️ HELD-OUT DATASET SIMULATION — not from live network capture.")

st.divider()

# ---------------------------------------------------------------------------
# .pcap Upload Scanner
# ---------------------------------------------------------------------------
st.header("\U0001f4c2 Upload .pcap Capture for Instant Scan")
st.caption(
    "Upload a `.pcap` or `.pcapng` file. The tool extracts flows using the "
    "live feature pipeline, scores them with the Rule Engine + RF/DT models, "
    "and shows threat metrics with a downloadable CSV results file."
)

_gen_col, _up_col = st.columns([1, 3])

with _gen_col:
    if st.button("🧪 Generate Sample Test .pcap", key="btn_gen_pcap",
                 help="Generates 60 realistic packets (HTTP, DNS, SYN-scan, UDP burst) with spaced timestamps and runs the scanner."):
        try:
            from scapy.all import IP, TCP, UDP, Ether, wrpcap
            import os, time as _time
            _pkts = []
            _base = 1700000000.0  # fixed base timestamp for reproducibility

            # --- 15 benign HTTP SYN packets (5 distinct flows, 3 pkts each) ---
            for _f in range(5):
                _sp = 50000 + _f
                for _i in range(3):
                    _p = Ether() / IP(src=f"192.168.1.{_f+10}", dst="93.184.216.34") /                          TCP(sport=_sp, dport=80, flags="S", seq=_i)
                    _p.time = _base + _f * 2.0 + _i * 0.2
                    _pkts.append(_p)

            # --- 5 DNS UDP queries (benign) ---
            for _i in range(5):
                _p = Ether() / IP(src="192.168.1.100", dst="8.8.8.8") /                      UDP(sport=53000 + _i, dport=53)
                _p.time = _base + 20.0 + _i * 0.5
                _pkts.append(_p)

            # --- 25-packet SYN port-scan burst (triggers SYN scan rule) ---
            # All from same src, many dports, fast (< 0.5 s duration)
            for _i in range(25):
                _p = Ether() / IP(src="10.0.0.5", dst="192.168.1.1") /                      TCP(sport=12345, dport=20 + _i, flags="S")
                _p.time = _base + 40.0 + _i * 0.01   # 25 pkts in 0.25 s
                _pkts.append(_p)

            # --- 15-packet high-rate UDP burst (may trigger high packet rate rule) ---
            for _i in range(15):
                _p = Ether() / IP(src="10.0.0.9", dst="10.0.0.1") /                      UDP(sport=60000, dport=12345)
                _p.time = _base + 60.0 + _i * 0.0001  # very fast
                _pkts.append(_p)
            _sample_path = os.path.join(
                os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
                "..", "reports_friday", "sample_capture.pcap"
            )
            _sample_path = os.path.normpath(_sample_path)
            os.makedirs(os.path.dirname(_sample_path), exist_ok=True)
            wrpcap(_sample_path, _pkts)
            st.session_state["_pcap_sample_path"] = _sample_path
            st.success(f"Generated {len(_pkts)}-packet sample at `{_sample_path}`")
            st.rerun()
        except Exception as _ge:
            st.error(f"Sample generation failed: {_ge}")

    if "_pcap_sample_path" in st.session_state:
        st.caption(f"Sample ready: `{st.session_state['_pcap_sample_path']}`")

with _up_col:
    _pcap_file = st.file_uploader(
        "Drop a .pcap or .pcapng file here (or generate a sample above)",
        type=["pcap", "pcapng"],
        key="pcap_upload",
    )

if _pcap_file is not None:
    with st.spinner("Extracting flows & running analysis?"):
        try:
            import tempfile, os, collections
            import pandas as pd
            import plotly.graph_objects as go

            # Write upload to a temp file so Scapy can open it
            with tempfile.NamedTemporaryFile(
                suffix=".pcap", delete=False
            ) as _tmp:
                _tmp.write(_pcap_file.read())
                _tmp_path = _tmp.name

            # ?? Flow extraction via Scapy ?????????????????????????????
            try:
                from scapy.all import rdpcap
                from src.live.flow_tracker import Flow_Tracker
                from src.live.live_rule_engine import Live_Rule_Engine
                from src.live.feature_constants import ALL_69_FEATURES

                _pkts = rdpcap(_tmp_path)
                _tracker = Flow_Tracker(max_flows=50_000, flow_timeout=300)

                for _pkt in _pkts:
                    try:
                        from scapy.all import IP, TCP, UDP
                        if not _pkt.haslayer(IP):
                            continue
                        _ip = _pkt[IP]
                        _proto = _ip.proto
                        _tcp_fl = 0; _tcp_win = -1; _sport = 0; _dport = 0
                        _ip_hlen = (_ip.ihl * 4) if _ip.ihl else 20
                        _trans_hlen = 0
                        if _proto == 6 and _pkt.haslayer(TCP):
                            _t = _pkt[TCP]; _sport = _t.sport; _dport = _t.dport
                            _tcp_fl = int(_t.flags); _tcp_win = int(_t.window)
                            _trans_hlen = (_t.dataofs * 4) if _t.dataofs else 20
                        elif _proto == 17 and _pkt.haslayer(UDP):
                            from scapy.all import UDP as _UDP2
                            _u = _pkt[_UDP2]; _sport = _u.sport; _dport = _u.dport
                            _trans_hlen = 8
                        _tracker.update(
                            _ip.src, _ip.dst, _sport, _dport, _proto,
                            len(_pkt), _ip_hlen + _trans_hlen, _tcp_fl,
                            float(_pkt.time), ip_hdr_len=_ip_hlen, tcp_window=_tcp_win,
                        )
                    except Exception:
                        pass

                # flush_all() returns all rows AND empties _flows.
                # snapshot() after flush_all() would return 0 rows.
                # Build DataFrame from flush_all() return value directly.
                _snap = pd.DataFrame()  # ensure always defined
                _flushed_rows = _tracker.flush_all()
                if _flushed_rows:
                    _snap = pd.DataFrame(_flushed_rows)
                    for _col in ALL_69_FEATURES:
                        if _col not in _snap.columns:
                            _snap[_col] = 0.0
                    _snap = _snap.fillna(0.0)
                _rule_engine = Live_Rule_Engine()
                if not _snap.empty:
                    _snap = _rule_engine.analyze(_snap)
                _n_flows = len(_snap)

            except ImportError as _ie:
                st.error(f"Scapy not available for pcap reading: {_ie}")
                _snap = pd.DataFrame(); _n_flows = 0
            except Exception as _ex:
                st.error(f"Flow extraction error: {_ex}")
                _snap = pd.DataFrame(); _n_flows = 0
            finally:
                try:
                    os.unlink(_tmp_path)
                except Exception:
                    pass

            # ?? ML inference ?????????????????????????????????????????
            _ml_results = []
            if not _snap.empty:
                try:
                    from src.live.inference import Live_Inferencer
                    _inf = Live_Inferencer(min_packets=1)
                    _ml_results = _inf.predict_batch(_snap)
                    # Attach per-flow ML consensus/highest-risk prediction to _snap
                    _flow_ml_map = {}
                    for _p in _ml_results:
                        _prev = _flow_ml_map.get(_p.flow_key)
                        if _prev is None or (_p.is_attack and not _prev.is_attack):
                            _flow_ml_map[_p.flow_key] = _p
                    _ml_labels = []
                    for _, _row in _snap.iterrows():
                        _fk = (
                            _row.get("Source IP", "?"),
                            _row.get("Destination IP", "?"),
                            int(_row.get("Source Port", 0)),
                            int(_row.get("Destination Port", 0)),
                            int(_row.get("Protocol", 0)),
                        )
                        _pred = _flow_ml_map.get(_fk)
                        _ml_labels.append(_pred.label if _pred else "N/A")
                    _snap["ml_prediction"] = _ml_labels
                except Exception as _mle:
                    st.warning(f"ML inference unavailable: {_mle}")

            # ?? KPI summary ???????????????????????????????????????????
            _alerts = []
            if "rule_alert" in _snap.columns:
                _alerts = [str(v) for v in _snap["rule_alert"] if str(v) != "Normal"]
            _n_rule_alerts = len(_alerts)
            _n_ml_attacks  = sum(1 for p in _ml_results if getattr(p, "is_attack", False))
            _alert_counts  = collections.Counter(_alerts)

            st.subheader("Scan Results")
            _c1, _c2, _c3, _c4 = st.columns(4)
            _c1.metric("Flows extracted",  f"{_n_flows:,}")
            _c2.metric("Rule alerts",       f"{_n_rule_alerts:,}")
            _c3.metric("ML attack signals", f"{_n_ml_attacks:,}")
            _c4.metric("Total packets",     f"{len(_pkts):,}" if "_pkts" in dir() else "?")

            # Rule alert breakdown chart
            if _alert_counts:
                _alert_fig = go.Figure(go.Bar(
                    y=list(_alert_counts.keys()),
                    x=list(_alert_counts.values()),
                    orientation="h",
                    marker_color="#FF4D6D",
                    hovertemplate="%{y}: %{x}<extra></extra>",
                ))
                _alert_fig.update_layout(title_text="Rule Alerts by Type", height=max(160, len(_alert_counts)*36))
                style_plotly_fig(_alert_fig)
                st.plotly_chart(_alert_fig, use_container_width=True, config={"displayModeBar": False})

            # Downloadable results CSV
            if not _snap.empty:
                _out_cols = [c for c in
                    ["Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol",
                     "Total Fwd Packets", "Total Backward Packets",
                     "Flow Duration", "rule_alert", "ml_prediction"] if c in _snap.columns]
                _flow_df = _snap[_out_cols]
                _ncols = len(_flow_df.columns)
                _tot_fwd = int(pd.to_numeric(_flow_df["Total Fwd Packets"], errors="coerce").fillna(0).sum()) if "Total Fwd Packets" in _flow_df.columns else 0
                _tot_bwd = int(pd.to_numeric(_flow_df["Total Backward Packets"], errors="coerce").fillna(0).sum()) if "Total Backward Packets" in _flow_df.columns else 0
                _footer = (
                    [(f"Total Flows: {len(_flow_df):,}", max(1, _ncols - 1)), (f"Pkts: {_tot_fwd + _tot_bwd:,}", 1, True)]
                    if _ncols >= 2 else [(f"Total Flows: {len(_flow_df):,}", 1)]
                )
                render_animated_table(
                    _flow_df,
                    caption=f"Extracted capture flows scored by Rule Engine + ML (showing up to {min(100, len(_flow_df))}).",
                    footer_cells=_footer,
                    right_align_cols={"Source Port", "Destination Port", "Protocol", "Total Fwd Packets", "Total Backward Packets", "Flow Duration"},
                    severity_cols=("rule_alert", "ml_prediction"),
                    max_rows=100,
                )
                _csv_bytes = _flow_df.to_csv(index=False).encode()
                st.download_button(
                    "\U0001f4e5 Download Flow Results (.csv)",
                    data=_csv_bytes,
                    file_name=f"pcap_scan_{_pcap_file.name.replace('.', '_')}.csv",
                    mime="text/csv",
                )
            else:
                st.info("No flows extracted from this capture file.")

        except Exception as _outer_ex:
            st.error(f"Scan failed: {_outer_ex}")

st.divider()
st.markdown("### How this works")
st.markdown(
    "Each button constructs a synthetic flow dictionary satisfying the rule condition, "
    "passes it through `Live_Rule_Engine.analyze()`, creates a `Detection_Event` via "
    "`event_from_rule()`, and writes it to SQLite via `Live_Event_Store.write_event()`. "
    "The same pipeline path as live packet capture — no shortcuts."
)
