# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for AEGIS NIDS Desktop Application."""

from PyInstaller.utils.hooks import collect_data_files, collect_submodules

datas = [
    ("src", "src"),
    (".streamlit", ".streamlit"),
    ("run_dashboard_friday.py", "."),
    ("models_friday/scaler.joblib", "models_friday"),
    ("models_friday/label_encoder.joblib", "models_friday"),
    ("models_friday/random_forest_model.joblib", "models_friday"),
    ("models_friday/decision_tree_model.joblib", "models_friday"),
    ("models_friday/sim_examples.npz", "models_friday"),
    ("reports_friday/alerts.csv", "reports_friday"),
    ("reports_friday/alert_summary.json", "reports_friday"),
    ("reports_friday/random_forest", "reports_friday/random_forest"),
    ("reports_friday/decision_tree", "reports_friday/decision_tree"),
]
datas += collect_data_files("streamlit")
datas += collect_data_files("plotly")

hiddenimports = (
    collect_submodules("streamlit")
    + collect_submodules("sklearn")
    + collect_submodules("scapy")
    + ["webview", "pystray", "psutil", "PIL", "joblib"]
)

a = Analysis(
    ["launch_app.py"],
    pathex=[],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="AEGIS_NIDS",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name="AEGIS_NIDS",
)
