"""
Audit Enterprise Page for Crazy Alchemy GUI.
Provides enterprise-level historical & live auditing of:
  1. All connected IPs & full history (counts, ports, services, block & telemetry state)
  2. Process-to-IP linkage & Sensitive File Access tracking + Custom Confidentiality Watchlist
  3. Telemetry Protection & Audit recognition (OS/Vendor/Browser telemetry posture + controls)
  4. Novel Exfil-DNA Toxic-Combo Causality & Known-Good Baseline Drift Diff + 1-Click Containment Seal
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ui.pages.common import *
from backend.enterprise_audit import get_enterprise_audit
from backend.telemetry_shield import get_telemetry_shield

try:
    from PyQt6.QtWidgets import QAbstractItemView, QHeaderView, QMenu, QSplitter
except ImportError:
    QAbstractItemView = object  # type: ignore
    QHeaderView = object  # type: ignore
    QMenu = object  # type: ignore
    QSplitter = object  # type: ignore


def _fmt_ts(ts_val: Any) -> str:
    try:
        t = float(ts_val or 0.0)
    except (TypeError, ValueError):
        return "—"
    if t <= 0.0:
        return "—"
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(t))


class AuditEnterprisePage(QWidget if HAS_PYQT6 else object):
    """Enterprise Security Audit, Sensitive File Correlation, Telemetry Recognition & Baseline Drift View."""

    sample_completed = pyqtSignal(int) if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.fw_core = getattr(main_win, "fw_core", None)
        self.profiles = getattr(main_win, "profiles", None)
        self.fw_logger = getattr(main_win, "fw_logger", None)

        self.telemetry_shield = getattr(main_win, "telemetry_shield", None) or get_telemetry_shield(
            fw_core=self.fw_core, profiles=self.profiles, fw_logger=self.fw_logger
        )
        self.audit_engine = getattr(main_win, "enterprise_audit", None) or get_enterprise_audit(
            fw_core=self.fw_core,
            profiles=self.profiles,
            fw_logger=self.fw_logger,
            telemetry_shield=self.telemetry_shield,
        )

        self._selected_ip: str = ""
        self._last_refresh_sig: Any = None
        self._sample_inflight: bool = False
        self._init_ui()
        if HAS_PYQT6 and self.sample_completed:
            self.sample_completed.connect(self._on_sample_completed)

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)

        # ── Header Bar ────────────────────────────────────────────────
        hdr = QHBoxLayout()
        hdr.setSpacing(8)
        title_box = QVBoxLayout()
        title_box.setSpacing(2)
        lbl_title = QLabel("🛡️ Audit Enterprise — IP Forensics, Sensitive File & Telemetry Intelligence")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: bold;")
        title_box.addWidget(lbl_title)
        lbl_sub = QLabel(
            "Persistent connection history, process-to-IP lineage, sensitive file handle correlation, "
            "telemetry privacy scoring & Exfil-DNA baseline drift analysis."
        )
        lbl_sub.setProperty("class", "subtitle-text")
        lbl_sub.setStyleSheet("font-size: 11px;")
        title_box.addWidget(lbl_sub)
        hdr.addLayout(title_box, stretch=1)

        self.btn_refresh = QPushButton("🔄 Refresh")
        self.btn_refresh.clicked.connect(lambda: self.refresh(force=True))
        hdr.addWidget(self.btn_refresh)

        self.btn_scan_handles = QPushButton("🔍 Inspect Open Files")
        self.btn_scan_handles.setToolTip("Sample open file handles across all active networked processes now")
        self.btn_scan_handles.clicked.connect(self._trigger_handle_sample)
        hdr.addWidget(self.btn_scan_handles)

        self.btn_capture_base = QPushButton("📸 Capture Baseline")
        self.btn_capture_base.setProperty("class", "suggested-action")
        self.btn_capture_base.setToolTip("Save a known-good enterprise snapshot for drift diffing")
        self.btn_capture_base.clicked.connect(self._on_capture_baseline)
        hdr.addWidget(self.btn_capture_base)

        self.btn_export_dossier = QPushButton("📤 Export Dossier")
        self.btn_export_dossier.setToolTip("Export full Audit Enterprise report (JSON or CSV with SHA-256 hash)")
        self.btn_export_dossier.clicked.connect(self._on_export_dossier)
        hdr.addWidget(self.btn_export_dossier)

        root.addLayout(hdr)

        # ── Top KPI Cards Row ─────────────────────────────────────────
        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(10)
        self.lbl_kpi_ips = self._make_kpi_card(kpi_row, "🌐 Audited IPs", "0", "#38bdf8")
        self.lbl_kpi_procs = self._make_kpi_card(kpi_row, "💻 Processes", "0", "#a78bfa")
        self.lbl_kpi_sens = self._make_kpi_card(kpi_row, "🔐 Sensitive File Hits", "0", "#f59e0b")
        self.lbl_kpi_tel = self._make_kpi_card(kpi_row, "📡 Telemetry Shield", "—%", "#22c55e")
        self.lbl_kpi_inc = self._make_kpi_card(kpi_row, "🧬 Exfil / Alerts", "0", "#ef4444")
        root.addLayout(kpi_row)

        # ── Main Enterprise Sub-Tabs ──────────────────────────────────
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_ips_tab(), "🌐 Connected IPs & History")
        self.tabs.addTab(self._build_process_files_tab(), "🔐 Processes & Sensitive Files")
        self.tabs.addTab(self._build_telemetry_tab(), "📡 Telemetry Protection & Audit")
        self.tabs.addTab(self._build_exfil_drift_tab(), "🧬 Exfil-DNA & Baseline Drift")
        self.tabs.currentChanged.connect(lambda _: self.refresh(force=True))
        root.addWidget(self.tabs, stretch=1)

        self.lbl_status_bar = QLabel("Audit Enterprise online.")
        self.lbl_status_bar.setProperty("class", "subtitle-text")
        self.lbl_status_bar.setStyleSheet("font-size: 11px;")
        root.addWidget(self.lbl_status_bar)

    def _make_kpi_card(self, parent_lay: QHBoxLayout, caption: str, init_val: str, color: str) -> QLabel:
        card = QFrame()
        card.setProperty("class", "stat-card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(2)
        c_lbl = QLabel(caption)
        c_lbl.setProperty("class", "subtitle-text")
        c_lbl.setStyleSheet("font-size: 11px;")
        v_lbl = QLabel(init_val)
        v_lbl.setStyleSheet(f"font-size: 18px; font-weight: bold; color: {color};")
        lay.addWidget(c_lbl)
        lay.addWidget(v_lbl)
        parent_lay.addWidget(card, stretch=1)
        return v_lbl

    # ── Tab 1: All Connected IPs & History ────────────────────────────

    def _build_ips_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(8)

        flt = QHBoxLayout()
        flt.setSpacing(6)
        self.ip_search_input = QLineEdit()
        self.ip_search_input.setPlaceholderText("Filter by IP, hostname/SNI, process name, telemetry vendor, or service...")
        self.ip_search_input.setClearButtonEnabled(True)
        self._ip_search_debounce = bind_debounced_search(self.ip_search_input, self._refresh_ips_table)
        flt.addWidget(self.ip_search_input, stretch=1)

        self.combo_ip_scope = QComboBox()
        self.combo_ip_scope.addItem("All Scopes", "ALL")
        self.combo_ip_scope.addItem("External WAN", "WAN")
        self.combo_ip_scope.addItem("Local LAN", "LAN")
        self.combo_ip_scope.addItem("CGNAT", "CGNAT")
        self.combo_ip_scope.activated.connect(lambda _: self._refresh_ips_table())
        flt.addWidget(self.combo_ip_scope)

        self.chk_only_tel = QCheckBox("Telemetry Only")
        self.chk_only_tel.toggled.connect(lambda _: self._refresh_ips_table())
        flt.addWidget(self.chk_only_tel)

        self.chk_only_sens = QCheckBox("Sensitive Links")
        self.chk_only_sens.toggled.connect(lambda _: self._refresh_ips_table())
        flt.addWidget(self.chk_only_sens)

        self.chk_only_blk = QCheckBox("Blocked Only")
        self.chk_only_blk.toggled.connect(lambda _: self._refresh_ips_table())
        flt.addWidget(self.chk_only_blk)
        lay.addLayout(flt)

        splitter = QSplitter(Qt.Orientation.Vertical)

        self.ip_table = QTableWidget(0, 9)
        self.ip_table.setHorizontalHeaderLabels([
            "IP Address", "Scope", "Processes", "Service / Port",
            "Hostname / SNI", "Telemetry Status", "Sens. Hits", "Firewall State", "Last Seen",
        ])
        self.ip_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.ip_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.ip_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.ip_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        vh = self.ip_table.verticalHeader()
        if vh:
            vh.setVisible(False)
            vh.setDefaultSectionSize(24)
        hdr = self.ip_table.horizontalHeader()
        if hdr:
            ip_widths = {0: 132, 1: 68, 3: 118, 4: 175, 5: 155, 6: 74, 7: 112, 8: 130}
            for idx, col_w in ip_widths.items():
                hdr.setSectionResizeMode(idx, QHeaderView.ResizeMode.Interactive if idx in (0, 3, 4, 5) else QHeaderView.ResizeMode.Fixed)
                hdr.resizeSection(idx, col_w)
            hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.ip_table.itemSelectionChanged.connect(self._on_ip_row_selected)
        self.ip_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.ip_table.customContextMenuRequested.connect(self._on_ip_table_context_menu)
        splitter.addWidget(self.ip_table)

        # Bottom Dossier Inspector for selected IP
        det_box = QWidget()
        det_lay = QVBoxLayout(det_box)
        det_lay.setContentsMargins(0, 4, 0, 0)
        det_lay.setSpacing(6)

        det_bar = QHBoxLayout()
        self.lbl_ip_dossier_title = QLabel("Select an IP row to inspect connected processes, sensitive files & telemetry.")
        self.lbl_ip_dossier_title.setStyleSheet("font-weight: bold; font-size: 12px; color: #38bdf8;")
        det_bar.addWidget(self.lbl_ip_dossier_title, stretch=1)

        self.btn_ip_copy = QPushButton("📋 Copy IP")
        self.btn_ip_copy.clicked.connect(lambda: self._copy_text(self._selected_ip))
        det_bar.addWidget(self.btn_ip_copy)

        self.btn_ip_block = QPushButton("🚫 Block / Unblock")
        self.btn_ip_block.setProperty("class", "destructive-action")
        self.btn_ip_block.clicked.connect(self._on_toggle_selected_ip_block)
        det_bar.addWidget(self.btn_ip_block)

        self.btn_ip_gibson = QPushButton("🏙️ Locate on Gibson 3D")
        self.btn_ip_gibson.clicked.connect(lambda: self._jump_to_gibson(self._selected_ip))
        det_bar.addWidget(self.btn_ip_gibson)
        det_lay.addLayout(det_bar)

        self.txt_ip_dossier = QTextEdit()
        self.txt_ip_dossier.setReadOnly(True)
        self.txt_ip_dossier.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        det_lay.addWidget(self.txt_ip_dossier)

        splitter.addWidget(det_box)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 2)
        lay.addWidget(splitter, stretch=1)
        return w

    # ── Tab 2: Process Connections & Sensitive File Access ────────────

    def _build_process_files_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(8)

        flt = QHBoxLayout()
        self.pf_search_input = QLineEdit()
        self.pf_search_input.setPlaceholderText("Search process name, file path, sensitive category, IP, or exe path...")
        self.pf_search_input.setClearButtonEnabled(True)
        self._pf_search_debounce = bind_debounced_search(self.pf_search_input, self._refresh_process_files_tab)
        flt.addWidget(self.pf_search_input, stretch=1)

        self.chk_only_sensitive_files = QCheckBox("Show Sensitive Files Only (CRITICAL / HIGH / MEDIUM)")
        self.chk_only_sensitive_files.setChecked(True)
        self.chk_only_sensitive_files.toggled.connect(lambda _: self._refresh_process_files_tab())
        flt.addWidget(self.chk_only_sensitive_files)

        btn_add_watch = QPushButton("🔐 + Watch Confidential Path...")
        btn_add_watch.setProperty("class", "suggested-action")
        btn_add_watch.clicked.connect(self._on_add_watch_path)
        flt.addWidget(btn_add_watch)

        btn_live_handles = QPushButton("🔎 Live Handles (Selected PID)")
        btn_live_handles.clicked.connect(self._on_inspect_selected_pid_handles)
        flt.addWidget(btn_live_handles)
        lay.addLayout(flt)

        split = QSplitter(Qt.Orientation.Vertical)

        # Process -> IP links table
        self.proc_table = QTableWidget(0, 9)
        self.proc_table.setHorizontalHeaderLabels([
            "Process", "PID", "Trust", "Remote IP", "Dir", "Port / Proto", "Service", "Telemetry", "Last Seen",
        ])
        self.proc_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.proc_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.proc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.proc_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        self.proc_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.proc_table.customContextMenuRequested.connect(self._on_proc_table_context_menu)
        phdr = self.proc_table.horizontalHeader()
        if phdr:
            p_widths = {0: 140, 1: 64, 2: 92, 3: 128, 4: 74, 5: 105, 6: 105, 8: 125}
            for idx, col_w in p_widths.items():
                phdr.setSectionResizeMode(idx, QHeaderView.ResizeMode.Interactive if idx in (0, 3, 6) else QHeaderView.ResizeMode.Fixed)
                phdr.resizeSection(idx, col_w)
            phdr.setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        if self.proc_table.verticalHeader():
            self.proc_table.verticalHeader().setDefaultSectionSize(24)
        split.addWidget(self.proc_table)

        # Sensitive file accesses + watchlist section
        bottom_w = QWidget()
        b_lay = QVBoxLayout(bottom_w)
        b_lay.setContentsMargins(0, 4, 0, 0)
        b_lay.setSpacing(6)

        lbl_sf = QLabel("📂 Audited Sensitive File Accesses (tied to networked processes & triggers):")
        lbl_sf.setStyleSheet("font-weight: bold; font-size: 12px;")
        b_lay.addWidget(lbl_sf)

        self.files_table = QTableWidget(0, 8)
        self.files_table.setHorizontalHeaderLabels([
            "Sensitivity", "Process (PID)", "Category", "File Path", "Source", "Active Remote IPs", "Hits", "Last Seen",
        ])
        self.files_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.files_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.files_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        fhdr = self.files_table.horizontalHeader()
        if fhdr:
            f_widths = {0: 88, 1: 145, 2: 140, 4: 95, 5: 155, 6: 54, 7: 125}
            for idx, col_w in f_widths.items():
                fhdr.setSectionResizeMode(idx, QHeaderView.ResizeMode.Interactive if idx in (1, 2, 5) else QHeaderView.ResizeMode.Fixed)
                fhdr.resizeSection(idx, col_w)
            fhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        if self.files_table.verticalHeader():
            self.files_table.verticalHeader().setDefaultSectionSize(24)
        b_lay.addWidget(self.files_table, stretch=1)

        watch_row = QHBoxLayout()
        self.lbl_watchlist = QLabel("Confidential Watchlist: Default Credential/Key/Wallet rules active.")
        self.lbl_watchlist.setProperty("class", "subtitle-text")
        self.lbl_watchlist.setStyleSheet("font-size: 11px;")
        watch_row.addWidget(self.lbl_watchlist, stretch=1)

        btn_manage_watch = QPushButton("Manage Watchlist Paths...")
        btn_manage_watch.clicked.connect(self._dialog_manage_watchlist)
        watch_row.addWidget(btn_manage_watch)
        b_lay.addLayout(watch_row)

        split.addWidget(bottom_w)
        lay.addWidget(split, stretch=1)
        return w

    # ── Tab 3: Telemetry Protection & Audit Recognition ───────────────

    def _build_telemetry_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(10)

        # Controls Card
        ctrl_card = QFrame()
        ctrl_card.setProperty("class", "stat-card")
        c_lay = QVBoxLayout(ctrl_card)
        c_lay.setContentsMargins(14, 10, 14, 10)
        c_lay.setSpacing(8)

        top_r = QHBoxLayout()
        self.lbl_tel_posture = QLabel("Telemetry Shield Posture: Analyzing...")
        self.lbl_tel_posture.setStyleSheet("font-size: 13px; font-weight: bold; color: #22c55e;")
        top_r.addWidget(self.lbl_tel_posture, stretch=1)

        self.chk_tel_enabled = QCheckBox("Enable Telemetry Shield")
        self.chk_tel_enabled.setChecked(self.telemetry_shield.is_enabled())
        self.chk_tel_enabled.toggled.connect(self._on_tel_config_changed)
        top_r.addWidget(self.chk_tel_enabled)

        self.combo_tel_mode = QComboBox()
        self.combo_tel_mode.addItem("Audit / Monitor Only", "monitor")
        self.combo_tel_mode.addItem("Strict Privacy (Recommended)", "strict")
        self.combo_tel_mode.addItem("Enterprise Paranoid", "paranoid")
        cur_m = self.telemetry_shield.get_mode()
        for idx in range(self.combo_tel_mode.count()):
            if self.combo_tel_mode.itemData(idx) == cur_m:
                self.combo_tel_mode.setCurrentIndex(idx)
                break
        self.combo_tel_mode.currentIndexChanged.connect(self._on_tel_config_changed)
        top_r.addWidget(self.combo_tel_mode)
        c_lay.addLayout(top_r)

        chk_r = QHBoxLayout()
        self.chk_tel_os = QCheckBox("Block Windows/OS Telemetry Domains")
        self.chk_tel_vendor = QCheckBox("Block Vendor & Crash SDK Telemetry")
        self.chk_tel_browser = QCheckBox("Block Browser Trackers & Session Replay")
        for ck, key in (
            (self.chk_tel_os, "telemetry_block_os_domains"),
            (self.chk_tel_vendor, "telemetry_block_vendor_trackers"),
            (self.chk_tel_browser, "telemetry_block_browser_beacons"),
        ):
            val = self.profiles.get_setting(key, True) if self.profiles else True
            ck.setChecked(bool(val))
            ck.toggled.connect(self._on_tel_config_changed)
            chk_r.addWidget(ck)
        c_lay.addLayout(chk_r)

        act_r = QHBoxLayout()
        self.btn_harden_os_tel = QPushButton("🔒 Harden Windows OS Telemetry Policy")
        self.btn_harden_os_tel.setProperty("class", "suggested-action")
        self.btn_harden_os_tel.clicked.connect(lambda: self._on_harden_os_telemetry(True))
        act_r.addWidget(self.btn_harden_os_tel)

        self.btn_revert_os_tel = QPushButton("↩ Revert OS Policy")
        self.btn_revert_os_tel.clicked.connect(lambda: self._on_harden_os_telemetry(False))
        act_r.addWidget(self.btn_revert_os_tel)

        self.btn_enforce_fw_tel = QPushButton("🧱 Block Known Telemetry IPs in Firewall")
        self.btn_enforce_fw_tel.setProperty("class", "destructive-action")
        self.btn_enforce_fw_tel.clicked.connect(self._on_enforce_fw_telemetry)
        act_r.addWidget(self.btn_enforce_fw_tel)

        self.btn_online_tel_update = QPushButton("🌐 Search Online & Update Telemetry")
        self.btn_online_tel_update.setProperty("class", "suggested-action")
        self.btn_online_tel_update.clicked.connect(self._dialog_search_update_telemetry_online)
        act_r.addWidget(self.btn_online_tel_update)

        btn_custom_tel = QPushButton("+ Add Custom Telemetry Rule")
        btn_custom_tel.clicked.connect(self._dialog_add_custom_telemetry)
        act_r.addWidget(btn_custom_tel)
        act_r.addStretch(1)
        c_lay.addLayout(act_r)

        self.lbl_os_tel_status = QLabel("Windows OS Telemetry Audit: Checking...")
        self.lbl_os_tel_status.setProperty("class", "subtitle-text")
        self.lbl_os_tel_status.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        c_lay.addWidget(self.lbl_os_tel_status)
        lay.addWidget(ctrl_card)

        lbl_tel_ev = QLabel("📡 Recognized Telemetry Traffic & Protection Audit Trail:")
        lbl_tel_ev.setStyleSheet("font-weight: bold; font-size: 12px;")
        lay.addWidget(lbl_tel_ev)

        self.tel_table = QTableWidget(0, 8)
        self.tel_table.setHorizontalHeaderLabels([
            "Timestamp", "Verdict", "Vendor", "Category", "Endpoint / Domain", "IP", "Process (PID)", "Details",
        ])
        self.tel_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tel_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tel_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        self.tel_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tel_table.customContextMenuRequested.connect(self._on_tel_table_context_menu)
        thdr = self.tel_table.horizontalHeader()
        if thdr:
            t_widths = {0: 130, 1: 86, 2: 135, 3: 115, 4: 175, 5: 125, 6: 145}
            for idx, col_w in t_widths.items():
                thdr.setSectionResizeMode(idx, QHeaderView.ResizeMode.Interactive if idx in (2, 3, 4, 5, 6) else QHeaderView.ResizeMode.Fixed)
                thdr.resizeSection(idx, col_w)
            thdr.setSectionResizeMode(7, QHeaderView.ResizeMode.Stretch)
        if self.tel_table.verticalHeader():
            self.tel_table.verticalHeader().setDefaultSectionSize(24)
        lay.addWidget(self.tel_table, stretch=1)
        return w

    # ── Tab 4: Novel Exfil-DNA Causality & Baseline Drift Diff ────────

    def _build_exfil_drift_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(8)

        split = QSplitter(Qt.Orientation.Vertical)

        # Top: Exfil-DNA Incidents + 1-Click Containment Seal
        inc_box = QWidget()
        i_lay = QVBoxLayout(inc_box)
        i_lay.setContentsMargins(0, 0, 0, 0)
        i_lay.setSpacing(6)

        ih = QHBoxLayout()
        lbl_i = QLabel("🧬 Exfil-DNA Toxic-Combo Causality & Telemetry Leak Incidents:")
        lbl_i.setStyleSheet("font-weight: bold; font-size: 12px; color: #f87171;")
        ih.addWidget(lbl_i, stretch=1)

        btn_seal = QPushButton("🛑 1-Click Containment Seal (Block IP + Kill PID)")
        btn_seal.setProperty("class", "destructive-action")
        btn_seal.clicked.connect(lambda: self._on_contain_selected_incident(kill_pid=True))
        ih.addWidget(btn_seal)

        btn_block_only = QPushButton("🧱 Block IP/App Only")
        btn_block_only.clicked.connect(lambda: self._on_contain_selected_incident(kill_pid=False))
        ih.addWidget(btn_block_only)

        btn_ack = QPushButton("✅ Acknowledge")
        btn_ack.clicked.connect(self._on_ack_selected_incident)
        ih.addWidget(btn_ack)
        i_lay.addLayout(ih)

        self.inc_table = QTableWidget(0, 7)
        self.inc_table.setHorizontalHeaderLabels([
            "Risk", "Type", "Status", "Process (PID)", "Remote IP", "Summary", "Last Seen",
        ])
        self.inc_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.inc_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.inc_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.inc_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        ihdr = self.inc_table.horizontalHeader()
        if ihdr:
            i_widths = {0: 76, 1: 145, 2: 96, 3: 145, 4: 125, 6: 125}
            for idx, col_w in i_widths.items():
                ihdr.setSectionResizeMode(idx, QHeaderView.ResizeMode.Interactive if idx in (1, 3, 4) else QHeaderView.ResizeMode.Fixed)
                ihdr.resizeSection(idx, col_w)
            ihdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        if self.inc_table.verticalHeader():
            self.inc_table.verticalHeader().setDefaultSectionSize(24)
        i_lay.addWidget(self.inc_table, stretch=1)
        split.addWidget(inc_box)

        # Bottom: Baseline & Drift Diff
        dr_box = QWidget()
        d_lay = QVBoxLayout(dr_box)
        d_lay.setContentsMargins(0, 4, 0, 0)
        d_lay.setSpacing(6)

        dh = QHBoxLayout()
        lbl_d = QLabel("📊 Enterprise Known-Good Baseline & Drift Diff Analyzer:")
        lbl_d.setStyleSheet("font-weight: bold; font-size: 12px; color: #38bdf8;")
        dh.addWidget(lbl_d, stretch=1)

        self.combo_baseline = QComboBox()
        dh.addWidget(self.combo_baseline)

        btn_diff = QPushButton("🔍 Run Drift Diff")
        btn_diff.setProperty("class", "suggested-action")
        btn_diff.clicked.connect(self._run_drift_diff)
        dh.addWidget(btn_diff)
        d_lay.addLayout(dh)

        self.txt_drift_report = QTextEdit()
        self.txt_drift_report.setReadOnly(True)
        self.txt_drift_report.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        self.txt_drift_report.setPlainText(
            "Click '📸 Capture Baseline' to record a known-good snapshot of your IPs, networked processes, "
            "sensitive file accessors, and telemetry posture, then click '🔍 Run Drift Diff' anytime to spot deviations."
        )
        d_lay.addWidget(self.txt_drift_report, stretch=1)
        split.addWidget(dr_box)

        lay.addWidget(split, stretch=1)
        return w

    # ── Refresh & Data Population ─────────────────────────────────────

    def focus_ip(self, raw_ip: str):
        ip_str = str(raw_ip or "").strip()
        if not ip_str:
            return
        self._selected_ip = ip_str
        if HAS_PYQT6:
            if hasattr(self, "tabs"):
                self.tabs.setCurrentIndex(0)
            if hasattr(self, "ip_search_input"):
                self.ip_search_input.setText(ip_str)
            self.refresh(force=True)
            self._render_ip_dossier(ip_str)

    def refresh(self, force: bool = False):
        if not HAS_PYQT6:
            return
        try:
            summary = self.audit_engine.get_enterprise_summary()
        except Exception:
            return

        sig = (
            summary.get("total_ips"),
            summary.get("total_processes"),
            summary.get("sensitive_file_accesses"),
            summary.get("telemetry_blocked_ips"),
            summary.get("open_incidents"),
            summary.get("privacy_score_pct"),
            self.tabs.currentIndex() if hasattr(self, "tabs") else 0,
        )
        if not force and sig == self._last_refresh_sig:
            return
        self._last_refresh_sig = sig

        set_text_if_changed(self.lbl_kpi_ips, f"{summary['total_ips']} ({summary['wan_ips']} WAN)")
        set_text_if_changed(self.lbl_kpi_procs, str(summary["total_processes"]))
        set_text_if_changed(self.lbl_kpi_sens, str(summary["sensitive_file_accesses"]))
        set_text_if_changed(
            self.lbl_kpi_tel,
            f"{summary['privacy_score_pct']}% ({summary['telemetry_blocked_ips']}/{summary['telemetry_ips']} Blk)",
        )
        set_text_if_changed(self.lbl_kpi_inc, f"{summary['open_incidents']} ({summary['toxic_combos']} Exfil)")

        cur_tab = self.tabs.currentIndex() if hasattr(self, "tabs") else 0
        if force:
            self._dirty_tabs = {0, 1, 2, 3}
        else:
            dirty = getattr(self, "_dirty_tabs", None)
            if dirty is None:
                dirty = set()
                self._dirty_tabs = dirty
            dirty.add(cur_tab)

        if cur_tab == 0 and 0 in self._dirty_tabs:
            self._dirty_tabs.discard(0)
            self._refresh_ips_table()
        elif cur_tab == 1 and 1 in self._dirty_tabs:
            self._dirty_tabs.discard(1)
            self._refresh_process_files_tab()
        elif cur_tab == 2 and 2 in self._dirty_tabs:
            self._dirty_tabs.discard(2)
            self._refresh_telemetry_tab()
        elif cur_tab == 3 and 3 in self._dirty_tabs:
            self._dirty_tabs.discard(3)
            self._refresh_exfil_drift_tab()

    def _refresh_ips_table(self):
        rows = self.audit_engine.query_ips(
            search=self.ip_search_input.text(),
            scope_filter=str(self.combo_ip_scope.currentData() or "ALL"),
            telemetry_only=self.chk_only_tel.isChecked(),
            sensitive_only=self.chk_only_sens.isChecked(),
            blocked_only=self.chk_only_blk.isChecked(),
            limit=400,
        )
        self.ip_table.setUpdatesEnabled(False)
        try:
            self.ip_table.setRowCount(len(rows))
            for r_idx, row in enumerate(rows):
                ip_val = row["ip"]
                tel_txt = "—"
                if row.get("telemetry_flag"):
                    tel_txt = f"{row.get('telemetry_action') or 'DETECTED'}: {row.get('telemetry_vendor') or 'Telemetry'}"
                svc_txt = f"{row.get('last_service') or row.get('last_protocol')}:{row.get('last_port') or 0}"
                vals = [
                    ip_val,
                    row.get("scope", "WAN"),
                    row.get("proc_list") or "System",
                    svc_txt,
                    row.get("hostname") or "—",
                    tel_txt,
                    str(row.get("sensitive_hits", 0)),
                    row.get("block_state", "PERMITTED"),
                    _fmt_ts(row.get("last_seen")),
                ]
                for c_idx, txt in enumerate(vals):
                    it = QTableWidgetItem(str(txt))
                    if c_idx == 0:
                        it.setData(Qt.ItemDataRole.UserRole, ip_val)
                    if "BLOCKED" in str(row.get("block_state", "")):
                        it.setForeground(QColor("#f87171"))
                    elif row.get("sensitive_hits", 0) > 0:
                        it.setForeground(QColor("#fbbf24"))
                    elif row.get("telemetry_flag"):
                        it.setForeground(QColor("#38bdf8"))
                    self.ip_table.setItem(r_idx, c_idx, it)
        finally:
            self.ip_table.setUpdatesEnabled(True)

    def _on_ip_row_selected(self):
        sel = self.ip_table.selectedItems()
        if not sel:
            return
        ip_item = self.ip_table.item(sel[0].row(), 0)
        if ip_item:
            ip_val = str(ip_item.data(Qt.ItemDataRole.UserRole) or ip_item.text())
            self._render_ip_dossier(ip_val)

    def _render_ip_dossier(self, ip_val: str):
        self._selected_ip = ip_val
        dossier = self.audit_engine.get_ip_dossier(ip_val)
        s = dossier.get("summary") or {}
        if not s:
            self.lbl_ip_dossier_title.setText(f"IP: {ip_val} (no historical record yet)")
            self.txt_ip_dossier.setPlainText("")
            return

        tel_status = (
            f"{s.get('telemetry_action')} — {s.get('telemetry_vendor')} ({s.get('telemetry_category')})"
            if s.get("telemetry_flag") else "Not flagged as telemetry"
        )
        self.lbl_ip_dossier_title.setText(
            f"IP Dossier: {ip_val} [{s.get('scope')}] • {s.get('block_state')} • Risk {s.get('risk_score')}/100"
        )
        lines = [
            f"IP Address : {ip_val} ({s.get('scope')}) | Hostname/SNI: {s.get('hostname') or '—'}",
            f"Telemetry  : {tel_status}",
            f"Traffic    : {s.get('hit_count', 0)} hits (OUT={s.get('outbound_hits', 0)}, IN={s.get('inbound_hits', 0)}, INT={s.get('internal_hits', 0)})",
            f"Timeline   : First={_fmt_ts(s.get('first_seen'))} | Last={_fmt_ts(s.get('last_seen'))}",
            f"Firewall   : {s.get('block_state')} {s.get('block_reason') or ''}".strip(),
            "",
            f"── PROCESSES CONNECTED TO {ip_val} ({len(dossier.get('processes', []))}) ──",
        ]
        for p in dossier.get("processes", [])[:25]:
            tel_note = f" | Telemetry: {p['telemetry_tag']}" if p.get("telemetry_tag") else ""
            sens_note = " | ⚠️ SENSITIVE ACCESS" if p.get("sensitive_flag") else ""
            lines.append(
                f"  • {p['process_name']} (PID {p['pid_last']}, {p['trust_status']}) "
                f"{p['direction']} {p['protocol']}:{p['remote_port'] or p['local_port']} "
                f"[{p['service'] or '—'}] x{p['hit_count']}{tel_note}{sens_note}\n"
                f"    Exe: {p['exe_path'] or 'System / Protected'}"
            )
        files = dossier.get("file_accesses", [])
        lines.append("")
        lines.append(f"── FILES ACCESSED BY THESE PROCESSES ({len(files)}) ──")
        if not files:
            lines.append("  No sensitive or notable file accesses logged for these processes yet.")
        for f in files[:30]:
            lines.append(
                f"  [{f['sensitivity_level']}] {f['process_name']} (PID {f['pid']}) -> {f['file_path']} "
                f"({f['file_category']}, via {f['access_source']}, x{f['hit_count']}, {_fmt_ts(f['last_seen'])})"
            )
        self.txt_ip_dossier.setPlainText("\n".join(lines))

    def _refresh_process_files_tab(self):
        q = self.pf_search_input.text()
        links = self.audit_engine.query_process_activity(search=q, limit=300)
        self.proc_table.setUpdatesEnabled(False)
        try:
            self.proc_table.setRowCount(len(links))
            c_red = QColor("#f87171")
            for r_idx, lk in enumerate(links):
                vals = [
                    lk["process_name"],
                    str(lk["pid_last"]),
                    lk["trust_status"],
                    lk["ip"],
                    lk["direction"],
                    f"{lk['protocol']}:{lk['remote_port'] or lk['local_port']}",
                    lk["service"] or "—",
                    lk["telemetry_tag"] or "—",
                    _fmt_ts(lk["last_seen"]),
                ]
                is_sens = bool(lk.get("sensitive_flag"))
                for c_idx, txt in enumerate(vals):
                    it = QTableWidgetItem(str(txt))
                    if c_idx == 0:
                        it.setData(Qt.ItemDataRole.UserRole, lk)
                    if is_sens:
                        it.setForeground(c_red)
                    self.proc_table.setItem(r_idx, c_idx, it)
        finally:
            self.proc_table.setUpdatesEnabled(True)

        files = self.audit_engine.query_file_accesses(
            search=q,
            sensitive_only=self.chk_only_sensitive_files.isChecked(),
            limit=300,
        )
        self.files_table.setUpdatesEnabled(False)
        try:
            self.files_table.setRowCount(len(files))
            c_red = QColor("#f87171")
            c_amb = QColor("#fbbf24")
            for r_idx, fa in enumerate(files):
                try:
                    ips_str = ", ".join(json.loads(fa.get("remote_ips_json") or "[]")[:4]) or "None"
                except Exception:
                    ips_str = "None"
                vals = [
                    fa["sensitivity_level"],
                    f"{fa['process_name']} ({fa['pid']})",
                    fa["file_category"],
                    fa["file_path"],
                    fa["access_source"],
                    ips_str,
                    str(fa["hit_count"]),
                    _fmt_ts(fa["last_seen"]),
                ]
                sev = fa["sensitivity_level"]
                fg_c = c_red if sev == "CRITICAL" else (c_amb if sev == "HIGH" else None)
                for c_idx, txt in enumerate(vals):
                    it = QTableWidgetItem(str(txt))
                    if fg_c is not None:
                        it.setForeground(fg_c)
                    self.files_table.setItem(r_idx, c_idx, it)
        finally:
            self.files_table.setUpdatesEnabled(True)

        wps = self.audit_engine.get_watch_paths()
        self.lbl_watchlist.setText(
            f"Confidential Watchlist: Built-in Credentials/SSH/Wallets + {len(wps)} custom user path(s)."
        )

    def _refresh_telemetry_tab(self):
        posture = self.telemetry_shield.get_privacy_posture(include_os_audit=True)
        # Keep Telemetry control checkboxes/combo in sync with persisted settings
        tel_en = bool(self.profiles.get_setting("telemetry_protection_enabled", True))
        tel_mode = str(posture.get("mode") or self.profiles.get_setting("telemetry_protection_mode", "strict") or "strict").lower()
        for w, checked in (
            (getattr(self, "chk_tel_enabled", None), tel_en),
            (getattr(self, "chk_tel_os", None), bool(self.profiles.get_setting("telemetry_block_os_domains", True))),
            (getattr(self, "chk_tel_vendor", None), bool(self.profiles.get_setting("telemetry_block_vendor_trackers", True))),
            (getattr(self, "chk_tel_browser", None), bool(self.profiles.get_setting("telemetry_block_browser_beacons", True))),
        ):
            if w is not None and w.isChecked() != checked:
                w.blockSignals(True)
                w.setChecked(checked)
                w.blockSignals(False)
        cmb = getattr(self, "combo_tel_mode", None)
        if cmb is not None:
            for idx in range(cmb.count()):
                if str(cmb.itemData(idx) or cmb.itemText(idx)).strip().lower() == tel_mode:
                    if cmb.currentIndex() != idx:
                        cmb.blockSignals(True)
                        cmb.setCurrentIndex(idx)
                        cmb.blockSignals(False)
                    break
        self.lbl_tel_posture.setText(
            f"Telemetry Shield Posture: {posture['privacy_score_pct']}% | "
            f"Mode={posture['mode'].upper()} | "
            f"Blocked={posture['total_blocked']} | Exposed={posture['total_exposed']}"
        )
        os_p = posture.get("os_posture") or {}
        sync_note = f" | Last Online Sync: {posture['last_online_sync_summary']}" if posture.get("last_online_sync_summary") else ""
        self.lbl_os_tel_status.setText(
            f"Windows OS Audit: AllowTelemetry={os_p.get('allow_telemetry_policy')} | "
            f"AdvertisingID Disabled={os_p.get('advertising_id_disabled')} | "
            f"DiagTrack Service={os_p.get('diagtrack_status')} | "
            f"Catalog={posture['catalog_domains_count']} domains / {posture.get('catalog_ips_count', 0)} IPs / "
            f"{posture['catalog_processes_count']} procs / {posture['custom_rules_count']} custom{sync_note}"
        )

        evs = self.audit_engine.query_telemetry_events(limit=250)
        self.tel_table.setUpdatesEnabled(False)
        try:
            self.tel_table.setRowCount(len(evs))
            c_grn = QColor("#3fb950")
            c_red = QColor("#f87171")
            for r_idx, ev in enumerate(evs):
                vals = [
                    _fmt_ts(ev["timestamp"]),
                    ev["action"],
                    ev["vendor"],
                    ev["category"],
                    ev["hostname"] or "—",
                    ev["ip"] or "—",
                    f"{ev['process_name']} ({ev['pid']})",
                    ev["details"],
                ]
                act = ev["action"]
                fg_c = c_grn if act == "BLOCKED" else (c_red if act == "EXPOSED" else None)
                for c_idx, txt in enumerate(vals):
                    it = QTableWidgetItem(str(txt))
                    if c_idx == 0:
                        it.setData(Qt.ItemDataRole.UserRole, ev)
                    if fg_c is not None:
                        it.setForeground(fg_c)
                    self.tel_table.setItem(r_idx, c_idx, it)
        finally:
            self.tel_table.setUpdatesEnabled(True)

    def _refresh_exfil_drift_tab(self):
        incs = self.audit_engine.query_incidents(limit=200)
        self.inc_table.setUpdatesEnabled(False)
        try:
            self.inc_table.setRowCount(len(incs))
            c_red = QColor("#f87171")
            c_grn = QColor("#3fb950")
            for r_idx, inc in enumerate(incs):
                vals = [
                    f"{inc['risk_score']}/100",
                    inc["incident_type"],
                    inc["status"],
                    f"{inc['process_name']} ({inc['pid']})",
                    inc["remote_ip"] or "—",
                    inc["summary"],
                    _fmt_ts(inc["last_seen"]),
                ]
                st_val = inc["status"]
                fg_c = c_red if (st_val == "OPEN" and inc["risk_score"] >= 80) else (c_grn if st_val == "CONTAINED" else None)
                for c_idx, txt in enumerate(vals):
                    it = QTableWidgetItem(str(txt))
                    if c_idx == 0:
                        it.setData(Qt.ItemDataRole.UserRole, inc)
                    if fg_c is not None:
                        it.setForeground(fg_c)
                    self.inc_table.setItem(r_idx, c_idx, it)
        finally:
            self.inc_table.setUpdatesEnabled(True)

        bases = self.audit_engine.list_baselines(limit=15)
        prev_bid = self.combo_baseline.currentData()
        self.combo_baseline.blockSignals(True)
        self.combo_baseline.clear()
        for b in bases:
            self.combo_baseline.addItem(
                f"#{b['id']} {b['name']} ({b['created_at_str']})", b["id"]
            )
        if prev_bid:
            idx = self.combo_baseline.findData(prev_bid)
            if idx >= 0:
                self.combo_baseline.setCurrentIndex(idx)
        self.combo_baseline.blockSignals(False)

    # ── Context Menus & Actions ───────────────────────────────────────

    def _copy_text(self, text: str):
        val = str(text or "").strip()
        if not val:
            return
        app_inst = QApplication.instance()
        if app_inst and app_inst.clipboard():
            app_inst.clipboard().setText(val)
        self.lbl_status_bar.setText(f"📋 Copied '{val}' to clipboard.")

    def _jump_to_gibson(self, ip_val: str):
        if not ip_val or not hasattr(self.main_win, "navigate_to"):
            return
        if hasattr(self.main_win, "focus_on_cyber_map"):
            self.main_win.focus_on_cyber_map(ip_val)
            return
        self.main_win.navigate_to("cybermap")
        cmap = self.main_win.pages.get("cybermap")
        if cmap is not None and hasattr(cmap, "focus_query"):
            cmap.focus_query(ip_val)

    def _on_ip_table_context_menu(self, pos):
        item = self.ip_table.itemAt(pos)
        if not item:
            return
        ip_item = self.ip_table.item(item.row(), 0)
        ip_val = str(ip_item.data(Qt.ItemDataRole.UserRole) or ip_item.text()) if ip_item else ""
        if not ip_val:
            return
        menu = QMenu(self)
        menu.addAction(f"📋 Copy IP ({ip_val})", lambda _c=False, t=ip_val: self._copy_text(t))
        menu.addAction(f"🏙️ Locate in Gibson 3D ({ip_val})", lambda _c=False, t=ip_val: self._jump_to_gibson(t))
        blk = self.fw_core and self.fw_core.is_ip_blocked(ip_val)
        menu.addAction(
            f"🟢 Unblock {ip_val}" if blk else f"🚫 Block {ip_val}",
            lambda _c=False, t=ip_val, do_blk=(not blk): self._block_or_unblock_ip(t, do_blk),
        )
        menu.addAction(
            f"📡 Flag as Telemetry Endpoint ({ip_val})",
            lambda _c=False, t=ip_val: self._add_custom_tel_and_block(t),
        )
        menu.exec(self.ip_table.mapToGlobal(pos))

    def _on_proc_table_context_menu(self, pos):
        item = self.proc_table.itemAt(pos)
        if not item:
            return
        row_it = self.proc_table.item(item.row(), 0)
        lk = row_it.data(Qt.ItemDataRole.UserRole) if row_it else None
        if not isinstance(lk, dict):
            return
        menu = QMenu(self)
        ip_val = str(lk.get("ip") or "")
        pid = int(lk.get("pid_last") or 0)
        pname = str(lk.get("process_name") or "")
        exe = str(lk.get("exe_path") or "")
        if ip_val:
            menu.addAction(f"📋 Copy IP ({ip_val})", lambda _c=False, t=ip_val: self._copy_text(t))
        if pid > 4:
            menu.addAction(f"🔎 Live Inspect Open Handles (PID {pid})", lambda _c=False, p=pid: self._show_pid_handles_dialog(p))
        if exe and self.fw_core:
            menu.addAction(f"🧱 Block App Network ({pname})", lambda _c=False, n=pname, ep=exe: self._block_app(n, ep))
        menu.exec(self.proc_table.mapToGlobal(pos))

    def _on_tel_table_context_menu(self, pos):
        item = self.tel_table.itemAt(pos)
        if not item:
            return
        row_it = self.tel_table.item(item.row(), 0)
        ev = row_it.data(Qt.ItemDataRole.UserRole) if row_it else None
        if not isinstance(ev, dict):
            return
        menu = QMenu(self)
        ip_val = str(ev.get("ip") or "")
        host = str(ev.get("hostname") or "")
        vendor = str(ev.get("vendor") or "Telemetry")
        if ip_val:
            menu.addAction(f"📋 Copy IP ({ip_val})", lambda _c=False, t=ip_val: self._copy_text(t))
            menu.addAction(f"🧱 Block Telemetry IP ({ip_val})", lambda _c=False, t=ip_val, v=vendor: self._block_tel_ip(t, v))
        if host and "." in host:
            menu.addAction(f"✅ Allowlist Domain ({host})", lambda _c=False, h=host: self._allow_tel_domain(h))
        menu.exec(self.tel_table.mapToGlobal(pos))

    def _block_tel_ip(self, ip_val: str, vendor: str):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(f"block telemetry IP {ip_val}"):
            return
        ok = self.telemetry_shield.block_telemetry_ip(ip_val, vendor=vendor)
        self.lbl_status_bar.setText(f"{'✅ Blocked' if ok else '❌ Failed to block'} telemetry IP {ip_val}.")
        self.refresh(force=True)

    def _allow_tel_domain(self, domain: str):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(f"allowlist telemetry domain {domain}"):
            return
        self.telemetry_shield.add_custom_rule("allow_domain", domain)
        self.lbl_status_bar.setText(f"✅ Allowlisted domain '{domain}' from telemetry blocking.")
        self.refresh(force=True)

    def _add_custom_tel_and_block(self, ip_val: str):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(f"add & block telemetry IP {ip_val}"):
            return
        self.telemetry_shield.add_custom_rule("ip", ip_val)
        self._block_tel_ip(ip_val, "User Telemetry Watchlist")

    def _block_or_unblock_ip(self, ip_val: str, do_block: bool):
        if not self.fw_core:
            return
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(f"{'block' if do_block else 'unblock'} IP {ip_val}"):
            return
        ok = self.fw_core.block_ip(ip_val, reason="Audit Enterprise Manual Block") if do_block else self.fw_core.unblock_ip(ip_val)
        self.lbl_status_bar.setText(f"{'🚫 Blocked' if do_block else '🟢 Unblocked'} IP {ip_val}: {'OK' if ok else 'Failed'}")
        self.refresh(force=True)

    def _on_toggle_selected_ip_block(self):
        if not self._selected_ip or not self.fw_core:
            return
        currently_blk = self.fw_core.is_ip_blocked(self._selected_ip)
        self._block_or_unblock_ip(self._selected_ip, not currently_blk)
        self._render_ip_dossier(self._selected_ip)

    def _block_app(self, name: str, exe_path: str):
        if not self.fw_core:
            return
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(f"block app {name}"):
            return
        ok = self.fw_core.block_app(name, exe_path)
        self.lbl_status_bar.setText(f"App block '{name}': {'OK' if ok else 'Failed'}")

    def _trigger_handle_sample(self):
        if self._sample_inflight:
            return
        self._sample_inflight = True
        self.btn_scan_handles.setEnabled(False)
        self.lbl_status_bar.setText("⏳ Inspecting open files on networked processes...")

        def _worker():
            cnt = 0
            try:
                cnt = self.audit_engine.sample_active_process_files(max_pids=16)
            except Exception:
                pass
            if HAS_PYQT6 and self.sample_completed:
                try:
                    self.sample_completed.emit(cnt)
                except RuntimeError:
                    pass

        threading.Thread(target=_worker, daemon=True, name="audit-handle-sweep").start()

    def _on_sample_completed(self, count: int):
        self._sample_inflight = False
        self.btn_scan_handles.setEnabled(True)
        self.lbl_status_bar.setText(f"✅ Handle inspection complete: {count} notable/sensitive file access(es) recorded.")
        self.refresh(force=True)

    def _on_inspect_selected_pid_handles(self):
        sel = self.proc_table.selectedItems()
        if not sel:
            QMessageBox.information(self, "Inspect Open Handles", "Select a process row above first.")
            return
        row_it = self.proc_table.item(sel[0].row(), 0)
        lk = row_it.data(Qt.ItemDataRole.UserRole) if row_it else None
        pid = int((lk or {}).get("pid_last") or 0)
        if pid <= 4:
            QMessageBox.information(self, "Inspect Open Handles", "Selected entry has no live user PID.")
            return
        self._show_pid_handles_dialog(pid)

    def _show_pid_handles_dialog(self, pid: int):
        handles = self.audit_engine.inspect_pid_open_files(pid)
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Live Open Files — PID {pid}")
        dlg.setMinimumSize(760, 420)
        lay = QVBoxLayout(dlg)
        lbl = QLabel(f"Live Open Files for PID {pid} ({len(handles)} handle(s)):")
        lbl.setStyleSheet("font-weight: bold;")
        lay.addWidget(lbl)
        tbl = QTableWidget(len(handles), 4)
        tbl.setHorizontalHeaderLabels(["Sensitivity", "Category", "File Path", "Linked Remote IPs"])
        if tbl.horizontalHeader():
            tbl.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
            tbl.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            tbl.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
            tbl.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        for r, h in enumerate(handles):
            tbl.setItem(r, 0, QTableWidgetItem(h["sensitivity_level"]))
            tbl.setItem(r, 1, QTableWidgetItem(h["file_category"]))
            tbl.setItem(r, 2, QTableWidgetItem(h["file_path"]))
            tbl.setItem(r, 3, QTableWidgetItem(", ".join(h["remote_ips"]) or "—"))
        lay.addWidget(tbl)
        btn = QPushButton("Close")
        btn.clicked.connect(dlg.accept)
        lay.addWidget(btn)
        dlg.exec()

    def _on_add_watch_path(self):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change("add confidential watch path"):
            return
        folder = QFileDialog.getExistingDirectory(self, "Select Confidential Folder to Monitor in Audit Enterprise")
        if folder:
            self.audit_engine.add_watch_path(folder, label=Path(folder).name, sensitivity="HIGH")
            self.lbl_status_bar.setText(f"🔐 Added confidential watch path: {folder}")
            self.refresh(force=True)

    def _dialog_manage_watchlist(self):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change("manage confidential watchlist paths"):
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Confidential Watchlist Paths — Audit Enterprise")
        dlg.setMinimumSize(560, 320)
        lay = QVBoxLayout(dlg)
        lst = QListWidget()
        for wp in self.audit_engine.get_watch_paths():
            lst.addItem(f"[{wp['sensitivity']}] {wp['path']}")
        lay.addWidget(lst)
        btns = QHBoxLayout()
        btn_rm = QPushButton("Remove Selected")
        def _rm():
            it = lst.currentItem()
            if it:
                p = it.text().split("] ", 1)[-1]
                self.audit_engine.remove_watch_path(p)
                lst.takeItem(lst.row(it))
        btn_rm.clicked.connect(_rm)
        btns.addWidget(btn_rm)
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dlg.accept)
        btns.addWidget(btn_close)
        lay.addLayout(btns)
        dlg.exec()
        self.refresh(force=True)

    def _on_tel_config_changed(self):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change("update Telemetry Shield configuration"):
            self.refresh(force=True)
            return
        mode = str(self.combo_tel_mode.currentData() or "strict")
        self.telemetry_shield.set_config(
            enabled=self.chk_tel_enabled.isChecked(),
            mode=mode,
            block_os_domains=self.chk_tel_os.isChecked(),
            block_vendor_trackers=self.chk_tel_vendor.isChecked(),
            block_browser_beacons=self.chk_tel_browser.isChecked(),
        )
        bs = getattr(self.main_win, "browser_shield", None)
        if bs and hasattr(bs, "update_config"):
            bs.update_config({"telemetry_protection": self.chk_tel_enabled.isChecked()})
        self.refresh(force=True)

    def _on_harden_os_telemetry(self, enable: bool):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
            f"{'apply' if enable else 'revert'} Windows OS Telemetry privacy policy"
        ):
            return
        ok, msg = self.telemetry_shield.harden_windows_telemetry(enable=enable)
        self.lbl_status_bar.setText(msg)
        self.refresh(force=True)
        if not ok:
            QMessageBox.warning(self, "OS Telemetry Policy", msg)

    def _on_enforce_fw_telemetry(self):
        self._dialog_block_known_telemetry_ips()

    def _create_block_known_telemetry_ips_dialog(self):
        """Builds the interactive selection dialog for blocking known telemetry IPs in Windows Firewall."""
        dlg = QDialog(self)
        dlg.setWindowTitle("Block Known Telemetry IPs in Firewall")
        dlg.setMinimumSize(860, 560)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        lbl_intro = QLabel(
            "Select known telemetry IP endpoints below or check 'Select All', "
            "then click 'Apply' to block all selected IPs in Windows Firewall."
        )
        lbl_intro.setWordWrap(True)
        lay.addWidget(lbl_intro)

        # Filter bar
        filter_row = QHBoxLayout()
        txt_filter = QLineEdit()
        txt_filter.setObjectName("txt_tel_ip_filter")
        txt_filter.setPlaceholderText("Filter by IP, vendor, category, source, or description...")
        filter_row.addWidget(txt_filter, stretch=1)

        chk_unblocked_only = QCheckBox("Unblocked Only")
        chk_unblocked_only.setObjectName("chk_tel_ip_unblocked_only")
        filter_row.addWidget(chk_unblocked_only)
        lay.addLayout(filter_row)

        # Select All + summary row
        sel_row = QHBoxLayout()
        chk_select_all = QCheckBox("Select All")
        chk_select_all.setObjectName("chk_tel_ip_select_all")
        sel_row.addWidget(chk_select_all)

        lbl_summary = QLabel("")
        lbl_summary.setObjectName("lbl_tel_ip_summary")
        lbl_summary.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px; color: #38bdf8;")
        sel_row.addWidget(lbl_summary, stretch=1)
        lay.addLayout(sel_row)

        # Table of known telemetry IPs
        tbl = QTableWidget(0, 6)
        tbl.setObjectName("tbl_tel_ips")
        tbl.setHorizontalHeaderLabels(["Select", "IP Address", "Status", "Vendor", "Source", "Description"])
        tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        tbl.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        if tbl.horizontalHeader():
            for idx in (0, 1, 2, 3, 4):
                tbl.horizontalHeader().setSectionResizeMode(idx, QHeaderView.ResizeMode.ResizeToContents)
            tbl.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        lay.addWidget(tbl, stretch=1)

        lbl_apply_status = QLabel("")
        lbl_apply_status.setObjectName("lbl_tel_ip_apply_status")
        lbl_apply_status.setWordWrap(True)
        lbl_apply_status.setStyleSheet("font-size: 11px;")
        lay.addWidget(lbl_apply_status)

        btn_row = QHBoxLayout()
        btn_apply = QPushButton("Apply")
        btn_apply.setObjectName("btn_tel_ip_apply")
        btn_apply.setProperty("class", "suggested-action")
        btn_apply.setToolTip("Block all selected telemetry IPs in Windows Firewall")
        btn_row.addWidget(btn_apply)
        btn_row.addStretch(1)

        btn_close = QPushButton("Close")
        btn_close.setObjectName("btn_tel_ip_close")
        btn_close.clicked.connect(dlg.accept)
        btn_row.addWidget(btn_close)
        lay.addLayout(btn_row)

        state: Dict[str, Any] = {
            "catalog": [],
            "visible_ips": [],
            "selected_ips": set(),
            "populating": False,
            "applying": False,
            "done": False,
            "blocked_cnt": 0,
            "requested_cnt": 0,
            "already_cnt": 0,
            "error": "",
        }

        def _load_catalog() -> List[Dict[str, Any]]:
            raw_items = self.telemetry_shield.search_telemetry_indicators(query="", kind="ip")
            deduped: List[Dict[str, Any]] = []
            seen: set[str] = set()
            for item in raw_items:
                ip_str = str(item.get("indicator") or "").strip()
                if not ip_str or ip_str in seen:
                    continue
                seen.add(ip_str)
                deduped.append(item)
            state["catalog"] = deduped
            return deduped

        def _update_selection_ui():
            vis_ips = state["visible_ips"]
            sel_set = state["selected_ips"]
            all_vis_selected = bool(vis_ips) and all(ip in sel_set for ip in vis_ips)
            chk_select_all.blockSignals(True)
            chk_select_all.setChecked(all_vis_selected)
            chk_select_all.blockSignals(False)

            total_cnt = len(state["catalog"])
            already_cnt = sum(1 for row in state["catalog"] if row.get("blocked"))
            lbl_summary.setText(
                f"Selected: {len(sel_set)} | Showing: {len(vis_ips)} / {total_cnt} IP(s) | "
                f"Already Blocked: {already_cnt}"
            )

        def _matches_filter(row: Dict[str, Any], tokens: List[str]) -> bool:
            if not tokens:
                return True
            status_tok = "blocked" if row.get("blocked") else "unblocked"
            haystack = " ".join(
                str(x or "").lower()
                for x in (
                    row.get("indicator"),
                    status_tok,
                    row.get("vendor"),
                    row.get("category"),
                    row.get("source"),
                    row.get("description"),
                )
            )
            return all(tok in haystack for tok in tokens)

        def _populate_table(refresh_catalog: bool = False):
            if refresh_catalog or not state["catalog"]:
                _load_catalog()
            tokens = [tok for tok in txt_filter.text().strip().lower().split() if tok]
            unblocked_only = chk_unblocked_only.isChecked()
            filtered = [
                row
                for row in state["catalog"]
                if (not unblocked_only or not row.get("blocked")) and _matches_filter(row, tokens)
            ]

            state["populating"] = True
            state["visible_ips"] = [str(row["indicator"]) for row in filtered]
            tbl.setUpdatesEnabled(False)
            try:
                tbl.setRowCount(len(filtered))
                for r_idx, row in enumerate(filtered):
                    ip_val = str(row["indicator"])
                    is_blk = bool(row.get("blocked"))

                    chk_item = QTableWidgetItem("")
                    chk_item.setFlags(
                        Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable
                    )
                    chk_item.setCheckState(
                        Qt.CheckState.Checked if ip_val in state["selected_ips"] else Qt.CheckState.Unchecked
                    )
                    chk_item.setData(Qt.ItemDataRole.UserRole, ip_val)
                    tbl.setItem(r_idx, 0, chk_item)

                    vals = [
                        ip_val,
                        "Blocked" if is_blk else "Unblocked",
                        row.get("vendor", ""),
                        row.get("source", ""),
                        row.get("description", ""),
                    ]
                    for offset, txt_v in enumerate(vals, start=1):
                        cell = QTableWidgetItem(str(txt_v))
                        if offset == 2:
                            cell.setForeground(QColor("#3fb950" if is_blk else "#fbbf24"))
                        elif offset == 4:
                            if row.get("source") == "Online Synced":
                                cell.setForeground(QColor("#38bdf8"))
                            elif row.get("source") == "Custom":
                                cell.setForeground(QColor("#fbbf24"))
                        tbl.setItem(r_idx, offset, cell)
            finally:
                tbl.setUpdatesEnabled(True)
                state["populating"] = False
            _update_selection_ui()

        def _on_item_changed(item: QTableWidgetItem):
            if state["populating"] or item.column() != 0:
                return
            ip_val = str(item.data(Qt.ItemDataRole.UserRole) or "").strip()
            if not ip_val:
                return
            if item.checkState() == Qt.CheckState.Checked:
                state["selected_ips"].add(ip_val)
            else:
                state["selected_ips"].discard(ip_val)
            _update_selection_ui()

        def _on_cell_clicked(row_idx: int, col_idx: int):
            if state["applying"] or col_idx == 0:
                return
            chk_item = tbl.item(row_idx, 0)
            if chk_item:
                next_state = (
                    Qt.CheckState.Unchecked
                    if chk_item.checkState() == Qt.CheckState.Checked
                    else Qt.CheckState.Checked
                )
                chk_item.setCheckState(next_state)

        def _on_select_all_toggled(checked: bool):
            if state["populating"] or state["applying"]:
                return
            state["populating"] = True
            target_state = Qt.CheckState.Checked if checked else Qt.CheckState.Unchecked
            for r_idx in range(tbl.rowCount()):
                chk_item = tbl.item(r_idx, 0)
                if not chk_item:
                    continue
                ip_val = str(chk_item.data(Qt.ItemDataRole.UserRole) or "").strip()
                if ip_val:
                    if checked:
                        state["selected_ips"].add(ip_val)
                    else:
                        state["selected_ips"].discard(ip_val)
                chk_item.setCheckState(target_state)
            state["populating"] = False
            _update_selection_ui()

        tbl.itemChanged.connect(_on_item_changed)
        tbl.cellClicked.connect(_on_cell_clicked)
        chk_select_all.toggled.connect(_on_select_all_toggled)
        txt_filter.textChanged.connect(lambda _t: _populate_table(False))
        chk_unblocked_only.toggled.connect(lambda _c: _populate_table(False))

        _populate_table(refresh_catalog=True)

        poll_timer = QTimer(dlg)
        poll_timer.setInterval(120)

        def _set_controls_enabled(enabled: bool):
            for w in (btn_apply, btn_close, chk_select_all, txt_filter, chk_unblocked_only, tbl):
                w.setEnabled(enabled)
            btn_apply.setText("Apply" if enabled else "⏳ Applying...")

        def _finish_apply():
            poll_timer.stop()
            state["applying"] = False
            _set_controls_enabled(True)
            _populate_table(refresh_catalog=True)
            self.refresh(force=True)

            if state["error"]:
                msg = f"❌ Failed to apply firewall blocks: {state['error']}"
            else:
                blocked_cnt = int(state["blocked_cnt"])
                requested_cnt = int(state["requested_cnt"])
                already_cnt = int(state["already_cnt"])
                extra = f" ({already_cnt} already blocked)" if already_cnt else ""
                if blocked_cnt == 0 and requested_cnt > 0:
                    msg = (
                        f"⚠ Blocked 0 of {requested_cnt} selected telemetry IP(s) "
                        f"(verify Administrator privileges or protected IP safeguards){extra}."
                    )
                else:
                    msg = (
                        f"🧱 Blocked {blocked_cnt} of {requested_cnt} selected telemetry IP(s) "
                        f"in Windows Firewall{extra}."
                    )
                if self.fw_logger and hasattr(self.fw_logger, "log_event") and blocked_cnt > 0:
                    self.fw_logger.log_event(
                        "telemetry_fw_bulk_block",
                        "warning",
                        f"Telemetry Shield blocked {blocked_cnt} selected telemetry IP(s) in Windows Firewall",
                        {"blocked_count": blocked_cnt, "requested_count": requested_cnt},
                    )
            lbl_apply_status.setText(msg)
            self.lbl_status_bar.setText(msg)

        def _poll_apply_tick():
            if state["done"]:
                _finish_apply()

        poll_timer.timeout.connect(_poll_apply_tick)
        dlg.finished.connect(lambda _r: poll_timer.stop())

        def _apply_selected():
            if state["applying"]:
                return
            chosen_ips = [str(row["indicator"]) for row in state["catalog"] if str(row["indicator"]) in state["selected_ips"]]
            if not chosen_ips:
                QMessageBox.information(
                    dlg,
                    "No Telemetry IPs Selected",
                    "Select at least one telemetry IP or check 'Select All' before clicking Apply.",
                )
                return
            if not self.fw_core or not hasattr(self.fw_core, "block_ip"):
                QMessageBox.warning(
                    dlg,
                    "Firewall Unavailable",
                    "Windows Firewall core is not available to block selected telemetry IPs.",
                )
                return
            try:
                from backend.network_safeguards import is_gaming_profile_active
                if is_gaming_profile_active(self.profiles):
                    QMessageBox.warning(
                        dlg,
                        "Gaming Profile Active",
                        "Bulk Telemetry Shield IP blocking is paused while the Gaming profile is active.\n"
                        "Switch to Home, Public, Corporate, or Maximum Security to apply bulk telemetry IP blocks.",
                    )
                    return
            except Exception:
                pass
            if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
                f"block {len(chosen_ips)} known telemetry IP(s) in Windows Firewall"
            ):
                return

            has_chk = hasattr(self.fw_core, "is_ip_blocked")
            already_blocked = [ip for ip in chosen_ips if has_chk and self.fw_core.is_ip_blocked(ip)]
            already_set = set(already_blocked)
            to_block = [ip for ip in chosen_ips if ip not in already_set]

            if not to_block:
                msg = f"✅ All {len(already_blocked)} selected telemetry IP(s) are already blocked in Windows Firewall."
                lbl_apply_status.setText(msg)
                self.lbl_status_bar.setText(msg)
                _populate_table(refresh_catalog=True)
                self.refresh(force=True)
                return

            state["applying"] = True
            state["done"] = False
            state["blocked_cnt"] = 0
            state["requested_cnt"] = len(to_block)
            state["already_cnt"] = len(already_blocked)
            state["error"] = ""
            _set_controls_enabled(False)
            lbl_apply_status.setText(f"⏳ Blocking {len(to_block)} selected telemetry IP(s) in Windows Firewall...")

            def _worker():
                try:
                    state["blocked_cnt"] = int(self.telemetry_shield.apply_known_telemetry_blocks(only_ips=to_block))
                except Exception as exc:
                    state["error"] = str(exc)
                finally:
                    state["done"] = True

            poll_timer.start()
            threading.Thread(target=_worker, daemon=True, name="telemetry-fw-apply").start()

        btn_apply.clicked.connect(_apply_selected)
        controls = {
            "txt_filter": txt_filter,
            "chk_unblocked_only": chk_unblocked_only,
            "chk_select_all": chk_select_all,
            "lbl_summary": lbl_summary,
            "tbl": tbl,
            "lbl_apply_status": lbl_apply_status,
            "btn_apply": btn_apply,
            "btn_close": btn_close,
            "state": state,
        }
        return dlg, controls

    def _dialog_block_known_telemetry_ips(self):
        """Opens the interactive dialog to select and block known telemetry IPs in Windows Firewall."""
        if not HAS_PYQT6:
            return
        dlg, _ = self._create_block_known_telemetry_ips_dialog()
        dlg.exec()

    def _dialog_add_custom_telemetry(self):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change("add custom telemetry rule"):
            return
        kinds = ["domain", "ip", "process", "allow_domain"]
        kind, ok1 = QInputDialog.getItem(self, "Add Custom Telemetry Rule", "Rule Type:", kinds, 0, False)
        if not ok1:
            return
        val, ok2 = QInputDialog.getText(self, "Add Custom Telemetry Rule", f"Enter {kind}:")
        if ok2 and val.strip():
            added = self.telemetry_shield.add_custom_rule(kind, val.strip())
            self.lbl_status_bar.setText(
                f"{'✅ Added' if added else '❌ Invalid'} telemetry {kind}: {val.strip()}"
            )
            self.refresh(force=True)

    def _dialog_search_update_telemetry_online(self):
        """Interactive dialog to search known telemetry IPs/domains and pull online updates."""
        if not HAS_PYQT6:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Search Online & Update Telemetry Intelligence")
        dlg.setMinimumSize(860, 560)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        lbl_intro = QLabel(
            "Search Microsoft, NVIDIA, Adobe, Mozilla, Apple, Dropbox, and Tracker telemetry indicators, "
            "or query online threat feeds & live DNS collectors to update Telemetry Shield."
        )
        lbl_intro.setWordWrap(True)
        lay.addWidget(lbl_intro)

        # Search bar + Kind filter
        search_row = QHBoxLayout()
        txt_query = QLineEdit()
        txt_query.setPlaceholderText("Filter or search online (e.g. Microsoft, NVIDIA, Adobe, Mozilla, Apple, 20.42.)...")
        search_row.addWidget(txt_query, stretch=1)

        combo_kind = QComboBox()
        combo_kind.addItem("All Indicators", "all")
        combo_kind.addItem("IP Addresses Only", "ip")
        combo_kind.addItem("Domains Only", "domain")
        combo_kind.addItem("Processes Only", "process")
        search_row.addWidget(combo_kind)

        btn_sync = QPushButton("🔍 Search Online && Update")
        btn_sync.setProperty("class", "suggested-action")
        search_row.addWidget(btn_sync)
        lay.addLayout(search_row)

        # Online update options
        opt_row = QHBoxLayout()
        chk_feeds = QCheckBox("Pull Community Feeds (WindowsSpyBlocker + Hagezi)")
        chk_feeds.setChecked(True)
        chk_ext = QCheckBox("Include Microsoft Extended Feed (Store/Bing)")
        chk_ext.setChecked(False)
        chk_dns = QCheckBox("Resolve Live Telemetry DNS IPs")
        chk_dns.setChecked(True)
        chk_fw = QCheckBox("Block New IPs in Firewall")
        chk_fw.setChecked(False)
        for ck in (chk_feeds, chk_ext, chk_dns, chk_fw):
            opt_row.addWidget(ck)
        opt_row.addStretch(1)
        lay.addLayout(opt_row)

        lbl_stats = QLabel("")
        lbl_stats.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px; color: #38bdf8;")
        lbl_stats.setWordWrap(True)
        lay.addWidget(lbl_stats)

        tbl = QTableWidget(0, 5)
        tbl.setHorizontalHeaderLabels(["Indicator", "Type", "Vendor", "Source", "Description"])
        tbl.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        tbl.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        tbl.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        if tbl.horizontalHeader():
            for idx in (0, 1, 2, 3):
                tbl.horizontalHeader().setSectionResizeMode(idx, QHeaderView.ResizeMode.ResizeToContents)
            tbl.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        lay.addWidget(tbl, stretch=1)

        def _populate_results():
            q = txt_query.text().strip()
            k = str(combo_kind.currentData() or "all")
            items = self.telemetry_shield.search_telemetry_indicators(query=q, kind=k)
            shown = items[:600]
            tbl.setUpdatesEnabled(False)
            try:
                tbl.setRowCount(len(shown))
                for r_idx, row in enumerate(shown):
                    vals = [
                        row["indicator"],
                        row["kind"].upper(),
                        row["vendor"],
                        row["source"],
                        row["description"],
                    ]
                    for c_idx, txt_v in enumerate(vals):
                        cell = QTableWidgetItem(str(txt_v))
                        if c_idx == 0:
                            cell.setData(Qt.ItemDataRole.UserRole, row)
                        if row["source"] == "Online Synced":
                            cell.setForeground(QColor("#38bdf8"))
                        elif row["source"] == "Custom":
                            cell.setForeground(QColor("#fbbf24"))
                        tbl.setItem(r_idx, c_idx, cell)
            finally:
                tbl.setUpdatesEnabled(True)
            posture = self.telemetry_shield.get_privacy_posture(include_os_audit=False)
            sync_txt = posture.get("last_online_sync_summary") or "Never"
            lbl_stats.setText(
                f"Showing {len(shown)} of {len(items)} matches | "
                f"Catalog: {posture.get('catalog_ips_count', 0)} IPs, "
                f"{posture.get('catalog_domains_count', 0)} Domains, "
                f"{posture.get('synced_ips_count', 0)} Online-Synced IPs | Last Sync: {sync_txt}"
            )

        txt_query.textChanged.connect(lambda _t: _populate_results())
        combo_kind.currentIndexChanged.connect(lambda _i: _populate_results())
        _populate_results()

        sync_state: Dict[str, Any] = {"done": False, "res": None, "status_msg": ""}
        poll_timer = QTimer(dlg)
        poll_timer.setInterval(120)

        def _finish_sync():
            poll_timer.stop()
            btn_sync.setEnabled(True)
            btn_sync.setText("🔍 Search Online && Update")
            res = sync_state.get("res")
            if isinstance(res, dict):
                _populate_results()
                ok_cnt = len(res.get("sources_succeeded") or [])
                fail_cnt = len(res.get("sources_failed") or [])
                msg = (
                    f"Online update complete: +{res.get('new_ips_added', 0)} IPs, "
                    f"+{res.get('new_domains_added', 0)} domains "
                    f"(Total Catalog: {res.get('total_ips_catalog', 0)} IPs | "
                    f"Sources OK={ok_cnt}, Failed={fail_cnt}, Firewall Blocked={res.get('firewall_blocked_count', 0)})."
                )
                lbl_stats.setText(msg)
                self.lbl_status_bar.setText(f"🌐 {msg}")
                self.refresh(force=True)
                if not res.get("ok") and fail_cnt > 0:
                    QMessageBox.warning(
                        dlg,
                        "Online Telemetry Update Notice",
                        "Could not reach all online telemetry sources:\n\n"
                        + "\n".join((res.get("sources_failed") or [])[:6]),
                    )

        def _poll_timer_tick():
            if sync_state.get("done"):
                _finish_sync()
            elif sync_state.get("status_msg"):
                lbl_stats.setText(sync_state["status_msg"])

        poll_timer.timeout.connect(_poll_timer_tick)
        dlg.finished.connect(lambda _r: poll_timer.stop())

        def _start_online_update():
            if chk_fw.isChecked() and hasattr(self.main_win, "authorize_admin_change"):
                if not self.main_win.authorize_admin_change("block online-discovered telemetry IPs in Windows Firewall"):
                    return
            btn_sync.setEnabled(False)
            btn_sync.setText("⏳ Searching Online...")
            sync_state["done"] = False
            sync_state["res"] = None
            sync_state["status_msg"] = "Connecting to online telemetry feeds & resolving DNS collectors..."

            q_val = txt_query.text().strip()
            use_feeds = chk_feeds.isChecked()
            use_ext = chk_ext.isChecked()
            use_dns = chk_dns.isChecked()
            use_fw = chk_fw.isChecked()

            def _worker():
                try:
                    out = self.telemetry_shield.search_and_update_online(
                        query=q_val,
                        include_community_feeds=use_feeds,
                        include_extended_ms=use_ext,
                        resolve_vendor_dns=use_dns,
                        apply_to_firewall=use_fw,
                        progress_cb=lambda m: sync_state.__setitem__("status_msg", f"⏳ {m}"),
                    )
                except Exception as exc:
                    out = {
                        "ok": False,
                        "new_ips_added": 0,
                        "new_domains_added": 0,
                        "sources_succeeded": [],
                        "sources_failed": [str(exc)],
                    }
                sync_state["res"] = out
                sync_state["done"] = True

            poll_timer.start()
            threading.Thread(target=_worker, daemon=True, name="telemetry-online-sync").start()

        btn_sync.clicked.connect(_start_online_update)

        btn_row = QHBoxLayout()
        btn_block_sel = QPushButton("🧱 Block Selected IP in Firewall")
        btn_block_sel.setProperty("class", "destructive-action")

        def _block_selected_row():
            sel = tbl.selectedItems()
            if not sel:
                QMessageBox.information(dlg, "Select Indicator", "Select an IP row first.")
                return
            item0 = tbl.item(sel[0].row(), 0)
            row_data = item0.data(Qt.ItemDataRole.UserRole) if item0 else None
            if not isinstance(row_data, dict) or row_data.get("kind") != "ip":
                QMessageBox.information(dlg, "IP Required", "Please select an IP row to create a firewall IP block.")
                return
            if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
                f"block telemetry IP {row_data['indicator']}"
            ):
                return
            ok_blk = self.telemetry_shield.block_telemetry_ip(
                row_data["indicator"], vendor=row_data.get("vendor", "Telemetry")
            )
            lbl_stats.setText(
                f"{'🧱 Blocked' if ok_blk else '⚠ Skipped/Protected'} IP {row_data['indicator']} ({row_data.get('vendor')})."
            )
            self.refresh(force=True)

        btn_block_sel.clicked.connect(_block_selected_row)
        btn_row.addWidget(btn_block_sel)
        btn_row.addStretch(1)

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dlg.accept)
        btn_row.addWidget(btn_close)
        lay.addLayout(btn_row)

        dlg.exec()

    def _on_contain_selected_incident(self, kill_pid: bool = True):
        sel = self.inc_table.selectedItems()
        if not sel:
            QMessageBox.information(self, "Containment Seal", "Select an incident row first.")
            return
        row_it = self.inc_table.item(sel[0].row(), 0)
        inc = row_it.data(Qt.ItemDataRole.UserRole) if row_it else None
        if not isinstance(inc, dict):
            return
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
            f"contain incident {inc['incident_type']}"
        ):
            return
        ok, msg = self.audit_engine.contain_incident(
            inc["incident_key"], block_ip=True, block_app=True, kill_pid=kill_pid
        )
        self.lbl_status_bar.setText(f"{'🛑 Containment' if ok else '⚠ Containment failed'}: {msg}")
        if not ok:
            QMessageBox.warning(self, "Containment Seal Failed", msg)
        self.refresh(force=True)

    def _on_ack_selected_incident(self):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change("acknowledge security incident"):
            return
        sel = self.inc_table.selectedItems()
        if not sel:
            return
        row_it = self.inc_table.item(sel[0].row(), 0)
        inc = row_it.data(Qt.ItemDataRole.UserRole) if row_it else None
        if isinstance(inc, dict):
            self.audit_engine.acknowledge_incident(inc["incident_key"])
            self.refresh(force=True)

    def _on_capture_baseline(self):
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change("capture security baseline"):
            return
        b = self.audit_engine.capture_baseline(name="Audit Enterprise Known-Good")
        self.lbl_status_bar.setText(
            f"📸 Captured Baseline #{b['id']} ({b['snapshot_hash'][:12]}...): "
            f"{b['counts'].get('ips', 0)} IPs, {b['counts'].get('processes', 0)} Procs."
        )
        if hasattr(self, "tabs"):
            self.tabs.setCurrentIndex(3)
        self.refresh(force=True)
        self._run_drift_diff()

    def _run_drift_diff(self):
        bid = self.combo_baseline.currentData() if hasattr(self, "combo_baseline") else None
        diff = self.audit_engine.compute_baseline_drift(baseline_id=bid)
        if not diff.get("has_baseline"):
            self.txt_drift_report.setPlainText("No baseline captured yet. Click '📸 Capture Baseline' first.")
            return
        lines = [
            f"Baseline   : #{diff['baseline_id']} {diff['baseline_name']} ({diff['baseline_created_at']})",
            f"SHA-256    : {diff['baseline_hash']}",
            f"Drift Score: {diff['drift_score']}/100",
            "",
            f"NEW EXTERNAL IPs ({len(diff['new_ips'])}): {', '.join(diff['new_ips'][:25]) or 'None'}",
            f"NEW PROCESSES ({len(diff['new_processes'])}): {', '.join(diff['new_processes'][:20]) or 'None'}",
            f"NEW PROC→IP EDGES ({len(diff['new_proc_ips'])}): {', '.join(diff['new_proc_ips'][:20]) or 'None'}",
            f"NEW SENSITIVE FILE ACCESS ({len(diff['new_sensitive_files'])}): {', '.join(diff['new_sensitive_files'][:20]) or 'None'}",
            f"NEW TELEMETRY VENDORS ({len(diff['new_telemetry_vendors'])}): {', '.join(diff['new_telemetry_vendors'][:20]) or 'None'}",
        ]
        self.txt_drift_report.setPlainText("\n".join(lines))

    def _on_export_dossier(self):
        path, selected_filter = QFileDialog.getSaveFileName(
            self,
            "Export Audit Enterprise Compliance Dossier",
            f"audit_enterprise_dossier_{time.strftime('%Y%m%d_%H%M%S')}.json",
            "JSON Dossier (*.json);;CSV Spreadsheet (*.csv)",
        )
        if not path:
            return
        fmt = "csv" if path.lower().endswith(".csv") or "CSV" in selected_filter else "json"
        try:
            ok, digest = self.audit_engine.export_dossier(path, fmt=fmt)
        except Exception as exc:
            self.lbl_status_bar.setText(f"❌ Failed to export dossier: {exc}")
            QMessageBox.warning(self, "Export Failed", f"Could not export Audit Dossier:\n{exc}")
            return
        if ok:
            self.lbl_status_bar.setText(f"📤 Exported {fmt.upper()} dossier to {path} (SHA-256: {digest[:16]}...).")
            QMessageBox.information(
                self, "Audit Dossier Exported",
                f"Compliance Audit Dossier saved to:\n{path}\n\nSHA-256 Integrity Digest:\n{digest}"
            )
        else:
            self.lbl_status_bar.setText(f"❌ Failed to export dossier: {digest}")
            QMessageBox.warning(self, "Export Failed", f"Could not export Audit Dossier:\n{digest}")
