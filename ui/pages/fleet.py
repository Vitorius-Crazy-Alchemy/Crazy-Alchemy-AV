"""
Crazy Alchemy - AlchemyMesh™ LAN Fleet Command Deck (ui/pages/fleet.py)

Adapts dynamically to all three deployment roles:
  - Standalone: One-click guided role activation (Server Hub or Client Agent)
  - Server Hub: 6-tab Command Deck (Overview, Nodes & WhisperPair™, AV & Signatures,
                Edits & Policies w/ CanaryGate™ & Deadman Rollback™, HerdPulse™, Fleet Logs)
  - Client Agent: Connection status, WhisperPair™ LAN Beacon discovery & pairing,
                  LanRelay™ stats, Managed Lock indicator, and manual Sync/Unpair.
"""

from __future__ import annotations

import hashlib
import json
import threading
from pathlib import Path
from typing import Any, Dict, List

from ui.pages.common import *

try:
    from PyQt6.QtWidgets import (
        QCheckBox, QFileDialog, QFormLayout, QGridLayout, QGroupBox,
        QScrollArea, QSpinBox, QTabWidget, QTextEdit, QAbstractItemView,
    )
except ImportError:
    pass


class FleetPage(QWidget if HAS_PYQT6 else object):
    if HAS_PYQT6:
        _async_done = pyqtSignal(str, object)

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        if HAS_PYQT6:
            self._async_done.connect(self._on_async_done)
        self._init_ui()

    def _fm(self):
        return getattr(self.main_win, "fleet_manager", None)

    def _role(self) -> str:
        fm = self._fm()
        if fm is not None:
            if hasattr(fm, "get_fleet_overview"):
                return "server"
            if hasattr(fm, "get_status"):
                return "client"
        try:
            from backend.fleet.config import load_fleet_policy
            return load_fleet_policy().fleet_role
        except Exception:
            return "standalone"

    def _init_ui(self):
        if not HAS_PYQT6:
            return
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 16, 20, 16)
        root.setSpacing(12)

        # Top role banner
        hdr_card = QFrame()
        hdr_card.setProperty("class", "stat-card")
        hlay = QHBoxLayout(hdr_card)
        self.lbl_title = QLabel("🌐 AlchemyMesh™ LAN Fleet")
        self.lbl_title.setStyleSheet("font-size: 16px; font-weight: bold;")
        hlay.addWidget(self.lbl_title)
        hlay.addStretch()

        self.lbl_role_badge = QLabel("STANDALONE")
        self.lbl_role_badge.setStyleSheet("font-weight: bold; padding: 4px 10px; border-radius: 6px; background: #1f2937; color: #38bdf8;")
        hlay.addWidget(self.lbl_role_badge)

        btn_refresh = QPushButton("🔄 Refresh")
        btn_refresh.clicked.connect(self.refresh)
        hlay.addWidget(btn_refresh)
        root.addWidget(hdr_card)

        self.warn_banner = QLabel("")
        self.warn_banner.setWordWrap(True)
        self.warn_banner.setStyleSheet("background: #422006; color: #fde68a; border: 1px solid #f59e0b; border-radius: 6px; padding: 8px;")
        self.warn_banner.setVisible(False)
        root.addWidget(self.warn_banner)

        from PyQt6.QtWidgets import QStackedWidget as _QSW
        self.mode_stack = _QSW()
        root.addWidget(self.mode_stack, stretch=1)

        self.standalone_view = self._build_standalone_view()
        self.server_view = self._build_server_view()
        self.client_view = self._build_client_view()
        self.mode_stack.addWidget(self.standalone_view)
        self.mode_stack.addWidget(self.server_view)
        self.mode_stack.addWidget(self.client_view)

        self.refresh()

    # ── Standalone View (Quick Role Switch / Activation) ──────────────

    def _build_standalone_view(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(14)

        card = QFrame()
        card.setProperty("class", "stat-card")
        cl = QVBoxLayout(card)
        cl.setSpacing(10)

        t = QLabel("Manage multiple Crazy Alchemy PCs across your LAN")
        t.setStyleSheet("font-size: 15px; font-weight: bold;")
        cl.addWidget(t)
        desc = QLabel(
            "This PC is currently running in Standalone mode (no LAN listeners open).\n"
            "Switch to Server Hub to manage clients, copy AV hashes/YARA rules, push edits with "
            "Deadman Rollback™ & CanaryGate™, view tamper-evident LedgerLog™ events, and coordinate HerdPulse™.\n"
            "Or switch to Client Agent to join an existing Server Hub on your local network."
        )
        desc.setWordWrap(True)
        cl.addWidget(desc)

        form = QFormLayout()
        self.setup_port_spin = QSpinBox()
        self.setup_port_spin.setRange(1024, 65535)
        self.setup_port_spin.setValue(49400)
        form.addRow("Fleet Hub TCP Port:", self.setup_port_spin)

        self.setup_node_name = QLineEdit()
        import socket
        self.setup_node_name.setText(socket.gethostname())
        form.addRow("Display Name:", self.setup_node_name)

        self.setup_discovery_chk = QCheckBox("Enable WhisperPair™ UDP multicast LAN discovery (port 49401)")
        self.setup_discovery_chk.setChecked(True)
        form.addRow(self.setup_discovery_chk)

        self.setup_relay_chk = QCheckBox("Allow LanRelay™ peer-assisted signature sharing (Client mode)")
        self.setup_relay_chk.setChecked(True)
        form.addRow(self.setup_relay_chk)

        self.setup_lock_chk = QCheckBox("Enable Managed Lock (Admin password required for local overrides)")
        form.addRow(self.setup_lock_chk)
        cl.addLayout(form)

        btns = QHBoxLayout()
        b_srv = QPushButton("🛡️ Activate as Server Hub")
        b_srv.clicked.connect(lambda: self._switch_role("server"))
        btns.addWidget(b_srv)

        b_cli = QPushButton("🔗 Activate as Client Agent")
        b_cli.clicked.connect(lambda: self._switch_role("client"))
        btns.addWidget(b_cli)
        btns.addStretch()
        cl.addLayout(btns)
        lay.addWidget(card)
        lay.addStretch()
        return w

    # ── Server Hub 6-Tab Command Deck ─────────────────────────────────

    def _build_server_view(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        self.srv_tabs = QTabWidget()
        lay.addWidget(self.srv_tabs)

        # Tab 1: Overview
        ov_tab = QWidget()
        ov_lay = QVBoxLayout(ov_tab)
        kpi_grid = QGridLayout()
        self.kpi_labels: Dict[str, QLabel] = {}
        kpis = [
            ("online", "Online Clients"),
            ("drifted", "Drifted"),
            ("offline", "Offline"),
            ("pending", "Pending Pairing"),
            ("herdpulse", "HerdPulse IOCs"),
            ("tamper", "Tamper Alerts"),
            ("hashes", "Server AV Hashes"),
            ("domains", "Server Domains"),
        ]
        for idx, (key, title) in enumerate(kpis):
            box = QFrame()
            box.setProperty("class", "stat-card")
            bl = QVBoxLayout(box)
            vt = QLabel("0")
            vt.setStyleSheet("font-size: 22px; font-weight: bold; color: #38bdf8;")
            tl = QLabel(title)
            tl.setStyleSheet("font-size: 11px; color: #9ca3af;")
            bl.addWidget(vt)
            bl.addWidget(tl)
            self.kpi_labels[key] = vt
            kpi_grid.addWidget(box, idx // 4, idx % 4)
        ov_lay.addLayout(kpi_grid)

        self.srv_info_text = QTextEdit()
        self.srv_info_text.setReadOnly(True)
        self.srv_info_text.setMaximumHeight(160)
        ov_lay.addWidget(self.srv_info_text)

        act_row = QHBoxLayout()
        b_pub = QPushButton("📦 Publish All AV Artifacts Now")
        b_pub.clicked.connect(self._srv_publish_all_av)
        act_row.addWidget(b_pub)
        b_eval = QPushButton("🚦 Check CanaryGate Jobs")
        b_eval.clicked.connect(self._srv_eval_canary)
        act_row.addWidget(b_eval)
        b_std = QPushButton("↺ Switch Back to Standalone")
        b_std.setProperty("class", "destructive-action")
        b_std.clicked.connect(lambda: self._switch_role("standalone"))
        act_row.addStretch()
        act_row.addWidget(b_std)
        ov_lay.addLayout(act_row)
        ov_lay.addStretch()
        self.srv_tabs.addTab(ov_tab, "Overview")

        # Tab 2: Nodes & WhisperPair™ Pairing
        nd_tab = QWidget()
        nd_lay = QVBoxLayout(nd_tab)

        pair_box = QGroupBox("WhisperPair™ — Add Client")
        p_lay = QHBoxLayout(pair_box)
        self.tok_ttl_spin = QSpinBox()
        self.tok_ttl_spin.setRange(5, 1440)
        self.tok_ttl_spin.setValue(15)
        self.tok_ttl_spin.setSuffix(" min")
        p_lay.addWidget(QLabel("TTL:"))
        p_lay.addWidget(self.tok_ttl_spin)
        self.tok_uses_spin = QSpinBox()
        self.tok_uses_spin.setRange(1, 100)
        self.tok_uses_spin.setValue(1)
        p_lay.addWidget(QLabel("Max Uses:"))
        p_lay.addWidget(self.tok_uses_spin)
        self.tok_group_edit = QLineEdit("Default")
        self.tok_group_edit.setMaximumWidth(120)
        p_lay.addWidget(QLabel("Group:"))
        p_lay.addWidget(self.tok_group_edit)
        self.tok_auto_chk = QCheckBox("Auto-Approve (skip SAS click)")
        p_lay.addWidget(self.tok_auto_chk)
        b_tok = QPushButton("🔑 Generate Pairing Token")
        b_tok.clicked.connect(self._srv_generate_token)
        p_lay.addWidget(b_tok)
        nd_lay.addWidget(pair_box)

        self.tok_output = QLineEdit()
        self.tok_output.setReadOnly(True)
        self.tok_output.setPlaceholderText("Generated WhisperPair™ enrollment token & port will appear here...")
        nd_lay.addWidget(self.tok_output)

        nd_lay.addWidget(QLabel("Pending Enrollments (Verify SAS matches the Client screen):"))
        self.pending_table = QTableWidget(0, 5)
        self.pending_table.setHorizontalHeaderLabels(["Node Name", "IP", "SAS Code", "Group", "Req ID"])
        self.pending_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.pending_table.setMaximumHeight(130)
        nd_lay.addWidget(self.pending_table)
        p_btns = QHBoxLayout()
        b_app = QPushButton("✅ Approve Selected SAS")
        b_app.clicked.connect(lambda: self._srv_decide_pending(True))
        b_rej = QPushButton("⛔ Reject Selected")
        b_rej.clicked.connect(lambda: self._srv_decide_pending(False))
        p_btns.addWidget(b_app)
        p_btns.addWidget(b_rej)
        p_btns.addStretch()
        nd_lay.addLayout(p_btns)

        nd_lay.addWidget(QLabel("Enrolled Fleet Nodes:"))
        self.nodes_table = QTableWidget(0, 9)
        self.nodes_table.setHorizontalHeaderLabels(["Name", "Status", "IP", "Group", "Profile", "Hashes", "Domains", "Tamper", "Node ID"])
        self.nodes_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.nodes_table.horizontalHeader().setStretchLastSection(True)
        nd_lay.addWidget(self.nodes_table, stretch=1)

        n_btns = QHBoxLayout()
        b_snap = QPushButton("📋 Request Config Snapshot")
        b_snap.clicked.connect(lambda: self._srv_quick_node_cmd("REQUEST_CONFIG_SNAPSHOT", {}))
        b_rev = QPushButton("🗑️ Revoke Node")
        b_rev.setProperty("class", "destructive-action")
        b_rev.clicked.connect(self._srv_revoke_selected_node)
        n_btns.addWidget(b_snap)
        n_btns.addWidget(b_rev)
        n_btns.addStretch()
        nd_lay.addLayout(n_btns)
        self.srv_tabs.addTab(nd_tab, "Nodes & Pairing")

        # Tab 3: AV & Signatures
        av_tab = QWidget()
        av_lay = QVBoxLayout(av_tab)
        h_grp = QGroupBox("Add Custom Antivirus Hash & Push to Fleet (Merkle-Lane + LanRelay™)")
        h_form = QFormLayout(h_grp)
        self.av_sha_edit = QLineEdit()
        self.av_sha_edit.setPlaceholderText("64-hex SHA-256 digest (or pick a file below)")
        h_form.addRow("SHA-256:", self.av_sha_edit)
        self.av_md5_edit = QLineEdit()
        self.av_md5_edit.setPlaceholderText("Optional 32-hex MD5 digest")
        h_form.addRow("MD5:", self.av_md5_edit)
        self.av_fam_edit = QLineEdit("Fleet.CustomMalware")
        h_form.addRow("Family:", self.av_fam_edit)
        self.av_cat_edit = QLineEdit("Malware")
        h_form.addRow("Category:", self.av_cat_edit)
        self.av_sev_combo = QComboBox()
        self.av_sev_combo.addItems(["critical", "high", "medium", "low"])
        h_form.addRow("Severity:", self.av_sev_combo)
        h_btns = QHBoxLayout()
        b_pick = QPushButton("📁 Compute Hash from File...")
        b_pick.clicked.connect(self._srv_hash_from_file)
        b_push_h = QPushButton("🚀 Save & Publish Hash to Fleet")
        b_push_h.clicked.connect(self._srv_add_custom_hash)
        h_btns.addWidget(b_pick)
        h_btns.addWidget(b_push_h)
        h_btns.addStretch()
        h_form.addRow(h_btns)
        av_lay.addWidget(h_grp)

        sync_btns = QHBoxLayout()
        for label, fn in (
            ("Sync Hashes DB", lambda: self._srv_publish_domain("hashes")),
            ("Sync Domains DB", lambda: self._srv_publish_domain("domains")),
            ("Sync YARA Rules", lambda: self._srv_publish_domain("yara")),
            ("Sync Exclusions", lambda: self._srv_publish_domain("exclusions")),
            ("Upload .yar Rule File...", self._srv_upload_yara),
        ):
            btn = QPushButton(label)
            btn.clicked.connect(fn)
            sync_btns.addWidget(btn)
        sync_btns.addStretch()
        av_lay.addLayout(sync_btns)

        self.av_merkle_view = QTextEdit()
        self.av_merkle_view.setReadOnly(True)
        av_lay.addWidget(self.av_merkle_view, stretch=1)
        self.srv_tabs.addTab(av_tab, "AV & Signatures")

        # Tab 4: Edits, Firewall & Policies (CanaryGate™ + Deadman Rollback™)
        ed_tab = QWidget()
        ed_lay = QVBoxLayout(ed_tab)

        tgt_bar = QHBoxLayout()
        tgt_bar.addWidget(QLabel("Target:"))
        self.edit_target_combo = QComboBox()
        tgt_bar.addWidget(self.edit_target_combo, stretch=1)
        self.chk_canary = QCheckBox("CanaryGate™ (1st node canary)")
        tgt_bar.addWidget(self.chk_canary)
        tgt_bar.addWidget(QLabel("Deadman Timeout:"))
        self.deadman_spin = QSpinBox()
        self.deadman_spin.setRange(10, 300)
        self.deadman_spin.setValue(45)
        self.deadman_spin.setSuffix(" s")
        tgt_bar.addWidget(self.deadman_spin)
        ed_lay.addLayout(tgt_bar)

        cfg_grp = QGroupBox("Remote Config Edit (Allowlisted Keys — Secrets Redacted)")
        cfg_f = QFormLayout(cfg_grp)
        self.cfg_key_combo = QComboBox()
        try:
            from backend.fleet.protocol import EDITABLE_SETTINGS_TYPES
            self.cfg_key_combo.addItems(sorted(EDITABLE_SETTINGS_TYPES.keys()))
        except Exception:
            pass
        cfg_f.addRow("Setting Key:", self.cfg_key_combo)
        self.cfg_val_edit = QLineEdit()
        self.cfg_val_edit.setPlaceholderText("JSON value (e.g. true, false, 12, \"strict\")")
        cfg_f.addRow("New Value:", self.cfg_val_edit)
        b_cfg_push = QPushButton("✏️ Push Config Edit")
        b_cfg_push.clicked.connect(self._srv_push_config_edit)
        cfg_f.addRow(b_cfg_push)
        ed_lay.addWidget(cfg_grp)

        fw_grp = QGroupBox("Firewall & Antivirus Actions (Deadman Rollback™ Protected)")
        fw_l = QHBoxLayout(fw_grp)
        self.prof_combo = QComboBox()
        self.prof_combo.addItems(["Home", "Public", "Corporate", "Gaming", "Maximum Security"])
        fw_l.addWidget(self.prof_combo)
        b_prof = QPushButton("Switch Profile")
        b_prof.clicked.connect(lambda: self._srv_dispatch_to_selected("SWITCH_PROFILE", {"profile_name": self.prof_combo.currentText()}))
        fw_l.addWidget(b_prof)
        self.fw_ip_edit = QLineEdit()
        self.fw_ip_edit.setPlaceholderText("IP to block/unblock")
        fw_l.addWidget(self.fw_ip_edit)
        b_bip = QPushButton("Block IP")
        b_bip.clicked.connect(lambda: self._srv_dispatch_to_selected("BLOCK_IP", {"ip": self.fw_ip_edit.text().strip()}))
        fw_l.addWidget(b_bip)
        b_scan = QPushButton("Reload YARA")
        b_scan.clicked.connect(lambda: self._srv_dispatch_to_selected("AV_RELOAD_YARA", {}))
        fw_l.addWidget(b_scan)
        b_pan = QPushButton("⛔ Panic ON")
        b_pan.setProperty("class", "destructive-action")
        b_pan.clicked.connect(lambda: self._srv_dispatch_to_selected("SET_PANIC", {"enable": True}))
        fw_l.addWidget(b_pan)
        b_unp = QPushButton("🟢 Panic OFF")
        b_unp.clicked.connect(lambda: self._srv_dispatch_to_selected("SET_PANIC", {"enable": False}))
        fw_l.addWidget(b_unp)
        ed_lay.addWidget(fw_grp)

        self.jobs_table = QTableWidget(0, 6)
        self.jobs_table.setHorizontalHeaderLabels(["Job ID", "Type", "Status", "Targets", "Summary", "Created"])
        self.jobs_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        ed_lay.addWidget(self.jobs_table, stretch=1)
        self.srv_tabs.addTab(ed_tab, "Edits & Policies")

        # Tab 5: HerdPulse™
        hp_tab = QWidget()
        hp_lay = QVBoxLayout(hp_tab)
        hp_top = QHBoxLayout()
        hp_top.addWidget(QLabel("Cross-LAN Threat Candidates Reported by Clients:"))
        hp_top.addStretch()
        self.hp_auto_chk = QCheckBox("Auto-Inoculate on >=2 Sightings or Confirmed Threat")
        self.hp_auto_chk.toggled.connect(self._srv_toggle_herdpulse_auto)
        hp_top.addWidget(self.hp_auto_chk)
        hp_lay.addLayout(hp_top)
        self.hp_table = QTableWidget(0, 7)
        self.hp_table.setHorizontalHeaderLabels(["Type", "Value", "Family/Reason", "Severity", "Sightings", "Status", "IOC ID"])
        self.hp_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        hp_lay.addWidget(self.hp_table, stretch=1)
        hp_btns = QHBoxLayout()
        b_inoc = QPushButton("💉 Inoculate Fleet")
        b_inoc.clicked.connect(self._srv_inoculate_selected)
        b_dis = QPushButton("Dismiss")
        b_dis.clicked.connect(self._srv_dismiss_ioc)
        hp_btns.addWidget(b_inoc)
        hp_btns.addWidget(b_dis)
        hp_btns.addStretch()
        hp_lay.addLayout(hp_btns)
        self.srv_tabs.addTab(hp_tab, "HerdPulse™")

        # Tab 6: Fleet Logs (LedgerLog™)
        lg_tab = QWidget()
        lg_lay = QVBoxLayout(lg_tab)
        lf = QHBoxLayout()
        self.lg_node_combo = QComboBox()
        self.lg_node_combo.addItem("All Nodes", "all")
        self.lg_node_combo.currentIndexChanged.connect(self._refresh_srv_logs)
        lf.addWidget(self.lg_node_combo)
        self.lg_sev_combo = QComboBox()
        self.lg_sev_combo.addItems(["all", "critical", "warning", "info"])
        self.lg_sev_combo.currentIndexChanged.connect(self._refresh_srv_logs)
        lf.addWidget(self.lg_sev_combo)
        self.lg_search = QLineEdit()
        self.lg_search.setPlaceholderText("Filter fleet events...")
        bind_debounced_search(self.lg_search, self._refresh_srv_logs)
        lf.addWidget(self.lg_search, stretch=1)
        b_exp = QPushButton("💾 Export CSV")
        b_exp.clicked.connect(self._srv_export_logs)
        lf.addWidget(b_exp)
        lg_lay.addLayout(lf)
        self.srv_logs_table = QTableWidget(0, 6)
        self.srv_logs_table.setHorizontalHeaderLabels(["Timestamp", "Node", "Seq", "Severity", "Event", "Message"])
        self.srv_logs_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        self.srv_logs_table.horizontalHeader().setStretchLastSection(True)
        lg_lay.addWidget(self.srv_logs_table, stretch=1)
        self.srv_tabs.addTab(lg_tab, "Fleet Logs")
        return w

    # ── Client Agent View ─────────────────────────────────────────────

    def _build_client_view(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setSpacing(12)

        st_card = QFrame()
        st_card.setProperty("class", "stat-card")
        sl = QVBoxLayout(st_card)
        self.cli_status_lbl = QLabel("Client status loading...")
        self.cli_status_lbl.setWordWrap(True)
        sl.addWidget(self.cli_status_lbl)
        sb = QHBoxLayout()
        b_sync = QPushButton("🔄 Sync Now")
        b_sync.clicked.connect(self._cli_sync_now)
        b_unp = QPushButton("Unpair Client")
        b_unp.setProperty("class", "destructive-action")
        b_unp.clicked.connect(self._cli_unpair)
        b_std = QPushButton("↺ Switch to Standalone")
        b_std.clicked.connect(lambda: self._switch_role("standalone"))
        sb.addWidget(b_sync)
        sb.addWidget(b_unp)
        sb.addStretch()
        sb.addWidget(b_std)
        sl.addLayout(sb)
        lay.addWidget(st_card)

        pair_grp = QGroupBox("WhisperPair™ — Discover & Pair with a LAN Server Hub")
        pf = QFormLayout(pair_grp)
        disc_row = QHBoxLayout()
        self.cli_disc_combo = QComboBox()
        self.cli_disc_combo.currentIndexChanged.connect(self._on_disc_server_selected)
        disc_row.addWidget(self.cli_disc_combo, stretch=1)
        b_scan = QPushButton("📡 Scan LAN Beacons")
        b_scan.clicked.connect(self._cli_scan_lan)
        disc_row.addWidget(b_scan)
        pf.addRow("Discovered:", disc_row)
        self.cli_host_edit = QLineEdit()
        self.cli_host_edit.setPlaceholderText("e.g. 192.168.1.10")
        pf.addRow("Server IP/Host:", self.cli_host_edit)
        self.cli_port_spin = QSpinBox()
        self.cli_port_spin.setRange(1, 65535)
        self.cli_port_spin.setValue(49400)
        pf.addRow("Server Port:", self.cli_port_spin)
        self.cli_token_edit = QLineEdit()
        self.cli_token_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.cli_token_edit.setPlaceholderText("Paste WhisperPair™ token from Server Hub")
        pf.addRow("Enroll Token:", self.cli_token_edit)
        self.cli_sas_lbl = QLabel("")
        self.cli_sas_lbl.setStyleSheet("font-size: 16px; font-weight: bold; color: #f59e0b;")
        pf.addRow("SAS Code:", self.cli_sas_lbl)
        b_pair = QPushButton("🔗 Pair with Server Hub")
        b_pair.clicked.connect(self._cli_pair_now)
        pf.addRow(b_pair)
        lay.addWidget(pair_grp)
        lay.addStretch()
        return w

    # ── Refresh & Actions ─────────────────────────────────────────────

    def refresh(self):
        if not HAS_PYQT6:
            return
        role = self._role()
        self.lbl_role_badge.setText(role.upper())
        from backend.fleet.crypto import HAS_CRYPTOGRAPHY
        if not HAS_CRYPTOGRAPHY and role != "standalone":
            self.warn_banner.setText(
                "Note: 'cryptography>=42.0.0' is not installed yet. AlchemyMesh™ is using HMAC-SHA256 "
                "authentication (loopback-restricted when no TLS certificate exists). Run "
                "'pip install cryptography>=42.0.0' for full LAN X.509 mTLS + Ed25519 manifest signing."
            )
            self.warn_banner.setVisible(True)
        else:
            self.warn_banner.setVisible(False)

        if role == "server":
            self.mode_stack.setCurrentWidget(self.server_view)
            self._refresh_server()
        elif role == "client":
            self.mode_stack.setCurrentWidget(self.client_view)
            self._refresh_client()
        else:
            self.mode_stack.setCurrentWidget(self.standalone_view)

    def _refresh_server(self):
        fm = self._fm()
        if fm is None or not hasattr(fm, "get_fleet_overview"):
            return
        ov = fm.get_fleet_overview()
        self.kpi_labels["online"].setText(str(ov["online_count"]))
        self.kpi_labels["drifted"].setText(str(ov["drifted_count"]))
        self.kpi_labels["offline"].setText(str(ov["offline_count"]))
        self.kpi_labels["pending"].setText(str(ov["pending_enrollments"]))
        self.kpi_labels["herdpulse"].setText(str(ov["herdpulse_candidates"]))
        self.kpi_labels["tamper"].setText(str(ov["log_tamper_alerts"]))
        self.kpi_labels["hashes"].setText(f"{ov['server_hashes']:,}")
        self.kpi_labels["domains"].setText(f"{ov['server_domains']:,}")
        info_txt = (
            f"Server ID: {ov['server_id']}   |   Listening: Port {ov['port']}   |   Running: {ov['running']}\n"
            f"Crypto Mode: {ov['crypto_mode']} (TLS={ov['tls_enabled']})\n"
            f"CA Fingerprint: {ov['ca_fingerprint']}\n"
            f"YARA Rule Files: {ov['server_yara']}"
        )
        if getattr(self, "_last_srv_info_txt", None) != info_txt:
            self._last_srv_info_txt = info_txt
            self.srv_info_text.setPlainText(info_txt)
        merkle_txt = json.dumps(ov.get("merkle_roots") or {}, indent=2)
        if getattr(self, "_last_merkle_txt", None) != merkle_txt:
            self._last_merkle_txt = merkle_txt
            self.av_merkle_view.setPlainText(merkle_txt)
        self.hp_auto_chk.blockSignals(True)
        self.hp_auto_chk.setChecked(bool(fm.herdpulse.auto_inoculate))
        self.hp_auto_chk.blockSignals(False)

        # Pending enrollments (dirty-checked + updates disabled)
        pend = fm.db.list_pending_enrollments()
        pend_sig = tuple(tuple(str(p.get(k, "")) for k in ("node_name", "ip_address", "sas_code", "default_group", "req_id")) for p in pend)
        if getattr(self, "_last_pend_sig", None) != pend_sig:
            self._last_pend_sig = pend_sig
            self.pending_table.setUpdatesEnabled(False)
            try:
                self.pending_table.setRowCount(len(pend))
                for r, p in enumerate(pend):
                    for c, k in enumerate(("node_name", "ip_address", "sas_code", "default_group", "req_id")):
                        self.pending_table.setItem(r, c, QTableWidgetItem(str(p.get(k, ""))))
            finally:
                self.pending_table.setUpdatesEnabled(True)

        # Nodes (dirty-checked + keep dropdowns intact when node IDs/names unchanged)
        nodes = fm.db.list_nodes()
        nodes_sig = tuple(
            (n["display_name"], n["effective_status"], n["ip_address"], n["group_name"], n["active_profile"], n["hash_count"], n["domain_count"], bool(n["log_tamper_flag"]), n["node_id"])
            for n in nodes
        )
        if getattr(self, "_last_nodes_sig", None) != nodes_sig:
            self._last_nodes_sig = nodes_sig
            self.nodes_table.setUpdatesEnabled(False)
            try:
                self.nodes_table.setRowCount(len(nodes))
                for r, n in enumerate(nodes):
                    vals = [
                        n["display_name"], n["effective_status"], n["ip_address"],
                        n["group_name"], n["active_profile"], str(n["hash_count"]),
                        str(n["domain_count"]), "TAMPER!" if n["log_tamper_flag"] else "OK", n["node_id"],
                    ]
                    for c, v in enumerate(vals):
                        self.nodes_table.setItem(r, c, QTableWidgetItem(v))
            finally:
                self.nodes_table.setUpdatesEnabled(True)

            combo_sig = tuple((n["node_id"], n["display_name"], n["ip_address"]) for n in nodes)
            if getattr(self, "_last_node_combo_sig", None) != combo_sig:
                self._last_node_combo_sig = combo_sig
                prev_tgt = self.edit_target_combo.currentData()
                self.edit_target_combo.blockSignals(True)
                self.edit_target_combo.clear()
                self.edit_target_combo.addItem("All Online Clients", "__all__")
                prev_lg = self.lg_node_combo.currentData()
                self.lg_node_combo.blockSignals(True)
                self.lg_node_combo.clear()
                self.lg_node_combo.addItem("All Nodes", "all")
                for n in nodes:
                    self.edit_target_combo.addItem(f"{n['display_name']} ({n['ip_address']})", n["node_id"])
                    self.lg_node_combo.addItem(n["display_name"], n["node_id"])
                idx = self.edit_target_combo.findData(prev_tgt)
                if idx >= 0:
                    self.edit_target_combo.setCurrentIndex(idx)
                self.edit_target_combo.blockSignals(False)
                idx_l = self.lg_node_combo.findData(prev_lg)
                if idx_l >= 0:
                    self.lg_node_combo.setCurrentIndex(idx_l)
                self.lg_node_combo.blockSignals(False)

        # Jobs
        jobs = fm.db.list_jobs(limit=50)
        jobs_sig = tuple((j["job_id"], j["job_type"], j["status"], sum(1 for t in j["targets"] if t["status"] == "ok"), len(j["targets"]), j.get("summary", ""), j.get("created_at", "")) for j in jobs)
        if getattr(self, "_last_jobs_sig", None) != jobs_sig:
            self._last_jobs_sig = jobs_sig
            self.jobs_table.setUpdatesEnabled(False)
            try:
                self.jobs_table.setRowCount(len(jobs))
                for r, j in enumerate(jobs):
                    t_sum = f"{sum(1 for t in j['targets'] if t['status'] == 'ok')}/{len(j['targets'])}"
                    for c, v in enumerate((j["job_id"], j["job_type"], j["status"], t_sum, j.get("summary", ""), j.get("created_at", ""))):
                        self.jobs_table.setItem(r, c, QTableWidgetItem(str(v)))
            finally:
                self.jobs_table.setUpdatesEnabled(True)

        # HerdPulse
        iocs = fm.db.list_herdpulse_iocs()
        hp_sig = tuple((ioc["ioc_id"], ioc["sighting_count"], ioc["status"], ioc["severity"]) for ioc in iocs)
        if getattr(self, "_last_hp_sig", None) != hp_sig:
            self._last_hp_sig = hp_sig
            self.hp_table.setUpdatesEnabled(False)
            try:
                self.hp_table.setRowCount(len(iocs))
                for r, ioc in enumerate(iocs):
                    for c, v in enumerate((ioc["ioc_type"], ioc["ioc_value"], ioc["family_or_reason"], ioc["severity"], str(ioc["sighting_count"]), ioc["status"], ioc["ioc_id"])):
                        self.hp_table.setItem(r, c, QTableWidgetItem(str(v)))
            finally:
                self.hp_table.setUpdatesEnabled(True)

        self._refresh_srv_logs()

    def _refresh_srv_logs(self):
        fm = self._fm()
        if fm is None or not hasattr(fm, "db"):
            return
        rows = fm.db.query_logs(
            node_id=str(self.lg_node_combo.currentData() or "all"),
            severity=self.lg_sev_combo.currentText(),
            search=self.lg_search.text().strip(),
            limit=300,
        )
        first_k = (rows[0].get("timestamp"), rows[0].get("seq"), rows[0].get("message")) if rows else None
        last_k = (rows[-1].get("timestamp"), rows[-1].get("seq"), rows[-1].get("message")) if rows else None
        lg_sig = (len(rows), first_k, last_k, self.lg_node_combo.currentData(), self.lg_sev_combo.currentText(), self.lg_search.text().strip())
        if getattr(self, "_last_srv_logs_sig", None) == lg_sig:
            return
        self._last_srv_logs_sig = lg_sig
        self.srv_logs_table.setUpdatesEnabled(False)
        try:
            self.srv_logs_table.setRowCount(len(rows))
            for r, e in enumerate(rows):
                vals = (e.get("timestamp", ""), e.get("node_name", ""), str(e.get("seq", 0)), e.get("severity", "").upper(), e.get("event_type", ""), e.get("message", ""))
                for c, v in enumerate(vals):
                    self.srv_logs_table.setItem(r, c, QTableWidgetItem(str(v)))
        finally:
            self.srv_logs_table.setUpdatesEnabled(True)

    def _refresh_client(self):
        fm = self._fm()
        if fm is None or not hasattr(fm, "get_status"):
            return
        st = fm.get_status()
        self.cli_status_lbl.setText(
            f"Enrolled: {st['enrolled']}   |   Connected: {st['connected']}   |   Node ID: {st['node_id'] or '(unpaired)'}\n"
            f"Server: {st['server_host']}:{st['server_port']}   |   Crypto: {st['crypto_mode'] or 'pending'}\n"
            f"AV Parity — Hashes: {st['hash_count']:,}  |  Domains: {st['domain_count']:,}  |  YARA Files: {st['yara_count']}\n"
            f"LanRelay™ Active: {st['relay_active']} (Served {st['relay_chunks_served']} chunks)  |  Managed Lock: {st['managed_lock']}\n"
            f"Abuse.ch Fallback Mode: {'Direct Internet Allowed' if st['internet_fallback_active'] else 'Server Proxy (Quota Preserved)'}"
            + (f"\nLast Error: {st['last_error']}" if st.get("last_error") else "")
        )
        if st.get("last_sas"):
            self.cli_sas_lbl.setText(st["last_sas"])

    # ── Role Switching ────────────────────────────────────────────────

    def _switch_role(self, new_role: str):
        if hasattr(self.main_win, "authorize_admin_change"):
            if not self.main_win.authorize_admin_change(f"switch AlchemyMesh role to {new_role}"):
                return
        from backend.fleet.config import (
            FleetPolicy, ROLE_CLIENT, ROLE_SERVER,
            provision_fleet_firewall_rules, save_fleet_policy,
        )
        from backend.paths import ensure_seeded_data

        # Stop previous runtime manager cleanly
        old_fm = self._fm()
        if old_fm is not None and hasattr(old_fm, "stop"):
            try:
                old_fm.stop()
            except Exception:
                pass

        prev_hp = bool(getattr(getattr(old_fm, "policy", None), "fleet_herdpulse_auto_inoculate", False))
        pol = FleetPolicy(
            fleet_role=new_role,
            fleet_port=int(self.setup_port_spin.value()) if hasattr(self, "setup_port_spin") else 49400,
            fleet_node_name=self.setup_node_name.text().strip() if hasattr(self, "setup_node_name") else "",
            fleet_discovery_enabled=bool(self.setup_discovery_chk.isChecked()) if hasattr(self, "setup_discovery_chk") else True,
            fleet_lan_relay_enabled=bool(self.setup_relay_chk.isChecked()) if hasattr(self, "setup_relay_chk") else True,
            fleet_managed_lock=bool(self.setup_lock_chk.isChecked()) if hasattr(self, "setup_lock_chk") else False,
            fleet_herdpulse_auto_inoculate=prev_hp,
        )
        save_fleet_policy(pol)
        provision_fleet_firewall_rules(pol)
        data_dir = ensure_seeded_data()

        new_fm = None
        if new_role == ROLE_SERVER:
            from backend.fleet.server import FleetServerHub
            new_fm = FleetServerHub(
                data_dir, pol,
                av_engine=self.main_win.av_engine,
                fw_logger=self.main_win.fw_logger,
                profiles=self.main_win.profiles,
            )
            new_fm.start()
        elif new_role == ROLE_CLIENT:
            from backend.fleet.client import FleetClientAgent
            new_fm = FleetClientAgent(
                data_dir, pol,
                fw_core=self.main_win.fw_core,
                av_engine=self.main_win.av_engine,
                av_updater=self.main_win.av_updater,
                profiles=self.main_win.profiles,
                fw_logger=self.main_win.fw_logger,
            )
            new_fm.start()
        self.main_win.fleet_manager = new_fm
        self.refresh()

    # ── Server Action Slots ───────────────────────────────────────────

    def _srv_generate_token(self):
        fm = self._fm()
        if not fm:
            return
        res = fm.create_enroll_token(
            ttl_sec=int(self.tok_ttl_spin.value()) * 60,
            max_uses=int(self.tok_uses_spin.value()),
            auto_approve=bool(self.tok_auto_chk.isChecked()),
            default_group=self.tok_group_edit.text().strip() or "Default",
        )
        self.tok_output.setText(f"Token: {res['token']}  |  Port: {res['port']}  |  CA: {res['ca_fingerprint'][:16]}")

    def _srv_decide_pending(self, approve: bool):
        fm = self._fm()
        row = self.pending_table.currentRow()
        if not fm or row < 0:
            return
        item = self.pending_table.item(row, 4)
        if item is None:
            return
        req_id = item.text()
        if approve:
            ok, info = fm.approve_enrollment(req_id)
            if not ok:
                QMessageBox.warning(self, "Approval Failed", str(info))
        else:
            fm.reject_enrollment(req_id)
        self.refresh()

    def _srv_selected_node_ids(self) -> List[str]:
        fm = self._fm()
        if not fm:
            return []
        sel = self.edit_target_combo.currentData()
        if sel == "__all__":
            return [n["node_id"] for n in fm.db.list_nodes() if n["effective_status"] in ("online", "drifted")]
        return [str(sel)] if sel else []

    def _srv_quick_node_cmd(self, cmd_type: str, payload: Dict[str, Any]):
        fm = self._fm()
        row = self.nodes_table.currentRow()
        if not fm or row < 0:
            return
        item = self.nodes_table.item(row, 8)
        if item is None:
            return
        nid = item.text()
        fm.dispatch_remote_command(cmd_type, payload, [nid])
        self.refresh()

    def _srv_revoke_selected_node(self):
        fm = self._fm()
        row = self.nodes_table.currentRow()
        if not fm or row < 0:
            return
        item = self.nodes_table.item(row, 8)
        if item is None:
            return
        nid = item.text()
        if QMessageBox.question(self, "Revoke Node", f"Revoke client '{nid}' certificate and block access?") == QMessageBox.StandardButton.Yes:
            fm.db.revoke_node(nid)
            self.refresh()

    def _srv_publish_all_av(self):
        fm = self._fm()
        if fm:
            fm.publish_all_av_artifacts()
            self.refresh()

    def _srv_publish_domain(self, domain: str):
        fm = self._fm()
        if not fm:
            return
        fn = getattr(fm, f"publish_{domain}_artifact", None)
        if callable(fn):
            fn()
            QMessageBox.information(self, "Published", f"Published '{domain}' Merkle bundle to AlchemyMesh™.")
            self.refresh()

    def _srv_eval_canary(self):
        fm = self._fm()
        if fm:
            actions = fm.evaluate_canary_jobs()
            QMessageBox.information(self, "CanaryGate™", f"Evaluated canary rollouts: {len(actions)} state change(s).")
            self.refresh()

    def _srv_hash_from_file(self):
        fp, _ = QFileDialog.getOpenFileName(self, "Select File to Hash Locally")
        if not fp:
            return
        s256, md5 = hashlib.sha256(), hashlib.md5()
        with open(fp, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                s256.update(chunk)
                md5.update(chunk)
        self.av_sha_edit.setText(s256.hexdigest())
        self.av_md5_edit.setText(md5.hexdigest())

    def _srv_add_custom_hash(self):
        fm = self._fm()
        if not fm:
            return
        ok, msg = fm.add_custom_hash_and_publish(
            sha256=self.av_sha_edit.text(),
            md5=self.av_md5_edit.text(),
            family=self.av_fam_edit.text(),
            category=self.av_cat_edit.text(),
            severity=self.av_sev_combo.currentText(),
        )
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Custom Hash", msg)
        self.refresh()

    def _srv_upload_yara(self):
        fm = self._fm()
        if not fm:
            return
        fp, _ = QFileDialog.getOpenFileName(self, "Select YARA Rule", "", "YARA Rules (*.yar *.yara)")
        if not fp:
            return
        p = Path(fp)
        ok, msg = fm.upload_yara_and_publish(p.name, p.read_bytes())
        (QMessageBox.information if ok else QMessageBox.warning)(self, "YARA Upload", msg)
        self.refresh()

    def _srv_push_config_edit(self):
        key = self.cfg_key_combo.currentText().strip()
        raw_val = self.cfg_val_edit.text().strip()
        try:
            parsed = json.loads(raw_val)
        except Exception:
            parsed = raw_val
        self._srv_dispatch_to_selected("CONFIG_EDIT", {"settings": {key: parsed}})

    def _srv_dispatch_to_selected(self, cmd_type: str, payload: Dict[str, Any]):
        fm = self._fm()
        if not fm:
            return
        targets = self._srv_selected_node_ids()
        if not targets:
            QMessageBox.warning(self, "No Target", "No online client nodes available for this command.")
            return
        canary = [targets[0]] if (self.chk_canary.isChecked() and len(targets) > 1) else None
        ok, res = fm.dispatch_remote_command(
            cmd_type, payload, targets,
            canary_node_ids=canary,
            deadman_sec=int(self.deadman_spin.value()),
        )
        if not ok:
            QMessageBox.warning(self, "Dispatch Failed", str(res))
        self.refresh()

    def _srv_toggle_herdpulse_auto(self, checked: bool):
        fm = self._fm()
        if fm and hasattr(fm, "herdpulse"):
            fm.herdpulse.auto_inoculate = bool(checked)
        if fm and getattr(fm, "policy", None) is not None:
            from backend.fleet.config import save_fleet_policy
            fm.policy.fleet_herdpulse_auto_inoculate = bool(checked)
            save_fleet_policy(fm.policy)

    def _srv_inoculate_selected(self):
        fm = self._fm()
        row = self.hp_table.currentRow()
        if not fm or row < 0:
            return
        item = self.hp_table.item(row, 6)
        if item is None:
            return
        ioc_id = item.text()
        ok, msg = fm.herdpulse.inoculate_now(ioc_id)
        (QMessageBox.information if ok else QMessageBox.warning)(self, "HerdPulse™", msg)
        self.refresh()

    def _srv_dismiss_ioc(self):
        fm = self._fm()
        row = self.hp_table.currentRow()
        if not fm or row < 0:
            return
        item = self.hp_table.item(row, 6)
        if item is None:
            return
        fm.db.set_herdpulse_status(item.text(), "dismissed")
        self.refresh()

    def _srv_export_logs(self):
        fm = self._fm()
        if not fm:
            return
        fp, _ = QFileDialog.getSaveFileName(self, "Export Fleet Logs", "alchemymesh_fleet_logs.csv", "CSV (*.csv)")
        if fp:
            ok = fm.db.export_logs_csv(
                Path(fp),
                node_id=str(self.lg_node_combo.currentData() or "all"),
                severity=self.lg_sev_combo.currentText(),
                search=self.lg_search.text().strip(),
            )
            if ok:
                QMessageBox.information(self, "Export Fleet Logs", f"Exported fleet logs to:\n{fp}")
            else:
                QMessageBox.warning(self, "Export Failed", f"Could not write fleet log CSV to:\n{fp}")

    # ── Client Action Slots ───────────────────────────────────────────

    def _cli_scan_lan(self):
        def _bg():
            from backend.fleet.discovery import scan_for_servers
            found = scan_for_servers(timeout_sec=2.0)
            self._async_done.emit("scan", found)
        threading.Thread(target=_bg, daemon=True).start()

    def _cli_pair_now(self):
        fm = self._fm()
        host = self.cli_host_edit.text().strip()
        port = int(self.cli_port_spin.value())
        tok = self.cli_token_edit.text().strip()
        if not fm or not host or not tok:
            QMessageBox.warning(self, "Pairing", "Enter Server IP/Host and Enrollment Token.")
            return
        def _bg():
            ok, info = fm.pair_with_server(
                host, port, tok,
                on_sas=lambda sas: self._async_done.emit("sas", sas),
            )
            self._async_done.emit("pair", (ok, info))
        threading.Thread(target=_bg, daemon=True).start()

    def _cli_sync_now(self):
        fm = self._fm()
        if not fm:
            return
        def _bg():
            res = fm.sync_once()
            self._async_done.emit("sync", res)
        threading.Thread(target=_bg, daemon=True).start()

    def _cli_unpair(self):
        fm = self._fm()
        if fm and QMessageBox.question(self, "Unpair", "Disconnect and delete this client's cluster identity?") == QMessageBox.StandardButton.Yes:
            fm.unpair()
            self.refresh()

    def _on_disc_server_selected(self, idx: int):
        data = self.cli_disc_combo.itemData(idx) if idx >= 0 else None
        if isinstance(data, dict) and data.get("ip"):
            self.cli_host_edit.setText(str(data["ip"]))
            self.cli_port_spin.setValue(int(data.get("port") or 49400))

    def _on_async_done(self, kind: str, payload: object):
        if kind == "scan":
            self.cli_disc_combo.clear()
            servers = payload if isinstance(payload, list) else []
            if not servers:
                self.cli_disc_combo.addItem("No WhisperPair™ servers detected on LAN")
                return
            for s in servers:
                self.cli_disc_combo.addItem(f"{s['server_name']} ({s['ip']}:{s['port']}) [{s['ca_fp_prefix']}]", s)
            first = servers[0]
            self.cli_host_edit.setText(str(first["ip"]))
            self.cli_port_spin.setValue(int(first["port"]))
        elif kind == "sas":
            self.cli_sas_lbl.setText(str(payload))
        elif kind == "pair":
            ok, info = payload  # type: ignore
            if ok:
                self.cli_token_edit.clear()
                QMessageBox.information(self, "Paired!", f"Connected to Server Hub!\nNode ID: {info.get('node_id')}\nSAS: {info.get('sas_code')}")
            else:
                QMessageBox.warning(self, "Pairing Failed", str(info))
            self.refresh()
        elif kind == "sync":
            self.refresh()
