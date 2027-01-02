"""ProfilesPage module for Crazy Alchemy GUI."""

from ui.pages.common import *
from backend.profiles_win import BUILTIN_FACTORY_PROFILES

# ── 6. Security Profiles Page ────────────────────────────────────────

class ProfilesPage(QScrollArea if HAS_PYQT6 else object):
    bastion_toggled = pyqtSignal(bool) if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.profiles = main_win.profiles
        self._bastion_busy = False
        self._init_ui()
        if HAS_PYQT6 and self.bastion_toggled is not None:
            self.bastion_toggled.connect(self._on_bastion_toggled)

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(24, 20, 24, 30)
        layout.setSpacing(16)

        # Header toolbar card
        h_card = QFrame()
        h_card.setProperty("class", "stat-card")
        h_lay = QVBoxLayout(h_card)
        h_lay.setSpacing(12)

        top_row = QHBoxLayout()
        header_title_lay = QVBoxLayout()
        title_lbl = QLabel("Enterprise Security Profiles")
        title_lbl.setStyleSheet("font-size: 17px; font-weight: bold;")
        subtitle_lbl = QLabel(
            "Dynamic network postures with instant kernel-level Windows 11 Firewall, port whitelisting, "
            "and Exploit Shield synchronization."
        )
        subtitle_lbl.setProperty("class", "subtitle-text")
        header_title_lay.addWidget(title_lbl)
        header_title_lay.addWidget(subtitle_lbl)
        top_row.addLayout(header_title_lay, stretch=1)

        btn_new = QPushButton("➕ Create Custom Profile")
        btn_new.setProperty("class", "suggested-action")
        btn_new.clicked.connect(self._dialog_create_profile)
        top_row.addWidget(btn_new)

        btn_import = QPushButton("📥 Import Profile")
        btn_import.clicked.connect(self._import_profile)
        top_row.addWidget(btn_import)

        btn_backup = QPushButton("💾 Backup Policy")
        btn_backup.clicked.connect(self._backup_policy)
        top_row.addWidget(btn_backup)

        btn_reset = QPushButton("🔄 Reset Defaults")
        btn_reset.clicked.connect(self._reset_profiles_to_default)
        top_row.addWidget(btn_reset)

        h_lay.addLayout(top_row)
        layout.addWidget(h_card)

        # ── Novel Pillar 3: AegisChameleon™ Autonomous Adaptive Profiles & Dev Leases ──
        ac_card = QFrame()
        ac_card.setProperty("class", "stat-card")
        ac_lay = QVBoxLayout(ac_card)
        ac_lay.setContentsMargins(16, 14, 16, 14)
        ac_lay.setSpacing(10)

        ac_top = QHBoxLayout()
        ac_icon = QLabel("🦎")
        ac_icon.setStyleSheet("font-size: 28px;")
        ac_top.addWidget(ac_icon)

        act_lay = QVBoxLayout()
        ac_title = QLabel("AegisChameleon™ Autonomous Adaptive Defense & Threat Pressure (EAPM)")
        ac_title.setStyleSheet("font-size: 14px; font-weight: bold; color: #3fb950;")
        self.lbl_eapm_status = QLabel("Environmental Adversary Pressure Metric: 5% • Tier 1: Baseline Guard")
        self.lbl_eapm_status.setProperty("class", "subtitle-text")
        act_lay.addWidget(ac_title)
        act_lay.addWidget(self.lbl_eapm_status)
        ac_top.addLayout(act_lay, stretch=1)

        self.btn_financial_bastion = QPushButton("🛡️ Engage Financial Bastion")
        self.btn_financial_bastion.setProperty("class", "suggested-action")
        self.btn_financial_bastion.setToolTip("Instant zero-trust hardening: isolates crypto wallets, banking sessions & locks clipboard")
        self.btn_financial_bastion.clicked.connect(self._toggle_financial_bastion)
        ac_top.addWidget(self.btn_financial_bastion)
        ac_lay.addLayout(ac_top)

        self.eapm_bar = QProgressBar()
        self.eapm_bar.setValue(5)
        self.eapm_bar.setMaximum(100)
        self.eapm_bar.setStyleSheet("QProgressBar::chunk { background-color: #2ea043; border-radius: 4px; }")
        ac_lay.addWidget(self.eapm_bar)

        # Ephemeral Dev-Port Leases Sub-Section
        dev_box = QVBoxLayout()
        dev_box.setSpacing(6)
        dev_head = QHBoxLayout()
        lbl_dev_title = QLabel("⏳ Ephemeral Dev-Port Leases (Auto-Expiring Developer Firewall Rules):")
        lbl_dev_title.setStyleSheet("font-weight: bold; font-size: 12px; color: #58a6ff;")
        dev_head.addWidget(lbl_dev_title, stretch=1)

        btn_grant_lease = QPushButton("+ Grant Dev-Port Lease...")
        btn_grant_lease.setProperty("class", "suggested-action")
        btn_grant_lease.clicked.connect(self._dialog_grant_dev_lease)
        dev_head.addWidget(btn_grant_lease)

        btn_refresh_leases = QPushButton("Refresh")
        btn_refresh_leases.clicked.connect(self._refresh_aegis_chameleon)
        dev_head.addWidget(btn_refresh_leases)
        dev_box.addLayout(dev_head)

        self.table_leases = QTableWidget(0, 6)
        self.table_leases.setHorizontalHeaderLabels([
            "Lease ID", "Port / Protocol", "Process Name", "Granted At", "Time Remaining", "Action"
        ])
        lhdr = self.table_leases.horizontalHeader()
        lhdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        lhdr.resizeSection(0, 115)
        lhdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        lhdr.resizeSection(1, 115)
        lhdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        lhdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        lhdr.resizeSection(3, 95)
        lhdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
        lhdr.resizeSection(4, 110)
        lhdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        lhdr.resizeSection(5, 95)
        lhdr.setMinimumSectionSize(80)
        self.table_leases.verticalHeader().setDefaultSectionSize(34)
        self.table_leases.setMaximumHeight(130)
        self.table_leases.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)
        dev_box.addWidget(self.table_leases)
        ac_lay.addLayout(dev_box)

        layout.addWidget(ac_card)

        # Profiles list
        self.cards_layout = QVBoxLayout()
        self.cards_layout.setSpacing(12)
        layout.addLayout(self.cards_layout)
        layout.addStretch()

        self.setWidget(container)

    def refresh(self):
        if not HAS_PYQT6:
            return

        self._refresh_aegis_chameleon()

        all_profiles = self.profiles.get_profiles()
        active = self.profiles.get_active_profile()
        try:
            profiles_sig = (active, json.dumps(all_profiles, sort_keys=True, default=str))
        except Exception:
            profiles_sig = None

        # Avoid tearing down and recreating every profile card on 4s background timer ticks
        if profiles_sig is not None and getattr(self, "_last_profiles_sig", None) == profiles_sig:
            return
        self._last_profiles_sig = profiles_sig

        while self.cards_layout.count():
            item = self.cards_layout.takeAt(0)
            widget = item.widget()
            if widget:
                widget.deleteLater()

        builtin_names = set(BUILTIN_FACTORY_PROFILES.keys())

        for name, data in all_profiles.items():
            card = QFrame()
            card.setProperty("class", "stat-card")
            card_lay = QVBoxLayout(card)
            card_lay.setContentsMargins(16, 14, 16, 14)
            card_lay.setSpacing(10)

            # Top Row: Title + Tier / Compliance Badges + Action Buttons
            top_bar = QHBoxLayout()
            title_text = f"🛡️ {name}"
            title_lbl = QLabel(title_text)
            title_lbl.setStyleSheet("font-size: 15px; font-weight: bold;")
            top_bar.addWidget(title_lbl)

            tier = str(data.get("tier", "standard")).upper()
            tier_badge = QLabel(f" [{tier}] ")
            tier_badge.setStyleSheet("font-size: 11px; font-weight: bold; background-color: #2b3a4a; color: #64b5f6; border-radius: 4px; padding: 2px 6px;")
            top_bar.addWidget(tier_badge)

            if "compliance" in data and data["compliance"]:
                comp_badge = QLabel(f" {data['compliance']} COMPLIANT ")
                comp_badge.setStyleSheet("font-size: 11px; font-weight: bold; background-color: #1e3a2f; color: #81c784; border-radius: 4px; padding: 2px 6px;")
                top_bar.addWidget(comp_badge)

            top_bar.addStretch(1)

            # Actions on right
            btn_activate = QPushButton("Active Posture" if active == name else "Activate")
            if active == name:
                btn_activate.setEnabled(False)
                btn_activate.setProperty("class", "suggested-action")
            else:
                btn_activate.clicked.connect(lambda _, n=name: self._activate_profile(n))
            top_bar.addWidget(btn_activate)

            btn_edit = QPushButton("⚙️ Edit / Details")
            btn_edit.clicked.connect(lambda _, n=name: self._dialog_edit_profile(n))
            top_bar.addWidget(btn_edit)

            btn_export = QPushButton("📤 Export")
            btn_export.clicked.connect(lambda _, n=name: self._export_profile(n))
            top_bar.addWidget(btn_export)

            if name not in builtin_names:
                btn_del = QPushButton("🗑️ Delete")
                btn_del.setProperty("class", "destructive-action")
                if active == name:
                    btn_del.setEnabled(False)
                    btn_del.setToolTip("Cannot delete currently active profile")
                else:
                    btn_del.clicked.connect(lambda _, n=name: self._delete_profile(n))
                top_bar.addWidget(btn_del)

            card_lay.addLayout(top_bar)

            # Description
            desc_lbl = QLabel(data.get("description", "No description provided."))
            desc_lbl.setProperty("class", "subtitle-text")
            desc_lbl.setWordWrap(True)
            card_lay.addWidget(desc_lbl)

            # Specs Bar (Posture, ICMP, Outbound)
            specs_bar = QHBoxLayout()
            specs_bar.setSpacing(14)

            inbound_txt = "🛡️ Inbound: Block All" if data.get("block_inbound", True) else "🔓 Inbound: Allow All"
            outbound_txt = "🌐 Outbound: Allow All" if data.get("allow_outbound", True) else "🔒 Outbound: Whitelist Only"
            icmp_txt = "⛔ ICMP Ping: Dropped" if data.get("icmp_block", False) else "🟢 ICMP Ping: Allowed"
            win_prof_txt = f"🪟 Windows Zone: {data.get('windows_profile', 'Private')}"

            for txt in (inbound_txt, outbound_txt, icmp_txt, win_prof_txt):
                lbl = QLabel(txt)
                lbl.setStyleSheet("font-size: 12px; color: #b0bec5; background-color: #1a2332; border-radius: 4px; padding: 3px 8px;")
                specs_bar.addWidget(lbl)
            specs_bar.addStretch(1)
            card_lay.addLayout(specs_bar)

            # Allowed Services & Ports Row
            details_lay = QVBoxLayout()
            details_lay.setSpacing(4)

            svcs = data.get("allowed_services", [])
            svcs_str = ", ".join(svcs) if svcs else "None (Strict isolation)"
            lbl_svcs = QLabel(f"<b>Permitted Services:</b> {svcs_str}")
            lbl_svcs.setStyleSheet("font-size: 12px; color: #cfd8dc;")
            lbl_svcs.setWordWrap(True)
            details_lay.addWidget(lbl_svcs)

            ports = data.get("allowed_ports", [])
            if ports:
                port_list = []
                for p in ports:
                    if isinstance(p, dict):
                        d_tag = str(p.get("direction", p.get("dir", "in"))).upper()
                        port_list.append(f"{p.get('port')}/{str(p.get('protocol', 'tcp')).upper()} ({d_tag})")
                    else:
                        port_list.append(str(p))
                ports_str = ", ".join(port_list)
            else:
                ports_str = "None (Default profile baseline)"
            lbl_ports = QLabel(f"<b>Custom Whitelisted Ports:</b> {ports_str}")
            lbl_ports.setStyleSheet("font-size: 12px; color: #cfd8dc;")
            lbl_ports.setWordWrap(True)
            details_lay.addWidget(lbl_ports)

            blocked_ports = data.get("blocked_ports", [])
            if blocked_ports:
                bport_list = []
                for bp in blocked_ports:
                    if isinstance(bp, dict):
                        d_tag = str(bp.get("direction", bp.get("dir", "in"))).upper()
                        bport_list.append(f"{bp.get('port')}/{str(bp.get('protocol', 'tcp')).upper()} ({d_tag})")
                    else:
                        bport_list.append(str(bp))
                lbl_bports = QLabel(f"<b>Blacklisted Ports:</b> {', '.join(bport_list)}")
                lbl_bports.setStyleSheet("font-size: 12px; color: #ff8a80;")
                lbl_bports.setWordWrap(True)
                details_lay.addWidget(lbl_bports)

            card_lay.addLayout(details_lay)
            self.cards_layout.addWidget(card)

    def _activate_profile(self, name: str):
        self.main_win.switch_profile(name)
        self.refresh()

    def _dialog_create_profile(self):
        if not self.main_win.authorize_admin_change("create a new security profile"):
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("Create Custom Security Profile")
        dlg.setMinimumWidth(560)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(12)

        lbl_hdr = QLabel("<b>Configure New Security Profile</b>")
        lbl_hdr.setStyleSheet("font-size: 15px;")
        lay.addWidget(lbl_hdr)

        form = QVBoxLayout()
        form.setSpacing(10)

        # Name
        form.addWidget(QLabel("Profile Name:"))
        txt_name = QLineEdit()
        txt_name.setPlaceholderText("e.g. Developer Workstation, Isolated Lab")
        form.addWidget(txt_name)

        # Description
        form.addWidget(QLabel("Description:"))
        txt_desc = QLineEdit()
        txt_desc.setPlaceholderText("Detailed description of security scope and purpose...")
        form.addWidget(txt_desc)

        # Tier & Windows Profile
        row1 = QHBoxLayout()
        v_tier = QVBoxLayout()
        v_tier.addWidget(QLabel("Security Tier:"))
        combo_tier = QComboBox()
        combo_tier.addItems(["custom", "standard", "premium"])
        v_tier.addWidget(combo_tier)
        row1.addLayout(v_tier)

        v_win = QVBoxLayout()
        v_win.addWidget(QLabel("Target Windows Profile:"))
        combo_win = QComboBox()
        combo_win.addItems(["Private", "Public", "Domain", "All"])
        v_win.addWidget(combo_win)
        row1.addLayout(v_win)
        form.addLayout(row1)

        # Inbound / Outbound / ICMP
        chk_inbound = QCheckBox("Block All Inbound Traffic (Recommended)")
        chk_inbound.setChecked(True)
        form.addWidget(chk_inbound)

        chk_outbound = QCheckBox("Allow Outbound Traffic (Uncheck for Whitelist Fortress Mode)")
        chk_outbound.setChecked(True)
        form.addWidget(chk_outbound)

        chk_icmp = QCheckBox("Drop Inbound ICMP Ping Echo Requests (Stealth Mode)")
        chk_icmp.setChecked(False)
        form.addWidget(chk_icmp)

        # Services checkboxes
        form.addWidget(QLabel("Permitted Services:"))
        services_grid = QHBoxLayout()
        chk_fps = QCheckBox("File & Printer Sharing")
        chk_mdns = QCheckBox("mDNS Discovery")
        chk_steam = QCheckBox("Steam Gaming")
        chk_core = QCheckBox("Core Networking")
        chk_core.setChecked(True)
        chk_rdp = QCheckBox("Remote Desktop (RDP)")

        col1 = QVBoxLayout()
        col1.addWidget(chk_fps)
        col1.addWidget(chk_mdns)
        services_grid.addLayout(col1)

        col2 = QVBoxLayout()
        col2.addWidget(chk_core)
        col2.addWidget(chk_steam)
        services_grid.addLayout(col2)

        col3 = QVBoxLayout()
        col3.addWidget(chk_rdp)
        services_grid.addLayout(col3)
        form.addLayout(services_grid)

        # Custom Allowed Ports
        form.addWidget(QLabel("Allowed Ports / Ranges (comma-separated, e.g. 443/tcp, 8080/tcp, 27015-27030/udp):"))
        txt_allowed_ports = QLineEdit()
        txt_allowed_ports.setPlaceholderText("e.g. 80/tcp, 443/tcp, 8080/tcp")
        form.addWidget(txt_allowed_ports)

        # Custom Blocked Ports
        form.addWidget(QLabel("Blocked Ports / Ranges (comma-separated, e.g. 21, 23, 445, 137-139):"))
        txt_blocked_ports = QLineEdit()
        txt_blocked_ports.setPlaceholderText("e.g. 21, 23, 445")
        form.addWidget(txt_blocked_ports)

        lay.addLayout(form)

        # Buttons
        btn_box = QHBoxLayout()
        btn_box.addStretch(1)
        btn_save = QPushButton("Save Profile")
        btn_save.setProperty("class", "suggested-action")
        btn_cancel = QPushButton("Cancel")
        btn_cancel.clicked.connect(dlg.reject)
        btn_box.addWidget(btn_cancel)
        btn_box.addWidget(btn_save)
        lay.addLayout(btn_box)

        def _do_save():
            name = txt_name.text().strip()
            if not name:
                QMessageBox.warning(dlg, "Missing Name", "Please enter a profile name.")
                return

            # Extract services
            checkbox_svcs = {"CoreNetworking", "FileAndPrinterSharing", "mDNS", "SteamClient", "RemoteDesktopLocal"}
            selected_svcs = []
            if chk_core.isChecked(): selected_svcs.append("CoreNetworking")
            if chk_fps.isChecked(): selected_svcs.append("FileAndPrinterSharing")
            if chk_mdns.isChecked(): selected_svcs.append("mDNS")
            if chk_steam.isChecked(): selected_svcs.append("SteamClient")
            if chk_rdp.isChecked(): selected_svcs.append("RemoteDesktopLocal")

            # Extract ports
            allowed_ports = []
            for p in txt_allowed_ports.text().split(","):
                p_clean = p.strip()
                if p_clean:
                    allowed_ports.append(p_clean)

            blocked_ports = []
            for bp in txt_blocked_ports.text().split(","):
                bp_clean = bp.strip()
                if bp_clean:
                    blocked_ports.append(bp_clean)

            p_data = {
                "description": txt_desc.text().strip() or "Custom user security profile.",
                "tier": combo_tier.currentText(),
                "windows_profile": combo_win.currentText(),
                "block_inbound": chk_inbound.isChecked(),
                "allow_outbound": chk_outbound.isChecked(),
                "icmp_block": chk_icmp.isChecked(),
                "allowed_services": selected_svcs,
                "allowed_ports": allowed_ports,
                "blocked_ports": blocked_ports,
                "logging": "standard"
            }

            success, msg = self.profiles.create_profile(name, p_data)
            if success:
                self.main_win.fw_logger.log_event("profile_created", "info", f"Created security profile: {name}")
                QMessageBox.information(dlg, "Success", f"Security profile '{name}' created successfully.")
                dlg.accept()
                self.refresh()
            else:
                QMessageBox.warning(dlg, "Error", msg)

        btn_save.clicked.connect(_do_save)
        dlg.exec()

    def _dialog_edit_profile(self, name: str):
        if not self.main_win.authorize_admin_change(f"edit security profile '{name}'"):
            return
        prof = self.profiles.get_profile(name)
        if not prof:
            QMessageBox.warning(self, "Error", f"Profile '{name}' not found.")
            return

        dlg = QDialog(self)
        dlg.setWindowTitle(f"Edit Profile: {name}")
        dlg.setMinimumWidth(560)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(12)

        lbl_hdr = QLabel(f"<b>Edit Security Profile: {name}</b>")
        lbl_hdr.setStyleSheet("font-size: 15px;")
        lay.addWidget(lbl_hdr)

        form = QVBoxLayout()
        form.setSpacing(10)

        # Description
        form.addWidget(QLabel("Description:"))
        txt_desc = QLineEdit(prof.get("description", ""))
        form.addWidget(txt_desc)

        # Inbound / Outbound / ICMP
        chk_inbound = QCheckBox("Block All Inbound Traffic")
        chk_inbound.setChecked(prof.get("block_inbound", True))
        form.addWidget(chk_inbound)

        chk_outbound = QCheckBox("Allow Outbound Traffic")
        chk_outbound.setChecked(prof.get("allow_outbound", True))
        form.addWidget(chk_outbound)

        chk_icmp = QCheckBox("Drop Inbound ICMP Ping Echo Requests (Stealth Mode)")
        chk_icmp.setChecked(prof.get("icmp_block", False))
        form.addWidget(chk_icmp)

        # Permitted Services
        form.addWidget(QLabel("Permitted Services:"))
        svcs = set(prof.get("allowed_services", []))
        services_grid = QHBoxLayout()
        chk_fps = QCheckBox("File & Printer Sharing")
        chk_fps.setChecked("FileAndPrinterSharing" in svcs)
        chk_mdns = QCheckBox("mDNS Discovery")
        chk_mdns.setChecked("mDNS" in svcs)
        chk_steam = QCheckBox("Steam Gaming")
        chk_steam.setChecked("SteamClient" in svcs)
        chk_core = QCheckBox("Core Networking")
        chk_core.setChecked("CoreNetworking" in svcs)
        chk_rdp = QCheckBox("Remote Desktop (RDP)")
        chk_rdp.setChecked("RemoteDesktopLocal" in svcs)

        col1 = QVBoxLayout()
        col1.addWidget(chk_fps)
        col1.addWidget(chk_mdns)
        services_grid.addLayout(col1)

        col2 = QVBoxLayout()
        col2.addWidget(chk_core)
        col2.addWidget(chk_steam)
        services_grid.addLayout(col2)

        col3 = QVBoxLayout()
        col3.addWidget(chk_rdp)
        services_grid.addLayout(col3)
        form.addLayout(services_grid)

        # Allowed Ports
        form.addWidget(QLabel("Allowed Ports / Ranges (e.g. 443/tcp/out, 8080/tcp/in):"))
        curr_ports = prof.get("allowed_ports", [])
        port_strs = []
        for p in curr_ports:
            if isinstance(p, dict):
                d_val = str(p.get("direction", p.get("dir", "in"))).lower()
                proto_val = str(p.get("protocol", "tcp")).lower()
                port_strs.append(f"{p.get('port')}/{proto_val}" + (f"/{d_val}" if d_val == "out" else ""))
            else:
                port_strs.append(str(p))
        txt_allowed_ports = QLineEdit(", ".join(port_strs))
        form.addWidget(txt_allowed_ports)

        # Blocked Ports
        form.addWidget(QLabel("Blocked Ports / Ranges (e.g. 21/tcp, 445/tcp/in):"))
        curr_bports = prof.get("blocked_ports", [])
        bport_strs = []
        for bp in curr_bports:
            if isinstance(bp, dict):
                d_val = str(bp.get("direction", bp.get("dir", "in"))).lower()
                proto_val = str(bp.get("protocol", "tcp")).lower()
                bport_strs.append(f"{bp.get('port')}/{proto_val}" + (f"/{d_val}" if d_val == "out" else ""))
            else:
                bport_strs.append(str(bp))
        txt_blocked_ports = QLineEdit(", ".join(bport_strs))
        form.addWidget(txt_blocked_ports)

        lay.addLayout(form)

        # Buttons
        btn_box = QHBoxLayout()
        btn_box.addStretch(1)
        btn_save = QPushButton("Save Changes")
        btn_save.setProperty("class", "suggested-action")
        btn_cancel = QPushButton("Cancel")
        btn_cancel.clicked.connect(dlg.reject)
        btn_box.addWidget(btn_cancel)
        btn_box.addWidget(btn_save)
        lay.addLayout(btn_box)

        def _do_update():
            checkbox_svcs = {"CoreNetworking", "FileAndPrinterSharing", "mDNS", "SteamClient", "RemoteDesktopLocal"}
            selected_svcs = [s for s in (prof.get("allowed_services") or []) if s not in checkbox_svcs]
            if chk_core.isChecked(): selected_svcs.append("CoreNetworking")
            if chk_fps.isChecked(): selected_svcs.append("FileAndPrinterSharing")
            if chk_mdns.isChecked(): selected_svcs.append("mDNS")
            if chk_steam.isChecked(): selected_svcs.append("SteamClient")
            if chk_rdp.isChecked(): selected_svcs.append("RemoteDesktopLocal")

            allowed_ports = [p.strip() for p in txt_allowed_ports.text().split(",") if p.strip()]
            blocked_ports = [bp.strip() for bp in txt_blocked_ports.text().split(",") if bp.strip()]

            updated_data = dict(prof)
            updated_data.update({
                "description": txt_desc.text().strip(),
                "block_inbound": chk_inbound.isChecked(),
                "allow_outbound": chk_outbound.isChecked(),
                "icmp_block": chk_icmp.isChecked(),
                "allowed_services": selected_svcs,
                "allowed_ports": allowed_ports,
                "blocked_ports": blocked_ports
            })

            success, msg = self.profiles.update_profile(name, updated_data)
            if success:
                if name == self.profiles.get_active_profile():
                    self.main_win.switch_profile(name, skip_auth=True)
                self.main_win.fw_logger.log_event("profile_updated", "info", f"Updated profile: {name}")
                QMessageBox.information(dlg, "Saved", f"Profile '{name}' updated successfully.")
                dlg.accept()
                self.refresh()
            else:
                QMessageBox.warning(dlg, "Error", msg)

        btn_save.clicked.connect(_do_update)
        dlg.exec()

    def _delete_profile(self, name: str):
        if not self.main_win.authorize_admin_change(f"delete security profile '{name}'"):
            return
        confirm = QMessageBox.question(
            self,
            "Delete Profile",
            f"Are you sure you want to permanently remove security profile '{name}'?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if confirm == QMessageBox.StandardButton.Yes:
            success, msg = self.profiles.delete_profile(name)
            if success:
                self.main_win.fw_logger.log_event("profile_deleted", "warning", f"Deleted security profile: {name}")
                QMessageBox.information(self, "Deleted", msg)
                self.refresh()
            else:
                QMessageBox.warning(self, "Cannot Delete", msg)

    def _reset_profiles_to_default(self):
        if not self.main_win.authorize_admin_change("reset all security profiles to defaults"):
            return
        confirm = QMessageBox.question(
            self,
            "Reset Profiles to Default",
            "Are you sure you want to restore all profiles back to factory defaults?\n\nAny custom profiles will be removed.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if confirm == QMessageBox.StandardButton.Yes:
            if self.profiles.reset_profiles_to_default():
                active = self.profiles.get_active_profile()
                self.main_win.switch_profile(active, skip_auth=True)
                self.main_win.fw_logger.log_event("profiles_reset", "warning", "Reset security profiles to factory defaults.")
                QMessageBox.information(self, "Reset Complete", "Security profiles restored to factory default configuration.")
                self.refresh()
            else:
                QMessageBox.warning(self, "Reset Failed", "Could not restore factory default profiles.")

    def _export_profile(self, name: str):
        import re as _re
        safe_stem = _re.sub(r"[^a-zA-Z0-9_\-]+", "_", name.lower()).strip("_") or "security"
        file_path, _ = QFileDialog.getSaveFileName(
            self,
            f"Export Profile '{name}'",
            f"{safe_stem}_profile.json",
            "JSON Profiles (*.json);;All Files (*.*)"
        )
        if file_path:
            if self.profiles.export_profile(name, file_path):
                self.main_win.fw_logger.log_event("profile_exported", "info", f"Exported profile '{name}' to {file_path}")
                QMessageBox.information(self, "Exported", f"Successfully exported profile '{name}' to:\n{file_path}")
            else:
                QMessageBox.warning(self, "Export Failed", f"Failed to export profile '{name}'.")

    def _import_profile(self):
        if not self.main_win.authorize_admin_change("import a security profile"):
            return
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Import Security Profile",
            "",
            "JSON Profiles (*.json);;All Files (*.*)"
        )
        if file_path:
            success, msg, p_name = self.profiles.import_profile(file_path, overwrite=True)
            if success:
                if p_name == self.profiles.get_active_profile():
                    self.main_win.switch_profile(p_name, skip_auth=True)
                self.main_win.fw_logger.log_event("profile_imported", "info", f"Imported security profile '{p_name}'")
                QMessageBox.information(self, "Import Successful", msg)
                self.refresh()
            else:
                QMessageBox.warning(self, "Import Failed", msg)

    def _backup_policy(self):
        backup_path = self.profiles.backup_rules()
        if backup_path:
            self.main_win.fw_logger.log_event("policy_backed_up", "info", f"Exported firewall policy: {backup_path}")
            QMessageBox.information(self, "Backup Successful", f"Firewall rules policy exported successfully:\n{backup_path}")
        else:
            QMessageBox.warning(self, "Backup Failed", "Failed to backup firewall rules. Ensure administrative rights.")

    def _toggle_financial_bastion(self):
        if not self.main_win.authorize_admin_change("toggle Financial Bastion lockdown"):
            return
        if not hasattr(self.profiles, "adaptive"):
            return
        if self._bastion_busy:
            return
        self._bastion_busy = True
        is_active = self.profiles.adaptive._financial_bastion_active

        def _worker():
            ok = False
            try:
                ok = bool(self.profiles.adaptive.set_financial_bastion(not is_active, reason="Manual User Toggle"))
            except Exception:
                ok = False
            if HAS_PYQT6 and self.bastion_toggled is not None:
                self.bastion_toggled.emit(ok)

        threading.Thread(target=_worker, daemon=True, name="vitorius-bastion-profiles").start()

    def _on_bastion_toggled(self, ok: bool):
        self._bastion_busy = False
        if not ok:
            QMessageBox.warning(
                self,
                "Financial Bastion",
                "Could not toggle Financial Bastion Mode.\n\nVerify Administrator elevation and try again."
            )
        elif hasattr(self.main_win, "_update_status_ui"):
            try:
                self.main_win._update_status_ui()
            except Exception:
                pass
        self.refresh()

    def _dialog_grant_dev_lease(self):
        if not self.main_win.authorize_admin_change("grant an ephemeral dev-port lease"):
            return
        if not HAS_PYQT6 or not hasattr(self.profiles, "adaptive"):
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("Grant Ephemeral Dev-Port Lease")
        dialog.setMinimumSize(420, 240)
        lay = QVBoxLayout(dialog)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        lbl = QLabel("Temporarily open a developer port with an automatic expiration timer.\nThe firewall rule will be permanently erased when the countdown completes.")
        lbl.setWordWrap(True)
        lay.addWidget(lbl)

        row_p = QHBoxLayout()
        row_p.addWidget(QLabel("Port Number:"))
        input_port = QSpinBox()
        input_port.setRange(1, 65535)
        input_port.setValue(3000)
        row_p.addWidget(input_port)

        row_p.addWidget(QLabel("Protocol:"))
        combo_proto = QComboBox()
        combo_proto.addItems(["TCP", "UDP"])
        row_p.addWidget(combo_proto)
        lay.addLayout(row_p)

        row_t = QHBoxLayout()
        row_t.addWidget(QLabel("Duration:"))
        combo_dur = QComboBox()
        combo_dur.addItem("30 Minutes", 1800)
        combo_dur.addItem("1 Hour", 3600)
        combo_dur.addItem("2 Hours (Standard Dev)", 7200)
        combo_dur.addItem("4 Hours", 14400)
        combo_dur.addItem("8 Hours", 28800)
        combo_dur.setCurrentIndex(2)
        row_t.addWidget(combo_dur)
        lay.addLayout(row_t)

        row_proc = QHBoxLayout()
        row_proc.addWidget(QLabel("Process / Tool:"))
        input_proc = QLineEdit("node.exe / python.exe")
        row_proc.addWidget(input_proc)
        lay.addLayout(row_proc)

        btn_box = QHBoxLayout()
        btn_box.addStretch()
        btn_cancel = QPushButton("Cancel")
        btn_cancel.clicked.connect(dialog.reject)
        btn_ok = QPushButton("Grant Timed Lease")
        btn_ok.setProperty("class", "suggested-action")
        btn_ok.clicked.connect(dialog.accept)
        btn_box.addWidget(btn_cancel)
        btn_box.addWidget(btn_ok)
        lay.addLayout(btn_box)

        if dialog.exec() == QDialog.DialogCode.Accepted:
            if self.profiles.adaptive.fw_core is None:
                QMessageBox.warning(
                    self,
                    "Dev-Port Lease Unavailable",
                    "Firewall core is not initialized. Cannot create a temporary firewall rule."
                )
                return
            port = input_port.value()
            proto = combo_proto.currentText()
            dur = combo_dur.currentData()
            proc = input_proc.text().strip() or "dev_tool"
            lid = self.profiles.adaptive.grant_dev_port_lease(
                port=port, protocol=proto, duration_sec=dur, process_name=proc
            )
            active_lids = {l.get("lease_id") for l in self.profiles.adaptive.get_active_leases()}
            self._refresh_aegis_chameleon()
            if lid in active_lids:
                QMessageBox.information(
                    self,
                    "Dev-Port Lease Granted",
                    f"Ephemeral lease active for port {port}/{proto} ({dur // 60} minutes).\n\n"
                    f"Firewall rule opened and timer running. Port will auto-seal when expired."
                )
            else:
                QMessageBox.warning(
                    self,
                    "Dev-Port Lease Failed",
                    f"Could not open Windows Firewall rule for port {port}/{proto}.\n\n"
                    f"Verify Administrator elevation and try again."
                )

    def _revoke_dev_lease(self, lease_id: str):
        if not self.main_win.authorize_admin_change("revoke a dev-port lease"):
            return
        if hasattr(self.profiles, "adaptive"):
            ok = self.profiles.adaptive.revoke_dev_port_lease(lease_id)
            self._refresh_aegis_chameleon()
            if not ok:
                QMessageBox.warning(
                    self,
                    "Revoke Failed",
                    "Could not remove the Windows Firewall rule for this lease.\n\n"
                    "Verify Administrator elevation and try again."
                )

    def _refresh_aegis_chameleon(self):
        if not HAS_PYQT6 or not hasattr(self.profiles, "adaptive"):
            return
        st = self.profiles.adaptive.get_stats()
        pct = st.get("eapm_pct", 5)
        tier = st.get("tier_name", "Tier 1: Baseline Guard")
        if self.eapm_bar.value() != pct:
            self.eapm_bar.setValue(pct)

        if pct < 25:
            bar_bucket = 0
            bar_style = "QProgressBar::chunk { background-color: #2ea043; border-radius: 4px; }"
        elif pct < 60:
            bar_bucket = 1
            bar_style = "QProgressBar::chunk { background-color: #388bfd; border-radius: 4px; }"
        elif pct < 85:
            bar_bucket = 2
            bar_style = "QProgressBar::chunk { background-color: #d29922; border-radius: 4px; }"
        else:
            bar_bucket = 3
            bar_style = "QProgressBar::chunk { background-color: #f85149; border-radius: 4px; }"
        if getattr(self, "_last_eapm_bar_bucket", None) != bar_bucket:
            self._last_eapm_bar_bucket = bar_bucket
            self.eapm_bar.setStyleSheet(bar_style)

        set_text_if_changed(
            self.lbl_eapm_status,
            f"Adversary Pressure: {pct}% • {tier} • Wi-Fi Risk: {st.get('wifi_pressure', 0):.2f} • "
            f"TrapNet Probes: {st.get('trapnet_pressure', 0):.2f} • Ancestry: {st.get('ancestry_pressure', 0):.2f}",
        )

        is_bastion = bool(st.get("financial_bastion_active", False))
        if getattr(self, "_last_bastion_ui_state", None) != is_bastion:
            self._last_bastion_ui_state = is_bastion
            if is_bastion:
                self.btn_financial_bastion.setText("🛡️ Financial Bastion ENGAGED (Click to Disengage)")
                self.btn_financial_bastion.setStyleSheet("background-color: #8957e5; color: white; font-weight: bold;")
            else:
                self.btn_financial_bastion.setText("🛡️ Engage Financial Bastion (Zero-Trust Banking Mode)")
                self.btn_financial_bastion.setStyleSheet("")

        # Update Leases Table structurally only when rows change; update MM:SS countdown cell in place
        leases = self.profiles.adaptive.get_active_leases()
        struct_sig = tuple(
            (
                str(l.get("lease_id", "")),
                l.get("port"),
                l.get("protocol"),
                str(l.get("process_name", "")),
                l.get("granted_at", 0),
            )
            for l in leases
        )
        if getattr(self, "_last_leases_struct_sig", None) == struct_sig and self.table_leases.rowCount() == len(leases):
            for r, l in enumerate(leases):
                rem = int(l.get("remaining_sec", 0) or 0)
                item = self.table_leases.item(r, 4)
                txt = f"{rem // 60:02d}:{rem % 60:02d}"
                if item is not None and item.text() != txt:
                    item.setText(txt)
            return
        self._last_leases_struct_sig = struct_sig

        self.table_leases.setUpdatesEnabled(False)
        try:
            self.table_leases.setRowCount(len(leases))
            for r, l in enumerate(leases):
                rem = l.get("remaining_sec", 0)
                mins = rem // 60
                secs = rem % 60
                self.table_leases.setItem(r, 0, QTableWidgetItem(str(l.get("lease_id", ""))))
                self.table_leases.setItem(r, 1, QTableWidgetItem(f"{l.get('port')}/{l.get('protocol')}"))
                self.table_leases.setItem(r, 2, QTableWidgetItem(str(l.get("process_name", ""))))
                self.table_leases.setItem(r, 3, QTableWidgetItem(time.strftime("%H:%M:%S", time.localtime(l.get("granted_at", 0)))))
                self.table_leases.setItem(r, 4, QTableWidgetItem(f"{mins:02d}:{secs:02d}"))

                btn_rev = QPushButton("Revoke")
                btn_rev.setProperty("class", "destructive-action table-action")
                lid = l.get("lease_id")
                btn_rev.clicked.connect(lambda _, x=lid: self._revoke_dev_lease(x))
                self.table_leases.setCellWidget(r, 5, btn_rev)
        finally:
            self.table_leases.setUpdatesEnabled(True)
