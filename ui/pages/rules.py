"""RulesPage module for Crazy Alchemy GUI."""

from ui.pages.common import *

# ── 3. Firewall Rules Page ──────────────────────────────────────────

class RulesPage(QScrollArea if HAS_PYQT6 else object):
    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.app_core = main_win.fw_core
        self._init_ui()

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(24, 20, 24, 30)
        layout.setSpacing(16)

        # Toolbar Card
        t_card = QFrame()
        t_card.setProperty("class", "stat-card")
        t_lay = QVBoxLayout(t_card)
        t_lay.setSpacing(10)

        # Row 1: Action Buttons
        btn_row = QHBoxLayout()
        btn_add_port = QPushButton("+ Allow Port")
        btn_add_port.clicked.connect(self._dialog_add_port)

        btn_block_port = QPushButton("+ Block Port")
        btn_block_port.setProperty("class", "destructive-action")
        btn_block_port.clicked.connect(self._dialog_block_port)

        btn_block_ip = QPushButton("+ Block IP")
        btn_block_ip.setProperty("class", "destructive-action")
        btn_block_ip.clicked.connect(self._dialog_block_ip)

        btn_app_rule = QPushButton("+ Application (.exe)")
        btn_app_rule.clicked.connect(self._dialog_app_rule)

        self.btn_block_icmp = QPushButton("Block Ping (ICMP)")
        self.btn_block_icmp.clicked.connect(self._toggle_icmp)

        btn_export = QPushButton("💾 Export Policy")
        btn_export.clicked.connect(self._dialog_export_policy)

        btn_import = QPushButton("📂 Import Policy")
        btn_import.clicked.connect(self._dialog_import_policy)

        btn_row.addWidget(btn_add_port)
        btn_row.addWidget(btn_block_port)
        btn_row.addWidget(btn_block_ip)
        btn_row.addWidget(btn_app_rule)
        btn_row.addWidget(self.btn_block_icmp)
        btn_row.addStretch()
        btn_row.addWidget(btn_export)
        btn_row.addWidget(btn_import)
        t_lay.addLayout(btn_row)

        # Row 2: Search & Filter bar
        filter_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter rules by name, port, protocol, or program...")
        self._search_debounce = bind_debounced_search(self.search_input, self.refresh)
        filter_row.addWidget(self.search_input, stretch=1)

        self.rule_filter_combo = QComboBox()
        self.rule_filter_combo.addItems(["Crazy Alchemy Managed Rules", "All System Rules", "Inbound Only", "Outbound Only"])
        self.rule_filter_combo.currentIndexChanged.connect(self.refresh)
        filter_row.addWidget(self.rule_filter_combo)

        btn_reload_rules = QPushButton("Refresh")
        btn_reload_rules.clicked.connect(self.refresh)
        filter_row.addWidget(btn_reload_rules)
        t_lay.addLayout(filter_row)

        layout.addWidget(t_card)

        # Rules List Table
        card_rules = QFrame()
        card_rules.setProperty("class", "stat-card")
        cr_lay = QVBoxLayout(card_rules)

        self.lbl_rule_count = QLabel("Active Firewall Rules")
        self.lbl_rule_count.setStyleSheet("font-size: 14px; font-weight: bold;")
        cr_lay.addWidget(self.lbl_rule_count)

        self.rules_table = QTableWidget(0, 7)
        self.rules_table.setHorizontalHeaderLabels(["Rule Name", "Direction", "Action", "Protocol", "Port / Program", "Enabled", "Actions"])
        hdr = self.rules_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(1, 86)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(2, 82)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(3, 84)
        hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        hdr.resizeSection(4, 180)
        hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(5, 102)
        hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(6, 94)
        hdr.setMinimumSectionSize(76)
        self.rules_table.verticalHeader().setDefaultSectionSize(36)
        self.rules_table.setMinimumHeight(450)
        cr_lay.addWidget(self.rules_table)
        layout.addWidget(card_rules)

        self.setWidget(container)

    def _is_icmp_blocked(self, rules: Optional[List[Dict[str, Any]]] = None) -> bool:
        rule_list = rules if rules is not None else self.app_core.list_all_rules(vitorius_only=True)
        for r in rule_list:
            if (
                r.get("name", "").startswith("VitoriusFW_Block_ICMP")
                and r.get("action") == "block"
                and bool(r.get("enabled", True))
            ):
                return True
        return False

    def _toggle_icmp(self):
        currently_blocked = self._is_icmp_blocked()
        target_block = not currently_blocked
        verb = "block" if target_block else "unblock"
        if not self.main_win.authorize_admin_change(f"{verb} ICMP (ping) requests"):
            return
        if self.app_core.block_icmp(target_block):
            profiles = getattr(self.main_win, "profiles", None)
            if profiles:
                profiles.update_settings({"block_icmp": target_block})
                active_prof = profiles.get_active_profile()
                prof_data = profiles.get_profile(active_prof)
                if isinstance(prof_data, dict):
                    prof_data["icmp_block"] = target_block
                    profiles.save_config()
            if target_block:
                self.main_win.fw_logger.log_event("icmp_blocked", "warning", "Inbound ICMP echo requests (Ping) blocked on Windows 11")
                QMessageBox.information(self, "ICMP Blocked", "Inbound ICMP echo requests (Ping) are now dropped across all network profiles.")
            else:
                self.main_win.fw_logger.log_event("icmp_allowed", "info", "Inbound ICMP echo requests (Ping) unblocked on Windows 11")
                QMessageBox.information(self, "ICMP Allowed", "Inbound ICMP echo requests (Ping) are now allowed.")
            self.refresh()
        else:
            QMessageBox.warning(self, "ICMP Update Failed", f"Could not {verb} ICMP rule. Verify Administrator elevation or Background Service.")

    def _dialog_add_port(self):
        if not self.main_win.authorize_admin_change("add an inbound firewall allow port rule"):
            return
        port, ok = QInputDialog.getText(self, "Allow Inbound Port", "Enter Port Number to Allow (e.g. 443, 8080, 27015):")
        if ok and port.strip():
            if self.app_core.add_port_rule(port.strip(), "TCP", "allow", "in"):
                self.main_win.fw_logger.log_event("port_allowed", "info", f"Opened inbound TCP port: {port.strip()}")
                self.refresh()
            else:
                QMessageBox.warning(self, "Rule Creation Failed", f"Could not allow port {port.strip()}. Verify Administrator privileges.")

    def _dialog_block_port(self):
        if not self.main_win.authorize_admin_change("add an inbound firewall block port rule"):
            return
        port, ok = QInputDialog.getText(self, "Block Inbound Port", "Enter Port Number to Block (e.g. 21, 23, 445):")
        if ok and port.strip():
            if self.app_core.block_port(port.strip(), "TCP", "in"):
                self.main_win.fw_logger.log_event("port_blocked", "warning", f"Blocked inbound TCP port: {port.strip()}")
                self.refresh()
            else:
                QMessageBox.warning(self, "Rule Creation Failed", f"Could not block port {port.strip()}. Verify Administrator privileges.")

    def _dialog_block_ip(self):
        if not self.main_win.authorize_admin_change("block an IP address"):
            return
        ip, ok = QInputDialog.getText(self, "Block IP Address", "Enter IP address or CIDR range to drop immediately (e.g. 192.168.1.50):")
        if ok and ip.strip():
            if self.app_core.block_ip(ip.strip()):
                self.main_win.fw_logger.log_event("ip_blocked", "warning", f"Dropped traffic for IP: {ip.strip()}")
                self.refresh()
            else:
                QMessageBox.warning(self, "IP Block Failed", f"Could not block '{ip.strip()}'. Verify valid non-loopback IP and Administrator privileges.")

    def _dialog_app_rule(self):
        if not self.main_win.authorize_admin_change("create an application firewall rule"):
            return
        file_path, _ = QFileDialog.getOpenFileName(self, "Select Application Executable", "", "Executables (*.exe);;All Files (*.*)")
        if not file_path:
            return
        file_path = os.path.normpath(file_path)
        app_name = os.path.splitext(os.path.basename(file_path))[0]
        choice = QMessageBox.question(
            self, "Application Policy",
            f"Configure firewall policy for '{app_name}' ({file_path}):\n\nClick 'Yes' to ALLOW network traffic, or 'No' to BLOCK network traffic.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No | QMessageBox.StandardButton.Cancel
        )
        if choice == QMessageBox.StandardButton.Yes:
            if self.app_core.allow_app(app_name, file_path):
                self.main_win.fw_logger.log_event("app_allowed", "info", f"Allowed application network access: {file_path}")
                QMessageBox.information(self, "Application Allowed", f"Traffic permitted for {app_name}.")
                if hasattr(self.main_win, "scanner") and self.main_win.scanner:
                    self.main_win.scanner.sync_blocked_states(self.app_core)
                self.refresh()
            else:
                QMessageBox.warning(
                    self, "Unable to Allow Application",
                    f"Could not allow '{app_name}' or clear existing block rules.\n"
                    "Verify Administrator elevation or Background Service access."
                )
        elif choice == QMessageBox.StandardButton.No:
            if self.app_core.block_app(app_name, file_path):
                self.main_win.fw_logger.log_event("app_blocked", "warning", f"Blocked application network access: {file_path}")
                QMessageBox.information(self, "Application Blocked", f"Traffic blocked for {app_name}.")
                if hasattr(self.main_win, "scanner") and self.main_win.scanner:
                    self.main_win.scanner.sync_blocked_states(self.app_core)
                self.refresh()
            else:
                QMessageBox.warning(
                    self, "Unable to Block Application",
                    f"Could not create block rule for '{app_name}'.\n"
                    "Verify Administrator elevation or Background Service access."
                )

    def _dialog_export_policy(self):
        backup_path = self.main_win.profiles.backup_rules()
        if backup_path:
            self.main_win.fw_logger.log_event("policy_exported", "info", f"Exported Windows Firewall policy to: {backup_path}")
            QMessageBox.information(self, "Policy Exported", f"Successfully exported Windows Firewall rules to:\n{backup_path}")
        else:
            QMessageBox.warning(self, "Export Failed", "Could not export Windows Firewall policy. Ensure process has administrator privileges.")

    def _dialog_import_policy(self):
        if not self.main_win.authorize_admin_change("import a Windows Firewall policy"):
            return
        file_path, _ = QFileDialog.getOpenFileName(self, "Import Windows Firewall Policy", "", "Firewall Policy (*.wfw);;All Files (*.*)")
        if file_path:
            if self.main_win.profiles.restore_rules(file_path):
                self.main_win.fw_logger.log_event("policy_imported", "info", f"Restored Windows Firewall policy from: {file_path}")
                QMessageBox.information(self, "Policy Restored", f"Successfully imported Windows Firewall rules from:\n{file_path}")
                self.refresh()
            else:
                QMessageBox.warning(self, "Import Failed", "Failed to restore firewall policy. File may be corrupted or require elevated rights.")

    def _persist_rule_disabled_state(self, rule_name: str, is_enabled: bool):
        if not hasattr(self.main_win, 'profiles') or not self.main_win.profiles:
            return
        disabled = list(self.main_win.profiles.get_setting("disabled_firewall_rules", []) or [])
        if is_enabled:
            if rule_name in disabled:
                disabled.remove(rule_name)
        else:
            if rule_name not in disabled:
                disabled.append(rule_name)
        self.main_win.profiles.update_settings({"disabled_firewall_rules": disabled})

    def _toggle_rule(self, rule_name: str, currently_enabled: bool):
        if not self.main_win.authorize_admin_change(f"toggle firewall rule '{rule_name}'"):
            return
        new_state = not currently_enabled
        if self.app_core.toggle_rule_enabled(rule_name, new_state):
            self._persist_rule_disabled_state(rule_name, new_state)
            status_str = "Enabled" if new_state else "Disabled"
            self.main_win.fw_logger.log_event("rule_toggled", "info", f"Rule '{rule_name}' state changed to {status_str}")
            if hasattr(self.main_win, "scanner") and self.main_win.scanner:
                self.main_win.scanner.sync_blocked_states(self.app_core)
            self.refresh()
        else:
            QMessageBox.warning(
                self, "Toggle Failed",
                f"Could not change state for rule '{rule_name}'.\n"
                "Ensure Crazy Alchemy is running as Administrator or the background service is active."
            )

    def _delete_rule(self, rule_name: str):
        if not self.main_win.authorize_admin_change(f"delete firewall rule '{rule_name}'"):
            return
        confirm = QMessageBox.question(
            self,
            "Delete Rule",
            f"Are you sure you want to remove rule '{rule_name}' from Windows Firewall?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if confirm == QMessageBox.StandardButton.Yes:
            if self.app_core.delete_rule_by_name(rule_name):
                self._persist_rule_disabled_state(rule_name, True)
                self.main_win.fw_logger.log_event("rule_deleted", "warning", f"Deleted firewall rule: {rule_name}")
                QMessageBox.information(self, "Rule Deleted", f"Successfully removed '{rule_name}'.")
                if hasattr(self.main_win, "scanner") and self.main_win.scanner:
                    self.main_win.scanner.sync_blocked_states(self.app_core)
                self.refresh()
            else:
                QMessageBox.warning(self, "Delete Failed", f"Could not remove '{rule_name}'.")

    def refresh(self):
        if not HAS_PYQT6:
            return

        filter_mode = self.rule_filter_combo.currentText()
        vitorius_only = (filter_mode in ("Crazy Alchemy Managed Rules", "Vitorius Managed Rules"))
        search_txt = self.search_input.text().strip().lower()

        rules = self.app_core.list_all_rules(vitorius_only=vitorius_only)
        if hasattr(self, "btn_block_icmp") and self.btn_block_icmp:
            icmp_blocked = self._is_icmp_blocked(rules)
            if getattr(self, "_last_icmp_blocked_ui", None) != icmp_blocked:
                self._last_icmp_blocked_ui = icmp_blocked
                self.btn_block_icmp.setText("Allow Ping (ICMP)" if icmp_blocked else "Block Ping (ICMP)")
                repolish_widget(self.btn_block_icmp, "suggested-action" if icmp_blocked else "")

        filtered = []
        for r in rules:
            if filter_mode == "Inbound Only" and r.get("direction") != "in":
                continue
            if filter_mode == "Outbound Only" and r.get("direction") != "out":
                continue
            if search_txt:
                name_match = search_txt in r.get("name", "").lower()
                proto_match = search_txt in r.get("protocol", "").lower()
                port_match = search_txt in str(r.get("port", "")).lower()
                prog_match = search_txt in r.get("program", "").lower()
                remote_match = search_txt in str(r.get("remote_ip", "")).lower()
                action_match = search_txt in r.get("action", "").lower()
                if not (name_match or proto_match or port_match or prog_match or remote_match or action_match):
                    continue
            filtered.append(r)

        render_sig = (
            filter_mode,
            search_txt,
            len(rules),
            tuple(
                (
                    r.get("name", ""),
                    r.get("direction", ""),
                    r.get("action", ""),
                    r.get("protocol", ""),
                    str(r.get("port", "") or ""),
                    str(r.get("program", "") or ""),
                    str(r.get("remote_ip", "") or ""),
                    bool(r.get("enabled", True)),
                )
                for r in filtered
            ),
        )
        if getattr(self, "_last_render_sig", None) == render_sig:
            return
        self._last_render_sig = render_sig

        vbar = self.rules_table.verticalScrollBar()
        scroll_pos = vbar.value() if vbar else 0

        active_cnt = 0
        disabled_cnt = 0
        self.rules_table.setUpdatesEnabled(False)
        try:
            self.rules_table.setRowCount(len(filtered))
            for row, r in enumerate(filtered):
                name = r.get("name", "")
                direction = r.get("direction", "").upper()
                action = r.get("action", "").upper()
                proto = r.get("protocol", "").upper()
                port_val = str(r.get("port", "") or "").strip()
                prog_val = str(r.get("program", "") or "").strip()
                remote_val = str(r.get("remote_ip", "") or "").strip()
                if port_val.lower() not in ("", "any", "*"):
                    target_display = port_val
                elif prog_val.lower() not in ("", "any", "*"):
                    target_display = prog_val
                elif remote_val.lower() not in ("", "any", "*"):
                    target_display = remote_val if len(remote_val) <= 96 else (remote_val[:93] + "...")
                else:
                    target_display = port_val or prog_val or remote_val or "any"
                is_enabled = r.get("enabled", True)
                if is_enabled:
                    active_cnt += 1
                else:
                    disabled_cnt += 1

                self.rules_table.setItem(row, 0, QTableWidgetItem(name))
                self.rules_table.setItem(row, 1, QTableWidgetItem(direction))
                self.rules_table.setItem(row, 2, QTableWidgetItem(action))
                self.rules_table.setItem(row, 3, QTableWidgetItem(proto))
                tgt_item = QTableWidgetItem(target_display)
                if len(remote_val) > 96 and target_display.endswith("..."):
                    tgt_item.setToolTip(remote_val[:1024])
                self.rules_table.setItem(row, 4, tgt_item)

                # Column 5: Enabled toggle button
                btn_toggle = QPushButton("Active" if is_enabled else "Disabled")
                if not is_enabled:
                    btn_toggle.setProperty("class", "destructive-action table-action")
                else:
                    btn_toggle.setProperty("class", "table-action")
                btn_toggle.clicked.connect(lambda _, n=name, en=is_enabled: self._toggle_rule(n, en))
                self.rules_table.setCellWidget(row, 5, btn_toggle)

                # Column 6: Delete button
                btn_del = QPushButton("Delete")
                btn_del.setProperty("class", "destructive-action table-action")
                btn_del.clicked.connect(lambda _, n=name: self._delete_rule(n))
                self.rules_table.setCellWidget(row, 6, btn_del)
        finally:
            self.rules_table.setUpdatesEnabled(True)

        if vbar:
            vbar.setValue(scroll_pos)
        set_text_if_changed(
            self.lbl_rule_count,
            f"Firewall Rules ({len(filtered)} displayed: {active_cnt} Active, {disabled_cnt} Disabled • {len(rules)} total)",
        )
