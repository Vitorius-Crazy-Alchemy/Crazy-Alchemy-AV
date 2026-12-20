"""AppsPage module for Crazy Alchemy GUI."""

from ui.pages.common import *

# ── 5. Services & Apps Page ──────────────────────────────────────────

class AppsPage(QScrollArea if HAS_PYQT6 else object):
    scan_completed = pyqtSignal() if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.scanner = main_win.scanner
        self.app_core = main_win.fw_core
        self._initial_scan_started = False
        self._last_render_signature = None
        if HAS_PYQT6 and self.scan_completed:
            self.scan_completed.connect(self._on_scan_completed)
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

        # Banner Card
        b_card = QFrame()
        b_card.setProperty("class", "stat-card")
        b_lay = QHBoxLayout(b_card)
        lbl_i = QLabel("💻")
        lbl_i.setStyleSheet("font-size: 32px;")
        b_lay.addWidget(lbl_i)

        t_lay = QVBoxLayout()
        self.lbl_title = QLabel("Auto-Scanned Services & Applications")
        self.lbl_title.setStyleSheet("font-size: 16px; font-weight: bold;")
        self.lbl_sub = QLabel("Discovered background services and desktop apps")
        self.lbl_sub.setProperty("class", "subtitle-text")
        t_lay.addWidget(self.lbl_title)
        t_lay.addWidget(self.lbl_sub)
        b_lay.addLayout(t_lay, stretch=1)

        btn_rescan = QPushButton("Rescan System")
        btn_rescan.clicked.connect(self._run_scan)
        b_lay.addWidget(btn_rescan)
        layout.addWidget(b_card)

        # Search and Filter Toolbar
        f_card = QFrame()
        f_card.setProperty("class", "stat-card")
        f_lay = QHBoxLayout(f_card)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter applications or services by name...")
        self._search_debounce = bind_debounced_search(self.search_input, self.refresh)
        f_lay.addWidget(self.search_input, stretch=1)

        self.cat_combo = QComboBox()
        self.cat_combo.addItems(["All Items", "Applications Only", "Services Only"])
        self.cat_combo.currentIndexChanged.connect(self.refresh)
        f_lay.addWidget(self.cat_combo)

        layout.addWidget(f_card)

        # Catalog Table
        c_card = QFrame()
        c_card.setProperty("class", "stat-card")
        cc_lay = QVBoxLayout(c_card)

        self.apps_table = QTableWidget(0, 4)
        self.apps_table.setHorizontalHeaderLabels(["Name", "Category", "State", "Network Permission"])
        hdr = self.apps_table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(1, 115)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(2, 96)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(3, 136)
        hdr.setMinimumSectionSize(95)
        self.apps_table.verticalHeader().setDefaultSectionSize(36)
        cc_lay.addWidget(self.apps_table)
        layout.addWidget(c_card)

        self.setWidget(container)

    def _run_scan(self):
        if getattr(self, "_scan_in_flight", False):
            return
        self._scan_in_flight = True
        self._initial_scan_started = True
        def worker():
            try:
                self.scanner.scan(
                    self.app_core,
                    self.main_win.profiles,
                    self.main_win.monitor,
                    honeypot_mgr=getattr(self.main_win, 'honeypot_mgr', None)
                )
            except Exception as exc:
                logger.debug(f"Apps system scan error: {exc}")
            if HAS_PYQT6 and self.scan_completed:
                self.scan_completed.emit()
        threading.Thread(target=worker, daemon=True, name="apps-system-scan").start()

    def _on_scan_completed(self):
        self._scan_in_flight = False
        self._last_render_signature = None
        self.refresh()

    def _toggle_app_permission(self, itm, btn):
        """Toggles Windows Firewall block/allow rule for the selected application or service."""
        if not self.main_win.authorize_admin_change(f"change network permission for {itm.name}"):
            return
        if itm.is_enabled:
            # Block the application / service
            target_path = itm.exec_path or ""
            ok = False
            if itm.category == "service" and itm.ports:
                ok = all(
                    self.app_core.add_port_rule(str(port), proto.upper(), action="block", direction="in")
                    for port, proto in itm.ports
                )
                if ok and target_path:
                    ok = self.app_core.block_app(itm.name, target_path)
            elif target_path:
                ok = self.app_core.block_app(itm.name, target_path)

            if not ok:
                QMessageBox.warning(
                    self,
                    "Unable to Block Application",
                    f"Could not create firewall block rule for '{itm.name}'.\n"
                    f"Verify Administrator elevation and valid executable path: {target_path or 'N/A'}"
                )
                return

            itm.is_enabled = False
            if hasattr(self.scanner, "sync_blocked_states"):
                self.scanner.sync_blocked_states(self.app_core)
            btn.setText("Blocked")
            repolish_widget(btn, "destructive-action table-action")
            self.main_win.fw_logger.log_event("app_blocked", "warning", f"Blocked network access for {itm.name}")
            self._last_render_signature = None
        else:
            # Unblock / Allow the application or service
            ok = False
            if itm.category == "service" and itm.ports:
                ports_ok = all(
                    self.app_core.remove_port_rule(str(port), proto.upper(), direction="in")
                    for port, proto in itm.ports
                )
                app_ok = self.app_core.unblock_app(itm.name, itm.exec_path) if itm.exec_path else True
                ok = ports_ok and app_ok
            else:
                ok = self.app_core.unblock_app(itm.name, itm.exec_path)

            if ok and itm.exec_path and hasattr(self.app_core, "is_outbound_blocked") and self.app_core.is_outbound_blocked():
                ok = self.app_core.allow_app(itm.name, itm.exec_path)

            if not ok:
                QMessageBox.warning(
                    self,
                    "Unable to Allow Application",
                    f"Could not remove Windows Firewall block rule(s) for '{itm.name}'.\n"
                    "Verify Administrator elevation or Background Service access."
                )
                if hasattr(self.scanner, "sync_blocked_states"):
                    self.scanner.sync_blocked_states(self.app_core)
                self._last_render_signature = None
                self.refresh()
                return

            itm.is_enabled = True
            if hasattr(self.scanner, "sync_blocked_states"):
                self.scanner.sync_blocked_states(self.app_core)
            btn.setText("Allowed")
            repolish_widget(btn, "table-action")
            self.main_win.fw_logger.log_event("app_allowed", "info", f"Allowed network access for {itm.name}")
            self._last_render_signature = None

    def refresh(self):
        if not HAS_PYQT6:
            return
        if hasattr(self.scanner, "sync_blocked_states"):
            self.scanner.sync_blocked_states(self.app_core)
        items = self.scanner.get_cached_items()
        if not items and not self._initial_scan_started:
            self._run_scan()
            return
        search_txt = self.search_input.text().strip().lower()
        cat_filter = self.cat_combo.currentText()

        filtered = []
        for itm in items:
            if cat_filter == "Applications Only" and itm.category != "app":
                continue
            if cat_filter == "Services Only" and itm.category != "service":
                continue
            if search_txt and search_txt not in itm.name.lower():
                continue
            filtered.append(itm)

        sig = tuple(
            (itm.id, itm.name, itm.category, itm.is_running, itm.is_enabled)
            for itm in filtered
        )
        if sig == self._last_render_signature:
            return
        self._last_render_signature = sig

        vbar = self.apps_table.verticalScrollBar()
        scroll_pos = vbar.value() if vbar else 0

        self.apps_table.setUpdatesEnabled(False)
        try:
            self.apps_table.setRowCount(len(filtered))
            for row, itm in enumerate(filtered):
                self.apps_table.setItem(row, 0, QTableWidgetItem(itm.name))
                self.apps_table.setItem(row, 1, QTableWidgetItem(itm.category.capitalize()))
                self.apps_table.setItem(row, 2, QTableWidgetItem("Active" if itm.is_running else "Inactive"))

                btn_toggle = QPushButton("Allowed" if itm.is_enabled else "Blocked")
                if not itm.is_enabled:
                    btn_toggle.setProperty("class", "destructive-action table-action")
                else:
                    btn_toggle.setProperty("class", "table-action")
                btn_toggle.clicked.connect(lambda _, item=itm, b=btn_toggle: self._toggle_app_permission(item, b))
                self.apps_table.setCellWidget(row, 3, btn_toggle)
        finally:
            self.apps_table.setUpdatesEnabled(True)

        if vbar:
            vbar.setValue(scroll_pos)
