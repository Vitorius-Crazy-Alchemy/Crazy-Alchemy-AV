"""LogsPage module for Crazy Alchemy GUI."""

from ui.pages.common import *

# ── 7. Logs Page ─────────────────────────────────────────────────────

class LogsPage(QWidget if HAS_PYQT6 else object):
    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.logger = main_win.fw_logger
        self._init_ui()

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        # Toolbar Card
        t_card = QFrame()
        t_card.setProperty("class", "stat-card")
        t_lay = QVBoxLayout(t_card)
        t_lay.setSpacing(10)

        top_bar = QHBoxLayout()
        lbl = QLabel("Security & Threat Audit Events")
        lbl.setStyleSheet("font-size: 16px; font-weight: bold;")
        top_bar.addWidget(lbl, stretch=1)

        btn_export = QPushButton("💾 Export CSV")
        btn_export.clicked.connect(self._export_csv)
        top_bar.addWidget(btn_export)

        btn_clear = QPushButton("🗑️ Clear Log History")
        btn_clear.setProperty("class", "destructive-action")
        btn_clear.clicked.connect(self._clear_logs)
        top_bar.addWidget(btn_clear)

        btn_refresh = QPushButton("Refresh")
        btn_refresh.clicked.connect(self.refresh)
        top_bar.addWidget(btn_refresh)
        t_lay.addLayout(top_bar)

        filter_bar = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter audit events by keyword, process, IP, or threat...")
        self._search_debounce = bind_debounced_search(self.search_input, self.refresh)
        filter_bar.addWidget(self.search_input, stretch=1)

        self.sev_combo = QComboBox()
        self.sev_combo.addItems(["All Severities", "CRITICAL Only", "WARNING Only", "INFO Only"])
        self.sev_combo.currentIndexChanged.connect(self.refresh)
        filter_bar.addWidget(self.sev_combo)

        self.source_combo = QComboBox()
        self.source_combo.addItem("Local PC", "local")
        self.source_combo.currentIndexChanged.connect(self.refresh)
        self.source_combo.setVisible(False)
        filter_bar.addWidget(self.source_combo)
        t_lay.addLayout(filter_bar)

        layout.addWidget(t_card)

        # Table
        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Timestamp", "Severity", "Event", "Message"])
        hdr = self.table.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hdr.resizeSection(0, 175)
        hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        hdr.resizeSection(1, 95)
        hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        hdr.resizeSection(2, 195)
        hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hdr.setMinimumSectionSize(80)
        self.table.verticalHeader().setDefaultSectionSize(28)
        layout.addWidget(self.table)

    def _export_csv(self):
        file_path, _ = QFileDialog.getSaveFileName(self, "Export Audit Events to CSV", "crazy_alchemy_security_events.csv", "CSV Files (*.csv);;All Files (*.*)")
        if file_path:
            if self.logger.export_logs_csv(file_path):
                QMessageBox.information(self, "Export Complete", f"Audit logs successfully exported to:\n{file_path}")
            else:
                QMessageBox.warning(self, "Export Failed", "Failed to export audit logs.")

    def _clear_logs(self):
        if not self.main_win.authorize_admin_change("clear security audit log history"):
            return
        confirm = QMessageBox.question(
            self, "Clear Audit Log",
            "Are you sure you want to permanently clear all security audit events?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if confirm == QMessageBox.StandardButton.Yes:
            if self.logger.clear_logs():
                QMessageBox.information(self, "Cleared", "Audit logs cleared.")
                self.refresh()
            else:
                QMessageBox.warning(self, "Clear Failed", "Could not clear audit logs.")

    def _sync_fleet_sources(self):
        fm = getattr(self.main_win, "fleet_manager", None)
        is_srv = fm is not None and hasattr(fm, "db") and hasattr(fm.db, "query_logs")
        self.source_combo.setVisible(is_srv)
        if not is_srv:
            return
        cur_data = self.source_combo.currentData()
        existing = [self.source_combo.itemData(i) for i in range(self.source_combo.count())]
        desired = [("Local PC", "local"), ("All Fleet Nodes", "all")]
        for n in fm.db.list_nodes():
            desired.append((f"Client: {n['display_name']}", n["node_id"]))
        if [d[1] for d in desired] != existing:
            self.source_combo.blockSignals(True)
            self.source_combo.clear()
            for lbl, val in desired:
                self.source_combo.addItem(lbl, val)
            idx = self.source_combo.findData(cur_data)
            if idx >= 0:
                self.source_combo.setCurrentIndex(idx)
            self.source_combo.blockSignals(False)

    def refresh(self):
        if not HAS_PYQT6:
            return
        self._sync_fleet_sources()
        src_mode = self.source_combo.currentData() if self.source_combo.isVisible() else "local"
        search_txt = self.search_input.text().strip().lower()
        sev_filter = self.sev_combo.currentText()
        if src_mode and src_mode != "local":
            fm = getattr(self.main_win, "fleet_manager", None)
            sev_arg = {"CRITICAL Only": "critical", "WARNING Only": "warning", "INFO Only": "info"}.get(sev_filter, "")
            raw_rows = fm.db.query_logs(node_id=src_mode, severity=sev_arg, search=search_txt, limit=500) if fm else []
            events = [
                {
                    "timestamp": r.get("timestamp", ""),
                    "severity": r.get("severity", "info"),
                    "event_type": f"[{r.get('node_name') or r.get('node_id')}] {r.get('event_type', '')}",
                    "message": r.get("message", ""),
                }
                for r in raw_rows
            ]
        else:
            events = self.logger.get_recent_events(limit=500)

        filtered = []
        for e in events:
            sev = e.get('severity', '').upper()
            if sev_filter == "CRITICAL Only" and sev != "CRITICAL":
                continue
            if sev_filter == "WARNING Only" and sev not in ("WARNING", "WARN"):
                continue
            if sev_filter == "INFO Only" and sev != "INFO":
                continue
            if search_txt:
                msg = e.get('message', '').lower()
                ev_type = e.get('event_type', '').lower()
                if search_txt not in msg and search_txt not in ev_type:
                    continue
            filtered.append(e)

        render_sig = (
            src_mode if 'src_mode' in locals() else 'local',
            search_txt,
            sev_filter,
            len(events),
            len(filtered),
            filtered[0].get("timestamp", "") if filtered else "",
            filtered[0].get("message", "") if filtered else "",
            filtered[-1].get("timestamp", "") if filtered else "",
        )
        if getattr(self, "_last_render_sig", None) == render_sig:
            return
        self._last_render_sig = render_sig

        self.table.setUpdatesEnabled(False)
        try:
            self.table.setRowCount(len(filtered))
            for row, e in enumerate(filtered):
                ts_disp = format_timestamp_local(e.get('timestamp', ''), assume_utc_for_naive=True)
                self.table.setItem(row, 0, QTableWidgetItem(ts_disp))
                self.table.setItem(row, 1, QTableWidgetItem(e.get('severity', '').upper()))
                self.table.setItem(row, 2, QTableWidgetItem(e.get('event_type', '')))
                self.table.setItem(row, 3, QTableWidgetItem(e.get('message', '')))
        finally:
            self.table.setUpdatesEnabled(True)
