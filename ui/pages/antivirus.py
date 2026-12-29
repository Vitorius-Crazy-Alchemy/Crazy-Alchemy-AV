"""AntivirusPage module for Crazy Alchemy GUI."""

from ui.pages.common import *

# ── 2. Antivirus & Threat Protection Page ────────────────────────────


class _VerticalResizeHandle(QFrame if HAS_PYQT6 else object):
    """Interactive vertical drag-grip allowing unbounded vertical expansion of the target widget."""

    def __init__(self, target_widget, on_resized=None, on_double_click=None, min_height: int = 220):
        if HAS_PYQT6:
            super().__init__()
            self.setCursor(Qt.CursorShape.SizeVerCursor)
            self.setFixedHeight(16)
            self.setToolTip("Drag vertically to resize Quarantine Vault height as tall as you want (double-click to fit all rows)")
            lay = QHBoxLayout(self)
            lay.setContentsMargins(0, 0, 0, 0)
            lbl = QLabel("⋯  Drag vertically to expand Quarantine Vault  ⋯")
            lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            lbl.setStyleSheet("font-size: 10px; color: #8b949e; background: transparent;")
            lay.addWidget(lbl)
            self.setStyleSheet(
                "_VerticalResizeHandle {"
                "  background: rgba(128, 128, 128, 0.10);"
                "  border-top: 1px dashed rgba(128, 128, 128, 0.35);"
                "  border-bottom: 1px dashed rgba(128, 128, 128, 0.35);"
                "  border-radius: 4px;"
                "}"
                "_VerticalResizeHandle:hover {"
                "  background: rgba(56, 189, 248, 0.16);"
                "  border-color: rgba(56, 189, 248, 0.65);"
                "}"
            )
        self.target_widget = target_widget
        self.on_resized = on_resized
        self.on_double_click = on_double_click
        self.min_height = min_height
        self._dragging = False
        self._start_y = 0.0
        self._start_h = min_height

    def mousePressEvent(self, event):
        if not HAS_PYQT6:
            return
        if event.button() == Qt.MouseButton.LeftButton:
            self._dragging = True
            self._start_y = event.globalPosition().y()
            self._start_h = max(self.min_height, self.target_widget.height(), self.target_widget.minimumHeight())
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if not HAS_PYQT6:
            return
        if self._dragging:
            delta = int(round(event.globalPosition().y() - self._start_y))
            new_h = max(self.min_height, self._start_h + delta)
            self.target_widget.setMaximumHeight(16777215)
            self.target_widget.setMinimumHeight(new_h)
            if self.on_resized:
                self.on_resized(new_h, final=False)
            event.accept()
            return
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if not HAS_PYQT6:
            return
        if self._dragging:
            self._dragging = False
            delta = int(round(event.globalPosition().y() - self._start_y))
            new_h = max(self.min_height, self._start_h + delta)
            self.target_widget.setMaximumHeight(16777215)
            self.target_widget.setMinimumHeight(new_h)
            if self.on_resized:
                self.on_resized(new_h, final=True)
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event):
        if HAS_PYQT6 and self.on_double_click:
            self.on_double_click()
            event.accept()
            return
        if HAS_PYQT6:
            super().mouseDoubleClickEvent(event)


class AntivirusPage(QScrollArea if HAS_PYQT6 else object):
    scan_progress = pyqtSignal(int, str) if HAS_PYQT6 else None
    scan_finished = pyqtSignal(int) if HAS_PYQT6 else None
    threat_detected = pyqtSignal(str, str, bool) if HAS_PYQT6 else None
    update_progress = pyqtSignal(int, str) if HAS_PYQT6 else None
    update_finished = pyqtSignal(bool, str, int) if HAS_PYQT6 else None
    hash_lookup_finished = pyqtSignal(str, object, str) if HAS_PYQT6 else None
    ghostgate_finished = pyqtSignal(int) if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.av_engine = main_win.av_engine
        self.updater = main_win.av_updater
        self._cancel_scan = threading.Event()
        self._threat_cb_lock = threading.Lock()
        self._scan_in_progress = False
        self._q_refresh_pending = False
        self._last_taskbar_pct = -1
        self._scan_quarantined_count = 0
        self._scan_detected_count = 0
        self._scan_pending_reboot_count = 0
        self._scan_failed_quarantines = []
        self._is_updating = False
        self._last_quarantine_ids = None

        if HAS_PYQT6:
            self.scan_progress.connect(self._on_scan_progress)
            self.scan_finished.connect(self._on_scan_finished)
            self.threat_detected.connect(self._on_threat_detected)
            self.update_progress.connect(self._on_update_progress)
            self.update_finished.connect(self._on_update_finished)
            self.hash_lookup_finished.connect(self._on_hash_lookup_finished)
            self.ghostgate_finished.connect(self._on_ghostgate_finished)

        self._init_ui()

    def _on_update_progress(self, pct: int, text: str):
        try:
            self.lbl_av_sub.setText(text)
            if hasattr(self, "progress_bar") and self.progress_bar and not (hasattr(self, "btn_cancel") and self.btn_cancel.isEnabled()):
                self.progress_bar.setValue(max(0, min(100, pct)))
        except Exception:
            pass

    def _on_update_finished(self, ok: bool, msg: str, count: int):
        try:
            self._is_updating = False
            self.btn_update.setEnabled(True)
            if hasattr(self, 'btn_full_update') and self.btn_full_update:
                self.btn_full_update.setEnabled(True)

            if ok:
                msg_low = msg.lower()
                is_partial_or_auth = (
                    "partial full update" in msg_low
                    or "auth-key rejected" in msg_low
                    or "quota" in msg_low
                    or "http 401" in msg_low
                    or "http 403" in msg_low
                    or "http 429" in msg_low
                )
                if is_partial_or_auth:
                    self.lbl_av_sub.setText(f"Signature update warning: {msg}")
                    self.refresh()
                    QMessageBox.warning(
                        self,
                        "Partial Signature Update",
                        f"{msg}\n\n"
                        f"Existing local baseline and community threat definitions remain active."
                    )
                else:
                    self.lbl_av_sub.setText(f"Signatures updated: {count} new entries. {msg}")
                    self.refresh()
                    QMessageBox.information(
                        self,
                        "Database Update Complete",
                        f"Malware signatures database updated successfully!\n\n"
                        f"{msg}\n\n"
                        f"Active threat signatures are armed in real-time."
                    )
            else:
                self.lbl_av_sub.setText(f"Signature update: {msg}")
                self.refresh()
                QMessageBox.warning(
                    self,
                    "Signature Update Notice",
                    f"Signature update notice:\n\n{msg}\n\n"
                    f"Existing local baseline malware definitions remain fully active."
                )
        except Exception as e:
            logger.error(f"Error handling signature update completion: {e}")
            try:
                self.refresh()
            except Exception:
                pass

    def refresh_stats(self):
        """Alias for refresh() to maintain backwards compatibility."""
        self.refresh()

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        layout = QVBoxLayout(container)
        layout.setContentsMargins(24, 20, 24, 30)
        layout.setSpacing(16)

        # ── Banner Card: Windows Security Hero Status ──
        self.banner = QFrame()
        self.banner.setProperty("class", "hero-protected")
        b_lay = QHBoxLayout(self.banner)
        b_lay.setContentsMargins(16, 16, 16, 16)

        self.lbl_av_icon = QLabel("🛡️")
        self.lbl_av_icon.setStyleSheet("font-size: 34px;")
        b_lay.addWidget(self.lbl_av_icon)

        t_lay = QVBoxLayout()
        self.lbl_av_title = QLabel("Your Device is Protected")
        self.lbl_av_title.setObjectName("HeroTitle")
        self.lbl_av_title.setStyleSheet("font-size: 16px; font-weight: bold;")
        self.lbl_av_sub = QLabel("Real-Time File Shield Active • MalwareBazaar & ClamAV Signatures Loaded")
        self.lbl_av_sub.setObjectName("HeroSub")
        self.lbl_av_pills = QLabel("🛡️ Tri-Engine Active  •  📊 Hashes Loaded  •  🔄 Auto-Update: Every 12 Hours")
        self.lbl_av_pills.setObjectName("HeroPills")

        t_lay.addWidget(self.lbl_av_title)
        t_lay.addWidget(self.lbl_av_sub)
        t_lay.addWidget(self.lbl_av_pills)
        b_lay.addLayout(t_lay, stretch=1)

        right_box = QVBoxLayout()
        right_box.setSpacing(6)

        self.btn_update = QPushButton("🔄 Update Signatures Now")
        self.btn_update.clicked.connect(self._run_online_update)
        right_box.addWidget(self.btn_update)

        self.btn_full_update = QPushButton("⚡ Full Database Update")
        self.btn_full_update.setProperty("class", "suggested-action")
        self.btn_full_update.setToolTip("Performs comprehensive threat intelligence ingestion & baseline signature expansion")
        self.btn_full_update.clicked.connect(self._run_full_update)
        right_box.addWidget(self.btn_full_update)

        self.btn_api_key = QPushButton("🔑 Threat Feed API Key")
        self.btn_api_key.setToolTip("Configure optional Abuse.ch Auth-Key for direct API access. (Default uses high-speed community mirrors)")
        self.btn_api_key.clicked.connect(self._dialog_api_key)
        right_box.addWidget(self.btn_api_key)

        auto_row = QHBoxLayout()
        auto_row.setSpacing(6)
        self.chk_auto_update = QCheckBox("Auto-Update:")
        self.chk_auto_update.setToolTip("Automatically update virus signatures in the background")
        self.chk_auto_update.toggled.connect(self._on_auto_update_toggled)

        self.combo_update_interval = QComboBox()
        self.combo_update_interval.addItem("Every 2 Hours", 2)
        self.combo_update_interval.addItem("Every 5 Hours", 5)
        self.combo_update_interval.addItem("Every 12 Hours", 12)
        self.combo_update_interval.addItem("Every 24 Hours", 24)
        self.combo_update_interval.currentIndexChanged.connect(self._on_update_interval_changed)

        auto_row.addWidget(self.chk_auto_update)
        auto_row.addWidget(self.combo_update_interval)
        right_box.addLayout(auto_row)

        b_lay.addLayout(right_box)
        layout.addWidget(self.banner)

        # ── Scan Controls (Responsive 2x5 Grid) ──
        ctrl_card = QFrame()
        ctrl_card.setProperty("class", "stat-card")
        c_lay = QVBoxLayout(ctrl_card)
        c_lay.setContentsMargins(16, 14, 16, 14)
        c_lay.setSpacing(10)

        c_title = QLabel("On-Demand Malware Scanning")
        c_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        c_lay.addWidget(c_title)

        scan_grid = QGridLayout()
        scan_grid.setSpacing(8)

        # Row 0: Primary Malware & System Scans
        btn_quick = QPushButton("⚡ Quick Scan (Hotspots)")
        btn_quick.setProperty("class", "suggested-action")
        btn_quick.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_quick.setMinimumHeight(32)
        btn_quick.setToolTip("Rapidly scan Downloads, Desktop, %TEMP%, and Startup for active malware")
        btn_quick.clicked.connect(self.start_quick_scan)
        scan_grid.addWidget(btn_quick, 0, 0)

        btn_system = QPushButton("🖥️ Full System Scan")
        btn_system.setProperty("class", "suggested-action")
        btn_system.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_system.setMinimumHeight(32)
        btn_system.setToolTip("Deep comprehensive scan across all system partitions, Windows OS trees, and user profiles")
        btn_system.clicked.connect(self.start_system_scan)
        scan_grid.addWidget(btn_system, 0, 1)

        btn_custom = QPushButton("💽 Custom Drives Scan")
        btn_custom.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_custom.setMinimumHeight(32)
        btn_custom.setToolTip("Select specific disk drives (C:, D:, USB drives) or custom folder paths to scan")
        btn_custom.clicked.connect(self._dialog_custom_drives_scan)
        scan_grid.addWidget(btn_custom, 0, 2)

        btn_rootkit = QPushButton("🪤 Rootkit Deep Scan")
        btn_rootkit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_rootkit.setMinimumHeight(32)
        btn_rootkit.setToolTip("Deep kernel driver inspection, DKOM hidden processes, IFEO registry hijacks, and MBR bootkit detection")
        btn_rootkit.clicked.connect(self.start_rootkit_scan)
        scan_grid.addWidget(btn_rootkit, 0, 3)

        btn_chronostasis = QPushButton("🔮 ChronoStasis™ Scan")
        btn_chronostasis.setProperty("class", "suggested-action")
        btn_chronostasis.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_chronostasis.setMinimumHeight(32)
        btn_chronostasis.setToolTip("Hunter for sleeping beacon memory masks (Ekko/Cobalt), MFT timestomp discrepancies, and polyglot stego overlays")
        btn_chronostasis.clicked.connect(self.start_chronostasis_scan)
        scan_grid.addWidget(btn_chronostasis, 0, 4)

        # Row 1: Advanced Hunting, Memory, Offline & Remediation
        btn_mem = QPushButton("🧠 Process Memory Scan")
        btn_mem.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_mem.setMinimumHeight(32)
        btn_mem.setToolTip("Scans active memory images of all running processes for injected code and malicious payloads")
        btn_mem.clicked.connect(self._start_process_scan)
        scan_grid.addWidget(btn_mem, 1, 0)

        btn_offline = QPushButton("🔄 Offline Reboot Scan")
        btn_offline.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_offline.setMinimumHeight(32)
        btn_offline.setToolTip("Schedule an isolated pre-boot scan on restart to eliminate deeply rooted rootkits before Windows starts")
        btn_offline.clicked.connect(self._dialog_offline_scan)
        scan_grid.addWidget(btn_offline, 1, 1)

        btn_exploit = QPushButton("💥 Exploit Shield")
        btn_exploit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_exploit.setMinimumHeight(32)
        btn_exploit.setToolTip("View and configure Windows Exploit Protection, ASR rules, and Core Isolation")
        btn_exploit.clicked.connect(self._dialog_exploit_shield)
        scan_grid.addWidget(btn_exploit, 1, 2)

        btn_hash = QPushButton("🔍 Hash Lookup")
        btn_hash.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_hash.setMinimumHeight(32)
        btn_hash.setToolTip("Query a SHA-256 or MD5 hash against the local signature database")
        btn_hash.clicked.connect(self._dialog_hash_lookup)
        scan_grid.addWidget(btn_hash, 1, 3)

        self.btn_cancel = QPushButton("⏹️ Stop Active Scan")
        self.btn_cancel.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.btn_cancel.setMinimumHeight(32)
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self._stop_scan)
        scan_grid.addWidget(self.btn_cancel, 1, 4)

        c_lay.addLayout(scan_grid)

        self.btn_quick = btn_quick
        self.btn_system = btn_system
        self.btn_custom = btn_custom
        self.btn_rootkit = btn_rootkit
        self.btn_chronostasis = btn_chronostasis
        self.btn_mem = btn_mem
        self.btn_offline = btn_offline
        self.btn_hash = btn_hash
        self.btn_exploit = btn_exploit

        # Offline scan pending alert banner
        self.lbl_offline_alert = QLabel("⚠️ OFFLINE SCAN PENDING: An isolated pre-boot scan is scheduled for next system startup.")
        self.lbl_offline_alert.setStyleSheet("color: #d29922; font-weight: bold; background: #382700; border: 1px solid #9e6a03; padding: 8px 12px; border-radius: 6px;")
        self.lbl_offline_alert.setVisible(False)
        c_lay.addWidget(self.lbl_offline_alert)

        # Progress bar
        self.progress_bar = QProgressBar()
        self.progress_bar.setValue(0)
        c_lay.addWidget(self.progress_bar)

        self.lbl_scan_file = QLabel("Ready to scan")
        self.lbl_scan_file.setProperty("class", "subtitle-text")
        self.lbl_scan_file.setStyleSheet("font-size: 11px;")
        c_lay.addWidget(self.lbl_scan_file)
        layout.addWidget(ctrl_card)

        # ── Novel Pillar 1 Defense Cards: ChronoVault™ & GhostGate™ ──
        novel_av_box = QHBoxLayout()
        novel_av_box.setSpacing(12)

        # ChronoVault Card
        cv_card = QFrame()
        cv_card.setProperty("class", "stat-card")
        cv_lay = QVBoxLayout(cv_card)
        cv_lay.setContentsMargins(14, 12, 14, 12)
        cv_lay.setSpacing(6)

        cv_head = QHBoxLayout()
        cv_icon = QLabel("🛡️")
        cv_icon.setStyleSheet("font-size: 20px;")
        cv_title = QLabel("ChronoVault™ Reversible In-RAM Mirage")
        cv_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #58a6ff;")
        cv_head.addWidget(cv_icon)
        cv_head.addWidget(cv_title, stretch=1)

        self.chk_chronovault = QCheckBox("Active")
        self.chk_chronovault.setChecked(True)
        self.chk_chronovault.toggled.connect(self._toggle_chronovault)
        cv_head.addWidget(self.chk_chronovault)
        cv_lay.addLayout(cv_head)

        self.lbl_cv_status = QLabel("Zero-Loss Ransomware Buffer: 0 rollbacks • 0.0 MB RAM pool")
        self.lbl_cv_status.setProperty("class", "subtitle-text")
        self.lbl_cv_status.setStyleSheet("font-size: 11px;")
        cv_lay.addWidget(self.lbl_cv_status)

        cv_btn_row = QHBoxLayout()
        btn_cv_history = QPushButton("↺ View Restored Files History")
        btn_cv_history.clicked.connect(self._dialog_chronovault_history)
        cv_btn_row.addWidget(btn_cv_history)
        cv_lay.addLayout(cv_btn_row)
        novel_av_box.addWidget(cv_card)

        # GhostGate Card
        gg_card = QFrame()
        gg_card.setProperty("class", "stat-card")
        gg_lay = QVBoxLayout(gg_card)
        gg_lay.setContentsMargins(14, 12, 14, 12)
        gg_lay.setSpacing(6)

        gg_head = QHBoxLayout()
        gg_icon = QLabel("⚡")
        gg_icon.setStyleSheet("font-size: 20px;")
        gg_title = QLabel("GhostGate™ Syscall Evasion & Stack Telemetry")
        gg_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #a371f7;")
        gg_head.addWidget(gg_icon)
        gg_head.addWidget(gg_title, stretch=1)

        self.btn_gg_audit = QPushButton("Audit Threads Now")
        self.btn_gg_audit.setProperty("class", "suggested-action")
        self.btn_gg_audit.clicked.connect(self._run_ghostgate_audit)
        gg_head.addWidget(self.btn_gg_audit)
        gg_lay.addLayout(gg_head)

        self.lbl_gg_status = QLabel("RIP-Telemetry: 0 threads audited • 0 unbacked callers detected")
        self.lbl_gg_status.setProperty("class", "subtitle-text")
        self.lbl_gg_status.setStyleSheet("font-size: 11px;")
        gg_lay.addWidget(self.lbl_gg_status)

        gg_btn_row = QHBoxLayout()
        btn_gg_findings = QPushButton("📋 View Evasion Findings")
        btn_gg_findings.clicked.connect(self._dialog_ghostgate_findings)
        gg_btn_row.addWidget(btn_gg_findings)
        gg_lay.addLayout(gg_btn_row)
        novel_av_box.addWidget(gg_card)

        layout.addLayout(novel_av_box)

        # ── Quarantined Items Table ──
        q_card = QFrame()
        q_card.setProperty("class", "stat-card")
        q_card.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        q_lay = QVBoxLayout(q_card)

        q_head = QHBoxLayout()
        q_title = QLabel("Quarantine Vault (Isolated Files)")
        q_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        q_head.addWidget(q_title, stretch=1)

        btn_expand_q = QPushButton("↕ +200px")
        btn_expand_q.setToolTip("Expand the Quarantine Vault list vertically by 200px (or drag the handle below as tall as you want)")
        btn_expand_q.clicked.connect(lambda _=False: self._expand_quarantine_by(200))
        q_head.addWidget(btn_expand_q)

        btn_fit_q = QPushButton("↕ Fit All")
        btn_fit_q.setToolTip("Resize the Quarantine Vault list to fit all quarantined rows (or double-click the resize handle)")
        btn_fit_q.clicked.connect(lambda _=False: self._fit_quarantine_height())
        q_head.addWidget(btn_fit_q)

        btn_refresh_q = QPushButton("Refresh")
        btn_refresh_q.clicked.connect(lambda _=False: self.refresh_quarantine(force=True))
        q_head.addWidget(btn_refresh_q)
        q_lay.addLayout(q_head)

        saved_q_height = 360
        if hasattr(self.main_win, "profiles") and self.main_win.profiles:
            try:
                saved_q_height = int(self.main_win.profiles.get_setting("quarantine_table_height", 360) or 360)
            except (TypeError, ValueError):
                saved_q_height = 360
        saved_q_height = max(220, saved_q_height)

        self.table_q = QTableWidget(0, 7)
        self.table_q.setHorizontalHeaderLabels([
            "Select", "Threat Name", "Original Path", "Severity", "Digital Signature", "Quarantined At", "Action"
        ])
        qh = self.table_q.horizontalHeader()
        qh.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        qh.resizeSection(0, 64)
        qh.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        qh.resizeSection(1, 200)
        qh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        qh.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
        qh.resizeSection(3, 86)
        qh.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        qh.resizeSection(4, 145)
        qh.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        qh.resizeSection(5, 155)
        qh.setSectionResizeMode(6, QHeaderView.ResizeMode.Fixed)
        qh.resizeSection(6, 105)
        qh.setMinimumSectionSize(60)
        self.table_q.verticalHeader().setDefaultSectionSize(36)
        self.table_q.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table_q.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.table_q.setMaximumHeight(16777215)
        self.table_q.setMinimumHeight(saved_q_height)
        self.table_q.cellDoubleClicked.connect(lambda r, c: self._inspect_selected())
        self.table_q.cellClicked.connect(self._on_table_cell_clicked)
        q_lay.addWidget(self.table_q, stretch=1)

        self._q_resize_handle = _VerticalResizeHandle(
            self.table_q,
            on_resized=self._on_quarantine_resized,
            on_double_click=self._fit_quarantine_height,
            min_height=220,
        )
        q_lay.addWidget(self._q_resize_handle)

        # Actions on quarantine
        q_actions = QHBoxLayout()
        q_actions.setSpacing(8)

        btn_select_all = QPushButton("☑ Select / Deselect All")
        btn_select_all.setToolTip("Toggle selection of all threats in the quarantine vault")
        btn_select_all.clicked.connect(self._toggle_select_all_quarantine)

        btn_inspect = QPushButton("🔍 Inspect Threat Details")
        btn_inspect.clicked.connect(self._inspect_selected)

        btn_restore = QPushButton("🔄 Restore Selected")
        btn_restore.setProperty("class", "suggested-action")
        btn_restore.setToolTip("Restore selected threats back to original paths and whitelist them against re-quarantine")
        btn_restore.clicked.connect(self._restore_selected)

        btn_delete = QPushButton("🗑️ Delete Selected Permanently")
        btn_delete.setProperty("class", "destructive-action")
        btn_delete.setToolTip("Permanently destroy selected infected files from quarantine vault")
        btn_delete.clicked.connect(self._delete_selected)

        q_actions.addWidget(btn_select_all)
        q_actions.addWidget(btn_inspect)
        q_actions.addWidget(btn_restore)
        q_actions.addWidget(btn_delete)
        q_lay.addLayout(q_actions)

        layout.addWidget(q_card, stretch=1)
        self.setWidget(container)

    def _set_quarantine_height(self, height: int, persist: bool = False):
        """Set Quarantine Vault table height without an upper cap and optionally save it."""
        target_h = max(220, int(height))
        self.table_q.setMaximumHeight(16777215)
        self.table_q.setMinimumHeight(target_h)
        if persist and hasattr(self.main_win, "profiles") and self.main_win.profiles:
            self.main_win.profiles.update_settings({"quarantine_table_height": target_h})

    def _on_quarantine_resized(self, height: int, final: bool = False):
        """Keep the resize handle scrolled into view during drag and save on release."""
        if final:
            self._set_quarantine_height(height, persist=True)
        if hasattr(self, "_q_resize_handle") and self._q_resize_handle:
            self.ensureWidgetVisible(self._q_resize_handle, 0, 24)

    def _expand_quarantine_by(self, delta: int = 200):
        """Expand the Quarantine Vault table vertically by delta pixels."""
        current_h = max(self.table_q.height(), self.table_q.minimumHeight(), 220)
        self._set_quarantine_height(current_h + int(delta), persist=True)
        if hasattr(self, "_q_resize_handle") and self._q_resize_handle:
            self.ensureWidgetVisible(self._q_resize_handle, 0, 24)

    def _fit_quarantine_height(self):
        """Resize the Quarantine Vault table to fit every isolated file row cleanly."""
        row_count = self.table_q.rowCount()
        header_h = max(32, self.table_q.horizontalHeader().height() or self.table_q.horizontalHeader().sizeHint().height())
        if row_count <= 0:
            target_h = 360
        else:
            rows_h = sum(max(36, self.table_q.rowHeight(r)) for r in range(row_count))
            target_h = max(360, header_h + rows_h + 18)
        self._set_quarantine_height(target_h, persist=True)
        if hasattr(self, "_q_resize_handle") and self._q_resize_handle:
            self.ensureWidgetVisible(self._q_resize_handle, 0, 24)

    def _set_scan_buttons_enabled(self, enabled: bool):
        for btn in [
            getattr(self, 'btn_quick', None),
            getattr(self, 'btn_system', None),
            getattr(self, 'btn_custom', None),
            getattr(self, 'btn_rootkit', None),
            getattr(self, 'btn_chronostasis', None),
            getattr(self, 'btn_mem', None),
            getattr(self, 'btn_offline', None),
        ]:
            if btn:
                btn.setEnabled(enabled)

    def _on_scan_progress(self, pct: int, path: str):
        self.progress_bar.setValue(max(0, min(100, pct)))
        q_cnt = getattr(self, '_scan_quarantined_count', 0)
        d_cnt = getattr(self, '_scan_detected_count', 0)
        suffix = f"  •  ⚠️ {q_cnt} quarantined" if q_cnt > 0 else (f"  •  ⚠️ {d_cnt} threat(s) detected" if d_cnt > 0 else "")
        if path.startswith(("Process:", "Indexing:", "Scan complete", "Verifying", "Checking", "Starting")):
            self.lbl_scan_file.setText(f"{path}{suffix}")
        else:
            self.lbl_scan_file.setText(f"Scanning: {path}{suffix}")
        if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar and pct != getattr(self, '_last_taskbar_pct', -1):
            self._last_taskbar_pct = pct
            self.main_win.taskbar.set_progress(pct, 100)

    def _flush_deferred_quarantine_refresh(self):
        if not getattr(self, '_q_refresh_pending', False):
            return
        self._q_refresh_pending = False
        self.refresh_quarantine(force=True)
        if self.table_q.rowCount() > 0:
            chk = self.table_q.item(0, 0)
            if chk:
                chk.setCheckState(Qt.CheckState.Checked)

    def _on_threat_detected(self, threat_name: str, file_path: str, quarantined: bool):
        """Immediately updates Quarantine Vault and status banner live during any active scan."""
        self._scan_detected_count = getattr(self, '_scan_detected_count', 0) + 1
        if quarantined:
            self._scan_quarantined_count = getattr(self, '_scan_quarantined_count', 0) + 1
            if HAS_PYQT6 and not getattr(self, '_q_refresh_pending', False):
                self._q_refresh_pending = True
                QTimer.singleShot(150, self._flush_deferred_quarantine_refresh)
        q_cnt = getattr(self, '_scan_quarantined_count', 0)
        if quarantined:
            self.lbl_av_title.setText(f"⚠️ Scanning — {q_cnt} Threat(s) Isolated in Quarantine")
            self.lbl_av_icon.setText("⚠️")
            repolish_widget(self.banner, "hero-warning")
        else:
            self.lbl_scan_file.setText(f"⚠️ Detected: {threat_name} ({file_path})")
        if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
            self.main_win.taskbar.set_state(TBPF_ERROR)

    def _on_scan_finished(self, threat_count: int):
        self._scan_in_progress = False
        self._q_refresh_pending = False
        self._last_taskbar_pct = -1
        self._set_scan_buttons_enabled(True)
        self.btn_cancel.setEnabled(False)
        was_cancelled = self._cancel_scan.is_set()
        q_cnt = getattr(self, '_scan_quarantined_count', 0)
        from_ctx = getattr(self, '_scan_from_context_menu', False)
        targets = list(getattr(self, '_scan_targets', []))
        summary = dict(getattr(self, '_scan_summary', {}))
        if was_cancelled:
            self.progress_bar.setValue(0)
            total_scanned = getattr(self, '_total_scanned_items', 0)
            msg = f"Scan stopped by user ({total_scanned} items inspected"
            if q_cnt > 0:
                msg += f", {q_cnt} threat(s) quarantined"
            msg += ")."
            self.lbl_scan_file.setText(msg)
            if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
                self.main_win.taskbar.clear()
            self.refresh_quarantine(force=True)
            return

        self.progress_bar.setValue(100)
        pending_reboot_cnt = getattr(self, '_scan_pending_reboot_count', 0)
        failed_q = list(getattr(self, '_scan_failed_quarantines', []))
        total_scanned = getattr(self, '_total_scanned_items', 0)
        skipped_cnt = int(summary.get("skipped", 0))
        missing_targets = list(summary.get("missing", []))
        if threat_count > 0:
            if failed_q:
                first_name, first_path, first_err = failed_q[0]
                self.lbl_scan_file.setText(
                    f"⚠️ Scan finished: {len(failed_q)} threat(s) could NOT be quarantined ({q_cnt} isolated). "
                    f"Latest error: {first_err or 'File locked/access denied'}."
                )
            elif pending_reboot_cnt > 0:
                self.lbl_scan_file.setText(
                    f"⚠️ Scan finished. {q_cnt} threat(s) quarantined ({pending_reboot_cnt} locked file(s) scheduled for removal on reboot)."
                )
            elif q_cnt > 0 and q_cnt < threat_count:
                self.lbl_scan_file.setText(
                    f"⚠️ Scan finished. Detected {threat_count} threat(s) ({q_cnt} isolated in Quarantine Vault). "
                    f"Check Event Log for non-file detections."
                )
            elif q_cnt > 0:
                self.lbl_scan_file.setText(
                    f"⚠️ Scan finished. Detected & isolated {q_cnt} threat(s). "
                    f"Click checkbox next to threat name in Quarantine Vault to restore."
                )
            else:
                self.lbl_scan_file.setText(
                    f"⚠️ Scan finished. Detected {threat_count} non-file/protected threat(s) (see Event Log)."
                )
            if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
                self.main_win.taskbar.set_state(TBPF_ERROR)
        else:
            if missing_targets and total_scanned == 0 and skipped_cnt == 0:
                self.lbl_scan_file.setText(f"⚠️ Scan target not found: {missing_targets[0]}")
            elif skipped_cnt > 0 and total_scanned == 0:
                self.lbl_scan_file.setText("Scan skipped: Target is excluded or protected program data.")
            elif total_scanned > 0:
                self.lbl_scan_file.setText(f"Scan finished. Clean ({total_scanned} items inspected) — No threats found.")
            else:
                self.lbl_scan_file.setText("Scan finished. Clean — No threats found (All files clean or properly validated).")
            if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
                self.main_win.taskbar.clear()
        self.refresh_quarantine(force=True)
        if q_cnt > 0:
            for r in range(min(q_cnt, self.table_q.rowCount())):
                chk = self.table_q.item(r, 0)
                if chk:
                    chk.setCheckState(Qt.CheckState.Checked)
        if failed_q:
            details = "\n".join(
                f"• {tname}: {fpath}\n  Reason: {err or 'Locked or insufficient permissions'}"
                for tname, fpath, err in failed_q[:5]
            )
            QMessageBox.warning(
                self,
                "Quarantine Action Incomplete",
                f"{len(failed_q)} detected threat(s) could not be quarantined and may still exist on disk:\n\n"
                f"{details}\n\n"
                f"Tip: Close any program using the file, run Crazy Alchemy as Administrator, or use Offline Reboot Scan."
            )
        elif pending_reboot_cnt > 0:
            QMessageBox.information(
                self,
                "Reboot Required to Complete Quarantine",
                f"{pending_reboot_cnt} detected threat file(s) were encrypted into the Quarantine Vault, "
                f"but Windows has locked the original file(s) until restart.\n\n"
                f"Removal is scheduled automatically on your next reboot."
            )
        elif from_ctx:
            target_label = targets[0] if len(targets) == 1 else f"{len(targets)} selected target(s)"
            if missing_targets and total_scanned == 0 and skipped_cnt == 0:
                QMessageBox.warning(
                    self,
                    "Scan Target Not Found",
                    f"Crazy Alchemy could not find the requested scan target:\n\n{missing_targets[0]}",
                )
            elif threat_count > 0:
                QMessageBox.warning(
                    self,
                    "Crazy Alchemy Scan Complete — Threats Detected",
                    f"Target: {target_label}\n\n"
                    f"Threats detected: {threat_count}\n"
                    f"Quarantined cleanly: {q_cnt}\n"
                    f"Items inspected: {total_scanned}",
                )
            elif skipped_cnt > 0 and total_scanned == 0:
                QMessageBox.information(
                    self,
                    "Crazy Alchemy Scan Complete — Skipped",
                    f"Target was skipped because it matches an exclusion rule or protected program asset:\n\n{target_label}",
                )
            else:
                QMessageBox.information(
                    self,
                    "Crazy Alchemy Scan Complete — Clean",
                    f"Target scanned:\n{target_label}\n\n"
                    f"Result: No threats found ({max(1, total_scanned) if total_scanned else 0} item(s) inspected).",
                )

    def _get_downloads_dir(self) -> str:
        """Resolves the user's Downloads directory across Windows and Linux environments."""
        if sys.platform == "win32":
            try:
                import winreg
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders") as k:
                    val, _ = winreg.QueryValueEx(k, "{374DE290-123F-4565-9164-39C4925E467B}")
                    expanded = os.path.expandvars(val)
                    if os.path.isdir(expanded):
                        return expanded
            except Exception:
                pass
        std = os.path.expanduser("~/Downloads")
        return std if os.path.exists(std) else os.path.expanduser("~")

    def start_quick_scan(self):
        hotspots = self.av_engine.get_quick_scan_hotspots()
        if not hotspots:
            hotspots = [self._get_downloads_dir()]
        self.lbl_scan_file.setText("Starting Quick Scan (Active Processes & Threat Hotspots)...")
        self._start_scan_multi_thread(hotspots, scan_type="quick")

    def start_system_scan(self):
        targets = self.av_engine.get_system_scan_targets()
        self.lbl_scan_file.setText("Starting Full Deep System Scan across all OS volumes...")
        self._start_scan_multi_thread(targets, scan_type="system")

    def _dialog_custom_drives_scan(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("Custom Antivirus Drive & Folder Scanner")
        dialog.setMinimumWidth(540)
        d_lay = QVBoxLayout(dialog)
        d_lay.setSpacing(12)

        lbl_head = QLabel("💽 Select Drives & Folders to Scan:")
        lbl_head.setStyleSheet("font-size: 14px; font-weight: bold;")
        d_lay.addWidget(lbl_head)

        lbl_desc = QLabel(
            "Select any mounted fixed partition, secondary drive, removable USB flash storage, "
            "or add custom folders to include in this antivirus scan:"
        )
        lbl_desc.setProperty("class", "subtitle-text")
        lbl_desc.setStyleSheet("font-size: 11px;")
        lbl_desc.setWordWrap(True)
        d_lay.addWidget(lbl_desc)

        # Drive list
        drives_card = QFrame()
        drives_card.setProperty("class", "stat-card")
        dc_lay = QVBoxLayout(drives_card)
        dc_lay.setSpacing(8)

        lbl_d_title = QLabel("Detected Storage Volumes:")
        lbl_d_title.setStyleSheet("font-weight: bold;")
        dc_lay.addWidget(lbl_d_title)

        drive_checkboxes = {}
        avail_drives = self.av_engine.get_available_drives()
        for d in avail_drives:
            mp = d["mountpoint"]
            label = f"{mp} ({d['fstype']}) — {d['total_gb']} GB total, {d['free_gb']} GB free [{d['drive_type']}]"
            chk = QCheckBox(label)
            if "C:" in mp.upper() or mp == "/":
                chk.setChecked(True)
            drive_checkboxes[mp] = chk
            dc_lay.addWidget(chk)

        d_lay.addWidget(drives_card)

        # Custom folders section
        f_card = QFrame()
        f_card.setProperty("class", "stat-card")
        fc_lay = QVBoxLayout(f_card)
        fc_lay.setSpacing(6)

        lbl_f_title = QLabel("Additional Custom Folders:")
        lbl_f_title.setStyleSheet("font-weight: bold;")
        fc_lay.addWidget(lbl_f_title)

        list_folders = QListWidget()
        list_folders.setMaximumHeight(90)
        fc_lay.addWidget(list_folders)

        f_btn_row = QHBoxLayout()
        btn_add_folder = QPushButton("+ Add Custom Folder")
        btn_rm_folder = QPushButton("Remove Selected Folder")

        def _add_f():
            chosen = QFileDialog.getExistingDirectory(dialog, "Select Folder to Scan")
            if chosen and chosen not in [list_folders.item(i).text() for i in range(list_folders.count())]:
                list_folders.addItem(chosen)

        def _rm_f():
            row = list_folders.currentRow()
            if row >= 0:
                list_folders.takeItem(row)

        btn_add_folder.clicked.connect(_add_f)
        btn_rm_folder.clicked.connect(_rm_f)
        f_btn_row.addWidget(btn_add_folder)
        f_btn_row.addWidget(btn_rm_folder)
        fc_lay.addLayout(f_btn_row)
        d_lay.addWidget(f_card)

        btn_box = QHBoxLayout()
        btn_box.addStretch()
        btn_start = QPushButton("🚀 Start Custom Scan")
        btn_start.setProperty("class", "suggested-action")
        btn_cancel = QPushButton("Cancel")
        btn_start.clicked.connect(dialog.accept)
        btn_cancel.clicked.connect(dialog.reject)
        btn_box.addWidget(btn_cancel)
        btn_box.addWidget(btn_start)
        d_lay.addLayout(btn_box)

        if dialog.exec() == QDialog.DialogCode.Accepted:
            selected_paths = []
            for mp, chk in drive_checkboxes.items():
                if chk.isChecked():
                    selected_paths.append(mp)
            for i in range(list_folders.count()):
                selected_paths.append(list_folders.item(i).text())

            if selected_paths:
                self._start_scan_multi_thread(selected_paths)
            else:
                QMessageBox.warning(self, "No Targets Selected", "Please select at least one drive or folder to scan.")

    def _begin_scan_ui(
        self,
        initial_status: Optional[str] = None,
        from_context_menu: bool = False,
        scan_targets: Optional[List[str]] = None,
    ) -> bool:
        if getattr(self, "_scan_in_progress", False):
            return False
        self._cancel_scan.clear()
        self._scan_in_progress = True
        self._q_refresh_pending = False
        self._last_taskbar_pct = -1
        self._scan_from_context_menu = bool(from_context_menu)
        self._scan_targets = [str(t) for t in (scan_targets or []) if t]
        self._scan_summary = {"inspected": 0, "skipped": 0, "missing": []}
        self._set_scan_buttons_enabled(False)
        self.btn_cancel.setEnabled(True)
        self.progress_bar.setValue(0)
        self._total_scanned_items = 0
        self._scan_quarantined_count = 0
        self._scan_detected_count = 0
        self._scan_pending_reboot_count = 0
        self._scan_failed_quarantines = []
        self.lbl_scan_file.setStyleSheet("")
        if initial_status:
            self.lbl_scan_file.setText(initial_status)
        if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
            self.main_win.taskbar.set_state(TBPF_NORMAL)
        return True

    def _pause_trapnet_for_scan(self) -> bool:
        """Temporarily pauses TrapNet decoy listeners during active scans when configured."""
        try:
            profiles = getattr(self.main_win, 'profiles', None)
            if profiles and not profiles.get_setting("honeypot_pause_during_scans", True):
                return False
            hp = getattr(self.main_win, 'honeypot_mgr', None)
            if hp and hasattr(hp, 'pause_for_scan'):
                return hp.pause_for_scan()
        except Exception:
            pass
        return False

    def _resume_trapnet_after_scan(self, paused: bool):
        if not paused:
            return
        try:
            hp = getattr(self.main_win, 'honeypot_mgr', None)
            if hp and hasattr(hp, 'resume_after_scan'):
                hp.resume_after_scan()
        except Exception:
            pass

    def _handle_scan_threat(self, threat, event_quarantined: str, event_detected: str, log_msg: str):
        with self._threat_cb_lock:
            quarantined = self.av_engine.quarantine.quarantine_file(threat.file_path, threat)
            removal_mode = getattr(self.av_engine.quarantine, "last_removal_mode", "")
            q_err = getattr(self.av_engine.quarantine, "last_error", "")
            sev = "critical" if threat.severity == "critical" else "warning"

            if quarantined:
                if removal_mode == "pending_reboot":
                    self._scan_pending_reboot_count = getattr(self, '_scan_pending_reboot_count', 0) + 1
                    final_msg = f"{log_msg} (Reboot required to delete OS-locked original)"
                else:
                    final_msg = log_msg
            else:
                fpath = str(getattr(threat, "file_path", "") or "")
                if fpath and not fpath.startswith(("Memory://", r"\\.\PhysicalDrive")):
                    failed_list = getattr(self, '_scan_failed_quarantines', None)
                    if failed_list is None:
                        self._scan_failed_quarantines = []
                        failed_list = self._scan_failed_quarantines
                    failed_list.append((str(threat.threat_name), fpath, q_err))
                final_msg = f"Detected (Not Quarantined): {threat.threat_name} in {fpath}" + (f" — {q_err}" if q_err else "")

        self.main_win.fw_logger.log_event(
            event_quarantined if quarantined else event_detected,
            sev,
            final_msg
        )
        if hasattr(self.main_win, "dispatch_plugin_hook"):
            self.main_win.dispatch_plugin_hook("on_threat_detected", threat)
        elif getattr(self.main_win, "plugin_manager", None):
            try:
                self.main_win.plugin_manager.dispatch_hook("on_threat_detected", threat)
            except Exception:
                pass
        if HAS_PYQT6 and self.threat_detected:
            self.threat_detected.emit(str(threat.threat_name), str(threat.file_path), bool(quarantined))

    def start_rootkit_scan(self):
        if not self._begin_scan_ui("Initializing Rootkit & Bootkit Deep Analysis..."):
            return

        def worker():
            threats = []
            trapnet_paused = self._pause_trapnet_for_scan()
            try:
                def on_progress(cur, total, msg):
                    self._total_scanned_items += 1
                    pct = int((cur / max(1, total)) * 100)
                    if HAS_PYQT6 and self.scan_progress:
                        self.scan_progress.emit(pct, msg)

                def on_threat(threat):
                    self._handle_scan_threat(
                        threat, "rootkit_quarantined", "rootkit_detected",
                        f"Rootkit Threat: {threat.threat_name} in {threat.file_path}"
                    )

                threats = self.av_engine.scan_rootkits(
                    progress_cb=on_progress,
                    threat_cb=on_threat,
                    cancel_event=self._cancel_scan
                )
            except Exception as e:
                logger.error(f"Error during rootkit scan: {e}", exc_info=True)
            finally:
                self._resume_trapnet_after_scan(trapnet_paused)
                if HAS_PYQT6 and self.scan_finished:
                    self.scan_finished.emit(len(threats))

        threading.Thread(target=worker, daemon=True, name="av-rootkit-scan").start()

    def start_chronostasis_scan(self):
        if not self._begin_scan_ui("Initializing ChronoStasis™ Latent Threat & Stego-Polyglot Scan..."):
            return

        def worker():
            threats = []
            trapnet_paused = self._pause_trapnet_for_scan()
            try:
                def on_progress(cur, total, msg):
                    self._total_scanned_items += 1
                    pct = int((cur / max(1, total)) * 100)
                    if HAS_PYQT6 and self.scan_progress:
                        self.scan_progress.emit(pct, msg)

                def on_threat(threat):
                    self._handle_scan_threat(
                        threat, "chronostasis_quarantined", "chronostasis_detected",
                        f"ChronoStasis™ Threat: {threat.threat_name} in {threat.file_path}"
                    )

                threats = self.av_engine.scan_chronostasis_latent(
                    progress_cb=on_progress,
                    threat_cb=on_threat,
                    cancel_event=self._cancel_scan
                )
            except Exception as e:
                logger.error(f"Error during chronostasis scan: {e}", exc_info=True)
            finally:
                self._resume_trapnet_after_scan(trapnet_paused)
                if HAS_PYQT6 and self.scan_finished:
                    self.scan_finished.emit(len(threats))

        threading.Thread(target=worker, daemon=True, name="av-chronostasis-scan").start()

    def _start_custom_scan(self):
        folder = QFileDialog.getExistingDirectory(self, "Select Folder to Scan with Crazy Alchemy Antivirus")
        if folder:
            self._start_scan_thread(folder)

    def _start_scan_multi_thread(
        self,
        target_dirs: List[str],
        scan_type: str = "custom",
        from_context_menu: bool = False,
    ):
        if not self._begin_scan_ui(from_context_menu=from_context_menu, scan_targets=target_dirs):
            return

        def worker():
            total_threats = []
            trapnet_paused = self._pause_trapnet_for_scan()
            agg_summary = {"inspected": 0, "skipped": 0, "missing": []}
            try:
                # If quick scan, inspect running processes first for rapid high-value coverage
                if scan_type == "quick":
                    last_proc_cur = 0
                    def on_proc_threat(threat):
                        self._handle_scan_threat(
                            threat, "process_threat_quarantined", "process_threat_detected",
                            f"Process Threat: {threat.threat_name} (PID: {threat.pid}) in {threat.file_path}"
                        )

                    def on_proc_progress(cur, total, path):
                        nonlocal last_proc_cur
                        if cur > last_proc_cur:
                            self._total_scanned_items += (cur - last_proc_cur)
                            last_proc_cur = cur
                        pct = int((cur / max(1, total)) * 25)
                        if HAS_PYQT6 and self.scan_progress:
                            self.scan_progress.emit(min(25, pct), f"Process: {path}")

                    proc_threats = self.av_engine.scan_running_processes(
                        progress_cb=on_proc_progress,
                        threat_cb=on_proc_threat,
                        cancel_event=self._cancel_scan
                    )
                    total_threats.extend(proc_threats)

                base_pct = 25 if scan_type == "quick" else 0
                avail_pct = 75 if scan_type == "quick" else 100
                num_targets = max(1, len(target_dirs))

                for i, target_dir in enumerate(target_dirs):
                    if self._cancel_scan.is_set():
                        break

                    last_dir_cur = 0
                    def on_progress(cur, total, path):
                        nonlocal last_dir_cur
                        if cur > last_dir_cur:
                            self._total_scanned_items += (cur - last_dir_cur)
                            last_dir_cur = cur
                        dir_pct = (cur / max(1, total)) if total > 0 else 0.0
                        overall_pct = base_pct + int(((i + dir_pct) / num_targets) * avail_pct)
                        if HAS_PYQT6 and self.scan_progress:
                            self.scan_progress.emit(min(99, overall_pct), path)

                    def on_threat(threat):
                        self._handle_scan_threat(
                            threat, "malware_quarantined", "malware_detected",
                            f"Detected & Quarantined: {threat.threat_name} in {threat.file_path}"
                        )

                    threats = self.av_engine.scan_directory(
                        target_dir,
                        progress_cb=on_progress,
                        threat_cb=on_threat,
                        cancel_event=self._cancel_scan
                    )
                    total_threats.extend(threats)
                    if hasattr(self.av_engine, "get_last_scan_summary"):
                        dir_sum = self.av_engine.get_last_scan_summary()
                        agg_summary["inspected"] += int(dir_sum.get("inspected", 0))
                        agg_summary["skipped"] += int(dir_sum.get("skipped", 0))
                        agg_summary["missing"].extend(dir_sum.get("missing", []))
            except Exception as e:
                logger.error(f"Error during threat scan: {e}", exc_info=True)
            finally:
                self._scan_summary = agg_summary
                self._resume_trapnet_after_scan(trapnet_paused)
                if HAS_PYQT6 and self.scan_finished:
                    self.scan_finished.emit(len(total_threats))

        threading.Thread(target=worker, daemon=True, name="av-scan-worker").start()

    def _start_process_scan(self):
        if not self._begin_scan_ui("Scanning active process memory and executable modules..."):
            return

        def worker():
            threats = []
            trapnet_paused = self._pause_trapnet_for_scan()
            try:
                def on_threat(threat):
                    self._handle_scan_threat(
                        threat, "process_threat_quarantined", "process_threat_detected",
                        f"Process Threat: {threat.threat_name} (PID: {threat.pid}) in {threat.file_path}"
                    )

                def on_progress(cur, total, path):
                    self._total_scanned_items += 1
                    pct = int((cur / max(1, total)) * 100)
                    if HAS_PYQT6 and self.scan_progress:
                        self.scan_progress.emit(min(99, pct), f"Process: {path}")

                threats = self.av_engine.scan_running_processes(
                    progress_cb=on_progress,
                    threat_cb=on_threat,
                    cancel_event=self._cancel_scan
                )
            except Exception as e:
                logger.error(f"Error during process scan: {e}", exc_info=True)
            finally:
                self._resume_trapnet_after_scan(trapnet_paused)
                if HAS_PYQT6 and self.scan_finished:
                    self.scan_finished.emit(len(threats))

        threading.Thread(target=worker, daemon=True, name="av-proc-scan").start()

    def _dialog_hash_lookup(self):
        hash_str, ok = QInputDialog.getText(
            self, "Threat Intelligence Hash Lookup",
            "Enter binary SHA-256 or MD5 hash to query against local & online threat databases:"
        )
        if ok and hash_str.strip():
            target = hash_str.strip()
            curr_key = (
                (self.updater.get_api_key() if self.updater else "")
                or (
                    self.main_win.profiles.get_threat_feed_api_key()
                    if hasattr(self.main_win, "profiles") and hasattr(self.main_win.profiles, "get_threat_feed_api_key")
                    else (
                        self.main_win.profiles.get_setting("malwarebazaar_api_key", "")
                        or self.main_win.profiles.get_setting("abuse_ch_api_key", "")
                        if hasattr(self.main_win, "profiles") else ""
                    )
                )
                or ""
            )
            self.lbl_scan_file.setText(f"Querying threat intelligence for hash {target[:16]}...")

            def lookup_worker():
                try:
                    match = self.av_engine.lookup_hash(target, online_check=True, api_key=curr_key)
                except Exception as exc:
                    logger.debug(f"Hash lookup error: {exc}")
                    match = None
                if HAS_PYQT6 and self.hash_lookup_finished:
                    self.hash_lookup_finished.emit(target, match, curr_key)

            threading.Thread(target=lookup_worker, daemon=True, name="av-hash-lookup").start()

    def _on_hash_lookup_finished(self, target: str, match: Any, curr_key: str):
        self.lbl_scan_file.setText("Hash intelligence query completed.")
        if match:
            src = match.get('source', 'Malware Database')
            is_online = "Online" in src or "API" in src
            tag = " (Verified Online Intelligence)" if is_online else " (Local Database Match)"
            cache_note = "\n\nThe confirmed threat definition has been cached in your local signature database." if is_online else ""
            QMessageBox.warning(
                self, "Threat Identified",
                f"⚠️ MALICIOUS MATCH IDENTIFIED!{tag}\n\n"
                f"Threat Name: {match.get('threat_name')}\n"
                f"Malware Family: {match.get('malware_family', match.get('threat_name'))}\n"
                f"Threat Category: {match.get('threat_category', 'Malware')}\n"
                f"Severity Level: {match.get('severity', 'high').upper()}\n"
                f"Intelligence Source: {src}\n"
                f"Queried Hash: {target}"
                f"{cache_note}"
            )
        else:
            stats = self.updater.get_stats() if self.updater else {}
            total_sigs = stats.get('total_signatures', 0)
            repo_info = "authenticated Abuse.ch repositories (MalwareBazaar, ThreatFox, URLhaus)" if curr_key else "Abuse.ch repositories and community feeds"
            QMessageBox.information(
                self, "Hash Clean",
                f"✅ No threat match found for hash:\n{target}\n\n"
                f"The hash was verified clean across the local signature database ({total_sigs:,} records) "
                f"and {repo_info}."
            )

    def _dialog_api_key(self):
        if not self.main_win.authorize_admin_change("configure Threat Intelligence Auth-Key"):
            return
        curr_key = (
            (self.updater.get_api_key() if self.updater else "")
            or (
                self.main_win.profiles.get_threat_feed_api_key()
                if hasattr(self.main_win, "profiles") and hasattr(self.main_win.profiles, "get_threat_feed_api_key")
                else (self.main_win.profiles.get_setting("malwarebazaar_api_key", "") if hasattr(self.main_win, "profiles") else "")
            )
            or ""
        )
        masked = f"{curr_key[:6]}...{curr_key[-4:]}" if len(curr_key) > 10 else (curr_key if curr_key else "None (Using Verified Community Mirror)")
        key, ok = QInputDialog.getText(
            self, "Threat Intelligence Auth-Key",
            f"Enter your Abuse.ch / MalwareBazaar Auth-Key (from auth.abuse.ch):\n"
            f"Current status: {masked}\n\n"
            f"Note: This single Auth-Key authenticates BOTH MalwareBazaar/ThreatFox file signatures\n"
            f"and live Abuse.ch (ThreatFox / URLhaus) malware domain blocking feeds.\n"
            f"Leaving this blank is completely fine! Crazy Alchemy automatically synchronizes\n"
            f"via verified high-speed threat intelligence mirrors without requiring a key.",
            text=curr_key
        )
        if ok:
            if hasattr(self.main_win, "profiles") and hasattr(self.main_win.profiles, "set_threat_feed_api_key"):
                clean_key = self.main_win.profiles.set_threat_feed_api_key(key)
            else:
                clean_key = "".join(key.split()).strip('"\' ')
                if hasattr(self.main_win, "profiles"):
                    self.main_win.profiles.update_settings({
                        "malwarebazaar_api_key": clean_key,
                        "abuse_ch_api_key": clean_key
                    })

            if self.updater:
                # Pass wake=False so manual sync started below doesn't race auto-update thread into 2x full.csv.zip downloads
                try:
                    self.updater.set_api_key(clean_key, wake=False)
                except TypeError:
                    self.updater.set_api_key(clean_key)
            if hasattr(self, 'av_engine') and self.av_engine:
                self.av_engine.set_api_key(clean_key)
            if hasattr(self.main_win, 'av_engine') and self.main_win.av_engine:
                self.main_win.av_engine.set_api_key(clean_key)
            if hasattr(self.main_win, "browser_shield") and self.main_win.browser_shield:
                self.main_win.browser_shield.set_api_key(clean_key)
                threading.Thread(target=self.main_win.browser_shield.sync_abuse_ch_domains, kwargs={"force": True}, daemon=True).start()
            if clean_key:
                QMessageBox.information(
                    self, "Auth-Key Configured",
                    "Abuse.ch Auth-Key saved successfully!\n"
                    "Starting authenticated database synchronization now."
                )
                if self.updater and not getattr(self, "_is_updating", False):
                    if hasattr(self.updater, "_needs_initial_full_sync") and self.updater._needs_initial_full_sync():
                        self._run_full_update()
                    else:
                        self._run_online_update()
            else:
                QMessageBox.information(
                    self, "Community Mirror Mode Active",
                    "Auth-Key cleared. Crazy Alchemy will synchronize via verified high-speed community mirrors."
                )

    def _on_table_cell_clicked(self, row: int, col: int):
        if col != 0 and col != 6:
            chk_item = self.table_q.item(row, 0)
            if chk_item:
                new_state = Qt.CheckState.Unchecked if chk_item.checkState() == Qt.CheckState.Checked else Qt.CheckState.Checked
                chk_item.setCheckState(new_state)

    def _toggle_select_all_quarantine(self):
        total = self.table_q.rowCount()
        if total == 0:
            return
        any_unchecked = any(
            self.table_q.item(r, 0) and self.table_q.item(r, 0).checkState() != Qt.CheckState.Checked
            for r in range(total)
        )
        new_state = Qt.CheckState.Checked if any_unchecked else Qt.CheckState.Unchecked
        for r in range(total):
            item = self.table_q.item(r, 0)
            if item:
                item.setCheckState(new_state)

    def _inspect_selected(self):
        row = self.table_q.currentRow()
        if row < 0:
            for r in range(self.table_q.rowCount()):
                chk = self.table_q.item(r, 0)
                if chk and chk.checkState() == Qt.CheckState.Checked:
                    row = r
                    break
        if row < 0:
            QMessageBox.information(self, "No Selection", "Please select or check an item from the quarantine vault to inspect.")
            return

        chk_item = self.table_q.item(row, 0)
        item_id = chk_item.data(Qt.ItemDataRole.UserRole) if chk_item else None
        items = self.av_engine.quarantine.list_quarantined()
        target = None
        for itm in items:
            if itm.get("id") == item_id:
                target = itm
                break
        if not target and items and row < len(items):
            target = items[row]
        if not target:
            return

        details = (
            f"Threat Identifier: {target.get('id')}\n"
            f"Threat Classification: {target.get('threat_name')}\n"
            f"Severity: {str(target.get('severity', 'high')).upper()}\n"
            f"Original Path: {target.get('original_path')}\n"
            f"Vault Location: {target.get('quarantine_filename')}\n"
            f"Digital Signature: {target.get('signature_status', 'Unsigned')}\n"
            f"SHA-256 Hash: {target.get('sha256', 'N/A')}\n"
            f"Quarantined At: {format_timestamp_local(target.get('quarantined_at'), assume_utc_for_naive=True)}\n"
            f"Isolation Status: Encrypted & Isolated from Windows Explorer"
        )
        QMessageBox.information(self, "Quarantine Threat Inspection", details)

    def _start_scan_thread(self, target_dir: str, from_context_menu: bool = False):
        self._start_scan_multi_thread([target_dir], scan_type="folder", from_context_menu=from_context_menu)

    def _stop_scan(self):
        self._cancel_scan.set()
        self.btn_cancel.setEnabled(False)
        self.lbl_scan_file.setText("Stopping active scan...")
        if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
            self.main_win.taskbar.clear()

    def refresh_quarantine(self, force: bool = False) -> List[Dict]:
        if not HAS_PYQT6:
            return []
        items = self.av_engine.quarantine.list_quarantined()
        current_ids = [(itm.get('id'), itm.get('removal_status'), itm.get('original_path')) for itm in items]
        if not force and getattr(self, '_last_quarantine_ids', None) == current_ids and self.table_q.rowCount() == len(items):
            return items

        # Preserve checkbox selections across refreshes
        checked_ids = set()
        for r in range(self.table_q.rowCount()):
            chk = self.table_q.item(r, 0)
            if chk and chk.checkState() == Qt.CheckState.Checked:
                checked_ids.add(chk.data(Qt.ItemDataRole.UserRole))

        self._last_quarantine_ids = current_ids
        self.table_q.setUpdatesEnabled(False)
        try:
            self.table_q.setRowCount(len(items))
            for row, itm in enumerate(items):
                item_id = itm.get('id')

                # Column 0: Checkbox
                chk_item = QTableWidgetItem()
                chk_item.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
                chk_item.setCheckState(Qt.CheckState.Checked if item_id in checked_ids else Qt.CheckState.Unchecked)
                chk_item.setData(Qt.ItemDataRole.UserRole, item_id)
                chk_item.setToolTip(f"Click to select threat #{item_id} for restore or deletion")
                self.table_q.setItem(row, 0, chk_item)

                # Column 1: Threat Name
                rem_status = str(itm.get('removal_status') or 'isolated')
                t_disp = str(itm.get('threat_name', 'Unknown Threat'))
                if rem_status == 'pending_reboot':
                    t_disp = f"{t_disp} (Reboot Pending)"
                name_item = QTableWidgetItem(t_disp)
                name_item.setData(Qt.ItemDataRole.UserRole, item_id)
                name_item.setToolTip(f"ID: {item_id}\nStatus: {rem_status}\nSHA-256: {itm.get('sha256', 'N/A')}")
                self.table_q.setItem(row, 1, name_item)

                # Column 2: Original Path
                path_item = QTableWidgetItem(str(itm.get('original_path', '')))
                path_item.setToolTip(str(itm.get('original_path', '')))
                self.table_q.setItem(row, 2, path_item)

                # Column 3: Severity
                sev_str = str(itm.get('severity', 'high')).upper()
                sev_item = QTableWidgetItem(sev_str)
                self.table_q.setItem(row, 3, sev_item)

                # Column 4: Digital Signature Status
                sig_status = str(itm.get('signature_status') or 'Unsigned')
                sig_item = QTableWidgetItem(sig_status)
                if "Valid" in sig_status:
                    sig_item.setForeground(QColor("#3fb950"))
                else:
                    sig_item.setForeground(QColor("#f85149"))
                self.table_q.setItem(row, 4, sig_item)

                # Column 5: Quarantined At
                q_at_disp = format_timestamp_local(itm.get('quarantined_at', ''), assume_utc_for_naive=True)
                time_item = QTableWidgetItem(q_at_disp)
                self.table_q.setItem(row, 5, time_item)

                # Column 6: Action (Single row restore button next to threat)
                btn_row_restore = QPushButton("🔄 Restore")
                btn_row_restore.setProperty("class", "suggested-action table-action")
                btn_row_restore.setToolTip(f"Restore '{itm.get('threat_name')}' to original path and whitelist it against re-quarantine")
                t_name = str(itm.get('threat_name', 'Unknown Threat'))
                orig_p = str(itm.get('original_path', ''))
                btn_row_restore.clicked.connect(
                    lambda _, qid=item_id, qname=t_name, qpath=orig_p: self._restore_single(qid, qname, qpath)
                )
                self.table_q.setCellWidget(row, 6, btn_row_restore)
        finally:
            self.table_q.setUpdatesEnabled(True)
        return items

    def _restore_single(self, item_id: int, threat_name: str, orig_path: str):
        if not HAS_PYQT6:
            return
        if not self.main_win.authorize_admin_change(f"restore quarantined threat '{threat_name}'"):
            return
        confirm = QMessageBox.question(
            self,
            "Confirm Threat Restoration",
            f"Are you sure you want to restore this file to its original path?\n\n"
            f"Threat: {threat_name}\n"
            f"Path: {orig_path}\n\n"
            f"Restored files are whitelisted and will not trigger false-positive quarantines.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return

        ok = self.av_engine.quarantine.restore_file(item_id)
        if ok:
            self.main_win.fw_logger.log_event(
                "threat_restored", "warning",
                f"Restored & Whitelisted: {threat_name} to {orig_path}"
            )
            self.refresh_quarantine()
            remaining = self.table_q.rowCount()
            if remaining == 0:
                self.lbl_scan_file.setText("✓ All quarantined threats restored and whitelisted.")
                self.lbl_scan_file.setStyleSheet("color: #3fb950; font-size: 11px; font-weight: bold;")
                if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
                    self.main_win.taskbar.clear()
            else:
                self.lbl_scan_file.setText(f"✓ Restored {threat_name}. {remaining} threat(s) remain in Quarantine Vault.")
                self.lbl_scan_file.setStyleSheet("color: #d29922; font-size: 11px; font-weight: bold;")

            # Synchronize Dashboard and Logs windows
            for p_name in ("dashboard", "logs"):
                pg = get_loaded_page(self.main_win, p_name)
                if pg and hasattr(pg, "refresh"):
                    pg.refresh()

            QMessageBox.information(
                self,
                "Threat Successfully Restored",
                f"Successfully restored and whitelisted:\n\n"
                f"• {threat_name} -> {orig_path}\n\n"
                f"File has been added to the exclusion whitelist and will not trigger false-positive quarantines."
            )
        else:
            err = getattr(self.av_engine.quarantine, "last_error", "Unknown error")
            QMessageBox.critical(
                self,
                "Restore Failed",
                f"Could not restore '{threat_name}':\n\n{err}"
            )

    def _restore_selected(self):
        if not HAS_PYQT6:
            return
        if not self.main_win.authorize_admin_change("restore selected quarantined threats"):
            return
        total_rows = self.table_q.rowCount()
        if total_rows == 0:
            QMessageBox.information(self, "Quarantine Vault Empty", "There are currently no quarantined threats to restore.")
            return

        # 1. Collect checked items
        selected_entries = []
        for r in range(total_rows):
            chk_item = self.table_q.item(r, 0)
            if chk_item and chk_item.checkState() == Qt.CheckState.Checked:
                item_id = chk_item.data(Qt.ItemDataRole.UserRole)
                name_item = self.table_q.item(r, 1)
                path_item = self.table_q.item(r, 2)
                t_name = name_item.text() if name_item else f"ID {item_id}"
                orig_path = path_item.text() if path_item else ""
                selected_entries.append((r, item_id, t_name, orig_path))

        # 2. Fallback to currently selected row if no checkboxes checked
        if not selected_entries:
            curr_row = self.table_q.currentRow()
            if curr_row >= 0:
                chk_item = self.table_q.item(curr_row, 0)
                item_id = chk_item.data(Qt.ItemDataRole.UserRole) if chk_item else None
                if item_id is not None:
                    name_item = self.table_q.item(curr_row, 1)
                    path_item = self.table_q.item(curr_row, 2)
                    t_name = name_item.text() if name_item else f"ID {item_id}"
                    orig_path = path_item.text() if path_item else ""
                    selected_entries.append((curr_row, item_id, t_name, orig_path))

        if not selected_entries:
            QMessageBox.information(
                self,
                "No Threat Selected",
                "Please click the checkbox next to the threat(s) you wish to restore, or select a row, then click 'Restore Selected'."
            )
            return

        confirm = QMessageBox.question(
            self,
            "Confirm Threat Restoration",
            f"Are you sure you want to restore {len(selected_entries)} file(s) to their original path(s)?\n\n"
            f"Restored files will be whitelisted to protect against future false-positive quarantines.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return

        restored_names = []
        failed_entries = []

        for row, item_id, t_name, orig_path in selected_entries:
            ok = self.av_engine.quarantine.restore_file(item_id)
            if ok:
                restored_names.append(f"{t_name} -> {orig_path}")
                self.main_win.fw_logger.log_event(
                    "threat_restored", "warning",
                    f"Restored & Whitelisted: {t_name} to {orig_path}"
                )
            else:
                err = getattr(self.av_engine.quarantine, "last_error", "Unknown error")
                failed_entries.append(f"{t_name}: {err}")

        self.refresh_quarantine()
        remaining = self.table_q.rowCount()
        if remaining == 0:
            self.lbl_scan_file.setText("✓ All quarantined threats restored and whitelisted.")
            self.lbl_scan_file.setStyleSheet("color: #3fb950; font-size: 11px; font-weight: bold;")
            if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
                self.main_win.taskbar.clear()
        else:
            self.lbl_scan_file.setText(f"✓ Restored {len(restored_names)} threat(s). {remaining} threat(s) remain in Quarantine Vault.")
            self.lbl_scan_file.setStyleSheet("color: #d29922; font-size: 11px; font-weight: bold;")

        # Synchronize Dashboard and Logs windows
        for p_name in ("dashboard", "logs"):
            pg = get_loaded_page(self.main_win, p_name)
            if pg and hasattr(pg, "refresh"):
                pg.refresh()

        if restored_names and not failed_entries:
            QMessageBox.information(
                self,
                "Threats Successfully Restored",
                f"Successfully restored and whitelisted {len(restored_names)} file(s):\n\n" +
                "\n".join(f"• {item}" for item in restored_names) +
                "\n\nFiles have been added to the exclusion whitelist and will not trigger false-positive quarantines."
            )
        elif restored_names and failed_entries:
            QMessageBox.warning(
                self,
                "Partial Restore Results",
                f"Restored {len(restored_names)} file(s):\n" +
                "\n".join(f"• {item}" for item in restored_names) +
                f"\n\nFailed to restore {len(failed_entries)} file(s):\n" +
                "\n".join(f"• {item}" for item in failed_entries)
            )
        else:
            QMessageBox.critical(
                self,
                "Restore Failed",
                "Could not restore selected file(s):\n\n" +
                "\n".join(f"• {item}" for item in failed_entries)
            )

    def _delete_selected(self):
        if not HAS_PYQT6:
            return
        if not self.main_win.authorize_admin_change("permanently delete quarantined threats"):
            return
        total_rows = self.table_q.rowCount()
        if total_rows == 0:
            return

        selected_entries = []
        for r in range(total_rows):
            chk_item = self.table_q.item(r, 0)
            if chk_item and chk_item.checkState() == Qt.CheckState.Checked:
                item_id = chk_item.data(Qt.ItemDataRole.UserRole)
                name_item = self.table_q.item(r, 1)
                t_name = name_item.text() if name_item else f"ID {item_id}"
                selected_entries.append((r, item_id, t_name))

        if not selected_entries:
            curr_row = self.table_q.currentRow()
            if curr_row >= 0:
                chk_item = self.table_q.item(curr_row, 0)
                item_id = chk_item.data(Qt.ItemDataRole.UserRole) if chk_item else None
                if item_id is not None:
                    name_item = self.table_q.item(curr_row, 1)
                    t_name = name_item.text() if name_item else f"ID {item_id}"
                    selected_entries.append((curr_row, item_id, t_name))

        if not selected_entries:
            QMessageBox.information(
                self,
                "No Threat Selected",
                "Please click the checkbox next to the threat(s) you wish to permanently delete."
            )
            return

        confirm = QMessageBox.question(
            self,
            "Confirm Permanent Deletion",
            f"Are you sure you want to permanently delete {len(selected_entries)} isolated threat file(s)?\n\n"
            f"This action CANNOT be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return

        deleted_count = 0
        for r, item_id, t_name in selected_entries:
            if self.av_engine.quarantine.delete_permanently(item_id):
                deleted_count += 1
                self.main_win.fw_logger.log_event(
                    "threat_deleted", "info",
                    f"Permanently purged quarantine threat: {t_name} (ID {item_id})"
                )

        self.refresh_quarantine()
        remaining = self.table_q.rowCount()
        if remaining == 0:
            self.lbl_scan_file.setText("Quarantine Vault is clean.")
            self.lbl_scan_file.setProperty("class", "subtitle-text")
            self.lbl_scan_file.setStyleSheet("font-size: 11px;")
            if hasattr(self.main_win, 'taskbar') and self.main_win.taskbar:
                self.main_win.taskbar.clear()
        else:
            self.lbl_scan_file.setText(f"Deleted selected threats. {remaining} threat(s) remain in Quarantine Vault.")

        # Synchronize Dashboard and Logs windows
        for p_name in ("dashboard", "logs"):
            pg = get_loaded_page(self.main_win, p_name)
            if pg and hasattr(pg, "refresh"):
                pg.refresh()

        QMessageBox.information(
            self,
            "Threats Deleted",
            f"Successfully deleted {deleted_count} quarantined threat file(s) permanently."
        )

    def _run_online_update(self):
        if getattr(self, "_is_updating", False) or not self.updater:
            return
        self._is_updating = True
        self.btn_update.setEnabled(False)
        if hasattr(self, 'btn_full_update') and self.btn_full_update:
            self.btn_full_update.setEnabled(False)
        self.lbl_av_sub.setText("Connecting to malware signature feeds (MalwareBazaar / ThreatFox / Community)...")

        def on_prog(pct: int, text: str):
            if HAS_PYQT6 and self.update_progress:
                self.update_progress.emit(pct, text)

        def worker():
            try:
                ok, msg, count = self.updater.update_signatures(progress_callback=on_prog)
            except Exception as e:
                logger.error(f"Online update worker error: {e}")
                ok, msg, count = False, f"Update failed: {e}", 0
            if HAS_PYQT6 and self.update_finished:
                self.update_finished.emit(ok, msg, count)
        threading.Thread(target=worker, daemon=True, name="online-update-worker").start()

    def _run_full_update(self):
        if getattr(self, "_is_updating", False) or not self.updater:
            return
        self._is_updating = True
        self.btn_update.setEnabled(False)
        if hasattr(self, 'btn_full_update') and self.btn_full_update:
            self.btn_full_update.setEnabled(False)
        self.lbl_av_sub.setText("Executing Full Database Update (Streaming all threat feeds & hash shards)...")

        def on_prog(pct: int, text: str):
            if HAS_PYQT6 and self.update_progress:
                self.update_progress.emit(pct, text)

        def worker():
            try:
                ok, msg, count = self.updater.full_update_signatures(progress_callback=on_prog)
            except Exception as e:
                logger.error(f"Full update worker error: {e}")
                ok, msg, count = False, f"Full update failed: {e}", 0
            if HAS_PYQT6 and self.update_finished:
                self.update_finished.emit(ok, msg, count)
        threading.Thread(target=worker, daemon=True, name="full-update-worker").start()

    def _dialog_offline_scan(self):
        """Displays dialog to configure and schedule Microsoft Defender-style offline scan."""
        if not self.main_win.authorize_admin_change("manage Offline Reboot Scanner"):
            return
        if not hasattr(self.main_win, 'offline_scanner') or not self.main_win.offline_scanner:
            QMessageBox.warning(self, "Offline Scanner", "Offline scan subsystem is not initialized.")
            return

        scanner = self.main_win.offline_scanner
        is_pending = scanner.is_pending()

        box = QMessageBox(self)
        box.setWindowTitle("Crazy Alchemy — Offline Reboot Scanner")

        if is_pending:
            details = scanner.get_pending_details() or {}
            box.setIcon(QMessageBox.Icon.Warning)
            box.setText(
                "⚠️ OFFLINE SCAN CURRENTLY SCHEDULED\n\n"
                f"An offline antimalware scan is scheduled to run when Windows restarts.\n"
                f"Scheduled At: {format_timestamp_local(details.get('scheduled_at', ''), assume_utc_for_naive=True)}\n\n"
                "When your PC reboots, Crazy Alchemy will isolate network connectivity (Panic Mode), "
                "scan system drivers and critical hotspots, and automatically clean any detected threats.\n\n"
                "What would you like to do?"
            )
            btn_reboot_now = box.addButton("Restart PC Now", QMessageBox.ButtonRole.AcceptRole)
            btn_cancel_scan = box.addButton("Cancel Scheduled Scan", QMessageBox.ButtonRole.DestructiveRole)
            btn_close = box.addButton("Keep Scheduled & Close", QMessageBox.ButtonRole.RejectRole)

            box.exec()
            clicked = box.clickedButton()
            if clicked == btn_reboot_now:
                scanner._trigger_reboot(delay_sec=5, reason="Initiating Crazy Alchemy Offline Scan...")
                QMessageBox.information(self, "Restarting", "Your PC is restarting in 5 seconds to run the offline scanner.")
            elif clicked == btn_cancel_scan:
                scanner.cancel_scan()
                QMessageBox.information(self, "Cancelled", "The offline scan has been cancelled.")
                self.refresh()
        else:
            box.setIcon(QMessageBox.Icon.Question)
            box.setText(
                "🛡️ MICROSOFT DEFENDER-STYLE OFFLINE SCANNER\n\n"
                "Some malware, ransomware droppers, and rootkits cannot be safely removed "
                "while Windows is actively running because they lock system files or inject into running processes.\n\n"
                "The Crazy Alchemy Offline Scanner runs in an isolated, network-severed pre-boot environment.\n\n"
                "• All network traffic is temporarily severed (Panic Mode).\n"
                "• Scans Windows System32 drivers, scheduled tasks, startup entries, and temp hotspots.\n"
                "• Automatically terminates malicious processes and cleans/quarantines all detected threats.\n"
                "• Cleans autorun persistence and marks locked files for reboot removal.\n\n"
                "Select when to run the offline scan:"
            )
            btn_restart_now = box.addButton("Restart & Scan Now", QMessageBox.ButtonRole.AcceptRole)
            btn_next_boot = box.addButton("Scan on Next Reboot", QMessageBox.ButtonRole.ActionRole)
            btn_close = box.addButton("Cancel", QMessageBox.ButtonRole.RejectRole)

            box.exec()
            clicked = box.clickedButton()
            if clicked == btn_restart_now:
                self._schedule_offline_scan(reboot_now=True)
            elif clicked == btn_next_boot:
                self._schedule_offline_scan(reboot_now=False)

    def _schedule_offline_scan(self, reboot_now: bool):
        if not hasattr(self.main_win, 'offline_scanner') or not self.main_win.offline_scanner:
            return
        ok, msg = self.main_win.offline_scanner.schedule_scan(reboot_now=reboot_now)
        if ok:
            if not reboot_now:
                QMessageBox.information(self, "Offline Scan Scheduled", msg)
            self.refresh()
        else:
            QMessageBox.warning(self, "Schedule Failed", msg)

    def _on_auto_update_toggled(self, checked: bool):
        if not self.main_win.authorize_admin_change("toggle signature auto-update"):
            self.chk_auto_update.blockSignals(True)
            self.chk_auto_update.setChecked(not checked)
            self.chk_auto_update.blockSignals(False)
            return
        self.main_win.profiles.update_settings({"signature_auto_update": checked})
        if checked:
            self.updater.start_auto_update()
        else:
            self.updater.stop_auto_update()
        self.main_win.fw_logger.log_event(
            "setting_changed", "info",
            f"Virus scanner auto-update {'enabled' if checked else 'disabled'}"
        )

    def _on_update_interval_changed(self, index: int):
        val = self.combo_update_interval.currentData()
        if val in [2, 5, 12, 24]:
            if not self.main_win.authorize_admin_change("change signature update interval"):
                self.refresh()
                return
            self.main_win.profiles.update_settings({"signature_update_interval_hours": val})
            self.updater.set_interval(val)

    def refresh(self):
        is_updating = getattr(self, "_is_updating", False)
        if not is_updating:
            self.btn_update.setEnabled(True)
            if hasattr(self, 'btn_full_update') and self.btn_full_update:
                self.btn_full_update.setEnabled(True)
        q_items = self.refresh_quarantine() or []
        stats = self.updater.get_stats()
        total_sigs = stats.get('total_signatures', 0)
        raw_sync = stats.get('last_sync') or 'Never'
        last_sync = format_timestamp_local(raw_sync, fmt="%Y-%m-%d %H:%M", assume_utc_for_naive=True, default="Never")
        cur_int = stats.get('interval_hours', 12)

        # Synchronize auto-update controls without triggering recursive signals
        is_auto = self.main_win.profiles.get_setting("signature_auto_update", True)
        int_hours = self.main_win.profiles.get_setting("signature_update_interval_hours", 12)
        if int_hours not in [2, 5, 12, 24]:
            int_hours = 12

        # Windows Defender dynamic hero banner status
        if len(q_items) > 0:
            banner_state = ("warn", f"⚠️ Action Required — {len(q_items)} Threat(s) Isolated", "⚠️", "hero-warning")
        elif not self.main_win.profiles.get_setting("realtime_antivirus", True):
            banner_state = ("off", "⚠️ Real-Time Protection is Turned Off", "⚠️", "hero-warning")
        else:
            banner_state = ("ok", "Your Device is Protected", "🛡️", "hero-protected")
        if getattr(self, "_last_banner_state", None) != banner_state:
            self._last_banner_state = banner_state
            self.lbl_av_title.setText(banner_state[1])
            self.lbl_av_icon.setText(banner_state[2])
            repolish_widget(self.banner, banner_state[3])

        if not is_updating:
            sub_txt = (
                f"Signatures Database: {total_sigs:,} threat hashes loaded • Background synchronization active..."
                if stats.get("sync_in_progress")
                else f"Signatures Database: {total_sigs:,} threat hashes loaded • Last sync: {last_sync}"
            )
            set_text_if_changed(self.lbl_av_sub, sub_txt)
        email_status = "Active" if (hasattr(self.main_win, 'email_shield') and self.main_win.email_shield and self.main_win.email_shield.is_running()) else "Disabled"
        exploit_status = "Active" if (hasattr(self.main_win, 'exploit_shield') and self.main_win.exploit_shield and self.main_win.exploit_shield.is_running()) else "Disabled"
        set_text_if_changed(
            self.lbl_av_pills,
            f"🛡️ Tri-Engine Active  •  📊 {total_sigs:,} Hashes  •  📧 Mail: {email_status}  •  💥 Anti-Exploit: {exploit_status}  •  🔄 Auto-Update: Every {cur_int}h",
        )

        if self.chk_auto_update.isChecked() != bool(is_auto):
            self.chk_auto_update.blockSignals(True)
            self.chk_auto_update.setChecked(is_auto)
            self.chk_auto_update.blockSignals(False)
        if self.combo_update_interval.currentData() != int_hours:
            self.combo_update_interval.blockSignals(True)
            for i in range(self.combo_update_interval.count()):
                if self.combo_update_interval.itemData(i) == int_hours:
                    self.combo_update_interval.setCurrentIndex(i)
                    break
            self.combo_update_interval.blockSignals(False)

        if hasattr(self.main_win, 'offline_scanner') and self.main_win.offline_scanner:
            pend = bool(self.main_win.offline_scanner.is_pending())
            if self.lbl_offline_alert.isVisible() != pend:
                self.lbl_offline_alert.setVisible(pend)

        # Update ChronoVault & GhostGate live telemetry
        if hasattr(self.av_engine, "chronovault") and hasattr(self, "chk_chronovault"):
            cv_on = bool(self.av_engine.chronovault.is_enabled())
            if self.chk_chronovault.isChecked() != cv_on:
                self.chk_chronovault.blockSignals(True)
                self.chk_chronovault.setChecked(cv_on)
                self.chk_chronovault.blockSignals(False)
        if hasattr(self.av_engine, "chronovault") and hasattr(self, "lbl_cv_status"):
            cv_s = self.av_engine.chronovault.get_stats()
            set_text_if_changed(
                self.lbl_cv_status,
                f"Zero-Loss Buffer: {cv_s.get('total_rollbacks', 0)} rollbacks ({cv_s.get('total_bytes_saved', 0):,} B saved) • "
                f"{cv_s.get('buffered_ram_mb', 0)} MB RAM pool • {cv_s.get('blackholed_pids_count', 0)} Blackholed",
            )
        if hasattr(self.av_engine, "ghostgate") and hasattr(self, "lbl_gg_status"):
            gg_s = self.av_engine.ghostgate.get_stats()
            set_text_if_changed(
                self.lbl_gg_status,
                f"RIP-Telemetry: {gg_s.get('total_audited_threads', 0)} threads audited • "
                f"{gg_s.get('high_severity_count', 0)} unbacked callers detected",
            )

    def _toggle_chronovault(self, checked: bool):
        if not self.main_win.authorize_admin_change("toggle ChronoVault™ Anti-Ransomware"):
            self.chk_chronovault.blockSignals(True)
            self.chk_chronovault.setChecked(not checked)
            self.chk_chronovault.blockSignals(False)
            return
        if hasattr(self.av_engine, "chronovault"):
            self.av_engine.chronovault.set_enabled(checked)
            st = "Armed (Active)" if checked else "Disabled"
            self.lbl_scan_file.setText(f"ChronoVault™ In-RAM Anti-Ransomware Mirage {st}.")

    def _dialog_chronovault_history(self):
        if not HAS_PYQT6 or not hasattr(self.av_engine, "chronovault"):
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("ChronoVault™ Reversible Mirage - Neutralized Ransomware & Rollbacks")
        dialog.setMinimumSize(680, 360)
        lay = QVBoxLayout(dialog)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        alerts = self.av_engine.chronovault.get_recent_alerts(limit=50)
        lbl_info = QLabel(f"Total Rollbacks: {len(alerts)} events. All original file contents restored from RAM with zero data loss.")
        lbl_info.setStyleSheet("font-weight: bold; color: #58a6ff;")
        lay.addWidget(lbl_info)

        table = QTableWidget(len(alerts), 5)
        table.setHorizontalHeaderLabels(["Timestamp", "Process (PID)", "Target File", "Δ Entropy", "Action Taken"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r, alt in enumerate(alerts):
            table.setItem(r, 0, QTableWidgetItem(alt.get("timestamp_str", "")))
            table.setItem(r, 1, QTableWidgetItem(f"{alt.get('process_name')} ({alt.get('process_id')})"))
            table.setItem(r, 2, QTableWidgetItem(str(alt.get("target_file", ""))))
            table.setItem(r, 3, QTableWidgetItem(f"+{alt.get('entropy_delta', 0):.2f}"))
            table.setItem(r, 4, QTableWidgetItem(str(alt.get("action_taken", ""))))
        lay.addWidget(table)

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dialog.accept)
        lay.addWidget(btn_close)
        dialog.exec()

    def _run_ghostgate_audit(self):
        if not HAS_PYQT6 or not hasattr(self.av_engine, "ghostgate"):
            return
        if hasattr(self, "btn_gg_audit"):
            self.btn_gg_audit.setEnabled(False)
        self.lbl_scan_file.setText("Running GhostGate™ thread call-stack RIP-telemetry audit...")

        def worker():
            try:
                findings = self.av_engine.ghostgate.audit_active_processes()
                cnt = len(findings) if findings else 0
            except Exception as exc:
                logger.debug(f"GhostGate audit error: {exc}")
                cnt = 0
            if HAS_PYQT6 and self.ghostgate_finished:
                self.ghostgate_finished.emit(cnt)

        threading.Thread(target=worker, daemon=True, name="ghostgate-audit").start()

    def _on_ghostgate_finished(self, findings_count: int):
        if hasattr(self, "btn_gg_audit"):
            self.btn_gg_audit.setEnabled(True)
        self.lbl_scan_file.setText(f"GhostGate™ RIP-telemetry audit complete ({findings_count} finding(s)).")
        self.refresh()
        QMessageBox.information(
            self,
            "GhostGate Audit Complete",
            f"GhostGate thread context & RIP-telemetry audit completed.\n"
            f"New unbacked dynamic callers detected: {findings_count}."
        )

    def _dialog_ghostgate_findings(self):
        if not HAS_PYQT6 or not hasattr(self.av_engine, "ghostgate"):
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("GhostGate™ Syscall Evasion & Unbacked Thread Memory Findings")
        dialog.setMinimumSize(720, 380)
        lay = QVBoxLayout(dialog)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        findings = self.av_engine.ghostgate.get_findings(limit=50)
        lbl_info = QLabel(f"Detected Evasions: {len(findings)} threads executing outside legitimate PE images.")
        lbl_info.setStyleSheet("font-weight: bold; color: #f85149;" if findings else "font-weight: bold; color: #3fb950;")
        lay.addWidget(lbl_info)

        table = QTableWidget(len(findings), 5)
        table.setHorizontalHeaderLabels(["Timestamp", "Process (PID)", "TID", "RIP Address", "Memory Type & Protection"])
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r, f in enumerate(findings):
            table.setItem(r, 0, QTableWidgetItem(f.get("timestamp_str", "")))
            table.setItem(r, 1, QTableWidgetItem(f"{f.get('process_name')} ({f.get('process_id')})"))
            table.setItem(r, 2, QTableWidgetItem(str(f.get("thread_id", ""))))
            table.setItem(r, 3, QTableWidgetItem(str(f.get("rip_address", ""))))
            table.setItem(r, 4, QTableWidgetItem(f"{f.get('memory_type')} [{f.get('memory_protection')}]"))
        lay.addWidget(table)

        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dialog.accept)
        lay.addWidget(btn_close)
        dialog.exec()

    def _dialog_exploit_shield(self):
        """Switches to the Monitor Page's Anti-Exploit Shield tab."""
        if hasattr(self.main_win, 'navigate_to'):
            self.main_win.navigate_to("monitor")
            if "monitor" in self.main_win.pages and hasattr(self.main_win.pages["monitor"], "tabs"):
                tabs = self.main_win.pages["monitor"].tabs
                for i in range(tabs.count()):
                    if "Exploit" in tabs.tabText(i):
                        tabs.setCurrentIndex(i)
                        break
