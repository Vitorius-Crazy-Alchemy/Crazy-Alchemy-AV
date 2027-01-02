"""DeviceOptionsPage module for Crazy Alchemy GUI.

Windows 11 Device Options & PC Maintenance Suite:
- Temp & Junk File Cleaner (scan/preview + selective clean)
- Optimize Windows 11 (safe, reversible tweaks + power plan + hibernation)
- Registry Cleaner (conservative scan + automatic .reg backup & restore)
- Secure DNS Servers (Cloudflare, Quad9, Google, Control D, OpenDNS, Comodo)
  with DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) options + latency benchmark
- Clear All Windows Logs (Event Viewer channel inspector & cleaner)
- DISM, SFC, CHKDSK, Disk SMART Health & SSD TRIM streaming console
- Extra PC Maintenance (Startup Manager, Network Stack Repair, System Restore
  Point, Pending Reboot Check, Icon Cache Rebuild, Battery Report)
"""

from ui.pages.common import *
from backend import device_options as dev_ops

if HAS_PYQT6:
    from PyQt6.QtGui import QTextCursor
    from PyQt6.QtWidgets import QAbstractItemView


class DeviceOptionsPage(QScrollArea if HAS_PYQT6 else object):
    _health_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _temp_scan_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _temp_progress = pyqtSignal(str) if HAS_PYQT6 else None
    _temp_clean_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _opt_states_ready = pyqtSignal(object, object, object) if HAS_PYQT6 else None
    _reg_scan_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _reg_clean_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _dns_adapters_ready = pyqtSignal(object, object) if HAS_PYQT6 else None
    _dns_apply_ready = pyqtSignal(bool, str) if HAS_PYQT6 else None
    _dns_bench_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _logs_summary_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _logs_clear_prog = pyqtSignal(int, int, str) if HAS_PYQT6 else None
    _logs_clear_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _repair_line = pyqtSignal(str) if HAS_PYQT6 else None
    _repair_done = pyqtSignal(str, int) if HAS_PYQT6 else None
    _startup_ready = pyqtSignal(object) if HAS_PYQT6 else None
    _net_repair_line = pyqtSignal(str) if HAS_PYQT6 else None
    _net_repair_done = pyqtSignal(bool) if HAS_PYQT6 else None
    _action_notice = pyqtSignal(bool, str, str) if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self._cancel_repair = threading.Event()
        self._cancel_logs = threading.Event()
        self._repair_running = False
        self._temp_results: List[Dict[str, Any]] = []
        self._reg_results: List[Dict[str, Any]] = []
        self._startup_items: List[Dict[str, Any]] = []
        self._dns_latencies: Dict[str, Dict[str, Any]] = {}
        self._opt_checks: Dict[str, Any] = {}
        self._net_checks: Dict[str, Any] = {}
        self._pending_dns_action: str = ""
        self._pending_dns_cfg: Optional[Dict[str, Any]] = None
        self._dns_ui_restored_once: bool = False
        self._opt_ui_restored_once: bool = False
        self._initial_loaded = False

        if HAS_PYQT6:
            self._health_ready.connect(self._apply_health_snapshot)
            self._temp_scan_ready.connect(self._apply_temp_scan)
            self._temp_progress.connect(lambda m: self.lbl_temp_status.setText(m))
            self._temp_clean_ready.connect(self._apply_temp_clean)
            self._opt_states_ready.connect(self._apply_opt_states)
            self._reg_scan_ready.connect(self._apply_reg_scan)
            self._reg_clean_ready.connect(self._apply_reg_clean)
            self._dns_adapters_ready.connect(self._apply_dns_adapters)
            self._dns_apply_ready.connect(self._apply_dns_result)
            self._dns_bench_ready.connect(self._apply_dns_bench)
            self._logs_summary_ready.connect(self._apply_logs_summary)
            self._logs_clear_prog.connect(self._apply_logs_progress)
            self._logs_clear_ready.connect(self._apply_logs_done)
            self._repair_line.connect(self._append_repair_line)
            self._repair_done.connect(self._on_repair_done)
            self._startup_ready.connect(self._apply_startup_items)
            self._net_repair_line.connect(self._append_net_repair_line)
            self._net_repair_done.connect(self._on_net_repair_done)
            self._action_notice.connect(self._show_action_notice)

        self._init_ui()

    def _log_event(self, event_type: str, severity: str, message: str):
        fw_logger = getattr(self.main_win, "fw_logger", None)
        if fw_logger and hasattr(fw_logger, "log_event"):
            try:
                fw_logger.log_event(event_type, severity, message)
            except Exception:
                pass

    def _authorize(self, desc: str) -> bool:
        fn = getattr(self.main_win, "authorize_admin_change", None)
        return True if not callable(fn) else bool(fn(desc))

    def _configure_resizable_table(
        self,
        table: Any,
        col_widths: List[int],
        *,
        row_height: int = 34,
        min_row_height: int = 28,
        min_col_width: int = 56,
    ) -> None:
        """Enables interactive column dragging, draggable row heights, word-wrap, and smooth scrolling."""
        hh = table.horizontalHeader()
        hh.setMinimumSectionSize(min_col_width)
        hh.setStretchLastSection(False)
        for ci, width in enumerate(col_widths):
            hh.setSectionResizeMode(ci, QHeaderView.ResizeMode.Interactive)
            hh.resizeSection(ci, int(width))

        vh = table.verticalHeader()
        vh.setVisible(True)
        vh.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
        vh.setSectionsClickable(True)
        vh.setMinimumSectionSize(min_row_height)
        vh.setDefaultSectionSize(row_height)
        vh.setFixedWidth(34)
        vh.setStyleSheet(
            "QHeaderView::section { padding: 0px 4px; font-size: 11px; "
            "border-bottom: 1px solid rgba(128, 128, 128, 0.35); font-weight: normal; }"
        )

        table.setWordWrap(True)
        table.setTextElideMode(Qt.TextElideMode.ElideNone)
        table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        table.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        table.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        table.setSelectionMode(QTableWidget.SelectionMode.SingleSelection)
        table.setEditTriggers(QTableWidget.EditTrigger.NoEditTriggers)

    def _autofit_table_rows(self, table: Any, min_row_height: int = 34) -> None:
        """Expands every row to display wrapped full text while respecting a usable minimum height."""
        table.resizeRowsToContents()
        for r in range(table.rowCount()):
            if table.rowHeight(r) < min_row_height:
                table.setRowHeight(r, min_row_height)

    def _reset_table_layout(self, table: Any, col_widths: List[int], row_height: int = 34) -> None:
        """Restores default column widths and row heights."""
        hh = table.horizontalHeader()
        for ci, width in enumerate(col_widths):
            hh.resizeSection(ci, int(width))
        for r in range(table.rowCount()):
            table.setRowHeight(r, row_height)

    @staticmethod
    def _extract_startup_exe_path(command: str) -> str:
        """Extracts an existing executable path from a Windows startup command line."""
        raw = os.path.expandvars(str(command or "").strip())
        if not raw:
            return ""
        if raw.startswith('"'):
            end_q = raw.find('"', 1)
            if end_q > 1:
                cand = raw[1:end_q].strip()
                if os.path.exists(cand):
                    return cand
        lower = raw.lower()
        for ext in (".exe", ".bat", ".cmd", ".msc", ".lnk", ".vbs", ".ps1"):
            idx = lower.find(ext)
            if idx != -1:
                cand = raw[: idx + len(ext)].strip().strip('"')
                if os.path.exists(cand):
                    return cand
        head = raw.split(" ", 1)[0].strip().strip('"')
        return head if os.path.exists(head) else ""

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        self.setWidgetResizable(True)
        self.setFrameShape(QFrame.Shape.NoFrame)

        container = QWidget()
        root = QVBoxLayout(container)
        root.setContentsMargins(24, 20, 24, 28)
        root.setSpacing(14)

        # ── Hero Banner ──
        hero = QFrame()
        hero.setProperty("class", "hero-protected")
        h_lay = QHBoxLayout(hero)
        h_lay.setContentsMargins(16, 14, 16, 14)

        lbl_icon = QLabel("🛠️")
        lbl_icon.setStyleSheet("font-size: 32px;")
        h_lay.addWidget(lbl_icon)

        title_box = QVBoxLayout()
        title_box.setSpacing(3)
        lbl_title = QLabel("Device Options & Windows 11 Maintenance")
        lbl_title.setObjectName("HeroTitle")
        self._default_hero_sub = "Temp Cleaner • Optimize Windows 11 • Registry Cleaner • Secure DNS (DoH / DoT) • DISM & SFC Repair"
        self.lbl_hero_sub = QLabel(self._default_hero_sub)
        self.lbl_hero_sub.setObjectName("HeroSub")
        self.lbl_hero_pills = QLabel("Loading live device health snapshot...")
        self.lbl_hero_pills.setObjectName("HeroPills")
        title_box.addWidget(lbl_title)
        title_box.addWidget(self.lbl_hero_sub)
        title_box.addWidget(self.lbl_hero_pills)
        h_lay.addLayout(title_box, stretch=1)

        hero_btns = QVBoxLayout()
        hero_btns.setSpacing(6)
        btn_rp = QPushButton("🛡️ Create Restore Point")
        btn_rp.setProperty("class", "suggested-action")
        btn_rp.setToolTip("Create a Windows System Restore Point before running optimizations or registry cleaning")
        btn_rp.clicked.connect(self._create_restore_point)
        btn_refresh_all = QPushButton("🔄 Refresh Status")
        btn_refresh_all.clicked.connect(lambda _=False: self.refresh(force=True))
        hero_btns.addWidget(btn_rp)
        hero_btns.addWidget(btn_refresh_all)
        h_lay.addLayout(hero_btns)
        root.addWidget(hero)

        # ── Main Tabs ──
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_temp_tab(), "🧹 Temp Cleaner")
        self.tabs.addTab(self._build_optimize_tab(), "⚡ Optimize Win 11")
        self.tabs.addTab(self._build_registry_tab(), "🗄️ Registry Cleaner")
        self.tabs.addTab(self._build_dns_tab(), "🔐 Secure DNS (DoH/DoT)")
        self.tabs.addTab(self._build_logs_tab(), "📜 Windows Logs")
        self.tabs.addTab(self._build_dism_tab(), "🛠️ DISM & Repair")
        self.tabs.addTab(self._build_maintenance_tab(), "🧰 PC Maintenance")
        root.addWidget(self.tabs, stretch=1)

        self.setWidget(container)

    # ── Tab 1: Temp & Junk Cleaner ────────────────────────────────────

    def _build_temp_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        top = QHBoxLayout()
        lbl = QLabel("Scan and safely remove temporary files, shader caches, crash dumps, and stale OS update downloads.")
        lbl.setProperty("class", "subtitle-text")
        lbl.setWordWrap(True)
        top.addWidget(lbl, stretch=1)

        self.btn_temp_scan = QPushButton("🔍 Scan Junk Files")
        self.btn_temp_scan.setProperty("class", "suggested-action")
        self.btn_temp_scan.clicked.connect(self._scan_temp)
        self.btn_temp_clean = QPushButton("🧹 Clean Selected")
        self.btn_temp_clean.setProperty("class", "destructive-action")
        self.btn_temp_clean.setEnabled(False)
        self.btn_temp_clean.clicked.connect(self._clean_temp)
        top.addWidget(self.btn_temp_scan)
        top.addWidget(self.btn_temp_clean)
        lay.addLayout(top)

        self.table_temp = QTableWidget(0, 5)
        self.table_temp.setHorizontalHeaderLabels(["Select", "Category", "Files", "Size", "Description"])
        self._temp_col_widths = [64, 240, 82, 102, 460]
        self._configure_resizable_table(self.table_temp, self._temp_col_widths, row_height=34, min_row_height=28)
        self.table_temp.setMinimumHeight(260)
        self.table_temp.itemSelectionChanged.connect(self._on_temp_selection_changed)
        lay.addWidget(self.table_temp, stretch=1)

        self.txt_temp_detail = QTextEdit()
        self.txt_temp_detail.setReadOnly(True)
        self.txt_temp_detail.setMaximumHeight(64)
        self.txt_temp_detail.setPlaceholderText("Select a category row above to view its full description...")
        lay.addWidget(self.txt_temp_detail)

        foot = QHBoxLayout()
        btn_sel_safe = QPushButton("Select Safe Defaults")
        btn_sel_safe.clicked.connect(lambda: self._select_temp_preset("safe"))
        btn_sel_all = QPushButton("Select / Deselect All")
        btn_sel_all.clicked.connect(lambda: self._select_temp_preset("toggle"))
        btn_temp_fit = QPushButton("↕ Auto-Fit Rows")
        btn_temp_fit.setToolTip("Expand rows vertically to show full wrapped text")
        btn_temp_fit.clicked.connect(lambda: self._autofit_table_rows(self.table_temp, 34))
        self.lbl_temp_status = QLabel("Click 'Scan Junk Files' to analyze reclaimable space.")
        self.lbl_temp_status.setProperty("class", "subtitle-text")
        foot.addWidget(btn_sel_safe)
        foot.addWidget(btn_sel_all)
        foot.addWidget(btn_temp_fit)
        foot.addSpacing(12)
        foot.addWidget(self.lbl_temp_status, stretch=1)
        lay.addLayout(foot)
        return w

    # ── Tab 2: Optimize Windows 11 ────────────────────────────────────

    def _build_optimize_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        top = QHBoxLayout()
        lbl = QLabel("Safe, reversible Windows 11 responsiveness, gaming, privacy, and power optimizations.")
        lbl.setProperty("class", "subtitle-text")
        lbl.setWordWrap(True)
        top.addWidget(lbl, stretch=1)

        btn_apply_opt = QPushButton("⚡ Apply Selected")
        btn_apply_opt.setProperty("class", "suggested-action")
        btn_apply_opt.clicked.connect(lambda: self._apply_selected_optimizations(enable=True))
        btn_revert_opt = QPushButton("↺ Revert Selected to Default")
        btn_revert_opt.clicked.connect(lambda: self._apply_selected_optimizations(enable=False))
        top.addWidget(btn_apply_opt)
        top.addWidget(btn_revert_opt)
        lay.addLayout(top)

        # Power Plan & Hibernation card
        pwr_card = QFrame()
        pwr_card.setProperty("class", "stat-card")
        p_lay = QHBoxLayout(pwr_card)
        p_lay.setSpacing(10)
        p_lay.addWidget(QLabel("🔋 Active Power Plan:"))
        self.combo_power = QComboBox()
        self.combo_power.setMinimumWidth(260)
        btn_set_pwr = QPushButton("Apply Plan")
        btn_set_pwr.clicked.connect(self._apply_power_plan)
        p_lay.addWidget(self.combo_power)
        p_lay.addWidget(btn_set_pwr)
        p_lay.addStretch()
        self.btn_hiber = QPushButton("Toggle Hibernation")
        self.btn_hiber.setToolTip("Disable hibernation to delete hiberfil.sys and reclaim several GB on C:")
        self.btn_hiber.clicked.connect(self._toggle_hibernation)
        p_lay.addWidget(self.btn_hiber)
        lay.addWidget(pwr_card)

        # Optimization toggle rows
        self._opt_checks = {}
        self._opt_status_labels: Dict[str, Any] = {}
        for opt in dev_ops.WINDOWS11_OPTIMIZATIONS:
            ctrl = QWidget()
            cl = QHBoxLayout(ctrl)
            cl.setContentsMargins(0, 0, 0, 0)
            cl.setSpacing(10)
            st_lbl = QLabel("Checking...")
            st_lbl.setProperty("class", "meta-text")
            st_lbl.setFixedWidth(92)
            st_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
            chk = QCheckBox("Select")
            chk.setChecked(not opt["requires_admin"])
            self._opt_checks[opt["id"]] = chk
            self._opt_status_labels[opt["id"]] = st_lbl
            cl.addWidget(st_lbl)
            cl.addWidget(chk)

            tags = [opt["category"]]
            if opt.get("requires_admin"):
                tags.append("Admin")
            if opt.get("reboot"):
                tags.append("Reboot")
            subtitle = f"{opt['description']}  [{' • '.join(tags)}]"
            lay.addWidget(create_antivirus_option_row("⚡", opt["title"], subtitle, ctrl))

        persist_opt_row = QHBoxLayout()
        persist_opt_row.setSpacing(12)
        self.chk_opt_persist = QCheckBox("Remember & re-apply automatically after reboot")
        self.chk_opt_persist.setChecked(True)
        self.chk_opt_persist.setToolTip(
            "Saves applied/reverted Windows 11 optimizations, power plan, and hibernation preference, and re-applies them automatically on startup/reboot if reset."
        )
        self.chk_opt_persist.toggled.connect(self._on_opt_persist_toggled)
        self.lbl_opt_saved = QLabel("Saved Profile: None yet")
        self.lbl_opt_saved.setProperty("class", "meta-text")
        persist_opt_row.addWidget(self.chk_opt_persist)
        persist_opt_row.addWidget(self.lbl_opt_saved, stretch=1)
        lay.addLayout(persist_opt_row)

        self.lbl_opt_status = QLabel("Ready. All tweaks are reversible with one click.")
        self.lbl_opt_status.setProperty("class", "subtitle-text")
        lay.addWidget(self.lbl_opt_status)
        self._update_saved_opt_label()
        lay.addStretch()
        return w

    # ── Tab 3: Registry Cleaner ───────────────────────────────────────

    def _build_registry_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        top = QHBoxLayout()
        lbl = QLabel(
            "Conservative scan for orphaned Startup Run keys, MUICache entries, missing SharedDLLs, and broken App Paths "
            "on fixed local drives. Automatically creates a .reg backup before deleting anything."
        )
        lbl.setProperty("class", "subtitle-text")
        lbl.setWordWrap(True)
        top.addWidget(lbl, stretch=1)

        self.btn_reg_scan = QPushButton("🔍 Scan Registry")
        self.btn_reg_scan.setProperty("class", "suggested-action")
        self.btn_reg_scan.clicked.connect(self._scan_registry)
        self.btn_reg_clean = QPushButton("🧹 Backup & Clean Selected")
        self.btn_reg_clean.setProperty("class", "destructive-action")
        self.btn_reg_clean.setEnabled(False)
        self.btn_reg_clean.clicked.connect(self._clean_registry)
        btn_reg_restore = QPushButton("↺ Restore Backup...")
        btn_reg_restore.clicked.connect(self._dialog_restore_reg_backup)
        top.addWidget(self.btn_reg_scan)
        top.addWidget(self.btn_reg_clean)
        top.addWidget(btn_reg_restore)
        lay.addLayout(top)

        self.table_reg = QTableWidget(0, 5)
        self.table_reg.setHorizontalHeaderLabels(["Select", "Category", "Risk", "Registry Entry", "Reason"])
        self._reg_col_widths = [64, 155, 76, 360, 340]
        self._configure_resizable_table(self.table_reg, self._reg_col_widths, row_height=34, min_row_height=28)
        self.table_reg.setMinimumHeight(250)
        self.table_reg.itemSelectionChanged.connect(self._on_reg_selection_changed)
        lay.addWidget(self.table_reg, stretch=1)

        self.txt_reg_detail = QTextEdit()
        self.txt_reg_detail.setReadOnly(True)
        self.txt_reg_detail.setMaximumHeight(74)
        self.txt_reg_detail.setStyleSheet("font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 11px;")
        self.txt_reg_detail.setPlaceholderText("Select a registry row above to view the full key path, value data, and reason...")
        lay.addWidget(self.txt_reg_detail)

        foot = QHBoxLayout()
        btn_reg_all = QPushButton("Select / Deselect All")
        btn_reg_all.clicked.connect(self._toggle_select_all_reg)
        btn_reg_fit = QPushButton("↕ Auto-Fit Rows")
        btn_reg_fit.setToolTip("Expand rows vertically to show full wrapped registry paths")
        btn_reg_fit.clicked.connect(lambda: self._autofit_table_rows(self.table_reg, 34))
        self.lbl_reg_status = QLabel("Click 'Scan Registry' to find safe-to-clean stale references.")
        self.lbl_reg_status.setProperty("class", "subtitle-text")
        foot.addWidget(btn_reg_all)
        foot.addWidget(btn_reg_fit)
        foot.addSpacing(12)
        foot.addWidget(self.lbl_reg_status, stretch=1)
        lay.addLayout(foot)
        return w

    # ── Tab 4: Secure DNS Servers (DoH / DoT) ─────────────────────────

    def _build_dns_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        # Adapter bar
        adp_card = QFrame()
        adp_card.setProperty("class", "stat-card")
        al = QHBoxLayout(adp_card)
        al.setSpacing(10)
        al.addWidget(QLabel("🌐 Network Adapter:"))
        self.combo_adapter = QComboBox()
        self.combo_adapter.setMinimumWidth(260)
        self.combo_adapter.currentIndexChanged.connect(self._on_adapter_changed)
        btn_adp_ref = QPushButton("Refresh")
        btn_adp_ref.clicked.connect(self._load_dns_adapters)
        self.btn_dns_bench = QPushButton("⏱️ Test All Latencies")
        self.btn_dns_bench.clicked.connect(self._run_dns_benchmark)
        btn_flush = QPushButton("🧹 Flush DNS Cache")
        btn_flush.clicked.connect(self._flush_dns)
        btn_dhcp = QPushButton("↺ Reset to DHCP")
        btn_dhcp.clicked.connect(self._reset_dns_dhcp)
        al.addWidget(self.combo_adapter, stretch=1)
        al.addWidget(btn_adp_ref)
        al.addWidget(self.btn_dns_bench)
        al.addWidget(btn_flush)
        al.addWidget(btn_dhcp)
        lay.addWidget(adp_card)

        self.lbl_current_dns = QLabel("Current DNS: Loading...")
        self.lbl_current_dns.setProperty("class", "subtitle-text")
        lay.addWidget(self.lbl_current_dns)

        self.lbl_vpn_dns_note = QLabel("")
        self.lbl_vpn_dns_note.setProperty("class", "meta-text")
        self.lbl_vpn_dns_note.setWordWrap(True)
        self.lbl_vpn_dns_note.setVisible(False)
        lay.addWidget(self.lbl_vpn_dns_note)

        # Rich DNS provider catalog table (all 6 requested vendors + variants)
        self.table_dns = QTableWidget(len(dev_ops.SECURE_DNS_PROVIDERS), 6)
        self.table_dns.setHorizontalHeaderLabels(["Provider / Profile", "Filtering", "IPv4 Servers", "Encryption", "Ping (ms)", "Description"])
        self._dns_col_widths = [235, 145, 165, 112, 88, 360]
        self._configure_resizable_table(self.table_dns, self._dns_col_widths, row_height=44, min_row_height=32)
        self.table_dns.setMinimumHeight(250)

        for r, prov in enumerate(dev_ops.SECURE_DNS_PROVIDERS):
            it_name = QTableWidgetItem(prov["name"])
            it_name.setData(Qt.ItemDataRole.UserRole, prov["id"])
            it_name.setFlags(it_name.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.table_dns.setItem(r, 0, it_name)

            it_flt = QTableWidgetItem(prov["filtering"])
            it_flt.setFlags(it_flt.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.table_dns.setItem(r, 1, it_flt)

            it_ip = QTableWidgetItem(", ".join(prov["ipv4"]))
            it_ip.setFlags(it_ip.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.table_dns.setItem(r, 2, it_ip)

            enc_tags = []
            if prov["supports_doh"]:
                enc_tags.append("DoH")
            if prov["supports_dot"]:
                enc_tags.append("DoT")
            if prov["dnssec"]:
                enc_tags.append("DNSSEC")
            enc_str = " • ".join(enc_tags) if enc_tags else "Plain 53 only"
            it_enc = QTableWidgetItem(enc_str)
            it_enc.setFlags(it_enc.flags() & ~Qt.ItemFlag.ItemIsEditable)
            it_enc.setForeground(QColor("#3fb950" if (prov["supports_doh"] or prov["supports_dot"]) else "#d29922"))
            self.table_dns.setItem(r, 3, it_enc)

            it_lat = QTableWidgetItem("—")
            it_lat.setFlags(it_lat.flags() & ~Qt.ItemFlag.ItemIsEditable)
            it_lat.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
            self.table_dns.setItem(r, 4, it_lat)

            it_desc = QTableWidgetItem(prov["description"])
            it_desc.setToolTip(prov["description"])
            it_desc.setFlags(it_desc.flags() & ~Qt.ItemFlag.ItemIsEditable)
            self.table_dns.setItem(r, 5, it_desc)

        self.table_dns.itemSelectionChanged.connect(self._on_dns_table_selected)
        lay.addWidget(self.table_dns, stretch=1)

        # Selected DNS details & DoH / DoT options card
        cfg_card = QFrame()
        cfg_card.setProperty("class", "stat-card")
        cl = QVBoxLayout(cfg_card)
        cl.setSpacing(8)

        row_sel = QHBoxLayout()
        row_sel.addWidget(QLabel("Selected Resolver:"))
        self.combo_dns_provider = QComboBox()
        for prov in dev_ops.SECURE_DNS_PROVIDERS:
            self.combo_dns_provider.addItem(f"{prov['vendor']} — {prov['name']}", prov["id"])
        self.combo_dns_provider.addItem("Custom DNS Server...", "custom")
        self.combo_dns_provider.currentIndexChanged.connect(self._on_dns_combo_changed)
        row_sel.addWidget(self.combo_dns_provider, stretch=1)
        cl.addLayout(row_sel)

        self.lbl_dns_detail = QLabel("")
        self.lbl_dns_detail.setProperty("class", "subtitle-text")
        self.lbl_dns_detail.setWordWrap(True)
        cl.addWidget(self.lbl_dns_detail)

        # Custom DNS fields (hidden unless "custom" chosen)
        self.custom_dns_box = QWidget()
        cd_lay = QGridLayout(self.custom_dns_box)
        cd_lay.setContentsMargins(0, 0, 0, 0)
        cd_lay.setSpacing(6)
        self.txt_custom_ipv4 = QLineEdit()
        self.txt_custom_ipv4.setPlaceholderText("IPv4 (e.g. 94.140.14.14, 94.140.15.15)")
        self.txt_custom_ipv6 = QLineEdit()
        self.txt_custom_ipv6.setPlaceholderText("IPv6 optional (comma-separated)")
        self.txt_custom_doh = QLineEdit()
        self.txt_custom_doh.setPlaceholderText("DoH URL optional (https://dns.example.com/dns-query)")
        self.txt_custom_dot = QLineEdit()
        self.txt_custom_dot.setPlaceholderText("DoT hostname optional (dns.example.com)")
        cd_lay.addWidget(QLabel("IPv4:"), 0, 0)
        cd_lay.addWidget(self.txt_custom_ipv4, 0, 1)
        cd_lay.addWidget(QLabel("IPv6:"), 0, 2)
        cd_lay.addWidget(self.txt_custom_ipv6, 0, 3)
        cd_lay.addWidget(QLabel("DoH URL:"), 1, 0)
        cd_lay.addWidget(self.txt_custom_doh, 1, 1)
        cd_lay.addWidget(QLabel("DoT Host:"), 1, 2)
        cd_lay.addWidget(self.txt_custom_dot, 1, 3)
        self.custom_dns_box.setVisible(False)
        cl.addWidget(self.custom_dns_box)

        # Encryption checkboxes row
        opt_row = QHBoxLayout()
        opt_row.setSpacing(14)
        self.chk_dns_doh = QCheckBox("Enable DNS-over-HTTPS (DoH, port 443)")
        self.chk_dns_doh.setChecked(True)
        self.chk_dns_dot = QCheckBox("Enable DNS-over-TLS (DoT, port 853)")
        self.chk_dns_dot.setChecked(False)
        self.chk_dns_fallback = QCheckBox("Allow Plaintext UDP Fallback")
        self.chk_dns_fallback.setChecked(True)
        self.chk_dns_ipv6 = QCheckBox("Configure IPv6 Servers")
        self.chk_dns_ipv6.setChecked(True)
        opt_row.addWidget(self.chk_dns_doh)
        opt_row.addWidget(self.chk_dns_dot)
        opt_row.addWidget(self.chk_dns_fallback)
        opt_row.addWidget(self.chk_dns_ipv6)
        opt_row.addStretch()

        self.btn_dns_apply = QPushButton("🔐 Apply Secure DNS")
        self.btn_dns_apply.setProperty("class", "suggested-action")
        self.btn_dns_apply.clicked.connect(self._apply_dns)
        opt_row.addWidget(self.btn_dns_apply)
        cl.addLayout(opt_row)

        persist_row = QHBoxLayout()
        persist_row.setSpacing(12)
        self.chk_dns_persist = QCheckBox("Remember & re-apply automatically after reboot")
        self.chk_dns_persist.setChecked(True)
        self.chk_dns_persist.setToolTip(
            "Saves your chosen DNS provider/custom servers and re-applies them automatically on boot/startup if Windows or DHCP resets them."
        )
        self.lbl_dns_saved = QLabel("Saved DNS: None (Automatic / DHCP)")
        self.lbl_dns_saved.setProperty("class", "meta-text")
        persist_row.addWidget(self.chk_dns_persist)
        persist_row.addWidget(self.lbl_dns_saved, stretch=1)
        cl.addLayout(persist_row)

        self.lbl_dns_status = QLabel("Tip: DoH blends with HTTPS traffic and has the broadest Windows 11 support; DoT uses dedicated TLS port 853.")
        self.lbl_dns_status.setProperty("class", "subtitle-text")
        self.lbl_dns_status.setWordWrap(True)
        cl.addWidget(self.lbl_dns_status)
        lay.addWidget(cfg_card)

        self.table_dns.selectRow(0)
        self._on_dns_combo_changed(0)
        self._update_saved_dns_label()
        return w

    # ── Tab 5: Clear Windows Logs ─────────────────────────────────────

    def _build_logs_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(12)

        card = QFrame()
        card.setProperty("class", "stat-card")
        cl = QVBoxLayout(card)
        cl.setSpacing(8)
        t = QLabel("📜 Windows Event Viewer Log Cleaner")
        t.setStyleSheet("font-size: 14px; font-weight: bold;")
        cl.addWidget(t)
        self.lbl_logs_summary = QLabel("Checking Windows Event Log size and channel count...")
        self.lbl_logs_summary.setProperty("class", "subtitle-text")
        cl.addWidget(self.lbl_logs_summary)

        warn = QLabel("Note: Clearing Windows Event Logs requires Administrator privileges. Some protected ETW/analytic channels refuse clearing by Windows design.")
        warn.setProperty("class", "meta-text")
        warn.setWordWrap(True)
        cl.addWidget(warn)

        row = QHBoxLayout()
        self.btn_core_logs = QPushButton("🧹 Clear Core Logs (Application / Security / System / Setup)")
        self.btn_core_logs.clicked.connect(lambda: self._clear_win_logs("core"))
        self.btn_clear_all_logs = QPushButton("🗑️ Clear ALL Windows Event Logs")
        self.btn_clear_all_logs.setProperty("class", "destructive-action")
        self.btn_clear_all_logs.clicked.connect(lambda: self._clear_win_logs("all"))
        self.btn_ref_logs = QPushButton("Refresh Summary")
        self.btn_ref_logs.clicked.connect(self._load_logs_summary)
        row.addWidget(self.btn_core_logs)
        row.addWidget(self.btn_clear_all_logs)
        row.addWidget(self.btn_ref_logs)
        row.addStretch()
        cl.addLayout(row)

        self.progress_logs = QProgressBar()
        self.progress_logs.setValue(0)
        cl.addWidget(self.progress_logs)

        self.txt_logs_out = QTextEdit()
        self.txt_logs_out.setReadOnly(True)
        self.txt_logs_out.setMinimumHeight(200)
        self.txt_logs_out.setPlaceholderText("Log clearing results will appear here...")
        cl.addWidget(self.txt_logs_out)
        lay.addWidget(card, stretch=1)
        return w

    # ── Tab 6: DISM, SFC & Repair ─────────────────────────────────────

    def _build_dism_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(10)

        lbl = QLabel("Run official Microsoft servicing and integrity tools with live streaming output. Requires Administrator privileges for repairs.")
        lbl.setProperty("class", "subtitle-text")
        lbl.setWordWrap(True)
        lay.addWidget(lbl)

        grid = QGridLayout()
        grid.setSpacing(8)
        self._repair_buttons: List[Any] = []
        cmd_keys = [
            ("dism_check", 0, 0, True),
            ("dism_scan", 0, 1, False),
            ("dism_restore", 0, 2, True),
            ("dism_cleanup", 0, 3, False),
            ("sfc_scan", 1, 0, True),
            ("chkdsk_scan", 1, 1, False),
            ("disk_health", 1, 2, False),
            ("ssd_trim", 1, 3, False),
        ]
        for key, r, c, primary in cmd_keys:
            spec = dev_ops.MAINTENANCE_COMMANDS[key]
            btn = QPushButton(spec["title"])
            btn.setToolTip(spec["description"])
            btn.setMinimumHeight(34)
            if primary:
                btn.setProperty("class", "suggested-action")
            btn.clicked.connect(lambda _=False, k=key: self._start_repair_cmd(k))
            self._repair_buttons.append(btn)
            grid.addWidget(btn, r, c)
        lay.addLayout(grid)

        ctrl_row = QHBoxLayout()
        self.lbl_repair_status = QLabel("Ready to run DISM / SFC / Disk repair.")
        self.lbl_repair_status.setProperty("class", "subtitle-text")
        self.btn_repair_stop = QPushButton("⏹️ Stop Command")
        self.btn_repair_stop.setEnabled(False)
        self.btn_repair_stop.clicked.connect(lambda: self._cancel_repair.set())
        btn_clr_out = QPushButton("Clear Output")
        btn_clr_out.clicked.connect(lambda: self.txt_repair_out.clear())
        ctrl_row.addWidget(self.lbl_repair_status, stretch=1)
        ctrl_row.addWidget(self.btn_repair_stop)
        ctrl_row.addWidget(btn_clr_out)
        lay.addLayout(ctrl_row)

        self.txt_repair_out = QTextEdit()
        self.txt_repair_out.setReadOnly(True)
        self.txt_repair_out.setStyleSheet("font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 12px;")
        self.txt_repair_out.setMinimumHeight(290)
        self.txt_repair_out.setPlaceholderText("Live DISM / SFC / CHKDSK / SMART output streams here...")
        lay.addWidget(self.txt_repair_out, stretch=1)
        return w

    # ── Tab 7: Extra PC Maintenance ───────────────────────────────────

    def _build_maintenance_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(14, 14, 14, 14)
        lay.setSpacing(12)

        # Quick utilities grid
        util_card = QFrame()
        util_card.setProperty("class", "stat-card")
        ul = QVBoxLayout(util_card)
        ul.setSpacing(8)
        ut = QLabel("🧰 Quick PC Maintenance Utilities")
        ut.setStyleSheet("font-size: 14px; font-weight: bold;")
        ul.addWidget(ut)

        ug = QGridLayout()
        ug.setSpacing(8)
        b_rp = QPushButton("🛡️ Create System Restore Point")
        b_rp.setProperty("class", "suggested-action")
        b_rp.clicked.connect(self._create_restore_point)
        b_icon = QPushButton("🖼️ Rebuild Icon Cache")
        b_icon.clicked.connect(self._rebuild_icons)
        b_batt = QPushButton("🔋 Generate Battery Report")
        b_batt.clicked.connect(self._battery_report)
        b_pend = QPushButton("🔄 Check Pending Reboot")
        b_pend.clicked.connect(self._check_reboot_status)
        ug.addWidget(b_rp, 0, 0)
        ug.addWidget(b_icon, 0, 1)
        ug.addWidget(b_batt, 0, 2)
        ug.addWidget(b_pend, 0, 3)
        ul.addLayout(ug)

        self.lbl_drives_snap = QLabel("Storage snapshot loading...")
        self.lbl_drives_snap.setProperty("class", "subtitle-text")
        self.lbl_drives_snap.setWordWrap(True)
        ul.addWidget(self.lbl_drives_snap)
        lay.addWidget(util_card)

        # Network Stack Repair Card
        net_card = QFrame()
        net_card.setProperty("class", "stat-card")
        nl = QVBoxLayout(net_card)
        nl.setSpacing(8)
        nh = QHBoxLayout()
        nt = QLabel("🌐 Network Stack Repair & Reset")
        nt.setStyleSheet("font-size: 14px; font-weight: bold;")
        nh.addWidget(nt, stretch=1)
        self.btn_run_net = QPushButton("Run Selected Network Fixes")
        self.btn_run_net.setProperty("class", "suggested-action")
        self.btn_run_net.clicked.connect(self._run_net_repair)
        nh.addWidget(self.btn_run_net)
        nl.addLayout(nh)

        ng = QGridLayout()
        self._net_checks = {}
        for i, step in enumerate(dev_ops.NETWORK_REPAIR_STEPS):
            chk = QCheckBox(step["label"])
            chk.setChecked(bool(step["default"]))
            self._net_checks[step["id"]] = chk
            ng.addWidget(chk, i // 3, i % 3)
        nl.addLayout(ng)

        self.txt_net_out = QTextEdit()
        self.txt_net_out.setReadOnly(True)
        self.txt_net_out.setMaximumHeight(110)
        self.txt_net_out.setStyleSheet("font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 11px;")
        self.txt_net_out.setPlaceholderText("Network repair command output...")
        nl.addWidget(self.txt_net_out)
        lay.addWidget(net_card)

        # Startup Programs Manager Card
        su_card = QFrame()
        su_card.setProperty("class", "stat-card")
        sl = QVBoxLayout(su_card)
        sl.setSpacing(8)
        sh = QHBoxLayout()
        st = QLabel("🚀 Startup Programs Manager")
        st.setStyleSheet("font-size: 14px; font-weight: bold;")
        sh.addWidget(st, stretch=1)
        btn_su_fit = QPushButton("↕ Auto-Fit Rows")
        btn_su_fit.setToolTip("Expand all rows vertically to show full wrapped process commands")
        btn_su_fit.clicked.connect(lambda: self._autofit_table_rows(self.table_startup, 36))
        btn_su_reset = QPushButton("↺ Reset Layout")
        btn_su_reset.setToolTip("Reset column widths and row heights to defaults")
        btn_su_reset.clicked.connect(lambda: self._reset_table_layout(self.table_startup, self._startup_col_widths, 36))
        btn_su_ref = QPushButton("Refresh Startup List")
        btn_su_ref.clicked.connect(self._load_startup_items)
        sh.addWidget(btn_su_fit)
        sh.addWidget(btn_su_reset)
        sh.addWidget(btn_su_ref)
        sl.addLayout(sh)

        su_hint = QLabel("Tip: Drag row dividers (left gutter) or column borders to resize freely, double-click a divider to fit, or select a process below for full text.")
        su_hint.setProperty("class", "meta-text")
        su_hint.setWordWrap(True)
        sl.addWidget(su_hint)

        self.table_startup = QTableWidget(0, 5)
        self.table_startup.setHorizontalHeaderLabels(["Status", "Program", "Location", "Command / Path", "Action"])
        self._startup_col_widths = [92, 210, 150, 500, 100]
        self._configure_resizable_table(self.table_startup, self._startup_col_widths, row_height=36, min_row_height=30)
        self.table_startup.setMinimumHeight(250)
        self.table_startup.itemSelectionChanged.connect(self._on_startup_selection_changed)
        sl.addWidget(self.table_startup)

        # Selected process full-text inspector
        su_det_hdr = QHBoxLayout()
        lbl_su_det = QLabel("Selected Process Details (Full Text)")
        lbl_su_det.setProperty("class", "subtitle-text")
        su_det_hdr.addWidget(lbl_su_det, stretch=1)
        self.btn_su_copy = QPushButton("📋 Copy Command")
        self.btn_su_copy.setEnabled(False)
        self.btn_su_copy.clicked.connect(self._copy_selected_startup_command)
        self.btn_su_open = QPushButton("📂 Open Location")
        self.btn_su_open.setEnabled(False)
        self.btn_su_open.clicked.connect(self._open_selected_startup_location)
        su_det_hdr.addWidget(self.btn_su_copy)
        su_det_hdr.addWidget(self.btn_su_open)
        sl.addLayout(su_det_hdr)

        self.txt_startup_detail = QTextEdit()
        self.txt_startup_detail.setReadOnly(True)
        self.txt_startup_detail.setMaximumHeight(82)
        self.txt_startup_detail.setStyleSheet("font-family: 'Cascadia Mono', 'Consolas', monospace; font-size: 11px;")
        self.txt_startup_detail.setPlaceholderText("Select any startup program row above to inspect its full name, location, and complete command line...")
        sl.addWidget(self.txt_startup_detail)

        lay.addWidget(su_card, stretch=1)
        return w

    # ── Refresh & Background Loaders ──────────────────────────────────

    def refresh(self, force: bool = False):
        if not HAS_PYQT6:
            return
        if self._initial_loaded and not force:
            return
        self._initial_loaded = True
        self._load_health()
        self._load_opt_states()
        self._load_dns_adapters()
        self._load_logs_summary()
        self._load_startup_items()

    def _load_health(self):
        threading.Thread(
            target=lambda: self._health_ready.emit(dev_ops.get_system_health_snapshot()),
            daemon=True, name="devopt-health",
        ).start()

    def _apply_health_snapshot(self, snap: dict):
        adm = "Administrator" if snap.get("is_admin") else "Standard User (some actions need Admin)"
        rb = "  •  ⚠️ Reboot Pending" if (snap.get("reboot_pending") or {}).get("reboot_pending") else ""
        batt_str = ""
        if snap.get("battery"):
            b = snap["battery"]
            batt_str = f"  •  🔋 {b['percent']:.0f}%{' (AC)' if b['plugged_in'] else ''}"
        self.lbl_hero_pills.setText(
            f"🖥️ {snap.get('os_name', 'Windows')} (Build {snap.get('build', 0)}.{snap.get('ubr', 0)})  •  "
            f"RAM {snap.get('ram_used_gb', 0)}/{snap.get('ram_total_gb', 0)} GB ({snap.get('ram_percent', 0)}%)  •  "
            f"Uptime {snap.get('uptime_hours', 0)}h  •  {adm}{batt_str}{rb}"
        )
        drives = snap.get("drives") or []
        if drives:
            d_txt = "  |  ".join(
                f"{d['mount']} {d['free_gb']} GB free / {d['total_gb']} GB ({d['used_pct']}% used)"
                for d in drives
            )
            self.lbl_drives_snap.setText(f"💽 Drives: {d_txt}")
        hib = snap.get("hibernation")
        if hib is True:
            self.btn_hiber.setText("Disable Hibernation (Free Space)")
        elif hib is False:
            self.btn_hiber.setText("Enable Hibernation")

    # ── Temp Cleaner Slots ────────────────────────────────────────────

    def _scan_temp(self):
        self.btn_temp_scan.setEnabled(False)
        self.btn_temp_clean.setEnabled(False)
        self.lbl_temp_status.setText("Scanning temp & cache directories...")

        def worker():
            res = dev_ops.scan_temp_categories()
            self._temp_scan_ready.emit(res)

        threading.Thread(target=worker, daemon=True, name="devopt-temp-scan").start()

    def _apply_temp_scan(self, results: list):
        self.btn_temp_scan.setEnabled(True)
        self._temp_results = list(results or [])
        self.table_temp.setRowCount(len(self._temp_results))
        total_b = 0
        for r, item in enumerate(self._temp_results):
            total_b += int(item.get("bytes", 0))
            chk = QTableWidgetItem()
            chk.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            chk.setCheckState(Qt.CheckState.Checked if item.get("default") else Qt.CheckState.Unchecked)
            chk.setData(Qt.ItemDataRole.UserRole, item["id"])
            self.table_temp.setItem(r, 0, chk)
            name_it = QTableWidgetItem(item["name"])
            name_it.setToolTip(item["name"])
            self.table_temp.setItem(r, 1, name_it)
            self.table_temp.setItem(r, 2, QTableWidgetItem(f"{item['file_count']:,}"))
            sz_item = QTableWidgetItem(item["size_label"])
            sz_item.setForeground(QColor("#58a6ff" if item["bytes"] > 0 else "#8b949e"))
            self.table_temp.setItem(r, 3, sz_item)
            d_item = QTableWidgetItem(item["description"])
            d_item.setToolTip(item["description"])
            self.table_temp.setItem(r, 4, d_item)
        self.btn_temp_clean.setEnabled(bool(self._temp_results))
        self._on_temp_selection_changed()
        self.lbl_temp_status.setText(f"Scan complete: {dev_ops.format_bytes(total_b)} found across {len(self._temp_results)} categories.")

    def _on_temp_selection_changed(self):
        row = self.table_temp.currentRow()
        if row < 0 or row >= len(self._temp_results):
            self.txt_temp_detail.clear()
            return
        itm = self._temp_results[row]
        self.txt_temp_detail.setPlainText(
            f"Category: {itm.get('name', '')}  |  Files: {int(itm.get('file_count', 0)):,}  |  Size: {itm.get('size_label', '')}\n"
            f"{itm.get('description', '')}"
        )

    def _select_temp_preset(self, mode: str):
        rows = self.table_temp.rowCount()
        if rows == 0:
            return
        if mode == "safe":
            defaults = {i["id"]: bool(i.get("default")) for i in self._temp_results}
            for r in range(rows):
                it = self.table_temp.item(r, 0)
                if it:
                    cid = it.data(Qt.ItemDataRole.UserRole)
                    it.setCheckState(Qt.CheckState.Checked if defaults.get(cid) else Qt.CheckState.Unchecked)
        else:
            any_off = any(
                self.table_temp.item(r, 0) and self.table_temp.item(r, 0).checkState() != Qt.CheckState.Checked
                for r in range(rows)
            )
            st = Qt.CheckState.Checked if any_off else Qt.CheckState.Unchecked
            for r in range(rows):
                it = self.table_temp.item(r, 0)
                if it:
                    it.setCheckState(st)

    def _clean_temp(self):
        selected = []
        for r in range(self.table_temp.rowCount()):
            it = self.table_temp.item(r, 0)
            if it and it.checkState() == Qt.CheckState.Checked:
                selected.append(it.data(Qt.ItemDataRole.UserRole))
        if not selected:
            QMessageBox.information(self, "Nothing Selected", "Check at least one category to clean.")
            return
        if not self._authorize("clean temporary and junk files"):
            return
        if "recycle_bin" in selected:
            ans = QMessageBox.question(
                self, "Confirm Recycle Bin Cleanup",
                "You selected Recycle Bin — files in it will be permanently deleted.\n\nProceed with cleaning selected categories?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
        self.btn_temp_scan.setEnabled(False)
        self.btn_temp_clean.setEnabled(False)

        def worker():
            res = dev_ops.clean_temp_categories(selected, progress_cb=lambda m: self._temp_progress.emit(m))
            self._temp_clean_ready.emit(res)

        threading.Thread(target=worker, daemon=True, name="devopt-temp-clean").start()

    def _apply_temp_clean(self, res: dict):
        self.btn_temp_scan.setEnabled(True)
        self.btn_temp_clean.setEnabled(True)
        msg = f"Freed {res.get('freed_label', '0 B')} ({res.get('deleted_files', 0):,} deleted, {res.get('skipped_files', 0):,} locked/skipped)."
        self.lbl_temp_status.setText(msg)
        self._log_event("device_temp_clean", "info", msg)
        details = "\n".join(f"• {d}" for d in res.get("details", []))
        QMessageBox.information(self, "Cleanup Complete", f"{msg}\n\n{details}")
        self._scan_temp()

    # ── Optimize Win 11 Slots ─────────────────────────────────────────

    def _load_opt_states(self):
        def worker():
            states = dev_ops.get_optimization_states()
            plans = dev_ops.get_power_plans()
            hib = dev_ops.is_hibernation_enabled()
            self._opt_states_ready.emit(states, plans, hib)

        threading.Thread(target=worker, daemon=True, name="devopt-opt-load").start()

    def _get_saved_opt_config(self) -> Dict[str, Any]:
        profiles = getattr(self.main_win, "profiles", None)
        if profiles is None or not hasattr(profiles, "get_setting"):
            return {}
        cfg = profiles.get_setting("win11_optimizations_config", None)
        return dict(cfg) if isinstance(cfg, dict) else {}

    def _save_opt_config(self, updates: Dict[str, Any]) -> None:
        profiles = getattr(self.main_win, "profiles", None)
        if profiles is None or not hasattr(profiles, "update_settings"):
            return
        cfg = self._get_saved_opt_config()
        cfg.update(updates)
        cfg["updated_at"] = time.time()
        try:
            profiles.update_settings({"win11_optimizations_config": cfg})
        except Exception as exc:
            logger.debug(f"Could not persist win11_optimizations_config: {exc}")
        self._update_saved_opt_label()

    def _on_opt_persist_toggled(self, checked: bool) -> None:
        cfg = self._get_saved_opt_config()
        if cfg:
            self._save_opt_config({"persist_on_reboot": bool(checked)})

    def _update_saved_opt_label(self) -> None:
        if not hasattr(self, "lbl_opt_saved"):
            return
        cfg = self._get_saved_opt_config()
        if not cfg:
            self.lbl_opt_saved.setText("Saved Profile: None yet (apply a tweak, power plan, or hibernation toggle to remember it)")
            return
        parts: List[str] = []
        en_cnt = len(cfg.get("enabled_ids") or [])
        rev_cnt = len(cfg.get("reverted_ids") or [])
        if en_cnt:
            parts.append(f"{en_cnt} enabled")
        if rev_cnt:
            parts.append(f"{rev_cnt} reverted")
        if cfg.get("power_plan_name"):
            parts.append(f"Plan: {cfg['power_plan_name']}")
        elif cfg.get("power_plan_guid"):
            parts.append("Power plan saved")
        if isinstance(cfg.get("hibernation_enabled"), bool):
            parts.append(f"Hibernation: {'ON' if cfg['hibernation_enabled'] else 'OFF'}")
        mode_s = "persists on reboot" if cfg.get("persist_on_reboot", True) else "remembered only"
        self.lbl_opt_saved.setText(f"Saved ({mode_s}): " + (" • ".join(parts) if parts else "No items"))

    def _apply_opt_states(self, states: list, plans: list, hib: Any):
        saved_cfg = self._get_saved_opt_config()
        saved_enabled = set(str(x) for x in (saved_cfg.get("enabled_ids") or []))
        saved_reverted = set(str(x) for x in (saved_cfg.get("reverted_ids") or []))
        for s in states or []:
            lbl = self._opt_status_labels.get(s["id"])
            if lbl:
                if s.get("is_applied"):
                    lbl.setText("✓ Optimized")
                    lbl.setStyleSheet("color: #3fb950; font-size: 11px; font-weight: bold;")
                else:
                    lbl.setText("Default")
                    lbl.setStyleSheet("color: #8b949e; font-size: 11px;")
        if not self._opt_ui_restored_once and saved_cfg:
            self._opt_ui_restored_once = True
            for oid, chk in self._opt_checks.items():
                if oid in saved_enabled:
                    chk.setChecked(True)
                elif oid in saved_reverted:
                    chk.setChecked(False)
            if hasattr(self, "chk_opt_persist"):
                self.chk_opt_persist.blockSignals(True)
                self.chk_opt_persist.setChecked(bool(saved_cfg.get("persist_on_reboot", True)))
                self.chk_opt_persist.blockSignals(False)
        self.combo_power.clear()
        saved_guid = str(saved_cfg.get("power_plan_guid") or "").strip().lower()
        selected_idx = -1
        for idx, p in enumerate(plans or []):
            label = f"{p['name']}{' (Active)' if p.get('active') else ''}"
            self.combo_power.addItem(label, p["guid"])
            if p.get("active"):
                selected_idx = idx
            elif selected_idx == -1 and saved_guid and str(p.get("guid") or "").lower() == saved_guid:
                selected_idx = idx
        if selected_idx >= 0:
            self.combo_power.setCurrentIndex(selected_idx)
        if hib is True:
            self.btn_hiber.setText("Disable Hibernation (Free Space)")
        elif hib is False:
            self.btn_hiber.setText("Enable Hibernation")
        self._update_saved_opt_label()

    def _apply_selected_optimizations(self, enable: bool):
        chosen = [oid for oid, chk in self._opt_checks.items() if chk.isChecked()]
        if not chosen:
            QMessageBox.information(self, "No Optimizations Selected", "Check one or more optimizations first.")
            return
        if not self._authorize("apply Windows 11 optimizations"):
            return
        ok_msgs = []
        err_msgs = []
        ok_ids: List[str] = []
        for oid in chosen:
            ok, msg = dev_ops.apply_optimization(oid, enable=enable)
            if ok:
                ok_msgs.append(msg)
                ok_ids.append(oid)
            else:
                err_msgs.append(msg)
        if ok_ids:
            cfg = self._get_saved_opt_config()
            en_set = set(str(x) for x in (cfg.get("enabled_ids") or []))
            rev_set = set(str(x) for x in (cfg.get("reverted_ids") or []))
            if enable:
                en_set.update(ok_ids)
                rev_set.difference_update(ok_ids)
            else:
                rev_set.update(ok_ids)
                en_set.difference_update(ok_ids)
            self._save_opt_config({
                "persist_on_reboot": bool(self.chk_opt_persist.isChecked()) if hasattr(self, "chk_opt_persist") else True,
                "enabled_ids": sorted(en_set),
                "reverted_ids": sorted(rev_set),
            })
        self._load_opt_states()
        self.lbl_opt_status.setText(f"Applied {len(ok_msgs)} optimization(s)" + (f", {len(err_msgs)} failed." if err_msgs else "."))
        self._log_event("device_optimize_win11", "info", f"Win11 optimizations ({'enable' if enable else 'revert'}): {len(ok_msgs)} ok, {len(err_msgs)} failed")
        summary = "\n".join([f"✓ {m}" for m in ok_msgs] + [f"✗ {m}" for m in err_msgs])
        if ok_ids and hasattr(self, "chk_opt_persist") and self.chk_opt_persist.isChecked():
            summary += "\n\n(Saved — will persist after reboot.)"
        (QMessageBox.warning if err_msgs else QMessageBox.information)(self, "Windows 11 Optimizations", summary)

    def _apply_power_plan(self):
        guid = self.combo_power.currentData()
        if not guid:
            return
        if not self._authorize("change Windows power plan"):
            return
        plan_name = self.combo_power.currentText().replace(" (Active)", "").strip()
        ok, msg = dev_ops.set_power_plan(str(guid))
        if ok:
            self._save_opt_config({
                "persist_on_reboot": bool(self.chk_opt_persist.isChecked()) if hasattr(self, "chk_opt_persist") else True,
                "power_plan_guid": str(guid),
                "power_plan_name": plan_name,
            })
            msg = f"{msg} (Saved — will persist after reboot.)" if (hasattr(self, "chk_opt_persist") and self.chk_opt_persist.isChecked()) else msg
        self._load_opt_states()
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Power Plan", msg)

    def _toggle_hibernation(self):
        if not self._authorize("toggle Windows hibernation"):
            return
        cur = dev_ops.is_hibernation_enabled()
        target = False if cur else True
        ok, msg = dev_ops.set_hibernation(target)
        if ok:
            self._save_opt_config({
                "persist_on_reboot": bool(self.chk_opt_persist.isChecked()) if hasattr(self, "chk_opt_persist") else True,
                "hibernation_enabled": bool(target),
            })
            msg = f"{msg} (Saved — will persist after reboot.)" if (hasattr(self, "chk_opt_persist") and self.chk_opt_persist.isChecked()) else msg
        self._load_opt_states()
        self._load_health()
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Hibernation", msg)

    # ── Registry Cleaner Slots ────────────────────────────────────────

    def _scan_registry(self):
        self.btn_reg_scan.setEnabled(False)
        self.btn_reg_clean.setEnabled(False)
        self.lbl_reg_status.setText("Scanning safe registry locations...")
        threading.Thread(target=lambda: self._reg_scan_ready.emit(dev_ops.scan_registry_issues()), daemon=True, name="devopt-reg-scan").start()

    def _apply_reg_scan(self, items: list):
        self.btn_reg_scan.setEnabled(True)
        self._reg_results = list(items or [])
        self.table_reg.setRowCount(len(self._reg_results))
        for r, itm in enumerate(self._reg_results):
            chk = QTableWidgetItem()
            chk.setFlags(Qt.ItemFlag.ItemIsUserCheckable | Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable)
            chk.setCheckState(Qt.CheckState.Checked)
            chk.setData(Qt.ItemDataRole.UserRole, r)
            self.table_reg.setItem(r, 0, chk)
            self.table_reg.setItem(r, 1, QTableWidgetItem(itm["category"]))
            rk = QTableWidgetItem(itm["risk"])
            rk.setForeground(QColor("#3fb950"))
            self.table_reg.setItem(r, 2, rk)
            entry_str = f"{itm['hive']}\\{itm['subkey']}" + (f" -> {itm['value_name']}" if itm.get("value_name") else "")
            ei = QTableWidgetItem(entry_str)
            ei.setToolTip(f"{entry_str}\nValue: {itm.get('value_data', '')}")
            self.table_reg.setItem(r, 3, ei)
            reason_it = QTableWidgetItem(itm["reason"])
            reason_it.setToolTip(itm["reason"])
            self.table_reg.setItem(r, 4, reason_it)
        self.btn_reg_clean.setEnabled(bool(self._reg_results))
        self._on_reg_selection_changed()
        self.lbl_reg_status.setText(
            f"Found {len(self._reg_results)} stale registry reference(s)." if self._reg_results
            else "Registry looks clean — no stale references found."
        )

    def _on_reg_selection_changed(self):
        row = self.table_reg.currentRow()
        if row < 0 or row >= len(self._reg_results):
            self.txt_reg_detail.clear()
            return
        itm = self._reg_results[row]
        entry_str = f"{itm.get('hive', '')}\\{itm.get('subkey', '')}" + (
            f" -> {itm.get('value_name', '')}" if itm.get("value_name") else ""
        )
        lines = [
            f"Entry: {entry_str}",
            f"Category: {itm.get('category', '')}  |  Risk: {itm.get('risk', '')}",
        ]
        if itm.get("value_data"):
            lines.append(f"Value: {itm['value_data']}")
        lines.append(f"Reason: {itm.get('reason', '')}")
        self.txt_reg_detail.setPlainText("\n".join(lines))

    def _toggle_select_all_reg(self):
        rows = self.table_reg.rowCount()
        if not rows:
            return
        any_off = any(
            self.table_reg.item(r, 0) and self.table_reg.item(r, 0).checkState() != Qt.CheckState.Checked
            for r in range(rows)
        )
        st = Qt.CheckState.Checked if any_off else Qt.CheckState.Unchecked
        for r in range(rows):
            it = self.table_reg.item(r, 0)
            if it:
                it.setCheckState(st)

    def _clean_registry(self):
        selected = []
        for r in range(self.table_reg.rowCount()):
            it = self.table_reg.item(r, 0)
            if it and it.checkState() == Qt.CheckState.Checked:
                idx = it.data(Qt.ItemDataRole.UserRole)
                if idx is not None and 0 <= int(idx) < len(self._reg_results):
                    selected.append(self._reg_results[int(idx)])
        if not selected:
            QMessageBox.information(self, "Nothing Selected", "Select at least one registry entry to clean.")
            return
        if not self._authorize("clean stale Windows registry entries"):
            return
        ans = QMessageBox.question(
            self, "Confirm Registry Cleanup",
            f"Clean {len(selected)} selected stale registry item(s)?\n\nA safety .reg backup will be exported automatically before deletion.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        self.btn_reg_scan.setEnabled(False)
        self.btn_reg_clean.setEnabled(False)
        threading.Thread(target=lambda: self._reg_clean_ready.emit(dev_ops.clean_registry_items(selected)), daemon=True, name="devopt-reg-clean").start()

    def _apply_reg_clean(self, res: dict):
        self.btn_reg_scan.setEnabled(True)
        bp = res.get("backup_path") or "None"
        msg = f"Cleaned {res.get('cleaned', 0)} item(s), failed {res.get('failed', 0)}.\nBackup: {bp}"
        self.lbl_reg_status.setText(f"Cleaned {res.get('cleaned', 0)} item(s). Backup saved.")
        self._log_event("device_registry_clean", "info", msg.replace("\n", " | "))
        errs = "\n".join(res.get("errors", [])[:6])
        (QMessageBox.warning if res.get("failed") else QMessageBox.information)(
            self, "Registry Cleanup Complete", msg + (f"\n\nErrors:\n{errs}" if errs else "")
        )
        self._scan_registry()

    def _dialog_restore_reg_backup(self):
        backups = dev_ops.list_registry_backups()
        if not backups:
            QMessageBox.information(self, "No Backups Found", "No automatic registry backups have been created yet.")
            return
        labels = [f"{b['name']}  ({b['size_label']} • {b['modified']})" for b in backups]
        choice, ok = QInputDialog.getItem(self, "Restore Registry Backup", "Select a .reg backup to import:", labels, 0, False)
        if ok and choice:
            idx = labels.index(choice)
            if not self._authorize("restore Windows registry backup"):
                return
            rok, rmsg = dev_ops.restore_registry_backup(backups[idx]["path"])
            (QMessageBox.information if rok else QMessageBox.warning)(self, "Registry Restore", rmsg)

    # ── Secure DNS Slots ──────────────────────────────────────────────

    def _load_dns_adapters(self):
        def worker():
            adps = dev_ops.get_network_adapters()
            enc = dev_ops.get_dns_encryption_status()
            self._dns_adapters_ready.emit(adps, enc)

        threading.Thread(target=worker, daemon=True, name="devopt-dns-load").start()

    def _get_saved_dns_config(self) -> Optional[Dict[str, Any]]:
        profiles = getattr(self.main_win, "profiles", None)
        if profiles is None or not hasattr(profiles, "get_setting"):
            return None
        cfg = profiles.get_setting("secure_dns_config", None)
        return cfg if isinstance(cfg, dict) else None

    def _update_saved_dns_label(self):
        if not hasattr(self, "lbl_dns_saved"):
            return
        cfg = self._get_saved_dns_config()
        if not cfg or not cfg.get("enabled"):
            self.lbl_dns_saved.setText("Saved DNS: None (Automatic / DHCP)")
            return
        pid = str(cfg.get("provider_id") or "")
        if pid == "custom":
            ips = ", ".join(cfg.get("custom_ipv4") or cfg.get("custom_ipv6") or [])
            name = f"Custom ({ips})" if ips else "Custom DNS"
        else:
            prov = dev_ops.get_dns_provider(pid)
            name = prov["name"] if prov else pid
        tags = []
        if cfg.get("enable_doh"):
            tags.append("DoH")
        if cfg.get("enable_dot"):
            tags.append("DoT")
        enc_s = f" [{', '.join(tags)}]" if tags else ""
        persist_s = "persists on reboot" if cfg.get("persist_on_reboot", True) else "remembered only"
        adp_s = str(cfg.get("adapter_name") or cfg.get("adapter_description") or "adapter")
        self.lbl_dns_saved.setText(f"Saved DNS ({persist_s}): {name}{enc_s} on '{adp_s}'")

    def _restore_saved_dns_ui_selection(self):
        cfg = self._get_saved_dns_config()
        if not cfg or not cfg.get("enabled"):
            return
        pid = str(cfg.get("provider_id") or "")
        if pid:
            for i in range(self.combo_dns_provider.count()):
                if self.combo_dns_provider.itemData(i) == pid:
                    self.combo_dns_provider.blockSignals(True)
                    self.combo_dns_provider.setCurrentIndex(i)
                    self.combo_dns_provider.blockSignals(False)
                    self._refresh_dns_detail(pid)
                    for r in range(self.table_dns.rowCount()):
                        it = self.table_dns.item(r, 0)
                        if it and it.data(Qt.ItemDataRole.UserRole) == pid:
                            self.table_dns.blockSignals(True)
                            self.table_dns.selectRow(r)
                            self.table_dns.blockSignals(False)
                            break
                    break
        if pid == "custom":
            self.txt_custom_ipv4.setText(", ".join(cfg.get("custom_ipv4") or []))
            self.txt_custom_ipv6.setText(", ".join(cfg.get("custom_ipv6") or []))
            self.txt_custom_doh.setText(str(cfg.get("custom_doh_url") or ""))
            self.txt_custom_dot.setText(str(cfg.get("custom_dot_host") or ""))
        if self.chk_dns_doh.isEnabled():
            self.chk_dns_doh.setChecked(bool(cfg.get("enable_doh", True)))
        if self.chk_dns_dot.isEnabled():
            self.chk_dns_dot.setChecked(bool(cfg.get("enable_dot", False)))
        self.chk_dns_fallback.setChecked(bool(cfg.get("allow_udp_fallback", True)))
        if self.chk_dns_ipv6.isEnabled():
            self.chk_dns_ipv6.setChecked(bool(cfg.get("enable_ipv6", True)))
        if hasattr(self, "chk_dns_persist"):
            self.chk_dns_persist.setChecked(bool(cfg.get("persist_on_reboot", True)))
        self._update_saved_dns_label()

    def _apply_dns_adapters(self, adapters: list, enc: dict):
        prev = self.combo_adapter.currentData()
        saved_cfg = self._get_saved_dns_config()
        saved_adp_name = str((saved_cfg or {}).get("adapter_name") or "").strip().lower() if (saved_cfg and saved_cfg.get("enabled")) else ""
        saved_adp_desc = str((saved_cfg or {}).get("adapter_description") or "").strip().lower() if (saved_cfg and saved_cfg.get("enabled")) else ""
        self.combo_adapter.blockSignals(True)
        self.combo_adapter.clear()
        for a in adapters or []:
            tag = "Connected" if str(a.get("status", "")).lower() == "up" else a.get("status", "")
            self.combo_adapter.addItem(f"{a['name']}  [{tag}]  ({a.get('description', '')})", a)
        # Re-select previous adapter, else saved adapter (first load), else first connected one
        target_idx = 0
        matched_pref = False
        for i in range(self.combo_adapter.count()):
            data = self.combo_adapter.itemData(i)
            if prev and isinstance(prev, dict) and data and data.get("name") == prev.get("name"):
                target_idx = i
                matched_pref = True
                break
        if not matched_pref and (saved_adp_name or saved_adp_desc):
            for i in range(self.combo_adapter.count()):
                data = self.combo_adapter.itemData(i)
                if not isinstance(data, dict):
                    continue
                if saved_adp_name and str(data.get("name") or "").strip().lower() == saved_adp_name:
                    target_idx = i
                    matched_pref = True
                    break
                if saved_adp_desc and str(data.get("description") or "").strip().lower() == saved_adp_desc:
                    target_idx = i
                    matched_pref = True
                    break
        if not matched_pref:
            for i in range(self.combo_adapter.count()):
                data = self.combo_adapter.itemData(i)
                if data and str(data.get("status", "")).lower() == "up":
                    target_idx = i
                    break
        if self.combo_adapter.count() > 0:
            self.combo_adapter.setCurrentIndex(target_idx)
        self.combo_adapter.blockSignals(False)
        self._dot_global_state = str((enc or {}).get("dot_global", "unknown"))
        self._on_adapter_changed(self.combo_adapter.currentIndex())
        if hasattr(self, "lbl_vpn_dns_note"):
            try:
                from backend.vpn_intel import get_vpn_status
                vst = get_vpn_status(force=False)
                if vst.get("state") == "ACTIVE":
                    adps = ", ".join(
                        str(t.get("name") or "") for t in (vst.get("tunnel_adapters") or []) if t.get("name")
                    ) or "virtual tunnel"
                    self.lbl_vpn_dns_note.setText(
                        f"🔒 VPN Active: {vst.get('primary_provider')} ({vst.get('primary_protocol')}, adapter: {adps}) — "
                        "VPN clients may override DNS on their tunnel adapter; apply DNS to the VPN adapter or enable DNS leak protection in your VPN app."
                    )
                    self.lbl_vpn_dns_note.setVisible(True)
                elif vst.get("state") == "STANDBY":
                    self.lbl_vpn_dns_note.setText(
                        f"🟡 VPN Client Running (Standby): {vst.get('primary_provider')} — no active tunnel adapter detected yet."
                    )
                    self.lbl_vpn_dns_note.setVisible(True)
                else:
                    self.lbl_vpn_dns_note.setVisible(False)
            except Exception:
                self.lbl_vpn_dns_note.setVisible(False)
        if not self._dns_ui_restored_once:
            self._dns_ui_restored_once = True
            self._restore_saved_dns_ui_selection()
        else:
            self._update_saved_dns_label()

    def _on_adapter_changed(self, _idx: int):
        data = self.combo_adapter.currentData()
        if not isinstance(data, dict):
            self.lbl_current_dns.setText("Current DNS: No active network adapter detected.")
            return
        d4 = ", ".join(data.get("dns_ipv4") or []) or "Automatic (DHCP)"
        d6 = ", ".join(data.get("dns_ipv6") or []) or "Automatic"
        dot_st = getattr(self, "_dot_global_state", "unknown")
        self.lbl_current_dns.setText(f"Current DNS on '{data['name']}'  —  IPv4: {d4}  •  IPv6: {d6}  •  Global DoT: {dot_st}")

    def _on_dns_table_selected(self):
        rows = self.table_dns.selectionModel().selectedRows()
        if not rows:
            return
        it = self.table_dns.item(rows[0].row(), 0)
        if not it:
            return
        pid = it.data(Qt.ItemDataRole.UserRole)
        for i in range(self.combo_dns_provider.count()):
            if self.combo_dns_provider.itemData(i) == pid:
                self.combo_dns_provider.blockSignals(True)
                self.combo_dns_provider.setCurrentIndex(i)
                self.combo_dns_provider.blockSignals(False)
                self._refresh_dns_detail(pid)
                break

    def _on_dns_combo_changed(self, _idx: int):
        pid = self.combo_dns_provider.currentData()
        self._refresh_dns_detail(str(pid or ""))
        for r in range(self.table_dns.rowCount()):
            it = self.table_dns.item(r, 0)
            if it and it.data(Qt.ItemDataRole.UserRole) == pid:
                self.table_dns.blockSignals(True)
                self.table_dns.selectRow(r)
                self.table_dns.blockSignals(False)
                break

    def _refresh_dns_detail(self, pid: str):
        is_custom = (pid == "custom")
        self.custom_dns_box.setVisible(is_custom)
        if is_custom:
            self.chk_dns_doh.setEnabled(True)
            self.chk_dns_dot.setEnabled(True)
            self.chk_dns_ipv6.setEnabled(True)
            self.lbl_dns_detail.setText("Enter your custom IPv4/IPv6 DNS servers and optional DoH HTTPS template or DoT hostname.")
            return
        prov = dev_ops.get_dns_provider(pid)
        if not prov:
            return
        self.chk_dns_doh.setEnabled(bool(prov["supports_doh"]))
        if not prov["supports_doh"]:
            self.chk_dns_doh.setChecked(False)
        self.chk_dns_dot.setEnabled(bool(prov["supports_dot"]))
        if not prov["supports_dot"]:
            self.chk_dns_dot.setChecked(False)
        self.chk_dns_ipv6.setEnabled(bool(prov["ipv6"]))
        if not prov["ipv6"]:
            self.chk_dns_ipv6.setChecked(False)

        v6_str = ", ".join(prov["ipv6"]) if prov["ipv6"] else "None"
        doh_str = prov["doh_url"] if prov["doh_url"] else "Not offered by provider"
        dot_str = prov["dot_host"] if prov["dot_host"] else "Not offered by provider"
        self.lbl_dns_detail.setText(
            f"{prov['description']}\n"
            f"IPv4: {', '.join(prov['ipv4'])}  •  IPv6: {v6_str}  •  DoH: {doh_str}  •  DoT: {dot_str}"
        )

    def _run_dns_benchmark(self):
        self.btn_dns_bench.setEnabled(False)
        self.lbl_dns_status.setText("Measuring latency to all DNS providers...")
        threading.Thread(target=lambda: self._dns_bench_ready.emit(dev_ops.benchmark_all_dns_providers()), daemon=True, name="devopt-dns-bench").start()

    def _apply_dns_bench(self, results: dict):
        self.btn_dns_bench.setEnabled(True)
        self._dns_latencies = dict(results or {})
        for r in range(self.table_dns.rowCount()):
            it = self.table_dns.item(r, 0)
            if not it:
                continue
            pid = it.data(Qt.ItemDataRole.UserRole)
            lat = self._dns_latencies.get(pid) or {}
            ms = lat.get("doh_ms") if lat.get("doh_ms") is not None else lat.get("udp53_tcp_ms")
            cell = self.table_dns.item(r, 4)
            if cell:
                if ms is not None:
                    cell.setText(f"{ms:.0f} ms")
                    cell.setToolTip(f"TCP/53: {lat.get('udp53_tcp_ms')} ms | DoT/853: {lat.get('dot_ms')} ms | DoH/443: {lat.get('doh_ms')} ms")
                    cell.setForeground(QColor("#3fb950" if ms < 40 else ("#d29922" if ms < 100 else "#f85149")))
                else:
                    cell.setText("N/A")
                    cell.setForeground(QColor("#8b949e"))
        self.lbl_dns_status.setText("Latency benchmark complete (hover Ping cells for TCP/53, DoT/853, and DoH/443 breakdown).")

    def _apply_dns(self):
        adp = self.combo_adapter.currentData()
        if not isinstance(adp, dict) or not adp.get("name"):
            QMessageBox.warning(self, "No Adapter Selected", "Select an active network adapter first.")
            return
        if not self._authorize("change system DNS and encryption settings"):
            return
        pid = str(self.combo_dns_provider.currentData() or "")
        enable_doh = self.chk_dns_doh.isEnabled() and self.chk_dns_doh.isChecked()
        enable_dot = self.chk_dns_dot.isEnabled() and self.chk_dns_dot.isChecked()
        fallback = self.chk_dns_fallback.isChecked()
        use_v6 = self.chk_dns_ipv6.isEnabled() and self.chk_dns_ipv6.isChecked()
        c4 = [x.strip() for x in self.txt_custom_ipv4.text().split(",") if x.strip()]
        c6 = [x.strip() for x in self.txt_custom_ipv6.text().split(",") if x.strip()]
        cdoh = self.txt_custom_doh.text().strip()
        cdot = self.txt_custom_dot.text().strip()

        persist_reboot = bool(self.chk_dns_persist.isChecked()) if hasattr(self, "chk_dns_persist") else True
        self._pending_dns_action = "apply"
        self._pending_dns_cfg = {
            "enabled": True,
            "persist_on_reboot": persist_reboot,
            "adapter_name": str(adp.get("name") or ""),
            "adapter_description": str(adp.get("description") or ""),
            "provider_id": pid,
            "enable_doh": bool(enable_doh),
            "enable_dot": bool(enable_dot),
            "allow_udp_fallback": bool(fallback),
            "enable_ipv6": bool(use_v6),
            "custom_ipv4": c4,
            "custom_ipv6": c6,
            "custom_doh_url": cdoh,
            "custom_dot_host": cdot,
            "updated_at": time.time(),
        }

        self.btn_dns_apply.setEnabled(False)
        self.lbl_dns_status.setText(f"Applying DNS configuration to '{adp['name']}'...")

        def worker():
            try:
                ok, msg = dev_ops.apply_secure_dns(
                    adp["name"], pid,
                    enable_doh=enable_doh, enable_dot=enable_dot,
                    allow_udp_fallback=fallback, enable_ipv6=use_v6,
                    custom_ipv4=c4, custom_ipv6=c6,
                    custom_doh_url=cdoh, custom_dot_host=cdot,
                )
            except Exception as exc:
                ok, msg = False, str(exc)
            self._dns_apply_ready.emit(ok, msg)

        threading.Thread(target=worker, daemon=True, name="devopt-dns-apply").start()

    def _apply_dns_result(self, ok: bool, msg: str):
        self.btn_dns_apply.setEnabled(True)
        action = self._pending_dns_action
        pending_cfg = self._pending_dns_cfg
        self._pending_dns_action = ""
        self._pending_dns_cfg = None

        profiles = getattr(self.main_win, "profiles", None)
        if ok and profiles is not None and hasattr(profiles, "update_settings"):
            try:
                if action == "apply" and isinstance(pending_cfg, dict):
                    profiles.update_settings({"secure_dns_config": pending_cfg})
                    if pending_cfg.get("persist_on_reboot"):
                        msg = f"{msg} (Saved — will persist after reboot.)"
                elif action == "reset":
                    profiles.update_settings({"secure_dns_config": {"enabled": False, "persist_on_reboot": False}})
            except Exception as exc:
                logger.debug(f"Could not persist secure_dns_config: {exc}")

        self._update_saved_dns_label()
        self.lbl_dns_status.setText(msg)
        self._log_event("device_dns_changed", "info" if ok else "warning", msg)
        self._load_dns_adapters()
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Secure DNS", msg)

    def _flush_dns(self):
        ok, msg = dev_ops.flush_dns_cache()
        self.lbl_dns_status.setText(msg)
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Flush DNS Cache", msg)

    def _reset_dns_dhcp(self):
        adp = self.combo_adapter.currentData()
        if not isinstance(adp, dict) or not adp.get("name"):
            return
        if not self._authorize("reset DNS to Automatic DHCP"):
            return
        self._pending_dns_action = "reset"
        self._pending_dns_cfg = None
        self.btn_dns_apply.setEnabled(False)
        threading.Thread(
            target=lambda: self._dns_apply_ready.emit(*dev_ops.reset_dns_to_dhcp(adp["name"])),
            daemon=True, name="devopt-dns-dhcp",
        ).start()

    # ── Windows Logs Slots ────────────────────────────────────────────

    def _load_logs_summary(self):
        threading.Thread(target=lambda: self._logs_summary_ready.emit(dev_ops.get_windows_log_summary()), daemon=True, name="devopt-logs-sum").start()

    def _apply_logs_summary(self, info: dict):
        self.lbl_logs_summary.setText(
            f"Active Event Channels: {info.get('channel_count', 0):,}  •  Total .evtx Disk Usage: {info.get('evtx_label', '0 B')}"
        )

    def _clear_win_logs(self, scope: str):
        if not self._authorize("clear Windows Event Logs"):
            return
        desc = "ALL Windows Event Viewer logs (including Security, Application, System, Setup, and app channels)" if scope == "all" else "core logs (Application, Security, System, Setup)"
        ans = QMessageBox.warning(
            self, "Confirm Clear Windows Logs",
            f"Are you sure you want to permanently clear {desc}?\n\nThis action cannot be undone.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        self._cancel_logs.clear()
        self.btn_core_logs.setEnabled(False)
        self.btn_clear_all_logs.setEnabled(False)
        self.btn_ref_logs.setEnabled(False)
        self.progress_logs.setValue(0)
        self.txt_logs_out.clear()
        self._append_plain_text(self.txt_logs_out, f"Clearing {scope} Windows Event Logs...")

        def worker():
            res = dev_ops.clear_windows_logs(
                scope=scope,
                progress_cb=lambda i, t, ch: self._logs_clear_prog.emit(i, t, ch),
                cancel_event=self._cancel_logs,
            )
            self._logs_clear_ready.emit(res)

        threading.Thread(target=worker, daemon=True, name="devopt-logs-clear").start()

    def _apply_logs_progress(self, idx: int, total: int, channel: str):
        pct = int((idx / max(1, total)) * 100)
        self.progress_logs.setValue(pct)
        self.lbl_logs_summary.setText(f"Clearing ({idx}/{total}): {channel}")

    def _apply_logs_done(self, res: dict):
        self.btn_core_logs.setEnabled(True)
        self.btn_clear_all_logs.setEnabled(True)
        self.btn_ref_logs.setEnabled(True)
        self.progress_logs.setValue(100)
        summary = f"Cleared {res.get('cleared', 0)} of {res.get('total', 0)} log channel(s) ({res.get('failed', 0)} protected/skipped)."
        self._append_plain_text(self.txt_logs_out, summary)
        for note in res.get("notes", []):
            self._append_plain_text(self.txt_logs_out, f"  • {note}")
        self._log_event("device_clear_win_logs", "warning", summary)
        self._load_logs_summary()
        QMessageBox.information(self, "Windows Logs Cleared", summary)

    @staticmethod
    def _append_plain_text(widget, line: str):
        if not HAS_PYQT6 or widget is None:
            return
        cursor = widget.textCursor()
        cursor.movePosition(QTextCursor.MoveOperation.End)
        if not widget.document().isEmpty():
            cursor.insertText("\n")
        cursor.insertText(str(line))
        widget.setTextCursor(cursor)
        sb = widget.verticalScrollBar()
        if sb is not None:
            sb.setValue(sb.maximum())

    # ── DISM / SFC / Repair Slots ─────────────────────────────────────

    def _start_repair_cmd(self, key: str):
        if self._repair_running:
            return
        spec = dev_ops.MAINTENANCE_COMMANDS.get(key)
        if not spec:
            return
        if spec.get("requires_admin") and not dev_ops.is_admin():
            msg = (
                f"{spec['title']} requires Administrator privileges.\n\n"
                "Please restart Crazy Alchemy as Administrator and try again."
            )
            self.lbl_repair_status.setText(f"Administrator privileges required to run {spec['title']}.")
            QMessageBox.warning(self, "Administrator Required", msg)
            return
        if not self._authorize(f"run {spec['title']}"):
            return
        self._repair_running = True
        self._cancel_repair.clear()
        for b in self._repair_buttons:
            b.setEnabled(False)
        self.btn_repair_stop.setEnabled(True)
        self.lbl_repair_status.setText(f"Running: {spec['title']}...")
        self._append_plain_text(self.txt_repair_out, f"\n═══ {spec['title']} ═══")

        def worker():
            def _emit_line(ln: str):
                try:
                    self._repair_line.emit(ln)
                except RuntimeError:
                    pass

            rc = dev_ops.run_streaming_command(
                spec["args"],
                line_cb=_emit_line,
                cancel_event=self._cancel_repair,
            )
            try:
                self._repair_done.emit(spec["title"], rc)
            except RuntimeError:
                pass

        threading.Thread(target=worker, daemon=True, name=f"devopt-{key}").start()

    def _append_repair_line(self, line: str):
        self._append_plain_text(self.txt_repair_out, line)

    def _on_repair_done(self, title: str, rc: int):
        self._repair_running = False
        for b in self._repair_buttons:
            b.setEnabled(True)
        self.btn_repair_stop.setEnabled(False)
        if rc == 0:
            detail = "completed successfully"
        elif rc == 3010:
            detail = "completed successfully — reboot required"
        elif rc == 740:
            detail = "exit code 740 — Administrator privileges required"
        elif rc == -2:
            detail = "stopped by user"
        elif rc > 0xFFFF:
            detail = f"exit code {rc} (0x{rc & 0xFFFFFFFF:08X})"
        else:
            detail = f"exit code {rc}"
        status = f"Finished: {title} ({detail})"
        self.lbl_repair_status.setText(status)
        self._append_plain_text(self.txt_repair_out, f"── {status} ──")
        self._log_event("device_repair_command", "info" if rc in (0, 3010) else "warning", status)

    # ── Extra PC Maintenance Slots ────────────────────────────────────

    def _create_restore_point(self):
        if not self._authorize("create a Windows System Restore Point"):
            return
        self.lbl_hero_sub.setText("Creating Windows System Restore Point in background (may take 30–60 seconds)...")

        def worker():
            ok, msg = dev_ops.create_restore_point("Crazy Alchemy Device Maintenance")
            try:
                self._action_notice.emit(ok, "System Restore Point", msg)
            except RuntimeError:
                pass
            self._log_event("device_restore_point", "info" if ok else "warning", msg)

        threading.Thread(target=worker, daemon=True, name="devopt-restore-point").start()

    def _rebuild_icons(self):
        ok, msg = dev_ops.rebuild_icon_cache()
        self._show_action_notice(ok, "Rebuild Icon Cache", msg)

    def _battery_report(self):
        def worker():
            ok, msg = dev_ops.generate_battery_report()
            try:
                if ok:
                    self._action_notice.emit(True, "Battery Report Generated", f"Saved battery health report to:\n{msg}")
                else:
                    self._action_notice.emit(False, "Battery Report", msg)
            except RuntimeError:
                pass

        threading.Thread(target=worker, daemon=True, name="devopt-battery").start()

    def _check_reboot_status(self):
        rb = dev_ops.check_pending_reboot()
        if rb.get("reboot_pending"):
            msg = "A Windows restart is recommended:\n\n" + "\n".join(f"• {r}" for r in rb["reasons"])
            QMessageBox.warning(self, "Pending Reboot Detected", msg)
        else:
            QMessageBox.information(self, "No Pending Reboot", "No pending Windows Update or Servicing restart was detected.")

    def _run_net_repair(self):
        selected = [sid for sid, chk in self._net_checks.items() if chk.isChecked()]
        if not selected:
            QMessageBox.information(self, "Nothing Selected", "Select at least one network repair step.")
            return
        if not self._authorize("run Windows network stack repairs"):
            return
        self.btn_run_net.setEnabled(False)
        self.txt_net_out.clear()

        def worker():
            ok = dev_ops.run_network_repair(selected, line_cb=lambda ln: self._net_repair_line.emit(ln))
            self._net_repair_done.emit(ok)

        threading.Thread(target=worker, daemon=True, name="devopt-net-repair").start()

    def _append_net_repair_line(self, line: str):
        self._append_plain_text(self.txt_net_out, line)

    def _on_net_repair_done(self, ok: bool):
        self.btn_run_net.setEnabled(True)
        self._append_plain_text(
            self.txt_net_out,
            "✓ Network repair finished." if ok else "⚠️ Finished with some warnings/errors (verify Admin elevation).",
        )
        self._load_dns_adapters()

    def _load_startup_items(self):
        threading.Thread(target=lambda: self._startup_ready.emit(dev_ops.list_startup_items()), daemon=True, name="devopt-startup-load").start()

    def _apply_startup_items(self, items: list):
        self._startup_items = list(items or [])
        self.table_startup.setRowCount(len(self._startup_items))
        for r, itm in enumerate(self._startup_items):
            enabled = bool(itm.get("enabled", True))
            status_str = "Enabled" if enabled else "Disabled"
            name_str = str(itm.get("name", ""))
            loc_str = str(itm.get("location", ""))
            cmd_str = str(itm.get("command", ""))
            st_it = QTableWidgetItem(status_str)
            st_it.setForeground(QColor("#3fb950" if enabled else "#8b949e"))
            st_it.setToolTip(status_str)
            self.table_startup.setItem(r, 0, st_it)
            name_it = QTableWidgetItem(name_str)
            name_it.setToolTip(name_str)
            self.table_startup.setItem(r, 1, name_it)
            loc_it = QTableWidgetItem(loc_str)
            loc_it.setToolTip(loc_str)
            self.table_startup.setItem(r, 2, loc_it)
            cmd_it = QTableWidgetItem(cmd_str)
            cmd_it.setToolTip(cmd_str)
            self.table_startup.setItem(r, 3, cmd_it)
            btn = QPushButton("Disable" if enabled else "Enable")
            btn.setProperty("class", "table-action")
            btn.clicked.connect(lambda _=False, row=r: self._toggle_startup_row(row))
            self.table_startup.setCellWidget(r, 4, btn)
        self._on_startup_selection_changed()

    def _on_startup_selection_changed(self):
        row = self.table_startup.currentRow()
        if row < 0 or row >= len(self._startup_items):
            self.txt_startup_detail.clear()
            self.btn_su_copy.setEnabled(False)
            self.btn_su_open.setEnabled(False)
            return
        itm = self._startup_items[row]
        enabled = bool(itm.get("enabled", True))
        cmd_str = str(itm.get("command", ""))
        exe_path = self._extract_startup_exe_path(cmd_str)
        self.txt_startup_detail.setPlainText(
            f"Program:  {itm.get('name', '')}  [{('Enabled' if enabled else 'Disabled')} — {itm.get('location', '')}]\n"
            f"Command:  {cmd_str}"
        )
        self.btn_su_copy.setEnabled(bool(cmd_str))
        self.btn_su_open.setEnabled(bool(exe_path))

    def _copy_selected_startup_command(self):
        row = self.table_startup.currentRow()
        if row < 0 or row >= len(self._startup_items):
            return
        cmd_str = str(self._startup_items[row].get("command", ""))
        if cmd_str and HAS_PYQT6:
            cb = QApplication.clipboard()
            if cb is not None:
                cb.setText(cmd_str)
                self.btn_su_copy.setText("✓ Copied")
                QTimer.singleShot(1400, lambda: self.btn_su_copy.setText("📋 Copy Command"))

    def _open_selected_startup_location(self):
        row = self.table_startup.currentRow()
        if row < 0 or row >= len(self._startup_items):
            return
        exe_path = self._extract_startup_exe_path(str(self._startup_items[row].get("command", "")))
        if not exe_path:
            QMessageBox.information(self, "Open Location", "Could not resolve an existing file path from this startup command.")
            return
        if sys.platform == "win32":
            import subprocess
            try:
                subprocess.Popen(["explorer.exe", f"/select,{exe_path}"])
                return
            except Exception:
                pass
            try:
                os.startfile(str(Path(exe_path).parent))
            except Exception as exc:
                QMessageBox.warning(self, "Open Location", f"Failed to open location: {exc}")

    def _toggle_startup_row(self, row: int):
        if row < 0 or row >= len(self._startup_items):
            return
        itm = self._startup_items[row]
        if not self._authorize(f"modify startup entry '{itm.get('name')}'"):
            return
        target = not bool(itm.get("enabled", True))
        ok, msg = dev_ops.set_startup_item_enabled(itm, target)
        self._load_startup_items()
        if not ok:
            QMessageBox.warning(self, "Startup Manager", msg)

    def _show_action_notice(self, ok: bool, title: str, msg: str):
        if hasattr(self, "lbl_hero_sub") and hasattr(self, "_default_hero_sub") and title == "System Restore Point":
            self.lbl_hero_sub.setText(self._default_hero_sub)
        (QMessageBox.information if ok else QMessageBox.warning)(self, title, msg)
