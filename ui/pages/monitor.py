"""MonitorPage module for Crazy Alchemy GUI."""

from ui.pages.common import *
from backend.core_win import terminate_process_pid

# ── 4. Network Monitor Page (with TrapNet, ChainGuard, AppPrint) ─────

_UNSET = object()


class MonitorPage(QWidget if HAS_PYQT6 else object):
    dw_single_finished = pyqtSignal(str, object) if HAS_PYQT6 else None
    dw_single_error = pyqtSignal(str, str) if HAS_PYQT6 else None
    dw_sync_finished = pyqtSignal(int, int) if HAS_PYQT6 else None
    dw_sync_error = pyqtSignal(str) if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.monitor = main_win.monitor
        self.app_core = main_win.fw_core
        self._render_sigs: Dict[str, Any] = {}
        self._dw_filter_email: Optional[str] = None
        self._dw_single_checking = False
        self._trap_events_cache: List[Dict[str, Any]] = []
        if HAS_PYQT6:
            self.dw_single_finished.connect(self._on_single_check_finished)
            self.dw_single_error.connect(self._on_single_check_error)
            self.dw_sync_finished.connect(self._on_sync_finished)
            self.dw_sync_error.connect(self._on_sync_error)
        self._init_ui()

    def _should_render(self, key: str, sig: Any) -> bool:
        prev = self._render_sigs.get(key)
        if prev == sig:
            return False
        self._render_sigs[key] = sig
        return True

    def _invalidate_render(self, *keys: str):
        for k in keys:
            self._render_sigs.pop(k, None)

    @staticmethod
    def _with_preserved_scroll(table, populate_fn):
        vbar = table.verticalScrollBar() if hasattr(table, "verticalScrollBar") else None
        hbar = table.horizontalScrollBar() if hasattr(table, "horizontalScrollBar") else None
        vpos = vbar.value() if vbar else 0
        hpos = hbar.value() if hbar else 0
        if hasattr(table, "setUpdatesEnabled"):
            table.setUpdatesEnabled(False)
        try:
            populate_fn()
        finally:
            if hasattr(table, "setUpdatesEnabled"):
                table.setUpdatesEnabled(True)
        if vbar:
            vbar.setValue(min(vpos, vbar.maximum()))
        if hbar:
            hbar.setValue(min(hpos, hbar.maximum()))

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        # Tabbed Monitor View
        self.tabs = QTabWidget()

        # ── Tab 1: Live Sockets & Bandwidth ──
        tab_sockets = QWidget()
        ts_lay = QVBoxLayout(tab_sockets)

        top_bar = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter connections by program name, IP, or port...")
        self._search_debounce = bind_debounced_search(
            self.search_input, lambda: self._refresh_sockets(force_poll=False)
        )
        top_bar.addWidget(self.search_input, stretch=1)

        self.proto_combo = QComboBox()
        self.proto_combo.addItems(["All Protocols", "TCP", "UDP", "ICMP"])
        self.proto_combo.currentIndexChanged.connect(lambda *_: self._refresh_sockets(force_poll=False))
        top_bar.addWidget(self.proto_combo)

        self.dir_combo = QComboBox()
        self.dir_combo.addItems([
            "All Directions",
            "↙ Inbound (Active & Blocked)",
            "↗ Outbound",
            "👂 Listening",
            "🔁 Internal",
            "🚫 FW Dropped In",
        ])
        self.dir_combo.currentIndexChanged.connect(lambda *_: self._refresh_sockets(force_poll=False))
        top_bar.addWidget(self.dir_combo)

        self.chk_hide_trapnet = QCheckBox("Hide TrapNet Decoys")
        self.chk_hide_trapnet.setChecked(True)
        self.chk_hide_trapnet.setToolTip("Filter out TrapNet deception decoy listeners owned by Crazy Alchemy")
        self.chk_hide_trapnet.toggled.connect(lambda *_: self._refresh_sockets(force_poll=False))
        top_bar.addWidget(self.chk_hide_trapnet)

        btn_cyber_map = QPushButton("🏙️ 3D Cyber Map")
        btn_cyber_map.setProperty("class", "suggested-action")
        btn_cyber_map.setToolTip("Visualize all inbound, outbound, and internal connections in the Gibson 3D Cyber City")
        btn_cyber_map.clicked.connect(lambda: self.main_win.navigate_to("cybermap"))
        top_bar.addWidget(btn_cyber_map)

        btn_refresh = QPushButton("Refresh")
        btn_refresh.clicked.connect(lambda: self._refresh_sockets(force_poll=True))
        top_bar.addWidget(btn_refresh)
        ts_lay.addLayout(top_bar)

        self.table_sockets = QTableWidget(0, 7)
        self.table_sockets.setHorizontalHeaderLabels(["Proto", "Dir", "Program / PID", "Local Address:Port", "Remote Address:Port", "State", "Action"])
        shdr = self.table_sockets.horizontalHeader()
        shdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        shdr.resizeSection(0, 58)
        shdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        shdr.resizeSection(1, 108)
        shdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        shdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        shdr.resizeSection(3, 155)
        shdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        shdr.resizeSection(4, 155)
        shdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
        shdr.resizeSection(5, 105)
        shdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Interactive)
        shdr.resizeSection(6, 225)
        shdr.setMinimumSectionSize(55)
        self.table_sockets.verticalHeader().setDefaultSectionSize(36)
        ts_lay.addWidget(self.table_sockets)

        self.lbl_socket_stats = QLabel("Loading socket diagnostics...")
        self.lbl_socket_stats.setProperty("class", "subtitle-text")
        self.lbl_socket_stats.setStyleSheet("font-size: 11px;")
        ts_lay.addWidget(self.lbl_socket_stats)

        self.tabs.addTab(tab_sockets, "📡 Live Network Sockets")

        # ── Tab 2: TrapNet Deception Honeypot & HoneyTokens ──
        tab_trapnet = QWidget()
        tt_lay = QVBoxLayout(tab_trapnet)
        tt_lay.setSpacing(10)

        # Header Hero Card
        h_banner = QFrame()
        h_banner.setProperty("class", "stat-card")
        hb_lay = QHBoxLayout(h_banner)
        lbl_h_icon = QLabel("🍯")
        lbl_h_icon.setStyleSheet("font-size: 28px;")
        hb_lay.addWidget(lbl_h_icon)

        ht_lay = QVBoxLayout()
        self.lbl_trap_title = QLabel("TrapNet Active Network Deception & Canary Tripwires")
        self.lbl_trap_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.lbl_trap_sub = QLabel("Active multi-protocol decoy listeners & host canary files lure, identify, and auto-ban hostile network scanners and infostealers.")
        self.lbl_trap_sub.setProperty("class", "subtitle-text")
        self.lbl_trap_stats = QLabel("Active Decoys: 0 • Intruders Banned: 0 • 24h Probes: 0 • HoneyTokens: 0")
        self.lbl_trap_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")
        ht_lay.addWidget(self.lbl_trap_title)
        ht_lay.addWidget(self.lbl_trap_sub)
        ht_lay.addWidget(self.lbl_trap_stats)
        hb_lay.addLayout(ht_lay, stretch=1)
        tt_lay.addWidget(h_banner)

        # Action & Presets Toolbar
        tb_card = QFrame()
        tb_card.setProperty("class", "stat-card")
        tb_lay = QHBoxLayout(tb_card)
        tb_lay.setContentsMargins(10, 8, 10, 8)
        tb_lay.setSpacing(8)

        lbl_preset = QLabel("Presets:")
        lbl_preset.setStyleSheet("font-weight: bold;")
        tb_lay.addWidget(lbl_preset)

        self.combo_trap_preset = QComboBox()
        self.combo_trap_preset.addItem("🛡️ Home & SOHO Baseline", "home_workstation")
        self.combo_trap_preset.addItem("🏢 Enterprise Active Directory Fortress", "enterprise_ad")
        self.combo_trap_preset.addItem("🌐 Web & Cloud Deception", "web_cloud")
        self.combo_trap_preset.addItem("🏭 Industrial SCADA & IoT Mesh", "iot_scada")
        self.combo_trap_preset.addItem("🥷 Maximum Spiderweb (All Traps Active)", "maximum_spiderweb")
        tb_lay.addWidget(self.combo_trap_preset)

        btn_apply_preset = QPushButton("Deploy Preset")
        btn_apply_preset.setProperty("class", "suggested-action")
        btn_apply_preset.clicked.connect(self._apply_trap_preset)
        tb_lay.addWidget(btn_apply_preset)

        btn_disarm_preset = QPushButton("Disarm Preset")
        btn_disarm_preset.clicked.connect(self._disarm_trap_preset)
        tb_lay.addWidget(btn_disarm_preset)

        tb_lay.addSpacing(6)

        btn_catalog = QPushButton("➕ Decoy Catalog (26 Services)...")
        btn_catalog.clicked.connect(self._dialog_decoy_catalog)
        tb_lay.addWidget(btn_catalog)

        btn_canaries = QPushButton("🪤 HoneyToken Canaries...")
        btn_canaries.clicked.connect(self._dialog_honeytokens)
        tb_lay.addWidget(btn_canaries)

        btn_miragenet = QPushButton("🌀 MirageNet™ Shells & Poison...")
        btn_miragenet.setProperty("class", "suggested-action")
        btn_miragenet.clicked.connect(self._dialog_miragenet_hub)
        tb_lay.addWidget(btn_miragenet)

        btn_add_custom = QPushButton("+ Custom Port...")
        btn_add_custom.clicked.connect(self._dialog_add_trap)
        tb_lay.addWidget(btn_add_custom)

        tb_lay.addStretch()

        btn_export = QPushButton("📥 Export Forensics")
        btn_export.clicked.connect(self._dialog_export_trapnet_forensics)
        tb_lay.addWidget(btn_export)

        btn_refresh_traps = QPushButton("Refresh")
        btn_refresh_traps.clicked.connect(self._refresh_trapnet)
        tb_lay.addWidget(btn_refresh_traps)

        tt_lay.addWidget(tb_card)

        # Inner Sub-Tabs
        self.trapnet_subtabs = QTabWidget()

        # Sub-Tab 1: Intercepted Intruders
        tab_intrusions = QWidget()
        ti_lay = QVBoxLayout(tab_intrusions)
        ti_lay.setContentsMargins(4, 8, 4, 4)

        self.table_traps = QTableWidget(0, 6)
        self.table_traps.setHorizontalHeaderLabels([
            "Timestamp", "Attacker Source IP:Port", "Target Decoy",
            "Threat Classification", "Captured Credentials / Payload", "Action Taken"
        ])
        self.table_traps.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_traps.cellDoubleClicked.connect(lambda r, c: self._inspect_trap_payload(r))
        ti_lay.addWidget(self.table_traps)

        ti_btn_bar = QHBoxLayout()
        btn_inspect_sel = QPushButton("🔍 Inspect Selected Intrusion")
        btn_inspect_sel.clicked.connect(lambda: self._inspect_trap_payload(None))
        ti_btn_bar.addWidget(btn_inspect_sel)

        ti_btn_bar.addStretch()

        btn_clear_log = QPushButton("🧹 Clear Intrusion Log")
        btn_clear_log.clicked.connect(self._clear_trapnet_events)
        ti_btn_bar.addWidget(btn_clear_log)
        ti_lay.addLayout(ti_btn_bar)

        self.trapnet_subtabs.addTab(tab_intrusions, "🚨 Intercepted Intrusions & Attackers")

        # Sub-Tab 2: Active Decoys & Emulators
        tab_decoys = QWidget()
        td_lay = QVBoxLayout(tab_decoys)
        td_lay.setContentsMargins(4, 8, 4, 4)

        self.table_decoy_listeners = QTableWidget(0, 7)
        self.table_decoy_listeners.setHorizontalHeaderLabels([
            "Decoy Port", "Service Label", "Operational Sector",
            "Emulation Protocol", "Status", "Attacks Trapped", "Actions"
        ])
        self.table_decoy_listeners.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table_decoy_listeners.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table_decoy_listeners.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table_decoy_listeners.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_decoy_listeners.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table_decoy_listeners.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.table_decoy_listeners.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.Interactive)
        self.table_decoy_listeners.horizontalHeader().resizeSection(6, 165)
        self.table_decoy_listeners.horizontalHeader().setMinimumSectionSize(80)
        td_lay.addWidget(self.table_decoy_listeners)

        td_btn_bar = QHBoxLayout()
        btn_more_catalog = QPushButton("➕ Browse Full Decoy Catalog...")
        btn_more_catalog.clicked.connect(self._dialog_decoy_catalog)
        td_btn_bar.addWidget(btn_more_catalog)

        self.btn_start_decoys = QPushButton("▶ Start All Emulators")
        self.btn_start_decoys.setProperty("class", "suggested-action")
        self.btn_start_decoys.setToolTip("Manually start all configured TrapNet decoy listeners and emulators")
        self.btn_start_decoys.clicked.connect(self._start_all_decoy_listeners)
        td_btn_bar.addWidget(self.btn_start_decoys)

        self.btn_stop_decoys = QPushButton("⏹ Stop All Emulators")
        self.btn_stop_decoys.setToolTip("Stop all active TrapNet decoy listeners while keeping ports configured")
        self.btn_stop_decoys.clicked.connect(self._stop_all_decoy_listeners)
        td_btn_bar.addWidget(self.btn_stop_decoys)

        td_btn_bar.addStretch()

        btn_disarm_all = QPushButton("🚫 Disarm All Decoy Listeners")
        btn_disarm_all.clicked.connect(self._disarm_all_decoy_listeners)
        td_btn_bar.addWidget(btn_disarm_all)
        td_lay.addLayout(td_btn_bar)

        self.trapnet_subtabs.addTab(tab_decoys, "🍯 Active Decoy Listeners & Emulators")

        # Sub-Tab 3: HoneyToken Canaries
        tab_canaries = QWidget()
        tc_lay = QVBoxLayout(tab_canaries)
        tc_lay.setContentsMargins(4, 8, 4, 4)

        self.table_honeytokens = QTableWidget(0, 6)
        self.table_honeytokens.setHorizontalHeaderLabels([
            "Canary Lure File", "Bait Type", "Deployed Location",
            "Deployed At", "Tripwire Status", "Actions"
        ])
        self.table_honeytokens.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table_honeytokens.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table_honeytokens.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table_honeytokens.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_honeytokens.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table_honeytokens.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.table_honeytokens.horizontalHeader().resizeSection(5, 175)
        self.table_honeytokens.horizontalHeader().setMinimumSectionSize(160)
        tc_lay.addWidget(self.table_honeytokens)

        tc_btn_bar = QHBoxLayout()
        btn_deploy_all = QPushButton("⚡ Deploy All 5 Canary Lures")
        btn_deploy_all.setProperty("class", "suggested-action")
        btn_deploy_all.clicked.connect(self._deploy_all_canary_lures)
        tc_btn_bar.addWidget(btn_deploy_all)

        btn_disarm_canaries = QPushButton("Disarm & Remove All Canaries")
        btn_disarm_canaries.clicked.connect(self._disarm_all_canary_lures)
        tc_btn_bar.addWidget(btn_disarm_canaries)

        tc_btn_bar.addStretch()

        btn_test_canary = QPushButton("🧪 Simulate Tripwire Trigger (Test)")
        btn_test_canary.clicked.connect(self._simulate_canary_tripwire_test)
        tc_btn_bar.addWidget(btn_test_canary)
        tc_lay.addLayout(tc_btn_bar)

        self.trapnet_subtabs.addTab(tab_canaries, "🪤 HoneyToken Canaries (Host Tripwires)")

        tt_lay.addWidget(self.trapnet_subtabs)
        self.tabs.addTab(tab_trapnet, "🍯 TrapNet Deception")

        # ── Tab 3: ChainGuard Ancestry Validation ──
        tab_chainguard = QWidget()
        tcg_lay = QVBoxLayout(tab_chainguard)

        cg_banner = QFrame()
        cg_banner.setProperty("class", "stat-card")
        cgb_lay = QHBoxLayout(cg_banner)
        lbl_cg_icon = QLabel("🧠")
        lbl_cg_icon.setStyleSheet("font-size: 28px;")
        cgb_lay.addWidget(lbl_cg_icon)

        cgt_lay = QVBoxLayout()
        self.lbl_cg_title = QLabel("ChainGuard Process Lineage & LOLBin Detection")
        self.lbl_cg_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.lbl_cg_sub = QLabel("Validates process ancestry trees to prevent macro weaponization & living-off-the-land proxies")
        self.lbl_cg_sub.setProperty("class", "subtitle-text")
        self.lbl_cg_stats = QLabel("Status: Active • Scans: 0 • Active Suspicious: 0 • Historical Events: 0 • Whitelisted: 0")
        self.lbl_cg_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")
        cgt_lay.addWidget(self.lbl_cg_title)
        cgt_lay.addWidget(self.lbl_cg_sub)
        cgt_lay.addWidget(self.lbl_cg_stats)
        cgb_lay.addLayout(cgt_lay, stretch=1)

        btn_clear_cg = QPushButton("Clear History")
        btn_clear_cg.clicked.connect(self._clear_chainguard_history)
        cgb_lay.addWidget(btn_clear_cg)

        btn_refresh_cg = QPushButton("Refresh Lineage")
        btn_refresh_cg.clicked.connect(self._refresh_chainguard)
        cgb_lay.addWidget(btn_refresh_cg)
        tcg_lay.addWidget(cg_banner)

        self.cg_subtabs = QTabWidget()

        cg_active_tab = QWidget()
        cga_lay = QVBoxLayout(cg_active_tab)
        self.table_cg = QTableWidget(0, 5)
        self.table_cg.setHorizontalHeaderLabels(["PID / Process", "Parent Lineage", "Violation Reason", "Remote Sockets", "Action"])
        self.table_cg.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.table_cg.horizontalHeader().resizeSection(0, 160)
        self.table_cg.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.table_cg.horizontalHeader().resizeSection(1, 160)
        self.table_cg.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table_cg.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_cg.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.table_cg.horizontalHeader().resizeSection(4, 185)
        self.table_cg.horizontalHeader().setMinimumSectionSize(80)
        cga_lay.addWidget(self.table_cg)
        self.cg_subtabs.addTab(cg_active_tab, "⚡ Active Suspicious Processes")

        cg_hist_tab = QWidget()
        cgh_lay = QVBoxLayout(cg_hist_tab)
        self.table_cg_history = QTableWidget(0, 5)
        self.table_cg_history.setHorizontalHeaderLabels(["Timestamp", "Process (PID)", "Full Process Lineage", "Detection Reasons", "Action"])
        self.table_cg_history.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table_cg_history.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.table_cg_history.horizontalHeader().resizeSection(1, 150)
        self.table_cg_history.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table_cg_history.horizontalHeader().resizeSection(2, 200)
        self.table_cg_history.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table_cg_history.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table_cg_history.horizontalHeader().setMinimumSectionSize(80)
        cgh_lay.addWidget(self.table_cg_history)
        self.cg_subtabs.addTab(cg_hist_tab, "📜 Historical Lineage Events")

        tcg_lay.addWidget(self.cg_subtabs)
        self.tabs.addTab(tab_chainguard, "🧠 ChainGuard Lineage")

        # ── Tab 4: AppPrint Network DNA ──
        tab_appprint = QWidget()
        tap_lay = QVBoxLayout(tab_appprint)

        ap_banner = QFrame()
        ap_banner.setProperty("class", "stat-card")
        apb_lay = QHBoxLayout(ap_banner)
        lbl_ap_icon = QLabel("🧬")
        lbl_ap_icon.setStyleSheet("font-size: 28px;")
        apb_lay.addWidget(lbl_ap_icon)

        apt_lay = QVBoxLayout()
        self.lbl_ap_title = QLabel("AppPrint Network DNA Profiling & Drift Detection")
        self.lbl_ap_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.lbl_ap_sub = QLabel("Per-application statistical behavioral baselines — alerts on unauthorized ports or C2 beaconing")
        self.lbl_ap_sub.setProperty("class", "subtitle-text")
        self.lbl_ap_stats = QLabel("Apps Profiled: 0 • Learned: 0 • Training: 0 • Anomalies: 0")
        self.lbl_ap_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")
        apt_lay.addWidget(self.lbl_ap_title)
        apt_lay.addWidget(self.lbl_ap_sub)
        apt_lay.addWidget(self.lbl_ap_stats)
        apb_lay.addLayout(apt_lay, stretch=1)

        btn_clear_anomalies = QPushButton("Clear Anomalies")
        btn_clear_anomalies.clicked.connect(self._clear_anomalies)
        apb_lay.addWidget(btn_clear_anomalies)

        btn_refresh_ap = QPushButton("Refresh DNA")
        btn_refresh_ap.clicked.connect(self._refresh_appprint)
        apb_lay.addWidget(btn_refresh_ap)
        tap_lay.addWidget(ap_banner)

        self.ap_subtabs = QTabWidget()

        ap_dna_tab = QWidget()
        apd_lay = QVBoxLayout(ap_dna_tab)
        self.table_ap = QTableWidget(0, 7)
        self.table_ap.setHorizontalHeaderLabels(["App Name", "Confidence", "Learned Remote Ports", "Learned Subnets", "Avg Conns", "Status", "Actions"])
        self.table_ap.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table_ap.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ap.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table_ap.horizontalHeader().resizeSection(2, 140)
        self.table_ap.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.table_ap.horizontalHeader().resizeSection(3, 130)
        self.table_ap.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ap.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ap.horizontalHeader().setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ap.horizontalHeader().setMinimumSectionSize(75)
        apd_lay.addWidget(self.table_ap)
        self.ap_subtabs.addTab(ap_dna_tab, "🧬 Learned Behavioral DNA")

        ap_anom_tab = QWidget()
        apa_lay = QVBoxLayout(ap_anom_tab)
        self.table_ap_anomalies = QTableWidget(0, 6)
        self.table_ap_anomalies.setHorizontalHeaderLabels(["Detected At", "App Name", "Anomaly Type", "Severity", "Details", "Action"])
        self.table_ap_anomalies.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ap_anomalies.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.table_ap_anomalies.horizontalHeader().resizeSection(1, 140)
        self.table_ap_anomalies.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ap_anomalies.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ap_anomalies.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table_ap_anomalies.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ap_anomalies.horizontalHeader().setMinimumSectionSize(75)
        apa_lay.addWidget(self.table_ap_anomalies)
        self.ap_subtabs.addTab(ap_anom_tab, "🚨 Behavioral Drift Alerts")

        tap_lay.addWidget(self.ap_subtabs)
        self.tabs.addTab(tab_appprint, "🧬 AppPrint Network DNA")

        # ── Tab 5: DarkWeb Exposure & Threat Intelligence ──
        tab_darkweb = QWidget()
        tdw_lay = QVBoxLayout(tab_darkweb)
        tdw_lay.setSpacing(10)

        # Banner with stats
        dw_banner = QFrame()
        dw_banner.setProperty("class", "stat-card")
        dwb_lay = QHBoxLayout(dw_banner)
        lbl_dw_icon = QLabel("🕵️")
        lbl_dw_icon.setStyleSheet("font-size: 28px;")
        dwb_lay.addWidget(lbl_dw_icon)

        dwt_lay = QVBoxLayout()
        self.lbl_dw_title = QLabel("DarkWeb Identity Shield & Threat Feed Sync")
        self.lbl_dw_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.lbl_dw_sub = QLabel("Continuously monitors up to 999 corporate and personal emails against dark web dumps & leaked databases.")
        self.lbl_dw_sub.setProperty("class", "subtitle-text")
        self.lbl_dw_stats = QLabel("Monitored: 0 / 999 • Compromised: 0 • Total Breaches: 0 • Last Live Sync: Never")
        self.lbl_dw_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")
        dwt_lay.addWidget(self.lbl_dw_title)
        dwt_lay.addWidget(self.lbl_dw_sub)
        dwt_lay.addWidget(self.lbl_dw_stats)
        dwb_lay.addLayout(dwt_lay, stretch=1)

        self.btn_dw_sync = QPushButton("🔄 Check Live Feeds Now")
        self.btn_dw_sync.setToolTip("Pull latest breach updates from XposedOrNot & dark web threat intelligence")
        self.btn_dw_sync.clicked.connect(self._sync_darkweb_live)
        dwb_lay.addWidget(self.btn_dw_sync)
        tdw_lay.addWidget(dw_banner)

        # Action bar to add new email
        add_bar = QHBoxLayout()
        self.dw_email_input = QLineEdit()
        self.dw_email_input.setPlaceholderText("Enter email to monitor (e.g. security@company.com)... [Max 999]")
        self.dw_email_input.returnPressed.connect(self._add_darkweb_email)
        add_bar.addWidget(self.dw_email_input, stretch=1)

        btn_add_dw = QPushButton("+ Add Monitored Email")
        btn_add_dw.setProperty("class", "suggested-action")
        btn_add_dw.clicked.connect(self._add_darkweb_email)
        add_bar.addWidget(btn_add_dw)

        btn_refresh_dw = QPushButton("Refresh")
        btn_refresh_dw.clicked.connect(self._refresh_darkweb)
        add_bar.addWidget(btn_refresh_dw)
        tdw_lay.addLayout(add_bar)

        # Monitored accounts label & table
        lbl_acc_title = QLabel("Monitored Email Accounts (Maximum 999):")
        lbl_acc_title.setStyleSheet("font-weight: bold;")
        tdw_lay.addWidget(lbl_acc_title)

        self.table_dw_emails = QTableWidget(0, 5)
        self.table_dw_emails.setHorizontalHeaderLabels(["Email Address", "Security Status", "Breaches Found", "Last Checked", "Actions"])
        self.table_dw_emails.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table_dw_emails.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table_dw_emails.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table_dw_emails.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_dw_emails.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.table_dw_emails.horizontalHeader().resizeSection(4, 230)
        self.table_dw_emails.horizontalHeader().setMinimumSectionSize(80)
        self.table_dw_emails.setMaximumHeight(180)
        tdw_lay.addWidget(self.table_dw_emails)

        # Breach details table
        breach_header_bar = QHBoxLayout()
        self.lbl_leak_title = QLabel("Discovered Breach Records & Leaked Data Classes:")
        self.lbl_leak_title.setStyleSheet("font-weight: bold;")
        breach_header_bar.addWidget(self.lbl_leak_title, stretch=1)

        btn_show_all_breaches = QPushButton("Show All Breaches")
        btn_show_all_breaches.clicked.connect(lambda: self._refresh_darkweb(filter_email=None))
        breach_header_bar.addWidget(btn_show_all_breaches)
        tdw_lay.addLayout(breach_header_bar)

        self.table_dw_breaches = QTableWidget(0, 6)
        self.table_dw_breaches.setHorizontalHeaderLabels(["Target Email", "Breach Source", "Domain", "Breach Date", "Exposed Data Classes", "Detected At"])
        self.table_dw_breaches.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.table_dw_breaches.horizontalHeader().resizeSection(0, 160)
        self.table_dw_breaches.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table_dw_breaches.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table_dw_breaches.horizontalHeader().resizeSection(2, 130)
        self.table_dw_breaches.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_dw_breaches.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table_dw_breaches.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
        self.table_dw_breaches.horizontalHeader().setMinimumSectionSize(80)
        tdw_lay.addWidget(self.table_dw_breaches)

        self.tabs.addTab(tab_darkweb, "🕵️ DarkWeb Exposure")

        # ── Tab 6: Windows Anti-Exploit & Attack Surface Reduction ──
        tab_exploit = QWidget()
        te_lay = QVBoxLayout(tab_exploit)
        te_lay.setSpacing(10)

        # Banner with stats
        ex_banner = QFrame()
        ex_banner.setProperty("class", "stat-card")
        exb_lay = QHBoxLayout(ex_banner)
        lbl_ex_icon = QLabel("💥")
        lbl_ex_icon.setStyleSheet("font-size: 28px;")
        exb_lay.addWidget(lbl_ex_icon)

        ext_lay = QVBoxLayout()
        self.lbl_ex_title = QLabel("Windows Exploit Guard & Attack Surface Reduction (ASR)")
        self.lbl_ex_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        self.lbl_ex_sub = QLabel("Active EMET-grade memory protections (DEP, ASLR, CFG, SEHOP, ACG) + 16 Microsoft Defender ASR rules.")
        self.lbl_ex_sub.setProperty("class", "subtitle-text")
        self.lbl_ex_stats = QLabel("Exploits Neutralized: 0 • Active Mitigations: 7/7 • ASR Rules: 16/16 Block • Core Isolation: Active")
        self.lbl_ex_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")
        ext_lay.addWidget(self.lbl_ex_title)
        ext_lay.addWidget(self.lbl_ex_sub)
        ext_lay.addWidget(self.lbl_ex_stats)
        exb_lay.addLayout(ext_lay, stretch=1)

        # Presets
        preset_box = QVBoxLayout()
        preset_box.setSpacing(4)
        p_row = QHBoxLayout()
        btn_prof_rec = QPushButton("🛡️ Recommended Baseline")
        btn_prof_rec.setProperty("class", "suggested-action")
        btn_prof_rec.clicked.connect(lambda: self._apply_exploit_profile("Recommended"))
        btn_prof_strict = QPushButton("🔒 Strict Fortress")
        btn_prof_strict.clicked.connect(lambda: self._apply_exploit_profile("Strict"))
        btn_prof_audit = QPushButton("📋 Audit Only")
        btn_prof_audit.clicked.connect(lambda: self._apply_exploit_profile("Audit"))
        btn_refresh_ex = QPushButton("Refresh")
        btn_refresh_ex.clicked.connect(self._refresh_exploit_shield)
        p_row.addWidget(btn_prof_rec)
        p_row.addWidget(btn_prof_strict)
        p_row.addWidget(btn_prof_audit)
        p_row.addWidget(btn_refresh_ex)
        preset_box.addLayout(p_row)
        exb_lay.addLayout(preset_box)
        te_lay.addWidget(ex_banner)

        # Exploit sub-tabs: Events, ASR Rules, System Mitigations
        self.ex_tabs = QTabWidget()

        # Subtab A: Live Exploit Interceptions
        sub_events = QWidget()
        sev_lay = QVBoxLayout(sub_events)
        self.table_ex_events = QTableWidget(0, 6)
        self.table_ex_events.setHorizontalHeaderLabels(["Timestamp", "Target Process / PID", "Exploit Technique", "Severity", "Details", "Action"])
        self.table_ex_events.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ex_events.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        self.table_ex_events.horizontalHeader().resizeSection(1, 150)
        self.table_ex_events.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table_ex_events.horizontalHeader().resizeSection(2, 150)
        self.table_ex_events.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_ex_events.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table_ex_events.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.table_ex_events.horizontalHeader().resizeSection(5, 120)
        self.table_ex_events.horizontalHeader().setMinimumSectionSize(75)
        sev_lay.addWidget(self.table_ex_events)
        self.ex_tabs.addTab(sub_events, "⚡ Intercepted Exploit Events")

        # Subtab B: Attack Surface Reduction (ASR) Rules
        sub_asr = QWidget()
        sasr_lay = QVBoxLayout(sub_asr)
        self.table_asr = QTableWidget(0, 5)
        self.table_asr.setHorizontalHeaderLabels(["ASR Rule Name", "Category", "GUID", "Protection State", "Toggle Action"])
        self.table_asr.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table_asr.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table_asr.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table_asr.horizontalHeader().resizeSection(2, 140)
        self.table_asr.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table_asr.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.table_asr.horizontalHeader().resizeSection(4, 130)
        self.table_asr.horizontalHeader().setMinimumSectionSize(75)
        sasr_lay.addWidget(self.table_asr)
        self.ex_tabs.addTab(sub_asr, "🛡️ Microsoft Defender ASR Rules (16)")

        # Subtab C: System Mitigations & Core Isolation
        sub_sys = QWidget()
        ssys_lay = QVBoxLayout(sub_sys)
        self.table_sys_mit = QTableWidget(0, 5)
        self.table_sys_mit.setHorizontalHeaderLabels(["Mitigation / Feature", "Type", "Status", "Description", "Toggle Action"])
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        self.table_sys_mit.horizontalHeader().resizeSection(4, 120)
        self.table_sys_mit.horizontalHeader().setMinimumSectionSize(75)
        ssys_lay.addWidget(self.table_sys_mit)
        self.ex_tabs.addTab(sub_sys, "🧠 System Mitigations & Core Isolation")

        te_lay.addWidget(self.ex_tabs)
        self.tabs.addTab(tab_exploit, "💥 Anti-Exploit Shield")

        # ── Tab 7: LineageGuard™ Process Ancestry & Injected Sockets ──
        tab_lineage = QWidget()
        tl_lay = QVBoxLayout(tab_lineage)
        tl_lay.setSpacing(10)

        lg_head = QFrame()
        lg_head.setProperty("class", "stat-card")
        lgh_lay = QHBoxLayout(lg_head)
        lgh_icon = QLabel("🧬")
        lgh_icon.setStyleSheet("font-size: 26px;")
        lgh_lay.addWidget(lgh_icon)

        lgt_lay = QVBoxLayout()
        lbl_lg_title = QLabel("LineageGuard™ Process Lineage & Memory Backing Attestation")
        lbl_lg_title.setStyleSheet("font-size: 14px; font-weight: bold; color: #58a6ff;")
        self.lbl_lg_stats = QLabel("Inspected Sockets: 0 • Blocked LOLBin Macro Chains: 0 • Active Policy: Enforced")
        self.lbl_lg_stats.setProperty("class", "subtitle-text")
        lgt_lay.addWidget(lbl_lg_title)
        lgt_lay.addWidget(self.lbl_lg_stats)
        lgh_lay.addLayout(lgt_lay, stretch=1)

        self.btn_lg_toggle = QPushButton("Pause Guard")
        self.btn_lg_toggle.clicked.connect(self._toggle_lineage_guard)
        lgh_lay.addWidget(self.btn_lg_toggle)

        btn_lg_clear = QPushButton("Clear Events")
        btn_lg_clear.clicked.connect(self._clear_lineage_guard_events)
        lgh_lay.addWidget(btn_lg_clear)

        btn_lg_refresh = QPushButton("Refresh")
        btn_lg_refresh.clicked.connect(self._refresh_lineage_guard)
        lgh_lay.addWidget(btn_lg_refresh)
        tl_lay.addWidget(lg_head)

        self.table_lineage = QTableWidget(0, 6)
        self.table_lineage.setHorizontalHeaderLabels([
            "Timestamp", "Process (PID)", "Parent Process", "Ancestry Chain", "Remote Socket Target", "Action"
        ])
        self.table_lineage.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        tl_lay.addWidget(self.table_lineage)
        self.tabs.addTab(tab_lineage, "🧬 LineageGuard™ Sockets")

        # ── Tab 8: BeaconEntropyShaper™ C2 FFT Analyzer & Phantom Tarpit ──
        tab_beacon = QWidget()
        tb_lay = QVBoxLayout(tab_beacon)
        tb_lay.setSpacing(10)

        bs_head = QFrame()
        bs_head.setProperty("class", "stat-card")
        bsh_lay = QHBoxLayout(bs_head)
        bsh_icon = QLabel("📡")
        bsh_icon.setStyleSheet("font-size: 26px;")
        bsh_lay.addWidget(bsh_icon)

        bst_lay = QVBoxLayout()
        lbl_bs_title = QLabel("BeaconEntropyShaper™ C2 Arrival-Time FFT Analyzer & Phantom Tarpit")
        lbl_bs_title.setStyleSheet("font-size: 14px; font-weight: bold; color: #a371f7;")
        self.lbl_bs_stats = QLabel("Monitored Outbound Destinations: 0 • Detected Periodic C2 Beacons: 0 • Active Phantom Tarpits: 0")
        self.lbl_bs_stats.setProperty("class", "subtitle-text")
        bst_lay.addWidget(lbl_bs_title)
        bst_lay.addWidget(self.lbl_bs_stats)
        bsh_lay.addLayout(bst_lay, stretch=1)

        self.btn_bs_toggle = QPushButton("Pause Shaper")
        self.btn_bs_toggle.clicked.connect(self._toggle_beacon_shaper)
        bsh_lay.addWidget(self.btn_bs_toggle)

        btn_bs_clear = QPushButton("Reset Telemetry")
        btn_bs_clear.clicked.connect(self._clear_beacon_telemetry)
        bsh_lay.addWidget(btn_bs_clear)

        btn_bs_refresh = QPushButton("Refresh")
        btn_bs_refresh.clicked.connect(self._refresh_beacon_shaper)
        bsh_lay.addWidget(btn_bs_refresh)
        tb_lay.addWidget(bs_head)

        self.table_beacon = QTableWidget(0, 6)
        self.table_beacon.setHorizontalHeaderLabels([
            "Remote Endpoint", "Estimated Beacon Interval", "FFT Spectral Power", "Interval Jitter (CV)", "Status", "Action Taken"
        ])
        self.table_beacon.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        tb_lay.addWidget(self.table_beacon)
        self.tabs.addTab(tab_beacon, "📡 C2 Beacon FFT Shaper")

        # ── Tab 9: AegisMind™ Super-Learning AI Intelligence & Defense Hub ──
        tab_aegismind = QWidget()
        am_lay = QVBoxLayout(tab_aegismind)
        am_lay.setSpacing(10)

        am_head = QFrame()
        am_head.setProperty("class", "stat-card")
        amh_lay = QHBoxLayout(am_head)
        amh_icon = QLabel("🧠")
        amh_icon.setStyleSheet("font-size: 26px;")
        amh_lay.addWidget(amh_icon)

        amt_lay = QVBoxLayout()
        lbl_am_title = QLabel("AegisMind™ Super-Learning AI Intelligence & Autonomous Exploit Shield")
        lbl_am_title.setStyleSheet("font-size: 14px; font-weight: bold; color: #f85149;")
        self.lbl_am_stats = QLabel("State: Initializing • Phantom Decoy: — • AI Memory: 0 • Containments: 0")
        self.lbl_am_stats.setProperty("class", "subtitle-text")
        self.lbl_am_stats.setWordWrap(True)
        amt_lay.addWidget(lbl_am_title)
        amt_lay.addWidget(self.lbl_am_stats)
        amh_lay.addLayout(amt_lay, stretch=1)

        self.btn_am_toggle = QPushButton("Pause AegisMind")
        self.btn_am_toggle.clicked.connect(self._toggle_aegismind)
        amh_lay.addWidget(self.btn_am_toggle)

        self.btn_am_autocontain = QPushButton("Auto-Contain: ON")
        self.btn_am_autocontain.clicked.connect(self._toggle_aegismind_autocontain)
        amh_lay.addWidget(self.btn_am_autocontain)

        self.btn_am_training = QPushButton("Mode: Active Guard")
        self.btn_am_training.setToolTip("Switch between Active Autonomous Guard and Audit-Only Training Sandbox")
        self.btn_am_training.clicked.connect(self._toggle_aegismind_training)
        amh_lay.addWidget(self.btn_am_training)

        self.btn_am_autolearn = QPushButton("Auto-Learn: ON")
        self.btn_am_autolearn.setToolTip("Toggle continuous online learning of Behavioral DNA & Threat Concepts")
        self.btn_am_autolearn.clicked.connect(self._toggle_aegismind_autolearn)
        amh_lay.addWidget(self.btn_am_autolearn)

        btn_am_clear = QPushButton("Reset Telemetry")
        btn_am_clear.clicked.connect(self._clear_aegismind_telemetry)
        amh_lay.addWidget(btn_am_clear)

        btn_am_refresh = QPushButton("Refresh")
        btn_am_refresh.clicked.connect(self._refresh_aegismind)
        amh_lay.addWidget(btn_am_refresh)
        am_lay.addWidget(am_head)

        self.am_subtabs = QTabWidget()

        # Subtab 1: Live Threat Radar & Autonomous Actions
        am_sub1 = QWidget()
        ams1_lay = QVBoxLayout(am_sub1)
        ams1_lay.setContentsMargins(4, 8, 4, 4)
        ams1_lay.setSpacing(6)

        self.table_am_clusters = QTableWidget(0, 7)
        self.table_am_clusters.setHorizontalHeaderLabels([
            "Root Process (PID)", "Risk & AI Prob", "Predicted Next Phase", "Causal Phases", "State / Action", "AI Reasoning & Recall", "Cluster ID"
        ])
        self.table_am_clusters.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        ams1_lay.addWidget(self.table_am_clusters, stretch=1)

        am_cl_bar = QHBoxLayout()
        btn_am_deep = QPushButton("🔍 Deep Inspect Selected")
        btn_am_deep.setProperty("class", "suggested-action")
        btn_am_deep.setToolTip("Run immediate thread stackwalk, AV YARA scan, open-handle audit, and ChronoVault snapshot")
        btn_am_deep.clicked.connect(self._deep_inspect_aegismind_cluster)
        am_cl_bar.addWidget(btn_am_deep)

        btn_am_confirm = QPushButton("⚠️ Confirm Threat & Learn")
        btn_am_confirm.setProperty("class", "destructive-action")
        btn_am_confirm.setToolTip("Teach AegisMind AI this cluster is hostile, remember its patterns, and contain it")
        btn_am_confirm.clicked.connect(self._confirm_aegismind_cluster_threat)
        am_cl_bar.addWidget(btn_am_confirm)

        btn_am_contain = QPushButton("🛑 Freeze / Contain Now")
        btn_am_contain.clicked.connect(self._contain_aegismind_cluster)
        am_cl_bar.addWidget(btn_am_contain)

        self.btn_am_release = QPushButton("✅ Release & Train Safe")
        self.btn_am_release.setToolTip("Resume suspended processes and teach AegisMind AI this behavior is safe")
        self.btn_am_release.clicked.connect(self._release_aegismind_cluster)
        am_cl_bar.addWidget(self.btn_am_release)
        am_cl_bar.addStretch()
        ams1_lay.addLayout(am_cl_bar)

        self.table_am_events = QTableWidget(0, 6)
        self.table_am_events.setHorizontalHeaderLabels([
            "Timestamp", "Phase & Prediction", "Severity", "Process (PID)", "Action Taken", "Evidence & AI Reasoning"
        ])
        self.table_am_events.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        ams1_lay.addWidget(self.table_am_events, stretch=1)

        am_ev_bar = QHBoxLayout()
        btn_am_evt_safe = QPushButton("✅ Train Event Safe")
        btn_am_evt_safe.clicked.connect(self._train_aegismind_event_safe)
        am_ev_bar.addWidget(btn_am_evt_safe)

        btn_am_evt_threat = QPushButton("⚠️ Confirm Event Threat")
        btn_am_evt_threat.setProperty("class", "destructive-action")
        btn_am_evt_threat.clicked.connect(self._confirm_aegismind_event_threat)
        am_ev_bar.addWidget(btn_am_evt_threat)

        btn_am_analyze = QPushButton("🧪 Analyze Command / File with AI...")
        btn_am_analyze.setProperty("class", "suggested-action")
        btn_am_analyze.clicked.connect(self._dialog_aegismind_analyze)
        am_ev_bar.addWidget(btn_am_analyze)
        am_ev_bar.addStretch()
        ams1_lay.addLayout(am_ev_bar)

        self.am_subtabs.addTab(am_sub1, "🎯 Live Threat Radar & Actions")

        # Subtab 2: Super-Learning Brain & Episodic Memory
        am_sub2 = QWidget()
        ams2_lay = QVBoxLayout(am_sub2)
        ams2_lay.setContentsMargins(4, 8, 4, 4)
        ams2_lay.setSpacing(6)

        brain_bar = QHBoxLayout()
        self.lbl_am_brain_stats = QLabel("AI Brain Online...")
        self.lbl_am_brain_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")
        self.lbl_am_brain_stats.setWordWrap(True)
        brain_bar.addWidget(self.lbl_am_brain_stats, stretch=1)

        btn_am_reflect = QPushButton("🧠 Run Self-Reflection")
        btn_am_reflect.setProperty("class", "suggested-action")
        btn_am_reflect.clicked.connect(self._run_aegismind_reflection)
        brain_bar.addWidget(btn_am_reflect)

        btn_am_analyze2 = QPushButton("🧪 Analyze Command / Script...")
        btn_am_analyze2.clicked.connect(self._dialog_aegismind_analyze)
        brain_bar.addWidget(btn_am_analyze2)

        btn_am_reset_brain = QPushButton("🧹 Reset AI Memory")
        btn_am_reset_brain.clicked.connect(self._clear_aegismind_brain)
        brain_bar.addWidget(btn_am_reset_brain)
        ams2_lay.addLayout(brain_bar)

        self.table_am_concepts = QTableWidget(0, 6)
        self.table_am_concepts.setHorizontalHeaderLabels([
            "Learned Concept / Motif", "Polarity", "Log-Odds", "Threat Weight", "Safe Weight", "Hits / Source"
        ])
        self.table_am_concepts.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        ams2_lay.addWidget(self.table_am_concepts, stretch=1)

        self.table_am_episodes = QTableWidget(0, 6)
        self.table_am_episodes.setHorizontalHeaderLabels([
            "Label", "Root Process", "Phases & Motifs", "Action / Outcome", "Recalls", "Episode Summary"
        ])
        self.table_am_episodes.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        ams2_lay.addWidget(self.table_am_episodes, stretch=1)

        self.am_subtabs.addTab(am_sub2, "🧠 Super-Learning Brain & Memory")

        # Subtab 3: Behavioral DNA & Safe Baselines
        am_sub3 = QWidget()
        ams3_lay = QVBoxLayout(am_sub3)
        ams3_lay.setContentsMargins(4, 8, 4, 4)
        ams3_lay.setSpacing(6)

        dna_bar = QHBoxLayout()
        btn_am_train_app = QPushButton("➕ Train Trusted App...")
        btn_am_train_app.setProperty("class", "suggested-action")
        btn_am_train_app.clicked.connect(self._dialog_train_aegismind_app)
        dna_bar.addWidget(btn_am_train_app)

        btn_am_rm_base = QPushButton("🗑️ Remove Selected Baseline")
        btn_am_rm_base.clicked.connect(self._remove_aegismind_baseline)
        dna_bar.addWidget(btn_am_rm_base)

        btn_am_clr_user = QPushButton("🧹 Clear User-Trained Rules")
        btn_am_clr_user.clicked.connect(self._clear_aegismind_user_baselines)
        dna_bar.addWidget(btn_am_clr_user)
        dna_bar.addStretch()
        ams3_lay.addLayout(dna_bar)

        self.table_am_baselines = QTableWidget(0, 6)
        self.table_am_baselines.setHorizontalHeaderLabels([
            "Application / Key", "Trust State", "Confidence", "Samples", "Allowed Signals", "Baseline Key"
        ])
        self.table_am_baselines.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        ams3_lay.addWidget(self.table_am_baselines, stretch=1)

        self.table_am_dna = QTableWidget(0, 6)
        self.table_am_dna.setHorizontalHeaderLabels([
            "Entity DNA", "Samples", "Clean Streak / Threats", "Avg Spawns / Ent", "Typical Ports", "Last Seen"
        ])
        self.table_am_dna.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        ams3_lay.addWidget(self.table_am_dna, stretch=1)

        self.am_subtabs.addTab(am_sub3, "🧬 Behavioral DNA & Baselines")
        self.am_subtabs.currentChanged.connect(lambda _: self._refresh_aegismind())
        am_lay.addWidget(self.am_subtabs, stretch=1)

        self.tabs.addTab(tab_aegismind, "🧠 AegisMind™ AI-Exploit Defense")
        self.tabs.currentChanged.connect(lambda _: self.refresh())

        layout.addWidget(self.tabs)

    def refresh(self):
        if not HAS_PYQT6 or not hasattr(self, "tabs"):
            return
        refreshers = {
            0: self._refresh_sockets,
            1: self._refresh_trapnet,
            2: self._refresh_chainguard,
            3: self._refresh_appprint,
            4: self._refresh_darkweb,
            5: self._refresh_exploit_shield,
            6: self._refresh_lineage_guard,
            7: self._refresh_beacon_shaper,
            8: self._refresh_aegismind,
        }
        fn = refreshers.get(self.tabs.currentIndex(), self._refresh_sockets)
        fn()

    def _toggle_lineage_guard(self):
        if not HAS_PYQT6 or not hasattr(self.app_core, "lineage_guard"):
            return
        lg = self.app_core.lineage_guard
        new_state = not lg.is_enabled()
        action = "enable" if new_state else "pause"
        if not self.main_win.authorize_admin_change(f"{action} LineageGuard™ socket enforcement"):
            return
        lg.set_enabled(new_state)
        self.main_win.fw_logger.log_event(
            "lineage_guard_toggled", "info",
            f"LineageGuard™ Socket Protection {'Enabled' if new_state else 'Paused'}"
        )
        self._invalidate_render("lineage_guard")
        self._refresh_lineage_guard()

    def _clear_lineage_guard_events(self):
        if not HAS_PYQT6 or not hasattr(self.app_core, "lineage_guard"):
            return
        if not self.main_win.authorize_admin_change("clear LineageGuard™ event log"):
            return
        self.app_core.lineage_guard.clear_events()
        self._invalidate_render("lineage_guard")
        self._refresh_lineage_guard()

    def _refresh_lineage_guard(self):
        if not HAS_PYQT6 or not hasattr(self, "app_core") or not hasattr(self.app_core, "lineage_guard"):
            return
        lg = self.app_core.lineage_guard
        st = lg.get_stats()
        enabled = bool(st.get("is_enabled", True))
        policy_str = "Enforced" if enabled else "Paused (Monitoring Disabled)"
        self.lbl_lg_stats.setText(
            f"Inspected Sockets: {st.get('inspected_connections', 0):,} • "
            f"Blocked LOLBin Macro Chains: {st.get('blocked_chains', 0):,} • "
            f"Active Policy: {policy_str}"
        )
        if hasattr(self, "btn_lg_toggle"):
            self.btn_lg_toggle.setText("Pause Guard" if enabled else "Enable Guard")

        evts = lg.get_recent_events(limit=50)
        sig = tuple(
            (e.get("timestamp", 0), e.get("process_id"), e.get("remote_target"), e.get("action_taken"))
            for e in evts
        )
        if not self._should_render("lineage_guard", sig):
            return

        def _populate():
            self.table_lineage.setRowCount(len(evts))
            for r, e in enumerate(evts):
                self.table_lineage.setItem(r, 0, QTableWidgetItem(e.get("timestamp_str", "")))
                self.table_lineage.setItem(r, 1, QTableWidgetItem(f"{e.get('process_name')} ({e.get('process_id')})"))
                self.table_lineage.setItem(r, 2, QTableWidgetItem(f"{e.get('parent_name')} ({e.get('parent_pid')})"))
                self.table_lineage.setItem(r, 3, QTableWidgetItem(str(e.get("ancestry_chain", ""))))
                self.table_lineage.setItem(r, 4, QTableWidgetItem(str(e.get("remote_target", ""))))
                self.table_lineage.setItem(r, 5, QTableWidgetItem(str(e.get("action_taken", ""))))

        self._with_preserved_scroll(self.table_lineage, _populate)

    def _toggle_beacon_shaper(self):
        if not HAS_PYQT6 or not hasattr(self.app_core, "beacon_shaper"):
            return
        bs = self.app_core.beacon_shaper
        new_state = not bs.is_enabled()
        action = "enable" if new_state else "pause"
        if not self.main_win.authorize_admin_change(f"{action} C2 Beacon FFT Shaper"):
            return
        bs.set_enabled(new_state)
        self.main_win.fw_logger.log_event(
            "beacon_shaper_toggled", "info",
            f"BeaconEntropyShaper™ {'Enabled' if new_state else 'Paused'}"
        )
        self._invalidate_render("beacon_shaper")
        self._refresh_beacon_shaper()

    def _clear_beacon_telemetry(self):
        if not HAS_PYQT6 or not hasattr(self.app_core, "beacon_shaper"):
            return
        if not self.main_win.authorize_admin_change("reset C2 Beacon telemetry"):
            return
        self.app_core.beacon_shaper.clear_telemetry()
        self._invalidate_render("beacon_shaper")
        self._refresh_beacon_shaper()

    def _refresh_beacon_shaper(self):
        if not HAS_PYQT6 or not hasattr(self, "app_core") or not hasattr(self.app_core, "beacon_shaper"):
            return
        bs = self.app_core.beacon_shaper
        st = bs.get_stats()
        enabled = bool(st.get("is_enabled", True))
        state_str = "Active" if enabled else "Paused"
        self.lbl_bs_stats.setText(
            f"State: {state_str} • "
            f"Monitored Outbound Destinations: {st.get('monitored_endpoints', 0):,} • "
            f"Detected Periodic C2 Beacons: {st.get('total_beacons_trapped', 0):,} • "
            f"Active Phantom Tarpits: {st.get('active_tarpits_count', 0)}"
        )
        if hasattr(self, "btn_bs_toggle"):
            self.btn_bs_toggle.setText("Pause Shaper" if enabled else "Enable Shaper")

        beacons = bs.get_active_beacons()
        sig = tuple(
            (b.get("endpoint"), b.get("interval_sec"), b.get("spectral_peak"), b.get("is_tarpitted"), b.get("samples_count"))
            for b in beacons
        )
        if not self._should_render("beacon_shaper", sig):
            return

        def _populate():
            self.table_beacon.setRowCount(len(beacons))
            for r, b in enumerate(beacons):
                self.table_beacon.setItem(r, 0, QTableWidgetItem(str(b.get("endpoint", ""))))
                self.table_beacon.setItem(r, 1, QTableWidgetItem(f"~{b.get('interval_sec', 0)}s"))
                self.table_beacon.setItem(r, 2, QTableWidgetItem(f"{b.get('spectral_peak', 0):.2f}"))
                self.table_beacon.setItem(r, 3, QTableWidgetItem(f"{b.get('cv', 0):.2f}"))
                self.table_beacon.setItem(r, 4, QTableWidgetItem("TARPITTED" if b.get("is_tarpitted") else "Confirmed"))
                self.table_beacon.setItem(r, 5, QTableWidgetItem(str(b.get("action_taken") or "Monitoring")))

        self._with_preserved_scroll(self.table_beacon, _populate)

    def _get_aegismind(self):
        am = getattr(self.main_win, "aegismind_engine", None)
        if am is None and hasattr(self, "app_core"):
            am = getattr(self.app_core, "aegismind_engine", None)
        return am

    def _toggle_aegismind(self):
        if not HAS_PYQT6:
            return
        am = self._get_aegismind()
        if not am:
            return
        new_state = not am.is_enabled()
        action = "enable" if new_state else "pause"
        if not self.main_win.authorize_admin_change(f"{action} AegisMind™ AI-Exploit Defense"):
            return
        am.set_enabled(new_state)
        if hasattr(self.main_win, "profiles") and self.main_win.profiles:
            self.main_win.profiles.update_settings({"aegismind_enabled": new_state})
        if new_state and not am.is_running():
            am.start()
        self.main_win.fw_logger.log_event(
            "aegismind_toggled", "info",
            f"AegisMind™ AI-Exploit Defense {'Enabled' if new_state else 'Paused'}"
        )
        self._invalidate_render("aegismind_clusters")
        self._invalidate_render("aegismind_events")
        self._refresh_aegismind()

    def _toggle_aegismind_autocontain(self):
        if not HAS_PYQT6:
            return
        am = self._get_aegismind()
        if not am:
            return
        new_val = not am.is_auto_contain_enabled()
        if not self.main_win.authorize_admin_change(f"{'enable' if new_val else 'disable'} AegisMind™ automatic process-tree containment"):
            return
        am.set_auto_contain(new_val)
        if hasattr(self.main_win, "profiles") and self.main_win.profiles:
            self.main_win.profiles.update_settings({"aegismind_auto_contain": new_val})
        self._invalidate_render("aegismind_clusters")
        self._refresh_aegismind()

    def _toggle_aegismind_training(self):
        if not HAS_PYQT6:
            return
        am = self._get_aegismind()
        if not am:
            return
        new_val = not am.is_training_mode()
        mode_lbl = "Training Sandbox (Audit-Only)" if new_val else "Active Autonomous Guard"
        if not self.main_win.authorize_admin_change(f"switch AegisMind™ to {mode_lbl}"):
            return
        am.set_training_mode(new_val)
        if hasattr(self.main_win, "profiles") and self.main_win.profiles:
            self.main_win.profiles.update_settings({"aegismind_training_mode": new_val})
        self._invalidate_render("aegismind_clusters", "aegismind_events")
        self._refresh_aegismind()

    def _toggle_aegismind_autolearn(self):
        if not HAS_PYQT6:
            return
        am = self._get_aegismind()
        if not am:
            return
        new_val = not am.is_auto_learn_enabled()
        if not self.main_win.authorize_admin_change(f"{'enable' if new_val else 'disable'} AegisMind™ continuous AI learning"):
            return
        am.set_auto_learn(new_val)
        if hasattr(self.main_win, "profiles") and self.main_win.profiles:
            self.main_win.profiles.update_settings({"aegismind_auto_learn": new_val})
        self._refresh_aegismind()

    def _selected_aegismind_cluster_id(self) -> str:
        if not HAS_PYQT6 or not hasattr(self, "table_am_clusters"):
            return ""
        row = self.table_am_clusters.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select Cluster", "Select a cluster row in the table above first.")
            return ""
        cid_item = self.table_am_clusters.item(row, 6)
        return cid_item.text().strip() if cid_item else ""

    def _deep_inspect_aegismind_cluster(self):
        am = self._get_aegismind()
        cid = self._selected_aegismind_cluster_id()
        if not am or not cid:
            return
        ok, msg = am.inspect_cluster_deeply(cid)
        QMessageBox.information(self, "AegisMind™ Deep Inspection", msg if ok else f"Notice: {msg}")
        self._invalidate_render("aegismind_clusters", "aegismind_events")
        self._refresh_aegismind()

    def _confirm_aegismind_cluster_threat(self):
        am = self._get_aegismind()
        cid = self._selected_aegismind_cluster_id()
        if not am or not cid:
            return
        if not self.main_win.authorize_admin_change(f"confirm threat and contain AegisMind™ cluster {cid}"):
            return
        ok, msg = am.confirm_threat(cluster_id=cid, contain=True, quarantine=False)
        QMessageBox.information(self, "AegisMind™ Threat Learned", msg if ok else f"Notice: {msg}")
        self._invalidate_render("aegismind_clusters", "aegismind_events", "aegismind_concepts", "aegismind_episodes")
        self._refresh_aegismind()

    def _contain_aegismind_cluster(self):
        am = self._get_aegismind()
        cid = self._selected_aegismind_cluster_id()
        if not am or not cid:
            return
        if not self.main_win.authorize_admin_change(f"freeze and contain AegisMind™ cluster {cid}"):
            return
        ok, msg = am.contain_cluster_now(cid)
        QMessageBox.information(self, "AegisMind™ Containment", msg if ok else f"Notice: {msg}")
        self._invalidate_render("aegismind_clusters", "aegismind_events")
        self._refresh_aegismind()

    def _release_aegismind_cluster(self):
        if not HAS_PYQT6 or not hasattr(self, "table_am_clusters"):
            return
        am = self._get_aegismind()
        if not am:
            return
        cid = self._selected_aegismind_cluster_id()
        if not cid:
            return
        if not self.main_win.authorize_admin_change(f"release and train-safe AegisMind™ cluster {cid}"):
            return
        ok, msg = am.release_contained_cluster(cid, allowlist=True)
        QMessageBox.information(self, "AegisMind™ Cluster Release", msg if ok else f"Notice: {msg}")
        self._invalidate_render("aegismind_clusters", "aegismind_events", "aegismind_baselines", "aegismind_concepts", "aegismind_episodes")
        self._refresh_aegismind()

    def _train_aegismind_event_safe(self):
        if not HAS_PYQT6 or not hasattr(self, "table_am_events"):
            return
        am = self._get_aegismind()
        if not am:
            return
        row = self.table_am_events.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select Event", "Select an event row in the table above first.")
            return
        ts_item = self.table_am_events.item(row, 0)
        evt_id = str(ts_item.data(Qt.ItemDataRole.UserRole) or "") if ts_item else ""
        if not evt_id:
            return
        if not self.main_win.authorize_admin_change("train AegisMind™ event as safe"):
            return
        ok, msg = am.train_event_safe(event_id=evt_id)
        QMessageBox.information(self, "AegisMind™ Safe Training", msg if ok else f"Notice: {msg}")
        self._invalidate_render("aegismind_clusters", "aegismind_events", "aegismind_baselines", "aegismind_concepts", "aegismind_episodes")
        self._refresh_aegismind()

    def _confirm_aegismind_event_threat(self):
        if not HAS_PYQT6 or not hasattr(self, "table_am_events"):
            return
        am = self._get_aegismind()
        if not am:
            return
        row = self.table_am_events.currentRow()
        if row < 0:
            QMessageBox.information(self, "Select Event", "Select an event row in the table above first.")
            return
        ts_item = self.table_am_events.item(row, 0)
        evt_id = str(ts_item.data(Qt.ItemDataRole.UserRole) or "") if ts_item else ""
        if not evt_id:
            return
        if not self.main_win.authorize_admin_change("confirm event as threat and teach AegisMind™"):
            return
        ok, msg = am.confirm_threat(event_id=evt_id, contain=True)
        QMessageBox.information(self, "AegisMind™ Threat Confirmed", msg if ok else f"Notice: {msg}")
        self._invalidate_render("aegismind_clusters", "aegismind_events", "aegismind_concepts", "aegismind_episodes")
        self._refresh_aegismind()

    def _dialog_aegismind_analyze(self):
        am = self._get_aegismind()
        if not am:
            return
        text, ok = QInputDialog.getText(
            self,
            "AegisMind™ Cognitive AI Inspector",
            "Enter a suspicious command line or local script/executable path to evaluate with AegisMind™ AI:",
        )
        if not ok or not text.strip():
            return
        res = am.analyze_command_or_file(text.strip())
        if res.get("error"):
            QMessageBox.warning(self, "Analysis Notice", str(res["error"]))
            return
        summary = (
            f"Target: {res.get('target')}\n"
            f"AI Threat Probability: {res.get('threat_pct', 0)}%\n"
            f"Recommended Action: {res.get('recommended_action')} (Confidence {res.get('action_confidence', 0)})\n"
            f"Predicted Next Phase: {res.get('predicted_next_phase') or 'None'} "
            f"(Escalation Risk {int(float(res.get('escalation_risk', 0)) * 100)}%)\n"
            f"Recalled Episode: {res.get('recalled_label') or 'None'} "
            f"({int(float(res.get('recalled_similarity', 0)) * 100)}%)\n"
            f"Motifs: {', '.join(res.get('extracted_motifs') or ['none'])}\n"
            f"Top Reasoning Factors:\n- " + "\n- ".join(res.get("top_factors") or ["No elevated factors"])
        )
        QMessageBox.information(self, "AegisMind™ AI Assessment", summary)

    def _run_aegismind_reflection(self):
        am = self._get_aegismind()
        if not am:
            return
        res = am.run_cognitive_reflection()
        QMessageBox.information(
            self,
            "AegisMind™ Cognitive Consolidation",
            f"Self-reflection cycle completed:\n"
            f"• Synthesized compound threat patterns: {res.get('synthesized_patterns', 0)}\n"
            f"• Pruned stale unreinforced tokens: {res.get('pruned_transient_tokens', 0)}",
        )
        self._invalidate_render("aegismind_concepts")
        self._refresh_aegismind()

    def _clear_aegismind_brain(self):
        am = self._get_aegismind()
        if not am:
            return
        if not self.main_win.authorize_admin_change("reset AegisMind™ learned AI memory (keeping built-in priors)"):
            return
        am.clear_cognitive_memory(keep_priors=True)
        self._invalidate_render("aegismind_concepts", "aegismind_episodes", "aegismind_dna")
        self._refresh_aegismind()

    def _dialog_train_aegismind_app(self):
        am = self._get_aegismind()
        if not am:
            return
        exe_path, _ = QFileDialog.getOpenFileName(
            self, "Select Trusted Application Executable", "", "Executables (*.exe *.bat *.cmd *.ps1 *.py);;All Files (*)"
        )
        if not exe_path:
            return
        if not self.main_win.authorize_admin_change(f"train AegisMind™ to trust {os.path.basename(exe_path)}"):
            return
        ok, msg = am.train_process_safe(exe_path=exe_path)
        QMessageBox.information(self, "AegisMind™ Trusted App Training", msg if ok else f"Notice: {msg}")
        self._invalidate_render("aegismind_baselines")
        self._refresh_aegismind()

    def _remove_aegismind_baseline(self):
        am = self._get_aegismind()
        if not am or not hasattr(self, "table_am_baselines"):
            return
        row = self.table_am_baselines.currentRow()
        if row < 0:
            QMessageBox.information(self, "Remove Baseline", "Select a baseline row first.")
            return
        bkey_item = self.table_am_baselines.item(row, 5)
        bkey = bkey_item.text().strip() if bkey_item else ""
        if not bkey:
            return
        if not self.main_win.authorize_admin_change(f"remove AegisMind™ baseline {bkey}"):
            return
        am.remove_baseline(bkey)
        self._invalidate_render("aegismind_baselines")
        self._refresh_aegismind()

    def _clear_aegismind_user_baselines(self):
        am = self._get_aegismind()
        if not am:
            return
        if not self.main_win.authorize_admin_change("clear user-trained AegisMind™ safe baselines"):
            return
        cnt = am.clear_baselines(user_only=True)
        QMessageBox.information(self, "Baselines Cleared", f"Removed {cnt} user-trained baseline rule(s).")
        self._invalidate_render("aegismind_baselines")
        self._refresh_aegismind()

    def _clear_aegismind_telemetry(self):
        if not HAS_PYQT6:
            return
        am = self._get_aegismind()
        if not am:
            return
        if not self.main_win.authorize_admin_change("reset AegisMind™ telemetry"):
            return
        am.clear_telemetry()
        self._invalidate_render("aegismind_clusters", "aegismind_events")
        self._refresh_aegismind()

    def _refresh_aegismind(self):
        if not HAS_PYQT6 or not hasattr(self, "table_am_clusters"):
            return
        am = self._get_aegismind()
        if not am:
            self.lbl_am_stats.setText("AegisMind™ engine not initialized.")
            return
        st = am.get_stats()
        enabled = bool(st.get("is_enabled", True))
        running = bool(st.get("is_running", False))
        auto_contain = bool(st.get("auto_contain", True))
        training_mode = bool(st.get("training_mode", False))
        auto_learn = bool(st.get("auto_learn", True))
        state_str = (
            "TRAINING SANDBOX" if (enabled and running and training_mode)
            else ("ACTIVE GUARD" if (enabled and running) else ("PAUSED" if not enabled else "STANDBY"))
        )
        decoy_port = st.get("phantom_port", 0) or "OFF"
        self.lbl_am_stats.setText(
            f"State: {state_str} • Decoy: 127.0.0.1:{decoy_port} • "
            f"AI Memory: {st.get('brain_total_concepts', 0)} Concepts / {st.get('brain_total_episodes', 0)} Episodes / "
            f"{st.get('brain_dna_profiles', 0)} DNA • Precision: {st.get('brain_policy_precision_pct', 100.0)}% • "
            f"Syscalls: {st.get('indirect_syscalls_caught', 0)} • Contained: {st.get('contained_clusters', 0)}/{st.get('total_containments', 0)}"
        )
        if hasattr(self, "btn_am_toggle"):
            self.btn_am_toggle.setText("Pause AegisMind" if enabled else "Enable AegisMind")
        if hasattr(self, "btn_am_autocontain"):
            self.btn_am_autocontain.setText(f"Auto-Contain: {'ON' if auto_contain else 'OFF'}")
        if hasattr(self, "btn_am_training"):
            self.btn_am_training.setText("Mode: Training Sandbox" if training_mode else "Mode: Active Guard")
        if hasattr(self, "btn_am_autolearn"):
            self.btn_am_autolearn.setText(f"Auto-Learn: {'ON' if auto_learn else 'OFF'}")

        sub_idx = self.am_subtabs.currentIndex() if hasattr(self, "am_subtabs") else 0

        if sub_idx == 0:
            clusters = am.get_active_clusters(limit=40, min_score=0.20)
            cl_sig = tuple(
                (
                    c.get("cluster_id"), c.get("convergence_score"), c.get("ai_threat_pct"),
                    c.get("contained"), c.get("signals_count"), c.get("recommended_action"),
                    c.get("predicted_next_phase"),
                )
                for c in clusters
            )
            if self._should_render("aegismind_clusters", cl_sig):
                def _pop_clusters():
                    self.table_am_clusters.setRowCount(len(clusters))
                    for r, c in enumerate(clusters):
                        state_lbl = (
                            "CONTAINED (FROZEN)" if c.get("contained")
                            else f"{c.get('verdict', 'TRACKING')} ({c.get('recommended_action', 'OBSERVE')})"
                        )
                        pred = c.get("predicted_next_phase") or "—"
                        if pred != "—":
                            pred = f"{pred} ({int(float(c.get('predicted_next_prob', 0.0)) * 100)}%)"
                        reasons = list(c.get("ai_reasoning") or [])
                        if c.get("recalled_episode_id") and float(c.get("recalled_similarity", 0.0)) >= 0.55:
                            reasons.insert(0, f"Recall {int(float(c['recalled_similarity']) * 100)}% {str(c.get('recalled_label', '')).upper()}")
                        reason_txt = " | ".join(reasons[:3]) or c.get("recent_summary", "")

                        self.table_am_clusters.setItem(r, 0, QTableWidgetItem(f"{c.get('root_name', '?')} ({c.get('root_pid', 0)})"))
                        self.table_am_clusters.setItem(r, 1, QTableWidgetItem(f"{float(c.get('convergence_score', 0.0)):.2f} | AI {c.get('ai_threat_pct', 0)}%"))
                        self.table_am_clusters.setItem(r, 2, QTableWidgetItem(pred))
                        self.table_am_clusters.setItem(r, 3, QTableWidgetItem(", ".join(c.get("active_phases") or [])))
                        self.table_am_clusters.setItem(r, 4, QTableWidgetItem(state_lbl))
                        self.table_am_clusters.setItem(r, 5, QTableWidgetItem(reason_txt))
                        self.table_am_clusters.setItem(r, 6, QTableWidgetItem(str(c.get("cluster_id", ""))))
                self._with_preserved_scroll(self.table_am_clusters, _pop_clusters)

            events = am.get_recent_events(limit=60)
            ev_sig = tuple(
                (e.get("event_id"), e.get("action_taken"), e.get("ai_threat_pct"), e.get("details"))
                for e in events
            )
            if self._should_render("aegismind_events", ev_sig):
                def _pop_events():
                    self.table_am_events.setRowCount(len(events))
                    for r, e in enumerate(events):
                        phases_lbl = ", ".join(e.get("phases") or []) or str(e.get("signal_type", ""))
                        if e.get("predicted_next_phase"):
                            phases_lbl = f"{phases_lbl} → Next: {e.get('predicted_next_phase')}"
                        sev_lbl = str(e.get("severity") or "WARNING").upper()
                        ev_text = str(e.get("details", ""))
                        if e.get("ai_reasoning"):
                            ev_text = f"{ev_text} [AI {e.get('ai_threat_pct', 0)}%: {e.get('ai_reasoning')}]"
                        ts_item = QTableWidgetItem(str(e.get("timestamp_str", "")))
                        ts_item.setData(Qt.ItemDataRole.UserRole, str(e.get("event_id", "")))
                        self.table_am_events.setItem(r, 0, ts_item)
                        self.table_am_events.setItem(r, 1, QTableWidgetItem(phases_lbl))
                        self.table_am_events.setItem(r, 2, QTableWidgetItem(sev_lbl))
                        self.table_am_events.setItem(r, 3, QTableWidgetItem(f"{e.get('process_name', '')} ({e.get('pid', 0)})"))
                        self.table_am_events.setItem(r, 4, QTableWidgetItem(str(e.get("action_taken", ""))))
                        self.table_am_events.setItem(r, 5, QTableWidgetItem(ev_text))
                self._with_preserved_scroll(self.table_am_events, _pop_events)

        elif sub_idx == 1 and hasattr(self, "table_am_concepts"):
            b = am.get_brain_overview()
            self.lbl_am_brain_stats.setText(
                f"Threat Concepts: {b.get('threat_concepts', 0)} • Safe Concepts: {b.get('safe_concepts', 0)} • "
                f"Episodes: {b.get('threat_episodes', 0)} Threat / {b.get('safe_episodes', 0)} Safe • "
                f"Causal Edges: {b.get('causal_transitions', 0)} • Assessments: {b.get('total_assessments', 0)} • "
                f"Recalls: {b.get('total_recalls', 0)} • Policy Precision: {b.get('policy_precision_pct', 100.0)}%"
            )
            concepts = am.get_learned_concepts(limit=80)
            c_sig = tuple((c.get("feature_key"), c.get("log_odds"), c.get("hit_count")) for c in concepts)
            if self._should_render("aegismind_concepts", c_sig):
                def _pop_concepts():
                    self.table_am_concepts.setRowCount(len(concepts))
                    for r, c in enumerate(concepts):
                        self.table_am_concepts.setItem(r, 0, QTableWidgetItem(str(c.get("feature_key", ""))))
                        self.table_am_concepts.setItem(r, 1, QTableWidgetItem(str(c.get("polarity", ""))))
                        self.table_am_concepts.setItem(r, 2, QTableWidgetItem(f"{float(c.get('log_odds', 0.0)):+.2f}"))
                        self.table_am_concepts.setItem(r, 3, QTableWidgetItem(f"{float(c.get('threat_weight', 0.0)):.2f}"))
                        self.table_am_concepts.setItem(r, 4, QTableWidgetItem(f"{float(c.get('safe_weight', 0.0)):.2f}"))
                        self.table_am_concepts.setItem(r, 5, QTableWidgetItem(f"{c.get('hit_count', 0)} ({c.get('source', '')})"))
                self._with_preserved_scroll(self.table_am_concepts, _pop_concepts)

            episodes = am.get_episodic_memory(limit=60)
            ep_sig = tuple((ep.get("episode_id"), ep.get("label"), ep.get("recall_count")) for ep in episodes)
            if self._should_render("aegismind_episodes", ep_sig):
                def _pop_eps():
                    self.table_am_episodes.setRowCount(len(episodes))
                    for r, ep in enumerate(episodes):
                        pm = ", ".join(ep.get("phases") or [])
                        if ep.get("motifs"):
                            pm = f"{pm} | {','.join((ep.get('motifs') or [])[:3])}"
                        self.table_am_episodes.setItem(r, 0, QTableWidgetItem(f"{ep.get('label', '')} ({int(float(ep.get('confidence', 0)) * 100)}%)"))
                        self.table_am_episodes.setItem(r, 1, QTableWidgetItem(str(ep.get("root_name", ""))))
                        self.table_am_episodes.setItem(r, 2, QTableWidgetItem(pm))
                        self.table_am_episodes.setItem(r, 3, QTableWidgetItem(f"{ep.get('outcome', '')} / {ep.get('action_taken', '')}"))
                        self.table_am_episodes.setItem(r, 4, QTableWidgetItem(str(ep.get("recall_count", 0))))
                        self.table_am_episodes.setItem(r, 5, QTableWidgetItem(str(ep.get("summary", ""))))
                self._with_preserved_scroll(self.table_am_episodes, _pop_eps)

        elif sub_idx == 2 and hasattr(self, "table_am_baselines"):
            baselines = am.get_learned_baselines()
            b_sig = tuple((b.get("baseline_key"), b.get("trust_state"), b.get("sample_count")) for b in baselines)
            if self._should_render("aegismind_baselines", b_sig):
                def _pop_base():
                    self.table_am_baselines.setRowCount(len(baselines))
                    for r, b in enumerate(baselines):
                        self.table_am_baselines.setItem(r, 0, QTableWidgetItem(str(b.get("display_name", ""))))
                        self.table_am_baselines.setItem(r, 1, QTableWidgetItem(str(b.get("trust_state", ""))))
                        self.table_am_baselines.setItem(r, 2, QTableWidgetItem(f"{float(b.get('confidence', 0.0)):.2f}"))
                        self.table_am_baselines.setItem(r, 3, QTableWidgetItem(str(b.get("sample_count", 0))))
                        self.table_am_baselines.setItem(r, 4, QTableWidgetItem(", ".join(b.get("learned_signals") or [])))
                        self.table_am_baselines.setItem(r, 5, QTableWidgetItem(str(b.get("baseline_key", ""))))
                self._with_preserved_scroll(self.table_am_baselines, _pop_base)

            dnas = am.get_entity_dna_profiles(limit=80)
            d_sig = tuple((d.get("entity_key"), d.get("sample_count"), d.get("threat_hits")) for d in dnas)
            if self._should_render("aegismind_dna", d_sig):
                def _pop_dna():
                    self.table_am_dna.setRowCount(len(dnas))
                    for r, d in enumerate(dnas):
                        ports_s = ", ".join(str(p) for p in (d.get("top_ports") or [])) or "—"
                        self.table_am_dna.setItem(r, 0, QTableWidgetItem(str(d.get("display_name", ""))))
                        self.table_am_dna.setItem(r, 1, QTableWidgetItem(str(d.get("sample_count", 0))))
                        self.table_am_dna.setItem(r, 2, QTableWidgetItem(f"{d.get('clean_streak', 0)} clean / {d.get('threat_hits', 0)} threats"))
                        self.table_am_dna.setItem(r, 3, QTableWidgetItem(f"{d.get('spawn_mean', 0.0)} / H={d.get('ent_mean', 0.0)}"))
                        self.table_am_dna.setItem(r, 4, QTableWidgetItem(ports_s))
                        self.table_am_dna.setItem(r, 5, QTableWidgetItem(str(d.get("last_seen_str", ""))))
                self._with_preserved_scroll(self.table_am_dna, _pop_dna)

    def _dialog_miragenet_hub(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, "honeypot_mgr") or not hasattr(self.main_win.honeypot_mgr, "miragenet"):
            return
        mirage = self.main_win.honeypot_mgr.miragenet
        dialog = QDialog(self)
        dialog.setWindowTitle("MirageNet™ Active Counter-Intelligence Deception Hub")
        dialog.setMinimumSize(820, 520)
        lay = QVBoxLayout(dialog)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        ctrl_bar = QHBoxLayout()
        lbl_m_status = QLabel()
        lbl_m_status.setStyleSheet("font-weight: bold;")
        ctrl_bar.addWidget(lbl_m_status, stretch=1)

        btn_toggle_mirage = QPushButton()
        btn_clear_mirage = QPushButton("Clear Telemetry")
        btn_refresh_mirage = QPushButton("Refresh")
        ctrl_bar.addWidget(btn_toggle_mirage)
        ctrl_bar.addWidget(btn_clear_mirage)
        ctrl_bar.addWidget(btn_refresh_mirage)
        lay.addLayout(ctrl_bar)

        m_tabs = QTabWidget()

        # Subtab 1: TuringHoneypot Virtual Interactive Shell Sessions
        sub1 = QWidget()
        s1_lay = QVBoxLayout(sub1)
        lbl_s1 = QLabel()
        lbl_s1.setStyleSheet("font-weight: bold; color: #58a6ff;")
        s1_lay.addWidget(lbl_s1)

        tbl_s1 = QTableWidget(0, 5)
        tbl_s1.setHorizontalHeaderLabels(["Connected At", "Attacker IP:Port", "Credentials Used", "Commands Captured", "Duration"])
        tbl_s1.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        s1_lay.addWidget(tbl_s1)
        m_tabs.addTab(sub1, "🖥️ TuringHoneypot Terminal Sessions")

        # Subtab 2: CanaryPoison Intruder De-Anonymization & Token Generator
        sub2 = QWidget()
        s2_lay = QVBoxLayout(sub2)
        s2_top = QHBoxLayout()
        lbl_s2 = QLabel()
        s2_top.addWidget(lbl_s2, stretch=1)
        btn_gen_tokens = QPushButton("🧪 Generate Polymorphic CanaryPoison Tokens")
        btn_gen_tokens.setProperty("class", "suggested-action")
        s2_top.addWidget(btn_gen_tokens)
        s2_lay.addLayout(s2_top)

        tbl_s2 = QTableWidget(0, 5)
        tbl_s2.setHorizontalHeaderLabels(["Triggered At", "Token Name", "Attacker Public IP", "ISP / Cloud Provider", "Geolocation / UA"])
        tbl_s2.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        s2_lay.addWidget(tbl_s2)

        txt_canary_tokens = QTextEdit()
        txt_canary_tokens.setReadOnly(True)
        txt_canary_tokens.setMaximumHeight(130)
        txt_canary_tokens.setPlaceholderText("Click 'Generate Polymorphic CanaryPoison Tokens' to mint tracked .aws/credentials & .env lures...")
        s2_lay.addWidget(txt_canary_tokens)
        m_tabs.addTab(sub2, "🌍 CanaryPoison De-Anonymization Map")

        # Subtab 3: QuantumTarpit Scanner Defense
        sub3 = QWidget()
        s3_lay = QVBoxLayout(sub3)
        lbl_s3 = QLabel()
        lbl_s3.setStyleSheet("font-weight: bold; color: #d29922;")
        s3_lay.addWidget(lbl_s3)
        lbl_desc = QLabel(
            "Automated scanners (Nikto, SQLmap, Gobuster, Nmap) are trapped in an endless procedural directory hierarchy "
            "with 1-byte/sec rate clamps, completely exhausting their thread pools."
        )
        lbl_desc.setWordWrap(True)
        s3_lay.addWidget(lbl_desc)
        s3_lay.addStretch()
        m_tabs.addTab(sub3, "🌀 QuantumTarpit Scanner Defense")

        def refresh_mirage():
            st = mirage.get_stats()
            enabled = bool(st.get("is_enabled", True))
            lbl_m_status.setText(
                f"MirageNet™ Engine: {'🟢 ENABLED (Active)' if enabled else '⚪ PAUSED (Disabled)'} • "
                f"Shells: {st.get('total_shell_sessions', 0)} • "
                f"Commands: {st.get('total_commands_captured', 0)} • "
                f"Tarpit Probes: {st.get('tarpit_requests_trapped', 0)}"
            )
            btn_toggle_mirage.setText("Pause MirageNet™" if enabled else "Enable MirageNet™")

            sessions = mirage.get_shell_sessions()
            lbl_s1.setText(f"TuringHoneypot Virtual Shells: {len(sessions)} interactive sessions logged. Zero host execution.")
            tbl_s1.setRowCount(len(sessions))
            for r, s in enumerate(sessions):
                tbl_s1.setItem(r, 0, QTableWidgetItem(s.get("connected_time_str", "")))
                tbl_s1.setItem(r, 1, QTableWidgetItem(f"{s.get('remote_ip')}:{s.get('remote_port')}"))
                tbl_s1.setItem(r, 2, QTableWidgetItem(", ".join(s.get("captured_credentials", [])) or "None"))
                tbl_s1.setItem(r, 3, QTableWidgetItem(" | ".join(s.get("commands_executed", [])) or "Idle"))
                tbl_s1.setItem(r, 4, QTableWidgetItem(f"{s.get('duration_sec', 0)}s"))

            attackers = mirage.get_deanonymized_attackers()
            lbl_s2.setText(f"CanaryPoison De-Anonymized Intruders: {len(attackers)} exfiltrated token trips worldwide.")
            lbl_s2.setStyleSheet("font-weight: bold; color: #f85149;" if attackers else "font-weight: bold; color: #3fb950;")
            tbl_s2.setRowCount(len(attackers))
            for r, a in enumerate(attackers):
                tbl_s2.setItem(r, 0, QTableWidgetItem(a.get("timestamp_str", "")))
                tbl_s2.setItem(r, 1, QTableWidgetItem(str(a.get("token_name", ""))))
                tbl_s2.setItem(r, 2, QTableWidgetItem(str(a.get("attacker_ip", ""))))
                tbl_s2.setItem(r, 3, QTableWidgetItem(str(a.get("isp_organization", ""))))
                tbl_s2.setItem(r, 4, QTableWidgetItem(f"{a.get('geolocation')} [{a.get('user_agent')}]"))

            lbl_s3.setText(
                f"QuantumTarpit Labyrinth: {st.get('tarpit_requests_trapped', 0)} automated scanner probes trapped in infinite procedural maze."
            )

        def toggle_mirage():
            new_state = not mirage.is_enabled()
            action = "enable" if new_state else "pause"
            if not self.main_win.authorize_admin_change(f"{action} MirageNet™ Counter-Intelligence"):
                return
            mirage.set_enabled(new_state)
            self.main_win.fw_logger.log_event(
                "miragenet_toggled", "info",
                f"MirageNet™ Engine {'Enabled' if new_state else 'Paused'}"
            )
            refresh_mirage()

        def clear_mirage():
            if not self.main_win.authorize_admin_change("clear MirageNet™ telemetry"):
                return
            mirage.clear_telemetry()
            refresh_mirage()

        def generate_poison_tokens():
            tokens = mirage.generate_canary_poison_tokens()
            preview = []
            for k, val in tokens.items():
                preview.append(f"=== {k} ===\n{val.strip()}")
            txt_canary_tokens.setText("\n\n".join(preview))

        btn_toggle_mirage.clicked.connect(toggle_mirage)
        btn_clear_mirage.clicked.connect(clear_mirage)
        btn_refresh_mirage.clicked.connect(refresh_mirage)
        btn_gen_tokens.clicked.connect(generate_poison_tokens)
        refresh_mirage()

        lay.addWidget(m_tabs)
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dialog.accept)
        lay.addWidget(btn_close)
        dialog.exec()

    def _refresh_sockets(self, *_args, force_poll: bool = False):
        if not HAS_PYQT6:
            return

        if force_poll and hasattr(self.monitor, "refresh_now"):
            try:
                self.monitor.refresh_now()
            except Exception:
                pass

        conns = self.monitor.get_connections()
        recent_inbound = (
            self.monitor.get_recent_inbound(max_age_sec=90.0)
            if hasattr(self.monitor, "get_recent_inbound")
            else []
        )
        search_txt = self.search_input.text().strip().lower()
        selected_proto = self.proto_combo.currentText()
        selected_dir = self.dir_combo.currentText() if hasattr(self, "dir_combo") else "All Directions"
        hide_trapnet = getattr(self, 'chk_hide_trapnet', None) and self.chk_hide_trapnet.isChecked()
        cur_pid = os.getpid()
        active_trap_ports = set()
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if hp:
            with hp._lock:
                active_trap_ports = set(getattr(hp, '_active_trapped_ports', set()) or set())

        # Build unified display rows combining live sockets + recent/dropped inbound attempts
        unified_rows: List[Dict[str, Any]] = []
        active_in_keys = set()
        hidden_trap_count = 0

        for c in conns:
            is_trap_sock = bool(active_trap_ports and c.pid == cur_pid and c.state == "LISTEN" and c.local_port in active_trap_ports)
            if hide_trapnet and is_trap_sock:
                hidden_trap_count += 1
                continue
            c_dir = str(getattr(c, "direction", "") or "").upper()
            if not c_dir:
                if c.state == "LISTEN":
                    c_dir = "LISTEN"
                elif not c.remote_ip or c.remote_ip in ("0.0.0.0", "::", "*"):
                    c_dir = "LISTEN" if c.protocol == "UDP" else "UNBOUND"
                elif c.remote_ip in ("127.0.0.1", "::1", "::ffff:127.0.0.1"):
                    c_dir = "INTERNAL"
                elif c.state == "SYN_RECV":
                    c_dir = "INBOUND"
                else:
                    c_dir = "OUTBOUND"

            if c_dir == "INBOUND" and c.remote_ip:
                active_in_keys.add((c.remote_ip, c.protocol, int(c.local_port or 0)))

            unified_rows.append({
                "protocol": c.protocol,
                "direction": c_dir,
                "is_dropped": False,
                "pid": c.pid,
                "program": c.program,
                "local_ip": c.local_ip,
                "local_port": c.local_port,
                "remote_ip": c.remote_ip,
                "remote_port": c.remote_port,
                "state": c.state,
                "is_trap": is_trap_sock,
            })

        for iev in recent_inbound:
            sip = str(iev.get("source_ip", "") or "")
            proto = str(iev.get("protocol", "TCP") or "TCP").upper()
            lport = int(iev.get("local_port", 0) or 0)
            act = str(iev.get("action", "ALLOW") or "ALLOW").upper()
            if act != "DROP" and (sip, proto, lport) in active_in_keys:
                continue
            hits = int(iev.get("hit_count", 1) or 1)
            st_lbl = str(iev.get("state", "INBOUND") or "INBOUND")
            if hits > 1:
                st_lbl = f"{st_lbl} x{hits}"
            unified_rows.append({
                "protocol": proto,
                "direction": "INBOUND",
                "is_dropped": (act == "DROP"),
                "pid": int(iev.get("pid", 0) or 0),
                "program": str(iev.get("program", "System") or "System"),
                "local_ip": str(iev.get("local_ip", "") or "*"),
                "local_port": lport,
                "remote_ip": sip,
                "remote_port": int(iev.get("source_port", 0) or 0),
                "state": st_lbl,
                "is_trap": False,
            })

        # Order Inbound (Dropped & Active) at top when viewing All or Inbound so they're immediately visible
        unified_rows.sort(key=lambda r: (
            0 if r["is_dropped"] else (1 if r["direction"] == "INBOUND" else (2 if r["direction"] == "OUTBOUND" else 3)),
            str(r["program"]),
        ))

        filtered = []
        for r in unified_rows:
            if selected_proto != "All Protocols" and r["protocol"] != selected_proto:
                continue
            if selected_dir.startswith("↙ Inbound") and r["direction"] != "INBOUND":
                continue
            elif selected_dir.startswith("↗ Outbound") and r["direction"] != "OUTBOUND":
                continue
            elif selected_dir.startswith("👂 Listening") and r["direction"] != "LISTEN":
                continue
            elif selected_dir.startswith("🔁 Internal") and r["direction"] != "INTERNAL":
                continue
            elif selected_dir.startswith("🚫 FW Dropped") and not r["is_dropped"]:
                continue

            if search_txt:
                match = (
                    search_txt in r["program"].lower() or
                    search_txt in r["protocol"].lower() or
                    search_txt in r["direction"].lower() or
                    search_txt in r["local_ip"].lower() or
                    search_txt in str(r["local_port"]) or
                    search_txt in r["remote_ip"].lower() or
                    search_txt in str(r["remote_port"]) or
                    search_txt in str(r["pid"]) or
                    search_txt in r["state"].lower()
                )
                if not match:
                    continue
            filtered.append(r)

        can_check_ip = hasattr(self.app_core, "is_ip_blocked")
        ip_block_cache: Dict[str, bool] = {}
        rows_with_blk = []
        for r in filtered:
            rip = r["remote_ip"]
            if rip and rip not in ("0.0.0.0", "::", "127.0.0.1", "::1", "*", "::ffff:127.0.0.1"):
                if rip not in ip_block_cache:
                    ip_block_cache[rip] = bool(self.app_core.is_ip_blocked(rip)) if can_check_ip else False
                ip_blk = ip_block_cache[rip]
            else:
                ip_blk = False
            rows_with_blk.append((r, ip_blk))

        sig = (
            search_txt,
            selected_proto,
            selected_dir,
            bool(hide_trapnet),
            tuple(
                (r["protocol"], r["direction"], r["is_dropped"], r["pid"], r["program"], r["local_ip"], r["local_port"], r["remote_ip"], r["remote_port"], r["state"], r["is_trap"], ip_blk)
                for r, ip_blk in rows_with_blk
            ),
        )
        if self._should_render("sockets", sig):
            def _populate():
                self.table_sockets.setRowCount(len(rows_with_blk))
                c_drop = QColor("#f87171")
                c_in = QColor("#fb923c")
                c_out = QColor("#38bdf8")
                c_lst = QColor("#94a3b8")
                c_int = QColor("#34d399")
                for row, (r, ip_blocked) in enumerate(rows_with_blk):
                    self.table_sockets.setItem(row, 0, QTableWidgetItem(r["protocol"]))

                    if r["is_dropped"]:
                        dir_lbl = "🚫 DROP IN"
                        dir_col = c_drop
                    elif r["direction"] == "INBOUND":
                        dir_lbl = "↙ INBOUND"
                        dir_col = c_in
                    elif r["direction"] == "OUTBOUND":
                        dir_lbl = "↗ OUTBOUND"
                        dir_col = c_out
                    elif r["direction"] == "LISTEN":
                        dir_lbl = "👂 LISTEN"
                        dir_col = c_lst
                    else:
                        dir_lbl = "🔁 INTERNAL"
                        dir_col = c_int
                    dir_item = QTableWidgetItem(dir_lbl)
                    dir_item.setForeground(dir_col)
                    self.table_sockets.setItem(row, 1, dir_item)

                    prog_label = f"{r['program']} ({r['pid']}) [TrapNet Decoy]" if r["is_trap"] else (
                        f"{r['program']} ({r['pid']})" if r["pid"] else r["program"]
                    )
                    self.table_sockets.setItem(row, 2, QTableWidgetItem(prog_label))
                    self.table_sockets.setItem(row, 3, QTableWidgetItem(f"{r['local_ip']}:{r['local_port']}"))
                    self.table_sockets.setItem(row, 4, QTableWidgetItem(f"{r['remote_ip']}:{r['remote_port']}"))
                    self.table_sockets.setItem(row, 5, QTableWidgetItem(r["state"]))

                    act_cell = QWidget()
                    act_lay = QHBoxLayout(act_cell)
                    act_lay.setContentsMargins(2, 2, 2, 2)
                    act_lay.setSpacing(4)

                    rip_val = r["remote_ip"]
                    target_query = rip_val if (rip_val and rip_val not in ("0.0.0.0", "::", "127.0.0.1", "::1", "*", "::ffff:127.0.0.1")) else str(r["pid"] or r["program"])
                    if hasattr(self.main_win, "focus_on_cyber_map"):
                        btn_3d = QPushButton("3D")
                        btn_3d.setProperty("class", "table-action")
                        btn_3d.setToolTip(f"Locate {target_query} in the Gibson 3D Cyber Map")
                        btn_3d.clicked.connect(lambda _=False, q=target_query: self.main_win.focus_on_cyber_map(q))
                        act_lay.addWidget(btn_3d)

                    if rip_val and rip_val not in ("0.0.0.0", "::", "127.0.0.1", "::1", "*", "::ffff:127.0.0.1"):
                        if ip_blocked:
                            btn_block = QPushButton("Unblock IP")
                            btn_block.setProperty("class", "suggested-action table-action")
                            btn_block.clicked.connect(lambda _=False, ip=rip_val: self._quick_unblock(ip))
                        else:
                            btn_block = QPushButton("Block IP")
                            btn_block.setProperty("class", "destructive-action table-action")
                            btn_block.clicked.connect(lambda _=False, ip=rip_val: self._quick_block(ip))
                        act_lay.addWidget(btn_block)

                    pid_val = r["pid"]
                    if pid_val and pid_val > 4 and pid_val != cur_pid:
                        btn_kill = QPushButton("Kill PID")
                        btn_kill.setProperty("class", "destructive-action table-action")
                        btn_kill.clicked.connect(lambda _=False, p=pid_val: self._kill_pid(p))
                        act_lay.addWidget(btn_kill)

                    self.table_sockets.setCellWidget(row, 6, act_cell)

            self._with_preserved_scroll(self.table_sockets, _populate)

        bw = self.monitor.get_bandwidth()
        total_rx = sum(v.get('rx_bytes_sec', 0) for v in bw.values()) / 1024
        total_tx = sum(v.get('tx_bytes_sec', 0) for v in bw.values()) / 1024
        in_cnt = sum(1 for r in unified_rows if r["direction"] == "INBOUND")
        drop_cnt = sum(1 for r in unified_rows if r["is_dropped"])
        out_cnt = sum(1 for r in unified_rows if r["direction"] == "OUTBOUND")
        listen_cnt = sum(1 for r in unified_rows if r["direction"] == "LISTEN")
        trap_note = f" • {hidden_trap_count} TrapNet decoys hidden" if hidden_trap_count > 0 else ""
        set_text_if_changed(
            self.lbl_socket_stats,
            f"Sockets: {len(conns)} live (↙ {in_cnt} Inbound / {drop_cnt} FW Drop • ↗ {out_cnt} Outbound • 👂 {listen_cnt} Listen){trap_note} • Down: {total_rx:.1f} KB/s • Up: {total_tx:.1f} KB/s",
        )

    def _quick_toggle_ip_block(self, ip: str, block: bool):
        verb = "block" if block else "unblock"
        if not self.main_win.authorize_admin_change(f"{verb} remote IP {ip}"):
            return
        ok = self.app_core.block_ip(ip) if block else self.app_core.unblock_ip(ip)
        if ok:
            self.main_win.fw_logger.log_event(
                "ip_blocked" if block else "ip_unblocked",
                "warning" if block else "info",
                f"{verb.title()}ed remote IP: {ip}",
            )
            QMessageBox.information(self, f"IP {verb.title()}ed", f"Successfully {verb}ed remote IP {ip}")
            self._invalidate_render("sockets")
            self._refresh_sockets(force_poll=True)
        else:
            QMessageBox.warning(
                self, f"{verb.title()} Failed",
                f"Could not {verb} remote IP {ip}.\nVerify IP validity, protected-IP rules, and Administrator privileges."
            )

    def _quick_block(self, ip: str):
        self._quick_toggle_ip_block(ip, True)

    def _quick_unblock(self, ip: str):
        self._quick_toggle_ip_block(ip, False)

    def _apply_trap_preset(self):
        if not self.main_win.authorize_admin_change("deploy a TrapNet deception preset"):
            return
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return
        preset_key = self.combo_trap_preset.currentData()
        if not preset_key:
            return

        res = self.main_win.honeypot_mgr.apply_preset(preset_key)
        preset_title = res.get("preset", preset_key)
        armed = res.get("armed_ports", [])
        conflicts = res.get("conflicts", [])

        self._invalidate_render("trap_decoys", "sockets")
        self._refresh_trapnet()

        if not res.get("success", False) and not armed:
            msg = f"Could not deploy preset '{preset_title}'.\n\n"
            if conflicts:
                msg += f"All {len(conflicts)} port(s) conflicted or could not bind:\n"
                for p in conflicts:
                    msg += f"  • Port {p}\n"
            elif res.get("error"):
                msg += str(res.get("error"))
            QMessageBox.warning(self, "Deception Preset Conflict", msg)
            return

        msg = f"Applied Defensive Preset: {preset_title}\n\n"
        msg += f"✅ Successfully armed {len(armed)} decoy port(s):\n"
        for p in armed:
            lbl = self.main_win.honeypot_mgr.trap_ports.get(p, "Decoy")
            msg += f"  • Port {p} ({lbl})\n"

        if conflicts:
            msg += f"\n⚠️ Skipped {len(conflicts)} port(s) in conflict with legitimate host services:\n"
            for p in conflicts:
                msg += f"  • Port {p} (Occupied or bind failed)\n"

        self.main_win.fw_logger.log_event("trap_preset_applied", "info", f"Applied TrapNet preset: {preset_title}")
        QMessageBox.information(self, "Deception Preset Applied", msg)
        QTimer.singleShot(250, self._refresh_trapnet)

    def _disarm_trap_preset(self):
        if not self.main_win.authorize_admin_change("disarm a TrapNet deception preset"):
            return
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return
        preset_key = self.combo_trap_preset.currentData()
        if not preset_key:
            return
        res = self.main_win.honeypot_mgr.disarm_preset(preset_key)
        preset_title = res.get("preset", preset_key)
        disarmed_cnt = res.get("disarmed_count", 0)
        self._refresh_trapnet()
        self.main_win.fw_logger.log_event("trap_preset_disarmed", "info", f"Disarmed TrapNet preset: {preset_title} ({disarmed_cnt} ports)")
        QMessageBox.information(
            self, "Deception Preset Disarmed",
            f"Successfully disarmed preset: {preset_title}\n\n"
            f"Closed {disarmed_cnt} active decoy listener(s)."
        )

    def _dialog_decoy_catalog(self):
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return

        dialog = QDialog(self)
        dialog.setWindowTitle("📚 TrapNet Decoy Service Catalog & Suggestions")
        dialog.setMinimumWidth(840)
        dialog.setMinimumHeight(540)
        d_lay = QVBoxLayout(dialog)
        d_lay.setSpacing(10)

        lbl_head = QLabel("🎯 Decoy Service Catalog & Threat Lures")
        lbl_head.setStyleSheet("font-size: 14px; font-weight: bold;")
        d_lay.addWidget(lbl_head)

        lbl_desc = QLabel(
            "Select and arm simulated service decoys. Inbound reconnaissance probes targeting these decoy ports "
            "are intercepted, analyzed with interactive protocol emulators, and automatically banned."
        )
        lbl_desc.setProperty("class", "subtitle-text")
        lbl_desc.setWordWrap(True)
        d_lay.addWidget(lbl_desc)

        # Filters toolbar
        filter_bar = QHBoxLayout()
        lbl_f_cat = QLabel("Category:")
        lbl_f_cat.setStyleSheet("font-weight: bold;")
        filter_bar.addWidget(lbl_f_cat)

        combo_cat = QComboBox()
        combo_cat.addItem("All Operational Sectors", "all")
        combo_cat.addItem("Remote Administration (SSH, RDP, Telnet, VNC)", "remote_access")
        combo_cat.addItem("Enterprise Databases (MySQL, MSSQL, Redis, Mongo)", "databases")
        combo_cat.addItem("Web & Cloud Consoles (HTTP, Docker, Actuator)", "web_cloud")
        combo_cat.addItem("File Shares & Storage (SMB, FTP, NFS)", "file_sharing")
        combo_cat.addItem("IoT & Industrial SCADA (RTSP Camera, Modbus, MQTT)", "iot_industrial")
        combo_cat.addItem("Mail & Directory Services (SMTP, LDAP)", "mail_directory")
        filter_bar.addWidget(combo_cat)

        filter_bar.addSpacing(10)

        txt_search = QLineEdit()
        txt_search.setPlaceholderText("Filter decoy by name, port, or description...")
        filter_bar.addWidget(txt_search, stretch=1)
        d_lay.addLayout(filter_bar)

        # Table of catalog items
        table_cat = QTableWidget(0, 6)
        table_cat.setHorizontalHeaderLabels(["Decoy Service", "Default Port", "Sector", "Protocol Mode", "Risk Profile", "Action"])
        table_cat.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        table_cat.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        table_cat.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        table_cat.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        table_cat.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        table_cat.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        d_lay.addWidget(table_cat)

        def populate_catalog():
            selected_cat = combo_cat.currentData()
            query = txt_search.text().strip().lower()

            items = []
            for cat_key, cat_items in DECOY_CATALOG.items():
                if selected_cat != "all" and cat_key != selected_cat:
                    continue
                for item in cat_items:
                    if query:
                        match = (
                            query in item["name"].lower() or
                            query in str(item["default_port"]) or
                            query in item["category"].lower() or
                            query in item["description"].lower()
                        )
                        if not match:
                            continue
                    items.append(item)

            hp = self.main_win.honeypot_mgr
            with hp._lock:
                active_set = set(hp._active_trapped_ports)
            table_cat.setRowCount(len(items))
            for row, item in enumerate(items):
                p = item["default_port"]
                is_armed = p in active_set

                name_lbl = f"{item.get('icon', '🍯')} {item['name']}"
                table_cat.setItem(row, 0, QTableWidgetItem(name_lbl))
                table_cat.setItem(row, 1, QTableWidgetItem(f"Port {p}"))
                table_cat.setItem(row, 2, QTableWidgetItem(item["category"]))
                table_cat.setItem(row, 3, QTableWidgetItem(item["protocol"].upper()))

                risk_item = QTableWidgetItem(item["risk_level"])
                if item["risk_level"] == "Critical":
                    risk_item.setForeground(QColor("#EF4444"))
                elif item["risk_level"] == "High":
                    risk_item.setForeground(QColor("#F59E0B"))
                else:
                    risk_item.setForeground(QColor("#10B981"))
                table_cat.setItem(row, 4, risk_item)

                btn_arm = QPushButton("Armed (Active)" if is_armed else "Arm Decoy")
                if is_armed:
                    btn_arm.setEnabled(False)
                else:
                    btn_arm.setProperty("class", "suggested-action")
                    btn_arm.clicked.connect(lambda _, it=item: do_arm(it))
                table_cat.setCellWidget(row, 5, btn_arm)

        def do_arm(item):
            if not self.main_win.authorize_admin_change(f"arm decoy port {item['default_port']}"):
                return
            p = item["default_port"]
            lbl = f"{item['name']} ({item['category']})"
            proto = item["protocol"]
            hp = self.main_win.honeypot_mgr
            with hp._lock:
                already_armed = p in hp._active_trapped_ports
            if is_port_in_use(p) and not already_armed:
                QMessageBox.warning(
                    dialog, "Port In Use",
                    f"Cannot arm Port {p} because a real host Windows service is currently running on this port."
                )
                return
            if self.main_win.honeypot_mgr.add_trap_port(p, lbl, protocol=proto):
                self.main_win.fw_logger.log_event("trap_added", "info", f"Armed catalog decoy on port {p}: {lbl}")
                QMessageBox.information(
                    dialog, "Decoy Armed",
                    f"Successfully armed '{item['name']}' on Port {p} with {proto.upper()} emulation."
                )
                populate_catalog()
                self._refresh_trapnet()
                QTimer.singleShot(250, self._refresh_trapnet)
            else:
                QMessageBox.warning(dialog, "Arm Failed", f"Could not bind Port {p}.")

        combo_cat.currentIndexChanged.connect(populate_catalog)
        txt_search.textChanged.connect(populate_catalog)
        populate_catalog()

        bottom_bar = QHBoxLayout()
        bottom_bar.addStretch()
        btn_close = QPushButton("Done")
        btn_close.setProperty("class", "suggested-action")
        btn_close.clicked.connect(dialog.accept)
        bottom_bar.addWidget(btn_close)
        d_lay.addLayout(bottom_bar)

        dialog.exec()
        self._refresh_trapnet()

    def _dialog_honeytokens(self):
        if not self.main_win.authorize_admin_change("manage HoneyToken Canary decoys"):
            return
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return

        mgr = self.main_win.honeypot_mgr.honey_token_mgr
        dialog = QDialog(self)
        dialog.setWindowTitle("🪤 HoneyToken Canary Tripwires & Host Deception")
        dialog.setMinimumWidth(820)
        dialog.setMinimumHeight(480)
        d_lay = QVBoxLayout(dialog)
        d_lay.setSpacing(10)

        lbl_head = QLabel("🪤 HoneyToken Canary Deception Lures")
        lbl_head.setStyleSheet("font-size: 14px; font-weight: bold;")
        d_lay.addWidget(lbl_head)

        lbl_desc = QLabel(
            "HoneyTokens are realistic decoy files (fake corporate passwords spreadsheet, AWS keys, VPN access profiles, DB configs) "
            "placed in bait locations. Real-time file system tripwires monitor these lures. If malware, an infostealer, or ransomware "
            "touches, modifies, or encrypts any decoy, TrapNet immediately triggers a critical alarm and neutralizes the threat."
        )
        lbl_desc.setProperty("class", "subtitle-text")
        lbl_desc.setWordWrap(True)
        d_lay.addWidget(lbl_desc)

        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(["Canary Lure", "Bait Type", "Filename", "Tripwire Status", "Action"])
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        table.horizontalHeader().resizeSection(4, 165)
        table.verticalHeader().setDefaultSectionSize(36)
        d_lay.addWidget(table)

        def refresh_canary_table():
            tokens = {t["token_name"]: t for t in reversed(mgr.get_canaries())}
            templates = mgr.TEMPLATES
            table.setRowCount(len(templates))
            for row, t in enumerate(templates):
                name = t["name"]
                lure_type = t["lure_type"]
                fname = t["filename"]
                existing = tokens.get(name)

                table.setItem(row, 0, QTableWidgetItem(name))
                table.setItem(row, 1, QTableWidgetItem(lure_type))
                table.setItem(row, 2, QTableWidgetItem(fname))
                table.setRowHeight(row, 36)

                status_str = "Not Deployed"
                if existing:
                    status_str = "🟢 ARMED & GUARDING" if existing["status"] == "ACTIVE" else ("🔴 TRIPPED!" if existing["status"] == "TRIPPED" else "⚪ DISARMED")
                status_item = QTableWidgetItem(status_str)
                if "ARMED" in status_str:
                    status_item.setForeground(QColor("#10B981"))
                elif "TRIPPED" in status_str:
                    status_item.setForeground(QColor("#EF4444"))
                table.setItem(row, 3, status_item)

                act_w = QWidget()
                act_lay = QHBoxLayout(act_w)
                act_lay.setContentsMargins(4, 2, 4, 2)
                act_lay.setSpacing(6)

                if existing and existing.get("status") == "ACTIVE":
                    btn_t = QPushButton("Test")
                    btn_t.setProperty("class", "suggested-action table-action")
                    btn_t.setToolTip(f"Simulate intruder access on {name}")
                    btn_t.clicked.connect(lambda _, tok=existing: (self._simulate_canary_tripwire_test(tok), refresh_canary_table(), self._refresh_trapnet()))
                    act_lay.addWidget(btn_t)

                    btn_r = QPushButton("Remove")
                    btn_r.setProperty("class", "table-action")
                    btn_r.setToolTip(f"Remove and disarm {name}")
                    btn_r.clicked.connect(lambda _, tid=t["id"]: (mgr.remove_canary(tid), refresh_canary_table(), self._refresh_trapnet()))
                    act_lay.addWidget(btn_r)
                elif existing and existing.get("status") == "TRIPPED":
                    btn_rearm = QPushButton("Re-arm")
                    btn_rearm.setProperty("class", "suggested-action table-action")
                    btn_rearm.setToolTip(f"Re-deploy fresh file for {name}")
                    btn_rearm.clicked.connect(lambda _, tid=t["id"]: (mgr.deploy_canary(tid), refresh_canary_table(), self._refresh_trapnet()))
                    act_lay.addWidget(btn_rearm)

                    btn_r = QPushButton("Remove")
                    btn_r.setProperty("class", "table-action")
                    btn_r.setToolTip(f"Remove and clean up {name}")
                    btn_r.clicked.connect(lambda _, tid=t["id"]: (mgr.remove_canary(tid), refresh_canary_table(), self._refresh_trapnet()))
                    act_lay.addWidget(btn_r)
                else:
                    btn_dep = QPushButton("Deploy Lure")
                    btn_dep.setProperty("class", "suggested-action table-action")
                    btn_dep.setToolTip(f"Deploy bait file for {name}")
                    btn_dep.clicked.connect(lambda _, tid=t["id"]: (mgr.deploy_canary(tid), refresh_canary_table(), self._refresh_trapnet()))
                    act_lay.addWidget(btn_dep)

                table.setCellWidget(row, 4, act_w)

        refresh_canary_table()

        btn_row = QHBoxLayout()
        btn_deploy_all = QPushButton("⚡ Deploy All 5 Canary Lures")
        btn_deploy_all.setProperty("class", "suggested-action")
        btn_deploy_all.clicked.connect(lambda: (mgr.deploy_all_canaries(), refresh_canary_table(), self._refresh_trapnet()))
        btn_row.addWidget(btn_deploy_all)

        btn_disarm_all = QPushButton("Disarm & Clean Up Lures")
        btn_disarm_all.clicked.connect(lambda: (mgr.disarm_all_canaries(clear_db=True), refresh_canary_table(), self._refresh_trapnet()))
        btn_row.addWidget(btn_disarm_all)

        btn_row.addStretch()

        btn_test = QPushButton("🧪 Simulate Tripwire Trigger (Test)")
        btn_test.clicked.connect(lambda: (self._simulate_canary_tripwire_test(), refresh_canary_table(), self._refresh_trapnet()))
        btn_row.addWidget(btn_test)

        btn_close = QPushButton("Done")
        btn_close.clicked.connect(dialog.accept)
        btn_row.addWidget(btn_close)
        d_lay.addLayout(btn_row)

        dialog.exec()
        self._refresh_trapnet()

    def _dialog_add_trap(self):
        if not self.main_win.authorize_admin_change("add a custom TrapNet decoy port"):
            return
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return
        port_str, ok = QInputDialog.getText(self, "Add Deception Decoy Trap", "Enter Port Number for Decoy Listener (e.g. 21, 8088, 5900):")
        if ok and port_str.strip():
            try:
                p = int(port_str.strip())
                if p < 1 or p > 65535:
                    QMessageBox.warning(self, "Invalid Port", "Port number must be between 1 and 65535.")
                    return
                service_name, ok2 = QInputDialog.getText(self, "Decoy Service Label", "Enter service name (e.g. FTP-Decoy, Telnet, Custom):", text="Decoy-Service")
                if ok2:
                    proto, ok3 = QInputDialog.getItem(
                        self, "Emulation Protocol", "Select Emulation Engine for this Port:",
                        ["RAW (Standard Banner)", "HTTP (Interactive 401 Web Challenge)", "FTP (Interactive Credential Capture)", "TELNET (Terminal Login Prompt)", "REDIS (Key-Value Engine)", "MYSQL (Database Handshake)"],
                        0, False
                    )
                    if not ok3:
                        return
                    p_mode = proto.split()[0].lower()
                    if self.main_win.honeypot_mgr.add_trap_port(p, service_name.strip() or "Custom", protocol=p_mode):
                        self.main_win.fw_logger.log_event("trap_added", "info", f"Armed TrapNet decoy port: {p} ({service_name}) [Mode: {p_mode}]")
                        QMessageBox.information(self, "Decoy Armed", f"Successfully armed decoy listener on port {p} ({p_mode.upper()} mode).")
                        self._refresh_trapnet()
                        QTimer.singleShot(250, self._refresh_trapnet)
                    else:
                        QMessageBox.warning(self, "Arm Failed", f"Could not arm decoy on port {p}. Port may already be in use.")
            except ValueError:
                QMessageBox.warning(self, "Invalid Port", "Port number must be a valid integer between 1 and 65535.")

    def _ban_trap_intruder(self, src_ip: str, parent_widget=None):
        clean_ip = (src_ip or "").strip()
        if not clean_ip or clean_ip in ("LOCAL_PROCESS_TRIPWIRE", "0.0.0.0", "::", "127.0.0.1", "::1"):
            QMessageBox.warning(
                parent_widget or self, "Cannot Ban Source",
                f"Source '{clean_ip or 'Unknown'}' is not a routable remote attacker IP."
            )
            return
        if not self.main_win.authorize_admin_change(f"ban intruder IP {clean_ip}"):
            return
        if self.app_core.block_ip(clean_ip):
            self.main_win.fw_logger.log_event("trap_ip_banned", "warning", f"Manually banned TrapNet intruder IP: {clean_ip}")
            QMessageBox.information(parent_widget or self, "IP Banned", f"Remote IP {clean_ip} blocked in firewall.")
        else:
            QMessageBox.warning(
                parent_widget or self, "Ban Failed",
                f"Could not block remote IP {clean_ip}.\nVerify protected-IP rules and Administrator privileges."
            )

    def _inspect_trap_payload(self, row: Optional[int] = None):
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return
        if row is None or row < 0:
            row = self.table_traps.currentRow()
        if row < 0:
            QMessageBox.information(self, "Inspect Intrusion", "Please select an intrusion event from the table to inspect.")
            return

        item0 = self.table_traps.item(row, 0)
        evt_id = item0.data(Qt.ItemDataRole.UserRole) if item0 else None
        events = list(self._trap_events_cache or self.main_win.honeypot_mgr.get_recent_events(limit=60))
        e = None
        if evt_id is not None:
            e = next((ev for ev in events if ev.get("id") == evt_id), None)
        if e is None:
            if row >= len(events):
                return
            e = events[row]

        t_str = format_timestamp_local(e.get("timestamp", 0), default="")
        src_ip = e.get("source_ip", "")

        dialog = QDialog(self)
        dialog.setWindowTitle(f"🔍 Forensic Intrusion Telemetry: {src_ip}")
        dialog.setMinimumWidth(680)
        dialog.setMinimumHeight(520)
        d_lay = QVBoxLayout(dialog)
        d_lay.setSpacing(10)

        head = QLabel(f"🚨 Intrusion Attempt Forensics: {src_ip}:{e.get('source_port')}")
        head.setStyleSheet("font-size: 14px; font-weight: bold; color: #EF4444;")
        d_lay.addWidget(head)

        info_card = QFrame()
        info_card.setProperty("class", "stat-card")
        ic_lay = QVBoxLayout(info_card)
        ic_lay.setSpacing(6)

        def make_row(lbl, val, is_danger=False):
            r = QHBoxLayout()
            l = QLabel(f"{lbl}:")
            l.setStyleSheet("font-weight: bold; min-width: 150px;")
            v = QLabel(str(val))
            if is_danger:
                v.setStyleSheet("font-weight: bold; color: #EF4444;")
            r.addWidget(l)
            r.addWidget(v, stretch=1)
            return r

        ic_lay.addLayout(make_row("Timestamp", t_str))
        ic_lay.addLayout(make_row("Target Decoy Port", f"Port {e.get('trap_port')} ({e.get('trap_service')})"))
        ic_lay.addLayout(make_row("Threat Classification", e.get("attack_type", "Reconnaissance Scan"), is_danger=True))
        ic_lay.addLayout(make_row("Firewall Action", "AUTOMATICALLY BANNED (Blocked by Windows Firewall)" if e.get("auto_blocked") else "LOGGED (Alert Only)"))

        if e.get("captured_credentials"):
            ic_lay.addLayout(make_row("Captured Credentials", e.get("captured_credentials"), is_danger=True))
        if e.get("request_uri"):
            ic_lay.addLayout(make_row("HTTP Request URI", e.get("request_uri")))
        if e.get("user_agent"):
            ic_lay.addLayout(make_row("Attacker User-Agent", e.get("user_agent")))

        d_lay.addWidget(info_card)

        lbl_dump = QLabel("Interception Payload Inspection (Hex Dump & Printable ASCII):")
        lbl_dump.setStyleSheet("font-weight: bold;")
        d_lay.addWidget(lbl_dump)

        txt_dump = QTextEdit() if HAS_PYQT6 else QLineEdit()
        txt_dump.setReadOnly(True)
        dump_content = (
            f"--- RAW PAYLOAD HEX ---\n{e.get('raw_payload_hex', 'No payload')}\n\n"
            f"--- ASCII DECODED ---\n{e.get('payload_preview', 'No payload')}\n\n"
            f"--- RECON DETAILS ---\n{e.get('details', '')}"
        )
        txt_dump.setText(dump_content)
        d_lay.addWidget(txt_dump)

        b_box = QHBoxLayout()
        btn_ban = QPushButton("🚫 Block Attacker IP")
        btn_ban.setProperty("class", "destructive-action")
        is_bannable = bool(src_ip and src_ip not in ("LOCAL_PROCESS_TRIPWIRE", "0.0.0.0", "::", "127.0.0.1", "::1"))
        btn_ban.setEnabled(is_bannable)
        if not is_bannable:
            btn_ban.setToolTip("Local tripwire or non-routable source cannot be firewall-banned")
        btn_ban.clicked.connect(lambda: self._ban_trap_intruder(src_ip, dialog))
        b_box.addWidget(btn_ban)

        btn_copy = QPushButton("📋 Copy Telemetry")
        btn_copy.clicked.connect(lambda: (QApplication.clipboard().setText(dump_content), QMessageBox.information(dialog, "Copied", "Forensic telemetry copied to clipboard.")))
        b_box.addWidget(btn_copy)

        b_box.addStretch()

        btn_close = QPushButton("Close")
        btn_close.setProperty("class", "suggested-action")
        btn_close.clicked.connect(dialog.accept)
        b_box.addWidget(btn_close)
        d_lay.addLayout(b_box)

        dialog.exec()

    def _start_decoy_listener(self, port: int):
        if not self.main_win.authorize_admin_change(f"start TrapNet decoy port {port}"):
            return
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if not hp:
            return
        if hp.arm_trap_port(port):
            self.main_win.fw_logger.log_event("trap_started", "info", f"Started decoy listener on port {port}")
            self._invalidate_render("trap_decoys", "sockets")
            self._refresh_trapnet()
            QTimer.singleShot(250, self._refresh_trapnet)
        else:
            QMessageBox.warning(
                self, "Decoy Start Failed",
                f"Could not start decoy listener on Port {port}. Another service may already occupy that port."
            )

    def _stop_decoy_listener(self, port: int):
        if not self.main_win.authorize_admin_change(f"stop TrapNet decoy port {port}"):
            return
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if not hp:
            return
        if hp.stop_trap_port(port):
            self.main_win.fw_logger.log_event("trap_stopped", "info", f"Stopped decoy listener on port {port}")
            self._invalidate_render("trap_decoys", "sockets")
            self._refresh_trapnet()
        else:
            QMessageBox.warning(self, "Stop Failed", f"Decoy listener on Port {port} could not be stopped.")

    def _start_all_decoy_listeners(self):
        if not self.main_win.authorize_admin_change("start all configured TrapNet decoy listeners"):
            return
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if not hp:
            return
        with hp._lock:
            has_traps = bool(hp.trap_ports)
            trap_count = len(hp.trap_ports)
        if not has_traps:
            QMessageBox.information(
                self, "No Decoy Ports Configured",
                "No decoy listener ports are configured. Use 'Deploy Preset', 'Browse Full Decoy Catalog', or '+ Custom Port...' to add decoys."
            )
            return
        hp.start()
        self.main_win.fw_logger.log_event("trap_started_all", "info", f"Started all {trap_count} configured TrapNet decoy listeners")
        self._invalidate_render("trap_decoys", "sockets")
        self._refresh_trapnet()
        QTimer.singleShot(300, self._refresh_trapnet)
        QTimer.singleShot(750, self._refresh_trapnet)

    def _stop_all_decoy_listeners(self):
        if not self.main_win.authorize_admin_change("stop all active TrapNet decoy listeners"):
            return
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if hp:
            hp.stop()
            self.main_win.fw_logger.log_event("trap_stopped_all", "info", "Stopped all active TrapNet decoy listeners")
            self._invalidate_render("trap_decoys", "sockets")
            self._refresh_trapnet()

    def _disarm_decoy_listener(self, port: int):
        if not self.main_win.authorize_admin_change(f"disarm TrapNet decoy port {port}"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            if self.main_win.honeypot_mgr.remove_trap_port(port):
                self.main_win.fw_logger.log_event("trap_disarmed", "info", f"Disarmed decoy port {port}")
                self._invalidate_render("trap_decoys", "sockets")
                self._refresh_trapnet()
            else:
                QMessageBox.warning(self, "Remove Failed", f"Could not remove decoy listener on port {port}.")

    def _disarm_all_decoy_listeners(self):
        if not self.main_win.authorize_admin_change("disarm all TrapNet decoy listeners"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            confirm = QMessageBox.question(
                self, "Disarm All Decoys?", "Are you sure you want to disarm and remove all configured network decoy listeners?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No
            )
            if confirm == QMessageBox.StandardButton.Yes:
                hp = self.main_win.honeypot_mgr
                hp.stop()
                with hp._lock:
                    ports = list(hp.trap_ports.keys())
                for p in ports:
                    hp.remove_trap_port(p)
                self.main_win.fw_logger.log_event("trap_disarmed_all", "info", "Disarmed and removed all decoy listeners")
                self._invalidate_render("trap_decoys", "sockets")
                self._refresh_trapnet()

    def _deploy_all_canary_lures(self):
        if not self.main_win.authorize_admin_change("deploy all HoneyToken canary lures"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            mgr = self.main_win.honeypot_mgr.honey_token_mgr
            deployed = mgr.deploy_all_canaries()
            if hasattr(mgr, "start_watchdog"):
                mgr.start_watchdog()
            self._invalidate_render("trap_canaries")
            self._refresh_trapnet()
            if deployed:
                QMessageBox.information(
                    self, "HoneyTokens Deployed",
                    f"Successfully deployed {len(deployed)} HoneyToken canary lures with real-time file tripwires."
                )
            else:
                QMessageBox.warning(
                    self, "Deployment Failed",
                    "Could not deploy HoneyToken canary lures to disk. Verify write permissions to the HoneyTokens folder."
                )

    def _disarm_single_canary(self, token_id_or_name: str):
        if not self.main_win.authorize_admin_change(f"remove HoneyToken canary '{token_id_or_name}'"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            ok = self.main_win.honeypot_mgr.honey_token_mgr.remove_canary(token_id_or_name)
            self._invalidate_render("trap_canaries")
            self._refresh_trapnet()
            if not ok:
                QMessageBox.warning(self, "Canary Removal Failed", f"Could not remove HoneyToken canary '{token_id_or_name}'.")

    def _rearm_single_canary(self, token_name: str):
        if not self.main_win.authorize_admin_change(f"re-arm HoneyToken canary '{token_name}'"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            mgr = self.main_win.honeypot_mgr.honey_token_mgr
            template = next((t for t in mgr.TEMPLATES if t["name"] == token_name or t["id"] == token_name), None)
            tok = mgr.deploy_canary(template["id"]) if template else None
            self._invalidate_render("trap_canaries")
            self._refresh_trapnet()
            if not tok:
                QMessageBox.warning(self, "Re-arm Failed", f"Could not re-arm HoneyToken canary '{token_name}'.")

    def _disarm_all_canary_lures(self):
        if not self.main_win.authorize_admin_change("disarm and remove all HoneyToken canaries"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            removed = self.main_win.honeypot_mgr.honey_token_mgr.disarm_all_canaries(clear_db=True)
            self._invalidate_render("trap_canaries")
            self._refresh_trapnet()
            QMessageBox.information(self, "Canaries Removed", f"Successfully disarmed and removed {removed} canary files.")

    def _simulate_canary_tripwire_test(self, target_canary: Any = None):
        if not self.main_win.authorize_admin_change("simulate a HoneyToken tripwire test"):
            return
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return

        if not isinstance(target_canary, dict):
            target_canary = None

        mgr = self.main_win.honeypot_mgr.honey_token_mgr
        canaries = mgr.get_canaries()

        active = None
        if target_canary and target_canary.get("status") == "ACTIVE":
            active = target_canary
        elif canaries:
            active = next((c for c in canaries if c.get("status") == "ACTIVE"), None)

        if not active:
            mgr.deploy_all_canaries()
            canaries = mgr.get_canaries()
            active = next((c for c in canaries if c.get("status") == "ACTIVE"), None)

        if not active:
            QMessageBox.warning(self, "No Canaries", "Could not find active canaries to test.")
            return

        p = Path(active["file_path"])
        p.parent.mkdir(parents=True, exist_ok=True)
        write_ok = False
        write_err = ""
        try:
            with open(p, "ab") as f:
                f.write(b"\n# SIMULATED_INFOSTEALER_ACCESS_TEST\n")
            write_ok = True
        except Exception as e:
            write_err = str(e)
            logger.debug(f"Canary test touch notice: {e}")

        mgr.check_canaries()
        self._refresh_trapnet()

        updated_status = ""
        try:
            for c_item in mgr.get_canaries():
                if c_item.get("file_path") == active["file_path"]:
                    updated_status = str(c_item.get("status") or "").upper()
                    break
        except Exception:
            pass

        if write_ok and updated_status == "TRIPPED":
            QMessageBox.information(
                self,
                "🧪 Tripwire Test Successful!",
                f"TrapNet HoneyToken Tripwire triggered successfully!\n\n"
                f"Breached Canary: {active['token_name']}\n"
                f"Location: {active['file_path']}\n"
                f"Status: TRIPPED (Intruder Alert Logged)\n\n"
                f"TrapNet caught the unauthorized file access immediately before real user files were touched!"
            )
        else:
            detail = f"Write error: {write_err}" if not write_ok else f"Canary status remained '{updated_status or 'UNKNOWN'}'."
            QMessageBox.warning(
                self,
                "Tripwire Test Incomplete",
                f"HoneyToken tripwire did not transition to TRIPPED.\n\n{detail}"
            )

    def _dialog_export_trapnet_forensics(self):
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return

        fmt, ok = QInputDialog.getItem(
            self, "Export Threat Forensics", "Select Export Format:",
            ["JSON Forensics Archive (*.json)", "CSV Intrusion Log (*.csv)"],
            0, False
        )
        if not ok:
            return

        is_csv = "csv" in fmt.lower()
        ext = "csv" if is_csv else "json"
        flt = "CSV Files (*.csv)" if is_csv else "JSON Files (*.json)"

        save_path, _ = QFileDialog.getSaveFileName(
            self, "Save Forensic Report",
            f"CrazyAlchemy_TrapNet_Forensics_{int(time.time())}.{ext}",
            flt
        )
        if save_path:
            try:
                content = self.main_win.honeypot_mgr.export_forensics_report(export_format=ext)
                Path(save_path).write_text(content, encoding="utf-8")
                self.main_win.fw_logger.log_event("forensics_exported", "info", f"Exported forensics: {save_path}")
                QMessageBox.information(self, "Report Saved", f"Forensic telemetry saved successfully to:\n{save_path}")
            except Exception as exc:
                QMessageBox.warning(self, "Export Failed", f"Could not write forensic report:\n{exc}")

    def _clear_trapnet_events(self):
        if not self.main_win.authorize_admin_change("clear TrapNet intrusion log"):
            return
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return
        confirm = QMessageBox.question(
            self, "Clear Intrusion Log?", "Are you sure you want to clear the entire intrusion telemetry log?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No
        )
        if confirm == QMessageBox.StandardButton.Yes:
            self.main_win.honeypot_mgr.clear_events()
            self._invalidate_render("trap_events", "trap_decoys")
            self._refresh_trapnet()

    def _refresh_trapnet(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return

        mgr = self.main_win.honeypot_mgr
        stats = mgr.get_trap_stats()

        # Update Banner Stats
        active_cnt = len(stats.get("active_trap_ports", []))
        banned_cnt = stats.get("auto_blocked_count", 0)
        traps_24h = stats.get("traps_24h", 0)
        canaries_cnt = stats.get("canaries_deployed", 0)
        tripped_cnt = stats.get("canaries_tripped", 0)

        canary_status_str = f"{canaries_cnt} Active"
        if tripped_cnt > 0:
            canary_status_str += f" (⚠️ {tripped_cnt} TRIPPED!)"

        set_text_if_changed(
            self.lbl_trap_stats,
            f"Active Decoys: {active_cnt} • Intruders Banned: {banned_cnt} • 24h Probes: {traps_24h} • HoneyTokens: {canary_status_str}",
        )

        # 1. Update Intercepted Intruders Table
        events = mgr.get_recent_events(limit=60)
        self._trap_events_cache = list(events)
        ev_sig = tuple(
            (e.get("id"), e.get("timestamp"), e.get("source_ip"), e.get("trap_port"), e.get("auto_blocked"))
            for e in events
        )
        if self._should_render("trap_events", ev_sig):
            def _pop_traps():
                self.table_traps.setRowCount(len(events))
                for row, e in enumerate(events):
                    t_str = format_timestamp_local(e.get("timestamp", 0), default="")
                    src = f"{e.get('source_ip', '')}:{e.get('source_port', '')}"
                    decoy = f"Port {e.get('trap_port', '')} ({e.get('trap_service', '')})"
                    attack = e.get("attack_type", "Reconnaissance Scan")
                    creds = e.get("captured_credentials") or e.get("payload_preview", "")[:36]
                    status = "BANNED" if e.get("auto_blocked") else "LOGGED"

                    t_item = QTableWidgetItem(t_str)
                    t_item.setData(Qt.ItemDataRole.UserRole, e.get("id"))
                    self.table_traps.setItem(row, 0, t_item)
                    self.table_traps.setItem(row, 1, QTableWidgetItem(src))
                    self.table_traps.setItem(row, 2, QTableWidgetItem(decoy))

                    attack_item = QTableWidgetItem(attack)
                    if "Worm" in attack or "Breach" in attack or "Exploit" in attack:
                        attack_item.setForeground(QColor("#EF4444"))
                    self.table_traps.setItem(row, 3, attack_item)

                    self.table_traps.setItem(row, 4, QTableWidgetItem(creds))

                    st_item = QTableWidgetItem(status)
                    if status == "BANNED":
                        st_item.setForeground(QColor("#EF4444"))
                    else:
                        st_item.setForeground(QColor("#F59E0B"))
                    self.table_traps.setItem(row, 5, st_item)

            self._with_preserved_scroll(self.table_traps, _pop_traps)

        # 2. Update Active Decoys Table
        traps_detail = mgr.get_active_traps_detail()
        decoy_sig = tuple(
            (t["port"], t["label"], t["protocol"], t["is_active"], t["hits_count"])
            for t in traps_detail
        )
        if self._should_render("trap_decoys", decoy_sig):
            def _pop_decoys():
                self.table_decoy_listeners.setRowCount(len(traps_detail))
                for row, t in enumerate(traps_detail):
                    p = t["port"]
                    self.table_decoy_listeners.setItem(row, 0, QTableWidgetItem(f"{t.get('icon', '🍯')} Port {p}"))
                    self.table_decoy_listeners.setItem(row, 1, QTableWidgetItem(t["label"]))
                    self.table_decoy_listeners.setItem(row, 2, QTableWidgetItem(t["category"]))
                    self.table_decoy_listeners.setItem(row, 3, QTableWidgetItem(t["protocol"]))

                    st_str = "🟢 Listening (Armed)" if t["is_active"] else "⚪ Offline"
                    st_item = QTableWidgetItem(st_str)
                    if t["is_active"]:
                        st_item.setForeground(QColor("#10B981"))
                    self.table_decoy_listeners.setItem(row, 4, st_item)

                    self.table_decoy_listeners.setItem(row, 5, QTableWidgetItem(f"{t['hits_count']} Interceptions"))
                    self.table_decoy_listeners.setRowHeight(row, 36)

                    act_w = QWidget()
                    act_lay = QHBoxLayout(act_w)
                    act_lay.setContentsMargins(4, 2, 4, 2)
                    act_lay.setSpacing(6)

                    if t["is_active"]:
                        btn_toggle = QPushButton("Stop")
                        btn_toggle.setProperty("class", "table-action")
                        btn_toggle.setToolTip(f"Stop listening on port {p} while keeping decoy configured")
                        btn_toggle.clicked.connect(lambda _, port=p: self._stop_decoy_listener(port))
                    else:
                        btn_toggle = QPushButton("Start")
                        btn_toggle.setProperty("class", "suggested-action table-action")
                        btn_toggle.setToolTip(f"Start listening on decoy port {p}")
                        btn_toggle.clicked.connect(lambda _, port=p: self._start_decoy_listener(port))
                    act_lay.addWidget(btn_toggle)

                    btn_disarm = QPushButton("Remove")
                    btn_disarm.setProperty("class", "table-action")
                    btn_disarm.setToolTip(f"Disarm and remove decoy port {p}")
                    btn_disarm.clicked.connect(lambda _, port=p: self._disarm_decoy_listener(port))
                    act_lay.addWidget(btn_disarm)

                    self.table_decoy_listeners.setCellWidget(row, 6, act_w)

            self._with_preserved_scroll(self.table_decoy_listeners, _pop_decoys)

        # 3. Update HoneyTokens Canaries Table
        canaries = mgr.honey_token_mgr.get_canaries() if hasattr(mgr, 'honey_token_mgr') else []
        canary_sig = tuple(
            (c.get("token_id"), c.get("token_name"), c.get("status"), c.get("deployed_at"), c.get("tripped_at"))
            for c in canaries
        )
        if self._should_render("trap_canaries", canary_sig):
            def _pop_canaries():
                self.table_honeytokens.setRowCount(len(canaries))
                for row, c in enumerate(canaries):
                    self.table_honeytokens.setItem(row, 0, QTableWidgetItem(c["token_name"]))
                    self.table_honeytokens.setItem(row, 1, QTableWidgetItem(c["lure_type"]))
                    self.table_honeytokens.setItem(row, 2, QTableWidgetItem(c["file_path"]))
                    dep_str = format_timestamp_local(c.get("deployed_at", 0), default="")
                    self.table_honeytokens.setItem(row, 3, QTableWidgetItem(dep_str))
                    self.table_honeytokens.setRowHeight(row, 36)

                    st = c.get("status", "ACTIVE")
                    st_str = "🟢 ARMED & GUARDING" if st == "ACTIVE" else ("🔴 TRIPPED!" if st == "TRIPPED" else "⚪ DISARMED")
                    st_item = QTableWidgetItem(st_str)
                    if "ARMED" in st_str:
                        st_item.setForeground(QColor("#10B981"))
                    elif "TRIPPED" in st_str:
                        st_item.setForeground(QColor("#EF4444"))
                    self.table_honeytokens.setItem(row, 4, st_item)

                    act_w = QWidget()
                    act_lay = QHBoxLayout(act_w)
                    act_lay.setContentsMargins(4, 2, 4, 2)
                    act_lay.setSpacing(6)

                    if st == "ACTIVE":
                        btn_test = QPushButton("Test Wire")
                        btn_test.setProperty("class", "suggested-action table-action")
                        btn_test.setToolTip(f"Simulate intruder access on {c['token_name']}")
                        btn_test.clicked.connect(lambda _, tok=c: self._simulate_canary_tripwire_test(tok))
                        act_lay.addWidget(btn_test)
                    elif st == "TRIPPED":
                        btn_rearm = QPushButton("Re-arm")
                        btn_rearm.setProperty("class", "suggested-action table-action")
                        btn_rearm.setToolTip(f"Restore canary file and re-arm tripwire")
                        btn_rearm.clicked.connect(lambda _, name=c["token_name"]: self._rearm_single_canary(name))
                        act_lay.addWidget(btn_rearm)

                    btn_remove = QPushButton("Remove")
                    btn_remove.setProperty("class", "table-action")
                    btn_remove.setToolTip(f"Disarm tripwire and permanently delete canary lure file")
                    btn_remove.clicked.connect(lambda _, tok_id=c["token_id"]: self._disarm_single_canary(tok_id))
                    act_lay.addWidget(btn_remove)

                    self.table_honeytokens.setCellWidget(row, 5, act_w)

            self._with_preserved_scroll(self.table_honeytokens, _pop_canaries)

    def _clear_chainguard_history(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'chainguard_engine') or not self.main_win.chainguard_engine:
            return
        if not self.main_win.authorize_admin_change("clear ChainGuard historical lineage logs"):
            return
        if self.main_win.chainguard_engine.clear_events():
            self._invalidate_render("chainguard_active", "chainguard_history")
            self._refresh_chainguard()
        else:
            QMessageBox.warning(self, "Clear Failed", "Could not clear ChainGuard historical lineage events.")

    def _refresh_chainguard(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'chainguard_engine') or not self.main_win.chainguard_engine:
            return

        cg = self.main_win.chainguard_engine
        stats = cg.get_stats()
        if hasattr(self, "lbl_cg_stats"):
            status_word = "Active" if stats.get("is_running", True) else "Stopped"
            set_text_if_changed(
                self.lbl_cg_stats,
                f"Status: {status_word} • Scans: {stats.get('total_scans', 0):,} • "
                f"Active Suspicious: {stats.get('active_suspicious_count', 0)} • "
                f"Historical Events: {stats.get('total_historical_events', 0)} • "
                f"Whitelisted: {stats.get('whitelisted_count', 0)}",
            )

        raw_chains = cg.get_suspicious_chains()
        try:
            import psutil as _ps
            chains = [
                c for c in raw_chains
                if not (getattr(c, "pid", 0) and c.pid > 4 and not _ps.pid_exists(c.pid))
            ]
        except Exception:
            chains = raw_chains
        cg_sig = tuple(
            (c.pid, c.chain_hash, tuple(c.remote_endpoints), tuple(c.suspicion_reasons))
            for c in chains
        )
        if self._should_render("chainguard_active", cg_sig):
            def _pop_cg():
                self.table_cg.setRowCount(len(chains))
                for row, c in enumerate(chains):
                    pid_proc = f"{c.process_name} (PID {c.pid})"
                    lineage = " -> ".join(c.full_chain)
                    reason = " | ".join(c.suspicion_reasons)
                    endpoints = ", ".join(c.remote_endpoints)

                    self.table_cg.setItem(row, 0, QTableWidgetItem(pid_proc))
                    self.table_cg.setItem(row, 1, QTableWidgetItem(lineage))
                    self.table_cg.setItem(row, 2, QTableWidgetItem(reason))
                    self.table_cg.setItem(row, 3, QTableWidgetItem(endpoints))
                    self.table_cg.setRowHeight(row, 36)

                    act_w = QWidget()
                    act_lay = QHBoxLayout(act_w)
                    act_lay.setContentsMargins(2, 2, 2, 2)
                    act_lay.setSpacing(4)

                    btn_kill = QPushButton("Kill Process")
                    btn_kill.setProperty("class", "destructive-action table-action")
                    btn_kill.clicked.connect(lambda _, p=c.pid: self._kill_pid(p))

                    btn_wl = QPushButton("Whitelist")
                    btn_wl.setProperty("class", "table-action")
                    btn_wl.clicked.connect(lambda _, h=c.chain_hash, n=c.process_name: self._whitelist_chain(h, n))

                    act_lay.addWidget(btn_kill)
                    act_lay.addWidget(btn_wl)
                    self.table_cg.setCellWidget(row, 4, act_w)

            self._with_preserved_scroll(self.table_cg, _pop_cg)

        if hasattr(self, "table_cg_history"):
            hist = cg.get_recent_events(limit=50)
            hist_sig = tuple((e.get("id"), e.get("timestamp"), e.get("chain_hash")) for e in hist)
            if self._should_render("chainguard_history", hist_sig):
                def _pop_hist():
                    self.table_cg_history.setRowCount(len(hist))
                    for row, e in enumerate(hist):
                        t_str = format_timestamp_local(e.get("timestamp", 0), default="")
                        pname = e.get("process_name", "")
                        chash = e.get("chain_hash", "")
                        self.table_cg_history.setItem(row, 0, QTableWidgetItem(t_str))
                        self.table_cg_history.setItem(row, 1, QTableWidgetItem(f"{pname} (PID {e.get('pid', 0)})"))
                        self.table_cg_history.setItem(row, 2, QTableWidgetItem(str(e.get("full_chain", ""))))
                        self.table_cg_history.setItem(row, 3, QTableWidgetItem(str(e.get("reasons", ""))))
                        self.table_cg_history.setRowHeight(row, 36)

                        btn_wl_h = QPushButton("Whitelisted" if cg.is_whitelisted(chash) else "Whitelist")
                        btn_wl_h.setProperty("class", "table-action")
                        btn_wl_h.setEnabled(not cg.is_whitelisted(chash))
                        btn_wl_h.clicked.connect(lambda _, h=chash, n=pname: self._whitelist_chain(h, n))
                        self.table_cg_history.setCellWidget(row, 4, btn_wl_h)

                self._with_preserved_scroll(self.table_cg_history, _pop_hist)

    def _whitelist_chain(self, chain_hash: str, process_name: str):
        if not self.main_win.authorize_admin_change(f"whitelist process chain '{process_name}'"):
            return
        if hasattr(self.main_win, 'chainguard_engine') and self.main_win.chainguard_engine:
            if self.main_win.chainguard_engine.whitelist_chain(chain_hash, f"User-authorized: {process_name}"):
                self.main_win.fw_logger.log_event("chain_whitelisted", "info", f"Whitelisted lineage: {process_name} ({chain_hash[:8]})")
                QMessageBox.information(self, "Lineage Whitelisted", f"Process chain for '{process_name}' has been permanently whitelisted.")
                self._invalidate_render("chainguard_active", "chainguard_history")
                self._refresh_chainguard()
            else:
                QMessageBox.warning(self, "Whitelist Failed", f"Could not whitelist lineage for '{process_name}'.")

    def _kill_pid(self, pid: int):
        if not self.main_win.authorize_admin_change(f"terminate process PID {pid}"):
            return
        ok, msg = terminate_process_pid(pid)
        if ok:
            if hasattr(self.monitor, "refresh_now"):
                try:
                    self.monitor.refresh_now()
                except Exception:
                    pass
            self.main_win.fw_logger.log_event("process_killed", "warning", f"Terminated process PID {pid} via Crazy Alchemy Monitor: {msg}")
            QMessageBox.information(self, "Process Terminated", msg or f"Successfully terminated PID {pid}.")
            self._invalidate_render("sockets", "chainguard_active")
            self._refresh_sockets(force_poll=True)
            self._refresh_chainguard()
        else:
            QMessageBox.warning(self, "Action Failed", msg or f"Could not terminate PID {pid}.")

    def _reset_appprint_baseline(self, app_name: str):
        if not self.main_win.authorize_admin_change(f"reset AppPrint baseline for '{app_name}'"):
            return
        if hasattr(self.main_win, 'appprint_engine') and self.main_win.appprint_engine:
            if self.main_win.appprint_engine.reset_fingerprint(app_name):
                self.main_win.fw_logger.log_event("appprint_reset", "info", f"Reset behavioral baseline for: {app_name}")
                QMessageBox.information(self, "Baseline Reset", f"Network DNA baseline for '{app_name}' has been cleared.")
                self._invalidate_render("appprint_dna", "appprint_anomalies")
                self._refresh_appprint()
            else:
                QMessageBox.warning(self, "Reset Failed", f"Could not reset DNA baseline for '{app_name}'.")

    def _clear_anomalies(self):
        if not self.main_win.authorize_admin_change("clear AppPrint anomaly alerts"):
            return
        if hasattr(self.main_win, 'appprint_engine') and self.main_win.appprint_engine:
            if self.main_win.appprint_engine.clear_anomalies():
                self.main_win.fw_logger.log_event("appprint_cleared", "info", "Cleared all AppPrint network anomalies")
                QMessageBox.information(self, "Anomalies Cleared", "All AppPrint deviation alerts have been cleared.")
                self._invalidate_render("appprint_dna", "appprint_anomalies")
                self._refresh_appprint()
            else:
                QMessageBox.warning(self, "Clear Failed", "Could not clear AppPrint anomaly alerts.")

    def _refresh_appprint(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'appprint_engine') or not self.main_win.appprint_engine:
            return

        ap = self.main_win.appprint_engine
        stats = ap.get_stats()
        if hasattr(self, "lbl_ap_stats"):
            set_text_if_changed(
                self.lbl_ap_stats,
                f"Apps Profiled: {stats.get('total_apps_profiled', 0)} • "
                f"Learned: {stats.get('trained_apps_count', 0)} • "
                f"Training: {stats.get('training_in_progress', 0)} • "
                f"Anomalies: {stats.get('total_anomalies_detected', 0)} "
                f"(24h Critical: {stats.get('critical_anomalies_24h', 0)})",
            )

        fps = ap.get_fingerprints()
        dna_sig = tuple(
            (
                fp.get("app_name"),
                round(float(fp.get("confidence_score", 0)), 3),
                tuple(fp.get("typical_remote_ports", [])[:6]),
                tuple(fp.get("typical_subnets", [])[:4]),
                fp.get("avg_conns"),
            )
            for fp in fps
        )
        if self._should_render("appprint_dna", dna_sig):
            def _pop_dna():
                self.table_ap.setRowCount(len(fps))
                for row, fp in enumerate(fps):
                    app = fp.get("app_name", "")
                    conf = f"{int(fp.get('confidence_score', 0) * 100)}%"
                    ports = ", ".join(str(p) for p in fp.get("typical_remote_ports", [])[:6])
                    subnets = ", ".join(fp.get("typical_subnets", [])[:4])
                    avg_c = str(fp.get("avg_conns", 1))
                    status = "Learned (Active)" if fp.get("confidence_score", 0) >= 0.5 else "Training"

                    self.table_ap.setItem(row, 0, QTableWidgetItem(app))
                    self.table_ap.setItem(row, 1, QTableWidgetItem(conf))
                    self.table_ap.setItem(row, 2, QTableWidgetItem(ports))
                    self.table_ap.setItem(row, 3, QTableWidgetItem(subnets))
                    self.table_ap.setItem(row, 4, QTableWidgetItem(avg_c))
                    self.table_ap.setItem(row, 5, QTableWidgetItem(status))
                    self.table_ap.setRowHeight(row, 36)

                    btn_reset = QPushButton("Reset DNA")
                    btn_reset.setProperty("class", "table-action")
                    btn_reset.clicked.connect(lambda _, a=app: self._reset_appprint_baseline(a))
                    self.table_ap.setCellWidget(row, 6, btn_reset)

            self._with_preserved_scroll(self.table_ap, _pop_dna)

        if hasattr(self, "table_ap_anomalies"):
            anoms = ap.get_anomalies(limit=50)
            anom_sig = tuple(
                (a.get("id"), a.get("detected_at"), a.get("app_name"), a.get("anomaly_type"), a.get("severity"))
                for a in anoms
            )
            if self._should_render("appprint_anomalies", anom_sig):
                def _pop_anoms():
                    self.table_ap_anomalies.setRowCount(len(anoms))
                    for row, a in enumerate(anoms):
                        det_ts = a.get("detected_at", 0) or 0
                        t_str = format_timestamp_local(det_ts, default="") if det_ts else ""
                        app_name = a.get("app_name", "")
                        sev = str(a.get("severity", "warning"))
                        self.table_ap_anomalies.setItem(row, 0, QTableWidgetItem(t_str))
                        self.table_ap_anomalies.setItem(row, 1, QTableWidgetItem(app_name))
                        self.table_ap_anomalies.setItem(row, 2, QTableWidgetItem(str(a.get("anomaly_type", ""))))

                        sev_item = QTableWidgetItem(sev.upper())
                        if sev.lower() == "critical":
                            sev_item.setForeground(QColor("#EF4444"))
                        else:
                            sev_item.setForeground(QColor("#F59E0B"))
                        self.table_ap_anomalies.setItem(row, 3, sev_item)
                        self.table_ap_anomalies.setItem(row, 4, QTableWidgetItem(str(a.get("details", ""))))
                        self.table_ap_anomalies.setRowHeight(row, 36)

                        btn_relearn = QPushButton("Reset DNA")
                        btn_relearn.setProperty("class", "table-action")
                        btn_relearn.clicked.connect(lambda _, app=app_name: self._reset_appprint_baseline(app))
                        self.table_ap_anomalies.setCellWidget(row, 5, btn_relearn)

                self._with_preserved_scroll(self.table_ap_anomalies, _pop_anoms)

    def _add_darkweb_email(self):
        if not self.main_win.authorize_admin_change("add a monitored DarkWeb email"):
            return
        if not hasattr(self.main_win, 'darkweb_monitor') or not self.main_win.darkweb_monitor:
            return
        raw_email = self.dw_email_input.text().strip()
        if not raw_email:
            QMessageBox.warning(self, "Input Required", "Please enter an email address to monitor.")
            return

        success, msg = self.main_win.darkweb_monitor.add_email(raw_email)
        if success:
            self.dw_email_input.clear()
            self._refresh_darkweb()
            QMessageBox.information(self, "Email Monitored", msg)
            reply = QMessageBox.question(
                self,
                "Check Live Threat Intelligence?",
                f"Would you like to query live DarkWeb feeds immediately for '{raw_email}'?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.Yes
            )
            if reply == QMessageBox.StandardButton.Yes:
                self._check_single_email_live(raw_email)
        else:
            QMessageBox.warning(self, "Cannot Add Email", msg)

    def _remove_darkweb_email(self, email: str):
        if not self.main_win.authorize_admin_change(f"remove monitored DarkWeb email '{email}'"):
            return
        if not hasattr(self.main_win, 'darkweb_monitor') or not self.main_win.darkweb_monitor:
            return
        reply = QMessageBox.question(
            self,
            "Remove Monitored Account",
            f"Are you sure you want to stop DarkWeb monitoring for:\n\n{email}\n\nAll historical breach records for this email will also be deleted.",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
            QMessageBox.StandardButton.Cancel
        )
        if reply == QMessageBox.StandardButton.Yes:
            success, msg = self.main_win.darkweb_monitor.remove_email(email)
            if self._dw_filter_email and self._dw_filter_email.lower() == email.lower():
                self._dw_filter_email = None
            self._invalidate_render("darkweb_emails", "darkweb_breaches")
            self._refresh_darkweb()
            if success:
                QMessageBox.information(self, "Account Removed", msg)
            else:
                QMessageBox.warning(self, "Removal Error", msg)

    def _check_single_email_live(self, email: str):
        if not hasattr(self.main_win, 'darkweb_monitor') or not self.main_win.darkweb_monitor:
            return
        if self._dw_single_checking or self.main_win.darkweb_monitor.is_syncing():
            QMessageBox.information(self, "Sync In Progress", "A DarkWeb feed lookup is already running. Please wait a moment.")
            return
        self._dw_single_checking = True
        if hasattr(self, "btn_dw_sync"):
            self.btn_dw_sync.setEnabled(False)
        self.lbl_dw_stats.setText(f"Querying live feeds for {email}...")

        def run_single():
            try:
                breaches = self.main_win.darkweb_monitor.check_email_live(email)
                if HAS_PYQT6 and self.dw_single_finished:
                    self.dw_single_finished.emit(email, breaches)
            except Exception as e:
                if HAS_PYQT6 and self.dw_single_error:
                    self.dw_single_error.emit(email, str(e))

        t = threading.Thread(target=run_single, daemon=True, name="dw-single-check")
        t.start()

    def _on_single_check_error(self, email: str, err: str):
        self._dw_single_checking = False
        if hasattr(self, "btn_dw_sync"):
            self.btn_dw_sync.setEnabled(True)
        self._invalidate_render("darkweb_emails", "darkweb_breaches")
        self._refresh_darkweb(filter_email=email)
        QMessageBox.warning(self, "Live Query Error", f"Failed live check for {email}: {err}")

    def _on_single_check_finished(self, email: str, breaches: List[Dict[str, Any]]):
        self._dw_single_checking = False
        if hasattr(self, "btn_dw_sync"):
            self.btn_dw_sync.setEnabled(True)
        monitor = self.main_win.darkweb_monitor
        last_status = monitor.get_last_check_status() if hasattr(monitor, "get_last_check_status") else {}
        self._invalidate_render("darkweb_emails", "darkweb_breaches")
        self._refresh_darkweb(filter_email=email)

        if last_status.get("email") == email.strip().lower() and last_status.get("ok") is False:
            err = last_status.get("error") or "Remote threat feed unreachable"
            QMessageBox.warning(
                self,
                "Live Feed Unavailable",
                f"Live threat intelligence lookup failed for '{email}' ({err}).\n\n"
                "Prior cached breach records were preserved without modification."
            )
            return

        if breaches:
            b_names = ", ".join(b["breach_name"] for b in breaches[:4])
            if len(breaches) > 4:
                b_names += f" and {len(breaches) - 4} more"
            QMessageBox.critical(
                self,
                "⚠️ DarkWeb Exposure Detected!",
                f"EXPOSURE FOUND for {email}!\n\n"
                f"The email was identified in {len(breaches)} breach dataset(s):\n{b_names}\n\n"
                "We recommend changing passwords for associated accounts and enabling multi-factor authentication (MFA) immediately."
            )
        else:
            QMessageBox.information(
                self,
                "✓ No Exposures Detected",
                f"Email '{email}' was checked against updated live threat feeds.\n\nNo compromised credentials or dark web leaks were identified."
            )

    def _sync_darkweb_live(self):
        if not hasattr(self.main_win, 'darkweb_monitor') or not self.main_win.darkweb_monitor:
            return
        if self._dw_single_checking or self.main_win.darkweb_monitor.is_syncing():
            QMessageBox.information(self, "Sync In Progress", "A DarkWeb feed sync is already running.")
            return
        emails = self.main_win.darkweb_monitor.get_monitored_emails()
        if not emails:
            QMessageBox.information(self, "No Monitored Accounts", "Please add at least one email address before syncing feeds.")
            return

        if hasattr(self, "btn_dw_sync"):
            self.btn_dw_sync.setEnabled(False)
        self.lbl_dw_stats.setText("Syncing live breach feeds from updated threat intelligence sources...")

        def run_sync():
            try:
                res = self.main_win.darkweb_monitor.check_all_monitored_live()
                self._dw_last_sync_summary = res
                checked = res.get("emails_checked", 0)
                breaches = res.get("total_breaches", 0)
                if HAS_PYQT6 and self.dw_sync_finished:
                    self.dw_sync_finished.emit(int(checked), int(breaches))
            except Exception as ex:
                if HAS_PYQT6 and self.dw_sync_error:
                    self.dw_sync_error.emit(str(ex))

        t = threading.Thread(target=run_sync, daemon=True, name="dw-live-sync")
        t.start()

    def _on_sync_error(self, err: str):
        if hasattr(self, "btn_dw_sync"):
            self.btn_dw_sync.setEnabled(True)
        self._invalidate_render("darkweb_emails", "darkweb_breaches")
        self._refresh_darkweb()
        QMessageBox.warning(self, "Sync Error", f"Failed to sync feeds: {err}")

    def _on_sync_finished(self, checked: int, breaches: int):
        if hasattr(self, "btn_dw_sync"):
            self.btn_dw_sync.setEnabled(True)
        self._invalidate_render("darkweb_emails", "darkweb_breaches")
        self._refresh_darkweb()
        failed = 0
        summary = getattr(self, "_dw_last_sync_summary", None)
        if isinstance(summary, dict):
            failed = int(summary.get("failed_lookups", 0))
        if failed > 0:
            QMessageBox.warning(
                self,
                "DarkWeb Intelligence Sync Finished (With Lookup Warnings)",
                f"Checked {checked} monitored account(s).\n"
                f"Total breach exposure records identified: {breaches}.\n"
                f"⚠️ {failed} account(s) failed live remote lookup (cached data preserved)."
            )
        else:
            QMessageBox.information(
                self,
                "DarkWeb Intelligence Sync Complete",
                f"Successfully queried live dark web threat feeds across {checked} monitored accounts.\n\n"
                f"Total breach exposure records identified: {breaches}."
            )

    def _refresh_darkweb(self, filter_email: Any = _UNSET):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'darkweb_monitor') or not self.main_win.darkweb_monitor:
            return

        if filter_email is not _UNSET:
            self._dw_filter_email = filter_email

        monitor = self.main_win.darkweb_monitor
        syncing_now = bool(self._dw_single_checking or (hasattr(monitor, "is_syncing") and monitor.is_syncing()))
        if hasattr(self, "btn_dw_sync"):
            self.btn_dw_sync.setEnabled(not syncing_now)

        stats = monitor.get_stats()
        monitored_count = stats.get("total_monitored", 0)
        max_allowed = stats.get("max_allowed", 999)
        compromised = stats.get("compromised_accounts", 0)
        total_breaches = stats.get("total_breaches_found", 0)
        last_sync = format_timestamp_local(stats.get("last_sync", "Never"), assume_utc_for_naive=True, default="Never")

        if not syncing_now:
            status_text = (
                f"Monitored: {monitored_count} / {max_allowed} (Max) • "
                f"Compromised Accounts: {compromised} • "
                f"Total Leaked Records: {total_breaches} • "
                f"Last Feed Sync: {last_sync}"
            )
            set_text_if_changed(self.lbl_dw_stats, status_text)
            comp_flag = (compromised > 0)
            if getattr(self, "_last_dw_comp_flag", None) != comp_flag:
                self._last_dw_comp_flag = comp_flag
                if comp_flag:
                    self.lbl_dw_stats.setStyleSheet("color: #F85149; font-size: 11px; font-weight: bold;")
                else:
                    self.lbl_dw_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")

        # Populate Monitored Accounts table
        emails = monitor.get_monitored_emails()
        known_emails_lower = {e["email"].lower() for e in emails}
        if self._dw_filter_email and self._dw_filter_email.lower() not in known_emails_lower:
            self._dw_filter_email = None
        active_filter = self._dw_filter_email

        em_sig = tuple((e["email"], e["is_compromised"], e["breach_count"], e["last_checked"]) for e in emails)
        if self._should_render("darkweb_emails", em_sig):
            def _pop_emails():
                self.table_dw_emails.setRowCount(len(emails))
                for row, item in enumerate(emails):
                    em = item["email"]
                    is_comp = item["is_compromised"]
                    b_cnt = item["breach_count"]
                    last_chk = format_timestamp_local(item.get("last_checked"), assume_utc_for_naive=True, default="Never")

                    self.table_dw_emails.setItem(row, 0, QTableWidgetItem(em))

                    status_str = f"⚠️ COMPROMISED ({b_cnt})" if is_comp else "✓ SECURE (Clean)"
                    status_item = QTableWidgetItem(status_str)
                    if is_comp:
                        status_item.setForeground(Qt.GlobalColor.red)
                    else:
                        status_item.setForeground(Qt.GlobalColor.green)
                    self.table_dw_emails.setItem(row, 1, status_item)

                    self.table_dw_emails.setItem(row, 2, QTableWidgetItem(f"{b_cnt} incident(s)"))
                    self.table_dw_emails.setItem(row, 3, QTableWidgetItem(last_chk))
                    self.table_dw_emails.setRowHeight(row, 36)

                    act_cell = QWidget()
                    act_lay = QHBoxLayout(act_cell)
                    act_lay.setContentsMargins(2, 2, 2, 2)
                    act_lay.setSpacing(4)

                    btn_view = QPushButton("View Leaks")
                    btn_view.setProperty("class", "table-action")
                    btn_view.setToolTip("Filter breach table to show exposures for this account")
                    btn_view.clicked.connect(lambda _, target=em: self._refresh_darkweb(filter_email=target))
                    act_lay.addWidget(btn_view)

                    btn_chk = QPushButton("Check Now")
                    btn_chk.setProperty("class", "table-action")
                    btn_chk.clicked.connect(lambda _, target=em: self._check_single_email_live(target))
                    act_lay.addWidget(btn_chk)

                    btn_del = QPushButton("Remove")
                    btn_del.setProperty("class", "destructive-action table-action")
                    btn_del.clicked.connect(lambda _, target=em: self._remove_darkweb_email(target))
                    act_lay.addWidget(btn_del)

                    self.table_dw_emails.setCellWidget(row, 4, act_cell)

            self._with_preserved_scroll(self.table_dw_emails, _pop_emails)

        # Populate Breach Records table
        if active_filter:
            breaches = monitor.get_breaches_for_email(active_filter)
            self.lbl_leak_title.setText(f"Discovered Breach Records for '{active_filter}' ({len(breaches)} found):")
        else:
            breaches = monitor.get_all_breaches()
            self.lbl_leak_title.setText(f"Discovered Breach Records & Leaked Data Classes ({len(breaches)} total):")

        br_sig = (
            active_filter,
            tuple((b.get("email"), b.get("breach_name"), b.get("detected_at")) for b in breaches),
        )
        if self._should_render("darkweb_breaches", br_sig):
            def _pop_breaches():
                self.table_dw_breaches.setRowCount(len(breaches))
                for row, b in enumerate(breaches):
                    self.table_dw_breaches.setItem(row, 0, QTableWidgetItem(b.get("email", "")))
                    self.table_dw_breaches.setItem(row, 1, QTableWidgetItem(b.get("breach_name", "")))
                    self.table_dw_breaches.setItem(row, 2, QTableWidgetItem(b.get("domain", "")))
                    self.table_dw_breaches.setItem(row, 3, QTableWidgetItem(b.get("breach_date", "")))
                    self.table_dw_breaches.setItem(row, 4, QTableWidgetItem(b.get("leaked_data", "")))
                    self.table_dw_breaches.setItem(row, 5, QTableWidgetItem(format_timestamp_local(b.get("detected_at", ""), assume_utc_for_naive=True)))

            self._with_preserved_scroll(self.table_dw_breaches, _pop_breaches)

    def _apply_exploit_profile(self, profile_name: str):
        if not self.main_win.authorize_admin_change(f"apply Exploit Protection profile '{profile_name}'"):
            return
        if not hasattr(self.main_win, 'exploit_shield') or not self.main_win.exploit_shield:
            return
        shield = self.main_win.exploit_shield
        ok = shield.apply_hardening_profile(profile_name, allow_during_gaming=True)
        details = shield.get_last_profile_result() if hasattr(shield, "get_last_profile_result") else {}
        self._invalidate_render("exploit_events", "exploit_asr", "exploit_sys")
        self._refresh_exploit_shield()
        if ok:
            self.main_win.profiles.update_settings({"anti_exploit_profile": profile_name})
            QMessageBox.information(
                self, "Exploit Protection Profile Applied",
                f"Successfully applied the '{profile_name}' exploit mitigation profile to Windows.\n\n"
                f"All system mitigations and Attack Surface Reduction rules have been verified."
            )
        else:
            sys_status = "OK" if details.get("sys_ok", True) else "Failed"
            asr_status = "OK" if details.get("asr_ok", True) else "Failed"
            core_status = "OK" if details.get("core_ok", True) else "Failed"
            QMessageBox.warning(
                self, "Profile Enforcement Incomplete",
                f"Could not fully enforce Exploit Protection profile '{profile_name}' on Windows:\n\n"
                f"  • System Process Mitigations: {sys_status}\n"
                f"  • Defender ASR Rules: {asr_status}\n"
                f"  • Core Isolation / Registry: {core_status}\n\n"
                "Verify Administrator privileges and Windows Defender Tamper Protection settings."
            )

    def _toggle_asr_rule(self, guid: str, current_state: str):
        if not self.main_win.authorize_admin_change(f"toggle ASR rule {guid}"):
            return
        if not hasattr(self.main_win, 'exploit_shield') or not self.main_win.exploit_shield:
            return
        cycle = {"Block": "Audit", "Audit": "Disabled", "Disabled": "Block"}
        next_state = cycle.get(current_state, "Block")
        ok = self.main_win.exploit_shield.set_asr_rule_state(guid, next_state)
        self._invalidate_render("exploit_asr")
        self._refresh_exploit_shield()
        if not ok:
            QMessageBox.warning(
                self, "ASR Rule Update Rejected",
                f"Windows Defender rejected changing ASR rule {guid} to '{next_state}'.\n\n"
                "Administrator rights or Tamper Protection adjustment may be required."
            )

    def _toggle_system_feature(self, m_type: str, key: str, current_val: bool):
        action = "disable" if current_val else "enable"
        if not self.main_win.authorize_admin_change(f"{action} Windows hardening control '{key}'"):
            return
        shield = getattr(self.main_win, 'exploit_shield', None)
        if not shield:
            return
        new_val = not bool(current_val)
        if m_type == "System Mitigation":
            ok = shield.set_system_mitigation(key, new_val)
        else:
            ok = shield.set_core_isolation_feature(key, new_val)
        self._invalidate_render("exploit_sys")
        self._refresh_exploit_shield()
        if not ok:
            QMessageBox.warning(
                self, "OS Mitigation Change Failed",
                f"Windows rejected changing '{key}' to {'Enabled' if new_val else 'Disabled'}.\n\n"
                "Ensure Crazy Alchemy has elevated Administrator privileges."
            )

    def _kill_exploit_proc(self, pid: int, name: str):
        if not self.main_win.authorize_admin_change(f"terminate exploited process '{name}' (PID {pid})"):
            return
        if not hasattr(self.main_win, 'exploit_shield') or not self.main_win.exploit_shield:
            return
        ret = QMessageBox.question(
            self, "Terminate Exploited Process",
            f"Are you sure you want to terminate exploited process '{name}' (PID: {pid})?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
        )
        if ret == QMessageBox.StandardButton.Yes:
            ok = self.main_win.exploit_shield.terminate_process(pid)
            if ok:
                QMessageBox.information(self, "Process Terminated", f"Process {name} (PID: {pid}) terminated successfully.")
            else:
                QMessageBox.warning(self, "Termination Failed", f"Could not terminate PID {pid}.")
            self._invalidate_render("exploit_events", "sockets")
            self._refresh_exploit_shield()

    def _refresh_exploit_shield(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'exploit_shield') or not self.main_win.exploit_shield:
            return

        shield = self.main_win.exploit_shield
        stats = shield.get_stats()

        intercepted = stats.get("exploits_intercepted", 0)
        act_sys = stats.get("active_system_mitigations", 0)
        tot_sys = stats.get("system_mitigations_count", 0)
        act_asr = stats.get("active_asr_rules", 0)
        tot_asr = stats.get("asr_rules_count", 0)
        act_core = stats.get("active_core_isolation", 0)
        tot_core = stats.get("core_isolation_features", 0)

        self.lbl_ex_stats.setText(
            f"Exploits Neutralized: {intercepted} • "
            f"Active Mitigations: {act_sys}/{tot_sys} • "
            f"ASR Rules: {act_asr}/{tot_asr} Enforced • "
            f"Core Isolation: {act_core}/{tot_core} Active"
        )
        if intercepted > 0:
            self.lbl_ex_stats.setStyleSheet("color: #F85149; font-size: 11px; font-weight: bold;")
        else:
            self.lbl_ex_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")

        # 1. Populate Intercepted Exploit Events
        events = stats.get("recent_events", [])
        ev_sig = tuple((ev.get("timestamp"), ev.get("pid"), ev.get("exploit_type")) for ev in events)
        if self._should_render("exploit_events", ev_sig):
            def _pop_events():
                self.table_ex_events.setRowCount(len(events))
                for row, ev in enumerate(events):
                    t_str = format_timestamp_local(ev.get("timestamp", time.time()), default="")
                    self.table_ex_events.setItem(row, 0, QTableWidgetItem(t_str))
                    self.table_ex_events.setItem(row, 1, QTableWidgetItem(f"{ev.get('process_name', '')} (PID: {ev.get('pid', '')})"))
                    self.table_ex_events.setItem(row, 2, QTableWidgetItem(ev.get("exploit_type", "")))

                    sev = ev.get("severity", "high")
                    sev_item = QTableWidgetItem(sev.upper())
                    if sev == "critical":
                        sev_item.setForeground(Qt.GlobalColor.red)
                    else:
                        sev_item.setForeground(Qt.GlobalColor.yellow)
                    self.table_ex_events.setItem(row, 3, sev_item)
                    self.table_ex_events.setItem(row, 4, QTableWidgetItem(ev.get("details", "")))
                    self.table_ex_events.setRowHeight(row, 36)

                    act_cell = QWidget()
                    act_lay = QHBoxLayout(act_cell)
                    act_lay.setContentsMargins(2, 2, 2, 2)
                    btn_kill = QPushButton("Kill Process")
                    btn_kill.setProperty("class", "destructive-action table-action")
                    pid = ev.get("pid", 0)
                    pname = ev.get("process_name", "")
                    btn_kill.clicked.connect(lambda _, p=pid, n=pname: self._kill_exploit_proc(p, n))
                    act_lay.addWidget(btn_kill)
                    self.table_ex_events.setCellWidget(row, 5, act_cell)

            self._with_preserved_scroll(self.table_ex_events, _pop_events)

        # 2. Populate ASR Rules Table
        rules = shield.get_asr_rules()
        asr_sig = tuple((r.get("guid"), r.get("state")) for r in rules)
        if self._should_render("exploit_asr", asr_sig):
            def _pop_asr():
                self.table_asr.setRowCount(len(rules))
                for row, r in enumerate(rules):
                    self.table_asr.setItem(row, 0, QTableWidgetItem(r.get("name", "")))
                    self.table_asr.setItem(row, 1, QTableWidgetItem(r.get("category", "")))
                    self.table_asr.setItem(row, 2, QTableWidgetItem(r.get("guid", "")))

                    state = r.get("state", "Block")
                    state_item = QTableWidgetItem(f"🛡️ {state}" if state == "Block" else (f"📋 {state}" if state == "Audit" else f"⚪ {state}"))
                    if state == "Block":
                        state_item.setForeground(Qt.GlobalColor.green)
                    elif state == "Audit":
                        state_item.setForeground(Qt.GlobalColor.yellow)
                    else:
                        state_item.setForeground(Qt.GlobalColor.gray)
                    self.table_asr.setItem(row, 3, state_item)
                    self.table_asr.setRowHeight(row, 36)

                    act_cell = QWidget()
                    act_lay = QHBoxLayout(act_cell)
                    act_lay.setContentsMargins(2, 2, 2, 2)
                    btn_tog = QPushButton(f"Set: {'Audit' if state == 'Block' else ('Disabled' if state == 'Audit' else 'Block')}")
                    btn_tog.setProperty("class", "table-action")
                    guid = r.get("guid", "")
                    btn_tog.clicked.connect(lambda _, g=guid, s=state: self._toggle_asr_rule(g, s))
                    act_lay.addWidget(btn_tog)
                    self.table_asr.setCellWidget(row, 4, act_cell)

            self._with_preserved_scroll(self.table_asr, _pop_asr)

        # 3. Populate System Mitigations & Core Isolation Table
        sys_mits = shield.get_system_mitigations()
        core_iso = shield.get_core_isolation_status()

        rows_data = [
            ("DEP", "DEP (Data Execution Prevention)", "System Mitigation", bool(sys_mits.get("DEP", False)), "Prevents running code from non-executable memory pages"),
            ("MandatoryASLR", "Mandatory ASLR", "System Mitigation", bool(sys_mits.get("MandatoryASLR", False)), "Force-relocates images without dynamic base flags"),
            ("BottomUpASLR", "Bottom-Up ASLR", "System Mitigation", bool(sys_mits.get("BottomUpASLR", False)), "Randomizes base virtual addresses of memory allocations"),
            ("HighEntropyASLR", "High-Entropy ASLR", "System Mitigation", bool(sys_mits.get("HighEntropyASLR", False)), "Enables 64-bit high entropy memory address randomization"),
            ("CFG", "Control Flow Guard (CFG)", "System Mitigation", bool(sys_mits.get("CFG", False)), "Verifies call targets for indirect calls (opt-in; may break overlays/DRM/legacy apps)"),
            ("SEHOP", "SEHOP (Structured Exception Overwrite)", "System Mitigation", bool(sys_mits.get("SEHOP", False)), "Validates structured exception handler chains on stack"),
            ("StrictHandleCheck", "Strict Handle Checks", "System Mitigation", bool(sys_mits.get("StrictHandleCheck", False)), "Terminates processes attempting invalid handle operations"),
            ("HVCI_MemoryIntegrity", "HVCI / Memory Integrity", "Core Isolation", bool(core_iso.get("HVCI_MemoryIntegrity", False)), "Hypervisor-protected kernel code integrity via VBS"),
            ("LSA_Protection_PPL", "LSA Protection (RunAsPPL)", "Core Isolation", bool(core_iso.get("LSA_Protection_PPL", False)), "Protects LSASS credential memory from injection & dumping"),
            ("VulnerableDriverBlocklist", "Vulnerable Driver Blocklist", "Core Isolation", bool(core_iso.get("VulnerableDriverBlocklist", False)), "Blocks known exploited drivers abused for BYOVD rootkits"),
            ("Kernel_CET_ShadowStacks", "Kernel CET Shadow Stacks", "Hardware Security", bool(core_iso.get("Kernel_CET_ShadowStacks", False)), "Hardware-enforced return address validation against ROP/JOP"),
            ("CredentialGuard", "Credential Guard", "Hardware Security", bool(core_iso.get("CredentialGuard", False)), "Isolates NTLM/Kerberos secrets within Virtual Trust Level 1 enclave")
        ]

        sys_sig = tuple((key, st) for key, _, _, st, _ in rows_data)
        if self._should_render("exploit_sys", sys_sig):
            def _pop_sys():
                self.table_sys_mit.setRowCount(len(rows_data))
                for row, (key, name, m_type, status, desc) in enumerate(rows_data):
                    self.table_sys_mit.setItem(row, 0, QTableWidgetItem(name))
                    self.table_sys_mit.setItem(row, 1, QTableWidgetItem(m_type))

                    st_item = QTableWidgetItem("✓ ACTIVE (Hardened)" if status else "⚪ DISABLED")
                    if status:
                        st_item.setForeground(Qt.GlobalColor.green)
                    else:
                        st_item.setForeground(Qt.GlobalColor.gray)
                    self.table_sys_mit.setItem(row, 2, st_item)
                    self.table_sys_mit.setItem(row, 3, QTableWidgetItem(desc))
                    self.table_sys_mit.setRowHeight(row, 36)

                    act_cell = QWidget()
                    act_lay = QHBoxLayout(act_cell)
                    act_lay.setContentsMargins(2, 2, 2, 2)
                    btn_feat = QPushButton("Disable" if status else "Enable")
                    btn_feat.setProperty("class", "table-action" if status else "suggested-action table-action")
                    btn_feat.clicked.connect(lambda _, mt=m_type, k=key, st=status: self._toggle_system_feature(mt, k, st))
                    act_lay.addWidget(btn_feat)
                    self.table_sys_mit.setCellWidget(row, 4, act_cell)

            self._with_preserved_scroll(self.table_sys_mit, _pop_sys)
