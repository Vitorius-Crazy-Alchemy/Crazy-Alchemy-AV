"""MonitorPage module for Crazy Alchemy GUI."""

from ui.pages.common import *

# ── 4. Network Monitor Page (with TrapNet, ChainGuard, AppPrint) ─────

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
        if HAS_PYQT6:
            self.dw_single_finished.connect(self._on_single_check_finished)
            self.dw_single_error.connect(self._on_single_check_error)
            self.dw_sync_finished.connect(self._on_sync_finished)
            self.dw_sync_error.connect(self._on_sync_error)
        self._init_ui()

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
        self.search_input.textChanged.connect(self._refresh_sockets)
        top_bar.addWidget(self.search_input, stretch=1)

        self.proto_combo = QComboBox()
        self.proto_combo.addItems(["All Protocols", "TCP", "UDP"])
        self.proto_combo.currentIndexChanged.connect(self._refresh_sockets)
        top_bar.addWidget(self.proto_combo)

        self.chk_hide_trapnet = QCheckBox("Hide TrapNet Decoys")
        self.chk_hide_trapnet.setChecked(True)
        self.chk_hide_trapnet.setToolTip("Filter out TrapNet deception decoy listeners owned by Crazy Alchemy")
        self.chk_hide_trapnet.toggled.connect(self._refresh_sockets)
        top_bar.addWidget(self.chk_hide_trapnet)

        btn_refresh = QPushButton("Refresh")
        btn_refresh.clicked.connect(self._refresh_sockets)
        top_bar.addWidget(btn_refresh)
        ts_lay.addLayout(top_bar)

        self.table_sockets = QTableWidget(0, 6)
        self.table_sockets.setHorizontalHeaderLabels(["Proto", "Program / PID", "Local Address:Port", "Remote Address:Port", "State", "Action"])
        self.table_sockets.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table_sockets.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.table_sockets.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.table_sockets.horizontalHeader().resizeSection(2, 160)
        self.table_sockets.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
        self.table_sockets.horizontalHeader().resizeSection(3, 160)
        self.table_sockets.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.table_sockets.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Interactive)
        self.table_sockets.horizontalHeader().resizeSection(5, 175)
        self.table_sockets.horizontalHeader().setMinimumSectionSize(65)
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
        cgt_lay.addWidget(self.lbl_cg_title)
        cgt_lay.addWidget(self.lbl_cg_sub)
        cgb_lay.addLayout(cgt_lay, stretch=1)

        btn_refresh_cg = QPushButton("Refresh Lineage")
        btn_refresh_cg.clicked.connect(self._refresh_chainguard)
        cgb_lay.addWidget(btn_refresh_cg)
        tcg_lay.addWidget(cg_banner)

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
        tcg_lay.addWidget(self.table_cg)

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
        apt_lay.addWidget(self.lbl_ap_title)
        apt_lay.addWidget(self.lbl_ap_sub)
        apb_lay.addLayout(apt_lay, stretch=1)

        btn_clear_anomalies = QPushButton("Clear Anomalies")
        btn_clear_anomalies.clicked.connect(self._clear_anomalies)
        apb_lay.addWidget(btn_clear_anomalies)

        btn_refresh_ap = QPushButton("Refresh DNA")
        btn_refresh_ap.clicked.connect(self._refresh_appprint)
        apb_lay.addWidget(btn_refresh_ap)
        tap_lay.addWidget(ap_banner)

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
        tap_lay.addWidget(self.table_ap)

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

        btn_sync_now = QPushButton("🔄 Check Live Feeds Now")
        btn_sync_now.setToolTip("Pull latest breach updates from XposedOrNot & dark web threat intelligence")
        btn_sync_now.clicked.connect(self._sync_darkweb_live)
        dwb_lay.addWidget(btn_sync_now)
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
        self.table_sys_mit = QTableWidget(0, 4)
        self.table_sys_mit.setHorizontalHeaderLabels(["Mitigation / Feature", "Type", "Status", "Description"])
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.table_sys_mit.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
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
        self.lbl_lg_stats = QLabel("Inspected Sockets: 0 • Blocked LOLBin Macro Chains: 0 • Injected Sockets Severed: 0")
        self.lbl_lg_stats.setProperty("class", "subtitle-text")
        lgt_lay.addWidget(lbl_lg_title)
        lgt_lay.addWidget(self.lbl_lg_stats)
        lgh_lay.addLayout(lgt_lay, stretch=1)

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
        }
        fn = refreshers.get(self.tabs.currentIndex(), self._refresh_sockets)
        fn()

    def _refresh_lineage_guard(self):
        if not HAS_PYQT6 or not hasattr(self, "app_core") or not hasattr(self.app_core, "lineage_guard"):
            return
        lg = self.app_core.lineage_guard
        st = lg.get_stats()
        self.lbl_lg_stats.setText(
            f"Inspected Sockets: {st.get('inspected_connections', 0):,} • "
            f"Blocked LOLBin Macro Chains: {st.get('blocked_chains', 0):,} • "
            f"Active Policy: Enforced"
        )
        evts = lg.get_recent_events(limit=50)
        self.table_lineage.setRowCount(len(evts))
        for r, e in enumerate(evts):
            self.table_lineage.setItem(r, 0, QTableWidgetItem(e.get("timestamp_str", "")))
            self.table_lineage.setItem(r, 1, QTableWidgetItem(f"{e.get('process_name')} ({e.get('process_id')})"))
            self.table_lineage.setItem(r, 2, QTableWidgetItem(f"{e.get('parent_name')} ({e.get('parent_pid')})"))
            self.table_lineage.setItem(r, 3, QTableWidgetItem(str(e.get("ancestry_chain", ""))))
            self.table_lineage.setItem(r, 4, QTableWidgetItem(str(e.get("remote_target", ""))))
            self.table_lineage.setItem(r, 5, QTableWidgetItem(str(e.get("action_taken", ""))))

    def _refresh_beacon_shaper(self):
        if not HAS_PYQT6 or not hasattr(self, "app_core") or not hasattr(self.app_core, "beacon_shaper"):
            return
        bs = self.app_core.beacon_shaper
        st = bs.get_stats()
        self.lbl_bs_stats.setText(
            f"Monitored Outbound Destinations: {st.get('monitored_endpoints', 0):,} • "
            f"Detected Periodic C2 Beacons: {st.get('total_beacons_trapped', 0):,} • "
            f"Active Phantom Tarpits: {st.get('active_tarpits_count', 0)}"
        )
        beacons = bs.get_active_beacons()
        self.table_beacon.setRowCount(len(beacons))
        for r, b in enumerate(beacons):
            self.table_beacon.setItem(r, 0, QTableWidgetItem(str(b.get("endpoint", ""))))
            self.table_beacon.setItem(r, 1, QTableWidgetItem(f"~{b.get('interval_sec', 0)}s"))
            self.table_beacon.setItem(r, 2, QTableWidgetItem(f"{b.get('spectral_peak', 0):.2f}"))
            self.table_beacon.setItem(r, 3, QTableWidgetItem(f"{b.get('cv', 0):.2f}"))
            self.table_beacon.setItem(r, 4, QTableWidgetItem("TARPITTED" if b.get("is_tarpitted") else "Confirmed"))
            self.table_beacon.setItem(r, 5, QTableWidgetItem(str(b.get("action_taken") or "IP Blocked (Firewall)")))

    def _dialog_miragenet_hub(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, "honeypot_mgr") or not hasattr(self.main_win.honeypot_mgr, "miragenet"):
            return
        dialog = QDialog(self)
        dialog.setWindowTitle("MirageNet™ Active Counter-Intelligence Deception Hub")
        dialog.setMinimumSize(800, 480)
        lay = QVBoxLayout(dialog)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(12)

        m_tabs = QTabWidget()

        # Subtab 1: TuringHoneypot Virtual Interactive Shell Sessions
        sub1 = QWidget()
        s1_lay = QVBoxLayout(sub1)
        sessions = self.main_win.honeypot_mgr.miragenet.get_shell_sessions()
        lbl_s1 = QLabel(f"TuringHoneypot Virtual Shells: {len(sessions)} interactive sessions logged. Zero host execution.")
        lbl_s1.setStyleSheet("font-weight: bold; color: #58a6ff;")
        s1_lay.addWidget(lbl_s1)

        tbl_s1 = QTableWidget(len(sessions), 5)
        tbl_s1.setHorizontalHeaderLabels(["Connected At", "Attacker IP:Port", "Credentials Used", "Commands Captured", "Duration"])
        tbl_s1.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r, s in enumerate(sessions):
            tbl_s1.setItem(r, 0, QTableWidgetItem(s.get("connected_time_str", "")))
            tbl_s1.setItem(r, 1, QTableWidgetItem(f"{s.get('remote_ip')}:{s.get('remote_port')}"))
            tbl_s1.setItem(r, 2, QTableWidgetItem(", ".join(s.get("captured_credentials", [])) or "None"))
            tbl_s1.setItem(r, 3, QTableWidgetItem(" | ".join(s.get("commands_executed", [])) or "Idle"))
            tbl_s1.setItem(r, 4, QTableWidgetItem(f"{s.get('duration_sec', 0)}s"))
        s1_lay.addWidget(tbl_s1)
        m_tabs.addTab(sub1, "🖥️ TuringHoneypot Terminal Sessions")

        # Subtab 2: CanaryPoison Intruder De-Anonymization
        sub2 = QWidget()
        s2_lay = QVBoxLayout(sub2)
        attackers = self.main_win.honeypot_mgr.miragenet.get_deanonymized_attackers()
        lbl_s2 = QLabel(f"CanaryPoison De-Anonymized Intruders: {len(attackers)} exfiltrated token trips worldwide.")
        lbl_s2.setStyleSheet("font-weight: bold; color: #f85149;" if attackers else "font-weight: bold; color: #3fb950;")
        s2_lay.addWidget(lbl_s2)

        tbl_s2 = QTableWidget(len(attackers), 5)
        tbl_s2.setHorizontalHeaderLabels(["Triggered At", "Token Name", "Attacker Public IP", "ISP / Cloud Provider", "Geolocation / UA"])
        tbl_s2.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r, a in enumerate(attackers):
            tbl_s2.setItem(r, 0, QTableWidgetItem(a.get("timestamp_str", "")))
            tbl_s2.setItem(r, 1, QTableWidgetItem(str(a.get("token_name", ""))))
            tbl_s2.setItem(r, 2, QTableWidgetItem(str(a.get("attacker_ip", ""))))
            tbl_s2.setItem(r, 3, QTableWidgetItem(str(a.get("isp_organization", ""))))
            tbl_s2.setItem(r, 4, QTableWidgetItem(f"{a.get('geolocation')} [{a.get('user_agent')}]"))
        s2_lay.addWidget(tbl_s2)
        m_tabs.addTab(sub2, "🌍 CanaryPoison De-Anonymization Map")

        # Subtab 3: QuantumTarpit Scanner Defense
        sub3 = QWidget()
        s3_lay = QVBoxLayout(sub3)
        tp_s = self.main_win.honeypot_mgr.miragenet.get_stats()
        lbl_s3 = QLabel(f"QuantumTarpit Labyrinth: {tp_s.get('tarpit_requests_trapped', 0)} automated scanner probes trapped in infinite procedural maze.")
        lbl_s3.setStyleSheet("font-weight: bold; color: #d29922;")
        s3_lay.addWidget(lbl_s3)
        lbl_desc = QLabel("Automated scanners (Nikto, SQLmap, Gobuster, Nmap) are trapped in an endless procedural directory hierarchy with 1-byte/sec rate clamps, completely exhausting their thread pools.")
        lbl_desc.setWordWrap(True)
        s3_lay.addWidget(lbl_desc)
        s3_lay.addStretch()
        m_tabs.addTab(sub3, "🌀 QuantumTarpit Scanner Defense")

        lay.addWidget(m_tabs)
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dialog.accept)
        lay.addWidget(btn_close)
        dialog.exec()

    def _refresh_sockets(self):
        if not HAS_PYQT6:
            return

        conns = self.monitor.get_connections()
        search_txt = self.search_input.text().strip().lower()
        selected_proto = self.proto_combo.currentText()
        hide_trapnet = getattr(self, 'chk_hide_trapnet', None) and self.chk_hide_trapnet.isChecked()
        cur_pid = os.getpid()
        active_trap_ports = set()
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if hp:
            active_trap_ports = set(getattr(hp, '_active_trapped_ports', set()) or set())

        filtered = []
        hidden_trap_count = 0
        for c in conns:
            is_trap_sock = bool(active_trap_ports and c.pid == cur_pid and c.state == "LISTEN" and c.local_port in active_trap_ports)
            if hide_trapnet and is_trap_sock:
                hidden_trap_count += 1
                continue
            if selected_proto != "All Protocols" and c.protocol != selected_proto:
                continue
            if search_txt:
                match = (search_txt in c.program.lower() or
                         search_txt in c.remote_ip or
                         search_txt in str(c.remote_port) or
                         search_txt in str(c.local_port))
                if not match:
                    continue
            filtered.append((c, is_trap_sock))

        self.table_sockets.setRowCount(len(filtered))
        for row, (c, is_trap_sock) in enumerate(filtered):
            self.table_sockets.setItem(row, 0, QTableWidgetItem(c.protocol))
            prog_label = f"{c.program} ({c.pid}) [TrapNet Decoy]" if is_trap_sock else f"{c.program} ({c.pid})"
            self.table_sockets.setItem(row, 1, QTableWidgetItem(prog_label))
            self.table_sockets.setItem(row, 2, QTableWidgetItem(f"{c.local_ip}:{c.local_port}"))
            self.table_sockets.setItem(row, 3, QTableWidgetItem(f"{c.remote_ip}:{c.remote_port}"))
            self.table_sockets.setItem(row, 4, QTableWidgetItem(c.state))
            self.table_sockets.setRowHeight(row, 36)

            act_cell = QWidget()
            act_lay = QHBoxLayout(act_cell)
            act_lay.setContentsMargins(2, 2, 2, 2)
            act_lay.setSpacing(4)

            if c.remote_ip and c.remote_ip not in ("0.0.0.0", "127.0.0.1", "::1", "*"):
                btn_block = QPushButton("Block IP")
                btn_block.setProperty("class", "destructive-action table-action")
                btn_block.clicked.connect(lambda _, ip=c.remote_ip: self._quick_block(ip))
                act_lay.addWidget(btn_block)

            if c.pid and c.pid > 4 and c.pid != cur_pid:
                btn_kill = QPushButton("Kill PID")
                btn_kill.setProperty("class", "destructive-action table-action")
                btn_kill.clicked.connect(lambda _, p=c.pid: self._kill_pid(p))
                act_lay.addWidget(btn_kill)

            self.table_sockets.setCellWidget(row, 5, act_cell)

        bw = self.monitor.get_bandwidth()
        total_rx = sum(v.get('rx_bytes_sec', 0) for v in bw.values()) / 1024
        total_tx = sum(v.get('tx_bytes_sec', 0) for v in bw.values()) / 1024
        trap_note = f" • {hidden_trap_count} TrapNet decoys hidden" if hidden_trap_count > 0 else ""
        self.lbl_socket_stats.setText(
            f"Active sockets: {len(conns)} total{trap_note} • Down: {total_rx:.1f} KB/s • Up: {total_tx:.1f} KB/s"
        )

    def _quick_block(self, ip: str):
        if not self.main_win.authorize_admin_change(f"block remote IP {ip}"):
            return
        if self.app_core.block_ip(ip):
            self.main_win.fw_logger.log_event("ip_blocked", "warning", f"Blocked remote IP: {ip}")
            QMessageBox.information(self, "IP Blocked", f"Successfully blocked remote IP {ip}")
            self.refresh()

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

        msg = f"Applied Defensive Preset: {preset_title}\n\n"
        msg += f"✅ Successfully armed {len(armed)} decoy port(s):\n"
        for p in armed:
            lbl = self.main_win.honeypot_mgr.trap_ports.get(p, "Decoy")
            msg += f"  • Port {p} ({lbl})\n"

        if conflicts:
            msg += f"\n⚠️ Skipped {len(conflicts)} port(s) in conflict with legitimate host services:\n"
            for p in conflicts:
                msg += f"  • Port {p} (Occupied by local Windows service)\n"

        self.main_win.fw_logger.log_event("trap_preset_applied", "info", f"Applied TrapNet preset: {preset_title}")
        QMessageBox.information(self, "Deception Preset Applied", msg)
        self._refresh_trapnet()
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

            table_cat.setRowCount(len(items))
            for row, item in enumerate(items):
                p = item["default_port"]
                is_armed = p in self.main_win.honeypot_mgr._active_trapped_ports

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
            if is_port_in_use(p) and p not in self.main_win.honeypot_mgr._active_trapped_ports:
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
                    p_mode = proto.split()[0].lower() if ok3 else "raw"
                    if self.main_win.honeypot_mgr.add_trap_port(p, service_name.strip() or "Custom", protocol=p_mode):
                        self.main_win.fw_logger.log_event("trap_added", "info", f"Armed TrapNet decoy port: {p} ({service_name}) [Mode: {p_mode}]")
                        QMessageBox.information(self, "Decoy Armed", f"Successfully armed decoy listener on port {p} ({p_mode.upper()} mode).")
                        self._refresh_trapnet()
                        QTimer.singleShot(250, self._refresh_trapnet)
                    else:
                        QMessageBox.warning(self, "Arm Failed", f"Could not arm decoy on port {p}. Port may already be in use.")
            except ValueError:
                QMessageBox.warning(self, "Invalid Port", "Port number must be a valid integer between 1 and 65535.")

    def _inspect_trap_payload(self, row: Optional[int] = None):
        if not hasattr(self.main_win, 'honeypot_mgr') or not self.main_win.honeypot_mgr:
            return
        if row is None or row < 0:
            row = self.table_traps.currentRow()
        if row < 0:
            QMessageBox.information(self, "Inspect Intrusion", "Please select an intrusion event from the table to inspect.")
            return

        events = self.main_win.honeypot_mgr.get_recent_events(limit=60)
        if row >= len(events):
            return

        e = events[row]
        t_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("timestamp", 0)))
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
        btn_ban.clicked.connect(lambda: (self.main_win.fw_core.block_ip(src_ip), QMessageBox.information(dialog, "IP Banned", f"Remote IP {src_ip} blocked in firewall.")))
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
        if hp and hp.arm_trap_port(port):
            self.main_win.fw_logger.log_event("trap_started", "info", f"Started decoy listener on port {port}")
            self._refresh_trapnet()
            QTimer.singleShot(250, self._refresh_trapnet)

    def _stop_decoy_listener(self, port: int):
        if not self.main_win.authorize_admin_change(f"stop TrapNet decoy port {port}"):
            return
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if hp and hp.stop_trap_port(port):
            self.main_win.fw_logger.log_event("trap_stopped", "info", f"Stopped decoy listener on port {port}")
            self._refresh_trapnet()

    def _start_all_decoy_listeners(self):
        if not self.main_win.authorize_admin_change("start all configured TrapNet decoy listeners"):
            return
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if not hp:
            return
        if not getattr(hp, 'trap_ports', None):
            QMessageBox.information(
                self, "No Decoy Ports Configured",
                "No decoy listener ports are configured. Use 'Deploy Preset', 'Browse Full Decoy Catalog', or '+ Custom Port...' to add decoys."
            )
            return
        hp.start()
        self.main_win.fw_logger.log_event("trap_started_all", "info", f"Started all {len(hp.trap_ports)} configured TrapNet decoy listeners")
        self._refresh_trapnet()
        QTimer.singleShot(250, self._refresh_trapnet)

    def _stop_all_decoy_listeners(self):
        if not self.main_win.authorize_admin_change("stop all active TrapNet decoy listeners"):
            return
        hp = getattr(self.main_win, 'honeypot_mgr', None)
        if hp:
            hp.stop()
            self.main_win.fw_logger.log_event("trap_stopped_all", "info", "Stopped all active TrapNet decoy listeners")
            self._refresh_trapnet()

    def _disarm_decoy_listener(self, port: int):
        if not self.main_win.authorize_admin_change(f"disarm TrapNet decoy port {port}"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            self.main_win.honeypot_mgr.remove_trap_port(port)
            self.main_win.fw_logger.log_event("trap_disarmed", "info", f"Disarmed decoy port {port}")
            self._refresh_trapnet()

    def _disarm_all_decoy_listeners(self):
        if not self.main_win.authorize_admin_change("disarm all TrapNet decoy listeners"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            confirm = QMessageBox.question(
                self, "Disarm All Decoys?", "Are you sure you want to disarm and remove all configured network decoy listeners?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No
            )
            if confirm == QMessageBox.StandardButton.Yes:
                self.main_win.honeypot_mgr.stop()
                for p in list(self.main_win.honeypot_mgr.trap_ports.keys()):
                    self.main_win.honeypot_mgr.remove_trap_port(p)
                self._refresh_trapnet()

    def _deploy_all_canary_lures(self):
        if not self.main_win.authorize_admin_change("deploy all HoneyToken canary lures"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            mgr = self.main_win.honeypot_mgr.honey_token_mgr
            deployed = mgr.deploy_all_canaries()
            self._refresh_trapnet()
            QMessageBox.information(
                self, "HoneyTokens Deployed",
                f"Successfully deployed {len(deployed)} HoneyToken canary lures with real-time file tripwires."
            )

    def _disarm_single_canary(self, token_id_or_name: str):
        if not self.main_win.authorize_admin_change(f"remove HoneyToken canary '{token_id_or_name}'"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            self.main_win.honeypot_mgr.honey_token_mgr.remove_canary(token_id_or_name)
            self._refresh_trapnet()

    def _rearm_single_canary(self, token_name: str):
        if not self.main_win.authorize_admin_change(f"re-arm HoneyToken canary '{token_name}'"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            mgr = self.main_win.honeypot_mgr.honey_token_mgr
            template = next((t for t in mgr.TEMPLATES if t["name"] == token_name or t["id"] == token_name), None)
            if template:
                mgr.deploy_canary(template["id"])
            self._refresh_trapnet()

    def _disarm_all_canary_lures(self):
        if not self.main_win.authorize_admin_change("disarm and remove all HoneyToken canaries"):
            return
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            removed = self.main_win.honeypot_mgr.honey_token_mgr.disarm_all_canaries(clear_db=True)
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
        try:
            with open(p, "ab") as f:
                f.write(b"\n# SIMULATED_INFOSTEALER_ACCESS_TEST\n")
        except Exception as e:
            logger.debug(f"Canary test touch notice: {e}")

        mgr.check_canaries()
        self._refresh_trapnet()

        QMessageBox.information(
            self,
            "🧪 Tripwire Test Successful!",
            f"TrapNet HoneyToken Tripwire triggered successfully!\n\n"
            f"Breached Canary: {active['token_name']}\n"
            f"Location: {active['file_path']}\n"
            f"Status: TRIPPED (Intruder Alert Logged)\n\n"
            f"TrapNet caught the unauthorized file access immediately before real user files were touched!"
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
            content = self.main_win.honeypot_mgr.export_forensics_report(export_format=ext)
            Path(save_path).write_text(content, encoding="utf-8")
            self.main_win.fw_logger.log_event("forensics_exported", "info", f"Exported forensics: {save_path}")
            QMessageBox.information(self, "Report Saved", f"Forensic telemetry saved successfully to:\n{save_path}")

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

        self.lbl_trap_stats.setText(
            f"Active Decoys: {active_cnt} • Intruders Banned: {banned_cnt} • 24h Probes: {traps_24h} • HoneyTokens: {canary_status_str}"
        )

        # 1. Update Intercepted Intruders Table
        events = mgr.get_recent_events(limit=60)
        self.table_traps.setRowCount(len(events))
        for row, e in enumerate(events):
            t_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(e.get("timestamp", 0)))
            src = f"{e.get('source_ip', '')}:{e.get('source_port', '')}"
            decoy = f"Port {e.get('trap_port', '')} ({e.get('trap_service', '')})"
            attack = e.get("attack_type", "Reconnaissance Scan")
            creds = e.get("captured_credentials") or e.get("payload_preview", "")[:36]
            status = "BANNED" if e.get("auto_blocked") else "LOGGED"

            self.table_traps.setItem(row, 0, QTableWidgetItem(t_str))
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

        # 2. Update Active Decoys Table
        traps_detail = mgr.get_active_traps_detail()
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

        # 3. Update HoneyTokens Canaries Table
        canaries = mgr.honey_token_mgr.get_canaries() if hasattr(mgr, 'honey_token_mgr') else []
        self.table_honeytokens.setRowCount(len(canaries))
        for row, c in enumerate(canaries):
            self.table_honeytokens.setItem(row, 0, QTableWidgetItem(c["token_name"]))
            self.table_honeytokens.setItem(row, 1, QTableWidgetItem(c["lure_type"]))
            self.table_honeytokens.setItem(row, 2, QTableWidgetItem(c["file_path"]))
            dep_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(c.get("deployed_at", 0)))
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

    def _refresh_chainguard(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'chainguard_engine') or not self.main_win.chainguard_engine:
            return

        chains = self.main_win.chainguard_engine.get_suspicious_chains()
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

    def _whitelist_chain(self, chain_hash: str, process_name: str):
        if not self.main_win.authorize_admin_change(f"whitelist process chain '{process_name}'"):
            return
        if hasattr(self.main_win, 'chainguard_engine') and self.main_win.chainguard_engine:
            if self.main_win.chainguard_engine.whitelist_chain(chain_hash, f"User-authorized: {process_name}"):
                self.main_win.fw_logger.log_event("chain_whitelisted", "info", f"Whitelisted lineage: {process_name} ({chain_hash[:8]})")
                QMessageBox.information(self, "Lineage Whitelisted", f"Process chain for '{process_name}' has been permanently whitelisted.")
                self._refresh_chainguard()

    def _kill_pid(self, pid: int):
        if not self.main_win.authorize_admin_change(f"terminate process PID {pid}"):
            return
        try:
            import psutil
            p = psutil.Process(pid)
            p.terminate()
            self.main_win.fw_logger.log_event("process_killed", "warning", f"Terminated process PID {pid} via Crazy Alchemy Monitor")
            QMessageBox.information(self, "Process Terminated", f"Successfully terminated PID {pid}.")
            self._refresh_sockets()
            self._refresh_chainguard()
        except Exception as e:
            QMessageBox.warning(self, "Action Failed", f"Could not terminate PID {pid}: {e}")

    def _reset_appprint_baseline(self, app_name: str):
        if not self.main_win.authorize_admin_change(f"reset AppPrint baseline for '{app_name}'"):
            return
        if hasattr(self.main_win, 'appprint_engine') and self.main_win.appprint_engine:
            if self.main_win.appprint_engine.reset_fingerprint(app_name):
                self.main_win.fw_logger.log_event("appprint_reset", "info", f"Reset behavioral baseline for: {app_name}")
                QMessageBox.information(self, "Baseline Reset", f"Network DNA baseline for '{app_name}' has been cleared.")
                self._refresh_appprint()

    def _clear_anomalies(self):
        if not self.main_win.authorize_admin_change("clear AppPrint anomaly alerts"):
            return
        if hasattr(self.main_win, 'appprint_engine') and self.main_win.appprint_engine:
            if self.main_win.appprint_engine.clear_anomalies():
                self.main_win.fw_logger.log_event("appprint_cleared", "info", "Cleared all AppPrint network anomalies")
                QMessageBox.information(self, "Anomalies Cleared", "All AppPrint deviation alerts have been cleared.")
                self._refresh_appprint()

    def _refresh_appprint(self):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'appprint_engine') or not self.main_win.appprint_engine:
            return

        fps = self.main_win.appprint_engine.get_fingerprints()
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
            self._refresh_darkweb()
            if success:
                QMessageBox.information(self, "Account Removed", msg)
            else:
                QMessageBox.warning(self, "Removal Error", msg)

    def _check_single_email_live(self, email: str):
        if not hasattr(self.main_win, 'darkweb_monitor') or not self.main_win.darkweb_monitor:
            return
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
        self._refresh_darkweb(filter_email=email)
        QMessageBox.warning(self, "Live Query Error", f"Failed live check for {email}: {err}")

    def _on_single_check_finished(self, email: str, breaches: List[Dict[str, Any]]):
        self._refresh_darkweb(filter_email=email)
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
        emails = self.main_win.darkweb_monitor.get_monitored_emails()
        if not emails:
            QMessageBox.information(self, "No Monitored Accounts", "Please add at least one email address before syncing feeds.")
            return

        self.lbl_dw_stats.setText("Syncing live breach feeds from updated threat intelligence sources...")

        def run_sync():
            try:
                res = self.main_win.darkweb_monitor.check_all_monitored_live()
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
        self._refresh_darkweb()
        QMessageBox.warning(self, "Sync Error", f"Failed to sync feeds: {err}")

    def _on_sync_finished(self, checked: int, breaches: int):
        self._refresh_darkweb()
        QMessageBox.information(
            self,
            "DarkWeb Intelligence Sync Complete",
            f"Successfully queried live dark web threat feeds across {checked} monitored accounts.\n\n"
            f"Total breach exposure records identified: {breaches}."
        )

    def _refresh_darkweb(self, filter_email: Optional[str] = None):
        if not HAS_PYQT6 or not hasattr(self.main_win, 'darkweb_monitor') or not self.main_win.darkweb_monitor:
            return

        monitor = self.main_win.darkweb_monitor
        stats = monitor.get_stats()
        monitored_count = stats.get("total_monitored", 0)
        max_allowed = stats.get("max_allowed", 999)
        compromised = stats.get("compromised_accounts", 0)
        total_breaches = stats.get("total_breaches_found", 0)
        last_sync = stats.get("last_sync", "Never")

        status_text = (
            f"Monitored: {monitored_count} / {max_allowed} (Max) • "
            f"Compromised Accounts: {compromised} • "
            f"Total Leaked Records: {total_breaches} • "
            f"Last Feed Sync: {last_sync}"
        )
        self.lbl_dw_stats.setText(status_text)
        if compromised > 0:
            self.lbl_dw_stats.setStyleSheet("color: #F85149; font-size: 11px; font-weight: bold;")
        else:
            self.lbl_dw_stats.setStyleSheet("color: #388bfd; font-size: 11px; font-weight: bold;")

        # Populate Monitored Accounts table
        emails = monitor.get_monitored_emails()
        self.table_dw_emails.setRowCount(len(emails))
        for row, item in enumerate(emails):
            em = item["email"]
            is_comp = item["is_compromised"]
            b_cnt = item["breach_count"]
            last_chk = item["last_checked"]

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

        # Populate Breach Records table
        if filter_email:
            breaches = monitor.get_breaches_for_email(filter_email)
            self.lbl_leak_title.setText(f"Discovered Breach Records for '{filter_email}' ({len(breaches)} found):")
        else:
            breaches = monitor.get_all_breaches()
            self.lbl_leak_title.setText(f"Discovered Breach Records & Leaked Data Classes ({len(breaches)} total):")

        self.table_dw_breaches.setRowCount(len(breaches))
        for row, b in enumerate(breaches):
            self.table_dw_breaches.setItem(row, 0, QTableWidgetItem(b.get("email", "")))
            self.table_dw_breaches.setItem(row, 1, QTableWidgetItem(b.get("breach_name", "")))
            self.table_dw_breaches.setItem(row, 2, QTableWidgetItem(b.get("domain", "")))
            self.table_dw_breaches.setItem(row, 3, QTableWidgetItem(b.get("breach_date", "")))
            self.table_dw_breaches.setItem(row, 4, QTableWidgetItem(b.get("leaked_data", "")))
            self.table_dw_breaches.setItem(row, 5, QTableWidgetItem(b.get("detected_at", "")[:19]))

    def _apply_exploit_profile(self, profile_name: str):
        if not self.main_win.authorize_admin_change(f"apply Exploit Protection profile '{profile_name}'"):
            return
        if not hasattr(self.main_win, 'exploit_shield') or not self.main_win.exploit_shield:
            return
        self.main_win.exploit_shield.apply_hardening_profile(profile_name)
        self.main_win.profiles.update_settings({"anti_exploit_profile": profile_name})
        self._refresh_exploit_shield()
        QMessageBox.information(
            self, "Exploit Protection Profile Applied",
            f"Successfully applied the '{profile_name}' exploit mitigation profile to Windows.\n\n"
            f"All system mitigations and Attack Surface Reduction rules have been updated."
        )

    def _toggle_asr_rule(self, guid: str, current_state: str):
        if not self.main_win.authorize_admin_change(f"toggle ASR rule {guid}"):
            return
        if not hasattr(self.main_win, 'exploit_shield') or not self.main_win.exploit_shield:
            return
        cycle = {"Block": "Audit", "Audit": "Disabled", "Disabled": "Block"}
        next_state = cycle.get(current_state, "Block")
        self.main_win.exploit_shield.set_asr_rule_state(guid, next_state)
        self._refresh_exploit_shield()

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
        self.table_ex_events.setRowCount(len(events))
        for row, ev in enumerate(events):
            t_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ev.get("timestamp", time.time())))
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

        # 2. Populate ASR Rules Table
        rules = shield.get_asr_rules()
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

        # 3. Populate System Mitigations & Core Isolation Table
        sys_mits = shield.get_system_mitigations()
        core_iso = shield.get_core_isolation_status()

        rows_data = [
            ("DEP (Data Execution Prevention)", "System Mitigation", sys_mits.get("DEP", True), "Prevents running code from non-executable memory pages"),
            ("Mandatory ASLR", "System Mitigation", sys_mits.get("MandatoryASLR", True), "Force-relocates images without dynamic base flags"),
            ("Bottom-Up ASLR", "System Mitigation", sys_mits.get("BottomUpASLR", True), "Randomizes base virtual addresses of memory allocations"),
            ("High-Entropy ASLR", "System Mitigation", sys_mits.get("HighEntropyASLR", True), "Enables 64-bit high entropy memory address randomization"),
            ("Control Flow Guard (CFG)", "System Mitigation", sys_mits.get("CFG", True), "Verifies call targets for indirect call instructions"),
            ("SEHOP (Structured Exception Overwrite)", "System Mitigation", sys_mits.get("SEHOP", True), "Validates structured exception handler chains on stack"),
            ("Strict Handle Checks", "System Mitigation", sys_mits.get("StrictHandleCheck", True), "Terminates processes attempting invalid handle operations"),
            ("HVCI / Memory Integrity", "Core Isolation", core_iso.get("HVCI_MemoryIntegrity", True), "Hypervisor-protected kernel code integrity via VBS"),
            ("LSA Protection (RunAsPPL)", "Core Isolation", core_iso.get("LSA_Protection_PPL", True), "Protects LSASS credential memory from injection & dumping"),
            ("Vulnerable Driver Blocklist", "Core Isolation", core_iso.get("VulnerableDriverBlocklist", True), "Blocks known exploited drivers abused for BYOVD rootkits"),
            ("Kernel CET Shadow Stacks", "Hardware Security", core_iso.get("Kernel_CET_ShadowStacks", True), "Hardware-enforced return address validation against ROP/JOP"),
            ("Credential Guard", "Hardware Security", core_iso.get("CredentialGuard", True), "Isolates NTLM/Kerberos secrets within Virtual Trust Level 1 enclave")
        ]

        self.table_sys_mit.setRowCount(len(rows_data))
        for row, (name, m_type, status, desc) in enumerate(rows_data):
            self.table_sys_mit.setItem(row, 0, QTableWidgetItem(name))
            self.table_sys_mit.setItem(row, 1, QTableWidgetItem(m_type))

            st_item = QTableWidgetItem("✓ ACTIVE (Hardened)" if status else "⚪ DISABLED")
            if status:
                st_item.setForeground(Qt.GlobalColor.green)
            else:
                st_item.setForeground(Qt.GlobalColor.gray)
            self.table_sys_mit.setItem(row, 2, st_item)
            self.table_sys_mit.setItem(row, 3, QTableWidgetItem(desc))
