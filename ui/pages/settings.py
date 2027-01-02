"""SettingsPage module for Crazy Alchemy GUI."""

from ui.pages.common import *

# ── 8. Settings Page ─────────────────────────────────────────────────

class SettingsPage(QScrollArea if HAS_PYQT6 else object):
    abuse_sync_finished = pyqtSignal(bool, str, int, int) if HAS_PYQT6 else None
    _browsers_detected = pyqtSignal(object) if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.profiles = main_win.profiles
        self._browsers_loaded = False
        self._browsers_detect_inflight = False
        self._browser_icon_provider = None
        self._browser_icon_cache = {}
        self._last_defender_label_ts = 0.0
        self._last_guest_lock_ts = 0.0
        self._cached_guest_lock = False
        self._last_controls_sig = None
        if HAS_PYQT6 and self.abuse_sync_finished:
            self.abuse_sync_finished.connect(self._on_abuse_sync_finished)
        if HAS_PYQT6 and self._browsers_detected:
            self._browsers_detected.connect(self._apply_detected_browsers)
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

        header = QLabel("Enterprise Security Settings & Windows Configuration")
        header.setStyleSheet("font-size: 16px; font-weight: bold;")
        layout.addWidget(header)

        # ── Card 0: Appearance & Visual Theme ──
        c_theme = QFrame()
        c_theme.setProperty("class", "stat-card")
        c_theme_lay = QVBoxLayout(c_theme)
        c_theme_lay.setSpacing(8)
        c_theme_title = QLabel("🎨 Appearance & Visual Theme")
        c_theme_title.setStyleSheet("font-size: 14px; font-weight: bold; margin-bottom: 6px;")
        c_theme_lay.addWidget(c_theme_title)

        self.combo_theme = QComboBox()
        self.combo_theme.addItem("🌙 High-Contrast Dark Theme (Optimal Readability)", "dark")
        self.combo_theme.addItem("☀️ Fluent Light Theme (Clean Crisp Interface)", "light")
        self.combo_theme.addItem("🖥️ Follow Windows System Theme", "system")

        cur_theme = self.profiles.get_setting("theme", "dark")
        for i in range(self.combo_theme.count()):
            if self.combo_theme.itemData(i) == cur_theme:
                self.combo_theme.setCurrentIndex(i)
                break
        self.combo_theme.currentIndexChanged.connect(self._on_theme_changed)

        c_theme_lay.addWidget(create_antivirus_option_row(
            "🎨", "Application Visual Theme",
            "Switch between High-Contrast Dark mode and Fluent Light mode for crystal-clear text visibility and eye comfort",
            self.combo_theme
        ))
        layout.addWidget(c_theme)

        # ── Card 1: Core Antivirus & Active Protection Engines ──
        c1 = QFrame()
        c1.setProperty("class", "stat-card")
        c1_lay = QVBoxLayout(c1)
        c1_lay.setSpacing(8)
        c1_title = QLabel("🛡️ Core Antivirus & Active Protection Engines")
        c1_title.setStyleSheet("font-size: 14px; font-weight: bold; margin-bottom: 6px;")
        c1_lay.addWidget(c1_title)

        self.chk_shield = QCheckBox()
        self.chk_shield.setProperty("class", "antivirus-switch")
        self.chk_shield.toggled.connect(lambda v: self._on_setting_changed("realtime_antivirus", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🛡️", "Real-Time File System Shield",
            "Continuous filesystem watchdog monitoring Downloads, %TEMP%, and Startup for incoming malware",
            self.chk_shield
        ))

        self.chk_sig_autoupdate = QCheckBox()
        self.chk_sig_autoupdate.setProperty("class", "antivirus-switch")
        self.chk_sig_autoupdate.toggled.connect(self._on_sig_autoupdate_toggled)
        c1_lay.addWidget(create_antivirus_option_row(
            "🔄", "Malware Signature Auto-Update",
            "Automatically downloads delta threat updates from MalwareBazaar and community feeds in background",
            self.chk_sig_autoupdate
        ))

        self.combo_sig_interval = QComboBox()
        self.combo_sig_interval.addItem("Every 2 Hours", 2)
        self.combo_sig_interval.addItem("Every 5 Hours", 5)
        self.combo_sig_interval.addItem("Every 12 Hours", 12)
        self.combo_sig_interval.addItem("Every 24 Hours", 24)
        self.combo_sig_interval.currentIndexChanged.connect(self._on_sig_interval_changed)
        c1_lay.addWidget(create_antivirus_option_row(
            "⏱️", "Virus Scanner Update Frequency",
            "Configures the background interval for querying updated threat databases (2, 5, 12, or 24 hours)",
            self.combo_sig_interval
        ))

        btn_cfg_api = QPushButton("Configure Auth-Key")
        btn_cfg_api.clicked.connect(self._dialog_configure_threat_feed_key)
        c1_lay.addWidget(create_antivirus_option_row(
            "🔑", "Threat Intelligence API Key (Abuse.ch)",
            "Optional Auth-Key from auth.abuse.ch for direct MalwareBazaar API access. If blank, high-speed OSINT mirrors are used automatically.",
            btn_cfg_api
        ))

        # Email Client Antivirus Shield Row
        self.chk_email_shield = QCheckBox()
        self.chk_email_shield.setProperty("class", "antivirus-switch")
        self.chk_email_shield.toggled.connect(self._on_email_shield_toggled)

        btn_cfg_email = QPushButton("Configure Clients")
        btn_cfg_email.clicked.connect(self._dialog_configure_email_clients)

        email_ctrl = QWidget()
        ec_lay = QHBoxLayout(email_ctrl)
        ec_lay.setContentsMargins(0, 0, 0, 0)
        ec_lay.setSpacing(8)
        ec_lay.addWidget(btn_cfg_email)
        ec_lay.addWidget(self.chk_email_shield)

        c1_lay.addWidget(create_antivirus_option_row(
            "📧", "Email Client Antivirus Shield",
            "Real-time attachment watchdog guarding Microsoft Outlook, Mozilla Thunderbird, Windows Mail, eM Client & Mailbird",
            email_ctrl
        ))

        # Anti-Exploit & Memory Protection Shield Row
        self.chk_exploit_shield = QCheckBox()
        self.chk_exploit_shield.setProperty("class", "antivirus-switch")
        self.chk_exploit_shield.toggled.connect(self._on_exploit_shield_toggled)

        btn_cfg_exploit = QPushButton("Configure Mitigations")
        btn_cfg_exploit.clicked.connect(self._dialog_configure_exploit_mitigations)

        exploit_ctrl = QWidget()
        exc_lay = QHBoxLayout(exploit_ctrl)
        exc_lay.setContentsMargins(0, 0, 0, 0)
        exc_lay.setSpacing(8)
        exc_lay.addWidget(btn_cfg_exploit)
        exc_lay.addWidget(self.chk_exploit_shield)

        c1_lay.addWidget(create_antivirus_option_row(
            "💥", "Anti-Exploit Protection & Attack Surface Reduction (ASR)",
            "System-wide DEP, ASLR, CFG, SEHOP, 16 Microsoft Defender ASR rules, HVCI Memory Integrity & LSA Protection",
            exploit_ctrl
        ))

        # Windows Defender Coexistence Mode Row
        defender_ctrl = QWidget()
        def_ctrl_lay = QHBoxLayout(defender_ctrl)
        def_ctrl_lay.setContentsMargins(0, 0, 0, 0)
        def_ctrl_lay.setSpacing(8)

        self.combo_defender_mode = QComboBox()
        self.combo_defender_mode.addItem("🛡️ Secondary Antivirus (Passive Background Scanning)", "passive_secondary")
        self.combo_defender_mode.addItem("🚫 Completely Disable Windows Defender Antivirus", "disabled")
        self.combo_defender_mode.addItem("⚡ Co-Active Parallel (Simultaneous Active Shields)", "active_coexist")
        self.combo_defender_mode.currentIndexChanged.connect(self._on_defender_mode_changed)

        self.btn_defender_verify = QPushButton("🔄 Verify")
        self.btn_defender_verify.setToolTip("Re-apply desired coexistence mode, verify real Windows Defender status, and correlate Event Log entries")
        self.btn_defender_verify.clicked.connect(self._verify_and_apply_defender_now)

        self.btn_defender_quick_scan = QPushButton("🔎 Quick Scan")
        self.btn_defender_quick_scan.setToolTip("Run a secondary Windows Defender Quick Scan in the background (ideal for Passive Mode)")
        self.btn_defender_quick_scan.clicked.connect(self._run_defender_secondary_scan)

        self.btn_open_defender_sec = QPushButton("🛡️ Windows Security")
        self.btn_open_defender_sec.setToolTip("Open Windows Security settings to manage Tamper Protection & Defender scanning")
        self.btn_open_defender_sec.clicked.connect(self._open_windows_security_settings)

        def_ctrl_lay.addWidget(self.combo_defender_mode)
        def_ctrl_lay.addWidget(self.btn_defender_verify)
        def_ctrl_lay.addWidget(self.btn_defender_quick_scan)
        def_ctrl_lay.addWidget(self.btn_open_defender_sec)

        c1_lay.addWidget(create_antivirus_option_row(
            "🪟", "Windows Defender Antivirus Coexistence",
            "Choose whether to disable Defender, keep it as secondary passive scanner, or run co-active parallel shields (real live verification + Event Log correlation)",
            defender_ctrl
        ))

        self.lbl_defender_live_status = QLabel("Windows Defender Live Status: Checking...")
        self.lbl_defender_live_status.setProperty("class", "subtitle-text")
        self.lbl_defender_live_status.setStyleSheet("font-size: 11px; padding-left: 38px;")
        self.lbl_defender_live_status.setWordWrap(True)
        c1_lay.addWidget(self.lbl_defender_live_status)

        # Real-Time OS Setting Propagation Row
        self.chk_os_sync = QCheckBox()
        self.chk_os_sync.setProperty("class", "antivirus-switch")
        self.chk_os_sync.toggled.connect(lambda v: self._on_setting_changed("sync_settings_with_windows", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "⚡", "Real-Time Windows OS Setting Propagation",
            "Instantly reflects antivirus, exploit mitigations, and firewall policies in Windows to eliminate duplicate background hooks",
            self.chk_os_sync
        ))

        self.chk_trapnet = QCheckBox()
        self.chk_trapnet.setProperty("class", "antivirus-switch")
        self.chk_trapnet.toggled.connect(lambda v: self._on_setting_changed("honeypot_enabled", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🍯", "TrapNet Active Deception Decoy Ports",
            "Manually starts or stops configured decoy listener emulators (22, 23, 445, 1433, 3306, 3389, 5900) for the current session",
            self.chk_trapnet
        ))

        self.chk_trapnet_autostart = QCheckBox()
        self.chk_trapnet_autostart.setProperty("class", "antivirus-switch")
        self.chk_trapnet_autostart.toggled.connect(lambda v: self._on_setting_changed("honeypot_autostart", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🚀", "Auto-Start Decoy Listener Emulators on App Startup",
            "Automatically starts configured TrapNet decoy listeners and protocol emulators whenever Crazy Alchemy launches (off by default)",
            self.chk_trapnet_autostart
        ))

        self.chk_trapnet_no_loopback = QCheckBox()
        self.chk_trapnet_no_loopback.setProperty("class", "antivirus-switch")
        self.chk_trapnet_no_loopback.toggled.connect(lambda v: self._on_setting_changed("honeypot_exclude_loopback", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🕶️", "Hide TrapNet Decoys from Localhost Scanners",
            "Binds decoy listeners only on network adapters (excluding 127.0.0.1) and silently closes local scanner probes",
            self.chk_trapnet_no_loopback
        ))

        self.chk_trapnet_pause_scans = QCheckBox()
        self.chk_trapnet_pause_scans.setProperty("class", "antivirus-switch")
        self.chk_trapnet_pause_scans.toggled.connect(lambda v: self._on_setting_changed("honeypot_pause_during_scans", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "⏸️", "Auto-Pause TrapNet During Security & Rootkit Scans",
            "Temporarily disarms TrapNet listeners while running built-in rootkit, memory, or malware scans",
            self.chk_trapnet_pause_scans
        ))

        self.chk_chainguard = QCheckBox()
        self.chk_chainguard.setProperty("class", "antivirus-switch")
        self.chk_chainguard.toggled.connect(lambda v: self._on_setting_changed("chainguard_enabled", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🧠", "ChainGuard Process Lineage & LOLBin Detection",
            "Validates parent-child process chains to prevent Office macro weaponization and living-off-the-land proxies",
            self.chk_chainguard
        ))

        self.chk_appprint = QCheckBox()
        self.chk_appprint.setProperty("class", "antivirus-switch")
        self.chk_appprint.toggled.connect(lambda v: self._on_setting_changed("appprint_enabled", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🧬", "AppPrint Network DNA Profiling",
            "Learns statistical behavioral baselines per application and flags anomalous ports or C2 beaconing",
            self.chk_appprint
        ))

        self.chk_aegismind = QCheckBox()
        self.chk_aegismind.setProperty("class", "antivirus-switch")
        self.chk_aegismind.toggled.connect(lambda v: self._on_setting_changed("aegismind_enabled", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🧠", "AegisMind™ AI-Agent & Unknown-Exploit Defense",
            "Detects autonomous exploit loops, payload mutation, indirect syscalls, credential reads, and localhost probing",
            self.chk_aegismind
        ))

        self.chk_aegismind_contain = QCheckBox()
        self.chk_aegismind_contain.setProperty("class", "antivirus-switch")
        self.chk_aegismind_contain.toggled.connect(lambda v: self._on_setting_changed("aegismind_auto_contain", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🛑", "AegisMind™ Automatic Process-Tree Containment",
            "Atomically freezes confirmed multi-phase hostile lineage trees and blocks attacker egress",
            self.chk_aegismind_contain
        ))

        self.chk_aegismind_autolearn = QCheckBox()
        self.chk_aegismind_autolearn.setProperty("class", "antivirus-switch")
        self.chk_aegismind_autolearn.toggled.connect(lambda v: self._on_setting_changed("aegismind_auto_learn", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🧬", "AegisMind™ Continuous Super-Learning (AI Memory & DNA)",
            "Continuously learns behavioral DNA, threat motifs, causal kill-chain transitions, and action outcomes",
            self.chk_aegismind_autolearn
        ))

        self.chk_aegismind_training = QCheckBox()
        self.chk_aegismind_training.setProperty("class", "antivirus-switch")
        self.chk_aegismind_training.toggled.connect(lambda v: self._on_setting_changed("aegismind_training_mode", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🧪", "AegisMind™ Training Sandbox (Audit-Only Mode)",
            "Assesses and learns threats with deep inspection without automatically freezing or blocking processes",
            self.chk_aegismind_training
        ))

        self.chk_aegismind_stackwalk = QCheckBox()
        self.chk_aegismind_stackwalk.setProperty("class", "antivirus-switch")
        self.chk_aegismind_stackwalk.toggled.connect(lambda v: self._on_setting_changed("aegismind_stackwalk_enabled", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🔬", "AegisMind™ Indirect-Syscall Call-Stack Auditor",
            "Audits suspended thread call stacks ([RSP]) to catch unbacked execution and indirect syscall gadgets",
            self.chk_aegismind_stackwalk
        ))

        self.chk_aegismind_decoy = QCheckBox()
        self.chk_aegismind_decoy.setProperty("class", "antivirus-switch")
        self.chk_aegismind_decoy.toggled.connect(lambda v: self._on_setting_changed("aegismind_localhost_decoy", v))
        c1_lay.addWidget(create_antivirus_option_row(
            "🪤", "AegisMind™ Phantom Localhost MCP/Admin Decoy",
            "Runs an unadvertised loopback trap poisoning rogue AI agents with CanaryPoison replay tokens",
            self.chk_aegismind_decoy
        ))

        am_know_ctrl = QWidget()
        am_know_lay = QHBoxLayout(am_know_ctrl)
        am_know_lay.setContentsMargins(0, 0, 0, 0)
        am_know_lay.setSpacing(8)
        btn_am_export = QPushButton("📤 Export Knowledge")
        btn_am_export.setToolTip("Export all collected AegisMind™ concepts, DNA profiles, episodes, transitions, policy & safe baselines")
        btn_am_export.clicked.connect(self._export_aegismind_knowledge)
        btn_am_import = QPushButton("📥 Import Knowledge")
        btn_am_import.setToolTip("Import a previously exported AegisMind™ knowledge bundle (merge or replace)")
        btn_am_import.clicked.connect(self._import_aegismind_knowledge)
        am_know_lay.addWidget(btn_am_export)
        am_know_lay.addWidget(btn_am_import)
        c1_lay.addWidget(create_antivirus_option_row(
            "💾", "AegisMind™ Knowledge Backup & Restore",
            "Export collected AI memory, behavioral DNA, episodes, Markov graph, policy outcomes & baselines to JSON for later import",
            am_know_ctrl
        ))

        self.chk_darkweb = QCheckBox()
        self.chk_darkweb.setProperty("class", "antivirus-switch")
        self.chk_darkweb.toggled.connect(self._on_darkweb_toggled)

        btn_cfg_darkweb = QPushButton("Manage Monitored Emails")
        btn_cfg_darkweb.clicked.connect(self._dialog_configure_darkweb_emails)

        darkweb_ctrl = QWidget()
        dwc_lay = QHBoxLayout(darkweb_ctrl)
        dwc_lay.setContentsMargins(0, 0, 0, 0)
        dwc_lay.setSpacing(8)
        dwc_lay.addWidget(btn_cfg_darkweb)
        dwc_lay.addWidget(self.chk_darkweb)

        c1_lay.addWidget(create_antivirus_option_row(
            "🕵️", "DarkWeb Identity & Breach Intelligence Shield",
            "Monitors up to 999 corporate and personal email addresses against live dark web credential dumps",
            darkweb_ctrl
        ))

        self.chk_icmp = QCheckBox()
        self.chk_icmp.setProperty("class", "antivirus-switch")
        self.chk_icmp.toggled.connect(self._on_icmp_toggled)
        c1_lay.addWidget(create_antivirus_option_row(
            "🛑", "Stealth Mode (Drop ICMP Echo Pings)",
            "Drops inbound ICMP ping echo requests across all Windows network adapters for network invisibility",
            self.chk_icmp
        ))

        self.chk_guest_lock = QCheckBox()
        self.chk_guest_lock.setProperty("class", "antivirus-switch")
        self.chk_guest_lock.toggled.connect(self._on_guest_lock_toggled)
        c1_lay.addWidget(create_antivirus_option_row(
            "🔒", "All-Users Tray & Guest Admin Password Lock",
            "Shows Crazy Alchemy tray icon on all user & Guest accounts and requires Administrator password for any changes under Guest accounts",
            self.chk_guest_lock
        ))

        layout.addWidget(c1)

        # ── Card 1.5: Web Browser Protection & Crazy-Style AdBlock Extension ──
        c_browser = QFrame()
        c_browser.setProperty("class", "stat-card")
        c_browser_lay = QVBoxLayout(c_browser)
        c_browser_lay.setSpacing(10)

        # Header Row
        b_hdr_lay = QHBoxLayout()
        b_title_v = QVBoxLayout()
        c_browser_title = QLabel("🌐 Web Browser Protection & Crazy-Style AdBlock")
        c_browser_title.setStyleSheet("font-size: 15px; font-weight: bold;")
        c_browser_desc = QLabel(
            "Integrated browser shield for Brave, Microsoft Edge, Google Chrome, "
            "Mozilla Firefox, Opera, and Vivaldi. Intercepts web malware, phishing, and blocks intrusive ads."
        )
        c_browser_desc.setProperty("class", "subtitle-text")
        b_title_v.addWidget(c_browser_title)
        b_title_v.addWidget(c_browser_desc)
        b_hdr_lay.addLayout(b_title_v, stretch=1)

        self.btn_open_ext_dir = QPushButton("📂 Open Extension Folder")
        self.btn_open_ext_dir.clicked.connect(self._open_extension_dir)
        b_hdr_lay.addWidget(self.btn_open_ext_dir)

        self.btn_ext_guide = QPushButton("📖 Setup Guide")
        self.btn_ext_guide.setProperty("class", "suggested-action")
        self.btn_ext_guide.clicked.connect(self._dialog_browser_extension_guide)
        b_hdr_lay.addWidget(self.btn_ext_guide)

        c_browser_lay.addLayout(b_hdr_lay)

        # Status / Telemetry Strip
        b_status_strip = QHBoxLayout()
        self.lbl_browser_bridge_status = QLabel("🟢 Companion Bridge: Active on 127.0.0.1:49211")
        self.lbl_browser_bridge_status.setStyleSheet("font-size: 12px; color: #81c784; background-color: #1b2e22; border-radius: 4px; padding: 4px 8px; font-weight: bold;")
        b_status_strip.addWidget(self.lbl_browser_bridge_status)

        self.lbl_browser_stats = QLabel("🛡️ Threats Intercepted: 0 | 🚫 Ads & Trackers Neutralized: 0")
        self.lbl_browser_stats.setStyleSheet("font-size: 12px; color: #64b5f6; background-color: #1a2736; border-radius: 4px; padding: 4px 8px;")
        b_status_strip.addWidget(self.lbl_browser_stats)
        b_status_strip.addStretch(1)
        c_browser_lay.addLayout(b_status_strip)

        # Option Switches
        self.chk_browser_malware = QCheckBox()
        self.chk_browser_malware.setProperty("class", "antivirus-switch")
        self.chk_browser_malware.toggled.connect(lambda v: self._on_browser_setting_changed("browser_malware_protection", v))
        c_browser_lay.addWidget(create_antivirus_option_row(
            "🛡️", "Browser Malware, Phishing & Crypto-Drainer Defense",
            "Real-time URL interceptor querying Crazy Alchemy threat intelligence to drop malware downloads, infostealers, and fake logins",
            self.chk_browser_malware
        ))

        # Abuse.ch Live Malware & C2 Domain Interception
        self.chk_browser_abuse_ch = QCheckBox()
        self.chk_browser_abuse_ch.setProperty("class", "antivirus-switch")
        self.chk_browser_abuse_ch.toggled.connect(lambda v: self._on_browser_setting_changed("browser_abuse_ch_domain_block", v))

        btn_sync_abuse = QPushButton("🔄 Sync Feeds")
        btn_sync_abuse.setToolTip("Synchronize latest Abuse.ch ThreatFox & URLhaus malware domains now")
        btn_sync_abuse.clicked.connect(self._sync_abuse_ch_domains_now)

        btn_key = QPushButton("🔑 Auth-Key")
        btn_key.setToolTip("Configure shared Abuse.ch / MalwareBazaar Auth-Key")
        btn_key.clicked.connect(self._dialog_configure_threat_feed_key)

        abuse_ctrl = QWidget()
        ac_lay = QHBoxLayout(abuse_ctrl)
        ac_lay.setContentsMargins(0, 0, 0, 0)
        ac_lay.setSpacing(6)
        ac_lay.addWidget(btn_sync_abuse)
        ac_lay.addWidget(btn_key)
        ac_lay.addWidget(self.chk_browser_abuse_ch)

        c_browser_lay.addWidget(create_antivirus_option_row(
            "🛑", "Abuse.ch Live Malware & C2 Domain Interception",
            "Blocks malicious C2, infostealer, and malware domains from Abuse.ch (ThreatFox / URLhaus / MalwareBazaar) using your shared Auth-Key or community threat feeds",
            abuse_ctrl
        ))

        self.chk_browser_adblock = QCheckBox()
        self.chk_browser_adblock.setProperty("class", "antivirus-switch")
        self.chk_browser_adblock.toggled.connect(lambda v: self._on_browser_setting_changed("browser_adblock", v))
        c_browser_lay.addWidget(create_antivirus_option_row(
            "🛡️", "Crazy-Style Ultra-Fast Ad & Tracker Blocker",
            "Blocks ad networks (DoubleClick, AdSense, Outbrain, Taboola), telemetry tracking pixels, and banner clutter via network and cosmetic filtering",
            self.chk_browser_adblock
        ))

        self.chk_browser_miner = QCheckBox()
        self.chk_browser_miner.setProperty("class", "antivirus-switch")
        self.chk_browser_miner.toggled.connect(lambda v: self._on_browser_setting_changed("browser_miner_block", v))
        c_browser_lay.addWidget(create_antivirus_option_row(
            "⛏️", "Anti-Cryptojacking & WebAssembly CoinMiner Defense",
            "Detects and terminates in-page cryptominers (CoinHive, CryptoLoot, WebMine) to protect CPU and battery",
            self.chk_browser_miner
        ))

        self.chk_telemetry_protection = QCheckBox()
        self.chk_telemetry_protection.setProperty("class", "antivirus-switch")
        self.chk_telemetry_protection.toggled.connect(lambda v: self._on_browser_setting_changed("telemetry_protection_enabled", v))
        c_browser_lay.addWidget(create_antivirus_option_row(
            "📡", "Telemetry Shield Protection & Audit Attribution",
            "Blocks Windows diagnostic beacons, vendor telemetry SDKs, and tracking pixels while flagging exposed vs protected telemetry in Audit Enterprise",
            self.chk_telemetry_protection
        ))

        # Browser Deploy Table / List Header with Re-Scan Button
        b_table_hdr_frame = QFrame()
        b_table_hdr_lay = QHBoxLayout(b_table_hdr_frame)
        b_table_hdr_lay.setContentsMargins(0, 8, 0, 4)

        lbl_inst_hdr = QLabel("<b>Supported Web Browsers (1-Click Setup & Launch):</b>")
        lbl_inst_hdr.setStyleSheet("font-size: 13px; font-weight: bold; color: #e6edf3;")
        b_table_hdr_lay.addWidget(lbl_inst_hdr)

        self.lbl_browser_summary = QLabel()
        self.lbl_browser_summary.setStyleSheet("font-size: 11px; color: #8b949e; margin-left: 6px;")
        b_table_hdr_lay.addWidget(self.lbl_browser_summary)

        b_table_hdr_lay.addStretch(1)

        btn_rescan_browsers = QPushButton("🔄 Re-Scan Browsers")
        btn_rescan_browsers.setToolTip("Re-scan system and Windows Registry for newly installed web browsers")
        btn_rescan_browsers.setStyleSheet(
            "QPushButton { background-color: #21262d; color: #c9d1d9; border: 1px solid #30363d; border-radius: 4px; padding: 4px 10px; font-size: 11px; font-weight: bold; }"
            "QPushButton:hover { background-color: #30363d; color: #ffffff; border-color: #8b949e; }"
        )
        btn_rescan_browsers.clicked.connect(self._populate_browser_rows_async)
        b_table_hdr_lay.addWidget(btn_rescan_browsers)

        c_browser_lay.addWidget(b_table_hdr_frame)

        self.browser_list_frame = QFrame()
        self.browser_list_frame.setStyleSheet("background-color: #151b23; border: 1px solid #30363d; border-radius: 6px; padding: 6px;")
        self.browser_list_lay = QVBoxLayout(self.browser_list_frame)
        self.browser_list_lay.setSpacing(6)
        c_browser_lay.addWidget(self.browser_list_frame)

        lbl_loading_browsers = QLabel("⏳ Detecting installed browsers...")
        lbl_loading_browsers.setProperty("class", "subtitle-text")
        self.browser_list_lay.addWidget(lbl_loading_browsers)

        layout.addWidget(c_browser)

        # ── Card 2: Application Startup & System Integration ──
        c2 = QFrame()
        c2.setProperty("class", "stat-card")
        c2_lay = QVBoxLayout(c2)
        c2_lay.setSpacing(8)
        c2_title = QLabel("⚙️ Application Startup & System Integration")
        c2_title.setStyleSheet("font-size: 14px; font-weight: bold; margin-bottom: 6px;")
        c2_lay.addWidget(c2_title)

        self.chk_start_system = QCheckBox()
        self.chk_start_system.setProperty("class", "antivirus-switch")
        self.chk_start_system.toggled.connect(self._on_start_system_toggled)
        c2_lay.addWidget(create_antivirus_option_row(
            "🚀", "Start Automatically with Windows (Autostart)",
            "Automatically launches Crazy Alchemy upon Windows sign-in (Task Scheduler / Windows Run registry)",
            self.chk_start_system
        ))

        self.lbl_autostart_status = QLabel("Windows Autostart Status: Checking...")
        self.lbl_autostart_status.setProperty("class", "subtitle-text")
        self.lbl_autostart_status.setStyleSheet("font-size: 11px; margin-left: 48px;")
        c2_lay.addWidget(self.lbl_autostart_status)

        self.chk_start_minimized = QCheckBox()
        self.chk_start_minimized.setProperty("class", "antivirus-switch")
        self.chk_start_minimized.toggled.connect(lambda v: self._on_setting_changed("start_minimized", v))
        c2_lay.addWidget(create_antivirus_option_row(
            "📥", "Start Minimized to System Tray",
            "Launches silently into the Windows notification area on startup without displaying the main window",
            self.chk_start_minimized
        ))

        self.chk_close_tray = QCheckBox()
        self.chk_close_tray.setProperty("class", "antivirus-switch")
        self.chk_close_tray.toggled.connect(lambda v: self._on_setting_changed("close_to_tray", v))
        c2_lay.addWidget(create_antivirus_option_row(
            "🗔", "Close to Notification Tray",
            "Keeps firewall rules, file shield, and deception traps active in background when window is closed",
            self.chk_close_tray
        ))

        self.chk_autorefresh = QCheckBox()
        self.chk_autorefresh.setProperty("class", "antivirus-switch")
        self.chk_autorefresh.toggled.connect(self._on_autorefresh_toggled)
        c2_lay.addWidget(create_antivirus_option_row(
            "📊", "Continuous Background Diagnostics Refresh",
            "Automatically polls Windows socket telemetry, active connections, and bandwidth every 4 seconds",
            self.chk_autorefresh
        ))

        self.chk_plugins_enabled = QCheckBox()
        self.chk_plugins_enabled.setProperty("class", "antivirus-switch")
        self.chk_plugins_enabled.toggled.connect(self._on_plugins_enabled_toggled)

        btn_manage_plugins = QPushButton("Manage Plugins")
        btn_manage_plugins.clicked.connect(lambda: self.main_win.navigate_to("plugins") if hasattr(self.main_win, "navigate_to") else None)

        plugins_ctrl = QWidget()
        pc_lay = QHBoxLayout(plugins_ctrl)
        pc_lay.setContentsMargins(0, 0, 0, 0)
        pc_lay.setSpacing(8)
        pc_lay.addWidget(btn_manage_plugins)
        pc_lay.addWidget(self.chk_plugins_enabled)

        c2_lay.addWidget(create_antivirus_option_row(
            "🧩", "Enable Plugin & Extension Runtime",
            "Allows SHA-256 verified Crazy Alchemy plugins to load, observe hooks, and render custom UI panels",
            plugins_ctrl
        ))

        self.chk_plugins_autoload = QCheckBox()
        self.chk_plugins_autoload.setProperty("class", "antivirus-switch")
        self.chk_plugins_autoload.toggled.connect(lambda v: self._on_setting_changed("plugins_auto_load", v))
        c2_lay.addWidget(create_antivirus_option_row(
            "🔌", "Auto-Load Enabled Plugins on Startup",
            "Automatically activates enabled, verified plugins when Crazy Alchemy launches",
            self.chk_plugins_autoload
        ))

        layout.addWidget(c2)

        # ── Card 3: Policy Management & System Cache Flush ──
        c3 = QFrame()
        c3.setProperty("class", "stat-card")
        c3_lay = QVBoxLayout(c3)
        c3_lay.setSpacing(8)
        c3_title = QLabel("💾 Policy Management & Diagnostics")
        c3_title.setStyleSheet("font-size: 14px; font-weight: bold; margin-bottom: 6px;")
        c3_lay.addWidget(c3_title)

        btn_backup = QPushButton("💾 Export Policy")
        btn_backup.clicked.connect(self._backup_rules)
        c3_lay.addWidget(create_antivirus_option_row(
            "💾", "Backup Windows Firewall Policy (.wfw)",
            "Exports complete active Windows Defender firewall rules to an encrypted portable backup file",
            btn_backup
        ))

        btn_restore = QPushButton("📂 Import Policy")
        btn_restore.clicked.connect(self._restore_rules)
        c3_lay.addWidget(create_antivirus_option_row(
            "📂", "Restore Windows Firewall Policy (.wfw)",
            "Imports and applies firewall rules and profiles from a previously exported .wfw backup archive",
            btn_restore
        ))

        btn_flush = QPushButton("🧹 Flush Caches")
        btn_flush.clicked.connect(self._flush_caches)
        c3_lay.addWidget(create_antivirus_option_row(
            "🧹", "Flush DNS Resolver & ARP Caches",
            "Clears the Windows DNS resolver cache (ipconfig /flushdns) and resets the ARP neighbor discovery table",
            btn_flush
        ))

        btn_offline = QPushButton("🔄 Schedule Scan")
        btn_offline.setProperty("class", "suggested-action")
        btn_offline.clicked.connect(self._dialog_offline_scan)
        c3_lay.addWidget(create_antivirus_option_row(
            "🔄", "Microsoft Defender-Style Offline Reboot Scan",
            "Schedule an isolated pre-boot scan on next Windows restart to locate and disinfect deeply rooted malware",
            btn_offline
        ))

        self.btn_factory_reset = QPushButton("↺ Reset Everything to Defaults")
        self.btn_factory_reset.setProperty("class", "destructive-action")
        self.btn_factory_reset.setToolTip(
            "Restore factory default settings, Home profile, clean firewall posture, "
            "default theme, Gibson 3D filters, and clear all Audit/Telemetry/Log history"
        )
        self.btn_factory_reset.clicked.connect(self._on_factory_reset_clicked)
        c3_lay.addWidget(create_antivirus_option_row(
            "↺", "Factory Reset Application to First-Launch Defaults",
            "Wipes custom rules, blocked IPs, Audit Enterprise DB, Telemetry overrides, and restores initial setup",
            self.btn_factory_reset
        ))

        layout.addWidget(c3)

        layout.addStretch()
        self.setWidget(container)

    def _dialog_offline_scan(self):
        if "antivirus" in self.main_win.pages and hasattr(self.main_win.pages["antivirus"], "_dialog_offline_scan"):
            self.main_win.pages["antivirus"]._dialog_offline_scan()

    def _on_factory_reset_clicked(self):
        if hasattr(self.main_win, "factory_reset_to_defaults"):
            self.main_win.factory_reset_to_defaults(confirm=True)

    def _on_theme_changed(self, index: int):
        theme_val = self.combo_theme.currentData()
        if not theme_val:
            return
        if hasattr(self.main_win, "apply_theme"):
            if not self.main_win.apply_theme(theme_val, save_preference=True):
                self.refresh()
                return
        else:
            if not self.main_win.authorize_admin_change("change visual theme"):
                self.refresh()
                return
            self.profiles.update_settings({"theme": theme_val})
            self.main_win.fw_logger.log_event("theme_changed", "info", f"Visual theme set to: {theme_val}")

    def _dispatch_config_changed(self, updates: Dict[str, Any]):
        if hasattr(self.main_win, "dispatch_plugin_hook"):
            self.main_win.dispatch_plugin_hook("on_config_changed", dict(updates))
        elif getattr(self.main_win, "plugin_manager", None):
            try:
                self.main_win.plugin_manager.dispatch_hook("on_config_changed", dict(updates))
            except Exception:
                pass

    def _on_plugins_enabled_toggled(self, checked: bool):
        if not self._on_setting_changed("plugins_enabled", bool(checked)):
            return
        pm = getattr(self.main_win, "plugin_manager", None)
        if pm:
            try:
                if checked:
                    auto_load = bool(self.profiles.get_setting("plugins_auto_load", True))
                    pm.discover_plugins(auto_load_enabled=auto_load)
                else:
                    pm.shutdown_all()
            except Exception as exc:
                logger.debug(f"Plugin runtime toggle notice: {exc}")
        pg = get_loaded_page(self.main_win, "plugins")
        if pg and hasattr(pg, "refresh"):
            pg._render_sig = None
            pg.refresh()
        self.refresh()

    def _on_setting_changed(self, key: str, val: Any) -> bool:
        if not self.main_win.authorize_admin_change(f"change setting '{key}'"):
            self.refresh()
            return False
        self.profiles.update_settings({key: val})
        self.main_win.fw_logger.log_event("setting_changed", "info", f"Configuration setting updated: {key} = {val}")
        self._dispatch_config_changed({key: val})

        # Propagate setting directly into Windows OS to prevent double running / conflicts
        if self.profiles.get_setting("sync_settings_with_windows", True):
            if hasattr(self.main_win, 'defender_mgr') and self.main_win.defender_mgr:
                self.main_win.defender_mgr.propagate_setting(
                    key, val,
                    fw_core=self.main_win.fw_core,
                    exploit_shield=getattr(self.main_win, 'exploit_shield', None),
                    profiles=self.profiles
                )

        # Live engine control
        if key == "realtime_antivirus":
            shield = getattr(self.main_win, 'realtime_shield', None)
            if val:
                if shield is None and getattr(self.main_win, 'av_engine', None) is not None:
                    from backend.realtime_shield import RealtimeShield
                    def _on_rt_threat(t):
                        self.main_win.fw_logger.log_event(
                            "threat_shield", "critical", f"Shield quarantined: {t.threat_name}"
                        )
                        if hasattr(self.main_win, "dispatch_plugin_hook"):
                            self.main_win.dispatch_plugin_hook("on_threat_detected", t)
                        am_eng = getattr(self.main_win, "aegismind_engine", None)
                        if am_eng is not None and hasattr(am_eng, "ingest_external_signal"):
                            try:
                                am_eng.ingest_external_signal(
                                    source_engine="RealtimeShield",
                                    signal_type="AV.SignatureOrYaraHit",
                                    phase="P2_PAYLOAD_MUTATION",
                                    weight=0.90,
                                    pid=int(getattr(t, "pid", 0) or 0),
                                    process_name=str(getattr(t, "file_name", "") or ""),
                                    file_path=str(getattr(t, "file_path", "") or ""),
                                    details=f"RealtimeShield hit {t.threat_name}",
                                    confirmed_malicious=True,
                                )
                            except Exception:
                                pass
                    shield = RealtimeShield(
                        self.main_win.av_engine,
                        on_threat_cb=_on_rt_threat,
                    )
                    self.main_win.realtime_shield = shield
                if shield and not getattr(shield, "is_running", False):
                    shield.start()
            elif shield and getattr(shield, "is_running", False):
                shield.stop()

        if key == "chainguard_enabled" and hasattr(self.main_win, 'chainguard_engine'):
            cg = self.main_win.chainguard_engine
            if cg:
                if val:
                    cg.start()
                else:
                    cg.stop()

        if key == "appprint_enabled" and hasattr(self.main_win, 'appprint_engine'):
            ap = self.main_win.appprint_engine
            if ap:
                if val:
                    ap.start()
                else:
                    ap.stop()

        if key == "aegismind_enabled" and hasattr(self.main_win, 'aegismind_engine'):
            am = self.main_win.aegismind_engine
            if am:
                am.set_enabled(bool(val))
                if val and not am.is_running():
                    am.start()
                elif not val and am.is_running():
                    am.stop()

        if key == "aegismind_auto_contain" and hasattr(self.main_win, 'aegismind_engine'):
            am = self.main_win.aegismind_engine
            if am:
                am.set_auto_contain(bool(val))

        if key == "aegismind_auto_learn" and hasattr(self.main_win, 'aegismind_engine'):
            am = self.main_win.aegismind_engine
            if am and hasattr(am, 'set_auto_learn'):
                am.set_auto_learn(bool(val))

        if key == "aegismind_training_mode" and hasattr(self.main_win, 'aegismind_engine'):
            am = self.main_win.aegismind_engine
            if am and hasattr(am, 'set_training_mode'):
                am.set_training_mode(bool(val))

        if key == "aegismind_stackwalk_enabled" and hasattr(self.main_win, 'aegismind_engine'):
            am = self.main_win.aegismind_engine
            if am and hasattr(am, 'set_stackwalk_enabled'):
                am.set_stackwalk_enabled(bool(val))

        if key == "aegismind_localhost_decoy" and hasattr(self.main_win, 'aegismind_engine'):
            am = self.main_win.aegismind_engine
            if am and hasattr(am, 'set_localhost_decoy_enabled'):
                am.set_localhost_decoy_enabled(bool(val))

        if key == "start_minimized" and self.profiles.get_setting("start_with_system", True):
            try:
                from backend.profiles_win import set_autostart_registry
                set_autostart_registry(True, start_minimized=bool(val))
            except Exception:
                pass

        if key == "honeypot_enabled" and hasattr(self.main_win, 'honeypot_mgr'):
            hp = self.main_win.honeypot_mgr
            if hp:
                if val:
                    hp.start()
                elif hp.is_running():
                    hp.stop()

        if key == "honeypot_exclude_loopback" and hasattr(self.main_win, 'honeypot_mgr'):
            hp = self.main_win.honeypot_mgr
            if hp and hasattr(hp, 'set_exclude_loopback'):
                hp.set_exclude_loopback(bool(val))
        return True

    def _on_guest_lock_toggled(self, checked: bool):
        if not self.main_win.authorize_admin_change("change All-Users & Guest Admin Password Lock policy"):
            self.refresh()
            return
        try:
            from backend.admin_auth import set_install_guest_lock_policy, is_current_user_admin_member
            if not is_current_user_admin_member():
                QMessageBox.warning(
                    self, "Administrator Account Required",
                    "Changing the machine-wide All-Users Guest Lock policy requires an Administrator session."
                )
                self.refresh()
                return
            ok = set_install_guest_lock_policy(bool(checked), installer_admin=os.environ.get("USERNAME", ""))
            if ok:
                from backend.elevation_win import register_all_users_tray_autostart, clean_non_elevated_autostart_entries
                if checked:
                    register_all_users_tray_autostart()
                else:
                    clean_non_elevated_autostart_entries()
                self.main_win.fw_logger.log_event(
                    "guest_lock_changed", "info",
                    f"All-Users & Guest Admin Password Lock {'enabled' if checked else 'disabled'}"
                )
            else:
                QMessageBox.warning(self, "Policy Update Failed", "Could not update HKLM machine policy. Run as Administrator.")
                self.refresh()
        except Exception as e:
            logger.debug(f"Guest lock toggle notice: {e}")
            self.refresh()

    def _open_windows_security_settings(self):
        """Launches Windows Security Threat & Tamper Protection settings directly."""
        try:
            from backend.defender_manager import open_tamper_protection_settings
            open_tamper_protection_settings()
        except Exception as e:
            QMessageBox.warning(self, "Windows Security", f"Could not launch Windows Security: {e}")

    def _verify_and_apply_defender_now(self):
        if not self.main_win.authorize_admin_change("verify and re-apply Windows Defender coexistence mode"):
            return
        mgr = getattr(self.main_win, "defender_mgr", None)
        if not mgr:
            QMessageBox.information(self, "Windows Defender", "Windows Defender Manager is not available.")
            return
        desired = self.combo_defender_mode.currentData() or self.profiles.get_setting("defender_coexistence_mode", "passive_secondary")
        mgr.set_defender_mode(desired, verify=True)
        ev_cnt = mgr.correlate_events_once() if hasattr(mgr, "correlate_events_once") else 0
        res = mgr.get_last_apply_result() if hasattr(mgr, "get_last_apply_result") else {}
        self._update_defender_status_label(mgr.get_correlation_snapshot() if hasattr(mgr, "get_correlation_snapshot") else None)
        QMessageBox.information(
            self,
            "Windows Defender Verification",
            f"Desired Mode: {desired}\n"
            f"Actual Effective Mode: {res.get('actual_effective_mode', 'unknown')}\n"
            f"Sync State: {res.get('sync_state', 'unknown')}\n"
            f"AMRunningMode: {res.get('am_running_mode', 'Unknown')}\n"
            f"Real-Time Shield: {'ON' if res.get('realtime_protection_enabled', True) else 'OFF'}\n"
            f"Behavior Monitoring: {'ON' if res.get('behavior_monitor_enabled', True) else 'OFF'}\n"
            f"Tamper Protection: {'ON' if res.get('tamper_protection_active', False) else 'OFF'}\n"
            f"Exclusions Verified: {'Yes' if res.get('exclusions_verified') else 'No'} (missing: {res.get('missing_exclusions_count', 0)})\n"
            f"New Correlated Events: {ev_cnt}\n\n"
            f"{res.get('guidance', '')}"
        )

    def _run_defender_secondary_scan(self):
        mgr = getattr(self.main_win, "defender_mgr", None)
        if not mgr or not hasattr(mgr, "run_secondary_quick_scan"):
            QMessageBox.information(self, "Windows Defender", "Secondary scan is unavailable.")
            return
        started = mgr.run_secondary_quick_scan()
        if started:
            QMessageBox.information(
                self,
                "Secondary Quick Scan Started",
                "Windows Defender secondary Quick Scan is running in the background.\n"
                "Any detections will be automatically correlated into AegisMind, Enterprise Audit, and Event Log."
            )
            self._update_defender_status_label()
        else:
            QMessageBox.information(self, "Scan Already Running", "A Windows Defender secondary scan is already in progress.")

    def _update_defender_status_label(self, live: Optional[Dict[str, Any]] = None):
        if not HAS_PYQT6 or not hasattr(self, "lbl_defender_live_status"):
            return
        mgr = getattr(self.main_win, 'defender_mgr', None)
        if not mgr:
            self.lbl_defender_live_status.setText("Windows Defender Manager: Unavailable")
            return
        st = live if (live is not None and "sync_state" in live) else (
            mgr.get_correlation_snapshot() if hasattr(mgr, "get_correlation_snapshot") else mgr.get_status()
        )
        tp = bool(st.get("tamper_protection_active", False))
        am = st.get("am_running_mode", "Unknown")
        rt = bool(st.get("realtime_monitoring", st.get("realtime_protection_enabled", True)))
        bm = bool(st.get("behavior_monitoring", st.get("behavior_monitor_enabled", True)))
        desired = st.get("desired_mode") or getattr(mgr, "_current_mode", "passive_secondary")
        sync_state = st.get("sync_state", "unknown")
        ev_corr = int(st.get("events_correlated", 0) or 0)
        excl_ok = bool(st.get("exclusions_verified", False))
        guidance = str(st.get("guidance", "") or "")
        sync_badge = {
            "synced": "✅ Synced",
            "active_rtp_off_passive_pending": "🟡 RTP Off (Passive Pending WSC/Reboot)",
            "pending_tamper_protection": "🟠 Waiting for Tamper Protection Off (Auto-Apply Armed)",
            "pending_service_refresh": "🟡 Pending Refresh / Reboot",
            "requires_admin": "🔒 Requires Admin",
            "manual_enable_required": "🟠 Enable RTP in Windows Security",
            "partial": "🟡 Partial",
            "drift_detected": "🔴 Drift Detected",
        }.get(sync_state, f"ℹ️ {sync_state}")
        rt_txt = "ON" if rt else "OFF"
        bm_txt = "ON" if bm else "OFF"
        tp_txt = "ON" if tp else "OFF"
        excl_txt = "OK" if excl_ok else "Pending"
        scan_txt = " • 🔎 Scan Running" if st.get("scan_in_progress") else ""
        base_line = (
            f"{sync_badge} | Desired: {desired} • AM Mode: {am} • RTP: {rt_txt} • BM: {bm_txt} • "
            f"TP: {tp_txt} • Exclusions: {excl_txt} • Correlated: {ev_corr}{scan_txt}"
        )
        if guidance and sync_state != "synced":
            base_line += f"\n↳ {guidance}"
        self.lbl_defender_live_status.setText(base_line)

    def _prompt_tamper_protection_flow(self, target_mode: str, mode_label: str):
        from backend.defender_manager import open_tamper_protection_settings
        mgr = getattr(self.main_win, 'defender_mgr', None)
        res_prev = mgr.get_last_apply_result() if (mgr and hasattr(mgr, "get_last_apply_result")) else {}
        excl_note = (
            "Mutual AV & ASR exclusions have been applied."
            if res_prev.get("exclusions_verified")
            else "Mutual AV & ASR exclusions were queued (some entries still require elevation/refresh)."
        )
        box = QMessageBox(self)
        box.setWindowTitle("Windows Defender — Tamper Protection Active")
        box.setIcon(QMessageBox.Icon.Warning)
        box.setText(
            "<h3>⚠️ Tamper Protection is Currently ON</h3>"
            "<p>Windows 10/11 Tamper Protection (enforced by Microsoft) blocks third-party software from "
            f"changing Defender Real-Time scanning for <b>{mode_label}</b> while Tamper Protection is <b>On</b>.</p>"
            f"<p>Crazy Alchemy did <b>not</b> write blocked disablement policies (to avoid Event ID 5013 tampering alarms). {excl_note}</p>"
            "<p><b>Auto-Apply is ARMED:</b> The moment you switch <b>Tamper Protection</b> to <b>Off</b> in Windows Security, "
            "Crazy Alchemy automatically detects it and enforces this mode — or click <b>'✅ Confirm & Apply'</b> below right away.</p>"
            "<ol>"
            "<li>Click <b>'🛡️ Open Windows Security'</b> below.</li>"
            "<li>Switch <b>'Tamper Protection'</b> to <b>Off</b>.</li>"
            "<li>Click <b>'✅ Confirm & Apply'</b> to verify live status immediately.</li>"
            "</ol>"
        )
        btn_open = box.addButton("🛡️ Open Windows Security", QMessageBox.ButtonRole.ActionRole)
        btn_apply = box.addButton("✅ Confirm & Apply", QMessageBox.ButtonRole.AcceptRole)
        box.addButton("Keep Waiting (Auto-Apply)", QMessageBox.ButtonRole.RejectRole)
        box.exec()

        clicked = box.clickedButton()
        if clicked == btn_open:
            open_tamper_protection_settings()
            verify_box = QMessageBox(self)
            verify_box.setWindowTitle("Confirm Tamper Protection Status")
            verify_box.setIcon(QMessageBox.Icon.Information)
            verify_box.setText(
                "After toggling 'Tamper Protection' to Off in the Windows Security window, "
                f"click 'Apply Now' to verify and apply {mode_label} immediately "
                "(or close to let the background watcher auto-apply it)."
            )
            btn_v_apply = verify_box.addButton("Apply Now", QMessageBox.ButtonRole.AcceptRole)
            verify_box.addButton("Auto-Apply in Background", QMessageBox.ButtonRole.RejectRole)
            verify_box.exec()
            if verify_box.clickedButton() != btn_v_apply:
                return
        elif clicked != btn_apply:
            return

        if mgr:
            mgr.set_defender_mode(target_mode, verify=True)
            res = mgr.get_last_apply_result() if hasattr(mgr, "get_last_apply_result") else {}
            self._update_defender_status_label(mgr.get_correlation_snapshot() if hasattr(mgr, "get_correlation_snapshot") else None)
            sync_state = res.get("sync_state", "unknown")
            if sync_state in ("synced", "active_rtp_off_passive_pending"):
                QMessageBox.information(
                    self, f"{mode_label} Applied",
                    f"✅ {mode_label} applied & verified!\n\n"
                    f"AMRunningMode: {res.get('am_running_mode', 'Unknown')}\n"
                    f"Real-Time Protection: {'ON' if res.get('realtime_protection_enabled', True) else 'OFF'}\n\n"
                    f"{res.get('guidance', '')}"
                )
            else:
                QMessageBox.information(
                    self, "Windows Defender Status",
                    f"Current Sync State: {sync_state}\n"
                    f"AMRunningMode: {res.get('am_running_mode', 'Unknown')}\n"
                    f"Real-Time Protection: {'ON' if res.get('realtime_protection_enabled', True) else 'OFF'}\n"
                    f"Tamper Protection: {'ON' if res.get('tamper_protection_active', False) else 'OFF'}\n\n"
                    f"{res.get('guidance', '')}"
                )

    def _on_defender_mode_changed(self, index: int):
        val = self.combo_defender_mode.currentData()
        if not val:
            return
        if not self.main_win.authorize_admin_change(f"change Windows Defender coexistence mode to '{val}'"):
            self.refresh()
            return

        self.profiles.update_settings({"defender_coexistence_mode": val})
        self.main_win.fw_logger.log_event("setting_changed", "info", f"Configuration setting updated: defender_coexistence_mode = {val}")
        self._dispatch_config_changed({"defender_coexistence_mode": val})

        mgr = getattr(self.main_win, 'defender_mgr', None)
        if not mgr:
            return
        mgr.set_defender_mode(val, verify=True)
        res = mgr.get_last_apply_result() if hasattr(mgr, "get_last_apply_result") else {}
        self._update_defender_status_label(mgr.get_correlation_snapshot() if hasattr(mgr, "get_correlation_snapshot") else None)

        sync_state = str(res.get("sync_state", "unknown"))
        tp_active = bool(res.get("tamper_protection_active", False))
        rt_enabled = bool(res.get("realtime_protection_enabled", True))
        am_mode = str(res.get("am_running_mode", "Unknown"))
        guidance = str(res.get("guidance", "") or "")

        if val == "disabled":
            if sync_state == "pending_tamper_protection" or (tp_active and rt_enabled):
                self._prompt_tamper_protection_flow("disabled", "Completely Disable Windows Defender")
            elif sync_state == "synced":
                QMessageBox.information(
                    self, "Windows Defender Disabled (Verified)",
                    "✅ Live check verified Windows Defender Real-Time and Behavior Monitoring are OFF!\n\n"
                    "Crazy Alchemy Antivirus is now running as your sole active security shield."
                )
            elif sync_state == "requires_admin":
                QMessageBox.warning(self, "Administrator Privileges Required", guidance)
            else:
                QMessageBox.warning(
                    self, "Windows Defender Disable Status",
                    f"Sync State: {sync_state} (AM: {am_mode}, RTP: {'ON' if rt_enabled else 'OFF'})\n\n{guidance}"
                )

        elif val == "passive_secondary":
            if sync_state == "pending_tamper_protection" or (tp_active and rt_enabled):
                self._prompt_tamper_protection_flow("passive_secondary", "Secondary Antivirus (Passive Mode)")
            elif sync_state == "synced":
                QMessageBox.information(
                    self, "Secondary Antivirus Active (Verified)",
                    "✅ Windows Defender is verified in true Passive Mode!\n\n"
                    "• Real-Time file hooks: OFF (Passive)\n"
                    "• Periodic / Secondary Quick Scans: AVAILABLE\n"
                    "• Mutual exclusions: " + ("VERIFIED" if res.get("exclusions_verified") else "Check pending")
                )
            elif sync_state == "active_rtp_off_passive_pending":
                QMessageBox.information(
                    self, "Passive Mode Applied (RTP Off)",
                    f"🛡️ {guidance}\n\n"
                    "• Real-Time Protection: OFF (no duplicate scanning)\n"
                    "• ForceDefenderPassiveMode policy: SET\n"
                    "• Secondary Quick Scan button: READY"
                )
            elif sync_state == "requires_admin":
                QMessageBox.warning(self, "Administrator Privileges Required", guidance)
            else:
                QMessageBox.warning(
                    self, "Passive Mode Status",
                    f"Sync State: {sync_state} (AM: {am_mode}, RTP: {'ON' if rt_enabled else 'OFF'})\n\n{guidance}"
                )

        elif val == "active_coexist":
            if sync_state == "synced":
                QMessageBox.information(
                    self, "Co-Active Parallel Mode Active (Verified)",
                    "⚡ Both Crazy Alchemy and Windows Defender Real-Time Shields are ACTIVE!\n\n"
                    "• Mutual exclusions: " + ("VERIFIED" if res.get("exclusions_verified") else "Check pending")
                )
            else:
                QMessageBox.information(
                    self, "Co-Active Parallel Mode Status",
                    f"Sync State: {sync_state} (AM: {am_mode}, RTP: {'ON' if rt_enabled else 'OFF'})\n\n{guidance}"
                )

    def _update_autostart_status_label(self, registered: Optional[bool] = None):
        if not HAS_PYQT6 or not hasattr(self, "lbl_autostart_status"):
            return
        enabled_cfg = self.profiles.get_setting("start_with_system", True)
        if registered is None:
            # Debounce OS query in background so 4s UI refresh stays non-blocking
            now = time.time()
            cached = getattr(self, "_cached_autostart_reg", None)
            if cached is not None and (now - getattr(self, "_last_autostart_probe", 0.0)) < 15.0:
                registered = cached
            else:
                self._last_autostart_probe = now
                def probe():
                    try:
                        from backend.profiles_win import is_autostart_registered
                        self._cached_autostart_reg = is_autostart_registered()
                    except Exception:
                        pass
                threading.Thread(target=probe, daemon=True, name="autostart-probe").start()
                registered = cached

        if enabled_cfg:
            if registered is True:
                self.lbl_autostart_status.setText("Status: ACTIVE — Verified in Windows Startup (Task Scheduler / Run Key)")
            elif registered is False:
                self.lbl_autostart_status.setText("Status: Enabled in Config (Toggle off/on to repair Windows startup entry)")
            else:
                self.lbl_autostart_status.setText("Status: Enabled (Verifying Windows startup entry...)")
        else:
            self.lbl_autostart_status.setText("Status: Disabled (Will not launch automatically when Windows starts)")

    def _on_start_system_toggled(self, checked: bool):
        if not self.main_win.authorize_admin_change("toggle Start Automatically with Windows"):
            self.refresh()
            return
        ok = self.profiles.set_autostart(checked)
        self._cached_autostart_reg = checked if ok else self._cached_autostart_reg if hasattr(self, "_cached_autostart_reg") else None
        self._last_autostart_probe = time.time()
        if not ok:
            revert_val = not checked
            self.profiles.update_settings({"start_with_system": revert_val, "autostart": revert_val})
            self.chk_start_system.blockSignals(True)
            self.chk_start_system.setChecked(revert_val)
            self.chk_start_system.blockSignals(False)
            self._update_autostart_status_label(registered=revert_val)
            action_str = "register" if checked else "unregister"
            QMessageBox.warning(
                self,
                "Windows Autostart Update Failed",
                f"Could not {action_str} Crazy Alchemy in Windows Task Scheduler or HKCU Run Registry.\n"
                "Please verify Administrator permissions or group policy settings."
            )
            return
        self._update_autostart_status_label(registered=bool(checked))
        self._dispatch_config_changed({"start_with_system": bool(checked), "autostart": bool(checked)})
        status_msg = "enabled" if checked else "disabled"
        self.main_win.fw_logger.log_event("autostart_changed", "info", f"Start with Windows set to: {status_msg}")

    def _export_aegismind_knowledge(self):
        am = getattr(self.main_win, "aegismind_engine", None)
        if not am or not hasattr(am, "export_knowledge"):
            QMessageBox.warning(self, "Unavailable", "AegisMind™ engine is not active.")
            return
        default_name = f"aegismind_knowledge_{time.strftime('%Y%m%d_%H%M%S')}.json"
        save_path, _ = QFileDialog.getSaveFileName(
            self,
            "Export AegisMind™ Collected Knowledge",
            default_name,
            "AegisMind Knowledge JSON (*.json);;All Files (*)",
        )
        if not save_path:
            return
        try:
            bundle = am.export_knowledge(include_baselines=True)
            with open(save_path, "w", encoding="utf-8") as fh:
                json.dump(bundle, fh, indent=2, ensure_ascii=False)
            c = bundle.get("counts") or {}
            QMessageBox.information(
                self,
                "Knowledge Exported",
                f"Saved AegisMind™ knowledge bundle to:\n{save_path}\n\n"
                f"Concepts: {c.get('threat_concepts', 0)}  •  Episodes: {c.get('threat_episodes', 0)}\n"
                f"DNA Profiles: {c.get('entity_dna', 0)}  •  Transitions: {c.get('causal_transitions', 0)}\n"
                f"Policy Outcomes: {c.get('action_outcomes', 0)}  •  Safe Baselines: {c.get('baselines', 0)}\n\n"
                f"SHA-256 Digest:\n{bundle.get('integrity_sha256', '')}",
            )
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", f"Could not export AegisMind™ knowledge:\n{exc}")

    def _import_aegismind_knowledge(self):
        am = getattr(self.main_win, "aegismind_engine", None)
        if not am or not hasattr(am, "import_knowledge"):
            QMessageBox.warning(self, "Unavailable", "AegisMind™ engine is not active.")
            return
        if not self.main_win.authorize_admin_change("import AegisMind™ knowledge"):
            return
        open_path, _ = QFileDialog.getOpenFileName(
            self,
            "Import AegisMind™ Collected Knowledge",
            "",
            "AegisMind Knowledge JSON (*.json);;All Files (*)",
        )
        if not open_path:
            return
        try:
            with open(open_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except Exception as exc:
            QMessageBox.warning(self, "Import Failed", f"Could not read knowledge file:\n{exc}")
            return
        if not isinstance(data, dict) or data.get("schema") != "crazyalchemy.aegismind.knowledge.v1":
            QMessageBox.warning(
                self,
                "Invalid Format",
                "Selected file is not a valid AegisMind™ knowledge bundle (expected schema 'crazyalchemy.aegismind.knowledge.v1').",
            )
            return
        c = data.get("counts") or {}
        choice_box = QMessageBox(self)
        choice_box.setIcon(QMessageBox.Icon.Question)
        choice_box.setWindowTitle("Import AegisMind™ Knowledge")
        choice_box.setText(
            f"Bundle exported: {data.get('exported_at', 'Unknown')}\n"
            f"Concepts: {c.get('threat_concepts', 0)}  •  Episodes: {c.get('threat_episodes', 0)}  •  "
            f"DNA: {c.get('entity_dna', 0)}  •  Baselines: {c.get('baselines', 0)}\n\n"
            "How would you like to import this knowledge?"
        )
        btn_merge = choice_box.addButton("Merge with Existing (Recommended)", QMessageBox.ButtonRole.AcceptRole)
        btn_replace = choice_box.addButton("Replace Existing", QMessageBox.ButtonRole.DestructiveRole)
        choice_box.addButton(QMessageBox.StandardButton.Cancel)
        choice_box.exec()
        clicked = choice_box.clickedButton()
        if clicked == btn_merge:
            merge_mode = True
        elif clicked == btn_replace:
            merge_mode = False
        else:
            return
        ok, msg, _ = am.import_knowledge(data, merge=merge_mode, verify_integrity=True)
        if ok:
            am_page = get_loaded_page(self.main_win, "aegismind")
            if am_page is not None:
                if hasattr(am_page, "_invalidate_render"):
                    am_page._invalidate_render()
                if hasattr(am_page, "refresh"):
                    am_page.refresh()
            QMessageBox.information(self, "Knowledge Imported", msg)
        else:
            QMessageBox.warning(self, "Import Failed", msg)

    def _on_darkweb_toggled(self, checked: bool):
        if not self._on_setting_changed("darkweb_monitoring_enabled", checked):
            return
        if hasattr(self.main_win, 'darkweb_monitor') and self.main_win.darkweb_monitor:
            if checked:
                self.main_win.darkweb_monitor.start()
            else:
                self.main_win.darkweb_monitor.stop()

    def _on_email_shield_toggled(self, checked: bool):
        if not self._on_setting_changed("email_shield_enabled", checked):
            return
        if hasattr(self.main_win, 'email_shield') and self.main_win.email_shield:
            if checked:
                self.main_win.email_shield.start()
            else:
                self.main_win.email_shield.stop()

    def _dialog_configure_threat_feed_key(self):
        if not self.main_win.authorize_admin_change("configure Threat Feed Auth-Key"):
            return
        updater = getattr(self.main_win, 'av_updater', None)
        curr_key = (
            (updater.get_api_key() if updater else "")
            or (self.profiles.get_threat_feed_api_key() if hasattr(self.profiles, "get_threat_feed_api_key") else "")
            or self.profiles.get_setting("malwarebazaar_api_key", "")
            or self.profiles.get_setting("abuse_ch_api_key", "")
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
            if hasattr(self.profiles, "set_threat_feed_api_key"):
                clean_key = self.profiles.set_threat_feed_api_key(key)
            else:
                clean_key = "".join(key.split()).strip('"\' ')
                self.profiles.update_settings({
                    "malwarebazaar_api_key": clean_key,
                    "abuse_ch_api_key": clean_key
                })
            if updater:
                try:
                    updater.set_api_key(clean_key, wake=not (clean_key and not updater.is_auto_update_running()))
                except TypeError:
                    updater.set_api_key(clean_key)
            if hasattr(self.main_win, 'av_engine') and self.main_win.av_engine:
                self.main_win.av_engine.set_api_key(clean_key)
            if hasattr(self.main_win, "browser_shield") and self.main_win.browser_shield:
                self.main_win.browser_shield.set_api_key(clean_key)
                threading.Thread(target=self.main_win.browser_shield.sync_abuse_ch_domains, kwargs={"force": True}, daemon=True).start()
            if clean_key:
                if updater:
                    if updater.is_auto_update_running() and hasattr(updater, "request_immediate_sync"):
                        updater.request_immediate_sync(force_full=True)
                    else:
                        def _bg_sig_sync():
                            try:
                                ok_s, msg_s, cnt_s = updater.full_update_signatures()
                                if hasattr(self.main_win, "notify_signature_sync_completed"):
                                    self.main_win.notify_signature_sync_completed(ok_s, msg_s, cnt_s)
                            except Exception:
                                pass
                        threading.Thread(target=_bg_sig_sync, daemon=True, name="settings-key-sig-sync").start()
                QMessageBox.information(
                    self, "Auth-Key Configured",
                    "Abuse.ch Auth-Key saved successfully!\n"
                    "Authenticated signature & domain synchronization is starting in the background."
                )
            else:
                QMessageBox.information(
                    self, "Community Mirror Mode Active",
                    "Auth-Key cleared. Crazy Alchemy will synchronize via verified high-speed community mirrors."
                )

    def _sync_abuse_ch_domains_now(self):
        if not self.main_win.authorize_admin_change("synchronize Abuse.ch domain feeds"):
            return
        if not hasattr(self.main_win, "browser_shield") or not self.main_win.browser_shield:
            QMessageBox.information(self, "Browser Shield", "Browser Companion subsystem is not active.")
            return

        bs = self.main_win.browser_shield
        curr_count = bs.get_domain_count() if hasattr(bs, "get_domain_count") else 0

        def do_sync():
            ok, msg, count = bs.sync_abuse_ch_domains(force=True)
            if HAS_PYQT6 and self.abuse_sync_finished:
                self.abuse_sync_finished.emit(bool(ok), str(msg), int(count), int(curr_count))

        threading.Thread(target=do_sync, daemon=True, name="abuse-ch-sync").start()

    def _on_abuse_sync_finished(self, ok: bool, msg: str, count: int, curr_count: int):
        bs = getattr(self.main_win, 'browser_shield', None)
        try:
            t_count = int(getattr(bs, "threats_blocked", 0)) if bs else 0
            a_count = int(getattr(bs, "ads_blocked", 0)) if bs else 0
            d_count = int(bs.get_domain_count()) if (bs and hasattr(bs, "get_domain_count")) else count
            corr_cnt = int((bs.get_correlation_stats() or {}).get("correlated_domains_count", 0)) if (bs and hasattr(bs, "get_correlation_stats")) else 0
            self.lbl_browser_stats.setText(
                f"🛡️ Threats: {t_count:,} | 🚫 Ads Neutralized: {a_count:,} | 🌐 Abuse.ch: {d_count:,} | 🔗 Correlated: {corr_cnt:,}"
            )
        except Exception:
            pass
        if ok:
            QMessageBox.information(
                self, "Abuse.ch Domain Feeds Updated",
                f"Threat intelligence domain synchronization successful!\n\n"
                f"Active Abuse.ch malware & C2 domains: {count:,}\n\n"
                f"Status: {msg}"
            )
        else:
            QMessageBox.warning(
                self, "Abuse.ch Sync Status",
                f"Threat intelligence sync notice:\n\n{msg}\n\n"
                f"Active cached domains protecting browser: {curr_count:,}"
            )

    def _dialog_configure_email_clients(self):
        if not self.main_win.authorize_admin_change("configure monitored email clients"):
            return
        if not hasattr(self.main_win, 'email_shield') or not self.main_win.email_shield:
            QMessageBox.information(self, "Email Shield", "Email protection subsystem is not active.")
            return

        shield = self.main_win.email_shield
        clients = shield.get_supported_clients()

        dialog = QDialog(self)
        dialog.setWindowTitle("Configure Monitored Email Applications")
        dialog.setMinimumWidth(480)
        d_lay = QVBoxLayout(dialog)
        d_lay.setSpacing(12)

        lbl_head = QLabel("Select which email applications to actively monitor & protect:")
        lbl_head.setStyleSheet("font-size: 13px; font-weight: bold;")
        d_lay.addWidget(lbl_head)

        lbl_desc = QLabel(
            "When enabled, incoming attachments downloaded or cached by these email clients "
            "are scanned against malware definitions and dangerous payload heuristics before execution."
        )
        lbl_desc.setProperty("class", "subtitle-text")
        lbl_desc.setStyleSheet("font-size: 11px;")
        lbl_desc.setWordWrap(True)
        d_lay.addWidget(lbl_desc)

        client_checkboxes = {}
        for c in clients:
            status_text = " (Installed)" if c["is_installed"] else " (Not Detected)"
            chk = QCheckBox(f"{c['icon']} {c['name']}{status_text}")
            chk.setChecked(c["is_monitored"])
            if c["is_installed"]:
                chk.setStyleSheet("font-weight: bold;")
            else:
                chk.setProperty("class", "subtitle-text")
            client_checkboxes[c["id"]] = chk
            d_lay.addWidget(chk)

        btn_box = QHBoxLayout()
        btn_box.addStretch()
        btn_save = QPushButton("Save Preferences")
        btn_save.setProperty("class", "suggested-action")
        btn_cancel = QPushButton("Cancel")

        btn_save.clicked.connect(dialog.accept)
        btn_cancel.clicked.connect(dialog.reject)
        btn_box.addWidget(btn_cancel)
        btn_box.addWidget(btn_save)
        d_lay.addLayout(btn_box)

        if dialog.exec() == QDialog.DialogCode.Accepted:
            new_monitored = [cid for cid, chk in client_checkboxes.items() if chk.isChecked()]
            self.profiles.update_settings({"email_monitored_clients": new_monitored})
            self._dispatch_config_changed({"email_monitored_clients": new_monitored})
            for cid, chk in client_checkboxes.items():
                shield.set_client_monitored(cid, chk.isChecked())
            self.main_win.fw_logger.log_event(
                "email_shield_updated", "info",
                f"Updated monitored email clients: {', '.join(new_monitored) if new_monitored else 'None'}"
            )
            QMessageBox.information(
                self, "Preferences Saved",
                f"Email Shield is now protecting {len(new_monitored)} email client(s)."
            )

    def _dialog_configure_darkweb_emails(self):
        """Displays modal dialog allowing user to configure, add, remove, and check monitored emails."""
        if not self.main_win.authorize_admin_change("manage DarkWeb monitored email addresses"):
            return
        if not hasattr(self.main_win, 'darkweb_monitor') or not self.main_win.darkweb_monitor:
            QMessageBox.information(self, "DarkWeb Monitor", "DarkWeb monitoring subsystem is not active.")
            return

        monitor = self.main_win.darkweb_monitor
        dialog = QDialog(self)
        dialog.setWindowTitle("🕵️ DarkWeb Exposure & Email Breach Monitor")
        dialog.setMinimumWidth(720)
        dialog.setMinimumHeight(480)
        d_lay = QVBoxLayout(dialog)
        d_lay.setSpacing(12)

        lbl_head = QLabel("Monitor Corporate & Personal Emails Against Dark Web Dumps:")
        lbl_head.setStyleSheet("font-size: 13px; font-weight: bold;")
        d_lay.addWidget(lbl_head)

        lbl_desc = QLabel(
            "Add up to 999 corporate or personal email addresses. Crazy Alchemy continuously cross-references "
            "monitored accounts against updated dark web threat feeds, breach archives (XposedOrNot, DeHashed/HIBP datasets), "
            "and compromised credential dumps."
        )
        lbl_desc.setProperty("class", "subtitle-text")
        lbl_desc.setStyleSheet("font-size: 11px;")
        lbl_desc.setWordWrap(True)
        d_lay.addWidget(lbl_desc)

        # Email entry row
        inp_row = QHBoxLayout()
        txt_email = QLineEdit()
        txt_email.setPlaceholderText("Enter email to monitor (e.g. security@company.com)... [Max 999]")
        btn_add = QPushButton("+ Add Monitored Email")
        btn_add.setProperty("class", "suggested-action")
        btn_sync = QPushButton("🔄 Check All Live Feeds")

        inp_row.addWidget(txt_email, stretch=1)
        inp_row.addWidget(btn_add)
        inp_row.addWidget(btn_sync)
        d_lay.addLayout(inp_row)

        lbl_mon = QLabel("Monitored Email Accounts:")
        lbl_mon.setStyleSheet("font-weight: bold;")
        d_lay.addWidget(lbl_mon)

        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(["Email Address", "Security Status", "Breaches Found", "Last Checked", "Actions"])
        table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
        table.horizontalHeader().resizeSection(4, 180)
        table.horizontalHeader().setMinimumSectionSize(75)
        d_lay.addWidget(table)

        def refresh_table():
            emails = monitor.get_monitored_emails()
            table.setRowCount(len(emails))
            for row, item in enumerate(emails):
                em = item["email"]
                is_comp = item["is_compromised"]
                b_cnt = item["breach_count"]
                last_chk = format_timestamp_local(item.get("last_checked"), assume_utc_for_naive=True, default="Never")

                table.setItem(row, 0, QTableWidgetItem(em))
                status_str = f"⚠️ COMPROMISED ({b_cnt})" if is_comp else "✓ SECURE (Clean)"
                st_item = QTableWidgetItem(status_str)
                st_item.setForeground(Qt.GlobalColor.red if is_comp else Qt.GlobalColor.green)
                table.setItem(row, 1, st_item)
                table.setItem(row, 2, QTableWidgetItem(f"{b_cnt} incident(s)"))
                table.setItem(row, 3, QTableWidgetItem(last_chk))
                table.setRowHeight(row, 36)

                cell = QWidget()
                c_lay = QHBoxLayout(cell)
                c_lay.setContentsMargins(2, 2, 2, 2)
                c_lay.setSpacing(4)

                btn_chk = QPushButton("Check Now")
                btn_chk.setProperty("class", "table-action")
                btn_chk.clicked.connect(lambda _, target=em: do_check_single(target))
                c_lay.addWidget(btn_chk)

                btn_del = QPushButton("Remove")
                btn_del.setProperty("class", "destructive-action table-action")
                btn_del.clicked.connect(lambda _, target=em: do_remove(target))
                c_lay.addWidget(btn_del)

                table.setCellWidget(row, 4, cell)

        def do_add():
            raw_email = txt_email.text().strip()
            if not raw_email:
                return
            success, msg = monitor.add_email(raw_email)
            if success:
                txt_email.clear()
                refresh_table()
                ask = QMessageBox.question(
                    dialog, "Check DarkWeb Live?",
                    f"Email '{raw_email}' added.\n\nWould you like to query live DarkWeb threat feeds immediately?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.Yes
                )
                if ask == QMessageBox.StandardButton.Yes:
                    do_check_single(raw_email)
            else:
                QMessageBox.warning(dialog, "Cannot Add Email", msg)

        def do_remove(target_email):
            confirm = QMessageBox.question(
                dialog, "Remove Monitored Email",
                f"Stop monitoring '{target_email}' and remove all breach logs for it?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if confirm == QMessageBox.StandardButton.Yes:
                monitor.remove_email(target_email)
                refresh_table()

        class _DarkWebModalSignals(QObject):
            single_done = pyqtSignal(str, object)
            sync_done = pyqtSignal(int, int)
            err = pyqtSignal(str)

        bridge = _DarkWebModalSignals(dialog)

        def on_single_done(target_email: str, breaches: Any):
            refresh_table()
            if breaches:
                QMessageBox.critical(
                    dialog, "⚠️ DarkWeb Exposure Detected!",
                    f"Email '{target_email}' was found in {len(breaches)} dark web breach dataset(s)!"
                )
            else:
                QMessageBox.information(
                    dialog, "Account Secure",
                    f"No exposures detected for '{target_email}' in live threat intelligence feeds."
                )

        def on_sync_done(email_count: int, total_b: int):
            btn_sync.setEnabled(True)
            refresh_table()
            QMessageBox.information(
                dialog, "DarkWeb Sync Complete",
                f"Queried feeds across {email_count} account(s). Found {total_b} exposure incident(s)."
            )

        def on_err(msg: str):
            btn_sync.setEnabled(True)
            refresh_table()
            QMessageBox.warning(dialog, "DarkWeb Query Error", msg)

        bridge.single_done.connect(on_single_done)
        bridge.sync_done.connect(on_sync_done)
        bridge.err.connect(on_err)

        def _safe_emit(sig, *args):
            try:
                sig.emit(*args)
            except RuntimeError:
                pass

        def do_check_single(target_email):
            def worker():
                try:
                    breaches = monitor.check_email_live(target_email)
                    _safe_emit(bridge.single_done, target_email, breaches)
                except Exception as exc:
                    _safe_emit(bridge.err, f"Failed live check for {target_email}: {exc}")
            threading.Thread(target=worker, daemon=True, name="dw-modal-single").start()

        def do_sync_all():
            emails = monitor.get_monitored_emails()
            if not emails:
                QMessageBox.information(dialog, "No Emails", "Please add at least one email address first.")
                return
            btn_sync.setEnabled(False)
            def worker():
                try:
                    res = monitor.check_all_monitored_live()
                    total_b = res.get("total_breaches", 0) if isinstance(res, dict) else 0
                    _safe_emit(bridge.sync_done, len(emails), int(total_b))
                except Exception as exc:
                    _safe_emit(bridge.err, f"Failed DarkWeb sync: {exc}")
            threading.Thread(target=worker, daemon=True, name="dw-modal-sync").start()

        txt_email.returnPressed.connect(do_add)
        btn_add.clicked.connect(do_add)
        btn_sync.clicked.connect(do_sync_all)

        refresh_table()

        bottom_bar = QHBoxLayout()
        btn_view_full = QPushButton("Open Full DarkWeb Dashboard")
        btn_view_full.clicked.connect(lambda: (dialog.accept(), self.main_win.navigate_to("darkweb")))
        bottom_bar.addWidget(btn_view_full)
        bottom_bar.addStretch()
        btn_done = QPushButton("Done")
        btn_done.setProperty("class", "suggested-action")
        btn_done.clicked.connect(dialog.accept)
        bottom_bar.addWidget(btn_done)
        d_lay.addLayout(bottom_bar)

        dialog.exec()
        if hasattr(self.main_win, "pages"):
            get_loaded = getattr(self.main_win.pages, "get_if_loaded", self.main_win.pages.get)
            m = get_loaded("monitor")
            if m is not None and hasattr(m, "_refresh_darkweb"):
                m._refresh_darkweb()

    def _on_exploit_shield_toggled(self, checked: bool):
        sync_active = (
            self.profiles.get_setting("sync_settings_with_windows", True)
            and hasattr(self.main_win, 'defender_mgr')
            and self.main_win.defender_mgr is not None
        )
        if not self._on_setting_changed("anti_exploit_enabled", checked):
            return
        if not sync_active and hasattr(self.main_win, 'exploit_shield') and self.main_win.exploit_shield:
            if checked:
                self.main_win.exploit_shield.start()
            else:
                self.main_win.exploit_shield.stop()

    def _dialog_configure_exploit_mitigations(self):
        if not self.main_win.authorize_admin_change("configure Windows Exploit Guard mitigations"):
            return
        if not hasattr(self.main_win, 'exploit_shield') or not self.main_win.exploit_shield:
            QMessageBox.information(self, "Exploit Shield", "Exploit protection engine is not available.")
            return

        shield = self.main_win.exploit_shield

        dialog = QDialog(self)
        dialog.setWindowTitle("Windows Exploit Guard & Mitigation Policies")
        dialog.setMinimumWidth(560)
        d_lay = QVBoxLayout(dialog)
        d_lay.setSpacing(14)

        lbl_head = QLabel("🛡️ Windows Exploit Protection & Attack Surface Reduction (ASR)")
        lbl_head.setStyleSheet("font-size: 14px; font-weight: bold;")
        d_lay.addWidget(lbl_head)

        lbl_desc = QLabel(
            "Configures Microsoft Defender Exploit Guard, EMET system memory mitigations (DEP, ASLR, CFG, SEHOP), "
            "all 16 Defender Attack Surface Reduction rules, and Windows 11 Core Isolation (HVCI, RunAsPPL, Driver Blocklist)."
        )
        lbl_desc.setProperty("class", "subtitle-text")
        lbl_desc.setStyleSheet("font-size: 11px;")
        lbl_desc.setWordWrap(True)
        d_lay.addWidget(lbl_desc)

        # Profile selection
        p_card = QFrame()
        p_card.setProperty("class", "stat-card")
        pc_lay = QVBoxLayout(p_card)
        lbl_p_title = QLabel("Select Hardening Baseline Profile:")
        lbl_p_title.setStyleSheet("font-weight: bold;")
        pc_lay.addWidget(lbl_p_title)

        combo_profile = QComboBox()
        combo_profile.addItem("Recommended — Full Defender Baseline & Compatibility", "Recommended")
        combo_profile.addItem("Strict — Enterprise High-Security Fortress (Maximum Hardening)", "Strict")
        combo_profile.addItem("Audit Only — Monitor and Telemetry (No Process Termination)", "Audit")

        cur_prof = self.profiles.get_setting("anti_exploit_profile", "Recommended")
        for i in range(combo_profile.count()):
            if combo_profile.itemData(i) == cur_prof:
                combo_profile.setCurrentIndex(i)
                break
        pc_lay.addWidget(combo_profile)
        d_lay.addWidget(p_card)

        # Core Isolation & Mitigations Status Summary
        stats = shield.get_stats()
        summary_lbl = QLabel(
            f"Active Status: {stats.get('active_system_mitigations', 0)} System Mitigations Enforced • "
            f"{stats.get('active_asr_rules', 0)} ASR Rules Active • "
            f"{stats.get('active_core_isolation', 0)} Core Isolation Enclaves"
        )
        summary_lbl.setStyleSheet("color: #388bfd; font-weight: bold; font-size: 11px;")
        d_lay.addWidget(summary_lbl)

        btn_box = QHBoxLayout()
        btn_view_full = QPushButton("📊 Open Full Exploit Shield Monitor")
        btn_view_full.clicked.connect(lambda: [dialog.reject(), self.main_win.pages["antivirus"]._dialog_exploit_shield()])
        btn_box.addWidget(btn_view_full)
        btn_box.addStretch()

        btn_save = QPushButton("Apply Mitigation Profile")
        btn_save.setProperty("class", "suggested-action")
        btn_cancel = QPushButton("Cancel")
        btn_save.clicked.connect(dialog.accept)
        btn_cancel.clicked.connect(dialog.reject)
        btn_box.addWidget(btn_cancel)
        btn_box.addWidget(btn_save)
        d_lay.addLayout(btn_box)

        if dialog.exec() == QDialog.DialogCode.Accepted:
            selected_prof = combo_profile.currentData()
            self.profiles.update_settings({"anti_exploit_profile": selected_prof})
            self._dispatch_config_changed({"anti_exploit_profile": selected_prof})
            shield.apply_hardening_profile(selected_prof)
            QMessageBox.information(
                self, "Exploit Mitigations Applied",
                f"Successfully applied the '{selected_prof}' exploit mitigation profile."
            )

    def _on_sig_autoupdate_toggled(self, checked: bool):
        if not self._on_setting_changed("signature_auto_update", checked):
            return
        if hasattr(self.main_win, 'av_updater') and self.main_win.av_updater:
            if checked:
                self.main_win.av_updater.start_auto_update()
            else:
                self.main_win.av_updater.stop_auto_update()

    def _on_sig_interval_changed(self, index: int):
        val = self.combo_sig_interval.currentData()
        if val in [2, 5, 12, 24]:
            if not self.main_win.authorize_admin_change("change signature update interval"):
                self.refresh()
                return
            self.profiles.update_settings({"signature_update_interval_hours": val})
            self._dispatch_config_changed({"signature_update_interval_hours": val})
            if hasattr(self.main_win, 'av_updater') and self.main_win.av_updater:
                self.main_win.av_updater.set_interval(val)
            self.main_win.fw_logger.log_event(
                "setting_changed", "info",
                f"Virus scanner update interval set to every {val} hours"
            )

    def _on_icmp_toggled(self, checked: bool):
        sync_active = (
            self.profiles.get_setting("sync_settings_with_windows", True)
            and hasattr(self.main_win, 'defender_mgr')
            and self.main_win.defender_mgr is not None
        )
        if not self._on_setting_changed("block_icmp", checked):
            return
        active_prof = self.profiles.get_active_profile()
        prof_data = self.profiles.get_profile(active_prof)
        if isinstance(prof_data, dict):
            prof_data["icmp_block"] = bool(checked)
            self.profiles.save_config()
        if not sync_active:
            self.main_win.fw_core.block_icmp(checked)
        status_str = "dropped" if checked else "allowed"
        self.main_win.fw_logger.log_event("icmp_status", "warning" if checked else "info", f"Inbound ICMP ping requests are now {status_str}")

    def _on_autorefresh_toggled(self, checked: bool):
        if not self._on_setting_changed("auto_refresh", checked):
            return
        if hasattr(self.main_win, 'refresh_timer'):
            if checked:
                self.main_win.refresh_timer.start(4000)
            else:
                self.main_win.refresh_timer.stop()

    def _backup_rules(self):
        backup_path = self.profiles.backup_rules()
        if backup_path:
            self.main_win.fw_logger.log_event("policy_backed_up", "info", f"Exported firewall policy: {backup_path}")
            QMessageBox.information(self, "Policy Saved", f"Firewall policy backup created successfully:\n{backup_path}")
        else:
            QMessageBox.warning(self, "Backup Error", "Failed to backup firewall policy. Ensure administrative privileges.")

    def _restore_rules(self):
        if not self.main_win.authorize_admin_change("restore Windows Firewall policy from backup"):
            return
        file_path, _ = QFileDialog.getOpenFileName(self, "Restore Windows Firewall Policy", "", "Firewall Policy (*.wfw);;All Files (*.*)")
        if file_path:
            if self.profiles.restore_rules(file_path):
                self.main_win.fw_logger.log_event("policy_restored", "info", f"Restored firewall policy: {file_path}")
                QMessageBox.information(self, "Policy Restored", f"Firewall policy imported successfully from:\n{file_path}")
                self.main_win.reload_firewall()
            else:
                QMessageBox.warning(self, "Restore Error", "Failed to restore policy. File may be invalid.")

    def _flush_caches(self):
        if not self.main_win.authorize_admin_change("flush Windows DNS and ARP caches"):
            return
        self.main_win.fw_core.empty_caches()
        self.main_win.fw_logger.log_event("caches_flushed", "info", "Flushed Windows DNS resolver cache and ARP table")
        QMessageBox.information(self, "Diagnostics Flushed", "Windows DNS resolver and ARP table successfully cleared.")

    def refresh(self):
        if not HAS_PYQT6:
            return

        now_m = time.monotonic()
        if not self._browsers_loaded and not self._browsers_detect_inflight:
            self._populate_browser_rows_async()

        def _set_combo_if_needed(combo, target_val):
            if combo.currentData() != target_val:
                combo.blockSignals(True)
                for i in range(combo.count()):
                    if combo.itemData(i) == target_val:
                        combo.setCurrentIndex(i)
                        break
                combo.blockSignals(False)

        def _set_chk_if_needed(chk, state: bool):
            b = bool(state)
            if chk.isChecked() != b:
                chk.blockSignals(True)
                chk.setChecked(b)
                chk.blockSignals(False)

        cur_theme = self.profiles.get_setting("theme", "dark")
        _set_combo_if_needed(self.combo_theme, cur_theme)

        is_sig_auto = self.profiles.get_setting("signature_auto_update", True)
        sig_int = self.profiles.get_setting("signature_update_interval_hours", 12)
        if sig_int not in [2, 5, 12, 24]:
            sig_int = 12

        _set_chk_if_needed(self.chk_shield, self.profiles.get_setting("realtime_antivirus", True))
        _set_chk_if_needed(self.chk_sig_autoupdate, is_sig_auto)
        _set_combo_if_needed(self.combo_sig_interval, sig_int)

        _set_chk_if_needed(self.chk_email_shield, self.profiles.get_setting("email_shield_enabled", True))
        _set_chk_if_needed(self.chk_exploit_shield, self.profiles.get_setting("anti_exploit_enabled", True))

        def_mode = self.profiles.get_setting("defender_coexistence_mode", "passive_secondary")
        _set_combo_if_needed(self.combo_defender_mode, def_mode)
        _set_chk_if_needed(self.chk_os_sync, self.profiles.get_setting("sync_settings_with_windows", True))
        if (now_m - self._last_defender_label_ts) >= 8.0 or self._last_controls_sig is None:
            self._last_defender_label_ts = now_m
            self._update_defender_status_label()

        hp = getattr(self.main_win, 'honeypot_mgr', None)
        trapnet_active = hp.is_running() if hp else self.profiles.get_setting("honeypot_enabled", False)
        _set_chk_if_needed(self.chk_trapnet, trapnet_active)
        _set_chk_if_needed(self.chk_trapnet_autostart, self.profiles.get_setting("honeypot_autostart", False))
        _set_chk_if_needed(self.chk_trapnet_no_loopback, self.profiles.get_setting("honeypot_exclude_loopback", True))
        _set_chk_if_needed(self.chk_trapnet_pause_scans, self.profiles.get_setting("honeypot_pause_during_scans", True))
        _set_chk_if_needed(self.chk_chainguard, self.profiles.get_setting("chainguard_enabled", True))
        _set_chk_if_needed(self.chk_appprint, self.profiles.get_setting("appprint_enabled", True))
        _set_chk_if_needed(self.chk_aegismind, self.profiles.get_setting("aegismind_enabled", True))
        _set_chk_if_needed(self.chk_aegismind_contain, self.profiles.get_setting("aegismind_auto_contain", True))
        _set_chk_if_needed(self.chk_aegismind_autolearn, self.profiles.get_setting("aegismind_auto_learn", True))
        _set_chk_if_needed(self.chk_aegismind_training, self.profiles.get_setting("aegismind_training_mode", False))
        _set_chk_if_needed(self.chk_aegismind_stackwalk, self.profiles.get_setting("aegismind_stackwalk_enabled", True))
        _set_chk_if_needed(self.chk_aegismind_decoy, self.profiles.get_setting("aegismind_localhost_decoy", True))
        _set_chk_if_needed(self.chk_darkweb, self.profiles.get_setting("darkweb_monitoring_enabled", True))
        active_prof_data = self.profiles.get_profile(self.profiles.get_active_profile()) or {}
        _set_chk_if_needed(self.chk_icmp, active_prof_data.get("icmp_block", self.profiles.get_setting("block_icmp", False)))
        if (now_m - self._last_guest_lock_ts) >= 8.0 or self._last_controls_sig is None:
            self._last_guest_lock_ts = now_m
            try:
                from backend.admin_auth import is_all_users_guest_lock_enabled
                self._cached_guest_lock = bool(is_all_users_guest_lock_enabled())
            except Exception:
                self._cached_guest_lock = False
        _set_chk_if_needed(self.chk_guest_lock, self._cached_guest_lock)
        _set_chk_if_needed(self.chk_start_system, self.profiles.get_setting("start_with_system", True))
        self._update_autostart_status_label()
        _set_chk_if_needed(self.chk_start_minimized, self.profiles.get_setting("start_minimized", False))
        _set_chk_if_needed(self.chk_close_tray, self.profiles.get_setting("close_to_tray", True))
        _set_chk_if_needed(self.chk_autorefresh, self.profiles.get_setting("auto_refresh", True))
        plugins_on = bool(self.profiles.get_setting("plugins_enabled", True))
        _set_chk_if_needed(self.chk_plugins_enabled, plugins_on)
        _set_chk_if_needed(self.chk_plugins_autoload, self.profiles.get_setting("plugins_auto_load", True))
        if self.chk_plugins_autoload.isEnabled() != plugins_on:
            self.chk_plugins_autoload.setEnabled(plugins_on)
        self._last_controls_sig = True

        # Web Browser Shield & Crazy-Style AdBlock
        if hasattr(self, 'chk_browser_malware'):
            _set_chk_if_needed(self.chk_browser_malware, self.profiles.get_setting("browser_malware_protection", True))
            _set_chk_if_needed(self.chk_browser_adblock, self.profiles.get_setting("browser_adblock", True))
            _set_chk_if_needed(self.chk_browser_miner, self.profiles.get_setting("browser_miner_block", True))
            if hasattr(self, 'chk_browser_abuse_ch'):
                _set_chk_if_needed(self.chk_browser_abuse_ch, self.profiles.get_setting("browser_abuse_ch_domain_block", True))
            if hasattr(self, 'chk_telemetry_protection'):
                _set_chk_if_needed(self.chk_telemetry_protection, self.profiles.get_setting("telemetry_protection_enabled", True))

        if hasattr(self, 'lbl_browser_bridge_status') and hasattr(self.main_win, "browser_shield") and self.main_win.browser_shield:
            bs = self.main_win.browser_shield
            port = getattr(bs, "port", 49211)
            is_run = bool(getattr(bs, "is_running", False))
            status_text = f"🟢 Companion Bridge: Active on 127.0.0.1:{port}" if is_run else "🔴 Companion Bridge: Offline"
            set_text_if_changed(self.lbl_browser_bridge_status, status_text)
            try:
                t_count = int(getattr(bs, "threats_blocked", 0))
            except Exception:
                t_count = 0
            try:
                a_count = int(getattr(bs, "ads_blocked", 0))
            except Exception:
                a_count = 0
            try:
                d_count = int(bs.get_domain_count()) if hasattr(bs, "get_domain_count") else 0
            except Exception:
                d_count = 0
            try:
                corr_cnt = int((bs.get_correlation_stats() or {}).get("correlated_domains_count", 0)) if hasattr(bs, "get_correlation_stats") else 0
            except Exception:
                corr_cnt = 0
            set_text_if_changed(
                self.lbl_browser_stats,
                f"🛡️ Threats: {t_count:,} | 🚫 Ads Neutralized: {a_count:,} | 🌐 Abuse.ch: {d_count:,} | 🔗 Correlated: {corr_cnt:,}",
            )

    def _get_browser_icon_pixmap(self, browser_id: str, info: Dict[str, Any], size: int = 32) -> Any:
        """
        Retrieves the native official icon of the browser:
        1. If installed, extracts the exact executable icon via Win32 / QFileIconProvider.
        2. Fallback to bundled high-res browser icons in data/icons/browsers/<icon_file>.
        3. If not installed, renders with subtle opacity so installed browsers clearly stand out.
        """
        cache_key = (browser_id, size, info.get("path", ""), bool(info.get("installed")))
        cached_pix = self._browser_icon_cache.get(cache_key)
        if cached_pix is not None:
            return cached_pix

        pix = None
        # 1. Native Windows executable icon extraction (reusing single QFileIconProvider)
        if info.get("installed") and info.get("path"):
            exe_p = info["path"]
            try:
                from PyQt6.QtWidgets import QFileIconProvider
                from PyQt6.QtCore import QFileInfo, QSize
                if self._browser_icon_provider is None:
                    self._browser_icon_provider = QFileIconProvider()
                q_icon = self._browser_icon_provider.icon(QFileInfo(exe_p))
                if not q_icon.isNull():
                    pix = q_icon.pixmap(QSize(size, size))
            except Exception:
                pix = None

        # 2. Bundled official high-resolution icon
        if pix is None or pix.isNull():
            icon_file = info.get("icon_file", f"{browser_id}.png")
            try:
                from backend.paths import get_resource_dir
                bundled_path = get_resource_dir() / "data" / "icons" / "browsers" / icon_file
            except Exception:
                bundled_path = Path(__file__).resolve().parent.parent.parent / "data" / "icons" / "browsers" / icon_file
            if not bundled_path.exists():
                bundled_path = Path(__file__).resolve().parent.parent.parent / "data" / "icons" / "browsers" / icon_file
            if bundled_path.exists():
                try:
                    from PyQt6.QtGui import QPixmap
                    from PyQt6.QtCore import Qt
                    pix = QPixmap(str(bundled_path)).scaled(
                        size, size,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation
                    )
                except Exception:
                    pix = None

        # 3. Soft opacity for uninstalled browsers
        if pix is not None and not pix.isNull() and not info.get("installed"):
            try:
                from PyQt6.QtGui import QPixmap, QPainter
                from PyQt6.QtCore import Qt
                dimmed = QPixmap(pix.size())
                dimmed.fill(Qt.GlobalColor.transparent)
                painter = QPainter(dimmed)
                painter.setOpacity(0.40)
                painter.drawPixmap(0, 0, pix)
                painter.end()
                pix = dimmed
            except Exception:
                pass

        if pix is not None:
            self._browser_icon_cache[cache_key] = pix
        return pix

    def _populate_browser_rows_async(self):
        if self._browsers_detect_inflight:
            return
        self._browsers_detect_inflight = True

        def _worker():
            try:
                browsers = BrowserDetector.detect_all()
            except Exception:
                browsers = {}
            try:
                if HAS_PYQT6 and self._browsers_detected:
                    self._browsers_detected.emit(browsers)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True, name="settings-browser-detect").start()

    def _populate_browser_rows(self):
        browsers = BrowserDetector.detect_all()
        self._apply_detected_browsers(browsers)

    def _apply_detected_browsers(self, browsers: Dict[str, Any]):
        self._browsers_detect_inflight = False
        self._browsers_loaded = True
        while self.browser_list_lay.count():
            item = self.browser_list_lay.takeAt(0)
            w = item.widget()
            if w:
                w.deleteLater()

        order = ["brave", "edge", "chrome", "firefox", "opera", "operagx", "vivaldi"]

        # Sort so installed browsers are presented clearly first, followed by others in order
        sorted_keys = sorted(
            order,
            key=lambda bid: (
                not browsers.get(bid, {}).get("installed", False),
                order.index(bid) if bid in order else 99
            )
        )

        installed_count = sum(1 for b in browsers.values() if b.get("installed"))
        total_count = len(sorted_keys)
        if hasattr(self, "lbl_browser_summary") and self.lbl_browser_summary:
            self.lbl_browser_summary.setText(f"🟢 {installed_count} Installed · {total_count - installed_count} Available")

        for b_id in sorted_keys:
            info = browsers.get(b_id)
            if not info:
                continue

            is_inst = bool(info.get("installed"))

            row = QFrame()
            if is_inst:
                row.setStyleSheet(
                    "QFrame { background-color: #1a2332; border: 1px solid #238636; border-radius: 6px; padding: 4px; }"
                    "QFrame:hover { background-color: #1f2c3f; border-color: #2ea043; }"
                )
            else:
                row.setStyleSheet(
                    "QFrame { background-color: #161b22; border: 1px solid #21262d; border-radius: 6px; padding: 4px; }"
                    "QFrame:hover { background-color: #1c2128; border-color: #30363d; }"
                )

            r_lay = QHBoxLayout(row)
            r_lay.setContentsMargins(10, 6, 10, 6)
            r_lay.setSpacing(12)

            # 1. Official Browser Icon
            lbl_icon = QLabel()
            lbl_icon.setFixedSize(36, 36)
            try:
                from PyQt6.QtCore import Qt
                lbl_icon.setAlignment(Qt.AlignmentFlag.AlignCenter)
            except Exception:
                pass

            pix = self._get_browser_icon_pixmap(b_id, info, size=32)
            if pix and not pix.isNull():
                lbl_icon.setPixmap(pix)
            else:
                lbl_icon.setText(info.get("icon", "🌐"))
                lbl_icon.setStyleSheet("font-size: 22px;")
            r_lay.addWidget(lbl_icon)

            # 2. Browser Name & Version / Vendor
            name_box = QVBoxLayout()
            name_box.setSpacing(1)
            name_box.setContentsMargins(0, 0, 0, 0)

            lbl_name = QLabel(f"<b>{info['name']}</b>")
            lbl_name.setStyleSheet("font-size: 13px; color: #f0f6fc;" if is_inst else "font-size: 13px; color: #8b949e;")
            name_box.addWidget(lbl_name)

            if is_inst:
                ver_text = f"v{info['version']}" if info.get("version") else "Ready for protection"
                lbl_sub = QLabel(f"<span style='color: #7ee787; font-size: 11px;'>● {ver_text}</span>")
                lbl_name.setToolTip(f"{info['name']}\nInstalled at: {info.get('path')}")
            else:
                vendor_text = info.get("vendor", "Supported Browser")
                lbl_sub = QLabel(f"<span style='color: #6e7681; font-size: 11px;'>{vendor_text}</span>")
                lbl_name.setToolTip(f"{info['name']} is not installed on this system.")
            name_box.addWidget(lbl_sub)

            name_widget = QWidget()
            name_widget.setLayout(name_box)
            name_widget.setFixedWidth(175)
            r_lay.addWidget(name_widget)

            # 3. Status Badge
            if is_inst:
                lbl_status = QLabel("🟢 Installed")
                lbl_status.setStyleSheet(
                    "font-size: 11px; color: #3fb950; background-color: #132b1a; "
                    "border: 1px solid #238636; border-radius: 4px; padding: 4px 10px; font-weight: bold;"
                )
                lbl_status.setToolTip(f"Installed at:\n{info.get('path')}")
            else:
                lbl_status = QLabel("⚪ Not Installed")
                lbl_status.setStyleSheet(
                    "font-size: 11px; color: #8b949e; background-color: #21262d; "
                    "border: 1px solid #30363d; border-radius: 4px; padding: 4px 10px;"
                )
            lbl_status.setFixedWidth(105)
            try:
                from PyQt6.QtCore import Qt
                lbl_status.setAlignment(Qt.AlignmentFlag.AlignCenter)
            except Exception:
                pass
            r_lay.addWidget(lbl_status)

            r_lay.addStretch(1)

            # 4. Action Buttons
            btn_install = QPushButton("📥 Install Extension")
            btn_install.setProperty("class", "suggested-action")
            btn_install.setToolTip(f"Deploys Crazy Alchemy Web Shield extension for {info['name']}")
            btn_install.clicked.connect(lambda _, bid=b_id: self._install_extension_browser(bid))
            r_lay.addWidget(btn_install)

            open_title = info["name"].split()[0]
            btn_open = QPushButton(f"🚀 Open {open_title}")
            btn_open.setEnabled(is_inst)
            if is_inst:
                btn_open.setToolTip(f"Launch {info['name']} and open extension management")
            else:
                btn_open.setToolTip(f"{info['name']} is not installed on this PC")
            btn_open.clicked.connect(lambda _, bid=b_id: self._launch_browser_extensions(bid))
            r_lay.addWidget(btn_open)

            self.browser_list_lay.addWidget(row)

    def _on_browser_setting_changed(self, key: str, val: Any):
        if not self._on_setting_changed(key, val):
            return
        if hasattr(self.main_win, "browser_shield") and self.main_win.browser_shield:
            bs_cfg = {
                "browser_protection": self.profiles.get_setting("browser_malware_protection", True),
                "browser_malware_protection": self.profiles.get_setting("browser_malware_protection", True),
                "browser_abuse_ch_domain_block": self.profiles.get_setting("browser_abuse_ch_domain_block", True),
                "adblock_enabled": self.profiles.get_setting("browser_adblock", True),
                "miner_protection": self.profiles.get_setting("browser_miner_block", True),
                "telemetry_protection": self.profiles.get_setting("telemetry_protection_enabled", True),
            }
            self.main_win.browser_shield.update_config(bs_cfg)
        if key == "telemetry_protection_enabled":
            audit_pg = get_loaded_page(self.main_win, "audit")
            if audit_pg and hasattr(audit_pg, "chk_tel_enabled"):
                audit_pg.chk_tel_enabled.blockSignals(True)
                audit_pg.chk_tel_enabled.setChecked(bool(val))
                audit_pg.chk_tel_enabled.blockSignals(False)
                if hasattr(audit_pg, "refresh"):
                    audit_pg.refresh(force=True)

    def _open_extension_dir(self):
        if not self.main_win.authorize_admin_change("open browser extension directory"):
            return
        ext_dir = ExtensionDeployer.deploy_extension_files()
        try:
            import subprocess
            if os.name == "nt":
                CREATE_NO_WINDOW = 0x08000000
                subprocess.Popen(['explorer', str(ext_dir)], creationflags=CREATE_NO_WINDOW)
            else:
                import webbrowser
                webbrowser.open(str(ext_dir))
        except Exception:
            QMessageBox.information(self, "Extension Directory", f"Extension files located at:\n{ext_dir}")

    def _install_extension_browser(self, browser_id: str):
        if not self.main_win.authorize_admin_change(f"install browser extension for '{browser_id}'"):
            return
        success, msg = ExtensionDeployer.install_for_browser(browser_id)
        defs = BrowserDetector.get_browser_definitions()
        b_name = defs.get(browser_id, {}).get("name", browser_id.title())
        if success:
            self.main_win.fw_logger.log_event("browser_extension_installed", "info", f"Extension configured for {b_name}")
            QMessageBox.information(self, f"Extension Integration: {b_name}", msg)
        else:
            QMessageBox.warning(self, "Installation Failed", msg)

    def _launch_browser_extensions(self, browser_id: str):
        if not self.main_win.authorize_admin_change(f"open browser extensions manager for '{browser_id}'"):
            return
        ext_dir = ExtensionDeployer.deploy_extension_files()
        defs = BrowserDetector.get_browser_definitions()
        b_name = defs.get(browser_id, {}).get("name", browser_id.title())
        ok = ExtensionDeployer.launch_browser_extensions_page(browser_id)
        if ok:
            QMessageBox.information(
                self,
                f"Opened {b_name}",
                f"Extension folder path copied to clipboard:\n{ext_dir}\n\n"
                f"In {b_name}:\n"
                f"1. Enable 'Developer mode'.\n"
                f"2. Click 'Load unpacked' and paste this path."
            )

    def _dialog_browser_extension_guide(self):
        dlg = QDialog(self)
        dlg.setWindowTitle("Browser Extension Setup Guide (Brave, Edge, Chrome, Firefox, Opera, Vivaldi)")
        dlg.setMinimumWidth(620)
        lay = QVBoxLayout(dlg)
        lay.setSpacing(14)

        hdr = QLabel("<b>🛡️ Crazy Alchemy Web Shield & Crazy-Style AdBlock Guide</b>")
        hdr.setStyleSheet("font-size: 16px; color: #58a6ff;")
        lay.addWidget(hdr)

        desc = QLabel(
            "Crazy Alchemy provides a unified, cross-browser WebExtension compatible with "
            "Brave, Chrome, Edge, Firefox, Opera, and Vivaldi. It blocks malicious URLs, phishing pages, "
            "crypto-drainers, and removes all invasive ads & trackers."
        )
        desc.setWordWrap(True)
        lay.addWidget(desc)

        tabs = QTabWidget()

        # Brave tab
        tab_brave = QWidget()
        tb_lay = QVBoxLayout(tab_brave)
        tb_lay.addWidget(QLabel(
            "<b>🦁 Brave Browser Setup:</b><br><br>"
            "1. Open <code>brave://extensions</code> in Brave Browser.<br>"
            "2. Turn on the <b>'Developer mode'</b> toggle in the top-right corner.<br>"
            "3. Click <b>'Load unpacked'</b>.<br>"
            "4. Select the Crazy Alchemy extension folder (path auto-copied to your clipboard).<br><br>"
            "<i>Result: Brave Browser will now run both Brave Shields and Crazy Alchemy Antivirus Web Defense simultaneously!</i>"
        ))
        tabs.addTab(tab_brave, "🦁 Brave")

        # Edge tab
        tab_edge = QWidget()
        te_lay = QVBoxLayout(tab_edge)
        te_lay.addWidget(QLabel(
            "<b>🌀 Microsoft Edge Setup:</b><br><br>"
            "1. Open <code>edge://extensions</code> in Edge.<br>"
            "2. Turn on <b>'Developer mode'</b> in the left sidebar.<br>"
            "3. Click <b>'Load unpacked'</b>.<br>"
            "4. Paste or select the Crazy Alchemy extension directory."
        ))
        tabs.addTab(tab_edge, "🌀 Edge")

        # Chrome tab
        tab_chrome = QWidget()
        tc_lay = QVBoxLayout(tab_chrome)
        tc_lay.addWidget(QLabel(
            "<b>🌐 Google Chrome Setup:</b><br><br>"
            "1. Open <code>chrome://extensions</code> in Chrome.<br>"
            "2. Toggle <b>'Developer mode'</b> on the top right.<br>"
            "3. Click <b>'Load unpacked'</b> and choose the extension folder."
        ))
        tabs.addTab(tab_chrome, "🌐 Chrome")

        # Firefox tab
        tab_ff = QWidget()
        tf_lay = QVBoxLayout(tab_ff)
        tf_lay.addWidget(QLabel(
            "<b>🦊 Mozilla Firefox Setup:</b><br><br>"
            "1. Open <code>about:debugging#/runtime/this-firefox</code> in Firefox.<br>"
            "2. Click <b>'Load Temporary Add-on...'</b>.<br>"
            "3. Select <code>manifest.json</code> in the Crazy Alchemy extension folder."
        ))
        tabs.addTab(tab_ff, "🦊 Firefox")

        # Opera tab
        tab_opera = QWidget()
        to_lay = QVBoxLayout(tab_opera)
        to_lay.addWidget(QLabel(
            "<b>🔴 Opera / Opera GX Setup:</b><br><br>"
            "1. Open <code>opera://extensions</code> in Opera.<br>"
            "2. Enable <b>'Developer mode'</b> on top right.<br>"
            "3. Click <b>'Load unpacked'</b> and select the extension folder."
        ))
        tabs.addTab(tab_opera, "🔴 Opera")

        # Vivaldi tab
        tab_vivaldi = QWidget()
        tv_lay = QVBoxLayout(tab_vivaldi)
        tv_lay.addWidget(QLabel(
            "<b>🛡️ Vivaldi Setup:</b><br><br>"
            "1. Open <code>vivaldi://extensions</code> in Vivaldi.<br>"
            "2. Toggle <b>'Developer mode'</b> on the top right.<br>"
            "3. Click <b>'Load unpacked'</b> and select the extension folder."
        ))
        tabs.addTab(tab_vivaldi, "🛡️ Vivaldi")

        lay.addWidget(tabs)

        btn_box = QHBoxLayout()
        btn_copy = QPushButton("📋 Copy Extension Folder Path")
        ext_dir = ExtensionDeployer.deploy_extension_files()
        from backend.browser_shield import copy_to_clipboard
        btn_copy.clicked.connect(lambda: copy_to_clipboard(str(ext_dir)))
        btn_box.addWidget(btn_copy)

        btn_open = QPushButton("📂 Open Folder")
        btn_open.clicked.connect(self._open_extension_dir)
        btn_box.addWidget(btn_open)

        btn_box.addStretch(1)
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dlg.accept)
        btn_box.addWidget(btn_close)
        lay.addLayout(btn_box)

        dlg.exec()
