"""DashboardPage module for Crazy Alchemy GUI."""

from ui.pages.common import *

# ── 1. Dashboard Page ────────────────────────────────────────────────

class DashboardPage(QScrollArea if HAS_PYQT6 else object):
    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.app_core = main_win.fw_core
        self.av_engine = main_win.av_engine
        self.monitor = main_win.monitor
        self.profiles = main_win.profiles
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

        # ── Banner Card ──
        banner = QFrame()
        banner.setProperty("class", "stat-card")
        b_layout = QHBoxLayout(banner)
        b_layout.setContentsMargins(16, 16, 16, 16)

        icon_lbl = QLabel("🛡️")
        icon_lbl.setStyleSheet("font-size: 32px;")
        b_layout.addWidget(icon_lbl)

        t_layout = QVBoxLayout()
        self.banner_title = QLabel("Corporate Protection Engine — Windows 11")
        self.banner_title.setStyleSheet("font-size: 16px; font-weight: bold;")
        self.banner_sub = QLabel("Firewall, Real-Time Antivirus & Deception Shield Active")
        self.banner_sub.setProperty("class", "subtitle-text")
        t_layout.addWidget(self.banner_title)
        t_layout.addWidget(self.banner_sub)
        b_layout.addLayout(t_layout, stretch=1)

        self.btn_reload = QPushButton("Reload")
        self.btn_reload.clicked.connect(self._on_banner_btn_action)

        btn_open_gibson = QPushButton("🏙️ Gibson 3D Map")
        btn_open_gibson.setProperty("class", "suggested-action")
        btn_open_gibson.setToolTip("Launch the interactive Gibson 3D Cyber-City Map showing all inbound, outbound & internal connections")
        btn_open_gibson.clicked.connect(lambda: self.main_win.navigate_to("cybermap"))
        b_layout.addWidget(btn_open_gibson)

        b_layout.addWidget(self.btn_reload)
        layout.addWidget(banner)

        # ── Primary Stat Cards Grid (4 cards) ──
        stats_box = QHBoxLayout()
        stats_box.setSpacing(12)

        self.card_zone_val = QLabel("Private")
        self.card_profile_val = QLabel(self.profiles.get_active_profile() or "Home")
        self.card_conns_val = QLabel("0")
        self.card_threats_val = QLabel("0")

        for title, val_lbl, nav in [
            ("Windows Profile", self.card_zone_val, "profiles"),
            ("Security Posture", self.card_profile_val, "profiles"),
            ("Live Connections", self.card_conns_val, "cybermap"),
            ("Quarantined Threats", self.card_threats_val, "antivirus")
        ]:
            card = QFrame()
            card.setProperty("class", "stat-card")
            card.setCursor(Qt.CursorShape.PointingHandCursor)
            card.setToolTip("Click to open Gibson 3D Cyber Map" if nav == "cybermap" else f"Click to inspect {title}")
            card.mousePressEvent = (lambda e, target=nav: self.main_win.navigate_to(target))
            c_lay = QVBoxLayout(card)
            t_lbl = QLabel(title)
            t_lbl.setProperty("class", "card-caption")
            val_lbl.setStyleSheet("font-size: 20px; font-weight: bold;")
            c_lay.addWidget(t_lbl)
            c_lay.addWidget(val_lbl)
            stats_box.addWidget(card)

        layout.addLayout(stats_box)

        # ── Novel Telemetry Cards Grid (TrapNet, ChainGuard, AppPrint, DarkWeb, AegisMind™) ──
        novel_box = QHBoxLayout()
        novel_box.setSpacing(12)

        self.card_trapnet_val = QLabel("0 Traps")
        self.card_chainguard_val = QLabel("0 Chains")
        self.card_appprint_val = QLabel("0 Anomalies")
        self.card_darkweb_val = QLabel("0 Breached")
        self.card_aegismind_val = QLabel("Armed")

        for title, val_lbl, tip, nav_target, tab_idx in [
            ("🍯 TrapNet Deception", self.card_trapnet_val, "Intruders caught on decoy ports", "monitor", 1),
            ("🧬 ChainGuard Ancestry", self.card_chainguard_val, "Suspicious parent-child process chains", "monitor", 2),
            ("🧬 AppPrint Network DNA", self.card_appprint_val, "Behavioral deviation anomalies", "monitor", 3),
            ("🕵️ DarkWeb Exposure", self.card_darkweb_val, "Compromised accounts & credential dumps", "darkweb", 4),
            ("🧠 AegisMind™ AI Guard", self.card_aegismind_val, "Autonomous AI & zero-day convergence defense", "aegismind", None),
        ]:
            card = QFrame()
            card.setProperty("class", "stat-card")
            card.setCursor(Qt.CursorShape.PointingHandCursor)
            card.setToolTip(f"Click to inspect {title} details & configure")
            card.mousePressEvent = (lambda e, t=nav_target, idx=tab_idx: self.main_win.navigate_to(t, tab_index=idx))
            c_lay = QVBoxLayout(card)
            t_lbl = QLabel(title)
            t_lbl.setStyleSheet("color: #388bfd; font-size: 12px; font-weight: bold;")
            val_lbl.setStyleSheet("font-size: 18px; font-weight: bold;")
            sub_lbl = QLabel(tip)
            sub_lbl.setProperty("class", "card-subcaption")
            c_lay.addWidget(t_lbl)
            c_lay.addWidget(val_lbl)
            c_lay.addWidget(sub_lbl)
            novel_box.addWidget(card)

        layout.addLayout(novel_box)

        # ── Quick Actions Grid (Prominent, High-Visibility, Responsive) ──
        actions_card = QFrame()
        actions_card.setProperty("class", "stat-card")
        act_lay = QVBoxLayout(actions_card)
        act_lay.setContentsMargins(16, 14, 16, 14)
        act_lay.setSpacing(12)

        act_head = QHBoxLayout()
        act_title = QLabel("⚡ Quick Security Actions")
        act_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        act_sub = QLabel("Immediate operational controls and defensive posture shortcuts")
        act_sub.setProperty("class", "subtitle-text")
        act_head.addWidget(act_title)
        act_head.addWidget(act_sub)
        act_head.addStretch()
        act_lay.addLayout(act_head)

        btns_grid = QGridLayout()
        btns_grid.setSpacing(10)

        # Row 0: Critical Defense & Protection
        self.btn_quick_panic = QPushButton("⛔ Panic Lockdown")
        self.btn_quick_panic.setProperty("class", "destructive-action action-card-btn")
        self.btn_quick_panic.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.btn_quick_panic.setToolTip("Immediately sever all inbound and outbound network traffic")
        self.btn_quick_panic.clicked.connect(self._on_quick_panic_clicked)
        btns_grid.addWidget(self.btn_quick_panic, 0, 0)

        btn_scan = QPushButton("⚡ Run Quick Scan")
        btn_scan.setProperty("class", "suggested-action action-card-btn")
        btn_scan.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_scan.setToolTip("Rapidly scan system memory, hotspots, and active processes")
        btn_scan.clicked.connect(
            lambda: self.main_win.start_quick_scan()
            if hasattr(self.main_win, "start_quick_scan")
            else self.main_win.navigate_to("antivirus")
        )
        btns_grid.addWidget(btn_scan, 0, 1)

        btn_block_ip = QPushButton("🚫 Quick Block IP")
        btn_block_ip.setProperty("class", "destructive-action action-card-btn")
        btn_block_ip.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_block_ip.setToolTip("Instantly block a malicious remote IP address")
        btn_block_ip.clicked.connect(self._dialog_block_ip)
        btns_grid.addWidget(btn_block_ip, 0, 2)

        btn_profile = QPushButton("🌐 Security Posture")
        btn_profile.setProperty("class", "suggested-action action-card-btn")
        btn_profile.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_profile.setToolTip("Switch active security profile or hardening tier")
        btn_profile.clicked.connect(lambda: self.main_win.navigate_to("profiles"))
        btns_grid.addWidget(btn_profile, 0, 3)

        # Row 1: Defensive Telemetry & Rule Management
        btn_rules = QPushButton("🧱 Firewall Rules")
        btn_rules.setProperty("class", "action-card-btn")
        btn_rules.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_rules.setToolTip("View and manage active inbound and outbound firewall rules")
        btn_rules.clicked.connect(lambda: self.main_win.navigate_to("rules"))
        btns_grid.addWidget(btn_rules, 1, 0)

        btn_dw_manage = QPushButton("🕵️ DarkWeb Monitor")
        btn_dw_manage.setProperty("class", "suggested-action action-card-btn")
        btn_dw_manage.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_dw_manage.setToolTip("Monitor email accounts against credential dumps and dark web breaches")
        btn_dw_manage.clicked.connect(lambda: self.main_win.navigate_to("darkweb"))
        btns_grid.addWidget(btn_dw_manage, 1, 1)

        btn_monitor = QPushButton("📡 Threat Radar")
        btn_monitor.setProperty("class", "action-card-btn")
        btn_monitor.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_monitor.setToolTip("Inspect live sockets, TrapNet decoys, and ChainGuard telemetry")
        btn_monitor.clicked.connect(lambda: self.main_win.navigate_to("monitor"))
        btns_grid.addWidget(btn_monitor, 1, 2)

        btn_quick_apps = QPushButton("💻 App Permissions")
        btn_quick_apps.setProperty("class", "suggested-action action-card-btn")
        btn_quick_apps.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        btn_quick_apps.setToolTip("Manage per-application network permissions and listeners")
        btn_quick_apps.clicked.connect(lambda: self.main_win.navigate_to("apps"))
        btns_grid.addWidget(btn_quick_apps, 1, 3)

        act_lay.addLayout(btns_grid)
        layout.addWidget(actions_card)

        btn_manage_apps = QPushButton("Manage Apps & Services")
        btn_manage_apps.setProperty("class", "suggested-action")
        btn_manage_apps.clicked.connect(lambda: self.main_win.navigate_to("apps"))

        # ── Scanned Services & Applications Card (Like Linux GUI) ──
        apps_card = create_antivirus_option_row(
            "💻",
            "Auto-Scanned Services & Applications",
            "Discovered background Windows services, local network listeners, and desktop apps",
            btn_manage_apps
        )
        if apps_card:
            layout.addWidget(apps_card)

        # ── Recent Audit Events Action List ──
        events_card = QFrame()
        events_card.setProperty("class", "stat-card")
        e_lay = QVBoxLayout(events_card)
        e_lay.setContentsMargins(16, 14, 16, 14)
        e_lay.setSpacing(10)

        e_head = QHBoxLayout()
        e_title = QLabel("📜 Recent Security Events")
        e_title.setStyleSheet("font-size: 14px; font-weight: bold;")
        e_head.addWidget(e_title)
        e_head.addStretch()

        btn_view_full_logs = QPushButton("Inspect Full Log →")
        btn_view_full_logs.setProperty("class", "suggested-action")
        btn_view_full_logs.setToolTip("Open full system audit and threat event logs")
        btn_view_full_logs.clicked.connect(lambda: self.main_win.navigate_to("logs"))
        e_head.addWidget(btn_view_full_logs)
        e_lay.addLayout(e_head)

        self.events_list = QListWidget()
        self.events_list.setObjectName("EventsList")
        self.events_list.setMinimumHeight(150)
        self.events_list.setMaximumHeight(220)
        e_lay.addWidget(self.events_list)
        layout.addWidget(events_card)

        layout.addStretch()
        self.setWidget(container)

    def _on_quick_panic_clicked(self):
        if "lift" in self.btn_quick_panic.text().lower() and hasattr(self.main_win, "lift_panic_mode"):
            self.main_win.lift_panic_mode()
        else:
            self.main_win.toggle_panic_mode()

    def _on_banner_btn_action(self):
        """Toggles panic off if currently active, or reloads rules."""
        is_panic = self.app_core.get_panic_mode(force_refresh=True)
        if is_panic or self.btn_reload.text() == "Restore Traffic":
            if hasattr(self.main_win, "lift_panic_mode"):
                self.main_win.lift_panic_mode()
            else:
                self.main_win.toggle_panic_mode()
        else:
            self.main_win.reload_firewall()

    def _dialog_block_ip(self):
        if not self.main_win.authorize_admin_change("block an IP address"):
            return
        from PyQt6.QtWidgets import QInputDialog
        ip, ok = QInputDialog.getText(self, "Quick Block IP", "Enter IP address or CIDR range to drop immediately:")
        if ok and ip.strip():
            target = ip.strip()
            if self.app_core.block_ip(target):
                self.main_win.fw_logger.log_event("ip_blocked", "warning", f"Blocked IP on Windows 11: {target}")
                QMessageBox.information(self, "IP Blocked", f"Successfully dropped traffic for {target}")
                self.refresh()
            else:
                QMessageBox.warning(self, "Block Failed", f"Could not block {target}. Please check IP format.")

    def refresh(self):
        if not HAS_PYQT6:
            return
        summary = self.app_core.get_summary()
        active_prof = self.profiles.get_active_profile()

        set_text_if_changed(self.card_zone_val, summary.get('default_zone', 'Private'))
        set_text_if_changed(self.card_profile_val, active_prof or "Home")

        stats = self.monitor.get_connection_stats()
        set_text_if_changed(self.card_conns_val, str(stats.get('total', 0)))

        q_items = self.av_engine.quarantine.list_quarantined()
        set_text_if_changed(self.card_threats_val, str(len(q_items)))

        # Update novel stats
        if hasattr(self.main_win, 'honeypot_mgr') and self.main_win.honeypot_mgr:
            h_stats = self.main_win.honeypot_mgr.get_trap_stats()
            set_text_if_changed(self.card_trapnet_val, f"{h_stats.get('total_traps', 0)} Trapped ({h_stats.get('auto_blocked_count', 0)} Banned)")

        if hasattr(self.main_win, 'chainguard_engine') and self.main_win.chainguard_engine:
            cg_stats = self.main_win.chainguard_engine.get_stats()
            set_text_if_changed(self.card_chainguard_val, f"{cg_stats.get('active_suspicious_count', 0)} Active ({cg_stats.get('total_historical_events', 0)} Total)")

        if hasattr(self.main_win, 'appprint_engine') and self.main_win.appprint_engine:
            ap_stats = self.main_win.appprint_engine.get_stats()
            set_text_if_changed(self.card_appprint_val, f"{ap_stats.get('total_anomalies_detected', 0)} Alerts ({ap_stats.get('total_apps_profiled', 0)} Apps)")

        if hasattr(self.main_win, 'darkweb_monitor') and self.main_win.darkweb_monitor:
            dw_stats = self.main_win.darkweb_monitor.get_stats()
            set_text_if_changed(self.card_darkweb_val, f"{dw_stats.get('compromised_accounts', 0)} Breached ({dw_stats.get('total_monitored', 0)}/{dw_stats.get('max_allowed', 999)})")

        if hasattr(self.main_win, 'aegismind_engine') and self.main_win.aegismind_engine:
            am_stats = self.main_win.aegismind_engine.get_stats()
            am_elev = am_stats.get('elevated_clusters', 0)
            am_cont = am_stats.get('total_containments', 0)
            am_concepts = am_stats.get('brain_total_concepts', 0)
            am_state = (
                "Sandbox" if (am_stats.get('is_enabled', True) and am_stats.get('is_running', False) and am_stats.get('training_mode', False))
                else ("Active" if (am_stats.get('is_enabled', True) and am_stats.get('is_running', False)) else ("Paused" if not am_stats.get('is_enabled', True) else "Standby"))
            )
            set_text_if_changed(self.card_aegismind_val, f"{am_elev} Threats ({am_cont} Contained • {am_concepts} Learned • {am_state})")

        # Update banner & panic controls
        is_panic_active = self.app_core.get_panic_mode()
        is_offline_pending = bool(
            hasattr(self.main_win, 'offline_scanner')
            and self.main_win.offline_scanner
            and self.main_win.offline_scanner.is_pending()
        )
        panic_btn_sig = bool(is_panic_active)
        if getattr(self, "_last_panic_btn_sig", None) != panic_btn_sig:
            self._last_panic_btn_sig = panic_btn_sig
            if hasattr(self, 'btn_quick_panic') and self.btn_quick_panic:
                if is_panic_active:
                    self.btn_quick_panic.setText("🟢 Lift Panic Lockdown")
                    self.btn_quick_panic.setProperty("class", "suggested-action action-card-btn")
                else:
                    self.btn_quick_panic.setText("⛔ Panic Lockdown")
                    self.btn_quick_panic.setProperty("class", "destructive-action action-card-btn")
                self.btn_quick_panic.style().unpolish(self.btn_quick_panic)
                self.btn_quick_panic.style().polish(self.btn_quick_panic)

        vpn_badge = "VPN: Off (Direct)"
        vpn_state = "INACTIVE"
        try:
            from backend.vpn_intel import get_vpn_status
            vst = get_vpn_status(force=False)
            vpn_state = str(vst.get("state") or "INACTIVE")
            vpn_badge = str(vst.get("summary_badge") or vpn_badge)
        except Exception:
            pass

        banner_sig = (
            bool(is_panic_active),
            is_offline_pending,
            str(active_prof),
            summary.get('total_ports'),
            summary.get('blocked_ips'),
            vpn_badge,
        )
        if getattr(self, "_last_banner_sig", None) != banner_sig:
            prev_panic_pending = getattr(self, "_last_banner_btn_state", None)
            self._last_banner_sig = banner_sig
            vpn_seg = f" • 🔒 {vpn_badge}" if vpn_state == "ACTIVE" else (f" • 🟡 {vpn_badge}" if vpn_state == "STANDBY" else f" • {vpn_badge}")
            if is_panic_active:
                self.banner_title.setText("⚠️ PANIC LOCKDOWN ACTIVE")
                self.banner_sub.setText("All network traffic is currently severed across all Windows network adapters")
                if prev_panic_pending != "panic":
                    self.btn_reload.setText("Restore Traffic")
                    repolish_widget(self.btn_reload, "suggested-action")
                    self._last_banner_btn_state = "panic"
            elif is_offline_pending:
                self.banner_title.setText(f"Corporate Protection Active — {active_prof} Mode")
                self.banner_sub.setText(f"⚠️ Offline Reboot Scan scheduled for next Windows startup • Auto-Remediation Active{vpn_seg}")
                if prev_panic_pending != "normal":
                    self.btn_reload.setText("Reload")
                    repolish_widget(self.btn_reload, "")
                    self._last_banner_btn_state = "normal"
            else:
                self.banner_title.setText(f"Corporate Protection Active — {active_prof} Mode")
                self.banner_sub.setText(f"Windows Firewall Active • {summary.get('total_ports')} ports open, {summary.get('blocked_ips')} IPs blocked{vpn_seg}")
                if prev_panic_pending != "normal":
                    self.btn_reload.setText("Reload")
                    repolish_widget(self.btn_reload, "")
                    self._last_banner_btn_state = "normal"

        # Recent events action list with high-contrast color badges
        events = self.main_win.fw_logger.get_recent_events(limit=10)
        events_sig = tuple((e.get('timestamp', ''), e.get('severity', ''), e.get('message', '')) for e in events)
        if getattr(self, "_last_events_sig", None) != events_sig:
            self._last_events_sig = events_sig
            self.events_list.setUpdatesEnabled(False)
            try:
                self.events_list.clear()
                if not events:
                    self.events_list.addItem("✓ No recent security incidents. System operating normally.")
                else:
                    for e in events:
                        time_str = format_time_only_local(e.get('timestamp', ''), assume_utc_for_naive=True)
                        sev = e.get('severity', '').upper()
                        icon = "🔴" if sev in ("CRITICAL", "HIGH") else ("🟡" if sev in ("WARNING", "WARN") else "🔵")
                        msg = f"{icon} [{time_str}] {sev:<8} │ {e.get('message', '')}"
                        self.events_list.addItem(msg)
            finally:
                self.events_list.setUpdatesEnabled(True)
