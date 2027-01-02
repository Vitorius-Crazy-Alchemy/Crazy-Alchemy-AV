"""
Vitorius Firewall Win - Windows 11 Main Application Window
Modern Fluent/Adwaita layout with navigation sidebar, header actions (Panic, Reload),
and stacked page views replicating the Linux workflow 1:1.
"""

from __future__ import annotations

import sys
import os
import time
import importlib
import concurrent.futures
import logging
import threading
from pathlib import Path
from typing import Optional

logger = logging.getLogger('vitorius.win.app')

try:
    from PyQt6.QtWidgets import (
        QMainWindow, QWidget, QHBoxLayout, QVBoxLayout, QListWidget,
        QListWidgetItem, QStackedWidget, QLabel, QPushButton, QFrame,
        QMessageBox, QApplication
    )
    from PyQt6.QtCore import Qt, QTimer, QSize, pyqtSignal
    from PyQt6.QtGui import QIcon, QCloseEvent, QKeySequence, QShortcut, QPixmap, QPainter, QPainterPath
    HAS_PYQT6 = True
except ImportError:
    HAS_PYQT6 = False
    class QMainWindow: pass
    class QWidget: pass

from ui.styles import (
    FLUENT_DARK_STYLE, FLUENT_LIGHT_STYLE,
    get_theme_stylesheet, get_system_theme
)
from ui.tray_win import WindowsTrayIndicator
from ui.taskbar_win import (
    WindowsTaskbarProgress,
    set_app_user_model_id,
    set_window_app_user_model_properties,
    APP_USER_MODEL_ID,
)


_LAZY_PAGE_SPECS = (
    ("dashboard", "ui.pages.dashboard", "DashboardPage"),
    ("cybermap", "ui.pages.cyber_map", "CyberMapPage"),
    ("aegismind", "ui.pages.aegismind", "AegisMindPage"),
    ("antivirus", "ui.pages.antivirus", "AntivirusPage"),
    ("rules", "ui.pages.rules", "RulesPage"),
    ("monitor", "ui.pages.monitor", "MonitorPage"),
    ("apps", "ui.pages.apps", "AppsPage"),
    ("profiles", "ui.pages.profiles", "ProfilesPage"),
    ("audit", "ui.pages.audit_enterprise", "AuditEnterprisePage"),
    ("plugins", "ui.pages.plugins", "PluginsPage"),
    ("fleet", "ui.pages.fleet", "FleetPage"),
    ("logs", "ui.pages.logs", "LogsPage"),
    ("device_options", "ui.pages.device_options", "DeviceOptionsPage"),
    ("settings", "ui.pages.settings", "SettingsPage"),
)


class _LazyPageRegistry(dict):
    """
    Dict-compatible page container that instantiates heavy UI pages on first access
    while keeping `isinstance(win.pages, dict)` and `win.pages[key]` seamless.
    """

    def __init__(self, main_win, stack):
        super().__init__()
        self._main_win = main_win
        self._stack = stack
        self._specs = {p_id: (mod_path, cls_name) for p_id, mod_path, cls_name in _LAZY_PAGE_SPECS}
        self._placeholders = {}

    def register_placeholder(self, p_id: str, placeholder) -> None:
        self._placeholders[p_id] = placeholder

    def is_loaded(self, p_id: str) -> bool:
        return dict.__contains__(self, p_id)

    def get_if_loaded(self, p_id: str, default=None):
        return dict.get(self, p_id, default)

    def loaded_items(self):
        return list(dict.items(self))

    def _materialize(self, p_id: str):
        if dict.__contains__(self, p_id):
            return dict.__getitem__(self, p_id)
        spec = self._specs.get(p_id)
        if spec is None:
            raise KeyError(p_id)
        mod_path, cls_name = spec
        mod = importlib.import_module(mod_path)
        widget = getattr(mod, cls_name)(self._main_win)
        dict.__setitem__(self, p_id, widget)
        ph = self._placeholders.pop(p_id, None)
        if self._stack is not None:
            if ph is not None:
                idx = self._stack.indexOf(ph)
                was_current = (self._stack.currentWidget() is ph)
                self._stack.removeWidget(ph)
                ph.deleteLater()
                if idx >= 0:
                    self._stack.insertWidget(idx, widget)
                else:
                    self._stack.addWidget(widget)
                if was_current:
                    self._stack.setCurrentWidget(widget)
            else:
                self._stack.addWidget(widget)
        return widget

    def __contains__(self, key):
        return dict.__contains__(self, key) or key in self._specs

    def __getitem__(self, key):
        if dict.__contains__(self, key):
            return dict.__getitem__(self, key)
        return self._materialize(key)

    def get(self, key, default=None):
        if dict.__contains__(self, key):
            return dict.__getitem__(self, key)
        if key in self._specs:
            return self._materialize(key)
        return default


class VitoriusFirewallMainWindow(QMainWindow if HAS_PYQT6 else object):
    """Main Application Window for Windows 11."""

    if HAS_PYQT6:
        gui_ipc_requested = pyqtSignal(str, str)
        signature_sync_completed = pyqtSignal(bool, str, int)
        aegismind_warning_raised = pyqtSignal(object)
        _timer_prewarm_ready = pyqtSignal(int)

    def __init__(self, fw_core, av_engine, av_updater, monitor, scanner, profiles, fw_logger, project_dir: Path,
                 honeypot_mgr=None, chainguard_engine=None, appprint_engine=None, realtime_shield=None,
                 offline_scanner=None, darkweb_monitor=None, email_shield=None, exploit_shield=None,
                 defender_mgr=None, browser_shield=None, telemetry_shield=None, enterprise_audit=None,
                 aegismind_engine=None, plugin_manager=None, fleet_manager=None, symbiosis_hub=None):
        if HAS_PYQT6:
            super().__init__()

        self.fw_core = fw_core
        self.av_engine = av_engine
        self.av_updater = av_updater
        self.monitor = monitor
        self.scanner = scanner
        self.profiles = profiles
        self.fw_logger = fw_logger
        self.project_dir = project_dir
        self.honeypot_mgr = honeypot_mgr
        self.chainguard_engine = chainguard_engine
        self.appprint_engine = appprint_engine
        self.realtime_shield = realtime_shield
        self.offline_scanner = offline_scanner
        self.darkweb_monitor = darkweb_monitor
        self.email_shield = email_shield
        self.exploit_shield = exploit_shield
        self.defender_mgr = defender_mgr
        self.aegismind_engine = aegismind_engine
        self.plugin_manager = plugin_manager
        self.fleet_manager = fleet_manager
        self.symbiosis_hub = symbiosis_hub
        self._force_quit = False
        self._panic_toggle_busy = False

        # Telemetry Shield & Audit Enterprise Engines (persistent IP/process/file/telemetry ledger)
        try:
            from backend.telemetry_shield import get_telemetry_shield
            from backend.enterprise_audit import get_enterprise_audit
            self.telemetry_shield = telemetry_shield or get_telemetry_shield(
                fw_core=self.fw_core, profiles=self.profiles, fw_logger=self.fw_logger
            )
            self.enterprise_audit = enterprise_audit or get_enterprise_audit(
                fw_core=self.fw_core,
                profiles=self.profiles,
                fw_logger=self.fw_logger,
                telemetry_shield=self.telemetry_shield,
            )
            if self.profiles.get_setting("audit_enterprise_enabled", True) and os.environ.get("QT_QPA_PLATFORM", "").lower() != "offscreen":
                self.enterprise_audit.start_background_sampler(interval_sec=4.0)
        except Exception as e:
            logger.debug(f"Audit Enterprise initialization notice: {e}")
            self.telemetry_shield = None
            self.enterprise_audit = None

        # AegisMind™ Autonomous AI-Agent & Unknown-Exploit Engine
        if self.aegismind_engine is None:
            try:
                from backend.aegismind import AegisMindEngine
                self.aegismind_engine = AegisMindEngine(
                    fw_core=self.fw_core,
                    fw_logger=self.fw_logger,
                    honeypot_mgr=self.honeypot_mgr,
                    adaptive_engine=getattr(self.profiles, "adaptive", None),
                    enterprise_audit=self.enterprise_audit,
                    profiles=self.profiles,
                    av_engine=self.av_engine,
                    auto_contain=bool(self.profiles.get_setting("aegismind_auto_contain", True)),
                    training_mode=bool(self.profiles.get_setting("aegismind_training_mode", False)),
                    auto_learn=bool(self.profiles.get_setting("aegismind_auto_learn", True)),
                    enable_localhost_decoy=bool(self.profiles.get_setting("aegismind_localhost_decoy", True)),
                    enable_stackwalk=bool(self.profiles.get_setting("aegismind_stackwalk_enabled", True)),
                    brain_traps_enabled=bool(self.profiles.get_setting("aegismind_brain_traps_enabled", False)),
                    trap_profile=str(self.profiles.get_setting("aegismind_trap_profile", "adaptive") or "adaptive"),
                    warn_on_action=bool(self.profiles.get_setting("aegismind_warn_on_action", True)),
                    alert_callback=lambda evt: self.fw_logger.log_event(
                        "aegismind_threat",
                        "critical" if ("Training" not in evt.action_taken and ("Frozen" in evt.action_taken or "Containment" in evt.action_taken or "Quarantined" in evt.action_taken or evt.convergence_score >= 0.90)) else "warning",
                        f"AegisMind™ [{','.join(evt.phases)}] AI={int(evt.ai_threat_prob * 100)}%: {evt.process_name} (PID {evt.pid}) - {evt.details}",
                    ) if self.fw_logger else None,
                )
                if (
                    self.profiles.get_setting("aegismind_enabled", True)
                    and os.environ.get("QT_QPA_PLATFORM", "").lower() != "offscreen"
                ):
                    self.aegismind_engine.start()
            except Exception as e:
                logger.debug(f"AegisMind initialization notice: {e}")
                self.aegismind_engine = None
        if self.fw_core is not None and self.aegismind_engine is not None:
            try:
                self.fw_core.aegismind_engine = self.aegismind_engine
            except Exception:
                pass
        if self.aegismind_engine is not None:
            try:
                self.aegismind_engine.warning_callback = self._enqueue_aegismind_warning
            except Exception:
                pass
        if self.symbiosis_hub is None and self.aegismind_engine is not None:
            try:
                from backend.symbiosis import SymbiosisHub
                self.symbiosis_hub = SymbiosisHub(
                    profiles=self.profiles,
                    aegismind_engine=self.aegismind_engine,
                    fw_logger=self.fw_logger,
                )
                self.aegismind_engine.set_symbiosis_hub(self.symbiosis_hub)
            except Exception as _sym_e:
                logger.debug(f"SymbiosisHub window init notice: {_sym_e}")
        elif self.symbiosis_hub is not None and self.aegismind_engine is not None:
            try:
                self.aegismind_engine.set_symbiosis_hub(self.symbiosis_hub)
            except Exception:
                pass
        self._last_tray_msg_is_aegismind = False

        # Browser Web Shield & Crazy-Style AdBlock Companion
        if browser_shield:
            self.browser_shield = browser_shield
            if getattr(self.browser_shield, "telemetry_shield", None) is None and self.telemetry_shield is not None:
                self.browser_shield.telemetry_shield = self.telemetry_shield
            if getattr(self.browser_shield, "aegismind_callback", None) is None and self.aegismind_engine is not None:
                self.browser_shield.aegismind_callback = self.aegismind_engine.record_control_plane_probe
            if hasattr(self.browser_shield, "attach_correlations"):
                self.browser_shield.attach_correlations(
                    aegismind_engine=self.aegismind_engine,
                    enterprise_audit=self.enterprise_audit,
                    email_shield=self.email_shield,
                )
        else:
            try:
                from backend.browser_shield import BrowserCompanionServer, ExtensionDeployer
                ExtensionDeployer.deploy_extension_files()
                if self.aegismind_engine is not None:
                    try:
                        self.aegismind_engine.refresh_integrity_baseline()
                    except Exception:
                        pass
                self.browser_shield = BrowserCompanionServer(
                    port=49211,
                    fw_logger=self.fw_logger,
                    profiles=self.profiles,
                    telemetry_shield=self.telemetry_shield,
                    aegismind_callback=getattr(self.aegismind_engine, "record_control_plane_probe", None),
                    aegismind_engine=self.aegismind_engine,
                    enterprise_audit=self.enterprise_audit,
                    email_shield=self.email_shield,
                )
                if self.profiles.get_setting("browser_protection", True):
                    self.browser_shield.start()
            except Exception as e:
                logger.debug(f"Browser companion setup notice: {e}")
                self.browser_shield = None

        if self.email_shield is not None and self.browser_shield is not None and hasattr(self.email_shield, "attach_correlations"):
            try:
                self.email_shield.attach_correlations(
                    browser_shield=self.browser_shield,
                    aegismind_engine=self.aegismind_engine,
                    enterprise_audit=self.enterprise_audit,
                )
            except Exception:
                pass

        # Versioned Plugin Manager (persists user plugins across future Crazy Alchemy versions)
        created_plugin_mgr = False
        subsystem_map = {
            "fw_core": self.fw_core,
            "av_engine": self.av_engine,
            "av_updater": self.av_updater,
            "monitor": self.monitor,
            "scanner": self.scanner,
            "profiles": self.profiles,
            "fw_logger": self.fw_logger,
            "honeypot_mgr": self.honeypot_mgr,
            "chainguard_engine": self.chainguard_engine,
            "appprint_engine": self.appprint_engine,
            "realtime_shield": self.realtime_shield,
            "offline_scanner": self.offline_scanner,
            "darkweb_monitor": self.darkweb_monitor,
            "email_shield": self.email_shield,
            "exploit_shield": self.exploit_shield,
            "aegismind_engine": self.aegismind_engine,
            "symbiosis_hub": self.symbiosis_hub,
            "enterprise_audit": self.enterprise_audit,
            "telemetry_shield": self.telemetry_shield,
            "browser_shield": self.browser_shield,
            "defender_mgr": self.defender_mgr,
        }
        if self.plugin_manager is None:
            try:
                from backend.plugins import PluginManager, DEFAULT_APP_VERSION
                _app_ver = DEFAULT_APP_VERSION
                try:
                    import __main__ as _mm
                    _app_ver = str(getattr(_mm, "__version__", "") or DEFAULT_APP_VERSION)
                except Exception:
                    pass
                self.plugin_manager = PluginManager(subsystems=subsystem_map, app_version=_app_ver)
                self.plugin_manager.attach_subsystems(plugin_manager=self.plugin_manager)
                created_plugin_mgr = True
                try:
                    self.plugin_manager.sync_bundled_first_party_plugins(self.project_dir / "plugins")
                except Exception as _psync_e:
                    logger.debug(f"Bundled plugin sync notice: {_psync_e}")
                auto_load = (
                    bool(self.profiles.get_setting("plugins_enabled", True))
                    and bool(self.profiles.get_setting("plugins_auto_load", True))
                    and os.environ.get("QT_QPA_PLATFORM", "").lower() != "offscreen"
                )
                self.plugin_manager.discover_plugins(auto_load_enabled=auto_load)
            except Exception as e:
                logger.debug(f"Plugin manager initialization notice: {e}")
                self.plugin_manager = None
        else:
            try:
                subsystem_map["plugin_manager"] = self.plugin_manager
                self.plugin_manager.attach_subsystems(**subsystem_map)
            except Exception:
                pass

        if created_plugin_mgr and self.plugin_manager is not None and self.aegismind_engine is not None:
            prev_am_cb = getattr(self.aegismind_engine, "alert_callback", None)
            def _win_am_alert_bridge(evt, _prev=prev_am_cb):
                if _prev:
                    try:
                        _prev(evt)
                    except Exception:
                        pass
                self.dispatch_plugin_hook("on_aegismind_event", evt)
            self.aegismind_engine.alert_callback = _win_am_alert_bridge

        self.setWindowTitle("Crazy Alchemy 27")
        self.resize(1120, 740)
        if HAS_PYQT6:
            self.setMinimumSize(960, 640)

        # Set taskbar ID and icons (derived from crazy_alchemy.jpg)
        set_app_user_model_id()
        from backend.paths import get_resource_dir
        res_dir = get_resource_dir()

        def _resolve_icon_asset(filename: str) -> Path:
            for base_dir in (project_dir, res_dir, Path(__file__).resolve().parent.parent):
                cand = base_dir / "data" / "icons" / filename
                if cand.exists():
                    return cand
            return project_dir / "data" / "icons" / filename

        self.icon_path = _resolve_icon_asset("crazyalchemy.ico")
        self.panic_icon_path = _resolve_icon_asset("crazyalchemy-panic.ico")

        if HAS_PYQT6:
            app_icon = self._build_app_qicon(panic=False)
            if not app_icon.isNull():
                self.setWindowIcon(app_icon)
                q_app = QApplication.instance()
                if q_app:
                    q_app.setWindowIcon(app_icon)

        self.pages = {}
        self.taskbar = WindowsTaskbarProgress()
        self.current_theme = self.profiles.get_setting("theme", "dark")
        self._profile_switch_lock = threading.Lock()
        self._profile_gen_lock = threading.Lock()
        self._profile_switch_gen = 0
        self._prewarm_lock = threading.Lock()
        self._prewarm_in_flight = False
        self._prewarm_seq = 0
        self._prewarm_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="ui-cache-prewarm"
        )
        self._applied_theme_qss: Optional[str] = None
        self._last_page_refresh_ts: float = 0.0
        self._init_ui()

        # Initialize System Tray
        self.tray = WindowsTrayIndicator(self, self.icon_path, self.panic_icon_path)
        if HAS_PYQT6 and self.tray and getattr(self.tray, "tray_icon", None):
            try:
                self.tray.tray_icon.messageClicked.connect(self._on_tray_message_clicked)
            except Exception:
                pass

        # Automatic background monitor & refresh timer
        self.monitor.start()
        if HAS_PYQT6:
            self.gui_ipc_requested.connect(self._handle_gui_ipc_command)
            self.signature_sync_completed.connect(self._on_signature_sync_completed)
            self.aegismind_warning_raised.connect(self._on_aegismind_warning)
            self._timer_prewarm_ready.connect(self._on_timer_prewarm_ready)
            self.refresh_timer = QTimer(self)
            self.refresh_timer.timeout.connect(self._on_scheduled_timer_tick)
            if self.profiles.get_setting("auto_refresh", True):
                self.refresh_timer.start(4000)
            QTimer.singleShot(200, self._on_scheduled_timer_tick)

        # Single-instance local IPC endpoint for Explorer right-click --scan & window activation
        self.gui_ipc = None
        if HAS_PYQT6:
            try:
                from backend.gui_ipc import GuiIpcServer
                self.gui_ipc = GuiIpcServer(
                    on_command=self._enqueue_gui_ipc_command,
                    anomaly_callback=getattr(self.aegismind_engine, "record_control_plane_probe", None),
                )
                self.gui_ipc.start()
            except Exception as e:
                logger.debug(f"GUI IPC server startup notice: {e}")

        # Startup log
        self.fw_logger.log_event("app_startup", "info", "Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) started successfully")

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        self.apply_theme(self.current_theme, save_preference=False)

        central = QWidget()
        central.setObjectName("CentralWidget")
        main_layout = QHBoxLayout(central)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # ── 1. Left Sidebar Navigation Rail ──
        sidebar = QWidget()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(240)
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(10, 14, 10, 14)
        sb_layout.setSpacing(8)

        # Top-Left Logo / Picture (crazy_alchemy.jpg)
        from backend.paths import get_resource_dir
        res_dir = get_resource_dir()
        img_path = self.project_dir / "crazy_alchemy.jpg"
        if not img_path.exists():
            img_path = res_dir / "crazy_alchemy.jpg"
        if not img_path.exists():
            img_path = Path(__file__).resolve().parent.parent / "crazy_alchemy.jpg"

        if img_path.exists():
            logo_lbl = QLabel()
            logo_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
            raw_pixmap = QPixmap(str(img_path))
            if not raw_pixmap.isNull():
                # Smooth scaling to fit perfectly within the 240px sidebar (150x150, KeepAspectRatio)
                scaled_pixmap = raw_pixmap.scaled(
                    150, 150,
                    Qt.AspectRatioMode.KeepAspectRatio,
                    Qt.TransformationMode.SmoothTransformation
                )
                # Apply antialiased rounded corners for high-end aesthetic
                rounded = QPixmap(scaled_pixmap.size())
                rounded.fill(Qt.GlobalColor.transparent)
                painter = QPainter(rounded)
                painter.setRenderHint(QPainter.RenderHint.Antialiasing)
                clip_path = QPainterPath()
                clip_path.addRoundedRect(0, 0, scaled_pixmap.width(), scaled_pixmap.height(), 12, 12)
                painter.setClipPath(clip_path)
                painter.drawPixmap(0, 0, scaled_pixmap)
                painter.end()

                logo_lbl.setPixmap(rounded)
                logo_lbl.setStyleSheet("padding: 2px; margin-bottom: 2px;")
                sb_layout.addWidget(logo_lbl, alignment=Qt.AlignmentFlag.AlignCenter)

        # App Brand Header
        brand_box = QHBoxLayout()
        brand_icon = QLabel("🛡️")
        brand_icon.setStyleSheet("font-size: 20px;")
        brand_lbl = QLabel("Crazy Alchemy 27")
        brand_lbl.setStyleSheet("font-size: 14px; font-weight: bold; color: #58a6ff;")
        brand_box.addWidget(brand_icon)
        brand_box.addWidget(brand_lbl)
        brand_box.addStretch()
        sb_layout.addLayout(brand_box)

        # Navigation List
        self.nav_list = QListWidget()
        self.nav_list.setObjectName("NavList")
        nav_items = [
            ("dashboard", "📊 Dashboard"),
            ("cybermap", "🏙️ Gibson 3D Map"),
            ("aegismind", "🧠 AegisMind AI"),
            ("antivirus", "🦠 Antivirus & Threats"),
            ("rules", "🧱 Firewall Rules"),
            ("monitor", "📡 Network Monitor"),
            ("apps", "💻 Services & Apps"),
            ("profiles", "🌐 Security Profiles"),
            ("audit", "🛡️ Audit Enterprise"),
            ("plugins", "🧩 Plugins"),
            ("fleet", "🌐 LAN Fleet"),
            ("logs", "📜 Event Log"),
            ("device_options", "🛠️ Device Options"),
            ("settings", "⚙️ Settings"),
        ]

        for p_id, label in nav_items:
            item = QListWidgetItem(label)
            item.setData(Qt.ItemDataRole.UserRole, p_id)
            self.nav_list.addItem(item)

        self.nav_list.currentRowChanged.connect(self._on_nav_changed)
        sb_layout.addWidget(self.nav_list, stretch=1)

        # Bottom Status Indicator Pill
        self.status_pill = QLabel("🛡️ Protection Active")
        self.status_pill.setProperty("class", "status-pill-active")
        self.status_pill.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sb_layout.addWidget(self.status_pill)

        try:
            from backend.admin_auth import is_guest_or_restricted_session
            if is_guest_or_restricted_session():
                self.setWindowTitle("Crazy Alchemy 27 (Protected Guest Mode — Admin Password Required for Changes)")
                guest_badge = QLabel("🔒 Guest Lock: Admin Password Required")
                guest_badge.setStyleSheet("color: #f0883e; font-size: 11px; font-weight: bold; padding: 4px;")
                guest_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
                guest_badge.setWordWrap(True)
                sb_layout.addWidget(guest_badge)
        except Exception:
            pass

        main_layout.addWidget(sidebar)

        # ── 2. Content Area & Header ──
        content_box = QWidget()
        c_layout = QVBoxLayout(content_box)
        c_layout.setContentsMargins(0, 0, 0, 0)
        c_layout.setSpacing(0)

        # Top Header Bar
        self.header_frame = QFrame()
        self.header_frame.setObjectName("HeaderBar")
        h_layout = QHBoxLayout(self.header_frame)
        h_layout.setContentsMargins(20, 10, 20, 10)

        self.header_title = QLabel("Dashboard")
        self.header_title.setObjectName("HeaderTitle")
        self.header_title.setStyleSheet("font-size: 15px; font-weight: bold;")
        h_layout.addWidget(self.header_title)
        h_layout.addStretch()

        # Panic Button in Header
        self.btn_panic = QPushButton("⛔ Panic Lockdown")
        self.btn_panic.setProperty("class", "destructive-action")
        self.btn_panic.setToolTip("Block ALL inbound and outbound network traffic immediately")
        self.btn_panic.clicked.connect(self._on_header_panic_clicked)
        h_layout.addWidget(self.btn_panic)

        btn_reload = QPushButton("🔄")
        btn_reload.setToolTip("Reload firewall rules")
        btn_reload.clicked.connect(self.reload_firewall)
        h_layout.addWidget(btn_reload)

        btn_about = QPushButton("ℹ️")
        btn_about.setToolTip("About Crazy Alchemy 27")
        btn_about.clicked.connect(self._show_about_dialog)
        h_layout.addWidget(btn_about)

        # Keyboard shortcuts
        self._shortcut_panic = QShortcut(QKeySequence("Alt+P"), self, self.toggle_panic_mode)
        QShortcut(QKeySequence("Ctrl+R"), self, self.reload_firewall)
        for idx in range(len(nav_items)):
            key_num = idx + 1 if idx < 9 else (0 if idx == 9 else None)
            if key_num is not None:
                QShortcut(QKeySequence(f"Ctrl+{key_num}"), self, lambda i=idx: self.nav_list.setCurrentRow(i))

        c_layout.addWidget(self.header_frame)

        # Stacked Pages (eagerly build only the landing DashboardPage; defer other heavy pages until first visit)
        self.stack = QStackedWidget()
        self.pages = _LazyPageRegistry(self, self.stack)
        for p_id, _mod_path, _cls_name in _LAZY_PAGE_SPECS:
            ph = QWidget()
            self.stack.addWidget(ph)
            self.pages.register_placeholder(p_id, ph)

        c_layout.addWidget(self.stack)
        main_layout.addWidget(content_box, stretch=1)

        self.setCentralWidget(central)
        self.nav_list.blockSignals(True)
        self.nav_list.setCurrentRow(0)
        self.nav_list.blockSignals(False)
        dash_widget = self.pages["dashboard"]
        self.stack.setCurrentWidget(dash_widget)

    def _on_nav_changed(self, row: int):
        if not HAS_PYQT6 or row < 0:
            return
        item = self.nav_list.item(row)
        p_id = item.data(Qt.ItemDataRole.UserRole)
        widget = self.pages.get(p_id)
        cmap = self.pages.get_if_loaded("cybermap")
        if cmap and hasattr(cmap, "set_animation_active"):
            cmap.set_animation_active(p_id == "cybermap")
        am_page = self.pages.get_if_loaded("aegismind")
        if am_page and hasattr(am_page, "causal_canvas") and hasattr(am_page.causal_canvas, "set_animation_active"):
            am_page.causal_canvas.set_animation_active(p_id == "aegismind" and am_page.tabs.currentIndex() == 0)
        if widget:
            self.stack.setCurrentWidget(widget)
            self.header_title.setText(item.text().split(" ", 1)[1])
            if hasattr(widget, 'refresh'):
                if p_id == "cybermap":
                    widget.refresh(force_poll=True)
                else:
                    widget.refresh()
                self._last_page_refresh_ts = time.monotonic()

    def focus_on_cyber_map(self, query: str = "", lens: Optional[str] = None):
        """Navigates to the Gibson 3D Cyber Map and focuses on a specific target."""
        self.navigate_to("cybermap")
        cmap = self.pages.get("cybermap")
        if cmap and hasattr(cmap, "focus_query"):
            cmap.focus_query(query, lens=lens)

    def navigate_to(self, page_id: str, tab_index: Optional[int] = None):
        if not HAS_PYQT6:
            return
        if page_id == "darkweb":
            page_id = "monitor"
            tab_index = 4
        elif page_id == "aegismind_hub" or (page_id == "monitor" and tab_index == 8):
            page_id = "aegismind"
            tab_index = None

        for row in range(self.nav_list.count()):
            item = self.nav_list.item(row)
            if item.data(Qt.ItemDataRole.UserRole) == page_id:
                self.nav_list.setCurrentRow(row)
                if tab_index is not None and page_id in self.pages:
                    p = self.pages[page_id]
                    if hasattr(p, "tabs"):
                        p.tabs.setCurrentIndex(tab_index)
                break

    def _enqueue_gui_ipc_command(self, action: str, target_path: str):
        """Marshals incoming IPC commands from background socket thread to the Qt GUI thread."""
        if HAS_PYQT6 and hasattr(self, "gui_ipc_requested"):
            self.gui_ipc_requested.emit(str(action), str(target_path))

    def _handle_gui_ipc_command(self, action: str, target_path: str):
        """Handles window activation and context-menu scan requests on the Qt main thread."""
        if not HAS_PYQT6:
            return
        self.show()
        self.showNormal()
        self.raise_()
        self.activateWindow()

        if action == "scan" and target_path:
            self.navigate_to("antivirus")
            av_page = self.pages.get("antivirus")
            if av_page and hasattr(av_page, "_start_scan_thread"):
                if getattr(av_page, "_scan_in_progress", False):
                    QMessageBox.information(
                        self,
                        "Scan Already In Progress",
                        f"A scan is already running. Wait for it to finish before scanning:\n{target_path}",
                    )
                    return
                av_page._start_scan_thread(target_path, from_context_menu=True)

    def dispatch_plugin_hook(self, hook_name: str, *args, **kwargs) -> int:
        """Safely dispatches a runtime hook to active plugins if PluginManager is available."""
        pm = getattr(self, "plugin_manager", None)
        if pm is None or not hasattr(pm, "dispatch_hook"):
            return 0
        try:
            return int(pm.dispatch_hook(hook_name, *args, **kwargs))
        except Exception as exc:
            logger.debug(f"Plugin hook '{hook_name}' dispatch notice: {exc}")
            return 0

    def authorize_admin_change(self, action_description: str = "modify security settings") -> bool:
        """
        Requires the Windows Administrator password when running on a Guest / non-Admin
        account while machine-wide All-Users Guest Lock is active. Fails closed on error.
        """
        try:
            from backend.admin_auth import require_admin_authorization
            log_cb = self.fw_logger.log_event if hasattr(self, "fw_logger") and self.fw_logger else None
            return require_admin_authorization(self, action_description=action_description, logger_cb=log_cb)
        except Exception as e:
            logger.error(f"Admin authorization check failed closed: {e}")
            return False

    def apply_theme(self, theme_name: str = "dark", save_preference: bool = True) -> bool:
        """Applies High-Contrast Dark or Fluent Light theme dynamically across all UI components."""
        if not HAS_PYQT6:
            return False
        if save_preference and not self.authorize_admin_change("change application theme"):
            return False
        theme_name = str(theme_name).lower().strip()
        if theme_name not in ["dark", "light", "system"]:
            theme_name = "dark"

        self.current_theme = theme_name
        qss = get_theme_stylesheet(theme_name)
        app = QApplication.instance()
        if qss != self._applied_theme_qss:
            self._applied_theme_qss = qss
            if app:
                if self.styleSheet():
                    self.setStyleSheet("")
                app.setStyleSheet(qss)
            else:
                self.setStyleSheet(qss)

        if save_preference:
            self.profiles.update_settings({"theme": theme_name})
            self.fw_logger.log_event("theme_changed", "info", f"Theme switched to: {theme_name}")
            self.dispatch_plugin_hook("on_config_changed", {"theme": theme_name})

        # Propagate theme notification only to already-instantiated pages
        if hasattr(self, "pages") and isinstance(self.pages, dict):
            iter_fn = getattr(self.pages, "loaded_items", self.pages.items)
            for p_id, page in iter_fn():
                if hasattr(page, "on_theme_changed"):
                    try:
                        page.on_theme_changed(theme_name)
                    except Exception as e:
                        logger.debug(f"Page theme notice ({p_id}): {e}")
        return True

    def _set_panic_controls_enabled(self, enabled: bool):
        """Enables or disables panic toggle buttons/actions to prevent queued double-toggles."""
        if not HAS_PYQT6:
            return
        if hasattr(self, "btn_panic") and self.btn_panic:
            self.btn_panic.setEnabled(enabled)
        if hasattr(self, "_shortcut_panic") and self._shortcut_panic:
            self._shortcut_panic.setEnabled(enabled)
        get_loaded = getattr(self.pages, "get_if_loaded", self.pages.get) if hasattr(self, "pages") and isinstance(self.pages, dict) else None
        dash = get_loaded("dashboard") if get_loaded else None
        if dash is not None:
            if hasattr(dash, "btn_quick_panic") and dash.btn_quick_panic:
                dash.btn_quick_panic.setEnabled(enabled)
            if hasattr(dash, "btn_reload") and dash.btn_reload:
                dash.btn_reload.setEnabled(enabled)
        if hasattr(self, "tray") and self.tray and getattr(self.tray, "act_panic", None):
            self.tray.act_panic.setEnabled(enabled)

    def _unlock_panic_controls(self):
        self._panic_toggle_busy = False
        self._set_panic_controls_enabled(True)

    def _on_header_panic_clicked(self):
        if "lift" in self.btn_panic.text().lower():
            self.lift_panic_mode()
        else:
            self.toggle_panic_mode()

    def lift_panic_mode(self):
        """Explicitly lifts Panic Lockdown without risking accidental re-engagement."""
        self._apply_panic_toggle(expected_target=False)

    def toggle_panic_mode(self):
        self._apply_panic_toggle(expected_target=None)

    def _apply_panic_toggle(self, expected_target: Optional[bool] = None):
        if getattr(self, "_panic_toggle_busy", False):
            return
        self._panic_toggle_busy = True
        self._set_panic_controls_enabled(False)
        try:
            action_label = "lift Panic Lockdown" if expected_target is False else "toggle Panic Lockdown"
            if not self.authorize_admin_change(action_label):
                return
            is_panic = self.fw_core.get_panic_mode(force_refresh=True)
            if expected_target is False and not is_panic:
                self._update_status_ui(force_refresh=True)
                self._refresh_panic_views()
                return
            new_state = not is_panic

            if new_state:
                confirm = QMessageBox.critical(
                    self,
                    "Engage Panic Lockdown?",
                    "This will immediately cut 100% of all incoming and outgoing network traffic across all network adapters.\n\nEngage Panic Lockdown now?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                    QMessageBox.StandardButton.Cancel
                )
                if confirm != QMessageBox.StandardButton.Yes:
                    return

            ok = self.fw_core.set_panic_mode(new_state)
            if ok:
                if new_state:
                    self.fw_logger.log_event("panic_on", "critical", "Panic Lockdown ENABLED on Windows 11 — All traffic blocked")
                    self.tray.show_notification("Panic Mode Active", "All network traffic severed.", is_warning=True)
                else:
                    self.fw_logger.log_event("panic_off", "info", "Panic Lockdown DISABLED — Traffic restored")
                    self.tray.show_notification("Traffic Restored", "Panic lockdown lifted. Normal network traffic resumed.")
                self._update_status_ui(force_refresh=True)
                self._refresh_panic_views()
            else:
                action_desc = "engage" if new_state else "lift"
                QMessageBox.critical(
                    self,
                    "Panic Lockdown Error",
                    f"Failed to {action_desc} Windows Panic Lockdown.\n\n"
                    "Modifying Windows Defender Firewall policies requires Administrator privileges. "
                    "Please run Crazy Alchemy as Administrator, or approve the Windows UAC elevation prompt."
                )
                self._update_status_ui(force_refresh=True)
                self._refresh_panic_views()
        finally:
            if HAS_PYQT6 and QApplication.instance():
                QTimer.singleShot(250, self._unlock_panic_controls)
            else:
                self._unlock_panic_controls()

    def _refresh_panic_views(self):
        """Refreshes the dashboard and active page after a panic state change."""
        if not HAS_PYQT6:
            return
        get_loaded = getattr(self.pages, "get_if_loaded", self.pages.get) if hasattr(self, "pages") and isinstance(self.pages, dict) else None
        dash = get_loaded("dashboard") if get_loaded else None
        current_page = self.stack.currentWidget() if hasattr(self, "stack") and self.stack else None
        if dash is not None and dash is not current_page and hasattr(dash, "refresh"):
            dash.refresh()
        if current_page is not None and hasattr(current_page, "refresh"):
            current_page.refresh()

    def reload_firewall(self):
        if not self.authorize_admin_change("reload Windows Firewall rules"):
            return
        self.fw_core.reload()
        self.fw_logger.log_event("firewall_reloaded", "info", "Windows Firewall rules reloaded")
        self._update_status_ui()
        current_page = self.stack.currentWidget()
        if hasattr(current_page, 'refresh'):
            current_page.refresh()

    def _build_app_qicon(self, panic: bool = False):
        """Constructs a crisp multi-resolution QIcon from the generated icon set or crazy_alchemy.jpg."""
        icon = QIcon()
        prefix = "panic" if panic else "icon"
        ico_file = self.panic_icon_path if panic else self.icon_path
        icons_dir = ico_file.parent

        for sz in (16, 24, 32, 48, 64, 128, 256):
            png_p = icons_dir / f"{prefix}_{sz}x{sz}.png"
            if png_p.exists():
                icon.addFile(str(png_p), QSize(sz, sz))

        if icon.isNull() and ico_file.exists():
            icon = QIcon(str(ico_file))

        if icon.isNull():
            from backend.paths import get_resource_dir
            for cand in (
                self.project_dir / "crazy_alchemy.jpg",
                get_resource_dir() / "crazy_alchemy.jpg",
                Path(__file__).resolve().parent.parent / "crazy_alchemy.jpg",
            ):
                if cand.exists():
                    icon = QIcon(str(cand))
                    break
        return icon

    def _show_about_dialog(self):
        QMessageBox.about(
            self,
            "About Crazy Alchemy 27",
            "<h2>Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS)</h2>"
            "<p><b>Enterprise-Grade Windows 11 Firewall & Tri-Engine Antivirus Suite</b></p>"
            "<p>Featuring AegisMind™ AI Guard, Versioned Plugins, ALCHEMAP™ Gibson 3D Map, 167 Forensics, Audit Enterprise, Telemetry Shield, TrapNet Deception, ChainGuard Ancestry, AppPrint DNA, VPN Correlation, and Device Options Suite.</p>"
            "<p><b>Author:</b> Vitorius<br><b>Version:</b> 1.0.1<br><b>Codename:</b> Brain Damage GEOS<br><b>License:</b> Apache License, Version 2.0, January 2004<br>"
            "<a href='http://www.apache.org/licenses/'>http://www.apache.org/licenses/</a><br>"
            "<b>Target:</b> Windows 11</p>"
        )

    def switch_profile(self, name: str, *, skip_auth: bool = False):
        if not skip_auth and not self.authorize_admin_change(f"switch security profile to '{name}'"):
            return

        if not self.profiles.set_active_profile(name):
            return

        # Keep Financial Bastion UI state consistent if user manually switches away from Maximum Security
        if name != "Maximum Security" and hasattr(self.profiles, "adaptive"):
            adapt = self.profiles.adaptive
            if getattr(adapt, "_financial_bastion_active", False):
                with adapt._lock:
                    adapt._financial_bastion_active = False
                    adapt._bastion_triggered_by = ""

        prof_data = dict(self.profiles.get_profiles().get(name, {}) or {})
        disabled_rules = list(self.profiles.get_setting("disabled_firewall_rules", []) or [])
        should_backup = bool(self.profiles.get_setting("backup_on_profile_change", True))
        saved_ep = self.profiles.get_setting("anti_exploit_profile", "Recommended")
        if saved_ep not in ("Recommended", "Strict", "Audit"):
            saved_ep = "Recommended"

        self.profiles.update_settings({"block_icmp": bool(prof_data.get("icmp_block", False))})
        if hasattr(self.fw_core, "set_active_profile_context"):
            self.fw_core.set_active_profile_context(name)

        with self._profile_gen_lock:
            self._profile_switch_gen += 1
            switch_gen = self._profile_switch_gen

        def _apply_profile_bg():
            backup_path = None
            with self._profile_switch_lock:
                if switch_gen != self._profile_switch_gen:
                    return
                if should_backup:
                    try:
                        backup_path = self.profiles.backup_rules()
                        if backup_path:
                            self.fw_logger.log_event(
                                "profile_backup", "info",
                                f"Pre-switch firewall policy backup saved: {backup_path}"
                            )
                    except Exception as e:
                        logger.debug(f"Pre-switch backup notice: {e}")

                if switch_gen != self._profile_switch_gen:
                    return

                from backend.network_safeguards import set_global_active_profile
                set_global_active_profile(name)
                self.fw_core.set_active_profile_context(name)
                self.fw_core.apply_profile_rules(name, prof_data, disabled_rules=disabled_rules)

                if self.exploit_shield:
                    try:
                        if name in ("Maximum Security", "Corporate"):
                            self.exploit_shield.apply_hardening_profile("Strict")
                        elif name == "Gaming":
                            self.exploit_shield.apply_hardening_profile("Audit")
                        else:
                            self.exploit_shield.apply_hardening_profile(saved_ep)
                    except Exception as e:
                        logger.debug(f"Exploit shield sync notice: {e}")

                self.fw_logger.log_event("profile_switch", "info", f"Switched security posture to {name}", {
                    "profile": name,
                    "tier": prof_data.get("tier", "standard"),
                    "icmp_block": prof_data.get("icmp_block", False),
                    "allow_outbound": prof_data.get("allow_outbound", True),
                    "backup_created": bool(backup_path)
                })

        threading.Thread(target=_apply_profile_bg, daemon=True, name=f"profile-switch-{name}").start()
        self.dispatch_plugin_hook("on_profile_changed", name)
        self.tray.show_notification("Profile Changed", f"Security posture set to {name}")
        self._update_status_ui()
        if HAS_PYQT6 and hasattr(self, "stack") and self.stack:
            current_page = self.stack.currentWidget()
            if current_page and hasattr(current_page, "refresh"):
                current_page.refresh()

    def _update_status_ui(self, force_refresh: bool = False):
        if not HAS_PYQT6:
            return
        is_panic = self.fw_core.get_panic_mode(force_refresh=force_refresh)
        active_prof = self.profiles.get_active_profile()
        sig = (bool(is_panic), str(active_prof))
        if not force_refresh and getattr(self, "_last_status_sig", None) == sig:
            return
        self._last_status_sig = sig

        if is_panic:
            self.status_pill.setText("⚠️ PANIC LOCKDOWN")
            self.status_pill.setProperty("class", "status-pill-panic")
            self.btn_panic.setText("🟢 Lift Panic")
            self.btn_panic.setProperty("class", "suggested-action")
        else:
            self.status_pill.setText("🛡️ Protected (Active)")
            self.status_pill.setProperty("class", "status-pill-active")
            self.btn_panic.setText("⛔ Panic Lockdown")
            self.btn_panic.setProperty("class", "destructive-action")

        self.status_pill.style().unpolish(self.status_pill)
        self.status_pill.style().polish(self.status_pill)
        self.btn_panic.style().unpolish(self.btn_panic)
        self.btn_panic.style().polish(self.btn_panic)

        self.tray.update_status(profile_name=active_prof, is_panic=is_panic)

    def factory_reset_to_defaults(
        self,
        confirm: bool = True,
        *,
        sync_firewall: bool = True,
        sync_os_policies: bool = True,
    ) -> bool:
        """
        Resets the entire application (profiles, firewall customization, settings,
        theme, Gibson 3D filters, Audit Enterprise DB, Telemetry Shield, Event Logs,
        and security engines) back to first-launch factory defaults.
        """
        if not self.authorize_admin_change(
            "reset all application settings, firewall customizations, and audit data to factory defaults"
        ):
            return False

        if confirm and HAS_PYQT6:
            ans = QMessageBox.warning(
                self,
                "Factory Reset to First-Launch Defaults",
                "This will permanently reset Crazy Alchemy back to first-launch defaults:\n\n"
                "• Security profile -> Home (removes custom blocked IPs, app blocks, and custom rules)\n"
                "• All Settings & Visual Theme -> Factory Defaults\n"
                "• Gibson 3D Map -> Default camera, World Map ON, IP Filters cleared\n"
                "• Audit Enterprise DB & Telemetry Shield custom rules -> Cleared\n"
                "• Event Logs, IP History, ChainGuard, AppPrint & TrapNet Decoys -> Cleared\n\n"
                "Are you sure you want to reset everything to factory defaults?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel,
                QMessageBox.StandardButton.Cancel,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return False

        was_timer_active = bool(HAS_PYQT6 and getattr(self, "refresh_timer", None) and self.refresh_timer.isActive())
        if was_timer_active:
            self.refresh_timer.stop()

        try:
            from backend.factory_reset import factory_reset_application

            get_loaded = getattr(self.pages, "get_if_loaded", self.pages.get) if hasattr(self, "pages") and isinstance(self.pages, dict) else None
            cmap = get_loaded("cybermap") if get_loaded else None
            if cmap and hasattr(cmap, "stop_traceroute"):
                try:
                    cmap.stop_traceroute(quiet=True)
                except Exception:
                    pass
            if cmap and hasattr(cmap, "packet_widget") and getattr(cmap, "packet_widget", None) is not None:
                try:
                    cmap.packet_widget.stop_capture()
                except Exception:
                    pass

            report = factory_reset_application(
                profiles=getattr(self, "profiles", None),
                fw_core=getattr(self, "fw_core", None),
                fw_logger=getattr(self, "fw_logger", None),
                enterprise_audit=getattr(self, "enterprise_audit", None),
                telemetry_shield=getattr(self, "telemetry_shield", None),
                honeypot_mgr=getattr(self, "honeypot_mgr", None),
                chainguard_engine=getattr(self, "chainguard_engine", None),
                appprint_engine=getattr(self, "appprint_engine", None),
                aegismind_engine=getattr(self, "aegismind_engine", None),
                browser_shield=getattr(self, "browser_shield", None),
                darkweb_monitor=getattr(self, "darkweb_monitor", None),
                offline_scanner=getattr(self, "offline_scanner", None),
                sync_firewall=sync_firewall,
                sync_os_policies=sync_os_policies,
            )

            default_theme = str(self.profiles.get_setting("theme", "dark") or "dark")
            if HAS_PYQT6:
                self.apply_theme(default_theme, save_preference=False)
            else:
                self.current_theme = default_theme

            if cmap is not None:
                if hasattr(cmap, "reset_map"):
                    cmap.reset_map()
                wm_default = bool(self.profiles.get_setting("gibson_world_map_visible", True))
                if HAS_PYQT6 and hasattr(cmap, "btn_world_map"):
                    cmap.btn_world_map.blockSignals(True)
                    cmap.btn_world_map.setChecked(wm_default)
                    cmap.btn_world_map.blockSignals(False)
                if hasattr(cmap, "_on_toggle_world_map_overlay"):
                    cmap._world_map_visible = wm_default
                if hasattr(cmap, "canvas") and cmap.canvas is not None:
                    cmap.canvas.set_world_map_visible(wm_default)
                    cmap.canvas.set_ip_visibility_filters(
                        bool(self.profiles.get_setting("gibson_hide_blocked_ips", False)),
                        str(self.profiles.get_setting("gibson_hide_ip_window", "none") or "none"),
                        emit_signal=False,
                    )
                if hasattr(cmap, "_geo_attack_hits"):
                    cmap._geo_attack_hits = []
                if hasattr(cmap, "_update_geo_attack_alarm"):
                    cmap._update_geo_attack_alarm([])

            if HAS_PYQT6 and hasattr(self, "pages") and isinstance(self.pages, dict):
                iter_fn = getattr(self.pages, "loaded_items", self.pages.items)
                for p_id, page in iter_fn():
                    if p_id == "cybermap":
                        continue
                    if page is not None and hasattr(page, "refresh"):
                        try:
                            page.refresh()
                        except Exception as exc:
                            logger.debug(f"Page refresh error after factory reset ({p_id}): {exc}")

            self._last_status_sig = None
            self._update_status_ui(force_refresh=True)
            if HAS_PYQT6:
                self.navigate_to("dashboard")

            if confirm and HAS_PYQT6:
                if report.warnings:
                    QMessageBox.warning(
                        self,
                        "Factory Reset Completed (With Warnings)",
                        "Application restored to factory defaults, though some items had notices:\n\n"
                        + "\n".join(f"• {w}" for w in report.warnings),
                    )
                else:
                    QMessageBox.information(
                        self,
                        "Factory Reset Complete",
                        f"Crazy Alchemy has been restored to clean first-launch factory defaults "
                        f"(Profile: {report.active_profile}, Theme: {default_theme.title()}, Default Rules & Empty Audit History).",
                    )
            return bool(report.success)
        finally:
            if HAS_PYQT6 and getattr(self, "refresh_timer", None) is not None:
                if self.profiles.get_setting("auto_refresh", True):
                    self.refresh_timer.start(4000)
                else:
                    self.refresh_timer.stop()

    def _on_scheduled_timer_tick(self):
        """Pre-warms firewall and active-page subsystem caches in a persistent background worker."""
        if getattr(self, "_force_quit", False):
            return
        cur_widget = self.stack.currentWidget() if HAS_PYQT6 and hasattr(self, "stack") else None
        is_vis = bool(self.isVisible() and not self.isMinimized()) if HAS_PYQT6 else False
        now_m = time.monotonic()
        # Skip live COM/netsh probes every 4s while hidden to tray or minimized (reconcile gently every 30s)
        if not is_vis and (now_m - getattr(self, "_last_hidden_prewarm_ts", 0.0)) < 30.0:
            return
        if not is_vis:
            self._last_hidden_prewarm_ts = now_m
        with self._prewarm_lock:
            if self._prewarm_in_flight:
                return
            self._prewarm_in_flight = True
            self._prewarm_seq += 1
            seq = self._prewarm_seq

        get_loaded = getattr(self.pages, "get_if_loaded", self.pages.get) if hasattr(self, "pages") else (lambda _k: None)

        def _prewarm_worker():
            try:
                if self.fw_core is not None and hasattr(self.fw_core, "get_panic_mode"):
                    self.fw_core.get_panic_mode()
                if is_vis and cur_widget is not None:
                    if cur_widget is get_loaded("dashboard"):
                        if self.fw_core is not None and hasattr(self.fw_core, "get_summary"):
                            self.fw_core.get_summary()
                        if hasattr(self, "honeypot_mgr") and self.honeypot_mgr:
                            self.honeypot_mgr.get_trap_stats()
                        if hasattr(self, "chainguard_engine") and self.chainguard_engine:
                            self.chainguard_engine.get_stats()
                        if hasattr(self, "appprint_engine") and self.appprint_engine:
                            self.appprint_engine.get_stats()
                        if hasattr(self, "darkweb_monitor") and self.darkweb_monitor:
                            self.darkweb_monitor.get_stats()
                        if hasattr(self, "aegismind_engine") and self.aegismind_engine:
                            self.aegismind_engine.get_stats()
                    elif cur_widget is get_loaded("rules"):
                        if self.fw_core is not None:
                            self.fw_core.list_all_rules(vitorius_only=False)
                    elif cur_widget is get_loaded("apps"):
                        if hasattr(self, "scanner") and self.scanner and hasattr(self.scanner, "sync_blocked_states"):
                            self.scanner.sync_blocked_states(self.fw_core)
                    elif cur_widget is get_loaded("antivirus"):
                        if hasattr(self, "av_updater") and self.av_updater:
                            self.av_updater.get_stats()
                    elif cur_widget is get_loaded("audit"):
                        if hasattr(self, "enterprise_audit") and self.enterprise_audit:
                            self.enterprise_audit.get_enterprise_summary()
                    elif cur_widget is get_loaded("aegismind"):
                        if hasattr(self, "aegismind_engine") and self.aegismind_engine:
                            self.aegismind_engine.get_stats()
                    elif cur_widget is get_loaded("monitor"):
                        if self.fw_core is not None and hasattr(self.fw_core, "get_cyber_map_rule_index"):
                            self.fw_core.get_cyber_map_rule_index()
                        if hasattr(self, "chainguard_engine") and self.chainguard_engine:
                            self.chainguard_engine.get_stats()
                        if hasattr(self, "appprint_engine") and self.appprint_engine:
                            self.appprint_engine.get_stats()
                        if hasattr(self, "darkweb_monitor") and self.darkweb_monitor:
                            self.darkweb_monitor.get_stats()
                    elif cur_widget is get_loaded("fleet"):
                        fm = getattr(self, "fleet_manager", None)
                        if fm is not None and hasattr(fm, "get_fleet_overview"):
                            ov = fm.get_fleet_overview()
                            setattr(self, "_cached_fleet_overview", ov)
            except Exception:
                pass
            finally:
                with self._prewarm_lock:
                    self._prewarm_in_flight = False
                try:
                    self._timer_prewarm_ready.emit(seq)
                except RuntimeError:
                    pass

        ex = getattr(self, "_prewarm_executor", None)
        if ex is not None:
            try:
                ex.submit(_prewarm_worker)
                return
            except RuntimeError:
                pass
        with self._prewarm_lock:
            self._prewarm_in_flight = False

    def _on_timer_prewarm_ready(self, _seq: int):
        if getattr(self, "_force_quit", False):
            return
        self._on_timer_tick()

    def _on_timer_tick(self):
        if getattr(self, "_force_quit", False):
            return
        self._update_status_ui()
        if not self.isVisible() or self.isMinimized():
            return
        current_page = self.stack.currentWidget()
        if hasattr(current_page, 'refresh'):
            current_page.refresh()
            self._last_page_refresh_ts = time.monotonic()

    def start_quick_scan(self):
        """Starts quick threat scan from tray or shortcut."""
        self.showNormal()
        self.activateWindow()
        self.navigate_to("antivirus")
        if "antivirus" in self.pages and hasattr(self.pages["antivirus"], "start_quick_scan"):
            av_page = self.pages["antivirus"]
            if not getattr(av_page, "_scan_in_progress", False):
                av_page.start_quick_scan()

    def showEvent(self, event):
        if HAS_PYQT6:
            super().showEvent(event)
            if hasattr(self, 'taskbar') and not self.taskbar.hwnd:
                try:
                    hwnd = int(self.winId())
                    self.taskbar.set_hwnd(hwnd)
                    launcher_exe = self.project_dir / "CrazyAlchemy.exe"
                    if not launcher_exe.exists():
                        launcher_exe = Path(__file__).resolve().parent.parent / "CrazyAlchemy.exe"
                    relaunch_cmd = (
                        f'"{launcher_exe}"'
                        if launcher_exe.exists()
                        else (f'"{sys.executable}"' if getattr(sys, "frozen", False) else "")
                    )
                    icon_res = f"{self.icon_path},0" if self.icon_path.exists() else ""
                    set_window_app_user_model_properties(
                        hwnd,
                        app_id=APP_USER_MODEL_ID,
                        relaunch_command=relaunch_cmd,
                        display_name="Crazy Alchemy",
                        icon_resource=icon_res,
                    )
                except Exception:
                    pass

            if hasattr(self, 'stack'):
                now_m = time.monotonic()
                if (now_m - getattr(self, '_last_page_refresh_ts', 0.0)) >= 1.2:
                    current_page = self.stack.currentWidget()
                    if current_page and hasattr(current_page, 'refresh'):
                        self._last_page_refresh_ts = now_m
                        QTimer.singleShot(0, current_page.refresh)

            if not hasattr(self, '_checked_offline_results'):
                self._checked_offline_results = True
                QTimer.singleShot(600, self._check_offline_scan_results)

    def _check_offline_scan_results(self):
        """Displays post-boot offline scan remediation report if results exist."""
        if not self.offline_scanner:
            return
        results = self.offline_scanner.get_last_results()
        if results:
            threats_cleaned = results.get("threats_cleaned", 0)
            fps_suppressed = results.get("false_positives_suppressed", 0)
            files_scanned = results.get("files_scanned", 0)
            dur = results.get("duration_seconds", 0)
            sigs = results.get("active_signatures", 0)
            cleaned_items = results.get("cleaned_items", [])

            if threats_cleaned > 0:
                msg = f"🛡️ Microsoft Defender-Style Offline Scan Completed!\n\n"
                msg += f"• Files Audited: {files_scanned:,}\n"
                msg += f"• Threats Found & Cleaned: {threats_cleaned}\n"
                if fps_suppressed > 0:
                    msg += f"• Legitimate Files Protected (Valid Signatures): {fps_suppressed}\n"
                if sigs > 0:
                    msg += f"• Built-in Malware Signatures Active: {sigs:,}\n"
                msg += f"• Scan Duration: {dur}s\n\n"
                msg += "Neutralized Threats:\n"
                for itm in cleaned_items[:6]:
                    msg += f"- {itm.get('threat_name')} ({itm.get('action')})\n  Path: {itm.get('file_path')}\n"
                if len(cleaned_items) > 6:
                    msg += f"... and {len(cleaned_items) - 6} more.\n"
                msg += "\nAll threats have been securely neutralized and isolated into the Quarantine Vault."
                QMessageBox.warning(self, "Offline Scan Remediation Report", msg)
            else:
                msg = f"🛡️ Offline Reboot Scan Completed\n\n"
                msg += f"• Files Audited: {files_scanned:,}\n"
                msg += f"• Threats Found: 0 (System is Clean)\n"
                if fps_suppressed > 0:
                    msg += f"• Legitimate Files Protected (Valid Signatures): {fps_suppressed}\n"
                if sigs > 0:
                    msg += f"• Built-in Malware Signatures Active: {sigs:,}\n"
                msg += f"• Scan Duration: {dur}s\n\n"
                msg += "All offline system drivers, startup tasks, and critical hotspots are verified clean."
                QMessageBox.information(self, "Offline Scan Results", msg)

            self.offline_scanner.acknowledge_results()

    def notify_signature_sync_completed(self, ok: bool, msg: str, count: int):
        """Thread-safe hook invoked when background signature synchronization finishes."""
        if HAS_PYQT6:
            try:
                self.signature_sync_completed.emit(bool(ok), str(msg), int(count))
            except Exception:
                pass

    def _on_signature_sync_completed(self, ok: bool, msg: str, count: int):
        """Refreshes UI counters and labels when background signature update completes."""
        try:
            if hasattr(self, "pages"):
                get_loaded = getattr(self.pages, "get_if_loaded", self.pages.get)
                for p_name in ("antivirus", "dashboard"):
                    pg = get_loaded(p_name)
                    if pg and hasattr(pg, "refresh"):
                        pg.refresh()
        except Exception as exc:
            logger.debug(f"Signature UI refresh notice: {exc}")

    def _enqueue_aegismind_warning(self, warning: dict):
        """Thread-safe bridge invoked by AegisMindEngine when a trap springs or threat is stopped."""
        if HAS_PYQT6:
            try:
                self.aegismind_warning_raised.emit(dict(warning or {}))
            except Exception:
                pass

    def _on_tray_message_clicked(self):
        if getattr(self, "_last_tray_msg_is_aegismind", False):
            self._last_tray_msg_is_aegismind = False
            try:
                self.show()
                self.showNormal()
                self.raise_()
                self.activateWindow()
                self.navigate_to("aegismind")
            except Exception:
                pass

    def sync_aegismind_warning_badge(self):
        """Updates the left-sidebar badge on '🧠 AegisMind AI' with unacknowledged warnings."""
        if not HAS_PYQT6 or not hasattr(self, "nav_list"):
            return
        cnt = 0
        am = getattr(self, "aegismind_engine", None)
        if am is not None and hasattr(am, "get_warnings"):
            try:
                cnt = len(am.get_warnings(limit=50, unack_only=True))
            except Exception:
                cnt = 0
        for row in range(self.nav_list.count()):
            item = self.nav_list.item(row)
            if item and item.data(Qt.ItemDataRole.UserRole) == "aegismind":
                target_lbl = f"🧠 AegisMind AI ({cnt})" if cnt > 0 else "🧠 AegisMind AI"
                if item.text() != target_lbl:
                    item.setText(target_lbl)
                break

    def _on_aegismind_warning(self, warning: object):
        """Displays Windows desktop tray warning, updates sidebar badge, and refreshes active page."""
        w = warning if isinstance(warning, dict) else {}
        title = str(w.get("title") or "AegisMind™ Defense Warning")
        msg = str(w.get("message") or "AegisMind™ intercepted suspicious activity.")
        sev = str(w.get("severity") or "warning").lower()

        self.sync_aegismind_warning_badge()

        # Real Windows notification toast/balloon even when minimized or behind another app
        if getattr(self, "tray", None) is not None and hasattr(self.tray, "show_notification"):
            try:
                self._last_tray_msg_is_aegismind = True
                dur = 9000 if sev == "critical" else 6500
                self.tray.show_notification(title, msg[:240], is_warning=True, duration_ms=dur)
            except Exception as exc:
                logger.debug(f"AegisMind tray notification notice: {exc}")

        # Update AegisMind page immediately if loaded so the warning banner appears right away
        if hasattr(self, "pages"):
            get_loaded = getattr(self.pages, "get_if_loaded", self.pages.get)
            am_pg = get_loaded("aegismind")
            if am_pg is not None and hasattr(am_pg, "refresh"):
                try:
                    am_pg.refresh()
                except Exception:
                    pass

    def closeEvent(self, event: QCloseEvent):
        """Minimize to tray on window close if enabled in settings."""
        if getattr(self, "_force_quit", False):
            event.accept()
            return

        if self.profiles.get_setting("close_to_tray", True):
            event.ignore()
            self.hide()
            self.tray.show_notification("Crazy Alchemy", "Application running in background tray.")
        else:
            if not self.authorize_admin_change("close and exit Crazy Alchemy protection"):
                event.ignore()
                return
            self.safe_exit()
            event.accept()

    def safe_exit(self):
        self._force_quit = True
        logger.info("Executing safe application exit for Crazy Alchemy...")

        # 0. Stop refresh timer immediately so no tick fires against shutting-down subsystems
        if HAS_PYQT6 and hasattr(self, 'refresh_timer') and self.refresh_timer:
            try:
                self.refresh_timer.stop()
            except Exception:
                pass

        # 1. Immediately hide and destroy system tray icon so it disappears from taskbar
        if hasattr(self, 'tray') and self.tray:
            try:
                if hasattr(self.tray, 'tray_icon') and self.tray.tray_icon:
                    self.tray.tray_icon.hide()
            except Exception:
                pass

        # 2. Stop all active background monitors and threads
        if hasattr(self, 'pages') and isinstance(self.pages, dict):
            get_loaded = getattr(self.pages, 'get_if_loaded', self.pages.get)
            cmap = get_loaded('cybermap')
            if cmap and hasattr(cmap, '_cleanup_on_quit'):
                try:
                    cmap._cleanup_on_quit()
                except Exception:
                    pass
        try:
            ex = getattr(self, '_prewarm_executor', None)
            if ex is not None:
                ex.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
        try:
            ip_hist = getattr(self.fw_core, 'ip_history', None) if getattr(self, 'fw_core', None) else None
            if ip_hist is not None and hasattr(ip_hist, 'flush'):
                ip_hist.flush()
        except Exception:
            pass
        try:
            self.monitor.stop()
        except Exception:
            pass
        if self.honeypot_mgr:
            try: self.honeypot_mgr.stop()
            except Exception: pass
        if self.chainguard_engine:
            try: self.chainguard_engine.stop()
            except Exception: pass
        if self.appprint_engine:
            try: self.appprint_engine.stop()
            except Exception: pass
        if self.realtime_shield:
            try: self.realtime_shield.stop()
            except Exception: pass
        if self.darkweb_monitor:
            try: self.darkweb_monitor.stop()
            except Exception: pass
        if self.email_shield:
            try: self.email_shield.stop()
            except Exception: pass
        if self.exploit_shield:
            try: self.exploit_shield.stop()
            except Exception: pass
        if hasattr(self, 'profiles') and hasattr(self.profiles, 'adaptive'):
            try: self.profiles.adaptive.stop()
            except Exception: pass
        if hasattr(self, 'defender_mgr') and self.defender_mgr and hasattr(self.defender_mgr, 'stop'):
            try: self.defender_mgr.stop()
            except Exception: pass
        if hasattr(self, 'browser_shield') and self.browser_shield:
            try: self.browser_shield.stop()
            except Exception: pass
        if hasattr(self, 'aegismind_engine') and self.aegismind_engine:
            try: self.aegismind_engine.stop()
            except Exception: pass
        if hasattr(self, 'plugin_manager') and self.plugin_manager:
            try: self.plugin_manager.shutdown_all()
            except Exception: pass
        if hasattr(self, 'fleet_manager') and self.fleet_manager:
            try: self.fleet_manager.stop()
            except Exception: pass
        if hasattr(self, 'enterprise_audit') and self.enterprise_audit:
            try: self.enterprise_audit.stop()
            except Exception: pass
        if hasattr(self, 'gui_ipc') and self.gui_ipc:
            try:
                self.gui_ipc.stop()
            except Exception:
                pass
        if self.av_updater:
            try: self.av_updater.stop_auto_update()
            except Exception: pass

        if hasattr(self, 'av_engine') and self.av_engine:
            for sub_name in ('chronovault', 'ghostgate'):
                sub = getattr(self.av_engine, sub_name, None)
                if sub and hasattr(sub, 'stop'):
                    try:
                        sub.stop()
                    except Exception as e:
                        logger.debug(f"Stop {sub_name} notice: {e}")

        # 3. Close GUI window and quit Qt event loop cleanly
        if HAS_PYQT6:
            if hasattr(self, 'refresh_timer') and self.refresh_timer:
                try:
                    self.refresh_timer.stop()
                except Exception:
                    pass
            try:
                self.close()
            except Exception:
                pass
            app = QApplication.instance()
            if app:
                try:
                    app.quit()
                except Exception:
                    pass

        # 4. Flush logging handlers instead of abrupt os._exit(0)
        try:
            logging.shutdown()
        except Exception:
            pass
