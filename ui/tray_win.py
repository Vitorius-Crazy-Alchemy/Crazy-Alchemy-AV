"""
Vitorius Firewall Win - Windows 11 System Tray Indicator
Integrates with the Windows Notification Area (Taskbar Tray) with dynamic
status icons, context menu, and desktop notifications.
"""

from __future__ import annotations

import sys
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger('vitorius.win.tray')

try:
    from PyQt6.QtWidgets import QSystemTrayIcon, QMenu, QApplication
    from PyQt6.QtGui import QIcon, QAction
    from PyQt6.QtCore import pyqtSignal, QObject, QSize
    HAS_PYQT6 = True
except ImportError:
    HAS_PYQT6 = False
    logger.warning("PyQt6 not available in current environment — tray will run when deployed with PyQt6.")


class WindowsTrayIndicator(QObject if HAS_PYQT6 else object):
    """Windows Notification Area (System Tray) Controller."""

    def __init__(self, app_win, icon_path: Path, panic_icon_path: Path):
        if HAS_PYQT6:
            super().__init__()
        self.app_win = app_win
        self.icon_path = icon_path
        self.panic_icon_path = panic_icon_path
        self.tray_icon = None
        self._init_tray()

    def _load_tray_icon(self, ico_path: Path, png_prefix: str) -> QIcon:
        icon = QIcon()
        icons_dir = ico_path.parent
        for sz in (16, 20, 24, 32, 40, 48, 64):
            png_p = icons_dir / f"{png_prefix}_{sz}x{sz}.png"
            if png_p.exists():
                icon.addFile(str(png_p), QSize(sz, sz))
        if icon.isNull() and ico_path.exists():
            icon = QIcon(str(ico_path))
        if icon.isNull():
            jpg_p = icons_dir.parent.parent / "crazy_alchemy.jpg"
            if jpg_p.exists():
                icon = QIcon(str(jpg_p))
        return icon

    def _init_tray(self):
        if not HAS_PYQT6:
            return

        self.normal_icon = self._load_tray_icon(self.icon_path, "icon")
        self.panic_icon = self._load_tray_icon(self.panic_icon_path, "panic")

        self.tray_icon = QSystemTrayIcon(self.normal_icon, self.app_win)
        self.tray_icon.setToolTip("Crazy Alchemy 27 — Protected")

        menu = QMenu()

        # Open Window
        act_open = QAction("🛡️ Open Crazy Alchemy 27", menu)
        act_open.triggered.connect(self._on_open_clicked)
        menu.addAction(act_open)

        menu.addSeparator()

        # Quick Scan
        act_scan = QAction("🔍 Quick Threat Scan", menu)
        act_scan.triggered.connect(self._on_quick_scan_clicked)
        menu.addAction(act_scan)

        # Panic Lockdown
        self.act_panic = QAction("⛔ Panic Lockdown (Block All)", menu)
        self.act_panic.triggered.connect(self._on_panic_clicked)
        menu.addAction(self.act_panic)

        menu.addSeparator()

        # Profiles Submenu
        profile_menu = menu.addMenu("🌐 Security Profile")
        for p_name in ["Home", "Public", "Corporate", "Gaming", "Maximum Security"]:
            act_p = QAction(p_name, profile_menu)
            act_p.triggered.connect(lambda checked, name=p_name: self._on_switch_profile(name))
            profile_menu.addAction(act_p)

        # Reload
        act_reload = QAction("🔄 Reload Firewall Rules", menu)
        act_reload.triggered.connect(self._on_reload_clicked)
        menu.addAction(act_reload)

        # Factory Reset
        self.act_factory_reset = QAction("↺ Factory Reset to Defaults...", menu)
        self.act_factory_reset.triggered.connect(self._on_factory_reset_clicked)
        menu.addAction(self.act_factory_reset)

        menu.addSeparator()

        # Exit
        act_exit = QAction("❌ Exit", menu)
        act_exit.triggered.connect(self._on_exit_clicked)
        menu.addAction(act_exit)

        self.tray_icon.setContextMenu(menu)
        self.tray_icon.activated.connect(self._on_tray_activated)
        self.tray_icon.show()
        logger.info("Windows System Tray Indicator initialized.")

    def _on_tray_activated(self, reason):
        # Trigger on double-click or middle-click
        if reason in (QSystemTrayIcon.ActivationReason.DoubleClick, QSystemTrayIcon.ActivationReason.Trigger):
            self._on_open_clicked()

    def _on_open_clicked(self):
        if self.app_win:
            self.app_win.show()
            self.app_win.showNormal()
            self.app_win.raise_()
            self.app_win.activateWindow()

    def _on_quick_scan_clicked(self):
        if self.app_win and hasattr(self.app_win, 'start_quick_scan'):
            self.app_win.start_quick_scan()

    def _on_panic_clicked(self):
        if not self.app_win:
            return
        if self.act_panic and "lift" in self.act_panic.text().lower() and hasattr(self.app_win, 'lift_panic_mode'):
            self.app_win.lift_panic_mode()
        elif hasattr(self.app_win, 'toggle_panic_mode'):
            self.app_win.toggle_panic_mode()

    def _on_switch_profile(self, name: str):
        if self.app_win and hasattr(self.app_win, 'switch_profile'):
            self.app_win.switch_profile(name)

    def _on_reload_clicked(self):
        if self.app_win and hasattr(self.app_win, 'reload_firewall'):
            self.app_win.reload_firewall()

    def _on_factory_reset_clicked(self):
        if self.app_win:
            self.app_win.show()
            self.app_win.showNormal()
            self.app_win.raise_()
            self.app_win.activateWindow()
            if hasattr(self.app_win, 'factory_reset_to_defaults'):
                self.app_win.factory_reset_to_defaults(confirm=True)

    def _on_exit_clicked(self):
        logger.info("Tray context menu exit clicked.")
        if self.app_win and hasattr(self.app_win, 'authorize_admin_change'):
            if not self.app_win.authorize_admin_change("exit Crazy Alchemy 27 protection"):
                return
        if self.tray_icon:
            try:
                self.tray_icon.hide()
            except Exception:
                pass
        if self.app_win and hasattr(self.app_win, 'safe_exit'):
            self.app_win.safe_exit()
        else:
            if HAS_PYQT6:
                app = QApplication.instance()
                if app:
                    app.quit()
            import os
            os._exit(0)

    def update_status(self, profile_name: str, is_panic: bool, threats_count: int = 0):
        if not self.tray_icon:
            return

        if is_panic:
            self.tray_icon.setIcon(self.panic_icon)
            self.tray_icon.setToolTip("⚠️ PANIC LOCKDOWN ACTIVE — All Network Traffic Severed")
            self.act_panic.setText("🟢 Lift Panic Lockdown (Restore)")
        else:
            self.tray_icon.setIcon(self.normal_icon)
            self.act_panic.setText("⛔ Panic Lockdown (Block All)")
            fleet_suffix = ""
            fm = getattr(self.app_win, "fleet_manager", None)
            if fm is not None:
                try:
                    if hasattr(fm, "get_fleet_overview"):
                        # Avoid synchronous SQLite queries on the Qt main thread inside tray updates
                        ov = getattr(self.app_win, "_cached_fleet_overview", None)
                        if isinstance(ov, dict):
                            fleet_suffix = f" | Hub: {ov.get('online_count', 0)}/{ov.get('node_count', 0)} online"
                    elif hasattr(fm, "get_status"):
                        st = fm.get_status()
                        fleet_suffix = " | Fleet: Linked" if st.get("connected") else " | Fleet: Offline"
                except Exception:
                    pass
            vpn_suffix = ""
            try:
                from backend.vpn_intel import get_vpn_status
                vst = get_vpn_status(force=False)
                if vst.get("state") in ("ACTIVE", "STANDBY"):
                    vpn_suffix = f" | {vst.get('summary_badge')}"
            except Exception:
                pass
            if threats_count > 0:
                self.tray_icon.setToolTip(f"Crazy Alchemy 27 — {profile_name} (⚠️ {threats_count} Threats Quarantined){vpn_suffix}{fleet_suffix}")
            else:
                self.tray_icon.setToolTip(f"Crazy Alchemy 27 — {profile_name} Protected{vpn_suffix}{fleet_suffix}")

    def show_notification(self, title: str, message: str, is_warning: bool = False, duration_ms: int = 4000):
        if not self.tray_icon:
            return
        icon_type = QSystemTrayIcon.MessageIcon.Warning if is_warning else QSystemTrayIcon.MessageIcon.Information
        self.tray_icon.showMessage(title, message, icon_type, max(2000, int(duration_ms)))
