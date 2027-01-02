"""PluginsPage module for Crazy Alchemy GUI."""

from ui.pages.common import *
from backend.plugins import PLUGIN_API_VERSION

try:
    from PyQt6.QtGui import QKeySequence, QShortcut
    from PyQt6.QtWidgets import QAbstractItemView, QGroupBox, QMenu
except ImportError:
    QAbstractItemView = object  # type: ignore
    QGroupBox = object  # type: ignore
    QMenu = None  # type: ignore
    QKeySequence = None  # type: ignore
    QShortcut = None  # type: ignore


class PluginsPage(QWidget if HAS_PYQT6 else object):
    """GUI page for installing, verifying, enabling, inspecting, and developing Crazy Alchemy plugins."""

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self._render_sig: Any = None
        self._init_ui()

    def _get_manager(self):
        return getattr(self.main_win, "plugin_manager", None)

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        # Top Summary & Installer Card
        head_card = QFrame()
        head_card.setProperty("class", "stat-card")
        h_lay = QHBoxLayout(head_card)
        h_lay.setSpacing(12)

        icon_lbl = QLabel("🧩")
        icon_lbl.setStyleSheet("font-size: 28px;")
        h_lay.addWidget(icon_lbl)

        title_col = QVBoxLayout()
        lbl_title = QLabel("Plugins & Future Extensions")
        lbl_title.setStyleSheet("font-size: 16px; font-weight: bold;")
        self.lbl_summary = QLabel(
            f"Plugin API v{PLUGIN_API_VERSION} • Installed: 0 • Active: 0"
        )
        self.lbl_summary.setProperty("class", "subtitle-text")
        self.lbl_summary.setWordWrap(True)
        title_col.addWidget(lbl_title)
        title_col.addWidget(self.lbl_summary)
        h_lay.addLayout(title_col, stretch=1)

        btn_install_pkg = QPushButton("📦 Install Package (.caplugin / .zip)")
        btn_install_pkg.setProperty("class", "suggested-action")
        btn_install_pkg.clicked.connect(self._install_package_dialog)
        h_lay.addWidget(btn_install_pkg)

        btn_install_dir = QPushButton("📁 Install Folder")
        btn_install_dir.clicked.connect(self._install_folder_dialog)
        h_lay.addWidget(btn_install_dir)

        btn_rescan = QPushButton("🔄 Rescan")
        btn_rescan.clicked.connect(self._rescan_plugins)
        h_lay.addWidget(btn_rescan)

        btn_open_dir = QPushButton("📂 Plugins Folder")
        btn_open_dir.clicked.connect(self._open_plugins_folder)
        h_lay.addWidget(btn_open_dir)

        layout.addWidget(head_card)

        # Global Runtime Switches (when profiles manager is available)
        self.runtime_bar = QFrame()
        self.runtime_bar.setProperty("class", "setting-row")
        rt_lay = QHBoxLayout(self.runtime_bar)
        rt_lay.setContentsMargins(12, 6, 12, 6)
        rt_lay.setSpacing(16)

        self.chk_plugins_enabled = QCheckBox("Enable Plugin Runtime")
        self.chk_plugins_enabled.setProperty("class", "antivirus-switch")
        self.chk_plugins_enabled.toggled.connect(self._on_plugins_enabled_toggled)
        rt_lay.addWidget(self.chk_plugins_enabled)

        self.chk_plugins_autoload = QCheckBox("Auto-load Enabled Plugins on Startup")
        self.chk_plugins_autoload.setProperty("class", "antivirus-switch")
        self.chk_plugins_autoload.toggled.connect(self._on_plugins_autoload_toggled)
        rt_lay.addWidget(self.chk_plugins_autoload)
        rt_lay.addStretch()

        if getattr(self.main_win, "profiles", None) is None:
            self.runtime_bar.setVisible(False)
        layout.addWidget(self.runtime_bar)

        # Installed Plugins Table
        self.table_plugins = QTableWidget(0, 7)
        self.table_plugins.setHorizontalHeaderLabels([
            "Plugin Name", "Version", "API / Compatibility", "Permissions", "Integrity", "Status", "Plugin ID"
        ])
        if hasattr(QAbstractItemView, "SelectionBehavior"):
            self.table_plugins.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
            self.table_plugins.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
            self.table_plugins.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        vh = self.table_plugins.verticalHeader()
        if vh:
            vh.setDefaultSectionSize(34)
        hdr = self.table_plugins.horizontalHeader()
        if hdr:
            hdr.setMinimumSectionSize(75)
            hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
            hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
            hdr.resizeSection(3, 160)
            hdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Interactive)
            hdr.resizeSection(4, 175)
            hdr.setSectionResizeMode(5, QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.table_plugins.itemSelectionChanged.connect(self._update_action_buttons)
        self.table_plugins.doubleClicked.connect(lambda _idx: self._inspect_selected())
        self.table_plugins.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table_plugins.customContextMenuRequested.connect(self._show_plugin_context_menu)
        if QShortcut is not None and QKeySequence is not None:
            self._del_shortcut = QShortcut(QKeySequence(QKeySequence.StandardKey.Delete), self.table_plugins)
            self._del_shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut)
            self._del_shortcut.activated.connect(lambda: self._uninstall_selected())
        layout.addWidget(self.table_plugins, stretch=1)

        # Row Operations & Future SDK Developer Bar
        act_card = QFrame()
        act_card.setProperty("class", "stat-card")
        a_lay = QHBoxLayout(act_card)
        a_lay.setSpacing(10)

        self.btn_toggle_enable = QPushButton("⚡ Enable / Disable")
        self.btn_toggle_enable.clicked.connect(self._toggle_selected)
        a_lay.addWidget(self.btn_toggle_enable)

        self.btn_inspect = QPushButton("🔍 Inspect / Open Panel")
        self.btn_inspect.clicked.connect(self._inspect_selected)
        a_lay.addWidget(self.btn_inspect)

        self.btn_uninstall = QPushButton("🗑️ Remove Plugin")
        self.btn_uninstall.setProperty("class", "destructive-action")
        self.btn_uninstall.setToolTip("Unload and remove the selected plugin (with option to delete saved plugin data).")
        self.btn_uninstall.clicked.connect(lambda _checked=False: self._uninstall_selected())
        a_lay.addWidget(self.btn_uninstall)

        a_lay.addStretch()

        btn_export_tpl = QPushButton("🧰 Export Starter Plugin (.caplugin)")
        btn_export_tpl.clicked.connect(self._export_starter_template)
        a_lay.addWidget(btn_export_tpl)

        btn_sdk = QPushButton("📖 SDK & Compatibility Spec")
        btn_sdk.clicked.connect(self._show_sdk_guide)
        a_lay.addWidget(btn_sdk)

        layout.addWidget(act_card)

    def _get_profiles(self):
        return getattr(self.main_win, "profiles", None)

    def _is_runtime_enabled(self) -> bool:
        profiles = self._get_profiles()
        if profiles is None:
            return True
        return bool(profiles.get_setting("plugins_enabled", True))

    def _should_auto_load(self) -> bool:
        profiles = self._get_profiles()
        if profiles is None:
            return True
        return bool(profiles.get_setting("plugins_enabled", True)) and bool(
            profiles.get_setting("plugins_auto_load", True)
        )

    def _dispatch_config_changed(self, updates: Dict[str, Any]) -> None:
        if hasattr(self.main_win, "dispatch_plugin_hook"):
            self.main_win.dispatch_plugin_hook("on_config_changed", dict(updates))
        else:
            mgr = self._get_manager()
            if mgr:
                try:
                    mgr.dispatch_hook("on_config_changed", dict(updates))
                except Exception:
                    pass

    def _on_plugins_enabled_toggled(self, checked: bool):
        profiles = self._get_profiles()
        if profiles is None:
            return
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
            f"{'enable' if checked else 'disable'} the plugin runtime"
        ):
            self._render_sig = None
            self.refresh()
            return
        profiles.update_settings({"plugins_enabled": bool(checked)})
        self._dispatch_config_changed({"plugins_enabled": bool(checked)})
        mgr = self._get_manager()
        if mgr:
            if checked:
                mgr.discover_plugins(auto_load_enabled=self._should_auto_load())
            else:
                mgr.shutdown_all()
        fw_logger = getattr(self.main_win, "fw_logger", None)
        if fw_logger and hasattr(fw_logger, "log_event"):
            fw_logger.log_event(
                "setting_changed",
                "info",
                f"Plugin runtime {'enabled' if checked else 'disabled'}",
            )
        self._render_sig = None
        self.refresh()

    def _on_plugins_autoload_toggled(self, checked: bool):
        profiles = self._get_profiles()
        if profiles is None:
            return
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
            f"{'enable' if checked else 'disable'} automatic plugin loading on startup"
        ):
            self._render_sig = None
            self.refresh()
            return
        profiles.update_settings({"plugins_auto_load": bool(checked)})
        self._dispatch_config_changed({"plugins_auto_load": bool(checked)})
        fw_logger = getattr(self.main_win, "fw_logger", None)
        if fw_logger and hasattr(fw_logger, "log_event"):
            fw_logger.log_event(
                "setting_changed",
                "info",
                f"Plugin auto-load on startup {'enabled' if checked else 'disabled'}",
            )
        self._render_sig = None
        self.refresh()

    def _update_action_buttons(self):
        if not HAS_PYQT6 or not hasattr(self, "btn_toggle_enable"):
            return
        mgr = self._get_manager()
        pid = self._selected_plugin_id()
        pl = mgr.get_plugin(pid) if (mgr and pid) else None
        if pl is None:
            self.btn_toggle_enable.setText("⚡ Enable / Disable")
            self.btn_toggle_enable.setEnabled(bool(mgr))
            self.btn_inspect.setEnabled(bool(mgr))
            self.btn_uninstall.setEnabled(bool(mgr))
            return
        self.btn_toggle_enable.setText("⏸️ Disable" if pl.enabled else "⚡ Enable")
        self.btn_toggle_enable.setEnabled(True)
        self.btn_inspect.setEnabled(True)
        self.btn_uninstall.setEnabled(True)

    def _selected_plugin_id(self) -> Optional[str]:
        if not HAS_PYQT6 or not hasattr(self, "table_plugins"):
            return None
        row = self.table_plugins.currentRow()
        if row < 0:
            sel = self.table_plugins.selectedItems()
            if sel:
                row = sel[0].row()
        if row < 0:
            return None
        it = self.table_plugins.item(row, 6)
        return it.text().strip() if it else None

    def refresh(self):
        if not HAS_PYQT6 or not hasattr(self, "table_plugins"):
            return
        profiles = self._get_profiles()
        plugins_enabled = self._is_runtime_enabled()
        plugins_autoload = bool(profiles.get_setting("plugins_auto_load", True)) if profiles is not None else True

        if hasattr(self, "runtime_bar"):
            self.runtime_bar.setVisible(profiles is not None)
        if profiles is not None and hasattr(self, "chk_plugins_enabled"):
            self.chk_plugins_enabled.blockSignals(True)
            self.chk_plugins_autoload.blockSignals(True)
            self.chk_plugins_enabled.setChecked(plugins_enabled)
            self.chk_plugins_autoload.setChecked(plugins_autoload)
            self.chk_plugins_autoload.setEnabled(plugins_enabled)
            self.chk_plugins_enabled.blockSignals(False)
            self.chk_plugins_autoload.blockSignals(False)

        mgr = self._get_manager()
        if mgr is None:
            self.lbl_summary.setText("Plugin Manager unavailable.")
            self.table_plugins.setRowCount(0)
            self._update_action_buttons()
            return

        st = mgr.get_stats()
        runtime_note = "" if plugins_enabled else " • Runtime: Disabled"
        self.lbl_summary.setText(
            f"Plugin API v{st.get('plugin_api_version', PLUGIN_API_VERSION)} • "
            f"Host App v{st.get('app_version', '1.0.1')} • "
            f"Installed: {st.get('total', 0)} • Active: {st.get('loaded', 0)}{runtime_note} • "
            f"Store: {st.get('plugins_dir', '')}"
        )

        plugins = mgr.list_plugins()
        sig = (
            plugins_enabled,
            plugins_autoload,
            tuple(
                (
                    p.manifest.plugin_id,
                    p.manifest.name,
                    p.manifest.version,
                    tuple(p.manifest.permissions),
                    p.enabled,
                    p.loaded,
                    p.compatible,
                    p.compatibility_reason,
                    p.integrity_ok,
                    p.integrity_reason,
                    p.last_error,
                    p.has_ui_panel,
                    tuple(p.hooks),
                )
                for p in plugins
            ),
        )
        if sig == self._render_sig:
            return
        self._render_sig = sig

        selected_pid = self._selected_plugin_id()
        self.table_plugins.setUpdatesEnabled(False)
        try:
            self.table_plugins.setRowCount(len(plugins))
            row_to_select = -1
            for r, p in enumerate(plugins):
                m = p.manifest
                if m.plugin_id == selected_pid:
                    row_to_select = r
                perms_full = ", ".join(m.permissions) if m.permissions else "Minimal"
                perms = ", ".join(m.permissions[:4]) + ("..." if len(m.permissions) > 4 else "") if m.permissions else "Minimal"
                if p.loaded:
                    status_txt = f"ACTIVE ({len(p.hooks)} hooks)" if p.hooks else "ACTIVE"
                elif not p.compatible:
                    status_txt = "INCOMPATIBLE"
                elif p.enabled and not p.integrity_ok:
                    status_txt = "BLOCKED (Integrity)"
                elif p.last_error:
                    status_txt = f"ERROR: {p.last_error[:60]}"
                elif p.enabled and not plugins_enabled:
                    status_txt = "ENABLED (Runtime Off)"
                elif p.enabled:
                    status_txt = "ENABLED (Pending)"
                else:
                    status_txt = "Disabled"

                integ_txt = "Verified" if p.integrity_ok else p.integrity_reason
                items = [
                    (QTableWidgetItem(m.name), m.description or m.name),
                    (QTableWidgetItem(m.version), f"v{m.version}"),
                    (QTableWidgetItem(p.compatibility_reason), p.compatibility_reason),
                    (QTableWidgetItem(perms), perms_full),
                    (QTableWidgetItem(integ_txt), integ_txt),
                    (QTableWidgetItem(status_txt), p.last_error or status_txt),
                    (QTableWidgetItem(m.plugin_id), m.plugin_id),
                ]
                for col, (it, tip) in enumerate(items):
                    it.setToolTip(tip)
                    self.table_plugins.setItem(r, col, it)
        finally:
            self.table_plugins.setUpdatesEnabled(True)

        if row_to_select >= 0:
            self.table_plugins.selectRow(row_to_select)
        self._update_action_buttons()

    def _ensure_runtime_enabled_for_action(self, action_label: str) -> bool:
        if self._is_runtime_enabled():
            return True
        profiles = self._get_profiles()
        ans = QMessageBox.question(
            self,
            "Plugin Runtime Disabled",
            f"The global Plugin Runtime is currently disabled in Settings.\n\n"
            f"Enable the Plugin Runtime now so you can {action_label}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return False
        if profiles is not None:
            profiles.update_settings({"plugins_enabled": True})
            self._dispatch_config_changed({"plugins_enabled": True})
        return True

    def _enable_installed_plugin_prompt(self, mgr, pl, prompt_body: str):
        ans = QMessageBox.question(
            self,
            "Plugin Installed",
            prompt_body,
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        if not self._ensure_runtime_enabled_for_action(f"load '{pl.manifest.name}'"):
            return
        en_ok, en_msg = mgr.set_plugin_enabled(pl.manifest.plugin_id, True)
        if en_ok:
            QMessageBox.information(self, "Plugin Status", en_msg)
        else:
            QMessageBox.warning(self, "Plugin Status", f"Could not enable: {en_msg}")

    def _install_package_dialog(self):
        if not HAS_PYQT6:
            return
        mgr = self._get_manager()
        if not mgr:
            return
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
            "install a Crazy Alchemy plugin package"
        ):
            return
        path_str, _ = QFileDialog.getOpenFileName(
            self,
            "Select Plugin Package",
            "",
            "Crazy Alchemy Plugins (*.caplugin *.zip);;All Files (*.*)",
        )
        if not path_str:
            return
        ok, msg, pl = mgr.install_from_package(Path(path_str), enable=False)
        if ok and pl and pl.compatible:
            self._enable_installed_plugin_prompt(
                mgr,
                pl,
                f"{msg}\n\nPermissions: {', '.join(pl.manifest.permissions) or 'None declared'}\n\n"
                "Enable and load this plugin right now?",
            )
        elif ok:
            QMessageBox.warning(self, "Plugin Installed (Incompatible)", msg)
        else:
            QMessageBox.critical(self, "Plugin Installation Blocked", msg)
        self._render_sig = None
        self.refresh()

    def _install_folder_dialog(self):
        if not HAS_PYQT6:
            return
        mgr = self._get_manager()
        if not mgr:
            return
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
            "install a plugin from a local folder"
        ):
            return
        folder = QFileDialog.getExistingDirectory(self, "Select Plugin Directory (containing manifest.json)")
        if not folder:
            return
        ok, msg, pl = mgr.install_from_folder(Path(folder), enable=False)
        if ok and pl and pl.compatible:
            self._enable_installed_plugin_prompt(
                mgr,
                pl,
                f"{msg}\n\nPermissions: {', '.join(pl.manifest.permissions) or 'None declared'}\n\n"
                "Enable and load this plugin right now?",
            )
        elif ok:
            QMessageBox.warning(self, "Plugin Installed (Incompatible)", msg)
        else:
            QMessageBox.critical(self, "Plugin Installation Failed", msg)
        self._render_sig = None
        self.refresh()

    def _rescan_plugins(self):
        mgr = self._get_manager()
        if not mgr:
            return
        mgr.discover_plugins(auto_load_enabled=self._should_auto_load())
        self._render_sig = None
        self.refresh()

    def _open_plugins_folder(self):
        mgr = self._get_manager()
        if not mgr:
            return
        try:
            mgr.plugins_dir.mkdir(parents=True, exist_ok=True)
            if sys.platform == "win32":
                os.startfile(str(mgr.plugins_dir))
        except Exception as exc:
            if HAS_PYQT6:
                QMessageBox.information(self, "Plugins Folder", f"Directory: {mgr.plugins_dir}\n({exc})")

    def _toggle_selected(self):
        if not HAS_PYQT6:
            return
        mgr = self._get_manager()
        pid = self._selected_plugin_id()
        if not mgr or not pid:
            QMessageBox.information(self, "Plugins", "Select an installed plugin row first.")
            return
        pl = mgr.get_plugin(pid)
        if not pl:
            return
        target_state = not pl.enabled
        action_verb = "enable" if target_state else "disable"
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
            f"{action_verb} plugin '{pl.manifest.name}'"
        ):
            return

        if target_state and not self._ensure_runtime_enabled_for_action(f"enable plugin '{pl.manifest.name}'"):
            return

        auth_integrity = False
        if target_state and not pl.integrity_ok:
            ans = QMessageBox.warning(
                self,
                "Verify Unregistered / Modified Plugin",
                f"Plugin '{pl.manifest.name}' integrity check notice:\n{pl.integrity_reason}\n\n"
                "Only trust plugins whose source you inspected. Trust current SHA-256 baseline and enable?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
            auth_integrity = True

        ok, msg = mgr.set_plugin_enabled(pid, target_state, authorize_integrity_refresh=auth_integrity)
        if not ok:
            QMessageBox.warning(self, "Plugin Error", msg)
        self._render_sig = None
        self.refresh()

    def _show_plugin_context_menu(self, pos: Any) -> None:
        if not HAS_PYQT6 or QMenu is None:
            return
        mgr = self._get_manager()
        idx = self.table_plugins.indexAt(pos)
        if idx.isValid():
            self.table_plugins.selectRow(idx.row())
        pid = self._selected_plugin_id()
        if not mgr or not pid:
            return
        pl = mgr.get_plugin(pid)
        if not pl:
            return
        menu = QMenu(self)
        act_toggle = menu.addAction("⏸️ Disable Plugin" if pl.enabled else "⚡ Enable Plugin")
        act_inspect = menu.addAction("🔍 Inspect / Open Panel")
        menu.addSeparator()
        act_remove = menu.addAction("🗑️ Remove Plugin...")
        chosen = menu.exec(self.table_plugins.viewport().mapToGlobal(pos))
        if chosen == act_toggle:
            self._toggle_selected()
        elif chosen == act_inspect:
            self._inspect_selected()
        elif chosen == act_remove:
            self._uninstall_selected(pid)

    def _uninstall_selected(self, plugin_id: Optional[str] = None) -> bool:
        if not HAS_PYQT6:
            return False
        mgr = self._get_manager()
        pid = plugin_id or self._selected_plugin_id()
        if not mgr or not pid:
            QMessageBox.information(self, "Remove Plugin", "Select an installed plugin row first.")
            return False
        pl = mgr.get_plugin(pid)
        if not pl:
            return False
        if hasattr(self.main_win, "authorize_admin_change") and not self.main_win.authorize_admin_change(
            f"remove plugin '{pl.manifest.name}'"
        ):
            return False
        box = QMessageBox(self)
        box.setIcon(QMessageBox.Icon.Question)
        box.setWindowTitle("Remove Plugin")
        box.setText(f"Remove '{pl.manifest.name}' ({pid}) from {pl.install_dir}?")
        data_dir = mgr.data_root / pid
        chk_purge = None
        if data_dir.exists():
            chk_purge = QCheckBox("Also delete saved plugin data, settings & keys")
            chk_purge.setChecked(False)
            box.setCheckBox(chk_purge)
        box.setStandardButtons(QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
        box.setDefaultButton(QMessageBox.StandardButton.No)
        if box.exec() != QMessageBox.StandardButton.Yes:
            return False
        purge_data = bool(chk_purge.isChecked()) if chk_purge is not None else False
        ok, msg = mgr.uninstall_plugin(pid, purge_data=purge_data)
        if not ok:
            QMessageBox.warning(self, "Remove Failed", msg)
            return False
        self._render_sig = None
        self.refresh()
        return True

    def _inspect_selected(self):
        if not HAS_PYQT6:
            return
        mgr = self._get_manager()
        pid = self._selected_plugin_id()
        if not mgr or not pid:
            QMessageBox.information(self, "Inspect Plugin", "Select a plugin row first.")
            return
        pl = mgr.get_plugin(pid)
        if not pl:
            return

        dlg = QDialog(self)
        dlg.setWindowTitle(f"Plugin Details — {pl.manifest.name} v{pl.manifest.version}")
        dlg.setMinimumSize(680, 440)
        lay = QVBoxLayout(dlg)
        lay.setContentsMargins(16, 16, 16, 16)
        lay.setSpacing(10)

        meta_txt = QTextEdit()
        meta_txt.setReadOnly(True)
        d = pl.to_dict()
        state_label = (
            "LOADED"
            if d["loaded"]
            else ("INCOMPATIBLE" if not d["compatible"] else ("ENABLED" if d["enabled"] else "DISABLED"))
        )
        lines = [
            f"ID          : {d['plugin_id']}",
            f"Name        : {d['name']} v{d['version']} (by {d['author']})",
            f"Category    : {d['category']}",
            f"Compat      : {d['compatibility_reason']} (min {d['min_app_version']}, max {d['max_app_version'] or '*'})",
            f"Integrity   : {d['integrity_reason']}",
            f"State       : {state_label}",
            f"Entry Point : {d['entry_point']}",
            f"Source      : {d['source']} (Installed: {d['installed_at_str']})",
            f"Install Dir : {d['install_dir']}",
            f"Permissions : {', '.join(d['permissions']) or 'None'}",
            f"Hooks Active: {', '.join(d['hooks']) or 'None'}",
            f"UI Panel    : {'Available' if d.get('has_ui_panel') else 'None'}",
            "",
            f"Description : {d['description'] or '—'}",
        ]
        if d["last_error"]:
            lines.extend(["", f"Last Error  : {d['last_error']}"])
        meta_txt.setPlainText("\n".join(lines))
        lay.addWidget(meta_txt, stretch=1)

        if pl.loaded and pl.has_ui_panel:
            try:
                custom_w = mgr.create_plugin_widget(pid, parent=dlg)
                if custom_w is not None:
                    if hasattr(QGroupBox, "__call__") and QGroupBox is not object:
                        panel_box = QGroupBox(f"{pl.manifest.name} — Plugin UI Panel")
                        p_lay = QVBoxLayout(panel_box)
                        p_lay.addWidget(custom_w)
                        lay.addWidget(panel_box)
                    else:
                        lay.addWidget(custom_w)
            except Exception as exc:
                lay.addWidget(QLabel(f"Plugin UI panel error: {exc}"))

        btn_row = QHBoxLayout()
        btn_remove = QPushButton("🗑️ Remove Plugin")
        btn_remove.setProperty("class", "destructive-action")
        def _remove_and_close() -> None:
            if self._uninstall_selected(pid):
                dlg.accept()
        btn_remove.clicked.connect(_remove_and_close)
        btn_row.addWidget(btn_remove)
        btn_row.addStretch()
        btn_close = QPushButton("Close")
        btn_close.clicked.connect(dlg.accept)
        btn_row.addWidget(btn_close)
        lay.addLayout(btn_row)
        dlg.exec()

    def _export_starter_template(self):
        if not HAS_PYQT6:
            return
        mgr = self._get_manager()
        if not mgr:
            return
        folder = QFileDialog.getExistingDirectory(self, "Choose Folder to Save Starter Plugin Package")
        if not folder:
            return
        ok, msg, pkg_path = mgr.export_starter_template(Path(folder), as_package=True)
        if ok:
            QMessageBox.information(
                self,
                "Starter Plugin Exported",
                f"{msg}\n\nYou can inspect or install {pkg_path.name} right here via 'Install Package'.",
            )
        else:
            QMessageBox.warning(self, "Export Failed", msg)

    def _show_sdk_guide(self):
        if not HAS_PYQT6:
            return
        dlg = QDialog(self)
        dlg.setWindowTitle(f"Crazy Alchemy Plugin SDK v{PLUGIN_API_VERSION} — Compatibility Reference")
        dlg.setMinimumSize(720, 480)
        lay = QVBoxLayout(dlg)
        txt = QTextEdit()
        txt.setReadOnly(True)
        txt.setPlainText(
            f"Crazy Alchemy Plugin Architecture (API v{PLUGIN_API_VERSION})\n"
            "==========================================================\n\n"
            "1. Package Format (.caplugin or .zip):\n"
            "   Include 'manifest.json' + Python entry file (default 'plugin.py').\n"
            "   Installed plugins persist in the user runtime 'plugins/' store across future updates.\n\n"
            "2. manifest.json Schema:\n"
            '   {\n'
            '     "id": "com.vendor.plugin-name",\n'
            '     "name": "Human Readable Name",\n'
            '     "version": "1.0.0",\n'
            '     "author": "Author",\n'
            '     "description": "What this plugin provides",\n'
            '     "min_app_version": "1.0.0",\n'
            '     "max_app_version": "5.99.99",\n'
            f'     "plugin_api_version": {PLUGIN_API_VERSION},\n'
            '     "entry_point": "plugin.py",\n'
            '     "permissions": ["read_telemetry", "aegismind_events", "ui_panel"]\n'
            '   }\n\n'
            "3. Entry Module Contract:\n"
            "   Subclass backend.plugins.CrazyAlchemyPlugin as 'class Plugin(CrazyAlchemyPlugin)'\n"
            "   implementing on_load(context), optional on_unload(), and optional create_widget(parent).\n"
            "   Supported runtime hooks:\n"
            "     - on_startup / on_shutdown\n"
            "     - on_aegismind_event(evt)\n"
            "     - on_profile_changed(profile_name)\n"
            "     - on_threat_detected(threat)\n"
            "     - on_config_changed(updates)\n\n"
            "4. Security Guards:\n"
            "   - Zip-slip & symlink blocking on archive install.\n"
            "   - SHA-256 baseline verification before loading any enabled plugin.\n"
            "   - SemVer & API version compatibility checks for future Crazy Alchemy releases."
        )
        lay.addWidget(txt)
        btn = QPushButton("Close")
        btn.clicked.connect(dlg.accept)
        lay.addWidget(btn, alignment=Qt.AlignmentFlag.AlignRight)
        dlg.exec()
