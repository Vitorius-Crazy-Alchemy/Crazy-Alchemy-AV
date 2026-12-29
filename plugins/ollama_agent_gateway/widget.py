"""
Interactive PyQt6 control panel rendered inside Crazy Alchemy's
Plugins -> Inspect / Open Panel dialog.
"""

from __future__ import annotations

import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Dict, List

from .agent_bridge import ADMIN_TOOLS
from .crypto_auth import AuthPrincipal, format_fingerprint, is_loopback_host
from .ollama_client import validate_ollama_url
from .server import manage_windows_firewall_rule

try:
    from PyQt6.QtCore import Qt, QTimer, pyqtSignal
    from PyQt6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QDialog,
        QFileDialog,
        QFormLayout,
        QGridLayout,
        QGroupBox,
        QHBoxLayout,
        QHeaderView,
        QInputDialog,
        QLabel,
        QLineEdit,
        QMessageBox,
        QPushButton,
        QScrollArea,
        QSpinBox,
        QTableWidget,
        QTableWidgetItem,
        QTabWidget,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )
    HAS_PYQT6 = True
except ImportError:
    HAS_PYQT6 = False
    QWidget = object  # type: ignore


def _show_secret_dialog(parent: Any, title: str, intro: str, payload_text: str) -> None:
    dlg = QDialog(parent)
    dlg.setWindowTitle(title)
    dlg.setMinimumSize(560, 290)
    lay = QVBoxLayout(dlg)
    lbl = QLabel(intro)
    lbl.setWordWrap(True)
    lay.addWidget(lbl)
    txt = QTextEdit()
    txt.setReadOnly(True)
    txt.setPlainText(payload_text)
    lay.addWidget(txt, stretch=1)
    row = QHBoxLayout()
    btn_copy = QPushButton("Copy All")
    btn_copy.clicked.connect(lambda: QApplication.clipboard().setText(payload_text))
    row.addWidget(btn_copy)
    row.addStretch()
    btn_close = QPushButton("Close")
    btn_close.clicked.connect(dlg.accept)
    row.addWidget(btn_close)
    lay.addLayout(row)
    dlg.exec()


class OllamaGatewayWidget(QWidget if HAS_PYQT6 else object):
    """4-tab management console for the Ollama Encrypted AI Agent Gateway plugin."""

    if HAS_PYQT6:
        _models_loaded = pyqtSignal(bool, str, list)
        _chat_replied = pyqtSignal(bool, str, dict)

    def __init__(self, plugin: Any, parent: Any = None) -> None:
        if HAS_PYQT6:
            super().__init__(parent)
        self.plugin = plugin
        self._tool_checks: Dict[str, Any] = {}
        if not HAS_PYQT6:
            return

        self.setMinimumSize(620, 400)
        self._models_loaded.connect(self._on_models_loaded)
        self._chat_replied.connect(self._on_chat_replied)
        self._build_ui()
        self.refresh_all()

        self._timer = QTimer(self)
        self._timer.setInterval(4000)
        self._timer.timeout.connect(self._refresh_status_and_logs)
        self._timer.start()

    @property
    def gw(self):
        return self.plugin.gateway

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(8)

        # Live status header strip
        bar = QHBoxLayout()
        self.lbl_state = QLabel("Gateway Status: Checking...")
        self.lbl_state.setStyleSheet("font-weight: bold;")
        bar.addWidget(self.lbl_state, stretch=1)

        self.btn_start_stop = QPushButton("Start Gateway")
        self.btn_start_stop.clicked.connect(self._toggle_server)
        bar.addWidget(self.btn_start_stop)

        btn_restart = QPushButton("Restart")
        btn_restart.clicked.connect(self._restart_server)
        bar.addWidget(btn_restart)

        btn_export = QPushButton("Export Client Bundle")
        btn_export.clicked.connect(self._export_client_bundle)
        bar.addWidget(btn_export)
        root.addLayout(bar)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_gateway_tab(), "Gateway & Security")
        self.tabs.addTab(self._build_tokens_tab(), "Tokens & Policy")
        self.tabs.addTab(self._build_ollama_tab(), "Ollama & Agent Test")
        self.tabs.addTab(self._build_audit_tab(), "Audit & Events")
        root.addWidget(self.tabs, stretch=1)

    def _build_gateway_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(8)

        form = QFormLayout()
        self.inp_host = QLineEdit()
        self.inp_host.setPlaceholderText("127.0.0.1 (localhost) or 0.0.0.0 (LAN)")
        form.addRow("Bind Host:", self.inp_host)

        self.spn_port = QSpinBox()
        self.spn_port.setRange(1024, 65535)
        form.addRow("Encrypted Port (TLS):", self.spn_port)

        self.spn_rpm = QSpinBox()
        self.spn_rpm.setRange(5, 6000)
        form.addRow("Rate Limit (req/min):", self.spn_rpm)

        self.chk_autostart = QCheckBox("Auto-start encrypted gateway when plugin loads")
        self.chk_mtls = QCheckBox("Require strict mutual TLS (mTLS client certificates)")
        self.chk_hmac = QCheckBox("Require HMAC-SHA256 request signing + nonce replay guard")
        self.chk_mutating = QCheckBox("Allow mutating AegisMind™ tools for admin-scoped tokens")
        form.addRow("", self.chk_autostart)
        form.addRow("", self.chk_mtls)
        form.addRow("", self.chk_hmac)
        form.addRow("", self.chk_mutating)
        lay.addLayout(form)

        row_save = QHBoxLayout()
        btn_save = QPushButton("Save & Apply Security Settings")
        btn_save.clicked.connect(self._save_gateway_settings)
        row_save.addWidget(btn_save)
        btn_fw_add = QPushButton("Allow Port in Firewall (Private)")
        btn_fw_add.clicked.connect(lambda: self._firewall_action(True))
        row_save.addWidget(btn_fw_add)
        btn_fw_del = QPushButton("Remove Firewall Rule")
        btn_fw_del.clicked.connect(lambda: self._firewall_action(False))
        row_save.addWidget(btn_fw_del)
        row_save.addStretch()
        lay.addLayout(row_save)

        # PKI / mTLS Box
        pki_box = QGroupBox("TLS Certificate Authority & mTLS Clients")
        p_lay = QVBoxLayout(pki_box)
        self.lbl_ca_fp = QLabel("CA Fingerprint: —")
        self.lbl_ca_fp.setWordWrap(True)
        self.lbl_ca_fp.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        p_lay.addWidget(self.lbl_ca_fp)

        p_btns = QHBoxLayout()
        btn_copy_fp = QPushButton("Copy CA Fingerprint")
        btn_copy_fp.clicked.connect(self._copy_ca_fingerprint)
        p_btns.addWidget(btn_copy_fp)
        btn_issue_cli = QPushButton("Issue mTLS Client Cert")
        btn_issue_cli.clicked.connect(self._issue_client_cert)
        p_btns.addWidget(btn_issue_cli)
        btn_revoke_cli = QPushButton("Revoke Selected Cert")
        btn_revoke_cli.clicked.connect(self._revoke_selected_client_cert)
        p_btns.addWidget(btn_revoke_cli)
        btn_regen_srv = QPushButton("Rotate Server Cert")
        btn_regen_srv.clicked.connect(self._rotate_server_cert)
        p_btns.addWidget(btn_regen_srv)
        p_btns.addStretch()
        p_lay.addLayout(p_btns)

        self.tbl_certs = QTableWidget(0, 4)
        self.tbl_certs.setHorizontalHeaderLabels(["Client CN", "Serial", "Expires", "Status"])
        self.tbl_certs.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tbl_certs.setMaximumHeight(115)
        p_lay.addWidget(self.tbl_certs)
        lay.addWidget(pki_box)
        return page

    def _build_tokens_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(8)

        self.lbl_bootstrap = QLabel(
            "Initial bootstrap tokens are stored in secrets/bootstrap_tokens.json for first-time setup."
        )
        self.lbl_bootstrap.setWordWrap(True)
        lay.addWidget(self.lbl_bootstrap)

        b_row = QHBoxLayout()
        self.btn_show_boot = QPushButton("View Initial Tokens")
        self.btn_show_boot.clicked.connect(self._show_bootstrap_tokens)
        b_row.addWidget(self.btn_show_boot)
        self.btn_clear_boot = QPushButton("Clear Saved Bootstrap File")
        self.btn_clear_boot.clicked.connect(self._clear_bootstrap_tokens)
        b_row.addWidget(self.btn_clear_boot)
        b_row.addStretch()
        lay.addLayout(b_row)

        t_btns = QHBoxLayout()
        btn_new_admin = QPushButton("+ New Admin Token")
        btn_new_admin.clicked.connect(lambda: self._create_token("admin"))
        t_btns.addWidget(btn_new_admin)
        btn_new_read = QPushButton("+ New Read Token")
        btn_new_read.clicked.connect(lambda: self._create_token("read"))
        t_btns.addWidget(btn_new_read)
        btn_rot = QPushButton("Rotate Selected")
        btn_rot.clicked.connect(self._rotate_selected_token)
        t_btns.addWidget(btn_rot)
        btn_rev = QPushButton("Revoke Selected")
        btn_rev.clicked.connect(self._revoke_selected_token)
        t_btns.addWidget(btn_rev)
        t_btns.addStretch()
        lay.addLayout(t_btns)

        self.tbl_tokens = QTableWidget(0, 5)
        self.tbl_tokens.setHorizontalHeaderLabels(["Key ID", "Label", "Scope", "Last Used", "Status"])
        self.tbl_tokens.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.tbl_tokens.setMaximumHeight(140)
        lay.addWidget(self.tbl_tokens)

        tools_box = QGroupBox("Allowed Mutating Admin Tools (uncheck to disable even for admin tokens)")
        grid = QGridLayout(tools_box)
        for idx, tname in enumerate(sorted(ADMIN_TOOLS)):
            cb = QCheckBox(tname)
            cb.setChecked(True)
            self._tool_checks[tname] = cb
            grid.addWidget(cb, idx // 4, idx % 4)
        lay.addWidget(tools_box)

        btn_save_tools = QPushButton("Save Tool Policy")
        btn_save_tools.clicked.connect(self._save_tool_policy)
        lay.addWidget(btn_save_tools, alignment=Qt.AlignmentFlag.AlignLeft)
        return page

    def _build_ollama_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(8)

        form = QFormLayout()
        self.inp_ollama_url = QLineEdit()
        self.inp_ollama_url.setPlaceholderText("http://127.0.0.1:11434 or https://ollama.example:11434")
        form.addRow("Ollama Base URL:", self.inp_ollama_url)

        self.inp_ollama_key = QLineEdit()
        self.inp_ollama_key.setEchoMode(QLineEdit.EchoMode.Password)
        self.inp_ollama_key.setPlaceholderText("Optional Bearer API key (stored in hardened secrets/)")
        form.addRow("Ollama API Key:", self.inp_ollama_key)

        ca_row = QHBoxLayout()
        self.inp_ollama_ca = QLineEdit()
        self.inp_ollama_ca.setPlaceholderText("Optional CA cert path for HTTPS Ollama")
        ca_row.addWidget(self.inp_ollama_ca, stretch=1)
        btn_browse_ca = QPushButton("Browse...")
        btn_browse_ca.clicked.connect(self._browse_ollama_ca)
        ca_row.addWidget(btn_browse_ca)
        form.addRow("Ollama CA Cert:", ca_row)

        self.cmb_model = QComboBox()
        self.cmb_model.setEditable(True)
        form.addRow("Deep / Default Model:", self.cmb_model)

        self.cmb_fast_model = QComboBox()
        self.cmb_fast_model.setEditable(True)
        form.addRow("Fast Triage Model:", self.cmb_fast_model)

        self.cmb_court_model = QComboBox()
        self.cmb_court_model.setEditable(True)
        form.addRow("Court Judge Model:", self.cmb_court_model)

        self.spn_timeout = QSpinBox()
        self.spn_timeout.setRange(15, 300)
        self.spn_timeout.setSuffix(" s")
        form.addRow("Ollama Timeout:", self.spn_timeout)
        lay.addLayout(form)

        row = QHBoxLayout()
        btn_save_o = QPushButton("Save Ollama Settings")
        btn_save_o.clicked.connect(self._save_ollama_settings)
        row.addWidget(btn_save_o)
        self.btn_test_o = QPushButton("Test & Refresh Models")
        self.btn_test_o.clicked.connect(self._test_ollama_async)
        row.addWidget(self.btn_test_o)
        self.lbl_ollama_status = QLabel("")
        self.lbl_ollama_status.setWordWrap(True)
        row.addWidget(self.lbl_ollama_status, stretch=1)
        lay.addLayout(row)

        chat_box = QGroupBox("Local Agent Test Console (uses configured Ollama + AegisMind™ tools)")
        c_lay = QVBoxLayout(chat_box)
        self.txt_chat_out = QTextEdit()
        self.txt_chat_out.setReadOnly(True)
        c_lay.addWidget(self.txt_chat_out, stretch=1)
        c_in_row = QHBoxLayout()
        self.inp_chat = QLineEdit()
        self.inp_chat.setPlaceholderText("e.g. Check my security posture and map MITRE ATT&CK findings...")
        self.inp_chat.returnPressed.connect(self._send_test_chat)
        c_in_row.addWidget(self.inp_chat, stretch=1)
        self.btn_send_chat = QPushButton("Send")
        self.btn_send_chat.clicked.connect(self._send_test_chat)
        c_in_row.addWidget(self.btn_send_chat)
        c_lay.addLayout(c_in_row)
        lay.addWidget(chat_box, stretch=1)
        return page

    def _build_audit_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        row = QHBoxLayout()
        btn_ref = QPushButton("Refresh Logs")
        btn_ref.clicked.connect(self._refresh_status_and_logs)
        row.addWidget(btn_ref)
        row.addStretch()
        lay.addLayout(row)
        self.txt_audit = QTextEdit()
        self.txt_audit.setReadOnly(True)
        lay.addWidget(self.txt_audit, stretch=1)
        return page

    # ── Data Refresh ────────────────────────────────────────────────

    def refresh_all(self) -> None:
        cfg = self.plugin.get_effective_config()
        self.inp_host.setText(str(cfg.get("bind_host") or "127.0.0.1"))
        self.spn_port.setValue(int(cfg.get("port") or 49410))
        self.spn_rpm.setValue(int(cfg.get("rate_limit_rpm") or 60))
        self.chk_autostart.setChecked(bool(cfg.get("auto_start", True)))
        self.chk_mtls.setChecked(bool(cfg.get("mtls_required", False)))
        self.chk_hmac.setChecked(bool(cfg.get("require_hmac", False)))
        self.chk_mutating.setChecked(bool(cfg.get("allow_mutating_tools", True)))

        disabled = {str(x).lower() for x in (cfg.get("disabled_tools") or [])}
        for name, cb in self._tool_checks.items():
            cb.setChecked(name not in disabled)

        self.inp_ollama_url.setText(str(cfg.get("ollama_url") or "http://127.0.0.1:11434"))
        self.inp_ollama_key.setText(str(cfg.get("ollama_api_key") or ""))
        self.inp_ollama_ca.setText(str(cfg.get("ollama_ca_cert") or ""))
        self.cmb_model.setEditText(str(cfg.get("default_model") or ""))
        self.cmb_fast_model.setEditText(str(cfg.get("fast_model") or ""))
        self.cmb_court_model.setEditText(str(cfg.get("court_model") or ""))
        self.spn_timeout.setValue(int(float(cfg.get("ollama_timeout_sec") or 150.0)))

        self._refresh_status_and_logs()
        self._refresh_tokens()
        self._refresh_certs()

    def _refresh_status_and_logs(self) -> None:
        if not self.gw:
            return
        st = self.gw.get_runtime_status()
        if st["running"]:
            flags = ["TLS 1.2+/1.3"]
            if st["mtls_required"]:
                flags.append("mTLS")
            if st["hmac_required"]:
                flags.append("HMAC")
            scope = "localhost" if st["is_loopback"] else "LAN/EXPOSED"
            self.lbl_state.setText(f"RUNNING: {st['url']} [{scope}] ({' + '.join(flags)})")
            self.lbl_state.setStyleSheet("font-weight: bold; color: #10b981;")
            self.btn_start_stop.setText("Stop Gateway")
        else:
            err = f" — {st['last_error']}" if st.get("last_error") else ""
            self.lbl_state.setText(f"STOPPED ({st['url']}){err}")
            self.lbl_state.setStyleSheet("font-weight: bold; color: #f59e0b;")
            self.btn_start_stop.setText("Start Gateway")

        fp = st.get("ca_fingerprint") or ""
        self.lbl_ca_fp.setText(f"CA SHA-256: {format_fingerprint(fp) if fp else '(generated on first start)'}")

        lines: List[str] = ["=== Gateway Audit Log (newest first) ==="]
        for rec in self.gw.audit.recent(60):
            lines.append(f"[{rec['time_str']}] [{rec['severity'].upper()}] {rec['event']}: {rec['message']}")
        lines.append("\n=== Captured App / AegisMind™ Events ===")
        for ev in self.gw.get_recent_events(30):
            lines.append(f"[{ev['time_str']}] {ev['kind']}: {ev['summary']}")
        self.txt_audit.setPlainText("\n".join(lines))

    def _refresh_tokens(self) -> None:
        if not self.gw:
            return
        boot = self.gw.tokens.get_bootstrap_tokens()
        self.lbl_bootstrap.setVisible(boot is not None)
        self.btn_show_boot.setVisible(boot is not None)
        self.btn_clear_boot.setVisible(boot is not None)

        rows = self.gw.tokens.list_tokens_public()
        self.tbl_tokens.setRowCount(len(rows))
        for r, item in enumerate(rows):
            vals = [
                item["key_id"],
                item["label"],
                item["scope"],
                item["last_used_str"],
                "REVOKED" if item["revoked"] else "ACTIVE",
            ]
            for c, v in enumerate(vals):
                self.tbl_tokens.setItem(r, c, QTableWidgetItem(str(v)))

    def _refresh_certs(self) -> None:
        if not self.gw:
            return
        clients = self.gw.pki.list_issued_clients()
        self.tbl_certs.setRowCount(len(clients))
        for r, c in enumerate(clients):
            serial = str(c.get("serial_hex") or "")
            revoked = bool(c.get("revoked") or self.gw.pki.is_serial_revoked(serial))
            vals = [
                c.get("cn", ""),
                serial,
                str(c.get("expires_at", ""))[:10],
                "REVOKED" if revoked else "VALID",
            ]
            for col, v in enumerate(vals):
                self.tbl_certs.setItem(r, col, QTableWidgetItem(str(v)))

    # ── Actions ─────────────────────────────────────────────────────

    def _toggle_server(self) -> None:
        if not self.gw:
            return
        if self.gw.is_running():
            self.gw.stop()
        else:
            ok, msg = self.gw.start()
            if not ok:
                QMessageBox.warning(self, "Gateway Start Failed", msg)
        self._refresh_status_and_logs()
        self._refresh_tokens()

    def _restart_server(self) -> None:
        if not self.gw:
            return
        ok, msg = self.gw.restart()
        if not ok:
            QMessageBox.warning(self, "Gateway Restart Failed", msg)
        self._refresh_status_and_logs()

    def _save_gateway_settings(self) -> None:
        host = self.inp_host.text().strip() or "127.0.0.1"
        if not is_loopback_host(host):
            ans = QMessageBox.warning(
                self,
                "Expose Encrypted Port on Network?",
                f"Binding to '{host}' exposes the gateway beyond localhost.\n\n"
                "TLS 1.2+/1.3 encryption and Bearer token authentication remain strictly enforced.\n"
                "Tip: enable strict mTLS and/or HMAC signing for untrusted networks.\n\n"
                "Continue with this bind address?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if ans != QMessageBox.StandardButton.Yes:
                return
        ok, msg = self.plugin.update_config(
            {
                "bind_host": host,
                "port": int(self.spn_port.value()),
                "rate_limit_rpm": int(self.spn_rpm.value()),
                "auto_start": bool(self.chk_autostart.isChecked()),
                "mtls_required": bool(self.chk_mtls.isChecked()),
                "require_hmac": bool(self.chk_hmac.isChecked()),
                "allow_mutating_tools": bool(self.chk_mutating.isChecked()),
            },
            restart_if_running=True,
        )
        if ok:
            QMessageBox.information(self, "Gateway Settings", f"Saved and applied.\n{msg}")
        else:
            QMessageBox.warning(self, "Gateway Settings", msg)
        self._refresh_status_and_logs()

    def _firewall_action(self, enable: bool) -> None:
        port = int(self.spn_port.value())
        ok, msg = manage_windows_firewall_rule(port, enable=enable, profiles="private")
        if ok:
            QMessageBox.information(self, "Windows Firewall", msg)
        else:
            QMessageBox.warning(self, "Windows Firewall", msg)

    def _copy_ca_fingerprint(self) -> None:
        if self.gw:
            fp = self.gw.pki.get_meta().get("ca_fingerprint") or ""
            if fp:
                QApplication.clipboard().setText(format_fingerprint(fp))

    def _issue_client_cert(self) -> None:
        if not self.gw:
            return
        label, ok = QInputDialog.getText(self, "Issue mTLS Client Certificate", "Client / Agent Name:")
        if not ok or not label.strip():
            return
        folder = QFileDialog.getExistingDirectory(self, "Choose Folder for Client Cert Bundle (Cancel = Plugin Private Store)")
        try:
            rec = self.gw.pki.issue_client_cert(label.strip(), export_dir=(Path(folder) if folder else None))
            _show_secret_dialog(
                self,
                "Client mTLS Certificate Issued",
                "Keep the client private key secret. Configure your AI agent with ca.crt + cert + key:",
                json.dumps(rec, indent=2),
            )
            self._refresh_certs()
        except Exception as exc:
            QMessageBox.warning(self, "Certificate Error", str(exc))

    def _revoke_selected_client_cert(self) -> None:
        if not self.gw:
            return
        row = self.tbl_certs.currentRow()
        if row < 0:
            return
        it = self.tbl_certs.item(row, 1)
        if not it:
            return
        serial = it.text().strip()
        if QMessageBox.question(self, "Revoke Certificate", f"Revoke client certificate serial {serial}?") != QMessageBox.StandardButton.Yes:
            return
        self.gw.pki.revoke_client_serial(serial)
        self._refresh_certs()

    def _rotate_server_cert(self) -> None:
        if not self.gw:
            return
        try:
            host = self.inp_host.text().strip() or "127.0.0.1"
            self.gw.pki.regenerate_server_cert(extra_hosts=[host] if not is_loopback_host(host) else None)
            if self.gw.is_running():
                self.gw.restart()
            QMessageBox.information(self, "Server Certificate", "Server TLS certificate rotated (same Root CA).")
            self._refresh_status_and_logs()
        except Exception as exc:
            QMessageBox.warning(self, "Certificate Error", str(exc))

    def _export_client_bundle(self) -> None:
        if not self.gw:
            return
        folder = QFileDialog.getExistingDirectory(self, "Choose Folder to Export Client Bundle")
        if not folder:
            return
        ok, msg, _ = self.gw.export_client_bundle(Path(folder))
        if ok:
            QMessageBox.information(self, "Client Bundle Exported", msg)
        else:
            QMessageBox.warning(self, "Export Failed", msg)

    def _show_bootstrap_tokens(self) -> None:
        boot = self.gw.tokens.get_bootstrap_tokens() if self.gw else None
        if not boot:
            return
        _show_secret_dialog(
            self,
            "Initial Bootstrap Tokens",
            "Copy these credentials into your AI agent, then click 'Clear Saved Bootstrap File':",
            json.dumps(boot, indent=2),
        )

    def _clear_bootstrap_tokens(self) -> None:
        if self.gw and self.gw.tokens.clear_bootstrap_tokens():
            self._refresh_tokens()
            QMessageBox.information(self, "Cleared", "Removed saved plaintext bootstrap tokens. Hash verification remains active.")

    def _create_token(self, scope: str) -> None:
        if not self.gw:
            return
        label, ok = QInputDialog.getText(self, f"New {scope.title()} Token", "Label for this AI agent:")
        if not ok:
            return
        info = self.gw.tokens.create_token(label.strip() or f"{scope}-agent", scope=scope)
        self._refresh_tokens()
        _show_secret_dialog(
            self,
            f"New {scope.upper()} Token Created (Shown Once)",
            "Save this token and HMAC secret now — only a salted SHA-256 hash of the token is stored:",
            json.dumps(info, indent=2),
        )

    def _selected_key_id(self) -> str:
        row = self.tbl_tokens.currentRow()
        if row < 0:
            return ""
        it = self.tbl_tokens.item(row, 0)
        return it.text().strip() if it else ""

    def _rotate_selected_token(self) -> None:
        kid = self._selected_key_id()
        if not kid or not self.gw:
            return
        if QMessageBox.question(self, "Rotate Token", f"Rotate '{kid}'? Existing clients using it must update.") != QMessageBox.StandardButton.Yes:
            return
        info = self.gw.tokens.rotate_token(kid)
        self._refresh_tokens()
        _show_secret_dialog(
            self,
            "Token Rotated (Shown Once)",
            "Save the rotated token and HMAC secret now:",
            json.dumps(info, indent=2),
        )

    def _revoke_selected_token(self) -> None:
        kid = self._selected_key_id()
        if not kid or not self.gw:
            return
        if QMessageBox.question(self, "Revoke Token", f"Immediately revoke token '{kid}'?") != QMessageBox.StandardButton.Yes:
            return
        self.gw.tokens.revoke_token(kid)
        self._refresh_tokens()

    def _save_tool_policy(self) -> None:
        disabled = sorted(name for name, cb in self._tool_checks.items() if not cb.isChecked())
        self.plugin.update_config({"disabled_tools": disabled})
        QMessageBox.information(self, "Tool Policy", f"Updated tool policy ({len(disabled)} admin tool(s) disabled).")

    def _browse_ollama_ca(self) -> None:
        path_str, _ = QFileDialog.getOpenFileName(self, "Select Ollama CA Certificate", "", "PEM Certs (*.crt *.pem);;All Files (*.*)")
        if path_str:
            self.inp_ollama_ca.setText(path_str)

    def _save_ollama_settings(self) -> None:
        url = self.inp_ollama_url.text().strip()
        ok, norm_or_err, is_remote_plain = validate_ollama_url(url)
        if not ok:
            QMessageBox.warning(self, "Invalid Ollama URL", norm_or_err)
            return
        if is_remote_plain:
            QMessageBox.warning(
                self,
                "Plaintext Remote Ollama Warning",
                f"'{norm_or_err}' uses unencrypted HTTP to a non-loopback host.\n"
                "Use HTTPS or an encrypted tunnel for remote Ollama servers.",
            )
        self.plugin.update_config({
            "ollama_url": norm_or_err,
            "ollama_api_key": self.inp_ollama_key.text().strip(),
            "ollama_ca_cert": self.inp_ollama_ca.text().strip(),
            "default_model": self.cmb_model.currentText().strip(),
            "fast_model": self.cmb_fast_model.currentText().strip(),
            "court_model": self.cmb_court_model.currentText().strip(),
            "ollama_timeout_sec": float(self.spn_timeout.value()),
        })
        self.lbl_ollama_status.setText(f"Saved: {norm_or_err}")

    def _test_ollama_async(self) -> None:
        self._save_ollama_settings()
        self.btn_test_o.setEnabled(False)
        self.lbl_ollama_status.setText("Contacting Ollama...")

        def _worker() -> None:
            client = self.gw.build_ollama_client()
            health = client.health()
            if health["reachable"]:
                self._models_loaded.emit(
                    True,
                    f"Connected (v{health.get('version') or '?'}) — {health['model_count']} model(s)",
                    health.get("models") or [],
                )
            else:
                self._models_loaded.emit(False, health.get("error") or "Unreachable", [])

        threading.Thread(target=_worker, daemon=True).start()

    def _on_models_loaded(self, ok: bool, msg: str, models: list) -> None:
        self.btn_test_o.setEnabled(True)
        self.lbl_ollama_status.setText(msg)
        self.lbl_ollama_status.setStyleSheet(f"color: {'#10b981' if ok else '#f85149'};")
        if ok and models:
            from .ollama_client import recommend_model_tiers
            tiers = recommend_model_tiers([str(m) for m in models])
            for cmb, tier_key in (
                (self.cmb_model, "deep"),
                (self.cmb_fast_model, "fast"),
                (self.cmb_court_model, "court"),
            ):
                cur = cmb.currentText().strip()
                cmb.clear()
                cmb.addItems([str(m) for m in models])
                cmb.setEditText(cur if cur in models else (tiers.get(tier_key) or str(models[0])))

    def _send_test_chat(self) -> None:
        text = self.inp_chat.text().strip()
        if not text or not self.gw:
            return
        self.inp_chat.clear()
        self.btn_send_chat.setEnabled(False)
        self.txt_chat_out.append(f"\n> You: {text}\n(Thinking...)")
        model = self.cmb_model.currentText().strip()

        def _worker() -> None:
            # Local test panel uses read scope by default unless user explicitly allows mutating tests.
            principal = AuthPrincipal(
                key_id="local-ui",
                label="Local Plugin Panel",
                scope="read",
                client_ip="127.0.0.1",
            )
            ok, _status, res = self.gw.agent_bridge.run_agent_chat(
                user_message=text,
                ollama=self.gw.build_ollama_client(),
                principal=principal,
                model=model,
            )
            if ok:
                self._chat_replied.emit(True, str(res.get("reply") or ""), res)
            else:
                self._chat_replied.emit(False, str(res.get("error") or "Agent call failed"), res)

        threading.Thread(target=_worker, daemon=True).start()

    def _on_chat_replied(self, ok: bool, text: str, res: dict) -> None:
        self.btn_send_chat.setEnabled(True)
        if ok:
            tools = res.get("tool_calls") or []
            if tools:
                t_summary = ", ".join(f"{t['tool']}({'ok' if t['ok'] else 'denied'})" for t in tools)
                self.txt_chat_out.append(f"[Tools: {t_summary}]")
            self.txt_chat_out.append(f"AegisMind ({res.get('model', '')}): {text}\n")
        else:
            self.txt_chat_out.append(f"[Error] {text}\n")
