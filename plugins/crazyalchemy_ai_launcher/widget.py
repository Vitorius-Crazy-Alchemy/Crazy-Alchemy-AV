"""
PyQt6 options panel for the CrazyAlchemyAI Swarm Launcher plugin (v1.1.1).
Includes an authentic CMD-style embedded live Terminal tab with interactive
hotkey buttons, command prompt input, live stdout/stderr streaming, and an
external CMD pop-out option.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, List

from .security import format_hashes_text, parse_expected_hashes

try:
    from PyQt6.QtCore import Qt, QTimer
    from PyQt6.QtGui import QFont, QTextCursor
    from PyQt6.QtWidgets import (
        QApplication,
        QCheckBox,
        QComboBox,
        QFileDialog,
        QFormLayout,
        QGroupBox,
        QHBoxLayout,
        QLabel,
        QLineEdit,
        QMessageBox,
        QPushButton,
        QTabWidget,
        QTextEdit,
        QVBoxLayout,
        QWidget,
    )
    HAS_PYQT6 = True
except ImportError:
    HAS_PYQT6 = False
    QWidget = object  # type: ignore

_CMD_STYLE = (
    "QTextEdit {"
    "  background-color: #0c0c0c;"
    "  color: #cccccc;"
    "  border: 1px solid #333333;"
    "  font-family: 'Cascadia Mono', 'Consolas', 'Courier New', monospace;"
    "  font-size: 10pt;"
    "  padding: 6px;"
    "}"
)
_CMD_INPUT_STYLE = (
    "QLineEdit {"
    "  background-color: #0c0c0c;"
    "  color: #f0f0f0;"
    "  border: 1px solid #3a3a3a;"
    "  font-family: 'Cascadia Mono', 'Consolas', 'Courier New', monospace;"
    "  font-size: 10pt;"
    "  padding: 4px 6px;"
    "}"
)


class CrazyAlchemyAILauncherWidget(QWidget if HAS_PYQT6 else object):
    """4-tab management UI: Terminal (CMD), Launcher & Folder, Security/Keys/Hashes, Logs."""

    def __init__(self, plugin: Any, parent: Any = None) -> None:
        if HAS_PYQT6:
            super().__init__(parent)
        self.plugin = plugin
        self._logs_paused = False
        self._term_paused = False
        self._term_seq = 0
        self._last_log_text = ""
        self._cmd_history: List[str] = []
        if not HAS_PYQT6:
            return
        self.setMinimumSize(700, 480)
        self._build_ui()
        self._load_from_plugin()
        self._refresh_terminal()
        self._refresh_live()

        self._term_timer = QTimer(self)
        self._term_timer.setInterval(300)
        self._term_timer.timeout.connect(self._refresh_terminal)
        self._term_timer.start()

        self._timer = QTimer(self)
        self._timer.setInterval(3000)
        self._timer.timeout.connect(self._refresh_live)
        self._timer.start()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(6, 6, 6, 6)
        root.setSpacing(8)

        bar = QHBoxLayout()
        self.lbl_status = QLabel("CrazyAlchemyAI Status: Checking...")
        self.lbl_status.setStyleSheet("font-weight: bold;")
        bar.addWidget(self.lbl_status, stretch=1)

        btn_show_term = QPushButton("Terminal")
        btn_show_term.clicked.connect(lambda: self.tabs.setCurrentIndex(0))
        bar.addWidget(btn_show_term)

        btn_ext_cmd = QPushButton("Open CMD")
        btn_ext_cmd.setToolTip("Open CrazyAlchemyAI in an external Windows cmd.exe window")
        btn_ext_cmd.clicked.connect(self._pop_out_cmd)
        bar.addWidget(btn_ext_cmd)

        self.btn_start_stop = QPushButton("Start Swarm")
        self.btn_start_stop.clicked.connect(self._toggle_run)
        bar.addWidget(self.btn_start_stop)

        btn_restart = QPushButton("Restart")
        btn_restart.clicked.connect(self._restart_run)
        bar.addWidget(btn_restart)
        root.addLayout(bar)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_terminal_tab(), "Terminal (CMD)")
        self.tabs.addTab(self._build_launcher_tab(), "Launcher & Folder")
        self.tabs.addTab(self._build_security_tab(), "Security, Keys & Hashes")
        self.tabs.addTab(self._build_logs_tab(), "Swarm Log & Telemetry")
        root.addWidget(self.tabs, stretch=1)

    def _build_terminal_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(6)

        hdr = QLabel("Microsoft Windows CMD-style Console — live CrazyAlchemyAI stdout/stderr & interactive commands")
        hdr.setStyleSheet("color: #9ca3af; font-size: 9pt;")
        lay.addWidget(hdr)

        self.txt_term = QTextEdit()
        self.txt_term.setReadOnly(True)
        self.txt_term.setStyleSheet(_CMD_STYLE)
        self.txt_term.setLineWrapMode(QTextEdit.LineWrapMode.NoWrap)
        mono = QFont("Consolas", 10)
        mono.setStyleHint(QFont.StyleHint.Monospace)
        self.txt_term.setFont(mono)
        lay.addWidget(self.txt_term, stretch=1)

        # Prompt input bar (just like cmd.exe!)
        in_row = QHBoxLayout()
        self.lbl_prompt = QLabel("PS>")
        self.lbl_prompt.setStyleSheet(
            "background-color: #0c0c0c; color: #10b981; font-family: Consolas, monospace; "
            "font-weight: bold; padding: 4px 8px; border: 1px solid #3a3a3a;"
        )
        in_row.addWidget(self.lbl_prompt)

        self.inp_term = QLineEdit()
        self.inp_term.setStyleSheet(_CMD_INPUT_STYLE)
        self.inp_term.setPlaceholderText("Type hotkey (p/l/s/e/c/q) when running, or CLI command (help, probe, status, health, logs --tail 30)...")
        self.inp_term.returnPressed.connect(self._send_cmd_input)
        in_row.addWidget(self.inp_term, stretch=1)

        btn_send = QPushButton("Send")
        btn_send.clicked.connect(self._send_cmd_input)
        in_row.addWidget(btn_send)
        lay.addLayout(in_row)

        # Live hotkey & console control strip
        hk_row = QHBoxLayout()
        for label, key in [
            ("[P] Pause Logs", "p"),
            ("[L] Verbosity", "l"),
            ("[S] Status", "s"),
            ("[E] ECO/AUTO", "e"),
            ("[Q] Quit", "q"),
        ]:
            b = QPushButton(label)
            b.clicked.connect(lambda _c=False, k=key: self._send_hotkey(k))
            hk_row.addWidget(b)

        hk_row.addStretch()

        self.chk_autoscroll = QCheckBox("Auto-scroll")
        self.chk_autoscroll.setChecked(True)
        hk_row.addWidget(self.chk_autoscroll)

        self.btn_pause_term = QPushButton("Pause Display")
        self.btn_pause_term.clicked.connect(self._toggle_term_pause)
        hk_row.addWidget(self.btn_pause_term)

        btn_copy_term = QPushButton("Copy All")
        btn_copy_term.clicked.connect(lambda: QApplication.clipboard().setText(self.txt_term.toPlainText()))
        hk_row.addWidget(btn_copy_term)

        btn_clear_term = QPushButton("Clear (cls)")
        btn_clear_term.clicked.connect(self._clear_term)
        hk_row.addWidget(btn_clear_term)
        lay.addLayout(hk_row)
        return page

    def _build_launcher_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(8)

        form = QFormLayout()

        dir_row = QHBoxLayout()
        self.inp_folder = QLineEdit()
        self.inp_folder.setPlaceholderText("Path containing run_agents.py and ca_client.py")
        dir_row.addWidget(self.inp_folder, stretch=1)
        btn_browse_dir = QPushButton("Browse...")
        btn_browse_dir.clicked.connect(self._browse_folder)
        dir_row.addWidget(btn_browse_dir)
        btn_default_dir = QPushButton("Default")
        btn_default_dir.clicked.connect(lambda: self.inp_folder.setText(self.plugin.detect_default_folder()))
        dir_row.addWidget(btn_default_dir)
        btn_open_dir = QPushButton("Open")
        btn_open_dir.clicked.connect(self._open_folder)
        dir_row.addWidget(btn_open_dir)
        form.addRow("CrazyAlchemyAI Folder:", dir_row)

        py_row = QHBoxLayout()
        self.inp_python = QLineEdit()
        self.inp_python.setPlaceholderText("Auto-detect python.exe (optional override)")
        py_row.addWidget(self.inp_python, stretch=1)
        btn_browse_py = QPushButton("Browse...")
        btn_browse_py.clicked.connect(self._browse_python)
        py_row.addWidget(btn_browse_py)
        form.addRow("Python Executable:", py_row)

        self.combo_mode = QComboBox()
        self.combo_mode.addItem("smooth (Auto Zero-Lag Governor)", "smooth")
        self.combo_mode.addItem("turbo (Aggressive Polling)", "turbo")
        self.combo_mode.addItem("eco (Low CPU / Deterministic)", "eco")
        form.addRow("Run Mode:", self.combo_mode)

        self.combo_autonomy = QComboBox()
        self.combo_autonomy.addItem("dry-run (Observe & Plan Only)", "dry-run")
        self.combo_autonomy.addItem("autonomous (Verdict-Gated Execute)", "autonomous")
        form.addRow("Agent Authority:", self.combo_autonomy)

        self.inp_model = QLineEdit()
        self.inp_model.setPlaceholderText("qwen3.5:4b")
        form.addRow("Pinned Ollama Model:", self.inp_model)

        lay.addLayout(form)

        opts_box = QGroupBox("Startup & Terminal Behavior")
        ol = QVBoxLayout(opts_box)
        self.chk_autostart = QCheckBox("Run CrazyAlchemyAI automatically every time Crazy Alchemy starts")
        self.chk_hide_console = QCheckBox("Stream inside the embedded Terminal (CMD) tab (uncheck to open external cmd.exe)")
        self.chk_pause_logs = QCheckBox("Start agent terminal logs paused")
        self.chk_auto_restart = QCheckBox("Auto-restart if CrazyAlchemyAI exits unexpectedly")
        self.chk_https = QCheckBox("Enforce HTTPS-only gateway connections")
        for c in (self.chk_autostart, self.chk_hide_console, self.chk_pause_logs, self.chk_auto_restart, self.chk_https):
            ol.addWidget(c)
        lay.addWidget(opts_box)

        btn_row = QHBoxLayout()
        btn_validate = QPushButton("Validate Folder & Setup")
        btn_validate.clicked.connect(self._validate_clicked)
        btn_row.addWidget(btn_validate)
        btn_save = QPushButton("Save Launcher Options")
        btn_save.clicked.connect(self._save_launcher_options)
        btn_row.addWidget(btn_save)
        btn_row.addStretch()
        lay.addLayout(btn_row)

        self.txt_launch_info = QTextEdit()
        self.txt_launch_info.setReadOnly(True)
        self.txt_launch_info.setMaximumHeight(95)
        lay.addWidget(self.txt_launch_info)
        return page

    def _build_security_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        lay.setSpacing(6)

        conn = QFormLayout()
        self.inp_url = QLineEdit()
        self.inp_url.setPlaceholderText("https://127.0.0.1:49410")
        conn.addRow("Gateway URL:", self.inp_url)

        ca_row = QHBoxLayout()
        self.inp_ca_path = QLineEdit()
        self.inp_ca_path.setPlaceholderText("Path to gateway ca.crt")
        ca_row.addWidget(self.inp_ca_path, stretch=1)
        btn_ca_browse = QPushButton("Browse...")
        btn_ca_browse.clicked.connect(self._browse_ca)
        ca_row.addWidget(btn_ca_browse)
        btn_ca_auto = QPushButton("Auto-Find")
        btn_ca_auto.clicked.connect(lambda: self.inp_ca_path.setText(self.plugin.detect_default_ca_cert()))
        ca_row.addWidget(btn_ca_auto)
        conn.addRow("Gateway ca.crt:", ca_row)

        self.inp_admin_tok = QLineEdit()
        self.inp_admin_tok.setEchoMode(QLineEdit.EchoMode.Password)
        self.inp_admin_tok.setPlaceholderText("Paste Admin Bearer token (stored via DPAPI, never in plugins_state.json)")
        conn.addRow("Admin Bearer Token:", self.inp_admin_tok)

        self.inp_read_tok = QLineEdit()
        self.inp_read_tok.setEchoMode(QLineEdit.EchoMode.Password)
        self.inp_read_tok.setPlaceholderText("Paste Read Bearer token (stored via DPAPI)")
        conn.addRow("Read Bearer Token:", self.inp_read_tok)

        hmac_row = QHBoxLayout()
        self.chk_hmac = QCheckBox("Enable HMAC")
        hmac_row.addWidget(self.chk_hmac)
        self.inp_hmac_id = QLineEdit()
        self.inp_hmac_id.setPlaceholderText("HMAC Key ID")
        hmac_row.addWidget(self.inp_hmac_id, stretch=1)
        self.inp_hmac_secret = QLineEdit()
        self.inp_hmac_secret.setEchoMode(QLineEdit.EchoMode.Password)
        self.inp_hmac_secret.setPlaceholderText("HMAC secret (hex)")
        hmac_row.addWidget(self.inp_hmac_secret, stretch=2)
        conn.addRow("HMAC Signing:", hmac_row)

        self.chk_show_secrets = QCheckBox("Show pasted tokens / HMAC secret")
        self.chk_show_secrets.toggled.connect(self._toggle_secret_echo)
        conn.addRow("", self.chk_show_secrets)
        lay.addLayout(conn)

        pins_box = QGroupBox("SHA-256 Pinning & Folder Integrity Guard")
        pl = QVBoxLayout(pins_box)
        pf = QFormLayout()

        ca_pin_row = QHBoxLayout()
        self.inp_ca_pin = QLineEdit()
        self.inp_ca_pin.setPlaceholderText("Paste expected ca.crt SHA-256 fingerprint (DER or PEM)")
        ca_pin_row.addWidget(self.inp_ca_pin, stretch=1)
        btn_ca_pin = QPushButton("Compute from ca.crt")
        btn_ca_pin.clicked.connect(self._compute_ca_pin)
        ca_pin_row.addWidget(btn_ca_pin)
        pf.addRow("CA Cert SHA-256:", ca_pin_row)

        self.inp_admin_hash = QLineEdit()
        self.inp_admin_hash.setPlaceholderText("Optional expected SHA-256 of pasted Admin token")
        pf.addRow("Admin Token SHA-256:", self.inp_admin_hash)

        self.inp_read_hash = QLineEdit()
        self.inp_read_hash.setPlaceholderText("Optional expected SHA-256 of pasted Read token")
        pf.addRow("Read Token SHA-256:", self.inp_read_hash)
        pl.addLayout(pf)

        pl.addWidget(QLabel("Expected Folder File Hashes (paste JSON or '<sha256> <path>' lines):"))
        self.txt_folder_hashes = QTextEdit()
        self.txt_folder_hashes.setPlaceholderText('{\n  "run_agents.py": "<64-hex sha256>",\n  "ca_client.py": "<64-hex sha256>"\n}')
        self.txt_folder_hashes.setMaximumHeight(95)
        pl.addWidget(self.txt_folder_hashes)

        chk_row = QHBoxLayout()
        self.chk_verify_launch = QCheckBox("Verify SHA-256 integrity before every launch")
        self.chk_block_mismatch = QCheckBox("Block launch if any hash/pin mismatches")
        chk_row.addWidget(self.chk_verify_launch)
        chk_row.addWidget(self.chk_block_mismatch)
        pl.addLayout(chk_row)

        pbtn = QHBoxLayout()
        btn_pin_folder = QPushButton("Compute & Pin Current Folder")
        btn_pin_folder.clicked.connect(self._pin_folder)
        pbtn.addWidget(btn_pin_folder)
        btn_verify_now = QPushButton("Verify Integrity Now")
        btn_verify_now.clicked.connect(self._verify_now)
        pbtn.addWidget(btn_verify_now)
        btn_copy_h = QPushButton("Copy Hashes")
        btn_copy_h.clicked.connect(lambda: QApplication.clipboard().setText(self.txt_folder_hashes.toPlainText()))
        pbtn.addWidget(btn_copy_h)
        btn_clear_sec = QPushButton("Clear Saved Secrets")
        btn_clear_sec.clicked.connect(self._clear_secrets)
        pbtn.addWidget(btn_clear_sec)
        pbtn.addStretch()
        pl.addLayout(pbtn)
        lay.addWidget(pins_box)

        save_row = QHBoxLayout()
        btn_save_sec = QPushButton("Save Security, Keys & Hashes")
        btn_save_sec.clicked.connect(self._save_security)
        save_row.addWidget(btn_save_sec)
        self.lbl_sec_storage = QLabel("Storage: —")
        save_row.addWidget(self.lbl_sec_storage)
        save_row.addStretch()
        lay.addLayout(save_row)

        self.txt_verify_out = QTextEdit()
        self.txt_verify_out.setReadOnly(True)
        self.txt_verify_out.setMaximumHeight(75)
        lay.addWidget(self.txt_verify_out)
        return page

    def _build_logs_tab(self) -> QWidget:
        page = QWidget()
        lay = QVBoxLayout(page)
        self.lbl_metrics = QLabel("Telemetry: waiting for swarm_status.json...")
        self.lbl_metrics.setWordWrap(True)
        lay.addWidget(self.lbl_metrics)

        self.txt_logs = QTextEdit()
        self.txt_logs.setReadOnly(True)
        self.txt_logs.setStyleSheet(_CMD_STYLE)
        lay.addWidget(self.txt_logs, stretch=1)

        row = QHBoxLayout()
        self.btn_pause_view = QPushButton("Pause Log View")
        self.btn_pause_view.clicked.connect(self._toggle_log_view_pause)
        row.addWidget(self.btn_pause_view)
        btn_ref = QPushButton("Refresh Now")
        btn_ref.clicked.connect(self._refresh_live)
        row.addWidget(btn_ref)
        btn_open_ws = QPushButton("Open Workspace Folder")
        btn_open_ws.clicked.connect(self._open_workspace)
        row.addWidget(btn_open_ws)
        row.addStretch()
        lay.addLayout(row)
        return page

    # ── Terminal Actions ─────────────────────────────────────────────────

    def _refresh_terminal(self) -> None:
        if self._term_paused or not self.isVisible():
            return
        lines, new_seq, was_cleared = self.plugin.get_terminal_since(self._term_seq)
        if was_cleared:
            self.txt_term.clear()
        if lines:
            cur = self.txt_term.textCursor()
            cur.movePosition(QTextCursor.MoveOperation.End)
            prefix = "" if self.txt_term.document().isEmpty() else "\n"
            cur.insertText(prefix + "\n".join(lines))
            if self.chk_autoscroll.isChecked():
                self.txt_term.moveCursor(QTextCursor.MoveOperation.End)
        self._term_seq = new_seq

    def _send_cmd_input(self) -> None:
        txt = self.inp_term.text().strip()
        if not txt:
            return
        self._cmd_history.append(txt)
        self.inp_term.clear()
        self.plugin.send_terminal_input(txt)
        self._refresh_terminal()
        self._refresh_live()

    def _send_hotkey(self, key: str) -> None:
        self.plugin.send_terminal_input(key)
        self._refresh_terminal()

    def _clear_term(self) -> None:
        self.plugin.clear_terminal()
        self.txt_term.clear()
        self._term_seq = 0

    def _toggle_term_pause(self) -> None:
        self._term_paused = not self._term_paused
        self.btn_pause_term.setText("Resume Display" if self._term_paused else "Pause Display")

    def _pop_out_cmd(self) -> None:
        self._save_launcher_options()
        ok, msg = self.plugin.pop_out_external_cmd()
        if not ok:
            QMessageBox.warning(self, "Open External CMD", msg)
        self._refresh_terminal()
        self._refresh_live()

    # ── Config / Security Actions ────────────────────────────────────────

    def _toggle_secret_echo(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.inp_admin_tok.setEchoMode(mode)
        self.inp_read_tok.setEchoMode(mode)
        self.inp_hmac_secret.setEchoMode(mode)

    def _load_from_plugin(self) -> None:
        cfg = self.plugin.get_config()
        sec, sec_mode = self.plugin.get_secrets()
        self.inp_folder.setText(str(cfg.get("agent_folder") or ""))
        self.inp_python.setText(str(cfg.get("python_exe") or ""))
        idx = self.combo_mode.findData(str(cfg.get("run_mode") or "smooth"))
        self.combo_mode.setCurrentIndex(idx if idx >= 0 else 0)
        idx_a = self.combo_autonomy.findData(str(cfg.get("autonomy_mode") or "dry-run"))
        self.combo_autonomy.setCurrentIndex(idx_a if idx_a >= 0 else 0)
        self.inp_model.setText(str(cfg.get("model_override") or "qwen3.5:4b"))
        self.chk_autostart.setChecked(bool(cfg.get("auto_start", False)))
        self.chk_hide_console.setChecked(bool(cfg.get("hide_console_window", True)))
        self.chk_pause_logs.setChecked(bool(cfg.get("pause_logs_on_start", False)))
        self.chk_auto_restart.setChecked(bool(cfg.get("auto_restart_on_crash", False)))
        self.chk_https.setChecked(bool(cfg.get("require_https", True)))

        self.inp_url.setText(str(cfg.get("gateway_url") or "https://127.0.0.1:49410"))
        self.inp_ca_path.setText(str(cfg.get("ca_cert_path") or ""))
        self.inp_admin_tok.setText(sec.get("admin_token", ""))
        self.inp_read_tok.setText(sec.get("read_token", ""))
        self.chk_hmac.setChecked(bool(cfg.get("hmac_enabled", False)))
        self.inp_hmac_id.setText(str(cfg.get("hmac_key_id") or ""))
        self.inp_hmac_secret.setText(sec.get("hmac_secret_hex", ""))

        self.inp_ca_pin.setText(str(cfg.get("expected_ca_sha256") or ""))
        self.inp_admin_hash.setText(str(cfg.get("expected_admin_token_sha256") or ""))
        self.inp_read_hash.setText(str(cfg.get("expected_read_token_sha256") or ""))
        self.txt_folder_hashes.setPlainText(format_hashes_text(cfg.get("expected_folder_hashes") or {}))
        self.chk_verify_launch.setChecked(bool(cfg.get("verify_integrity_on_launch", True)))
        self.chk_block_mismatch.setChecked(bool(cfg.get("block_on_hash_mismatch", True)))
        self.lbl_sec_storage.setText(f"Secret storage: {sec_mode}")
        self.lbl_prompt.setText(f"{Path(str(cfg.get('agent_folder') or 'CA')).name}>")

    def _browse_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "Select CrazyAlchemyAI Folder", self.inp_folder.text())
        if folder:
            self.inp_folder.setText(folder)
            self.lbl_prompt.setText(f"{Path(folder).name}>")

    def _browse_python(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Python Executable", "", "Python (python.exe pythonw.exe);;All (*.*)")
        if path:
            self.inp_python.setText(path)

    def _browse_ca(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "Select Gateway ca.crt", "", "Certificates (*.crt *.pem);;All (*.*)")
        if path:
            self.inp_ca_path.setText(path)

    def _open_folder(self) -> None:
        p = Path(self.inp_folder.text().strip())
        if p.is_dir() and sys.platform == "win32":
            os.startfile(str(p))

    def _open_workspace(self) -> None:
        p = Path(self.inp_folder.text().strip()) / "workspace"
        p.mkdir(parents=True, exist_ok=True)
        if sys.platform == "win32":
            os.startfile(str(p))

    def _save_launcher_options(self) -> None:
        folder_txt = self.inp_folder.text().strip()
        self.plugin.update_config({
            "agent_folder": folder_txt,
            "python_exe": self.inp_python.text().strip(),
            "run_mode": str(self.combo_mode.currentData() or "smooth"),
            "autonomy_mode": str(self.combo_autonomy.currentData() or "dry-run"),
            "model_override": self.inp_model.text().strip(),
            "auto_start": self.chk_autostart.isChecked(),
            "hide_console_window": self.chk_hide_console.isChecked(),
            "pause_logs_on_start": self.chk_pause_logs.isChecked(),
            "auto_restart_on_crash": self.chk_auto_restart.isChecked(),
            "require_https": self.chk_https.isChecked(),
        })
        self.lbl_prompt.setText(f"{Path(folder_txt or 'CA').name}>")
        self.txt_launch_info.setPlainText("Launcher options saved.")
        self._refresh_live()

    def _validate_clicked(self) -> None:
        ok, msg = self.plugin.validate_folder(self.inp_folder.text().strip())
        py_cmd, py_err = self.plugin.resolve_python_cmd({"python_exe": self.inp_python.text().strip()})
        self.txt_launch_info.setPlainText(
            f"Folder: {'OK' if ok else 'FAIL'} — {msg}\n"
            f"Python: {' '.join(py_cmd) if py_cmd else 'FAIL — ' + py_err}"
        )

    def _save_security(self) -> bool:
        parsed_hashes, parse_err = parse_expected_hashes(self.txt_folder_hashes.toPlainText())
        if parse_err:
            QMessageBox.warning(self, "Invalid Hash Format", parse_err)
            return False
        ok_s, msg_s = self.plugin.save_secret_values(
            admin_token=self.inp_admin_tok.text(),
            read_token=self.inp_read_tok.text(),
            hmac_secret_hex=self.inp_hmac_secret.text(),
        )
        if not ok_s:
            QMessageBox.warning(self, "Secret Storage Error", msg_s)
            return False
        self.plugin.update_config({
            "gateway_url": self.inp_url.text().strip(),
            "ca_cert_path": self.inp_ca_path.text().strip(),
            "hmac_enabled": self.chk_hmac.isChecked(),
            "hmac_key_id": self.inp_hmac_id.text().strip(),
            "expected_ca_sha256": self.inp_ca_pin.text().strip(),
            "expected_admin_token_sha256": self.inp_admin_hash.text().strip(),
            "expected_read_token_sha256": self.inp_read_hash.text().strip(),
            "expected_folder_hashes": parsed_hashes,
            "verify_integrity_on_launch": self.chk_verify_launch.isChecked(),
            "block_on_hash_mismatch": self.chk_block_mismatch.isChecked(),
        })
        self.txt_folder_hashes.setPlainText(format_hashes_text(parsed_hashes))
        sec_clean, sec_mode = self.plugin.get_secrets()
        self.inp_admin_tok.setText(sec_clean.get("admin_token", ""))
        self.inp_read_tok.setText(sec_clean.get("read_token", ""))
        self.lbl_sec_storage.setText(f"Secret storage: {sec_mode}")
        self.txt_verify_out.setPlainText(msg_s + " Security pins saved.")
        return True

    def _compute_ca_pin(self) -> None:
        ok, fp, msg = self.plugin.compute_ca_cert_pin(self.inp_ca_path.text().strip())
        if ok:
            self.inp_ca_pin.setText(fp)
            self.txt_verify_out.setPlainText(f"Computed CA cert SHA-256: {msg}")
        else:
            QMessageBox.warning(self, "CA Cert Error", msg)

    def _pin_folder(self) -> None:
        ok, hashes, msg = self.plugin.pin_current_folder_hashes(self.inp_folder.text().strip())
        if ok:
            self.txt_folder_hashes.setPlainText(format_hashes_text(hashes))
            self.txt_verify_out.setPlainText(msg)
        else:
            QMessageBox.warning(self, "Pin Folder Failed", msg)

    def _verify_now(self) -> None:
        if not self._save_security():
            return
        ok, notes = self.plugin.verify_integrity_now(check_gateway=True)
        prefix = "ALL CHECKS PASSED\n" if ok else "VERIFICATION FAILED\n"
        self.txt_verify_out.setPlainText(prefix + "\n".join(notes))

    def _clear_secrets(self) -> None:
        ok, msg = self.plugin.clear_secrets()
        if ok:
            self.inp_admin_tok.clear()
            self.inp_read_tok.clear()
            self.inp_hmac_secret.clear()
            self.lbl_sec_storage.setText("Secret storage: none")
        self.txt_verify_out.setPlainText(msg)

    def _toggle_run(self) -> None:
        self._save_launcher_options()
        if self.plugin.is_running():
            ok, msg = self.plugin.stop()
        else:
            ok, msg = self.plugin.start()
            if ok:
                self.tabs.setCurrentIndex(0)
        if not ok:
            QMessageBox.warning(self, "CrazyAlchemyAI Launcher", msg)
        self.txt_launch_info.setPlainText(msg)
        self._refresh_terminal()
        self._refresh_live()

    def _restart_run(self) -> None:
        self._save_launcher_options()
        ok, msg = self.plugin.restart()
        if not ok:
            QMessageBox.warning(self, "CrazyAlchemyAI Launcher", msg)
        else:
            self.tabs.setCurrentIndex(0)
        self.txt_launch_info.setPlainText(msg)
        self._refresh_terminal()
        self._refresh_live()

    def _toggle_log_view_pause(self) -> None:
        self._logs_paused = not self._logs_paused
        self.btn_pause_view.setText("Resume Log View" if self._logs_paused else "Pause Log View")

    def _refresh_live(self) -> None:
        if not self.isVisible():
            return
        st = self.plugin.get_status_dict()
        if st["running"]:
            tag = "EXTERNAL" if (st.get("external_pid") and not st.get("managed_running")) else "RUNNING"
            sym_tag = " • Symbiosis: LINKED" if st.get("symbiosis_registered") else ""
            self.lbl_status.setText(f"CrazyAlchemyAI: {tag} (PID {st['pid']}){sym_tag} • Missions seen: {st['missions_seen']}")
            self.lbl_status.setStyleSheet("font-weight: bold; color: #10b981;")
            self.btn_start_stop.setText("Stop Swarm" if st.get("managed_running", True) else "Start Managed")
        else:
            err = f" • {st['last_error']}" if st.get("last_error") else ""
            self.lbl_status.setText(f"CrazyAlchemyAI: {st['status_msg']}{err}")
            self.lbl_status.setStyleSheet("font-weight: bold; color: #f59e0b;")
            self.btn_start_stop.setText("Start Swarm")

        sw = st.get("swarm_status") or {}
        if isinstance(sw, dict) and sw:
            gov = sw.get("governor") or {}
            sym_mode = str(sw.get("symbiosis_mode", "?"))
            mode_note = sym_mode
            if sym_mode == "AUTH_ERROR":
                mode_note = "AUTH_ERROR (check Bearer tokens & run Verify Integrity Now)"
                self.lbl_metrics.setStyleSheet("color: #f85149; font-weight: bold;")
            elif sym_mode == "LEGACY_V1":
                mode_note = "LEGACY_V1 (gateway plugin outdated — restart Crazy Alchemy or update to v1.1.2)"
                self.lbl_metrics.setStyleSheet("color: #f85149; font-weight: bold;")
            elif sym_mode in ("RATE_LIMITED", "OFFLINE"):
                self.lbl_metrics.setStyleSheet("color: #f59e0b; font-weight: bold;")
            else:
                self.lbl_metrics.setStyleSheet("")
            self.lbl_metrics.setText(
                f"Mode: {mode_note} • Gear: {gov.get('mode', '?')} (LLM={'ON' if gov.get('llm_allowed') else 'OFF'}) • "
                f"CPU: {gov.get('cpu_pct', '?')}% • RAM Free: {gov.get('ram_free_gb', '?')}GB • "
                f"Cycles: {sw.get('cycles_completed', 0)} • Model: {sw.get('pinned_model', '?')}"
            )
        if not self._logs_paused and self.tabs.currentIndex() == 3:
            tail = self.plugin.read_log_tail(80)
            if tail != self._last_log_text:
                self._last_log_text = tail
                self.txt_logs.setPlainText(tail)
