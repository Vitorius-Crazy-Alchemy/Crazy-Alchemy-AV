"""
Crazy Alchemy - 167 Forensics Packet Analyzer UI Widget & Pop-Out Window.

Provides a clean, approachable 3-pane packet inspector embedded inside the
Gibson 3D Map right drawer (with a 1-click Pop-Out mode for wide inspection).
"""

from __future__ import annotations

import gzip
import html
import os
import re
import time
import zlib
from typing import Any, Dict, List, Optional, Tuple

from ui.pages.common import *
from backend.core_win import terminate_process_pid
from backend.net_intel import classify_ip_scope, normalize_target_ip
from backend.packet_analyzer import (
    PacketCaptureSession,
    PacketRecord,
    format_hex_dump,
    is_npcap_available,
    matches_display_filter,
    write_pcap_file,
)

if HAS_PYQT6:
    from PyQt6.QtWidgets import (
        QAbstractItemView,
        QSplitter,
        QTreeWidget,
        QTreeWidgetItem,
    )


def _format_bytes_human(num_bytes: int) -> str:
    val = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB"):
        if val < 1024.0 or unit == "GB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} GB"


_SEVERITY_ROW_TINTS: Dict[str, Tuple[str, str]] = {
    # severity -> (rgba_bg, fg_hex_accent)
    "tls": ("rgba(129, 140, 248, 34)", "#a5b4fc"),
    "http": ("rgba(56, 189, 248, 34)", "#38bdf8"),
    "dns": ("rgba(45, 212, 191, 34)", "#2dd4bf"),
    "handshake": ("rgba(52, 211, 153, 30)", "#34d399"),
    "warning": ("rgba(251, 191, 36, 42)", "#fbbf24"),
    "error": ("rgba(239, 68, 68, 48)", "#f87171"),
    "normal": ("rgba(148, 163, 184, 14)", "#cbd5e1"),
}


class PacketAnalyzerDialog(QDialog if HAS_PYQT6 else object):
    """Spacious pop-out window hosting the live PacketAnalyzerWidget."""

    closed_to_dock = pyqtSignal() if HAS_PYQT6 else None

    def __init__(self, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
            self.setWindowTitle("Crazy Alchemy — 167 Forensics")
            self.resize(1060, 740)
            self.setMinimumSize(780, 540)
            self._layout = QVBoxLayout(self)
            self._layout.setContentsMargins(10, 10, 10, 10)
            self._layout.setSpacing(6)

    def host_widget(self, widget: Any):
        if HAS_PYQT6 and widget is not None:
            self._layout.addWidget(widget)
            widget.show()

    def closeEvent(self, event):
        if HAS_PYQT6:
            if self.closed_to_dock:
                self.closed_to_dock.emit()
            event.accept()


class PacketAnalyzerWidget(QWidget if HAS_PYQT6 else object):
    """
    3-pane 167 Forensics packet analyzer widget:
      1. Live "What's Transferring" summary strip + display filter chips
      2. Color-coded Packet List table (#, Time, Dir, App, Proto, Len, Info)
      3. Expandable Protocol Layers tree
      4. Payload Decoded/ASCII, Hex Dump, Follow Stream, and Wire Forensics tabs
    """

    summary_updated = pyqtSignal(dict) if HAS_PYQT6 else None
    capture_state_changed = pyqtSignal(bool, str) if HAS_PYQT6 else None
    pop_out_toggled = pyqtSignal(bool) if HAS_PYQT6 else None

    def __init__(self, main_win: Any = None, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._session: Optional[PacketCaptureSession] = None
        self._last_polled_index: int = 0
        self._filter_expr: str = ""
        self._active_chip: str = "ALL"
        self._is_popped_out: bool = False
        self._selected_pkt_index: Optional[int] = None
        self._stream_hex_mode: bool = False
        self._cached_stream_key: Any = None
        self._forensics_target_ip: str = ""
        self._forensics_target_pid: int = 0

        if HAS_PYQT6:
            self._poll_timer = QTimer(self)
            self._poll_timer.setInterval(180)
            self._poll_timer.timeout.connect(self._on_poll_tick)
        else:
            self._poll_timer = None

        self._init_ui()

    def _get_setting(self, key: str, default: Any) -> Any:
        profs = getattr(self.main_win, "profiles", None)
        if profs is not None and hasattr(profs, "get_setting"):
            try:
                return profs.get_setting(key, default)
            except Exception:
                pass
        return default

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        root = QVBoxLayout(self)
        root.setContentsMargins(2, 4, 2, 2)
        root.setSpacing(6)

        # ── 1. Target & Capture Control Bar ─────────────────────────────
        ctrl_row1 = QHBoxLayout()
        ctrl_row1.setSpacing(5)

        self.ip_input = QLineEdit()
        self.ip_input.setPlaceholderText("Target IP or '*' for ALL traffic (click IP on 3D map)...")
        self.ip_input.setClearButtonEnabled(True)
        self.ip_input.returnPressed.connect(lambda: self.start_capture_for_ip(self.ip_input.text() or "*"))
        ctrl_row1.addWidget(self.ip_input, stretch=1)

        self.lbl_backend = QLabel("Npcap Ready" if is_npcap_available() else "Raw Socket Ready")
        self.lbl_backend.setProperty("class", "subtitle-text")
        self.lbl_backend.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px; padding: 2px 6px;")
        ctrl_row1.addWidget(self.lbl_backend)

        self.btn_popout = QPushButton("⤢ Pop Out")
        self.btn_popout.setToolTip("Open Packet Analyzer in a wide resizable window alongside Gibson 3D Map")
        self.btn_popout.clicked.connect(self._on_popout_clicked)
        ctrl_row1.addWidget(self.btn_popout)
        root.addLayout(ctrl_row1)

        ctrl_row2 = QHBoxLayout()
        ctrl_row2.setSpacing(5)

        self.btn_start = QPushButton("▶ Capture")
        self.btn_start.setProperty("class", "suggested-action")
        self.btn_start.clicked.connect(lambda: self.start_capture_for_ip(self.ip_input.text() or "*"))
        ctrl_row2.addWidget(self.btn_start)

        self.btn_capture_all = QPushButton("🌐 All (*)")
        self.btn_capture_all.setToolTip("Sniff live traffic across all host interfaces and IPs")
        self.btn_capture_all.clicked.connect(lambda: self.start_capture_for_ip("*"))
        ctrl_row2.addWidget(self.btn_capture_all)

        self.btn_pause = QPushButton("⏸ Pause")
        self.btn_pause.setCheckable(True)
        self.btn_pause.setEnabled(False)
        self.btn_pause.toggled.connect(self._on_pause_toggled)
        ctrl_row2.addWidget(self.btn_pause)

        self.btn_stop = QPushButton("⏹ Stop")
        self.btn_stop.setProperty("class", "destructive-action")
        self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self.stop_capture)
        ctrl_row2.addWidget(self.btn_stop)

        self.btn_clear = QPushButton("🧹")
        self.btn_clear.setFixedWidth(32)
        self.btn_clear.setToolTip("Clear captured packets")
        self.btn_clear.clicked.connect(self.clear_packets)
        ctrl_row2.addWidget(self.btn_clear)

        self.btn_open_pcap = QPushButton("📂 Open .pcap")
        self.btn_open_pcap.setToolTip("Load and inspect a saved .pcap file offline in 167 Forensics")
        self.btn_open_pcap.clicked.connect(self._import_pcap)
        ctrl_row2.addWidget(self.btn_open_pcap)

        self.btn_export = QPushButton("💾 .pcap")
        self.btn_export.setToolTip("Export captured packets to a standard .pcap file")
        self.btn_export.clicked.connect(self._export_pcap)
        ctrl_row2.addWidget(self.btn_export)

        ctrl_row2.addStretch(1)
        root.addLayout(ctrl_row2)

        # ── 2. Live "What's Transferring" Summary Strip ─────────────────
        sum_card = QFrame()
        sum_card.setProperty("class", "stat-card")
        sum_lay = QVBoxLayout(sum_card)
        sum_lay.setContentsMargins(8, 6, 8, 6)
        sum_lay.setSpacing(2)

        self.lbl_summary_top = QLabel("Idle — select an IP on the Gibson 3D Map and click '🔬 167 Forensics'.")
        self.lbl_summary_top.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10.5px; font-weight: bold; color: #38bdf8;")
        self.lbl_summary_top.setWordWrap(True)
        sum_lay.addWidget(self.lbl_summary_top)

        self.lbl_summary_detail = QLabel("Apps: — | Protocols: — | Hosts / SNI: —")
        self.lbl_summary_detail.setProperty("class", "subtitle-text")
        self.lbl_summary_detail.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.lbl_summary_detail.setWordWrap(True)
        sum_lay.addWidget(self.lbl_summary_detail)
        root.addWidget(sum_card)

        # ── 3. Simple Display Filter Bar + Chips ────────────────────────
        flt_row = QHBoxLayout()
        flt_row.setSpacing(4)
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter: tls || dns, !dns, port 443, entropy > 7.5, ja3, anomaly, contains \"api\"...")
        self.filter_input.setClearButtonEnabled(True)
        self._filter_debounce = bind_debounced_search(
            self.filter_input,
            lambda: self._on_filter_text_changed(self.filter_input.text()),
            delay_ms=140,
        )
        flt_row.addWidget(self.filter_input, stretch=1)
        root.addLayout(flt_row)

        chip_row = QHBoxLayout()
        chip_row.setSpacing(4)
        self._chip_buttons: Dict[str, QPushButton] = {}
        for chip_id, label in (
            ("ALL", "All"),
            ("TCP", "TCP"),
            ("UDP", "UDP"),
            ("TLS", "TLS"),
            ("DNS", "DNS"),
            ("HTTP", "HTTP"),
            ("ERRORS", "RST/Err"),
            ("ANOMALY", "🧠 Alerts"),
        ):
            btn = QPushButton(label)
            btn.setCheckable(True)
            btn.setChecked(chip_id == "ALL")
            btn.setStyleSheet("padding: 2px 7px; font-size: 10.5px;")
            btn.clicked.connect(lambda _, cid=chip_id: self._on_chip_clicked(cid))
            self._chip_buttons[chip_id] = btn
            chip_row.addWidget(btn)
        chip_row.addStretch(1)
        root.addLayout(chip_row)

        # ── 4. 3-Pane 167 Forensics Splitter ──────────────────────────
        self.splitter = QSplitter(Qt.Orientation.Vertical)

        # Pane 1: Packet Table
        self.pkt_table = QTableWidget(0, 7)
        self.pkt_table.setHorizontalHeaderLabels(["#", "Time", "Dir", "App", "Proto", "Len", "Info"])
        pvh = self.pkt_table.verticalHeader()
        if pvh:
            pvh.setVisible(False)
            pvh.setDefaultSectionSize(21)
        self.pkt_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.pkt_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.pkt_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.pkt_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        phdr = self.pkt_table.horizontalHeader()
        if phdr:
            phdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
            phdr.resizeSection(0, 56)
            phdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
            phdr.resizeSection(1, 74)
            phdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
            phdr.resizeSection(2, 66)
            phdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Interactive)
            phdr.resizeSection(3, 150)
            phdr.setSectionResizeMode(4, QHeaderView.ResizeMode.Fixed)
            phdr.resizeSection(4, 68)
            phdr.setSectionResizeMode(5, QHeaderView.ResizeMode.Fixed)
            phdr.resizeSection(5, 56)
            phdr.setSectionResizeMode(6, QHeaderView.ResizeMode.Stretch)
        self.pkt_table.itemSelectionChanged.connect(self._on_packet_selected)
        self.pkt_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.pkt_table.customContextMenuRequested.connect(self._on_pkt_context_menu)
        self.splitter.addWidget(self.pkt_table)

        # Pane 2: Protocol Layers Tree
        self.layer_tree = QTreeWidget()
        self.layer_tree.setHeaderLabels(["Protocol Layer / Field", "Value"])
        self.layer_tree.setColumnWidth(0, 200)
        self.layer_tree.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.splitter.addWidget(self.layer_tree)

        # Pane 3: Decoded / Hex / Follow Stream
        self.payload_tabs = QTabWidget()

        self.txt_decoded = QTextEdit()
        self.txt_decoded.setReadOnly(True)
        self.txt_decoded.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.txt_decoded.setPlainText("Select a captured packet above to inspect what is transferring.")
        self.payload_tabs.addTab(self.txt_decoded, "📄 Decoded")

        self.txt_hex = QTextEdit()
        self.txt_hex.setReadOnly(True)
        self.txt_hex.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.payload_tabs.addTab(self.txt_hex, "🔢 Hex Dump")

        stream_tab = QWidget()
        st_lay = QVBoxLayout(stream_tab)
        st_lay.setContentsMargins(2, 4, 2, 2)
        st_lay.setSpacing(4)
        st_bar = QHBoxLayout()
        self.lbl_stream_info = QLabel("Select a TCP/UDP packet to follow its bidirectional conversation.")
        self.lbl_stream_info.setProperty("class", "subtitle-text")
        self.lbl_stream_info.setStyleSheet("font-size: 10px;")
        st_bar.addWidget(self.lbl_stream_info, stretch=1)
        self.btn_stream_hex = QPushButton("Hex View")
        self.btn_stream_hex.setCheckable(True)
        self.btn_stream_hex.setStyleSheet("padding: 2px 7px; font-size: 10px;")
        self.btn_stream_hex.toggled.connect(self._on_stream_hex_toggled)
        st_bar.addWidget(self.btn_stream_hex)
        st_lay.addLayout(st_bar)

        self.txt_stream = QTextEdit()
        self.txt_stream.setReadOnly(True)
        self.txt_stream.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        st_lay.addWidget(self.txt_stream, stretch=1)
        self.payload_tabs.addTab(stream_tab, "🧵 Follow Stream")

        # 4th Tab: Wire Forensics & Automated Countermeasures
        forensics_tab = QWidget()
        ft_lay = QVBoxLayout(forensics_tab)
        ft_lay.setContentsMargins(2, 4, 2, 2)
        ft_lay.setSpacing(4)

        ft_actions = QHBoxLayout()
        ft_actions.setSpacing(5)
        self.lbl_forensics_head = QLabel("Wire Forensics Sonar: JA3 fingerprinting, secret leaks, RTT & exfil ratio")
        self.lbl_forensics_head.setProperty("class", "subtitle-text")
        self.lbl_forensics_head.setStyleSheet("font-size: 10px; font-weight: bold;")
        ft_actions.addWidget(self.lbl_forensics_head, stretch=1)

        self.btn_cm_block_ip = QPushButton("🚫 Block IP")
        self.btn_cm_block_ip.setProperty("class", "destructive-action")
        self.btn_cm_block_ip.setStyleSheet("padding: 2px 7px; font-size: 10px;")
        self.btn_cm_block_ip.setEnabled(False)
        self.btn_cm_block_ip.clicked.connect(self._on_cm_block_ip)
        ft_actions.addWidget(self.btn_cm_block_ip)

        self.btn_cm_kill_pid = QPushButton("💀 Kill App")
        self.btn_cm_kill_pid.setProperty("class", "destructive-action")
        self.btn_cm_kill_pid.setStyleSheet("padding: 2px 7px; font-size: 10px;")
        self.btn_cm_kill_pid.setEnabled(False)
        self.btn_cm_kill_pid.clicked.connect(self._on_cm_kill_pid)
        ft_actions.addWidget(self.btn_cm_kill_pid)
        ft_lay.addLayout(ft_actions)

        self.txt_forensics = QTextEdit()
        self.txt_forensics.setReadOnly(True)
        self.txt_forensics.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.txt_forensics.setPlainText(
            "Wire Forensics Sonar monitors captured streams in real time for:\n"
            "  • Plaintext Credentials / Bearer JWT / API Key leaks (masked safely)\n"
            "  • Cleartext Executables ('MZ'/ELF) & Shell Stagers on the wire\n"
            "  • TLS ClientHello JA3 Fingerprint vs Owning Windows Process mismatches\n"
            "  • DNS Tunneling / DGA Subdomain entropy spikes\n"
            "  • Encrypted Upload Exfiltration Ratio (TX/RX) & Micro-Beacon Jitter CV\n"
            "  • TCP Handshake RTT (SYN -> SYN/ACK ms) & Conversation Sequence Ladder"
        )
        ft_lay.addWidget(self.txt_forensics, stretch=1)
        self.payload_tabs.addTab(forensics_tab, "🧠 Wire Forensics")

        self.splitter.addWidget(self.payload_tabs)
        self.splitter.setStretchFactor(0, 3)
        self.splitter.setStretchFactor(1, 2)
        self.splitter.setStretchFactor(2, 2)
        root.addWidget(self.splitter, stretch=1)

    def set_popped_out_state(self, popped_out: bool):
        self._is_popped_out = bool(popped_out)
        if HAS_PYQT6 and hasattr(self, "btn_popout"):
            self.btn_popout.setText("↙ Dock Back" if popped_out else "⤢ Pop Out")

    def get_live_tap_snapshot(self) -> Optional[Dict[str, Any]]:
        if self._session is not None and self._session.is_running():
            return self._session.get_summary()
        return None

    def _on_popout_clicked(self):
        if HAS_PYQT6 and self.pop_out_toggled:
            self.pop_out_toggled.emit(not self._is_popped_out)

    def set_target_ip_passive(self, raw_ip: str):
        """Updates the target IP field without starting capture."""
        try:
            ip_str = normalize_target_ip(raw_ip)
        except ValueError:
            return
        if HAS_PYQT6 and hasattr(self, "ip_input"):
            self.ip_input.setText(ip_str)

    def _lookup_process_from_monitor(self, transport: str, local_port: int) -> Tuple[int, str]:
        mon = getattr(self.main_win, "monitor", None)
        if mon is None or not hasattr(mon, "get_connections"):
            return 0, ""
        try:
            t_up = transport.upper()
            for c in mon.get_connections():
                if int(getattr(c, "local_port", 0) or 0) == local_port and str(getattr(c, "protocol", "") or "").upper() == t_up:
                    pid = int(getattr(c, "pid", 0) or 0)
                    prog = str(getattr(c, "program", "") or "")
                    if pid or prog:
                        return pid, prog
        except Exception:
            pass
        return 0, ""

    def start_capture_for_ip(self, raw_ip: str, initial_filter: str = "") -> bool:
        if not HAS_PYQT6:
            return False
        if self.main_win is not None and hasattr(self.main_win, "authorize_admin_change"):
            if not self.main_win.authorize_admin_change("capture and inspect live network packets"):
                return False

        raw_clean = (raw_ip or "*").strip()
        if raw_clean in ("*", "ALL", "all", "0.0.0.0/0", "::/0"):
            target_ip = "*"
        else:
            try:
                target_ip = normalize_target_ip(raw_clean)
            except ValueError as exc:
                self.lbl_summary_top.setText(f"⚠️ Invalid Target IP: {exc}")
                return False

        self.stop_capture()
        self.ip_input.setText(target_ip)
        self.pkt_table.setRowCount(0)
        self.layer_tree.clear()
        self.txt_decoded.setPlainText(f"Starting packet capture for {'ALL traffic' if target_ip == '*' else target_ip}...")
        self.txt_hex.clear()
        self.txt_stream.clear()
        self._last_polled_index = 0
        self._selected_pkt_index = None
        self._cached_stream_key = None
        self._forensics_target_ip = "" if target_ip == "*" else target_ip
        self._forensics_target_pid = 0
        self._sync_countermeasure_buttons()

        if initial_filter:
            self.filter_input.setText(initial_filter)

        max_buf = int(self._get_setting("gibson_packet_max_buffer", 5000) or 5000)
        snaplen = int(self._get_setting("gibson_packet_snaplen", 2048) or 2048)
        prefer_npcap = bool(self._get_setting("gibson_packet_prefer_npcap", True))

        self._session = PacketCaptureSession(
            target_ip=target_ip,
            max_packets=max_buf,
            snaplen=snaplen,
            prefer_npcap=prefer_npcap,
            process_lookup_fallback=self._lookup_process_from_monitor,
        )
        ok, msg = self._session.start()
        self.lbl_backend.setText(self._session.backend_label)
        self.btn_pause.blockSignals(True)
        self.btn_pause.setChecked(False)
        self.btn_pause.blockSignals(False)

        if ok:
            self.btn_start.setEnabled(False)
            self.btn_pause.setEnabled(True)
            self.btn_stop.setEnabled(True)
            self.lbl_summary_top.setText(f"● LIVE CAPTURE {target_ip} • {msg}")
            if self._poll_timer:
                self._poll_timer.start()
            if self.capture_state_changed:
                self.capture_state_changed.emit(True, target_ip)
            self._refresh_summary_strip()
            return True

        # Fallback / non-elevated / loopback notice
        self.btn_start.setEnabled(True)
        self.btn_pause.setEnabled(False)
        self.btn_stop.setEnabled(False)
        self.lbl_summary_top.setText(f"⚠️ {msg}")
        self._populate_socket_metadata_fallback(target_ip)
        if self.capture_state_changed:
            self.capture_state_changed.emit(False, "")
        return False

    def _populate_socket_metadata_fallback(self, target_ip: str):
        """Shows active socket/subsystem context when live payload capture is unavailable."""
        lines = [f"Live packet sniffing is inactive for {target_ip}.", "", "Active socket metadata:"]
        mon = getattr(self.main_win, "monitor", None)
        if mon is not None and hasattr(mon, "get_connections"):
            try:
                conns = [c for c in mon.get_connections() if getattr(c, "remote_ip", "") == target_ip]
                if conns:
                    for c in conns[:20]:
                        lines.append(
                            f"  • {c.protocol} {c.local_ip}:{c.local_port} -> {c.remote_ip}:{c.remote_port} "
                            f"[{c.state}] App={c.program} (PID {c.pid}) {c.service}"
                        )
                else:
                    lines.append("  (No currently open sockets for this IP)")
            except Exception:
                pass
        self.txt_decoded.setPlainText("\n".join(lines))

    def stop_capture(self):
        if HAS_PYQT6 and self._poll_timer and self._poll_timer.isActive():
            self._poll_timer.stop()
        if self._session is not None:
            self._session.stop()
        if HAS_PYQT6:
            self.btn_start.setEnabled(True)
            self.btn_pause.setEnabled(False)
            self.btn_pause.blockSignals(True)
            self.btn_pause.setChecked(False)
            self.btn_pause.blockSignals(False)
            self.btn_stop.setEnabled(False)
            if self._session is not None:
                self._on_poll_tick()
                self.lbl_summary_top.setText(
                    f"⏹ Stopped ({self._session.target_ip}) • {self._session.packets_in + self._session.packets_out} pkts captured"
                )
            if self.capture_state_changed:
                self.capture_state_changed.emit(False, "")

    def _on_pause_toggled(self, paused: bool):
        if self._session is not None:
            self._session.set_paused(paused)
        self.btn_pause.setText("▶ Resume" if paused else "⏸ Pause")

    def clear_packets(self):
        if self._session is not None:
            self._session.clear()
        self._last_polled_index = 0
        self._selected_pkt_index = None
        self._cached_stream_key = None
        if HAS_PYQT6:
            self.pkt_table.setRowCount(0)
            self.layer_tree.clear()
            self.txt_decoded.clear()
            self.txt_hex.clear()
            self.txt_stream.clear()
            self._refresh_summary_strip()

    def _effective_filter(self) -> str:
        parts = []
        if self._active_chip and self._active_chip != "ALL":
            parts.append(self._active_chip.lower())
        if self._filter_expr:
            parts.append(self._filter_expr)
        return " && ".join(parts)

    def _on_chip_clicked(self, chip_id: str):
        self._active_chip = chip_id
        for cid, btn in self._chip_buttons.items():
            btn.setChecked(cid == chip_id)
            repolish_widget(btn, "suggested-action" if cid == chip_id else "")
        self._rebuild_filtered_table()

    def _on_filter_text_changed(self, text: str):
        self._filter_expr = (text or "").strip()
        self._rebuild_filtered_table()

    def _rebuild_filtered_table(self):
        if not HAS_PYQT6 or self._session is None:
            return
        expr = self._effective_filter()
        pkts = self._session.get_all_packets()
        self.pkt_table.setUpdatesEnabled(False)
        try:
            self.pkt_table.setRowCount(0)
            for pkt in pkts:
                if matches_display_filter(pkt, expr):
                    self._append_packet_row(pkt)
                self._last_polled_index = max(self._last_polled_index, pkt.index)
        finally:
            self.pkt_table.setUpdatesEnabled(True)

    def _append_packet_row(self, pkt: PacketRecord):
        row = self.pkt_table.rowCount()
        self.pkt_table.insertRow(row)

        app_txt = pkt.process_name if pkt.process_name else (f":{pkt.src_port}" if pkt.direction == "OUT" else f":{pkt.dst_port}")
        if pkt.pid and pkt.process_name:
            app_txt = f"{pkt.process_name[:14]}:{pkt.pid}"
        dir_txt = "↗ OUT" if pkt.direction == "OUT" else ("↙ IN" if pkt.direction == "IN" else pkt.direction)

        vals = [
            str(pkt.index),
            f"{pkt.rel_time:.3f}s",
            dir_txt,
            app_txt,
            pkt.protocol,
            str(pkt.length),
            pkt.info,
        ]
        bg_rgba, fg_hex = _SEVERITY_ROW_TINTS.get(pkt.severity, _SEVERITY_ROW_TINTS["normal"])
        sev_cache = getattr(self, "_severity_qcolor_cache", None)
        if sev_cache is None:
            sev_cache = {}
            self._severity_qcolor_cache = sev_cache
        pair = sev_cache.get(pkt.severity)
        if pair is None:
            pair = (self._rgba_qcolor(bg_rgba), QColor(fg_hex))
            sev_cache[pkt.severity] = pair
        bg_col, fg_accent = pair

        for col, txt in enumerate(vals):
            item = QTableWidgetItem(txt)
            if col == 0:
                item.setData(Qt.ItemDataRole.UserRole, pkt.index)
            if bg_col is not None:
                item.setBackground(bg_col)
            if col in (2, 4):
                item.setForeground(fg_accent)
            self.pkt_table.setItem(row, col, item)

    @staticmethod
    def _rgba_qcolor(rgba_str: str) -> Optional[Any]:
        try:
            inner = rgba_str[rgba_str.index("(") + 1:rgba_str.index(")")]
            r, g, b, a = [int(x.strip()) for x in inner.split(",")]
            return QColor(r, g, b, a)
        except Exception:
            return None

    def _on_poll_tick(self):
        if not HAS_PYQT6 or self._session is None:
            return
        new_pkts = self._session.get_packets_since(self._last_polled_index)
        if new_pkts:
            vbar = self.pkt_table.verticalScrollBar()
            at_bottom = True if not vbar else (vbar.value() >= max(0, vbar.maximum() - 4))
            expr = self._effective_filter()
            max_rows = self._session.max_packets

            # Advance index across ALL received packets so fast bursts never fall permanently behind
            self._last_polled_index = max(self._last_polled_index, new_pkts[-1].index)
            matched = [p for p in new_pkts if matches_display_filter(p, expr)]
            if len(matched) > max_rows:
                matched = matched[-max_rows:]

            if matched:
                self.pkt_table.setUpdatesEnabled(False)
                try:
                    total_after = self.pkt_table.rowCount() + len(matched)
                    if total_after > max_rows:
                        trim = total_after - max_rows
                        if trim >= self.pkt_table.rowCount():
                            self.pkt_table.setRowCount(0)
                        elif trim >= 20:
                            # Rebuild directly from filtered tail to avoid O(trim * N) removeRow(0) shifts
                            self._rebuild_filtered_table()
                            matched = []
                        else:
                            for _ in range(trim):
                                self.pkt_table.removeRow(0)
                    for pkt in matched:
                        self._append_packet_row(pkt)
                finally:
                    self.pkt_table.setUpdatesEnabled(True)

                if at_bottom:
                    self.pkt_table.scrollToBottom()

            # Refresh active Follow Stream (only if new packet matches stream) / throttle Forensics
            cur_tab = self.payload_tabs.currentIndex()
            if self._cached_stream_key is not None and cur_tab == 2:
                skey = self._cached_stream_key
                if any(getattr(p, "stream_key", None) == skey for p in new_pkts):
                    self._render_follow_stream(skey)
            elif cur_tab == 3:
                now_m = time.monotonic()
                if (now_m - getattr(self, "_last_forensics_render_ts", 0.0)) >= 0.75:
                    self._last_forensics_render_ts = now_m
                    self._render_forensics_view()

        now_s = time.monotonic()
        if new_pkts or (now_s - getattr(self, "_last_summary_render_ts", 0.0)) >= 0.5:
            self._last_summary_render_ts = now_s
            self._refresh_summary_strip()

    def _refresh_summary_strip(self):
        if not HAS_PYQT6 or self._session is None:
            return
        s = self._session.get_summary()
        sum_sig = (
            s["paused"], s["running"], s["capture_mode"], s["target_ip"],
            s["bytes_in"], s["bytes_out"], s["packets_in"], s["packets_out"],
            s["pps"], int(s.get("forensic_alert_count", 0) or 0),
        )
        if getattr(self, "_last_summary_sig", None) == sum_sig:
            return
        self._last_summary_sig = sum_sig
        state_dot = "⏸ PAUSED" if s["paused"] else ("● LIVE" if s["running"] else ("📂 PCAP" if s["capture_mode"] == "pcap_offline" else "⏹ STOPPED"))
        alerts_n = int(s.get("forensic_alert_count", 0) or 0)
        alert_str = f" | 🚨 {alerts_n} Alerts" if alerts_n else ""
        set_text_if_changed(
            self.lbl_summary_top,
            f"{state_dot} {s['target_ip']} | ↓ {_format_bytes_human(s['bytes_in'])} ({s['packets_in']} pkts, {s['rx_kbps']:.1f} KB/s) | "
            f"↑ {_format_bytes_human(s['bytes_out'])} ({s['packets_out']} pkts, {s['tx_kbps']:.1f} KB/s) | {s['pps']} pkt/s{alert_str}",
        )
        apps_txt = ", ".join(f"{k}" for k, _ in s["apps"]) or "—"
        total_p = max(1, s["total_packets"])
        proto_txt = ", ".join(f"{p} {int(round(cnt * 100.0 / total_p))}%" for p, cnt in s["protocols"]) or "—"
        dom_txt = ", ".join(d for d, _ in s["domains"]) or "—"
        set_text_if_changed(
            self.lbl_summary_detail,
            f"Apps: {apps_txt} | Protocols: {proto_txt} | Hosts/SNI: {dom_txt}",
        )
        if hasattr(self, "payload_tabs") and self.payload_tabs.count() >= 4:
            tab_txt = f"🧠 Wire Forensics ({alerts_n})" if alerts_n else "🧠 Wire Forensics"
            if self.payload_tabs.tabText(3) != tab_txt:
                self.payload_tabs.setTabText(3, tab_txt)
        if hasattr(self, "_chip_buttons") and "ANOMALY" in self._chip_buttons:
            set_text_if_changed(self._chip_buttons["ANOMALY"], f"🧠 Alerts ({alerts_n})" if alerts_n else "🧠 Alerts")
        if self.summary_updated:
            self.summary_updated.emit(s)

    def _on_pkt_context_menu(self, pos):
        if not HAS_PYQT6 or self._session is None:
            return
        item = self.pkt_table.itemAt(pos)
        if not item:
            return
        first_item = self.pkt_table.item(item.row(), 0)
        if not first_item:
            return
        pkt_idx = first_item.data(Qt.ItemDataRole.UserRole)
        pkt = self._session.get_packet_by_index(int(pkt_idx)) if pkt_idx is not None else None
        if pkt is None:
            return

        from PyQt6.QtWidgets import QMenu
        menu = QMenu(self)

        def _copy(txt: str):
            app_inst = QApplication.instance()
            if app_inst and app_inst.clipboard():
                app_inst.clipboard().setText(txt)

        if pkt.src_ip:
            menu.addAction(f"📋 Copy Source IP ({pkt.src_ip})", lambda _c=False, t=pkt.src_ip: _copy(t))
        if pkt.dst_ip:
            menu.addAction(f"📋 Copy Destination IP ({pkt.dst_ip})", lambda _c=False, t=pkt.dst_ip: _copy(t))
        remote_ep = pkt.dst_ip if pkt.direction == "OUT" else pkt.src_ip
        if remote_ep:
            menu.addSeparator()
            menu.addAction(f"🔍 Filter ip == {remote_ep}", lambda _c=False, t=remote_ep: self.filter_input.setText(f"ip == {t}"))
        menu.exec(self.pkt_table.mapToGlobal(pos))

    def _on_packet_selected(self):
        if not HAS_PYQT6 or self._session is None:
            return
        sel = self.pkt_table.selectedItems()
        if not sel:
            return
        row = sel[0].row()
        first_item = self.pkt_table.item(row, 0)
        if not first_item:
            return
        pkt_idx = first_item.data(Qt.ItemDataRole.UserRole)
        if pkt_idx is None:
            return
        pkt = self._session.get_packet_by_index(int(pkt_idx))
        if pkt is None:
            return
        self._selected_pkt_index = pkt.index

        # 1. Populate Protocol Tree
        self.layer_tree.clear()
        for layer_title, fields in pkt.layers:
            parent_item = QTreeWidgetItem([layer_title, ""])
            for k, v in fields:
                parent_item.addChild(QTreeWidgetItem([k, v]))
            self.layer_tree.addTopLevelItem(parent_item)
        if self.layer_tree.topLevelItemCount() > 0:
            self.layer_tree.topLevelItem(0).setExpanded(True)
            if self.layer_tree.topLevelItemCount() > 1:
                self.layer_tree.topLevelItem(self.layer_tree.topLevelItemCount() - 1).setExpanded(True)

        # 2. Decoded / ASCII Payload
        dec_lines = [
            f"Packet #{pkt.index} • {pkt.protocol} ({pkt.direction}) • {pkt.length} bytes (Payload {pkt.payload_len} bytes)",
            f"Content Classification: {pkt.content_tag}",
        ]
        if pkt.process_name:
            dec_lines.append(f"Process Attribution   : {pkt.process_name} (PID {pkt.pid})")
        if pkt.domain:
            dec_lines.append(f"Host / SNI / QNAME    : {pkt.domain}")
        if pkt.ja3_hash:
            j_desc = f" ({pkt.ja3_stack})" if pkt.ja3_stack else ""
            dec_lines.append(f"TLS JA3 Fingerprint   : {pkt.ja3_hash}{j_desc}")
        if pkt.anomalies:
            dec_lines.append(f"Wire Forensics Alerts : {'; '.join(s for _, _, s in pkt.anomalies)}")
        dec_lines.append("-" * 60)
        dec_lines.append(pkt.payload_preview or "(No application payload bytes in this packet)")
        self.txt_decoded.setPlainText("\n".join(dec_lines))

        # 3. Hex Dump
        self.txt_hex.setPlainText(format_hex_dump(pkt.raw_bytes))

        # 4. Follow Stream
        self._cached_stream_key = pkt.stream_key
        if pkt.stream_key is not None:
            self._render_follow_stream(pkt.stream_key)
        else:
            self.lbl_stream_info.setText("Stream view is available for TCP / UDP packets.")
            self.txt_stream.clear()

        # 5. Wire Forensics Target & Ladder
        remote_ep = pkt.dst_ip if pkt.direction == "OUT" else (pkt.src_ip if pkt.direction == "IN" else "")
        if remote_ep and classify_ip_scope(remote_ep) != "LOOPBACK":
            self._forensics_target_ip = remote_ep
        else:
            self._forensics_target_ip = ""
        self._forensics_target_pid = int(pkt.pid or 0)
        self._sync_countermeasure_buttons()
        self._render_forensics_view()

    def _is_target_ip_blocked(self, tip: str) -> bool:
        if not tip or self.main_win is None:
            return False
        fw = getattr(self.main_win, "fw_core", None)
        if fw is not None and hasattr(fw, "is_ip_blocked"):
            try:
                return bool(fw.is_ip_blocked(tip))
            except Exception:
                pass
        return False

    def _sync_countermeasure_buttons(self):
        if not HAS_PYQT6:
            return
        tip = getattr(self, "_forensics_target_ip", "")
        tpid = int(getattr(self, "_forensics_target_pid", 0) or 0)
        if hasattr(self, "btn_cm_block_ip"):
            self.btn_cm_block_ip.setEnabled(bool(tip))
            if not tip:
                self.btn_cm_block_ip.setText("🚫 Block IP")
            elif self._is_target_ip_blocked(tip):
                self.btn_cm_block_ip.setText(f"🟢 Unblock {tip}")
                repolish_widget(self.btn_cm_block_ip, "suggested-action")
            else:
                self.btn_cm_block_ip.setText(f"🚫 Block {tip}")
                repolish_widget(self.btn_cm_block_ip, "destructive-action")
        if hasattr(self, "btn_cm_kill_pid"):
            self.btn_cm_kill_pid.setEnabled(bool(tpid > 4 and tpid != os.getpid()))
            self.btn_cm_kill_pid.setText(f"💀 Kill PID {tpid}" if tpid > 4 else "💀 Kill App")

    def _render_forensics_view(self):
        if not HAS_PYQT6 or not hasattr(self, "txt_forensics"):
            return
        if self._session is None:
            return
        rep = self._session.get_forensics_report()
        lines: List[str] = []

        if self._cached_stream_key is not None:
            tl = self._session.get_stream_timeline(self._cached_stream_key)
            if tl is not None:
                ep1_ip, ep1_p, ep2_ip, ep2_p, trans = tl["stream_key"]
                rtt_txt = f" | Handshake RTT: {tl['handshake_rtt_ms']} ms" if tl.get("handshake_rtt_ms") is not None else ""
                lines.append(f"═══ STREAM CONVERSATION LADDER ({trans} {ep1_ip}:{ep1_p} ↔ {ep2_ip}:{ep2_p}) ═══")
                lines.append(
                    f"Verdict: {tl['verdict']}{rtt_txt} | TX={_format_bytes_human(tl['tx_bytes'])} "
                    f"RX={_format_bytes_human(tl['rx_bytes'])} (Ratio {tl['exfil_ratio']}x)"
                )
                if tl.get("ja3_hash"):
                    lines.append(f"Client TLS JA3: {tl['ja3_hash']} ({tl.get('ja3_stack') or 'Custom Stack'})")
                for rel_t, direction, proto, info_s, plen, _fl in tl.get("events", [])[-12:]:
                    arrow = "──[OUT]──▶" if direction == "OUT" else "◀──[IN]───"
                    lines.append(f"  {rel_t:7.3f}s  {arrow}  {proto:<6} {plen:5d}B  {info_s[:64]}")
                lines.append("")

        anoms = rep.get("anomalies", [])
        exfil = rep.get("exfil_streams", [])
        beacons = rep.get("beacon_streams", [])
        lines.append(f"═══ LIVE WIRE FORENSIC ALERTS ({len(anoms)} packet alerts, {len(exfil)} exfil, {len(beacons)} micro-beacons) ═══")
        if not anoms and not exfil and not beacons:
            lines.append("  ✓ No cleartext secret leaks, PE binaries, DNS tunneling, JA3 spoofing, or exfil beacons detected.")
        else:
            for a in anoms[:15]:
                lines.append(
                    f"  🚨 Pkt #{a['pkt_index']} [{a['code']}] {a['summary']} "
                    f"(App={a.get('process_name') or '?'} IP={a.get('remote_ip') or '?'})"
                )
            for s_info in exfil[:5]:
                lines.append(f"  📤 EXFIL SONAR: {s_info['stream_key']} — {s_info['verdict']}")
            for b_info in beacons[:5]:
                lines.append(f"  📡 MICRO-BEACON: {b_info['stream_key']} — {b_info['verdict']}")

        ja3_list = rep.get("ja3_profiles", [])
        if ja3_list:
            lines.append("")
            lines.append("═══ TLS JA3 CLIENT FINGERPRINTS ═══")
            for j_lbl, cnt in ja3_list:
                lines.append(f"  • {j_lbl}: {cnt} ClientHello(s)")

        self.txt_forensics.setPlainText("\n".join(lines))

    def _on_cm_block_ip(self):
        ip = getattr(self, "_forensics_target_ip", "")
        if not ip or self.main_win is None:
            return
        currently_blocked = self._is_target_ip_blocked(ip)
        will_block = not currently_blocked
        verb = "block" if will_block else "unblock"
        if hasattr(self.main_win, "authorize_admin_change"):
            if not self.main_win.authorize_admin_change(f"{verb} remote IP {ip} from Wire Forensics"):
                return
        fw = getattr(self.main_win, "fw_core", None)
        if fw is not None and hasattr(fw, "block_ip") and hasattr(fw, "unblock_ip"):
            ok = fw.block_ip(ip) if will_block else fw.unblock_ip(ip)
            fw_log = getattr(self.main_win, "fw_logger", None)
            if ok and fw_log and hasattr(fw_log, "log_event"):
                fw_log.log_event(
                    "wire_forensics_block_ip" if will_block else "wire_forensics_unblock_ip",
                    "warning" if will_block else "info",
                    f"{'Blocked' if will_block else 'Unblocked'} {ip} via Wire Forensics Countermeasure",
                )
            self._sync_countermeasure_buttons()
            if ok:
                from ui.pages.common import get_loaded_page
                cmap = get_loaded_page(self.main_win, "cybermap")
                if cmap is not None:
                    try:
                        if hasattr(cmap, "_apply_optimistic_ip_block_state"):
                            cmap._apply_optimistic_ip_block_state(ip, will_block)
                        cmap._sync_intel_block_button()
                        cmap.refresh(force_poll=True)
                    except Exception:
                        pass
                QMessageBox.information(
                    self,
                    "IP Blocked" if will_block else "IP Unblocked",
                    f"{'Blocked' if will_block else 'Unblocked'} IP {ip} in Windows Firewall.",
                )
            else:
                QMessageBox.warning(
                    self,
                    f"{verb.capitalize()} Failed",
                    f"Could not {verb} IP {ip}. Verify Administrator privileges.",
                )

    def _on_cm_kill_pid(self):
        pid = int(getattr(self, "_forensics_target_pid", 0) or 0)
        if pid <= 4 or self.main_win is None:
            return
        if hasattr(self.main_win, "authorize_admin_change"):
            if not self.main_win.authorize_admin_change(f"terminate process PID {pid} flagged by Wire Forensics"):
                return
        ok, err = terminate_process_pid(pid)
        if ok:
            self._forensics_target_pid = 0
            if hasattr(self, "btn_cm_kill_pid"):
                self.btn_cm_kill_pid.setEnabled(False)
            fw_log = getattr(self.main_win, "fw_logger", None)
            if fw_log and hasattr(fw_log, "log_event"):
                fw_log.log_event("wire_forensics_kill_pid", "warning", f"Terminated PID {pid} from Wire Forensics")
            QMessageBox.information(self, "Process Terminated", f"Terminated PID {pid}.")
        else:
            QMessageBox.warning(self, "Terminate Failed", err or f"Could not terminate PID {pid}.")

    def _on_stream_hex_toggled(self, checked: bool):
        self._stream_hex_mode = bool(checked)
        if self._cached_stream_key is not None:
            self._render_follow_stream(self._cached_stream_key)

    @staticmethod
    def _decode_stream_chunk_text(payload: bytes) -> str:
        _MAX_DECOMP = 2 * 1024 * 1024
        def _safe_decomp(blob: bytes) -> bytes:
            d = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = d.decompress(blob, _MAX_DECOMP + 1)
            if len(out) > _MAX_DECOMP:
                return out[:_MAX_DECOMP] + b"\n... [truncated at 2 MB]"
            return out
        view = payload
        if b"\r\n\r\n" in payload and b"\x1f\x8b\x08" in payload:
            head, _, body = payload.partition(b"\r\n\r\n")
            if body.startswith(b"\x1f\x8b\x08"):
                try:
                    view = head + b"\r\n\r\n[DECOMPRESSED GZIP]\r\n" + _safe_decomp(body)
                except Exception:
                    view = payload
        elif payload.startswith(b"\x1f\x8b\x08"):
            try:
                view = b"[DECOMPRESSED GZIP]\n" + _safe_decomp(payload)
            except Exception:
                view = payload
        return "".join(chr(b) if (32 <= b <= 126 or b in (9, 10, 13)) else "." for b in view[:6144])

    def _render_follow_stream(self, stream_key: Any):
        if not HAS_PYQT6 or self._session is None or not stream_key:
            return
        chunks = self._session.get_stream_chunks(stream_key)
        ep1_ip, ep1_p, ep2_ip, ep2_p, trans = stream_key
        self.lbl_stream_info.setText(f"{trans} Stream: {ep1_ip}:{ep1_p} ↔ {ep2_ip}:{ep2_p} ({len(chunks)} payload segments)")
        if not chunks:
            self.txt_stream.setPlainText("(No application payload bytes captured in this stream yet.)")
            return

        html_parts: List[str] = []
        total_chars = 0
        for direction, _ts, payload in chunks:
            if total_chars >= 180_000:
                html_parts.append("<div style='color:#94a3b8;'>... (stream preview capped at 180 KB) ...</div>")
                break
            color = "#38bdf8" if direction == "OUT" else "#fbbf24"
            tag = "↗ OUT" if direction == "OUT" else "↙ IN"
            if self._stream_hex_mode:
                body = format_hex_dump(payload, max_bytes=512)
            else:
                body = self._decode_stream_chunk_text(payload)
            total_chars += len(body)
            html_parts.append(
                f"<div style='color:{color}; margin-bottom:4px;'><b>[{tag} {len(payload)}B]</b><br/>"
                f"<pre style='margin:0; white-space:pre-wrap;'>{html.escape(body)}</pre></div>"
            )
        self.txt_stream.setHtml("".join(html_parts))

    def load_pcap_file(self, path: str, target_ip: str = "*") -> bool:
        """Loads an offline .pcap capture file directly into the analyzer table and forensics views."""
        self.stop_capture()
        max_buf = int(self._get_setting("gibson_packet_max_buffer", 5000) or 5000)
        snaplen = int(self._get_setting("gibson_packet_snaplen", 4096) or 4096)
        self._session = PacketCaptureSession(target_ip=target_ip or "*", max_packets=max_buf, snaplen=snaplen)
        count, msg = self._session.load_pcap_file(path)
        self._last_polled_index = 0
        self._selected_pkt_index = None
        self._cached_stream_key = None
        if HAS_PYQT6:
            self.ip_input.setText(self._session.target_ip)
            self.lbl_backend.setText(self._session.backend_label)
            self._rebuild_filtered_table()
            self._refresh_summary_strip()
            self._render_forensics_view()
            self.lbl_summary_top.setText(f"📂 OFFLINE PCAP • {msg}")
        return count > 0

    def _import_pcap(self):
        if not HAS_PYQT6:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Open 167 Forensics Capture (.pcap)", "", "PCAP Files (*.pcap *.cap);;All Files (*)")
        if not path:
            return
        try:
            self.load_pcap_file(path, target_ip="*")
        except Exception as exc:
            QMessageBox.warning(self, "Open Failed", f"Could not load .pcap file:\n{exc}")

    def _export_pcap(self):
        if not HAS_PYQT6:
            return
        if self._session is None:
            QMessageBox.information(self, "Export .pcap", "No packet capture session active yet.")
            return
        pkts = self._session.get_all_packets()
        if not pkts:
            QMessageBox.information(self, "Export .pcap", "No captured packets to export yet.")
            return
        safe_ip = "all" if self._session.target_ip == "*" else re.sub(r'[\\/:*?"<>|]+', "_", self._session.target_ip)
        default_name = f"167_forensics_{safe_ip}_{time.strftime('%Y%m%d_%H%M%S')}.pcap"
        path, _ = QFileDialog.getSaveFileName(self, "Export 167 Forensics Capture (.pcap)", default_name, "PCAP Files (*.pcap)")
        if not path:
            return
        try:
            written = write_pcap_file(path, pkts)
            QMessageBox.information(self, "Export Complete", f"Exported {written} packets to:\n{path}")
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", f"Could not write .pcap file:\n{exc}")
