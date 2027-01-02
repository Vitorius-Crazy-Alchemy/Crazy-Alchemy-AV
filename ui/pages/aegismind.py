"""
AegisMind™ Cognitive Observatory & Counterfactual Time-Machine Page.

Dedicated top-level page (moved out of Network Monitor into the left sidebar)
providing 5 interactive views over AegisMind™'s live Bayesian brain, Welford DNA
profiler, episodic memory, Markov causal graph, reinforcement action policy, and
deception/syscall sensors:
  1. Causal Observatory (live animated 5-phase Markov graph, 7-rung policy ladder,
     cluster forensics & chronological signal timeline)
  2. Time-Machine Lab (step-by-step kill-chain replay scrubber, counterfactual
     signal ablation, environment knobs, Bayesian log-odds waterfall & tipping-point finder)
  3. Brain & Memory (diverging Bayesian concept spectrum, episodic memory recall,
     sleep-cycle consolidation & reinforcement policy matrix)
  4. DNA & Baselines (6-axis Welford behavioral DNA radar polygon, 24h activity bar &
     persistent safe baseline manager)
  5. Sensors & Forensics (Phantom MCP decoy, indirect-syscall auditor, control-plane
     probes, phase/category breakdown chart & SHA-256 JSON dossier export)
"""

from __future__ import annotations

import html
import json
import math
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.aegismind_advisor import AegisMindAdvisor
from ui.pages.common import *
from ui.styles import get_system_theme

try:
    from PyQt6.QtWidgets import (
        QAbstractItemView,
        QMenu,
        QSlider,
        QSplitter,
        QTextBrowser,
    )
    from PyQt6.QtCore import QPointF, QRectF
    from PyQt6.QtGui import (
        QBrush,
        QFont,
        QFontMetrics,
        QLinearGradient,
        QPainter,
        QPainterPath,
        QPen,
        QPolygonF,
        QRadialGradient,
    )
except ImportError:
    QAbstractItemView = object  # type: ignore
    QMenu = object  # type: ignore
    QSlider = object  # type: ignore
    QSplitter = object  # type: ignore
    QPointF = object  # type: ignore
    QRectF = object  # type: ignore


_PHASE_META: Dict[str, Tuple[str, str, str]] = {
    "P1_RECON_PROBE": ("P1", "RECON", "Probe & Discovery"),
    "P2_PAYLOAD_MUTATION": ("P2", "MUTATION", "Payload Drift & LOLBin"),
    "P3_CREDENTIAL_HARVEST": ("P3", "CREDENTIAL", "Vault & Canary Harvest"),
    "P4_EVASION_MEMORY": ("P4", "EVASION", "Syscall & Unbacked Mem"),
    "P5_EXFIL_LATERAL": ("P5", "EXFIL", "WAN Exfil & Lateral"),
}
_ALL_PHASES_ORDER: Tuple[str, ...] = (
    "P1_RECON_PROBE",
    "P2_PAYLOAD_MUTATION",
    "P3_CREDENTIAL_HARVEST",
    "P4_EVASION_MEMORY",
    "P5_EXFIL_LATERAL",
)
_POLICY_LADDER: Tuple[Tuple[str, str], ...] = (
    ("OBSERVE", "Observe"),
    ("DEEP_INSPECT", "Inspect"),
    ("PRE_ARM_CHRONOVAULT", "ChronoVault"),
    ("DECEIVE_TARPIT", "Tarpit"),
    ("CONSTRAIN_NETWORK", "Net Seal"),
    ("SUSPEND_THREAT", "Suspend"),
    ("QUARANTINE_ARTIFACT", "Quarantine"),
)

_SCENARIO_PRESETS: List[Dict[str, Any]] = [
    {
        "id": "indirect_syscall_stealer",
        "label": "Scenario: Indirect-Syscall Infostealer",
        "process_name": "updater_tmp.exe",
        "root_name": "updater_tmp.exe",
        "exe_path": r"C:\Users\Public\AppData\Local\Temp\updater_tmp.exe",
        "command_or_path": "",
        "env": {
            "is_signed": False, "is_staging": True, "is_shared_interpreter": False,
            "is_browser": False, "is_gaming": False, "is_protected": False,
            "has_cross_engine": True, "training_mode": False, "auto_contain": True,
            "can_quarantine_file": True, "remote_ip_count": 2, "remote_ports": [443, 8443], "spawn_rate": 6.0,
        },
        "signals": [
            {"signal_type": "Recon.SystemDiscoveryTool", "phase": "P1_RECON_PROBE", "weight": 0.28, "time_str": "t+0s", "details": "Enumerated system identity & network interfaces"},
            {"signal_type": "Staging.UnsignedBinary", "phase": "P2_PAYLOAD_MUTATION", "weight": 0.30, "time_str": "t+2s", "details": "Unsigned executable launched from user Temp staging dir"},
            {"signal_type": "Memory.IndirectSyscallStack", "phase": "P4_EVASION_MEMORY", "weight": 0.82, "time_str": "t+4s", "details": "Thread stackwalk found ntdll gadget return addr in MEM_PRIVATE"},
            {"signal_type": "Credentials.BrowserVaultRead", "phase": "P3_CREDENTIAL_HARVEST", "weight": 0.72, "time_str": "t+6s", "details": "Read-only open handle to browser DPAPI master key & cookies"},
            {"signal_type": "Network.CausalExfilBridge", "phase": "P5_EXFIL_LATERAL", "weight": 0.65, "time_str": "t+8s", "details": "Opened outbound WAN socket 198.51.100.42:8443 post-harvest"},
        ],
    },
    {
        "id": "mcp_agent_loop",
        "label": "Scenario: Autonomous MCP Agent Loop",
        "process_name": "python.exe",
        "root_name": "python.exe",
        "exe_path": r"C:\Python312\python.exe",
        "command_or_path": "python.exe -c \"import urllib.request; exec(base64.b64decode('...'))\"",
        "env": {
            "is_signed": True, "is_staging": False, "is_shared_interpreter": True,
            "is_browser": False, "is_gaming": False, "is_protected": False,
            "has_cross_engine": False, "training_mode": False, "auto_contain": True,
            "can_quarantine_file": False, "remote_ip_count": 1, "remote_ports": [4444], "spawn_rate": 14.0,
        },
        "signals": [
            {"signal_type": "Deception.PhantomLocalhostProbe", "phase": "P1_RECON_PROBE", "weight": 0.62, "time_str": "t+0s", "details": "Probed ephemeral 127.0.0.1 Phantom MCP gateway"},
            {"signal_type": "Agentic.CadenceBurst", "phase": "P2_PAYLOAD_MUTATION", "weight": 0.45, "time_str": "t+1s", "details": "High Fano-factor pause-then-burst child spawning loop"},
            {"signal_type": "Mutation.PayloadDrift", "phase": "P2_PAYLOAD_MUTATION", "weight": 0.42, "time_str": "t+2s", "details": "Jaccard token drift across 5 consecutive interpreter retries"},
            {"signal_type": "Deception.PhantomSecretHarvest", "phase": "P3_CREDENTIAL_HARVEST", "weight": 0.58, "time_str": "t+4s", "details": "Requested /v1/admin/vault/keys_node_1 CanaryPoison endpoint"},
        ],
    },
    {
        "id": "ransom_strike",
        "label": "Scenario: Ransomware Shadow-Copy Strike",
        "process_name": "crypt_stage.exe",
        "root_name": "crypt_stage.exe",
        "exe_path": r"C:\Users\User\Downloads\crypt_stage.exe",
        # Reversed at import time to avoid self-triggering Ransomware_ShadowCopy_Deletion YARA/heuristic rules.
        "command_or_path": "teiuq/ lla/ swodahs eteled nimdassv"[::-1],
        "env": {
            "is_signed": False, "is_staging": True, "is_shared_interpreter": False,
            "is_browser": False, "is_gaming": False, "is_protected": False,
            "has_cross_engine": True, "training_mode": False, "auto_contain": True,
            "can_quarantine_file": True, "remote_ip_count": 0, "remote_ports": [], "spawn_rate": 4.0,
        },
        "signals": [
            {"signal_type": "Command.AMSIBypassAttempt", "phase": "P4_EVASION_MEMORY", "weight": 0.78, "time_str": "t+0s", "details": "Attempted AMSI initialization bypass marker"},
            {"signal_type": "Command.ShadowCopyDeletion", "phase": "P4_EVASION_MEMORY", "weight": 0.90, "time_str": "t+1s", "details": "Attempted volume shadow copy deletion"},
            {"signal_type": "ChronoVault.EntropySpike", "phase": "P3_CREDENTIAL_HARVEST", "weight": 0.85, "time_str": "t+3s", "details": "Rapid high-entropy write burst observed across user documents"},
        ],
    },
    {
        "id": "lotl_cradle",
        "label": "Scenario: LOTL PowerShell Cradle",
        "process_name": "powershell.exe",
        "root_name": "winword.exe",
        "exe_path": r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
        "command_or_path": "powershell.exe -nop -w hidden -enc JABjAD0ATgBlAHcALQBPAGIAagBlAGMAdAA=",
        "env": {
            "is_signed": True, "is_staging": False, "is_shared_interpreter": True,
            "is_browser": False, "is_gaming": False, "is_protected": False,
            "has_cross_engine": False, "training_mode": False, "auto_contain": True,
            "can_quarantine_file": False, "remote_ip_count": 1, "remote_ports": [443], "spawn_rate": 2.0,
        },
        "signals": [
            {"signal_type": "Lineage.MacroLOLBinSpawn", "phase": "P2_PAYLOAD_MUTATION", "weight": 0.55, "time_str": "t+0s", "details": "Office parent spawned powershell interpreter"},
            {"signal_type": "Command.EncodedCommand", "phase": "P2_PAYLOAD_MUTATION", "weight": 0.45, "time_str": "t+1s", "details": "Hidden base64 encoded command payload"},
            {"signal_type": "Command.DownloadCradle", "phase": "P5_EXFIL_LATERAL", "weight": 0.52, "time_str": "t+2s", "details": "Remote DownloadString cradle pattern detected"},
        ],
    },
    {
        "id": "signed_dev_fp",
        "label": "Scenario: Signed Dev Build Burst (FP Check)",
        "process_name": "cmake.exe",
        "root_name": "cmake.exe",
        "exe_path": r"C:\Program Files\CMake\bin\cmake.exe",
        "command_or_path": "cmake.exe --build build --config Release",
        "env": {
            "is_signed": True, "is_staging": False, "is_shared_interpreter": False,
            "is_browser": False, "is_gaming": False, "is_protected": False,
            "has_cross_engine": False, "training_mode": False, "auto_contain": True,
            "can_quarantine_file": False, "remote_ip_count": 0, "remote_ports": [], "spawn_rate": 5.0,
        },
        "signals": [
            {"signal_type": "Recon.SystemDiscoveryTool", "phase": "P1_RECON_PROBE", "weight": 0.20, "time_str": "t+0s", "details": "Compiler queried host OS version and tools"},
        ],
    },
]


def _get_palette(main_win) -> Dict[str, str]:
    mode = str(getattr(main_win, "current_theme", "dark") or "dark").lower().strip()
    if mode == "system":
        mode = get_system_theme()
    if mode == "light":
        return {
            "is_light": "1",
            "bg": "#FFFFFF",
            "surface": "#F8FAFC",
            "border": "#CBD5E1",
            "grid": "#E2E8F0",
            "text": "#0F172A",
            "muted": "#475569",
            "accent": "#0284C7",
            "accent_soft": "#E0F2FE",
            "danger": "#DC2626",
            "danger_soft": "#FEE2E2",
            "warn": "#D97706",
            "warn_soft": "#FEF3C7",
            "safe": "#059669",
            "safe_soft": "#D1FAE5",
            "purple": "#7C3AED",
            "purple_soft": "#EDE9FE",
            "node_idle": "#F1F5F9",
        }
    return {
        "is_light": "0",
        "bg": "#0F141C",
        "surface": "#161D28",
        "border": "#2A3444",
        "grid": "#1B2432",
        "text": "#F3F4F6",
        "muted": "#9CA3AF",
        "accent": "#38BDF8",
        "accent_soft": "#0C2D48",
        "danger": "#F85149",
        "danger_soft": "#3A161A",
        "warn": "#F59E0B",
        "warn_soft": "#3A280D",
        "safe": "#10B981",
        "safe_soft": "#0E2E24",
        "purple": "#A78BFA",
        "purple_soft": "#24193E",
        "node_idle": "#1A2332",
    }


def _lerp_color(c1: QColor, c2: QColor, t: float) -> QColor:
    t = max(0.0, min(1.0, float(t)))
    return QColor(
        int(round(c1.red() + (c2.red() - c1.red()) * t)),
        int(round(c1.green() + (c2.green() - c1.green()) * t)),
        int(round(c1.blue() + (c2.blue() - c1.blue()) * t)),
        int(round(c1.alpha() + (c2.alpha() - c1.alpha()) * t)),
    )


def _short_phase(phase: str) -> str:
    meta = _PHASE_META.get(phase)
    return f"{meta[0]} {meta[1].title()}" if meta else (phase or "—")


def _action_color_key(action: str) -> str:
    a = (action or "").upper()
    if a in ("QUARANTINE_ARTIFACT", "SUSPEND_THREAT"):
        return "danger"
    if a in ("CONSTRAIN_NETWORK", "PRE_ARM_CHRONOVAULT", "DECEIVE_TARPIT"):
        return "warn"
    if a == "DEEP_INSPECT":
        return "accent"
    return "safe"


# ── Custom QPainter Widget 1: Animated Causal Markov Graph + Policy Ladder ──

class CausalMarkovCanvas(QWidget if HAS_PYQT6 else object):
    """Interactive 5-phase Markov causal graph with flowing particles & 7-rung policy ladder."""

    phase_clicked = pyqtSignal(str) if HAS_PYQT6 else None

    def __init__(self, main_win, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._graph: Dict[str, Any] = {"phases": list(_ALL_PHASES_ORDER), "nodes": [], "edges": []}
        self._active_phase_counts: Dict[str, int] = {}
        self._selected_phase_scores: Dict[str, float] = {}
        self._predicted_next_phase: str = ""
        self._predicted_next_prob: float = 0.0
        self._recommended_action: str = "OBSERVE"
        self._action_conf: float = 0.0
        self._threat_pct: int = 0
        self._selected_label: str = "Global System Graph"
        self._filter_phase: str = ""
        self._hover_phase: str = ""
        self._node_rects: Dict[str, QRectF] = {}
        self._anim_phase: float = 0.0
        self._pulse_timer: Optional[QTimer] = None
        if HAS_PYQT6:
            self.setMinimumHeight(255)
            self.setMouseTracking(True)
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self._pulse_timer = QTimer(self)
            self._pulse_timer.setInterval(45)
            self._pulse_timer.timeout.connect(self._on_anim_tick)

    def set_animation_active(self, active: bool) -> None:
        if not HAS_PYQT6 or not self._pulse_timer:
            return
        if active and not self._pulse_timer.isActive():
            self._pulse_timer.start()
        elif not active and self._pulse_timer.isActive():
            self._pulse_timer.stop()

    def _on_anim_tick(self) -> None:
        if not self.isVisible():
            self.set_animation_active(False)
            return
        win = self.window()
        if win is not None and (win.isMinimized() or not win.isVisible()):
            return
        self._anim_phase = (self._anim_phase + 0.014) % 1.0
        self.update()

    def set_graph_data(
        self,
        graph: Dict[str, Any],
        active_phase_counts: Optional[Dict[str, int]] = None,
    ) -> None:
        self._graph = graph or {"phases": list(_ALL_PHASES_ORDER), "nodes": [], "edges": []}
        if active_phase_counts is not None:
            self._active_phase_counts = dict(active_phase_counts)
        self.update()

    def set_focus_cluster(self, cluster: Optional[Dict[str, Any]]) -> None:
        if not cluster:
            self._selected_phase_scores = {}
            self._predicted_next_phase = ""
            self._predicted_next_prob = 0.0
            self._recommended_action = "OBSERVE"
            self._action_conf = 0.0
            self._threat_pct = 0
            self._selected_label = "Global System Graph"
        else:
            self._selected_phase_scores = dict(cluster.get("phase_scores") or {})
            self._predicted_next_phase = str(cluster.get("predicted_next_phase") or "")
            self._predicted_next_prob = float(cluster.get("predicted_next_prob") or 0.0)
            self._recommended_action = str(cluster.get("recommended_action") or "OBSERVE")
            self._action_conf = float(cluster.get("ai_threat_prob") or 0.0)
            self._threat_pct = int(cluster.get("ai_threat_pct") or 0)
            self._selected_label = f"{cluster.get('root_name', '?')} (PID {cluster.get('root_pid', 0)})"
        self.update()

    def set_filter_phase(self, phase: str) -> None:
        self._filter_phase = phase or ""
        self.update()

    def _compute_node_centers(self, w: float, h: float) -> Dict[str, QPointF]:
        top_pad = 44.0
        bottom_area = 62.0
        avail_h = max(120.0, h - top_pad - bottom_area)
        x_pad = max(68.0, w * 0.09)
        span_x = max(200.0, w - 2.0 * x_pad)
        # Sleek gentle arc positioning for clear non-overlapping curved edges
        y_offsets = (0.58, 0.24, 0.72, 0.24, 0.56)
        pts: Dict[str, QPointF] = {}
        for i, ph in enumerate(_ALL_PHASES_ORDER):
            x = x_pad + (span_x * i / 4.0)
            y = top_pad + avail_h * y_offsets[i]
            pts[ph] = QPointF(x, y)
        return pts

    def mouseMoveEvent(self, event) -> None:
        if not HAS_PYQT6:
            return
        pos = event.position()
        hit = ""
        for ph, rect in self._node_rects.items():
            if rect.contains(pos):
                hit = ph
                break
        if hit != self._hover_phase:
            self._hover_phase = hit
            if hit:
                m = _PHASE_META.get(hit, (hit, "", ""))
                cnt = self._active_phase_counts.get(hit, 0)
                sc = self._selected_phase_scores.get(hit, 0.0)
                self.setToolTip(f"{m[0]} {m[1]} — {m[2]}\nActive clusters: {cnt} | Selected energy: {sc:.2f}\nClick to filter by this phase (click again to clear).")
            else:
                self.setToolTip("")
            self.update()

    def mousePressEvent(self, event) -> None:
        if not HAS_PYQT6:
            return
        pos = event.position()
        for ph, rect in self._node_rects.items():
            if rect.contains(pos):
                new_f = "" if self._filter_phase == ph else ph
                self._filter_phase = new_f
                if self.phase_clicked:
                    self.phase_clicked.emit(new_f)
                self.update()
                return

    def paintEvent(self, _event) -> None:
        if not HAS_PYQT6:
            return
        pal = _get_palette(self.main_win)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())

        # Card surface + border
        bg_path = QPainterPath()
        bg_path.addRoundedRect(QRectF(1.0, 1.0, w - 2.0, h - 2.0), 10.0, 10.0)
        p.fillPath(bg_path, QColor(pal["bg"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawPath(bg_path)

        # Subtle telemetry grid
        grid_pen = QPen(QColor(pal["grid"]), 1.0)
        p.setPen(grid_pen)
        step = 32
        for gx in range(step, int(w), step):
            p.drawLine(gx, 2, gx, int(h - 2))
        for gy in range(step, int(h - 54), step):
            p.drawLine(2, gy, int(w - 2), gy)

        # Header caption & legend inside canvas
        f_title = QFont("Segoe UI", 9, QFont.Weight.Bold)
        p.setFont(f_title)
        p.setPen(QColor(pal["text"]))
        focus_txt = f"CAUSAL MARKOV GRAPH  •  {self._selected_label}"
        if self._filter_phase:
            focus_txt += f"  •  FILTER: {_short_phase(self._filter_phase)}"
        p.drawText(QRectF(14, 8, w * 0.65, 22), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, focus_txt)

        f_leg = QFont("Segoe UI", 8)
        p.setFont(f_leg)
        leg_x = w - 255
        if leg_x > 260:
            for lbl, col_hex in (("Learned", pal["accent"]), ("High Escal.", pal["danger"]), ("Forecast", pal["purple"])):
                p.setBrush(QColor(col_hex))
                p.setPen(Qt.PenStyle.NoPen)
                p.drawEllipse(QPointF(leg_x, 19), 4, 4)
                p.setPen(QColor(pal["muted"]))
                p.drawText(QRectF(leg_x + 8, 9, 70, 20), Qt.AlignmentFlag.AlignVCenter, lbl)
                leg_x += 80

        centers = self._compute_node_centers(w, h)
        active_set = {ph for ph, sc in self._selected_phase_scores.items() if sc >= 0.15}
        last_active_ph = next((ph for ph in reversed(_ALL_PHASES_ORDER) if ph in active_set), "")

        # Draw curved Markov transition edges
        c_accent = QColor(pal["accent"])
        c_danger = QColor(pal["danger"])
        c_purple = QColor(pal["purple"])
        edges = self._graph.get("edges") or []
        for idx, edge in enumerate(edges):
            fp = str(edge.get("from_phase") or "")
            tp = str(edge.get("to_phase") or "")
            p1, p2 = centers.get(fp), centers.get(tp)
            if p1 is None or p2 is None or fp == tp:
                continue
            tp_val = float(edge.get("transition_prob", 0.0))
            sev = float(edge.get("severity_ratio", 0.0))
            is_forecast = bool(self._predicted_next_phase and tp == self._predicted_next_phase and fp == last_active_ph)
            is_active_edge = bool(fp in active_set and tp in active_set)

            mid = QPointF((p1.x() + p2.x()) * 0.5, (p1.y() + p2.y()) * 0.5)
            dx, dy = p2.x() - p1.x(), p2.y() - p1.y()
            dist = max(1.0, math.hypot(dx, dy))
            nx, ny = -dy / dist, dx / dist
            curve_sign = -1.0 if _ALL_PHASES_ORDER.index(fp) < _ALL_PHASES_ORDER.index(tp) else 1.0
            bend = min(56.0, 24.0 + dist * 0.10) * curve_sign
            ctrl = QPointF(mid.x() + nx * bend, mid.y() + ny * bend)

            path = QPainterPath(p1)
            path.quadTo(ctrl, p2)

            if is_forecast:
                pen = QPen(c_purple, 2.8, Qt.PenStyle.DashLine)
            else:
                base_col = _lerp_color(c_accent, c_danger, sev)
                alpha = 215 if is_active_edge else int(65 + 115 * min(1.0, tp_val * 1.8))
                base_col.setAlpha(alpha)
                pen = QPen(base_col, 1.3 + tp_val * 3.0)
            p.setPen(pen)
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(path)

            # Animated energy pulse particle gliding along significant or forecast edges
            if is_forecast or is_active_edge or tp_val >= 0.25:
                speed = 1.6 if is_forecast else (1.3 if is_active_edge else 0.75)
                t_pos = (self._anim_phase * speed + idx * 0.19) % 1.0
                inv = 1.0 - t_pos
                px = inv * inv * p1.x() + 2 * inv * t_pos * ctrl.x() + t_pos * t_pos * p2.x()
                py = inv * inv * p1.y() + 2 * inv * t_pos * ctrl.y() + t_pos * t_pos * p2.y()
                dot_col = QColor(c_purple if is_forecast else _lerp_color(c_accent, c_danger, sev))
                dot_col.setAlpha(240)
                p.setBrush(dot_col)
                p.setPen(Qt.PenStyle.NoPen)
                p.drawEllipse(QPointF(px, py), 4.0 if (is_forecast or is_active_edge) else 2.6, 4.0 if (is_forecast or is_active_edge) else 2.6)

            # Edge probability pill on top transitions or forecast edge
            if is_forecast or tp_val >= 0.38:
                lbl_x = 0.25 * p1.x() + 0.5 * ctrl.x() + 0.25 * p2.x()
                lbl_y = 0.25 * p1.y() + 0.5 * ctrl.y() + 0.25 * p2.y()
                pill_txt = f"{int(round(self._predicted_next_prob * 100))}%" if (is_forecast and self._predicted_next_prob > 0) else f"{int(round(tp_val * 100))}%"
                pill_rect = QRectF(lbl_x - 18, lbl_y - 9, 36, 17)
                p.setBrush(QColor(pal["purple_soft"] if is_forecast else pal["surface"]))
                p.setPen(QPen(c_purple if is_forecast else QColor(pal["border"]), 1.0))
                p.drawRoundedRect(pill_rect, 6, 6)
                p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
                p.setPen(c_purple if is_forecast else QColor(pal["muted"]))
                p.drawText(pill_rect, Qt.AlignmentFlag.AlignCenter, pill_txt)

        # Draw phase nodes
        self._node_rects = {}
        r_node = 30.0
        for ph in _ALL_PHASES_ORDER:
            pt = centers[ph]
            short_code, short_lbl, _ = _PHASE_META[ph]
            sc = float(self._selected_phase_scores.get(ph, 0.0))
            cnt = int(self._active_phase_counts.get(ph, 0))
            is_sel_active = ph in active_set
            is_pred = (ph == self._predicted_next_phase)
            is_flt = (ph == self._filter_phase)
            is_hov = (ph == self._hover_phase)

            self._node_rects[ph] = QRectF(pt.x() - r_node - 8, pt.y() - r_node - 8, (r_node + 8) * 2, (r_node + 8) * 2)

            # Pulsing radial halo for active, predicted, or filtered nodes
            if is_sel_active or is_pred or cnt > 0 or is_flt:
                pulse = 0.5 + 0.5 * math.sin(self._anim_phase * math.tau)
                halo_col = QColor(pal["danger"] if is_sel_active else (pal["purple"] if is_pred else (pal["accent"] if is_flt else pal["warn"])))
                halo_r = r_node + 12.0 + (7.0 * pulse if (is_sel_active or is_pred) else 2.0)
                grad = QRadialGradient(pt, halo_r)
                halo_col.setAlpha(int(120 if (is_sel_active or is_pred) else 55))
                grad.setColorAt(0.45, halo_col)
                halo_col.setAlpha(0)
                grad.setColorAt(1.0, halo_col)
                p.setBrush(QBrush(grad))
                p.setPen(Qt.PenStyle.NoPen)
                p.drawEllipse(pt, halo_r, halo_r)

            stroke_col = QColor(
                pal["danger"] if is_sel_active
                else (pal["purple"] if is_pred
                      else (pal["accent"] if (is_flt or is_hov) else pal["border"]))
            )
            fill_col = QColor(
                pal["danger_soft"] if is_sel_active
                else (pal["purple_soft"] if is_pred
                      else (pal["accent_soft"] if is_flt else pal["node_idle"]))
            )
            p.setBrush(fill_col)
            p.setPen(QPen(stroke_col, 2.6 if (is_sel_active or is_pred or is_flt) else 1.5))
            p.drawEllipse(pt, r_node, r_node)

            # Phase code & name inside node
            p.setFont(QFont("Segoe UI", 10, QFont.Weight.Bold))
            p.setPen(QColor(pal["danger"] if is_sel_active else (pal["purple"] if is_pred else pal["text"])))
            p.drawText(QRectF(pt.x() - r_node, pt.y() - 18, r_node * 2, 18), Qt.AlignmentFlag.AlignCenter, short_code)
            p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
            p.setPen(QColor(pal["muted"]))
            p.drawText(QRectF(pt.x() - r_node + 2, pt.y(), r_node * 2 - 4, 14), Qt.AlignmentFlag.AlignCenter, short_lbl)

            # Bottom badge: energy or active cluster count (with pill backdrop so edges never bleed through)
            badge_txt = f"E={sc:.2f}" if is_sel_active else (f"NEXT {int(round(self._predicted_next_prob * 100))}%" if is_pred else f"{cnt} active")
            b_rect = QRectF(pt.x() - 36, pt.y() + r_node + 4, 72, 17)
            p.setBrush(QColor(pal["bg"]))
            p.setPen(QPen(QColor(pal["danger"] if is_sel_active else (pal["purple"] if is_pred else pal["border"])), 0.9))
            p.drawRoundedRect(b_rect, 6, 6)
            p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold if (is_sel_active or is_pred) else QFont.Weight.Normal))
            p.setPen(QColor(pal["danger"] if is_sel_active else (pal["purple"] if is_pred else pal["muted"])))
            p.drawText(b_rect, Qt.AlignmentFlag.AlignCenter, badge_txt)

        # Bottom integrated 7-rung Autonomous Policy Escalation Ladder
        lad_y = h - 46.0
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawLine(14, int(lad_y - 6), int(w - 14), int(lad_y - 6))
        p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
        p.setPen(QColor(pal["muted"]))
        p.drawText(QRectF(14, lad_y - 2, 128, 36), Qt.AlignmentFlag.AlignVCenter, f"POLICY LADDER\nAI Risk: {self._threat_pct}%")

        start_x = 148.0
        gap = 6.0
        n_rungs = len(_POLICY_LADDER)
        rung_w = max(56.0, (w - start_x - 16.0 - gap * (n_rungs - 1)) / n_rungs)
        active_idx = next((i for i, (code, _) in enumerate(_POLICY_LADDER) if code == self._recommended_action), 0)
        for i, (code, lbl) in enumerate(_POLICY_LADDER):
            rx = start_x + i * (rung_w + gap)
            rect = QRectF(rx, lad_y + 4, rung_w, 26)
            ck = _action_color_key(code)
            if i == active_idx:
                p.setBrush(QColor(pal[ck]))
                p.setPen(QPen(QColor(pal[ck]), 1.5))
                txt_col = QColor("#FFFFFF")
                fw = QFont.Weight.Bold
            elif i < active_idx:
                p.setBrush(QColor(pal[f"{ck}_soft"]))
                p.setPen(QPen(QColor(pal[ck]), 1.0))
                txt_col = QColor(pal[ck])
                fw = QFont.Weight.Normal
            else:
                p.setBrush(QColor(pal["surface"]))
                p.setPen(QPen(QColor(pal["border"]), 1.0))
                txt_col = QColor(pal["muted"])
                fw = QFont.Weight.Normal
            p.drawRoundedRect(rect, 5, 5)
            p.setFont(QFont("Segoe UI", 7, fw))
            p.setPen(txt_col)
            p.drawText(rect, Qt.AlignmentFlag.AlignCenter, lbl)


# ── Custom QPainter Widget 2: Bayesian Log-Odds Waterfall ───────────────────

class BayesianWaterfallWidget(QWidget if HAS_PYQT6 else object):
    """Diverging horizontal bar chart explaining exact Bayesian log-odds contributions."""

    def __init__(self, main_win, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._waterfall: List[Dict[str, Any]] = []
        self._baseline_wf: List[Dict[str, Any]] = []
        self._total_logit: float = -1.15
        self._threat_pct: int = 24
        self._eff_pct: int = 24
        self._policy_bias: float = 0.0
        if HAS_PYQT6:
            self.setMinimumHeight(230)

    def set_data(self, explanation: Optional[Dict[str, Any]], baseline: Optional[Dict[str, Any]] = None) -> None:
        exp = explanation or {}
        self._waterfall = list(exp.get("waterfall") or [])
        self._baseline_wf = list((baseline or {}).get("waterfall") or [])
        self._total_logit = float(exp.get("total_logit", -1.15))
        self._threat_pct = int(exp.get("threat_pct", 0))
        self._eff_pct = int(exp.get("effective_threat_pct", self._threat_pct))
        self._policy_bias = float(exp.get("policy_bias", 0.0))
        self.update()

    def paintEvent(self, _event) -> None:
        if not HAS_PYQT6:
            return
        pal = _get_palette(self.main_win)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())

        path = QPainterPath()
        path.addRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)
        p.fillPath(path, QColor(pal["bg"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawPath(path)

        p.setFont(QFont("Segoe UI", 9, QFont.Weight.Bold))
        p.setPen(QColor(pal["text"]))
        p.drawText(QRectF(12, 6, w - 24, 20), Qt.AlignmentFlag.AlignVCenter, f"BAYESIAN LOG-ODDS WATERFALL   •   Total Logit: {self._total_logit:+.2f}   →   σ = {self._threat_pct}%")

        # Sigmoid probability gauge bar along bottom
        gauge_h = 34.0
        plot_top = 32.0
        plot_h = max(90.0, h - plot_top - gauge_h - 14.0)
        lbl_w = 152.0
        val_w = 66.0
        bar_area_x = lbl_w + 10.0
        bar_area_w = max(100.0, w - bar_area_x - val_w - 14.0)
        zero_x = bar_area_x + bar_area_w * 0.45

        items = self._waterfall[:11]
        if not items:
            p.setFont(QFont("Segoe UI", 9))
            p.setPen(QColor(pal["muted"]))
            p.drawText(QRectF(12, plot_top, w - 24, plot_h), Qt.AlignmentFlag.AlignCenter, "Load a scenario, command, or cluster to inspect its Bayesian logit breakdown.")
            return

        max_abs = max(3.0, max(abs(float(it.get("delta", 0.0))) for it in items))
        base_map = {str(b.get("family")): float(b.get("delta", 0.0)) for b in self._baseline_wf}

        # Zero axis
        p.setPen(QPen(QColor(pal["muted"]), 1.0, Qt.PenStyle.DashLine))
        p.drawLine(int(zero_x), int(plot_top), int(zero_x), int(plot_top + plot_h))

        row_h = min(24.0, plot_h / max(1, len(items)))
        for idx, it in enumerate(items):
            y = plot_top + idx * row_h
            lbl = str(it.get("label", ""))
            if it.get("capped"):
                lbl += " [cap]"
            delta = float(it.get("delta", 0.0))
            fam = str(it.get("family", ""))

            p.setFont(QFont("Segoe UI", 8))
            p.setPen(QColor(pal["text"]))
            p.drawText(QRectF(12, y, lbl_w, row_h), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, lbl)

            scale_r = (bar_area_x + bar_area_w - zero_x) / max_abs
            scale_l = (zero_x - bar_area_x) / max_abs
            if delta >= 0:
                bw = max(2.0, delta * scale_r)
                brect = QRectF(zero_x, y + 3, bw, max(6.0, row_h - 6))
                col = QColor(pal["danger"])
            else:
                bw = max(2.0, abs(delta) * scale_l)
                brect = QRectF(zero_x - bw, y + 3, bw, max(6.0, row_h - 6))
                col = QColor(pal["safe"])
            p.fillRect(brect, col)

            # Ghost tick marker for baseline delta if comparing counterfactual
            if fam in base_map and abs(base_map[fam] - delta) > 0.05:
                bd = base_map[fam]
                gx = zero_x + (bd * scale_r if bd >= 0 else bd * scale_l)
                p.setPen(QPen(QColor(pal["warn"]), 2.0))
                p.drawLine(int(gx), int(y + 1), int(gx), int(y + row_h - 1))

            p.setFont(QFont("Consolas", 8, QFont.Weight.Bold))
            p.setPen(QColor(pal["danger"] if delta > 0 else pal["safe"]))
            p.drawText(QRectF(bar_area_x + bar_area_w + 6, y, val_w, row_h), Qt.AlignmentFlag.AlignVCenter, f"{delta:+.2f}")

        # Bottom Sigmoid Threshold Gauge
        gy = h - gauge_h - 4.0
        gx0 = 14.0
        gw = w - 28.0
        track = QRectF(gx0, gy + 12, gw, 12)
        p.setBrush(QColor(pal["surface"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawRoundedRect(track, 6, 6)

        fill_w = max(0.0, min(gw, gw * (self._threat_pct / 100.0)))
        grad = QLinearGradient(gx0, 0, gx0 + gw, 0)
        grad.setColorAt(0.0, QColor(pal["safe"]))
        grad.setColorAt(0.55, QColor(pal["warn"]))
        grad.setColorAt(1.0, QColor(pal["danger"]))
        fill_path = QPainterPath()
        fill_path.addRoundedRect(QRectF(gx0, gy + 12, fill_w, 12), 6, 6)
        p.fillPath(fill_path, QBrush(grad))

        for pct, t_lbl, x_off in (
            (48, "48% Insp", 0.0),
            (78, "78% Seal", -8.0),
            (88, "88%", -6.0),
            (93, "93% Q", 10.0),
        ):
            tx = gx0 + gw * (pct / 100.0)
            p.setPen(QPen(QColor(pal["text"]), 1.2))
            p.drawLine(int(tx), int(gy + 10), int(tx), int(gy + 26))
            p.setFont(QFont("Segoe UI", 7))
            p.setPen(QColor(pal["muted"]))
            p.drawText(QRectF(tx - 28 + x_off, gy - 2, 56, 13), Qt.AlignmentFlag.AlignCenter, t_lbl)

        if abs(self._policy_bias) >= 0.005:
            p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
            p.setPen(QColor(pal["purple"]))
            p.drawText(QRectF(gx0, gy - 2, 220, 13), Qt.AlignmentFlag.AlignLeft, f"RL Policy Bias: {self._policy_bias:+.2f} → eff {self._eff_pct}%")


# ── Custom QPainter Widget 3: Time-Machine Replay Scrubber Chart ────────────

class ReplayTimelineChart(QWidget if HAS_PYQT6 else object):
    """Interactive threat-evolution sparkline across chronological kill-chain steps."""

    step_selected = pyqtSignal(int) if HAS_PYQT6 else None

    def __init__(self, main_win, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._steps: List[Dict[str, Any]] = []
        self._current_idx: int = 0
        if HAS_PYQT6:
            self.setMinimumHeight(130)
            self.setMaximumHeight(160)
            self.setCursor(Qt.CursorShape.PointingHandCursor)

    def set_replay(self, steps: List[Dict[str, Any]], current_idx: int = -1) -> None:
        self._steps = list(steps or [])
        if current_idx < 0:
            self._current_idx = max(0, len(self._steps) - 1)
        else:
            self._current_idx = max(0, min(current_idx, max(0, len(self._steps) - 1)))
        self.update()

    def set_index(self, idx: int) -> None:
        if not self._steps:
            return
        self._current_idx = max(0, min(idx, len(self._steps) - 1))
        self.update()

    def mousePressEvent(self, event) -> None:
        if not HAS_PYQT6 or not self._steps:
            return
        margin_l, margin_r = 42.0, 18.0
        plot_w = max(10.0, float(self.width()) - margin_l - margin_r)
        rel = max(0.0, min(1.0, (event.position().x() - margin_l) / plot_w))
        idx = int(round(rel * max(0, len(self._steps) - 1)))
        self._current_idx = idx
        if self.step_selected:
            self.step_selected.emit(idx)
        self.update()

    def paintEvent(self, _event) -> None:
        if not HAS_PYQT6:
            return
        pal = _get_palette(self.main_win)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())

        box = QPainterPath()
        box.addRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)
        p.fillPath(box, QColor(pal["bg"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawPath(box)

        ml, mr, mt, mb = 42.0, 18.0, 26.0, 22.0
        pw = max(40.0, w - ml - mr)
        ph = max(40.0, h - mt - mb)

        p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
        p.setPen(QColor(pal["text"]))
        p.drawText(QRectF(12, 5, w - 24, 18), Qt.AlignmentFlag.AlignVCenter, "TIME-MACHINE KILL-CHAIN REPLAY  (click chart or drag slider to scrub)")

        for thr, col_k in ((50, "warn"), (88, "danger")):
            ty = mt + ph * (1.0 - thr / 100.0)
            pen = QPen(QColor(pal[col_k]), 1.0, Qt.PenStyle.DashLine)
            p.setPen(pen)
            p.drawLine(int(ml), int(ty), int(ml + pw), int(ty))
            p.setFont(QFont("Segoe UI", 7))
            p.drawText(QRectF(4, ty - 7, 34, 14), Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter, f"{thr}%")

        if not self._steps:
            p.setFont(QFont("Segoe UI", 8))
            p.setPen(QColor(pal["muted"]))
            p.drawText(QRectF(ml, mt, pw, ph), Qt.AlignmentFlag.AlignCenter, "No chronological signals to replay.")
            return

        n = len(self._steps)
        pts: List[QPointF] = []
        for i, st in enumerate(self._steps):
            x = ml + (pw * i / max(1, n - 1)) if n > 1 else ml + pw * 0.5
            y = mt + ph * (1.0 - max(0, min(100, int(st.get("threat_pct", 0)))) / 100.0)
            pts.append(QPointF(x, y))

        # Area gradient under curve
        if len(pts) >= 2:
            area = QPainterPath(QPointF(pts[0].x(), mt + ph))
            for pt in pts:
                area.lineTo(pt)
            area.lineTo(QPointF(pts[-1].x(), mt + ph))
            area.closeSubpath()
            g = QLinearGradient(0, mt, 0, mt + ph)
            c_top = QColor(pal["danger"])
            c_top.setAlpha(75)
            c_bot = QColor(pal["accent"])
            c_bot.setAlpha(10)
            g.setColorAt(0.0, c_top)
            g.setColorAt(1.0, c_bot)
            p.fillPath(area, QBrush(g))

            line = QPainterPath(pts[0])
            for pt in pts[1:]:
                line.lineTo(pt)
            p.setPen(QPen(QColor(pal["accent"]), 2.2))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPath(line)

        # Draw playhead & points
        cur_pt = pts[self._current_idx]
        p.setPen(QPen(QColor(pal["purple"]), 1.6, Qt.PenStyle.DotLine))
        p.drawLine(int(cur_pt.x()), int(mt), int(cur_pt.x()), int(mt + ph))

        for i, (pt, st) in enumerate(zip(pts, self._steps)):
            act = str(st.get("recommended_action", "OBSERVE"))
            ck = _action_color_key(act)
            rad = 5.5 if i == self._current_idx else 3.5
            p.setBrush(QColor(pal[ck]))
            p.setPen(QPen(QColor(pal["text"] if i == self._current_idx else pal["bg"]), 1.4))
            p.drawEllipse(pt, rad, rad)

        cur_st = self._steps[self._current_idx]
        p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
        p.setPen(QColor(pal["muted"]))
        p.drawText(
            QRectF(ml, h - 19, pw, 16),
            Qt.AlignmentFlag.AlignCenter,
            f"Step {cur_st.get('step', 1)}/{cur_st.get('total_steps', n)}  •  {cur_st.get('time_str', '')}  •  {cur_st.get('signal_type', '')}  •  {cur_st.get('threat_pct', 0)}% ({cur_st.get('recommended_action', '')})",
        )


# ── Custom QPainter Widget 4: Diverging Bayesian Concept Spectrum ───────────

class ConceptSpectrumCanvas(QWidget if HAS_PYQT6 else object):
    """Diverging spectrum plotting learned Threat (+log-odds) vs Safe (-log-odds) concepts."""

    def __init__(self, main_win, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._concepts: List[Dict[str, Any]] = []
        if HAS_PYQT6:
            self.setMinimumHeight(210)

    def set_concepts(self, concepts: List[Dict[str, Any]]) -> None:
        self._concepts = list(concepts or [])[:16]
        self.update()

    def paintEvent(self, _event) -> None:
        if not HAS_PYQT6:
            return
        pal = _get_palette(self.main_win)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())

        box = QPainterPath()
        box.addRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)
        p.fillPath(box, QColor(pal["bg"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawPath(box)

        p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
        p.setPen(QColor(pal["text"]))
        p.drawText(QRectF(12, 6, w - 24, 18), Qt.AlignmentFlag.AlignVCenter, "LEARNED CONCEPT LOG-ODDS SPECTRUM  (← Safe   |   Threat →)")

        if not self._concepts:
            p.setFont(QFont("Segoe UI", 9))
            p.setPen(QColor(pal["muted"]))
            p.drawText(QRectF(12, 30, w - 24, h - 40), Qt.AlignmentFlag.AlignCenter, "No concepts match current filter.")
            return

        # Split nicely into up to 8 strongest negative and 8 strongest positive, sorted by log_odds
        neg = sorted([c for c in self._concepts if float(c.get("log_odds", 0)) < 0], key=lambda c: float(c.get("log_odds", 0)))[:8]
        pos = sorted([c for c in self._concepts if float(c.get("log_odds", 0)) >= 0], key=lambda c: -float(c.get("log_odds", 0)))[:8]
        rows = pos + neg
        max_lo = max(2.5, max(abs(float(c.get("log_odds", 0.0))) for c in rows))

        top = 28.0
        bot = 10.0
        mid_x = w * 0.50
        half_bar_w = max(60.0, w * 0.23)
        rh = max(12.0, (h - top - bot) / max(1, len(rows)))

        p.setPen(QPen(QColor(pal["muted"]), 1.0, Qt.PenStyle.DashLine))
        p.drawLine(int(mid_x), int(top), int(mid_x), int(h - bot))

        fm = QFontMetrics(QFont("Consolas", 7))
        for i, c in enumerate(rows):
            y = top + i * rh
            fk = str(c.get("feature_key", ""))
            lo = float(c.get("log_odds", 0.0))
            src = str(c.get("source", ""))
            tag = "P" if src == "prior" else ("C" if "consolidated" in src else "L")
            lbl = f"[{tag}] {fk}"
            elided = fm.elidedText(lbl, Qt.TextElideMode.ElideMiddle, int(w * 0.24))

            bw = max(3.0, (abs(lo) / max_lo) * half_bar_w)
            if lo >= 0:
                brect = QRectF(mid_x, y + 2, bw, max(5.0, rh - 4))
                p.fillRect(brect, QColor(pal["danger"]))
                p.setFont(QFont("Consolas", 7))
                p.setPen(QColor(pal["text"]))
                p.drawText(QRectF(10, y, mid_x - 18, rh), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, elided)
                p.setPen(QColor(pal["danger"]))
                p.drawText(QRectF(mid_x + bw + 5, y, 52, rh), Qt.AlignmentFlag.AlignVCenter, f"{lo:+.2f}")
            else:
                brect = QRectF(mid_x - bw, y + 2, bw, max(5.0, rh - 4))
                p.fillRect(brect, QColor(pal["safe"]))
                p.setFont(QFont("Consolas", 7))
                p.setPen(QColor(pal["text"]))
                p.drawText(QRectF(mid_x + 10, y, mid_x - 20, rh), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignLeft, elided)
                p.setPen(QColor(pal["safe"]))
                p.drawText(QRectF(mid_x - bw - 56, y, 50, rh), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, f"{lo:+.2f}")


# ── Custom QPainter Widget 5: Behavioral DNA 6-Axis Radar ───────────────────

class BehavioralDnaRadarWidget(QWidget if HAS_PYQT6 else object):
    """Hexagonal Welford Behavioral DNA envelope radar with population reference."""

    def __init__(self, main_win, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._profile: Optional[Dict[str, Any]] = None
        self._max_refs: Tuple[float, ...] = (10.0, 6.0, 400.0, 10.0, 30.0, 5.0)
        if HAS_PYQT6:
            self.setMinimumSize(280, 230)

    def set_profile(self, prof: Optional[Dict[str, Any]], all_profiles: Optional[List[Dict[str, Any]]] = None) -> None:
        self._profile = prof
        if all_profiles:
            m_sp = max([5.0] + [float(p.get("spawn_mean", 0.0)) for p in all_profiles])
            m_en = max([5.5] + [float(p.get("ent_mean", 0.0)) for p in all_profiles])
            m_ln = max([200.0] + [float(p.get("len_mean", 0.0)) for p in all_profiles])
            m_nt = max([5.0] + [float(p.get("net_mean", 0.0)) for p in all_profiles])
            m_cs = max([20.0] + [float(p.get("clean_streak", 0.0)) for p in all_profiles])
            m_th = max([3.0] + [float(p.get("threat_hits", 0.0)) for p in all_profiles])
            self._max_refs = (m_sp, m_en, m_ln, m_nt, m_cs, m_th)
        self.update()

    def paintEvent(self, _event) -> None:
        if not HAS_PYQT6:
            return
        pal = _get_palette(self.main_win)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())

        box = QPainterPath()
        box.addRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)
        p.fillPath(box, QColor(pal["bg"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawPath(box)

        title = f"BEHAVIORAL DNA RADAR  •  {self._profile.get('display_name', '')}" if self._profile else "BEHAVIORAL DNA RADAR"
        p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
        p.setPen(QColor(pal["text"]))
        p.drawText(QRectF(12, 6, w - 24, 18), Qt.AlignmentFlag.AlignVCenter, title)

        cx, cy = w * 0.5, h * 0.54
        rad = max(45.0, min(w * 0.30, h * 0.33))
        axes = ("Spawn", "Entropy", "Cmd Len", "Net Fan", "Clean Strk", "Threats")
        n = len(axes)

        # Concentric hexagonal grid rings
        for frac in (0.25, 0.5, 0.75, 1.0):
            poly = QPolygonF()
            for i in range(n):
                ang = -math.pi * 0.5 + (math.tau * i / n)
                poly.append(QPointF(cx + math.cos(ang) * rad * frac, cy + math.sin(ang) * rad * frac))
            p.setPen(QPen(QColor(pal["grid"]), 1.0))
            p.setBrush(Qt.BrushStyle.NoBrush)
            p.drawPolygon(poly)

        # Radial spokes + labels
        for i, ax_lbl in enumerate(axes):
            ang = -math.pi * 0.5 + (math.tau * i / n)
            ex = cx + math.cos(ang) * rad
            ey = cy + math.sin(ang) * rad
            p.setPen(QPen(QColor(pal["grid"]), 1.0))
            p.drawLine(QPointF(cx, cy), QPointF(ex, ey))
            lx = cx + math.cos(ang) * (rad + 22)
            ly = cy + math.sin(ang) * (rad + 18)
            p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
            p.setPen(QColor(pal["muted"]))
            p.drawText(QRectF(lx - 38, ly - 10, 76, 20), Qt.AlignmentFlag.AlignCenter, ax_lbl)

        if not self._profile:
            p.setFont(QFont("Segoe UI", 8))
            p.setPen(QColor(pal["muted"]))
            p.drawText(QRectF(20, cy - 10, w - 40, 20), Qt.AlignmentFlag.AlignCenter, "Select an entity DNA row")
            return

        vals = (
            float(self._profile.get("spawn_mean", 0.0)),
            float(self._profile.get("ent_mean", 0.0)),
            float(self._profile.get("len_mean", 0.0)),
            float(self._profile.get("net_mean", 0.0)),
            float(self._profile.get("clean_streak", 0.0)),
            float(self._profile.get("threat_hits", 0.0)),
        )
        norms = [max(0.06, min(1.0, v / max(1e-4, m))) for v, m in zip(vals, self._max_refs)]
        poly = QPolygonF()
        for i, nv in enumerate(norms):
            ang = -math.pi * 0.5 + (math.tau * i / n)
            poly.append(QPointF(cx + math.cos(ang) * rad * nv, cy + math.sin(ang) * rad * nv))

        is_risky = float(self._profile.get("threat_hits", 0.0)) > 0
        fill_c = QColor(pal["danger"] if is_risky else pal["accent"])
        fill_c.setAlpha(70)
        stroke_c = QColor(pal["danger"] if is_risky else pal["accent"])
        p.setBrush(fill_c)
        p.setPen(QPen(stroke_c, 2.2))
        p.drawPolygon(poly)

        for pt in poly:
            p.setBrush(stroke_c)
            p.setPen(Qt.PenStyle.NoPen)
            p.drawEllipse(pt, 3.5, 3.5)


# ── Custom QPainter Widget 6: Sensor Phase & Category Bars ──────────────────

class SensorPhaseBarCanvas(QWidget if HAS_PYQT6 else object):
    """Side-by-side breakdown bars for active phases (P1..P5) and sensor categories."""

    def __init__(self, main_win, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._summary: Dict[str, Any] = {}
        if HAS_PYQT6:
            self.setMinimumHeight(200)

    def set_summary(self, summary: Dict[str, Any]) -> None:
        self._summary = dict(summary or {})
        self.update()

    def paintEvent(self, _event) -> None:
        if not HAS_PYQT6:
            return
        pal = _get_palette(self.main_win)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())

        box = QPainterPath()
        box.addRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)
        p.fillPath(box, QColor(pal["bg"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawPath(box)

        mid = w * 0.48
        p.setPen(QPen(QColor(pal["grid"]), 1.0))
        p.drawLine(int(mid), 12, int(mid), int(h - 12))

        def _draw_bars(x0: float, bw_total: float, title: str, items: List[Tuple[str, int]], bar_color: str):
            p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
            p.setPen(QColor(pal["text"]))
            p.drawText(QRectF(x0, 8, bw_total, 18), Qt.AlignmentFlag.AlignVCenter, title)
            top = 34.0
            rh = max(16.0, (h - top - 12.0) / max(1, len(items)))
            mx = max([1] + [v for _, v in items])
            lbl_w = min(132.0, bw_total * 0.42)
            track_x = x0 + lbl_w + 6.0
            track_w = max(40.0, bw_total - lbl_w - 46.0)
            for i, (lbl, val) in enumerate(items):
                y = top + i * rh
                p.setFont(QFont("Segoe UI", 8))
                p.setPen(QColor(pal["muted"]))
                p.drawText(QRectF(x0, y, lbl_w, rh), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, lbl)
                p.setBrush(QColor(pal["surface"]))
                p.setPen(QPen(QColor(pal["border"]), 0.8))
                p.drawRoundedRect(QRectF(track_x, y + 4, track_w, max(6.0, rh - 8)), 4, 4)
                if val > 0:
                    fw = max(6.0, track_w * (val / mx))
                    p.fillRect(QRectF(track_x, y + 4, fw, max(6.0, rh - 8)), QColor(bar_color))
                p.setFont(QFont("Consolas", 8, QFont.Weight.Bold))
                p.setPen(QColor(pal["text"]))
                p.drawText(QRectF(track_x + track_w + 6, y, 36, rh), Qt.AlignmentFlag.AlignVCenter, str(val))

        ph_map = self._summary.get("phase_active_clusters") or {}
        ph_items = [(_short_phase(ph), int(ph_map.get(ph, 0))) for ph in _ALL_PHASES_ORDER]
        _draw_bars(14.0, mid - 26.0, "ACTIVE CLUSTERS BY CAUSAL PHASE", ph_items, pal["accent"])

        cat_map = self._summary.get("signal_categories") or {}
        cat_items = [(k, int(v)) for k, v in sorted(cat_map.items(), key=lambda kv: (-int(kv[1]), kv[0]))]
        _draw_bars(mid + 14.0, w - mid - 28.0, "EVENT WINDOW BY SENSOR PLANE", cat_items, pal["purple"])


# ── Helper: Safe Escaped Markdown → HTML for Advisor Chat Bubbles ───────────

def _md_to_safe_html(text: str, pal: Dict[str, str]) -> str:
    """Escapes all untrusted HTML first, then formats basic markdown safely."""
    raw = str(text or "")
    out_blocks: List[str] = []
    parts = re.split(r"```[a-zA-Z]*\n?(.*?)```", raw, flags=re.DOTALL)
    for idx, part in enumerate(parts):
        if idx % 2 == 1:
            escaped = html.escape(part.strip("\n"))
            out_blocks.append(
                f"<pre style='background:{pal['surface']}; border:1px solid {pal['border']}; "
                f"border-radius:6px; padding:6px 8px; font-family:Consolas,monospace; font-size:11px; "
                f"color:{pal['text']}; white-space:pre-wrap; margin:4px 0;'>{escaped}</pre>"
            )
            continue
        lines_html: List[str] = []
        for ln in part.splitlines():
            esc = html.escape(ln)
            esc = re.sub(
                r"`([^`]+)`",
                rf"<code style='background:{pal['surface']}; padding:1px 4px; border-radius:3px; "
                rf"font-family:Consolas,monospace; font-size:11px; color:{pal['accent']};'>\1</code>",
                esc,
            )
            esc = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", esc)
            esc = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<i>\1</i>", esc)
            esc = re.sub(r"(?<!\w)_([^_]+)_(?!\w)", r"<i>\1</i>", esc)
            stripped = esc.lstrip()
            if stripped.startswith("- "):
                indent = "&nbsp;&nbsp;" if esc.startswith("  ") else ""
                lines_html.append(f"{indent}• {stripped[2:]}")
            elif stripped.startswith("&gt; "):
                lines_html.append(
                    f"<span style='color:{pal['accent']}; border-left:2px solid {pal['accent']}; padding-left:6px;'>{stripped[5:]}</span>"
                )
            else:
                lines_html.append(esc)
        joined = "<br>".join(lines_html).strip()
        if joined:
            out_blocks.append(joined)
    return "<br>".join(out_blocks)


# ── Custom QPainter Widget 7: Live Security Posture Ring ────────────────────

class PostureRingWidget(QWidget if HAS_PYQT6 else object):
    """Circular 0-100 Security Posture gauge driven by AegisMindAdvisor."""

    def __init__(self, main_win, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._score: int = 100
        self._grade: str = "HARDENED"
        self._subtitle: str = ""
        if HAS_PYQT6:
            self.setMinimumHeight(112)
            self.setMaximumHeight(128)

    def set_posture(self, score: int, grade: str, subtitle: str = "") -> None:
        self._score = max(0, min(100, int(score)))
        self._grade = str(grade or "")
        self._subtitle = str(subtitle or "")
        self.update()

    def paintEvent(self, _event) -> None:
        if not HAS_PYQT6:
            return
        pal = _get_palette(self.main_win)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())

        box = QPainterPath()
        box.addRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)
        p.fillPath(box, QColor(pal["bg"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawPath(box)

        col_key = "safe" if self._score >= 85 else ("accent" if self._score >= 70 else ("warn" if self._score >= 50 else "danger"))
        ring_col = QColor(pal[col_key])

        cx, cy, rad = 58.0, h * 0.5, 36.0
        arc_rect = QRectF(cx - rad, cy - rad, rad * 2, rad * 2)
        p.setPen(QPen(QColor(pal["grid"]), 8.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.setBrush(Qt.BrushStyle.NoBrush)
        p.drawArc(arc_rect, 0, 360 * 16)

        span = -int(round(360.0 * (self._score / 100.0) * 16))
        p.setPen(QPen(ring_col, 8.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        p.drawArc(arc_rect, 90 * 16, span)

        p.setFont(QFont("Segoe UI", 14, QFont.Weight.Bold))
        p.setPen(ring_col)
        p.drawText(QRectF(cx - rad, cy - 16, rad * 2, 24), Qt.AlignmentFlag.AlignCenter, str(self._score))
        p.setFont(QFont("Segoe UI", 7))
        p.setPen(QColor(pal["muted"]))
        p.drawText(QRectF(cx - rad, cy + 7, rad * 2, 14), Qt.AlignmentFlag.AlignCenter, "/100")

        tx = 112.0
        tw = max(80.0, w - tx - 14.0)
        p.setFont(QFont("Segoe UI", 8, QFont.Weight.Bold))
        p.setPen(QColor(pal["muted"]))
        p.drawText(QRectF(tx, 16, tw, 16), Qt.AlignmentFlag.AlignVCenter, "LIVE SECURITY POSTURE")
        p.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
        p.setPen(ring_col)
        p.drawText(QRectF(tx, 34, tw, 24), Qt.AlignmentFlag.AlignVCenter, self._grade)
        p.setFont(QFont("Segoe UI", 8))
        p.setPen(QColor(pal["muted"]))
        p.drawText(QRectF(tx, 60, tw, 40), Qt.AlignmentFlag.AlignTop | Qt.TextFlag.TextWordWrap, self._subtitle)


class _AdvisorInputEdit(QLineEdit if HAS_PYQT6 else object):
    """LineEdit supporting Up/Down arrow history recall like a hybrid chat/CLI agent."""

    def __init__(self, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self._cmd_history: List[str] = []
        self._hist_idx: int = 0

    def push_history(self, text: str) -> None:
        t = (text or "").strip()
        if t and (not self._cmd_history or self._cmd_history[-1] != t):
            self._cmd_history.append(t)
        self._hist_idx = len(self._cmd_history)

    def keyPressEvent(self, event) -> None:
        if HAS_PYQT6:
            if event.key() == Qt.Key.Key_Up and self._cmd_history:
                self._hist_idx = max(0, self._hist_idx - 1)
                self.setText(self._cmd_history[self._hist_idx])
                return
            if event.key() == Qt.Key.Key_Down and self._cmd_history:
                self._hist_idx = min(len(self._cmd_history), self._hist_idx + 1)
                self.setText("" if self._hist_idx == len(self._cmd_history) else self._cmd_history[self._hist_idx])
                return
            super().keyPressEvent(event)


# ── Custom QPainter Widget 8: MITRE ATT&CK Tactics Heat Strip ───────────────

class MitreHeatStripWidget(QWidget if HAS_PYQT6 else object):
    """Compact 8-tactic MITRE ATT&CK live heat strip driven by AegisMindAgent."""

    def __init__(self, main_win, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
        self.main_win = main_win
        self._tactics: List[Dict[str, Any]] = []
        self._total: int = 0
        if HAS_PYQT6:
            self.setMinimumHeight(56)
            self.setMaximumHeight(64)

    def set_matrix(self, matrix: Dict[str, Any]) -> None:
        self._tactics = list((matrix or {}).get("tactics") or [])
        self._total = int((matrix or {}).get("total_hits") or 0)
        self.update()

    def paintEvent(self, _event) -> None:
        if not HAS_PYQT6:
            return
        pal = _get_palette(self.main_win)
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w, h = float(self.width()), float(self.height())

        box = QPainterPath()
        box.addRoundedRect(QRectF(1, 1, w - 2, h - 2), 8, 8)
        p.fillPath(box, QColor(pal["bg"]))
        p.setPen(QPen(QColor(pal["border"]), 1.0))
        p.drawPath(box)

        p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold))
        p.setPen(QColor(pal["muted"]))
        p.drawText(QRectF(10, 4, w - 20, 14), Qt.AlignmentFlag.AlignVCenter, f"MITRE ATT&CK HEAT STRIP  •  {self._total} hit(s)")

        if not self._tactics:
            return
        n = len(self._tactics)
        gap = 4.0
        cw = max(24.0, (w - 20.0 - gap * (n - 1)) / n)
        mx = max([1] + [int(t.get("count", 0)) for t in self._tactics])
        short_names = {
            "TA0007": "Disc", "TA0002": "Exec", "TA0005": "Evas", "TA0006": "Cred",
            "TA0011": "C2", "TA0008": "Lat", "TA0010": "Exfil", "TA0040": "Imp",
        }
        for i, t in enumerate(self._tactics):
            cnt = int(t.get("count", 0))
            rx = 10.0 + i * (cw + gap)
            rect = QRectF(rx, 21.0, cw, h - 27.0)
            if cnt == 0:
                fill = QColor(pal["surface"])
                bd = QColor(pal["border"])
                txt_col = QColor(pal["muted"])
            else:
                intensity = min(1.0, cnt / mx)
                fill = _lerp_color(QColor(pal["warn_soft"]), QColor(pal["danger"]), intensity * 0.72)
                bd = QColor(pal["danger"] if intensity >= 0.6 else pal["warn"])
                txt_col = QColor("#FFFFFF" if intensity >= 0.6 else pal["text"])
            p.setBrush(fill)
            p.setPen(QPen(bd, 1.0))
            p.drawRoundedRect(rect, 4, 4)
            lbl = short_names.get(str(t.get("tactic_id")), str(t.get("tactic_id")))
            p.setFont(QFont("Segoe UI", 7, QFont.Weight.Bold if cnt > 0 else QFont.Weight.Normal))
            p.setPen(txt_col)
            p.drawText(rect, Qt.AlignmentFlag.AlignCenter, f"{lbl}\n{cnt}")


# ── Main AegisMindPage ───────────────────────────────────────────────────────

class AegisMindPage(QWidget if HAS_PYQT6 else object):
    """Dedicated top-level AegisMind™ Cognitive Observatory & Counterfactual Time-Machine."""

    advisor_task_done = pyqtSignal(object) if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.app_core = getattr(main_win, "fw_core", None)
        self._render_sigs: Dict[str, Any] = {}
        self._selected_cluster_id: str = ""
        self._phase_filter: str = ""
        self._cached_clusters: List[Dict[str, Any]] = []
        self._cached_dna: List[Dict[str, Any]] = []

        # Time-Machine state
        self._sim_signals: List[Dict[str, Any]] = []
        self._sim_signal_checks: List[Tuple[QCheckBox, Dict[str, Any]]] = []
        self._sim_baseline_result: Optional[Dict[str, Any]] = None
        self._sim_replay_steps: List[Dict[str, Any]] = []
        self._sim_play_timer: Optional[QTimer] = None
        self._sim_loaded_source: str = ""
        self._sim_suppress_eval: bool = False
        self._advisor: Optional[AegisMindAdvisor] = None
        self._advisor_chip_btns: List[QPushButton] = []
        self._advisor_busy: bool = False
        self._court_busy: bool = False

        self._init_ui()
        if HAS_PYQT6 and self.advisor_task_done:
            self.advisor_task_done.connect(self._on_advisor_task_done)
        if HAS_PYQT6:
            self._sim_play_timer = QTimer(self)
            self._sim_play_timer.setInterval(650)
            self._sim_play_timer.timeout.connect(self._on_sim_play_tick)
            self._load_scenario_preset(_SCENARIO_PRESETS[0])

    def _get_aegismind(self):
        am = getattr(self.main_win, "aegismind_engine", None)
        if am is None and self.app_core is not None:
            am = getattr(self.app_core, "aegismind_engine", None)
        return am

    def _should_render(self, key: str, sig: Any) -> bool:
        if self._render_sigs.get(key) == sig:
            return False
        self._render_sigs[key] = sig
        return True

    def _invalidate_render(self, *keys: str) -> None:
        if not keys:
            self._render_sigs.clear()
        else:
            for k in keys:
                self._render_sigs.pop(k, None)

    @staticmethod
    def _with_preserved_scroll(table, populate_fn) -> None:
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

    def _make_kpi(self, row: QHBoxLayout, caption: str, val: str, color: str) -> QLabel:
        card = QFrame()
        card.setProperty("class", "stat-card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(12, 8, 12, 8)
        lay.setSpacing(2)
        c_lbl = QLabel(caption)
        c_lbl.setProperty("class", "subtitle-text")
        c_lbl.setStyleSheet("font-size: 11px;")
        v_lbl = QLabel(val)
        v_lbl.setStyleSheet(f"font-size: 16px; font-weight: bold; color: {color};")
        lay.addWidget(c_lbl)
        lay.addWidget(v_lbl)
        row.addWidget(card, stretch=1)
        return v_lbl

    def _init_ui(self) -> None:
        if not HAS_PYQT6:
            return

        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 14)
        root.setSpacing(10)

        # ── Header Command Strip ──
        head = QFrame()
        head.setProperty("class", "stat-card")
        hl = QHBoxLayout(head)
        hl.setContentsMargins(14, 10, 14, 10)
        hl.setSpacing(10)

        icon = QLabel("🧠")
        icon.setStyleSheet("font-size: 28px;")
        hl.addWidget(icon)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        t_lbl = QLabel("AegisMind™ Cognitive Observatory & Counterfactual Time-Machine")
        t_lbl.setStyleSheet("font-size: 15px; font-weight: bold; color: #f85149;")
        self.lbl_state_line = QLabel("State: Initializing • Phantom Decoy: — • AI Memory: 0 • Syscalls: 0")
        self.lbl_state_line.setProperty("class", "subtitle-text")
        self.lbl_state_line.setStyleSheet("font-size: 11px;")
        self.lbl_state_line.setWordWrap(True)
        title_col.addWidget(t_lbl)
        title_col.addWidget(self.lbl_state_line)
        hl.addLayout(title_col, stretch=1)

        self.btn_toggle = QPushButton("Pause")
        self.btn_toggle.clicked.connect(self._toggle_aegismind)
        hl.addWidget(self.btn_toggle)

        self.btn_autocontain = QPushButton("Contain: ON")
        self.btn_autocontain.clicked.connect(self._toggle_autocontain)
        hl.addWidget(self.btn_autocontain)

        self.btn_training = QPushButton("Guard")
        self.btn_training.setToolTip("Switch between Active Autonomous Guard and Audit-Only Training Sandbox")
        self.btn_training.clicked.connect(self._toggle_training)
        hl.addWidget(self.btn_training)

        self.btn_autolearn = QPushButton("Learn: ON")
        self.btn_autolearn.clicked.connect(self._toggle_autolearn)
        hl.addWidget(self.btn_autolearn)

        self.btn_hdr_traps = QPushButton("🪤 Traps: OFF")
        self.btn_hdr_traps.setToolTip("Deploy or disarm AegisMind™ Brain-Managed Trap Mesh (decoy ports + HoneyTokens + Phantom MCP)")
        self.btn_hdr_traps.clicked.connect(self._toggle_brain_traps)
        hl.addWidget(self.btn_hdr_traps)

        btn_hdr_advisor = QPushButton("💬 Advisor")
        btn_hdr_advisor.setToolTip("Open AegisMind™ Local AI Advisor & Command Agent")
        btn_hdr_advisor.clicked.connect(lambda: self.tabs.setCurrentIndex(1))
        hl.addWidget(btn_hdr_advisor)

        btn_export = QPushButton("📤 Dossier")
        btn_export.setToolTip("Export full AegisMind™ cognitive forensics dossier (JSON + SHA-256 digest)")
        btn_export.clicked.connect(self._export_dossier)
        hl.addWidget(btn_export)

        btn_refresh = QPushButton("🔄")
        btn_refresh.setToolTip("Refresh AegisMind™ observatory")
        btn_refresh.clicked.connect(lambda: (self._invalidate_render(), self.refresh()))
        hl.addWidget(btn_refresh)
        root.addWidget(head)

        # ── Top KPI Cards Row ──
        kpi = QHBoxLayout()
        kpi.setSpacing(10)
        self.kpi_threats = self._make_kpi(kpi, "🎯 Elevated / Contained", "0 / 0", "#f85149")
        self.kpi_memory = self._make_kpi(kpi, "🧠 Concepts / Episodes", "0 / 0", "#38bdf8")
        self.kpi_dna = self._make_kpi(kpi, "🧬 Entity DNA Profiles", "0", "#a78bfa")
        self.kpi_precision = self._make_kpi(kpi, "📈 Policy Precision", "100%", "#10b981")
        self.kpi_sensors = self._make_kpi(kpi, "🔬 Syscalls / Decoy Hits", "0 / 0", "#f59e0b")
        root.addLayout(kpi)

        # ── Live Warning Banner (shown whenever AegisMind fires an unacknowledged warning) ──
        self.warn_banner = QFrame()
        self.warn_banner.setObjectName("AegisWarnBanner")
        wb_lay = QHBoxLayout(self.warn_banner)
        wb_lay.setContentsMargins(12, 8, 12, 8)
        wb_lay.setSpacing(10)
        wb_icon = QLabel("⚠️")
        wb_icon.setStyleSheet("font-size: 18px;")
        wb_lay.addWidget(wb_icon)
        self.lbl_warn_banner = QLabel("")
        self.lbl_warn_banner.setWordWrap(True)
        self.lbl_warn_banner.setStyleSheet("font-size: 12px; font-weight: bold;")
        wb_lay.addWidget(self.lbl_warn_banner, stretch=1)
        btn_wb_view = QPushButton("View Traps & Warnings")
        btn_wb_view.setProperty("class", "table-action")
        btn_wb_view.clicked.connect(lambda: self.tabs.setCurrentIndex(5))
        wb_lay.addWidget(btn_wb_view)
        btn_wb_ack = QPushButton("Acknowledge")
        btn_wb_ack.setProperty("class", "table-action")
        btn_wb_ack.clicked.connect(self._acknowledge_warnings)
        wb_lay.addWidget(btn_wb_ack)
        self.warn_banner.setVisible(False)
        root.addWidget(self.warn_banner)

        # ── 7 Main Cognitive & Dual-Sovereign Tabs ──
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_observatory_tab(), "🎯 Causal Observatory")
        self.tabs.addTab(self._build_advisor_tab(), "💬 AI Advisor")
        self.tabs.addTab(self._build_timemachine_tab(), "⏱️ Time-Machine Lab")
        self.tabs.addTab(self._build_brain_tab(), "🌌 Brain & Memory")
        self.tabs.addTab(self._build_dna_tab(), "🧬 DNA & Baselines")
        self.tabs.addTab(self._build_sensors_tab(), "🪤 Traps & Sensors")
        self.tabs.addTab(self._build_symbiosis_tab(), "⚡ Symbiosis AI")
        self.tabs.currentChanged.connect(self._on_tab_changed)
        root.addWidget(self.tabs, stretch=1)

    # ── Tab 1: Causal Observatory ───────────────────────────────────────────

    def _build_observatory_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 8, 6, 4)
        lay.setSpacing(8)

        self.causal_canvas = CausalMarkovCanvas(self.main_win, parent=w)
        self.causal_canvas.phase_clicked.connect(self._on_phase_filter_clicked)
        lay.addWidget(self.causal_canvas)

        main_split = QSplitter(Qt.Orientation.Vertical)

        # Upper split: Live Cluster Radar (left) + Selected Cluster Forensics (right)
        top_split = QSplitter(Qt.Orientation.Horizontal)

        left_box = QWidget()
        ll = QVBoxLayout(left_box)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(6)

        cl_top = QHBoxLayout()
        lbl_cl = QLabel("Live Threat Lineage Clusters")
        lbl_cl.setStyleSheet("font-weight: bold; font-size: 12px;")
        cl_top.addWidget(lbl_cl)
        self.lbl_phase_flt = QLabel("")
        self.lbl_phase_flt.setStyleSheet("color: #38bdf8; font-size: 11px; font-weight: bold;")
        cl_top.addWidget(self.lbl_phase_flt)
        cl_top.addStretch()
        self.btn_clear_phase = QPushButton("Clear Filter")
        self.btn_clear_phase.setProperty("class", "table-action")
        self.btn_clear_phase.setVisible(False)
        self.btn_clear_phase.clicked.connect(lambda: self._on_phase_filter_clicked(""))
        cl_top.addWidget(self.btn_clear_phase)
        ll.addLayout(cl_top)

        self.table_clusters = QTableWidget(0, 6)
        self.table_clusters.setHorizontalHeaderLabels([
            "Root Process (PID)", "Conv | AI%", "Next Phase", "Phases", "State / Action", "Cluster ID"
        ])
        self.table_clusters.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_clusters.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table_clusters.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        hdr = self.table_clusters.horizontalHeader()
        hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for ci, cw in ((1, 108), (2, 128), (3, 140), (4, 150), (5, 92)):
            hdr.setSectionResizeMode(ci, QHeaderView.ResizeMode.Interactive)
            hdr.resizeSection(ci, cw)
        self.table_clusters.verticalHeader().setVisible(False)
        self.table_clusters.verticalHeader().setDefaultSectionSize(28)
        self.table_clusters.itemSelectionChanged.connect(self._on_cluster_selected)
        ll.addWidget(self.table_clusters, stretch=1)

        cl_bar = QHBoxLayout()
        btn_deep = QPushButton("🔍 Deep Inspect")
        btn_deep.setProperty("class", "suggested-action")
        btn_deep.clicked.connect(self._deep_inspect_cluster)
        cl_bar.addWidget(btn_deep)

        btn_load_tm = QPushButton("⏱️ Time-Machine")
        btn_load_tm.setToolTip("Load selected cluster into the Counterfactual Time-Machine & Ablation Lab")
        btn_load_tm.clicked.connect(self._load_selected_cluster_into_tm)
        cl_bar.addWidget(btn_load_tm)

        btn_confirm = QPushButton("⚠️ Confirm Threat")
        btn_confirm.setProperty("class", "destructive-action")
        btn_confirm.clicked.connect(self._confirm_cluster_threat)
        cl_bar.addWidget(btn_confirm)

        btn_contain = QPushButton("🛑 Freeze")
        btn_contain.clicked.connect(self._contain_cluster)
        cl_bar.addWidget(btn_contain)

        btn_release = QPushButton("✅ Release & Safe")
        btn_release.clicked.connect(self._release_cluster)
        cl_bar.addWidget(btn_release)
        ll.addLayout(cl_bar)

        top_split.addWidget(left_box)

        # Right panel: Selected Cluster Causal Forensics & Chronological Signal Timeline
        right_box = QFrame()
        right_box.setProperty("class", "stat-card")
        rl = QVBoxLayout(right_box)
        rl.setContentsMargins(10, 8, 10, 8)
        rl.setSpacing(6)
        self.lbl_forensics_title = QLabel("Cluster Causal Forensics")
        self.lbl_forensics_title.setStyleSheet("font-weight: bold; font-size: 12px; color: #38bdf8;")
        rl.addWidget(self.lbl_forensics_title)

        self.txt_forensics = QTextEdit()
        self.txt_forensics.setReadOnly(True)
        self.txt_forensics.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        self.txt_forensics.setPlaceholderText("Select a cluster on the left to inspect its process tree, chronological signal timeline, Bayesian reasoning, frozen PIDs, and remote IPs.")
        rl.addWidget(self.txt_forensics, stretch=1)
        top_split.addWidget(right_box)
        top_split.setStretchFactor(0, 3)
        top_split.setStretchFactor(1, 2)
        main_split.addWidget(top_split)

        # Lower section: Live Event Stream
        ev_box = QWidget()
        evl = QVBoxLayout(ev_box)
        evl.setContentsMargins(0, 4, 0, 0)
        evl.setSpacing(6)

        ev_bar = QHBoxLayout()
        lbl_ev = QLabel("Live Telemetry Event Stream")
        lbl_ev.setStyleSheet("font-weight: bold; font-size: 12px;")
        ev_bar.addWidget(lbl_ev)
        ev_bar.addStretch()
        self.combo_ev_sev = QComboBox()
        self.combo_ev_sev.addItems(["All Severities", "CRITICAL", "WARNING", "INFO"])
        self.combo_ev_sev.currentIndexChanged.connect(lambda _: (self._invalidate_render("events"), self._refresh_observatory()))
        ev_bar.addWidget(self.combo_ev_sev)

        btn_evt_safe = QPushButton("✅ Train Event Safe")
        btn_evt_safe.clicked.connect(self._train_event_safe)
        ev_bar.addWidget(btn_evt_safe)

        btn_evt_threat = QPushButton("⚠️ Confirm Event Threat")
        btn_evt_threat.setProperty("class", "destructive-action")
        btn_evt_threat.clicked.connect(self._confirm_event_threat)
        ev_bar.addWidget(btn_evt_threat)

        btn_clr_tel = QPushButton("Reset Telemetry")
        btn_clr_tel.clicked.connect(self._clear_telemetry)
        ev_bar.addWidget(btn_clr_tel)
        evl.addLayout(ev_bar)

        self.table_events = QTableWidget(0, 6)
        self.table_events.setHorizontalHeaderLabels([
            "Timestamp", "Phase & Next", "Severity", "Process (PID)", "Action Taken", "Evidence & AI Reasoning"
        ])
        self.table_events.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_events.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table_events.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        eh = self.table_events.horizontalHeader()
        eh.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        for ci, cw in ((0, 134), (1, 165), (2, 78), (3, 145), (4, 160)):
            eh.setSectionResizeMode(ci, QHeaderView.ResizeMode.Interactive)
            eh.resizeSection(ci, cw)
        self.table_events.verticalHeader().setVisible(False)
        self.table_events.verticalHeader().setDefaultSectionSize(25)
        evl.addWidget(self.table_events, stretch=1)

        main_split.addWidget(ev_box)
        main_split.setStretchFactor(0, 3)
        main_split.setStretchFactor(1, 2)
        lay.addWidget(main_split, stretch=1)
        return w

    # ── Tab 2: Local AI Advisor & Command Agent ─────────────────────────────

    def _get_advisor(self) -> Optional[AegisMindAdvisor]:
        am = self._get_aegismind()
        if self._advisor is None or (am is not None and self._advisor.engine is not am):
            self._advisor = AegisMindAdvisor(
                aegismind_engine=am,
                main_win=self.main_win,
                admin_auth_cb=getattr(self.main_win, "authorize_admin_change", None),
            )
        return self._advisor

    def _build_advisor_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 8, 6, 4)
        lay.setSpacing(8)

        split = QSplitter(Qt.Orientation.Horizontal)

        # Left Pane: Conversational Chat & Command Console
        left_w = QWidget()
        ll = QVBoxLayout(left_w)
        ll.setContentsMargins(0, 0, 0, 0)
        ll.setSpacing(6)

        hdr = QHBoxLayout()
        hdr.setSpacing(6)
        self.lbl_advisor_mode = QLabel("🧠 Local Genius Core")
        self.lbl_advisor_mode.setStyleSheet("font-size: 12px; font-weight: bold; color: #38bdf8;")
        hdr.addWidget(self.lbl_advisor_mode, stretch=1)

        btn_hunt = QPushButton("🔎 Hunt")
        btn_hunt.setProperty("class", "table-action suggested-action")
        btn_hunt.setToolTip("Run live read-only host threat hunt across processes, lineages, sockets & listeners")
        btn_hunt.clicked.connect(lambda: self._send_advisor_text("/hunt"))
        hdr.addWidget(btn_hunt)

        btn_brief = QPushButton("📋 Brief")
        btn_brief.setProperty("class", "table-action")
        btn_brief.setToolTip("Generate CISO executive + technical security briefing")
        btn_brief.clicked.connect(lambda: self._send_advisor_text("/brief"))
        hdr.addWidget(btn_brief)

        btn_mitre = QPushButton("🗺️ MITRE")
        btn_mitre.setProperty("class", "table-action")
        btn_mitre.setToolTip("Inspect live MITRE ATT&CK tactic & technique mapping")
        btn_mitre.clicked.connect(lambda: self._send_advisor_text("/mitre"))
        hdr.addWidget(btn_mitre)

        btn_triage = QPushButton("🔬 Triage")
        btn_triage.setProperty("class", "table-action")
        btn_triage.setToolTip("Run Tier-3 competing-hypothesis triage & falsification analysis on the active cluster")
        btn_triage.clicked.connect(lambda: self._send_advisor_text("/triage"))
        hdr.addWidget(btn_triage)

        btn_llm_cfg = QPushButton("⚙️ AI Brain")
        btn_llm_cfg.setProperty("class", "table-action")
        btn_llm_cfg.setToolTip("Optionally connect a local LLM server (Ollama / LM Studio / OpenAI-compatible) — OFF by default")
        btn_llm_cfg.clicked.connect(self._open_llm_config_dialog)
        hdr.addWidget(btn_llm_cfg)

        btn_clr = QPushButton("Clear")
        btn_clr.setProperty("class", "table-action")
        btn_clr.clicked.connect(self._advisor_clear_chat)
        hdr.addWidget(btn_clr)
        ll.addLayout(hdr)

        self.advisor_chat = QTextBrowser()
        self.advisor_chat.setOpenLinks(False)
        ll.addWidget(self.advisor_chat, stretch=1)

        self.lbl_advisor_busy = QLabel("🧠 Thinking / hunting live system telemetry...")
        self.lbl_advisor_busy.setStyleSheet("color: #a78bfa; font-size: 11px; font-weight: bold;")
        self.lbl_advisor_busy.setVisible(False)
        ll.addWidget(self.lbl_advisor_busy)

        # Contextual quick-reply / command chips
        chips_wrap = QHBoxLayout()
        chips_wrap.setSpacing(6)
        self._advisor_chips_lay = chips_wrap
        ll.addLayout(chips_wrap)

        # Input row with Up/Down command history
        in_row = QHBoxLayout()
        in_row.setSpacing(6)
        self.advisor_input = _AdvisorInputEdit()
        self.advisor_input.setPlaceholderText("Ask about security, run /status, /traps deploy adaptive, /analyze <cmd>, or /suggest <idea>...")
        self.advisor_input.returnPressed.connect(self._on_advisor_send_clicked)
        in_row.addWidget(self.advisor_input, stretch=1)

        btn_send = QPushButton("Send ➤")
        btn_send.setProperty("class", "suggested-action")
        btn_send.clicked.connect(self._on_advisor_send_clicked)
        in_row.addWidget(btn_send)
        ll.addLayout(in_row)

        split.addWidget(left_w)

        # Right Pane: Posture Ring + Proactive Findings + Saved App Backlog
        right_w = QWidget()
        rl = QVBoxLayout(right_w)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.setSpacing(8)

        self.posture_ring = PostureRingWidget(self.main_win, parent=right_w)
        rl.addWidget(self.posture_ring)

        self.mitre_strip = MitreHeatStripWidget(self.main_win, parent=right_w)
        rl.addWidget(self.mitre_strip)

        mem_card = QFrame()
        mem_card.setProperty("class", "stat-card")
        ml = QVBoxLayout(mem_card)
        ml.setContentsMargins(10, 6, 10, 6)
        ml.setSpacing(2)
        ml_hdr = QLabel("🧩 Working Memory (Active Context)")
        ml_hdr.setStyleSheet("font-weight: bold; font-size: 10px; color: #a78bfa;")
        ml.addWidget(ml_hdr)
        self.lbl_agent_memory = QLabel("Idle — run /hunt or ask about any cluster/IP.")
        self.lbl_agent_memory.setProperty("class", "subtitle-text")
        self.lbl_agent_memory.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.lbl_agent_memory.setWordWrap(True)
        ml.addWidget(self.lbl_agent_memory)
        rl.addWidget(mem_card)

        # Proactive Recommendations
        rec_card = QFrame()
        rec_card.setProperty("class", "stat-card")
        rcl = QVBoxLayout(rec_card)
        rcl.setContentsMargins(10, 8, 10, 8)
        rcl.setSpacing(4)
        lbl_rc = QLabel("🔍 Live Advisor Findings & Quick Fixes")
        lbl_rc.setStyleSheet("font-weight: bold; font-size: 11px; color: #f59e0b;")
        rcl.addWidget(lbl_rc)
        self._advisor_recs_lay = QVBoxLayout()
        self._advisor_recs_lay.setSpacing(4)
        rcl.addLayout(self._advisor_recs_lay)
        rl.addWidget(rec_card)

        # Saved App Improvement Suggestions Backlog
        bl_hdr = QHBoxLayout()
        lbl_bl = QLabel("📝 App Improvement Backlog")
        lbl_bl.setStyleSheet("font-weight: bold; font-size: 12px;")
        bl_hdr.addWidget(lbl_bl, stretch=1)

        btn_add_idea = QPushButton("+ Add")
        btn_add_idea.setProperty("class", "table-action suggested-action")
        btn_add_idea.clicked.connect(self._advisor_add_idea_dialog)
        bl_hdr.addWidget(btn_add_idea)

        btn_done_idea = QPushButton("✓ Done")
        btn_done_idea.setProperty("class", "table-action")
        btn_done_idea.clicked.connect(self._advisor_mark_idea_done)
        bl_hdr.addWidget(btn_done_idea)

        btn_del_idea = QPushButton("🗑")
        btn_del_idea.setProperty("class", "table-action")
        btn_del_idea.setToolTip("Delete selected suggestion")
        btn_del_idea.clicked.connect(self._advisor_delete_idea)
        bl_hdr.addWidget(btn_del_idea)

        btn_exp_md = QPushButton("📤 .md")
        btn_exp_md.setProperty("class", "table-action")
        btn_exp_md.setToolTip("Export advisor findings and saved ideas as a Markdown roadmap")
        btn_exp_md.clicked.connect(self._advisor_export_roadmap)
        bl_hdr.addWidget(btn_exp_md)
        rl.addLayout(bl_hdr)

        self.table_suggestions = QTableWidget(0, 5)
        self.table_suggestions.setHorizontalHeaderLabels(["#", "Pri", "Category", "Idea", "Status"])
        self.table_suggestions.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_suggestions.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table_suggestions.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        sh = self.table_suggestions.horizontalHeader()
        sh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        for ci, cw in ((0, 34), (1, 56), (2, 78), (4, 62)):
            sh.setSectionResizeMode(ci, QHeaderView.ResizeMode.Interactive)
            sh.resizeSection(ci, cw)
        self.table_suggestions.verticalHeader().setVisible(False)
        self.table_suggestions.verticalHeader().setDefaultSectionSize(24)
        rl.addWidget(self.table_suggestions, stretch=1)

        split.addWidget(right_w)
        split.setStretchFactor(0, 3)
        split.setStretchFactor(1, 2)
        lay.addWidget(split, stretch=1)
        return w

    def _sync_advisor_theme(self) -> None:
        if not HAS_PYQT6 or not hasattr(self, "advisor_chat"):
            return
        pal = _get_palette(self.main_win)
        key = (pal["bg"], pal["text"], pal["border"])
        if getattr(self, "_last_advisor_theme_key", None) == key:
            return
        self._last_advisor_theme_key = key
        self.advisor_chat.setStyleSheet(
            f"QTextBrowser {{ background-color: {pal['bg']}; color: {pal['text']}; "
            f"border: 1px solid {pal['border']}; border-radius: 8px; padding: 8px; }}"
        )

    def _set_advisor_chips(self, chips: List[str]) -> None:
        while self._advisor_chips_lay.count():
            item = self._advisor_chips_lay.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()
        self._advisor_chip_btns = []
        shown = list(chips or ["/status", "/threats", "/traps", "/advise", "/help"])[:6]
        for label in shown:
            btn = QPushButton(label)
            btn.setProperty("class", "table-action")
            btn.clicked.connect(lambda _=False, cmd=label: self._send_advisor_text(cmd))
            self._advisor_chips_lay.addWidget(btn)
            self._advisor_chip_btns.append(btn)
        self._advisor_chips_lay.addStretch()

    def _render_advisor_chat(self, history: List[Dict[str, Any]]) -> None:
        pal = _get_palette(self.main_win)
        blocks: List[str] = []
        for msg in history:
            role = str(msg.get("role") or "advisor")
            ts = str(msg.get("time_str") or "")
            body = _md_to_safe_html(str(msg.get("text") or ""), pal)
            if role == "user":
                blocks.append(
                    f"<table width='100%' cellspacing='0' cellpadding='0' style='margin:5px 0;'><tr>"
                    f"<td width='18%'></td>"
                    f"<td style='background:{pal['accent_soft']}; border:1px solid {pal['accent']}; border-radius:8px; padding:8px 10px;'>"
                    f"<div style='font-size:10px; color:{pal['accent']}; font-weight:bold; margin-bottom:2px;'>YOU • {html.escape(ts)}</div>"
                    f"<div style='font-size:12px; color:{pal['text']};'>{body}</div>"
                    f"</td></tr></table>"
                )
            else:
                blocks.append(
                    f"<table width='100%' cellspacing='0' cellpadding='0' style='margin:5px 0;'><tr>"
                    f"<td style='background:{pal['surface']}; border:1px solid {pal['border']}; border-radius:8px; padding:8px 10px;'>"
                    f"<div style='font-size:10px; color:{pal['purple']}; font-weight:bold; margin-bottom:2px;'>🧠 AEGISMIND ADVISOR • {html.escape(ts)}</div>"
                    f"<div style='font-size:12px; color:{pal['text']};'>{body}</div>"
                    f"</td><td width='10%'></td></tr></table>"
                )
        html_doc = f"<div style='font-family:Segoe UI,sans-serif; color:{pal['text']};'>{''.join(blocks)}</div>"
        self.advisor_chat.setHtml(html_doc)
        sb = self.advisor_chat.verticalScrollBar()
        if sb:
            sb.setValue(sb.maximum())

    def _on_advisor_send_clicked(self) -> None:
        text = self.advisor_input.text().strip()
        if not text:
            return
        self.advisor_input.push_history(text)
        self.advisor_input.clear()
        self._send_advisor_text(text)

    def _send_advisor_text(self, text: str) -> None:
        adv = self._get_advisor()
        if not adv:
            return
        clean = (text or "").strip()
        if not clean:
            return
        if self._advisor_busy:
            return

        low = clean.lower()
        llm_cfg = adv.agent._get_llm_config()
        _sug_m = re.match(r"^(?:i\s+suggest|suggestion\s*:|feature\s+request\s*:|we\s+should\s+(?:add|make|build)|please\s+(?:add|make|build)|idea\s*:|todo\s*:)\s+(.+)", clean, re.IGNORECASE)
        is_sug_nl = bool(_sug_m and not (
            re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", _sug_m.group(1))
            or re.search(r"\b(?:blocklist|whitelist|allowlist|playbook|trap|traps|exclusion|rule\s+for)\b", _sug_m.group(1), re.IGNORECASE)
        ))
        is_async_cmd = low.startswith(("/hunt", "/brief", "/mitre", "/court", "/triage"))
        is_fastpath = adv.is_grounded_fastpath(clean) if hasattr(adv, "is_grounded_fastpath") else False
        use_async_llm = bool(not clean.startswith("/") and not is_sug_nl and not is_fastpath and llm_cfg.get("enabled") and llm_cfg.get("model"))

        if is_async_cmd or use_async_llm:
            self._advisor_busy = True
            if hasattr(self, "lbl_advisor_busy"):
                t_lbl = llm_cfg.get("model_fast") or llm_cfg["model"]
                self.lbl_advisor_busy.setText(
                    f"⚡ Investigating with local LLM ({t_lbl} → {llm_cfg['model']})..." if use_async_llm else "🔎 Running live threat intelligence pass..."
                )
                self.lbl_advisor_busy.setVisible(True)
            adv._append_message("user", clean)
            self._invalidate_render("advisor_chat")
            self._refresh_advisor()

            def _worker():
                payload: Dict[str, Any] = {"kind": "reply", "text": "", "meta": {}}
                try:
                    if use_async_llm:
                        react_res, err = adv.agent.run_in_app_react(clean, max_hops=3, allow_mutations=False)
                        if react_res is not None:
                            payload = react_res
                        else:
                            # Seamless fallback to local genius core (never runs Qt dialogs from worker!)
                            fb_out = adv.agent.handle_followup_or_genius_nl(clean, allow_mutations=False)
                            if fb_out is not None:
                                payload = {"kind": "reply", "text": fb_out[0], "meta": dict(fb_out[1], llm_fallback=err)}
                            else:
                                rt, rm = adv._handle_natural_language_local_only(clean) if hasattr(adv, "_handle_natural_language_local_only") else (adv._fmt_status(), {"suggestions": ["/hunt", "/brief", "/help"]})
                                payload = {"kind": "reply", "text": rt, "meta": dict(rm, llm_fallback=err)}
                    else:
                        rt, rm = adv._handle_slash_command(clean)
                        payload = {"kind": "reply", "text": rt, "meta": rm}
                except Exception as exc:
                    payload = {"kind": "reply", "text": f"Agent notice: {exc}", "meta": {}}
                if self.advisor_task_done:
                    try:
                        self.advisor_task_done.emit(payload)
                    except RuntimeError:
                        pass

            threading.Thread(target=_worker, daemon=True, name="aegismind-advisor-worker").start()
            return

        reply = adv.handle_user_input(clean)
        meta = reply.get("meta") or {}
        self._invalidate_render("advisor_chat", "advisor_suggestions", "advisor_recs")
        if meta.get("refresh_ui"):
            self._invalidate_render()
            self.refresh()
        else:
            self._refresh_advisor()
        if meta.get("suggestions"):
            self._set_advisor_chips(list(meta["suggestions"]))

    def _on_advisor_task_done(self, payload: object) -> None:
        is_court = isinstance(payload, dict) and payload.get("source") == "court"
        if is_court:
            self._court_busy = False
        else:
            self._advisor_busy = False
            if hasattr(self, "lbl_advisor_busy"):
                self.lbl_advisor_busy.setVisible(False)
        adv = self._get_advisor()
        if not adv or not isinstance(payload, dict):
            return
        meta: Dict[str, Any] = {}
        if payload.get("kind") == "llm_pending_tool":
            # Executes mutating LLM tool request safely on GUI main thread (so admin prompt works!)
            t_name = str(payload.get("tool") or "")
            t_args = payload.get("args") if isinstance(payload.get("args"), dict) else {}
            t_note = str(payload.get("note") or "")
            model = str(payload.get("model") or "")
            trace = list(payload.get("react_steps") or [])
            out_t, meta = adv.agent.execute_tool(t_name, t_args)
            tr_pfx = f"_🔎 ReAct Trace: {' → '.join(trace)}_\n" if trace else ""
            prefix = f"{tr_pfx}⚡ **LLM Agent → `{t_name}`**{f' _({t_note})_' if t_note else ''}\n\n"
            meta = dict(meta or {})
            meta["llm_model"] = model
            adv._append_message("advisor", prefix + out_t, meta=meta)
        elif payload.get("kind") == "llm_raw":
            content = str(payload.get("content") or "")
            model = str(payload.get("model") or "")
            obj = adv.agent._extract_tool_call_json(content)
            executed = False
            if obj is not None:
                try:
                    out_t, meta = adv.agent.execute_tool(
                        str(obj.get("tool") or ""),
                        obj.get("args") if isinstance(obj.get("args"), dict) else {},
                    )
                    note = str(obj.get("note") or "")
                    prefix = f"⚡ **LLM Agent → `{obj.get('tool')}`**{f' _({note})_' if note else ''}\n\n"
                    meta = dict(meta or {})
                    meta["llm_model"] = model
                    adv._append_message("advisor", prefix + out_t, meta=meta)
                    executed = True
                except Exception:
                    pass
            if not executed:
                meta = {"llm_model": model, "suggestions": ["/hunt", "/triage", "/mitre", "/brief", "/advise"]}
                adv._append_message("advisor", content, meta=meta)
        else:
            text_out = str(payload.get("text") or "")
            meta = dict(payload.get("meta") or {})
            pending_cmd = str(meta.pop("pending_slash_cmd", "") or "").strip()
            if pending_cmd:
                # Executes deferred coreference mutation safely on Qt main thread
                cmd_out, cmd_meta = adv._handle_slash_command(pending_cmd)
                text_out = cmd_out
                meta.update(cmd_meta or {})
            if meta.get("llm_fallback"):
                text_out = f"_⚠️ Local LLM offline ({meta['llm_fallback']}) — answered by Local Genius Core:_\n\n" + text_out
            adv._append_message("advisor", text_out, meta=meta)

        self._invalidate_render("advisor_chat", "advisor_suggestions", "advisor_recs")
        if meta.get("refresh_ui"):
            self._invalidate_render()
            self.refresh()
        else:
            self._refresh_advisor()
        if meta.get("suggestions"):
            self._set_advisor_chips(list(meta["suggestions"]))

    def _open_llm_config_dialog(self) -> None:
        adv = self._get_advisor()
        if not adv:
            return
        cfg = adv.agent._get_llm_config()
        dlg = QDialog(self)
        dlg.setWindowTitle("AegisMind™ AI Brain Configuration (Ollama & Symbiosis Tiers)")
        dlg.setMinimumWidth(520)
        dl = QVBoxLayout(dlg)
        dl.setSpacing(9)

        note = QLabel(
            "Connect Ollama natively (/api/chat) for thinking-model support (gemma4, qwen3.5, qwen3.8), "
            "model-tier routing, multi-step tools, and the Adversarial Security Court:"
        )
        note.setWordWrap(True)
        note.setProperty("class", "subtitle-text")
        dl.addWidget(note)

        chk_en = QCheckBox("Enable Local LLM Brain (Hybrid ReAct Agent Mode)")
        chk_en.setChecked(bool(cfg["enabled"]))
        dl.addWidget(chk_en)

        dl.addWidget(QLabel("Endpoint URL (Ollama /api/chat recommended, or /v1/chat/completions):"))
        inp_url = QLineEdit(cfg["endpoint"])
        dl.addWidget(inp_url)

        disc_row = QHBoxLayout()
        btn_discover = QPushButton("🔍 Discover Installed Ollama Models")
        lbl_disc = QLabel("")
        lbl_disc.setStyleSheet("font-size: 11px;")
        disc_row.addWidget(btn_discover)
        disc_row.addWidget(lbl_disc, stretch=1)
        dl.addLayout(disc_row)

        dl.addWidget(QLabel("Primary / Deep Reasoning Model:"))
        cmb_mod = QComboBox()
        cmb_mod.setEditable(True)
        cmb_mod.setEditText(cfg["model"])
        dl.addWidget(cmb_mod)

        dl.addWidget(QLabel("Fast Triage Model (optional — falls back to primary):"))
        cmb_fast = QComboBox()
        cmb_fast.setEditable(True)
        cmb_fast.setEditText(cfg.get("model_fast", ""))
        dl.addWidget(cmb_fast)

        dl.addWidget(QLabel("Security Court Judge Model (optional — falls back to primary):"))
        cmb_court = QComboBox()
        cmb_court.setEditable(True)
        cmb_court.setEditText(cfg.get("model_court", ""))
        dl.addWidget(cmb_court)

        t_row = QHBoxLayout()
        t_row.addWidget(QLabel("Timeout (seconds):"))
        spn_timeout = QSpinBox()
        spn_timeout.setRange(15, 300)
        spn_timeout.setValue(int(float(cfg.get("timeout_s", 120.0))))
        t_row.addWidget(spn_timeout)
        t_row.addStretch()
        dl.addLayout(t_row)

        lbl_test = QLabel("")
        lbl_test.setWordWrap(True)
        lbl_test.setStyleSheet("font-size: 11px;")
        dl.addWidget(lbl_test)

        def _make_async_runner(on_done):
            from PyQt6.QtCore import QObject
            class _Bridge(QObject):
                finished = pyqtSignal(object)
            b = _Bridge(dlg)
            b.finished.connect(on_done)
            return b

        def _do_discover():
            btn_discover.setEnabled(False)
            lbl_disc.setStyleSheet("font-size: 11px;")
            lbl_disc.setText("Querying /api/tags...")
            url_now = inp_url.text().strip()
            br = _make_async_runner(lambda res: _on_discover_done(res, br))
            def _work():
                try:
                    names, err = adv.agent.discover_ollama_models(url_now)
                except Exception as exc:
                    names, err = [], str(exc)
                try:
                    br.finished.emit((names, err))
                except RuntimeError:
                    pass
            threading.Thread(target=_work, daemon=True, name="aegismind-ollama-discover").start()

        def _on_discover_done(res, br):
            br.deleteLater()
            if not dlg.isVisible():
                return
            names, err = res
            btn_discover.setEnabled(True)
            if err or not names:
                lbl_disc.setStyleSheet("font-size: 11px; color: #f85149;")
                lbl_disc.setText(err or "No models found.")
                return
            lbl_disc.setStyleSheet("font-size: 11px; color: #10b981;")
            lbl_disc.setText(f"Found {len(names)} model(s).")
            for c in (cmb_mod, cmb_fast, cmb_court):
                cur = c.currentText().strip()
                c.clear()
                c.addItems(names)
                c.setEditText(cur if cur in names else names[0])

        btn_discover.clicked.connect(_do_discover)

        btns = QHBoxLayout()
        btn_test = QPushButton("🔌 Test Connection")
        def _do_test():
            btn_test.setEnabled(False)
            lbl_test.setStyleSheet("font-size: 11px;")
            lbl_test.setText("Testing endpoint...")
            url_now = inp_url.text().strip()
            mod_now = cmb_mod.currentText().strip()
            br = _make_async_runner(lambda res: _on_test_done(res, br))
            def _work():
                try:
                    ok, msg = adv.agent.test_llm_connection(url_now, mod_now)
                except Exception as exc:
                    ok, msg = False, str(exc)
                try:
                    br.finished.emit((ok, msg))
                except RuntimeError:
                    pass
            threading.Thread(target=_work, daemon=True, name="aegismind-ollama-test").start()

        def _on_test_done(res, br):
            br.deleteLater()
            if not dlg.isVisible():
                return
            ok, msg = res
            btn_test.setEnabled(True)
            lbl_test.setStyleSheet(f"font-size: 11px; color: {'#10b981' if ok else '#f85149'};")
            lbl_test.setText(("✓ Connected: " if ok else "✗ Failed: ") + msg)
        btn_test.clicked.connect(_do_test)
        btns.addWidget(btn_test)
        btns.addStretch()
        btn_cancel = QPushButton("Cancel")
        btn_cancel.clicked.connect(dlg.reject)
        btns.addWidget(btn_cancel)
        btn_save = QPushButton("Save")
        btn_save.setProperty("class", "suggested-action")
        btn_save.clicked.connect(dlg.accept)
        btns.addWidget(btn_save)
        dl.addLayout(btns)

        if dlg.exec() == QDialog.DialogCode.Accepted:
            url = inp_url.text().strip()
            ok_u, err_u = adv.agent._validate_llm_endpoint(url)
            if chk_en.isChecked() and not ok_u:
                QMessageBox.warning(self, "Invalid Endpoint", err_u)
                return
            updates = {
                "aegismind_llm_enabled": bool(chk_en.isChecked()),
                "aegismind_llm_endpoint": url,
                "aegismind_llm_model": cmb_mod.currentText().strip(),
                "aegismind_llm_model_fast": cmb_fast.currentText().strip(),
                "aegismind_llm_model_court": cmb_court.currentText().strip(),
                "aegismind_llm_timeout_s": int(spn_timeout.value()),
            }
            if getattr(self.main_win, "profiles", None):
                self.main_win.profiles.update_settings(updates)
            self._invalidate_render("advisor_chat")
            self._refresh_advisor()

    def _advisor_clear_chat(self) -> None:
        adv = self._get_advisor()
        if not adv:
            return
        adv.clear_history()
        self._invalidate_render("advisor_chat")
        self._refresh_advisor()

    def _advisor_add_idea_dialog(self) -> None:
        adv = self._get_advisor()
        if not adv:
            return
        text, ok = QInputDialog.getText(
            self,
            "Add Crazy Alchemy Feature / Improvement Idea",
            "Describe what you want to build or improve next:",
        )
        if not ok or not text.strip():
            return
        adv.add_suggestion(text.strip(), source="user")
        self._invalidate_render("advisor_suggestions")
        self._refresh_advisor()

    def _selected_suggestion_id(self) -> int:
        row = self.table_suggestions.currentRow()
        if row < 0:
            return 0
        it = self.table_suggestions.item(row, 0)
        return int(it.text()) if (it and it.text().isdigit()) else 0

    def _advisor_mark_idea_done(self) -> None:
        adv = self._get_advisor()
        sid = self._selected_suggestion_id()
        if not adv or not sid:
            QMessageBox.information(self, "Select Idea", "Select a backlog row first.")
            return
        adv.set_suggestion_status(sid, "DONE")
        self._invalidate_render("advisor_suggestions")
        self._refresh_advisor()

    def _advisor_delete_idea(self) -> None:
        adv = self._get_advisor()
        sid = self._selected_suggestion_id()
        if not adv or not sid:
            QMessageBox.information(self, "Select Idea", "Select a backlog row first.")
            return
        adv.delete_suggestion(sid)
        self._invalidate_render("advisor_suggestions")
        self._refresh_advisor()

    def _advisor_export_roadmap(self) -> None:
        adv = self._get_advisor()
        if not adv:
            return
        default_name = f"crazyalchemy_roadmap_{time.strftime('%Y%m%d_%H%M%S')}.md"
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Export Advisor Roadmap & Suggestions", default_name, "Markdown (*.md);;All Files (*)"
        )
        if not save_path:
            return
        try:
            md = adv.export_roadmap_markdown()
            with open(save_path, "w", encoding="utf-8") as fh:
                fh.write(md)
            QMessageBox.information(self, "Roadmap Exported", f"Saved roadmap Markdown to:\n{save_path}")
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", f"Could not export roadmap: {exc}")

    def _refresh_advisor(self) -> None:
        adv = self._get_advisor()
        if not adv or not hasattr(self, "advisor_chat"):
            return
        self._sync_advisor_theme()
        snap = adv.collect_snapshot()
        am = snap.get("am") or {}
        sub = (
            f"Profile: {snap.get('active_profile')} • Traps: {'ON' if am.get('brain_traps_enabled') else 'OFF'}\n"
            f"Threats: {am.get('elevated_clusters', 0)} • Warnings: {am.get('unack_warnings_count', 0)}"
        )
        self.posture_ring.set_posture(snap["posture_score"], snap["posture_grade"], sub)
        llm_cfg = adv.agent._get_llm_config()
        if hasattr(self, "lbl_advisor_mode"):
            if llm_cfg["enabled"] and llm_cfg["model"]:
                set_text_if_changed(self.lbl_advisor_mode, f"⚡ Hybrid Agent (Local + LLM: {llm_cfg['model']})")
            else:
                set_text_if_changed(self.lbl_advisor_mode, "🧠 Local Genius Core (Air-Gapped)")
        if hasattr(self, "mitre_strip"):
            self.mitre_strip.set_matrix(adv.agent.compute_mitre_matrix())
        if hasattr(self, "lbl_agent_memory"):
            mem = adv.agent.memory.to_summary_dict()
            mem_txt = (
                f"Cluster: {mem['last_cluster_id'] or '—'} | PID: {mem['last_pid'] or '—'} | IP: {mem['last_ip'] or '—'}\n"
                f"ATT&CK: {', '.join(mem['last_mitre_ids'][:4]) or '—'} | Hunt: {mem['last_hunt_count']} ({mem['last_hunt_ts_str'] or 'not run'})"
            )
            set_text_if_changed(self.lbl_agent_memory, mem_txt)

        pal = _get_palette(self.main_win)
        history = adv.get_history(limit=60)
        h_sig = (pal["is_light"], tuple((m["id"], m["text"]) for m in history))
        if self._should_render("advisor_chat", h_sig):
            self._render_advisor_chat(history)
            last_meta = history[-1].get("meta") if history else {}
            self._set_advisor_chips(list((last_meta or {}).get("suggestions") or []))

        recs = adv.generate_recommendations(snap)
        r_sig = tuple((r["priority"], r["title"], r["action_cmd"]) for r in recs)
        if self._should_render("advisor_recs", r_sig):
            while self._advisor_recs_lay.count():
                item = self._advisor_recs_lay.takeAt(0)
                w = item.widget()
                if w is not None:
                    w.hide()
                    w.setParent(None)
                    w.deleteLater()
                elif item.layout() is not None:
                    sub_l = item.layout()
                    while sub_l.count():
                        si = sub_l.takeAt(0)
                        sw = si.widget()
                        if sw is not None:
                            sw.hide()
                            sw.setParent(None)
                            sw.deleteLater()
                    sub_l.deleteLater()
            if not recs:
                lbl_ok = QLabel("✓ All live core checks look hardened.")
                lbl_ok.setStyleSheet(f"color: {pal['safe']}; font-size: 11px;")
                self._advisor_recs_lay.addWidget(lbl_ok)
            else:
                for r in recs[:4]:
                    row = QHBoxLayout()
                    p_col = pal["danger"] if r["priority"] == "HIGH" else (pal["warn"] if r["priority"] == "MEDIUM" else pal["accent"])
                    lbl = QLabel(f"<b style='color:{p_col};'>[{r['priority']}]</b> {html.escape(r['title'])}")
                    lbl.setWordWrap(True)
                    lbl.setStyleSheet("font-size: 11px;")
                    row.addWidget(lbl, stretch=1)
                    btn = QPushButton("Run")
                    btn.setProperty("class", "table-action")
                    btn.setToolTip(f"Run {r['action_cmd']}")
                    btn.clicked.connect(lambda _=False, cmd=r["action_cmd"]: self._send_advisor_text(cmd))
                    row.addWidget(btn)
                    self._advisor_recs_lay.addLayout(row)

        ideas = adv.list_suggestions()
        s_sig = tuple((it["id"], it["priority"], it["status"], it["title"]) for it in ideas)
        if self._should_render("advisor_suggestions", s_sig):
            def _pop_sug():
                self.table_suggestions.setRowCount(len(ideas))
                for r, it in enumerate(ideas):
                    pri_item = QTableWidgetItem(it["priority"])
                    pri_item.setForeground(QColor(pal["danger"] if it["priority"] == "HIGH" else (pal["warn"] if it["priority"] == "MEDIUM" else pal["accent"])))
                    st_item = QTableWidgetItem(it["status"])
                    st_item.setForeground(QColor(pal["safe"] if it["status"] == "DONE" else (pal["muted"] if it["status"] == "DROPPED" else pal["text"])))
                    self.table_suggestions.setItem(r, 0, QTableWidgetItem(str(it["id"])))
                    self.table_suggestions.setItem(r, 1, pri_item)
                    self.table_suggestions.setItem(r, 2, QTableWidgetItem(it["category"]))
                    self.table_suggestions.setItem(r, 3, QTableWidgetItem(it["title"]))
                    self.table_suggestions.setItem(r, 4, st_item)
            self._with_preserved_scroll(self.table_suggestions, _pop_sug)

    # ── Tab 3: Counterfactual AI Time-Machine Lab ───────────────────────────

    def _build_timemachine_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 8, 6, 4)
        lay.setSpacing(8)

        # Scenario & Command/File Loader Bar
        top_bar = QHBoxLayout()
        top_bar.setSpacing(6)
        self.combo_scenario = QComboBox()
        for sc in _SCENARIO_PRESETS:
            self.combo_scenario.addItem(sc["label"], sc["id"])
        self.combo_scenario.currentIndexChanged.connect(self._on_scenario_combo_changed)
        top_bar.addWidget(self.combo_scenario)

        self.txt_sim_input = QLineEdit()
        self.txt_sim_input.setPlaceholderText("Optional: paste any command line or local script/exe path to analyze & perturb...")
        self.txt_sim_input.returnPressed.connect(self._evaluate_custom_input_in_tm)
        top_bar.addWidget(self.txt_sim_input, stretch=1)

        btn_eval_cmd = QPushButton("🧪 Parse & Evaluate")
        btn_eval_cmd.setProperty("class", "suggested-action")
        btn_eval_cmd.clicked.connect(self._evaluate_custom_input_in_tm)
        top_bar.addWidget(btn_eval_cmd)

        btn_pick_file = QPushButton("📂 File...")
        btn_pick_file.clicked.connect(self._pick_file_for_tm)
        top_bar.addWidget(btn_pick_file)

        btn_rebaseline = QPushButton("📌 Set Baseline")
        btn_rebaseline.setToolTip("Lock the current state as the Baseline for side-by-side counterfactual diffing")
        btn_rebaseline.clicked.connect(self._lock_sim_baseline)
        top_bar.addWidget(btn_rebaseline)
        lay.addLayout(top_bar)

        # Outcome Diff & Minimum Ablation Tipping-Point Banner
        banner = QFrame()
        banner.setProperty("class", "stat-card")
        bl = QHBoxLayout(banner)
        bl.setContentsMargins(12, 8, 12, 8)
        bl.setSpacing(14)

        self.lbl_sim_verdict = QLabel("AI Verdict: —")
        self.lbl_sim_verdict.setStyleSheet("font-size: 14px; font-weight: bold;")
        bl.addWidget(self.lbl_sim_verdict)

        self.lbl_sim_delta = QLabel("")
        self.lbl_sim_delta.setStyleSheet("font-size: 12px; font-weight: bold; color: #38bdf8;")
        bl.addWidget(self.lbl_sim_delta)

        self.lbl_sim_tipping = QLabel("")
        self.lbl_sim_tipping.setProperty("class", "subtitle-text")
        self.lbl_sim_tipping.setStyleSheet("font-size: 11px;")
        self.lbl_sim_tipping.setWordWrap(True)
        bl.addWidget(self.lbl_sim_tipping, stretch=1)
        lay.addWidget(banner)

        # Replay Scrubber + Sparkline
        self.replay_chart = ReplayTimelineChart(self.main_win, parent=w)
        self.replay_chart.step_selected.connect(self._on_replay_chart_clicked)
        lay.addWidget(self.replay_chart)

        scrub_bar = QHBoxLayout()
        self.btn_sim_play = QPushButton("▶ Replay")
        self.btn_sim_play.setFixedWidth(92)
        self.btn_sim_play.clicked.connect(self._toggle_sim_playback)
        scrub_bar.addWidget(self.btn_sim_play)

        self.slider_replay = QSlider(Qt.Orientation.Horizontal)
        self.slider_replay.setMinimum(0)
        self.slider_replay.setMaximum(0)
        self.slider_replay.valueChanged.connect(self._on_replay_slider_changed)
        scrub_bar.addWidget(self.slider_replay, stretch=1)

        self.lbl_scrub_step = QLabel("Step 0/0")
        self.lbl_scrub_step.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        scrub_bar.addWidget(self.lbl_scrub_step)
        lay.addLayout(scrub_bar)

        # Center Split: Left = Evidence Ablation Checkboxes & Env Knobs | Right = Waterfall + Ablation Table
        mid_split = QSplitter(Qt.Orientation.Horizontal)

        self._sim_ctrl_scroll = QScrollArea()
        self._sim_ctrl_scroll.setWidgetResizable(True)
        self._sim_ctrl_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self._sim_ctrl_w = QWidget()
        self._sim_ctrl_w.setObjectName("SimCtrlPane")
        ctrl_scroll = self._sim_ctrl_scroll
        ctrl_w = self._sim_ctrl_w
        cl = QVBoxLayout(ctrl_w)
        cl.setContentsMargins(6, 4, 8, 6)
        cl.setSpacing(6)

        lbl_knobs = QLabel("Counterfactual Environment Knobs")
        lbl_knobs.setStyleSheet("font-weight: bold; font-size: 12px; color: #a78bfa;")
        cl.addWidget(lbl_knobs)

        env_grid = QGridLayout()
        env_grid.setSpacing(4)
        self._env_checks: Dict[str, QCheckBox] = {}
        env_defs = [
            ("is_signed", "Signed Binary", 0, 0),
            ("is_staging", "Staging Dir", 0, 1),
            ("is_shared_interpreter", "Shared Interpreter", 1, 0),
            ("has_cross_engine", "Cross-Engine Hit", 1, 1),
            ("is_browser", "Trusted Browser", 2, 0),
            ("is_gaming", "Gaming/Anti-Cheat", 2, 1),
            ("is_protected", "Protected OS/App", 3, 0),
            ("can_quarantine_file", "Can Quarantine", 3, 1),
            ("training_mode", "Training Sandbox", 4, 0),
            ("auto_contain", "Auto-Contain ON", 4, 1),
        ]
        for key, label, r, c in env_defs:
            chk = QCheckBox(label)
            chk.toggled.connect(lambda _v: self._run_sim_evaluation(reset_baseline=False))
            self._env_checks[key] = chk
            env_grid.addWidget(chk, r, c)
        cl.addLayout(env_grid)

        ip_row = QHBoxLayout()
        ip_row.addWidget(QLabel("Remote IPs:"))
        self.spin_sim_ips = QSpinBox()
        self.spin_sim_ips.setRange(0, 50)
        self.spin_sim_ips.valueChanged.connect(lambda _v: self._run_sim_evaluation(reset_baseline=False))
        ip_row.addWidget(self.spin_sim_ips)
        ip_row.addWidget(QLabel("Spawn Rate:"))
        self.spin_sim_spawn = QSpinBox()
        self.spin_sim_spawn.setRange(0, 100)
        self.spin_sim_spawn.valueChanged.connect(lambda _v: self._run_sim_evaluation(reset_baseline=False))
        ip_row.addWidget(self.spin_sim_spawn)
        cl.addLayout(ip_row)

        lbl_sigs = QLabel("Toggle Evidence Signals (Ablation)")
        lbl_sigs.setStyleSheet("font-weight: bold; font-size: 12px; color: #38bdf8; margin-top: 6px;")
        cl.addWidget(lbl_sigs)

        sig_btn_row = QHBoxLayout()
        b_all = QPushButton("Enable All")
        b_all.setProperty("class", "table-action")
        b_all.clicked.connect(lambda: self._set_all_sim_signals(True))
        b_none = QPushButton("Mute All")
        b_none.setProperty("class", "table-action")
        b_none.clicked.connect(lambda: self._set_all_sim_signals(False))
        sig_btn_row.addWidget(b_all)
        sig_btn_row.addWidget(b_none)
        sig_btn_row.addStretch()
        cl.addLayout(sig_btn_row)

        self._sim_sigs_host = QVBoxLayout()
        self._sim_sigs_host.setSpacing(4)
        cl.addLayout(self._sim_sigs_host)
        cl.addStretch()
        ctrl_scroll.setWidget(ctrl_w)
        self._sync_sim_ctrl_theme()
        mid_split.addWidget(ctrl_scroll)

        # Right side: Waterfall + Single-Signal Sensitivity Table
        right_w = QWidget()
        rwl = QVBoxLayout(right_w)
        rwl.setContentsMargins(0, 0, 0, 0)
        rwl.setSpacing(6)

        self.waterfall_widget = BayesianWaterfallWidget(self.main_win, parent=right_w)
        rwl.addWidget(self.waterfall_widget, stretch=3)

        lbl_abl = QLabel("Single-Signal Sensitivity Ranking (What flips the verdict?)")
        lbl_abl.setStyleSheet("font-weight: bold; font-size: 11px;")
        rwl.addWidget(lbl_abl)

        self.table_ablations = QTableWidget(0, 5)
        self.table_ablations.setHorizontalHeaderLabels([
            "If Removed", "Phase", "Risk Shift", "New Verdict", "Flips Action?"
        ])
        self.table_ablations.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        ah = self.table_ablations.horizontalHeader()
        ah.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        for ci, cw in ((1, 128), (2, 92), (3, 148), (4, 92)):
            ah.setSectionResizeMode(ci, QHeaderView.ResizeMode.Interactive)
            ah.resizeSection(ci, cw)
        self.table_ablations.verticalHeader().setVisible(False)
        self.table_ablations.verticalHeader().setDefaultSectionSize(24)
        rwl.addWidget(self.table_ablations, stretch=2)

        mid_split.addWidget(right_w)
        mid_split.setStretchFactor(0, 2)
        mid_split.setStretchFactor(1, 3)
        lay.addWidget(mid_split, stretch=1)
        return w

    # ── Tab 3: Brain & Memory ───────────────────────────────────────────────

    def _build_brain_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 8, 6, 4)
        lay.setSpacing(8)

        bar = QHBoxLayout()
        self.lbl_brain_stats = QLabel("AI Brain Online...")
        self.lbl_brain_stats.setStyleSheet("color: #38bdf8; font-size: 11px; font-weight: bold;")
        self.lbl_brain_stats.setWordWrap(True)
        bar.addWidget(self.lbl_brain_stats, stretch=1)

        self.txt_concept_filter = QLineEdit()
        self.txt_concept_filter.setPlaceholderText("Filter concepts...")
        self.txt_concept_filter.setMaximumWidth(190)
        self._concept_debounce = bind_debounced_search(self.txt_concept_filter, lambda: (self._invalidate_render("concepts"), self._refresh_brain()))
        bar.addWidget(self.txt_concept_filter)

        self.combo_concept_flt = QComboBox()
        self.combo_concept_flt.addItems(["All Concepts", "THREAT", "SAFE", "Prior", "Learned", "Consolidated"])
        self.combo_concept_flt.currentIndexChanged.connect(lambda _: (self._invalidate_render("concepts"), self._refresh_brain()))
        bar.addWidget(self.combo_concept_flt)

        btn_reflect = QPushButton("🧠 Run Self-Reflection")
        btn_reflect.setProperty("class", "suggested-action")
        btn_reflect.clicked.connect(self._run_reflection)
        bar.addWidget(btn_reflect)

        btn_export_know = QPushButton("📤 Export Knowledge")
        btn_export_know.setToolTip("Export all collected AegisMind™ concepts, DNA profiles, episodes, Markov transitions, RL policy & baselines")
        btn_export_know.clicked.connect(self._export_knowledge)
        bar.addWidget(btn_export_know)

        btn_import_know = QPushButton("📥 Import Knowledge")
        btn_import_know.setToolTip("Import a previously exported AegisMind™ knowledge bundle (merge or replace)")
        btn_import_know.clicked.connect(self._import_knowledge)
        bar.addWidget(btn_import_know)

        btn_reset = QPushButton("🧹 Reset AI Memory")
        btn_reset.clicked.connect(self._clear_brain)
        bar.addWidget(btn_reset)
        lay.addLayout(bar)

        self.lbl_reflection_banner = QLabel("")
        self.lbl_reflection_banner.setStyleSheet("color: #10b981; font-size: 11px; font-weight: bold;")
        self.lbl_reflection_banner.setVisible(False)
        lay.addWidget(self.lbl_reflection_banner)

        self.concept_spectrum = ConceptSpectrumCanvas(self.main_win, parent=w)
        lay.addWidget(self.concept_spectrum)

        sub_tabs = QTabWidget()

        # Concepts table
        t1 = QWidget()
        t1l = QVBoxLayout(t1)
        t1l.setContentsMargins(0, 4, 0, 0)
        self.table_concepts = QTableWidget(0, 6)
        self.table_concepts.setHorizontalHeaderLabels([
            "Concept / Motif", "Polarity", "Log-Odds", "Threat Wt", "Safe Wt", "Hits / Source"
        ])
        self.table_concepts.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table_concepts.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_concepts.verticalHeader().setVisible(False)
        self.table_concepts.verticalHeader().setDefaultSectionSize(24)
        t1l.addWidget(self.table_concepts)
        sub_tabs.addTab(t1, "📊 Bayesian Concepts")

        # Episodic memory table
        t2 = QWidget()
        t2l = QVBoxLayout(t2)
        t2l.setContentsMargins(0, 4, 0, 0)
        ep_bar = QHBoxLayout()
        ep_bar.addStretch()
        btn_ep_tm = QPushButton("⏱️ Replay Selected Episode in Time-Machine")
        btn_ep_tm.setProperty("class", "suggested-action")
        btn_ep_tm.clicked.connect(self._load_selected_episode_into_tm)
        ep_bar.addWidget(btn_ep_tm)
        t2l.addLayout(ep_bar)
        self.table_episodes = QTableWidget(0, 7)
        self.table_episodes.setHorizontalHeaderLabels([
            "Label", "Root Process", "Phases & Motifs", "Action / Outcome", "Recalls", "Summary", "Episode ID"
        ])
        self.table_episodes.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_episodes.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table_episodes.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table_episodes.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_episodes.verticalHeader().setVisible(False)
        self.table_episodes.verticalHeader().setDefaultSectionSize(24)
        t2l.addWidget(self.table_episodes)
        sub_tabs.addTab(t2, "🗂️ Episodic Memory")

        # RL Policy Matrix table (previously hidden!)
        t3 = QWidget()
        t3l = QVBoxLayout(t3)
        t3l.setContentsMargins(0, 4, 0, 0)
        self.table_policy = QTableWidget(0, 7)
        self.table_policy.setHorizontalHeaderLabels([
            "Context Key", "Action", "Successes", "Overrides", "Samples", "Avg Reward", "RL Bias"
        ])
        self.table_policy.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table_policy.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_policy.verticalHeader().setVisible(False)
        self.table_policy.verticalHeader().setDefaultSectionSize(24)
        t3l.addWidget(self.table_policy)
        sub_tabs.addTab(t3, "🎛️ RL Action Policy Matrix")

        lay.addWidget(sub_tabs, stretch=1)
        return w

    # ── Tab 4: DNA & Baselines ──────────────────────────────────────────────

    def _build_dna_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 8, 6, 4)
        lay.setSpacing(8)

        bar = QHBoxLayout()
        btn_train = QPushButton("➕ Train Trusted App...")
        btn_train.setProperty("class", "suggested-action")
        btn_train.clicked.connect(self._dialog_train_app)
        bar.addWidget(btn_train)

        btn_rm = QPushButton("🗑️ Remove Selected Baseline")
        btn_rm.clicked.connect(self._remove_baseline)
        bar.addWidget(btn_rm)

        btn_clr = QPushButton("🧹 Clear User-Trained Rules")
        btn_clr.clicked.connect(self._clear_user_baselines)
        bar.addWidget(btn_clr)
        bar.addStretch()
        lay.addLayout(bar)

        dna_split = QSplitter(Qt.Orientation.Horizontal)

        # Left: Entity DNA table
        dna_left = QWidget()
        dll = QVBoxLayout(dna_left)
        dll.setContentsMargins(0, 0, 0, 0)
        lbl_dna = QLabel("Welford Statistical Behavioral DNA Profiles")
        lbl_dna.setStyleSheet("font-weight: bold; font-size: 12px;")
        dll.addWidget(lbl_dna)
        self.table_dna = QTableWidget(0, 7)
        self.table_dna.setHorizontalHeaderLabels([
            "Entity DNA", "Samples", "Clean / Threats", "Avg Spawns / H", "Typical Ports", "Last Seen", "Key"
        ])
        self.table_dna.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_dna.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table_dna.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table_dna.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_dna.verticalHeader().setVisible(False)
        self.table_dna.verticalHeader().setDefaultSectionSize(24)
        self.table_dna.itemSelectionChanged.connect(self._on_dna_selected)
        dll.addWidget(self.table_dna)
        dna_split.addWidget(dna_left)

        # Right: 6-axis Radar + Details card
        dna_right = QWidget()
        drl = QVBoxLayout(dna_right)
        drl.setContentsMargins(0, 0, 0, 0)
        drl.setSpacing(6)
        self.dna_radar = BehavioralDnaRadarWidget(self.main_win, parent=dna_right)
        drl.addWidget(self.dna_radar, stretch=2)
        self.txt_dna_detail = QTextEdit()
        self.txt_dna_detail.setReadOnly(True)
        self.txt_dna_detail.setMaximumHeight(135)
        self.txt_dna_detail.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        self.txt_dna_detail.setPlaceholderText("Select an entity DNA profile to view Welford mean ± σ envelope, top tools, ports, and active hours.")
        drl.addWidget(self.txt_dna_detail, stretch=1)
        dna_split.addWidget(dna_right)
        dna_split.setStretchFactor(0, 3)
        dna_split.setStretchFactor(1, 2)
        lay.addWidget(dna_split, stretch=3)

        lbl_base = QLabel("Persistent Safe Baselines")
        lbl_base.setStyleSheet("font-weight: bold; font-size: 12px;")
        lay.addWidget(lbl_base)
        self.table_baselines = QTableWidget(0, 6)
        self.table_baselines.setHorizontalHeaderLabels([
            "Application / Key", "Trust State", "Confidence", "Samples", "Allowed Signals", "Baseline Key"
        ])
        self.table_baselines.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_baselines.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table_baselines.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table_baselines.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_baselines.verticalHeader().setVisible(False)
        self.table_baselines.verticalHeader().setDefaultSectionSize(24)
        lay.addWidget(self.table_baselines, stretch=2)
        return w

    # ── Tab 5: Brain-Managed Traps, Warnings & Sensors ─────────────────────

    def _build_sensors_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 8, 6, 4)
        lay.setSpacing(8)

        # ── Brain-Managed Trap Mesh Control Card ──
        trap_card = QFrame()
        trap_card.setProperty("class", "stat-card")
        tc_lay = QVBoxLayout(trap_card)
        tc_lay.setContentsMargins(12, 10, 12, 10)
        tc_lay.setSpacing(6)

        tc_top = QHBoxLayout()
        tc_top.setSpacing(8)
        tc_title_col = QVBoxLayout()
        tc_title_col.setSpacing(2)
        tc_title = QLabel("🪤 AegisMind™ Brain-Managed Trap Mesh (Autonomous Defense & Warnings)")
        tc_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #f59e0b;")
        tc_title_col.addWidget(tc_title)
        self.lbl_trap_rationale = QLabel("Traps are OFF. Deploy to let AegisMind™ pick optimal decoy ports & HoneyTokens, auto-block intruders, and warn you immediately.")
        self.lbl_trap_rationale.setProperty("class", "subtitle-text")
        self.lbl_trap_rationale.setStyleSheet("font-size: 11px;")
        self.lbl_trap_rationale.setWordWrap(True)
        tc_title_col.addWidget(self.lbl_trap_rationale)
        tc_top.addLayout(tc_title_col, stretch=1)

        self.combo_trap_profile = QComboBox()
        self.combo_trap_profile.addItem("Adaptive (Brain Picks)", "adaptive")
        self.combo_trap_profile.addItem("Stealth (Light)", "stealth")
        self.combo_trap_profile.addItem("Fortress (Full)", "fortress")
        self.combo_trap_profile.setToolTip("Adaptive scales up automatically under threat pressure; Stealth keeps minimal lures; Fortress arms full web.")
        self.combo_trap_profile.currentIndexChanged.connect(self._on_trap_profile_changed)
        tc_top.addWidget(self.combo_trap_profile)

        self.btn_deploy_traps = QPushButton("🪤 Deploy Brain Traps")
        self.btn_deploy_traps.setProperty("class", "suggested-action")
        self.btn_deploy_traps.clicked.connect(self._toggle_brain_traps)
        tc_top.addWidget(self.btn_deploy_traps)

        self.btn_reconcile_traps = QPushButton("🔄 Re-Evaluate")
        self.btn_reconcile_traps.setToolTip("Re-run AegisMind's brain trap planner against live threats & learned concepts")
        self.btn_reconcile_traps.clicked.connect(self._reconcile_brain_traps_now)
        tc_top.addWidget(self.btn_reconcile_traps)

        self.btn_warn_toggle = QPushButton("🔔 Warnings: ON")
        self.btn_warn_toggle.setToolTip("Show desktop tray notifications and alert banners whenever AegisMind springs a trap or stops a threat")
        self.btn_warn_toggle.clicked.connect(self._toggle_warn_on_action)
        tc_top.addWidget(self.btn_warn_toggle)

        btn_test_warn = QPushButton("Test Warning")
        btn_test_warn.setToolTip("Send a harmless [TEST] notification to verify alerts work on your desktop")
        btn_test_warn.clicked.connect(self._send_test_warning)
        tc_top.addWidget(btn_test_warn)
        tc_lay.addLayout(tc_top)
        lay.addWidget(trap_card)

        # ── Side-by-side: Managed Traps Inventory & Recent Warnings ──
        tw_split = QSplitter(Qt.Orientation.Horizontal)

        t_box = QWidget()
        tl = QVBoxLayout(t_box)
        tl.setContentsMargins(0, 0, 0, 0)
        tl.setSpacing(4)
        self.lbl_managed_traps_hdr = QLabel("Managed Traps Inventory (Ports, Canaries & Phantom MCP)")
        self.lbl_managed_traps_hdr.setStyleSheet("font-weight: bold; font-size: 11px;")
        tl.addWidget(self.lbl_managed_traps_hdr)
        self.table_managed_traps = QTableWidget(0, 5)
        self.table_managed_traps.setHorizontalHeaderLabels(["Type", "Target", "Status", "Label", "Brain Reason"])
        self.table_managed_traps.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        th = self.table_managed_traps.horizontalHeader()
        th.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        for ci, cw in ((0, 92), (1, 128), (2, 74), (3, 160)):
            th.setSectionResizeMode(ci, QHeaderView.ResizeMode.Interactive)
            th.resizeSection(ci, cw)
        self.table_managed_traps.verticalHeader().setVisible(False)
        self.table_managed_traps.verticalHeader().setDefaultSectionSize(23)
        self.table_managed_traps.setMinimumHeight(140)
        tl.addWidget(self.table_managed_traps)
        tw_split.addWidget(t_box)

        w_box = QWidget()
        wl = QVBoxLayout(w_box)
        wl.setContentsMargins(0, 0, 0, 0)
        wl.setSpacing(4)
        wh_bar = QHBoxLayout()
        lbl_wh = QLabel("Defense & Trap Warnings")
        lbl_wh.setStyleSheet("font-weight: bold; font-size: 11px;")
        wh_bar.addWidget(lbl_wh)
        wh_bar.addStretch()
        btn_ack_all = QPushButton("Acknowledge All")
        btn_ack_all.setProperty("class", "table-action")
        btn_ack_all.clicked.connect(self._acknowledge_warnings)
        wh_bar.addWidget(btn_ack_all)
        wl.addLayout(wh_bar)
        self.table_warnings = QTableWidget(0, 4)
        self.table_warnings.setHorizontalHeaderLabels(["Time", "Level", "Warning", "Action Taken"])
        self.table_warnings.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        wh = self.table_warnings.horizontalHeader()
        wh.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        for ci, cw in ((0, 68), (1, 70), (3, 160)):
            wh.setSectionResizeMode(ci, QHeaderView.ResizeMode.Interactive)
            wh.resizeSection(ci, cw)
        self.table_warnings.verticalHeader().setVisible(False)
        self.table_warnings.verticalHeader().setDefaultSectionSize(23)
        self.table_warnings.setMinimumHeight(140)
        wl.addWidget(self.table_warnings)
        tw_split.addWidget(w_box)
        tw_split.setStretchFactor(0, 1)
        tw_split.setStretchFactor(1, 1)
        lay.addWidget(tw_split, stretch=3)

        # Compact 4-in-a-row sensor cards strip
        grid = QHBoxLayout()
        grid.setSpacing(8)

        # Sensor 1: Phantom Localhost Decoy
        c1 = QFrame()
        c1.setProperty("class", "stat-card")
        c1l = QVBoxLayout(c1)
        c1l.setContentsMargins(10, 6, 10, 6)
        c1l.setSpacing(3)
        c1h = QHBoxLayout()
        c1h.addWidget(QLabel("🪤 Phantom MCP Decoy"), stretch=1)
        self.btn_sensor_decoy = QPushButton("ON")
        self.btn_sensor_decoy.setProperty("class", "table-action")
        self.btn_sensor_decoy.clicked.connect(self._toggle_decoy)
        c1h.addWidget(self.btn_sensor_decoy)
        c1l.addLayout(c1h)
        self.lbl_sensor_decoy = QLabel("Endpoint: — • Hits: 0")
        self.lbl_sensor_decoy.setProperty("class", "subtitle-text")
        self.lbl_sensor_decoy.setStyleSheet("font-size: 10px;")
        self.lbl_sensor_decoy.setWordWrap(True)
        c1l.addWidget(self.lbl_sensor_decoy)
        grid.addWidget(c1, stretch=1)

        # Sensor 2: Indirect-Syscall Stack Auditor
        c2 = QFrame()
        c2.setProperty("class", "stat-card")
        c2l = QVBoxLayout(c2)
        c2l.setContentsMargins(10, 6, 10, 6)
        c2l.setSpacing(3)
        c2h = QHBoxLayout()
        c2h.addWidget(QLabel("🔬 Syscall Stack Auditor"), stretch=1)
        self.btn_sensor_stack = QPushButton("ON")
        self.btn_sensor_stack.setProperty("class", "table-action")
        self.btn_sensor_stack.clicked.connect(self._toggle_stackwalk)
        c2h.addWidget(self.btn_sensor_stack)
        c2l.addLayout(c2h)
        self.lbl_sensor_stack = QLabel("Syscalls: 0 • RW→RX Guard")
        self.lbl_sensor_stack.setProperty("class", "subtitle-text")
        self.lbl_sensor_stack.setStyleSheet("font-size: 10px;")
        self.lbl_sensor_stack.setWordWrap(True)
        c2l.addWidget(self.lbl_sensor_stack)
        grid.addWidget(c2, stretch=1)

        # Sensor 3: Agentic Cadence & Payload Mutation
        c3 = QFrame()
        c3.setProperty("class", "stat-card")
        c3l = QVBoxLayout(c3)
        c3l.setContentsMargins(10, 6, 10, 6)
        c3l.setSpacing(3)
        c3l.addWidget(QLabel("⚡ Agentic & Mutation"))
        self.lbl_sensor_agent = QLabel("Bursts: 0 • Signals: 0")
        self.lbl_sensor_agent.setProperty("class", "subtitle-text")
        self.lbl_sensor_agent.setStyleSheet("font-size: 10px;")
        self.lbl_sensor_agent.setWordWrap(True)
        c3l.addWidget(self.lbl_sensor_agent)
        grid.addWidget(c3, stretch=1)

        # Sensor 4: Control-Plane Probe Guard
        c4 = QFrame()
        c4.setProperty("class", "stat-card")
        c4l = QVBoxLayout(c4)
        c4l.setContentsMargins(10, 6, 10, 6)
        c4l.setSpacing(3)
        c4l.addWidget(QLabel("🛡️ Control-Plane Guard"))
        self.lbl_sensor_ctrl = QLabel("Probes: 0 • Containments: 0")
        self.lbl_sensor_ctrl.setProperty("class", "subtitle-text")
        self.lbl_sensor_ctrl.setStyleSheet("font-size: 10px;")
        self.lbl_sensor_ctrl.setWordWrap(True)
        c4l.addWidget(self.lbl_sensor_ctrl)
        grid.addWidget(c4, stretch=1)

        lay.addLayout(grid)

        self.sensor_bars = SensorPhaseBarCanvas(self.main_win, parent=w)
        self.sensor_bars.setMaximumHeight(168)
        lay.addWidget(self.sensor_bars, stretch=1)

        log_bar = QHBoxLayout()
        lbl_fl = QLabel("Sensor Forensics Event Log")
        lbl_fl.setStyleSheet("font-weight: bold; font-size: 12px;")
        log_bar.addWidget(lbl_fl)
        log_bar.addStretch()
        self.txt_sensor_search = QLineEdit()
        self.txt_sensor_search.setPlaceholderText("Filter sensor events...")
        self.txt_sensor_search.setMaximumWidth(220)
        self._sensor_debounce = bind_debounced_search(self.txt_sensor_search, lambda: (self._invalidate_render("sensor_events"), self._refresh_sensors()))
        log_bar.addWidget(self.txt_sensor_search)
        btn_exp = QPushButton("📤 Export Forensic Dossier (JSON + SHA-256)")
        btn_exp.setProperty("class", "suggested-action")
        btn_exp.clicked.connect(self._export_dossier)
        log_bar.addWidget(btn_exp)
        lay.addLayout(log_bar)

        self.table_sensor_events = QTableWidget(0, 5)
        self.table_sensor_events.setHorizontalHeaderLabels([
            "Timestamp", "Signal Type", "Process (PID)", "Action", "Details"
        ])
        self.table_sensor_events.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        sh = self.table_sensor_events.horizontalHeader()
        sh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        for ci, cw in ((0, 134), (1, 185), (2, 145), (3, 155)):
            sh.setSectionResizeMode(ci, QHeaderView.ResizeMode.Interactive)
            sh.resizeSection(ci, cw)
        self.table_sensor_events.verticalHeader().setVisible(False)
        self.table_sensor_events.verticalHeader().setDefaultSectionSize(24)
        lay.addWidget(self.table_sensor_events, stretch=2)
        return w

    # ── Lifecycle & Theme Sync ──────────────────────────────────────────────

    def showEvent(self, event) -> None:
        if HAS_PYQT6:
            super().showEvent(event)
            if hasattr(self, "causal_canvas"):
                self.causal_canvas.set_animation_active(self.tabs.currentIndex() == 0)

    def hideEvent(self, event) -> None:
        if HAS_PYQT6:
            super().hideEvent(event)
            if hasattr(self, "causal_canvas"):
                self.causal_canvas.set_animation_active(False)
            if self._sim_play_timer and self._sim_play_timer.isActive():
                self._sim_play_timer.stop()
                if hasattr(self, "btn_sim_play"):
                    self.btn_sim_play.setText("▶ Replay")

    def _on_tab_changed(self, idx: int) -> None:
        if hasattr(self, "causal_canvas"):
            self.causal_canvas.set_animation_active(idx == 0 and self.isVisible())
        if idx != 2 and self._sim_play_timer and self._sim_play_timer.isActive():
            self._sim_play_timer.stop()
            self.btn_sim_play.setText("▶ Replay")
        self.refresh()

    # ── Global Controls ─────────────────────────────────────────────────────

    def _toggle_aegismind(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        new_state = not am.is_enabled()
        if not self.main_win.authorize_admin_change(f"{'enable' if new_state else 'pause'} AegisMind™ AI-Exploit Defense"):
            return
        am.set_enabled(new_state)
        if getattr(self.main_win, "profiles", None):
            self.main_win.profiles.update_settings({"aegismind_enabled": new_state})
        if new_state and not am.is_running():
            am.start()
        self.main_win.fw_logger.log_event("aegismind_toggled", "info", f"AegisMind™ {'Enabled' if new_state else 'Paused'}")
        self._invalidate_render()
        self.refresh()

    def _toggle_autocontain(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        new_val = not am.is_auto_contain_enabled()
        if not self.main_win.authorize_admin_change(f"{'enable' if new_val else 'disable'} AegisMind™ auto-containment"):
            return
        am.set_auto_contain(new_val)
        if getattr(self.main_win, "profiles", None):
            self.main_win.profiles.update_settings({"aegismind_auto_contain": new_val})
        self._invalidate_render("clusters")
        self.refresh()

    def _toggle_training(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        new_val = not am.is_training_mode()
        lbl = "Training Sandbox (Audit-Only)" if new_val else "Active Autonomous Guard"
        if not self.main_win.authorize_admin_change(f"switch AegisMind™ to {lbl}"):
            return
        am.set_training_mode(new_val)
        if getattr(self.main_win, "profiles", None):
            self.main_win.profiles.update_settings({"aegismind_training_mode": new_val})
        self._invalidate_render("clusters", "events")
        self.refresh()

    def _toggle_autolearn(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        new_val = not am.is_auto_learn_enabled()
        if not self.main_win.authorize_admin_change(f"{'enable' if new_val else 'disable'} AegisMind™ continuous AI learning"):
            return
        am.set_auto_learn(new_val)
        if getattr(self.main_win, "profiles", None):
            self.main_win.profiles.update_settings({"aegismind_auto_learn": new_val})
        self.refresh()

    def _toggle_stackwalk(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        st = am.get_stats()
        new_val = not bool(st.get("enable_stackwalk", True))
        if not self.main_win.authorize_admin_change(f"{'enable' if new_val else 'disable'} AegisMind™ call-stack auditor"):
            return
        am.set_stackwalk_enabled(new_val)
        if getattr(self.main_win, "profiles", None):
            self.main_win.profiles.update_settings({"aegismind_stackwalk_enabled": new_val})
        self._invalidate_render("sensors")
        self.refresh()

    def _toggle_decoy(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        st = am.get_stats()
        new_val = not bool(st.get("enable_localhost_decoy", True))
        if not self.main_win.authorize_admin_change(f"{'enable' if new_val else 'disable'} AegisMind™ Phantom localhost decoy"):
            return
        am.set_localhost_decoy_enabled(new_val)
        if getattr(self.main_win, "profiles", None):
            self.main_win.profiles.update_settings({"aegismind_localhost_decoy": new_val})
        self._invalidate_render("sensors")
        self.refresh()

    # ── Refresh Orchestrator ────────────────────────────────────────────────

    def _sync_sim_ctrl_theme(self) -> None:
        if not HAS_PYQT6 or not hasattr(self, "_sim_ctrl_w"):
            return
        pal = _get_palette(self.main_win)
        key = (pal["surface"], pal["border"], pal["text"])
        if getattr(self, "_last_sim_ctrl_theme_key", None) == key:
            return
        self._last_sim_ctrl_theme_key = key
        self._sim_ctrl_scroll.setStyleSheet(
            f"QScrollArea {{ background-color: {pal['surface']}; border: 1px solid {pal['border']}; border-radius: 8px; }}"
        )
        self._sim_ctrl_w.setStyleSheet(
            f"QWidget#SimCtrlPane {{ background-color: {pal['surface']}; color: {pal['text']}; }}"
            f"QWidget#SimCtrlPane QCheckBox {{ color: {pal['text']}; background: transparent; }}"
            f"QWidget#SimCtrlPane QLabel {{ color: {pal['text']}; background: transparent; }}"
        )

    def refresh(self) -> None:
        if not HAS_PYQT6:
            return
        self._sync_sim_ctrl_theme()
        am = self._get_aegismind()
        if not am:
            self.lbl_state_line.setText("AegisMind™ engine not initialized.")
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
        set_text_if_changed(
            self.lbl_state_line,
            f"State: {state_str}  •  Phantom Decoy: 127.0.0.1:{decoy_port}  •  "
            f"Assessments: {st.get('brain_total_assessments', 0):,}  •  Recalls: {st.get('brain_total_recalls', 0):,}  •  "
            f"Causal Edges: {st.get('brain_causal_transitions', 0)}",
        )
        set_text_if_changed(self.btn_toggle, "Pause" if enabled else "Enable")
        set_text_if_changed(self.btn_autocontain, f"Contain: {'ON' if auto_contain else 'OFF'}")
        set_text_if_changed(self.btn_training, "Sandbox" if training_mode else "Guard")
        set_text_if_changed(self.btn_autolearn, f"Learn: {'ON' if auto_learn else 'OFF'}")
        traps_on = bool(st.get("brain_traps_enabled", False))
        traps_cnt = int(st.get("brain_managed_ports_count", 0)) + int(st.get("brain_managed_canaries_count", 0))
        set_text_if_changed(
            self.btn_hdr_traps,
            f"🪤 Traps: ON ({traps_cnt})" if traps_on else "🪤 Traps: OFF",
        )
        repolish_widget(self.btn_hdr_traps, "suggested-action" if traps_on else "")

        # Update live warning banner across all tabs
        pal = _get_palette(self.main_win)
        unack_warns = am.get_warnings(limit=10, unack_only=True) if hasattr(am, "get_warnings") else []
        if unack_warns:
            latest = unack_warns[0]
            sev = str(latest.get("severity") or "warning").lower()
            bg_hex = pal["danger_soft"] if sev == "critical" else pal["warn_soft"]
            bd_hex = pal["danger"] if sev == "critical" else pal["warn"]
            warn_key = (bg_hex, bd_hex, pal["text"])
            if getattr(self, "_last_warn_banner_style_key", None) != warn_key:
                self._last_warn_banner_style_key = warn_key
                self.warn_banner.setStyleSheet(
                    f"QFrame#AegisWarnBanner {{ background-color: {bg_hex}; border: 1px solid {bd_hex}; border-radius: 7px; }}"
                    f"QFrame#AegisWarnBanner QLabel {{ color: {pal['text']}; background: transparent; }}"
                )
            extra = f" (+{len(unack_warns) - 1} more)" if len(unack_warns) > 1 else ""
            self.lbl_warn_banner.setText(
                f"[{latest.get('time_str', '')}] {latest.get('title', '')}{extra}  —  {latest.get('action_taken', '')}"
            )
            self.warn_banner.setVisible(True)
        else:
            self.warn_banner.setVisible(False)
        if hasattr(self.main_win, "sync_aegismind_warning_badge"):
            self.main_win.sync_aegismind_warning_badge()

        set_text_if_changed(self.kpi_threats, f"{st.get('elevated_clusters', 0)} / {st.get('contained_clusters', 0)}")
        set_text_if_changed(self.kpi_memory, f"{st.get('brain_total_concepts', 0)} / {st.get('brain_total_episodes', 0)}")
        set_text_if_changed(self.kpi_dna, str(st.get("brain_dna_profiles", 0)))
        set_text_if_changed(self.kpi_precision, f"{st.get('brain_policy_precision_pct', 100.0)}%")
        set_text_if_changed(self.kpi_sensors, f"{st.get('indirect_syscalls_caught', 0)} / {st.get('phantom_hits', 0)}")

        idx = self.tabs.currentIndex()
        if idx == 0:
            self._refresh_observatory()
        elif idx == 1:
            self._refresh_advisor()
        elif idx == 3:
            self._refresh_brain()
        elif idx == 4:
            self._refresh_dna()
        elif idx == 5:
            self._refresh_sensors()
        elif idx == 6:
            self._refresh_symbiosis()

    def _refresh_observatory(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        graph = am.get_causal_graph()
        sensor_sum = am.get_sensor_telemetry_summary()
        self.causal_canvas.set_graph_data(graph, sensor_sum.get("phase_active_clusters") or {})
        if self.tabs.currentIndex() == 0 and self.isVisible():
            self.causal_canvas.set_animation_active(True)

        clusters = am.get_active_clusters(limit=60, min_score=0.15)
        if self._phase_filter:
            clusters = [c for c in clusters if self._phase_filter in (c.get("active_phases") or [])]
        self._cached_clusters = clusters

        cl_sig = (
            self._phase_filter,
            tuple(
                (
                    c.get("cluster_id"), c.get("convergence_score"), c.get("ai_threat_pct"),
                    c.get("contained"), c.get("signals_count"), c.get("recommended_action"),
                    c.get("predicted_next_phase"),
                )
                for c in clusters
            ),
        )
        if self._should_render("clusters", cl_sig):
            def _pop():
                self.table_clusters.setRowCount(len(clusters))
                for r, c in enumerate(clusters):
                    pred = c.get("predicted_next_phase") or "—"
                    if pred != "—":
                        pred = f"{_short_phase(pred)} ({int(float(c.get('predicted_next_prob', 0.0)) * 100)}%)"
                    state_lbl = (
                        "FROZEN" if c.get("contained")
                        else f"{c.get('verdict', 'TRACK')} / {c.get('recommended_action', 'OBSERVE')}"
                    )
                    phs = ", ".join(_PHASE_META.get(p, (p,))[0] for p in (c.get("active_phases") or []))
                    self.table_clusters.setItem(r, 0, QTableWidgetItem(f"{c.get('root_name', '?')} ({c.get('root_pid', 0)})"))
                    self.table_clusters.setItem(r, 1, QTableWidgetItem(f"{float(c.get('convergence_score', 0.0)):.2f} | {c.get('ai_threat_pct', 0)}%"))
                    self.table_clusters.setItem(r, 2, QTableWidgetItem(pred))
                    self.table_clusters.setItem(r, 3, QTableWidgetItem(phs))
                    self.table_clusters.setItem(r, 4, QTableWidgetItem(state_lbl))
                    self.table_clusters.setItem(r, 5, QTableWidgetItem(str(c.get("cluster_id", ""))))
            self._with_preserved_scroll(self.table_clusters, _pop)

        # Keep canvas focus synced to currently selected cluster
        focus_cl = next((c for c in clusters if c.get("cluster_id") == self._selected_cluster_id), None)
        if focus_cl is None and clusters:
            focus_cl = clusters[0]
        self.causal_canvas.set_focus_cluster(focus_cl)
        if focus_cl is not None:
            self._render_cluster_forensics(str(focus_cl.get("cluster_id") or ""))
        else:
            if self._should_render("forensics", ("empty",)):
                self.lbl_forensics_title.setText("Cluster Causal Forensics")
                self.txt_forensics.setPlainText("No elevated lineage clusters right now. Use the Time-Machine Lab to simulate attacks, test commands, or inspect past episodes.")

        # Event stream
        sev_flt = self.combo_ev_sev.currentText() if hasattr(self, "combo_ev_sev") else "All Severities"
        events = am.get_recent_events(limit=80)
        if self._phase_filter:
            events = [e for e in events if self._phase_filter in (e.get("phases") or [])]
        if sev_flt != "All Severities":
            events = [e for e in events if str(e.get("severity", "")).upper() == sev_flt]

        ev_sig = (
            self._phase_filter, sev_flt,
            tuple((e.get("event_id"), e.get("action_taken"), e.get("ai_threat_pct")) for e in events),
        )
        if self._should_render("events", ev_sig):
            def _pop_ev():
                self.table_events.setRowCount(len(events))
                for r, e in enumerate(events):
                    phs = ", ".join(_PHASE_META.get(p, (p,))[0] for p in (e.get("phases") or [])) or str(e.get("signal_type", ""))
                    if e.get("predicted_next_phase"):
                        phs = f"{phs} → {_short_phase(e['predicted_next_phase'])}"
                    sev = str(e.get("severity") or "INFO").upper()
                    det = str(e.get("details", ""))
                    if e.get("ai_reasoning"):
                        det = f"{det} [AI {e.get('ai_threat_pct', 0)}%: {e.get('ai_reasoning')}]"
                    ts_item = QTableWidgetItem(str(e.get("timestamp_str", "")))
                    ts_item.setData(Qt.ItemDataRole.UserRole, str(e.get("event_id", "")))
                    sev_item = QTableWidgetItem(sev)
                    if sev == "CRITICAL":
                        sev_item.setForeground(QColor("#f85149"))
                    elif sev == "WARNING":
                        sev_item.setForeground(QColor("#f59e0b"))
                    self.table_events.setItem(r, 0, ts_item)
                    self.table_events.setItem(r, 1, QTableWidgetItem(phs))
                    self.table_events.setItem(r, 2, sev_item)
                    self.table_events.setItem(r, 3, QTableWidgetItem(f"{e.get('process_name', '')} ({e.get('pid', 0)})"))
                    self.table_events.setItem(r, 4, QTableWidgetItem(str(e.get("action_taken", ""))))
                    self.table_events.setItem(r, 5, QTableWidgetItem(det))
            self._with_preserved_scroll(self.table_events, _pop_ev)

    def _on_phase_filter_clicked(self, phase: str) -> None:
        self._phase_filter = phase or ""
        self.causal_canvas.set_filter_phase(self._phase_filter)
        if self._phase_filter:
            self.lbl_phase_flt.setText(f"• Filter: {_short_phase(self._phase_filter)}")
            self.btn_clear_phase.setVisible(True)
        else:
            self.lbl_phase_flt.setText("")
            self.btn_clear_phase.setVisible(False)
        self._invalidate_render("clusters", "events")
        self._refresh_observatory()

    def _get_selected_cluster_id(self) -> str:
        row = self.table_clusters.currentRow()
        if row < 0:
            return ""
        item = self.table_clusters.item(row, 5)
        return item.text().strip() if item else ""

    def _on_cluster_selected(self) -> None:
        cid = self._get_selected_cluster_id()
        self._selected_cluster_id = cid
        focus_cl = next((c for c in self._cached_clusters if c.get("cluster_id") == cid), None)
        self.causal_canvas.set_focus_cluster(focus_cl)
        if cid:
            self._render_cluster_forensics(cid)

    def _render_cluster_forensics(self, cluster_id: str) -> None:
        am = self._get_aegismind()
        if not am:
            return
        foren = am.get_cluster_forensics(cluster_id)
        if not foren:
            if self._should_render("forensics", ("missing", cluster_id)):
                self.lbl_forensics_title.setText("Cluster Causal Forensics")
                self.txt_forensics.setPlainText("Cluster is no longer active.")
            return
        cl = foren["cluster"]
        exp = foren["explanation"]
        foren_sig = (
            cluster_id,
            cl.get("verdict"),
            cl.get("convergence_score"),
            cl.get("contained"),
            exp.get("threat_pct"),
            exp.get("recommended_action"),
            len(foren.get("timeline") or []),
            tuple(exp.get("top_factors") or []),
            tuple(foren.get("remote_ips") or []),
        )
        if not self._should_render("forensics", foren_sig):
            return
        self.lbl_forensics_title.setText(
            f"Forensics: {cl.get('root_name', '?')} (PID {cl.get('root_pid', 0)})  •  AI {exp.get('threat_pct', 0)}% ({exp.get('recommended_action', 'OBSERVE')})"
        )
        cont_pct = int(round(float(exp.get("containment_confidence", 0.0) or 0.0) * 100.0))
        mitre_list = list(exp.get("mitre_techniques") or [])
        lines = [
            f"Verdict: {cl.get('verdict')}   |   Convergence: {cl.get('convergence_score')}   |   Logit: {exp.get('total_logit', 0):+.2f}   |   DNA Z: {exp.get('dna_anomaly_z', 0.0):.2f}σ",
            f"Policy Context: {exp.get('policy_context_key', '—')}   |   RL Bias: {exp.get('policy_bias', 0.0):+.3f}   |   Contain Conf: {cont_pct}%",
        ]
        if mitre_list:
            lines.append(f"MITRE ATT&CK: {', '.join(mitre_list)} ({', '.join(exp.get('mitre_tactics') or [])})")
        if cl.get("predicted_next_phase"):
            lines.append(f"Predicted Next: {_short_phase(cl['predicted_next_phase'])} ({int(float(cl.get('predicted_next_prob', 0)) * 100)}%) | Escalation Risk: {int(float(cl.get('escalation_risk', 0)) * 100)}%")
        if cl.get("recalled_episode_id"):
            lines.append(f"Episodic Recall: {cl.get('recalled_label', '').upper()} ({int(float(cl.get('recalled_similarity', 0)) * 100)}%) — {cl.get('recalled_summary', '')}")
        if cl.get("frozen_pids") or cl.get("blocked_ips") or cl.get("quarantined_files"):
            lines.append(
                f"Containment: frozen={cl.get('frozen_pids') or []} | blocked_ips={cl.get('blocked_ips') or []} | quarantined={len(cl.get('quarantined_files') or [])}"
            )
        if foren.get("remote_ips"):
            lines.append(f"Remote IPs: {', '.join(foren['remote_ips'][:8])}")
        lines.append("\n── Process Subtree ──")
        for pn in (foren.get("process_tree") or [])[:12]:
            flag = " [ROOT]" if pn["is_root"] else ""
            frz = " [FROZEN]" if pn["frozen"] else ""
            lines.append(f"  PID {pn['pid']:<6} {pn['name']}{flag}{frz}  {pn['exe']}")
        lines.append("\n── Top Bayesian Reasoning ──")
        for fac in (exp.get("top_factors") or ["No elevated factors"])[:6]:
            lines.append(f"  • {fac}")
        lines.append(f"\n── Signal Timeline ({len(foren.get('timeline') or [])} events) ──")
        for s in (foren.get("timeline") or [])[-16:]:
            lines.append(f"  [{s['time_str']}] {_PHASE_META.get(s['phase'], (s['phase'],))[0]} w={s['weight']:.2f} {s['signal_type']} (PID {s['pid']}) — {s['details']}")
        vbar = self.txt_forensics.verticalScrollBar()
        vpos = vbar.value() if vbar else 0
        self.txt_forensics.setPlainText("\n".join(lines))
        if vbar:
            vbar.setValue(min(vpos, vbar.maximum()))

    # ── Cluster & Event Actions ─────────────────────────────────────────────

    def _deep_inspect_cluster(self) -> None:
        am = self._get_aegismind()
        cid = self._get_selected_cluster_id()
        if not am or not cid:
            QMessageBox.information(self, "Select Cluster", "Select a cluster row first.")
            return
        ok, msg = am.inspect_cluster_deeply(cid)
        QMessageBox.information(self, "AegisMind™ Deep Inspection", msg if ok else f"Notice: {msg}")
        self._invalidate_render("clusters", "events")
        self._refresh_observatory()

    def _confirm_cluster_threat(self) -> None:
        am = self._get_aegismind()
        cid = self._get_selected_cluster_id()
        if not am or not cid:
            QMessageBox.information(self, "Select Cluster", "Select a cluster row first.")
            return
        if not self.main_win.authorize_admin_change(f"confirm threat and contain AegisMind™ cluster {cid}"):
            return
        ok, msg = am.confirm_threat(cluster_id=cid, contain=True, quarantine=False)
        QMessageBox.information(self, "AegisMind™ Threat Learned", msg if ok else f"Notice: {msg}")
        self._invalidate_render()
        self.refresh()

    def _contain_cluster(self) -> None:
        am = self._get_aegismind()
        cid = self._get_selected_cluster_id()
        if not am or not cid:
            QMessageBox.information(self, "Select Cluster", "Select a cluster row first.")
            return
        if not self.main_win.authorize_admin_change(f"freeze and contain AegisMind™ cluster {cid}"):
            return
        ok, msg = am.contain_cluster_now(cid)
        QMessageBox.information(self, "AegisMind™ Containment", msg if ok else f"Notice: {msg}")
        self._invalidate_render("clusters", "events")
        self._refresh_observatory()

    def _release_cluster(self) -> None:
        am = self._get_aegismind()
        cid = self._get_selected_cluster_id()
        if not am or not cid:
            QMessageBox.information(self, "Select Cluster", "Select a cluster row first.")
            return
        if not self.main_win.authorize_admin_change(f"release and train-safe AegisMind™ cluster {cid}"):
            return
        ok, msg = am.release_contained_cluster(cid, allowlist=True)
        QMessageBox.information(self, "AegisMind™ Cluster Release", msg if ok else f"Notice: {msg}")
        self._invalidate_render()
        self.refresh()

    def _train_event_safe(self) -> None:
        am = self._get_aegismind()
        row = self.table_events.currentRow()
        if not am or row < 0:
            QMessageBox.information(self, "Select Event", "Select an event row first.")
            return
        evt_id = str((self.table_events.item(row, 0).data(Qt.ItemDataRole.UserRole) if self.table_events.item(row, 0) else "") or "")
        if not evt_id or not self.main_win.authorize_admin_change("train AegisMind™ event as safe"):
            return
        ok, msg = am.train_event_safe(event_id=evt_id)
        QMessageBox.information(self, "AegisMind™ Safe Training", msg if ok else f"Notice: {msg}")
        self._invalidate_render()
        self.refresh()

    def _confirm_event_threat(self) -> None:
        am = self._get_aegismind()
        row = self.table_events.currentRow()
        if not am or row < 0:
            QMessageBox.information(self, "Select Event", "Select an event row first.")
            return
        evt_id = str((self.table_events.item(row, 0).data(Qt.ItemDataRole.UserRole) if self.table_events.item(row, 0) else "") or "")
        if not evt_id or not self.main_win.authorize_admin_change("confirm event as threat and teach AegisMind™"):
            return
        ok, msg = am.confirm_threat(event_id=evt_id, contain=True)
        QMessageBox.information(self, "AegisMind™ Threat Confirmed", msg if ok else f"Notice: {msg}")
        self._invalidate_render()
        self.refresh()

    def _clear_telemetry(self) -> None:
        am = self._get_aegismind()
        if not am or not self.main_win.authorize_admin_change("reset AegisMind™ telemetry"):
            return
        am.clear_telemetry()
        self._invalidate_render()
        self.refresh()

    # ── Time-Machine Lab Logic ──────────────────────────────────────────────

    def _on_scenario_combo_changed(self, idx: int) -> None:
        if idx < 0:
            return
        sid = str(self.combo_scenario.itemData(idx) or "")
        sc = next((s for s in _SCENARIO_PRESETS if s["id"] == sid), None)
        if sc:
            self._load_scenario_preset(sc)

    def _clear_sim_signal_checks(self) -> None:
        self._sim_signal_checks = []
        while self._sim_sigs_host.count():
            item = self._sim_sigs_host.takeAt(0)
            w = item.widget()
            if w is not None:
                w.hide()
                w.setParent(None)
                w.deleteLater()

    def _populate_sim_signal_checks(self, signals: List[Dict[str, Any]]) -> None:
        self._clear_sim_signal_checks()
        self._sim_signals = list(signals)
        for s in self._sim_signals:
            ph_s = _PHASE_META.get(s.get("phase", ""), (s.get("phase", "?"),))[0]
            chk = QCheckBox(f"[{ph_s}] {s.get('signal_type', '?')} (w={float(s.get('weight', 0.35)):.2f})")
            chk.setChecked(True)
            chk.setToolTip(str(s.get("details") or ""))
            chk.toggled.connect(lambda _v: self._run_sim_evaluation(reset_baseline=False))
            self._sim_sigs_host.addWidget(chk)
            self._sim_signal_checks.append((chk, s))

    def _apply_env_to_controls(self, env: Dict[str, Any]) -> None:
        for key, chk in self._env_checks.items():
            chk.setChecked(bool(env.get(key, False)))
        self.spin_sim_ips.setValue(int(env.get("remote_ip_count", 0) or 0))
        self.spin_sim_spawn.setValue(int(round(float(env.get("spawn_rate", 0.0) or 0.0))))

    def _load_scenario_preset(self, sc: Dict[str, Any]) -> None:
        self._sim_suppress_eval = True
        try:
            self._sim_loaded_source = sc["label"]
            self._sim_proc_name = sc.get("process_name", "unknown")
            self._sim_root_name = sc.get("root_name", self._sim_proc_name)
            self._sim_exe_path = sc.get("exe_path", "")
            self._sim_ports = list((sc.get("env") or {}).get("remote_ports") or [])
            self._sim_motifs_extra: List[str] = []
            self.txt_sim_input.setText(sc.get("command_or_path", ""))
            self._apply_env_to_controls(sc.get("env") or {})
            self._populate_sim_signal_checks(sc.get("signals") or [])
        finally:
            self._sim_suppress_eval = False
        self._run_sim_evaluation(reset_baseline=True)

    def _load_selected_cluster_into_tm(self) -> None:
        am = self._get_aegismind()
        cid = self._get_selected_cluster_id()
        if not am or not cid:
            QMessageBox.information(self, "Select Cluster", "Select a live cluster row first.")
            return
        foren = am.get_cluster_forensics(cid)
        if not foren:
            return
        cl = foren["cluster"]
        self._sim_suppress_eval = True
        try:
            self._sim_loaded_source = f"Live Cluster {cl.get('root_name')} (PID {cl.get('root_pid')})"
            self._sim_proc_name = cl.get("root_name", "unknown")
            self._sim_root_name = cl.get("root_name", "unknown")
            self._sim_exe_path = cl.get("root_exe", "")
            self._sim_ports = list((foren.get("env") or {}).get("remote_ports") or [])
            self._sim_motifs_extra = list(foren.get("recent_motifs") or [])
            cmd = " ".join(str(x) for x in (foren.get("cmdline") or []))
            self.txt_sim_input.setText(cmd)
            self._apply_env_to_controls(foren.get("env") or {})
            self._populate_sim_signal_checks(foren.get("timeline") or [])
        finally:
            self._sim_suppress_eval = False
        self._run_sim_evaluation(reset_baseline=True)
        self.tabs.setCurrentIndex(2)

    def _load_selected_episode_into_tm(self) -> None:
        am = self._get_aegismind()
        row = self.table_episodes.currentRow()
        if not am or row < 0:
            QMessageBox.information(self, "Select Episode", "Select an episode row first.")
            return
        ep_item = self.table_episodes.item(row, 6)
        ep_id = ep_item.text().strip() if ep_item else ""
        ep = am.get_episode_details(ep_id) if ep_id else None
        if not ep:
            return
        self._sim_suppress_eval = True
        try:
            self._sim_loaded_source = f"Episode {ep_id[:10]} ({ep.get('label')})"
            self._sim_proc_name = ep.get("root_name", "unknown")
            self._sim_root_name = ep.get("root_name", "unknown")
            self._sim_exe_path = ""
            self._sim_ports = list(ep.get("ports") or [])
            self._sim_motifs_extra = list(ep.get("motifs") or [])
            self.txt_sim_input.setText("")
            self._apply_env_to_controls({
                "auto_contain": True,
                "remote_ip_count": len(ep.get("remote_ips") or []),
            })
            phs = ep.get("phases") or ["P1_RECON_PROBE"]
            sigs = [
                {
                    "signal_type": sig_name,
                    "phase": phs[min(i, len(phs) - 1)],
                    "weight": 0.45,
                    "time_str": f"ep+{i}",
                    "details": f"Recalled from episode {ep_id}",
                }
                for i, sig_name in enumerate(ep.get("signals") or [])
            ]
            self._populate_sim_signal_checks(sigs)
        finally:
            self._sim_suppress_eval = False
        self._run_sim_evaluation(reset_baseline=True)
        self.tabs.setCurrentIndex(2)

    def _pick_file_for_tm(self) -> None:
        path, _ = QFileDialog.getOpenFileName(
            self, "Select Script or Executable to Analyze", "", "Scripts & Binaries (*.exe *.ps1 *.py *.js *.bat *.cmd *.vbs);;All Files (*)"
        )
        if path:
            self.txt_sim_input.setText(path)
            self._evaluate_custom_input_in_tm()

    def _evaluate_custom_input_in_tm(self) -> None:
        am = self._get_aegismind()
        raw = self.txt_sim_input.text().strip()
        if not am or not raw:
            return
        sim = am.simulate_counterfactual(
            command_or_path=raw,
            is_signed=self._env_checks["is_signed"].isChecked(),
            is_staging=self._env_checks["is_staging"].isChecked(),
            is_shared_interpreter=self._env_checks["is_shared_interpreter"].isChecked(),
            is_browser=self._env_checks["is_browser"].isChecked(),
            is_gaming=self._env_checks["is_gaming"].isChecked(),
            is_protected=self._env_checks["is_protected"].isChecked(),
            has_cross_engine=self._env_checks["has_cross_engine"].isChecked(),
            training_mode=self._env_checks["training_mode"].isChecked(),
            auto_contain=self._env_checks["auto_contain"].isChecked(),
            can_quarantine_file=self._env_checks["can_quarantine_file"].isChecked(),
            remote_ip_count=self.spin_sim_ips.value(),
            spawn_rate=float(self.spin_sim_spawn.value()),
            compute_ablations=True,
            compute_replay=True,
        )
        self._sim_suppress_eval = True
        try:
            self._sim_loaded_source = raw[:48]
            self._sim_exe_path = raw if sim.get("is_file") else ""
            self._sim_proc_name = os.path.basename(raw).lower() if sim.get("is_file") else (raw.split()[0].lower() if raw.split() else "unknown")
            self._sim_root_name = self._sim_proc_name
            self._sim_motifs_extra = []
            self._populate_sim_signal_checks(sim.get("signals_evaluated") or [])
        finally:
            self._sim_suppress_eval = False
        self._run_sim_evaluation(reset_baseline=True)

    def _set_all_sim_signals(self, checked: bool) -> None:
        self._sim_suppress_eval = True
        try:
            for chk, _ in self._sim_signal_checks:
                chk.setChecked(checked)
        finally:
            self._sim_suppress_eval = False
        self._run_sim_evaluation(reset_baseline=False)

    def _lock_sim_baseline(self) -> None:
        self._run_sim_evaluation(reset_baseline=True)

    def _run_sim_evaluation(self, reset_baseline: bool = False) -> None:
        if self._sim_suppress_eval:
            return
        am = self._get_aegismind()
        if not am:
            return
        active_sigs = [sig for chk, sig in self._sim_signal_checks if chk.isChecked()]
        sim = am.simulate_counterfactual(
            command_or_path=self.txt_sim_input.text().strip(),
            process_name=getattr(self, "_sim_proc_name", "unknown"),
            root_name=getattr(self, "_sim_root_name", "unknown"),
            exe_path=getattr(self, "_sim_exe_path", ""),
            signals=active_sigs,
            motifs_extra=getattr(self, "_sim_motifs_extra", []),
            remote_ports=getattr(self, "_sim_ports", []),
            remote_ip_count=self.spin_sim_ips.value(),
            spawn_rate=float(self.spin_sim_spawn.value()),
            is_signed=self._env_checks["is_signed"].isChecked(),
            is_staging=self._env_checks["is_staging"].isChecked(),
            is_shared_interpreter=self._env_checks["is_shared_interpreter"].isChecked(),
            is_browser=self._env_checks["is_browser"].isChecked(),
            is_gaming=self._env_checks["is_gaming"].isChecked(),
            is_protected=self._env_checks["is_protected"].isChecked(),
            has_cross_engine=self._env_checks["has_cross_engine"].isChecked(),
            training_mode=self._env_checks["training_mode"].isChecked(),
            auto_contain=self._env_checks["auto_contain"].isChecked(),
            can_quarantine_file=self._env_checks["can_quarantine_file"].isChecked(),
            compute_ablations=True,
            compute_replay=True,
        )
        res = sim["result"]
        if reset_baseline or self._sim_baseline_result is None:
            self._sim_baseline_result = dict(res)

        pct = int(res.get("threat_pct", 0))
        act = str(res.get("recommended_action", "OBSERVE"))
        pal = _get_palette(self.main_win)
        v_col = pal[_action_color_key(act)]
        self.lbl_sim_verdict.setStyleSheet(f"font-size: 14px; font-weight: bold; color: {v_col};")
        self.lbl_sim_verdict.setText(f"AI Verdict: {pct}% → {act}")

        bp = int(self._sim_baseline_result.get("threat_pct", pct))
        ba = str(self._sim_baseline_result.get("recommended_action", act))
        diff = pct - bp
        if diff == 0 and act == ba:
            self.lbl_sim_delta.setText(f"Baseline: {bp}% ({ba}) — unmodified")
        else:
            flip = "  ⚡ ACTION FLIPPED!" if act != ba else ""
            self.lbl_sim_delta.setText(f"vs Baseline {bp}% ({ba}): {diff:+d}%{flip}")

        tp = sim.get("tipping_point")
        if tp:
            verb = f"FLIPS → {tp['new_action']}" if tp["flips_action"] else f"→ {tp['new_action']}"
            self.lbl_sim_tipping.setText(
                f"Tipping Point: Removing {tp['item']} drops AI risk by {abs(int(tp['delta_pct']))}% ({pct}% → {tp['new_pct']}% {verb})"
            )
        else:
            self.lbl_sim_tipping.setText("Tipping Point: No single signal removal meaningfully shifts this verdict.")

        self.waterfall_widget.set_data(res, baseline=self._sim_baseline_result)

        abls = sim.get("ablations") or []
        self.table_ablations.setRowCount(len(abls))
        for r, a in enumerate(abls):
            d_item = QTableWidgetItem(f"{int(a['delta_pct']):+d}% ({a['new_pct']}%)")
            d_item.setForeground(QColor(pal["safe"] if a["delta_pct"] < 0 else pal["muted"]))
            flip_item = QTableWidgetItem("YES ⚡" if a["flips_action"] else "No")
            if a["flips_action"]:
                flip_item.setForeground(QColor(pal["warn"]))
            self.table_ablations.setItem(r, 0, QTableWidgetItem(str(a["item"])))
            self.table_ablations.setItem(r, 1, QTableWidgetItem(_short_phase(a["phase"]) if a["phase"] else "motif"))
            self.table_ablations.setItem(r, 2, d_item)
            self.table_ablations.setItem(r, 3, QTableWidgetItem(str(a["new_action"])))
            self.table_ablations.setItem(r, 4, flip_item)

        self._sim_replay_steps = list(sim.get("timeline_replay") or [])
        self.slider_replay.blockSignals(True)
        self.slider_replay.setMaximum(max(0, len(self._sim_replay_steps) - 1))
        self.slider_replay.setValue(max(0, len(self._sim_replay_steps) - 1))
        self.slider_replay.blockSignals(False)
        self.replay_chart.set_replay(self._sim_replay_steps, max(0, len(self._sim_replay_steps) - 1))
        self._update_scrub_label(max(0, len(self._sim_replay_steps) - 1))

    def _update_scrub_label(self, idx: int) -> None:
        if not self._sim_replay_steps:
            self.lbl_scrub_step.setText("Step 0/0")
            return
        cur = self._sim_replay_steps[max(0, min(idx, len(self._sim_replay_steps) - 1))]
        self.lbl_scrub_step.setText(f"Step {cur['step']}/{cur['total_steps']} ({cur['threat_pct']}%)")

    def _on_replay_slider_changed(self, val: int) -> None:
        self.replay_chart.set_index(val)
        self._update_scrub_label(val)

    def _on_replay_chart_clicked(self, idx: int) -> None:
        self.slider_replay.blockSignals(True)
        self.slider_replay.setValue(idx)
        self.slider_replay.blockSignals(False)
        self._update_scrub_label(idx)

    def _toggle_sim_playback(self) -> None:
        if not self._sim_play_timer or not self._sim_replay_steps:
            return
        if self._sim_play_timer.isActive():
            self._sim_play_timer.stop()
            self.btn_sim_play.setText("▶ Replay")
        else:
            if self.slider_replay.value() >= len(self._sim_replay_steps) - 1:
                self.slider_replay.setValue(0)
            self._sim_play_timer.start()
            self.btn_sim_play.setText("⏸ Pause")

    def _on_sim_play_tick(self) -> None:
        nxt = self.slider_replay.value() + 1
        if nxt >= len(self._sim_replay_steps):
            self._sim_play_timer.stop()
            self.btn_sim_play.setText("▶ Replay")
            return
        self.slider_replay.setValue(nxt)

    # ── Brain & Memory Tab ──────────────────────────────────────────────────

    def _refresh_brain(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        b = am.get_brain_overview()
        set_text_if_changed(
            self.lbl_brain_stats,
            f"Threat Concepts: {b.get('threat_concepts', 0)}  •  Safe Concepts: {b.get('safe_concepts', 0)}  •  "
            f"Episodes: {b.get('threat_episodes', 0)}T / {b.get('safe_episodes', 0)}S  •  "
            f"Causal Edges: {b.get('causal_transitions', 0)}  •  Policy Contexts: {b.get('policy_contexts', 0)}  •  "
            f"Precision: {b.get('policy_precision_pct', 100.0)}%",
        )

        flt_mode = self.combo_concept_flt.currentText()
        flt_txt = self.txt_concept_filter.text().strip().lower()
        raw_concepts = am.get_learned_concepts(limit=180)
        concepts = []
        for c in raw_concepts:
            fk = str(c.get("feature_key", "")).lower()
            src = str(c.get("source", "")).lower()
            pol = str(c.get("polarity", "")).upper()
            if flt_txt and flt_txt not in fk:
                continue
            if flt_mode == "THREAT" and pol != "THREAT":
                continue
            if flt_mode == "SAFE" and pol != "SAFE":
                continue
            if flt_mode == "Prior" and src != "prior":
                continue
            if flt_mode == "Learned" and src in ("prior", "consolidated_pattern"):
                continue
            if flt_mode == "Consolidated" and src != "consolidated_pattern":
                continue
            concepts.append(c)
        self.concept_spectrum.set_concepts(concepts)

        c_sig = (flt_mode, flt_txt, tuple((c.get("feature_key"), c.get("log_odds"), c.get("hit_count")) for c in concepts[:120]))
        if self._should_render("concepts", c_sig):
            def _pop_c():
                shown = concepts[:120]
                self.table_concepts.setRowCount(len(shown))
                for r, c in enumerate(shown):
                    pol = str(c.get("polarity", ""))
                    p_item = QTableWidgetItem(pol)
                    p_item.setForeground(QColor("#f85149" if pol == "THREAT" else "#10b981"))
                    self.table_concepts.setItem(r, 0, QTableWidgetItem(str(c.get("feature_key", ""))))
                    self.table_concepts.setItem(r, 1, p_item)
                    self.table_concepts.setItem(r, 2, QTableWidgetItem(f"{float(c.get('log_odds', 0.0)):+.2f}"))
                    self.table_concepts.setItem(r, 3, QTableWidgetItem(f"{float(c.get('threat_weight', 0.0)):.2f}"))
                    self.table_concepts.setItem(r, 4, QTableWidgetItem(f"{float(c.get('safe_weight', 0.0)):.2f}"))
                    self.table_concepts.setItem(r, 5, QTableWidgetItem(f"{c.get('hit_count', 0)} ({c.get('source', '')})"))
            self._with_preserved_scroll(self.table_concepts, _pop_c)

        eps = am.get_episodic_memory(limit=80)
        ep_sig = tuple((e.get("episode_id"), e.get("label"), e.get("recall_count")) for e in eps)
        if self._should_render("episodes", ep_sig):
            def _pop_ep():
                self.table_episodes.setRowCount(len(eps))
                for r, ep in enumerate(eps):
                    pm = ", ".join(_PHASE_META.get(p, (p,))[0] for p in (ep.get("phases") or []))
                    if ep.get("motifs"):
                        pm = f"{pm} | {','.join((ep.get('motifs') or [])[:3])}"
                    self.table_episodes.setItem(r, 0, QTableWidgetItem(f"{ep.get('label', '')} ({int(float(ep.get('confidence', 0)) * 100)}%)"))
                    self.table_episodes.setItem(r, 1, QTableWidgetItem(str(ep.get("root_name", ""))))
                    self.table_episodes.setItem(r, 2, QTableWidgetItem(pm))
                    self.table_episodes.setItem(r, 3, QTableWidgetItem(f"{ep.get('outcome', '')} / {ep.get('action_taken', '')}"))
                    self.table_episodes.setItem(r, 4, QTableWidgetItem(str(ep.get("recall_count", 0))))
                    self.table_episodes.setItem(r, 5, QTableWidgetItem(str(ep.get("summary", ""))))
                    self.table_episodes.setItem(r, 6, QTableWidgetItem(str(ep.get("episode_id", ""))))
            self._with_preserved_scroll(self.table_episodes, _pop_ep)

        pol_rows = am.get_policy_matrix(limit=100)
        p_sig = tuple((p["context_key"], p["action"], p["total_count"], p["avg_reward"]) for p in pol_rows)
        if self._should_render("policy", p_sig):
            def _pop_p():
                self.table_policy.setRowCount(len(pol_rows))
                for r, pr in enumerate(pol_rows):
                    self.table_policy.setItem(r, 0, QTableWidgetItem(pr["context_key"]))
                    self.table_policy.setItem(r, 1, QTableWidgetItem(pr["action"]))
                    self.table_policy.setItem(r, 2, QTableWidgetItem(f"{pr['successes']:.1f}"))
                    self.table_policy.setItem(r, 3, QTableWidgetItem(f"{pr['overrides']:.1f}"))
                    self.table_policy.setItem(r, 4, QTableWidgetItem(str(pr["total_count"])))
                    self.table_policy.setItem(r, 5, QTableWidgetItem(f"{pr['avg_reward']:+.2f}"))
                    self.table_policy.setItem(r, 6, QTableWidgetItem(f"{pr['policy_bias']:+.3f}"))
            self._with_preserved_scroll(self.table_policy, _pop_p)

    def _run_reflection(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        res = am.run_cognitive_reflection()
        self.lbl_reflection_banner.setText(
            f"✓ Sleep-cycle consolidation complete: synthesized {res.get('synthesized_patterns', 0)} compound motif patterns, "
            f"pruned {res.get('pruned_transient_tokens', 0)} stale transient tokens."
        )
        self.lbl_reflection_banner.setVisible(True)
        self._invalidate_render("concepts")
        self._refresh_brain()

    def _clear_brain(self) -> None:
        am = self._get_aegismind()
        if not am or not self.main_win.authorize_admin_change("reset AegisMind™ learned AI memory (keeping built-in priors)"):
            return
        am.clear_cognitive_memory(keep_priors=True)
        self._invalidate_render()
        self.refresh()

    def _export_knowledge(self) -> None:
        am = self._get_aegismind()
        if not am:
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

    def _import_knowledge(self) -> None:
        am = self._get_aegismind()
        if not am:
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
            self._invalidate_render()
            self.refresh()
            QMessageBox.information(self, "Knowledge Imported", msg)
        else:
            QMessageBox.warning(self, "Import Failed", msg)

    # ── DNA & Baselines Tab ─────────────────────────────────────────────────

    def _refresh_dna(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        dnas = am.get_entity_dna_profiles(limit=100)
        self._cached_dna = dnas
        d_sig = tuple((d.get("entity_key"), d.get("sample_count"), d.get("threat_hits")) for d in dnas)
        if self._should_render("dna", d_sig):
            def _pop_d():
                self.table_dna.setRowCount(len(dnas))
                for r, d in enumerate(dnas):
                    ports_s = ", ".join(str(p) for p in (d.get("top_ports") or [])) or "—"
                    self.table_dna.setItem(r, 0, QTableWidgetItem(str(d.get("display_name", ""))))
                    self.table_dna.setItem(r, 1, QTableWidgetItem(str(d.get("sample_count", 0))))
                    self.table_dna.setItem(r, 2, QTableWidgetItem(f"{d.get('clean_streak', 0)} / {d.get('threat_hits', 0)}"))
                    self.table_dna.setItem(r, 3, QTableWidgetItem(f"{d.get('spawn_mean', 0.0)} / H={d.get('ent_mean', 0.0)}"))
                    self.table_dna.setItem(r, 4, QTableWidgetItem(ports_s))
                    self.table_dna.setItem(r, 5, QTableWidgetItem(str(d.get("last_seen_str", ""))))
                    self.table_dna.setItem(r, 6, QTableWidgetItem(str(d.get("entity_key", ""))))
            self._with_preserved_scroll(self.table_dna, _pop_d)

        if self.table_dna.currentRow() < 0 and dnas:
            self._render_dna_details(dnas[0]["entity_key"])

        baselines = am.get_learned_baselines()
        b_sig = tuple((b.get("baseline_key"), b.get("trust_state"), b.get("sample_count")) for b in baselines)
        if self._should_render("baselines", b_sig):
            def _pop_b():
                self.table_baselines.setRowCount(len(baselines))
                for r, b in enumerate(baselines):
                    self.table_baselines.setItem(r, 0, QTableWidgetItem(str(b.get("display_name", ""))))
                    self.table_baselines.setItem(r, 1, QTableWidgetItem(str(b.get("trust_state", ""))))
                    self.table_baselines.setItem(r, 2, QTableWidgetItem(f"{float(b.get('confidence', 0.0)):.2f}"))
                    self.table_baselines.setItem(r, 3, QTableWidgetItem(str(b.get("sample_count", 0))))
                    self.table_baselines.setItem(r, 4, QTableWidgetItem(", ".join(b.get("learned_signals") or [])))
                    self.table_baselines.setItem(r, 5, QTableWidgetItem(str(b.get("baseline_key", ""))))
            self._with_preserved_scroll(self.table_baselines, _pop_b)

    def _on_dna_selected(self) -> None:
        row = self.table_dna.currentRow()
        if row < 0:
            return
        k_item = self.table_dna.item(row, 6)
        if k_item and k_item.text().strip():
            self._render_dna_details(k_item.text().strip())

    def _render_dna_details(self, entity_key: str) -> None:
        am = self._get_aegismind()
        if not am:
            return
        det = am.get_dna_profile_details(entity_key)
        self.dna_radar.set_profile(det, self._cached_dna)
        if not det:
            self.txt_dna_detail.clear()
            return
        ports_s = ", ".join(str(p) for p in (det.get("top_ports") or [])) or "none"
        tools_s = ", ".join(det.get("top_tools") or []) or "none"
        hrs = sorted((det.get("hours") or {}).items(), key=lambda kv: -int(kv[1]))[:6]
        hrs_s = ", ".join(f"{h}:00({c})" for h, c in hrs) or "none"
        self.txt_dna_detail.setPlainText(
            f"Entity: {det['display_name']}  ({det['sample_count']} samples, {det['clean_streak']} clean streak, {det['threat_hits']} threat hits)\n"
            f"Spawn Rate: {det['spawn_mean']:.2f} ± {det['spawn_std']:.2f}   |   Cmd Entropy: {det['ent_mean']:.2f} ± {det['ent_std']:.2f}\n"
            f"Cmd Length: {det['len_mean']:.1f} ± {det['len_std']:.1f}   |   Net Fanout: {det['net_mean']:.2f} ± {det['net_std']:.2f}\n"
            f"Top Ports: {ports_s}\n"
            f"Top Child Tools: {tools_s}\n"
            f"Active Hours: {hrs_s}"
        )

    def _dialog_train_app(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        exe_path, _ = QFileDialog.getOpenFileName(
            self, "Select Trusted Application Executable", "", "Executables (*.exe *.bat *.cmd *.ps1 *.py);;All Files (*)"
        )
        if not exe_path or not self.main_win.authorize_admin_change(f"train AegisMind™ to trust {os.path.basename(exe_path)}"):
            return
        ok, msg = am.train_process_safe(exe_path=exe_path)
        QMessageBox.information(self, "AegisMind™ Trusted App Training", msg if ok else f"Notice: {msg}")
        self._invalidate_render("baselines")
        self._refresh_dna()

    def _remove_baseline(self) -> None:
        am = self._get_aegismind()
        row = self.table_baselines.currentRow()
        if not am or row < 0:
            QMessageBox.information(self, "Remove Baseline", "Select a baseline row first.")
            return
        bkey = self.table_baselines.item(row, 5).text().strip() if self.table_baselines.item(row, 5) else ""
        if not bkey or not self.main_win.authorize_admin_change(f"remove AegisMind™ baseline {bkey}"):
            return
        am.remove_baseline(bkey)
        self._invalidate_render("baselines")
        self._refresh_dna()

    def _clear_user_baselines(self) -> None:
        am = self._get_aegismind()
        if not am or not self.main_win.authorize_admin_change("clear user-trained AegisMind™ safe baselines"):
            return
        cnt = am.clear_baselines(user_only=True)
        QMessageBox.information(self, "Baselines Cleared", f"Removed {cnt} user-trained baseline rule(s).")
        self._invalidate_render("baselines")
        self._refresh_dna()

    # ── Sensors & Forensics Tab ─────────────────────────────────────────────

    def _toggle_brain_traps(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        currently_on = am.is_brain_traps_enabled()
        if currently_on:
            if not self.main_win.authorize_admin_change("disarm AegisMind™ Brain-Managed Trap Mesh"):
                return
            rep = am.disarm_brain_traps()
            if getattr(self.main_win, "profiles", None):
                self.main_win.profiles.update_settings({"aegismind_brain_traps_enabled": False})
            QMessageBox.information(
                self,
                "Brain-Managed Traps Disarmed",
                f"Removed {rep.get('removed_ports', 0)} decoy port(s) and {rep.get('removed_canaries', 0)} canary lure(s).\n"
                "Any manually configured TrapNet decoys were left untouched.",
            )
        else:
            prof = str(self.combo_trap_profile.currentData() or "adaptive") if hasattr(self, "combo_trap_profile") else "adaptive"
            if not self.main_win.authorize_admin_change(f"deploy AegisMind™ Brain-Managed Trap Mesh ({prof})"):
                return
            rep = am.deploy_brain_traps(profile=prof)
            if getattr(self.main_win, "profiles", None):
                self.main_win.profiles.update_settings({
                    "aegismind_brain_traps_enabled": True,
                    "aegismind_trap_profile": prof,
                })
            QMessageBox.information(
                self,
                "Brain-Managed Traps Deployed",
                f"Profile: {prof.title()}\n"
                f"• Armed decoy ports: {rep.get('armed_ports') or 'none'}\n"
                f"• Deployed HoneyToken canaries: {len(rep.get('armed_canaries') or [])}\n"
                f"• Phantom Localhost MCP decoy: 127.0.0.1:{rep.get('phantom_port') or 'OFF'}\n"
                f"• Skipped busy ports: {rep.get('skipped_ports') or 'none'}\n\n"
                f"{rep.get('rationale', '')}",
            )
        self._invalidate_render("managed_traps", "warnings")
        self.refresh()

    def _on_trap_profile_changed(self, _idx: int) -> None:
        am = self._get_aegismind()
        if not am:
            return
        prof = str(self.combo_trap_profile.currentData() or "adaptive")
        am.set_trap_profile(prof)
        if getattr(self.main_win, "profiles", None):
            self.main_win.profiles.update_settings({"aegismind_trap_profile": prof})
        if am.is_brain_traps_enabled():
            am.reconcile_brain_traps(force=True)
            self._invalidate_render("managed_traps")
            self._refresh_sensors()

    def _reconcile_brain_traps_now(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        if not am.is_brain_traps_enabled():
            QMessageBox.information(self, "Traps Offline", "Click 'Deploy Brain Traps' first to activate the trap mesh.")
            return
        am.reconcile_brain_traps(force=True)
        self._invalidate_render("managed_traps")
        self._refresh_sensors()

    def _toggle_warn_on_action(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        new_val = not am.is_warn_on_action_enabled()
        am.set_warn_on_action(new_val)
        if getattr(self.main_win, "profiles", None):
            self.main_win.profiles.update_settings({"aegismind_warn_on_action": new_val})
        self._refresh_sensors()

    def _send_test_warning(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        am.trigger_test_warning()
        self._invalidate_render("warnings")
        self.refresh()

    def _acknowledge_warnings(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        am.acknowledge_warnings()
        if hasattr(self.main_win, "sync_aegismind_warning_badge"):
            self.main_win.sync_aegismind_warning_badge()
        self._invalidate_render("warnings")
        self.refresh()

    def _refresh_sensors(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        # Update Brain-Managed Trap Mesh controls & inventory
        t_st = am.get_brain_traps_status()
        traps_on = bool(t_st.get("enabled", False))
        warn_on = bool(t_st.get("warn_on_action", True))
        prof = str(t_st.get("profile", "adaptive"))
        self.combo_trap_profile.blockSignals(True)
        p_idx = self.combo_trap_profile.findData(prof)
        if p_idx >= 0:
            self.combo_trap_profile.setCurrentIndex(p_idx)
        self.combo_trap_profile.blockSignals(False)
        set_text_if_changed(self.btn_deploy_traps, "⏹ Disarm Traps" if traps_on else "🪤 Deploy Brain Traps")
        repolish_widget(self.btn_deploy_traps, "destructive-action" if traps_on else "suggested-action")
        set_text_if_changed(self.btn_warn_toggle, f"🔔 Warnings: {'ON' if warn_on else 'OFF'}")
        set_text_if_changed(
            self.lbl_trap_rationale,
            f"{t_st.get('rationale', '')}  •  Trap Auto-Bans: {t_st.get('trap_auto_blocks', 0)}  •  "
            f"Ports: {t_st.get('managed_ports_count', 0)}  •  Canaries: {t_st.get('managed_canaries_count', 0)}",
        )

        m_items = t_st.get("managed_items") or []
        m_sig = tuple((m["kind"], m["target"], m["status"], m["reason"]) for m in m_items)
        if self._should_render("managed_traps", m_sig):
            def _pop_mt():
                self.table_managed_traps.setRowCount(len(m_items))
                for r, m in enumerate(m_items):
                    st_item = QTableWidgetItem(str(m.get("status", "")))
                    st_up = str(m.get("status", "")).upper()
                    if st_up == "ACTIVE":
                        st_item.setForeground(QColor("#10b981"))
                    elif st_up == "TRIPPED":
                        st_item.setForeground(QColor("#f85149"))
                    else:
                        st_item.setForeground(QColor("#f59e0b"))
                    self.table_managed_traps.setItem(r, 0, QTableWidgetItem(str(m.get("kind", ""))))
                    self.table_managed_traps.setItem(r, 1, QTableWidgetItem(str(m.get("target", ""))))
                    self.table_managed_traps.setItem(r, 2, st_item)
                    self.table_managed_traps.setItem(r, 3, QTableWidgetItem(str(m.get("label", ""))))
                    self.table_managed_traps.setItem(r, 4, QTableWidgetItem(str(m.get("reason", ""))))
            self._with_preserved_scroll(self.table_managed_traps, _pop_mt)

        warns = am.get_warnings(limit=40)
        w_sig = tuple((w["warning_id"], w["acknowledged"]) for w in warns)
        if self._should_render("warnings", w_sig):
            def _pop_w():
                self.table_warnings.setRowCount(len(warns))
                for r, w in enumerate(warns):
                    sev = str(w.get("severity", "warning")).upper()
                    s_item = QTableWidgetItem(sev)
                    s_item.setForeground(QColor("#f85149" if sev == "CRITICAL" else "#f59e0b"))
                    t_txt = str(w.get("title", ""))
                    if not w.get("acknowledged"):
                        t_txt = f"● {t_txt}"
                    self.table_warnings.setItem(r, 0, QTableWidgetItem(str(w.get("time_str", ""))))
                    self.table_warnings.setItem(r, 1, s_item)
                    self.table_warnings.setItem(r, 2, QTableWidgetItem(t_txt))
                    self.table_warnings.setItem(r, 3, QTableWidgetItem(str(w.get("action_taken", ""))))
            self._with_preserved_scroll(self.table_warnings, _pop_w)

        s = am.get_sensor_telemetry_summary()
        self.sensor_bars.set_summary(s)
        dec_on = bool(s.get("enable_localhost_decoy", True))
        stk_on = bool(s.get("enable_stackwalk", True))
        self.btn_sensor_decoy.setText("ON" if dec_on else "OFF")
        self.btn_sensor_stack.setText("ON" if stk_on else "OFF")
        port = s.get("phantom_port", 0) or "OFF"
        set_text_if_changed(
            self.lbl_sensor_decoy,
            f"Endpoint: 127.0.0.1:{port}  •  Hits: {s.get('phantom_hits', 0)}  •  Canaries Issued: {s.get('canaries_issued', 0)}",
        )
        set_text_if_changed(
            self.lbl_sensor_stack,
            f"Indirect Syscalls Caught: {s.get('indirect_syscalls_caught', 0)}  •  Status: {'Armed' if stk_on else 'Paused'}",
        )
        set_text_if_changed(
            self.lbl_sensor_agent,
            f"Agentic Bursts Caught: {s.get('agentic_bursts_caught', 0)}  •  Total Signals: {s.get('total_signals', 0):,}",
        )
        set_text_if_changed(
            self.lbl_sensor_ctrl,
            f"Probes Intercepted (:49211 / Service / GUI IPC): {s.get('control_plane_probes', 0)}  •  Containments: {s.get('total_containments', 0)}",
        )

        q = self.txt_sensor_search.text().strip().lower()
        evts = am.get_recent_events(limit=120)
        if q:
            evts = [
                e for e in evts
                if q in str(e.get("signal_type", "")).lower()
                or q in str(e.get("process_name", "")).lower()
                or q in str(e.get("details", "")).lower()
                or q in str(e.get("action_taken", "")).lower()
            ]
        sig = (q, tuple((e.get("event_id"), e.get("action_taken")) for e in evts))
        if self._should_render("sensor_events", sig):
            def _pop_se():
                self.table_sensor_events.setRowCount(len(evts))
                for r, e in enumerate(evts):
                    self.table_sensor_events.setItem(r, 0, QTableWidgetItem(str(e.get("timestamp_str", ""))))
                    self.table_sensor_events.setItem(r, 1, QTableWidgetItem(str(e.get("signal_type", ""))))
                    self.table_sensor_events.setItem(r, 2, QTableWidgetItem(f"{e.get('process_name', '')} ({e.get('pid', 0)})"))
                    self.table_sensor_events.setItem(r, 3, QTableWidgetItem(str(e.get("action_taken", ""))))
                    self.table_sensor_events.setItem(r, 4, QTableWidgetItem(str(e.get("details", ""))))
            self._with_preserved_scroll(self.table_sensor_events, _pop_se)

    # ── Tab 7: Alchemy Symbiosis™ Dual-Sovereign Control Plane ──────────────

    def _get_symbiosis(self):
        hub = getattr(self.main_win, "symbiosis_hub", None)
        if hub is None:
            am = self._get_aegismind()
            hub = getattr(am, "symbiosis_hub", None) if am else None
        return hub

    def _build_symbiosis_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(6, 8, 6, 4)
        lay.setSpacing(8)

        ctrl_card = QFrame()
        ctrl_card.setProperty("class", "stat-card")
        cl = QVBoxLayout(ctrl_card)
        cl.setContentsMargins(12, 10, 12, 10)
        cl.setSpacing(6)

        top = QHBoxLayout()
        top.setSpacing(8)
        self.lbl_sym_status = QLabel("Alchemy Symbiosis™ initializing...")
        self.lbl_sym_status.setStyleSheet("font-weight: bold; color: #38bdf8; font-size: 12px;")
        self.lbl_sym_status.setWordWrap(True)
        top.addWidget(self.lbl_sym_status, stretch=1)

        self.combo_sym_mode = QComboBox()
        for m_name in ("ADVISORY", "CO_PILOT", "DUAL_AUTONOMOUS", "SWARM_LEAD", "AEGIS_OVERRIDE"):
            self.combo_sym_mode.addItem(m_name, m_name)
        top.addWidget(self.combo_sym_mode)

        btn_apply_mode = QPushButton("Apply Mode")
        btn_apply_mode.setProperty("class", "suggested-action")
        btn_apply_mode.clicked.connect(self._sym_apply_mode)
        top.addWidget(btn_apply_mode)

        btn_override = QPushButton("🛑 AEGIS OVERRIDE")
        btn_override.setProperty("class", "destructive-action")
        btn_override.setToolTip("Instant kill-switch: freeze all external AI agent mutations and reclaim full deterministic control.")
        btn_override.clicked.connect(self._sym_override_now)
        top.addWidget(btn_override)
        cl.addLayout(top)

        act_row = QHBoxLayout()
        act_row.setSpacing(8)
        btn_hunt_m = QPushButton("🎯 Dispatch Hunt Mission")
        btn_hunt_m.clicked.connect(self._sym_dispatch_hunt)
        act_row.addWidget(btn_hunt_m)

        btn_court_run = QPushButton("⚖️ Convene Security Court")
        btn_court_run.setToolTip("Run Adversarial Prosecutor / Defender / Judge debate over local Ollama for the top active cluster.")
        btn_court_run.clicked.connect(self._sym_convene_court)
        act_row.addWidget(btn_court_run)

        btn_restore_ag = QPushButton("🔓 Restore Agent Trust")
        btn_restore_ag.clicked.connect(self._sym_restore_agent_trust)
        act_row.addWidget(btn_restore_ag)

        btn_rollback = QPushButton("↩ Rollback Selected Receipt")
        btn_rollback.clicked.connect(self._sym_rollback_selected)
        act_row.addWidget(btn_rollback)

        act_row.addStretch()
        btn_sym_ref = QPushButton("🔄 Refresh")
        btn_sym_ref.clicked.connect(lambda: (self._invalidate_render("sym_agents", "sym_missions", "sym_verdicts", "sym_receipts"), self._refresh_symbiosis()))
        act_row.addWidget(btn_sym_ref)
        cl.addLayout(act_row)
        lay.addWidget(ctrl_card)

        mid_split = QSplitter(Qt.Orientation.Horizontal)

        # Registered Agents
        ag_box = QWidget()
        al = QVBoxLayout(ag_box)
        al.setContentsMargins(0, 0, 0, 0)
        al.addWidget(QLabel("<b>Registered AI Agents (Immune-Identity)</b>"))
        self.table_sym_agents = QTableWidget(0, 7)
        self.table_sym_agents.setHorizontalHeaderLabels(["Agent", "Role", "PID", "Status", "Trust", "Tasks/Acts", "Agent ID"])
        self.table_sym_agents.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_sym_agents.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table_sym_agents.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_sym_agents.verticalHeader().setVisible(False)
        self.table_sym_agents.verticalHeader().setDefaultSectionSize(23)
        al.addWidget(self.table_sym_agents)
        mid_split.addWidget(ag_box)

        # Autonomous Missions
        ms_box = QWidget()
        ml = QVBoxLayout(ms_box)
        ml.setContentsMargins(0, 0, 0, 0)
        ml.addWidget(QLabel("<b>Autonomous Mission Queue (Reverse Dispatch)</b>"))
        self.table_sym_missions = QTableWidget(0, 5)
        self.table_sym_missions.setHorizontalHeaderLabels(["Pri", "Type", "Status", "Title", "Agent"])
        self.table_sym_missions.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        mh = self.table_sym_missions.horizontalHeader()
        mh.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table_sym_missions.verticalHeader().setVisible(False)
        self.table_sym_missions.verticalHeader().setDefaultSectionSize(23)
        ml.addWidget(self.table_sym_missions)
        mid_split.addWidget(ms_box)
        lay.addWidget(mid_split, stretch=1)

        bot_split = QSplitter(Qt.Orientation.Horizontal)

        # Adversarial Court Verdicts
        vd_box = QWidget()
        vl = QVBoxLayout(vd_box)
        vl.setContentsMargins(0, 0, 0, 0)
        vl.addWidget(QLabel("<b>Adversarial Security Court Verdicts</b>"))
        self.table_sym_verdicts = QTableWidget(0, 5)
        self.table_sym_verdicts.setHorizontalHeaderLabels(["Time", "Target", "Decision", "Conf", "Judge Rationale"])
        self.table_sym_verdicts.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        vh = self.table_sym_verdicts.horizontalHeader()
        vh.setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table_sym_verdicts.verticalHeader().setVisible(False)
        self.table_sym_verdicts.verticalHeader().setDefaultSectionSize(23)
        vl.addWidget(self.table_sym_verdicts)
        bot_split.addWidget(vd_box)

        # Digital Twin Receipts
        rc_box = QWidget()
        rl = QVBoxLayout(rc_box)
        rl.setContentsMargins(0, 0, 0, 0)
        rl.addWidget(QLabel("<b>Digital Twin Action Receipts (Undo Stack)</b>"))
        self.table_sym_receipts = QTableWidget(0, 5)
        self.table_sym_receipts.setHorizontalHeaderLabels(["Time", "Tool", "ΔPosture", "Status", "Receipt ID"])
        self.table_sym_receipts.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table_sym_receipts.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table_sym_receipts.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table_sym_receipts.verticalHeader().setVisible(False)
        self.table_sym_receipts.verticalHeader().setDefaultSectionSize(23)
        rl.addWidget(self.table_sym_receipts)
        bot_split.addWidget(rc_box)
        lay.addWidget(bot_split, stretch=1)
        return w

    def _refresh_symbiosis(self) -> None:
        hub = self._get_symbiosis()
        if not hub:
            self.lbl_sym_status.setText("Alchemy Symbiosis™ hub not initialized.")
            return
        snap = hub.get_state_snapshot()
        mode = str(snap.get("autonomy_mode") or "DUAL_AUTONOMOUS")
        mode_color = "#f85149" if mode == "AEGIS_OVERRIDE" else ("#10b981" if mode in ("DUAL_AUTONOMOUS", "SWARM_LEAD") else "#f59e0b")
        if getattr(self, "_last_sym_mode_color", None) != mode_color:
            self._last_sym_mode_color = mode_color
            self.lbl_sym_status.setStyleSheet(f"font-weight: bold; color: {mode_color}; font-size: 12px;")

        # Surface gateway mismatch diagnostics directly if launcher sees LEGACY_V1 / AUTH_ERROR
        gw_warn = ""
        pm = getattr(self.main_win, "plugin_manager", None)
        if pm is not None and hasattr(pm, "get_plugin"):
            launcher = pm.get_plugin("com.crazyalchemy.ai-swarm-launcher")
            if launcher and launcher.instance and hasattr(launcher.instance, "get_status_dict"):
                try:
                    sw = (launcher.instance.get_status_dict() or {}).get("swarm_status") or {}
                    gws = str(sw.get("symbiosis_mode") or "")
                    if gws == "LEGACY_V1":
                        gw_warn = "  •  ⚠ Gateway v1.0.x (upgrade to v1.1.2)"
                    elif gws == "AUTH_ERROR":
                        gw_warn = "  •  ⚠ Gateway Token Error (401/403)"
                except Exception:
                    pass

        set_text_if_changed(
            self.lbl_sym_status,
            f"Mode: {mode}  •  Online Agents: {snap.get('online_agents', 0)}  •  "
            f"Pending Missions: {snap.get('pending_missions', 0)}  •  Verdicts: {len(snap.get('verdicts') or [])}  •  "
            f"Receipts: {len(snap.get('receipts') or [])}  •  Event Seq: #{snap.get('latest_event_seq', 0)}{gw_warn}",
        )
        m_idx = self.combo_sym_mode.findData(mode)
        if m_idx >= 0 and self.combo_sym_mode.currentIndex() != m_idx:
            self.combo_sym_mode.blockSignals(True)
            self.combo_sym_mode.setCurrentIndex(m_idx)
            self.combo_sym_mode.blockSignals(False)

        agents = snap.get("agents") or []
        a_sig = tuple((a["agent_id"], a["pid"], a["status"], a["trust_state"], a["tasks_completed"], a["actions_executed"], a["activity"], a.get("model")) for a in agents)
        if self._should_render("sym_agents", a_sig):
            self.table_sym_agents.setRowCount(len(agents))
            for r, a in enumerate(agents):
                vals = [
                    a["name"], a["role"], str(a["pid"]), a["status"],
                    a["trust_state"], f"{a['tasks_completed']}/{a['actions_executed']}", a["agent_id"],
                ]
                tip = f"Model: {a.get('model') or '—'}\nActivity: {a.get('activity') or '—'}\nLast HB: {a.get('last_heartbeat_str') or '—'}"
                for c, v in enumerate(vals):
                    it = QTableWidgetItem(str(v))
                    it.setToolTip(tip)
                    if c == 4 and a["trust_state"] == "REVOKED":
                        it.setForeground(QColor("#f85149"))
                    elif c == 3 and a["status"] == "ONLINE":
                        it.setForeground(QColor("#10b981"))
                    elif c == 3 and a["status"] in ("OFFLINE", "STALE"):
                        it.setForeground(QColor("#f59e0b"))
                    self.table_sym_agents.setItem(r, c, it)

        missions = snap.get("missions") or []
        m_sig = tuple((m["mission_id"], m["status"], m["assigned_agent_id"], m["title"]) for m in missions)
        if self._should_render("sym_missions", m_sig):
            self.table_sym_missions.setRowCount(len(missions))
            for r, m in enumerate(missions):
                for c, v in enumerate([m["priority"], m["mission_type"], m["status"], m["title"], m["assigned_agent_id"]]):
                    self.table_sym_missions.setItem(r, c, QTableWidgetItem(str(v)))

        verdicts = snap.get("verdicts") or []
        v_sig = tuple((v["verdict_id"], v["decision"], v["confidence"]) for v in verdicts)
        if self._should_render("sym_verdicts", v_sig):
            self.table_sym_verdicts.setRowCount(len(verdicts))
            for r, v in enumerate(verdicts):
                rat = str((v.get("judge") or {}).get("rationale") or "")
                vals = [v["created_str"], v["target_id"], v["decision"], f"{int(v['confidence'] * 100)}%", rat[:140]]
                for c, val in enumerate(vals):
                    it = QTableWidgetItem(str(val))
                    if c == 4:
                        it.setToolTip(rat)
                    self.table_sym_verdicts.setItem(r, c, it)

        receipts = snap.get("receipts") or []
        r_sig = tuple((x["receipt_id"], x["status"], x["posture_delta"], x.get("reversible")) for x in receipts)
        if self._should_render("sym_receipts", r_sig):
            self.table_sym_receipts.setRowCount(len(receipts))
            for r, x in enumerate(receipts):
                st_lbl = f"{x['status']} (undo)" if (x.get("reversible") and x["status"] == "APPLIED") else x["status"]
                vals = [x["created_str"], x["tool_name"], f"{x['posture_delta']:+d}", st_lbl, x["receipt_id"]]
                for c, val in enumerate(vals):
                    it = QTableWidgetItem(str(val))
                    if c == 3 and x["status"] == "ROLLED_BACK":
                        it.setForeground(QColor("#f59e0b"))
                    elif c == 3 and x["status"] in ("FAILED", "ROLLBACK_FAILED"):
                        it.setForeground(QColor("#f85149"))
                    self.table_sym_receipts.setItem(r, c, it)

    def _sym_apply_mode(self) -> None:
        hub = self._get_symbiosis()
        if not hub:
            return
        mode = str(self.combo_sym_mode.currentData() or "DUAL_AUTONOMOUS")
        if mode != "AEGIS_OVERRIDE" and not self.main_win.authorize_admin_change(f"switch Alchemy Symbiosis™ mode to {mode}"):
            return
        ok_m, msg_m = hub.set_autonomy_mode(mode, actor="gui_operator")
        if not ok_m:
            QMessageBox.warning(self, "Symbiosis Mode", msg_m)
        self._invalidate_render("sym_agents", "sym_missions", "sym_verdicts", "sym_receipts")
        self._refresh_symbiosis()

    def _sym_override_now(self) -> None:
        hub = self._get_symbiosis()
        if not hub:
            return
        hub.set_autonomy_mode("AEGIS_OVERRIDE", actor="gui_kill_switch")
        self._invalidate_render("sym_agents", "sym_missions", "sym_verdicts", "sym_receipts")
        self._refresh_symbiosis()
        QMessageBox.information(self, "AEGIS OVERRIDE Active", "External AI agent mutations have been frozen. Crazy Alchemy holds full deterministic control.")

    def _sym_dispatch_hunt(self) -> None:
        hub = self._get_symbiosis()
        if not hub:
            return
        hub.create_mission(
            mission_type="HUNT_ANOMALY",
            priority="P1",
            title="Operator-dispatched full host threat hunt & court review",
            created_by="gui_operator",
            dedup_window_sec=5.0,
        )
        self._invalidate_render("sym_missions")
        self._refresh_symbiosis()

    def _sym_convene_court(self) -> None:
        adv = self._get_advisor()
        if not adv:
            QMessageBox.information(self, "Security Court", "AegisMind™ Advisor is not ready yet.")
            return
        if self._court_busy:
            return
        self._court_busy = True
        cid = self._get_selected_cluster_id()
        self.lbl_sym_status.setText("⚖️ Security Court debating via local Ollama...")
        def _worker():
            try:
                ok, md, _ = adv.agent.run_in_app_court(target_id=cid, target_type="cluster")
                payload = {"kind": "reply", "source": "court", "text": md, "meta": {"refresh_ui": True, "court_ok": ok}}
            except Exception as exc:
                payload = {"kind": "reply", "source": "court", "text": f"Security Court notice: {exc}", "meta": {"refresh_ui": True, "court_ok": False}}
            if self.advisor_task_done:
                try:
                    self.advisor_task_done.emit(payload)
                except RuntimeError:
                    pass
        threading.Thread(target=_worker, daemon=True, name="symbiosis-court-worker").start()

    def _sym_restore_agent_trust(self) -> None:
        hub = self._get_symbiosis()
        row = self.table_sym_agents.currentRow()
        if not hub or row < 0:
            QMessageBox.information(self, "Restore Agent Trust", "Select an agent row first.")
            return
        aid_it = self.table_sym_agents.item(row, 6)
        if not aid_it:
            return
        aid = aid_it.text().strip()
        if not self.main_win.authorize_admin_change(f"restore Symbiosis trust for agent {aid}"):
            return
        hub.restore_agent_trust(aid, actor="gui_operator")
        self._invalidate_render("sym_agents")
        self._refresh_symbiosis()

    def _sym_rollback_selected(self) -> None:
        hub = self._get_symbiosis()
        adv = self._get_advisor()
        row = self.table_sym_receipts.currentRow()
        if not hub or not adv or row < 0:
            QMessageBox.information(self, "Receipt Rollback", "Select a receipt row first.")
            return
        rid_it = self.table_sym_receipts.item(row, 4)
        if not rid_it:
            return
        rid = rid_it.text().strip()
        if not self.main_win.authorize_admin_change(f"roll back Symbiosis action receipt {rid}"):
            return
        def _undo(u_tool: str, u_args: Dict[str, Any]) -> Tuple[bool, str]:
            out_u, meta_u = adv.agent.execute_tool(u_tool, u_args)
            low_u = str(out_u or "").strip().lower()
            failed = (isinstance(meta_u, dict) and meta_u.get("ok") is False) or any(
                low_u.startswith(p) for p in ("notice:", "action canceled", "error", "refused", "invalid", "unhandled", "unavailable", "could not")
            )
            return (not failed), str(out_u or "")
        ok, msg, _ = hub.execute_rollback(rid, _undo, actor="gui_operator")
        QMessageBox.information(self, "Receipt Rollback", msg if ok else f"Notice: {msg}")
        self._invalidate_render("sym_receipts", "sym_agents")
        self._refresh_symbiosis()

    # ── Export Forensic Dossier ─────────────────────────────────────────────

    def _export_dossier(self) -> None:
        am = self._get_aegismind()
        if not am:
            return
        default_name = f"aegismind_dossier_{time.strftime('%Y%m%d_%H%M%S')}.json"
        save_path, _ = QFileDialog.getSaveFileName(
            self, "Export AegisMind™ Forensic Dossier", default_name, "JSON Files (*.json);;All Files (*)"
        )
        if not save_path:
            return
        try:
            dossier = am.build_forensic_dossier(cluster_id=self._selected_cluster_id)
            with open(save_path, "w", encoding="utf-8") as fh:
                json.dump(dossier, fh, indent=2, ensure_ascii=False)
            QMessageBox.information(
                self,
                "Dossier Exported",
                f"Saved AegisMind™ forensic dossier to:\n{save_path}\n\nSHA-256 Digest:\n{dossier.get('integrity_sha256', '')}",
            )
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", f"Could not export dossier: {exc}")
