"""
Crazy Alchemy - ALCHEMAP™ Gibson 3D Cyber-City Command Deck
Inspired by the 1995 Hackers Gibson mainframe visualization, deeply wired
into every Crazy Alchemy engine (Inbound, Outbound, Internal Loopback,
ChainGuard Process Ancestry, TrapNet/MirageNet Deception, AppPrint DNA,
BeaconEntropyShaper C2 FFT, ChronoVault, GhostGate, ExploitShield,
Browser Shield, DarkWeb Monitor, and AegisChameleon EAPM).
"""

from __future__ import annotations

import math
import os
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from ui.pages.common import *
from backend.cyber_map_engine import (
    CyberCitySnapshot,
    CyberEdge,
    CyberMapTelemetryEngine,
    CyberNode,
)

if HAS_PYQT6:
    from PyQt6.QtCore import QPointF, QRectF
    from PyQt6.QtGui import (
        QBrush,
        QColor,
        QFont,
        QFontMetrics,
        QLinearGradient,
        QPainter,
        QPainterPath,
        QPen,
        QPolygonF,
        QRadialGradient,
    )
    from PyQt6.QtWidgets import QSplitter


# Color palette tuned for the Gibson neon cyber-void
ROLE_COLORS: Dict[str, Tuple[str, str]] = {
    # role -> (primary_hex, secondary_glow_hex)
    "core": ("#38bdf8", "#0284c7"),
    "trusted": ("#22d3ee", "#0891b2"),
    "dev": ("#34d399", "#059669"),
    "browser": ("#60a5fa", "#2563eb"),
    "system": ("#94a3b8", "#475569"),
    "warning": ("#fbbf24", "#d97706"),
    "alert": ("#fb7185", "#e11d48"),
    "blocked": ("#ef4444", "#991b1b"),
    "decoy": ("#f59e0b", "#b45309"),
    "lan": ("#2dd4bf", "#0f766e"),
    "wan": ("#818cf8", "#4f46e5"),
    "intel": ("#c084fc", "#7e22ce"),
}

_UNIT_CIRCLE_56 = tuple((math.cos((2.0 * math.pi * i) / 56), math.sin((2.0 * math.pi * i) / 56)) for i in range(57))
_UNIT_CIRCLE_36 = tuple((math.cos((2.0 * math.pi * i) / 36), math.sin((2.0 * math.pi * i) / 36)) for i in range(37))
_UNIT_CIRCLE_24 = tuple((math.cos((2.0 * math.pi * i) / 24), math.sin((2.0 * math.pi * i) / 24)) for i in range(25))
_UNIT_HALF_18 = tuple((math.cos((math.pi * j) / 18.0), math.sin((math.pi * j) / 18.0)) for j in range(19))
_DOME_LAT_6 = tuple((math.cos((math.pi * lon_i) / 6.0), math.sin((math.pi * lon_i) / 6.0)) for lon_i in range(6))

EDGE_COLORS: Dict[str, str] = {
    "OUTBOUND": "#38bdf8",
    "INBOUND": "#fb923c",
    "INTERNAL": "#34d399",
    "INTEL": "#c084fc",
}


class CyberCamera3D:
    """Smooth spherical-orbit 3D perspective camera with flyover autopilot."""

    PRESETS: Dict[str, Tuple[float, float, float, Tuple[float, float, float]]] = {
        "orbital": (0.68, 0.56, 620.0, (0.0, 22.0, 0.0)),
        "flyover": (0.45, 0.36, 480.0, (0.0, 32.0, 0.0)),
        "perimeter": (1.15, 0.32, 390.0, (0.0, 18.0, 0.0)),
        "topdown": (0.0, 1.44, 720.0, (0.0, 0.0, 0.0)),
        "street": (0.85, 0.16, 285.0, (0.0, 38.0, 0.0)),
    }

    def __init__(self):
        self.yaw = 0.68
        self.pitch = 0.56
        self.distance = 620.0
        self.tx = 0.0
        self.ty = 22.0
        self.tz = 0.0

        self.goal_yaw = self.yaw
        self.goal_pitch = self.pitch
        self.goal_dist = self.distance
        self.goal_tx = self.tx
        self.goal_ty = self.ty
        self.goal_tz = self.tz

        self.flyover_enabled = True
        self.fov_factor = 1.18

        # Cached camera basis updated each frame
        self.cam_x = 0.0
        self.cam_y = 200.0
        self.cam_z = 500.0
        self._fx = 0.0
        self._fy = 0.0
        self._fz = -1.0
        self._rx = 1.0
        self._ry = 0.0
        self._rz = 0.0
        self._ux = 0.0
        self._uy = 1.0
        self._uz = 0.0
        self._update_basis()

    def apply_preset(self, name: str):
        preset = self.PRESETS.get(name)
        if not preset:
            return
        y, p, d, (gx, gy, gz) = preset
        self.goal_yaw = y
        self.goal_pitch = p
        self.goal_dist = d
        self.goal_tx, self.goal_ty, self.goal_tz = gx, gy, gz
        self.flyover_enabled = (name == "flyover")

    def focus_point(self, wx: float, wy: float, wz: float, dist: float = 250.0):
        self.goal_tx = wx
        self.goal_ty = wy
        self.goal_tz = wz
        self.goal_dist = max(130.0, min(900.0, dist))
        self.goal_pitch = max(0.24, min(0.95, self.goal_pitch))
        self.flyover_enabled = False

    def step(self, dt: float = 0.033):
        if self.flyover_enabled:
            self.goal_yaw += dt * 0.16
            self.goal_pitch = 0.34 + 0.08 * math.sin(time.time() * 0.35)

        alpha = min(1.0, dt * 7.5)
        self.yaw += (self.goal_yaw - self.yaw) * alpha
        self.pitch += (self.goal_pitch - self.pitch) * alpha
        self.distance += (self.goal_dist - self.distance) * alpha
        self.tx += (self.goal_tx - self.tx) * alpha
        self.ty += (self.goal_ty - self.ty) * alpha
        self.tz += (self.goal_tz - self.tz) * alpha
        self._update_basis()

    def _update_basis(self):
        cp = math.cos(self.pitch)
        sp = math.sin(self.pitch)
        sy = math.sin(self.yaw)
        cy = math.cos(self.yaw)

        self.cam_x = self.tx + self.distance * cp * sy
        self.cam_y = self.ty + self.distance * sp
        self.cam_z = self.tz + self.distance * cp * cy

        fx = self.tx - self.cam_x
        fy = self.ty - self.cam_y
        fz = self.tz - self.cam_z
        f_len = math.sqrt(fx * fx + fy * fy + fz * fz) or 1.0
        self._fx, self._fy, self._fz = fx / f_len, fy / f_len, fz / f_len

        # right = normalize(cross(forward, (0, 1, 0)))
        rx = -self._fz
        ry = 0.0
        rz = self._fx
        r_len = math.sqrt(rx * rx + rz * rz) or 1.0
        self._rx, self._ry, self._rz = rx / r_len, ry, rz / r_len

        # up = cross(right, forward)
        self._ux = self._ry * self._fz - self._rz * self._fy
        self._uy = self._rz * self._fx - self._rx * self._fz
        self._uz = self._rx * self._fy - self._ry * self._fx

    def project(self, wx: float, wy: float, wz: float, width: float, height: float) -> Optional[Tuple[float, float, float]]:
        """Projects 3D world point to (screen_x, screen_y, depth) or None if behind near plane."""
        dx = wx - self.cam_x
        dy = wy - self.cam_y
        dz = wz - self.cam_z

        zc = dx * self._fx + dy * self._fy + dz * self._fz
        if zc <= 8.0:
            return None

        xc = dx * self._rx + dy * self._ry + dz * self._rz
        yc = dx * self._ux + dy * self._uy + dz * self._uz
        focal = min(width, height) * self.fov_factor
        sx = width * 0.5 + (xc / zc) * focal
        sy = height * 0.5 - (yc / zc) * focal
        return sx, sy, zc


def _point_to_segment_dist(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    dx = x2 - x1
    dy = y2 - y1
    seg_sq = dx * dx + dy * dy
    if seg_sq <= 1e-6:
        return math.hypot(px - x1, py - y1)
    t = max(0.0, min(1.0, ((px - x1) * dx + (py - y1) * dy) / seg_sq))
    return math.hypot(px - (x1 + t * dx), py - (y1 + t * dy))


class GibsonCity3DWidget(QWidget if HAS_PYQT6 else object):
    """Hardware-clean 3D Gibson Cyber-City viewport with real-time packet particles and picking."""

    node_selected = pyqtSignal(str) if HAS_PYQT6 else None
    edge_selected = pyqtSignal(str) if HAS_PYQT6 else None
    node_activated = pyqtSignal(str) if HAS_PYQT6 else None

    def __init__(self, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
            self.setMouseTracking(True)
            self.setMinimumSize(460, 420)
            self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

        self.camera = CyberCamera3D()
        self.snapshot: Optional[CyberCitySnapshot] = None
        self.traffic_lens: str = "ALL"  # ALL | OUTBOUND | INBOUND | INTERNAL | THREATS
        self.search_query: str = ""
        self.selected_node_id: Optional[str] = "core:citadel"
        self.selected_edge_id: Optional[str] = None
        self.hovered_node_id: Optional[str] = None
        self.blast_radius_active: bool = False
        self.blast_nodes: Set[str] = set()
        self.blast_edges: Set[str] = set()

        self._dragging_orbit = False
        self._dragging_pan = False
        self._last_mouse_pos = None
        self._press_pos = None
        self._anim_phase = 0.0
        self._last_tick = time.time()

        # Frame picking buffers (back-to-front or front-to-back checked)
        self._hit_nodes: List[Tuple[float, QPolygonF, str]] = []
        self._hit_edges: List[Tuple[List[Tuple[float, float]], str]] = []

        if HAS_PYQT6:
            self._anim_timer = QTimer(self)
            self._anim_timer.timeout.connect(self._on_anim_frame)
            self._anim_timer.start(33)

    def set_animation_active(self, active: bool):
        if not HAS_PYQT6 or not hasattr(self, "_anim_timer"):
            return
        if active and not self._anim_timer.isActive():
            self._last_tick = time.time()
            self._anim_timer.start(33)
        elif not active and self._anim_timer.isActive():
            self._anim_timer.stop()

    def showEvent(self, event):
        if HAS_PYQT6:
            super().showEvent(event)
            self.set_animation_active(True)

    def hideEvent(self, event):
        if HAS_PYQT6:
            self.set_animation_active(False)
            super().hideEvent(event)

    def set_snapshot(self, snapshot: CyberCitySnapshot):
        self.snapshot = snapshot
        if self.blast_radius_active and self.selected_node_id:
            self._recompute_blast()
        if HAS_PYQT6:
            self.update()

    def set_traffic_lens(self, lens: str):
        self.traffic_lens = lens
        if HAS_PYQT6:
            self.update()

    def set_search_query(self, query: str):
        self.search_query = (query or "").strip().lower()
        if HAS_PYQT6:
            self.update()

    def set_blast_radius(self, enabled: bool):
        self.blast_radius_active = bool(enabled)
        self._recompute_blast()
        if HAS_PYQT6:
            self.update()

    def _recompute_blast(self):
        if not self.blast_radius_active or not self.snapshot or not self.selected_node_id:
            self.blast_nodes = set()
            self.blast_edges = set()
            return
        node_set = {self.selected_node_id}
        edge_set: Set[str] = set()
        for _ in range(2):
            nxt = set(node_set)
            for e in self.snapshot.edges:
                if e.source_id in node_set or e.target_id in node_set:
                    edge_set.add(e.edge_id)
                    nxt.add(e.source_id)
                    nxt.add(e.target_id)
            node_set = nxt
        self.blast_nodes = node_set
        self.blast_edges = edge_set

    def focus_node(self, node_id: str, dive: bool = True):
        if not self.snapshot:
            return
        node = next((n for n in self.snapshot.nodes if n.node_id == node_id), None)
        if not node:
            return
        self.selected_node_id = node_id
        self.selected_edge_id = None
        if self.blast_radius_active:
            self._recompute_blast()
        if dive:
            self.camera.focus_point(node.x, node.height * 0.45 + node.y, node.z, dist=240.0)
        if HAS_PYQT6:
            self.update()

    def _on_anim_frame(self):
        now = time.time()
        dt = min(0.1, max(0.005, now - self._last_tick))
        self._last_tick = now
        self._anim_phase += dt
        self.camera.step(dt)
        self.update()

    # ── Mouse & Wheel Controls ──────────────────────────────────────────

    def mousePressEvent(self, event):
        if not HAS_PYQT6:
            return
        self._press_pos = event.position()
        self._last_mouse_pos = event.position()
        if event.button() == Qt.MouseButton.LeftButton:
            if event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
                self._dragging_pan = True
            else:
                self._dragging_orbit = True
        elif event.button() in (Qt.MouseButton.RightButton, Qt.MouseButton.MiddleButton):
            self._dragging_pan = True
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if not HAS_PYQT6:
            return
        pos = event.position()
        if self._dragging_orbit and self._last_mouse_pos is not None:
            dx = pos.x() - self._last_mouse_pos.x()
            dy = pos.y() - self._last_mouse_pos.y()
            if abs(dx) > 1.0 or abs(dy) > 1.0:
                self.camera.flyover_enabled = False
                self.camera.goal_yaw -= dx * 0.0065
                self.camera.goal_pitch = max(0.11, min(1.48, self.camera.goal_pitch + dy * 0.0065))
            self._last_mouse_pos = pos
            self.update()
            return

        if self._dragging_pan and self._last_mouse_pos is not None:
            dx = pos.x() - self._last_mouse_pos.x()
            dy = pos.y() - self._last_mouse_pos.y()
            self.camera.flyover_enabled = False
            scale = self.camera.distance * 0.0014
            cy = math.cos(self.camera.yaw)
            sy = math.sin(self.camera.yaw)
            self.camera.goal_tx -= (dx * cy + dy * sy) * scale
            self.camera.goal_tz += (dx * sy - dy * cy) * scale
            self._last_mouse_pos = pos
            self.update()
            return

        # Hover hit-testing
        hit = self._pick_node_at(pos.x(), pos.y())
        if hit != self.hovered_node_id:
            self.hovered_node_id = hit
            self.setCursor(Qt.CursorShape.PointingHandCursor if hit else Qt.CursorShape.OpenHandCursor)
            self.update()
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if not HAS_PYQT6:
            return
        pos = event.position()
        moved = 0.0
        if self._press_pos is not None:
            moved = math.hypot(pos.x() - self._press_pos.x(), pos.y() - self._press_pos.y())
        self._dragging_orbit = False
        self._dragging_pan = False

        if moved < 5.0 and event.button() == Qt.MouseButton.LeftButton:
            node_id = self._pick_node_at(pos.x(), pos.y())
            if node_id:
                self.selected_node_id = node_id
                self.selected_edge_id = None
                if self.blast_radius_active:
                    self._recompute_blast()
                if self.node_selected:
                    self.node_selected.emit(node_id)
                self.update()
            else:
                edge_id = self._pick_edge_at(pos.x(), pos.y())
                if edge_id:
                    self.selected_edge_id = edge_id
                    if self.edge_selected:
                        self.edge_selected.emit(edge_id)
                    self.update()
        super().mouseReleaseEvent(event)

    def mouseDoubleClickEvent(self, event):
        if not HAS_PYQT6:
            return
        pos = event.position()
        node_id = self._pick_node_at(pos.x(), pos.y())
        if node_id:
            self.focus_node(node_id, dive=True)
            if self.node_selected:
                self.node_selected.emit(node_id)
            if self.node_activated:
                self.node_activated.emit(node_id)
        super().mouseDoubleClickEvent(event)

    def wheelEvent(self, event):
        if not HAS_PYQT6:
            return
        delta = event.angleDelta().y()
        factor = 0.88 if delta > 0 else 1.13
        self.camera.goal_dist = max(110.0, min(1150.0, self.camera.goal_dist * factor))
        self.update()

    def _pick_node_at(self, sx: float, sy: float) -> Optional[str]:
        pt = QPointF(sx, sy)
        # Iterate from frontmost (lowest depth) to farthest
        for _, poly, nid in sorted(self._hit_nodes, key=lambda item: item[0]):
            if poly.containsPoint(pt, Qt.FillRule.OddEvenFill):
                return nid
        return None

    def _pick_edge_at(self, sx: float, sy: float) -> Optional[str]:
        best_id = None
        best_dist = 9.0
        for pts, eid in self._hit_edges:
            for i in range(len(pts) - 1):
                d = _point_to_segment_dist(sx, sy, pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1])
                if d < best_dist:
                    best_dist = d
                    best_id = eid
        return best_id

    # ── Filtering Helpers ───────────────────────────────────────────────

    def _edge_visible(self, edge: CyberEdge) -> bool:
        if self.traffic_lens == "ALL":
            return True
        if self.traffic_lens == "OUTBOUND":
            return edge.direction == "OUTBOUND"
        if self.traffic_lens == "INBOUND":
            return edge.direction == "INBOUND"
        if self.traffic_lens == "INTERNAL":
            return edge.direction == "INTERNAL"
        if self.traffic_lens == "THREATS":
            return edge.is_blocked or edge.is_beacon or edge.severity in ("critical", "warning", "blocked")
        return True

    def _node_matches_search(self, node: CyberNode) -> bool:
        if not self.search_query:
            return True
        q = self.search_query
        if q in node.label.lower() or q in node.subtitle.lower() or q in node.node_id.lower():
            return True
        for f in node.status_flags:
            if q in f.lower():
                return True
        md = node.metadata
        if q in str(md.get("pid", "")).lower() or q in str(md.get("ip", "")).lower() or q in str(md.get("exe_path", "")).lower():
            return True
        return False

    def _node_opacity(self, node: CyberNode, connected_in_lens: Set[str]) -> float:
        if self.blast_radius_active and self.blast_nodes:
            return 1.0 if node.node_id in self.blast_nodes else 0.16
        if self.search_query:
            return 1.0 if self._node_matches_search(node) else 0.18
        if self.traffic_lens == "THREATS":
            if node.kind == "citadel" or node.risk_score >= 0.4 or node.node_id in connected_in_lens:
                return 1.0
            return 0.16
        if self.traffic_lens != "ALL":
            if node.kind == "citadel" or node.node_id in connected_in_lens:
                return 1.0
            return 0.22
        return 1.0

    # ── 3D Gibson Renderer ──────────────────────────────────────────────

    def paintEvent(self, event):
        if not HAS_PYQT6:
            return
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w = float(self.width())
        h = float(self.height())
        self._hit_nodes = []
        self._hit_edges = []

        snap = self.snapshot
        panic = snap.panic_mode if snap else False
        eapm = float(snap.eapm.get("eapm_score", 0.05)) if snap else 0.05

        # 1. Deep Gibson Cyber-Void Backdrop
        bg = QLinearGradient(0, 0, 0, h)
        if panic:
            bg.setColorAt(0.0, QColor("#150308"))
            bg.setColorAt(0.45, QColor("#1f0612"))
            bg.setColorAt(1.0, QColor("#090206"))
        elif eapm >= 0.60:
            bg.setColorAt(0.0, QColor("#0d0818"))
            bg.setColorAt(0.50, QColor("#1d0c1e"))
            bg.setColorAt(1.0, QColor("#06050e"))
        else:
            bg.setColorAt(0.0, QColor("#02050d"))
            bg.setColorAt(0.45, QColor("#07152b"))
            bg.setColorAt(1.0, QColor("#030812"))
        painter.fillRect(self.rect(), bg)

        # Subtle horizon cyber-glow
        glow = QRadialGradient(w * 0.5, h * 0.42, max(w, h) * 0.55)
        glow_col = QColor(239, 68, 68, 42) if panic else QColor(14, 165, 233, 38)
        glow.setColorAt(0.0, glow_col)
        glow.setColorAt(1.0, QColor(0, 0, 0, 0))
        painter.fillRect(self.rect(), glow)

        # 2. Infinite Perspective Cyber-Grid & Zone Rings
        self._draw_cyber_grid(painter, w, h, panic, eapm)

        if not snap:
            painter.setPen(QColor("#38bdf8"))
            painter.setFont(QFont("Consolas", 13, QFont.Weight.Bold))
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "INITIALIZING GIBSON TELEMETRY MATRIX...")
            painter.end()
            return

        node_map = {n.node_id: n for n in snap.nodes}
        visible_edges = [e for e in snap.edges if self._edge_visible(e)]
        connected_ids: Set[str] = set()
        for e in visible_edges:
            connected_ids.add(e.source_id)
            connected_ids.add(e.target_id)

        # 3. Perimeter Wall & Firewall Shield Ring (radius ~250)
        self._draw_perimeter_ring(painter, w, h, snap)

        # 4. Draw Threat Shockwaves on Floor
        self._draw_pulses(painter, w, h, snap, node_map)

        # 5. Depth-Sort All 3D Structures (Back-to-Front Painter's Algorithm)
        sorted_nodes: List[Tuple[float, CyberNode]] = []
        for n in snap.nodes:
            proj = self.camera.project(n.x, n.y + n.height * 0.5, n.z, w, h)
            if proj is not None:
                sorted_nodes.append((proj[2], n))
        sorted_nodes.sort(key=lambda item: -item[0])

        # Draw edges underneath or interwoven with mid-city depth
        self._draw_edges(painter, w, h, visible_edges, node_map, snap.panic_mode)

        # Draw 3D Gibson Buildings, Decoy Pyramids, Port Gates, Orbital Satellites
        label_candidates: List[Tuple[float, float, float, CyberNode, float]] = []
        for z_cam, node in sorted_nodes:
            opacity = self._node_opacity(node, connected_ids)
            is_sel = (node.node_id == self.selected_node_id)
            is_hov = (node.node_id == self.hovered_node_id)
            if node.kind == "decoy_tower":
                top_pt = self._draw_pyramid_tower(painter, w, h, node, opacity, is_sel, is_hov, z_cam)
            elif node.kind == "orbital_intel":
                top_pt = self._draw_orbital_node(painter, w, h, node, opacity, is_sel, is_hov, z_cam)
            elif node.kind == "port_gate":
                top_pt = self._draw_skyscraper(painter, w, h, node, opacity, is_sel, is_hov, z_cam, is_gate=True)
            else:
                top_pt = self._draw_skyscraper(painter, w, h, node, opacity, is_sel, is_hov, z_cam, is_gate=False)

            if top_pt is not None and opacity >= 0.45:
                label_candidates.append((z_cam, top_pt[0], top_pt[1], node, opacity))

        # 6. Panic Containment Faraday Dome (if active)
        if snap.panic_mode:
            self._draw_panic_dome(painter, w, h)

        # 7. Crisp Zoom-Aware & Priority-Ordered Gibson Labels
        self._draw_labels(painter, w, h, label_candidates)

        # 8. Corner Cyber-HUD Framing & Scanline Vignette
        self._draw_hud_corners(painter, w, h, snap)
        painter.end()

    def _draw_cyber_grid(self, painter: QPainter, w: float, h: float, panic: bool, eapm: float):
        extent = 630.0
        step = 45.0
        base_rgb = (244, 63, 94) if panic else ((245, 158, 11) if eapm >= 0.6 else (14, 165, 233))

        v = -extent
        idx = 0
        while v <= extent + 1e-4:
            is_major = (idx % 3 == 0)
            alpha = 46 if is_major else 18
            pen = QPen(QColor(base_rgb[0], base_rgb[1], base_rgb[2], alpha), 1.1 if is_major else 0.7)
            painter.setPen(pen)

            p1 = self.camera.project(v, 0.0, -extent, w, h)
            p2 = self.camera.project(v, 0.0, extent, w, h)
            if p1 and p2:
                painter.drawLine(QPointF(p1[0], p1[1]), QPointF(p2[0], p2[1]))

            q1 = self.camera.project(-extent, 0.0, v, w, h)
            q2 = self.camera.project(extent, 0.0, v, w, h)
            if q1 and q2:
                painter.drawLine(QPointF(q1[0], q1[1]), QPointF(q2[0], q2[1]))

            v += step
            idx += 1

        # Concentric Cyber-Zone Rings (Core, Inner City, Perimeter Wall, LAN, Outer WAN)
        ring_specs = [
            (66.0, QColor(52, 211, 153, 85), 1.2),
            (196.0, QColor(56, 189, 248, 70), 1.1),
            (254.0, QColor(244, 63, 94, 110) if panic else QColor(251, 191, 36, 95), 1.6),
            (366.0, QColor(45, 212, 191, 55), 1.0),
            (545.0, QColor(129, 140, 248, 45), 1.0),
        ]
        for rad, col, width in ring_specs:
            painter.setPen(QPen(col, width))
            prev = None
            for cos_a, sin_a in _UNIT_CIRCLE_56:
                pt = self.camera.project(rad * cos_a, 0.0, rad * sin_a, w, h)
                if prev is not None and pt is not None:
                    painter.drawLine(QPointF(prev[0], prev[1]), QPointF(pt[0], pt[1]))
                prev = pt

    def _draw_perimeter_ring(self, painter: QPainter, w: float, h: float, snap: CyberCitySnapshot):
        """Draws the 3D octagonal Firewall Perimeter Shield Wall around the Inner City."""
        rad = 250.0
        wall_h = 26.0 if not snap.panic_mode else 44.0
        segs = 16
        base_col = QColor(239, 68, 68) if snap.panic_mode else (QColor(56, 189, 248) if snap.icmp_blocked else QColor(34, 211, 238))
        fill_col = QColor(base_col.red(), base_col.green(), base_col.blue(), 26 if not snap.panic_mode else 52)
        edge_pen = QPen(QColor(base_col.red(), base_col.green(), base_col.blue(), 135), 1.3)

        for i in range(segs):
            a0 = (2.0 * math.pi * i) / segs
            a1 = (2.0 * math.pi * (i + 1)) / segs
            p00 = self.camera.project(rad * math.cos(a0), 0.0, rad * math.sin(a0), w, h)
            p10 = self.camera.project(rad * math.cos(a1), 0.0, rad * math.sin(a1), w, h)
            p11 = self.camera.project(rad * math.cos(a1), wall_h, rad * math.sin(a1), w, h)
            p01 = self.camera.project(rad * math.cos(a0), wall_h, rad * math.sin(a0), w, h)
            if p00 and p10 and p11 and p01:
                poly = QPolygonF([
                    QPointF(p00[0], p00[1]), QPointF(p10[0], p10[1]),
                    QPointF(p11[0], p11[1]), QPointF(p01[0], p01[1]),
                ])
                painter.setPen(edge_pen)
                painter.setBrush(fill_col)
                painter.drawPolygon(poly)

    def _draw_panic_dome(self, painter: QPainter, w: float, h: float):
        """Draws the glowing crimson geodesic containment dome when Panic Lockdown is active."""
        rad = 250.0
        pulse = 0.55 + 0.45 * math.sin(self._anim_phase * 4.0)
        painter.setPen(QPen(QColor(248, 113, 113, int(90 + 70 * pulse)), 1.3))
        for lat_deg in (20, 42, 65):
            lat = math.radians(lat_deg)
            ry = rad * math.sin(lat) * 0.72
            rr = rad * math.cos(lat)
            prev = None
            for cos_a, sin_a in _UNIT_CIRCLE_36:
                pt = self.camera.project(rr * cos_a, ry, rr * sin_a, w, h)
                if prev and pt:
                    painter.drawLine(QPointF(prev[0], prev[1]), QPointF(pt[0], pt[1]))
                prev = pt
        for cos_lon, sin_lon in _DOME_LAT_6:
            prev = None
            for cos_a, sin_a in _UNIT_HALF_18:
                r_cos = rad * cos_a
                px = r_cos * cos_lon
                py = rad * sin_a * 0.72
                pz = r_cos * sin_lon
                pt = self.camera.project(px, py, pz, w, h)
                if prev and pt:
                    painter.drawLine(QPointF(prev[0], prev[1]), QPointF(pt[0], pt[1]))
                prev = pt

    def _draw_pulses(self, painter: QPainter, w: float, h: float, snap: CyberCitySnapshot, node_map: Dict[str, CyberNode]):
        for p in snap.pulses:
            node = node_map.get(p.node_id)
            if not node:
                continue
            phase = (self._anim_phase * 0.9 + (hash(p.node_id) % 7) * 0.14) % 1.0
            rad = 18.0 + phase * 62.0
            alpha = int(190 * (1.0 - phase))
            c_hex = ROLE_COLORS.get(p.color_role, ROLE_COLORS["alert"])[0]
            col = QColor(c_hex)
            col.setAlpha(alpha)
            painter.setPen(QPen(col, 2.0))
            prev = None
            for cos_a, sin_a in _UNIT_CIRCLE_24:
                pt = self.camera.project(node.x + rad * cos_a, 1.0, node.z + rad * sin_a, w, h)
                if prev and pt:
                    painter.drawLine(QPointF(prev[0], prev[1]), QPointF(pt[0], pt[1]))
                prev = pt

    def _draw_skyscraper(
        self,
        painter: QPainter,
        w: float,
        h: float,
        node: CyberNode,
        opacity: float,
        is_selected: bool,
        is_hovered: bool,
        z_cam: float,
        is_gate: bool = False,
    ) -> Optional[Tuple[float, float]]:
        """Renders a 3D Gibson glass skyscraper with neon wireframe & glowing data floor bands."""
        hw = node.width * 0.5
        hd = node.depth * 0.5
        y0 = node.y
        y1 = node.y + node.height

        c_hex, g_hex = ROLE_COLORS.get(node.color_role, ROLE_COLORS["trusted"])
        primary = QColor(c_hex)
        glow_c = QColor(g_hex)

        # Corner vertices: bottom 0..3, top 4..7
        world_corners = [
            (node.x - hw, y0, node.z - hd),  # 0: -x, -z
            (node.x + hw, y0, node.z - hd),  # 1: +x, -z
            (node.x + hw, y0, node.z + hd),  # 2: +x, +z
            (node.x - hw, y0, node.z + hd),  # 3: -x, +z
            (node.x - hw, y1, node.z - hd),  # 4
            (node.x + hw, y1, node.z - hd),  # 5
            (node.x + hw, y1, node.z + hd),  # 6
            (node.x - hw, y1, node.z + hd),  # 7
        ]
        proj = [self.camera.project(cx, cy, cz, w, h) for (cx, cy, cz) in world_corners]
        if any(p is None for p in proj):
            return None

        pts = [QPointF(p[0], p[1]) for p in proj]  # type: ignore[index]

        # Backface visibility relative to camera
        vx = self.camera.cam_x - node.x
        vy = self.camera.cam_y - (y0 + node.height * 0.5)
        vz = self.camera.cam_z - node.z

        faces: List[Tuple[Tuple[int, int, int, int], float, bool]] = []
        if vz < -hd:
            faces.append(((0, 1, 5, 4), 0.72, False))  # -Z
        if vz > hd:
            faces.append(((3, 2, 6, 7), 0.92, False))  # +Z
        if vx < -hw:
            faces.append(((0, 3, 7, 4), 0.78, False))  # -X
        if vx > hw:
            faces.append(((1, 2, 6, 5), 0.85, False))  # +X
        if vy > node.height * 0.5:
            faces.append(((4, 5, 6, 7), 1.0, True))    # Roof +Y

        # Sort faces back-to-front by average projected depth
        faces_sorted = sorted(
            faces,
            key=lambda f: -sum(proj[idx][2] for idx in f[0]) / 4.0,  # type: ignore[index]
        )

        # Draw translucent neon cyber-glass faces & floor slices
        full_poly_pts: List[QPointF] = []
        edge_alpha = int(235 * opacity) if not (is_selected or is_hovered) else 255
        fill_alpha = int((98 if is_selected else 62) * opacity)

        for (i0, i1, i2, i3), shade, is_roof in faces_sorted:
            poly = QPolygonF([pts[i0], pts[i1], pts[i2], pts[i3]])
            full_poly_pts.extend([pts[i0], pts[i1], pts[i2], pts[i3]])

            face_col = QColor(
                int(glow_c.red() * 0.55 + primary.red() * 0.45 * shade),
                int(glow_c.green() * 0.55 + primary.green() * 0.45 * shade),
                int(glow_c.blue() * 0.55 + primary.blue() * 0.45 * shade),
                fill_alpha if not is_roof else int(fill_alpha * 1.35),
            )
            border_col = QColor(primary.red(), primary.green(), primary.blue(), edge_alpha)
            painter.setPen(QPen(border_col, 2.2 if (is_selected or is_hovered) else (1.5 if node.kind == "citadel" else 1.1)))
            painter.setBrush(face_col)
            painter.drawPolygon(poly)

            # Gibson glowing floor-slice lines & animated cyber-windows on vertical walls
            if not is_roof and node.height >= 34.0 and opacity >= 0.45:
                floors = min(10, max(3, int(node.height / 14.0)))
                seed_bits = hash(node.node_id)
                for fl in range(1, floors):
                    t = fl / float(floors)
                    lx0 = pts[i0].x() + (pts[i3].x() - pts[i0].x()) * t
                    ly0 = pts[i0].y() + (pts[i3].y() - pts[i0].y()) * t
                    lx1 = pts[i1].x() + (pts[i2].x() - pts[i1].x()) * t
                    ly1 = pts[i1].y() + (pts[i2].y() - pts[i1].y()) * t
                    flicker = ((seed_bits + fl + int(self._anim_phase * 2.0)) % 5) == 0
                    slice_alpha = int((135 if flicker else 55) * opacity)
                    painter.setPen(QPen(QColor(primary.red(), primary.green(), primary.blue(), slice_alpha), 0.9))
                    painter.drawLine(QPointF(lx0, ly0), QPointF(lx1, ly1))

        # Blocked X-cage overlay for blocked applications / blocked IPs
        if node.color_role == "blocked" and opacity >= 0.4:
            cage_col = QColor(248, 113, 113, int(200 * opacity))
            painter.setPen(QPen(cage_col, 1.4, Qt.PenStyle.DashLine))
            for (i0, i1, i2, i3), _, is_roof in faces_sorted:
                if not is_roof:
                    painter.drawLine(pts[i0], pts[i2])
                    painter.drawLine(pts[i1], pts[i3])

        # Citadel / Listening Tower / Dev Lease rooftop beacon spires
        roof_center = self.camera.project(node.x, y1, node.z, w, h)
        if roof_center is not None:
            has_spire = (
                node.kind == "citadel"
                or bool(node.metadata.get("listen_ports"))
                or bool(node.metadata.get("is_lease"))
                or bool(node.metadata.get("beacon"))
            )
            if has_spire:
                spire_h = 34.0 if node.kind == "citadel" else (22.0 if node.metadata.get("beacon") else 15.0)
                tip = self.camera.project(node.x, y1 + spire_h, node.z, w, h)
                if tip is not None:
                    painter.setPen(QPen(QColor(primary.red(), primary.green(), primary.blue(), int(220 * opacity)), 1.6))
                    painter.drawLine(QPointF(roof_center[0], roof_center[1]), QPointF(tip[0], tip[1]))
                    r_dot = 4.2 if node.kind == "citadel" else 2.8
                    painter.setBrush(QColor(255, 255, 255, int(220 * opacity)))
                    painter.drawEllipse(QPointF(tip[0], tip[1]), r_dot, r_dot)

                    # Rotating BeaconEntropyShaper C2 ring on rooftop!
                    if node.metadata.get("beacon"):
                        pulse = (self._anim_phase * 1.4) % 1.0
                        ring_r = 6.0 + pulse * 16.0
                        painter.setPen(QPen(QColor(251, 113, 133, int(220 * (1.0 - pulse))), 1.6))
                        painter.setBrush(Qt.BrushStyle.NoBrush)
                        painter.drawEllipse(QPointF(tip[0], tip[1]), ring_r, ring_r * 0.55)

        # Register screen-space hit polygon (bounding convex hull rect)
        if full_poly_pts:
            xs = [p.x() for p in full_poly_pts]
            ys = [p.y() for p in full_poly_pts]
            hit_poly = QPolygonF([
                QPointF(min(xs) - 4, min(ys) - 4),
                QPointF(max(xs) + 4, min(ys) - 4),
                QPointF(max(xs) + 4, max(ys) + 4),
                QPointF(min(xs) - 4, max(ys) + 4),
            ])
            self._hit_nodes.append((z_cam, hit_poly, node.node_id))

            if is_selected or is_hovered:
                self._draw_target_reticle(painter, min(xs) - 6, min(ys) - 6, max(xs) + 6, max(ys) + 6, primary, is_selected)

        return (roof_center[0], roof_center[1]) if roof_center else None

    def _draw_pyramid_tower(
        self,
        painter: QPainter,
        w: float,
        h: float,
        node: CyberNode,
        opacity: float,
        is_selected: bool,
        is_hovered: bool,
        z_cam: float,
    ) -> Optional[Tuple[float, float]]:
        """Renders TrapNet™ / MirageNet™ active deception honey-pyramids."""
        hw = node.width * 0.55
        hd = node.depth * 0.55
        base = [
            self.camera.project(node.x - hw, node.y, node.z - hd, w, h),
            self.camera.project(node.x + hw, node.y, node.z - hd, w, h),
            self.camera.project(node.x + hw, node.y, node.z + hd, w, h),
            self.camera.project(node.x - hw, node.y, node.z + hd, w, h),
        ]
        apex = self.camera.project(node.x, node.y + node.height, node.z, w, h)
        if apex is None or any(b is None for b in base):
            return None

        c_hex, _ = ROLE_COLORS.get(node.color_role, ROLE_COLORS["decoy"])
        col = QColor(c_hex)
        pts = [QPointF(b[0], b[1]) for b in base]  # type: ignore[index]
        ap_pt = QPointF(apex[0], apex[1])

        painter.setPen(QPen(QColor(col.red(), col.green(), col.blue(), int(240 * opacity)), 1.6))
        painter.setBrush(QColor(col.red(), col.green(), col.blue(), int(78 * opacity)))
        for i in range(4):
            j = (i + 1) % 4
            tri = QPolygonF([pts[i], pts[j], ap_pt])
            painter.drawPolygon(tri)

        # Spinning QuantumTarpit deception halo
        if node.metadata.get("is_active"):
            spin = self._anim_phase * 2.4
            rx = 11.0 + 2.5 * math.sin(spin)
            painter.setPen(QPen(QColor(251, 191, 36, int(190 * opacity)), 1.4))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(ap_pt, rx, rx * 0.55)

        all_x = [p.x() for p in pts] + [ap_pt.x()]
        all_y = [p.y() for p in pts] + [ap_pt.y()]
        hit_poly = QPolygonF([
            QPointF(min(all_x) - 5, min(all_y) - 5),
            QPointF(max(all_x) + 5, min(all_y) - 5),
            QPointF(max(all_x) + 5, max(all_y) + 5),
            QPointF(min(all_x) - 5, max(all_y) + 5),
        ])
        self._hit_nodes.append((z_cam, hit_poly, node.node_id))
        if is_selected or is_hovered:
            self._draw_target_reticle(painter, min(all_x) - 6, min(all_y) - 6, max(all_x) + 6, max(all_y) + 6, col, is_selected)
        return ap_pt.x(), ap_pt.y()

    def _draw_orbital_node(
        self,
        painter: QPainter,
        w: float,
        h: float,
        node: CyberNode,
        opacity: float,
        is_selected: bool,
        is_hovered: bool,
        z_cam: float,
    ) -> Optional[Tuple[float, float]]:
        """Renders floating 3D octahedron satellites for DarkWeb & Abuse.ch Intel."""
        bob = math.sin(self._anim_phase * 1.8 + node.x) * 6.0
        cy = node.y + bob
        r = 14.0
        verts = [
            self.camera.project(node.x, cy + r, node.z, w, h),
            self.camera.project(node.x, cy - r, node.z, w, h),
            self.camera.project(node.x + r, cy, node.z, w, h),
            self.camera.project(node.x - r, cy, node.z, w, h),
            self.camera.project(node.x, cy, node.z + r, w, h),
            self.camera.project(node.x, cy, node.z - r, w, h),
        ]
        if any(v is None for v in verts):
            return None
        pts = [QPointF(v[0], v[1]) for v in verts]  # type: ignore[index]
        c_hex, _ = ROLE_COLORS.get(node.color_role, ROLE_COLORS["intel"])
        col = QColor(c_hex)
        painter.setPen(QPen(QColor(col.red(), col.green(), col.blue(), int(235 * opacity)), 1.5))
        painter.setBrush(QColor(col.red(), col.green(), col.blue(), int(72 * opacity)))
        ring = [pts[2], pts[4], pts[3], pts[5]]
        for top_i in (0, 1):
            for k in range(4):
                painter.drawPolygon(QPolygonF([pts[top_i], ring[k], ring[(k + 1) % 4]]))

        xs = [p.x() for p in pts]
        ys = [p.y() for p in pts]
        hit_poly = QPolygonF([
            QPointF(min(xs) - 5, min(ys) - 5),
            QPointF(max(xs) + 5, min(ys) - 5),
            QPointF(max(xs) + 5, max(ys) + 5),
            QPointF(min(xs) - 5, max(ys) + 5),
        ])
        self._hit_nodes.append((z_cam, hit_poly, node.node_id))
        if is_selected or is_hovered:
            self._draw_target_reticle(painter, min(xs) - 6, min(ys) - 6, max(xs) + 6, max(ys) + 6, col, is_selected)
        return pts[0].x(), pts[0].y()

    def _draw_target_reticle(
        self, painter: QPainter, x0: float, y0: float, x1: float, y1: float, col: QColor, solid: bool
    ):
        """Draws iconic Hackers-style corner targeting brackets around selected/hovered node."""
        arm = min(14.0, (x1 - x0) * 0.3, (y1 - y0) * 0.3)
        pen = QPen(QColor("#ffffff") if solid else col, 2.2 if solid else 1.6)
        painter.setPen(pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for cx, cy, sx, sy in (
            (x0, y0, 1, 1), (x1, y0, -1, 1),
            (x0, y1, 1, -1), (x1, y1, -1, -1),
        ):
            painter.drawLine(QPointF(cx, cy), QPointF(cx + sx * arm, cy))
            painter.drawLine(QPointF(cx, cy), QPointF(cx, cy + sy * arm))

    def _draw_edges(
        self,
        painter: QPainter,
        w: float,
        h: float,
        edges: List[CyberEdge],
        node_map: Dict[str, CyberNode],
        panic_mode: bool,
    ):
        """Renders 3D Bezier cyber-conduits and animated directional telemetry packets."""
        for edge in edges:
            src = node_map.get(edge.source_id)
            dst = node_map.get(edge.target_id)
            if not src or not dst:
                continue

            opacity = 1.0
            if self.blast_radius_active and self.blast_edges:
                opacity = 1.0 if edge.edge_id in self.blast_edges else 0.12
            elif self.search_query:
                opacity = 1.0 if (self._node_matches_search(src) or self._node_matches_search(dst)) else 0.14

            is_sel = (edge.edge_id == self.selected_edge_id)
            if edge.is_blocked or edge.severity in ("critical", "blocked"):
                base_col = QColor("#ef4444")
            elif edge.severity == "warning":
                base_col = QColor("#fbbf24")
            else:
                base_col = QColor(EDGE_COLORS.get(edge.direction, "#38bdf8"))

            # Anchor heights & arc heights by direction
            p0 = (src.x, src.y + src.height * 0.72, src.z)
            p1 = (dst.x, dst.y + dst.height * 0.72, dst.z)

            dist_xz = math.hypot(p1[0] - p0[0], p1[2] - p0[2])
            if edge.direction == "INTERNAL":
                arc_boost = 18.0 + min(45.0, dist_xz * 0.14)
            elif edge.direction == "INBOUND":
                arc_boost = 44.0 + min(95.0, dist_xz * 0.18)
            else:
                arc_boost = 55.0 + min(120.0, dist_xz * 0.22)

            ctrl = (
                (p0[0] + p1[0]) * 0.5,
                max(p0[1], p1[1]) + arc_boost,
                (p0[2] + p1[2]) * 0.5,
            )

            # Sample 3D quadratic Bezier curve
            steps = 14
            pts_2d: List[Tuple[float, float]] = []
            pts_3d: List[Tuple[float, float, float]] = []
            for s_idx in range(steps + 1):
                t = s_idx / float(steps)
                omt = 1.0 - t
                bx = omt * omt * p0[0] + 2 * omt * t * ctrl[0] + t * t * p1[0]
                by = omt * omt * p0[1] + 2 * omt * t * ctrl[1] + t * t * p1[1]
                bz = omt * omt * p0[2] + 2 * omt * t * ctrl[2] + t * t * p1[2]
                pts_3d.append((bx, by, bz))
                pr = self.camera.project(bx, by, bz, w, h)
                if pr is not None:
                    pts_2d.append((pr[0], pr[1]))

            if len(pts_2d) < 2:
                continue

            self._hit_edges.append((pts_2d, edge.edge_id))

            path = QPainterPath(QPointF(pts_2d[0][0], pts_2d[0][1]))
            for px, py in pts_2d[1:]:
                path.lineTo(QPointF(px, py))

            line_alpha = int((225 if is_sel else (175 if edge.severity in ("critical", "blocked", "elevated") else 115)) * opacity)
            line_col = QColor(base_col.red(), base_col.green(), base_col.blue(), line_alpha)
            pen_style = Qt.PenStyle.DashLine if edge.is_blocked else Qt.PenStyle.SolidLine
            line_w = 2.6 if is_sel else (1.9 if edge.conn_count > 2 or edge.is_beacon else 1.2)
            painter.setPen(QPen(line_col, line_w, pen_style))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(path)

            # Animated directional telemetry packets!
            if opacity >= 0.35:
                seed = (hash(edge.edge_id) & 0xFFFF) / 65535.0
                num_pkts = 1 if edge.conn_count <= 2 else min(3, 1 + edge.conn_count // 3)
                # Blocked inbound/outbound flows deflect right at the Firewall Perimeter Wall
                deflected = edge.is_blocked and edge.direction in ("INBOUND", "OUTBOUND")
                max_t = 0.48 if deflected else 1.0
                for pk_i in range(num_pkts):
                    t_pkt = ((self._anim_phase * (0.45 * edge.packet_rate) + seed + pk_i / float(num_pkts)) % 1.0) * max_t
                    omt = 1.0 - t_pkt
                    px = omt * omt * p0[0] + 2 * omt * t_pkt * ctrl[0] + t_pkt * t_pkt * p1[0]
                    py = omt * omt * p0[1] + 2 * omt * t_pkt * ctrl[1] + t_pkt * t_pkt * p1[1]
                    pz = omt * omt * p0[2] + 2 * omt * t_pkt * ctrl[2] + t_pkt * t_pkt * p1[2]
                    pr = self.camera.project(px, py, pz, w, h)
                    if pr is not None:
                        pkt_col = QColor("#fca5a5") if edge.is_blocked else QColor("#ffffff")
                        pkt_col.setAlpha(int(240 * opacity))
                        painter.setPen(Qt.PenStyle.NoPen)
                        painter.setBrush(QColor(base_col.red(), base_col.green(), base_col.blue(), int(120 * opacity)))
                        painter.drawEllipse(QPointF(pr[0], pr[1]), 5.2, 5.2)
                        painter.setBrush(pkt_col)
                        painter.drawEllipse(QPointF(pr[0], pr[1]), 2.5, 2.5)
                if deflected:
                    omt = 1.0 - max_t
                    sx_w = omt * omt * p0[0] + 2 * omt * max_t * ctrl[0] + max_t * max_t * p1[0]
                    sy_w = omt * omt * p0[1] + 2 * omt * max_t * ctrl[1] + max_t * max_t * p1[1]
                    sz_w = omt * omt * p0[2] + 2 * omt * max_t * ctrl[2] + max_t * max_t * p1[2]
                    sp = self.camera.project(sx_w, sy_w, sz_w, w, h)
                    if sp is not None:
                        spark_r = 4.5 + 2.5 * abs(math.sin(self._anim_phase * 5.0 + seed * 6.0))
                        painter.setPen(QPen(QColor(248, 113, 113, int(210 * opacity)), 1.5))
                        painter.setBrush(Qt.BrushStyle.NoBrush)
                        painter.drawEllipse(QPointF(sp[0], sp[1]), spark_r, spark_r)

    def _draw_labels(
        self,
        painter: QPainter,
        w: float,
        h: float,
        candidates: List[Tuple[float, float, float, CyberNode, float]],
    ):
        """Draws crisp non-overlapping HUD labels prioritizing selected, hovered, alerted, and close towers."""
        def _priority(item: Tuple[float, float, float, CyberNode, float]) -> Tuple[int, float, float]:
            z_cam, _, _, node, _ = item
            is_hi = 0 if (node.node_id in (self.selected_node_id, self.hovered_node_id) or node.kind == "citadel") else 1
            is_threat = 0 if node.risk_score >= 0.5 else 1
            return (is_hi, is_threat, z_cam)

        ordered = sorted(candidates, key=_priority)
        placed_rects: List[QRectF] = []
        font = QFont("Consolas", 8, QFont.Weight.Bold)
        painter.setFont(font)
        fm = QFontMetrics(font)

        max_labels = 26
        shown = 0
        for z_cam, sx, sy, node, opacity in ordered:
            if shown >= max_labels:
                break
            if sx < -40 or sx > w + 40 or sy < 10 or sy > h - 10:
                continue

            is_focus = node.node_id in (self.selected_node_id, self.hovered_node_id)
            lbl = node.label if len(node.label) <= 24 else node.label[:22] + ".."
            tw = fm.horizontalAdvance(lbl) + 12
            th = fm.height() + 4
            rect = QRectF(sx - tw * 0.5, sy - th - 8, tw, th)

            if not is_focus and any(rect.intersects(r) for r in placed_rects):
                continue
            placed_rects.append(rect)
            shown += 1

            c_hex, _ = ROLE_COLORS.get(node.color_role, ROLE_COLORS["trusted"])
            c = QColor(c_hex)
            bg_alpha = int((215 if is_focus else 165) * opacity)
            painter.setPen(QPen(QColor(c.red(), c.green(), c.blue(), int(220 * opacity)), 1.0))
            painter.setBrush(QColor(5, 11, 24, bg_alpha))
            painter.drawRoundedRect(rect, 3.0, 3.0)

            painter.setPen(QColor(255, 255, 255, int(245 * opacity)))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, lbl)

    def _draw_hud_corners(self, painter: QPainter, w: float, h: float, snap: CyberCitySnapshot):
        """Draws minimal Hackers-style tactical HUD reticles and telemetry watermark."""
        c = QColor("#ef4444") if snap.panic_mode else QColor("#38bdf8")
        c.setAlpha(110)
        painter.setPen(QPen(c, 1.5))
        arm = 20.0
        m = 10.0
        for cx, cy, sx, sy in (
            (m, m, 1, 1), (w - m, m, -1, 1),
            (m, h - m, 1, -1), (w - m, h - m, -1, -1),
        ):
            painter.drawLine(QPointF(cx, cy), QPointF(cx + sx * arm, cy))
            painter.drawLine(QPointF(cx, cy), QPointF(cx, cy + sy * arm))

        # Bottom-left live legend overlay
        painter.setFont(QFont("Consolas", 8))
        legend_items = [
            ("#38bdf8", "OUTBOUND (Inside→Out)"),
            ("#fb923c", "INBOUND (Out→Inside)"),
            ("#34d399", "INTERNAL (Loopback/Ancestry)"),
            ("#f59e0b", "TRAPNET Decoy"),
            ("#ef4444", "BLOCKED / C2 / Alert"),
        ]
        lx = 18.0
        ly = h - 22.0
        for hex_c, txt in legend_items:
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(hex_c))
            painter.drawEllipse(QPointF(lx + 4, ly), 3.5, 3.5)
            painter.setPen(QColor(215, 228, 245, 210))
            painter.drawText(QPointF(lx + 12, ly + 4), txt)
            lx += 12 + QFontMetrics(painter.font()).horizontalAdvance(txt) + 14
            if lx > w - 120:
                break


class CyberMapPage(QWidget if HAS_PYQT6 else object):
    """Gibson 3D Cyber-City Page: Live Topology, Inbound/Outbound/Internal Matrix & Kinetic Controls."""

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.telemetry = CyberMapTelemetryEngine(main_win=main_win)
        self._snapshot: Optional[CyberCitySnapshot] = None
        self._pending_focus_query: Optional[str] = None
        self._render_sigs: Dict[str, Any] = {}
        self._init_ui()

    def _init_ui(self):
        if not HAS_PYQT6:
            return

        root = QVBoxLayout(self)
        root.setContentsMargins(14, 12, 14, 12)
        root.setSpacing(10)

        # ── Top Command Bar ──────────────────────────────────────────────
        cmd_card = QFrame()
        cmd_card.setProperty("class", "stat-card")
        cmd_lay = QVBoxLayout(cmd_card)
        cmd_lay.setContentsMargins(12, 8, 12, 8)
        cmd_lay.setSpacing(8)

        row1 = QHBoxLayout()
        row1.setSpacing(10)

        lbl_title = QLabel("🏙️ ALCHEMAP™ GIBSON 3D CYBER MATRIX")
        lbl_title.setStyleSheet("font-size: 14px; font-weight: bold; color: #38bdf8;")
        row1.addWidget(lbl_title)

        self.lbl_hud_stats = QLabel("Loading telemetry...")
        self.lbl_hud_stats.setProperty("class", "subtitle-text")
        self.lbl_hud_stats.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        row1.addWidget(self.lbl_hud_stats, stretch=1)

        self.btn_bastion = QPushButton("🛡️ Financial Bastion")
        self.btn_bastion.setToolTip("Toggle AegisChameleon Financial Bastion zero-trust isolation")
        self.btn_bastion.clicked.connect(self._toggle_financial_bastion)
        row1.addWidget(self.btn_bastion)

        self.btn_refresh = QPushButton("🔄 Sync Now")
        self.btn_refresh.clicked.connect(lambda: self.refresh(force_poll=True))
        row1.addWidget(self.btn_refresh)
        cmd_lay.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(6)

        # Traffic Lens Filters (ALL / OUT / IN / INSIDE / THREATS)
        self.lens_buttons: Dict[str, QPushButton] = {}
        for lens_id, lbl in (
            ("ALL", "🌐 All Traffic"),
            ("OUTBOUND", "↗ Outbound (Out)"),
            ("INBOUND", "↙ Inbound (In)"),
            ("INTERNAL", "🔁 Internal (Inside)"),
            ("THREATS", "🚨 Threats && Blocks"),
        ):
            btn = QPushButton(lbl)
            btn.setCheckable(True)
            btn.setChecked(lens_id == "ALL")
            btn.clicked.connect(lambda _, lid=lens_id: self._set_lens(lid))
            self.lens_buttons[lens_id] = btn
            row2.addWidget(btn)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Locate PID, app, IP, port, alert...")
        self.search_input.textChanged.connect(self._on_search_changed)
        self.search_input.returnPressed.connect(self._jump_to_first_match)
        row2.addWidget(self.search_input, stretch=1)

        self.combo_camera = QComboBox()
        self.combo_camera.setMinimumWidth(148)
        self.combo_camera.addItem("🎥 Gibson Flyover", "flyover")
        self.combo_camera.addItem("🛰️ Orbital 3D", "orbital")
        self.combo_camera.addItem("🧱 Perimeter Wall", "perimeter")
        self.combo_camera.addItem("📡 Top-Down Radar", "topdown")
        self.combo_camera.addItem("🏙️ Street Skyline", "street")
        self.combo_camera.currentIndexChanged.connect(self._on_camera_preset)
        row2.addWidget(self.combo_camera)

        self.btn_blast = QPushButton("💥 Trace Blast Radius")
        self.btn_blast.setCheckable(True)
        self.btn_blast.setToolTip("Highlight the full inside+outside causal web of the selected skyscraper/IP")
        self.btn_blast.toggled.connect(self._on_blast_toggled)
        row2.addWidget(self.btn_blast)

        cmd_lay.addLayout(row2)
        root.addWidget(cmd_card)

        # ── Main Splitter: 3D Gibson Canvas + Right Kinetic Inspector ────
        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.canvas = GibsonCity3DWidget(self)
        self.canvas.node_selected.connect(self._on_node_selected)
        self.canvas.edge_selected.connect(self._on_edge_selected)
        splitter.addWidget(self.canvas)

        # Right Kinetic Command & Telemetry Drawer
        drawer = QFrame()
        drawer.setProperty("class", "stat-card")
        drawer.setMinimumWidth(365)
        drawer.setMaximumWidth(460)
        d_lay = QVBoxLayout(drawer)
        d_lay.setContentsMargins(10, 10, 10, 10)
        d_lay.setSpacing(8)

        self.drawer_tabs = QTabWidget()

        # Tab 1: Selected Target Inspector & Kinetic Controls
        tab_insp = QWidget()
        ti_lay = QVBoxLayout(tab_insp)
        ti_lay.setSpacing(8)

        self.lbl_sel_title = QLabel("GIBSON CORE CITADEL")
        self.lbl_sel_title.setStyleSheet("font-size: 14px; font-weight: bold; color: #38bdf8;")
        self.lbl_sel_title.setWordWrap(True)
        ti_lay.addWidget(self.lbl_sel_title)

        self.lbl_sel_badges = QLabel("CORE • SHIELD ONLINE")
        self.lbl_sel_badges.setProperty("class", "subtitle-text")
        self.lbl_sel_badges.setWordWrap(True)
        ti_lay.addWidget(self.lbl_sel_badges)

        self.txt_inspector = QTextEdit()
        self.txt_inspector.setReadOnly(True)
        self.txt_inspector.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        ti_lay.addWidget(self.txt_inspector, stretch=1)

        # Dynamic Kinetic Action Panel (rebuilt for selected node/edge)
        self.actions_box = QWidget()
        self.actions_grid = QGridLayout(self.actions_box)
        self.actions_grid.setContentsMargins(0, 0, 0, 0)
        self.actions_grid.setSpacing(6)
        ti_lay.addWidget(self.actions_box)

        self.drawer_tabs.addTab(tab_insp, "🎯 Inspector")

        # Tab 2: Live Inside / Outside Matrix & Event Ticker
        tab_matrix = QWidget()
        tm_lay = QVBoxLayout(tab_matrix)
        tm_lay.setSpacing(6)

        lbl_m_hint = QLabel("Click any entity to dive camera & inspect connections:")
        lbl_m_hint.setProperty("class", "subtitle-text")
        lbl_m_hint.setStyleSheet("font-size: 11px;")
        tm_lay.addWidget(lbl_m_hint)

        self.list_entities = QListWidget()
        self.list_entities.itemClicked.connect(self._on_entity_clicked)
        tm_lay.addWidget(self.list_entities, stretch=1)

        lbl_ev = QLabel("⚡ Live Gibson Security Feed:")
        lbl_ev.setStyleSheet("font-weight: bold; font-size: 12px;")
        tm_lay.addWidget(lbl_ev)

        self.list_events = QListWidget()
        self.list_events.setMaximumHeight(165)
        self.list_events.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        tm_lay.addWidget(self.list_events)

        self.drawer_tabs.addTab(tab_matrix, "📡 Directory")

        d_lay.addWidget(self.drawer_tabs)
        splitter.addWidget(drawer)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        root.addWidget(splitter, stretch=1)

    # ── Navigation & Focus API ──────────────────────────────────────────

    def set_animation_active(self, active: bool):
        if HAS_PYQT6 and hasattr(self, "canvas"):
            self.canvas.set_animation_active(active)

    def focus_query(self, query: str, lens: Optional[str] = None):
        """Focuses the Gibson 3D Map on a process name, PID, IP, or port."""
        if lens and lens in self.lens_buttons:
            self._set_lens(lens)
        self._pending_focus_query = (query or "").strip()
        if HAS_PYQT6 and hasattr(self, "search_input"):
            self.search_input.setText(self._pending_focus_query)
        self.refresh(force_poll=True)
        self._jump_to_first_match()

    def _set_lens(self, lens_id: str):
        for k, btn in self.lens_buttons.items():
            btn.setChecked(k == lens_id)
            repolish_widget(btn, "suggested-action" if k == lens_id else "")
        self.canvas.set_traffic_lens(lens_id)

    def _on_search_changed(self, text: str):
        self.canvas.set_search_query(text)

    def _jump_to_first_match(self):
        if not self._snapshot:
            return
        q = self.search_input.text().strip().lower()
        if not q:
            return
        for n in self._snapshot.nodes:
            if (
                q in n.label.lower()
                or q in str(n.metadata.get("pid", "")).lower()
                or q in str(n.metadata.get("ip", "")).lower()
                or q in n.node_id.lower()
            ):
                self.canvas.focus_node(n.node_id, dive=True)
                self._on_node_selected(n.node_id)
                return

    def _on_camera_preset(self):
        preset = self.combo_camera.currentData()
        if preset:
            self.canvas.camera.apply_preset(preset)

    def _on_blast_toggled(self, checked: bool):
        repolish_widget(self.btn_blast, "suggested-action" if checked else "")
        self.canvas.set_blast_radius(checked)

    # ── Refresh & Telemetry Binding ─────────────────────────────────────

    def refresh(self, force_poll: bool = False):
        if not HAS_PYQT6:
            return
        if force_poll and hasattr(self.main_win, "monitor") and hasattr(self.main_win.monitor, "refresh_now"):
            try:
                self.main_win.monitor.refresh_now()
            except Exception:
                pass

        snap = self.telemetry.build_snapshot()
        self._snapshot = snap
        self.canvas.set_snapshot(snap)

        st = snap.stats
        eapm_pct = snap.eapm.get("eapm_pct", 5)
        bastion = bool(snap.eapm.get("financial_bastion_active", False))
        self.lbl_hud_stats.setText(
            f"Profile: {snap.active_profile} | EAPM: {eapm_pct}% | "
            f"OUT: {st.get('outbound_flows', 0)} | IN: {st.get('inbound_flows', 0)} | "
            f"INSIDE: {st.get('internal_flows', 0)} | BLOCKED: {st.get('blocked_flows', 0)} | "
            f"BW ↓{snap.bandwidth_rx_kbps:.1f} ↑{snap.bandwidth_tx_kbps:.1f} KB/s"
        )
        if hasattr(self, "btn_bastion"):
            self.btn_bastion.setText("🟢 Bastion Active" if bastion else "🛡️ Financial Bastion")
            repolish_widget(self.btn_bastion, "suggested-action" if bastion else "")

        self._populate_directory(snap)
        if self.canvas.selected_edge_id:
            self._on_edge_selected(self.canvas.selected_edge_id)
        elif self.canvas.selected_node_id:
            self._on_node_selected(self.canvas.selected_node_id)

        if self._pending_focus_query:
            q = self._pending_focus_query
            self._pending_focus_query = None
            self.search_input.setText(q)
            self._jump_to_first_match()

    def _populate_directory(self, snap: CyberCitySnapshot):
        ranked = sorted(
            snap.nodes,
            key=lambda n: (
                0 if n.risk_score >= 0.5 else 1,
                0 if n.kind == "process" else (1 if n.kind == "remote_host" else 2),
                -n.metadata.get("conn_count", n.metadata.get("hit_count", 0)),
                n.label,
            ),
        )[:90]
        ent_sig = tuple((n.node_id, n.label, n.subtitle, round(n.risk_score, 2)) for n in ranked)
        if self._render_sigs.get("entities") != ent_sig:
            self._render_sigs["entities"] = ent_sig
            vbar = self.list_entities.verticalScrollBar()
            spos = vbar.value() if vbar else 0
            self.list_entities.clear()
            for n in ranked:
                zone_tag = "IN" if n.zone in ("CORE", "INSIDE") else ("WALL" if n.zone == "PERIMETER" else "OUT")
                badge = "🚨" if n.risk_score >= 0.8 else ("⚠️" if n.risk_score >= 0.45 else ("🍯" if n.kind == "decoy_tower" else "💠"))
                item = QListWidgetItem(f"{badge} [{zone_tag}] {n.label} — {n.subtitle}")
                item.setData(Qt.ItemDataRole.UserRole, n.node_id)
                self.list_entities.addItem(item)
            if vbar:
                vbar.setValue(min(spos, vbar.maximum()))

        ev_sig = tuple((ev.get("timestamp"), ev.get("severity"), ev.get("message")) for ev in snap.recent_events[:18])
        if self._render_sigs.get("events") != ev_sig:
            self._render_sigs["events"] = ev_sig
            vbar_e = self.list_events.verticalScrollBar()
            spos_e = vbar_e.value() if vbar_e else 0
            self.list_events.clear()
            if not snap.recent_events:
                self.list_events.addItem("✓ No critical incidents logged.")
            else:
                for ev in snap.recent_events[:18]:
                    t_str = str(ev.get("timestamp", ""))[11:19]
                    sev = str(ev.get("severity", "")).upper()
                    icon = "🔴" if sev == "CRITICAL" else ("🟡" if sev == "WARNING" else "🔵")
                    self.list_events.addItem(f"{icon} [{t_str}] {ev.get('message', '')}")
            if vbar_e:
                vbar_e.setValue(min(spos_e, vbar_e.maximum()))

    def _on_entity_clicked(self, item):
        nid = item.data(Qt.ItemDataRole.UserRole)
        if nid:
            self.canvas.focus_node(nid, dive=True)
            self._on_node_selected(nid)

    # ── Inspector & Kinetic Controls ────────────────────────────────────

    def _clear_action_buttons(self):
        while self.actions_grid.count():
            itm = self.actions_grid.takeAt(0)
            w = itm.widget()
            if w:
                w.deleteLater()

    def _on_node_selected(self, node_id: str):
        if not self._snapshot:
            return
        node = next((n for n in self._snapshot.nodes if n.node_id == node_id), None)
        if not node:
            return

        self.lbl_sel_title.setText(node.label)
        flags_txt = " • ".join(node.status_flags) if node.status_flags else node.zone
        self.lbl_sel_badges.setText(f"[{node.zone}] {node.kind.upper()} • {flags_txt}")

        # Build rich connected-edges report (Inbound, Outbound, Internal)
        in_edges = [e for e in self._snapshot.edges if e.target_id == node_id and e.direction == "INBOUND"]
        out_edges = [e for e in self._snapshot.edges if e.source_id == node_id and e.direction == "OUTBOUND"]
        int_edges = [e for e in self._snapshot.edges if (e.source_id == node_id or e.target_id == node_id) and e.direction == "INTERNAL"]

        lines: List[str] = [
            f"Summary : {node.subtitle}",
            f"Risk    : {int(node.risk_score * 100)}%",
        ]
        md = node.metadata
        if node.kind == "citadel":
            eapm = md.get("eapm", {})
            lines.extend([
                f"Profile : {md.get('active_profile')} ({'PANIC LOCKDOWN' if md.get('panic_mode') else 'ACTIVE'})",
                f"EAPM    : {eapm.get('eapm_pct', 5)}% — {eapm.get('tier_name', '')}",
                f"ICMP    : {'DROPPED (Stealth)' if md.get('icmp_blocked') else 'ALLOWED'}",
                f"Rules   : {md.get('vitorius_rules', 0)} Crazy Alchemy / {md.get('total_rules', 0)} Total",
                f"Vault   : {md.get('quarantined_count', 0)} quarantined artifacts",
            ])
        elif node.kind == "process":
            lines.extend([
                f"PID     : {md.get('pid')} (Parent: {md.get('parent_name') or 'N/A'} [{md.get('parent_pid') or 0}])",
                f"Binary  : {md.get('exe_path') or 'Protected / System'}",
                f"Firewall: {'BLOCKED' if md.get('is_blocked') else 'ALLOWED'}",
                f"Flows   : OUT={md.get('outbound_count', 0)} | IN={md.get('inbound_count', 0)} | INSIDE={md.get('internal_count', 0)}",
            ])
            if md.get("listen_ports"):
                lports = ", ".join(f"{p}/{pr}" for p, pr in md["listen_ports"][:8])
                lines.append(f"Listening: {lports}")
            if md.get("appprint"):
                ap = md["appprint"]
                lines.append(f"AppPrint: {int(ap.get('confidence_score', 0)*100)}% DNA • Avg {ap.get('avg_conns', 0)} conns")
            if md.get("chainguard"):
                cg = md["chainguard"]
                lines.append(f"ChainGuard ALERT: {' -> '.join(cg.get('full_chain', []))}")
                lines.append(f"  Reason: {' | '.join(cg.get('suspicion_reasons', []))}")
            if md.get("ghostgate"):
                gg = md["ghostgate"]
                lines.append(f"GhostGate RIP: {gg.get('rip_address')} ({gg.get('memory_protection')})")
        elif node.kind == "remote_host":
            lines.extend([
                f"Remote IP: {md.get('ip')} ({'LAN' if md.get('is_lan') else 'WAN'} /16={md.get('subnet')})",
                f"Firewall : {'IP BLOCKED' if md.get('is_blocked') else 'PERMITTED'}",
                f"Flows    : OUT={md.get('outbound_count', 0)} | IN={md.get('inbound_count', 0)}",
            ])
            if md.get("beacon"):
                b = md["beacon"]
                lines.append(f"C2 Beacon: ~{b.get('interval_sec')}s | Peak={b.get('spectral_peak')} | CV={b.get('cv')} | {b.get('action_taken')}")
            for tev in md.get("trap_events", [])[:3]:
                lines.append(f"TrapNet Hit: Port {tev.get('trap_port')} ({tev.get('attack_type')}) Creds={tev.get('captured_credentials') or '-'}")
            if md.get("canary_poison"):
                cp = md["canary_poison"]
                lines.append(f"CanaryPoison: {cp.get('isp_organization')} | {cp.get('geolocation')} | {cp.get('user_agent')}")
        elif node.kind == "decoy_tower":
            lines.extend([
                f"Decoy Port: {md.get('port')}/{md.get('protocol')} ({md.get('category')})",
                f"State     : {'ARMED & LISTENING' if md.get('is_active') else 'OFFLINE'}",
                f"Hits      : {md.get('hits_count', 0)} trapped probes",
            ])

        if out_edges:
            lines.append("\n── OUTBOUND (Inside → Outside) ──")
            for e in out_edges[:10]:
                lines.append(f"  ↗ {e.target_id.replace('ext:', '')} {e.label}" + (" [BLOCKED]" if e.is_blocked else ""))
        if in_edges:
            lines.append("\n── INBOUND (Outside → Inside) ──")
            for e in in_edges[:10]:
                lines.append(f"  ↙ {e.source_id.replace('ext:', '')} {e.label}" + (" [BLOCKED]" if e.is_blocked else ""))
        if int_edges:
            lines.append("\n── INTERNAL (Inside ↔ Inside) ──")
            for e in int_edges[:10]:
                peer = e.target_id if e.source_id == node_id else e.source_id
                lines.append(f"  🔁 {peer} ({e.category}): {e.label}")

        insp_text = "\n".join(lines)
        if self._render_sigs.get("insp_text") != ("node", node_id, insp_text):
            self._render_sigs["insp_text"] = ("node", node_id, insp_text)
            vbar = self.txt_inspector.verticalScrollBar()
            spos = vbar.value() if vbar else 0
            self.txt_inspector.setPlainText(insp_text)
            if vbar:
                vbar.setValue(min(spos, vbar.maximum()))
        self._build_node_actions(node)

    def _on_edge_selected(self, edge_id: str):
        if not self._snapshot:
            return
        edge = next((e for e in self._snapshot.edges if e.edge_id == edge_id), None)
        if not edge:
            return
        self.lbl_sel_title.setText(f"CONDUIT: {edge.direction}")
        self.lbl_sel_badges.setText(f"{edge.protocol} • {edge.category.upper()} • {edge.state}")
        lines = [
            f"Source   : {edge.source_id}",
            f"Target   : {edge.target_id}",
            f"Direction: {edge.direction}",
            f"Ports    : local={edge.local_port} -> remote={edge.remote_port}",
            f"State    : {edge.state} ({edge.conn_count} flow(s))",
            f"Blocked  : {'YES' if edge.is_blocked else 'NO'}",
            f"Label    : {edge.label}",
        ]
        if edge.is_beacon:
            lines.append(f"Beacon   : ~{edge.beacon_interval}s periodic interval detected!")
        insp_text = "\n".join(lines)
        if self._render_sigs.get("insp_text") != ("edge", edge_id, insp_text):
            self._render_sigs["insp_text"] = ("edge", edge_id, insp_text)
            self.txt_inspector.setPlainText(insp_text)

        rip = str(edge.metadata.get("remote_ip", "") or "")
        act_sig = ("edge", edge_id, rip)
        if self._render_sigs.get("actions") == act_sig:
            return
        self._render_sigs["actions"] = act_sig
        self._clear_action_buttons()
        r_idx = 0
        if rip and not rip.startswith("127."):
            btn_blk = QPushButton(f"🚫 Block IP {rip}")
            btn_blk.setProperty("class", "destructive-action")
            btn_blk.clicked.connect(lambda _=False, ip=rip: self._action_block_ip(ip, True))
            self.actions_grid.addWidget(btn_blk, 0, 0)
            r_idx = 1
        btn_src = QPushButton("🎯 Focus Source")
        btn_src.clicked.connect(lambda _=False, nid=edge.source_id: self.canvas.focus_node(nid, dive=True))
        btn_dst = QPushButton("🎯 Focus Target")
        btn_dst.clicked.connect(lambda _=False, nid=edge.target_id: self.canvas.focus_node(nid, dive=True))
        self.actions_grid.addWidget(btn_src, r_idx, 0)
        self.actions_grid.addWidget(btn_dst, r_idx, 1)

    def _build_node_actions(self, node: CyberNode):
        md = node.metadata
        buttons: List[Tuple[str, str, Any]] = []

        if node.kind == "process":
            pid = int(md.get("pid", 0) or 0)
            prog = str(md.get("program", "") or node.label)
            exe_path = str(md.get("exe_path", "") or "")
            is_blocked = bool(md.get("is_blocked", False))

            if exe_path:
                if is_blocked:
                    buttons.append(("🔓 Allow App", "suggested-action", lambda _=False, p=prog, ep=exe_path: self._action_toggle_app(p, ep, allow=True)))
                else:
                    buttons.append(("🧱 Block App", "destructive-action", lambda _=False, p=prog, ep=exe_path: self._action_toggle_app(p, ep, allow=False)))
                buttons.append(("🔍 AV Scan .exe", "", lambda _=False, ep=exe_path: self._action_av_scan_file(ep)))
            if pid > 4 and pid != os.getpid():
                buttons.append((f"💀 Kill PID {pid}", "destructive-action", lambda _=False, p=pid: self._action_kill_pid(p)))
                buttons.append(("⚡ GhostGate Audit", "", lambda _=False, p=pid, pr=prog: self._action_ghostgate_pid(p, pr)))
            if md.get("chainguard"):
                chash = md["chainguard"].get("chain_hash", "")
                if chash:
                    buttons.append(("✅ Whitelist Chain", "suggested-action", lambda _=False, ch=chash, pr=prog: self._action_whitelist_chain(ch, pr)))
            if md.get("appprint"):
                buttons.append(("🧬 Reset DNA", "", lambda _=False, pr=prog: self._action_reset_appprint(pr)))
            buttons.append(("📡 In Net Monitor", "", lambda _=False: self.main_win.navigate_to("monitor", tab_index=0)))

        elif node.kind == "remote_host":
            ip = str(md.get("ip", "") or node.label)
            if md.get("is_blocked"):
                buttons.append((f"🟢 Unblock {ip}", "suggested-action", lambda _=False, target=ip: self._action_block_ip(target, False)))
            else:
                buttons.append((f"🚫 Block {ip}", "destructive-action", lambda _=False, target=ip: self._action_block_ip(target, True)))
            buttons.append(("🧱 Open Rules", "", lambda _=False: self.main_win.navigate_to("rules")))

        elif node.kind == "decoy_tower":
            port = int(md.get("port", 0) or 0)
            label = str(md.get("label", "Decoy"))
            if md.get("is_active"):
                buttons.append((f"⏹ Stop :{port}", "", lambda _=False, pt=port, lb=label: self._action_toggle_decoy(pt, lb, False)))
            else:
                buttons.append((f"▶ Arm :{port}", "suggested-action", lambda _=False, pt=port, lb=label: self._action_toggle_decoy(pt, lb, True)))
            buttons.append(("🍯 TrapNet Tab", "", lambda _=False: self.main_win.navigate_to("monitor", tab_index=1)))

        elif node.kind == "port_gate" and md.get("is_lease"):
            lease = md.get("lease", {})
            lid = lease.get("lease_id", "")
            if lid:
                buttons.append(("🔒 Revoke Lease", "destructive-action", lambda _=False, l=lid: self._action_revoke_lease(l)))

        elif node.kind == "citadel":
            is_panic = bool(md.get("panic_mode", False))
            buttons.append((
                "🟢 Lift Panic" if is_panic else "⛔ Panic Lockdown",
                "suggested-action" if is_panic else "destructive-action",
                lambda _=False, p=is_panic: self.main_win.lift_panic_mode() if p else self.main_win.toggle_panic_mode(),
            ))
            buttons.append(("⏳ Grant Dev Lease", "suggested-action", self._dialog_grant_dev_lease))
            buttons.append(("🍯 TrapNet Hub", "", lambda _=False: self.main_win.navigate_to("monitor", tab_index=1)))
            buttons.append(("🌐 Profiles", "", lambda _=False: self.main_win.navigate_to("profiles")))

        elif node.kind == "service_pod":
            if "browser" in node.node_id:
                buttons.append(("🌐 Browser Settings", "suggested-action", lambda _=False: self.main_win.navigate_to("settings")))
            elif "chronovault" in node.node_id or "email" in node.node_id or "ghostgate" in node.node_id:
                buttons.append(("🦠 Antivirus Hub", "suggested-action", lambda _=False: self.main_win.navigate_to("antivirus")))

        elif node.kind == "orbital_intel":
            if "darkweb" in node.node_id:
                buttons.append(("🕵️ DarkWeb Shield", "suggested-action", lambda _=False: self.main_win.navigate_to("monitor", tab_index=4)))
            else:
                buttons.append(("🦠 Threat Signatures", "suggested-action", lambda _=False: self.main_win.navigate_to("antivirus")))

        buttons.append(("🎯 Dive Camera", "", lambda _=False, nid=node.node_id: self.canvas.focus_node(nid, dive=True)))

        act_sig = ("node", node.node_id, tuple((b[0], b[1]) for b in buttons))
        if self._render_sigs.get("actions") == act_sig:
            return
        self._render_sigs["actions"] = act_sig
        self._clear_action_buttons()

        for idx, (text, css_cls, cb) in enumerate(buttons):
            btn = QPushButton(text)
            if css_cls:
                btn.setProperty("class", css_cls)
            btn.clicked.connect(cb)
            self.actions_grid.addWidget(btn, idx // 2, idx % 2)

    # ── Direct App Backend Actions ──────────────────────────────────────

    def _toggle_financial_bastion(self):
        profiles = getattr(self.main_win, "profiles", None)
        adaptive = getattr(profiles, "adaptive", None) if profiles else None
        if not adaptive:
            return
        cur = bool(adaptive.get_stats().get("financial_bastion_active", False))
        action = "disengage" if cur else "engage"
        if not self.main_win.authorize_admin_change(f"{action} Financial Bastion Mode"):
            return
        adaptive.set_financial_bastion(not cur, reason="Gibson 3D Cyber Map Toggle")
        self.main_win.fw_logger.log_event(
            "financial_bastion", "warning" if not cur else "info",
            f"Financial Bastion Mode {'ENGAGED' if not cur else 'DISENGAGED'} via Gibson 3D Map"
        )
        self.refresh()

    def _action_block_ip(self, ip: str, block: bool):
        verb = "block" if block else "unblock"
        if not self.main_win.authorize_admin_change(f"{verb} IP address {ip}"):
            return
        fw = self.main_win.fw_core
        ok = fw.block_ip(ip) if block else fw.unblock_ip(ip)
        if ok:
            self.main_win.fw_logger.log_event(
                "ip_blocked" if block else "ip_unblocked",
                "warning" if block else "info",
                f"Gibson 3D Map {verb}ed IP: {ip}"
            )
            self.refresh(force_poll=True)
        else:
            QMessageBox.warning(self, "Firewall Action Failed", f"Could not {verb} IP {ip}. Verify Administrator privileges.")

    def _action_toggle_app(self, app_name: str, exec_path: str, allow: bool):
        verb = "allow" if allow else "block"
        if not self.main_win.authorize_admin_change(f"{verb} application {app_name}"):
            return
        fw = self.main_win.fw_core
        if allow:
            ok = fw.unblock_app(app_name, exec_path)
            if ok and hasattr(fw, "is_outbound_blocked") and fw.is_outbound_blocked():
                ok = fw.allow_app(app_name, exec_path)
        else:
            ok = fw.block_app(app_name, exec_path)

        if ok:
            if hasattr(self.main_win, "scanner") and self.main_win.scanner:
                self.main_win.scanner.sync_blocked_states(fw)
            self.main_win.fw_logger.log_event(
                "app_allowed" if allow else "app_blocked",
                "info" if allow else "warning",
                f"Gibson 3D Map {verb}ed application: {app_name}"
            )
            self.refresh(force_poll=True)
        else:
            QMessageBox.warning(self, "App Policy Failed", f"Could not {verb} '{app_name}'. Verify Administrator elevation.")

    def _action_kill_pid(self, pid: int):
        if not self.main_win.authorize_admin_change(f"terminate process PID {pid}"):
            return
        try:
            import psutil
            p = psutil.Process(pid)
            p.terminate()
            try:
                p.wait(timeout=1.5)
            except psutil.TimeoutExpired:
                p.kill()
                p.wait(timeout=1.0)
            self.main_win.fw_logger.log_event("process_killed", "warning", f"Gibson 3D Map terminated PID {pid}")
            self.refresh(force_poll=True)
        except Exception as e:
            QMessageBox.warning(self, "Terminate Failed", f"Could not terminate PID {pid}: {e}")

    def _action_whitelist_chain(self, chain_hash: str, proc_name: str):
        if not self.main_win.authorize_admin_change(f"whitelist process chain '{proc_name}'"):
            return
        cg = getattr(self.main_win, "chainguard_engine", None)
        if cg and cg.whitelist_chain(chain_hash, f"Gibson Map approved: {proc_name}"):
            self.main_win.fw_logger.log_event("chain_whitelisted", "info", f"Whitelisted lineage {proc_name} via Gibson Map")
            self.refresh()

    def _action_reset_appprint(self, proc_name: str):
        if not self.main_win.authorize_admin_change(f"reset AppPrint DNA for '{proc_name}'"):
            return
        ap = getattr(self.main_win, "appprint_engine", None)
        if ap and ap.reset_fingerprint(proc_name.lower()):
            self.refresh()

    def _action_toggle_decoy(self, port: int, label: str, arm: bool):
        verb = "arm" if arm else "stop"
        if not self.main_win.authorize_admin_change(f"{verb} TrapNet decoy on port {port}"):
            return
        hp = getattr(self.main_win, "honeypot_mgr", None)
        if not hp:
            return
        ok = hp.arm_trap_port(port) if arm else hp.stop_trap_port(port)
        if ok:
            self.main_win.fw_logger.log_event("trapnet_decoy", "info", f"Gibson Map {verb}ed TrapNet decoy :{port} ({label})")
            self.refresh(force_poll=True)
        else:
            QMessageBox.warning(self, "TrapNet Notice", f"Could not {verb} TrapNet port {port}.")

    def _action_revoke_lease(self, lease_id: str):
        if not self.main_win.authorize_admin_change(f"revoke dev-port lease {lease_id}"):
            return
        adaptive = getattr(self.main_win.profiles, "adaptive", None)
        if adaptive and adaptive.revoke_dev_port_lease(lease_id):
            self.refresh()

    def _action_ghostgate_pid(self, pid: int, prog: str):
        av = getattr(self.main_win, "av_engine", None)
        if not av or not hasattr(av, "ghostgate"):
            return
        findings = av.ghostgate.audit_active_processes(target_pids=[pid])
        if findings:
            QMessageBox.warning(
                self,
                "GhostGate™ Syscall Alert",
                f"Detected {len(findings)} unbacked/evasive execution thread(s) in {prog} (PID {pid})!\n"
                f"RIP: {findings[0].rip_address} ({findings[0].memory_protection})"
            )
        else:
            QMessageBox.information(
                self,
                "GhostGate™ Audit Clean",
                f"All threads in {prog} (PID {pid}) verified executing inside file-backed PE images."
            )
        self.refresh()

    def _action_av_scan_file(self, exe_path: str):
        if not self.main_win.authorize_admin_change(f"scan executable '{exe_path}'"):
            return
        av = getattr(self.main_win, "av_engine", None)
        if not av:
            return
        threat = av.scan_file(exe_path)
        if threat:
            QMessageBox.critical(
                self,
                "Threat Detected!",
                f"Threat found in {exe_path}:\n\n{threat.threat_name} ({threat.severity.upper()})\nEngine: {threat.detection_engine}"
            )
        else:
            QMessageBox.information(self, "File Verified Clean", f"Tri-Engine AV verified '{exe_path}' clean.")

    def _dialog_grant_dev_lease(self):
        if not self.main_win.authorize_admin_change("grant an Ephemeral Dev-Port Lease"):
            return
        adaptive = getattr(self.main_win.profiles, "adaptive", None)
        if not adaptive:
            return
        port_str, ok = QInputDialog.getText(self, "Grant Ephemeral Dev-Port Lease", "Enter local port to open temporarily (e.g. 3000, 5173, 8000):")
        if ok and port_str.strip().isdigit():
            port = int(port_str.strip())
            if 1 <= port <= 65535:
                adaptive.grant_dev_port_lease(port=port, protocol="TCP", duration_sec=3600, process_name="dev_server")
                self.main_win.fw_logger.log_event("dev_lease_granted", "info", f"Granted 1h Ephemeral Dev-Port Lease on :{port}/TCP via Gibson Map")
                self.refresh()
