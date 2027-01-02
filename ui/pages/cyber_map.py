"""
Crazy Alchemy - ALCHEMAP™ Gibson 3D Cyber-City Command Deck
Inspired by the 1995 Hackers Gibson mainframe visualization, deeply wired
into every Crazy Alchemy engine (Inbound, Outbound, Internal Loopback,
ChainGuard Process Ancestry, TrapNet/MirageNet Deception, AppPrint DNA,
BeaconEntropyShaper C2 FFT, ChronoVault, GhostGate, ExploitShield,
Browser Shield, DarkWeb Monitor, and AegisChameleon EAPM).
"""

from __future__ import annotations

from collections import deque
import concurrent.futures
import ipaddress
import json
import math
import os
import re
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from ui.pages.common import *
from ui.pages.packet_inspector import PacketAnalyzerDialog, PacketAnalyzerWidget
from backend.core_win import terminate_process_pid
from backend.ip_history import normalize_history_ip, resolve_service_name
from backend.cyber_map_engine import (
    CyberCitySnapshot,
    CyberEdge,
    CyberMapTelemetryEngine,
    CyberNode,
    _stable_unit_hash,
    _subnet_prefix,
)
from backend.net_intel import (
    TracerouteHop,
    TracerouteResult,
    WhoisResult,
    classify_ip_scope,
    get_cached_ptr,
    get_cached_whois,
    normalize_target_ip,
    reverse_dns_lookup,
    run_traceroute_ip,
    whois_lookup_ip,
)
from backend.geo_intel import (
    AttackOriginCountryRow,
    AttackOriginReport,
    COUNTRY_CATALOG,
    CountryProfile,
    GeoIpResult,
    GeolocationRiskRow,
    WORLD_MAP_POLYGONS,
    build_attack_report_from_cache,
    build_ranked_geolocations,
    check_attack_origins_to_known_networks,
    clear_manual_geo_override,
    danger_tier_for_score,
    fetch_country_cidrs,
    geolocate_ip,
    get_cached_geo,
    get_country_profile,
    get_known_geo_attack_ips,
    get_last_attack_report,
    lookup_geo_attack_ip,
    set_manual_geo_override,
    sync_geo_attack_feed_db,
)

if HAS_PYQT6:
    from PyQt6.QtCore import QLineF, QPointF, QRectF
    from PyQt6.QtGui import (
        QAction,
        QActionGroup,
        QBrush,
        QColor,
        QFont,
        QFontMetrics,
        QLinearGradient,
        QPainter,
        QPainterPath,
        QPen,
        QPixmap,
        QPolygonF,
        QRadialGradient,
    )
    from PyQt6.QtWidgets import (
        QAbstractItemView,
        QMenu,
        QSlider,
        QSplitter,
        QToolButton,
        QTreeWidget,
        QTreeWidgetItem,
    )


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
    "infected": ("#ff3b3b", "#dc2626"),
    "geo_attack": ("#991b1b", "#450a0a"),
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

IP_HIDE_WINDOW_SECONDS: Dict[str, Optional[float]] = {
    "none": None,
    "1h": 3600.0,
    "6h": 6.0 * 3600.0,
    "12h": 12.0 * 3600.0,
    "1w": 7.0 * 86400.0,
    "beginning": float("inf"),
}

IP_HIDE_WINDOW_OPTIONS: Tuple[Tuple[str, str, str], ...] = (
    ("none", "All IPs", "🌐 Show All IPs (No Time Hide)"),
    ("1h", "-1h", "⏱️ Hide Last 1 Hour IPs"),
    ("6h", "-6h", "⏱️ Hide Last 6 Hours IPs"),
    ("12h", "-12h", "⏱️ Hide Last 12 Hours IPs"),
    ("1w", "-1w", "📆 Hide Last Week IPs"),
    ("beginning", "No IPs", "🕳️ Hide All IPs (Beginning of Time)"),
)

if HAS_PYQT6:
    _ROLE_QCOLORS: Dict[str, Tuple[QColor, QColor]] = {
        role: (QColor(c_hex), QColor(g_hex))
        for role, (c_hex, g_hex) in ROLE_COLORS.items()
    }
    _EDGE_QCOLORS: Dict[str, QColor] = {
        direction: QColor(c_hex)
        for direction, c_hex in EDGE_COLORS.items()
    }
    _SELECTED_EDGE_QCOLOR = QColor("#22c55e")
    _SELECTED_PKT_QCOLOR = QColor("#86efac")
    _INFECTED_EDGE_QCOLOR = QColor("#ff3b3b")
    _INFECTED_PKT_QCOLOR = QColor("#fca5a5")
    _GEO_ATTACK_EDGE_QCOLOR = QColor("#991b1b")
    _GEO_ATTACK_PKT_QCOLOR = QColor("#dc2626")
else:
    _ROLE_QCOLORS = {}
    _EDGE_QCOLORS = {}
    _SELECTED_EDGE_QCOLOR = None
    _SELECTED_PKT_QCOLOR = None
    _INFECTED_EDGE_QCOLOR = None
    _INFECTED_PKT_QCOLOR = None
    _GEO_ATTACK_EDGE_QCOLOR = None
    _GEO_ATTACK_PKT_QCOLOR = None


def _wrap_angle_delta(target: float, current: float) -> float:
    """Returns shortest signed angular delta in [-pi, pi] from current to target."""
    return ((target - current + math.pi) % (2.0 * math.pi)) - math.pi


class CyberCamera3D:
    """Smooth spherical-orbit 3D perspective camera with flyover autopilot and near-plane clipping."""

    DEFAULT_PRESET = "flyover"
    NEAR_PLANE = 8.0
    PAN_EXTENT = 480.0

    PRESETS: Dict[str, Tuple[float, float, float, Tuple[float, float, float]]] = {
        "flyover": (0.45, 0.36, 480.0, (0.0, 32.0, 0.0)),
        "orbital": (0.68, 0.56, 620.0, (0.0, 22.0, 0.0)),
        "perimeter": (1.15, 0.32, 390.0, (0.0, 18.0, 0.0)),
        "topdown": (0.0, 1.44, 720.0, (0.0, 0.0, 0.0)),
        "street": (0.85, 0.16, 285.0, (0.0, 38.0, 0.0)),
    }

    def __init__(self):
        y, p, d, (gx, gy, gz) = self.PRESETS[self.DEFAULT_PRESET]
        self.yaw = y
        self.pitch = p
        self.distance = d
        self.tx = gx
        self.ty = gy
        self.tz = gz

        self.goal_yaw = self.yaw
        self.goal_pitch = self.pitch
        self.goal_dist = self.distance
        self.goal_tx = self.tx
        self.goal_ty = self.ty
        self.goal_tz = self.tz

        self.active_preset = self.DEFAULT_PRESET
        self.flyover_enabled = (self.DEFAULT_PRESET == "flyover")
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
        self.active_preset = name
        self.goal_yaw = self.yaw + _wrap_angle_delta(y, self.yaw)
        self.goal_pitch = p
        self.goal_dist = d
        self.goal_tx, self.goal_ty, self.goal_tz = gx, gy, gz
        self.flyover_enabled = (name == "flyover")

    def clamp_targets(self):
        self.goal_tx = max(-self.PAN_EXTENT, min(self.PAN_EXTENT, self.goal_tx))
        self.goal_tz = max(-self.PAN_EXTENT, min(self.PAN_EXTENT, self.goal_tz))
        self.goal_ty = max(-20.0, min(220.0, self.goal_ty))
        self.goal_pitch = max(0.11, min(1.48, self.goal_pitch))
        self.goal_dist = max(110.0, min(1150.0, self.goal_dist))

    def focus_point(self, wx: float, wy: float, wz: float, dist: float = 250.0):
        self.goal_tx = wx
        self.goal_ty = wy
        self.goal_tz = wz
        self.goal_dist = max(130.0, min(900.0, dist))
        self.goal_pitch = max(0.24, min(0.95, self.goal_pitch))
        self.clamp_targets()
        self.flyover_enabled = False

    def step(self, dt: float = 0.033):
        if self.flyover_enabled:
            self.goal_yaw += dt * 0.16
            self.goal_pitch = 0.34 + 0.08 * math.sin(time.time() * 0.35)

        self.clamp_targets()
        alpha = min(1.0, dt * 7.5)
        self.yaw += (self.goal_yaw - self.yaw) * alpha
        self.pitch += (self.goal_pitch - self.pitch) * alpha
        self.distance += (self.goal_dist - self.distance) * alpha
        self.tx += (self.goal_tx - self.tx) * alpha
        self.ty += (self.goal_ty - self.ty) * alpha
        self.tz += (self.goal_tz - self.tz) * alpha

        if abs(self.yaw) > 64.0:
            shift = math.floor(self.yaw / (2.0 * math.pi)) * (2.0 * math.pi)
            self.yaw -= shift
            self.goal_yaw -= shift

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

    def world_to_cam(self, wx: float, wy: float, wz: float) -> Tuple[float, float, float]:
        """Transforms a world point into camera-space (xc, yc, zc)."""
        dx = wx - self.cam_x
        dy = wy - self.cam_y
        dz = wz - self.cam_z
        zc = dx * self._fx + dy * self._fy + dz * self._fz
        xc = dx * self._rx + dy * self._ry + dz * self._rz
        yc = dx * self._ux + dy * self._uy + dz * self._uz
        return xc, yc, zc

    def project_cam(self, xc: float, yc: float, zc: float, width: float, height: float) -> Tuple[float, float, float]:
        focal = min(width, height) * self.fov_factor
        sx = width * 0.5 + (xc / zc) * focal
        sy = height * 0.5 - (yc / zc) * focal
        return sx, sy, zc

    def project(self, wx: float, wy: float, wz: float, width: float, height: float) -> Optional[Tuple[float, float, float]]:
        """Projects 3D world point to (screen_x, screen_y, depth) or None if behind near plane."""
        xc, yc, zc = self.world_to_cam(wx, wy, wz)
        if zc <= self.NEAR_PLANE:
            return None
        return self.project_cam(xc, yc, zc, width, height)

    def project_clipped_segment(
        self,
        p0: Tuple[float, float, float],
        p1: Tuple[float, float, float],
        width: float,
        height: float,
    ) -> Optional[Tuple[Tuple[float, float], Tuple[float, float]]]:
        """Clips a 3D line segment to zc >= NEAR_PLANE and projects both endpoints."""
        x0, y0, z0 = self.world_to_cam(*p0)
        x1, y1, z1 = self.world_to_cam(*p1)
        near = self.NEAR_PLANE
        if z0 <= near and z1 <= near:
            return None
        if z0 < near:
            t = (near - z0) / (z1 - z0)
            x0 = x0 + (x1 - x0) * t
            y0 = y0 + (y1 - y0) * t
            z0 = near
        elif z1 < near:
            t = (near - z1) / (z0 - z1)
            x1 = x1 + (x0 - x1) * t
            y1 = y1 + (y0 - y1) * t
            z1 = near
        s0 = self.project_cam(x0, y0, z0, width, height)
        s1 = self.project_cam(x1, y1, z1, width, height)
        return (s0[0], s0[1]), (s1[0], s1[1])

    def project_clipped_polygon(
        self,
        world_pts: List[Tuple[float, float, float]],
        width: float,
        height: float,
    ) -> Optional[List[Tuple[float, float]]]:
        """Clips a 3D polygon against zc >= NEAR_PLANE via Sutherland-Hodgman and projects."""
        cam_pts = [self.world_to_cam(*pt) for pt in world_pts]
        near = self.NEAR_PLANE
        out: List[Tuple[float, float, float]] = []
        n = len(cam_pts)
        if n < 3:
            return None
        for i in range(n):
            a = cam_pts[i]
            b = cam_pts[(i + 1) % n]
            a_in = a[2] >= near
            b_in = b[2] >= near
            if a_in and b_in:
                out.append(b)
            elif a_in and not b_in:
                t = (near - a[2]) / ((b[2] - a[2]) or 1e-6)
                out.append((a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, near))
            elif not a_in and b_in:
                t = (near - a[2]) / ((b[2] - a[2]) or 1e-6)
                out.append((a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t, near))
                out.append(b)
        if len(out) < 3:
            return None
        return [self.project_cam(xc, yc, zc, width, height)[:2] for (xc, yc, zc) in out]


def _point_to_segment_dist(px: float, py: float, x1: float, y1: float, x2: float, y2: float) -> float:
    vx, vy = x2 - x1, y2 - y1
    wx, wy = px - x1, py - y1
    len_sq = vx * vx + vy * vy
    if len_sq <= 1e-6:
        return math.hypot(wx, wy)
    t = max(0.0, min(1.0, (wx * vx + wy * vy) / len_sq))
    proj_x, proj_y = x1 + t * vx, y1 + t * vy
    return math.hypot(px - proj_x, py - proj_y)


class _WorldMapCanvas(QWidget if HAS_PYQT6 else object):
    """Lightweight equirectangular vector World Map canvas with animated IP origin pins and attack hotspots."""

    country_clicked = pyqtSignal(str) if HAS_PYQT6 else None

    def __init__(self, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
            self.setMouseTracking(True)
            self.setMinimumSize(210, 72)
            self.setFixedHeight(114)
        self._active_geo: Optional[GeoIpResult] = None
        self._pending_ip: str = ""
        self._manual_only: bool = True
        self._busy: bool = False
        self._show_hotspots: bool = True
        self._hotspots: List[Dict[str, Any]] = []  # {cc, name, lat, lon, risk, attacks, blocked}
        self._host_nodes: List[Dict[str, Any]] = []  # cached remote hosts with lat/lon
        self._hotspot_pts: List[Tuple[QPointF, Dict[str, Any]]] = []
        self._hovered_cc: str = ""
        self._anim_phase: float = 0.0
        self._local_anchor: Tuple[float, float] = (10.0, 50.0)  # fallback anchor when host public geo unknown
        self._base_pixmap: Optional[QPixmap] = None
        self._base_sig: Any = None
        self._base_dirty: bool = True

        if HAS_PYQT6:
            self._font_map = QFont("Consolas", 7, QFont.Weight.Bold)
            self._fm_map = QFontMetrics(self._font_map)
            self._font_hint = QFont("Consolas", 7)
            self._fm_hint = QFontMetrics(self._font_hint)

    def set_anim_phase(self, phase: float):
        phase_f = float(phase)
        if not HAS_PYQT6 or not self.isVisible():
            self._anim_phase = phase_f
            return
        if not ((self._active_geo and self._active_geo.latitude is not None) or self._busy):
            self._anim_phase = phase_f
            return
        # Throttle world-map overlay animation to ~12 FPS instead of 25 FPS
        if abs(phase_f - self._anim_phase) < 0.08:
            return
        self._anim_phase = phase_f
        self.update()

    def set_geo_result(self, res: Optional[GeoIpResult], pending_ip: str = "", manual_only: bool = True, busy: bool = False):
        self._active_geo = res
        self._pending_ip = str(pending_ip or "")
        self._manual_only = bool(manual_only)
        self._busy = bool(busy)
        if HAS_PYQT6:
            self.update()

    def set_hotspots(self, hotspots: List[Dict[str, Any]], host_nodes: Optional[List[Dict[str, Any]]] = None):
        new_hotspots = list(hotspots or [])
        new_hosts = list(host_nodes) if host_nodes is not None else self._host_nodes
        new_sig = (
            tuple(
                (
                    h.get("cc"),
                    int(h.get("risk", 0) or 0),
                    int(h.get("attacks", 0) or 0),
                    bool(h.get("blocked", False)),
                )
                for h in new_hotspots
            ),
            tuple(
                (
                    hn.get("ip"),
                    round(float(hn["lat"]), 2) if hn.get("lat") is not None else None,
                    round(float(hn["lon"]), 2) if hn.get("lon") is not None else None,
                    round(float(hn.get("risk", 0.0) or 0.0), 2),
                    bool(hn.get("is_blocked", False)),
                    bool(hn.get("is_geo_attacker", False)),
                    bool(hn.get("is_infected", False)),
                )
                for hn in new_hosts
            ),
        )
        prev_sig = getattr(self, "_hotspots_sig", None)
        self._hotspots = new_hotspots
        self._host_nodes = new_hosts
        if new_sig == prev_sig:
            return
        self._hotspots_sig = new_sig
        self._base_dirty = True
        if HAS_PYQT6:
            self.update()

    def set_show_hotspots(self, enabled: bool):
        if bool(enabled) == self._show_hotspots:
            return
        self._show_hotspots = bool(enabled)
        self._base_dirty = True
        if HAS_PYQT6:
            self.update()

    @staticmethod
    def _project(lon: float, lat: float, rect: QRectF) -> QPointF:
        x = rect.left() + ((max(-180.0, min(180.0, lon)) + 180.0) / 360.0) * rect.width()
        y = rect.top() + ((90.0 - max(-85.0, min(85.0, lat))) / 180.0) * rect.height()
        return QPointF(x, y)

    def mouseMoveEvent(self, event):
        if not HAS_PYQT6:
            return
        pos = event.position()
        best_hs = None
        best_d = 9.0
        for pt, hs in self._hotspot_pts:
            d = math.hypot(pos.x() - pt.x(), pos.y() - pt.y())
            if d < best_d:
                best_d = d
                best_hs = hs
        best_cc = str(best_hs.get("cc", "")) if best_hs else ""
        if best_cc and best_hs is not None:
            atk = best_hs.get("attacks", 0)
            blk_tag = " [GEO BLOCKED]" if best_hs.get("blocked") else ""
            self.setToolTip(
                f"{best_cc} • {best_hs.get('name', '')}{blk_tag}\n"
                f"Danger Score: {best_hs.get('risk', 0)}/100"
                + (f" • Attacks: {atk:,}" if atk else "")
                + "\nClick to open in Geo Blocker"
            )
            self.setCursor(Qt.CursorShape.PointingHandCursor)
        else:
            self.setToolTip("")
            self.setCursor(Qt.CursorShape.ArrowCursor)
        if best_cc != self._hovered_cc:
            self._hovered_cc = best_cc
            self._base_dirty = True
            self.update()
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if not HAS_PYQT6:
            return
        if event.button() == Qt.MouseButton.LeftButton:
            pos = event.position()
            for pt, hs in self._hotspot_pts:
                if math.hypot(pos.x() - pt.x(), pos.y() - pt.y()) <= 9.0:
                    if self.country_clicked:
                        self.country_clicked.emit(str(hs.get("cc", "")))
                    return
        super().mouseReleaseEvent(event)

    def _ensure_base_pixmap(self, rect: QRectF) -> None:
        w = max(1, self.width())
        h = max(1, self.height())
        base_sig = (w, h, self._show_hotspots, self._hovered_cc)
        if not self._base_dirty and self._base_pixmap is not None and self._base_sig == base_sig:
            return
        self._base_dirty = False
        self._base_sig = base_sig

        pix = QPixmap(w, h)
        pix.fill(Qt.GlobalColor.transparent)
        bp = QPainter(pix)
        bp.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        # Cyber ocean backdrop
        bp.setPen(QPen(QColor(56, 189, 248, 80), 0.9))
        bp.setBrush(QColor(2, 9, 23, 240))
        bp.drawRoundedRect(rect, 4.0, 4.0)

        # Latitude / longitude graticule
        pen_grid = QPen(QColor(56, 189, 248, 18), 0.7)
        pen_pm = QPen(QColor(56, 189, 248, 30), 0.7)
        pen_eq = QPen(QColor(56, 189, 248, 42), 0.7)
        for lon in range(-150, 180, 30):
            p1 = self._project(float(lon), 85.0, rect)
            p2 = self._project(float(lon), -85.0, rect)
            bp.setPen(pen_pm if lon == 0 else pen_grid)
            bp.drawLine(p1, p2)
        for lat in (-60, -30, 0, 30, 60):
            p1 = self._project(-180.0, float(lat), rect)
            p2 = self._project(180.0, float(lat), rect)
            bp.setPen(pen_eq if lat == 0 else pen_grid)
            bp.drawLine(p1, p2)

        # Vector continent & island polygons
        bp.setPen(QPen(QColor(56, 189, 248, 125), 0.85))
        bp.setBrush(QColor(13, 38, 66, 205))
        for poly_coords in WORLD_MAP_POLYGONS:
            poly = QPolygonF([self._project(lon, lat, rect) for lon, lat in poly_coords])
            bp.drawPolygon(poly)

        self._hotspot_pts = []

        # Subtle markers & offline cached-geo arcs for active snapshot remote hosts (zero network queries)
        src_anchor = self._project(self._local_anchor[0], self._local_anchor[1], rect)
        for hn in self._host_nodes:
            lat = hn.get("lat")
            lon = hn.get("lon")
            if lat is None or lon is None:
                continue
            pt = self._project(float(lon), float(lat), rect)
            is_inf = bool(hn.get("is_infected"))
            is_geo_atk = bool(hn.get("is_geo_attacker"))
            is_blk = bool(hn.get("is_blocked"))
            risk_v = float(hn.get("risk", 0) or 0.0)
            if is_geo_atk:
                col = QColor("#991b1b")
            elif is_inf or is_blk:
                col = QColor("#ef4444")
            elif risk_v >= 0.5:
                col = QColor("#f59e0b")
            else:
                col = QColor("#38bdf8")
            # Subtle arc connecting host anchor to cached/manual WAN geolocations
            arc_c = QColor(col.red(), col.green(), col.blue(), 110 if (is_inf or is_geo_atk) else 52)
            bp.setPen(QPen(arc_c, 0.9 if (is_inf or is_geo_atk) else 0.6))
            bp.setBrush(Qt.BrushStyle.NoBrush)
            ctrl_x = (pt.x() + src_anchor.x()) * 0.5
            ctrl_y = max(rect.top() + 4.0, min(pt.y(), src_anchor.y()) - 14.0)
            ap = QPainterPath(pt)
            ap.quadTo(QPointF(ctrl_x, ctrl_y), src_anchor)
            bp.drawPath(ap)
            col.setAlpha(205 if (is_inf or is_geo_atk) else 160)
            bp.setPen(Qt.PenStyle.NoPen)
            bp.setBrush(col)
            bp.drawEllipse(pt, 2.8 if (is_inf or is_geo_atk) else 2.1, 2.8 if (is_inf or is_geo_atk) else 2.1)

        # Threat / Attack Hotspots
        if self._show_hotspots:
            for hs in self._hotspots[:30]:
                lat = hs.get("lat")
                lon = hs.get("lon")
                if lat is None or lon is None:
                    continue
                pt = self._project(float(lon), float(lat), rect)
                self._hotspot_pts.append((pt, hs))
                risk = int(hs.get("risk", 0) or 0)
                atk = int(hs.get("attacks", 0) or 0)
                is_blk = bool(hs.get("blocked", False))
                if is_blk:
                    c = QColor("#a855f7")
                elif risk >= 80 or atk >= 500:
                    c = QColor("#ef4444")
                elif risk >= 62 or atk > 0:
                    c = QColor("#f59e0b")
                else:
                    c = QColor("#38bdf8")

                r = 3.8 if (atk > 0 or risk >= 80) else 2.6
                if hs.get("cc") == self._hovered_cc:
                    r += 1.6
                bp.setPen(Qt.PenStyle.NoPen)
                bp.setBrush(QColor(c.red(), c.green(), c.blue(), 65))
                bp.drawEllipse(pt, r + 2.5, r + 2.5)
                bp.setBrush(c)
                bp.drawEllipse(pt, r, r)

        bp.end()
        self._base_pixmap = pix

    def paintEvent(self, event):
        if not HAS_PYQT6:
            return
        rect = QRectF(1.0, 1.0, float(self.width()) - 2.0, float(self.height()) - 2.0)
        self._ensure_base_pixmap(rect)

        painter = QPainter(self)
        if self._base_pixmap is not None:
            painter.drawPixmap(0, 0, self._base_pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        # Active IP Origin Pin + Geodesic Arc
        geo = self._active_geo
        if geo is not None and geo.success and geo.scope != "WAN":
            badge = QRectF(rect.center().x() - 96.0, rect.center().y() - 12.0, 192.0, 24.0)
            painter.setPen(QPen(QColor("#2dd4bf"), 1.0))
            painter.setBrush(QColor(4, 15, 28, 225))
            painter.drawRoundedRect(badge, 4.0, 4.0)
            painter.setFont(self._font_map)
            painter.setPen(QColor("#99f6e4"))
            painter.drawText(badge, Qt.AlignmentFlag.AlignCenter, f"🏠 LOCAL {geo.scope} ({geo.ip})")
        elif geo is not None and geo.success and geo.latitude is not None and geo.longitude is not None:
            arc_key = (geo.ip, geo.latitude, geo.longitude, geo.country_code, geo.city, geo.country_name, geo.danger_score, rect.width(), rect.height())
            cached_arc = getattr(self, "_cached_arc_data", None)
            if cached_arc is None or cached_arc[0] != arc_key:
                tgt_pt = self._project(float(geo.longitude), float(geo.latitude), rect)
                src_pt = self._project(self._local_anchor[0], self._local_anchor[1], rect)
                ctrl_x = (tgt_pt.x() + src_pt.x()) * 0.5
                ctrl_y = max(rect.top() + 6.0, min(tgt_pt.y(), src_pt.y()) - 22.0)
                ctrl_pt = QPointF(ctrl_x, ctrl_y)
                arc = QPainterPath(tgt_pt)
                arc.quadTo(ctrl_pt, src_pt)
                if geo.danger_score >= 80:
                    pin_col = QColor("#ef4444")
                elif geo.danger_score >= 62:
                    pin_col = QColor("#f59e0b")
                elif geo.danger_score <= 33:
                    pin_col = QColor("#34d399")
                else:
                    pin_col = QColor("#38bdf8")
                tag_loc = geo.city or geo.country_name or geo.country_code
                tag = f"{geo.country_code} • {tag_loc}" if geo.country_code else tag_loc
                if len(tag) > 22:
                    tag = tag[:20] + ".."
                fm = self._fm_map
                tw = fm.horizontalAdvance(tag) + 10.0
                th = fm.height() + 4.0
                lx = tgt_pt.x() + 8.0
                if lx + tw > rect.right() - 4.0:
                    lx = max(rect.left() + 4.0, tgt_pt.x() - tw - 8.0)
                ly = tgt_pt.y() - th - 4.0
                if ly < rect.top() + 3.0:
                    ly = min(rect.bottom() - th - 3.0, tgt_pt.y() + 6.0)
                pill = QRectF(lx, ly, tw, th)
                arc_pen = QPen(QColor(pin_col.red(), pin_col.green(), pin_col.blue(), 170), 1.3, Qt.PenStyle.DashLine)
                pill_pen = QPen(pin_col, 1.0)
                self._cached_arc_data = (arc_key, tgt_pt, src_pt, ctrl_pt, arc, pin_col, tag, pill, arc_pen, pill_pen)
            else:
                _, tgt_pt, src_pt, ctrl_pt, arc, pin_col, tag, pill, arc_pen, pill_pen = cached_arc

            painter.setPen(arc_pen)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPath(arc)

            # Animated packet along quadratic Bezier directly (avoids expensive pointAtPercent arc-length integration)
            pkt_t = (self._anim_phase * 0.55) % 1.0
            inv_t = 1.0 - pkt_t
            pkt_pt = QPointF(
                inv_t * inv_t * tgt_pt.x() + 2.0 * inv_t * pkt_t * ctrl_pt.x() + pkt_t * pkt_t * src_pt.x(),
                inv_t * inv_t * tgt_pt.y() + 2.0 * inv_t * pkt_t * ctrl_pt.y() + pkt_t * pkt_t * src_pt.y(),
            )
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#ffffff"))
            painter.drawEllipse(pkt_pt, 2.3, 2.3)

            # Host anchor dot
            painter.setBrush(QColor("#22d3ee"))
            painter.drawEllipse(src_pt, 2.6, 2.6)

            # Pulsing radar ring at IP origin
            pulse_r = 5.5 + 5.0 * (0.5 + 0.5 * math.sin(self._anim_phase * 4.2))
            painter.setPen(QPen(QColor(pin_col.red(), pin_col.green(), pin_col.blue(), 180), 1.2))
            painter.setBrush(QColor(pin_col.red(), pin_col.green(), pin_col.blue(), 45))
            painter.drawEllipse(tgt_pt, pulse_r, pulse_r)

            painter.setPen(QPen(QColor("#ffffff"), 1.0))
            painter.setBrush(pin_col)
            painter.drawEllipse(tgt_pt, 4.0, 4.0)

            painter.setPen(pill_pen)
            painter.setBrush(QColor(4, 11, 24, 232))
            painter.drawRoundedRect(pill, 3.0, 3.0)
            painter.setFont(self._font_map)
            painter.setPen(QColor("#f8fafc"))
            painter.drawText(pill, Qt.AlignmentFlag.AlignCenter, tag)
        else:
            # Waiting / Manual check banner
            if self._busy:
                msg = f"⏳ Locating {self._pending_ip}..."
            elif self._pending_ip:
                msg = f"🎯 {self._pending_ip} • Click Check to locate" if self._manual_only else f"🎯 {self._pending_ip}"
            else:
                msg = "Select an IP & click Check Origin"
            fm = self._fm_hint
            tw = min(rect.width() - 16.0, fm.horizontalAdvance(msg) + 14.0)
            pill = QRectF(rect.center().x() - tw * 0.5, rect.bottom() - 22.0, tw, 17.0)
            painter.setPen(QPen(QColor(56, 189, 248, 90), 0.8))
            painter.setBrush(QColor(4, 11, 24, 215))
            painter.drawRoundedRect(pill, 3.0, 3.0)
            painter.setFont(self._font_hint)
            painter.setPen(QColor("#cbd5e1"))
            painter.drawText(pill, Qt.AlignmentFlag.AlignCenter, msg)
        painter.end()


class GibsonWorldMapOverlay(QFrame if HAS_PYQT6 else object):
    """Top-right tactical World Map HUD embedded inside the Gibson 3D canvas."""

    check_ip_requested = pyqtSignal(str) if HAS_PYQT6 else None
    manual_mode_toggled = pyqtSignal(bool) if HAS_PYQT6 else None
    manual_country_assign_requested = pyqtSignal(str, str) if HAS_PYQT6 else None
    manual_country_clear_requested = pyqtSignal(str) if HAS_PYQT6 else None
    country_inspect_requested = pyqtSignal(str) if HAS_PYQT6 else None
    visibility_toggled = pyqtSignal(bool) if HAS_PYQT6 else None

    def __init__(self, parent=None, manual_only: bool = True):
        if HAS_PYQT6:
            super().__init__(parent)
        self._manual_only = bool(manual_only)
        self._collapsed = False
        self._current_ip = ""
        self._current_geo: Optional[GeoIpResult] = None
        self._busy = False
        self._expanded_size: Tuple[int, int] = (300, 224)
        self._init_ui()

    def _init_ui(self):
        if not HAS_PYQT6:
            return
        self.setObjectName("GibsonWorldMapOverlay")
        self.setStyleSheet(
            """
            QFrame#GibsonWorldMapOverlay {
                background-color: rgba(4, 11, 24, 222);
                border: 1px solid rgba(56, 189, 248, 155);
                border-radius: 6px;
            }
            QFrame#GibsonWorldMapOverlay QLabel {
                color: #e2e8f0;
                background: transparent;
            }
            QFrame#GibsonWorldMapOverlay QPushButton {
                background-color: rgba(15, 23, 42, 220);
                color: #e2e8f0;
                border: 1px solid rgba(56, 189, 248, 110);
                border-radius: 4px;
                padding: 2px 6px;
                font-size: 10px;
                font-family: 'Consolas', monospace;
            }
            QFrame#GibsonWorldMapOverlay QPushButton:hover {
                background-color: rgba(14, 116, 144, 160);
                border-color: #38bdf8;
            }
            QFrame#GibsonWorldMapOverlay QPushButton:checked {
                background-color: rgba(8, 145, 178, 190);
                color: #ffffff;
                border-color: #22d3ee;
            }
            QFrame#GibsonWorldMapOverlay QComboBox {
                background-color: rgba(8, 16, 33, 235);
                color: #f8fafc;
                border: 1px solid rgba(56, 189, 248, 115);
                border-radius: 4px;
                padding: 1px 6px;
                font-size: 10px;
                font-family: 'Consolas', monospace;
                min-height: 20px;
            }
            """
        )

        root = QVBoxLayout(self)
        root.setContentsMargins(7, 6, 7, 6)
        root.setSpacing(5)

        # Header Bar
        hdr = QHBoxLayout()
        hdr.setSpacing(4)
        self.lbl_title = QLabel("🌍 WORLD ORIGIN")
        self.lbl_title.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10.5px; font-weight: bold; color: #38bdf8;")
        hdr.addWidget(self.lbl_title)
        hdr.addStretch(1)

        self.btn_mode = QPushButton("🔒 Manual")
        self.btn_mode.setCheckable(False)
        self.btn_mode.setEnabled(False)
        self.btn_mode.setFixedHeight(20)
        self.btn_mode.setToolTip(
            "Manual-only policy enforced: zero automatic GeoIP lookups run on click or refresh. Choose an IP and click Check."
        )
        hdr.addWidget(self.btn_mode)

        self.btn_collapse = QPushButton("▾")
        self.btn_collapse.setFixedSize(20, 20)
        self.btn_collapse.setToolTip("Collapse / Expand World Map")
        self.btn_collapse.clicked.connect(self._toggle_collapsed)
        hdr.addWidget(self.btn_collapse)

        self.btn_close = QPushButton("✕")
        self.btn_close.setFixedSize(20, 20)
        self.btn_close.setToolTip("Hide World Map overlay (press G to toggle)")
        self.btn_close.clicked.connect(self._on_close_clicked)
        hdr.addWidget(self.btn_close)
        root.addLayout(hdr)

        # Body container (collapsible)
        self.body_widget = QWidget()
        body = QVBoxLayout(self.body_widget)
        body.setContentsMargins(0, 0, 0, 0)
        body.setSpacing(5)

        # Manual IP Selector Row
        sel_row = QHBoxLayout()
        sel_row.setSpacing(4)
        self.combo_ip = QComboBox()
        self.combo_ip.setEditable(True)
        self.combo_ip.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        if self.combo_ip.lineEdit():
            self.combo_ip.lineEdit().setPlaceholderText("Select or type IP...")
            self.combo_ip.lineEdit().returnPressed.connect(self._on_check_clicked)
        self.combo_ip.activated.connect(self._on_combo_ip_activated)
        self.combo_ip.setToolTip("Manually choose an IP from the selected node or active traffic to locate on the World Map")
        sel_row.addWidget(self.combo_ip, stretch=1)

        self.btn_check = QPushButton("📍 Check")
        self.btn_check.setFixedHeight(22)
        self.btn_check.setToolTip("Locate the selected IP's geographic origin on the World Map")
        self.btn_check.clicked.connect(self._on_check_clicked)
        sel_row.addWidget(self.btn_check)

        self.btn_manual_geo = QPushButton("🏳️")
        self.btn_manual_geo.setFixedSize(24, 22)
        self.btn_manual_geo.setToolTip("Manually assign/override country or toggle attack hotspots")
        self._geo_opts_menu = QMenu(self.btn_manual_geo)
        self._geo_opts_menu.aboutToShow.connect(self._populate_geo_opts_menu)
        self.btn_manual_geo.setMenu(self._geo_opts_menu)
        sel_row.addWidget(self.btn_manual_geo)
        body.addLayout(sel_row)

        # World Map Vector Canvas
        self.map_canvas = _WorldMapCanvas(self.body_widget)
        self.map_canvas.country_clicked.connect(self._on_map_country_clicked)
        body.addWidget(self.map_canvas)
        self.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.customContextMenuRequested.connect(self._on_context_menu)

        # Status / Origin Info Readout
        self.lbl_info = QLabel("Manual mode: select IP and click Check")
        self.lbl_info.setStyleSheet("font-family: 'Consolas', monospace; font-size: 9.5px; color: #cbd5e1;")
        self.lbl_info.setWordWrap(True)
        body.addWidget(self.lbl_info)

        root.addWidget(self.body_widget)
        self._update_geometry_size()

    def fit_bounds(self, max_w: int, max_h: int):
        """Adjusts expanded overlay dimensions to fit available canvas bounds without clipping."""
        if not HAS_PYQT6:
            return
        if self._collapsed:
            target_w = max(180, min(228, int(max_w)))
            target_h = 34
            if hasattr(self, "lbl_title") and self.lbl_title is not None:
                self.lbl_title.setText("🌍 ORIGIN" if target_w < 218 else "🌍 WORLD ORIGIN")
            if self.width() != target_w or self.height() != target_h:
                self.setFixedSize(target_w, target_h)
            return
        target_w = max(236, min(300, int(max_w)))
        target_h = max(168, min(224, int(max_h)))
        map_h = max(68, min(114, target_h - 110))
        self._expanded_size = (target_w, target_h)
        if hasattr(self, "lbl_title") and self.lbl_title is not None:
            self.lbl_title.setText("🌍 ORIGIN" if target_w < 284 else "🌍 WORLD ORIGIN")
        if hasattr(self, "map_canvas") and self.map_canvas is not None:
            if self.map_canvas.height() != map_h:
                self.map_canvas.setFixedHeight(map_h)
        if self.width() != target_w or self.height() != target_h:
            self.setFixedSize(target_w, target_h)

    def _update_geometry_size(self):
        if not HAS_PYQT6:
            return
        if self._collapsed:
            if hasattr(self, "lbl_title") and self.lbl_title is not None:
                self.lbl_title.setText("🌍 WORLD ORIGIN")
            self.setFixedSize(228, 34)
        else:
            ew, eh = getattr(self, "_expanded_size", (300, 224))
            map_h = max(68, min(114, eh - 110))
            if hasattr(self, "lbl_title") and self.lbl_title is not None:
                self.lbl_title.setText("🌍 ORIGIN" if ew < 284 else "🌍 WORLD ORIGIN")
            if hasattr(self, "map_canvas") and self.map_canvas is not None:
                if self.map_canvas.height() != map_h:
                    self.map_canvas.setFixedHeight(map_h)
            self.setFixedSize(ew, eh)

    def _toggle_collapsed(self):
        self._collapsed = not self._collapsed
        if HAS_PYQT6:
            self.body_widget.setVisible(not self._collapsed)
            self.btn_collapse.setText("▸" if self._collapsed else "▾")
            self._update_geometry_size()
            if self.parent() and hasattr(self.parent(), "_layout_world_map_overlay"):
                self.parent()._layout_world_map_overlay()

    def _on_close_clicked(self):
        if self.visibility_toggled:
            self.visibility_toggled.emit(False)

    def _on_mode_toggled(self, checked: bool):
        # Manual mode is enforced for World Map so selecting an IP never launches background lookups automatically.
        self._manual_only = True
        if HAS_PYQT6:
            if not checked and hasattr(self, "btn_mode"):
                self.btn_mode.blockSignals(True)
                self.btn_mode.setChecked(True)
                self.btn_mode.blockSignals(False)
            self.btn_mode.setText("Manual")
            self.map_canvas.set_geo_result(
                self._current_geo, pending_ip=self._current_ip, manual_only=True, busy=self._busy
            )
        if self.manual_mode_toggled:
            self.manual_mode_toggled.emit(True)

    def set_manual_mode(self, _manual_only: bool):
        self._manual_only = True
        if HAS_PYQT6:
            self.btn_mode.blockSignals(True)
            self.btn_mode.setChecked(True)
            self.btn_mode.setText("Manual")
            self.btn_mode.blockSignals(False)
            self.map_canvas.set_geo_result(
                self._current_geo, pending_ip=self._current_ip, manual_only=True, busy=self._busy
            )

    def _on_combo_ip_activated(self, _idx: int):
        ip_txt = self.combo_ip.currentText().strip()
        if not ip_txt:
            return
        self._current_ip = ip_txt
        cached = get_cached_geo(ip_txt)
        if cached:
            self.set_geo_result(cached)
        else:
            self.set_pending_ip(ip_txt)

    def _on_check_clicked(self):
        ip_txt = self.combo_ip.currentText().strip()
        if not ip_txt:
            return
        self._current_ip = ip_txt
        if self.check_ip_requested:
            self.check_ip_requested.emit(ip_txt)

    def _on_map_country_clicked(self, cc: str):
        if cc and self.country_inspect_requested:
            self.country_inspect_requested.emit(cc)

    def _populate_geo_opts_menu(self):
        menu = self._geo_opts_menu
        menu.clear()
        ip_txt = self.combo_ip.currentText().strip() or self._current_ip
        act_copy = menu.addAction(
            f"📋 Copy IP ({ip_txt or 'IP'})",
            lambda _=False, target=ip_txt: self._copy_ip_text(target),
        )
        act_copy.setEnabled(bool(ip_txt))
        menu.addSeparator()
        act_assign = menu.addAction(
            f"🏳️ Manually Choose Country for {ip_txt or 'IP'}...",
            lambda _=False, target=ip_txt: self._prompt_manual_country(target),
        )
        act_assign.setEnabled(bool(ip_txt))
        act_clr = menu.addAction(
            f"🧹 Clear Manual Country Pin ({ip_txt or 'IP'})",
            lambda _=False, target=ip_txt: self.manual_country_clear_requested.emit(target) if self.manual_country_clear_requested else None,
        )
        act_clr.setEnabled(bool(ip_txt))
        menu.addSeparator()
        act_hot = menu.addAction("🔥 Show Threat/Attack Hotspots")
        act_hot.setCheckable(True)
        act_hot.setChecked(self.map_canvas._show_hotspots)
        act_hot.triggered.connect(self.map_canvas.set_show_hotspots)

    def _copy_ip_text(self, ip_txt: str):
        if not ip_txt:
            return
        app_inst = QApplication.instance() if HAS_PYQT6 else None
        if app_inst and app_inst.clipboard():
            app_inst.clipboard().setText(str(ip_txt))
        self.lbl_info.setText(f"📋 Copied {ip_txt} to clipboard")

    def _on_context_menu(self, pos):
        if not HAS_PYQT6:
            return
        self._populate_geo_opts_menu()
        self._geo_opts_menu.exec(self.mapToGlobal(pos))

    def _prompt_manual_country(self, ip_txt: str):
        if not ip_txt or not HAS_PYQT6:
            return
        choices = [
            f"{prof.code} — {prof.name} (Risk {prof.baseline_risk})"
            for prof in sorted(COUNTRY_CATALOG.values(), key=lambda p: (-p.baseline_risk, p.name))
        ]
        sel, ok = QInputDialog.getItem(
            self,
            "Manually Choose Origin Geolocation",
            f"Assign or inspect origin country for IP {ip_txt}:",
            choices,
            0,
            False,
        )
        if ok and sel:
            cc = sel.split("—", 1)[0].strip()
            if cc and self.manual_country_assign_requested:
                self.manual_country_assign_requested.emit(ip_txt, cc)

    def set_candidate_ips(self, selected_ip: str, candidate_ips: List[str]):
        """Updates manual IP chooser dropdown when a 3D node or conduit is selected."""
        if not HAS_PYQT6:
            return
        seen: Set[str] = set()
        ordered: List[str] = []
        for raw in [selected_ip] + list(candidate_ips or []):
            s = str(raw or "").strip()
            if s and s not in seen:
                seen.add(s)
                ordered.append(s)

        prev = self.combo_ip.currentText().strip()
        self.combo_ip.blockSignals(True)
        self.combo_ip.clear()
        for ip_s in ordered[:40]:
            self.combo_ip.addItem(ip_s)
        target = selected_ip.strip() if selected_ip else (ordered[0] if ordered else prev)
        if target:
            idx = self.combo_ip.findText(target)
            if idx >= 0:
                self.combo_ip.setCurrentIndex(idx)
            else:
                self.combo_ip.setEditText(target)
        self.combo_ip.blockSignals(False)

    def set_pending_ip(self, ip_str: str):
        self._current_ip = str(ip_str or "").strip()
        self._busy = False
        cached = get_cached_geo(self._current_ip) if self._current_ip else None
        self._current_geo = cached
        if not HAS_PYQT6:
            return
        if cached and cached.success:
            self.set_geo_result(cached)
            return
        self.map_canvas.set_geo_result(None, pending_ip=self._current_ip, manual_only=self._manual_only, busy=False)
        if self._current_ip:
            self.lbl_info.setText(
                f"Target: {self._current_ip} • Manual mode — click 📍 Check"
                if self._manual_only else f"Selected: {self._current_ip}"
            )
        else:
            self.lbl_info.setText("Select an IP on map or dropdown, then click 📍 Check.")

    def set_busy(self, ip_str: str):
        self._current_ip = str(ip_str or "").strip()
        self._busy = True
        if HAS_PYQT6:
            self.btn_check.setEnabled(False)
            self.map_canvas.set_geo_result(
                self._current_geo, pending_ip=self._current_ip, manual_only=self._manual_only, busy=True
            )
            self.lbl_info.setText(f"⏳ Geolocating {self._current_ip}...")

    def set_geo_result(self, res: GeoIpResult):
        self._busy = False
        self._current_ip = res.ip
        self._current_geo = res if res.success else None
        if not HAS_PYQT6:
            return
        self.btn_check.setEnabled(True)
        if self.combo_ip.currentText().strip() != res.ip and res.ip:
            self.combo_ip.blockSignals(True)
            idx = self.combo_ip.findText(res.ip)
            if idx >= 0:
                self.combo_ip.setCurrentIndex(idx)
            else:
                self.combo_ip.setEditText(res.ip)
            self.combo_ip.blockSignals(False)

        self.map_canvas.set_geo_result(
            self._current_geo, pending_ip=res.ip, manual_only=self._manual_only, busy=False
        )
        if not res.success:
            self.lbl_info.setText(f"⚠️ {res.ip}: {res.error or 'Origin unresolved'}")
            return
        if res.scope != "WAN":
            self.lbl_info.setText(f"🏠 {res.ip} • {res.country_name} ({res.source})")
            return
        org_txt = f" • {res.org_name[:22]}" if res.org_name else ""
        tag = " [MANUAL]" if res.manual_override else ""
        self.lbl_info.setText(
            f"📍 {res.ip} → {res.display_location}{tag}\n"
            f"Risk: {res.danger_tier} ({res.danger_score}/100) {res.asn}{org_txt}".strip()
        )


class GibsonCity3DWidget(QWidget if HAS_PYQT6 else object):
    """Hardware-clean 3D Gibson Cyber-City viewport with real-time packet particles, radar minimap, and picking."""

    node_selected = pyqtSignal(str) if HAS_PYQT6 else None
    edge_selected = pyqtSignal(str) if HAS_PYQT6 else None
    node_activated = pyqtSignal(str) if HAS_PYQT6 else None
    camera_flyover_changed = pyqtSignal(bool) if HAS_PYQT6 else None
    context_action_requested = pyqtSignal(str, object) if HAS_PYQT6 else None
    ip_filter_changed = pyqtSignal(bool, str) if HAS_PYQT6 else None
    telemetry_filter_changed = pyqtSignal(bool) if HAS_PYQT6 else None

    def __init__(self, parent=None):
        if HAS_PYQT6:
            super().__init__(parent)
            self.setMouseTracking(True)
            self.setMinimumSize(360, 380)
            self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)

        self.camera = CyberCamera3D()
        self.snapshot: Optional[CyberCitySnapshot] = None
        self.traffic_lens: str = "ALL"  # ALL | OUTBOUND | INBOUND | INTERNAL | THREATS
        self.zone_filter: str = "ALL"   # ALL | INSIDE | PERIMETER | OUTSIDE
        self.search_query: str = ""
        self.hide_blocked_ips: bool = False
        self.hide_telemetry_ips: bool = False
        self.hide_ip_window: str = "none"  # none | 1h | 6h | 12h | 1w | beginning
        self.selected_node_id: Optional[str] = "core:citadel"
        self.selected_edge_id: Optional[str] = None
        self._has_user_selection: bool = False
        self.hovered_node_id: Optional[str] = None
        self.hovered_edge_id: Optional[str] = None
        self.blast_radius_active: bool = False
        self.blast_nodes: Set[str] = set()
        self.blast_edges: Set[str] = set()
        self._traceroute_overlay: Optional[Dict[str, Any]] = None
        self.active_capture_ip: str = ""
        self.active_capture_stats: Optional[Dict[str, Any]] = None

        self.show_minimap: bool = True
        self.show_world_map: bool = True
        self.show_labels: bool = True
        self.show_grid: bool = True
        self._bw_history: deque = deque(maxlen=48)
        self._minimap_rect: Optional[QRectF] = None

        self._dragging_orbit = False
        self._dragging_pan = False
        self._dragging_minimap = False
        self._last_mouse_pos = None
        self.ip_block_checker: Optional[Any] = None
        self.telemetry_ip_checker: Optional[Any] = None
        self.telemetry_ip_set_provider: Optional[Any] = None
        self._telemetry_ip_cache: Set[str] = set()
        self._press_pos = None
        self._mouse_pos = None
        self._anim_phase = 0.0
        self._last_tick = time.time()

        # Frame picking buffers: (z_cam, face_polys, bbox_rect, node_id)
        self._hit_nodes: List[Tuple[float, List[QPolygonF], QRectF, str]] = []
        self._hit_edges: List[Tuple[List[Tuple[float, float]], str]] = []
        self._label_hit_nodes: List[Tuple[QRectF, str]] = []
        self.world_map_overlay: Optional[GibsonWorldMapOverlay] = None

        # Precomputed snapshot & frame render caches
        self._bg_pixmap: Optional[QPixmap] = None
        self._bg_sig: Any = None
        self._scene_pixmap: Optional[QPixmap] = None
        self._scene_sig: Any = None
        self._cached_hit_nodes: List[Tuple[float, List[QPolygonF], QRectF, str]] = []
        self._cached_label_hit_nodes: List[Tuple[QRectF, str]] = []
        self._dynamic_hit_nodes: List[Tuple[float, List[QPolygonF], QRectF, str]] = []
        self._selected_peer_ids: Set[str] = set()
        self._cached_hit_edges: List[Tuple[List[Tuple[float, float]], str]] = []
        self._cached_minimap_rect: Optional[QRectF] = None
        self._metadata_rev: int = 0
        self._threat_cycle_idx: int = 0
        self._dynamic_effects: List[Tuple[Any, ...]] = []
        self._dynamic_orbitals: List[Tuple[float, CyberNode, float, bool, bool]] = []
        self._last_paint_ms: float = 0.0
        self._node_map: Dict[str, CyberNode] = {}
        self._node_seeds: Dict[str, int] = {}
        self._edge_geom_cache: Dict[str, Tuple[Any, ...]] = {}
        self._visible_edges: List[CyberEdge] = []
        self._connected_ids: Set[str] = set()
        self._hidden_node_ids: Set[str] = set()
        self._hidden_ip_count: int = 0
        self._filter_dirty: bool = True
        self._edge_proj_sig: Any = None
        self._edge_proj_cache: Dict[str, Tuple[Optional[QPolygonF], List[Tuple[float, float]], Optional[Tuple[float, float]]]] = {}
        self._color_cache: Dict[Tuple[int, int, int, int], QColor] = {}
        self._pen_cache: Dict[Tuple[int, int, int, int, int, int], QPen] = {}
        self._dense_scene: bool = False
        self._cached_dense_scene: bool = False
        self._bw_spark_key: Any = None
        self._bw_spark_paths: Tuple[Any, ...] = ()
        self.btn_ip_visibility: Optional[QToolButton] = None

        if HAS_PYQT6:
            self._font_label = QFont("Consolas", 8, QFont.Weight.Bold)
            self._fm_label = QFontMetrics(self._font_label)
            self._font_hud = QFont("Consolas", 8)
            self._font_hud_bold = QFont("Consolas", 8, QFont.Weight.Bold)
            self._fm_hud = QFontMetrics(self._font_hud)
            self._font_init = QFont("Consolas", 13, QFont.Weight.Bold)

            self.world_map_overlay = GibsonWorldMapOverlay(self, manual_only=True)
            self.world_map_overlay.visibility_toggled.connect(
                lambda vis: self.context_action_requested.emit("toggle_world_map", {"visible": bool(vis)})
                if self.context_action_requested else self.set_world_map_visible(vis)
            )
            self._build_ip_visibility_dropdown()
            self._layout_world_map_overlay()

            self._anim_timer = QTimer(self)
            self._anim_timer.timeout.connect(self._on_anim_frame)

    def _build_ip_visibility_dropdown(self):
        if not HAS_PYQT6:
            return
        btn = QToolButton(self)
        btn.setObjectName("gibsonIpFilterButton")
        btn.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setToolTip(
            "Filter visible external IPs on the 3D Gibson Map "
            "(Blocked IPs / Synced Telemetry IPs / Time Windows / Beginning of Time)"
        )

        menu = QMenu(btn)
        menu.setStyleSheet(
            "QMenu { background: #071124; color: #e2e8f0; border: 1px solid #38bdf8; border-radius: 6px; padding: 4px; }"
            "QMenu::item { padding: 6px 14px; border-radius: 4px; font-family: 'Consolas', monospace; font-size: 11px; }"
            "QMenu::item:selected { background: rgba(56, 189, 248, 0.25); color: #ffffff; }"
            "QMenu::separator { height: 1px; background: rgba(56, 189, 248, 0.22); margin: 4px 6px; }"
        )

        self.act_hide_blocked = menu.addAction("🚫 Hide Blocked IPs")
        self.act_hide_blocked.setCheckable(True)
        self.act_hide_blocked.setChecked(self.hide_blocked_ips)
        self.act_hide_blocked.toggled.connect(lambda checked: self.set_hide_blocked_ips(checked))

        self.act_hide_telemetry = menu.addAction("📡 Hide Synced Telemetry IPs")
        self.act_hide_telemetry.setCheckable(True)
        self.act_hide_telemetry.setChecked(self.hide_telemetry_ips)
        self.act_hide_telemetry.toggled.connect(lambda checked: self.set_hide_telemetry_ips(checked))

        menu.addSeparator()

        self.ip_window_group = QActionGroup(menu)
        self.ip_window_group.setExclusive(True)
        self._ip_window_actions: Dict[str, QAction] = {}
        for win_id, _short, title in IP_HIDE_WINDOW_OPTIONS:
            act = menu.addAction(title)
            act.setCheckable(True)
            act.setChecked(self.hide_ip_window == win_id)
            act.triggered.connect(lambda _c=False, w_id=win_id: self.set_hide_ip_window(w_id))
            self.ip_window_group.addAction(act)
            self._ip_window_actions[win_id] = act

        menu.addSeparator()
        act_reset_ip = menu.addAction("↺ Reset IP Filter Defaults")
        act_reset_ip.triggered.connect(lambda _c=False: self.set_ip_visibility_filters(False, "none", hide_telemetry=False))

        btn.setMenu(menu)
        self.ip_filter_menu = menu
        self.btn_ip_visibility = btn
        self._sync_ip_visibility_ui()

    def _sync_ip_visibility_ui(self):
        if not HAS_PYQT6 or not getattr(self, "btn_ip_visibility", None):
            return
        if hasattr(self, "act_hide_blocked") and self.act_hide_blocked is not None:
            self.act_hide_blocked.blockSignals(True)
            self.act_hide_blocked.setChecked(bool(self.hide_blocked_ips))
            self.act_hide_blocked.blockSignals(False)
        if hasattr(self, "act_hide_telemetry") and self.act_hide_telemetry is not None:
            self.act_hide_telemetry.blockSignals(True)
            self.act_hide_telemetry.setChecked(bool(self.hide_telemetry_ips))
            self.act_hide_telemetry.blockSignals(False)
        for win_id, act in getattr(self, "_ip_window_actions", {}).items():
            act.blockSignals(True)
            act.setChecked(self.hide_ip_window == win_id)
            act.blockSignals(False)

        tags: List[str] = []
        if self.hide_blocked_ips:
            tags.append("-Blk")
        if self.hide_telemetry_ips:
            tags.append("-Tel")
        win_short = next((s for wid, s, _t in IP_HIDE_WINDOW_OPTIONS if wid == self.hide_ip_window), "All IPs")
        if self.hide_ip_window != "none":
            tags.append(win_short)
        is_active = bool(tags)
        hidden_cnt = int(getattr(self, "_hidden_ip_count", 0) or 0)
        if is_active:
            summary = ",".join(tags)
            suffix = f" ({hidden_cnt})" if hidden_cnt > 0 else ""
            text = f"👁️ {summary}{suffix} ▾"
            border_c = "#f59e0b"
            txt_col = "#fef3c7"
        else:
            text = "👁️ IP Filter ▾"
            border_c = "rgba(56, 189, 248, 0.65)"
            txt_col = "#e2e8f0"

        self.btn_ip_visibility.setText(text)
        self.btn_ip_visibility.setStyleSheet(
            f"QToolButton#gibsonIpFilterButton {{ "
            f"background: rgba(6, 15, 32, 224); color: {txt_col}; "
            f"border: 1px solid {border_c}; border-radius: 6px; "
            f"min-width: 0px; max-width: 210px; "
            f"padding: 4px 9px; font-family: 'Consolas', monospace; font-size: 11px; font-weight: bold; "
            f"}} "
            f"QToolButton#gibsonIpFilterButton::menu-indicator {{ image: none; width: 0px; }} "
            f"QToolButton#gibsonIpFilterButton:hover {{ background: rgba(14, 30, 62, 240); border-color: #38bdf8; color: #ffffff; }}"
        )
        self.btn_ip_visibility.adjustSize()
        self.btn_ip_visibility.setMinimumHeight(28)
        self._layout_world_map_overlay()

    def _layout_world_map_overlay(self):
        if not HAS_PYQT6:
            return
        w = self.width()
        h = self.height()

        # Telemetry HUD occupies x=[16..282], y=[16..92] when w >= 360
        hud_shown = (w >= 360)
        hud_right = 282 if hud_shown else 0
        hud_bottom = 92 if hud_shown else 0

        btn = getattr(self, "btn_ip_visibility", None)
        btn_bottom = 14
        show_btn = False
        if btn is not None:
            btn.adjustSize()
            bw = min(210, max(108, btn.sizeHint().width()))
            bx_top = max(16, w - bw - 16)
            by_top = 14
            if hud_shown and bx_top < hud_right + 10:
                if w >= hud_right + 124:
                    bw = max(108, w - (hud_right + 26))
                    bx_top = w - bw - 16
                else:
                    # Narrow canvas: stack IP visibility button cleanly below HUD card
                    by_top = hud_bottom + 8
                    bx_top = max(16, w - bw - 16)
            bh = max(28, btn.sizeHint().height())
            btn.resize(bw, bh)
            show_btn = (w >= 290 and h >= 130)
            btn.setVisible(show_btn)
            if show_btn:
                btn.move(bx_top, by_top)
                btn.raise_()
                btn_bottom = by_top + bh

        ov = getattr(self, "world_map_overlay", None)
        if not ov:
            return

        # Use logical show_btn (not btn.isVisible(), which is False while parent page is hidden in QStackedWidget)
        min_top_below_btn = (btn_bottom + 6) if show_btn else 16
        minimap_shown = (self.show_minimap and w >= 520 and h >= 380)
        minimap_reserved = 154 if minimap_shown else 24

        should_show = bool(self.show_world_map and w >= 252 and h >= 180)
        top_y = min_top_below_btn

        if should_show:
            avail_beside_w = (w - (hud_right + 12) - 16) if hud_shown else (w - 32)
            avail_beside_h = h - min_top_below_btn - minimap_reserved
            below_top_y = max(min_top_below_btn, hud_bottom + 8)
            avail_below_w = w - 32
            avail_below_h = h - below_top_y - minimap_reserved

            if ov._collapsed:
                if avail_beside_w >= 228 and avail_beside_h >= 34:
                    ov.fit_bounds(avail_beside_w, 34)
                    top_y = min_top_below_btn
                elif avail_below_w >= 180 and avail_below_h >= 34:
                    ov.fit_bounds(avail_below_w, 34)
                    top_y = below_top_y
                else:
                    should_show = False
            else:
                if avail_beside_w >= 244 and avail_beside_h >= 176:
                    ov.fit_bounds(min(300, avail_beside_w), min(224, avail_beside_h))
                    top_y = min_top_below_btn
                elif avail_below_w >= 236 and avail_below_h >= 168:
                    # Narrow/default canvas: place below Telemetry HUD & IP Filter button so neither is blocked
                    ov.fit_bounds(min(284, avail_below_w), min(198, avail_below_h))
                    top_y = below_top_y
                elif avail_beside_w >= 236 and avail_beside_h >= 148:
                    ov.fit_bounds(avail_beside_w, avail_beside_h)
                    top_y = min_top_below_btn
                elif avail_below_w >= 236 and avail_below_h >= 148:
                    ov.fit_bounds(min(284, avail_below_w), avail_below_h)
                    top_y = below_top_y
                else:
                    should_show = False

        ov.setVisible(should_show)
        if should_show:
            ov_w = ov.width()
            x = max(16, w - ov_w - 16)
            ov.move(x, top_y)
            ov.raise_()
        if show_btn and btn is not None:
            btn.raise_()

    def set_world_map_visible(self, visible: bool):
        self.show_world_map = bool(visible)
        self._layout_world_map_overlay()
        if HAS_PYQT6:
            self.update()

    def resizeEvent(self, event):
        if HAS_PYQT6:
            super().resizeEvent(event)
            self._layout_world_map_overlay()

    def set_animation_active(self, active: bool):
        if not HAS_PYQT6 or not hasattr(self, "_anim_timer"):
            return
        if active and not self._anim_timer.isActive():
            self._last_tick = time.time()
            target_ms = 40 if self._last_paint_ms <= 18.0 else min(95, max(45, int(self._last_paint_ms * 2.2)))
            self._anim_timer.start(target_ms)
        elif not active and self._anim_timer.isActive():
            self._anim_timer.stop()

    def showEvent(self, event):
        if HAS_PYQT6:
            super().showEvent(event)
            self._layout_world_map_overlay()
            self.set_animation_active(True)

    def hideEvent(self, event):
        if HAS_PYQT6:
            self.set_animation_active(False)
            super().hideEvent(event)

    def _rebuild_snapshot_caches(self) -> None:
        snap = self.snapshot
        if snap is None:
            self._node_map = {}
            self._node_seeds = {}
            self._edge_geom_cache = {}
            self._visible_edges = []
            self._connected_ids = set()
            self._hidden_node_ids = set()
            self._hidden_ip_count = 0
            self._edge_proj_cache = {}
            self._edge_proj_sig = None
            self._scene_pixmap = None
            self._scene_sig = None
            self._filter_dirty = False
            self._sync_ip_visibility_ui()
            return

        node_map = {n.node_id: n for n in snap.nodes}
        self._node_map = node_map
        self._node_seeds = {n.node_id: int(_stable_unit_hash(n.node_id) * 10000) for n in snap.nodes}

        edge_cache: Dict[str, Tuple[Any, ...]] = {}
        steps = 7
        inv_steps = 1.0 / float(steps)
        wall_r = 250.0
        for edge in snap.edges:
            src = node_map.get(edge.source_id)
            dst = node_map.get(edge.target_id)
            if not src or not dst:
                continue
            y0 = src.y if src.kind == "orbital_intel" else src.y + src.height * 0.72
            y1 = dst.y if dst.kind == "orbital_intel" else dst.y + dst.height * 0.72
            p0 = (src.x, y0, src.z)
            p1 = (dst.x, y1, dst.z)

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
            pts_3d: List[Tuple[float, float, float]] = []
            for s_idx in range(steps + 1):
                t = s_idx * inv_steps
                omt = 1.0 - t
                w0 = omt * omt
                w1 = 2.0 * omt * t
                w2 = t * t
                pts_3d.append((
                    w0 * p0[0] + w1 * ctrl[0] + w2 * p1[0],
                    w0 * p0[1] + w1 * ctrl[1] + w2 * p1[1],
                    w0 * p0[2] + w1 * ctrl[2] + w2 * p1[2],
                ))

            deflected = bool(edge.is_blocked and edge.direction in ("INBOUND", "OUTBOUND"))
            max_t = 0.48 if deflected else 1.0
            if deflected:
                prev_r = math.hypot(pts_3d[0][0], pts_3d[0][2])
                for s_idx in range(1, steps + 1):
                    cur_r = math.hypot(pts_3d[s_idx][0], pts_3d[s_idx][2])
                    crossed_out = edge.direction == "OUTBOUND" and prev_r < wall_r <= cur_r
                    crossed_in = edge.direction == "INBOUND" and prev_r > wall_r >= cur_r
                    if crossed_out or crossed_in:
                        denom = (cur_r - prev_r) or 1e-6
                        frac = max(0.0, min(1.0, (wall_r - prev_r) / denom))
                        max_t = ((s_idx - 1) + frac) * inv_steps
                        break
                    prev_r = cur_r
                omt_w = 1.0 - max_t
                w0_w = omt_w * omt_w
                w1_w = 2.0 * omt_w * max_t
                w2_w = max_t * max_t
                spark_3d: Optional[Tuple[float, float, float]] = (
                    w0_w * p0[0] + w1_w * ctrl[0] + w2_w * p1[0],
                    w0_w * p0[1] + w1_w * ctrl[1] + w2_w * p1[1],
                    w0_w * p0[2] + w1_w * ctrl[2] + w2_w * p1[2],
                )
            else:
                spark_3d = None

            base_col, _ = self._resolve_edge_color(edge, src, dst)

            seed = _stable_unit_hash(edge.edge_id)
            edge_cache[edge.edge_id] = (p0, p1, ctrl, tuple(pts_3d), deflected, max_t, spark_3d, seed, base_col)

        self._edge_geom_cache = edge_cache
        self._edge_proj_cache = {}
        self._edge_proj_sig = None
        self._filter_dirty = True

    def _refresh_telemetry_ip_cache(self) -> None:
        if not self.hide_telemetry_ips:
            self._telemetry_ip_cache = set()
            return
        if callable(self.telemetry_ip_set_provider):
            try:
                self._telemetry_ip_cache = set(self.telemetry_ip_set_provider() or ())
                return
            except Exception:
                pass
        self._telemetry_ip_cache = set()

    def _ensure_filter_cache(self) -> None:
        if not self._filter_dirty or self.snapshot is None:
            return
        self._filter_dirty = False
        self._refresh_telemetry_ip_cache()
        ref_now = float(getattr(self.snapshot, "timestamp", 0.0) or time.time())
        hidden_ids: Set[str] = set()
        hidden_ip_cnt = 0
        for n in self.snapshot.nodes:
            if self._is_node_hidden_by_ip_filter(n, ref_now=ref_now):
                hidden_ids.add(n.node_id)
                if n.kind == "remote_host":
                    hidden_ip_cnt += 1
        self._hidden_node_ids = hidden_ids
        if self._hidden_ip_count != hidden_ip_cnt:
            self._hidden_ip_count = hidden_ip_cnt
            self._sync_ip_visibility_ui()
        else:
            self._hidden_ip_count = hidden_ip_cnt

        visible_edges = [e for e in self.snapshot.edges if self._edge_visible(e)]
        connected_ids: Set[str] = set()
        for e in visible_edges:
            connected_ids.add(e.source_id)
            connected_ids.add(e.target_id)
        self._visible_edges = visible_edges
        self._connected_ids = connected_ids

    def set_snapshot(self, snapshot: CyberCitySnapshot):
        self.snapshot = snapshot
        self._scene_pixmap = None
        self._scene_sig = None
        self._bw_history.append((float(snapshot.bandwidth_rx_kbps), float(snapshot.bandwidth_tx_kbps)))
        self._rebuild_snapshot_caches()
        self._ensure_filter_cache()
        if self.blast_radius_active and (self.selected_node_id or self.selected_edge_id):
            self._recompute_blast()
            self._ensure_filter_cache()
        if HAS_PYQT6:
            self.update()

    def set_flyover_enabled(self, enabled: bool):
        self.camera.flyover_enabled = bool(enabled)
        if self.camera_flyover_changed:
            self.camera_flyover_changed.emit(self.camera.flyover_enabled)
        if HAS_PYQT6:
            self.update()

    def reset_view_state(self, clear_completed_trace: bool = True, reset_ip_filters: bool = True):
        """Resets canvas filters, selection, overlays, and camera back to default view."""
        self.traffic_lens = "ALL"
        self.zone_filter = "ALL"
        self.search_query = ""
        if reset_ip_filters:
            self.hide_blocked_ips = False
            self.hide_telemetry_ips = False
            self._telemetry_ip_cache = set()
            self.hide_ip_window = "none"
            self._hidden_ip_count = 0
            self._sync_ip_visibility_ui()
        self._filter_dirty = True
        self._ensure_filter_cache()
        self.selected_node_id = "core:citadel"
        self.selected_edge_id = None
        self._has_user_selection = False
        self.hovered_node_id = None
        self.hovered_edge_id = None
        self.blast_radius_active = False
        self.blast_nodes = set()
        self.blast_edges = set()
        if clear_completed_trace and self._traceroute_overlay and not self._traceroute_overlay.get("running"):
            self._traceroute_overlay = None
        self.camera.apply_preset(CyberCamera3D.DEFAULT_PRESET)
        if self.camera_flyover_changed:
            self.camera_flyover_changed.emit(self.camera.flyover_enabled)
        if HAS_PYQT6:
            self.update()

    def set_traceroute_overlay(
        self,
        target_ip: str,
        hops: List[Any],
        running: bool = False,
        completed: bool = False,
        reached: bool = False,
    ):
        self._traceroute_overlay = {
            "target_ip": str(target_ip or ""),
            "hops": list(hops),
            "running": bool(running),
            "completed": bool(completed),
            "reached": bool(reached),
        }
        if HAS_PYQT6:
            self.update()

    def clear_traceroute_overlay(self):
        self._traceroute_overlay = None
        if HAS_PYQT6:
            self.update()

    def set_active_packet_tap(self, target_ip: str = "", stats: Optional[Dict[str, Any]] = None):
        self.active_capture_ip = str(target_ip or "")
        self.active_capture_stats = dict(stats) if isinstance(stats, dict) else None
        if HAS_PYQT6:
            self.update()

    def _resolve_trace_target_world(
        self,
        target_ip: str,
        node_map: Dict[str, CyberNode],
    ) -> Tuple[float, float, float, bool]:
        """Returns (wx, wy, wz, exists_in_city) for a traceroute target IP."""
        ext_node = node_map.get(f"ext:{target_ip}")
        if ext_node is not None:
            return ext_node.x, ext_node.y + ext_node.height * 0.78, ext_node.z, True
        sub_angle = _stable_unit_hash("subnet:" + _subnet_prefix(target_ip)) * 2.0 * math.pi
        jitter = (_stable_unit_hash("trace:" + target_ip) - 0.5) * 0.42
        ang = sub_angle + jitter
        scope = classify_ip_scope(target_ip)
        radius = 328.0 if scope in ("LAN", "LINK_LOCAL", "CGNAT", "LOOPBACK") else 455.0
        return math.cos(ang) * radius, 54.0, math.sin(ang) * radius, False

    def focus_ip_target(self, target_ip: str, dive: bool = True):
        node_map = {n.node_id: n for n in self.snapshot.nodes} if self.snapshot else {}
        ext_id = f"ext:{target_ip}"
        if ext_id in node_map:
            self.focus_node(ext_id, dive=dive)
            return
        tx, ty, tz, _ = self._resolve_trace_target_world(target_ip, node_map)
        if dive:
            self.camera.focus_point(tx * 0.6, ty * 0.6 + 24.0, tz * 0.6, dist=360.0)
            if self.camera_flyover_changed:
                self.camera_flyover_changed.emit(False)
        if HAS_PYQT6:
            self.update()

    def set_traffic_lens(self, lens: str):
        self.traffic_lens = lens
        self._filter_dirty = True
        if HAS_PYQT6:
            self.update()

    def set_zone_filter(self, zone: str):
        self.zone_filter = zone if zone in ("ALL", "INSIDE", "PERIMETER", "OUTSIDE") else "ALL"
        self._filter_dirty = True
        if HAS_PYQT6:
            self.update()

    def set_search_query(self, query: str):
        self.search_query = (query or "").strip().lower()
        self._filter_dirty = True
        if HAS_PYQT6:
            self.update()

    def set_hide_blocked_ips(self, hide: bool, emit_signal: bool = True):
        new_val = bool(hide)
        if self.hide_blocked_ips == new_val:
            return
        self.hide_blocked_ips = new_val
        self._filter_dirty = True
        self._ensure_filter_cache()
        self._sync_ip_visibility_ui()
        if emit_signal and self.ip_filter_changed:
            self.ip_filter_changed.emit(self.hide_blocked_ips, self.hide_ip_window)
        if HAS_PYQT6:
            self.update()

    def set_hide_telemetry_ips(self, hide: bool, emit_signal: bool = True):
        new_val = bool(hide)
        if self.hide_telemetry_ips == new_val:
            return
        self.hide_telemetry_ips = new_val
        self._filter_dirty = True
        self._ensure_filter_cache()
        self._sync_ip_visibility_ui()
        if emit_signal and self.telemetry_filter_changed:
            self.telemetry_filter_changed.emit(self.hide_telemetry_ips)
        if HAS_PYQT6:
            self.update()

    def set_hide_ip_window(self, window: str, emit_signal: bool = True):
        norm_win = str(window or "none").strip().lower()
        if norm_win not in IP_HIDE_WINDOW_SECONDS:
            norm_win = "none"
        if self.hide_ip_window == norm_win:
            return
        self.hide_ip_window = norm_win
        self._filter_dirty = True
        self._ensure_filter_cache()
        self._sync_ip_visibility_ui()
        if emit_signal and self.ip_filter_changed:
            self.ip_filter_changed.emit(self.hide_blocked_ips, self.hide_ip_window)
        if HAS_PYQT6:
            self.update()

    def set_ip_visibility_filters(
        self,
        hide_blocked: bool,
        window: str,
        emit_signal: bool = True,
        hide_telemetry: Optional[bool] = None,
    ):
        norm_win = str(window or "none").strip().lower()
        if norm_win not in IP_HIDE_WINDOW_SECONDS:
            norm_win = "none"
        new_blk = bool(hide_blocked)
        changed = (self.hide_blocked_ips != new_blk) or (self.hide_ip_window != norm_win)
        self.hide_blocked_ips = new_blk
        self.hide_ip_window = norm_win
        tel_changed = False
        if hide_telemetry is not None:
            new_tel = bool(hide_telemetry)
            tel_changed = (self.hide_telemetry_ips != new_tel)
            self.hide_telemetry_ips = new_tel
        self._filter_dirty = True
        self._ensure_filter_cache()
        self._sync_ip_visibility_ui()
        if changed and emit_signal and self.ip_filter_changed:
            self.ip_filter_changed.emit(self.hide_blocked_ips, self.hide_ip_window)
        if tel_changed and emit_signal and self.telemetry_filter_changed:
            self.telemetry_filter_changed.emit(self.hide_telemetry_ips)
        if HAS_PYQT6:
            self.update()

    def get_hidden_ip_count(self) -> int:
        self._ensure_filter_cache()
        return int(self._hidden_ip_count)

    def _is_node_telemetry_ip(self, node: CyberNode) -> bool:
        md = node.metadata or {}
        tel = md.get("telemetry")
        if isinstance(tel, dict) and tel.get("is_telemetry"):
            return True
        block_reason = str(md.get("block_reason") or "").lower()
        if "telemetry" in block_reason:
            return True
        rip = str(md.get("ip", "") or "").strip().strip("[]")
        if not rip:
            return False
        if rip in self._telemetry_ip_cache:
            return True
        if callable(self.telemetry_ip_checker):
            try:
                return bool(self.telemetry_ip_checker(rip))
            except Exception:
                pass
        return False

    def _is_node_hidden_by_ip_filter(self, node: CyberNode, ref_now: Optional[float] = None) -> bool:
        if node.kind == "quarantine_vault":
            return bool(self.hide_blocked_ips)
        if node.kind != "remote_host":
            return False
        md = node.metadata or {}
        if self.hide_blocked_ips:
            is_blk = bool(md.get("is_blocked") or md.get("fw_dropped_in") or node.color_role == "blocked")
            if not is_blk:
                rip = str(md.get("ip", "") or "")
                if rip and self.ip_block_checker is not None:
                    try:
                        is_blk = bool(self.ip_block_checker(rip))
                    except Exception:
                        pass
            if is_blk:
                return True
        if self.hide_telemetry_ips and self._is_node_telemetry_ip(node):
            return True

        win = self.hide_ip_window or "none"
        if win == "beginning":
            return True
        win_sec = IP_HIDE_WINDOW_SECONDS.get(win)
        if win_sec is not None and win_sec > 0.0:
            now_ts = float(ref_now if ref_now is not None else (getattr(self.snapshot, "timestamp", 0.0) or time.time()))
            last_seen = float(md.get("last_seen", 0.0) or 0.0)
            if last_seen <= 0.0:
                if int(md.get("hit_count", 0) or 0) > 0:
                    last_seen = now_ts
                elif float(md.get("blocked_at", 0.0) or 0.0) > 0.0:
                    last_seen = float(md.get("blocked_at", 0.0) or 0.0)
                else:
                    recs = md.get("connection_history") or []
                    if recs:
                        last_seen = max(
                            (float(r.get("last_seen") or 0.0) for r in recs if isinstance(r, dict)),
                            default=0.0,
                        )
            if last_seen > 0.0 and (now_ts - last_seen) <= win_sec:
                return True
        return False

    def set_blast_radius(self, enabled: bool):
        self.blast_radius_active = bool(enabled)
        self._recompute_blast()
        self._filter_dirty = True
        if HAS_PYQT6:
            self.update()

    def _recompute_blast(self):
        self._filter_dirty = True
        if not self.blast_radius_active or not self.snapshot:
            self.blast_nodes = set()
            self.blast_edges = set()
            return
        self.blast_nodes, self.blast_edges = CyberMapTelemetryEngine.compute_blast_radius(
            self.snapshot,
            root_node_id=self.selected_node_id,
            root_edge_id=self.selected_edge_id,
        )

    def focus_node(self, node_id: str, dive: bool = True):
        if not self.snapshot:
            return
        node = next((n for n in self.snapshot.nodes if n.node_id == node_id), None)
        if not node:
            return
        self.selected_node_id = node_id
        self.selected_edge_id = None
        self._has_user_selection = True
        if self.blast_radius_active:
            self._recompute_blast()
        if dive:
            self.camera.focus_point(node.x, node.height * 0.45 + node.y, node.z, dist=240.0)
            if self.camera_flyover_changed:
                self.camera_flyover_changed.emit(False)
        if HAS_PYQT6:
            self.update()

    def _on_anim_frame(self):
        if HAS_PYQT6:
            if not self.isVisible():
                return
            win = self.window()
            if win is not None and (win.isMinimized() or not win.isVisible()):
                return
            # Pause expensive 3D flyover redraws while window is behind other applications
            if win is not None and hasattr(win, "isActiveWindow") and not win.isActiveWindow() and not (self._dragging_orbit or self._dragging_pan):
                return
        now = time.time()
        dt = min(0.1, max(0.005, now - self._last_tick))
        self._last_tick = now
        self._anim_phase += dt
        self.camera.step(dt)
        if self.world_map_overlay is not None and self.show_world_map and self.world_map_overlay.isVisible():
            self.world_map_overlay.map_canvas.set_anim_phase(self._anim_phase)
        if HAS_PYQT6 and hasattr(self, "_anim_timer") and self._anim_timer.isActive():
            # Adaptive frame pacing keeps low-spec CPUs responsive instead of starving Qt input events
            desired_ms = 40 if self._last_paint_ms <= 16.0 else min(95, max(45, int(self._last_paint_ms * 2.2)))
            if abs(self._anim_timer.interval() - desired_ms) >= 8:
                self._anim_timer.setInterval(desired_ms)
        self.update()

    # ── Mouse, Radar Minimap, Keyboard & Context Controls ───────────────

    def _in_minimap_circle(self, pos: QPointF) -> bool:
        if not self._minimap_rect:
            return False
        cx = self._minimap_rect.center().x()
        cy = self._minimap_rect.center().y()
        rad = self._minimap_rect.width() * 0.5
        return rad > 1.0 and math.hypot(pos.x() - cx, pos.y() - cy) <= rad

    def _pan_from_minimap(self, pos: QPointF):
        if not self._in_minimap_circle(pos):
            return
        cx = self._minimap_rect.center().x()
        cy = self._minimap_rect.center().y()
        rad = self._minimap_rect.width() * 0.5
        if rad <= 1.0:
            return
        wx = ((pos.x() - cx) / rad) * 560.0
        wz = ((pos.y() - cy) / rad) * 560.0
        if self.camera.flyover_enabled:
            self.camera.flyover_enabled = False
            if self.camera_flyover_changed:
                self.camera_flyover_changed.emit(False)
        self.camera.goal_tx = wx
        self.camera.goal_tz = wz
        self.camera.clamp_targets()
        self.update()

    def mousePressEvent(self, event):
        if not HAS_PYQT6:
            return
        self.setFocus()
        self._press_pos = event.position()
        self._last_mouse_pos = event.position()
        self._mouse_pos = event.position()

        if (
            event.button() == Qt.MouseButton.LeftButton
            and self.show_minimap
            and self._in_minimap_circle(event.position())
        ):
            self._dragging_minimap = True
            self._pan_from_minimap(event.position())
            return

        if event.button() == Qt.MouseButton.LeftButton:
            if event.modifiers() & Qt.KeyboardModifier.ShiftModifier:
                self._dragging_pan = True
            else:
                self._dragging_orbit = True
        elif event.button() == Qt.MouseButton.MiddleButton:
            self._dragging_pan = True
        elif event.button() == Qt.MouseButton.RightButton:
            # Right-drag pans; quick right-click opens contextMenuEvent
            self._dragging_pan = True
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event):
        if not HAS_PYQT6:
            return
        pos = event.position()
        self._mouse_pos = pos

        if self._dragging_minimap:
            self._pan_from_minimap(pos)
            return

        if self._dragging_orbit and self._last_mouse_pos is not None:
            dx = pos.x() - self._last_mouse_pos.x()
            dy = pos.y() - self._last_mouse_pos.y()
            if abs(dx) > 1.0 or abs(dy) > 1.0:
                if self.camera.flyover_enabled:
                    self.camera.flyover_enabled = False
                    if self.camera_flyover_changed:
                        self.camera_flyover_changed.emit(False)
                self.camera.goal_yaw -= dx * 0.0065
                self.camera.goal_pitch = max(0.11, min(1.48, self.camera.goal_pitch + dy * 0.0065))
            self._last_mouse_pos = pos
            self.update()
            return

        if self._dragging_pan and self._last_mouse_pos is not None:
            dx = pos.x() - self._last_mouse_pos.x()
            dy = pos.y() - self._last_mouse_pos.y()
            if abs(dx) > 1.0 or abs(dy) > 1.0:
                if self.camera.flyover_enabled:
                    self.camera.flyover_enabled = False
                    if self.camera_flyover_changed:
                        self.camera_flyover_changed.emit(False)
                scale = self.camera.distance * 0.0014
                cy = math.cos(self.camera.yaw)
                sy = math.sin(self.camera.yaw)
                self.camera.goal_tx -= (dx * cy + dy * sy) * scale
                self.camera.goal_tz += (dx * sy - dy * cy) * scale
                self.camera.clamp_targets()
            self._last_mouse_pos = pos
            self.update()
            return

        # Hover hit-testing (nodes first, then conduits)
        if self.show_minimap and self._in_minimap_circle(pos):
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.hovered_node_id = None
            self.hovered_edge_id = None
            super().mouseMoveEvent(event)
            return

        hit_node = self._pick_node_at(pos.x(), pos.y())
        hit_edge = None if hit_node else self._pick_edge_at(pos.x(), pos.y())
        if hit_node != self.hovered_node_id or hit_edge != self.hovered_edge_id:
            self.hovered_node_id = hit_node
            self.hovered_edge_id = hit_edge
            self.setCursor(Qt.CursorShape.PointingHandCursor if (hit_node or hit_edge) else Qt.CursorShape.OpenHandCursor)
            self.update()
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event):
        if not HAS_PYQT6:
            return
        pos = event.position()
        moved = 0.0
        if self._press_pos is not None:
            moved = math.hypot(pos.x() - self._press_pos.x(), pos.y() - self._press_pos.y())
        was_minimap = self._dragging_minimap
        self._dragging_orbit = False
        self._dragging_pan = False
        self._dragging_minimap = False

        if not was_minimap and moved < 6.0 and event.button() == Qt.MouseButton.LeftButton:
            node_id = self._pick_node_at(pos.x(), pos.y())
            if node_id:
                self.selected_node_id = node_id
                self.selected_edge_id = None
                self._has_user_selection = True
                if self.blast_radius_active:
                    self._recompute_blast()
                if self.node_selected:
                    self.node_selected.emit(node_id)
                self.update()
            else:
                edge_id = self._pick_edge_at(pos.x(), pos.y())
                if edge_id:
                    self.selected_edge_id = edge_id
                    self.selected_node_id = None
                    self._has_user_selection = True
                    if self.blast_radius_active:
                        self._recompute_blast()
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
        self.camera.goal_dist = self.camera.goal_dist * factor
        self.camera.clamp_targets()
        self.update()

    def leaveEvent(self, event):
        if HAS_PYQT6:
            had_hover = (self.hovered_node_id is not None or self.hovered_edge_id is not None)
            self.hovered_node_id = None
            self.hovered_edge_id = None
            self._mouse_pos = None
            if had_hover:
                self.update()
            super().leaveEvent(event)

    def keyPressEvent(self, event):
        if not HAS_PYQT6:
            return
        key = event.key()
        mods = event.modifiers()
        if key in (Qt.Key.Key_R, Qt.Key.Key_Home):
            if self.context_action_requested:
                self.context_action_requested.emit("reset_map", {})
            return
        if key == Qt.Key.Key_Space:
            self.set_flyover_enabled(not self.camera.flyover_enabled)
            return
        if key == Qt.Key.Key_B:
            if self.context_action_requested:
                self.context_action_requested.emit("toggle_blast", {"enabled": not self.blast_radius_active})
            return
        if key == Qt.Key.Key_M:
            self.show_minimap = not self.show_minimap
            self._layout_world_map_overlay()
            self.update()
            return
        if key in (Qt.Key.Key_N, Qt.Key.Key_P):
            if self.context_action_requested:
                self.context_action_requested.emit("cycle_threat", {"dir": 1 if key == Qt.Key.Key_N else -1})
            return
        if key == Qt.Key.Key_G:
            new_vis = not self.show_world_map
            if self.context_action_requested:
                self.context_action_requested.emit("toggle_world_map", {"visible": new_vis})
            else:
                self.set_world_map_visible(new_vis)
            return
        if key == Qt.Key.Key_L:
            self.show_labels = not self.show_labels
            self.update()
            return
        if key == Qt.Key.Key_Escape:
            if self.blast_radius_active:
                if self.context_action_requested:
                    self.context_action_requested.emit("toggle_blast", {"enabled": False})
            elif self.search_query:
                if self.context_action_requested:
                    self.context_action_requested.emit("clear_search", {})
            else:
                self.selected_edge_id = None
                self.selected_node_id = "core:citadel"
                self._has_user_selection = False
                if self.node_selected:
                    self.node_selected.emit("core:citadel")
                self.update()
            return
        if key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
            self.camera.goal_dist *= 0.86
            self.camera.clamp_targets()
            self.update()
            return
        if key in (Qt.Key.Key_Minus, Qt.Key.Key_Underscore):
            self.camera.goal_dist *= 1.15
            self.camera.clamp_targets()
            self.update()
            return
        lens_keys = {
            Qt.Key.Key_1: "ALL",
            Qt.Key.Key_2: "OUTBOUND",
            Qt.Key.Key_3: "INBOUND",
            Qt.Key.Key_4: "INTERNAL",
            Qt.Key.Key_5: "THREATS",
            Qt.Key.Key_6: "C2_EXFIL",
            Qt.Key.Key_7: "CLEARTEXT",
            Qt.Key.Key_8: "EXPOSED",
        }
        if key in lens_keys and self.context_action_requested:
            self.context_action_requested.emit("set_lens", {"lens": lens_keys[key]})
            return

        # WASD / Arrow navigation: orbit by default, pan with Shift/Ctrl
        is_pan = bool(mods & (Qt.KeyboardModifier.ShiftModifier | Qt.KeyboardModifier.ControlModifier))
        step_angle = 0.11
        pan_step = max(18.0, self.camera.distance * 0.08)
        cy = math.cos(self.camera.yaw)
        sy = math.sin(self.camera.yaw)
        moved = False
        if key in (Qt.Key.Key_A, Qt.Key.Key_Left):
            if is_pan:
                self.camera.goal_tx -= cy * pan_step
                self.camera.goal_tz += sy * pan_step
            else:
                self.camera.goal_yaw -= step_angle
            moved = True
        elif key in (Qt.Key.Key_D, Qt.Key.Key_Right):
            if is_pan:
                self.camera.goal_tx += cy * pan_step
                self.camera.goal_tz -= sy * pan_step
            else:
                self.camera.goal_yaw += step_angle
            moved = True
        elif key in (Qt.Key.Key_W, Qt.Key.Key_Up):
            if is_pan:
                self.camera.goal_tx -= sy * pan_step
                self.camera.goal_tz -= cy * pan_step
            else:
                self.camera.goal_pitch += step_angle
            moved = True
        elif key in (Qt.Key.Key_S, Qt.Key.Key_Down):
            if is_pan:
                self.camera.goal_tx += sy * pan_step
                self.camera.goal_tz += cy * pan_step
            else:
                self.camera.goal_pitch -= step_angle
            moved = True

        if moved:
            if self.camera.flyover_enabled:
                self.set_flyover_enabled(False)
            self.camera.clamp_targets()
            self.update()
            return
        super().keyPressEvent(event)

    def contextMenuEvent(self, event):
        if not HAS_PYQT6:
            return
        # Always reset drag flags so popping a native QMenu never leaves camera stuck panning
        self._dragging_pan = False
        self._dragging_orbit = False
        # If user actually right-dragged to pan, suppress popup menu (allow keyboard-invoked menus)
        pos = event.pos()
        if event.reason() == event.Reason.Mouse and self._press_pos is not None:
            if math.hypot(pos.x() - self._press_pos.x(), pos.y() - self._press_pos.y()) >= 5.0:
                return

        menu = QMenu(self)
        node_id = self._pick_node_at(pos.x(), pos.y())
        edge_id = None if node_id else self._pick_edge_at(pos.x(), pos.y())

        def _emit(action_name: str, payload: Optional[Dict[str, Any]] = None):
            if self.context_action_requested:
                self.context_action_requested.emit(action_name, payload or {})

        def _is_ip_blocked(ip_str: str, fallback: bool = False) -> bool:
            if callable(getattr(self, "ip_block_checker", None)):
                try:
                    return bool(self.ip_block_checker(ip_str))
                except Exception:
                    pass
            if self.snapshot:
                ext_node = next((n for n in self.snapshot.nodes if n.node_id == f"ext:{ip_str}"), None)
                if ext_node is not None:
                    return bool(ext_node.metadata.get("is_blocked", False))
            return bool(fallback)

        if node_id and self.snapshot:
            node = next((n for n in self.snapshot.nodes if n.node_id == node_id), None)
            if node is not None:
                self.selected_node_id = node_id
                self.selected_edge_id = None
                self._has_user_selection = True
                if self.node_selected:
                    self.node_selected.emit(node_id)

                hdr = menu.addAction(f"📌 {node.label[:34]}")
                hdr.setEnabled(False)
                menu.addSeparator()

                menu.addAction("🎯 Dive Camera Here", lambda: self.focus_node(node.node_id, dive=True))
                menu.addAction(
                    "💥 Exit Blast Radius" if self.blast_radius_active else "💥 Trace Blast Radius",
                    lambda: _emit("toggle_blast", {"enabled": not self.blast_radius_active}),
                )

                md = node.metadata
                if node.kind == "remote_host":
                    ip = str(md.get("ip", "") or node.label)
                    menu.addSeparator()
                    menu.addAction(f"🔬 167 Forensics ({ip})", lambda _c=False, t=ip: _emit("analyze_packets", {"ip": t}))
                    menu.addAction(f"🌍 Check Origin in World Map ({ip})", lambda _c=False, t=ip: _emit("check_world_map", {"ip": t}))
                    menu.addAction(f"🎯 Scan Target IP ({ip})", lambda _c=False, t=ip: _emit("scan_ip", {"ip": t}))
                    menu.addAction(f"🔍 Manual WHOIS ({ip})", lambda _c=False, t=ip: _emit("whois_ip", {"ip": t}))
                    menu.addAction(f"🛰️ Manual 3D Traceroute ({ip})", lambda _c=False, t=ip: _emit("trace_ip", {"ip": t}))
                    blk = _is_ip_blocked(ip, fallback=bool(md.get("is_blocked", False)))
                    menu.addAction(
                        f"🟢 Unblock {ip}" if blk else f"🚫 Block {ip}",
                        lambda _c=False, t=ip, do_blk=(not blk): _emit("block_ip", {"ip": t, "block": do_blk}),
                    )
                    menu.addAction("🛡️ Open in Audit Enterprise", lambda _c=False, t=ip: _emit("audit_ip", {"ip": t}))
                    menu.addAction(f"📋 Copy IP ({ip})", lambda _c=False, t=ip: _emit("copy_text", {"text": t}))
                elif node.kind == "citadel":
                    ifaces = md.get("interfaces") or []
                    local_ip = next((str(i.get("ip", "") or "") for i in ifaces if i.get("is_up") and i.get("ip")), "")
                    if local_ip:
                        menu.addSeparator()
                        menu.addAction(f"📋 Copy Local IP ({local_ip})", lambda _c=False, t=local_ip: _emit("copy_text", {"text": t}))
                elif node.kind == "process":
                    pid = int(md.get("pid", 0) or 0)
                    prog = str(md.get("program", "") or node.label)
                    exe_path = str(md.get("exe_path", "") or "")
                    is_blk = bool(md.get("is_blocked", False))
                    menu.addSeparator()
                    if exe_path:
                        menu.addAction(
                            f"🔓 Allow {prog}" if is_blk else f"🧱 Block {prog}",
                            lambda: _emit("toggle_app", {"program": prog, "exe_path": exe_path, "allow": is_blk}),
                        )
                        menu.addAction("🔍 Tri-Engine AV Scan", lambda: _emit("av_scan", {"exe_path": exe_path}))
                    if pid > 4 and pid != os.getpid():
                        menu.addAction("⚡ GhostGate Stack Audit", lambda: _emit("ghostgate_pid", {"pid": pid, "program": prog}))
                        menu.addAction(f"💀 Kill PID {pid}", lambda: _emit("kill_pid", {"pid": pid}))
                    if self.snapshot:
                        conn_ips = []
                        for e in self.snapshot.edges:
                            if e.source_id == node.node_id or e.target_id == node.node_id:
                                rip_e = str(e.metadata.get("remote_ip", "") or "").strip()
                                if rip_e and classify_ip_scope(rip_e) != "LOOPBACK" and rip_e not in conn_ips:
                                    conn_ips.append(rip_e)
                        if len(conn_ips) == 1:
                            menu.addAction(f"📋 Copy Connected IP ({conn_ips[0]})", lambda _c=False, t=conn_ips[0]: _emit("copy_text", {"text": t}))
                        elif conn_ips:
                            cp_sub = menu.addMenu("📋 Copy Connected IP")
                            for cip in conn_ips[:10]:
                                cp_sub.addAction(cip, lambda _c=False, t=cip: _emit("copy_text", {"text": t}))
                    menu.addAction("📋 Copy Process Info", lambda: _emit("copy_text", {"text": f"{prog} (PID {pid}) {exe_path}".strip()}))
                elif node.kind == "decoy_tower":
                    port = int(md.get("port", 0) or 0)
                    lbl = str(md.get("label", "Decoy"))
                    is_act = bool(md.get("is_active", False))
                    menu.addSeparator()
                    menu.addAction(
                        f"⏹ Stop Decoy :{port}" if is_act else f"▶ Arm Decoy :{port}",
                        lambda: _emit("toggle_decoy", {"port": port, "label": lbl, "arm": not is_act}),
                    )
                elif node.kind == "port_gate" and md.get("is_lease"):
                    lid = str((md.get("lease") or {}).get("lease_id", "") or "")
                    if lid:
                        menu.addSeparator()
                        menu.addAction("🔒 Revoke Dev-Port Lease", lambda: _emit("revoke_lease", {"lease_id": lid}))

                menu.addSeparator()
        elif edge_id and self.snapshot:
            edge = next((e for e in self.snapshot.edges if e.edge_id == edge_id), None)
            if edge is not None:
                self.selected_edge_id = edge_id
                self.selected_node_id = None
                self._has_user_selection = True
                if self.edge_selected:
                    self.edge_selected.emit(edge_id)

                hdr = menu.addAction(f"🔗 {edge.direction} {edge.label[:28]}")
                hdr.setEnabled(False)
                menu.addSeparator()
                menu.addAction("🎯 Focus Source", lambda: self.focus_node(edge.source_id, dive=True))
                menu.addAction("🎯 Focus Target", lambda: self.focus_node(edge.target_id, dive=True))
                rip = str(edge.metadata.get("remote_ip", "") or "")
                if rip and classify_ip_scope(rip) != "LOOPBACK":
                    ip_blk = _is_ip_blocked(rip, fallback=False)
                    menu.addAction(f"🔬 167 Forensics ({rip})", lambda _c=False, t=rip: _emit("analyze_packets", {"ip": t}))
                    menu.addAction(f"🌍 Check Origin in World Map ({rip})", lambda _c=False, t=rip: _emit("check_world_map", {"ip": t}))
                    menu.addAction(f"🎯 Scan Target IP ({rip})", lambda _c=False, t=rip: _emit("scan_ip", {"ip": t}))
                    menu.addAction(f"🔍 Manual WHOIS {rip}", lambda _c=False, t=rip: _emit("whois_ip", {"ip": t}))
                    menu.addAction(f"🛰️ Manual Traceroute {rip}", lambda _c=False, t=rip: _emit("trace_ip", {"ip": t}))
                    menu.addAction(
                        f"🟢 Unblock {rip}" if ip_blk else f"🚫 Block {rip}",
                        lambda _c=False, t=rip, do_blk=(not ip_blk): _emit("block_ip", {"ip": t, "block": do_blk}),
                    )
                    menu.addAction(f"🛡️ Open in Audit Enterprise ({rip})", lambda _c=False, t=rip: _emit("audit_ip", {"ip": t}))
                    menu.addAction(f"📋 Copy IP ({rip})", lambda _c=False, t=rip: _emit("copy_text", {"text": t}))
                menu.addSeparator()

        # Global map / viewport controls
        menu.addAction("↺ Reset Map to Default View (R)", lambda: _emit("reset_map"))
        act_fly = menu.addAction("🎥 Flyover Autopilot (Space)")
        act_fly.setCheckable(True)
        act_fly.setChecked(self.camera.flyover_enabled)
        act_fly.triggered.connect(lambda checked: self.set_flyover_enabled(checked))

        cam_menu = menu.addMenu("📷 Camera Presets")
        for preset_id, lbl in (
            ("flyover", "🎥 Gibson Flyover (Default)"),
            ("orbital", "🛰️ Orbital 3D"),
            ("perimeter", "🧱 Perimeter Wall"),
            ("topdown", "📡 Top-Down Radar"),
            ("street", "🏙️ Street Skyline"),
        ):
            cam_menu.addAction(lbl, lambda _checked=False, p=preset_id: _emit("set_preset", {"preset": p}))

        view_menu = menu.addMenu("🗺️ Map Layers")
        a_world = view_menu.addAction("🌍 Origin World Map (G)")
        a_world.setCheckable(True)
        a_world.setChecked(self.show_world_map)
        a_world.triggered.connect(
            lambda c: self.context_action_requested.emit("toggle_world_map", {"visible": bool(c)})
            if self.context_action_requested else self.set_world_map_visible(c)
        )

        a_mini = view_menu.addAction("📡 Tactical Radar Minimap (M)")
        a_mini.setCheckable(True)
        a_mini.setChecked(self.show_minimap)
        a_mini.triggered.connect(lambda c: self._set_layer_flag("show_minimap", c))

        a_lbl = view_menu.addAction("🏷️ 3D Building Labels (L)")
        a_lbl.setCheckable(True)
        a_lbl.setChecked(self.show_labels)
        a_lbl.triggered.connect(lambda c: self._set_layer_flag("show_labels", c))

        a_grid = view_menu.addAction("🌐 Perspective Grid & Rings")
        a_grid.setCheckable(True)
        a_grid.setChecked(self.show_grid)
        a_grid.triggered.connect(lambda c: self._set_layer_flag("show_grid", c))

        exp_menu = menu.addMenu("📸 Export Snapshot")
        exp_menu.addAction("🖼️ Save 3D Viewport PNG...", lambda: _emit("export_png"))
        exp_menu.addAction("📄 Export Digital Twin JSON...", lambda: _emit("export_json"))

        menu.exec(event.globalPos())

    def _set_layer_flag(self, attr: str, enabled: bool):
        setattr(self, attr, bool(enabled))
        if attr == "show_minimap":
            self._layout_world_map_overlay()
        self.update()

    def _pick_node_at(self, sx: float, sy: float) -> Optional[str]:
        pt = QPointF(sx, sy)
        # 1. Check floating HUD label pills first (selected/focused/frontmost order)
        for lbl_rect, nid in self._label_hit_nodes:
            if lbl_rect.adjusted(-2.0, -2.0, 2.0, 2.0).contains(pt):
                return nid
        # 2. Check static buildings & dynamic orbitals sorted frontmost-to-farthest by z_cam
        combined = self._hit_nodes + self._dynamic_hit_nodes
        if not combined:
            return None
        candidates = sorted(combined, key=lambda item: item[0])
        for _, face_polys, bbox, nid in candidates:
            if not bbox.adjusted(-5.0, -5.0, 5.0, 5.0).contains(pt):
                continue
            if bbox.width() <= 14.0 or bbox.height() <= 14.0:
                return nid
            if any(poly.containsPoint(pt, Qt.FillRule.OddEvenFill) for poly in face_polys):
                return nid
        return None

    def _cached_color(self, r: int, g: int, b: int, a: int) -> QColor:
        a_c = 0 if a < 0 else (255 if a > 255 else a)
        key = (r, g, b, a_c)
        col = self._color_cache.get(key)
        if col is None:
            if len(self._color_cache) > 512:
                self._color_cache.clear()
            col = QColor(r, g, b, a_c)
            self._color_cache[key] = col
        return col

    def _cached_pen(self, r: int, g: int, b: int, a: int, width: float, dashed: bool = False) -> QPen:
        a_q = (0 if a < 0 else (255 if a > 255 else a)) & 0xFC
        w_q = max(1, int(round(width * 10.0)))
        d_i = 1 if dashed else 0
        key = (r, g, b, a_q, w_q, d_i)
        pen = self._pen_cache.get(key)
        if pen is None:
            if len(self._pen_cache) > 512:
                self._pen_cache.clear()
            pen = QPen(
                self._cached_color(r, g, b, a_q),
                w_q * 0.1,
                Qt.PenStyle.DashLine if d_i else Qt.PenStyle.SolidLine,
            )
            self._pen_cache[key] = pen
        return pen

    def _pick_edge_at(self, sx: float, sy: float) -> Optional[str]:
        best_id = None
        best_dist = 9.0
        pad = 9.0
        for item in self._hit_edges:
            if len(item) == 3:
                pts, eid, (min_x, min_y, max_x, max_y) = item
                if sx < min_x - pad or sx > max_x + pad or sy < min_y - pad or sy > max_y + pad:
                    continue
            else:
                pts, eid = item
            for i in range(len(pts) - 1):
                d = _point_to_segment_dist(sx, sy, pts[i][0], pts[i][1], pts[i + 1][0], pts[i + 1][1])
                if d < best_dist:
                    best_dist = d
                    best_id = eid
        return best_id

    # ── Filtering Helpers ───────────────────────────────────────────────

    def _edge_visible(self, edge: CyberEdge) -> bool:
        if edge.source_id in self._hidden_node_ids or edge.target_id in self._hidden_node_ids:
            return False
        if self.traffic_lens == "ALL":
            return True
        if self.traffic_lens == "OUTBOUND":
            return edge.direction == "OUTBOUND"
        if self.traffic_lens == "INBOUND":
            return edge.direction == "INBOUND"
        if self.traffic_lens == "INTERNAL":
            return edge.direction == "INTERNAL"
        if self.traffic_lens == "THREATS":
            return edge.is_blocked or edge.is_beacon or edge.severity in (
                "geo_attack", "infected", "critical", "warning", "blocked"
            )
        if self.traffic_lens == "C2_EXFIL":
            if edge.is_beacon or edge.category in ("c2_beacon", "exfil_combo", "aegismind_c2", "canary", "turing_shell"):
                return True
            sn = self._node_map.get(edge.source_id)
            dn = self._node_map.get(edge.target_id)
            return bool(
                (sn and (sn.metadata.get("dns_tunnel_suspect") or sn.metadata.get("exfil_combos") or sn.metadata.get("packet_anomalies")))
                or (dn and (dn.metadata.get("dns_tunnel_suspect") or dn.metadata.get("exfil_combos") or dn.metadata.get("packet_anomalies")))
            )
        if self.traffic_lens == "CLEARTEXT":
            sn = self._node_map.get(edge.source_id)
            dn = self._node_map.get(edge.target_id)
            if edge.remote_port in (21, 23, 110, 143, 389, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 27017):
                return True
            if edge.local_port in (21, 23, 110, 143, 389, 445, 1433, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 27017):
                return True
            return bool(
                (sn and (sn.metadata.get("port_scan_suspect") or "LATERAL MOVE" in (sn.status_flags or ())))
                or (dn and (dn.metadata.get("port_scan_suspect") or "LATERAL MOVE" in (dn.status_flags or ())))
            )
        if self.traffic_lens == "EXPOSED":
            sn = self._node_map.get(edge.source_id)
            dn = self._node_map.get(edge.target_id)
            return bool(
                (sn and sn.metadata.get("exposed_ports"))
                or (dn and dn.metadata.get("exposed_ports"))
                or edge.direction == "INBOUND"
            )
        return True

    def _active_selected_node_id(self) -> Optional[str]:
        """Returns the actively pressed/selected node ID (excluding unclicked default Citadel)."""
        nid = self.selected_node_id
        if not nid:
            return None
        if self._has_user_selection or nid != "core:citadel":
            return nid
        return None

    def _edge_is_selected_highlight(self, edge: CyberEdge) -> bool:
        if edge.edge_id == self.selected_edge_id:
            return True
        sel_nid = self._active_selected_node_id()
        return sel_nid is not None and (edge.source_id == sel_nid or edge.target_id == sel_nid)

    def _resolve_edge_color(
        self,
        edge: CyberEdge,
        src: Optional[CyberNode],
        dst: Optional[CyberNode],
    ) -> Tuple[Any, str]:
        """
        Determines edge display color and state tag with strict threat/selection priority:
          1. geo_attack     -> Darker Red (#991b1b)
          2. infected       -> Red (#ff3b3b)
          3. selected_green -> Green (#22c55e) when connected to pressed IP/service or selected edge
          4. blocked        -> Standard Blocked Red (#ef4444)
          5. warning        -> Amber (#fbbf24)
          6. normal         -> Direction color (OUTBOUND/INBOUND/INTERNAL/INTEL)
        """
        is_geo_atk = bool(
            edge.severity == "geo_attack"
            or (edge.metadata or {}).get("is_geo_attacker")
            or (src is not None and (src.color_role == "geo_attack" or (src.metadata or {}).get("is_geo_attacker")))
            or (dst is not None and (dst.color_role == "geo_attack" or (dst.metadata or {}).get("is_geo_attacker")))
        )
        if is_geo_atk:
            col = _GEO_ATTACK_EDGE_QCOLOR if (HAS_PYQT6 and _GEO_ATTACK_EDGE_QCOLOR is not None) else "#991b1b"
            return col, "geo_attack"

        is_infected = bool(
            edge.severity == "infected"
            or (edge.metadata or {}).get("is_infected")
            or (src is not None and (src.color_role == "infected" or (src.metadata or {}).get("is_infected")))
            or (dst is not None and (dst.color_role == "infected" or (dst.metadata or {}).get("is_infected")))
        )
        if is_infected:
            col = _INFECTED_EDGE_QCOLOR if (HAS_PYQT6 and _INFECTED_EDGE_QCOLOR is not None) else "#ff3b3b"
            return col, "infected"

        if self._edge_is_selected_highlight(edge):
            col = _SELECTED_EDGE_QCOLOR if (HAS_PYQT6 and _SELECTED_EDGE_QCOLOR is not None) else "#22c55e"
            return col, "selected_green"

        if edge.is_blocked or edge.severity in ("critical", "blocked"):
            col = _ROLE_QCOLORS["blocked"][0] if HAS_PYQT6 else "#ef4444"
            return col, "blocked"
        if edge.severity == "warning":
            col = _ROLE_QCOLORS["warning"][0] if HAS_PYQT6 else "#fbbf24"
            return col, "warning"
        col = (
            _EDGE_QCOLORS.get(edge.direction, _EDGE_QCOLORS.get("OUTBOUND"))
            if HAS_PYQT6
            else EDGE_COLORS.get(edge.direction, "#38bdf8")
        )
        return col, "normal"

    def _node_in_zone_filter(self, node: CyberNode) -> bool:
        if self.zone_filter == "ALL" or node.kind == "citadel":
            return True
        if self.zone_filter == "INSIDE":
            return node.zone in ("CORE", "INSIDE", "ORBIT")
        if self.zone_filter == "PERIMETER":
            return node.zone == "PERIMETER"
        if self.zone_filter == "OUTSIDE":
            return node.zone in ("LAN", "OUTSIDE")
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
        for field_k in ("pid", "ip", "exe_path", "ptr_hostname", "org_name", "asn", "country"):
            if q in str(md.get(field_k, "") or "").lower():
                return True
        return False

    def _node_opacity(self, node: CyberNode, connected_in_lens: Set[str]) -> float:
        if not self._node_in_zone_filter(node):
            return 0.14
        if self.blast_radius_active and (self.blast_nodes or self.blast_edges):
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

    def _draw_clipped_world_polyline(
        self,
        painter: QPainter,
        pts_3d: List[Tuple[float, float, float]],
        w: float,
        h: float,
    ):
        poly, _ = self._project_polyline_cached(tuple(pts_3d), w, h)
        if poly is not None:
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPolyline(poly)

    def _ensure_backdrop_pixmap(self, w: float, h: float, panic: bool, high_eapm: bool) -> QPixmap:
        iw = max(1, int(w))
        ih = max(1, int(h))
        sig = (iw, ih, panic, high_eapm)
        if self._bg_pixmap is not None and self._bg_sig == sig:
            return self._bg_pixmap
        self._bg_sig = sig
        pix = QPixmap(iw, ih)
        bp = QPainter(pix)
        bg = QLinearGradient(0, 0, 0, h)
        if panic:
            bg.setColorAt(0.0, QColor("#120206"))
            bg.setColorAt(0.42, QColor("#200611"))
            bg.setColorAt(0.68, QColor("#110409"))
            bg.setColorAt(1.0, QColor("#060104"))
        elif high_eapm:
            bg.setColorAt(0.0, QColor("#090512"))
            bg.setColorAt(0.44, QColor("#1c0d22"))
            bg.setColorAt(0.70, QColor("#0d0816"))
            bg.setColorAt(1.0, QColor("#04030a"))
        else:
            bg.setColorAt(0.0, QColor("#02040a"))
            bg.setColorAt(0.40, QColor("#061327"))
            bg.setColorAt(0.64, QColor("#071832"))
            bg.setColorAt(1.0, QColor("#02060e"))
        bp.fillRect(0, 0, iw, ih, bg)

        # Atmospheric horizon aura band behind the 3D skyline
        horiz = QLinearGradient(0, h * 0.16, 0, h * 0.62)
        h_rgb = (239, 68, 68) if panic else ((245, 158, 11) if high_eapm else (14, 165, 233))
        horiz.setColorAt(0.0, QColor(h_rgb[0], h_rgb[1], h_rgb[2], 0))
        horiz.setColorAt(0.50, QColor(h_rgb[0], h_rgb[1], h_rgb[2], 32))
        horiz.setColorAt(1.0, QColor(h_rgb[0], h_rgb[1], h_rgb[2], 0))
        bp.fillRect(0, int(h * 0.16), iw, int(h * 0.46), horiz)

        # Central city zenith glow
        glow = QRadialGradient(w * 0.5, h * 0.44, max(w, h) * 0.52)
        glow_col = QColor(239, 68, 68, 52) if panic else ((QColor(245, 158, 11, 38) if high_eapm else QColor(34, 211, 238, 42)))
        glow.setColorAt(0.0, glow_col)
        glow.setColorAt(0.55, QColor(h_rgb[0], h_rgb[1], h_rgb[2], 14))
        glow.setColorAt(1.0, QColor(0, 0, 0, 0))
        bp.fillRect(0, 0, iw, ih, glow)

        # Cached deterministic cyber-void starfield / upper-atmosphere data dust (0 ms per frame)
        bp.setPen(Qt.PenStyle.NoPen)
        for idx_s in range(72):
            sx = _stable_unit_hash(f"star:x:{idx_s}") * w
            sy = (_stable_unit_hash(f"star:y:{idx_s}") ** 1.35) * h * 0.58
            sr = 0.7 + _stable_unit_hash(f"star:r:{idx_s}") * 1.15
            sa = 42 + int(_stable_unit_hash(f"star:a:{idx_s}") * 85)
            tint = (255, 175, 185) if panic else ((253, 224, 150) if high_eapm else (165, 228, 255))
            bp.setBrush(QColor(tint[0], tint[1], tint[2], sa))
            bp.drawEllipse(QPointF(sx, sy), sr, sr)

        # Subtle edge vignette for depth
        vig = QRadialGradient(w * 0.5, h * 0.5, max(w, h) * 0.68)
        vig.setColorAt(0.0, QColor(0, 0, 0, 0))
        vig.setColorAt(0.75, QColor(0, 0, 0, 0))
        vig.setColorAt(1.0, QColor(1, 3, 8, 125))
        bp.fillRect(0, 0, iw, ih, vig)
        bp.end()
        self._bg_pixmap = pix
        return pix

    def _compute_static_scene_sig(self, w: float, h: float, snap: CyberCitySnapshot, panic: bool, eapm: float) -> Tuple[Any, ...]:
        cam = self.camera
        return (
            int(w),
            int(h),
            id(snap),
            round(float(snap.timestamp), 4),
            bool(panic),
            int(round(eapm * 100.0)),
            round(cam.cam_x, 3),
            round(cam.cam_y, 3),
            round(cam.cam_z, 3),
            round(cam._fx, 5),
            round(cam._fy, 5),
            round(cam._fz, 5),
            cam.fov_factor,
            self.traffic_lens,
            self.zone_filter,
            self.search_query,
            bool(self.hide_blocked_ips),
            bool(self.hide_telemetry_ips),
            self.hide_ip_window,
            bool(self.blast_radius_active),
            len(self.blast_nodes),
            len(self.blast_edges),
            bool(self.show_grid),
            bool(self.show_labels),
            bool(self.show_minimap),
            self.selected_node_id,
            self.selected_edge_id,
            bool(self._has_user_selection),
            int(self._metadata_rev),
            self.hovered_node_id,
            self.hovered_edge_id,
            self.active_capture_ip,
            bool(self._dragging_orbit or self._dragging_pan),
        )

    def _draw_dynamic_node_effects(self, painter: QPainter, w: float, h: float):
        """Renders time-varying node halos, beacon pulses, target reticles, and bobbing orbitals."""
        for eff in self._dynamic_effects:
            kind = eff[0]
            if kind == "citadel_halo":
                _, nx, y1, nz, eapm_val, pri_r, pri_g, pri_b = eff
                rot = self._anim_phase * (1.2 + eapm_val * 3.0)
                halo_r = 25.0 + 4.0 * math.sin(rot * 1.5)
                halo_pts = [
                    (nx + halo_r * math.cos(a), y1 + 14.0 + 4.0 * math.sin(a * 2.0 + rot), nz + halo_r * math.sin(a))
                    for a in (i * (2.0 * math.pi / 24.0) for i in range(25))
                ]
                painter.setPen(self._cached_pen(pri_r, pri_g, pri_b, int(145 + 70 * eapm_val), 1.3))
                self._draw_clipped_world_polyline(painter, halo_pts, w, h)
            elif kind == "beacon":
                _, tx, ty = eff
                pulse = (self._anim_phase * 1.4) % 1.0
                ring_r = 6.0 + pulse * 16.0
                painter.setPen(self._cached_pen(251, 113, 133, int(220 * (1.0 - pulse)), 1.6))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(tx, ty), ring_r, ring_r * 0.55)
            elif kind == "threat_ring":
                _, role, rx, ry, opacity = eff
                atk_pulse = (self._anim_phase * (2.1 if role == "geo_attack" else 1.5)) % 1.0
                atk_r = 9.0 + atk_pulse * (20.0 if role == "geo_attack" else 15.0)
                atk_rgb = (153, 27, 27) if role == "geo_attack" else (255, 59, 59)
                painter.setPen(self._cached_pen(atk_rgb[0], atk_rgb[1], atk_rgb[2], int(235 * (1.0 - atk_pulse) * opacity), 2.2 if role == "geo_attack" else 1.8))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(rx, ry), atk_r, atk_r * 0.55)
            elif kind == "capture_tap":
                _, cx, cy = eff
                tap_pulse = (self._anim_phase * 1.6) % 1.0
                tap_r = 8.0 + tap_pulse * 18.0
                painter.setPen(self._cached_pen(52, 211, 153, int(235 * (1.0 - tap_pulse)), 2.0))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(cx, cy), tap_r, tap_r * 0.55)
            elif kind == "decoy_spin":
                _, ax, ay, opacity = eff
                spin = self._anim_phase * 2.4
                rx = 11.0 + 2.5 * math.sin(spin)
                painter.setPen(self._cached_pen(251, 191, 36, int(190 * opacity), 1.4))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(ax, ay), rx, rx * 0.55)
            elif kind == "selected_ring":
                _, nx, ny, nz, base_rad, r_c, g_c, b_c = eff
                pulse = (self._anim_phase * 1.15) % 1.0
                wave_r = base_rad + pulse * 24.0
                wave_a = int(235 * (1.0 - pulse))
                # Steady inner selection ring
                inner_pts = [
                    (nx + (base_rad * 1.08) * cos_a, ny + 1.2, nz + (base_rad * 1.08) * sin_a)
                    for cos_a, sin_a in _UNIT_CIRCLE_24
                ]
                painter.setPen(self._cached_pen(r_c, g_c, b_c, 225, 2.2))
                self._draw_clipped_world_polyline(painter, inner_pts, w, h)
                # Expanding pulse wave
                wave_pts = [
                    (nx + wave_r * cos_a, ny + 1.4, nz + wave_r * sin_a)
                    for cos_a, sin_a in _UNIT_CIRCLE_24
                ]
                painter.setPen(self._cached_pen(r_c, g_c, b_c, wave_a, 1.8))
                self._draw_clipped_world_polyline(painter, wave_pts, w, h)
            elif kind == "peer_ring":
                _, nx, ny, nz, base_rad, r_c, g_c, b_c = eff
                peer_pts = [
                    (nx + base_rad * cos_a, ny + 1.0, nz + base_rad * sin_a)
                    for cos_a, sin_a in _UNIT_CIRCLE_24
                ]
                painter.setPen(self._cached_pen(r_c, g_c, b_c, 155, 1.4, dashed=True))
                self._draw_clipped_world_polyline(painter, peer_pts, w, h)

        for z_cam, orb_node, opacity, is_sel, is_hov in self._dynamic_orbitals:
            self._draw_orbital_node(painter, w, h, orb_node, opacity, is_sel, is_hov, z_cam)

    def paintEvent(self, event):
        if not HAS_PYQT6:
            return
        t_paint0 = time.perf_counter()
        painter = QPainter(self)
        w = float(self.width())
        h = float(self.height())
        self._hit_nodes = []
        self._hit_edges = []
        self._label_hit_nodes = []
        self._minimap_rect = None

        snap = self.snapshot
        panic = snap.panic_mode if snap else False
        eapm = float(snap.eapm.get("eapm_score", 0.05)) if snap else 0.05

        if not snap:
            bg_pix = self._ensure_backdrop_pixmap(w, h, bool(panic), eapm >= 0.60)
            painter.drawPixmap(0, 0, bg_pix)
            if self.show_grid:
                self._draw_cyber_grid(painter, w, h, panic, eapm)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            painter.setPen(QColor("#38bdf8"))
            painter.setFont(self._font_init)
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "INITIALIZING GIBSON TELEMETRY MATRIX...")
            painter.end()
            self._last_paint_ms = (time.perf_counter() - t_paint0) * 1000.0
            return

        self._ensure_filter_cache()
        node_map = self._node_map
        visible_edges = self._visible_edges
        connected_ids = self._connected_ids

        iw, ih = max(1, int(w)), max(1, int(h))
        scene_sig = self._compute_static_scene_sig(w, h, snap, bool(panic), eapm)
        is_interactive_drag = bool(self._dragging_orbit or self._dragging_pan)

        if (
            self._scene_pixmap is not None
            and self._scene_sig == scene_sig
            and self._scene_pixmap.width() == iw
            and self._scene_pixmap.height() == ih
        ):
            painter.drawPixmap(0, 0, self._scene_pixmap)
            self._hit_nodes = list(self._cached_hit_nodes)
            self._hit_edges = self._cached_hit_edges
            self._label_hit_nodes = list(self._cached_label_hit_nodes)
            self._minimap_rect = self._cached_minimap_rect
            self._dense_scene = self._cached_dense_scene
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        else:
            # Reuse persistent QPixmap buffer in place to avoid 85-200 MB/s allocations during flyover
            if (
                self._scene_pixmap is None
                or self._scene_pixmap.width() != iw
                or self._scene_pixmap.height() != ih
            ):
                self._scene_pixmap = QPixmap(iw, ih)
            scene_pix = self._scene_pixmap
            sp = QPainter(scene_pix)
            bg_pix = self._ensure_backdrop_pixmap(w, h, bool(panic), eapm >= 0.60)
            sp.drawPixmap(0, 0, bg_pix)

            if self.show_grid:
                self._draw_cyber_grid(sp, w, h, panic, eapm)

            if is_interactive_drag:
                sp.setRenderHint(QPainter.RenderHint.Antialiasing, False)
            else:
                sp.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            self._draw_perimeter_ring(sp, w, h, snap)

            self._dynamic_effects = []
            self._dynamic_orbitals = []
            active_sel = self._active_selected_node_id()
            peer_ids: Set[str] = set()
            if active_sel:
                for ve in visible_edges:
                    if ve.source_id == active_sel and ve.target_id != active_sel:
                        peer_ids.add(ve.target_id)
                    elif ve.target_id == active_sel and ve.source_id != active_sel:
                        peer_ids.add(ve.source_id)
            self._selected_peer_ids = peer_ids

            sorted_nodes: List[Tuple[float, CyberNode]] = []
            hidden_ids = self._hidden_node_ids
            world_to_cam = self.camera.world_to_cam
            for n in snap.nodes:
                if n.node_id in hidden_ids:
                    continue
                _, _, zc = world_to_cam(n.x, n.y + n.height * 0.5, n.z)
                if zc > -max(n.width, n.depth, n.height):
                    sorted_nodes.append((zc, n))
            sorted_nodes.sort(key=lambda item: -item[0])
            dense_scene = len(sorted_nodes) > 70 or len(visible_edges) > 95
            self._dense_scene = dense_scene

            self._draw_edges(sp, w, h, visible_edges, node_map, snap.panic_mode, draw_curves=True, draw_packets=False, fast_drag=is_interactive_drag)

            label_candidates: List[Tuple[float, float, float, CyberNode, float]] = []
            for z_cam, node in sorted_nodes:
                opacity = self._node_opacity(node, connected_ids)
                is_sel = (node.node_id == self.selected_node_id)
                is_hov = (node.node_id == self.hovered_node_id)
                if node.kind == "decoy_tower":
                    top_pt = self._draw_pyramid_tower(sp, w, h, node, opacity, is_sel, is_hov, z_cam, defer_anim=True)
                elif node.kind == "orbital_intel":
                    self._dynamic_orbitals.append((z_cam, node, opacity, is_sel, is_hov))
                    orb_p = self.camera.project(node.x, node.y + 14.0, node.z, w, h)
                    top_pt = (orb_p[0], orb_p[1]) if orb_p is not None else None
                elif node.kind == "port_gate":
                    top_pt = self._draw_skyscraper(sp, w, h, node, opacity, is_sel, is_hov, z_cam, is_gate=True, defer_anim=True, skip_floors=is_interactive_drag, dense_mode=dense_scene)
                else:
                    skip_fl = is_interactive_drag or (dense_scene and z_cam > 500.0 and not is_sel and not is_hov)
                    top_pt = self._draw_skyscraper(sp, w, h, node, opacity, is_sel, is_hov, z_cam, is_gate=False, defer_anim=True, skip_floors=skip_fl, dense_mode=dense_scene)

                if top_pt is not None and opacity >= 0.45:
                    label_candidates.append((z_cam, top_pt[0], top_pt[1], node, opacity))

            if snap.panic_mode:
                self._draw_panic_dome(sp, w, h)

            if is_interactive_drag:
                sp.setRenderHint(QPainter.RenderHint.Antialiasing, True)

            if self.show_labels:
                self._draw_labels(sp, w, h, label_candidates)

            self._draw_hud_corners(sp, w, h, snap)
            if self.show_minimap and w >= 520.0 and h >= 380.0:
                self._draw_minimap(sp, w, h, snap)
            sp.end()

            self._scene_pixmap = scene_pix
            self._scene_sig = scene_sig
            self._cached_hit_nodes = list(self._hit_nodes)
            self._cached_hit_edges = self._hit_edges
            self._cached_label_hit_nodes = list(self._label_hit_nodes)
            self._cached_minimap_rect = self._minimap_rect
            self._cached_dense_scene = dense_scene

            painter.drawPixmap(0, 0, scene_pix)
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        # Dynamic animation overlay pass (ground radar sweep, floor pulses, comet packets, halos, orbitals, minimap sweep, HUD)
        self._dynamic_hit_nodes = []
        if not is_interactive_drag:
            self._draw_dynamic_radar_sweep(painter, w, h, bool(panic))
            self._draw_pulses(painter, w, h, snap, node_map)
        self._draw_edges(painter, w, h, visible_edges, node_map, snap.panic_mode, draw_curves=False, draw_packets=(not is_interactive_drag))
        self._draw_dynamic_node_effects(painter, w, h)
        if self.show_minimap and self._minimap_rect is not None:
            self._draw_minimap_sweep(painter, self._minimap_rect, bool(panic))

        if self._traceroute_overlay:
            self._draw_traceroute_overlay(painter, w, h, node_map)

        # Optional AlchemyMesh™ Fleet Constellation overlay (zero overhead in Standalone mode)
        self._draw_fleet_constellation_overlay(painter, w, h)

        self._draw_telemetry_hud(painter, w, h, snap)
        if (self.hovered_node_id or self.hovered_edge_id) and not (self._dragging_orbit or self._dragging_pan or self._dragging_minimap):
            self._draw_hover_card(painter, w, h, node_map, visible_edges)
        painter.end()
        self._last_paint_ms = (time.perf_counter() - t_paint0) * 1000.0

    def _draw_fleet_constellation_overlay(self, painter: QPainter, w: float, h: float):
        """Draws a subtle orbiting AlchemyMesh™ Fleet Constellation strip from cached snapshot nodes (zero SQLite in paintEvent)."""
        try:
            snap = self.snapshot
            if snap is None or not snap.nodes:
                return
            nodes = [
                (n.metadata or {}).get("fleet") or {"status": "online" if n.color_role == "lan" else "offline"}
                for n in snap.nodes
                if n.kind == "fleet_node"
            ]
            if not nodes:
                return
            cx = w - 135.0
            cy = 112.0
            ov = getattr(self, "world_map_overlay", None)
            if self.show_world_map and ov is not None and ov.isVisible():
                ov_bot = ov.y() + ov.height()
                if ov_bot + 174.0 < h - 180.0:
                    cy = ov_bot + 88.0
                else:
                    cx = max(96.0, ov.x() - 98.0)
                    cy = max(126.0, ov.y() + 80.0)
            r_outer = 54.0
            painter.save()
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            painter.setFont(self._font_hud_bold)
            painter.setPen(self._cached_pen(56, 189, 248, 90, 1.0, dashed=True))
            painter.setBrush(self._cached_color(15, 23, 42, 175))
            painter.drawRoundedRect(int(cx - 88), int(cy - 76), 176, 158, 10, 10)
            painter.setPen(self._cached_color(125, 211, 252, 255))
            painter.drawText(int(cx - 76), int(cy - 58), f"ALCHEMYMESH ({len(nodes)})")
            # Server hub node at center
            painter.setBrush(self._cached_color(14, 165, 233, 255))
            painter.setPen(self._cached_pen(224, 242, 254, 255, 1.2))
            painter.drawEllipse(int(cx - 7), int(cy - 7), 14, 14)
            # Orbiting enrolled clients
            cnt = min(len(nodes), 16)
            for i in range(cnt):
                nd = nodes[i]
                ang = (2.0 * math.pi * i) / max(1, cnt) - math.pi / 2.0
                nx = cx + math.cos(ang) * r_outer
                ny = cy + math.sin(ang) * r_outer
                st = str(nd.get("status") or "offline")
                if nd.get("tamper") or nd.get("panic"):
                    rgb = (244, 63, 94)
                elif st == "drifted":
                    rgb = (245, 158, 11)
                elif st == "online":
                    rgb = (34, 197, 94)
                else:
                    rgb = (100, 116, 139)
                painter.setPen(self._cached_pen(rgb[0], rgb[1], rgb[2], 130, 1.1))
                painter.drawLine(int(cx), int(cy), int(nx), int(ny))
                painter.setBrush(self._cached_color(rgb[0], rgb[1], rgb[2], 255))
                painter.setPen(Qt.PenStyle.NoPen)
                painter.drawEllipse(int(nx - 4), int(ny - 4), 8, 8)
            painter.restore()
        except Exception:
            pass

    def _draw_cyber_grid(self, painter: QPainter, w: float, h: float, panic: bool, eapm: float):
        extent = 630.0
        step = 45.0
        base_rgb = (244, 63, 94) if panic else ((245, 158, 11) if eapm >= 0.6 else (14, 165, 233))

        minor_lines: List[QLineF] = []
        major_lines: List[QLineF] = []
        project_seg = self.camera.project_clipped_segment
        v = -extent
        idx = 0
        while v <= extent + 1e-4:
            is_major = (idx % 3 == 0)
            target_list = major_lines if is_major else minor_lines

            seg_z = project_seg((v, 0.0, -extent), (v, 0.0, extent), w, h)
            if seg_z:
                target_list.append(QLineF(seg_z[0][0], seg_z[0][1], seg_z[1][0], seg_z[1][1]))

            seg_x = project_seg((-extent, 0.0, v), (extent, 0.0, v), w, h)
            if seg_x:
                target_list.append(QLineF(seg_x[0][0], seg_x[0][1], seg_x[1][0], seg_x[1][1]))

            v += step
            idx += 1

        if minor_lines:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, False)
            painter.setPen(QPen(QColor(base_rgb[0], base_rgb[1], base_rgb[2], 18), 1.0))
            painter.drawLines(minor_lines)
        if major_lines:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, False)
            painter.setPen(QPen(QColor(base_rgb[0], base_rgb[1], base_rgb[2], 46), 1.0))
            painter.drawLines(major_lines)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

        # Subtle radial tactical sector spokes (perimeter -> WAN horizon)
        spoke_lines: List[QLineF] = []
        for s_i in range(8):
            ang = (math.pi * 0.25) * s_i
            ca, sa = math.cos(ang), math.sin(ang)
            seg = project_seg((254.0 * ca, 0.0, 254.0 * sa), (555.0 * ca, 0.0, 555.0 * sa), w, h)
            if seg:
                spoke_lines.append(QLineF(seg[0][0], seg[0][1], seg[1][0], seg[1][1]))
        if spoke_lines:
            painter.setPen(self._cached_pen(base_rgb[0], base_rgb[1], base_rgb[2], 32, 0.9))
            painter.drawLines(spoke_lines)

        # Outer compass degree ticks every 10° along the WAN horizon ring
        tick_lines: List[QLineF] = []
        for t_i in range(36):
            ang = (2.0 * math.pi * t_i) / 36.0
            ca, sa = math.cos(ang), math.sin(ang)
            r_in = 532.0 if (t_i % 3 == 0) else 540.0
            seg = project_seg((r_in * ca, 0.0, r_in * sa), (554.0 * ca, 0.0, 554.0 * sa), w, h)
            if seg:
                tick_lines.append(QLineF(seg[0][0], seg[0][1], seg[1][0], seg[1][1]))
        if tick_lines:
            painter.setPen(self._cached_pen(129, 140, 248, 72, 1.0))
            painter.drawLines(tick_lines)

        # Concentric Cyber-Zone Rings (Core, Inner City, Perimeter Wall, LAN, Outer WAN)
        ring_specs = (
            (66.0, (52, 211, 153), 92, 1.2, False),
            (196.0, (56, 189, 248), 76, 1.1, False),
            (254.0, (244, 63, 94) if panic else (251, 191, 36), 120 if panic else 104, 1.7, True),
            (366.0, (45, 212, 191), 62, 1.0, False),
            (545.0, (129, 140, 248), 54, 1.1, False),
        )
        for rad, rgb, alpha_r, width, halo in ring_specs:
            pts_3d = [(rad * cos_a, 0.0, rad * sin_a) for cos_a, sin_a in _UNIT_CIRCLE_36]
            poly, _ = self._project_polyline_cached(tuple(pts_3d), w, h)
            if poly is None:
                continue
            painter.setBrush(Qt.BrushStyle.NoBrush)
            if halo:
                painter.setPen(self._cached_pen(rgb[0], rgb[1], rgb[2], 38, 4.4))
                painter.drawPolyline(poly)
            painter.setPen(self._cached_pen(rgb[0], rgb[1], rgb[2], alpha_r, width))
            painter.drawPolyline(poly)

        # Subtle ground-plane zone markers & cardinal compass bearings
        painter.setFont(self._font_hud)
        for z_rad, z_ang, z_lbl, z_col in (
            (132.0, -1.57, "INSIDE ZONE", self._cached_color(56, 189, 248, 108)),
            (254.0, 0.0, "FW PERIMETER", self._cached_color(251, 191, 36, 120)),
            (330.0, 1.57, "LAN RING", self._cached_color(45, 212, 191, 98)),
            (465.0, 3.14, "WAN HORIZON", self._cached_color(129, 140, 248, 98)),
            (572.0, -1.5708, "N 000°", self._cached_color(148, 163, 184, 110)),
            (572.0, 0.0, "E 090°", self._cached_color(148, 163, 184, 110)),
            (572.0, 1.5708, "S 180°", self._cached_color(148, 163, 184, 110)),
            (572.0, 3.1416, "W 270°", self._cached_color(148, 163, 184, 110)),
        ):
            zp = self.camera.project(z_rad * math.cos(z_ang), 1.5, z_rad * math.sin(z_ang), w, h)
            if zp is not None and 20.0 < zp[0] < w - 20.0 and 20.0 < zp[1] < h - 20.0:
                painter.setPen(z_col)
                painter.drawText(QPointF(zp[0] - 24.0, zp[1]), z_lbl)

    def _draw_dynamic_radar_sweep(self, painter: QPainter, w: float, h: float, panic: bool):
        """Draws a lightweight translucent sweeping scanner arc along the ground plane."""
        if not self.show_grid:
            return
        ang0 = (self._anim_phase * (0.95 if panic else 0.42)) % (2.0 * math.pi)
        span = 0.34
        rad = 250.0
        pts_3d = [(0.0, 0.8, 0.0)]
        for i in range(6):
            a = ang0 - span * (1.0 - i / 5.0)
            pts_3d.append((rad * math.cos(a), 0.8, rad * math.sin(a)))
        clipped = self.camera.project_clipped_polygon(pts_3d, w, h)
        if not clipped or len(clipped) < 3:
            return
        rgb = (244, 63, 94) if panic else (34, 211, 238)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._cached_color(rgb[0], rgb[1], rgb[2], 18))
        painter.drawPolygon(QPolygonF([QPointF(px, py) for px, py in clipped]))
        lead = self.camera.project_clipped_segment((0.0, 0.9, 0.0), (rad * math.cos(ang0), 0.9, rad * math.sin(ang0)), w, h)
        if lead is not None:
            painter.setPen(self._cached_pen(rgb[0], rgb[1], rgb[2], 88, 1.2))
            painter.drawLine(QPointF(lead[0][0], lead[0][1]), QPointF(lead[1][0], lead[1][1]))

    def _draw_perimeter_ring(self, painter: QPainter, w: float, h: float, snap: CyberCitySnapshot):
        """Draws the 3D octagonal Firewall Perimeter Shield Wall & Financial Bastion Halo."""
        rad = 250.0
        wall_h = 26.0 if not snap.panic_mode else 44.0
        segs = 16
        base_col = QColor(239, 68, 68) if snap.panic_mode else (QColor(56, 189, 248) if snap.icmp_blocked else QColor(34, 211, 238))
        fill_col = QColor(base_col.red(), base_col.green(), base_col.blue(), 26 if not snap.panic_mode else 52)
        edge_pen = QPen(QColor(base_col.red(), base_col.green(), base_col.blue(), 135), 1.3)

        for i in range(segs):
            a0 = (2.0 * math.pi * i) / segs
            a1 = (2.0 * math.pi * (i + 1)) / segs
            world_face = [
                (rad * math.cos(a0), 0.0, rad * math.sin(a0)),
                (rad * math.cos(a1), 0.0, rad * math.sin(a1)),
                (rad * math.cos(a1), wall_h, rad * math.sin(a1)),
                (rad * math.cos(a0), wall_h, rad * math.sin(a0)),
            ]
            clipped = self.camera.project_clipped_polygon(world_face, w, h)
            if clipped:
                poly = QPolygonF([QPointF(px, py) for px, py in clipped])
                painter.setPen(edge_pen)
                painter.setBrush(fill_col)
                painter.drawPolygon(poly)

        # Financial Bastion Containment Shield Halo around Inner City
        if snap.eapm.get("financial_bastion_active"):
            pulse = 0.55 + 0.45 * math.sin(self._anim_phase * 2.8)
            painter.setPen(QPen(QColor(52, 211, 153, int(115 + 75 * pulse)), 1.7))
            ring_y = 6.0 + 3.0 * pulse
            pts_3d = [(194.0 * cos_a, ring_y, 194.0 * sin_a) for cos_a, sin_a in _UNIT_CIRCLE_56]
            self._draw_clipped_world_polyline(painter, pts_3d, w, h)

    def _draw_panic_dome(self, painter: QPainter, w: float, h: float):
        """Draws the glowing crimson geodesic containment dome when Panic Lockdown is active."""
        rad = 250.0
        pulse = 0.55 + 0.45 * math.sin(self._anim_phase * 4.0)
        painter.setPen(QPen(QColor(248, 113, 113, int(90 + 70 * pulse)), 1.3))
        for lat_deg in (20, 42, 65):
            lat = math.radians(lat_deg)
            ry = rad * math.sin(lat) * 0.72
            rr = rad * math.cos(lat)
            pts_3d = [(rr * cos_a, ry, rr * sin_a) for cos_a, sin_a in _UNIT_CIRCLE_36]
            self._draw_clipped_world_polyline(painter, pts_3d, w, h)
        for cos_lon, sin_lon in _DOME_LAT_6:
            pts_3d = [(rad * cos_a * cos_lon, rad * sin_a * 0.72, rad * cos_a * sin_lon) for cos_a, sin_a in _UNIT_HALF_18]
            self._draw_clipped_world_polyline(painter, pts_3d, w, h)

    def _draw_pulses(self, painter: QPainter, w: float, h: float, snap: CyberCitySnapshot, node_map: Dict[str, CyberNode]):
        if not snap.pulses:
            return
        fallback_col = _ROLE_QCOLORS["alert"][0]
        # Prioritize geo_attack/infected/selected pulses and cap at 12 concurrent ground waves to keep FPS silky
        max_pulses = 12 if self._dense_scene else 18
        shown = 0
        painter.setBrush(Qt.BrushStyle.NoBrush)
        anim_p = self._anim_phase
        hidden_ids = self._hidden_node_ids
        ordered_pulses = sorted(
            snap.pulses,
            key=lambda p: (
                0 if p.node_id == self.selected_node_id else 1,
                0 if p.color_role == "geo_attack" else (1 if p.color_role == "infected" else 2),
            ),
        )
        for p in ordered_pulses:
            if shown >= max_pulses:
                break
            if p.node_id in hidden_ids:
                continue
            node = node_map.get(p.node_id)
            if not node:
                continue
            shown += 1
            offset = _stable_unit_hash(p.node_id)
            phase = (anim_p * 0.9 + offset) % 1.0
            rad = 18.0 + phase * 62.0
            alpha = int(185 * (1.0 - phase))
            base_col = _ROLE_QCOLORS.get(p.color_role, (fallback_col, None))[0]
            painter.setPen(self._cached_pen(base_col.red(), base_col.green(), base_col.blue(), alpha, 1.9))
            pts_3d = [(node.x + rad * cos_a, 1.0, node.z + rad * sin_a) for cos_a, sin_a in _UNIT_CIRCLE_24]
            self._draw_clipped_world_polyline(painter, pts_3d, w, h)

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
        defer_anim: bool = False,
        skip_floors: bool = False,
        dense_mode: bool = False,
    ) -> Optional[Tuple[float, float]]:
        """Renders a 3D Gibson glass skyscraper with vertical gradient facades, depth fog, and roof bevels."""
        hw = node.width * 0.5
        hd = node.depth * 0.5
        y0 = node.y
        y1 = node.y + node.height

        primary, glow_c = _ROLE_QCOLORS.get(node.color_role, _ROLE_QCOLORS["trusted"])
        cam = self.camera
        world_to_cam = cam.world_to_cam
        near = cam.NEAR_PLANE

        # Corner vertices: bottom 0..3, top 4..7
        world_corners = (
            (node.x - hw, y0, node.z - hd),  # 0: -x, -z
            (node.x + hw, y0, node.z - hd),  # 1: +x, -z
            (node.x + hw, y0, node.z + hd),  # 2: +x, +z
            (node.x - hw, y0, node.z + hd),  # 3: -x, +z
            (node.x - hw, y1, node.z - hd),  # 4
            (node.x + hw, y1, node.z - hd),  # 5
            (node.x + hw, y1, node.z + hd),  # 6
            (node.x - hw, y1, node.z + hd),  # 7
        )
        cam_corners = [world_to_cam(cx, cy, cz) for cx, cy, cz in world_corners]
        min_zc = min(c[2] for c in cam_corners)
        max_zc = max(c[2] for c in cam_corners)
        if max_zc <= near:
            return None

        # Backface visibility relative to camera
        vx = cam.cam_x - node.x
        vy = cam.cam_y - (y0 + node.height * 0.5)
        vz = cam.cam_z - node.z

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

        if not faces:
            return None

        faces.sort(key=lambda f: -(cam_corners[f[0][0]][2] + cam_corners[f[0][1]][2] + cam_corners[f[0][2]][2] + cam_corners[f[0][3]][2]))

        face_polys: List[QPolygonF] = []
        full_xs: List[float] = []
        full_ys: List[float] = []

        # Atmospheric depth fog blends far monoliths smoothly toward the cyber-void so foreground pops
        fog = 0.0
        if not (is_selected or is_hovered) and z_cam > 500.0:
            fog = min(0.46, (z_cam - 500.0) / 1450.0)
        fog_keep = 1.0 - fog
        edge_alpha = int((232 * opacity) * (1.0 - fog * 0.42)) if not (is_selected or is_hovered) else 255
        if node.color_role == "geo_attack":
            fill_alpha = int((175 if is_selected else 120) * opacity)
        elif node.color_role == "infected":
            fill_alpha = int((158 if is_selected else 96) * opacity)
        elif node.kind == "quarantine_vault":
            fill_alpha = int((152 if is_selected else 108) * opacity)
        elif is_selected and self._active_selected_node_id() == node.node_id:
            fill_alpha = int(156 * opacity)
        else:
            fill_alpha = int((104 if is_selected else 70) * opacity * (1.0 - fog * 0.25))
        seed_bits = self._node_seeds.get(node.node_id, 0)
        is_active_sel = bool(is_selected and self._active_selected_node_id() == node.node_id)
        # Blend base & glow colors with void fog tint (5, 14, 30)
        p_r = int(primary.red() * fog_keep + 5 * fog)
        p_g = int(primary.green() * fog_keep + 14 * fog)
        p_b = int(primary.blue() * fog_keep + 30 * fog)
        g_r = int(glow_c.red() * fog_keep + 4 * fog)
        g_g = int(glow_c.green() * fog_keep + 11 * fog)
        g_b = int(glow_c.blue() * fog_keep + 24 * fog)
        if is_active_sel and node.color_role not in ("geo_attack", "infected"):
            # Bright emerald/cyan highlight rim on actively clicked building/service
            p_r, p_g, p_b = 52, 211, 153
            g_r, g_g, g_b = 16, 185, 129
        border_w = 2.8 if is_active_sel else (2.4 if node.color_role == "geo_attack" else (2.2 if (is_selected or is_hovered or node.color_role == "infected") else (1.7 if node.kind in ("citadel", "quarantine_vault") else 1.1)))
        border_pen = self._cached_pen(p_r, p_g, p_b, edge_alpha, border_w)
        phase_tick = 0 if defer_anim else int(self._anim_phase * 2.0)

        half_w = w * 0.5
        half_h = h * 0.5
        focal = min(w, h) * cam.fov_factor
        all_in_front = (min_zc >= near)
        approx_h = 40.0

        if all_in_front:
            scr_xy = [
                (half_w + (xc / zc) * focal, half_h - (yc / zc) * focal)
                for xc, yc, zc in cam_corners
            ]
            min_sx = min(p[0] for p in scr_xy)
            max_sx = max(p[0] for p in scr_xy)
            min_sy = min(p[1] for p in scr_xy)
            max_sy = max(p[1] for p in scr_xy)
            if max_sx < -40.0 or min_sx > w + 40.0 or max_sy < -40.0 or min_sy > h + 40.0:
                return None
            scr_pts = [QPointF(px, py) for px, py in scr_xy]
            approx_h = max_sy - min_sy
            draw_floors = (not skip_floors) and (node.height >= 34.0 and opacity >= 0.45 and approx_h >= 24.0 and z_cam <= 680.0)
        else:
            scr_xy = []
            scr_pts = []
            draw_floors = (not skip_floors) and (node.height >= 34.0 and opacity >= 0.45)

        # Ground contact glow pad for focal/hero/threat/citadel/vault towers
        if (not skip_floors) and opacity >= 0.45 and (
            is_selected
            or is_hovered
            or node.kind in ("citadel", "quarantine_vault")
            or node.color_role in ("geo_attack", "infected")
        ):
            pad_scale = 1.48 if node.kind == "citadel" else 1.38
            px_r, pz_r = hw * pad_scale, hd * pad_scale
            pad_w = [
                (node.x - px_r, 0.3, node.z - pz_r),
                (node.x + px_r, 0.3, node.z - pz_r),
                (node.x + px_r, 0.3, node.z + pz_r),
                (node.x - px_r, 0.3, node.z + pz_r),
            ]
            pad_clip = cam.project_clipped_polygon(pad_w, w, h)
            if pad_clip:
                painter.setPen(self._cached_pen(p_r, p_g, p_b, int(92 * opacity), 1.0))
                painter.setBrush(self._cached_color(p_r, p_g, p_b, int(36 * opacity)))
                painter.drawPolygon(QPolygonF([QPointF(px, py) for px, py in pad_clip]))

        use_wall_grad = (not skip_floors) and all_in_front and approx_h >= 26.0 and opacity >= 0.38
        use_window_accents = draw_floors and all_in_front and approx_h >= 40.0 and z_cam <= 560.0 and (not dense_mode or is_selected or is_hovered or node.kind == "citadel" or node.color_role in ("geo_attack", "infected"))
        roof_poly: Optional[QPolygonF] = None

        for (i0, i1, i2, i3), shade, is_roof in faces:
            if all_in_front:
                q_pts = [scr_pts[i0], scr_pts[i1], scr_pts[i2], scr_pts[i3]]
                poly = QPolygonF(q_pts)
                full_xs.extend((scr_xy[i0][0], scr_xy[i1][0], scr_xy[i2][0], scr_xy[i3][0]))
                full_ys.extend((scr_xy[i0][1], scr_xy[i1][1], scr_xy[i2][1], scr_xy[i3][1]))
            else:
                clipped = cam.project_clipped_polygon(
                    [world_corners[i0], world_corners[i1], world_corners[i2], world_corners[i3]], w, h
                )
                if not clipped:
                    continue
                q_pts = [QPointF(px, py) for px, py in clipped]
                poly = QPolygonF(q_pts)
                full_xs.extend(px for px, _ in clipped)
                full_ys.extend(py for _, py in clipped)

            face_polys.append(poly)
            base_r = int(g_r * 0.52 + p_r * 0.48 * shade)
            base_g = int(g_g * 0.52 + p_g * 0.48 * shade)
            base_b = int(g_b * 0.52 + p_b * 0.48 * shade)
            painter.setPen(border_pen)
            if is_roof:
                roof_poly = poly
                roof_a = min(255, int(fill_alpha * 1.42))
                painter.setBrush(self._cached_color(min(255, base_r + 18), min(255, base_g + 18), min(255, base_b + 18), roof_a))
            elif use_wall_grad:
                # Vertical glass facade sheen: luminous upper skyline fading to deep shadowed base
                top_mid_y = (scr_xy[i2][1] + scr_xy[i3][1]) * 0.5
                bot_mid_y = (scr_xy[i0][1] + scr_xy[i1][1]) * 0.5
                fg = QLinearGradient(0.0, top_mid_y, 0.0, bot_mid_y)
                fg.setColorAt(0.0, self._cached_color(min(255, int(base_r * 1.24 + 14)), min(255, int(base_g * 1.24 + 14)), min(255, int(base_b * 1.24 + 14)), min(255, int(fill_alpha * 1.28))))
                fg.setColorAt(0.55, self._cached_color(base_r, base_g, base_b, fill_alpha))
                fg.setColorAt(1.0, self._cached_color(int(base_r * 0.42), int(base_g * 0.42), int(base_b * 0.42), min(255, int(fill_alpha * 0.88))))
                painter.setBrush(fg)
            else:
                painter.setBrush(self._cached_color(base_r, base_g, base_b, fill_alpha))
            painter.drawPolygon(poly)

            # Subtle neon roof rim inset bevel for razor-sharp 3D silhouette
            if is_roof and all_in_front and approx_h >= 20.0 and opacity >= 0.45:
                cx_r = (scr_xy[i0][0] + scr_xy[i1][0] + scr_xy[i2][0] + scr_xy[i3][0]) * 0.25
                cy_r = (scr_xy[i0][1] + scr_xy[i1][1] + scr_xy[i2][1] + scr_xy[i3][1]) * 0.25
                inner_pts = [QPointF(cx_r + (scr_xy[k][0] - cx_r) * 0.72, cy_r + (scr_xy[k][1] - cy_r) * 0.72) for k in (i0, i1, i2, i3)]
                painter.setPen(self._cached_pen(min(255, p_r + 65), min(255, p_g + 65), min(255, p_b + 65), int(165 * opacity), 0.9))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawPolygon(QPolygonF(inner_pts))

            # Gibson glowing floor-slice lines & lit micro-windows on vertical walls
            if not is_roof and draw_floors:
                floors = min(7, max(3, int(node.height / 16.0)))
                if all_in_front:
                    c0x, c0y, c0z = cam_corners[i0]
                    c1x, c1y, c1z = cam_corners[i1]
                    c2x, c2y, c2z = cam_corners[i2]
                    c3x, c3y, c3z = cam_corners[i3]
                    dlx, dly, dlz = c3x - c0x, c3y - c0y, c3z - c0z
                    drx, dry, drz = c2x - c1x, c2y - c1y, c2z - c1z
                    dim_lines: List[QLineF] = []
                    bright_lines: List[QLineF] = []
                    inv_fl = 1.0 / float(floors)
                    for fl in range(1, floors):
                        t = fl * inv_fl
                        zl = c0z + dlz * t
                        zr = c1z + drz * t
                        lx_s = half_w + ((c0x + dlx * t) / zl) * focal
                        ly_s = half_h - ((c0y + dly * t) / zl) * focal
                        rx_s = half_w + ((c1x + drx * t) / zr) * focal
                        ry_s = half_h - ((c1y + dry * t) / zr) * focal
                        if ((seed_bits + fl + phase_tick) % 5) == 0:
                            bright_lines.append(QLineF(lx_s, ly_s, rx_s, ry_s))
                        else:
                            dim_lines.append(QLineF(lx_s, ly_s, rx_s, ry_s))
                        if use_window_accents:
                            for col_i in range(3):
                                if ((seed_bits + fl * 7 + col_i * 3) % 4) == 0:
                                    u0 = 0.14 + col_i * 0.27
                                    u1 = u0 + 0.17
                                    wy_off = -2.2
                                    bright_lines.append(QLineF(
                                        lx_s + (rx_s - lx_s) * u0, ly_s + (ry_s - ly_s) * u0 + wy_off,
                                        lx_s + (rx_s - lx_s) * u1, ly_s + (ry_s - ly_s) * u1 + wy_off,
                                    ))
                    if dim_lines:
                        painter.setPen(self._cached_pen(p_r, p_g, p_b, int(52 * opacity), 0.9))
                        painter.drawLines(dim_lines)
                    if bright_lines:
                        painter.setPen(self._cached_pen(min(255, p_r + 35), min(255, p_g + 35), min(255, p_b + 35), int(145 * opacity), 1.0))
                        painter.drawLines(bright_lines)
                else:
                    c0, c1, c2, c3 = world_corners[i0], world_corners[i1], world_corners[i2], world_corners[i3]
                    for fl in range(1, floors):
                        t = fl / float(floors)
                        w_l = (c0[0] + (c3[0] - c0[0]) * t, c0[1] + (c3[1] - c0[1]) * t, c0[2] + (c3[2] - c0[2]) * t)
                        w_r = (c1[0] + (c2[0] - c1[0]) * t, c1[1] + (c2[1] - c1[1]) * t, c1[2] + (c2[2] - c1[2]) * t)
                        seg = cam.project_clipped_segment(w_l, w_r, w, h)
                        if seg is not None:
                            flicker = ((seed_bits + fl + phase_tick) % 5) == 0
                            slice_alpha = int((135 if flicker else 55) * opacity)
                            painter.setPen(self._cached_pen(p_r, p_g, p_b, slice_alpha, 0.9))
                            painter.drawLine(QPointF(seg[0][0], seg[0][1]), QPointF(seg[1][0], seg[1][1]))

            # Blocked X-cage containment overlay (use fast crisp solid bars in dense/drag scenes; dashed when focused)
            if node.color_role == "blocked" and opacity >= 0.4 and not is_roof:
                use_cage_dash = (is_selected or is_hovered) or (not dense_mode and not skip_floors and z_cam < 580.0)
                cage_a = int((185 if (is_selected or is_hovered or node.kind == "quarantine_vault") else (105 if dense_mode else 155)) * opacity)
                painter.setPen(self._cached_pen(248, 113, 113, cage_a, 1.35 if (is_selected or is_hovered) else 1.0, dashed=use_cage_dash))
                if all_in_front:
                    painter.drawLine(scr_pts[i0], scr_pts[i2])
                    painter.drawLine(scr_pts[i1], scr_pts[i3])
                else:
                    s_a = cam.project_clipped_segment(world_corners[i0], world_corners[i2], w, h)
                    s_b = cam.project_clipped_segment(world_corners[i1], world_corners[i3], w, h)
                    if s_a:
                        painter.drawLine(QPointF(s_a[0][0], s_a[0][1]), QPointF(s_a[1][0], s_a[1][1]))
                    if s_b:
                        painter.drawLine(QPointF(s_b[0][0], s_b[0][1]), QPointF(s_b[1][0], s_b[1][1]))

        if roof_poly is not None and not skip_floors and opacity >= 0.55 and (is_selected or is_hovered or node.kind == "citadel"):
            painter.setPen(self._cached_pen(255, 255, 255, int(115 * opacity), 1.0))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawPolygon(roof_poly)

        # Citadel / Listening Tower / Dev Lease rooftop beacon spires
        roof_center = self.camera.project(node.x, y1, node.z, w, h)
        has_spire = (
            node.kind == "citadel"
            or bool(node.metadata.get("listen_ports"))
            or bool(node.metadata.get("is_lease"))
            or bool(node.metadata.get("beacon"))
        )
        if has_spire:
            spire_h = 34.0 if node.kind == "citadel" else (22.0 if node.metadata.get("beacon") else 15.0)
            spire_seg = self.camera.project_clipped_segment((node.x, y1, node.z), (node.x, y1 + spire_h, node.z), w, h)
            if spire_seg is not None:
                painter.setPen(QPen(QColor(primary.red(), primary.green(), primary.blue(), int(220 * opacity)), 1.6))
                painter.drawLine(QPointF(spire_seg[0][0], spire_seg[0][1]), QPointF(spire_seg[1][0], spire_seg[1][1]))
                tip = self.camera.project(node.x, y1 + spire_h, node.z, w, h)
                if tip is not None:
                    r_dot = 4.2 if node.kind == "citadel" else 2.8
                    painter.setBrush(QColor(255, 255, 255, int(220 * opacity)))
                    painter.drawEllipse(QPointF(tip[0], tip[1]), r_dot, r_dot)

                    # Citadel rotating EAPM reactor halo
                    if node.kind == "citadel":
                        eapm_val = float(node.risk_score or 0.05)
                        if defer_anim:
                            self._dynamic_effects.append(("citadel_halo", node.x, y1, node.z, eapm_val, primary.red(), primary.green(), primary.blue()))
                        else:
                            rot = self._anim_phase * (1.2 + eapm_val * 3.0)
                            halo_r = 25.0 + 4.0 * math.sin(rot * 1.5)
                            halo_pts = [
                                (node.x + halo_r * math.cos(a), y1 + 14.0 + 4.0 * math.sin(a * 2.0 + rot), node.z + halo_r * math.sin(a))
                                for a in (i * (2.0 * math.pi / 24.0) for i in range(25))
                            ]
                            painter.setPen(QPen(QColor(primary.red(), primary.green(), primary.blue(), int(145 + 70 * eapm_val)), 1.3))
                            self._draw_clipped_world_polyline(painter, halo_pts, w, h)

                    # Rotating BeaconEntropyShaper C2 ring on rooftop!
                    if node.metadata.get("beacon"):
                        if defer_anim:
                            self._dynamic_effects.append(("beacon", tip[0], tip[1]))
                        else:
                            pulse = (self._anim_phase * 1.4) % 1.0
                            ring_r = 6.0 + pulse * 16.0
                            painter.setPen(QPen(QColor(251, 113, 133, int(220 * (1.0 - pulse))), 1.6))
                            painter.setBrush(Qt.BrushStyle.NoBrush)
                            painter.drawEllipse(QPointF(tip[0], tip[1]), ring_r, ring_r * 0.55)

        if full_xs:
            bbox = QRectF(
                min(full_xs),
                min(full_ys),
                max(1.0, max(full_xs) - min(full_xs)),
                max(1.0, max(full_ys) - min(full_ys)),
            )
            hit_entry = (z_cam, face_polys, bbox, node.node_id)
            if defer_anim:
                self._hit_nodes.append(hit_entry)
            else:
                self._dynamic_hit_nodes.append(hit_entry)

            if is_selected or is_hovered:
                if node.color_role == "geo_attack":
                    ret_col = QColor("#dc2626")
                elif node.color_role == "infected":
                    ret_col = QColor("#ff3b3b")
                elif self._active_selected_node_id() == node.node_id and is_selected:
                    ret_col = QColor("#22c55e")
                else:
                    ret_col = primary
                self._draw_target_reticle(painter, bbox.left() - 6, bbox.top() - 6, bbox.right() + 6, bbox.bottom() + 6, ret_col, is_selected)
                if is_selected and self._active_selected_node_id() == node.node_id and defer_anim:
                    ring_r = max(hw, hd) * 1.45 + 6.0
                    self._dynamic_effects.append(("selected_ring", node.x, node.y, node.z, ring_r, ret_col.red(), ret_col.green(), ret_col.blue()))
            elif node.node_id in self._selected_peer_ids and defer_anim:
                ring_r = max(hw, hd) * 1.38 + 4.0
                self._dynamic_effects.append(("peer_ring", node.x, node.y, node.z, ring_r, 34, 197, 94))
            if node.color_role in ("geo_attack", "infected") and roof_center is not None and opacity >= 0.4:
                if defer_anim:
                    self._dynamic_effects.append(("threat_ring", node.color_role, roof_center[0], roof_center[1], opacity))
                else:
                    atk_pulse = (self._anim_phase * (2.1 if node.color_role == "geo_attack" else 1.5)) % 1.0
                    atk_r = 9.0 + atk_pulse * (20.0 if node.color_role == "geo_attack" else 15.0)
                    atk_rgb = (153, 27, 27) if node.color_role == "geo_attack" else (255, 59, 59)
                    painter.setPen(QPen(QColor(*atk_rgb, int(235 * (1.0 - atk_pulse) * opacity)), 2.2 if node.color_role == "geo_attack" else 1.8))
                    painter.setBrush(Qt.BrushStyle.NoBrush)
                    painter.drawEllipse(QPointF(roof_center[0], roof_center[1]), atk_r, atk_r * 0.55)
            if node.kind == "remote_host" and self.active_capture_ip and node.metadata.get("ip") == self.active_capture_ip and roof_center is not None:
                if defer_anim:
                    self._dynamic_effects.append(("capture_tap", roof_center[0], roof_center[1]))
                else:
                    tap_pulse = (self._anim_phase * 1.6) % 1.0
                    tap_r = 8.0 + tap_pulse * 18.0
                    painter.setPen(QPen(QColor(52, 211, 153, int(235 * (1.0 - tap_pulse))), 2.0))
                    painter.setBrush(Qt.BrushStyle.NoBrush)
                    painter.drawEllipse(QPointF(roof_center[0], roof_center[1]), tap_r, tap_r * 0.55)
            if roof_center is None:
                return (bbox.center().x(), bbox.top())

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
        defer_anim: bool = False,
    ) -> Optional[Tuple[float, float]]:
        """Renders TrapNet™ / MirageNet™ active deception honey-pyramids."""
        hw = node.width * 0.55
        hd = node.depth * 0.55
        base_w = [
            (node.x - hw, node.y, node.z - hd),
            (node.x + hw, node.y, node.z - hd),
            (node.x + hw, node.y, node.z + hd),
            (node.x - hw, node.y, node.z + hd),
        ]
        apex_w = (node.x, node.y + node.height, node.z)

        col = _ROLE_QCOLORS.get(node.color_role, _ROLE_QCOLORS["decoy"])[0]
        painter.setPen(QPen(QColor(col.red(), col.green(), col.blue(), int(240 * opacity)), 1.6))
        painter.setBrush(QColor(col.red(), col.green(), col.blue(), int(78 * opacity)))

        face_polys: List[QPolygonF] = []
        all_pts: List[QPointF] = []
        for i in range(4):
            j = (i + 1) % 4
            clipped = self.camera.project_clipped_polygon([base_w[i], base_w[j], apex_w], w, h)
            if clipped:
                q_pts = [QPointF(px, py) for px, py in clipped]
                tri = QPolygonF(q_pts)
                painter.drawPolygon(tri)
                face_polys.append(tri)
                all_pts.extend(q_pts)

        if not all_pts:
            return None

        apex = self.camera.project(*apex_w, w, h)
        if node.metadata.get("is_active") and apex is not None:
            if defer_anim:
                self._dynamic_effects.append(("decoy_spin", apex[0], apex[1], opacity))
            else:
                spin = self._anim_phase * 2.4
                rx = 11.0 + 2.5 * math.sin(spin)
                painter.setPen(QPen(QColor(251, 191, 36, int(190 * opacity)), 1.4))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(apex[0], apex[1]), rx, rx * 0.55)

        xs = [p.x() for p in all_pts]
        ys = [p.y() for p in all_pts]
        bbox = QRectF(min(xs), min(ys), max(1.0, max(xs) - min(xs)), max(1.0, max(ys) - min(ys)))
        hit_entry = (z_cam, face_polys, bbox, node.node_id)
        if defer_anim:
            self._hit_nodes.append(hit_entry)
        else:
            self._dynamic_hit_nodes.append(hit_entry)
        if is_selected or is_hovered:
            ret_c = (
                QColor("#ff3b3b") if node.color_role == "infected"
                else (QColor("#22c55e") if (self._active_selected_node_id() == node.node_id and is_selected) else col)
            )
            self._draw_target_reticle(painter, bbox.left() - 6, bbox.top() - 6, bbox.right() + 6, bbox.bottom() + 6, ret_c, is_selected)
            if is_selected and self._active_selected_node_id() == node.node_id:
                orb_pulse = (self._anim_phase * 1.35) % 1.0
                orb_r = 16.0 + orb_pulse * 18.0
                painter.setPen(self._cached_pen(ret_c.red(), ret_c.green(), ret_c.blue(), int(220 * (1.0 - orb_pulse)), 1.9))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(bbox.center().x(), bbox.center().y()), orb_r, orb_r)
            if is_selected and self._active_selected_node_id() == node.node_id and defer_anim:
                ring_r = max(hw, hd) * 1.45 + 6.0
                self._dynamic_effects.append(("selected_ring", node.x, node.y, node.z, ring_r, ret_c.red(), ret_c.green(), ret_c.blue()))
        elif node.node_id in self._selected_peer_ids and defer_anim:
            ring_r = max(hw, hd) * 1.38 + 4.0
            self._dynamic_effects.append(("peer_ring", node.x, node.y, node.z, ring_r, 34, 197, 94))
        return (apex[0], apex[1]) if apex is not None else (bbox.center().x(), bbox.top())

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
        top_v = (node.x, cy + r, node.z)
        bot_v = (node.x, cy - r, node.z)
        ring_v = [
            (node.x + r, cy, node.z),
            (node.x, cy, node.z + r),
            (node.x - r, cy, node.z),
            (node.x, cy, node.z - r),
        ]

        c_hex, _ = ROLE_COLORS.get(node.color_role, ROLE_COLORS["intel"])
        col = QColor(c_hex)
        painter.setPen(QPen(QColor(col.red(), col.green(), col.blue(), int(235 * opacity)), 1.5))
        painter.setBrush(QColor(col.red(), col.green(), col.blue(), int(72 * opacity)))

        face_polys: List[QPolygonF] = []
        all_pts: List[QPointF] = []
        for apex_v in (top_v, bot_v):
            for k in range(4):
                clipped = self.camera.project_clipped_polygon([apex_v, ring_v[k], ring_v[(k + 1) % 4]], w, h)
                if clipped:
                    q_pts = [QPointF(px, py) for px, py in clipped]
                    tri = QPolygonF(q_pts)
                    painter.drawPolygon(tri)
                    face_polys.append(tri)
                    all_pts.extend(q_pts)

        if not all_pts:
            return None

        xs = [p.x() for p in all_pts]
        ys = [p.y() for p in all_pts]
        bbox = QRectF(min(xs), min(ys), max(1.0, max(xs) - min(xs)), max(1.0, max(ys) - min(ys)))
        self._dynamic_hit_nodes.append((z_cam, face_polys, bbox, node.node_id))
        if is_selected or is_hovered:
            ret_c = (
                QColor("#ff3b3b") if node.color_role == "infected"
                else (QColor("#22c55e") if (self._active_selected_node_id() == node.node_id and is_selected) else col)
            )
            self._draw_target_reticle(painter, bbox.left() - 6, bbox.top() - 6, bbox.right() + 6, bbox.bottom() + 6, ret_c, is_selected)
            if is_selected and self._active_selected_node_id() == node.node_id:
                orb_pulse = (self._anim_phase * 1.35) % 1.0
                orb_r = 16.0 + orb_pulse * 18.0
                painter.setPen(self._cached_pen(ret_c.red(), ret_c.green(), ret_c.blue(), int(220 * (1.0 - orb_pulse)), 1.9))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(bbox.center().x(), bbox.center().y()), orb_r, orb_r)
        top_p = self.camera.project(*top_v, w, h)
        return (top_p[0], top_p[1]) if top_p is not None else (bbox.center().x(), bbox.top())

    def _draw_target_reticle(
        self, painter: QPainter, x0: float, y0: float, x1: float, y1: float, col: QColor, solid: bool
    ):
        """Draws glowing Hackers-style corner targeting brackets around selected/hovered node."""
        arm = min(16.0, max(6.0, (x1 - x0) * 0.34), max(6.0, (y1 - y0) * 0.34))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        if solid:
            # Soft luminous outer glow matching selection/threat color
            painter.setPen(self._cached_pen(col.red(), col.green(), col.blue(), 115, 5.2))
            for cx, cy, sx, sy in (
                (x0, y0, 1, 1), (x1, y0, -1, 1),
                (x0, y1, 1, -1), (x1, y1, -1, -1),
            ):
                painter.drawLine(QPointF(cx, cy), QPointF(cx + sx * arm, cy))
                painter.drawLine(QPointF(cx, cy), QPointF(cx, cy + sy * arm))
            # Crisp colored primary bracket
            painter.setPen(QPen(col, 2.6))
            for cx, cy, sx, sy in (
                (x0, y0, 1, 1), (x1, y0, -1, 1),
                (x0, y1, 1, -1), (x1, y1, -1, -1),
            ):
                painter.drawLine(QPointF(cx, cy), QPointF(cx + sx * arm, cy))
                painter.drawLine(QPointF(cx, cy), QPointF(cx, cy + sy * arm))
            # Razor-thin white inner highlight tick for unmistakable focus
            in_arm = max(4.0, arm * 0.55)
            painter.setPen(QPen(QColor(255, 255, 255, 230), 1.1))
            for cx, cy, sx, sy in (
                (x0 + 1.5, y0 + 1.5, 1, 1), (x1 - 1.5, y0 + 1.5, -1, 1),
                (x0 + 1.5, y1 - 1.5, 1, -1), (x1 - 1.5, y1 - 1.5, -1, -1),
            ):
                painter.drawLine(QPointF(cx, cy), QPointF(cx + sx * in_arm, cy))
                painter.drawLine(QPointF(cx, cy), QPointF(cx, cy + sy * in_arm))
        else:
            painter.setPen(QPen(col, 1.8))
            for cx, cy, sx, sy in (
                (x0, y0, 1, 1), (x1, y0, -1, 1),
                (x0, y1, 1, -1), (x1, y1, -1, -1),
            ):
                painter.drawLine(QPointF(cx, cy), QPointF(cx + sx * arm, cy))
                painter.drawLine(QPointF(cx, cy), QPointF(cx, cy + sy * arm))

    def _project_polyline_cached(
        self,
        pts_3d: Tuple[Tuple[float, float, float], ...],
        w: float,
        h: float,
    ) -> Tuple[Optional[QPolygonF], List[Tuple[float, float]]]:
        cam = self.camera
        near = cam.NEAR_PLANE
        world_to_cam = cam.world_to_cam
        half_w = w * 0.5
        half_h = h * 0.5
        focal = min(w, h) * cam.fov_factor

        cam_pts = [world_to_cam(pt[0], pt[1], pt[2]) for pt in pts_3d]
        min_z = min(c[2] for c in cam_pts)
        max_z = max(c[2] for c in cam_pts)
        if max_z <= near:
            return None, []

        if min_z >= near:
            pts_2d = [(half_w + (xc / zc) * focal, half_h - (yc / zc) * focal) for xc, yc, zc in cam_pts]
            poly = QPolygonF([QPointF(px, py) for px, py in pts_2d])
            return poly, pts_2d

        pts_2d = []
        q_pts: List[QPointF] = []
        n_pts = len(pts_3d)
        for s_idx in range(n_pts - 1):
            seg = cam.project_clipped_segment(pts_3d[s_idx], pts_3d[s_idx + 1], w, h)
            if seg is None:
                continue
            if not pts_2d:
                pts_2d.append(seg[0])
                q_pts.append(QPointF(seg[0][0], seg[0][1]))
            pts_2d.append(seg[1])
            q_pts.append(QPointF(seg[1][0], seg[1][1]))
        if len(pts_2d) < 2:
            return None, []
        return QPolygonF(q_pts), pts_2d

    def _draw_edges(
        self,
        painter: QPainter,
        w: float,
        h: float,
        edges: List[CyberEdge],
        node_map: Dict[str, CyberNode],
        panic_mode: bool,
        draw_curves: bool = True,
        draw_packets: bool = True,
        fast_drag: bool = False,
    ):
        """Renders 3D Bezier cyber-conduits and animated directional telemetry packets."""
        cam = self.camera
        cam_sig = (
            int(w),
            int(h),
            round(cam.cam_x, 3),
            round(cam.cam_y, 3),
            round(cam.cam_z, 3),
            round(cam._fx, 5),
            round(cam._fy, 5),
            round(cam._fz, 5),
        )
        proj_cache = self._edge_proj_cache
        if self._edge_proj_sig != cam_sig:
            proj_cache.clear()
            self._edge_proj_sig = cam_sig

        half_w = w * 0.5
        half_h = h * 0.5
        focal = min(w, h) * cam.fov_factor
        near = cam.NEAR_PLANE
        world_to_cam = cam.world_to_cam
        white_pkt = self._cached_color(255, 255, 255, 245)
        blk_pkt = self._cached_color(252, 165, 165, 240)
        dense_edges = len(edges) > 65
        pkt_trail_batches: Dict[Tuple[int, int, int, int], List[QLineF]] = {}
        pkt_core_batches: Dict[Tuple[int, int, int, int, int, int, int, int], List[Tuple[float, float, float]]] = {}
        spark_lines: List[QLineF] = []
        spark_pts: List[Tuple[float, float, float, int]] = []
        ambient_pkt_budget = 64 if self._dense_scene else 120
        ambient_pkt_used = 0
        anim_p = self._anim_phase

        for edge in edges:
            geom = self._edge_geom_cache.get(edge.edge_id)
            if geom is None:
                continue
            src = node_map.get(edge.source_id)
            dst = node_map.get(edge.target_id)
            if not src or not dst:
                continue

            opacity = 1.0
            if self.blast_radius_active and (self.blast_nodes or self.blast_edges):
                opacity = 1.0 if edge.edge_id in self.blast_edges else 0.12
            elif self.search_query:
                opacity = 1.0 if (self._node_matches_search(src) or self._node_matches_search(dst)) else 0.14
            elif self.zone_filter != "ALL":
                if not (self._node_in_zone_filter(src) or self._node_in_zone_filter(dst)):
                    opacity = 0.14

            p0, p1, ctrl, pts_3d, deflected, max_t, spark_3d, seed, base_col = geom
            cached_proj = proj_cache.get(edge.edge_id)
            if cached_proj is None:
                poly, pts_2d = self._project_polyline_cached(pts_3d, w, h)
                spark_2d = None
                if spark_3d is not None and poly is not None:
                    sp = cam.project(spark_3d[0], spark_3d[1], spark_3d[2], w, h)
                    if sp is not None:
                        spark_2d = (sp[0], sp[1])
                cached_proj = (poly, pts_2d, spark_2d)
                proj_cache[edge.edge_id] = cached_proj
            else:
                poly, pts_2d, spark_2d = cached_proj

            if poly is None or len(pts_2d) < 2:
                continue

            if draw_curves:
                xs_e = [p[0] for p in pts_2d]
                ys_e = [p[1] for p in pts_2d]
                self._hit_edges.append((pts_2d, edge.edge_id, (min(xs_e), min(ys_e), max(xs_e), max(ys_e))))

            is_sel = self._edge_is_selected_highlight(edge)
            is_hov = (edge.edge_id == self.hovered_edge_id)
            draw_col, edge_tag = self._resolve_edge_color(edge, src, dst)
            b_r, b_g, b_b = draw_col.red(), draw_col.green(), draw_col.blue()
            is_priority = bool(is_sel or is_hov or edge_tag in ("geo_attack", "infected") or edge.is_beacon)

            if draw_curves:
                if is_sel or is_hov or edge_tag in ("geo_attack", "infected"):
                    hi_alpha = 248
                elif edge.severity in ("critical", "blocked", "elevated"):
                    hi_alpha = 148 if dense_edges else 175
                else:
                    hi_alpha = 78 if dense_edges else 112
                line_alpha = int(hi_alpha * opacity)
                # Qt software DashLine rasterization is expensive during drag or dense storms
                use_dash = bool(edge.is_blocked and (is_sel or is_hov or (not fast_drag and not dense_edges)))
                if is_sel or is_hov:
                    line_w = 2.9 if edge_tag in ("geo_attack", "infected") else 2.5
                elif edge_tag in ("geo_attack", "infected"):
                    line_w = 2.1
                else:
                    line_w = 1.65 if edge.conn_count > 2 or edge.is_beacon else 1.0
                if fast_drag and not (is_sel or is_hov):
                    painter.setRenderHint(QPainter.RenderHint.Antialiasing, False)
                painter.setBrush(Qt.BrushStyle.NoBrush)
                # Soft outer glow halo on priority conduits makes threats & selection pop vividly
                if is_priority and not fast_drag and opacity >= 0.4:
                    painter.setPen(self._cached_pen(b_r, b_g, b_b, int(56 * opacity), line_w + 4.0))
                    painter.drawPolyline(poly)
                painter.setPen(self._cached_pen(b_r, b_g, b_b, line_alpha, line_w, dashed=use_dash))
                painter.drawPolyline(poly)
                if fast_drag and not (is_sel or is_hov):
                    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)

            # Animated directional comet-trail packets (batched by color/pen + budgeted when dense)
            if draw_packets and opacity >= 0.35:
                if not is_priority:
                    if ambient_pkt_used >= ambient_pkt_budget:
                        continue
                    ambient_pkt_used += 1
                num_pkts = 2 if (is_priority or edge.conn_count > 2) else 1
                if edge_tag == "geo_attack":
                    base_pkt = _GEO_ATTACK_PKT_QCOLOR or blk_pkt
                elif edge_tag == "infected":
                    base_pkt = _INFECTED_PKT_QCOLOR or blk_pkt
                elif edge_tag == "selected_green":
                    base_pkt = _SELECTED_PKT_QCOLOR or white_pkt
                else:
                    base_pkt = blk_pkt if edge.is_blocked else white_pkt
                pkt_r = 3.2 if is_priority else 2.5
                halo_a = int((168 if is_priority else 118) * opacity) & 0xFC
                core_a = int(242 * opacity) & 0xFC
                trail_key = (b_r, b_g, b_b, int(132 * opacity) & 0xFC)
                core_key = (b_r, b_g, b_b, halo_a, base_pkt.red(), base_pkt.green(), base_pkt.blue(), core_a)
                t_list = pkt_trail_batches.setdefault(trail_key, [])
                c_list = pkt_core_batches.setdefault(core_key, [])
                phase_rate = anim_p * (0.45 * edge.packet_rate) + seed
                inv_pkts = 1.0 / float(num_pkts)
                trail_dt = 0.085 if is_priority else 0.055
                for pk_i in range(num_pkts):
                    u = (phase_rate + pk_i * inv_pkts) % 1.0
                    t_pkt = u * max_t
                    omt = 1.0 - t_pkt
                    w0 = omt * omt
                    w1 = 2.0 * omt * t_pkt
                    w2 = t_pkt * t_pkt
                    xc, yc, zc = world_to_cam(
                        w0 * p0[0] + w1 * ctrl[0] + w2 * p1[0],
                        w0 * p0[1] + w1 * ctrl[1] + w2 * p1[1],
                        w0 * p0[2] + w1 * ctrl[2] + w2 * p1[2],
                    )
                    if zc <= near:
                        continue
                    sx = half_w + (xc / zc) * focal
                    sy = half_h - (yc / zc) * focal
                    if sx < -20.0 or sx > w + 20.0 or sy < -20.0 or sy > h + 20.0:
                        continue
                    c_list.append((sx, sy, pkt_r))
                    t_prev = max(0.0, (u - trail_dt) * max_t)
                    omtp = 1.0 - t_prev
                    w0p = omtp * omtp
                    w1p = 2.0 * omtp * t_prev
                    w2p = t_prev * t_prev
                    xcp, ycp, zcp = world_to_cam(
                        w0p * p0[0] + w1p * ctrl[0] + w2p * p1[0],
                        w0p * p0[1] + w1p * ctrl[1] + w2p * p1[1],
                        w0p * p0[2] + w1p * ctrl[2] + w2p * p1[2],
                    )
                    if zcp > near:
                        t_list.append(QLineF(half_w + (xcp / zcp) * focal, half_h - (ycp / zcp) * focal, sx, sy))
                if deflected and spark_2d is not None:
                    sx_d, sy_d = spark_2d
                    if -20.0 <= sx_d <= w + 20.0 and -20.0 <= sy_d <= h + 20.0 and (is_priority or not dense_edges or (int(seed * 100) % 2 == 0)):
                        spark_r = 3.5 + 2.2 * abs(math.sin(anim_p * 5.0 + seed * 6.0))
                        spark_pts.append((sx_d, sy_d, spark_r, int(205 * opacity)))
                        arm = spark_r + 2.0
                        spark_lines.append(QLineF(sx_d - arm, sy_d, sx_d + arm, sy_d))
                        spark_lines.append(QLineF(sx_d, sy_d - arm, sx_d, sy_d + arm))

        if draw_packets:
            if pkt_trail_batches:
                painter.setBrush(Qt.BrushStyle.NoBrush)
                for (tr, tg, tb, ta), lines in pkt_trail_batches.items():
                    if lines:
                        painter.setPen(self._cached_pen(tr, tg, tb, ta, 2.2))
                        painter.drawLines(lines)
            if pkt_core_batches:
                for (hr, hg, hb, ha, cr, cg, cb, ca), pts in pkt_core_batches.items():
                    painter.setPen(self._cached_pen(hr, hg, hb, ha, 1.8))
                    painter.setBrush(self._cached_color(cr, cg, cb, ca))
                    for sx, sy, rad_p in pts:
                        painter.drawEllipse(QPointF(sx, sy), rad_p, rad_p)
            if spark_pts:
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.setPen(self._cached_pen(248, 113, 113, 185, 1.2))
                for sx_d, sy_d, sr, _ in spark_pts:
                    painter.drawEllipse(QPointF(sx_d, sy_d), sr, sr)
                if spark_lines:
                    painter.setPen(self._cached_pen(254, 202, 202, 165, 1.0))
                    painter.drawLines(spark_lines)

    def _draw_traceroute_overlay(
        self,
        painter: QPainter,
        w: float,
        h: float,
        node_map: Dict[str, CyberNode],
    ):
        """Projects the active/completed IP Traceroute hop chain across the 3D Gibson void."""
        ov = self._traceroute_overlay
        if not ov:
            return
        target_ip = ov.get("target_ip", "")
        hops = ov.get("hops") or []
        if not target_ip:
            return

        citadel = node_map.get("core:citadel")
        cx = citadel.x if citadel else 0.0
        cz = citadel.z if citadel else 0.0
        cy = (citadel.y + citadel.height * 0.42) if citadel else 64.0

        tx, ty, tz, exists_in_city = self._resolve_trace_target_world(target_ip, node_map)

        if not exists_in_city:
            seg_beacon = self.camera.project_clipped_segment((tx, 0.0, tz), (tx, ty, tz), w, h)
            top_p = self.camera.project(tx, ty, tz, w, h)
            if seg_beacon:
                painter.setPen(QPen(QColor(16, 185, 129, 130), 1.2, Qt.PenStyle.DashLine))
                painter.drawLine(QPointF(seg_beacon[0][0], seg_beacon[0][1]), QPointF(seg_beacon[1][0], seg_beacon[1][1]))
            if top_p:
                pulse = 10.0 + 4.0 * math.sin(self._anim_phase * 3.5)
                painter.setPen(QPen(QColor(52, 211, 153, 210), 1.8))
                painter.setBrush(QColor(16, 185, 129, 75))
                painter.drawEllipse(QPointF(top_p[0], top_p[1]), pulse, pulse)

        dx = tx - cx
        dz = tz - cz
        dist_xz = math.hypot(dx, dz) or 1.0
        ux, uz = dx / dist_xz, dz / dist_xz
        px_vec, pz_vec = -uz, ux

        anchors: List[Tuple[Optional[Any], Tuple[float, float, float]]] = [(None, (cx, cy, cz))]
        total_slots = max(1, len(hops))
        reached = bool(ov.get("reached", False))
        end_reached_slot = reached and hops and getattr(hops[-1], "ip", "") == target_ip

        for idx, hop in enumerate(hops):
            if end_reached_slot and idx == len(hops) - 1:
                hx, hy, hz = tx, ty, tz
            else:
                denom = float(total_slots) if end_reached_slot else float(total_slots + 1)
                frac = (idx + 1) / max(1.0, denom)
                r_pos = 48.0 + (dist_xz - 48.0) * min(0.95, frac)
                perp_amp = (16.0 if dist_xz > 220.0 else 6.0) * math.sin(frac * math.pi * 2.5)
                hx = cx + ux * r_pos + px_vec * perp_amp
                hz = cz + uz * r_pos + pz_vec * perp_amp
                hy = 48.0 + math.sin(frac * math.pi) * 92.0
            anchors.append((hop, (hx, hy, hz)))

        if not hops or (not end_reached_slot and not ov.get("running")):
            anchors.append((None, (tx, ty, tz)))

        seg_points_3d: List[Tuple[float, float, float]] = []
        for idx in range(len(anchors) - 1):
            _, p0 = anchors[idx]
            hop_dst, p1 = anchors[idx + 1]
            is_to = bool(hop_dst and getattr(hop_dst, "timed_out", False))
            is_target = bool(hop_dst and getattr(hop_dst, "ip", "") == target_ip)
            if is_to:
                seg_col = QColor(245, 158, 11, 185)
                pen_style = Qt.PenStyle.DashLine
            elif is_target:
                seg_col = QColor(52, 211, 153, 240)
                pen_style = Qt.PenStyle.SolidLine
            else:
                seg_col = QColor(34, 211, 238, 220)
                pen_style = Qt.PenStyle.SolidLine

            mid = ((p0[0] + p1[0]) * 0.5, max(p0[1], p1[1]) + 14.0, (p0[2] + p1[2]) * 0.5)
            arc_3d: List[Tuple[float, float, float]] = []
            for s_i in range(9):
                t = s_i / 8.0
                omt = 1.0 - t
                pt3 = (
                    omt * omt * p0[0] + 2 * omt * t * mid[0] + t * t * p1[0],
                    omt * omt * p0[1] + 2 * omt * t * mid[1] + t * t * p1[1],
                    omt * omt * p0[2] + 2 * omt * t * mid[2] + t * t * p1[2],
                )
                arc_3d.append(pt3)
                seg_points_3d.append(pt3)
            painter.setPen(QPen(seg_col, 2.4, pen_style))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            self._draw_clipped_world_polyline(painter, arc_3d, w, h)

        if len(seg_points_3d) >= 2:
            pos_f = ((self._anim_phase * 0.65) % 1.0) * (len(seg_points_3d) - 1)
            i0 = int(pos_f)
            i1 = min(len(seg_points_3d) - 1, i0 + 1)
            f = pos_f - i0
            px = seg_points_3d[i0][0] * (1.0 - f) + seg_points_3d[i1][0] * f
            py = seg_points_3d[i0][1] * (1.0 - f) + seg_points_3d[i1][1] * f
            pz = seg_points_3d[i0][2] * (1.0 - f) + seg_points_3d[i1][2] * f
            pr_pkt = self.camera.project(px, py, pz, w, h)
            if pr_pkt:
                painter.setPen(Qt.PenStyle.NoPen)
                painter.setBrush(QColor(52, 211, 153, 130))
                painter.drawEllipse(QPointF(pr_pkt[0], pr_pkt[1]), 6.5, 6.5)
                painter.setBrush(QColor("#ffffff"))
                painter.drawEllipse(QPointF(pr_pkt[0], pr_pkt[1]), 3.0, 3.0)

        painter.setFont(self._font_label)
        fm = self._fm_label
        placed: List[QRectF] = []

        for hop, (hx, hy, hz) in anchors[1:]:
            pt = self.camera.project(hx, hy, hz, w, h)
            if pt is None:
                continue
            sx, sy, _ = pt
            g_pt = self.camera.project(hx, 0.0, hz, w, h)

            if hop is None:
                tag = f"🎯 TRACE -> {target_ip}"
                border_col = QColor("#34d399")
            else:
                is_to = bool(getattr(hop, "timed_out", False))
                is_dst = bool(getattr(hop, "ip", "") == target_ip)
                scope = str(getattr(hop, "scope", "WAN"))
                if is_to:
                    border_col = QColor("#f59e0b")
                elif is_dst:
                    border_col = QColor("#34d399")
                elif scope in ("LAN", "CGNAT", "LOOPBACK"):
                    border_col = QColor("#2dd4bf")
                else:
                    border_col = QColor("#38bdf8")

                if g_pt:
                    painter.setPen(QPen(QColor(border_col.red(), border_col.green(), border_col.blue(), 85), 1.0, Qt.PenStyle.DotLine))
                    painter.drawLine(QPointF(sx, sy), QPointF(g_pt[0], g_pt[1]))

                r = 5.2 if is_dst else 4.0
                painter.setPen(QPen(border_col, 1.8))
                painter.setBrush(QColor(4, 10, 22, 210) if is_to else border_col)
                painter.drawEllipse(QPointF(sx, sy), r, r)

                avg_ms = getattr(hop, "avg_rtt_ms", None)
                rtt_txt = f" {int(round(avg_ms))}ms" if avg_ms is not None else ""
                tag = f"#{hop.hop_num} * * *" if is_to else f"#{hop.hop_num} {hop.ip}{rtt_txt}"

            if sx < -40 or sx > w + 40 or sy < 10 or sy > h - 10:
                continue
            tw = fm.horizontalAdvance(tag) + 10
            th = fm.height() + 4
            rect = QRectF(sx - tw * 0.5, sy - th - 7, tw, th)
            must_show = (hop is None) or (getattr(hop, "ip", "") == target_ip) or (getattr(hop, "hop_num", 0) in (1, len(hops)))
            if not must_show and any(rect.intersects(r_ex) for r_ex in placed):
                continue
            placed.append(rect)
            painter.setPen(QPen(border_col, 1.0))
            painter.setBrush(QColor(4, 10, 22, 200))
            painter.drawRoundedRect(rect, 3.0, 3.0)
            painter.setPen(QColor("#f8fafc"))
            painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, tag)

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
        painter.setFont(self._font_label)
        fm = self._fm_label

        max_labels = 18 if len(candidates) > 55 else 24
        shown = 0
        for z_cam, sx, sy, node, opacity in ordered:
            is_focus = node.node_id in (self.selected_node_id, self.hovered_node_id)
            if shown >= max_labels and not is_focus:
                break
            if sx < -40 or sx > w + 40 or sy < 10 or sy > h - 10:
                continue

            raw_lbl = node.label
            if node.kind == "remote_host":
                cc = str(node.metadata.get("country", "") or "").strip()
                org = str(node.metadata.get("org_name", "") or "").strip()
                if is_focus and org:
                    raw_lbl = f"{node.label} ({org[:16]})"
                elif cc:
                    raw_lbl = f"{node.label} [{cc}]"
            lbl = raw_lbl if len(raw_lbl) <= 28 else raw_lbl[:26] + ".."
            tw = fm.horizontalAdvance(lbl) + 16
            th = fm.height() + 5
            rect = QRectF(sx - tw * 0.5, sy - th - 8, tw, th)

            if not is_focus and any(rect.intersects(r) for r in placed_rects):
                continue
            placed_rects.append(rect)
            self._label_hit_nodes.append((rect, node.node_id))
            shown += 1

            c_prim, _ = _ROLE_QCOLORS.get(node.color_role, _ROLE_QCOLORS["trusted"])
            if is_focus and node.node_id == self._active_selected_node_id() and node.color_role not in ("geo_attack", "infected"):
                c_prim = _SELECTED_EDGE_QCOLOR
            dist_fade = 1.0 if is_focus else (0.76 if z_cam > 620.0 else 1.0)
            eff_op = opacity * dist_fade
            bg_alpha = int((232 if is_focus else 156) * eff_op)
            painter.setPen(self._cached_pen(c_prim.red(), c_prim.green(), c_prim.blue(), int((245 if is_focus else 92) * eff_op), 1.6 if is_focus else 1.0))
            painter.setBrush(self._cached_color(4, 11, 24, bg_alpha))
            painter.drawRoundedRect(rect, 3.0, 3.0)

            # Sleek left status accent pip
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(self._cached_color(c_prim.red(), c_prim.green(), c_prim.blue(), int(245 * eff_op)))
            painter.drawRoundedRect(QRectF(rect.left() + 2.0, rect.top() + 3.0, 2.5, rect.height() - 6.0), 1.0, 1.0)

            painter.setPen(self._cached_color(244, 248, 255, int(248 * eff_op)))
            painter.drawText(rect.adjusted(5.0, 0.0, 0.0, 0.0), Qt.AlignmentFlag.AlignCenter, lbl)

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
        painter.setFont(self._font_hud)
        legend_items = [
            ("#38bdf8", "OUTBOUND"),
            ("#fb923c", "INBOUND"),
            ("#34d399", "INTERNAL"),
            ("#f59e0b", "TRAPNET"),
            ("#ef4444", "BLOCKED/C2"),
        ]
        lx = 18.0
        ly = h - 20.0
        max_x = w - (170.0 if (self.show_minimap and self._minimap_rect is not None) else 24.0)
        for hex_c, txt in legend_items:
            w_item = 12.0 + self._fm_hud.horizontalAdvance(txt) + 12.0
            if lx + w_item > max_x:
                break
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(hex_c))
            painter.drawEllipse(QPointF(lx + 4, ly), 3.5, 3.5)
            painter.setPen(QColor(215, 228, 245, 210))
            painter.drawText(QPointF(lx + 12, ly + 4), txt)
            lx += w_item

    def _draw_telemetry_hud(self, painter: QPainter, w: float, h: float, snap: CyberCitySnapshot):
        """Draws compact top-left glass HUD showing camera mode, EAPM bar, and RX/TX sparkline."""
        if w < 360.0:
            return
        card = QRectF(16.0, 16.0, 266.0, 76.0)
        border_rgb = (244, 63, 94) if snap.panic_mode else (56, 189, 248)
        painter.setPen(self._cached_pen(border_rgb[0], border_rgb[1], border_rgb[2], 140, 1.0))
        painter.setBrush(self._cached_color(4, 11, 24, 192))
        painter.drawRoundedRect(card, 6.0, 6.0)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._cached_color(border_rgb[0], border_rgb[1], border_rgb[2], 220))
        painter.drawRect(QRectF(card.left() + 8.0, card.top(), 64.0, 2.0))

        mode_txt = "FLYOVER" if self.camera.flyover_enabled else self.camera.active_preset.upper()
        zone_tag = "" if self.zone_filter == "ALL" else f" • {self.zone_filter}"
        st = snap.stats
        ovf = int(st.get("hidden_blocked_overflow", 0) or 0)
        ovf_tag = f" +{ovf}V" if ovf > 0 else ""
        painter.setFont(self._font_hud_bold)
        painter.setPen(self._cached_color(56, 189, 248, 255))
        cam_str = f"CAM:{mode_txt} {int(self.camera.distance)}m{zone_tag}"
        if self._fm_hud.horizontalAdvance(cam_str) > 186:
            cam_str = f"CAM:{mode_txt[:7]} {int(self.camera.distance)}m"
        painter.drawText(QPointF(26.0, 32.0), cam_str)
        ms = self._last_paint_ms
        perf_col = self._cached_color(52, 211, 153, 240) if ms <= 14.0 else (self._cached_color(251, 191, 36, 240) if ms <= 28.0 else self._cached_color(251, 113, 133, 240))
        painter.setFont(self._font_hud)
        painter.setPen(perf_col)
        painter.drawText(QPointF(card.right() - 56.0, 32.0), f"{ms:4.1f}ms")
        painter.setPen(self._cached_color(203, 213, 225, 255))
        painter.drawText(
            QPointF(26.0, 46.0),
            f"N:{st.get('total_nodes', 0)} E:{st.get('total_edges', 0)}{ovf_tag} • R:Reset M:Radar",
        )

        # EAPM Pressure Bar
        eapm_pct = int(snap.eapm.get("eapm_pct", 5) or 5)
        bar_rect = QRectF(26.0, 54.0, 116.0, 7.0)
        painter.setPen(QPen(QColor(71, 85, 105, 180), 0.8))
        painter.setBrush(QColor(15, 23, 42, 220))
        painter.drawRoundedRect(bar_rect, 2.0, 2.0)
        fill_w = max(4.0, min(bar_rect.width(), bar_rect.width() * (eapm_pct / 100.0)))
        bar_col = QColor("#ef4444") if eapm_pct >= 60 else (QColor("#fbbf24") if eapm_pct >= 25 else QColor("#34d399"))
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(bar_col)
        painter.drawRoundedRect(QRectF(bar_rect.left(), bar_rect.top(), fill_w, bar_rect.height()), 2.0, 2.0)
        painter.setPen(QColor("#e2e8f0"))
        painter.drawText(QPointF(26.0, 77.0), f"EAPM {eapm_pct}% • ↓{snap.bandwidth_rx_kbps:.0f} ↑{snap.bandwidth_tx_kbps:.0f} KB/s")

        # Mini RX/TX Bandwidth Sparkline (cache QPainterPaths between snapshot updates)
        spark = QRectF(152.0, 50.0, 102.0, 28.0)
        painter.setPen(self._cached_pen(51, 65, 85, 160, 0.8))
        painter.setBrush(self._cached_color(8, 16, 33, 180))
        painter.drawRoundedRect(spark, 3.0, 3.0)
        if len(self._bw_history) >= 2:
            spark_key = (len(self._bw_history), self._bw_history[-1], spark.left(), spark.bottom())
            if self._bw_spark_key != spark_key:
                samples = list(self._bw_history)
                peak = max(10.0, max(max(rx, tx) for rx, tx in samples))
                n_s = len(samples)
                paths = []
                for idx_col, rgb in ((0, (56, 189, 248)), (1, (52, 211, 153))):
                    sp_path = QPainterPath()
                    for i, pair in enumerate(samples):
                        px = spark.left() + 3.0 + (i / float(n_s - 1)) * (spark.width() - 6.0)
                        py = spark.bottom() - 3.0 - (pair[idx_col] / peak) * (spark.height() - 6.0)
                        if i == 0:
                            sp_path.moveTo(px, py)
                        else:
                            sp_path.lineTo(px, py)
                    paths.append((rgb, sp_path))
                self._bw_spark_key = spark_key
                self._bw_spark_paths = tuple(paths)
            painter.setBrush(Qt.BrushStyle.NoBrush)
            for rgb, sp_path in self._bw_spark_paths:
                painter.setPen(self._cached_pen(rgb[0], rgb[1], rgb[2], 255, 1.3))
                painter.drawPath(sp_path)

    def _draw_minimap(self, painter: QPainter, w: float, h: float, snap: CyberCitySnapshot):
        """Draws a clickable circular 2D tactical radar minimap in the bottom-right corner."""
        size = 132.0
        margin = 16.0
        rect = QRectF(w - size - margin, h - size - margin, size, size)
        self._minimap_rect = rect
        cx, cy = rect.center().x(), rect.center().y()
        rad = size * 0.5

        painter.setPen(QPen(QColor(56, 189, 248, 130), 1.2))
        painter.setBrush(QColor(4, 11, 24, 200))
        painter.drawEllipse(rect)

        # Zone rings inside radar
        r_max = 560.0
        for world_r, col in (
            (196.0, QColor(56, 189, 248, 70)),
            (254.0, QColor(244, 63, 94, 120) if snap.panic_mode else QColor(251, 191, 36, 105)),
            (366.0, QColor(45, 212, 191, 60)),
        ):
            rr = (world_r / r_max) * rad
            painter.setPen(QPen(col, 0.9))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.drawEllipse(QPointF(cx, cy), rr, rr)

        # Crosshair lines
        painter.setPen(QPen(QColor(56, 189, 248, 45), 0.7))
        painter.drawLine(QPointF(rect.left() + 4, cy), QPointF(rect.right() - 4, cy))
        painter.drawLine(QPointF(cx, rect.top() + 4), QPointF(cx, rect.bottom() - 4))

        # Clip minimap internals (FOV wedge & node dots) strictly inside the radar circle
        painter.save()
        clip_path = QPainterPath()
        clip_path.addEllipse(rect)
        painter.setClipPath(clip_path)

        # Camera FOV wedge around current target
        tx_p = cx + max(-rad, min(rad, (self.camera.tx / r_max) * rad))
        tz_p = cy + max(-rad, min(rad, (self.camera.tz / r_max) * rad))
        fwd_ang = math.atan2(self.camera._fz, self.camera._fx)
        cam_back_x = tx_p - math.cos(fwd_ang) * 26.0
        cam_back_z = tz_p - math.sin(fwd_ang) * 26.0
        fov_cone = QPolygonF([
            QPointF(cam_back_x, cam_back_z),
            QPointF(tx_p + math.cos(fwd_ang + 0.65) * 18.0, tz_p + math.sin(fwd_ang + 0.65) * 18.0),
            QPointF(tx_p + math.cos(fwd_ang - 0.65) * 18.0, tz_p + math.sin(fwd_ang - 0.65) * 18.0),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(56, 189, 248, 42))
        painter.drawPolygon(fov_cone)

        # Node dots
        for n in snap.nodes:
            if n.node_id in self._hidden_node_ids:
                continue
            nx = cx + (n.x / r_max) * rad
            nz = cy + (n.z / r_max) * rad
            if math.hypot(nx - cx, nz - cy) > rad - 4.0:
                continue
            c_hex = ROLE_COLORS.get(n.color_role, ROLE_COLORS["trusted"])[0]
            r_dot = 3.2 if n.node_id == self.selected_node_id or n.kind == "citadel" else (2.4 if n.risk_score >= 0.6 else 1.8)
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor(c_hex))
            painter.drawEllipse(QPointF(nx, nz), r_dot, r_dot)
            if n.node_id == self.selected_node_id:
                painter.setPen(QPen(QColor("#ffffff"), 1.1))
                painter.setBrush(Qt.BrushStyle.NoBrush)
                painter.drawEllipse(QPointF(nx, nz), 5.0, 5.0)

        painter.restore()
        painter.setFont(self._font_hud)
        painter.setPen(QColor(148, 163, 184, 210))
        painter.drawText(QPointF(rect.left() + 6.0, rect.top() + 12.0), "RADAR")

    def _draw_minimap_sweep(self, painter: QPainter, rect: QRectF, panic: bool):
        """Lightweight animated sweep beam overlaid on the cached radar minimap."""
        cx, cy = rect.center().x(), rect.center().y()
        rad = rect.width() * 0.5 - 2.0
        ang = (self._anim_phase * (1.8 if panic else 0.9)) % (2.0 * math.pi)
        rgb = (244, 63, 94) if panic else (56, 189, 248)
        wedge = QPolygonF([
            QPointF(cx, cy),
            QPointF(cx + math.cos(ang - 0.36) * rad, cy + math.sin(ang - 0.36) * rad),
            QPointF(cx + math.cos(ang - 0.18) * rad, cy + math.sin(ang - 0.18) * rad),
            QPointF(cx + math.cos(ang) * rad, cy + math.sin(ang) * rad),
        ])
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(self._cached_color(rgb[0], rgb[1], rgb[2], 32))
        painter.drawPolygon(wedge)
        painter.setPen(self._cached_pen(rgb[0], rgb[1], rgb[2], 145, 1.1))
        painter.drawLine(QPointF(cx, cy), QPointF(cx + math.cos(ang) * rad, cy + math.sin(ang) * rad))

    def _draw_hover_card(
        self,
        painter: QPainter,
        w: float,
        h: float,
        node_map: Dict[str, CyberNode],
        visible_edges: List[CyberEdge],
    ):
        """Draws a crisp floating telemetry tooltip near cursor for the hovered node or conduit."""
        if self._mouse_pos is None:
            return
        lines: List[str] = []
        accent = QColor("#38bdf8")

        if self.hovered_node_id and self.hovered_node_id in node_map:
            n = node_map[self.hovered_node_id]
            accent = QColor(ROLE_COLORS.get(n.color_role, ROLE_COLORS["trusted"])[0])
            lines.append(f"{n.label} [{n.zone}]")
            lines.append(f"{n.subtitle} • Risk {int(n.risk_score * 100)}%")
            md = n.metadata
            if n.kind == "remote_host":
                if md.get("is_geo_attacker"):
                    lines.append("🚨 GEO-ATTACK DB FLAG (Darker Red)")
                elif md.get("is_infected"):
                    lines.append("☣️ INFECTED PEER (Red)")
                extra = " • ".join(x for x in (md.get("org_name"), md.get("asn"), md.get("country"), md.get("ptr_hostname")) if x)
                if extra:
                    lines.append(extra[:48])
                svcs = [str(s) for s in (md.get("services") or ()) if s]
                for sp in (md.get("service_ports") or ()):
                    sn = str(sp.get("service") or "").strip()
                    if sn and sn not in svcs:
                        svcs.append(sn)
                progs = [str(p) for p in (md.get("live_programs") or md.get("programs") or ()) if p]
                pids_h = [int(p) for p in (md.get("pids") or ()) if int(p or 0) > 0]
                if svcs or progs:
                    svc_txt = ", ".join(svcs[:3]) if svcs else "—"
                    prog_txt = ", ".join(progs[:2]) if progs else "—"
                    pid_txt = f" (PID {','.join(str(p) for p in pids_h[:3])})" if pids_h else ""
                    lines.append(f"Svc: {svc_txt} • {prog_txt}{pid_txt}"[:56])
                if self.active_capture_ip and md.get("ip") == self.active_capture_ip and isinstance(self.active_capture_stats, dict):
                    st = self.active_capture_stats
                    fa = int(st.get("forensic_alert_count", 0) or 0)
                    fa_txt = f" | 🧠 {fa} Alert{'s' if fa != 1 else ''}" if fa else ""
                    lines.append(
                        f"● LIVE TAP: {st.get('pps', 0)} pkt/s | ↓{st.get('rx_kbps', 0.0):.1f} ↑{st.get('tx_kbps', 0.0):.1f} KB/s{fa_txt}"
                    )
            elif n.kind == "quarantine_vault":
                lines.append(f"Total Firewall Blocked IPs: {int(md.get('total_blocked_count', 0) or 0):,}")
                lines.append(f"Vaulted Idle Blocked IPs: +{int(md.get('hidden_blocked_count', 0) or 0):,}")
                lines.append("Aggregated to keep 3D skyline readable & fast.")
            elif n.kind == "citadel" and self.active_capture_ip == "*" and isinstance(self.active_capture_stats, dict):
                st = self.active_capture_stats
                fa = int(st.get("forensic_alert_count", 0) or 0)
                fa_txt = f" | 🧠 {fa} Alert{'s' if fa != 1 else ''}" if fa else ""
                lines.append(
                    f"● HOST TAP (*): {st.get('pps', 0)} pkt/s | {st.get('total_packets', 0)} pkts{fa_txt}"
                )
            elif n.kind == "process":
                if md.get("is_infected"):
                    lines.append("☣️ INFECTED PROCESS (Red)")
                lines.append(f"OUT:{md.get('outbound_count', 0)} IN:{md.get('inbound_count', 0)} INT:{md.get('internal_count', 0)}")
            lines.append("Click:Inspect • Dbl-Click:Dive • R-Click:Menu")
        elif self.hovered_edge_id:
            edge = next((e for e in visible_edges if e.edge_id == self.hovered_edge_id), None)
            if edge is None:
                return
            src_n = node_map.get(edge.source_id)
            dst_n = node_map.get(edge.target_id)
            accent, h_tag = self._resolve_edge_color(edge, src_n, dst_n)
            src_lbl = src_n.label if src_n else edge.source_id
            dst_lbl = dst_n.label if dst_n else edge.target_id
            lines.append(f"{edge.direction}: {src_lbl[:18]} → {dst_lbl[:18]}")
            tag_note = " [GEO-ATTACK DB]" if h_tag == "geo_attack" else (" [INFECTED]" if h_tag == "infected" else (" [BLOCKED]" if edge.is_blocked else ""))
            lines.append(f"{edge.label}{tag_note}")
            lines.append("Click:Inspect Conduit • R-Click:Actions")
        else:
            return

        painter.setFont(self._font_hud)
        fm = self._fm_hud
        card_w = min(330.0, max(fm.horizontalAdvance(ln) for ln in lines) + 20.0)
        line_h = fm.height() + 2.0
        card_h = len(lines) * line_h + 12.0

        mx = self._mouse_pos.x() + 16.0
        my = self._mouse_pos.y() + 16.0
        if mx + card_w > w - 12.0:
            mx = max(12.0, self._mouse_pos.x() - card_w - 14.0)
        if my + card_h > h - 12.0:
            my = max(12.0, self._mouse_pos.y() - card_h - 14.0)

        rect = QRectF(mx, my, card_w, card_h)
        painter.setPen(QPen(accent, 1.2))
        painter.setBrush(QColor(4, 10, 22, 228))
        painter.drawRoundedRect(rect, 5.0, 5.0)

        for idx, ln in enumerate(lines):
            painter.setFont(self._font_hud_bold if idx == 0 else self._font_hud)
            painter.setPen(QColor("#f8fafc") if idx == 0 else (QColor("#94a3b8") if idx == len(lines) - 1 else QColor("#cbd5e1")))
            painter.drawText(QPointF(mx + 10.0, my + 14.0 + idx * line_h), ln)


class CyberMapPage(QWidget if HAS_PYQT6 else object):
    """Gibson 3D Cyber-City Page: Live Topology, WHOIS/Traceroute Intel & Kinetic Controls."""

    snapshot_ready = pyqtSignal(object) if HAS_PYQT6 else None
    whois_finished = pyqtSignal(int, object) if HAS_PYQT6 else None
    trace_hop_received = pyqtSignal(int, object) if HAS_PYQT6 else None
    trace_ptr_updated = pyqtSignal(int, int, str) if HAS_PYQT6 else None
    trace_finished = pyqtSignal(int, object) if HAS_PYQT6 else None
    wan_enriched = pyqtSignal() if HAS_PYQT6 else None
    geo_lookup_finished = pyqtSignal(int, object) if HAS_PYQT6 else None
    geo_block_finished = pyqtSignal(str, bool, str) if HAS_PYQT6 else None
    attack_check_progress = pyqtSignal(int, str) if HAS_PYQT6 else None
    attack_check_finished = pyqtSignal(int, object) if HAS_PYQT6 else None
    geo_db_synced = pyqtSignal(int, object) if HAS_PYQT6 else None
    bastion_toggle_finished = pyqtSignal(bool, bool) if HAS_PYQT6 else None
    action_result_ready = pyqtSignal(str, str, str, bool) if HAS_PYQT6 else None
    deep_dossier_ready = pyqtSignal(int, object) if HAS_PYQT6 else None

    def __init__(self, main_win):
        if HAS_PYQT6:
            super().__init__()
        self.main_win = main_win
        self.telemetry = CyberMapTelemetryEngine(main_win=main_win)
        self._snapshot: Optional[CyberCitySnapshot] = None
        self._pending_focus_query: Optional[str] = None
        self._render_sigs: Dict[str, Any] = {}

        self._refresh_lock = threading.Lock()
        self._refresh_in_flight = False
        self._queued_force_poll = False
        self._pending_geo_payload: Optional[Tuple[Dict[str, Any], List[GeolocationRiskRow]]] = None
        self._pending_cached_attack_rep: Optional[AttackOriginReport] = None
        self._snapshot_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="gibson_snapshot_worker"
        )
        self._deep_executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=1, thread_name_prefix="gibson_deep_worker"
        )
        self._deep_req_id = 0
        self._deep_target_key: str = ""
        self._last_deep_dossier: Optional[Dict[str, Any]] = None
        self._deep_preview_text: str = ""
        self._geo_table_dirty: bool = True

        self._whois_req_id = 0
        self._last_whois_result: Optional[WhoisResult] = None
        self._trace_req_id = 0
        self._trace_cancel_event: Optional[threading.Event] = None
        self._trace_hops: List[TracerouteHop] = []
        self._trace_target_ip: str = ""
        self._trace_running: bool = False

        self._geo_req_id = 0
        self._last_geo_result: Optional[GeoIpResult] = None
        self._geo_ranked_rows: List[GeolocationRiskRow] = []
        self._geo_selected_cc: str = ""
        self._geo_block_busy: bool = False
        self._attack_req_id = 0
        self._last_attack_report: Optional[AttackOriginReport] = get_last_attack_report()
        self._attack_selected_cc: str = ""

        # Strict manual-only scan policy: nothing triggers automatic WHOIS, RDAP, PTR,
        # GeoIP network queries, Geo-Attack DB downloads, or Traceroute on startup/click/dbl-click.
        self._manual_scan_only: bool = True
        self._trace_resolve_ptr: bool = bool(self._get_map_setting("gibson_trace_resolve_ptr", False))
        self._whois_include_ptr: bool = bool(self._get_map_setting("gibson_whois_include_ptr", False))
        self._world_map_manual_only: bool = True
        self._world_map_visible: bool = bool(self._get_map_setting("gibson_world_map_visible", True))

        self._wan_enrich_enabled: bool = False
        self._wan_enrich_lock = threading.Lock()
        self._wan_enrich_inflight: Set[str] = set()
        self._wan_enrich_done: Set[str] = set()
        self._packet_dialog: Optional[PacketAnalyzerDialog] = None
        self._packet_dock_layout: Optional[QVBoxLayout] = None
        self._geo_attack_hits: List[Dict[str, Any]] = []
        self._geo_alarm_flash_state: bool = False
        self._geo_alarm_cycle_idx: int = 0
        self._geo_db_sync_inflight: bool = False
        self._bastion_toggle_busy: bool = False
        self._snapshot_history: deque = deque(maxlen=90)
        self._frozen_mode: bool = False
        self._watchlist_ips: Set[str] = {
            normalize_history_ip(x) for x in (self._get_map_setting("gibson_watchlist_ips", []) or []) if normalize_history_ip(x)
        }
        self.telemetry.set_watchlist_ips(self._watchlist_ips)
        self._ip_hist_cache: Dict[Tuple[Any, ...], Tuple[List[Dict[str, Any]], float, float, str]] = {}
        self._crit_cycle_idx: int = 0
        self._geo_alarm_timer = QTimer(self) if HAS_PYQT6 else None
        if self._geo_alarm_timer is not None:
            self._geo_alarm_timer.setInterval(480)
            self._geo_alarm_timer.timeout.connect(self._on_geo_alarm_flash_tick)
        self._live_poll_timer = QTimer(self) if HAS_PYQT6 else None
        if self._live_poll_timer is not None:
            self._live_poll_timer.setInterval(1000)
            self._live_poll_timer.timeout.connect(self._on_live_poll_tick)

        self._init_ui()
        if HAS_PYQT6:
            self.snapshot_ready.connect(self._on_snapshot_ready)
            self.whois_finished.connect(self._on_whois_finished)
            self.trace_hop_received.connect(self._on_trace_hop_received)
            self.bastion_toggle_finished.connect(self._on_bastion_toggle_finished)
            self.action_result_ready.connect(self._on_action_result_ready)
            self.deep_dossier_ready.connect(self._on_deep_dossier_ready)
            self.trace_ptr_updated.connect(self._on_trace_ptr_updated)
            self.trace_finished.connect(self._on_trace_finished)
            self.wan_enriched.connect(self._on_wan_enriched)
            self.geo_lookup_finished.connect(self._on_geo_lookup_finished)
            self.geo_block_finished.connect(self._on_geo_block_finished)
            self.attack_check_progress.connect(self._on_attack_check_progress)
            self.attack_check_finished.connect(self._on_attack_check_finished)
            self.geo_db_synced.connect(self._on_geo_db_synced)
            app_inst = QApplication.instance()
            if app_inst:
                app_inst.aboutToQuit.connect(self._cleanup_on_quit)
            # Defer Geo Blocker table population until first background snapshot or tab activation
            self._geo_table_dirty = True
            if self._last_attack_report is not None:
                self._populate_attack_table(self._last_attack_report)

    def _get_map_setting(self, key: str, default: Any = None) -> Any:
        profs = getattr(self.main_win, "profiles", None)
        if profs is not None and hasattr(profs, "get_setting"):
            try:
                return profs.get_setting(key, default)
            except Exception:
                pass
        return default

    def _set_map_setting(self, key: str, value: Any) -> None:
        profs = getattr(self.main_win, "profiles", None)
        if profs is not None and hasattr(profs, "update_settings"):
            try:
                profs.update_settings({key: value})
            except Exception:
                pass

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
        row1.setSpacing(6)

        lbl_title = QLabel("🏙️ GIBSON 3D")
        lbl_title.setStyleSheet("font-size: 13px; font-weight: bold; color: #38bdf8;")
        row1.addWidget(lbl_title)

        self.lbl_hud_stats = QLabel("Loading telemetry...")
        self.lbl_hud_stats.setProperty("class", "subtitle-text")
        self.lbl_hud_stats.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        self.lbl_hud_stats.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        row1.addWidget(self.lbl_hud_stats, stretch=1)

        self.btn_geo_alarm = QPushButton("🚨 GEO-ATTACK: 0")
        self.btn_geo_alarm.setVisible(False)
        self.btn_geo_alarm.setToolTip("Geo-Attack Database IP Alert: Click to inspect and focus offending IP on the 3D Map.")
        self.btn_geo_alarm.clicked.connect(self._on_click_geo_attack_alarm)
        row1.addWidget(self.btn_geo_alarm)

        self.btn_scan_mode = QPushButton("🔒 Manual Only")
        self.btn_scan_mode.setCheckable(False)
        self.btn_scan_mode.setEnabled(False)
        self.btn_scan_mode.setToolTip(
            "Strict Manual Scan Policy: WHOIS, Traceroute, GeoIP, and feed downloads NEVER run automatically on click or refresh."
        )
        row1.addWidget(self.btn_scan_mode)

        self.btn_scan_target = QPushButton("🎯 Scan Target IP")
        self.btn_scan_target.setToolTip(
            "Manually run WHOIS / Traceroute for the selected or entered Target IP (no automatic scans are sent)"
        )
        self._scan_target_menu = QMenu(self.btn_scan_target)
        self._scan_target_menu.aboutToShow.connect(self._populate_scan_target_menu)
        self.btn_scan_target.setMenu(self._scan_target_menu)
        row1.addWidget(self.btn_scan_target)

        self._sync_manual_scan_controls()

        self.btn_snapshot = QPushButton("📸 Export")
        self.btn_snapshot.setToolTip("Export a 3D Viewport PNG image or Digital Twin JSON telemetry snapshot")
        snap_menu = QMenu(self.btn_snapshot)
        snap_menu.addAction("🖼️ Save 3D Viewport PNG...", self._export_viewport_png)
        snap_menu.addAction("📄 Export Digital Twin JSON...", self._export_snapshot_json)
        snap_menu.addAction("📝 Export Incident Brief (MD)...", self._export_triage_brief_md)
        self.btn_snapshot.setMenu(snap_menu)
        row1.addWidget(self.btn_snapshot)

        self.btn_bastion = QPushButton("🛡️ Bastion")
        self.btn_bastion.setToolTip("Toggle AegisChameleon Financial Bastion zero-trust isolation")
        self.btn_bastion.clicked.connect(self._toggle_financial_bastion)
        row1.addWidget(self.btn_bastion)

        self.btn_refresh = QPushButton("🔄 Sync")
        self.btn_refresh.setToolTip("Force immediate live socket & telemetry sync")
        self.btn_refresh.clicked.connect(lambda: self.refresh(force_poll=True))
        row1.addWidget(self.btn_refresh)
        cmd_lay.addLayout(row1)

        row2 = QHBoxLayout()
        row2.setSpacing(6)

        # Traffic Lens Filters (ALL / OUT / IN / INSIDE / THREATS / C2 / CLEARTEXT / EXPOSED)
        self.lens_buttons: Dict[str, QPushButton] = {}
        for lens_id, lbl in (
            ("ALL", "🌐 All"),
            ("OUTBOUND", "↗ Out"),
            ("INBOUND", "↙ In"),
            ("INTERNAL", "🔁 Inside"),
            ("THREATS", "🚨 Threats"),
            ("C2_EXFIL", "⚡ C2/Exfil"),
            ("CLEARTEXT", "🔓 Cleartext"),
            ("EXPOSED", "🧱 Exposed"),
        ):
            btn = QPushButton(lbl)
            btn.setCheckable(True)
            btn.setChecked(lens_id == "ALL")
            btn.clicked.connect(lambda _, lid=lens_id: self._set_lens(lid))
            self.lens_buttons[lens_id] = btn
            row2.addWidget(btn)

        self.search_input = QLineEdit()
        self.search_input.setMinimumWidth(140)
        self.search_input.setPlaceholderText("Locate PID, app, IP, port, org, alert...")
        self.search_input.setClearButtonEnabled(True)
        self._search_debounce = bind_debounced_search(
            self.search_input, lambda: self._on_search_changed(self.search_input.text()), delay_ms=150
        )
        self.search_input.returnPressed.connect(self._jump_to_first_match)
        row2.addWidget(self.search_input, stretch=1)
        cmd_lay.addLayout(row2)

        row3 = QHBoxLayout()
        row3.setSpacing(6)

        self.combo_zone = QComboBox()
        self.combo_zone.setMinimumWidth(96)
        self.combo_zone.setToolTip("Isolate a spatial cyber-city zone")
        self.combo_zone.addItem("🗺️ All Zones", "ALL")
        self.combo_zone.addItem("🏙️ Inside Core", "INSIDE")
        self.combo_zone.addItem("🧱 Perimeter", "PERIMETER")
        self.combo_zone.addItem("🌐 LAN / WAN", "OUTSIDE")
        self.combo_zone.activated.connect(self._on_zone_filter_changed)
        row3.addWidget(self.combo_zone)

        self.combo_camera = QComboBox()
        self.combo_camera.setMinimumWidth(124)
        self.combo_camera.addItem("🎥 Gibson Flyover", "flyover")
        self.combo_camera.addItem("🛰️ Orbital 3D", "orbital")
        self.combo_camera.addItem("🧱 Perimeter Wall", "perimeter")
        self.combo_camera.addItem("📡 Top-Down Radar", "topdown")
        self.combo_camera.addItem("🏙️ Street Skyline", "street")
        self.combo_camera.activated.connect(self._on_camera_preset)
        row3.addWidget(self.combo_camera)

        self.btn_flyover = QPushButton("🎥 Flyover")
        self.btn_flyover.setCheckable(True)
        self.btn_flyover.setChecked(True)
        self.btn_flyover.setToolTip("Toggle automatic Gibson orbital flyover autopilot (Space)")
        self.btn_flyover.clicked.connect(self._toggle_flyover)
        repolish_widget(self.btn_flyover, "suggested-action")
        row3.addWidget(self.btn_flyover)

        self.btn_reset_map = QPushButton("↺ Reset Map")
        self.btn_reset_map.setToolTip("Reset map camera, filters, search, blast radius, and selection to default view (R / Home)")
        self.btn_reset_map.clicked.connect(self.reset_map)
        row3.addWidget(self.btn_reset_map)

        self.btn_blast = QPushButton("💥 Blast")
        self.btn_blast.setCheckable(True)
        self.btn_blast.setToolTip("Highlight the full inside+outside causal web of the selected skyscraper/IP (B)")
        self.btn_blast.toggled.connect(self._on_blast_toggled)
        row3.addWidget(self.btn_blast)

        self.btn_world_map = QPushButton("🌍 World Map")
        self.btn_world_map.setCheckable(True)
        self.btn_world_map.setChecked(self._world_map_visible)
        self.btn_world_map.setToolTip("Show/Hide the top-right Origin World Map HUD overlay (G)")
        self.btn_world_map.toggled.connect(self._on_toggle_world_map_overlay)
        repolish_widget(self.btn_world_map, "suggested-action" if self._world_map_visible else "")
        row3.addWidget(self.btn_world_map)

        self.btn_geo_attacks = QPushButton("🛡️ Geo & Attacks")
        self.btn_geo_attacks.setToolTip("Open Geolocation IP Blocker (Most → Least Dangerous) & Known-Network Attack Checker")
        self.btn_geo_attacks.clicked.connect(lambda: self._open_geo_attacks_tab(0))
        row3.addWidget(self.btn_geo_attacks)

        self.btn_freeze = QPushButton("⏸ Freeze")
        self.btn_freeze.setCheckable(True)
        self.btn_freeze.setToolTip("Freeze live updates & scrub backward through recent snapshots (Time-Machine)")
        self.btn_freeze.toggled.connect(self._on_toggle_freeze)
        row3.addWidget(self.btn_freeze)

        self.slider_timeline = QSlider(Qt.Orientation.Horizontal)
        self.slider_timeline.setRange(0, 0)
        self.slider_timeline.setMaximumWidth(130)
        self.slider_timeline.setVisible(False)
        self.slider_timeline.setToolTip("Scrub recent in-memory Gibson snapshots (oldest → newest)")
        self.slider_timeline.valueChanged.connect(self._on_timeline_scrub)
        row3.addWidget(self.slider_timeline)

        self.btn_next_threat = QPushButton("⏭ Threat")
        self.btn_next_threat.setToolTip("Dive camera to the next elevated/infected threat node (N / P)")
        self.btn_next_threat.clicked.connect(lambda: self._cycle_threat_node(1))
        row3.addWidget(self.btn_next_threat)
        row3.addStretch(1)

        cmd_lay.addLayout(row3)
        root.addWidget(cmd_card)

        # ── Main Splitter: 3D Gibson Canvas + Right Kinetic Inspector ────
        splitter = QSplitter(Qt.Orientation.Horizontal)

        self.canvas = GibsonCity3DWidget(self)
        self.canvas.ip_block_checker = self._is_ip_currently_blocked
        self.canvas.telemetry_ip_checker = self._is_ip_synced_telemetry
        self.canvas.telemetry_ip_set_provider = self._get_synced_telemetry_ip_set
        self.canvas.set_world_map_visible(self._world_map_visible)
        self.canvas.set_ip_visibility_filters(
            bool(self._get_map_setting("gibson_hide_blocked_ips", False)),
            str(self._get_map_setting("gibson_hide_ip_window", "none") or "none"),
            emit_signal=False,
            hide_telemetry=bool(self._get_map_setting("gibson_hide_telemetry_ips", False)),
        )
        self.canvas.ip_filter_changed.connect(self._on_ip_filter_changed)
        self.canvas.telemetry_filter_changed.connect(self._on_telemetry_filter_changed)
        if self.canvas.world_map_overlay is not None:
            wm = self.canvas.world_map_overlay
            wm.set_manual_mode(self._world_map_manual_only)
            wm.check_ip_requested.connect(lambda ip: self.check_ip_in_world_map(ip, ensure_visible=True))
            wm.manual_mode_toggled.connect(self._on_world_map_manual_mode_toggled)
            wm.manual_country_assign_requested.connect(self._on_world_map_assign_country)
            wm.manual_country_clear_requested.connect(self._on_world_map_clear_override)
            wm.country_inspect_requested.connect(self._on_world_map_country_clicked)
        self.canvas.node_selected.connect(self._on_canvas_node_selected)
        self.canvas.edge_selected.connect(self._on_canvas_edge_selected)
        self.canvas.node_activated.connect(self._on_node_activated)
        self.canvas.camera_flyover_changed.connect(self._on_canvas_flyover_changed)
        self.canvas.context_action_requested.connect(self._on_canvas_context_action)
        splitter.addWidget(self.canvas)

        # Right Kinetic Command & Telemetry Drawer
        drawer = QFrame()
        drawer.setProperty("class", "stat-card")
        drawer.setMinimumWidth(350)
        drawer.setMaximumWidth(510)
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

        self.lbl_deep_status = QLabel("Click any building, service, or IP to inspect PIDs, open files, DLLs & services.")
        self.lbl_deep_status.setStyleSheet(
            "font-family: 'Consolas', monospace; font-size: 10px; color: #38bdf8; "
            "background: rgba(14, 165, 233, 24); border: 1px solid rgba(56, 189, 248, 80); "
            "border-radius: 4px; padding: 3px 6px;"
        )
        self.lbl_deep_status.setWordWrap(True)
        ti_lay.addWidget(self.lbl_deep_status)

        self.insp_tabs = QTabWidget()

        # Sub-tab A: Quick Dossier Summary
        sub_overview = QWidget()
        so_lay = QVBoxLayout(sub_overview)
        so_lay.setContentsMargins(0, 4, 0, 0)
        so_lay.setSpacing(4)
        self.txt_inspector = QTextEdit()
        self.txt_inspector.setReadOnly(True)
        self.txt_inspector.setStyleSheet("font-family: 'Consolas', monospace; font-size: 11px;")
        so_lay.addWidget(self.txt_inspector, stretch=1)
        self.insp_tabs.addTab(sub_overview, "📋 Dossier")

        # Sub-tab B: Live PIDs, Open Files, DLLs & Audit History
        sub_files = QWidget()
        sf_lay = QVBoxLayout(sub_files)
        sf_lay.setContentsMargins(0, 4, 0, 0)
        sf_lay.setSpacing(4)
        sf_bar = QHBoxLayout()
        sf_bar.setSpacing(4)
        self.edit_deep_filter = QLineEdit()
        self.edit_deep_filter.setPlaceholderText("Filter PID, file, DLL, cmdline...")
        self.edit_deep_filter.setClearButtonEnabled(True)
        self.edit_deep_filter.textChanged.connect(lambda _t: self._render_deep_dossier_views())
        sf_bar.addWidget(self.edit_deep_filter, stretch=1)
        self.btn_deep_refresh = QPushButton("🔄 Live")
        self.btn_deep_refresh.setToolTip("Re-scan live open files, DLLs, CPU/RAM, cmdline & SHA-256 for this target")
        self.btn_deep_refresh.clicked.connect(lambda: self._refresh_current_deep_dossier(force=True))
        sf_bar.addWidget(self.btn_deep_refresh)
        self.btn_deep_copy = QPushButton("📋 Copy")
        self.btn_deep_copy.setToolTip("Copy full forensic dossier (IPs, services, PIDs, files, DLLs) to clipboard")
        self.btn_deep_copy.clicked.connect(self._copy_full_deep_dossier)
        sf_bar.addWidget(self.btn_deep_copy)
        sf_lay.addLayout(sf_bar)

        self.tree_deep_files = QTreeWidget()
        self.tree_deep_files.setHeaderLabels(["Item / Process / File", "Details / Sensitivity / Size"])
        self.tree_deep_files.setAlternatingRowColors(True)
        self.tree_deep_files.setUniformRowHeights(False)
        self.tree_deep_files.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.tree_deep_files.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.tree_deep_files.header().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.tree_deep_files.itemDoubleClicked.connect(self._on_deep_tree_double_clicked)
        self.tree_deep_files.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.tree_deep_files.customContextMenuRequested.connect(self._on_deep_tree_context_menu)
        sf_lay.addWidget(self.tree_deep_files, stretch=1)
        self.insp_tabs.addTab(sub_files, "📂 PIDs & Files")

        # Sub-tab C: Services & Port Matrix
        sub_svcs = QWidget()
        ss_lay = QVBoxLayout(sub_svcs)
        ss_lay.setContentsMargins(0, 4, 0, 0)
        ss_lay.setSpacing(4)
        self.tbl_deep_services = QTableWidget(0, 6)
        self.tbl_deep_services.setHorizontalHeaderLabels(["Dir", "Service", "Proto", "Ports", "State / Flows", "App / PID"])
        self.tbl_deep_services.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.tbl_deep_services.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tbl_deep_services.setAlternatingRowColors(True)
        self.tbl_deep_services.setSortingEnabled(True)
        self.tbl_deep_services.verticalHeader().setVisible(False)
        self.tbl_deep_services.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.tbl_deep_services.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.ResizeToContents)
        self.tbl_deep_services.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.tbl_deep_services.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.tbl_deep_services.cellDoubleClicked.connect(self._on_deep_service_double_clicked)
        ss_lay.addWidget(self.tbl_deep_services, stretch=1)
        self.insp_tabs.addTab(sub_svcs, "🔌 Services")

        ti_lay.addWidget(self.insp_tabs, stretch=1)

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
        self.list_entities.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.list_entities.customContextMenuRequested.connect(self._on_directory_context_menu)
        tm_lay.addWidget(self.list_entities, stretch=1)

        lbl_ev = QLabel("⚡ Live Gibson Security Feed (click incident to locate):")
        lbl_ev.setStyleSheet("font-weight: bold; font-size: 12px;")
        tm_lay.addWidget(lbl_ev)

        self.list_events = QListWidget()
        self.list_events.setMaximumHeight(165)
        self.list_events.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.list_events.itemClicked.connect(self._on_event_clicked)
        self.list_events.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.list_events.customContextMenuRequested.connect(self._on_feed_context_menu)
        tm_lay.addWidget(self.list_events)

        self.drawer_tabs.addTab(tab_matrix, "📡 Directory")

        # Tab 3: IP WHOIS Lookup & Live 3D Traceroute
        self.drawer_tabs.addTab(self._build_whois_trace_tab(), "🌐 WHOIS & Trace")

        # Tab 4: Geolocation IP Blocker & Known-Network Attack-Origin Checker
        self.drawer_tabs.addTab(self._build_geo_attacks_tab(), "🌍 Geo & Attacks")
        self.drawer_tabs.currentChanged.connect(self._on_geo_tab_visibility_changed)

        # Tab 5: 167 Forensics IP Packet & Wire Analyzer
        tab_packets = QWidget()
        self._packet_dock_layout = QVBoxLayout(tab_packets)
        self._packet_dock_layout.setContentsMargins(0, 0, 0, 0)
        self.packet_widget = PacketAnalyzerWidget(main_win=self.main_win, parent=tab_packets)
        self.packet_widget.capture_state_changed.connect(self._on_packet_capture_state_changed)
        self.packet_widget.summary_updated.connect(self._on_packet_summary_updated)
        self.packet_widget.pop_out_toggled.connect(self._on_toggle_packet_popout)
        self._packet_dock_layout.addWidget(self.packet_widget)
        self.telemetry.packet_tap_provider = self.packet_widget.get_live_tap_snapshot
        self.drawer_tabs.addTab(tab_packets, "🔬 167 Forensics")

        d_lay.addWidget(self.drawer_tabs)
        splitter.addWidget(drawer)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)

        root.addWidget(splitter, stretch=1)

    def _build_whois_trace_tab(self) -> QWidget:
        tab = QWidget()
        lay = QVBoxLayout(tab)
        lay.setSpacing(7)

        lbl_hdr = QLabel("IP WHOIS & 3D Route Trace:")
        lbl_hdr.setStyleSheet("font-weight: bold; font-size: 12px; color: #38bdf8;")
        lay.addWidget(lbl_hdr)

        self.intel_ip_input = QLineEdit()
        self.intel_ip_input.setPlaceholderText("Enter target IPv4 / IPv6 (e.g. 8.8.8.8, 1.1.1.1) — manual scan only...")
        self.intel_ip_input.setClearButtonEnabled(True)
        self.intel_ip_input.textChanged.connect(self._sync_intel_block_button)
        self.intel_ip_input.returnPressed.connect(self._on_click_focus_intel_ip)
        lay.addWidget(self.intel_ip_input)

        btn_row1 = QHBoxLayout()
        btn_row1.setSpacing(5)
        self.btn_scan_ip = QPushButton("🎯 Scan Target")
        self.btn_scan_ip.setProperty("class", "suggested-action")
        self.btn_scan_ip.setToolTip("Manually scan this target IP (WHOIS + Traceroute on demand)")
        self.btn_scan_ip.clicked.connect(self._on_click_scan_target)
        btn_row1.addWidget(self.btn_scan_ip)

        self.btn_whois = QPushButton("🔍 WHOIS")
        self.btn_whois.setToolTip("Manually query RIR WHOIS & RDAP for target IP")
        self.btn_whois.clicked.connect(self._on_click_whois)
        btn_row1.addWidget(self.btn_whois)

        self.btn_trace = QPushButton("🛰️ Traceroute")
        self.btn_trace.setToolTip("Manually run traceroute and project hops onto the Gibson 3D map")
        self.btn_trace.clicked.connect(self._on_click_traceroute)
        btn_row1.addWidget(self.btn_trace)

        self.btn_trace_stop = QPushButton("⏹")
        self.btn_trace_stop.setFixedWidth(34)
        self.btn_trace_stop.setToolTip("Stop active traceroute")
        self.btn_trace_stop.setEnabled(False)
        self.btn_trace_stop.clicked.connect(lambda: self.stop_traceroute(quiet=False))
        btn_row1.addWidget(self.btn_trace_stop)

        self.btn_trace_clear = QPushButton("🧹")
        self.btn_trace_clear.setFixedWidth(32)
        self.btn_trace_clear.setToolTip("Clear traceroute path from table and 3D map")
        self.btn_trace_clear.clicked.connect(self.clear_traceroute)
        btn_row1.addWidget(self.btn_trace_clear)
        lay.addLayout(btn_row1)

        btn_row2 = QHBoxLayout()
        btn_row2.setSpacing(5)
        self.btn_intel_focus = QPushButton("🎯 Focus 3D")
        self.btn_intel_focus.setToolTip("Fly camera to this IP on the Gibson 3D canvas")
        self.btn_intel_focus.clicked.connect(self._on_click_focus_intel_ip)
        btn_row2.addWidget(self.btn_intel_focus)

        self.btn_world_map_check = QPushButton("🌍 World Map")
        self.btn_world_map_check.setToolTip("Check where this IP originates on the top-right World Map")
        self.btn_world_map_check.clicked.connect(self._on_click_world_map_intel_ip)
        btn_row2.addWidget(self.btn_world_map_check)

        self.btn_intel_block = QPushButton("🚫 Block IP")
        self.btn_intel_block.setProperty("class", "destructive-action")
        self.btn_intel_block.clicked.connect(self._on_click_block_intel_ip)
        btn_row2.addWidget(self.btn_intel_block)

        self.btn_whois_raw = QPushButton("📄 Raw")
        self.btn_whois_raw.setCheckable(True)
        self.btn_whois_raw.setToolTip("Toggle between structured WHOIS summary and raw RIR record")
        self.btn_whois_raw.toggled.connect(lambda _: self._render_whois_text())
        btn_row2.addWidget(self.btn_whois_raw)
        lay.addLayout(btn_row2)

        opt_row = QHBoxLayout()
        opt_row.setSpacing(8)
        self.chk_manual_scan_only = QCheckBox("Skip auto-scan (Manual only)")
        self.chk_manual_scan_only.setChecked(self._manual_scan_only)
        self.chk_manual_scan_only.setToolTip(
            "When enabled (recommended), clicking or double-clicking a host skips automatic WHOIS/Traceroute scans."
        )
        self.chk_manual_scan_only.toggled.connect(self._on_toggle_manual_scan_only)
        opt_row.addWidget(self.chk_manual_scan_only)

        self.chk_resolve_ptr = QCheckBox("Resolve PTR DNS")
        self.chk_resolve_ptr.setChecked(self._trace_resolve_ptr)
        self.chk_resolve_ptr.setToolTip(
            "Optional reverse-DNS PTR lookups during manual WHOIS and Traceroute hops (unchecked by default to minimize DNS traffic)."
        )
        self.chk_resolve_ptr.toggled.connect(self._on_toggle_resolve_ptr)
        opt_row.addWidget(self.chk_resolve_ptr)
        opt_row.addStretch(1)
        lay.addLayout(opt_row)

        self.lbl_whois_status = QLabel("Manual mode active: auto-scans skipped. Select a host or enter an IP, then click Scan / WHOIS.")
        self.lbl_whois_status.setProperty("class", "subtitle-text")
        self.lbl_whois_status.setStyleSheet("font-size: 11px;")
        self.lbl_whois_status.setWordWrap(True)
        lay.addWidget(self.lbl_whois_status)

        self.txt_whois_summary = QTextEdit()
        self.txt_whois_summary.setReadOnly(True)
        self.txt_whois_summary.setMinimumHeight(135)
        self.txt_whois_summary.setMaximumHeight(195)
        self.txt_whois_summary.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10.5px;")
        self.txt_whois_summary.setPlainText("WHOIS output will appear here.")
        lay.addWidget(self.txt_whois_summary)

        self.lbl_trace_status = QLabel("🛰️ Traceroute idle.")
        self.lbl_trace_status.setProperty("class", "subtitle-text")
        self.lbl_trace_status.setStyleSheet("font-size: 11px; font-weight: bold;")
        self.lbl_trace_status.setWordWrap(True)
        lay.addWidget(self.lbl_trace_status)

        self.trace_table = QTableWidget(0, 4)
        self.trace_table.setHorizontalHeaderLabels(["#", "Hop IP", "RTT", "Scope / Host"])
        vh = self.trace_table.verticalHeader()
        if vh:
            vh.setVisible(False)
            vh.setDefaultSectionSize(22)
        self.trace_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.trace_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.trace_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10.5px;")
        hdr = self.trace_table.horizontalHeader()
        if hdr:
            hdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
            hdr.resizeSection(0, 34)
            hdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
            hdr.resizeSection(1, 118)
            hdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
            hdr.resizeSection(2, 62)
            hdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.trace_table.cellDoubleClicked.connect(self._on_trace_hop_double_clicked)
        self.trace_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.trace_table.customContextMenuRequested.connect(self._on_trace_context_menu)
        lay.addWidget(self.trace_table, stretch=1)

        lbl_hint = QLabel("Tip: Double-click a hop to select it as Target IP (auto-scan skipped); click WHOIS or Scan Target manually.")
        lbl_hint.setProperty("class", "subtitle-text")
        lbl_hint.setStyleSheet("font-size: 10px;")
        lay.addWidget(lbl_hint)

        return tab

    def _build_geo_attacks_tab(self) -> QWidget:
        """Builds Right-Panel Tab 4: Geolocation IP Blocker (Most→Least Dangerous) & Known-Network Attack Checker."""
        tab = QWidget()
        root = QVBoxLayout(tab)
        root.setContentsMargins(2, 4, 2, 2)
        root.setSpacing(6)

        self.geo_subtabs = QTabWidget()

        # ── Sub-Tab 0: Geolocation IP Blocker (Most Dangerous -> Least Dangerous) ──
        tab_blk = QWidget()
        bl_lay = QVBoxLayout(tab_blk)
        bl_lay.setSpacing(6)

        lbl_b_hdr = QLabel("🛡️ Geolocation IP Blocker (Most → Least Dangerous):")
        lbl_b_hdr.setStyleSheet("font-weight: bold; font-size: 11.5px; color: #38bdf8;")
        lbl_b_hdr.setWordWrap(True)
        bl_lay.addWidget(lbl_b_hdr)

        flt_row = QHBoxLayout()
        flt_row.setSpacing(5)
        self.geo_search_input = QLineEdit()
        self.geo_search_input.setPlaceholderText("Filter country, code, region...")
        self.geo_search_input.setClearButtonEnabled(True)
        self._geo_search_debounce = bind_debounced_search(
            self.geo_search_input, self._populate_geo_blocker_table, delay_ms=150
        )
        flt_row.addWidget(self.geo_search_input, stretch=1)

        self.combo_geo_filter = QComboBox()
        self.combo_geo_filter.addItem("🔥 Dangerous → Safe (All)", "ALL")
        self.combo_geo_filter.addItem("🚨 Critical & High (≥62)", "HIGH")
        self.combo_geo_filter.addItem("⚡ Active on Host / Attacks", "ACTIVE")
        self.combo_geo_filter.addItem("🚫 Geo-Blocked Only", "BLOCKED")
        self.combo_geo_filter.activated.connect(lambda _: self._populate_geo_blocker_table())
        flt_row.addWidget(self.combo_geo_filter)

        self.btn_geo_refresh = QPushButton("🔄")
        self.btn_geo_refresh.setFixedWidth(30)
        self.btn_geo_refresh.setToolTip("Refresh geolocation danger ranking & firewall block state")
        self.btn_geo_refresh.clicked.connect(self._refresh_geo_blocker_table)
        flt_row.addWidget(self.btn_geo_refresh)
        bl_lay.addLayout(flt_row)

        self.geo_table = QTableWidget(0, 4)
        self.geo_table.setHorizontalHeaderLabels(["Danger", "Geolocation", "Hits/IPs", "Status"])
        gvh = self.geo_table.verticalHeader()
        if gvh:
            gvh.setVisible(False)
            gvh.setDefaultSectionSize(23)
        self.geo_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.geo_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.geo_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.geo_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10.5px;")
        ghdr = self.geo_table.horizontalHeader()
        if ghdr:
            ghdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
            ghdr.resizeSection(0, 74)
            ghdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
            ghdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
            ghdr.resizeSection(2, 78)
            ghdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Fixed)
            ghdr.resizeSection(3, 84)
        self.geo_table.itemSelectionChanged.connect(self._on_geo_row_selected)
        self.geo_table.cellDoubleClicked.connect(lambda r, _c: self._pin_geo_row_to_world_map(r, allow_network=False))
        bl_lay.addWidget(self.geo_table, stretch=1)

        self.lbl_geo_status = QLabel("Sorted descending: most dangerous attack-origin geolocations at top.")
        self.lbl_geo_status.setProperty("class", "subtitle-text")
        self.lbl_geo_status.setStyleSheet("font-size: 10.5px;")
        self.lbl_geo_status.setWordWrap(True)
        bl_lay.addWidget(self.lbl_geo_status)

        self.txt_geo_detail = QTextEdit()
        self.txt_geo_detail.setReadOnly(True)
        self.txt_geo_detail.setMaximumHeight(92)
        self.txt_geo_detail.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.txt_geo_detail.setPlainText("Select a geolocation row above to inspect risk breakdown and block options.")
        bl_lay.addWidget(self.txt_geo_detail)

        gbtn_r1 = QHBoxLayout()
        gbtn_r1.setSpacing(5)
        self.btn_geo_pin_world = QPushButton("🌍 World Map")
        self.btn_geo_pin_world.setToolTip("Highlight selected geolocation on the top-right World Map")
        self.btn_geo_pin_world.clicked.connect(self._on_click_geo_pin_world)
        gbtn_r1.addWidget(self.btn_geo_pin_world)

        self.btn_geo_block_cidrs = QPushButton("🚫 Block Geo CIDRs")
        self.btn_geo_block_cidrs.setProperty("class", "destructive-action")
        self.btn_geo_block_cidrs.setToolTip("Download official RIR CIDR ranges for this country and block them in Windows Firewall")
        self.btn_geo_block_cidrs.clicked.connect(self._on_click_block_geo_cidrs)
        gbtn_r1.addWidget(self.btn_geo_block_cidrs)

        self.btn_geo_unblock = QPushButton("🟢 Unblock Geo")
        self.btn_geo_unblock.setProperty("class", "suggested-action")
        self.btn_geo_unblock.setToolTip("Remove all Crazy Alchemy 27 Geo-Block firewall rules for this country")
        self.btn_geo_unblock.clicked.connect(self._on_click_unblock_geo)
        gbtn_r1.addWidget(self.btn_geo_unblock)
        bl_lay.addLayout(gbtn_r1)

        gbtn_r2 = QHBoxLayout()
        gbtn_r2.setSpacing(5)
        self.btn_geo_block_observed = QPushButton("⚡ Block Threat IPs in Geo")
        self.btn_geo_block_observed.setToolTip("Immediately block active/attacking IPs observed from this geolocation")
        self.btn_geo_block_observed.clicked.connect(self._on_click_block_geo_observed)
        gbtn_r2.addWidget(self.btn_geo_block_observed)

        self.btn_geo_block_top_crit = QPushButton("🛡️ Block Top Critical Geos")
        self.btn_geo_block_top_crit.setToolTip("Block highest-danger critical geolocations (with confirmation)")
        self.btn_geo_block_top_crit.clicked.connect(self._on_click_block_top_critical_geos)
        gbtn_r2.addWidget(self.btn_geo_block_top_crit)
        bl_lay.addLayout(gbtn_r2)

        self.geo_subtabs.addTab(tab_blk, "🚫 Geo Blocker")

        # ── Sub-Tab 1: Known-Network Attack-Origin Checker ("Try Harder") ──
        tab_atk = QWidget()
        ak_lay = QVBoxLayout(tab_atk)
        ak_lay.setSpacing(6)

        lbl_a_hdr = QLabel("🔥 Attack-Origin Checker (Known Networks):")
        lbl_a_hdr.setStyleSheet("font-weight: bold; font-size: 11.5px; color: #fb7185;")
        ak_lay.addWidget(lbl_a_hdr)

        self.combo_attack_scope = QComboBox()
        self.combo_attack_scope.addItem("🌐 All Known Networks (Local + Global Sensors)", "ALL")
        self.combo_attack_scope.addItem("💻 This Host & Local Subnets (TrapNet/Mirage/FW)", "LOCAL")
        self.combo_attack_scope.addItem("🔑 SSH & Remote Access Nets (:22/:23/:3389)", "SSH_RDP")
        self.combo_attack_scope.addItem("🤖 Botnet C2 & Malware Nets (Feodo/Beacons)", "BOTNET_C2")
        self.combo_attack_scope.addItem("🧱 Web & Login Brute-Force Portals", "BRUTEFORCE")
        self.combo_attack_scope.addItem("🎯 Custom Network / CIDR / Keyword", "CUSTOM")
        ak_lay.addWidget(self.combo_attack_scope)

        self.attack_custom_input = QLineEdit()
        self.attack_custom_input.setPlaceholderText("Optional filter: CIDR (e.g. 192.168.1.0/24), IP, or vector...")
        self.attack_custom_input.setClearButtonEnabled(True)
        ak_lay.addWidget(self.attack_custom_input)

        ak_opt_row = QHBoxLayout()
        ak_opt_row.setSpacing(6)
        self.chk_attack_deep = QCheckBox("Try Harder (Multi-Feed + RDAP/WHOIS Fallback)")
        self.chk_attack_deep.setChecked(True)
        self.chk_attack_deep.setToolTip(
            "Queries SANS ISC DShield, Abuse.ch Feodo Tracker, Blocklist.de + local shields, "
            "then falls back to RDAP/WHOIS for any unresolved attacker IPs."
        )
        ak_opt_row.addWidget(self.chk_attack_deep, stretch=1)

        self.btn_sync_global_feeds = QPushButton("⚔️ Sync Global Feeds")
        self.btn_sync_global_feeds.setToolTip(
            "Download SANS DShield, Abuse.ch Feodo C2, and Blocklist.de global threats for display (manual block only)"
        )
        self.btn_sync_global_feeds.clicked.connect(self._trigger_geo_attack_db_sync)
        ak_opt_row.addWidget(self.btn_sync_global_feeds)

        self.btn_run_attack_check = QPushButton("🔥 Check Attacks")
        self.btn_run_attack_check.setProperty("class", "suggested-action")
        self.btn_run_attack_check.clicked.connect(self._on_click_run_attack_check)
        ak_opt_row.addWidget(self.btn_run_attack_check)
        ak_lay.addLayout(ak_opt_row)

        self.lbl_attack_status = QLabel("Click '🔥 Check Attacks' to analyze which geolocations originate the most attacks.")
        self.lbl_attack_status.setProperty("class", "subtitle-text")
        self.lbl_attack_status.setStyleSheet("font-size: 10.5px;")
        self.lbl_attack_status.setWordWrap(True)
        ak_lay.addWidget(self.lbl_attack_status)

        self.attack_table = QTableWidget(0, 4)
        self.attack_table.setHorizontalHeaderLabels(["Geolocation", "Attacks", "IPs", "Targeted Nets / Feeds"])
        avh = self.attack_table.verticalHeader()
        if avh:
            avh.setVisible(False)
            avh.setDefaultSectionSize(23)
        self.attack_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.attack_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.attack_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.attack_table.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10.5px;")
        ahdr = self.attack_table.horizontalHeader()
        if ahdr:
            ahdr.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
            ahdr.resizeSection(0, 145)
            ahdr.setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
            ahdr.resizeSection(1, 78)
            ahdr.setSectionResizeMode(2, QHeaderView.ResizeMode.Fixed)
            ahdr.resizeSection(2, 48)
            ahdr.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.attack_table.itemSelectionChanged.connect(self._on_attack_row_selected)
        self.attack_table.cellDoubleClicked.connect(lambda r, _c: self._inspect_attack_row_in_world_map(r, allow_network=False))
        self.attack_table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.attack_table.customContextMenuRequested.connect(self._on_attack_context_menu)
        ak_lay.addWidget(self.attack_table, stretch=1)

        self.txt_attack_detail = QTextEdit()
        self.txt_attack_detail.setReadOnly(True)
        self.txt_attack_detail.setMaximumHeight(95)
        self.txt_attack_detail.setStyleSheet("font-family: 'Consolas', monospace; font-size: 10px;")
        self.txt_attack_detail.setPlainText("Sync global feeds or run Attack Checker to inspect offending IPs and manually block chosen targets.")
        ak_lay.addWidget(self.txt_attack_detail)

        ip_pick_row = QHBoxLayout()
        ip_pick_row.setSpacing(5)
        self.combo_atk_ip = QComboBox()
        self.combo_atk_ip.setToolTip("Select an individual offending IP from this geolocation to inspect or manually block")
        ip_pick_row.addWidget(self.combo_atk_ip, stretch=1)

        self.btn_atk_copy_ip = QPushButton("📋 Copy")
        self.btn_atk_copy_ip.setToolTip("Copy selected offending IP address to clipboard")
        self.btn_atk_copy_ip.clicked.connect(
            lambda: self._copy_text_to_clipboard(str(self.combo_atk_ip.currentData() or ""))
        )
        ip_pick_row.addWidget(self.btn_atk_copy_ip)

        self.btn_atk_block_one = QPushButton("🚫 Block Selected IP")
        self.btn_atk_block_one.setProperty("class", "destructive-action")
        self.btn_atk_block_one.clicked.connect(lambda: self._on_click_block_selected_attack_ip(True))
        ip_pick_row.addWidget(self.btn_atk_block_one)

        self.btn_atk_unblock_one = QPushButton("🟢 Unblock IP")
        self.btn_atk_unblock_one.setProperty("class", "suggested-action")
        self.btn_atk_unblock_one.clicked.connect(lambda: self._on_click_block_selected_attack_ip(False))
        ip_pick_row.addWidget(self.btn_atk_unblock_one)
        ak_lay.addLayout(ip_pick_row)

        abtn_row = QHBoxLayout()
        abtn_row.setSpacing(5)
        self.btn_atk_world_map = QPushButton("🌍 Check Top IP on Map")
        self.btn_atk_world_map.clicked.connect(self._on_click_attack_check_world_map)
        abtn_row.addWidget(self.btn_atk_world_map)

        self.btn_atk_block_ips = QPushButton("🚫 Block Top IPs")
        self.btn_atk_block_ips.setProperty("class", "destructive-action")
        self.btn_atk_block_ips.clicked.connect(self._on_click_block_attack_top_ips)
        abtn_row.addWidget(self.btn_atk_block_ips)

        self.btn_atk_open_blocker = QPushButton("🛡️ Geo Blocker")
        self.btn_atk_open_blocker.clicked.connect(self._on_click_attack_open_geo_blocker)
        abtn_row.addWidget(self.btn_atk_open_blocker)
        ak_lay.addLayout(abtn_row)

        self.geo_subtabs.addTab(tab_atk, "🔥 Attack Checker")
        self.geo_subtabs.currentChanged.connect(self._on_geo_tab_visibility_changed)
        root.addWidget(self.geo_subtabs)
        return tab

    def _is_geo_blocker_visible(self) -> bool:
        if not HAS_PYQT6 or not hasattr(self, "drawer_tabs") or not hasattr(self, "geo_subtabs"):
            return False
        return self.drawer_tabs.currentIndex() == 3 and self.geo_subtabs.currentIndex() == 0

    def _on_geo_tab_visibility_changed(self, *_args):
        if HAS_PYQT6 and hasattr(self, "drawer_tabs") and hasattr(self, "geo_subtabs"):
            if (
                self.drawer_tabs.currentIndex() == 3
                and self.geo_subtabs.currentIndex() == 1
                and getattr(self, "_attack_table_dirty", False)
                and self._last_attack_report is not None
            ):
                self._attack_table_dirty = False
                self._populate_attack_table(self._last_attack_report)
        if not self._is_geo_blocker_visible() or not self._geo_table_dirty:
            return
        if self._geo_ranked_rows:
            self._geo_table_dirty = False
            self._populate_geo_blocker_table()
        else:
            self._refresh_geo_blocker_table()

    # ── Navigation & Focus API ──────────────────────────────────────────

    def _on_live_poll_tick(self):
        if not HAS_PYQT6 or not self.isVisible() or self._frozen_mode:
            return
        if self.main_win is not None:
            if hasattr(self.main_win, "isVisible") and not self.main_win.isVisible():
                return
            if hasattr(self.main_win, "isMinimized") and self.main_win.isMinimized():
                return
        if not bool(self._get_map_setting("auto_refresh", True)):
            return
        with self._refresh_lock:
            if self._refresh_in_flight:
                return
        self.refresh(force_poll=False)

    def set_animation_active(self, active: bool):
        if HAS_PYQT6 and hasattr(self, "canvas"):
            self.canvas.set_animation_active(active)
        if HAS_PYQT6 and getattr(self, "_geo_alarm_timer", None) is not None:
            if not active and self._geo_alarm_timer.isActive():
                self._geo_alarm_timer.stop()
            elif active and self._geo_attack_hits and not self._geo_alarm_timer.isActive():
                self._geo_alarm_timer.start()
        if HAS_PYQT6 and getattr(self, "_live_poll_timer", None) is not None:
            if active and bool(self._get_map_setting("auto_refresh", True)):
                if not self._live_poll_timer.isActive():
                    self._live_poll_timer.start()
            elif not active and self._live_poll_timer.isActive():
                self._live_poll_timer.stop()

    def _cleanup_on_quit(self):
        self.stop_traceroute(quiet=True)
        for tmr_name in ("_live_poll_timer", "_geo_alarm_timer"):
            tmr = getattr(self, tmr_name, None)
            if tmr is not None:
                try:
                    tmr.stop()
                except Exception:
                    pass
        if hasattr(self, "packet_widget") and self.packet_widget is not None:
            try:
                self.packet_widget.stop_capture()
            except Exception:
                pass
        try:
            ex = getattr(self, "_snapshot_executor", None)
            if ex is not None:
                ex.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
        try:
            dex = getattr(self, "_deep_executor", None)
            if dex is not None:
                dex.shutdown(wait=False, cancel_futures=True)
        except Exception:
            pass
        if getattr(self, "_packet_dialog", None) is not None:
            try:
                self._packet_dialog.close()
            except Exception:
                pass

    def closeEvent(self, event):
        self._cleanup_on_quit()
        if HAS_PYQT6:
            super().closeEvent(event)

    def focus_query(self, query: str, lens: Optional[str] = None):
        """Focuses the Gibson 3D Map on a process name, PID, IP, or port."""
        if lens and lens in self.lens_buttons:
            self._set_lens(lens)
        self._pending_focus_query = (query or "").strip()
        if HAS_PYQT6 and hasattr(self, "search_input"):
            self.search_input.setText(self._pending_focus_query)
        if self._snapshot:
            self._jump_to_first_match()
        self.refresh(force_poll=True)

    def _set_lens(self, lens_id: str):
        for k, btn in self.lens_buttons.items():
            btn.setChecked(k == lens_id)
            repolish_widget(btn, "suggested-action" if k == lens_id else "")
        self.canvas.set_traffic_lens(lens_id)

    def _on_zone_filter_changed(self):
        if HAS_PYQT6 and hasattr(self, "combo_zone"):
            zone = self.combo_zone.currentData() or "ALL"
            self.canvas.set_zone_filter(str(zone))

    def _on_search_changed(self, text: str):
        self.canvas.set_search_query(text)

    def _jump_to_first_match(self):
        if not self._snapshot:
            return
        q = self.search_input.text().strip().lower()
        if not q:
            return
        self._pending_focus_query = None
        exact = next(
            (
                n for n in self._snapshot.nodes
                if n.label.lower() == q or str(n.metadata.get("ip", "") or "").lower() == q
            ),
            None,
        )
        if exact is not None:
            self.canvas.focus_node(exact.node_id, dive=True)
            self._on_node_selected(exact.node_id)
            return
        for n in self._snapshot.nodes:
            if self.canvas._node_matches_search(n):
                self.canvas.focus_node(n.node_id, dive=True)
                self._on_node_selected(n.node_id)
                return

    def _on_camera_preset(self):
        preset = self.combo_camera.currentData()
        if preset:
            self.canvas.camera.apply_preset(preset)
            if HAS_PYQT6:
                self.canvas.update()
                if hasattr(self, "btn_flyover"):
                    self._sync_flyover_button(preset == "flyover")

    def _toggle_flyover(self, checked: bool):
        self.canvas.set_flyover_enabled(bool(checked))

    def reset_map(self):
        """Resets camera, traffic lens, zone filter, search, blast radius, selection, and stale trace overlays to default view."""
        if HAS_PYQT6:
            if hasattr(self, "combo_camera"):
                self.combo_camera.setCurrentIndex(0)
            if hasattr(self, "combo_zone"):
                self.combo_zone.setCurrentIndex(0)
            if hasattr(self, "search_input"):
                self.search_input.blockSignals(True)
                self.search_input.clear()
                self.search_input.blockSignals(False)
            if hasattr(self, "btn_blast"):
                self.btn_blast.blockSignals(True)
                self.btn_blast.setChecked(False)
                self.btn_blast.blockSignals(False)
                repolish_widget(self.btn_blast, "")
            for k, btn in self.lens_buttons.items():
                btn.setChecked(k == "ALL")
                repolish_widget(btn, "suggested-action" if k == "ALL" else "")
            if hasattr(self, "drawer_tabs"):
                self.drawer_tabs.setCurrentIndex(0)

        self._pending_focus_query = None
        self.canvas.reset_view_state(clear_completed_trace=True, reset_ip_filters=True)
        self._set_map_setting("gibson_hide_blocked_ips", False)
        self._set_map_setting("gibson_hide_telemetry_ips", False)
        self._set_map_setting("gibson_hide_ip_window", "none")
        self._sync_flyover_button(self.canvas.camera.flyover_enabled)
        if self._snapshot:
            self._populate_directory(self._snapshot)
            self._on_node_selected("core:citadel")

    def _reset_camera(self):
        self.reset_map()

    def _on_canvas_flyover_changed(self, active: bool):
        self._sync_flyover_button(active)

    def _sync_flyover_button(self, active: bool):
        if not HAS_PYQT6 or not hasattr(self, "btn_flyover"):
            return
        self.btn_flyover.blockSignals(True)
        self.btn_flyover.setChecked(bool(active))
        self.btn_flyover.blockSignals(False)
        repolish_widget(self.btn_flyover, "suggested-action" if active else "")

    def _on_blast_toggled(self, checked: bool):
        repolish_widget(self.btn_blast, "suggested-action" if checked else "")
        self.canvas.set_blast_radius(checked)

    def _get_telemetry_shield_instance(self):
        tel_shield = getattr(self.main_win, "telemetry_shield", None)
        if tel_shield is not None:
            return tel_shield
        try:
            from backend.telemetry_shield import get_telemetry_shield
            return get_telemetry_shield(
                fw_core=getattr(self.main_win, "fw_core", None),
                profiles=getattr(self.main_win, "profiles", None),
                fw_logger=getattr(self.main_win, "fw_logger", None),
            )
        except Exception:
            return None

    def _get_synced_telemetry_ip_set(self) -> Set[str]:
        ips: Set[str] = set()
        tel_shield = self._get_telemetry_shield_instance()
        if tel_shield is not None:
            if hasattr(tel_shield, "get_telemetry_ip_set"):
                try:
                    ips.update(tel_shield.get_telemetry_ip_set(include_builtin=True))
                except Exception:
                    pass
            elif hasattr(tel_shield, "search_telemetry_indicators"):
                try:
                    for item in tel_shield.search_telemetry_indicators(kind="ip"):
                        ip_s = str(item.get("indicator") or "").strip()
                        if ip_s:
                            ips.add(ip_s)
                except Exception:
                    pass
        audit_eng = getattr(self.main_win, "enterprise_audit", None)
        if audit_eng is not None and hasattr(audit_eng, "get_telemetry_ips"):
            try:
                ips.update(audit_eng.get_telemetry_ips())
            except Exception:
                pass
        return ips

    def _is_ip_synced_telemetry(self, ip_str: str) -> bool:
        norm_ip = str(ip_str or "").strip().strip("[]")
        if not norm_ip:
            return False
        tel_shield = self._get_telemetry_shield_instance()
        if tel_shield is not None:
            if hasattr(tel_shield, "is_known_telemetry_ip") and tel_shield.is_known_telemetry_ip(norm_ip):
                return True
            try:
                obs_host = tel_shield.get_observed_hostname(norm_ip)
                if obs_host and tel_shield.classify_domain_or_url(obs_host).is_telemetry:
                    return True
            except Exception:
                pass
        audit_eng = getattr(self.main_win, "enterprise_audit", None)
        if audit_eng is not None and hasattr(audit_eng, "get_telemetry_ips"):
            try:
                return norm_ip in audit_eng.get_telemetry_ips()
            except Exception:
                pass
        return False

    def _refresh_after_ip_filter_change(self) -> None:
        if self._snapshot is not None:
            self._populate_directory(self._snapshot)
            if self.canvas.selected_edge_id:
                e_obj = next((e for e in self._snapshot.edges if e.edge_id == self.canvas.selected_edge_id), None)
                if e_obj is None or e_obj.source_id in self.canvas._hidden_node_ids or e_obj.target_id in self.canvas._hidden_node_ids:
                    self.canvas.selected_edge_id = None
                    if self.canvas.blast_radius_active:
                        self.canvas._recompute_blast()
            if self.canvas.selected_node_id and self.canvas.selected_node_id in self.canvas._hidden_node_ids:
                self.canvas._has_user_selection = False
                self._on_node_selected("core:citadel", sync_target=False)
            self._sync_world_map_hotspots()

    def _on_telemetry_filter_changed(self, hide_tel: bool):
        self._set_map_setting("gibson_hide_telemetry_ips", bool(hide_tel))
        self._refresh_after_ip_filter_change()

    def _on_ip_filter_changed(self, hide_blocked: bool, window: str):
        self._set_map_setting("gibson_hide_blocked_ips", bool(hide_blocked))
        self._set_map_setting("gibson_hide_ip_window", str(window or "none"))
        self._refresh_after_ip_filter_change()

    def _on_canvas_context_action(self, action: str, payload: Any):
        data = payload if isinstance(payload, dict) else {}
        if action == "reset_map":
            self.reset_map()
        elif action == "set_preset":
            preset = str(data.get("preset", CyberCamera3D.DEFAULT_PRESET))
            if HAS_PYQT6 and hasattr(self, "combo_camera"):
                idx = self.combo_camera.findData(preset)
                if idx >= 0:
                    self.combo_camera.setCurrentIndex(idx)
            self.canvas.camera.apply_preset(preset)
            self._sync_flyover_button(preset == "flyover")
        elif action == "toggle_blast":
            if HAS_PYQT6 and hasattr(self, "btn_blast"):
                self.btn_blast.setChecked(bool(data.get("enabled", False)))
        elif action == "set_lens":
            lens = str(data.get("lens", "ALL"))
            if lens in self.lens_buttons:
                self._set_lens(lens)
        elif action == "clear_search":
            if HAS_PYQT6 and hasattr(self, "search_input"):
                self.search_input.clear()
        elif action == "scan_ip" and data.get("ip"):
            self.scan_target_ip(str(data["ip"]), include_whois=True, include_traceroute=True, switch_tab=True)
        elif action == "analyze_packets" and data.get("ip"):
            self.analyze_packets_for_ip(str(data["ip"]), switch_tab=True)
        elif action == "check_world_map" and data.get("ip"):
            self.check_ip_in_world_map(str(data["ip"]), ensure_visible=True)
        elif action == "toggle_world_map":
            vis = bool(data.get("visible", not self._world_map_visible))
            if HAS_PYQT6 and hasattr(self, "btn_world_map"):
                self.btn_world_map.setChecked(vis)
            else:
                self._on_toggle_world_map_overlay(vis)
        elif action == "whois_ip" and data.get("ip"):
            self.whois_for_ip(str(data["ip"]), switch_tab=True)
        elif action == "trace_ip" and data.get("ip"):
            self.traceroute_for_ip(str(data["ip"]), switch_tab=True)
        elif action == "block_ip" and data.get("ip"):
            self._action_block_ip(str(data["ip"]), bool(data.get("block", True)))
        elif action == "toggle_app" and data.get("exe_path"):
            self._action_toggle_app(str(data.get("program", "")), str(data["exe_path"]), bool(data.get("allow", True)))
        elif action == "kill_pid" and data.get("pid"):
            self._action_kill_pid(int(data["pid"]))
        elif action == "ghostgate_pid" and data.get("pid"):
            self._action_ghostgate_pid(int(data["pid"]), str(data.get("program", "")))
        elif action == "av_scan" and data.get("exe_path"):
            self._action_av_scan_file(str(data["exe_path"]))
        elif action == "toggle_decoy" and data.get("port"):
            self._action_toggle_decoy(int(data["port"]), str(data.get("label", "Decoy")), bool(data.get("arm", True)))
        elif action == "revoke_lease" and data.get("lease_id"):
            self._action_revoke_lease(str(data["lease_id"]))
        elif action == "audit_ip" and data.get("ip"):
            self._open_ip_in_audit_enterprise(str(data["ip"]))
        elif action == "copy_text":
            self._copy_text_to_clipboard(str(data.get("text", "")))
        elif action == "cycle_threat":
            self._cycle_threat_node(int(data.get("dir", 1) or 1))
        elif action == "export_png":
            self._export_viewport_png()
        elif action == "export_json":
            self._export_snapshot_json()

    def _copy_text_to_clipboard(self, text: str) -> bool:
        val = str(text or "").strip()
        if not val:
            return False
        copied = False
        if HAS_PYQT6:
            app_inst = QApplication.instance()
            if app_inst and app_inst.clipboard():
                app_inst.clipboard().setText(val)
                copied = True
        if not copied:
            try:
                from backend.browser_shield import copy_to_clipboard
                copied = bool(copy_to_clipboard(val))
            except Exception:
                pass
        if HAS_PYQT6 and hasattr(self, "lbl_whois_status"):
            self.lbl_whois_status.setText(f"📋 Copied '{val}' to clipboard.")
        return copied

    def _open_ip_in_audit_enterprise(self, raw_ip: str):
        ip_str = self._normalize_block_target(raw_ip) or str(raw_ip or "").strip()
        if hasattr(self.main_win, "navigate_to"):
            self.main_win.navigate_to("audit")
            audit_pg = self.main_win.pages.get("audit") if isinstance(getattr(self.main_win, "pages", None), dict) else None
            if audit_pg is not None and hasattr(audit_pg, "focus_ip"):
                audit_pg.focus_ip(ip_str)

    def _build_ip_right_click_menu(self, menu: QMenu, ip: str):
        blk = self._is_ip_currently_blocked(ip)
        menu.addAction(f"📋 Copy IP ({ip})", lambda _c=False, t=ip: self._copy_text_to_clipboard(t))
        menu.addAction(f"🎯 Focus on 3D Map ({ip})", lambda _c=False, t=ip: self.canvas.focus_ip_target(t, dive=True))
        menu.addAction(f"🔬 167 Forensics ({ip})", lambda _c=False, t=ip: self.analyze_packets_for_ip(t, switch_tab=True))
        menu.addAction(f"🛡️ Open in Audit Enterprise ({ip})", lambda _c=False, t=ip: self._open_ip_in_audit_enterprise(t))
        menu.addAction(f"🔍 Manual WHOIS ({ip})", lambda _c=False, t=ip: self.whois_for_ip(t, switch_tab=True))
        menu.addAction(
            f"🟢 Unblock {ip}" if blk else f"🚫 Block {ip}",
            lambda _c=False, t=ip, do_blk=(not blk): self._action_block_ip(t, do_blk),
        )

    def _on_directory_context_menu(self, pos):
        if not HAS_PYQT6 or not self._snapshot:
            return
        item = self.list_entities.itemAt(pos)
        if not item:
            return
        nid = item.data(Qt.ItemDataRole.UserRole)
        if not nid:
            return
        node = next((n for n in self._snapshot.nodes if n.node_id == nid), None)
        if node is None:
            return
        menu = QMenu(self)
        if node.kind == "remote_host":
            ip = str(node.metadata.get("ip", "") or node.label)
            self._build_ip_right_click_menu(menu, ip)
        else:
            menu.addAction(f"📋 Copy '{node.label}'", lambda _c=False, t=node.label: self._copy_text_to_clipboard(t))
            menu.addAction("🎯 Focus on 3D Map", lambda _c=False, n_id=nid: self.canvas.focus_node(n_id, dive=True))
        menu.exec(self.list_entities.mapToGlobal(pos))

    def _on_feed_context_menu(self, pos):
        if not HAS_PYQT6:
            return
        item = self.list_events.itemAt(pos)
        if not item:
            return
        ev = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(ev, dict):
            return
        msg = str(ev.get("message", "") or "")
        details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
        blob = f"{msg} {' '.join(str(v) for v in details.values())}"
        ips = []
        for tok in re.split(r"[\s,;()\[\]<>{}\"']+", blob):
            cand = tok.strip().strip(".")
            if "." not in cand and ":" not in cand:
                continue
            norm_tok = self._normalize_block_target(cand)
            if norm_tok and norm_tok not in ips:
                ips.append(norm_tok)
        menu = QMenu(self)
        for ip in ips[:6]:
            self._build_ip_right_click_menu(menu, ip)
            menu.addSeparator()
        menu.addAction("📋 Copy Feed Message", lambda _c=False, t=msg: self._copy_text_to_clipboard(t))
        menu.exec(self.list_events.mapToGlobal(pos))

    def _on_trace_context_menu(self, pos):
        if not HAS_PYQT6 or not hasattr(self, "trace_table"):
            return
        item = self.trace_table.itemAt(pos)
        if not item:
            return
        row = item.row()
        ip_item = self.trace_table.item(row, 1)
        raw_ip = ip_item.text().strip() if ip_item else ""
        norm_ip = self._normalize_block_target(raw_ip)
        if not norm_ip:
            return
        menu = QMenu(self)
        self._build_ip_right_click_menu(menu, norm_ip)
        menu.exec(self.trace_table.mapToGlobal(pos))

    def _on_attack_context_menu(self, pos):
        if not HAS_PYQT6 or not self._last_attack_report or not hasattr(self, "attack_table"):
            return
        item = self.attack_table.itemAt(pos)
        if not item:
            return
        row_idx = item.row()
        it = self.attack_table.item(row_idx, 0)
        cc = str(it.data(Qt.ItemDataRole.UserRole) or "") if it else ""
        row = next((c for c in self._last_attack_report.countries if c.country_code == cc), None)
        if row is None or not row.top_ips:
            return
        menu = QMenu(self)
        top_ip = str(row.top_ips[0]["ip"])
        self._build_ip_right_click_menu(menu, top_ip)
        if len(row.top_ips) > 1:
            sub = menu.addMenu(f"📋 Copy Other {cc} Offender IP")
            for ip_rec in row.top_ips[:12]:
                ip_v = str(ip_rec.get("ip") or "")
                if ip_v:
                    sub.addAction(f"{ip_v} ({ip_rec.get('attacks', 0)} hits)", lambda _c=False, t=ip_v: self._copy_text_to_clipboard(t))
        menu.exec(self.attack_table.mapToGlobal(pos))

    # ── Manual Scan Mode, Target Helpers & Snapshot Export ──────────────

    def _sync_manual_scan_controls(self):
        if not HAS_PYQT6:
            return
        manual = bool(self._manual_scan_only)
        if hasattr(self, "chk_manual_scan_only"):
            self.chk_manual_scan_only.blockSignals(True)
            self.chk_manual_scan_only.setChecked(manual)
            self.chk_manual_scan_only.blockSignals(False)
        if hasattr(self, "chk_resolve_ptr"):
            self.chk_resolve_ptr.blockSignals(True)
            self.chk_resolve_ptr.setChecked(bool(self._trace_resolve_ptr))
            self.chk_resolve_ptr.blockSignals(False)

    def _on_toggle_manual_scan_only(self, _checked: bool):
        # Auto-scans are kept permanently off to ensure WHOIS/Traceroute/GeoIP never fire implicitly.
        self._manual_scan_only = True
        self._wan_enrich_enabled = False
        self._set_map_setting("gibson_manual_ip_scan_only", True)
        self._sync_manual_scan_controls()
        if HAS_PYQT6 and hasattr(self, "lbl_whois_status"):
            self.lbl_whois_status.setText(
                "Manual mode active: automatic WHOIS/Traceroute/GeoIP scans are disabled. Use manual scan buttons."
            )
        if self._snapshot is not None and self.canvas.selected_node_id:
            self._on_node_selected(self.canvas.selected_node_id, sync_target=False)

    def _on_toggle_resolve_ptr(self, checked: bool):
        enabled = bool(checked)
        self._trace_resolve_ptr = enabled
        self._whois_include_ptr = enabled
        self._set_map_setting("gibson_trace_resolve_ptr", enabled)
        self._set_map_setting("gibson_whois_include_ptr", enabled)

    def _current_target_ip_candidate(self) -> str:
        """Returns the selected remote host / conduit IP or entered target IP without triggering any network probe."""
        if self._snapshot:
            if self.canvas.selected_node_id:
                node = next((n for n in self._snapshot.nodes if n.node_id == self.canvas.selected_node_id), None)
                if node and node.kind == "remote_host":
                    cand = str(node.metadata.get("ip", "") or node.label).strip()
                    if cand:
                        return cand
            if self.canvas.selected_edge_id:
                edge = next((e for e in self._snapshot.edges if e.edge_id == self.canvas.selected_edge_id), None)
                if edge is not None:
                    cand = str(edge.metadata.get("remote_ip", "") or "").strip()
                    if cand:
                        return cand
        if HAS_PYQT6 and hasattr(self, "intel_ip_input"):
            return self.intel_ip_input.text().strip()
        return ""

    @staticmethod
    def _normalize_block_target(raw_target: str) -> Optional[str]:
        """Normalizes a single IP or CIDR target suitable for firewall blocking/unblocking."""
        raw = str(raw_target or "").strip()
        if not raw:
            return None
        try:
            return normalize_target_ip(raw)
        except ValueError:
            pass
        norm = normalize_history_ip(raw)
        return norm or None

    def _load_target_ip_passively(self, raw_ip: str, reason: str = "selected", force_input: bool = False) -> Optional[str]:
        """Loads a target IP or CIDR into the Gibson UI without sending WHOIS, RDAP, PTR, or Traceroute probes."""
        ip_str = self._normalize_block_target(raw_ip)
        if not ip_str:
            return None
        if not HAS_PYQT6:
            return ip_str
        if hasattr(self, "intel_ip_input"):
            if (force_input or not self.intel_ip_input.hasFocus()) and self.intel_ip_input.text().strip() != ip_str:
                self.intel_ip_input.blockSignals(True)
                self.intel_ip_input.setText(ip_str)
                self.intel_ip_input.blockSignals(False)
        self._sync_intel_block_button()
        if hasattr(self, "lbl_whois_status"):
            cur_last = self._last_whois_result.ip if self._last_whois_result else ""
            if self.btn_whois.isEnabled() and cur_last != ip_str:
                self.lbl_whois_status.setText(
                    f"🎯 Target {ip_str} ({reason}) — auto-scan skipped. Click Scan Target / WHOIS / Traceroute manually."
                )
        if "/" not in ip_str:
            self._sync_world_map_target_selection(ip_str, auto_trigger=False)
            if hasattr(self, "packet_widget") and self.packet_widget is not None:
                if not self.packet_widget.get_live_tap_snapshot():
                    self.packet_widget.set_target_ip_passive(ip_str)
        return ip_str

    def _populate_scan_target_menu(self):
        if not HAS_PYQT6 or not hasattr(self, "_scan_target_menu"):
            return
        menu = self._scan_target_menu
        menu.clear()
        cand = self._current_target_ip_candidate()
        suffix = f" ({cand})" if cand else " (Select or Enter IP)"
        menu.addAction(
            f"🔬 167 Forensics{suffix}",
            lambda _=False, ip=cand: self.analyze_packets_for_ip(ip, switch_tab=True) if ip else self.drawer_tabs.setCurrentIndex(4),
        )
        menu.addAction(
            "🌐 167 Forensics: All Traffic (*)",
            lambda _=False: self.analyze_packets_for_ip("*", switch_tab=True),
        )
        menu.addAction(
            f"🌍 Check Origin in World Map{suffix}",
            lambda _=False, ip=cand: self.check_ip_in_world_map(ip, ensure_visible=True) if ip else self._open_manual_scan_tab(),
        )
        menu.addAction(
            f"🎯 Scan Target IP — WHOIS + Traceroute{suffix}",
            lambda _=False: self._trigger_toolbar_target_scan(True, True),
        )
        menu.addAction(
            f"🔍 Manual WHOIS Only{suffix}",
            lambda _=False: self._trigger_toolbar_target_scan(True, False),
        )
        menu.addAction(
            f"🛰️ Manual Traceroute Only{suffix}",
            lambda _=False: self._trigger_toolbar_target_scan(False, True),
        )
        menu.addSeparator()
        act_manual = menu.addAction("⏭️ Skip Automatic Target Scans (Manual Only)")
        act_manual.setCheckable(True)
        act_manual.setChecked(self._manual_scan_only)
        act_manual.triggered.connect(self._on_toggle_manual_scan_only)
        menu.addAction("⚔️ Sync Geo-Attack DB Feeds", self._trigger_geo_attack_db_sync)
        menu.addAction("🌐 Open WHOIS & Trace Panel...", self._open_manual_scan_tab)

    def _open_manual_scan_tab(self):
        cand = self._current_target_ip_candidate()
        if cand:
            self._load_target_ip_passively(cand, reason="selected", force_input=True)
        if HAS_PYQT6 and hasattr(self, "drawer_tabs"):
            self.drawer_tabs.setCurrentIndex(2)
            if hasattr(self, "intel_ip_input"):
                self.intel_ip_input.setFocus()

    def _trigger_toolbar_target_scan(self, include_whois: bool = True, include_traceroute: bool = True):
        cand = self._current_target_ip_candidate()
        if not cand:
            self._open_manual_scan_tab()
            if HAS_PYQT6 and hasattr(self, "lbl_whois_status"):
                self.lbl_whois_status.setText("Select a Remote Host or enter an IP, then choose a manual scan.")
            return
        self.scan_target_ip(
            cand,
            include_whois=include_whois,
            include_traceroute=include_traceroute,
            switch_tab=True,
        )

    def _on_toggle_wan_enrich(self, checked: bool):
        # Legacy compatibility hook: periodic multi-IP WAN sweeps remain skipped in manual-only mode.
        if self._manual_scan_only:
            self._wan_enrich_enabled = False
            return
        self._wan_enrich_enabled = False

    def _schedule_wan_enrichment(self, snap: CyberCitySnapshot):
        # Disabled by design: automatic multi-IP WAN sweeps cause excessive WHOIS/RDAP/DNS traffic.
        return

    def _on_wan_enriched(self):
        if self._snapshot is not None:
            self.refresh(force_poll=False)

    def _export_viewport_png(self):
        if not HAS_PYQT6 or not hasattr(self, "canvas"):
            return
        default_name = f"gibson_3d_map_{time.strftime('%Y%m%d_%H%M%S')}.png"
        path, _ = QFileDialog.getSaveFileName(
            self, "Save Gibson 3D Viewport PNG", default_name, "PNG Images (*.png)"
        )
        if not path:
            return
        if not self.canvas.grab().save(path, "PNG"):
            QMessageBox.warning(self, "Export Failed", f"Could not save PNG screenshot to:\n{path}")

    def _on_toggle_freeze(self, checked: bool):
        self._frozen_mode = bool(checked)
        if HAS_PYQT6:
            if hasattr(self, "btn_freeze"):
                self.btn_freeze.setText("▶ Resume" if self._frozen_mode else "⏸ Freeze")
                repolish_widget(self.btn_freeze, "suggested-action" if self._frozen_mode else "")
            if hasattr(self, "slider_timeline"):
                n = len(self._snapshot_history)
                self.slider_timeline.setVisible(self._frozen_mode and n > 1)
                if n > 1:
                    self.slider_timeline.blockSignals(True)
                    self.slider_timeline.setRange(0, n - 1)
                    self.slider_timeline.setValue(n - 1)
                    self.slider_timeline.blockSignals(False)
        if not self._frozen_mode and self._snapshot_history:
            self._apply_snapshot(self._snapshot_history[-1], record_history=False)

    def _on_timeline_scrub(self, idx: int):
        if not self._frozen_mode or not self._snapshot_history:
            return
        if 0 <= idx < len(self._snapshot_history):
            snap = self._snapshot_history[idx]
            self._apply_snapshot(snap, record_history=False)

    def _cycle_threat_node(self, direction: int = 1):
        if not self._snapshot:
            return
        threats = sorted(
            [
                n for n in self._snapshot.nodes
                if n.risk_score >= 0.65 or n.metadata.get("is_infected") or n.metadata.get("is_geo_attacker")
            ],
            key=lambda n: (-n.risk_score, n.node_id),
        )
        if not threats:
            if hasattr(self, "lbl_hud_stats"):
                self.lbl_hud_stats.setText("No elevated threat nodes active in current snapshot.")
            return
        self._crit_cycle_idx = (self._crit_cycle_idx + direction) % len(threats)
        target = threats[self._crit_cycle_idx]
        self.canvas.focus_node(target.node_id, dive=True)
        self._on_node_selected(target.node_id)
        if hasattr(self, "drawer_tabs"):
            self.drawer_tabs.setCurrentIndex(0)

    def _toggle_watchlist_ip(self, raw_ip: str):
        ip = normalize_history_ip(raw_ip)
        if not ip:
            return
        if ip in self._watchlist_ips:
            self._watchlist_ips.discard(ip)
        else:
            self._watchlist_ips.add(ip)
        self._set_map_setting("gibson_watchlist_ips", sorted(self._watchlist_ips))
        self.telemetry.set_watchlist_ips(self._watchlist_ips)
        self._render_sigs.pop("actions", None)
        self._render_sigs.pop("insp_text", None)
        self.refresh(force_poll=False)

    def _export_triage_brief_md(self):
        if not HAS_PYQT6 or not self._snapshot:
            return
        snap = self._snapshot
        nid = self.canvas.selected_node_id or "core:citadel"
        node = next((n for n in snap.nodes if n.node_id == nid), None)
        default_name = f"gibson_incident_brief_{time.strftime('%Y%m%d_%H%M%S')}.md"
        path, _ = QFileDialog.getSaveFileName(self, "Export Incident Triage Brief", default_name, "Markdown (*.md)")
        if not path:
            return
        lines = [
            f"# Gibson 3D Incident Triage Brief",
            f"- **Exported**: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"- **Profile**: `{snap.active_profile}` | **EAPM**: `{snap.eapm.get('eapm_pct', 0)}%` | **Panic**: `{snap.panic_mode}`",
            f"- **Stats**: OUT={snap.stats.get('outbound_flows', 0)}, IN={snap.stats.get('inbound_flows', 0)}, BLOCKED={snap.stats.get('blocked_flows', 0)}, EXFIL={snap.stats.get('exfil_combos', 0)}, DNS_TUNNEL={snap.stats.get('dns_tunnel_suspects', 0)}, PORT_SCANS={snap.stats.get('port_scan_count', 0)}, LATERAL={snap.stats.get('lateral_move_count', 0)}",
            "",
        ]
        if node is not None:
            b_nodes, b_edges = CyberMapTelemetryEngine.compute_blast_radius(snap, root_node_id=node.node_id)
            lines.extend([
                f"## Selected Target: `{node.label}` (`{node.kind}` / `{node.zone}`)",
                f"- **Risk Score**: `{node.risk_score:.2f}` | **Flags**: {', '.join(node.status_flags) or '—'}",
                f"- **Subtitle**: {node.subtitle}",
                f"- **Causal Blast Radius**: `{len(b_nodes)}` node(s), `{len(b_edges)}` edge(s)",
            ])
            md = node.metadata
            if md.get("ip"):
                g = get_cached_geo(str(md["ip"]))
                w_res = get_cached_whois(str(md["ip"]))
                lines.append(f"- **IP**: `{md['ip']}` | **Observed Host**: `{md.get('observed_hostname') or '—'}` | **PTR**: `{md.get('ptr_hostname') or '—'}`")
                if g and g.success:
                    lines.append(f"- **Cached Geo**: {g.display_location} [{g.country_code}] (danger {g.danger_score}/100)")
                if w_res and w_res.success:
                    lines.append(f"- **Cached WHOIS**: {w_res.org_name or '—'} ({w_res.asn or '—'})")
            if md.get("exe_path"):
                lines.append(f"- **Executable**: `{md['exe_path']}` (PID `{md.get('pid', 0)}`)")
            lines.append("")
        if self._trace_hops:
            lines.append(f"## Traceroute to `{self._trace_target_ip}`")
            for h in self._trace_hops:
                lines.append(f"- Hop {h.hop_num}: `{h.ip or '*'}` ({h.avg_rtt_ms or '—'} ms) {h.hostname or ''}")
        try:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", f"Could not write Incident Brief:\n{exc}")

    def _safe_fw_log(self, event_type: str, severity: str, message: str):
        fl = getattr(self.main_win, "fw_logger", None)
        if fl is not None and hasattr(fl, "log_event"):
            try:
                fl.log_event(event_type, severity, message)
            except Exception:
                pass

    def _on_action_result_ready(self, level: str, title: str, msg: str, should_refresh: bool):
        if level == "critical":
            QMessageBox.critical(self, title, msg)
        elif level == "warning":
            QMessageBox.warning(self, title, msg)
        else:
            QMessageBox.information(self, title, msg)
        if should_refresh:
            self.refresh(force_poll=True)

    def _set_geo_buttons_enabled(self, enabled: bool):
        for name in ("btn_geo_block_cidrs", "btn_geo_block_top_crit", "btn_geo_block_observed", "btn_geo_unblock"):
            btn = getattr(self, name, None)
            if btn is not None:
                btn.setEnabled(bool(enabled))

    def _export_snapshot_json(self):
        if not HAS_PYQT6 or not self._snapshot:
            return
        default_name = f"gibson_digital_twin_{time.strftime('%Y%m%d_%H%M%S')}.json"
        path, _ = QFileDialog.getSaveFileName(
            self, "Export Gibson Digital Twin Snapshot (JSON)", default_name, "JSON Files (*.json)"
        )
        if not path:
            return
        snap = self._snapshot
        payload = {
            "timestamp": snap.timestamp,
            "exported_at": time.strftime("%Y-%m-%d %H:%M:%S"),
            "active_profile": snap.active_profile,
            "panic_mode": snap.panic_mode,
            "outbound_blocked": snap.outbound_blocked,
            "icmp_blocked": snap.icmp_blocked,
            "bandwidth_rx_kbps": round(snap.bandwidth_rx_kbps, 2),
            "bandwidth_tx_kbps": round(snap.bandwidth_tx_kbps, 2),
            "stats": snap.stats,
            "eapm": snap.eapm,
            "interfaces": snap.interfaces,
            "nodes": [n.to_dict() for n in snap.nodes],
            "edges": [e.to_dict() for e in snap.edges],
            "recent_events": snap.recent_events,
            "traceroute": {
                "target_ip": self._trace_target_ip,
                "hops": [
                    {
                        "hop_num": h.hop_num,
                        "ip": h.ip,
                        "hostname": h.hostname,
                        "avg_rtt_ms": h.avg_rtt_ms,
                        "scope": h.scope,
                        "timed_out": h.timed_out,
                    }
                    for h in self._trace_hops
                ],
            } if self._trace_target_ip else None,
        }
        try:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, default=str)
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", f"Could not write JSON snapshot:\n{exc}")

    # ── Refresh & Telemetry Binding (Non-blocking background worker) ─────

    def refresh(self, force_poll: bool = False):
        if not HAS_PYQT6:
            return
        with self._refresh_lock:
            if self._refresh_in_flight:
                if force_poll:
                    self._queued_force_poll = True
                return
            self._refresh_in_flight = True

        def _worker():
            snap = None
            geo_payload = None
            cached_rep = None
            try:
                if force_poll and hasattr(self.main_win, "monitor") and hasattr(self.main_win.monitor, "refresh_now"):
                    try:
                        try:
                            self.main_win.monitor.refresh_now(force=True)
                        except TypeError:
                            self.main_win.monitor.refresh_now()
                    except Exception:
                        pass
                if self._last_attack_report is None:
                    cached_rep = build_attack_report_from_cache(fw_core=getattr(self.main_win, "fw_core", None))
                snap = self.telemetry.build_snapshot()
                geo_payload = self._compute_geo_ranking(snap=snap)
            except Exception:
                snap = None
            finally:
                with self._refresh_lock:
                    self._pending_geo_payload = geo_payload
                    if cached_rep is not None:
                        self._pending_cached_attack_rep = cached_rep
                try:
                    self.snapshot_ready.emit(snap)
                except RuntimeError:
                    pass

        ex = getattr(self, "_snapshot_executor", None)
        if ex is not None:
            try:
                ex.submit(_worker)
                return
            except RuntimeError:
                pass
        with self._refresh_lock:
            self._refresh_in_flight = False

    def _on_snapshot_ready(self, snap: Optional[CyberCitySnapshot]):
        with self._refresh_lock:
            self._refresh_in_flight = False
            rerun = self._queued_force_poll
            self._queued_force_poll = False
            geo_payload = self._pending_geo_payload
            self._pending_geo_payload = None
            cached_rep = self._pending_cached_attack_rep
            self._pending_cached_attack_rep = None

        if cached_rep is not None and self._last_attack_report is None:
            self._last_attack_report = cached_rep
            self._attack_table_dirty = True
            if hasattr(self, "attack_table") and self.attack_table.isVisible():
                self._attack_table_dirty = False
                self._populate_attack_table(cached_rep)
        if snap is not None:
            self._apply_snapshot(snap, geo_payload=geo_payload)
        if rerun:
            self.refresh(force_poll=True)

    def _apply_snapshot(
        self,
        snap: CyberCitySnapshot,
        geo_payload: Optional[Tuple[Dict[str, Any], List[GeolocationRiskRow]]] = None,
        record_history: bool = True,
    ):
        if record_history:
            # Strip large connection_history lists from archived snapshots to prevent 200k+ duplicate dicts in RAM
            if self._snapshot_history:
                prev_snap = self._snapshot_history[-1]
                for pn in prev_snap.nodes:
                    if pn.metadata and "connection_history" in pn.metadata:
                        pn.metadata.pop("connection_history", None)
            self._snapshot_history.append(snap)
            if self._frozen_mode:
                if HAS_PYQT6 and hasattr(self, "slider_timeline"):
                    n = len(self._snapshot_history)
                    self.slider_timeline.setVisible(n > 1)
                    self.slider_timeline.blockSignals(True)
                    self.slider_timeline.setRange(0, max(0, n - 1))
                    self.slider_timeline.blockSignals(False)
                return
        self._snapshot = snap
        self.canvas.set_snapshot(snap)

        st = snap.stats
        eapm_pct = snap.eapm.get("eapm_pct", 5)
        bastion = bool(snap.eapm.get("financial_bastion_active", False))
        in_cnt = st.get("inbound_flows", 0)
        in_drop = st.get("inbound_blocked_flows", 0)
        in_lbl = f"{in_cnt} ({in_drop} Drop)" if in_drop else f"{in_cnt}"
        set_text_if_changed(
            self.lbl_hud_stats,
            f"Profile: {snap.active_profile} | EAPM: {eapm_pct}% | "
            f"OUT: {st.get('outbound_flows', 0)} | IN: {in_lbl} | "
            f"INSIDE: {st.get('internal_flows', 0)} | BLOCKED: {st.get('blocked_flows', 0)} | "
            f"BW ↓{snap.bandwidth_rx_kbps:.1f} ↑{snap.bandwidth_tx_kbps:.1f} KB/s"
            + (f" | EXFIL:{st.get('exfil_combos')}" if st.get("exfil_combos") else "")
            + (f" | SCAN:{st.get('port_scan_count')}" if st.get("port_scan_count") else "")
            + (f" | LAT:{st.get('lateral_move_count')}" if st.get("lateral_move_count") else "")
            + (f" | DNS?:{st.get('dns_tunnel_suspects')}" if st.get("dns_tunnel_suspects") else ""),
        )
        if hasattr(self, "lens_buttons") and "INBOUND" in self.lens_buttons:
            set_text_if_changed(self.lens_buttons["INBOUND"], f"↙ In ({in_cnt})" if in_cnt else "↙ In")
        if hasattr(self, "btn_bastion") and getattr(self, "_last_bastion_hud", None) != bastion:
            self._last_bastion_hud = bastion
            self.btn_bastion.setText("🟢 Bastion" if bastion else "🛡️ Bastion")
            repolish_widget(self.btn_bastion, "suggested-action" if bastion else "")

        self._populate_directory(snap)
        if self.canvas.selected_edge_id:
            self._on_edge_selected(self.canvas.selected_edge_id, sync_target=False)
        elif self.canvas.selected_node_id:
            self._on_node_selected(self.canvas.selected_node_id, sync_target=False)

        self._sync_intel_block_button()
        if geo_payload is not None:
            b_geos, ranked = geo_payload
        else:
            b_geos, ranked = self._compute_geo_ranking(snap=snap)
        self._sync_world_map_hotspots(ranked=ranked, blocked_geos=b_geos)
        self._refresh_geo_blocker_table(ranked=ranked, blocked_geos=b_geos, defer_if_hidden=True)
        self._update_geo_attack_alarm(st.get("geo_attack_hits", []))

        if self._pending_focus_query:
            q = self._pending_focus_query
            self._pending_focus_query = None
            self.search_input.setText(q)
            self._jump_to_first_match()

    def _update_geo_attack_alarm(self, hits: List[Dict[str, Any]]):
        self._geo_attack_hits = list(hits or [])
        if not HAS_PYQT6 or not hasattr(self, "btn_geo_alarm"):
            return
        if not self._geo_attack_hits:
            if getattr(self, "_geo_alarm_timer", None) is not None and self._geo_alarm_timer.isActive():
                self._geo_alarm_timer.stop()
            self._geo_alarm_flash_state = False
            self._geo_alarm_sig = None
            self.btn_geo_alarm.setVisible(False)
            return

        new_sig = tuple(
            (str(h.get("ip") or ""), str(h.get("country_code") or ""), str(h.get("state") or ""))
            for h in self._geo_attack_hits[:8]
        ) + (len(self._geo_attack_hits),)
        sig_changed = (getattr(self, "_geo_alarm_sig", None) != new_sig)
        self._geo_alarm_sig = new_sig
        if sig_changed:
            top = self._geo_attack_hits[0]
            top_ip = str(top.get("ip") or "")
            cc = str(top.get("country_code") or "").strip()
            cc_tag = f" [{cc}]" if cc else ""
            cnt = len(self._geo_attack_hits)
            tip_lines = [
                f"GEO-ATTACK DATABASE MATCH ({cnt} IP{'s' if cnt != 1 else ''})",
                "Flagged in darker red on the Gibson 3D Map. Click to locate & inspect:",
            ]
            for h in self._geo_attack_hits[:8]:
                tip_lines.append(
                    f"  • {h.get('ip')} [{h.get('country_code') or '??'}] — {h.get('state')} "
                    f"({h.get('vector') or h.get('source') or 'Geo-Attack DB'})"
                )
            self.btn_geo_alarm.setToolTip("\n".join(tip_lines))
            icon = "🚨" if not self._geo_alarm_flash_state else "☣️"
            if cnt == 1:
                set_text_if_changed(self.btn_geo_alarm, f"{icon} GEO-ATTACK: {top_ip}{cc_tag}")
            else:
                set_text_if_changed(self.btn_geo_alarm, f"{icon} GEO-ATTACK: {cnt} IPs ({top_ip}{cc_tag})")
        if not self.btn_geo_alarm.isVisible():
            self.btn_geo_alarm.setVisible(True)
        if getattr(self, "_geo_alarm_timer", None) is not None and not self._geo_alarm_timer.isActive():
            self._geo_alarm_timer.start()
        if sig_changed:
            self._apply_geo_alarm_flash_style()

    def _apply_geo_alarm_flash_style(self):
        if not HAS_PYQT6 or not hasattr(self, "btn_geo_alarm") or not self._geo_attack_hits:
            return
        top = self._geo_attack_hits[0]
        top_ip = str(top.get("ip") or "")
        cc = str(top.get("country_code") or "").strip()
        cc_tag = f" [{cc}]" if cc else ""
        cnt = len(self._geo_attack_hits)
        icon = "☣️" if self._geo_alarm_flash_state else "🚨"
        if cnt == 1:
            set_text_if_changed(self.btn_geo_alarm, f"{icon} GEO-ATTACK: {top_ip}{cc_tag}")
        else:
            set_text_if_changed(self.btn_geo_alarm, f"{icon} GEO-ATTACK: {cnt} IPs ({top_ip}{cc_tag})")
        if self._geo_alarm_flash_state:
            self.btn_geo_alarm.setStyleSheet(
                "QPushButton { background-color: #7f1d1d; color: #ffffff; "
                "border: 1.5px solid #ef4444; border-radius: 5px; font-weight: bold; padding: 4px 9px; }"
            )
        else:
            self.btn_geo_alarm.setStyleSheet(
                "QPushButton { background-color: #450a0a; color: #fca5a5; "
                "border: 1.5px solid #991b1b; border-radius: 5px; font-weight: bold; padding: 4px 9px; }"
            )

    def _on_geo_alarm_flash_tick(self):
        if not self._geo_attack_hits or not self.isVisible() or not self.btn_geo_alarm.isVisible():
            if not self._geo_attack_hits and getattr(self, "_geo_alarm_timer", None) is not None:
                self._geo_alarm_timer.stop()
            return
        if self.main_win is not None:
            if hasattr(self.main_win, "isVisible") and not self.main_win.isVisible():
                return
            if hasattr(self.main_win, "isMinimized") and self.main_win.isMinimized():
                return
        self._geo_alarm_flash_state = not self._geo_alarm_flash_state
        self._apply_geo_alarm_flash_style()

    def _on_click_geo_attack_alarm(self):
        if not self._geo_attack_hits:
            return
        idx = self._geo_alarm_cycle_idx % len(self._geo_attack_hits)
        self._geo_alarm_cycle_idx += 1
        hit = self._geo_attack_hits[idx]
        target_nid = str(hit.get("node_id") or f"ext:{hit.get('ip', '')}")
        if self._snapshot and any(n.node_id == target_nid for n in self._snapshot.nodes):
            self.canvas.focus_node(target_nid, dive=True)
            self._on_node_selected(target_nid)
            if hasattr(self, "drawer_tabs"):
                self.drawer_tabs.setCurrentIndex(0)

    def _trigger_geo_attack_db_sync(self):
        if self._geo_db_sync_inflight:
            return
        self._geo_db_sync_inflight = True
        if HAS_PYQT6:
            if hasattr(self, "btn_sync_global_feeds"):
                self.btn_sync_global_feeds.setEnabled(False)
            if hasattr(self, "lbl_attack_status"):
                self.lbl_attack_status.setText("⏳ Syncing global threat feeds (DShield, Feodo C2, Blocklist.de)...")

        def _worker():
            cnt = 0
            feeds: List[str] = []
            try:
                cnt, feeds, _ = sync_geo_attack_feed_db()
            except Exception:
                pass
            try:
                if HAS_PYQT6 and hasattr(self, "geo_db_synced"):
                    self.geo_db_synced.emit(cnt, feeds)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True, name="gibson_geo_db_sync").start()

    def _on_geo_db_synced(self, count: int, feeds: List[str]):
        self._geo_db_sync_inflight = False
        if HAS_PYQT6 and hasattr(self, "btn_sync_global_feeds"):
            self.btn_sync_global_feeds.setEnabled(True)
        fw = getattr(self.main_win, "fw_core", None)
        cached_rep = build_attack_report_from_cache(fw_core=fw)
        if cached_rep is not None and (count > 0 or self._last_attack_report is None):
            self._last_attack_report = cached_rep
            self._populate_attack_table(cached_rep)
        self._sync_geo_and_world_views(force_table=True)
        if count > 0:
            self.refresh(force_poll=True)
        if HAS_PYQT6 and hasattr(self, "lbl_attack_status"):
            if count > 0:
                self.lbl_attack_status.setText(
                    f"✅ Global threats synced: {count:,} attacker IPs propagated ({', '.join(feeds or [])}). Blocking remains manual."
                )
            else:
                self.lbl_attack_status.setText("⚠️ Global threat feed sync returned no new entries (check network access).")

    def _populate_directory(self, snap: CyberCitySnapshot):
        hide_blk = bool(getattr(self.canvas, "hide_blocked_ips", False))
        hide_tel = bool(getattr(self.canvas, "hide_telemetry_ips", False))
        hide_win = str(getattr(self.canvas, "hide_ip_window", "none") or "none")
        hidden_ids = getattr(self.canvas, "_hidden_node_ids", None)
        if isinstance(hidden_ids, set):
            visible_nodes = [n for n in snap.nodes if n.node_id not in hidden_ids]
        else:
            visible_nodes = [
                n for n in snap.nodes
                if not self.canvas._is_node_hidden_by_ip_filter(n, ref_now=snap.timestamp)
            ]
        ranked = sorted(
            visible_nodes,
            key=lambda n: (
                0 if (n.risk_score >= 0.5 or n.metadata.get("inbound_count", 0) > 0) else 1,
                0 if n.kind == "process" else (1 if n.kind == "remote_host" else 2),
                -n.metadata.get("conn_count", n.metadata.get("hit_count", 0)),
                n.label,
            ),
        )[:90]
        ent_sig = (
            hide_blk,
            hide_tel,
            hide_win,
            tuple(
                (n.node_id, n.label, n.subtitle, round(n.risk_score, 2), int(n.metadata.get("inbound_count", 0) or 0))
                for n in ranked
            ),
        )
        if self._render_sigs.get("entities") != ent_sig:
            self._render_sigs["entities"] = ent_sig
            vbar = self.list_entities.verticalScrollBar()
            spos = vbar.value() if vbar else 0
            self.list_entities.setUpdatesEnabled(False)
            try:
                self.list_entities.clear()
                for n in ranked:
                    zone_tag = "IN" if n.zone in ("CORE", "INSIDE") else ("WALL" if n.zone == "PERIMETER" else "OUT")
                    has_in = int(n.metadata.get("inbound_count", 0) or 0) > 0
                    if n.color_role == "geo_attack":
                        badge = "☣️"
                    elif n.color_role == "infected":
                        badge = "🔴"
                    else:
                        badge = "🚨" if n.risk_score >= 0.8 else ("⚠️" if n.risk_score >= 0.45 else ("↙️" if has_in else ("🍯" if n.kind == "decoy_tower" else "💠")))
                    in_tag = f" [↙{n.metadata['inbound_count']}]" if has_in else ""
                    item = QListWidgetItem(f"{badge} [{zone_tag}] {n.label}{in_tag} — {n.subtitle}")
                    item.setData(Qt.ItemDataRole.UserRole, n.node_id)
                    self.list_entities.addItem(item)
            finally:
                self.list_entities.setUpdatesEnabled(True)
            if vbar:
                vbar.setValue(min(spos, vbar.maximum()))

        ev_sig = tuple((ev.get("timestamp"), ev.get("severity"), ev.get("message")) for ev in snap.recent_events[:18])
        if self._render_sigs.get("events") != ev_sig:
            self._render_sigs["events"] = ev_sig
            vbar_e = self.list_events.verticalScrollBar()
            spos_e = vbar_e.value() if vbar_e else 0
            self.list_events.setUpdatesEnabled(False)
            try:
                self.list_events.clear()
                if not snap.recent_events:
                    self.list_events.addItem("✓ No critical incidents logged.")
                else:
                    for ev in snap.recent_events[:18]:
                        t_str = format_time_only_local(ev.get("timestamp", ""), assume_utc_for_naive=True)
                        sev = str(ev.get("severity", "")).upper()
                        icon = "🔴" if sev == "CRITICAL" else ("🟡" if sev == "WARNING" else "🔵")
                        ev_item = QListWidgetItem(f"{icon} [{t_str}] {ev.get('message', '')}")
                        ev_item.setData(Qt.ItemDataRole.UserRole, ev)
                        self.list_events.addItem(ev_item)
            finally:
                self.list_events.setUpdatesEnabled(True)
            if vbar_e:
                vbar_e.setValue(min(spos_e, vbar_e.maximum()))

    def _on_event_clicked(self, item):
        ev = item.data(Qt.ItemDataRole.UserRole)
        if not isinstance(ev, dict) or not self._snapshot:
            return
        msg = str(ev.get("message", "") or "")
        details = ev.get("details") if isinstance(ev.get("details"), dict) else {}
        blob = f"{msg} {' '.join(str(v) for v in details.values())}"

        # 1. Check for IPv4 / IPv6 address match in current nodes
        ip_candidates: List[str] = []
        for tok in re.split(r"[\s,;()\[\]<>{}\"']+", blob):
            cand = tok.strip().strip(".")
            if not cand or ("." not in cand and ":" not in cand):
                continue
            norm_tok = self._normalize_block_target(cand)
            if norm_tok and norm_tok not in ip_candidates:
                ip_candidates.append(norm_tok)
        for ip_cand in ip_candidates:
            nid = f"ext:{ip_cand}"
            if any(n.node_id == nid for n in self._snapshot.nodes):
                self.canvas.focus_node(nid, dive=True)
                self._on_node_selected(nid)
                self.drawer_tabs.setCurrentIndex(0)
                return

        # 2. Check for PID match
        m_pid = re.search(r"\bPID\s*[:=]?\s*(\d+)\b", blob, re.IGNORECASE)
        if m_pid:
            pid_key = f"proc:pid:{m_pid.group(1)}"
            if any(n.node_id == pid_key for n in self._snapshot.nodes):
                self.canvas.focus_node(pid_key, dive=True)
                self._on_node_selected(pid_key)
                self.drawer_tabs.setCurrentIndex(0)
                return

        # 3. Match process / node label substring
        blob_low = blob.lower()
        for n in self._snapshot.nodes:
            if n.kind in ("process", "remote_host", "decoy_tower") and n.label.lower() in blob_low:
                self.canvas.focus_node(n.node_id, dive=True)
                self._on_node_selected(n.node_id)
                self.drawer_tabs.setCurrentIndex(0)
                return

        # 4. Fallback: focus Citadel
        self.canvas.focus_node("core:citadel", dive=True)
        self._on_node_selected("core:citadel")
        self.drawer_tabs.setCurrentIndex(0)

    def _on_entity_clicked(self, item):
        nid = item.data(Qt.ItemDataRole.UserRole)
        if nid:
            self.canvas.focus_node(nid, dive=True)
            self._on_node_selected(nid)
            if hasattr(self, "drawer_tabs"):
                self.drawer_tabs.setCurrentIndex(0)

    def _on_canvas_node_selected(self, node_id: str):
        self.canvas._has_user_selection = True
        self._on_node_selected(node_id)
        if hasattr(self, "drawer_tabs") and self.drawer_tabs.currentIndex() == 1:
            self.drawer_tabs.setCurrentIndex(0)

    def _on_canvas_edge_selected(self, edge_id: str):
        self.canvas._has_user_selection = True
        self._on_edge_selected(edge_id)
        if hasattr(self, "drawer_tabs") and self.drawer_tabs.currentIndex() == 1:
            self.drawer_tabs.setCurrentIndex(0)

    def _on_node_activated(self, node_id: str):
        if not self._snapshot:
            return
        node = next((n for n in self._snapshot.nodes if n.node_id == node_id), None)
        if node and node.kind == "remote_host":
            ip = str(node.metadata.get("ip", "") or node.label)
            if ip:
                self._load_target_ip_passively(ip, reason="double-click (manual scan only)", force_input=True)
                self._on_node_selected(node_id, sync_target=False)
        if hasattr(self, "drawer_tabs"):
            self.drawer_tabs.setCurrentIndex(0)

    # ── Inspector & Kinetic Controls ────────────────────────────────────

    def _clear_action_buttons(self):
        while self.actions_grid.count():
            itm = self.actions_grid.takeAt(0)
            w = itm.widget()
            if w:
                w.deleteLater()

    def _on_node_selected(self, node_id: str, sync_target: bool = True):
        if not self._snapshot:
            return
        node = next((n for n in self._snapshot.nodes if n.node_id == node_id), None)
        if not node:
            # Recover gracefully if selected transient process/host left the snapshot
            fallback = next((n for n in self._snapshot.nodes if n.node_id == "core:citadel"), None)
            if fallback and node_id != "core:citadel":
                self.canvas.selected_node_id = fallback.node_id
                self.canvas.selected_edge_id = None
                if self.canvas.blast_radius_active:
                    self.canvas._recompute_blast()
                node = fallback
                node_id = fallback.node_id
            else:
                return
        self.canvas.selected_node_id = node_id
        self.canvas.selected_edge_id = None
        if sync_target:
            self.canvas._has_user_selection = True
            if HAS_PYQT6:
                self.canvas.update()

        self.lbl_sel_title.setText(node.label)
        flags_txt = " • ".join(node.status_flags) if node.status_flags else node.zone
        self.lbl_sel_badges.setText(f"[{node.zone}] {node.kind.upper()} • {flags_txt}")

        node_labels = {n.node_id: n.label for n in self._snapshot.nodes}

        # Single-pass partition of edges connected to this node
        in_edges = []
        out_edges = []
        int_edges = []
        for e in self._snapshot.edges:
            if e.target_id == node_id or e.source_id == node_id:
                if e.direction == "INBOUND":
                    in_edges.append(e)
                elif e.direction == "OUTBOUND":
                    out_edges.append(e)
                elif e.direction == "INTERNAL":
                    int_edges.append(e)

        lines: List[str] = [
            f"Summary : {node.subtitle}",
            f"Risk    : {int(node.risk_score * 100)}%",
        ]
        md = node.metadata
        if md.get("is_geo_attacker"):
            ginfo = md.get("geo_attack_info") or {}
            lines.append(
                f"GEO-ATK : FLAGGED DARK-RED IN GEO-ATTACK DB "
                f"({ginfo.get('country_name') or ginfo.get('country_code') or 'Unknown'} | "
                f"{ginfo.get('vector') or 'Known Attack Feed'})"
            )
            lines.append(
                f"Feed/Hit: {ginfo.get('source') or 'Geo-Attack DB'} ({ginfo.get('attacks', 1)} recorded attacks)"
            )
        if md.get("is_infected"):
            inf_reasons = ", ".join(md.get("infection_reasons") or []) or "Compromised / Infected Threat State"
            lines.append(f"INFECTED: FLAGGED RED — {inf_reasons}")
        if node.kind == "citadel":
            eapm = md.get("eapm", {})
            mir = md.get("miragenet", {})
            ifaces = md.get("interfaces", [])
            up_ifaces = [f"{i.get('name')} ({i.get('speed', 0)}Mbps)" for i in ifaces if i.get("is_up")]
            lines.extend([
                f"Profile : {md.get('active_profile')} ({'PANIC LOCKDOWN' if md.get('panic_mode') else 'ACTIVE'})",
                f"EAPM    : {eapm.get('eapm_pct', 5)}% — {eapm.get('tier_name', '')}",
                f"ICMP    : {'DROPPED (Stealth)' if md.get('icmp_blocked') else 'ALLOWED'}",
                f"RealTime: {'ACTIVE' if md.get('realtime_av', True) else 'PAUSED'}",
                f"Rules   : {md.get('vitorius_rules', 0)} Crazy Alchemy / {md.get('total_rules', 0)} Total",
                f"Vault   : {md.get('quarantined_count', 0)} quarantined artifacts",
                f"Mirage  : {mir.get('total_shell_sessions', 0)} Shells | {mir.get('tarpit_requests_trapped', 0)} Tarpit Hits",
                f"NICs Up : {', '.join(up_ifaces[:4]) or 'None'}",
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
            if md.get("beacon"):
                b = md["beacon"]
                lines.append(f"C2 Beacon: ~{b.get('interval_sec')}s | Peak={b.get('spectral_peak')} | {b.get('action_taken', '')}")
            if md.get("chainguard"):
                cg = md["chainguard"]
                lines.append(f"ChainGuard ALERT: {' -> '.join(cg.get('full_chain', []))}")
                lines.append(f"  Reason: {' | '.join(cg.get('suspicion_reasons', []))}")
            if md.get("lineage_guard"):
                lg = md["lineage_guard"]
                lines.append(f"LineageGuard: {lg.get('reason') or lg.get('rule') or 'Ancestry violation'}")
            if md.get("exploit"):
                ex = md["exploit"]
                lines.append(f"ExploitShield: {ex.get('attack_type') or ex.get('reason') or 'Blocked exploit'}")
            if md.get("ghostgate"):
                gg = md["ghostgate"]
                lines.append(f"GhostGate RIP: {gg.get('rip_address')} ({gg.get('memory_protection')})")
            if md.get("aegismind"):
                am = md["aegismind"]
                phases_s = ", ".join(am.get("active_phases") or []) or "—"
                ai_pct = int(am.get("ai_threat_pct", 0) or 0)
                pred_p = str(am.get("predicted_next_phase") or "")
                lines.append(
                    f"AegisMind™: {am.get('verdict', 'ELEVATED')} | AI={ai_pct}% | Score={am.get('convergence_score', 0.0)} | Phases: {phases_s}"
                    + (f" | Next→{pred_p}" if pred_p else "")
                )
            if md.get("exfil_combos"):
                lines.append(f"Exfil-DNA Toxic Combos: {len(md['exfil_combos'])} active incident(s)")
            if md.get("symbiosis_agent"):
                sa = md["symbiosis_agent"]
                lines.append(f"Symbiosis Agent: {sa.get('name')} [{sa.get('trust_state')}] ({sa.get('role')})")
            if md.get("in_staging_wan"):
                lines.append("⚠ Security Note: Unsigned binary in staging directory talking to WAN!")
            elif md.get("unsigned_wan"):
                lines.append("Note: Unsigned binary communicating with WAN.")
            if md.get("exposed_ports"):
                lines.append(f"Exposed Admin/DB Ports: {', '.join(str(p) for p in md['exposed_ports'])}")
            if sync_target:
                proc_ips: List[str] = []
                for e in out_edges + in_edges:
                    e_ip = str(e.metadata.get("remote_ip", "") or "").strip()
                    if e_ip and classify_ip_scope(e_ip) != "LOOPBACK" and e_ip not in proc_ips:
                        proc_ips.append(e_ip)
                if proc_ips:
                    self._sync_world_map_target_selection(proc_ips[0], extra_ips=proc_ips, auto_trigger=False)
        elif node.kind == "remote_host":
            rip = str(md.get("ip", "") or node.label)
            if sync_target:
                self._load_target_ip_passively(rip, reason="selected")
            ip_is_blocked = self._is_ip_currently_blocked(rip, fallback=bool(md.get("is_blocked", False)))
            cached_g = get_cached_geo(rip)
            if cached_g and cached_g.success:
                origin_str = f"{cached_g.display_location} [{cached_g.country_code}] • {cached_g.danger_tier} ({cached_g.danger_score}/100)"
            elif md.get("geo_country_name") or md.get("country"):
                origin_str = f"{md.get('geo_city') or ''} {md.get('geo_country_name') or md.get('country')} [{md.get('country') or ''}]".strip()
            else:
                origin_str = "Not checked — click '🌍 Check in World Map'"

            hist_records: List[Dict[str, Any]] = []
            blocked_at_ts = float(md.get("blocked_at", 0.0) or 0.0)
            unblocked_at_ts = float(md.get("unblocked_at", 0.0) or 0.0)
            block_reason = str(md.get("block_reason", "") or "")
            fw_obj = getattr(self.main_win, "fw_core", None)
            hist_store = getattr(fw_obj, "ip_history", None) or getattr(self.telemetry, "ip_history", None)
            hist_cache_key = (rip, blocked_at_ts, float(md.get("unblocked_at", 0.0) or 0.0), int(md.get("hit_count", 0) or 0))
            cached_h = self._ip_hist_cache.get(hist_cache_key)
            if cached_h is not None:
                hist_records, blocked_at_ts, unblocked_at_ts, block_reason = cached_h
            elif hist_store is not None and hasattr(hist_store, "get_ip_history"):
                try:
                    live_hist = hist_store.get_ip_history(rip, limit=25)
                    hist_records = list(live_hist.get("records") or [])
                    if live_hist.get("blocked_at"):
                        blocked_at_ts = float(live_hist.get("blocked_at") or blocked_at_ts)
                    if live_hist.get("unblocked_at"):
                        unblocked_at_ts = float(live_hist.get("unblocked_at") or unblocked_at_ts)
                    if live_hist.get("block_reason"):
                        block_reason = str(live_hist.get("block_reason") or block_reason)
                    if len(self._ip_hist_cache) > 128:
                        self._ip_hist_cache.clear()
                    self._ip_hist_cache[hist_cache_key] = (hist_records, blocked_at_ts, unblocked_at_ts, block_reason)
                except Exception:
                    hist_records = list(md.get("connection_history") or [])
            else:
                hist_records = list(md.get("connection_history") or [])
            if md.get("observed_hostname"):
                ent_tag = f" [⚠ DNS TUNNEL? H={md.get('dns_tunnel_entropy')}]" if md.get("dns_tunnel_suspect") else ""
                lines.append(f"Passive DNS/SNI: {md['observed_hostname']}{ent_tag}")
            if md.get("risky_ports"):
                lines.append(f"⚠ Plaintext/Admin WAN Ports: {', '.join(str(p) for p in md['risky_ports'])}")
            if md.get("herdpulse_ioc"):
                hp = md["herdpulse_ioc"]
                lines.append(f"☣ HerdPulse™ IOC: {hp.get('family_or_reason') or hp.get('severity') or 'Confirmed malicious'}")
            if md.get("exfil_combos"):
                lines.append(f"🚨 Exfil-DNA Combo: {len(md['exfil_combos'])} sensitive-file-to-WAN incident(s)")
            if md.get("is_watchlisted"):
                lines.append("📌 Pinned on local Gibson Watchlist")

            services_seen: List[str] = []
            apps_seen: List[str] = []
            for hrec in hist_records:
                svc = str(hrec.get("service", "") or "").strip()
                prog = str(hrec.get("program", "") or "").strip()
                if svc and svc not in services_seen:
                    services_seen.append(svc)
                if prog and prog != "System" and prog not in apps_seen:
                    apps_seen.append(prog)
            for e in out_edges + in_edges:
                esvc = str(e.metadata.get("service", "") or "") or resolve_service_name(
                    protocol=e.protocol, local_port=e.local_port, remote_port=e.remote_port, direction=e.direction
                )
                if esvc and esvc not in services_seen:
                    services_seen.append(esvc)
                for p in e.metadata.get("programs") or ():
                    if p and p != "System" and p not in apps_seen:
                        apps_seen.append(str(p))

            if ip_is_blocked:
                blk_parts = ["IP BLOCKED"]
                if blocked_at_ts > 0:
                    blk_parts.append(time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(blocked_at_ts)))
                if block_reason:
                    blk_parts.append(block_reason)
                fw_line = f"Firewall : {' • '.join(blk_parts)}"
            else:
                if unblocked_at_ts > 0:
                    fw_line = f"Firewall : PERMITTED (Unblocked {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(unblocked_at_ts))})"
                else:
                    fw_line = "Firewall : PERMITTED"

            lines.extend([
                f"Remote IP: {md.get('ip')} ({'LAN' if md.get('is_lan') else 'WAN'} /16={md.get('subnet')})",
                f"Origin   : {origin_str}",
                fw_line,
                f"Services : {', '.join(services_seen[:8]) if services_seen else 'None observed yet'}",
                f"Local App: {', '.join(apps_seen[:6]) if apps_seen else 'System / Unknown'}",
                f"Live PIDs: {', '.join(str(p) for p in (md.get('pids') or [])[:10]) if md.get('pids') else 'None active'}",
                f"Flows    : OUT={md.get('outbound_count', 0)} | IN={md.get('inbound_count', 0)}",
                "Intel    : Manual scan only (no auto WHOIS/Tracert/GeoIP)",
            ])
            if md.get("ptr_hostname"):
                lines.append(f"PTR Host : {md.get('ptr_hostname')}")
            if md.get("org_name") or md.get("asn") or md.get("country"):
                lines.append(f"Org / ASN: {md.get('org_name') or '—'} | {md.get('asn') or '—'} [{md.get('country') or '—'}]")
            if md.get("beacon"):
                b = md["beacon"]
                lines.append(f"C2 Beacon: ~{b.get('interval_sec')}s | Peak={b.get('spectral_peak')} | CV={b.get('cv')} | {b.get('action_taken')}")
            tel_info = md.get("telemetry")
            if isinstance(tel_info, dict) and tel_info.get("is_telemetry"):
                lines.append(f"Telemetry: {tel_info.get('action', 'EXPOSED')} • {tel_info.get('vendor', '')} ({tel_info.get('category', '')})")
            for tev in md.get("trap_events", [])[:3]:
                lines.append(f"TrapNet Hit: Port {tev.get('trap_port')} ({tev.get('attack_type')}) Creds={tev.get('captured_credentials') or '-'}")
            if md.get("canary_poison"):
                cp = md["canary_poison"]
                lines.append(f"CanaryPoison: {cp.get('isp_organization')} | {cp.get('geolocation')} | {cp.get('user_agent')}")
            for ms in md.get("mirage_sessions", [])[:3]:
                cmds = ", ".join((ms.get("commands_executed") or [])[:4]) or "none"
                lines.append(f"MirageNet Shell :{ms.get('remote_port')} ({ms.get('duration_sec', 0)}s) Cmds: {cmds}")
            if hist_records:
                lines.append(f"\n── CONNECTION & SERVICE HISTORY ({len(hist_records)}) ──")
                for hrec in hist_records[:16]:
                    ts_val = float(hrec.get("last_seen", 0.0) or 0.0)
                    ts_str = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts_val)) if ts_val > 0 else "—"
                    h_dir = str(hrec.get("direction", "OUTBOUND") or "OUTBOUND")
                    arrow = "↙" if h_dir == "INBOUND" else "↗"
                    h_prog = str(hrec.get("program", "") or "System")
                    h_pid = int(hrec.get("pid", 0) or 0)
                    prog_lbl = f"{h_prog} (PID {h_pid})" if h_pid > 0 else h_prog
                    h_proto = str(hrec.get("protocol", "TCP") or "TCP")
                    h_lport = int(hrec.get("local_port", 0) or 0)
                    h_rport = int(hrec.get("remote_port", 0) or 0)
                    port_part = f":{h_lport}" if (h_dir == "INBOUND" and h_lport) else (
                        f":{h_rport}" if h_rport else (f":{h_lport}" if h_lport else "")
                    )
                    h_svc = str(hrec.get("service", "") or "")
                    svc_part = f" [{h_svc}]" if h_svc else ""
                    h_state = str(hrec.get("state", "") or "")
                    st_part = f" ({h_state})" if h_state else ""
                    hits = int(hrec.get("hit_count", 1) or 1)
                    hit_part = f" x{hits}" if hits > 1 else ""
                    lines.append(f"  {arrow} {ts_str} | {h_dir} | {prog_lbl} | {h_proto} {port_part}{svc_part}{st_part}{hit_part}")
            elif ip_is_blocked:
                lines.append("\n── CONNECTION & SERVICE HISTORY ──")
                lines.append("  No prior connections or services observed before this IP was blocked.")
        elif node.kind == "quarantine_vault":
            lines.extend([
                f"Vaulted Idle Blocked IPs: {md.get('hidden_blocked_count', 0):,}",
                f"Total Blocked IPs       : {md.get('total_blocked_count', 0):,}",
                "Open Firewall Rules to search, inspect, or remove vaulted IP blocks.",
            ])
        elif node.kind == "fleet_node":
            fl = md.get("fleet") or {}
            lines.extend([
                f"Fleet Peer : {fl.get('name') or node.label}",
                f"IP Address : {md.get('ip') or '—'}",
                f"Status     : {str(fl.get('status') or 'offline').upper()}",
                f"Profile    : {fl.get('profile') or '—'}",
                f"Hashes     : {fl.get('hashes', '—')}",
                f"Tamper     : {'YES — ALERT!' if fl.get('tamper') else 'OK'}",
                f"Panic Mode : {'ACTIVE' if fl.get('panic') else 'Normal'}",
            ])
        elif node.kind == "decoy_tower":
            lines.extend([
                f"Decoy Port: {md.get('port')}/{md.get('protocol')} ({md.get('category')})",
                f"State     : {'ARMED & LISTENING' if md.get('is_active') else 'OFFLINE'}",
                f"Hits      : {md.get('hits_count', 0)} trapped probes",
            ])
        elif node.kind == "service_pod":
            if "browser" in node.node_id:
                lines.extend([
                    f"Bridge    : 127.0.0.1:{md.get('port', 49211)} ({'ONLINE' if md.get('active') else 'OFFLINE'})",
                    f"Threats   : {md.get('threats_blocked', 0)} malicious URLs blocked",
                    f"Ads/Track : {md.get('ads_blocked', 0)} ads & trackers dropped",
                    f"Abuse.ch  : {md.get('abuse_ch_domains', 0):,} IOC domains loaded",
                ])
            elif "chronovault" in node.node_id:
                cv = md.get("chronovault", {})
                lines.extend([
                    f"CoW Engine: {'ACTIVE' if cv.get('is_enabled', True) else 'PAUSED'}",
                    f"Snapshots : {cv.get('active_snapshots', 0)} active | {cv.get('buffered_ram_mb', 0.0)} MB RAM",
                    f"Rollbacks : {cv.get('total_rollbacks', 0)} ransomware restorations",
                ])
                for alert in md.get("alerts", [])[:3]:
                    lines.append(f"  Alert: {alert}")
            elif "ghostgate" in node.node_id:
                gg = md.get("ghostgate", {})
                ex = md.get("exploit_shield", {})
                lines.extend([
                    f"GhostGate : {gg.get('total_audited_threads', 0)} threads audited ({gg.get('total_findings', len(gg.get('recent_findings', []) or []))} findings)",
                    f"Exploit   : ASR {ex.get('active_asr_rules', 0)}/{ex.get('asr_rules_count', 16)} • {ex.get('exploits_intercepted', 0)} blocked",
                    f"Hardening : {ex.get('hardening_profile', 'Recommended')}",
                ])
            elif "email" in node.node_id:
                em = md.get("email_shield", {})
                lines.extend([
                    f"EmailWatch: {'ACTIVE' if em.get('is_running') else 'IDLE'}",
                    f"Scanned   : {em.get('attachments_scanned', 0)} attachments ({em.get('threats_intercepted', 0)} blocked)",
                    f"Vault     : {md.get('quarantined_count', 0)} encrypted quarantine items",
                ])
            elif "aegismind" in node.node_id:
                am = md.get("aegismind", {})
                lines.extend([
                    f"State     : {'ACTIVE' if am.get('is_running') else 'STANDBY'} (Auto-Contain: {am.get('auto_contain', True)})",
                    f"Clusters  : {am.get('elevated_clusters', 0)} elevated / {am.get('contained_clusters', 0)} contained",
                    f"Sensors   : {am.get('agentic_bursts_caught', 0)} bursts | {am.get('indirect_syscalls_caught', 0)} syscalls | {am.get('phantom_hits', 0)} decoy hits",
                    f"Decoy Port: 127.0.0.1:{am.get('phantom_port', 0) or '—'} | IPC Probes: {am.get('control_plane_probes', 0)}",
                ])
            elif "canary" in md:
                cn = md["canary"]
                lines.extend([
                    f"Token Name: {cn.get('token_name', 'Bait')}",
                    f"Status    : {cn.get('status', 'ACTIVE')}",
                    f"Path      : {cn.get('file_path', '—')}",
                ])
        elif node.kind == "orbital_intel":
            if "darkweb" in node.node_id:
                dw = md.get("darkweb", {})
                lines.extend([
                    f"Monitored : {dw.get('total_monitored', 0)} email identities",
                    f"Compromised: {dw.get('compromised_accounts', 0)} breaches detected",
                    f"Last Sync : {dw.get('last_sync') or dw.get('last_check') or 'Never'}",
                ])
            else:
                mir = md.get("miragenet", {})
                lines.extend([
                    f"Abuse.ch  : {md.get('abuse_ch_domains', 0):,} malicious domains",
                    f"MirageNet : {'ENABLED' if mir.get('is_enabled', True) else 'PAUSED'}",
                    f"Shells    : {mir.get('total_shell_sessions', 0)} sessions ({mir.get('total_commands_captured', 0)} cmds)",
                    f"Tarpit    : {mir.get('tarpit_requests_trapped', 0)} scanner requests trapped",
                    f"CanaryHit : {mir.get('deanonymized_attackers_count', 0)} de-anonymized attackers",
                ])
        elif node.kind == "port_gate":
            if md.get("is_lease"):
                lease = md.get("lease", {})
                lines.extend([
                    f"Lease ID  : {lease.get('lease_id', '—')}",
                    f"Port/Proto: {md.get('port')}/{md.get('protocol')}",
                    f"Owner App : {lease.get('process_name', 'dev_server')}",
                    f"Remaining : {lease.get('remaining_sec', 0)}s",
                ])
            else:
                rule = md.get("rule", {})
                lines.extend([
                    f"Rule Name : {rule.get('name', '—')}",
                    f"Policy    : {str(rule.get('direction', '')).upper()} • {str(rule.get('action', '')).upper()}",
                    f"Port/Proto: {md.get('port')}/{md.get('protocol')}",
                    f"Enabled   : {'YES' if rule.get('enabled', True) else 'NO'}",
                ])

        if out_edges:
            lines.append("\n── OUTBOUND (Inside → Outside) ──")
            for e in out_edges[:10]:
                peer_id = e.target_id if e.source_id == node_id else e.source_id
                peer_lbl = node_labels.get(peer_id, peer_id.replace("ext:", ""))
                lines.append(f"  ↗ {peer_lbl} {e.label}" + (" [BLOCKED]" if e.is_blocked else ""))
        if in_edges:
            lines.append("\n── INBOUND (Outside → Inside) ──")
            for e in in_edges[:10]:
                peer_id = e.source_id if e.target_id == node_id else e.target_id
                peer_lbl = node_labels.get(peer_id, peer_id.replace("ext:", ""))
                lines.append(f"  ↙ {peer_lbl} {e.label}" + (" [BLOCKED]" if e.is_blocked else ""))
        if int_edges:
            lines.append("\n── INTERNAL (Inside ↔ Inside) ──")
            for e in int_edges[:10]:
                peer_id = e.target_id if e.source_id == node_id else e.source_id
                peer_lbl = node_labels.get(peer_id, peer_id)
                lines.append(f"  🔁 {peer_lbl} ({e.category}): {e.label}")

        if self._deep_target_key == f"node:{node_id}" and self._deep_preview_text:
            lines.append(self._deep_preview_text)
        insp_text = "\n".join(lines)
        if self._render_sigs.get("insp_text") != ("node", node_id, insp_text):
            self._render_sigs["insp_text"] = ("node", node_id, insp_text)
            vbar = self.txt_inspector.verticalScrollBar()
            spos = vbar.value() if vbar else 0
            self.txt_inspector.setPlainText(insp_text)
            if vbar:
                vbar.setValue(min(spos, vbar.maximum()))
        self._build_node_actions(node, out_edges + in_edges)
        if self._deep_target_key != f"node:{node_id}":
            self._schedule_deep_dossier(node=node, force=False)

    def _on_edge_selected(self, edge_id: str, sync_target: bool = True):
        if not self._snapshot:
            return
        edge = next((e for e in self._snapshot.edges if e.edge_id == edge_id), None)
        if not edge:
            # Edge closed on refresh -> fall back gracefully to citadel or node
            self.canvas.selected_edge_id = None
            target = self.canvas.selected_node_id or "core:citadel"
            self.canvas.selected_node_id = target
            self._on_node_selected(target, sync_target=sync_target)
            return
        self.canvas.selected_edge_id = edge_id
        self.canvas.selected_node_id = None
        if sync_target:
            self.canvas._has_user_selection = True
        if HAS_PYQT6:
            self.canvas.update()
        node_labels = {n.node_id: n.label for n in self._snapshot.nodes}
        src_lbl = node_labels.get(edge.source_id, edge.source_id)
        dst_lbl = node_labels.get(edge.target_id, edge.target_id)
        self.lbl_sel_title.setText(f"CONDUIT: {edge.direction}")
        self.lbl_sel_badges.setText(f"{edge.protocol} • {edge.category.upper()} • {edge.state}")
        rip = str(edge.metadata.get("remote_ip", "") or "")
        if sync_target and rip and classify_ip_scope(rip) != "LOOPBACK":
            self._load_target_ip_passively(rip, reason="edge")
        ip_is_blocked = self._is_ip_currently_blocked(rip) if rip else False
        edge_svc = str(edge.metadata.get("service", "") or "") or resolve_service_name(
            protocol=edge.protocol, local_port=edge.local_port, remote_port=edge.remote_port, direction=edge.direction
        )
        edge_progs = [str(p) for p in (edge.metadata.get("programs") or ()) if p]
        edge_pids = [int(p) for p in (edge.metadata.get("pids") or ()) if int(p or 0) > 0]
        lines = [
            f"Source   : {src_lbl} ({edge.source_id})",
            f"Target   : {dst_lbl} ({edge.target_id})",
            f"Direction: {edge.direction}",
            f"Service  : {edge_svc or '—'}" + (f" ({', '.join(edge_progs)})" if edge_progs else ""),
            f"PIDs     : {', '.join(str(p) for p in edge_pids) if edge_pids else '—'}",
            f"Ports    : local={edge.local_port} -> remote={edge.remote_port}",
            f"State    : {edge.state} ({edge.conn_count} flow(s))",
            f"Blocked  : {'YES' if (ip_is_blocked or (not rip and edge.is_blocked)) else 'NO'}",
            f"Label    : {edge.label}",
        ]
        if edge.metadata.get("is_geo_attacker"):
            ginfo = edge.metadata.get("geo_attack_info") or {}
            lines.append(
                f"GEO-ATK  : FLAGGED DARK-RED ({ginfo.get('country_name') or ginfo.get('country_code') or 'Attack DB'} • {ginfo.get('vector') or 'Known Attacker'})"
            )
        if edge.metadata.get("is_infected"):
            lines.append("INFECTED : FLAGGED RED (Endpoint or flow tied to active infection)")
        if edge.is_beacon:
            lines.append(f"Beacon   : ~{edge.beacon_interval}s periodic interval detected!")
        if self._deep_target_key == f"edge:{edge_id}" and self._deep_preview_text:
            lines.append(self._deep_preview_text)
        insp_text = "\n".join(lines)
        if self._render_sigs.get("insp_text") != ("edge", edge_id, insp_text):
            self._render_sigs["insp_text"] = ("edge", edge_id, insp_text)
            self.txt_inspector.setPlainText(insp_text)
        if self._deep_target_key != f"edge:{edge_id}":
            self._schedule_deep_dossier(edge=edge, force=False)

        act_sig = ("edge", edge_id, rip, ip_is_blocked)
        if self._render_sigs.get("actions") == act_sig:
            return
        self._render_sigs["actions"] = act_sig
        self._clear_action_buttons()

        btns: List[Tuple[str, str, Any]] = []
        if rip and classify_ip_scope(rip) != "LOOPBACK":
            btns.append((f"📋 Copy IP {rip}", "", lambda _=False, ip=rip: self._copy_text_to_clipboard(ip)))
            btns.append(("🛡️ Audit Dossier", "suggested-action", lambda _=False, ip=rip: self._open_ip_in_audit_enterprise(ip)))
            if ip_is_blocked:
                btns.append((f"🟢 Unblock {rip}", "suggested-action", lambda _=False, ip=rip: self._action_block_ip(ip, False)))
            else:
                btns.append((f"🚫 Block IP {rip}", "destructive-action", lambda _=False, ip=rip: self._action_block_ip(ip, True)))
            btns.append(("🔬 167 Forensics", "suggested-action", lambda _=False, ip=rip: self.analyze_packets_for_ip(ip, switch_tab=True)))
            btns.append(("🌍 Check in World Map", "suggested-action", lambda _=False, ip=rip: self.check_ip_in_world_map(ip, ensure_visible=True)))
            btns.append(("🎯 Scan Target IP", "", lambda _=False, ip=rip: self.scan_target_ip(ip, include_whois=True, include_traceroute=True, switch_tab=True)))
            btns.append(("🔍 Manual WHOIS", "", lambda _=False, ip=rip: self.whois_for_ip(ip, switch_tab=True)))
            btns.append(("🛰️ Manual Traceroute", "", lambda _=False, ip=rip: self.traceroute_for_ip(ip, switch_tab=True)))
        btns.append(("🎯 Focus Source", "", lambda _=False, nid=edge.source_id: self.canvas.focus_node(nid, dive=True)))
        btns.append(("🎯 Focus Target", "", lambda _=False, nid=edge.target_id: self.canvas.focus_node(nid, dive=True)))

        for idx, (text, css_cls, cb) in enumerate(btns):
            btn = QPushButton(text)
            if css_cls:
                btn.setProperty("class", css_cls)
            btn.clicked.connect(cb)
            self.actions_grid.addWidget(btn, idx // 2, idx % 2)

    # ── Deep Local Forensics Dossier (PIDs, Files, DLLs, Services) ──────

    def _schedule_deep_dossier(
        self,
        node: Optional[CyberNode] = None,
        edge: Optional[CyberEdge] = None,
        force: bool = False,
    ) -> None:
        if not HAS_PYQT6:
            return
        if node is None and edge is None:
            return
        target_key = f"node:{node.node_id}" if node is not None else f"edge:{edge.edge_id}"
        self._deep_target_key = target_key
        self._deep_preview_text = ""
        self._deep_req_id += 1
        req_id = self._deep_req_id
        snap = self._snapshot

        if hasattr(self, "lbl_deep_status"):
            self.lbl_deep_status.setText("⏳ Scanning live PIDs, open files, DLLs & services...")

        def _worker():
            try:
                if node is not None:
                    res = self.telemetry.inspect_node_deep(node, snapshot=snap, force=force)
                else:
                    res = self.telemetry.inspect_edge_deep(edge, snapshot=snap, force=force)
                res["_target_key"] = target_key
            except Exception as exc:
                res = {"_target_key": target_key, "error": str(exc), "processes": [], "services": [], "audit_files": []}
            try:
                if self.deep_dossier_ready is not None:
                    self.deep_dossier_ready.emit(req_id, res)
            except Exception:
                pass

        ex = getattr(self, "_deep_executor", None)
        if ex is not None:
            try:
                ex.submit(_worker)
                return
            except Exception:
                pass
        threading.Thread(target=_worker, daemon=True, name="gibson_deep_once").start()

    def _refresh_current_deep_dossier(self, force: bool = True) -> None:
        if not self._snapshot:
            return
        if self.canvas.selected_edge_id:
            edge = next((e for e in self._snapshot.edges if e.edge_id == self.canvas.selected_edge_id), None)
            if edge:
                self._schedule_deep_dossier(edge=edge, force=force)
        elif self.canvas.selected_node_id:
            node = next((n for n in self._snapshot.nodes if n.node_id == self.canvas.selected_node_id), None)
            if node:
                self._schedule_deep_dossier(node=node, force=force)

    @staticmethod
    def _fmt_uptime(sec: float) -> str:
        s = max(0, int(sec or 0))
        d, rem = divmod(s, 86400)
        h, rem = divmod(rem, 3600)
        m, ss = divmod(rem, 60)
        if d > 0:
            return f"{d}d {h}h {m}m"
        if h > 0:
            return f"{h}h {m}m"
        if m > 0:
            return f"{m}m {ss}s"
        return f"{ss}s"

    def _on_deep_dossier_ready(self, req_id: int, dossier: Any) -> None:
        if req_id != self._deep_req_id or not isinstance(dossier, dict):
            return
        self._last_deep_dossier = dossier
        procs = list(dossier.get("processes") or [])
        svcs = list(dossier.get("services") or [])
        audit_files = list(dossier.get("audit_files") or [])

        total_files = sum(int(p.get("open_files_total", len(p.get("open_files") or [])) or 0) for p in procs)
        sens_files = sum(int(p.get("sensitive_files_count", 0) or 0) for p in procs)
        notable_dlls = sum(int(p.get("notable_dlls_count", 0) or 0) for p in procs)

        if hasattr(self, "lbl_deep_status"):
            parts = [f"{len(procs)} PID{'s' if len(procs) != 1 else ''}"]
            parts.append(f"{total_files} open file{'s' if total_files != 1 else ''}" + (f" ({sens_files} sensitive!)" if sens_files else ""))
            if notable_dlls:
                parts.append(f"{notable_dlls} non-OS DLL{'s' if notable_dlls != 1 else ''}")
            parts.append(f"{len(svcs)} service{'s' if len(svcs) != 1 else ''}")
            if audit_files:
                parts.append(f"{len(audit_files)} audit file{'s' if len(audit_files) != 1 else ''}")
            prefix = "⚠️" if sens_files else "📂"
            self.lbl_deep_status.setText(f"{prefix} " + " • ".join(parts))

        if hasattr(self, "insp_tabs"):
            self.insp_tabs.setTabText(1, f"📂 PIDs & Files ({len(procs)}/{total_files})" if procs else "📂 PIDs & Files")
            self.insp_tabs.setTabText(2, f"🔌 Services ({len(svcs)})" if svcs else "🔌 Services")

        # Build concise preview appended to main Dossier text so user sees PIDs & files immediately
        preview_lines: List[str] = []
        if procs:
            preview_lines.append("\n── LIVE PROCESS & FILE FORENSICS ──")
            for p in procs[:5]:
                pname = p.get("name") or f"PID {p.get('pid')}"
                pid_v = p.get("pid", 0)
                user = p.get("username") or "—"
                ram = p.get("ram_rss_mb", 0.0)
                cpu = p.get("cpu_percent", 0.0)
                thr = p.get("num_threads", 0)
                hnd = p.get("num_handles", 0)
                up = self._fmt_uptime(p.get("uptime_sec", 0.0))
                sig = "SIGNED" if p.get("is_signed") else ("STAGING!" if p.get("in_staging_dir") else "UNSIGNED")
                preview_lines.append(f"• {pname} (PID {pid_v}) [{sig}] • User: {user}")
                preview_lines.append(f"  CPU {cpu}% | RAM {ram} MB | Thr {thr} | Hnd {hnd} | Up {up}")
                if p.get("ancestry"):
                    chain = " → ".join(a.get("name", "?") for a in p["ancestry"][-4:]) + f" → {pname}"
                    preview_lines.append(f"  Lineage: {chain}")
                if p.get("exe_path"):
                    preview_lines.append(f"  Exe    : {p['exe_path']}")
                if p.get("cmdline"):
                    preview_lines.append(f"  Cmd    : {p['cmdline'][:140]}" + ("..." if len(p["cmdline"]) > 140 else ""))
                if p.get("sha256"):
                    preview_lines.append(f"  SHA-256: {p['sha256'][:24]}..." if len(p["sha256"]) > 24 else f"  SHA-256: {p['sha256']}")
                ofiles = p.get("open_files") or []
                if ofiles:
                    preview_lines.append(f"  Open Files ({p.get('open_files_total', len(ofiles))}):")
                    for fo in ofiles[:4]:
                        preview_lines.append(f"    [{fo.get('sensitivity', 'LOW')}] {os.path.basename(fo.get('file_path', ''))} ({fo.get('category', '')})")
                    if int(p.get("open_files_total", 0) or 0) > 4:
                        preview_lines.append(f"    ... +{int(p['open_files_total']) - 4} more in '📂 PIDs & Files' tab")
                elif p.get("open_files_restricted"):
                    preview_lines.append("  Open Files: Access Denied (run elevated to enumerate)")
                elif p.get("error"):
                    preview_lines.append(f"  Note   : {p['error']}")
        if audit_files:
            preview_lines.append(f"\n── AUDIT FILE HISTORY ({len(audit_files)}) ──")
            for af in audit_files[:5]:
                fp = str(af.get("file_path") or "")
                preview_lines.append(
                    f"  [{af.get('sensitivity_level', 'LOW')}] {af.get('process_name', '?')} → {os.path.basename(fp)}"
                )
        self._deep_preview_text = "\n".join(preview_lines)

        # Append preview cleanly without resetting scroll
        cur_key = self._deep_target_key
        if dossier.get("_target_key") == cur_key and hasattr(self, "txt_inspector") and self._deep_preview_text:
            base_txt = self.txt_inspector.toPlainText()
            marker = "\n── LIVE PROCESS & FILE FORENSICS ──"
            marker2 = "\n── AUDIT FILE HISTORY ("
            if marker in base_txt:
                base_txt = base_txt.split(marker, 1)[0].rstrip()
            elif marker2 in base_txt:
                base_txt = base_txt.split(marker2, 1)[0].rstrip()
            merged = base_txt + "\n" + self._deep_preview_text
            vbar = self.txt_inspector.verticalScrollBar()
            spos = vbar.value() if vbar else 0
            self.txt_inspector.setPlainText(merged)
            self._render_sigs["insp_text"] = ("deep", cur_key, merged)
            if vbar:
                vbar.setValue(min(spos, vbar.maximum()))

        self._render_deep_dossier_views()

    def _render_deep_dossier_views(self) -> None:
        if not HAS_PYQT6:
            return
        dossier = self._last_deep_dossier
        if not dossier:
            return
        q = self.edit_deep_filter.text().strip().lower() if hasattr(self, "edit_deep_filter") else ""

        # Populate PIDs / Open Files / DLLs Tree
        if hasattr(self, "tree_deep_files"):
            self.tree_deep_files.setUpdatesEnabled(False)
            try:
                self.tree_deep_files.clear()
                sev_colors = {
                    "CRITICAL": QColor("#ff4d4f"),
                    "HIGH": QColor("#fbbf24"),
                    "MEDIUM": QColor("#38bdf8"),
                    "LOW": QColor("#94a3b8"),
                }

                for p in dossier.get("processes") or []:
                    pid_v = int(p.get("pid", 0) or 0)
                    pname = str(p.get("name") or f"PID {pid_v}")
                    sig_tag = "SIGNED" if p.get("is_signed") else ("STAGING!" if p.get("in_staging_dir") else "UNSIGNED")
                    p_blob = f"{pid_v} {pname} {p.get('exe_path', '')} {p.get('cmdline', '')} {p.get('username', '')}".lower()

                    root_it = QTreeWidgetItem([
                        f"⚙️ {pname} (PID {pid_v})",
                        f"{sig_tag} • RAM {p.get('ram_rss_mb', 0)}MB • CPU {p.get('cpu_percent', 0)}%",
                    ])
                    root_it.setData(0, Qt.ItemDataRole.UserRole, {"type": "pid", "pid": pid_v, "path": p.get("exe_path", "")})
                    root_it.setForeground(0, QColor("#ff4d4f") if p.get("in_staging_dir") else QColor("#22d3ee"))
                    any_child_match = (not q) or (q in p_blob)

                    # Identity & Resources
                    id_grp = QTreeWidgetItem(["🧾 Identity & Resources", f"{p.get('status', 'running')} • Up {self._fmt_uptime(p.get('uptime_sec', 0))}"])
                    for k_lbl, v_txt, copy_val in (
                        ("User", p.get("username") or "—", p.get("username") or ""),
                        ("Parent / PPID", f"{p.get('parent_name') or '—'} ({p.get('ppid', 0)})", str(p.get("ppid", 0))),
                        ("Lineage", " → ".join(a.get("name", "?") for a in (p.get("ancestry") or [])) or "—", ""),
                        ("Executable", p.get("exe_path") or "—", p.get("exe_path") or ""),
                        ("Command Line", p.get("cmdline") or "—", p.get("cmdline") or ""),
                        ("Working Dir", p.get("cwd") or "—", p.get("cwd") or ""),
                        ("SHA-256", p.get("sha256") or "—", p.get("sha256") or ""),
                        ("Threads / Handles", f"{p.get('num_threads', 0)} threads • {p.get('num_handles', 0)} handles", ""),
                        ("Memory", f"RSS {p.get('ram_rss_mb', 0)} MB | VMS {p.get('ram_vms_mb', 0)} MB ({p.get('ram_percent', 0)}%)", ""),
                        ("Disk I/O", f"Read {p.get('io_read_mb', 0)} MB | Write {p.get('io_write_mb', 0)} MB", ""),
                    ):
                        if q and q not in k_lbl.lower() and q not in str(v_txt).lower() and not any_child_match:
                            continue
                        ci = QTreeWidgetItem([k_lbl, str(v_txt)])
                        if copy_val and os.path.exists(copy_val):
                            ci.setData(0, Qt.ItemDataRole.UserRole, {"type": "path", "path": copy_val})
                        elif copy_val:
                            ci.setData(0, Qt.ItemDataRole.UserRole, {"type": "text", "text": copy_val})
                        id_grp.addChild(ci)
                    if id_grp.childCount() > 0:
                        root_it.addChild(id_grp)

                    # Open Files
                    ofiles = list(p.get("open_files") or [])
                    matched_of = [f for f in ofiles if not q or q in f.get("file_path", "").lower() or q in f.get("category", "").lower() or q in f.get("sensitivity", "").lower()]
                    of_grp = QTreeWidgetItem([
                        f"📂 Open Files ({len(matched_of)}/{p.get('open_files_total', len(ofiles))})",
                        f"{p.get('sensitive_files_count', 0)} sensitive" if p.get("sensitive_files_count") else ("Restricted" if p.get("open_files_restricted") else "OK"),
                    ])
                    if p.get("open_files_restricted"):
                        of_grp.addChild(QTreeWidgetItem(["Access denied (run elevated for full handle list)", "RESTRICTED"]))
                    for fo in matched_of:
                        sev = str(fo.get("sensitivity", "LOW"))
                        fp = str(fo.get("file_path", ""))
                        fi = QTreeWidgetItem([os.path.basename(fp) or fp, f"[{sev}] {fo.get('category', '')} • {fp}"])
                        fi.setForeground(1, sev_colors.get(sev, QColor("#94a3b8")))
                        fi.setToolTip(0, fp)
                        fi.setToolTip(1, fp)
                        fi.setData(0, Qt.ItemDataRole.UserRole, {"type": "path", "path": fp})
                        of_grp.addChild(fi)
                    if of_grp.childCount() > 0 or not q:
                        root_it.addChild(of_grp)
                        of_grp.setExpanded(True)

                    # Notable Loaded DLLs / Modules
                    dlls = list(p.get("dlls") or [])
                    matched_dlls = [d for d in dlls if not q or q in d.get("path", "").lower() or q in d.get("name", "").lower()]
                    if matched_dlls or not q:
                        dll_grp = QTreeWidgetItem([
                            f"🧩 Loaded DLLs / Modules ({len(matched_dlls)}/{p.get('dlls_total', len(dlls))})",
                            f"{p.get('notable_dlls_count', 0)} non-Windows",
                        ])
                        for dl in matched_dlls:
                            tag = "⚠️ STAGING" if dl.get("is_staging") else ("3rd-Party" if not dl.get("is_system") else "OS")
                            dp = str(dl.get("path", ""))
                            di = QTreeWidgetItem([dl.get("name", dp), f"[{tag}] {dl.get('rss_kb', 0)} KB • {dp}"])
                            di.setForeground(1, QColor("#ff4d4f") if dl.get("is_staging") else (QColor("#fbbf24") if not dl.get("is_system") else QColor("#64748b")))
                            di.setToolTip(0, dp)
                            di.setData(0, Qt.ItemDataRole.UserRole, {"type": "path", "path": dp})
                            dll_grp.addChild(di)
                        root_it.addChild(dll_grp)

                    # Live Sockets owned by PID
                    socks = list(p.get("sockets") or [])
                    matched_sk = [s for s in socks if not q or q in str(s).lower()]
                    if matched_sk:
                        sk_grp = QTreeWidgetItem([f"🌐 Live PID Sockets ({len(matched_sk)})", "TCP / UDP"])
                        for sk in matched_sk[:40]:
                            l_ep = f"{sk.get('local_ip') or '*'}:{sk.get('local_port')}"
                            r_ep = f"{sk.get('remote_ip') or '*'}:{sk.get('remote_port')}" if sk.get("remote_ip") else "LISTEN"
                            si = QTreeWidgetItem([
                                f"{sk.get('direction')} {sk.get('protocol')} {sk.get('service')}",
                                f"{l_ep} ↔ {r_ep} ({sk.get('state')})",
                            ])
                            if sk.get("remote_ip") and classify_ip_scope(sk["remote_ip"]) != "LOOPBACK":
                                si.setData(0, Qt.ItemDataRole.UserRole, {"type": "ip", "ip": sk["remote_ip"]})
                            sk_grp.addChild(si)
                        root_it.addChild(sk_grp)

                    if any_child_match or root_it.childCount() > 0:
                        self.tree_deep_files.addTopLevelItem(root_it)
                        root_it.setExpanded(len(dossier.get("processes") or []) <= 2)

                # Historical EnterpriseAudit file accesses
                audit_files = list(dossier.get("audit_files") or [])
                matched_af = [af for af in audit_files if not q or q in str(af.get("file_path", "")).lower() or q in str(af.get("process_name", "")).lower()]
                if matched_af:
                    af_root = QTreeWidgetItem([f"🗄️ Historical Audit Files ({len(matched_af)})", "EnterpriseAudit DB"])
                    af_root.setForeground(0, QColor("#c084fc"))
                    for af in matched_af:
                        fp = str(af.get("file_path") or "")
                        sev = str(af.get("sensitivity_level") or "LOW")
                        ts_s = time.strftime("%Y-%m-%d %H:%M", time.localtime(float(af.get("last_seen") or 0))) if af.get("last_seen") else "—"
                        ai = QTreeWidgetItem([
                            f"{af.get('process_name', '?')} → {os.path.basename(fp) or fp}",
                            f"[{sev}] {ts_s} • {af.get('file_category', '')}",
                        ])
                        ai.setForeground(1, sev_colors.get(sev, QColor("#94a3b8")))
                        ai.setToolTip(0, fp)
                        ai.setData(0, Qt.ItemDataRole.UserRole, {"type": "path", "path": fp})
                        af_root.addChild(ai)
                    self.tree_deep_files.addTopLevelItem(af_root)
                    af_root.setExpanded(True)

                if self.tree_deep_files.topLevelItemCount() == 0:
                    self.tree_deep_files.addTopLevelItem(QTreeWidgetItem(["No matching live PIDs or files found.", "—"]))
            finally:
                self.tree_deep_files.setUpdatesEnabled(True)

        # Populate Services & Ports Matrix Table
        if hasattr(self, "tbl_deep_services"):
            svcs = list(dossier.get("services") or [])
            self.tbl_deep_services.setSortingEnabled(False)
            self.tbl_deep_services.setRowCount(0)
            for r_i, sp in enumerate(svcs):
                self.tbl_deep_services.insertRow(r_i)
                direction = str(sp.get("direction") or "OUTBOUND")
                svc_name = str(sp.get("service") or "—")
                proto = str(sp.get("protocol") or "TCP")
                lp = int(sp.get("local_port") or 0)
                rp = int(sp.get("remote_port") or 0)
                ports_txt = f":{lp} → :{rp}" if (lp and rp) else (f":{lp}" if lp else (f":{rp}" if rp else "—"))
                st_txt = f"{sp.get('state') or '—'}" + (f" x{sp.get('count')}" if int(sp.get("count") or 1) > 1 else "")
                pid_i = int(sp.get("pid") or 0)
                prog_txt = str(sp.get("program") or "—") + (f" ({pid_i})" if pid_i > 0 else "")
                peer_ip = str(sp.get("remote_ip") or "")

                d_it = QTableWidgetItem(direction)
                d_it.setForeground(QColor("#38bdf8" if direction == "OUTBOUND" else ("#fb923c" if direction == "INBOUND" else "#34d399")))
                vals = (d_it, QTableWidgetItem(svc_name), QTableWidgetItem(proto), QTableWidgetItem(ports_txt), QTableWidgetItem(st_txt), QTableWidgetItem(prog_txt))
                for c_i, cell in enumerate(vals):
                    if c_i == 0:
                        cell.setData(Qt.ItemDataRole.UserRole, {"pid": pid_i, "ip": peer_ip})
                    self.tbl_deep_services.setItem(r_i, c_i, cell)
            self.tbl_deep_services.setSortingEnabled(True)

    def _on_deep_tree_double_clicked(self, item: Any, _col: int) -> None:
        meta = item.data(0, Qt.ItemDataRole.UserRole) if item is not None else None
        if not isinstance(meta, dict):
            return
        mtype = meta.get("type")
        if mtype == "path" and meta.get("path"):
            fp = str(meta["path"])
            if os.path.exists(fp):
                import subprocess
                try:
                    subprocess.Popen(["explorer.exe", "/select,", os.path.normpath(fp)])
                except Exception:
                    pass
        elif mtype == "ip" and meta.get("ip"):
            self.focus_query(str(meta["ip"]))
        elif mtype == "pid" and meta.get("pid"):
            self.focus_query(str(meta["pid"]))

    def _on_deep_tree_context_menu(self, pos: Any) -> None:
        if not HAS_PYQT6:
            return
        item = self.tree_deep_files.itemAt(pos)
        if item is None:
            return
        meta = item.data(0, Qt.ItemDataRole.UserRole) or {}
        menu = QMenu(self)
        fp = str(meta.get("path") or "")
        if fp:
            menu.addAction("📋 Copy Path", lambda _=False, p=fp: self._copy_text_to_clipboard(p))
            if os.path.exists(fp):
                menu.addAction("📁 Reveal in Explorer", lambda _=False: self._on_deep_tree_double_clicked(item, 0))
        val_txt = str(meta.get("text") or item.text(1) or item.text(0))
        menu.addAction("📋 Copy Value", lambda _=False, t=val_txt: self._copy_text_to_clipboard(t))
        pid_v = int(meta.get("pid") or 0)
        if pid_v > 4 and pid_v != os.getpid():
            menu.addSeparator()
            menu.addAction(f"💀 Kill PID {pid_v}", lambda _=False, p=pid_v: self._action_kill_pid(p))
            menu.addAction("⚡ GhostGate Audit", lambda _=False, p=pid_v, pr=item.text(0): self._action_ghostgate_pid(p, pr))
        ip_v = str(meta.get("ip") or "")
        if ip_v:
            menu.addSeparator()
            menu.addAction(f"🎯 Focus IP {ip_v}", lambda _=False, t=ip_v: self.focus_query(t))
            menu.addAction(f"📋 Copy IP {ip_v}", lambda _=False, t=ip_v: self._copy_text_to_clipboard(t))
        menu.exec(self.tree_deep_files.viewport().mapToGlobal(pos))

    def _on_deep_service_double_clicked(self, row: int, _col: int) -> None:
        if not HAS_PYQT6:
            return
        it = self.tbl_deep_services.item(row, 0)
        meta = it.data(Qt.ItemDataRole.UserRole) if it is not None else None
        if not isinstance(meta, dict):
            return
        pid_v = int(meta.get("pid") or 0)
        ip_v = str(meta.get("ip") or "")
        if pid_v > 0 and self._snapshot and any(n.node_id == f"proc:pid:{pid_v}" for n in self._snapshot.nodes):
            nid = f"proc:pid:{pid_v}"
            if self.canvas.selected_node_id != nid:
                self.canvas.focus_node(nid, dive=True)
                self._on_node_selected(nid)
                return
        if ip_v and self._snapshot and any(n.node_id == f"ext:{ip_v}" for n in self._snapshot.nodes):
            nid = f"ext:{ip_v}"
            self.canvas.focus_node(nid, dive=True)
            self._on_node_selected(nid)

    def _copy_full_deep_dossier(self) -> None:
        dossier = self._last_deep_dossier
        if not dossier:
            return
        out = [self.txt_inspector.toPlainText(), "", "=== FULL DEEP FORENSICS JSON ===", json.dumps(dossier, indent=2, default=str)]
        if self._copy_text_to_clipboard("\n".join(out)):
            if hasattr(self, "lbl_deep_status"):
                self.lbl_deep_status.setText("📋 Full forensic dossier copied to clipboard!")

    def _build_node_actions(self, node: CyberNode, connected_remote_edges: Optional[List[CyberEdge]] = None):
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

            # Quick WHOIS / Traceroute / World Map shortcut for the busiest NON-LOOPBACK connected remote IP
            wan_edges = [
                e for e in (connected_remote_edges or [])
                if str(e.metadata.get("remote_ip", "") or "")
                and classify_ip_scope(str(e.metadata.get("remote_ip", ""))) != "LOOPBACK"
            ]
            if wan_edges:
                top_edge = max(wan_edges, key=lambda e: e.conn_count)
                top_rip = str(top_edge.metadata.get("remote_ip", "") or "")
                buttons.append((f"🔬 167 Forensics {top_rip}", "suggested-action", lambda _=False, ip=top_rip: self.analyze_packets_for_ip(ip, switch_tab=True)))
                buttons.append((f"🌍 World Map {top_rip}", "suggested-action", lambda _=False, ip=top_rip: self.check_ip_in_world_map(ip, ensure_visible=True)))
                buttons.append((f"🔍 WHOIS {top_rip}", "", lambda _=False, ip=top_rip: self.whois_for_ip(ip, switch_tab=True)))
                buttons.append((f"🛰️ Trace {top_rip}", "", lambda _=False, ip=top_rip: self.traceroute_for_ip(ip, switch_tab=True)))
            if node.risk_score >= 0.65 or md.get("is_infected"):
                buttons.append(("🛡️ Contain Proc + Peers", "destructive-action", lambda _=False, n=node, es=wan_edges: self._action_contain_process_and_peers(n, es)))

            buttons.append(("📡 In Net Monitor", "", lambda _=False: self.main_win.navigate_to("monitor", tab_index=0)))

        elif node.kind == "remote_host":
            ip = str(md.get("ip", "") or node.label)
            buttons.append((f"📋 Copy IP {ip}", "", lambda _=False, target=ip: self._copy_text_to_clipboard(target)))
            buttons.append(("🛡️ Audit Dossier", "suggested-action", lambda _=False, target=ip: self._open_ip_in_audit_enterprise(target)))
            buttons.append(("🔬 167 Forensics", "suggested-action", lambda _=False, target=ip: self.analyze_packets_for_ip(target, switch_tab=True)))
            buttons.append(("🌍 Check in World Map", "suggested-action", lambda _=False, target=ip: self.check_ip_in_world_map(target, ensure_visible=True)))
            buttons.append(("🎯 Scan Target IP", "", lambda _=False, target=ip: self.scan_target_ip(target, include_whois=True, include_traceroute=True, switch_tab=True)))
            buttons.append(("🔍 Manual WHOIS", "", lambda _=False, target=ip: self.whois_for_ip(target, switch_tab=True)))
            buttons.append(("🛰️ Manual Traceroute", "", lambda _=False, target=ip: self.traceroute_for_ip(target, switch_tab=True)))
            if self._is_ip_currently_blocked(ip, fallback=bool(md.get("is_blocked", False))):
                buttons.append((f"🟢 Unblock {ip}", "suggested-action", lambda _=False, target=ip: self._action_block_ip(target, False)))
            else:
                buttons.append((f"🚫 Block {ip}", "destructive-action", lambda _=False, target=ip: self._action_block_ip(target, True)))
            is_wl = ip in self._watchlist_ips
            buttons.append(("📍 Unpin Watchlist" if is_wl else "📌 Pin Watchlist", "", lambda _=False, target=ip: self._toggle_watchlist_ip(target)))
            buttons.append(("🧱 Open Rules", "", lambda _=False: self.main_win.navigate_to("rules")))

        elif node.kind == "quarantine_vault":
            buttons.append(("🧱 Open Firewall Rules", "suggested-action", lambda _=False: self.main_win.navigate_to("rules")))
        elif node.kind == "fleet_node":
            buttons.append(("🌐 Open AlchemyMesh™", "suggested-action", lambda _=False: self.main_win.navigate_to("fleet")))

        elif node.kind == "decoy_tower":
            port = int(md.get("port", 0) or 0)
            label = str(md.get("label", "Decoy"))
            if md.get("is_active"):
                buttons.append((f"⏹ Stop :{port}", "", lambda _=False, pt=port, lb=label: self._action_toggle_decoy(pt, lb, False)))
            else:
                buttons.append((f"▶ Arm :{port}", "suggested-action", lambda _=False, pt=port, lb=label: self._action_toggle_decoy(pt, lb, True)))
            buttons.append(("🍯 TrapNet Tab", "", lambda _=False: self.main_win.navigate_to("monitor", tab_index=1)))

        elif node.kind == "port_gate":
            if md.get("is_lease"):
                lease = md.get("lease", {})
                lid = lease.get("lease_id", "")
                if lid:
                    buttons.append(("🔒 Revoke Lease", "destructive-action", lambda _=False, l=lid: self._action_revoke_lease(l)))
            else:
                buttons.append(("🧱 Firewall Rules", "", lambda _=False: self.main_win.navigate_to("rules")))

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
            elif "aegismind" in node.node_id:
                buttons.append(("🧠 AegisMind™ Hub", "suggested-action", lambda _=False: self.main_win.navigate_to("aegismind")))
            elif "canary" in md:
                buttons.append(("🍯 HoneyToken Hub", "suggested-action", lambda _=False: self.main_win.navigate_to("monitor", tab_index=1)))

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

    # ── IP WHOIS Lookup & Live Traceroute Engine Binding ────────────────

    def _is_ip_currently_blocked(self, ip_str: str, fallback: bool = False) -> bool:
        fw = getattr(self.main_win, "fw_core", None)
        if fw is not None and hasattr(fw, "is_ip_blocked"):
            try:
                return bool(fw.is_ip_blocked(ip_str))
            except Exception:
                pass
        if self._snapshot:
            ext_node = next((n for n in self._snapshot.nodes if n.node_id == f"ext:{ip_str}"), None)
            if ext_node is not None:
                return bool(ext_node.metadata.get("is_blocked", False))
        return bool(fallback)

    def _sync_intel_block_button(self, *_args):
        if not HAS_PYQT6 or not hasattr(self, "btn_intel_block"):
            return
        raw = self.intel_ip_input.text().strip()
        ip_str = self._normalize_block_target(raw)
        if not ip_str:
            self.btn_intel_block.setText("🚫 Block IP")
            self.btn_intel_block.setEnabled(False)
            return

        if "/" not in ip_str and classify_ip_scope(ip_str) == "LOOPBACK":
            self.btn_intel_block.setText("🚫 Loopback")
            self.btn_intel_block.setEnabled(False)
            return

        self.btn_intel_block.setEnabled(True)
        blocked = self._is_ip_currently_blocked(ip_str)
        if blocked:
            self.btn_intel_block.setText(f"🟢 Unblock {ip_str}")
            repolish_widget(self.btn_intel_block, "suggested-action")
        else:
            self.btn_intel_block.setText(f"🚫 Block {ip_str}")
            repolish_widget(self.btn_intel_block, "destructive-action")

    def _on_click_scan_target(self):
        self.scan_target_ip(
            self.intel_ip_input.text(),
            include_whois=True,
            include_traceroute=True,
            switch_tab=False,
        )

    def _on_click_whois(self):
        self.whois_for_ip(self.intel_ip_input.text(), switch_tab=False)

    def _on_click_traceroute(self):
        self.traceroute_for_ip(self.intel_ip_input.text(), switch_tab=False)

    def _on_click_focus_intel_ip(self):
        try:
            ip_str = normalize_target_ip(self.intel_ip_input.text())
        except ValueError as exc:
            self.lbl_whois_status.setText(f"⚠️ {exc}")
            return
        self.canvas.focus_ip_target(ip_str, dive=True)
        if hasattr(self, "lbl_whois_status"):
            self.lbl_whois_status.setText(f"🎯 Focused {ip_str} on 3D map (auto-scan skipped).")

    def _on_click_block_intel_ip(self):
        ip_str = self._normalize_block_target(self.intel_ip_input.text())
        if not ip_str:
            return
        blocked = self._is_ip_currently_blocked(ip_str)
        self._action_block_ip(ip_str, not blocked)
        self._sync_intel_block_button()

    def _on_trace_hop_double_clicked(self, row: int, _col: int):
        if 0 <= row < len(self._trace_hops):
            hop = self._trace_hops[row]
            if hop.ip:
                self._load_target_ip_passively(hop.ip, reason="hop selected", force_input=True)
                self.canvas.focus_ip_target(hop.ip, dive=True)

    def analyze_packets_for_ip(self, raw_ip: str, switch_tab: bool = True) -> bool:
        """Opens 167 Forensics and starts live packet capture for an IP or '*'."""
        if not HAS_PYQT6 or not hasattr(self, "packet_widget") or self.packet_widget is None:
            return False
        raw_clean = (raw_ip or "*").strip()
        if raw_clean in ("*", "ALL", "all"):
            ip_str = "*"
        else:
            try:
                ip_str = normalize_target_ip(raw_clean)
            except ValueError:
                return False
            self._load_target_ip_passively(ip_str, reason="packet tap", force_input=True)

        if self._packet_dialog is not None and self._packet_dialog.isVisible():
            self._packet_dialog.raise_()
            self._packet_dialog.activateWindow()
        elif switch_tab and hasattr(self, "drawer_tabs"):
            self.drawer_tabs.setCurrentIndex(4)
        return self.packet_widget.start_capture_for_ip(ip_str)

    def _on_packet_capture_state_changed(self, active: bool, target_ip: str):
        if HAS_PYQT6 and hasattr(self, "canvas"):
            self.canvas.set_active_packet_tap(target_ip if active else "", None)

    def _on_packet_summary_updated(self, summary: Dict[str, Any]):
        if HAS_PYQT6 and hasattr(self, "canvas") and isinstance(summary, dict):
            if summary.get("running"):
                self.canvas.set_active_packet_tap(str(summary.get("target_ip", "")), summary)

    def _on_toggle_packet_popout(self, pop_out: bool):
        if not HAS_PYQT6 or not hasattr(self, "packet_widget") or self.packet_widget is None:
            return
        if pop_out:
            if self._packet_dialog is None:
                self._packet_dialog = PacketAnalyzerDialog(self)
                self._packet_dialog.closed_to_dock.connect(self._on_packet_dialog_closed)
            if self._packet_dock_layout is not None:
                self._packet_dock_layout.removeWidget(self.packet_widget)
            self._packet_dialog.host_widget(self.packet_widget)
            self.packet_widget.set_popped_out_state(True)
            self._packet_dialog.show()
            self._packet_dialog.raise_()
        else:
            if self._packet_dialog is not None:
                self._packet_dialog.close()

    def _on_packet_dialog_closed(self):
        if not HAS_PYQT6 or not hasattr(self, "packet_widget") or self.packet_widget is None:
            return
        if self._packet_dock_layout is not None:
            self._packet_dock_layout.addWidget(self.packet_widget)
            self.packet_widget.show()
        self.packet_widget.set_popped_out_state(False)
        if hasattr(self, "drawer_tabs"):
            self.drawer_tabs.setCurrentIndex(4)

    def scan_target_ip(
        self,
        raw_ip: str,
        include_whois: bool = True,
        include_traceroute: bool = True,
        switch_tab: bool = True,
    ) -> bool:
        """Manually executes requested target IP diagnostics (WHOIS / Traceroute)."""
        if not HAS_PYQT6:
            return False
        try:
            ip_str = normalize_target_ip(raw_ip)
        except ValueError as exc:
            if switch_tab and hasattr(self, "drawer_tabs"):
                self.drawer_tabs.setCurrentIndex(2)
            self.lbl_whois_status.setText(f"⚠️ {exc}")
            return False

        self._load_target_ip_passively(ip_str, reason="manual scan", force_input=True)
        if switch_tab and hasattr(self, "drawer_tabs"):
            self.drawer_tabs.setCurrentIndex(2)

        ran = False
        if include_whois:
            self.whois_for_ip(ip_str, switch_tab=switch_tab)
            ran = True
        if include_traceroute:
            self.traceroute_for_ip(ip_str, switch_tab=switch_tab)
            ran = True
        return ran

    def whois_for_ip(self, raw_ip: str, switch_tab: bool = True, include_ptr: Optional[bool] = None):
        """Starts a manual non-blocking WHOIS + RDAP (and optional PTR) lookup for an IPv4/IPv6 address."""
        if not HAS_PYQT6:
            return
        try:
            ip_str = normalize_target_ip(raw_ip)
        except ValueError as exc:
            if switch_tab and hasattr(self, "drawer_tabs"):
                self.drawer_tabs.setCurrentIndex(2)
            self.lbl_whois_status.setText(f"⚠️ {exc}")
            return

        if switch_tab and hasattr(self, "drawer_tabs"):
            self.drawer_tabs.setCurrentIndex(2)
        if self.intel_ip_input.text().strip() != ip_str:
            self.intel_ip_input.setText(ip_str)
        self._sync_intel_block_button()

        use_ptr = self._whois_include_ptr if include_ptr is None else bool(include_ptr)
        ptr_tag = " + PTR" if use_ptr else " (PTR skipped)"
        self._whois_req_id += 1
        req_id = self._whois_req_id
        self.lbl_whois_status.setText(f"⏳ Manual WHOIS / RDAP{ptr_tag} for {ip_str}...")
        self.btn_whois.setEnabled(False)

        def _worker():
            res = whois_lookup_ip(ip_str, include_ptr=use_ptr)
            try:
                self.whois_finished.emit(req_id, res)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True, name="gibson_whois_worker").start()

    def _on_whois_finished(self, req_id: int, res: WhoisResult):
        if req_id != self._whois_req_id:
            return
        self.btn_whois.setEnabled(True)
        self._last_whois_result = res
        if not res.success:
            self.lbl_whois_status.setText(f"⚠️ WHOIS failed for {res.ip}: {res.error}")
            self.txt_whois_summary.setPlainText(f"Lookup error for {res.ip}:\n{res.error}")
            return

        cache_tag = " [cached]" if res.cached else ""
        self.lbl_whois_status.setText(
            f"✅ {res.ip} • {res.registry or res.scope} ({res.source}){cache_tag}"
        )
        self._render_whois_text()
        if self._snapshot is not None:
            ext_node = next((n for n in self._snapshot.nodes if n.node_id == f"ext:{res.ip}"), None)
            if ext_node is not None:
                md = ext_node.metadata
                if res.ptr_hostname:
                    md["ptr_hostname"] = res.ptr_hostname
                if res.org_name:
                    md["org_name"] = res.org_name
                if res.asn:
                    md["asn"] = res.asn
                if res.country:
                    md["country"] = res.country
                self.canvas._metadata_rev += 1
                self.canvas._scene_pixmap = None
                self.canvas.update()
                if self.canvas.selected_node_id == ext_node.node_id:
                    self._on_node_selected(ext_node.node_id, sync_target=False)
        if res.country and HAS_PYQT6 and hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
            cached_g = get_cached_geo(res.ip)
            if cached_g and cached_g.success:
                wm = self.canvas.world_map_overlay
                if wm._current_ip == res.ip or not wm._current_ip:
                    wm.set_geo_result(cached_g)
                self._sync_world_map_hotspots()

    def _render_whois_text(self):
        res = self._last_whois_result
        if res is None:
            return
        if self.btn_whois_raw.isChecked():
            self.txt_whois_summary.setPlainText(res.raw_text or "(No raw WHOIS text returned)")
            return

        abuse_str = ", ".join(res.abuse_emails) if res.abuse_emails else "—"
        lines = [
            f"IP Address   : {res.ip} (IPv{res.ip_version} • {res.scope})",
            f"PTR Hostname : {res.ptr_hostname or '—'}",
            f"Organization : {res.org_name or '—'}",
            f"Network Name : {res.network_name or '—'}",
            f"CIDR Range   : {res.cidr or '—'}",
            f"ASN / Route  : {res.asn or '—'}" + (f" ({res.as_name})" if res.as_name else ""),
            f"Country / RIR: {res.country or '—'} | {res.registry or '—'}",
            f"Abuse Email  : {abuse_str}",
            f"WHOIS Server : {res.whois_server or '—'}",
            f"Created / Upd: {res.created or '—'} / {res.updated or '—'}",
        ]
        self.txt_whois_summary.setPlainText("\n".join(lines))

    def traceroute_for_ip(self, raw_ip: str, switch_tab: bool = True, resolve_ptr: Optional[bool] = None):
        """Starts a manual live-streaming traceroute and projects the path onto the 3D Gibson map."""
        if not HAS_PYQT6:
            return
        try:
            ip_str = normalize_target_ip(raw_ip)
        except ValueError as exc:
            if switch_tab and hasattr(self, "drawer_tabs"):
                self.drawer_tabs.setCurrentIndex(2)
            self.lbl_trace_status.setText(f"⚠️ {exc}")
            return

        self.stop_traceroute(quiet=True)

        if switch_tab and hasattr(self, "drawer_tabs"):
            self.drawer_tabs.setCurrentIndex(2)
        if self.intel_ip_input.text().strip() != ip_str:
            self.intel_ip_input.setText(ip_str)
        self._sync_intel_block_button()

        use_ptr = self._trace_resolve_ptr if resolve_ptr is None else bool(resolve_ptr)
        ptr_note = "with PTR DNS" if use_ptr else "numeric -d, PTR skipped"

        self._trace_req_id += 1
        req_id = self._trace_req_id
        cancel_ev = threading.Event()
        self._trace_cancel_event = cancel_ev
        self._trace_target_ip = ip_str
        self._trace_hops = []
        self._trace_reached = False
        self._trace_running = True

        self.trace_table.setRowCount(0)
        self.btn_trace.setEnabled(False)
        self.btn_trace_stop.setEnabled(True)
        self.lbl_trace_status.setText(f"🛰️ Tracing route to {ip_str} (max 30 hops, {ptr_note})...")
        self.canvas.set_traceroute_overlay(ip_str, [], running=True, completed=False, reached=False)
        self.canvas.focus_ip_target(ip_str, dive=True)

        def _on_hop(hop: TracerouteHop):
            try:
                self.trace_hop_received.emit(req_id, hop)
            except RuntimeError:
                pass

        def _on_ptr(hop_num: int, host: str):
            try:
                self.trace_ptr_updated.emit(req_id, hop_num, host)
            except RuntimeError:
                pass

        def _worker():
            res = run_traceroute_ip(
                ip_str,
                max_hops=30,
                timeout_ms=1500,
                on_hop=_on_hop,
                on_ptr=_on_ptr if use_ptr else None,
                cancel_event=cancel_ev,
                resolve_ptr=use_ptr,
            )
            try:
                self.trace_finished.emit(req_id, res)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True, name="gibson_trace_worker").start()

    def stop_traceroute(self, quiet: bool = False):
        if self._trace_cancel_event is not None:
            self._trace_cancel_event.set()
        self._trace_running = False
        if HAS_PYQT6 and hasattr(self, "btn_trace"):
            self.btn_trace.setEnabled(True)
            self.btn_trace_stop.setEnabled(False)
            if not quiet and self._trace_target_ip:
                self.lbl_trace_status.setText(f"⏹ Cancelling trace to {self._trace_target_ip}...")

    def clear_traceroute(self):
        self.stop_traceroute(quiet=True)
        self._trace_req_id += 1
        self._trace_hops = []
        self._trace_reached = False
        self._trace_target_ip = ""
        if HAS_PYQT6 and hasattr(self, "trace_table"):
            self.trace_table.setRowCount(0)
            self.lbl_trace_status.setText("🛰️ Traceroute idle.")
        self.canvas.clear_traceroute_overlay()

    def _on_trace_hop_received(self, req_id: int, hop: TracerouteHop):
        if req_id != self._trace_req_id:
            return
        self._trace_hops.append(hop)
        row = self.trace_table.rowCount()
        self.trace_table.insertRow(row)

        if hop.timed_out:
            ip_txt = "* * *"
            rtt_txt = "—"
            host_txt = "Timed Out"
        else:
            ip_txt = hop.ip
            if hop.avg_rtt_ms is not None:
                rtt_txt = "<1 ms" if hop.avg_rtt_ms < 1.0 else f"{int(round(hop.avg_rtt_ms))} ms"
            else:
                rtt_txt = "—"
            host_txt = f"[{hop.scope}] {hop.hostname}" if hop.hostname else f"[{hop.scope}]"

        items = [
            QTableWidgetItem(str(hop.hop_num)),
            QTableWidgetItem(ip_txt),
            QTableWidgetItem(rtt_txt),
            QTableWidgetItem(host_txt),
        ]
        probe_detail = " / ".join(("*" if r is None else f"{r:g} ms") for r in hop.rtts_ms)
        tooltip = f"Hop #{hop.hop_num}\nIP: {ip_txt}\nProbes: {probe_detail or '—'}\nRaw: {hop.raw_line}"
        for col_idx, it in enumerate(items):
            it.setToolTip(tooltip)
            if hop.timed_out:
                it.setForeground(QColor("#f59e0b"))
            elif hop.ip == self._trace_target_ip:
                it.setForeground(QColor("#34d399"))
            self.trace_table.setItem(row, col_idx, it)
        self.trace_table.scrollToBottom()

        self.lbl_trace_status.setText(
            f"🛰️ Tracing {self._trace_target_ip}... {len(self._trace_hops)} hop(s)"
        )
        if hop.ip == self._trace_target_ip:
            self._trace_reached = True
        self.canvas.set_traceroute_overlay(
            self._trace_target_ip,
            self._trace_hops,
            running=True,
            completed=False,
            reached=bool(getattr(self, "_trace_reached", False)),
        )

    def _on_trace_ptr_updated(self, req_id: int, hop_num: int, hostname: str):
        if req_id != self._trace_req_id:
            return
        for row, hop in enumerate(self._trace_hops):
            if hop.hop_num == hop_num:
                hop.hostname = hostname
                cell = self.trace_table.item(row, 3)
                if cell:
                    cell.setText(f"[{hop.scope}] {hostname}")
                break

    def _on_trace_finished(self, req_id: int, res: TracerouteResult):
        if req_id != self._trace_req_id:
            return
        self._trace_running = False
        self.btn_trace.setEnabled(True)
        self.btn_trace_stop.setEnabled(False)

        if res.cancelled:
            self.lbl_trace_status.setText(
                f"⏹ Cancelled trace to {res.target_ip} ({len(self._trace_hops)} hop(s), {res.elapsed_sec:.1f}s)"
            )
        elif res.reached_target:
            self.lbl_trace_status.setText(
                f"✅ Reached {res.target_ip} in {len(self._trace_hops)} hop(s) ({res.elapsed_sec:.1f}s)"
            )
        elif res.hops:
            self.lbl_trace_status.setText(
                f"⚠️ Finished {len(self._trace_hops)} hop(s) to {res.target_ip} (destination did not echo ICMP, {res.elapsed_sec:.1f}s)"
            )
        else:
            self.lbl_trace_status.setText(f"⚠️ Traceroute failed: {res.error or 'No response'}")

        self.canvas.set_traceroute_overlay(
            res.target_ip,
            self._trace_hops or res.hops,
            running=False,
            completed=res.completed,
            reached=res.reached_target,
        )

    # ── Direct App Backend Actions ──────────────────────────────────────

    def _toggle_financial_bastion(self):
        profiles = getattr(self.main_win, "profiles", None)
        adaptive = getattr(profiles, "adaptive", None) if profiles else None
        if not adaptive or getattr(self, "_bastion_toggle_busy", False):
            return
        cur = bool(adaptive.get_stats().get("financial_bastion_active", False))
        action = "disengage" if cur else "engage"
        if not self.main_win.authorize_admin_change(f"{action} Financial Bastion Mode"):
            return
        target_state = not cur
        self._bastion_toggle_busy = True

        def _worker():
            ok = False
            try:
                ok = bool(adaptive.set_financial_bastion(target_state, reason="Gibson 3D Cyber Map Toggle"))
            except Exception:
                ok = False
            if HAS_PYQT6 and self.bastion_toggle_finished is not None:
                try:
                    self.bastion_toggle_finished.emit(bool(target_state), bool(ok))
                except RuntimeError:
                    pass

        threading.Thread(target=_worker, daemon=True, name="vitorius-bastion-map").start()

    def _on_bastion_toggle_finished(self, target_state: bool, ok: bool):
        self._bastion_toggle_busy = False
        if ok:
            self._safe_fw_log(
                "financial_bastion", "warning" if target_state else "info",
                f"Financial Bastion Mode {'ENGAGED' if target_state else 'DISENGAGED'} via Gibson 3D Map"
            )
        self.refresh()

    def _collect_snapshot_observations_for_ip(self, ip: str) -> List[Dict[str, Any]]:
        norm_ip = self._normalize_block_target(ip) or str(ip or "").strip()
        if not norm_ip or not self._snapshot:
            return []
        obs: List[Dict[str, Any]] = []
        node_map = {n.node_id: n for n in self._snapshot.nodes}
        for e in self._snapshot.edges:
            rip = self._normalize_block_target(str(e.metadata.get("remote_ip", "") or ""))
            if rip != norm_ip:
                continue
            local_nid = e.source_id if e.direction == "OUTBOUND" else e.target_id
            local_node = node_map.get(local_nid)
            progs = list(e.metadata.get("programs") or ())
            pids = list(e.metadata.get("pids") or ())
            prog_name = progs[0] if progs else (
                str(local_node.metadata.get("program", "") or local_node.label) if local_node else "System"
            )
            pid_val = pids[0] if pids else (int(local_node.metadata.get("pid", 0) or 0) if local_node else 0)
            obs.append({
                "ip": norm_ip,
                "direction": e.direction,
                "protocol": e.protocol,
                "local_port": e.local_port,
                "remote_port": e.remote_port,
                "service": e.metadata.get("service", ""),
                "program": prog_name,
                "pid": pid_val,
                "state": e.state,
                "source": e.category or "socket",
                "hit_count": e.conn_count,
            })
        return obs

    def _apply_optimistic_ip_block_state(self, ip: str, block: bool) -> None:
        norm_ip = self._normalize_block_target(ip) or str(ip or "").strip()
        if not block:
            self.telemetry.pin_ip(norm_ip, duration_sec=45.0)
        if self._snapshot is not None:
            for n in self._snapshot.nodes:
                if n.kind == "remote_host" and (
                    n.node_id == f"ext:{norm_ip}" or str(n.metadata.get("ip", "") or "").strip() == norm_ip
                ):
                    n.metadata["is_blocked"] = bool(block)
                    if block:
                        n.metadata["blocked_at"] = time.time()
                        n.color_role = "blocked"
                        if "IP BLOCKED" not in n.status_flags:
                            n.status_flags.append("IP BLOCKED")
                    else:
                        n.metadata["unblocked_at"] = time.time()
                        n.metadata["fw_dropped_in"] = False
                        n.status_flags = [f for f in n.status_flags if f not in ("IP BLOCKED", "FW DROPPED IN")]
                        if n.metadata.get("is_geo_attacker"):
                            n.color_role = "geo_attack"
                        elif n.metadata.get("is_infected"):
                            n.color_role = "infected"
                        else:
                            n.color_role = "lan" if n.metadata.get("is_lan") else "wan"
            for e in self._snapshot.edges:
                if str(e.metadata.get("remote_ip", "") or "").strip() == norm_ip:
                    e.is_blocked = bool(block)
            self.canvas.set_snapshot(self._snapshot)

        if self._last_attack_report is not None:
            for crow in self._last_attack_report.countries:
                for ip_rec in crow.top_ips:
                    if str(ip_rec.get("ip", "") or "").strip() == norm_ip:
                        ip_rec["is_blocked"] = bool(block)

    def _action_block_ip(self, ip: str, block: bool):
        norm_ip = self._normalize_block_target(ip) or str(ip or "").strip()
        verb = "block" if block else "unblock"
        if block:
            try:
                from backend.antivirus_updater import match_threat_feed_host_for_ip
                feed_host = match_threat_feed_host_for_ip(norm_ip, allow_dns_resolve=False)
            except Exception:
                feed_host = None
            if feed_host:
                resp = QMessageBox.warning(
                    self,
                    "Threat Intelligence Feed IP",
                    f"{norm_ip} currently resolves to Crazy Alchemy's threat intelligence feed ({feed_host}).\n\n"
                    f"Blocking it will prevent updates from reaching {feed_host} (causing WinError 10013).\n\n"
                    f"Do you still want to block {norm_ip}?",
                    QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                    QMessageBox.StandardButton.No,
                )
                if resp != QMessageBox.StandardButton.Yes:
                    return
        if not self.main_win.authorize_admin_change(f"{verb} IP address {norm_ip}"):
            return
        pre_snap_obs = self._collect_snapshot_observations_for_ip(norm_ip) if block else []
        fw = self.main_win.fw_core
        ok = fw.block_ip(norm_ip) if block else fw.unblock_ip(norm_ip)
        if ok:
            hist_store = getattr(fw, "ip_history", None) or getattr(self.telemetry, "ip_history", None)
            if hist_store is not None:
                try:
                    if block and pre_snap_obs and hasattr(hist_store, "mark_ip_blocked"):
                        hist_store.mark_ip_blocked(norm_ip, reason="Gibson 3D Map Block", extra_observations=pre_snap_obs)
                    elif not block and hasattr(hist_store, "mark_ip_unblocked"):
                        hist_store.mark_ip_unblocked(norm_ip)
                except Exception:
                    pass
            self._apply_optimistic_ip_block_state(norm_ip, block)
            self._render_sigs.pop("actions", None)
            self._render_sigs.pop("insp_text", None)
            self._sync_intel_block_button()
            if self.canvas.selected_edge_id:
                self._on_edge_selected(self.canvas.selected_edge_id, sync_target=False)
            elif self.canvas.selected_node_id:
                self._on_node_selected(self.canvas.selected_node_id, sync_target=False)
            self._sync_geo_and_world_views(force_table=False)
            self._safe_fw_log(
                "ip_blocked" if block else "ip_unblocked",
                "warning" if block else "info",
                f"Gibson 3D Map {verb}ed IP: {norm_ip}"
            )
            self.refresh(force_poll=True)
        else:
            QMessageBox.warning(self, "Firewall Action Failed", f"Could not {verb} IP {norm_ip}. Verify Administrator privileges.")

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
        ok, msg = terminate_process_pid(pid)
        if ok:
            if hasattr(self.main_win, "monitor") and self.main_win.monitor and hasattr(self.main_win.monitor, "refresh_now"):
                try:
                    self.main_win.monitor.refresh_now()
                except Exception:
                    pass
            if self.canvas.selected_node_id == f"proc:pid:{pid}":
                self.canvas.selected_node_id = "core:citadel"
                self._on_node_selected("core:citadel")
            self.main_win.fw_logger.log_event("process_killed", "warning", f"Gibson 3D Map terminated PID {pid}: {msg}")
            self.refresh(force_poll=True)
        else:
            QMessageBox.warning(self, "Terminate Failed", msg or f"Could not terminate PID {pid}.")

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

    def _action_contain_process_and_peers(self, node: CyberNode, wan_edges: List[CyberEdge]):
        md = node.metadata
        pid = int(md.get("pid", 0) or 0)
        prog = str(md.get("program", "") or node.label)
        exe_path = str(md.get("exe_path", "") or "")
        from backend.network_safeguards import is_protected_gaming_ip
        peer_ips = sorted({
            str(e.metadata.get("remote_ip") or "").strip()
            for e in (wan_edges or [])
            if str(e.metadata.get("remote_ip") or "").strip()
            and classify_ip_scope(str(e.metadata.get("remote_ip") or "")) == "WAN"
            and not is_protected_gaming_ip(str(e.metadata.get("remote_ip") or ""))
        })
        plan = []
        if exe_path:
            plan.append(f"• Block executable: {exe_path}")
        if pid > 4 and pid != os.getpid():
            plan.append(f"• Terminate process: {prog} (PID {pid})")
        if peer_ips:
            plan.append(f"• Block {len(peer_ips)} WAN peer IP(s): {', '.join(peer_ips[:6])}" + (" ..." if len(peer_ips) > 6 else ""))
        if not plan:
            QMessageBox.information(self, "Contain Playbook", "No actionable process/peer targets available.")
            return
        resp = QMessageBox.warning(
            self,
            "Contain Process + Peers Playbook",
            "Execute coordinated containment for this elevated node?\n\n" + "\n".join(plan),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if resp != QMessageBox.StandardButton.Yes:
            return
        if not self.main_win.authorize_admin_change(f"contain {prog} (PID {pid}) and {len(peer_ips)} peer IP(s)"):
            return
        fw = self.main_win.fw_core
        def _worker():
            results = []
            if exe_path and fw is not None and hasattr(fw, "block_app"):
                ok_a = bool(fw.block_app(prog, exe_path))
                results.append(f"App block: {'OK' if ok_a else 'FAILED'}")
            blk_ok = 0
            for pip in peer_ips:
                if fw is not None and hasattr(fw, "block_ip") and fw.block_ip(pip):
                    blk_ok += 1
            if peer_ips:
                results.append(f"Peer IPs blocked: {blk_ok}/{len(peer_ips)}")
            if pid > 4 and pid != os.getpid():
                ok_k, kmsg = terminate_process_pid(pid)
                results.append(f"Kill PID {pid}: {'OK' if ok_k else kmsg}")
            self._safe_fw_log("gibson_contain_playbook", "critical", f"Containment playbook on {prog} (PID {pid}): {'; '.join(results)}")
            try:
                self.action_result_ready.emit("info", "Containment Playbook Completed", "\n".join(results), True)
            except RuntimeError:
                pass
        threading.Thread(target=_worker, daemon=True, name="gibson_contain_playbook").start()

    def _action_ghostgate_pid(self, pid: int, prog: str):
        av = getattr(self.main_win, "av_engine", None)
        if not av or not hasattr(av, "ghostgate"):
            return
        def _worker():
            try:
                findings = av.ghostgate.audit_active_processes(target_pids=[pid])
                if findings:
                    self.action_result_ready.emit(
                        "warning",
                        "GhostGate™ Syscall Alert",
                        f"Detected {len(findings)} unbacked/evasive execution thread(s) in {prog} (PID {pid})!\n"
                        f"RIP: {findings[0].rip_address} ({findings[0].memory_protection})",
                        True,
                    )
                else:
                    self.action_result_ready.emit(
                        "info",
                        "GhostGate™ Audit Clean",
                        f"All threads in {prog} (PID {pid}) verified executing inside file-backed PE images.",
                        True,
                    )
            except RuntimeError:
                pass
            except Exception as exc:
                try:
                    self.action_result_ready.emit("warning", "GhostGate™ Notice", f"Audit failed: {exc}", False)
                except RuntimeError:
                    pass
        threading.Thread(target=_worker, daemon=True, name="gibson_ghostgate_worker").start()

    def _action_av_scan_file(self, exe_path: str):
        if not self.main_win.authorize_admin_change(f"scan executable '{exe_path}'"):
            return
        av = getattr(self.main_win, "av_engine", None)
        if not av:
            return
        def _worker():
            try:
                threat = av.scan_file(exe_path)
                if threat:
                    if hasattr(av, "record_infected_path"):
                        av.record_infected_path(exe_path)
                    self.action_result_ready.emit(
                        "critical",
                        "Threat Detected!",
                        f"Threat found in {exe_path}:\n\n{threat.threat_name} ({threat.severity.upper()})\nEngine: {threat.detection_engine}",
                        True,
                    )
                else:
                    self.action_result_ready.emit("info", "File Verified Clean", f"Tri-Engine AV verified '{exe_path}' clean.", False)
            except RuntimeError:
                pass
            except Exception as exc:
                try:
                    self.action_result_ready.emit("warning", "AV Scan Notice", f"Scan failed: {exc}", False)
                except RuntimeError:
                    pass
        threading.Thread(target=_worker, daemon=True, name="gibson_av_scan_worker").start()

    def _dialog_grant_dev_lease(self):
        if not self.main_win.authorize_admin_change("grant an Ephemeral Dev-Port Lease"):
            return
        adaptive = getattr(self.main_win.profiles, "adaptive", None)
        if not adaptive:
            return
        port_str, ok = QInputDialog.getText(self, "Grant Ephemeral Dev-Port Lease", "Enter local port to open temporarily (e.g. 3000, 5173, 8000):")
        if not ok:
            return
        if not port_str.strip().isdigit() or not (1 <= int(port_str.strip()) <= 65535):
            QMessageBox.warning(self, "Invalid Port", "Please enter a valid TCP port number between 1 and 65535.")
            return
        port = int(port_str.strip())
        lid = adaptive.grant_dev_port_lease(port=port, protocol="TCP", duration_sec=3600, process_name="dev_server")
        if lid:
            self._safe_fw_log("dev_lease_granted", "info", f"Granted 1h Ephemeral Dev-Port Lease on :{port}/TCP via Gibson Map")
            self.refresh()
        else:
            QMessageBox.warning(self, "Dev Lease Failed", f"Could not create firewall lease rule for port :{port}/TCP.")

    # ── Top-Right World Map Overlay & Geolocation Inspection ────────────

    def _on_toggle_world_map_overlay(self, checked: bool):
        self._world_map_visible = bool(checked)
        self._set_map_setting("gibson_world_map_visible", self._world_map_visible)
        if HAS_PYQT6:
            if hasattr(self, "btn_world_map"):
                self.btn_world_map.blockSignals(True)
                self.btn_world_map.setChecked(self._world_map_visible)
                self.btn_world_map.blockSignals(False)
                repolish_widget(self.btn_world_map, "suggested-action" if self._world_map_visible else "")
            if hasattr(self, "canvas"):
                self.canvas.set_world_map_visible(self._world_map_visible)

    def _on_world_map_manual_mode_toggled(self, _manual_only: bool):
        self._world_map_manual_only = True
        self._set_map_setting("gibson_world_map_manual_only", True)

    def _compute_geo_ranking(
        self,
        snap: Optional[CyberCitySnapshot] = None,
    ) -> Tuple[Dict[str, Any], List[GeolocationRiskRow]]:
        fw = getattr(self.main_win, "fw_core", None)
        b_geos = fw.get_blocked_geos() if fw and hasattr(fw, "get_blocked_geos") else {}
        hp = getattr(self.main_win, "honeypot_mgr", None)
        ranked = build_ranked_geolocations(
            snapshot=snap if snap is not None else self._snapshot,
            blocked_geos=b_geos,
            attack_report=self._last_attack_report,
            honeypot_mgr=hp,
        )
        return b_geos, ranked

    def _sync_geo_and_world_views(self, force_table: bool = True) -> None:
        """Computes geolocation risk ranking once and updates both World Map hotspots and Geo Blocker."""
        b_geos, ranked = self._compute_geo_ranking()
        self._sync_world_map_hotspots(ranked=ranked, blocked_geos=b_geos)
        self._refresh_geo_blocker_table(ranked=ranked, blocked_geos=b_geos, defer_if_hidden=not force_table)

    def _on_world_map_assign_country(self, ip_str: str, country_code: str):
        res = set_manual_geo_override(ip_str, country_code)
        if res and HAS_PYQT6 and hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
            self._last_geo_result = res
            self.canvas.world_map_overlay.set_geo_result(res)
            if self._snapshot is not None:
                ext_node = next((n for n in self._snapshot.nodes if n.node_id == f"ext:{res.ip}"), None)
                if ext_node is not None:
                    ext_node.metadata["country"] = res.country_code
                    if res.country_name:
                        ext_node.metadata["geo_country_name"] = res.country_name
                    if res.latitude is not None:
                        ext_node.metadata["geo_lat"] = res.latitude
                    if res.longitude is not None:
                        ext_node.metadata["geo_lon"] = res.longitude
                    self.canvas._metadata_rev += 1
                    self.canvas._scene_pixmap = None
                    self.canvas.update()
            self._sync_geo_and_world_views(force_table=False)
            if self._snapshot is not None and self.canvas.selected_node_id == f"ext:{res.ip}":
                self._on_node_selected(self.canvas.selected_node_id, sync_target=False)

    def _on_world_map_clear_override(self, ip_str: str):
        clear_manual_geo_override(ip_str)
        if HAS_PYQT6 and hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
            self.canvas.world_map_overlay.set_pending_ip(ip_str)
        self._sync_geo_and_world_views(force_table=False)

    def _on_world_map_country_clicked(self, country_code: str):
        cc = str(country_code or "").strip().upper()
        if not cc:
            return
        self._open_geo_attacks_tab(0)
        self._select_country_in_geo_blocker(cc)

    def _open_geo_attacks_tab(self, sub_idx: int = 0):
        if not HAS_PYQT6:
            return
        if hasattr(self, "drawer_tabs") and self.drawer_tabs.count() >= 4:
            self.drawer_tabs.setCurrentIndex(3)
        if hasattr(self, "geo_subtabs"):
            self.geo_subtabs.setCurrentIndex(max(0, min(1, int(sub_idx))))
        if sub_idx == 0:
            self._refresh_geo_blocker_table(defer_if_hidden=False)

    def _sync_world_map_target_selection(
        self,
        selected_ip: str,
        extra_ips: Optional[List[str]] = None,
        auto_trigger: bool = False,
    ):
        if not HAS_PYQT6 or not hasattr(self, "canvas") or self.canvas.world_map_overlay is None:
            return
        wm = self.canvas.world_map_overlay
        candidates: List[str] = list(extra_ips or [])
        if self._snapshot:
            for n in self._snapshot.nodes:
                if n.kind == "remote_host":
                    ip_c = str(n.metadata.get("ip", "") or n.label).strip()
                    if ip_c and ip_c not in candidates:
                        candidates.append(ip_c)
        wm.set_candidate_ips(selected_ip, candidates)
        wm.set_pending_ip(selected_ip)
        if auto_trigger and selected_ip and classify_ip_scope(selected_ip) == "WAN":
            cached = get_cached_geo(selected_ip)
            if not (cached and cached.success):
                self.check_ip_in_world_map(selected_ip, ensure_visible=False)

    def _on_click_world_map_intel_ip(self):
        self.check_ip_in_world_map(self.intel_ip_input.text(), ensure_visible=True)

    def check_ip_in_world_map(self, raw_ip: str, ensure_visible: bool = True):
        """Resolves IP origin geolocation in a background thread and pins it on the top-right World Map."""
        if not HAS_PYQT6:
            return
        try:
            ip_str = normalize_target_ip(raw_ip)
        except ValueError as exc:
            if hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
                self.canvas.world_map_overlay.lbl_info.setText(f"⚠️ {exc}")
            if hasattr(self, "lbl_whois_status"):
                self.lbl_whois_status.setText(f"⚠️ {exc}")
            return

        if ensure_visible and not self._world_map_visible:
            self._on_toggle_world_map_overlay(True)

        if hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
            wm = self.canvas.world_map_overlay
            if wm._collapsed:
                wm._toggle_collapsed()
            self._sync_world_map_target_selection(ip_str, auto_trigger=False)
            cached = get_cached_geo(ip_str)
            if cached and cached.success and cached.latitude is not None:
                self._last_geo_result = cached
                wm.set_geo_result(cached)
                self._sync_world_map_hotspots()
                return
            wm.set_busy(ip_str)

        self._geo_req_id += 1
        req_id = self._geo_req_id

        def _worker():
            res = geolocate_ip(ip_str, allow_network=True, deep_fallback=True)
            try:
                self.geo_lookup_finished.emit(req_id, res)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True, name="gibson_geo_worker").start()

    def _on_geo_lookup_finished(self, req_id: int, res: GeoIpResult):
        if req_id != self._geo_req_id:
            return
        if not res.success and self._snapshot is not None:
            ext_node = next((n for n in self._snapshot.nodes if n.node_id == f"ext:{res.ip}"), None)
            if ext_node is not None:
                md = ext_node.metadata
                cc_fb = str(md.get("country") or "").strip().upper()
                prof = get_country_profile(cc_fb) if cc_fb else None
                if prof is not None:
                    res = GeoIpResult(
                        ip=res.ip,
                        success=True,
                        country_code=prof.code,
                        country_name=prof.name,
                        region=prof.region,
                        city=str(md.get("geo_city") or "(Telemetry Country)"),
                        latitude=md.get("geo_lat") if md.get("geo_lat") is not None else prof.lat,
                        longitude=md.get("geo_lon") if md.get("geo_lon") is not None else prof.lon,
                        asn=str(md.get("asn") or ""),
                        org_name=str(md.get("org_name") or ""),
                        source="Cached Node Telemetry",
                        scope=res.scope,
                        danger_score=prof.baseline_risk,
                        danger_tier=danger_tier_for_score(prof.baseline_risk),
                        fetched_at=time.time(),
                    )
        self._last_geo_result = res
        if hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
            self.canvas.world_map_overlay.set_geo_result(res)
        if res.success and self._snapshot is not None:
            ext_node = next((n for n in self._snapshot.nodes if n.node_id == f"ext:{res.ip}"), None)
            if ext_node is not None:
                md = ext_node.metadata
                if res.country_code and res.country_code != "LOCAL":
                    md["country"] = res.country_code
                if res.country_name:
                    md["geo_country_name"] = res.country_name
                if res.city:
                    md["geo_city"] = res.city
                if res.latitude is not None:
                    md["geo_lat"] = res.latitude
                if res.longitude is not None:
                    md["geo_lon"] = res.longitude
                if res.org_name and not md.get("org_name"):
                    md["org_name"] = res.org_name
                if res.asn and not md.get("asn"):
                    md["asn"] = res.asn
                self.canvas._metadata_rev += 1
                self.canvas._scene_pixmap = None
                self.canvas.update()
                if self.canvas.selected_node_id == ext_node.node_id:
                    self._on_node_selected(ext_node.node_id, sync_target=False)
        self._sync_geo_and_world_views(force_table=False)

    def _sync_world_map_hotspots(
        self,
        ranked: Optional[List[GeolocationRiskRow]] = None,
        blocked_geos: Optional[Dict[str, Any]] = None,
    ):
        if not HAS_PYQT6 or not hasattr(self, "canvas") or self.canvas.world_map_overlay is None:
            return
        if ranked is None:
            _, ranked = self._compute_geo_ranking()
        hotspots: List[Dict[str, Any]] = []
        for row in ranked:
            if (
                row.live_host_hits > 0
                or row.global_attack_hits > 0
                or row.is_geo_blocked
                or row.baseline_risk >= 80
            ):
                hotspots.append({
                    "cc": row.country_code,
                    "name": row.country_name,
                    "lat": row.lat,
                    "lon": row.lon,
                    "risk": row.dynamic_risk,
                    "attacks": row.live_host_hits + row.global_attack_hits,
                    "blocked": row.is_geo_blocked,
                })
        host_nodes: List[Dict[str, Any]] = []
        if self._snapshot:
            self.canvas._ensure_filter_cache()
            hidden_ids = self.canvas._hidden_node_ids
            for n in self._snapshot.nodes:
                if n.kind != "remote_host":
                    continue
                if n.node_id in hidden_ids:
                    continue
                md = n.metadata
                lat = md.get("geo_lat")
                lon = md.get("geo_lon")
                if (lat is None or lon is None) and md.get("country"):
                    prof = get_country_profile(str(md.get("country")))
                    if prof:
                        lat, lon = prof.lat, prof.lon
                if lat is not None and lon is not None:
                    host_nodes.append({
                        "ip": md.get("ip"),
                        "lat": lat,
                        "lon": lon,
                        "risk": n.risk_score,
                        "is_blocked": bool(md.get("is_blocked")),
                        "is_geo_attacker": bool(md.get("is_geo_attacker")),
                        "is_infected": bool(md.get("is_infected")),
                    })
        wm_sig = (
            tuple(
                (h["cc"], h["risk"], h["attacks"], h["blocked"])
                for h in hotspots[:30]
            ),
            tuple(
                (hn.get("ip"), round(float(hn["lat"]), 2), round(float(hn["lon"]), 2), round(float(hn.get("risk", 0.0)), 2), hn.get("is_blocked"))
                for hn in host_nodes
            ),
        )
        if getattr(self, "_world_hotspot_sig", None) != wm_sig:
            self._world_hotspot_sig = wm_sig
            self.canvas.world_map_overlay.map_canvas.set_hotspots(hotspots[:30], host_nodes=host_nodes)
        wm = self.canvas.world_map_overlay
        if wm.combo_ip.count() == 0 and self._snapshot:
            snap_ips = [
                str(n.metadata.get("ip", "") or n.label).strip()
                for n in self._snapshot.nodes
                if n.kind == "remote_host"
            ]
            if snap_ips:
                wm.set_candidate_ips("", snap_ips)

    # ── Geolocation IP Blocker (Most Dangerous -> Least Dangerous) ──────

    def _refresh_geo_blocker_table(
        self,
        *_args,
        ranked: Optional[List[GeolocationRiskRow]] = None,
        blocked_geos: Optional[Dict[str, Any]] = None,
        defer_if_hidden: bool = False,
    ):
        if not HAS_PYQT6 or not hasattr(self, "geo_table"):
            return
        if ranked is None:
            _, ranked = self._compute_geo_ranking()
        self._geo_ranked_rows = ranked
        if defer_if_hidden and not self._is_geo_blocker_visible():
            self._geo_table_dirty = True
            return
        self._geo_table_dirty = False
        self._populate_geo_blocker_table()

    def _populate_geo_blocker_table(self):
        if not HAS_PYQT6 or not hasattr(self, "geo_table"):
            return
        q = self.geo_search_input.text().strip().lower() if hasattr(self, "geo_search_input") else ""
        flt = self.combo_geo_filter.currentData() if hasattr(self, "combo_geo_filter") else "ALL"

        visible: List[GeolocationRiskRow] = []
        for r in self._geo_ranked_rows:
            if flt == "HIGH" and r.dynamic_risk < 62:
                continue
            if flt == "ACTIVE" and not (r.live_host_hits > 0 or r.global_attack_hits > 0 or r.active_ips or r.threat_ips):
                continue
            if flt == "BLOCKED" and not r.is_geo_blocked:
                continue
            if q:
                blob = f"{r.country_code} {r.country_name} {r.region} {r.threat_notes}".lower()
                if q not in blob:
                    continue
            visible.append(r)

        sig = (
            flt,
            q,
            tuple(
                (r.country_code, r.dynamic_risk, r.live_host_hits, r.global_attack_hits, r.is_geo_blocked, len(r.threat_ips))
                for r in visible
            ),
        )
        if self._render_sigs.get("geo_table") == sig:
            return
        self._render_sigs["geo_table"] = sig

        self._geo_table_dirty = False
        self.geo_table.setUpdatesEnabled(False)
        try:
            self.geo_table.setRowCount(len(visible))
            for r_idx, row in enumerate(visible):
                rank_idx = r_idx + 1
                tier_short = row.danger_tier[:4]
                it_risk = QTableWidgetItem(f"#{rank_idx:<3} {row.dynamic_risk:>2} {tier_short}")
                it_geo = QTableWidgetItem(f"{row.country_code} — {row.country_name}")
                hits_tot = row.live_host_hits + row.global_attack_hits
                ips_tot = max(len(row.threat_ips), len(row.active_ips), row.global_attacker_ips)
                it_hits = QTableWidgetItem(f"{hits_tot:,}/{ips_tot}" if (hits_tot or ips_tot) else "0")
                it_stat = QTableWidgetItem(f"🚫 BLK({row.geo_blocked_rules})" if row.is_geo_blocked else "Open")

                tip = (
                    f"{row.country_code} — {row.country_name} ({row.region})\n"
                    f"Dynamic Danger: {row.dynamic_risk}/100 ({row.danger_tier}) • Baseline: {row.baseline_risk}/100\n"
                    f"Botnet/Scan: {row.scanner_botnet} | Abuse Hosting: {row.abuse_hosting} | C2: {row.malware_c2} | BruteForce: {row.bruteforce}\n"
                    f"Live Host Hits: {row.live_host_hits} | Global Feed Attacks: {row.global_attack_hits:,}\n"
                    f"Intel: {row.threat_notes}"
                )
                it_risk.setData(Qt.ItemDataRole.UserRole, row.country_code)

                if row.dynamic_risk >= 80:
                    risk_col = QColor("#fb7185")
                elif row.dynamic_risk >= 62:
                    risk_col = QColor("#fb923c")
                elif row.dynamic_risk >= 45:
                    risk_col = QColor("#fbbf24")
                else:
                    risk_col = QColor("#34d399")
                it_risk.setForeground(risk_col)
                if row.is_geo_blocked:
                    it_stat.setForeground(QColor("#c084fc"))
                elif row.live_host_hits > 0:
                    it_hits.setForeground(QColor("#fb7185"))

                for c_idx, it in enumerate((it_risk, it_geo, it_hits, it_stat)):
                    it.setToolTip(tip)
                    self.geo_table.setItem(r_idx, c_idx, it)
        finally:
            self.geo_table.setUpdatesEnabled(True)

        if self._geo_selected_cc:
            self._select_country_in_geo_blocker(self._geo_selected_cc, switch_only_row=True)

    def _select_country_in_geo_blocker(self, cc: str, switch_only_row: bool = False):
        if not HAS_PYQT6 or not hasattr(self, "geo_table"):
            return
        cc_up = str(cc or "").strip().upper()
        for r in range(self.geo_table.rowCount()):
            it = self.geo_table.item(r, 0)
            if it and it.data(Qt.ItemDataRole.UserRole) == cc_up:
                self.geo_table.selectRow(r)
                if not switch_only_row:
                    self.geo_table.scrollToItem(it)
                    self._on_geo_row_selected()
                return

    def _selected_geo_row(self) -> Optional[GeolocationRiskRow]:
        if not HAS_PYQT6 or not hasattr(self, "geo_table"):
            return None
        row_idx = self.geo_table.currentRow()
        if row_idx < 0:
            return None
        it = self.geo_table.item(row_idx, 0)
        cc = str(it.data(Qt.ItemDataRole.UserRole) or "") if it else ""
        return next((r for r in self._geo_ranked_rows if r.country_code == cc), None)

    def _on_geo_row_selected(self):
        row = self._selected_geo_row()
        if row is None:
            return
        self._geo_selected_cc = row.country_code
        sample_ips = ", ".join((row.threat_ips or row.active_ips)[:5]) or "None observed yet"
        detail_lines = [
            f"{row.country_code} • {row.country_name} ({row.region}) | Danger: {row.dynamic_risk}/100 [{row.danger_tier}]",
            f"Factors : Scan/Bot={row.scanner_botnet} | AbuseHost={row.abuse_hosting} | C2={row.malware_c2} | Brute={row.bruteforce}",
            f"Firewall: {'GEO-BLOCKED (' + str(row.geo_blocked_rules) + ' rules)' if row.is_geo_blocked else 'NOT GEO-BLOCKED'} | LocalHits={row.live_host_hits} | Global={row.global_attack_hits:,}",
            f"Notes   : {row.threat_notes}",
            f"IPs     : {sample_ips}",
        ]
        self.txt_geo_detail.setPlainText("\n".join(detail_lines))

    def _pin_geo_row_to_world_map(self, row_idx: int, allow_network: bool = False):
        if not HAS_PYQT6 or not hasattr(self, "geo_table"):
            return
        it = self.geo_table.item(row_idx, 0)
        cc = str(it.data(Qt.ItemDataRole.UserRole) or "") if it else ""
        row = next((r for r in self._geo_ranked_rows if r.country_code == cc), None)
        if row is None:
            return
        if not self._world_map_visible:
            self._on_toggle_world_map_overlay(True)
        if hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
            wm = self.canvas.world_map_overlay
            if wm._collapsed:
                wm._toggle_collapsed()
            cands = list(row.threat_ips or row.active_ips or [])
            target_ip = cands[0] if cands else ""
            if target_ip:
                if allow_network:
                    self.check_ip_in_world_map(target_ip, ensure_visible=True)
                    return
                cached = get_cached_geo(target_ip)
                wm.set_candidate_ips(target_ip, cands)
                if cached and cached.success:
                    wm.set_geo_result(cached)
                    return
            pin_res = GeoIpResult(
                ip=target_ip or f"GEO:{row.country_code}",
                success=True,
                country_code=row.country_code,
                country_name=row.country_name,
                region=row.region,
                city=f"Centroid ({row.danger_tier})",
                latitude=row.lat,
                longitude=row.lon,
                source="Geo Blocker Pin (Offline)",
                scope="WAN",
                danger_score=row.dynamic_risk,
                danger_tier=row.danger_tier,
            )
            wm.set_geo_result(pin_res)

    def _on_click_geo_pin_world(self):
        row_idx = self.geo_table.currentRow()
        if row_idx >= 0:
            self._pin_geo_row_to_world_map(row_idx, allow_network=True)

    def _on_click_block_geo_cidrs(self):
        row = self._selected_geo_row()
        if row is None:
            self.lbl_geo_status.setText("⚠️ Select a geolocation row first.")
            return
        if self._geo_block_busy:
            return
        major_cloud = {"US", "DE", "NL", "GB", "FR", "SG", "IE", "AU", "CA", "JP"}
        warn_extra = (
            f"\n\n⚠️ CAUTION: {row.country_name} ({row.country_code}) hosts major cloud, CDN, browser, "
            "and OS update servers. Full-country blocking may interrupt websites or updates (public DNS resolvers are auto-excluded)."
            if row.country_code in major_cloud else ""
        )
        confirm = QMessageBox.question(
            self,
            f"Block Geolocation {row.country_code} ({row.country_name})",
            f"Fetch official RIR IPv4 CIDR allocations for {row.country_name} ({row.country_code}) "
            f"[Danger {row.dynamic_risk}/100 - {row.danger_tier}] and block them in Windows Firewall?"
            f"{warn_extra}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        if not self.main_win.authorize_admin_change(f"block geolocation {row.country_code} ({row.country_name})"):
            return

        self._geo_block_busy = True
        self._set_geo_buttons_enabled(False)
        self.lbl_geo_status.setText(f"⏳ Fetching RIR CIDR ranges for {row.country_code} ({row.country_name}) and applying Windows Firewall rules...")
        fw = self.main_win.fw_core
        cc = row.country_code
        cname = row.country_name

        def _worker():
            ok_fetch, cidrs, src_msg = fetch_country_cidrs(cc, include_ipv6=False)
            if not ok_fetch or not cidrs:
                try:
                    self.geo_block_finished.emit(cc, False, src_msg or f"No CIDRs fetched for {cc}")
                except RuntimeError:
                    pass
                return
            ok_blk, rule_pairs = fw.block_geo_cidrs(cc, cidrs, replace_existing=True)
            if ok_blk:
                msg = f"Geo-blocked {cc} ({cname}): {len(cidrs)} collapsed CIDRs across {rule_pairs * 2} firewall rules ({src_msg})."
            else:
                msg = f"Failed to apply firewall Geo-block for {cc}. Verify Administrator elevation or Background Service."
            try:
                self.geo_block_finished.emit(cc, ok_blk, msg)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True, name="gibson_geo_block_worker").start()

    def _on_click_block_geo_observed(self):
        if getattr(self, "_geo_block_busy", False):
            return
        row = self._selected_geo_row()
        if row is None:
            self.lbl_geo_status.setText("⚠️ Select a geolocation row first.")
            return
        targets = list(dict.fromkeys(row.threat_ips + row.active_ips))
        if not targets:
            self.lbl_geo_status.setText(
                f"ℹ️ No active/attacking IPs currently observed from {row.country_code}. "
                "Run '🔥 Attack Checker' first or use '🚫 Block Geo CIDRs'."
            )
            return
        confirm = QMessageBox.question(
            self,
            f"Block Observed Threat IPs ({row.country_code})",
            f"Manually block {len(targets)} observed threat IP(s) from {row.country_name} ({row.country_code})?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        if not self.main_win.authorize_admin_change(f"block {len(targets)} observed IP(s) from {row.country_code}"):
            return
        self._geo_block_busy = True
        self._set_geo_buttons_enabled(False)
        self.lbl_geo_status.setText(f"⏳ Blocking {len(targets)} observed IP(s) from {row.country_code}...")
        fw = self.main_win.fw_core
        cc_obs = row.country_code
        cname_obs = row.country_name
        def _worker():
            ok_blk, rule_pairs = fw.block_geo_cidrs(cc_obs, targets, replace_existing=False)
            msg = (
                f"Blocked {len(targets)} observed IP(s) from {cc_obs} ({cname_obs}, {rule_pairs * 2} rules)."
                if ok_blk else f"Could not block observed IPs from {cc_obs}. Verify Administrator privileges."
            )
            try:
                self.geo_block_finished.emit(cc_obs, bool(ok_blk), msg)
            except RuntimeError:
                pass
        threading.Thread(target=_worker, daemon=True, name="gibson_geo_obs_worker").start()

    def _on_click_unblock_geo(self):
        if getattr(self, "_geo_block_busy", False):
            return
        row = self._selected_geo_row()
        if row is None:
            return
        if not row.is_geo_blocked:
            self.lbl_geo_status.setText(f"ℹ️ {row.country_code} ({row.country_name}) has no active Geo-Block rules.")
            return
        if not self.main_win.authorize_admin_change(f"remove Geo-Block rules for {row.country_code} ({row.country_name})"):
            return
        self._geo_block_busy = True
        self._set_geo_buttons_enabled(False)
        self.lbl_geo_status.setText(f"⏳ Removing Geo-Block rules for {row.country_code}...")
        fw = self.main_win.fw_core
        cc_unb = row.country_code
        def _worker():
            ok, removed = fw.unblock_geo(cc_unb)
            msg = (
                f"Unblocked geolocation {cc_unb} ({removed} rules removed)."
                if ok else f"Could not remove Geo-Block rules for {cc_unb}."
            )
            try:
                self.geo_block_finished.emit(cc_unb, bool(ok), msg)
            except RuntimeError:
                pass
        threading.Thread(target=_worker, daemon=True, name="gibson_geo_unblock_worker").start()

    def _on_click_block_top_critical_geos(self):
        if getattr(self, "_geo_block_busy", False):
            return
        top_crit = [r for r in self._geo_ranked_rows if r.dynamic_risk >= 82 and not r.is_geo_blocked][:5]
        if not top_crit:
            self.lbl_geo_status.setText("✅ Top critical-danger geolocations are already Geo-Blocked.")
            return
        major_cloud = {"US", "DE", "NL", "GB", "FR", "SG", "IE", "AU", "CA", "JP"}
        cloud_hits = [r.country_code for r in top_crit if r.country_code in major_cloud]
        cloud_warn = (
            f"\n\n⚠ WARNING: Includes major cloud/CDN region(s): {', '.join(cloud_hits)}. Blocking these may break normal websites, DNS, or updates!"
            if cloud_hits else ""
        )
        names = ", ".join(f"{r.country_code} ({r.country_name} {r.dynamic_risk})" for r in top_crit)
        confirm = QMessageBox.question(
            self,
            "Block Top Critical Geolocations",
            f"Fetch official RIR CIDRs and block the top {len(top_crit)} critical-danger geolocations?\n\n{names}{cloud_warn}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        if not self.main_win.authorize_admin_change(f"block top {len(top_crit)} critical geolocations"):
            return

        self._geo_block_busy = True
        self._set_geo_buttons_enabled(False)
        self.lbl_geo_status.setText(f"⏳ Blocking top {len(top_crit)} critical geolocations...")
        fw = self.main_win.fw_core

        def _worker():
            ok_cnt = 0
            last_err = ""
            for r in top_crit:
                ok_f, cidrs, msg = fetch_country_cidrs(r.country_code, include_ipv6=False)
                if ok_f and cidrs:
                    ok_b, _ = fw.block_geo_cidrs(r.country_code, cidrs, replace_existing=True)
                    if ok_b:
                        ok_cnt += 1
                    else:
                        last_err = f"Firewall error on {r.country_code}"
                else:
                    last_err = msg
            done_msg = (
                f"✅ Geo-blocked {ok_cnt}/{len(top_crit)} critical geolocations."
                if ok_cnt else f"⚠️ Batch Geo-block failed: {last_err}"
            )
            try:
                self.geo_block_finished.emit(",".join(r.country_code for r in top_crit), ok_cnt > 0, done_msg)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True, name="gibson_geo_batch_worker").start()

    def _on_geo_block_finished(self, cc: str, ok: bool, msg: str):
        self._geo_block_busy = False
        if HAS_PYQT6:
            self._set_geo_buttons_enabled(True)
        if HAS_PYQT6 and hasattr(self, "lbl_geo_status"):
            self.lbl_geo_status.setText(("✅ " if ok and not msg.startswith("✅") else "") + msg)
        if ok:
            self._safe_fw_log("geo_blocked", "warning", msg)
            self._sync_geo_and_world_views(force_table=True)
            self.refresh(force_poll=True)
        else:
            QMessageBox.warning(self, "Geo-Block Notice", msg)

    # ── Known-Network Attack-Origin Checker ("Try Harder") ──────────────

    def _on_click_run_attack_check(self):
        if not HAS_PYQT6:
            return
        scope = str(self.combo_attack_scope.currentData() or "ALL")
        custom_txt = self.attack_custom_input.text().strip() if hasattr(self, "attack_custom_input") else ""
        deep = bool(self.chk_attack_deep.isChecked()) if hasattr(self, "chk_attack_deep") else True

        self._attack_req_id += 1
        req_id = self._attack_req_id
        self.btn_run_attack_check.setEnabled(False)
        self.lbl_attack_status.setText("⏳ Starting deep multi-source attack-origin check...")

        snap = self._snapshot
        hp = getattr(self.main_win, "honeypot_mgr", None)
        fw = getattr(self.main_win, "fw_core", None)
        fw_log = getattr(self.main_win, "fw_logger", None)

        def _prog(msg: str):
            try:
                self.attack_check_progress.emit(req_id, msg)
            except RuntimeError:
                pass

        def _worker():
            rep = check_attack_origins_to_known_networks(
                target_scope=scope,
                custom_filter=custom_txt,
                snapshot=snap,
                honeypot_mgr=hp,
                fw_core=fw,
                fw_logger=fw_log,
                deep_mode=deep,
                progress_cb=_prog,
            )
            try:
                self.attack_check_finished.emit(req_id, rep)
            except RuntimeError:
                pass

        threading.Thread(target=_worker, daemon=True, name="gibson_attack_checker").start()

    def _on_attack_check_progress(self, req_id: int, msg: str):
        if req_id != self._attack_req_id or not HAS_PYQT6:
            return
        self.lbl_attack_status.setText(f"⏳ {msg}")

    def _on_attack_check_finished(self, req_id: int, rep: AttackOriginReport):
        if req_id != self._attack_req_id or not HAS_PYQT6:
            return
        self.btn_run_attack_check.setEnabled(True)
        self._last_attack_report = rep

        feeds_ok = ", ".join(rep.feeds_succeeded)
        fail_note = f" | {len(rep.feeds_failed)} feed timeout" if rep.feeds_failed else ""
        self.lbl_attack_status.setText(
            f"✅ {rep.mode}: {len(rep.countries)} geolocations • {rep.total_attacks:,} attack hits across "
            f"{rep.total_ips_geolocated}/{rep.total_ips_analyzed} geolocated IPs ({feeds_ok}{fail_note})."
        )
        self._populate_attack_table(rep)
        self._sync_geo_and_world_views(force_table=True)
        self.refresh(force_poll=True)

    def _populate_attack_table(self, rep: AttackOriginReport):
        if not HAS_PYQT6 or not hasattr(self, "attack_table"):
            return
        self.attack_table.setUpdatesEnabled(False)
        try:
            self.attack_table.setRowCount(len(rep.countries))
            c_red = QColor("#fb7185")
            c_amb = QColor("#fbbf24")
            for r_idx, row in enumerate(rep.countries):
                it_geo = QTableWidgetItem(f"{row.country_code} • {row.country_name}")
                it_atk = QTableWidgetItem(f"{row.total_attacks:,}" + (f" (L:{row.local_hits})" if row.local_hits else ""))
                it_ips = QTableWidgetItem(str(row.unique_attacker_ips))
                vec_txt = " | ".join(row.targeted_networks[:2]) or ", ".join(row.sources_matched[:2])
                it_vec = QTableWidgetItem(vec_txt)

                it_geo.setData(Qt.ItemDataRole.UserRole, row.country_code)
                if row.local_hits > 0 or row.danger_score >= 80:
                    it_geo.setForeground(c_red)
                    it_atk.setForeground(c_red)
                elif row.danger_score >= 62:
                    it_geo.setForeground(c_amb)

                tip = (
                    f"{row.country_code} — {row.country_name} ({row.region})\n"
                    f"Total Attacks: {row.total_attacks:,} (Local Host: {row.local_hits}, Global Nets: {row.global_hits:,})\n"
                    f"Unique Attacking IPs: {row.unique_attacker_ips} • Danger: {row.danger_score}/100 ({row.danger_tier})\n"
                    f"Sources: {', '.join(row.sources_matched)}\n"
                    f"Targeted Nets: {', '.join(row.targeted_networks)}"
                )
                for c_idx, it in enumerate((it_geo, it_atk, it_ips, it_vec)):
                    it.setToolTip(tip)
                    self.attack_table.setItem(r_idx, c_idx, it)
        finally:
            self.attack_table.setUpdatesEnabled(True)

        if rep.countries:
            self.attack_table.selectRow(0)
            self._on_attack_row_selected()
        else:
            self.txt_attack_detail.setPlainText(rep.notes or "No attacks found for this filter.")

    def _selected_attack_row(self) -> Optional[AttackOriginCountryRow]:
        if not HAS_PYQT6 or not self._last_attack_report or not hasattr(self, "attack_table"):
            return None
        r_idx = self.attack_table.currentRow()
        if r_idx < 0:
            return None
        it = self.attack_table.item(r_idx, 0)
        cc = str(it.data(Qt.ItemDataRole.UserRole) or "") if it else ""
        return next((c for c in self._last_attack_report.countries if c.country_code == cc), None)

    def _on_attack_row_selected(self):
        row = self._selected_attack_row()
        if row is None:
            return
        self._attack_selected_cc = row.country_code
        fw = getattr(self.main_win, "fw_core", None)
        can_chk = fw is not None and hasattr(fw, "is_ip_blocked")
        lines = [
            f"{row.country_code} • {row.country_name} | Attacks={row.total_attacks:,} (Local={row.local_hits}) | IPs={row.unique_attacker_ips} | Risk={row.danger_score}/100",
            f"Targeted: {', '.join(row.targeted_networks[:4])}",
            f"Sources : {', '.join(row.sources_matched)}",
            "Top Offending IPs:",
        ]
        if HAS_PYQT6 and hasattr(self, "combo_atk_ip"):
            prev_ip = str(self.combo_atk_ip.currentData() or "")
            self.combo_atk_ip.blockSignals(True)
            self.combo_atk_ip.clear()
        else:
            prev_ip = ""

        for idx, ip_rec in enumerate(row.top_ips):
            ip_val = str(ip_rec.get("ip") or "")
            if can_chk and ip_val:
                try:
                    ip_rec["is_blocked"] = bool(fw.is_ip_blocked(ip_val))
                except Exception:
                    pass
            blk = " [BLOCKED]" if ip_rec.get("is_blocked") else ""
            org = f" ({ip_rec['org'][:22]})" if ip_rec.get("org") else ""
            if idx < 8:
                lines.append(f"  • {ip_val}{blk} — {ip_rec['attacks']} hits • {ip_rec.get('vector', '')}{org}")
            if HAS_PYQT6 and hasattr(self, "combo_atk_ip") and ip_val:
                self.combo_atk_ip.addItem(f"{ip_val}{blk} ({ip_rec['attacks']} hits)", ip_val)

        if HAS_PYQT6 and hasattr(self, "combo_atk_ip"):
            if prev_ip:
                p_idx = self.combo_atk_ip.findData(prev_ip)
                if p_idx >= 0:
                    self.combo_atk_ip.setCurrentIndex(p_idx)
            self.combo_atk_ip.blockSignals(False)

        self.txt_attack_detail.setPlainText("\n".join(lines))

    def _on_click_block_selected_attack_ip(self, block: bool):
        if not HAS_PYQT6 or not hasattr(self, "combo_atk_ip"):
            return
        ip_val = str(self.combo_atk_ip.currentData() or "").strip()
        if not ip_val:
            self.lbl_attack_status.setText("⚠️ Select an offending IP first.")
            return
        self._action_block_ip(ip_val, block)

    def _inspect_attack_row_in_world_map(self, row_idx: int, allow_network: bool = False):
        if not self._last_attack_report or row_idx < 0 or not hasattr(self, "attack_table"):
            return
        it = self.attack_table.item(row_idx, 0)
        cc = str(it.data(Qt.ItemDataRole.UserRole) or "") if it else ""
        row = next((c for c in self._last_attack_report.countries if c.country_code == cc), None)
        if row is None:
            return
        if row.top_ips:
            top_ip = str(row.top_ips[0]["ip"])
            cands = [str(x["ip"]) for x in row.top_ips]
            if allow_network:
                self.check_ip_in_world_map(top_ip, ensure_visible=True)
                if hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
                    self.canvas.world_map_overlay.set_candidate_ips(top_ip, cands)
                return
            if not self._world_map_visible:
                self._on_toggle_world_map_overlay(True)
            if hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
                wm = self.canvas.world_map_overlay
                if wm._collapsed:
                    wm._toggle_collapsed()
                wm.set_candidate_ips(top_ip, cands)
                cached = get_cached_geo(top_ip)
                if cached and cached.success:
                    wm.set_geo_result(cached)
                    return
        else:
            top_ip = ""
        pin_res = GeoIpResult(
            ip=top_ip or f"ATTACK:{row.country_code}",
            success=True,
            country_code=row.country_code,
            country_name=row.country_name,
            region=row.region,
            city=f"{row.total_attacks:,} attacks",
            latitude=row.lat,
            longitude=row.lon,
            source="Attack Origin Checker (Offline)",
            scope="WAN",
            danger_score=row.danger_score,
            danger_tier=row.danger_tier,
        )
        if not self._world_map_visible:
            self._on_toggle_world_map_overlay(True)
        if hasattr(self, "canvas") and self.canvas.world_map_overlay is not None:
            self.canvas.world_map_overlay.set_geo_result(pin_res)

    def _on_click_attack_check_world_map(self):
        r_idx = self.attack_table.currentRow()
        if r_idx >= 0:
            self._inspect_attack_row_in_world_map(r_idx, allow_network=True)

    def _on_click_block_attack_top_ips(self):
        row = self._selected_attack_row()
        if row is None or not row.top_ips:
            return
        ips = [
            str(x["ip"]) for x in row.top_ips[:15]
            if x.get("ip") and not self._is_ip_currently_blocked(str(x["ip"]), fallback=bool(x.get("is_blocked")))
        ]
        if not ips:
            self.lbl_attack_status.setText(f"✅ Top attacking IPs from {row.country_code} are already blocked.")
            return
        confirm = QMessageBox.question(
            self,
            f"Block Top Threat IPs ({row.country_code})",
            f"Manually block {len(ips)} top attacking IP(s) from {row.country_name} ({row.country_code}) in Windows Firewall?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if confirm != QMessageBox.StandardButton.Yes:
            return
        if not self.main_win.authorize_admin_change(f"block {len(ips)} attacking IP(s) from {row.country_code}"):
            return
        self._geo_block_busy = True
        self._set_geo_buttons_enabled(False)
        fw = self.main_win.fw_core
        cc_atk = row.country_code
        self.lbl_attack_status.setText(f"⏳ Blocking {len(ips)} top attacker IP(s) from {cc_atk}...")
        def _worker():
            ok, _ = fw.block_geo_cidrs(cc_atk, ips, replace_existing=False)
            msg = (
                f"Blocked {len(ips)} top attacker IP(s) from {cc_atk}."
                if ok else f"Could not block attacker IPs from {cc_atk}."
            )
            try:
                self.geo_block_finished.emit(cc_atk, bool(ok), msg)
            except RuntimeError:
                pass
        threading.Thread(target=_worker, daemon=True, name="gibson_atk_top_ips_worker").start()

    def _on_click_attack_open_geo_blocker(self):
        row = self._selected_attack_row()
        if hasattr(self, "geo_subtabs"):
            self.geo_subtabs.setCurrentIndex(0)
        self._refresh_geo_blocker_table()
        if row is not None:
            self._select_country_in_geo_blocker(row.country_code)
