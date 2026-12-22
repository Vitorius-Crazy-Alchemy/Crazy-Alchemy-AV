"""
Crazy Alchemy - CyberMapTelemetryEngine (Gibson 3D Digital Twin Aggregator)
Aggregates live network connections (Inbound, Outbound, Internal/Loopback),
Windows Firewall rules, TrapNet/MirageNet deception traps, HoneyToken canaries,
ChainGuard/LineageGuard process ancestry, AppPrint behavioral DNA,
BeaconEntropyShaper C2 FFT telemetry, ChronoVault/GhostGate/ExploitShield memory
protection, Browser/Email/DarkWeb shields, and AegisChameleon EAPM pressure into
a unified 3D spatial city graph.
"""

from __future__ import annotations

import bisect
import hashlib
import ipaddress
import logging
import math
import os
import threading
import time
from dataclasses import dataclass, field, asdict
from functools import lru_cache
from typing import Any, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("crazyalchemy.cyber_map")

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

from backend.ip_history import get_ip_history_store, resolve_service_name
from backend.monitor_win import classify_connection_direction


BROWSER_EXES: Set[str] = {
    "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe",
    "opera.exe", "opera_gx.exe", "vivaldi.exe", "launcher.exe"
}
DEV_EXES: Set[str] = {
    "code.exe", "cursor.exe", "antigravity.exe", "python.exe", "pythonw.exe",
    "node.exe", "git.exe", "devenv.exe", "idea64.exe", "pycharm64.exe",
    "clion64.exe", "webstorm64.exe", "rider64.exe", "rust-analyzer.exe",
    "powershell.exe", "pwsh.exe", "cmd.exe", "windowsterminal.exe"
}
EMAIL_EXES: Set[str] = {
    "outlook.exe", "olk.exe", "thunderbird.exe", "hxoutlook.exe",
    "mailclient.exe", "mailbird.exe"
}
SYSTEM_EXES: Set[str] = {
    "system", "svchost.exe", "services.exe", "lsass.exe", "wininit.exe",
    "explorer.exe", "taskhostw.exe", "spoolsv.exe", "dwm.exe",
    "searchhost.exe", "smartscreen.exe", "msmpeng.exe"
}


def _safe_callable_bool(obj: Any, attr_name: str, default: bool = False) -> bool:
    """Safely reads a boolean attribute or zero-arg method from a subsystem."""
    if obj is None or not hasattr(obj, attr_name):
        return default
    try:
        val = getattr(obj, attr_name)
        return bool(val() if callable(val) else val)
    except Exception:
        return default


@lru_cache(maxsize=8192)
def _normalize_ip_cached(clean: str) -> str:
    try:
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return clean


def _normalize_ip(ip: str) -> str:
    """Strips brackets/zone-ids and unwraps IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)."""
    if not ip:
        return ""
    clean = ip if (type(ip) is str and ip[0] not in " [" and ip[-1] not in " ]" and "%" not in ip) else str(ip).strip().strip("[]")
    if "%" in clean:
        clean = clean.split("%", 1)[0].strip()
    if not clean:
        return ""
    return _normalize_ip_cached(clean)


def _parse_beacon_endpoint(endpoint: str) -> Tuple[str, str]:
    """Extracts (proc_lower, normalized_ip) from 'proc|ip:port', '[ipv6]:port', or 'ip:port'."""
    ep = str(endpoint or "").strip()
    if "|" in ep:
        proc_part, addr_part = ep.split("|", 1)
    else:
        proc_part, addr_part = "", ep
    addr_part = addr_part.strip()
    proc_clean = proc_part.strip().lower()
    if not addr_part:
        return proc_clean, ""
    if addr_part.startswith("["):
        ip_raw = addr_part[1:].split("]", 1)[0]
    else:
        # Handle bare IPv6 (multiple colons) vs IPv4:port (single colon)
        try:
            ipaddress.ip_address(addr_part.split("%", 1)[0])
            ip_raw = addr_part
        except ValueError:
            ip_raw = addr_part.rsplit(":", 1)[0] if ":" in addr_part else addr_part
    return proc_clean, _normalize_ip(ip_raw)


@lru_cache(maxsize=4096)
def _is_loopback_or_unspecified(ip: str) -> bool:
    clean = _normalize_ip(ip).lower()
    return clean in ("", "*", "0.0.0.0", "::", "127.0.0.1", "::1") or clean.startswith("127.")


@lru_cache(maxsize=8192)
def _is_private_or_lan_cached(clean: str) -> bool:
    try:
        if "/" in clean:
            obj = ipaddress.ip_network(clean, strict=False)
        else:
            obj = ipaddress.ip_address(clean)
        return obj.is_private or obj.is_link_local or obj.is_loopback or obj.is_multicast
    except ValueError:
        return clean.lower().startswith(("10.", "192.168.", "172.16.", "127.", "fe80:"))


def _is_private_or_lan(ip: str) -> bool:
    clean = _normalize_ip(ip)
    if not clean:
        return False
    return _is_private_or_lan_cached(clean)


@lru_cache(maxsize=4096)
def _subnet_prefix(ip: str) -> str:
    clean = _normalize_ip(ip)
    if ":" in clean:
        parts = [p for p in clean.split(":") if p]
        return ":".join(parts[:2]) if len(parts) >= 2 else clean
    parts = clean.split(".")
    if len(parts) >= 2:
        return f"{parts[0]}.{parts[1]}"
    return clean


def _merge_int_intervals(intervals: List[Tuple[int, int]]) -> Tuple[List[int], List[int]]:
    if not intervals:
        return [], []
    intervals.sort()
    merged: List[Tuple[int, int]] = [intervals[0]]
    for s, e in intervals[1:]:
        ls, le = merged[-1]
        if s <= le + 1:
            if e > le:
                merged[-1] = (ls, e)
        else:
            merged.append((s, e))
    return [p[0] for p in merged], [p[1] for p in merged]


@lru_cache(maxsize=8192)
def _ip_str_to_ver_int(norm: str) -> Optional[Tuple[int, int]]:
    try:
        addr = ipaddress.ip_address(norm)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return addr.version, int(addr)
    except ValueError:
        return None


def _ip_in_sorted_intervals(ip_int: int, starts: List[int], ends: List[int]) -> bool:
    if not starts:
        return False
    idx = bisect.bisect_right(starts, ip_int) - 1
    return idx >= 0 and ip_int <= ends[idx]


def _parse_blocked_ip_rule_name(rule_name: str) -> str:
    """Reconstructs IP/CIDR from a VitoriusFW_Block_IP_<safe>_IN/OUT or VFW_Block_IP_* rule name."""
    raw = rule_name
    for pfx in ("VitoriusFW_Block_IP_", "VFW_Block_IP_"):
        if raw.startswith(pfx):
            raw = raw[len(pfx):]
            break
    if raw.endswith("_IN") or raw.endswith("_OUT"):
        raw = raw.rsplit("_", 1)[0]
    if "." in raw:
        # IPv4 (possibly with _prefix CIDR): e.g. 1.2.3.0_24 -> 1.2.3.0/24
        if "_" in raw:
            base, prefix = raw.rsplit("_", 1)
            if prefix.isdigit() and 0 <= int(prefix) <= 32:
                return f"{base}/{prefix}"
        return raw
    if raw.count("_") == 3 and all(p.isdigit() for p in raw.split("_")):
        return raw.replace("_", ".")

    # IPv6 or IPv6 CIDR (where ':' and '/' were both replaced with '_')
    cand_v6 = raw.replace("_", ":")
    try:
        ipaddress.ip_address(cand_v6)
        return cand_v6
    except ValueError:
        pass
    if "_" in raw:
        base_v6, prefix = raw.rsplit("_", 1)
        if prefix.isdigit() and 0 <= int(prefix) <= 128:
            cand_cidr = f"{base_v6.replace('_', ':')}/{prefix}"
            try:
                ipaddress.ip_network(cand_cidr, strict=False)
                return cand_cidr
            except ValueError:
                pass
    return cand_v6


def _ip_in_blocked_map(
    ip: str,
    blocked_ips_map: Dict[str, Any],
    blocked_networks: List[Any],
    interval_index: Optional[Tuple[List[int], List[int], List[int], List[int]]] = None,
) -> bool:
    norm = _normalize_ip(ip)
    if norm in blocked_ips_map or ip in blocked_ips_map:
        return True
    if interval_index is not None:
        v4s, v4e, v6s, v6e = interval_index
        if not v4s and not v6s:
            return False
        parsed = _ip_str_to_ver_int(norm)
        if parsed is None:
            return False
        ver, ip_int = parsed
        return _ip_in_sorted_intervals(ip_int, v4s, v4e) if ver == 4 else _ip_in_sorted_intervals(ip_int, v6s, v6e)
    if not blocked_networks:
        return False
    try:
        addr = ipaddress.ip_address(norm)
        return any(addr in net for net in blocked_networks)
    except ValueError:
        return False


def _extract_rule_blocked_ips(rule: Dict[str, Any]) -> List[str]:
    """Extracts normalized IP / CIDR targets from a firewall block rule dict."""
    results: List[str] = []
    remote_raw = str(rule.get("remote_ip", "") or "").strip()
    if remote_raw and remote_raw.lower() not in (
        "any", "*", "localsubnet", "dns", "dhcp", "wins", "defaultgateway"
    ):
        for tok in remote_raw.split(","):
            t = tok.strip().strip("[]")
            if not t:
                continue
            if "%" in t and "/" not in t:
                t = t.split("%", 1)[0].strip()
            try:
                net = ipaddress.ip_network(t, strict=False)
                results.append(
                    _normalize_ip(str(net.network_address)) if net.num_addresses == 1 else str(net)
                )
                continue
            except ValueError:
                pass
            if "-" in t:
                a_s, b_s = [p.strip() for p in t.split("-", 1)]
                try:
                    a_ip = ipaddress.ip_address(a_s)
                    b_ip = ipaddress.ip_address(b_s)
                    if a_ip.version == b_ip.version and int(a_ip) <= int(b_ip):
                        for s_net in ipaddress.summarize_address_range(a_ip, b_ip):
                            results.append(
                                _normalize_ip(str(s_net.network_address))
                                if s_net.num_addresses == 1 else str(s_net)
                            )
                except ValueError:
                    pass
    if not results:
        rname = str(rule.get("name", "") or "")
        if rname.startswith(("VitoriusFW_Block_IP_", "VFW_Block_IP_")):
            parsed = _parse_blocked_ip_rule_name(rname)
            if parsed:
                if "/" in parsed:
                    try:
                        net = ipaddress.ip_network(parsed, strict=False)
                        results.append(
                            _normalize_ip(str(net.network_address))
                            if net.num_addresses == 1 else str(net)
                        )
                    except ValueError:
                        results.append(_normalize_ip(parsed))
                else:
                    results.append(_normalize_ip(parsed))
    return results


_TEARDOWN_SOCKET_STATES = frozenset({
    "TIME_WAIT", "CLOSE_WAIT", "CLOSING", "LAST_ACK",
    "FIN_WAIT_1", "FIN_WAIT_2", "CLOSED", "DELETE_TCB",
})


def _is_pid_alive(pid: int) -> bool:
    """Returns False if pid (>4) has definitely exited; avoids ghost skyscrapers."""
    if not pid or pid <= 4 or not HAS_PSUTIL:
        return True
    try:
        return bool(psutil.pid_exists(pid))
    except Exception:
        return True


@lru_cache(maxsize=2048)
def _stable_unit_hash(key: str) -> float:
    digest = hashlib.sha1(key.encode("utf-8", errors="ignore")).digest()
    val = int.from_bytes(digest[:4], "big")
    return val / float(0xFFFFFFFF)


@dataclass
class CyberNode:
    node_id: str
    kind: str  # citadel | process | service_pod | decoy_tower | port_gate | remote_host | orbital_intel
    zone: str  # CORE | INSIDE | PERIMETER | LAN | OUTSIDE | ORBIT
    label: str
    subtitle: str
    x: float
    y: float
    z: float
    width: float
    depth: float
    height: float
    color_role: str  # core | trusted | dev | browser | system | warning | alert | blocked | decoy | lan | wan | intel
    risk_score: float = 0.0
    status_flags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CyberEdge:
    edge_id: str
    source_id: str
    target_id: str
    direction: str  # OUTBOUND | INBOUND | INTERNAL | INTEL
    category: str   # socket | ancestry | loopback | trapnet | canary | c2_beacon | fw_block | shield_bridge
    protocol: str
    local_port: int = 0
    remote_port: int = 0
    state: str = ""
    severity: str = "normal"  # normal | elevated | warning | critical | blocked
    is_blocked: bool = False
    is_beacon: bool = False
    beacon_interval: float = 0.0
    packet_rate: float = 1.0
    conn_count: int = 1
    label: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CyberPulseEvent:
    node_id: str
    severity: str
    title: str
    timestamp: float
    color_role: str = "alert"


@dataclass
class CyberCitySnapshot:
    timestamp: float
    nodes: List[CyberNode]
    edges: List[CyberEdge]
    pulses: List[CyberPulseEvent]
    stats: Dict[str, Any]
    eapm: Dict[str, Any]
    active_profile: str
    panic_mode: bool
    outbound_blocked: bool
    icmp_blocked: bool
    bandwidth_rx_kbps: float
    bandwidth_tx_kbps: float
    interfaces: List[Dict[str, Any]]
    recent_events: List[Dict[str, Any]]


class CyberMapTelemetryEngine:
    """
    Collects, correlates, and spatially maps every Crazy Alchemy subsystem
    into a deterministic 3D Gibson Cyber-City digital twin.
    """

    def __init__(self, main_win: Any = None, **subsystems: Any):
        self.main_win = main_win
        self.subsystems = subsystems
        self._lock = threading.RLock()
        self._node_angle_cache: Dict[str, float] = {}
        self._pid_meta_cache: Dict[int, Tuple[float, str, str, int, str]] = {}
        self._browser_detect_cache: Tuple[float, Dict[str, Any]] = (0.0, {})
        self._last_snapshot: Optional[CyberCitySnapshot] = None
        self.packet_tap_provider: Optional[Any] = None
        self.ip_history = subsystems.get("ip_history") or get_ip_history_store()
        self._pinned_recent_ips: Dict[str, float] = {}
        self._recorded_threat_keys: Set[str] = set()
        self._fallback_rule_cache_sig: Any = None
        self._fallback_rule_cache_data: Optional[Dict[str, Any]] = None

    def pin_ip(self, ip: str, duration_sec: float = 45.0) -> None:
        """Keeps an IP visible on the Gibson map temporarily (e.g. immediately after unblocking)."""
        clean = _normalize_ip(ip)
        if not clean or _is_loopback_or_unspecified(clean):
            return
        with self._lock:
            self._pinned_recent_ips[clean] = time.time() + max(5.0, float(duration_sec))

    def _record_threat_history_once(self, dedup_key: str, raw_ip: str, **kwargs: Any) -> None:
        with self._lock:
            if dedup_key in self._recorded_threat_keys:
                return
            if len(self._recorded_threat_keys) > 2000:
                self._recorded_threat_keys.clear()
            self._recorded_threat_keys.add(dedup_key)
        try:
            self.ip_history.record_observation(raw_ip, **kwargs)
        except Exception:
            pass

    def _get(self, name: str) -> Any:
        if self.main_win is not None and hasattr(self.main_win, name):
            return getattr(self.main_win, name)
        return self.subsystems.get(name)

    def _get_process_meta(self, pid: int) -> Tuple[str, str, int, str]:
        """Returns (proc_name, exe_path, ppid, parent_name) with short-lived cache."""
        if not HAS_PSUTIL or not pid or pid <= 4:
            return ("System", "", 0, "")
        now = time.time()
        with self._lock:
            cached = self._pid_meta_cache.get(pid)
        if cached and (now - cached[0]) < 10.0:
            return cached[1], cached[2], cached[3], cached[4]

        name = "Unknown"
        exe_path = ""
        ppid = 0
        parent_name = ""
        try:
            proc = psutil.Process(pid)
            name = proc.name() or "Unknown"
            try:
                exe_path = proc.exe() or ""
            except Exception:
                exe_path = ""
            try:
                ppid = proc.ppid() or 0
                if ppid > 4 and ppid != pid:
                    parent_name = psutil.Process(ppid).name() or ""
            except Exception:
                pass
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        with self._lock:
            if len(self._pid_meta_cache) > 1024:
                self._pid_meta_cache = {
                    k: v for k, v in self._pid_meta_cache.items() if (now - v[0]) < 15.0
                }
            self._pid_meta_cache[pid] = (now, name, exe_path, ppid, parent_name)
        return name, exe_path, ppid, parent_name

    def _get_cached_browsers(self) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            if now - self._browser_detect_cache[0] < 30.0 and self._browser_detect_cache[1]:
                return self._browser_detect_cache[1]
        try:
            from backend.browser_shield import BrowserDetector
            res = BrowserDetector.detect_all()
            with self._lock:
                self._browser_detect_cache = (now, res)
            return res
        except Exception:
            with self._lock:
                return self._browser_detect_cache[1] or {}

    def _assign_ring_position(
        self,
        node_key: str,
        radius_min: float,
        radius_max: float,
        sector_start: float = 0.0,
        sector_span: float = 2.0 * math.pi,
        used_points: Optional[List[Tuple[float, float]]] = None,
        min_sep: float = 28.0,
    ) -> Tuple[float, float]:
        """Deterministically places a node on a cyber-city ring while avoiding overlaps."""
        with self._lock:
            if node_key not in self._node_angle_cache:
                u = _stable_unit_hash(node_key)
                self._node_angle_cache[node_key] = sector_start + u * sector_span
            base_angle = self._node_angle_cache[node_key]
        r_frac = _stable_unit_hash(node_key + ":rad")
        base_r = radius_min + r_frac * max(1.0, radius_max - radius_min)

        if used_points is None:
            return base_r * math.cos(base_angle), base_r * math.sin(base_angle)

        for step in range(24):
            angle = base_angle + (step * 0.19 if step % 2 == 0 else -step * 0.19)
            r = base_r + (step // 4) * 14.0
            x = r * math.cos(angle)
            z = r * math.sin(angle)
            if all((x - ux) ** 2 + (z - uz) ** 2 >= min_sep ** 2 for ux, uz in used_points):
                used_points.append((x, z))
                return x, z

        x = base_r * math.cos(base_angle)
        z = base_r * math.sin(base_angle)
        used_points.append((x, z))
        return x, z

    def build_snapshot(self) -> CyberCitySnapshot:
        """Builds a complete 3D Cyber-City graph from all live Crazy Alchemy engines."""
        now = time.time()
        fw_core = self._get("fw_core")
        monitor = self._get("monitor")
        scanner = self._get("scanner")
        profiles = self._get("profiles")
        av_engine = self._get("av_engine")
        honeypot_mgr = self._get("honeypot_mgr")
        chainguard = self._get("chainguard_engine")
        appprint = self._get("appprint_engine")
        realtime_shield = self._get("realtime_shield")
        darkweb = self._get("darkweb_monitor")
        email_shield = self._get("email_shield")
        exploit_shield = self._get("exploit_shield")
        browser_shield = self._get("browser_shield")
        fw_logger = self._get("fw_logger")

        # ── 1. Global Posture & Metrics ──────────────────────────────────
        panic_mode = bool(fw_core.get_panic_mode()) if fw_core and hasattr(fw_core, "get_panic_mode") else False
        fw_running = bool(fw_core.is_running()) if fw_core and hasattr(fw_core, "is_running") else True
        outbound_blocked = bool(fw_core.is_outbound_blocked()) if fw_core and hasattr(fw_core, "is_outbound_blocked") else panic_mode
        active_profile = (profiles.get_active_profile() if profiles and hasattr(profiles, "get_active_profile") else "Home") or "Home"
        prof_data = (profiles.get_profile(active_profile) if profiles and hasattr(profiles, "get_profile") else {}) or {}

        adaptive = getattr(profiles, "adaptive", None) if profiles else None
        eapm_stats = adaptive.get_stats() if adaptive and hasattr(adaptive, "get_stats") else {
            "eapm_score": 0.05, "eapm_pct": 5, "tier_name": "Tier 1: Baseline Guard",
            "financial_bastion_active": False, "active_dev_leases_count": 0,
            "wifi_pressure": 0.0, "trapnet_pressure": 0.0, "ancestry_pressure": 0.0,
        }
        dev_leases = adaptive.get_active_leases() if adaptive and hasattr(adaptive, "get_active_leases") else []

        # Bandwidth & Interfaces
        bw = monitor.get_bandwidth() if monitor and hasattr(monitor, "get_bandwidth") else {}
        rx_kbps = sum(v.get("rx_bytes_sec", 0.0) for v in bw.values()) / 1024.0
        tx_kbps = sum(v.get("tx_bytes_sec", 0.0) for v in bw.values()) / 1024.0
        interfaces = monitor.get_interfaces() if monitor and hasattr(monitor, "get_interfaces") else []

        # Firewall rules analysis (reuse fast pre-built interval index when available; avoid copying full rule list every 1s)
        blocked_ips_map: Dict[str, List[Dict[str, Any]]] = {}
        blocked_networks: List[Any] = []
        fallback_intervals: Optional[Tuple[List[int], List[int], List[int], List[int]]] = None
        blocked_app_paths: Set[str] = set()
        blocked_app_names: Set[str] = set()
        icmp_blocked = bool(prof_data.get("icmp_block", False))
        vitorius_port_rules: List[Dict[str, Any]] = []
        rule_idx = (
            fw_core.get_cyber_map_rule_index()
            if fw_core and hasattr(fw_core, "get_cyber_map_rule_index") and hasattr(fw_core, "is_ip_in_rule_index")
            else None
        )

        if isinstance(rule_idx, dict) and "v4_starts" in rule_idx and "total_rules_count" in rule_idx:
            total_rules_cnt = int(rule_idx.get("total_rules_count", 0) or 0)
            vitorius_rules_cnt = int(rule_idx.get("vitorius_rules_count", 0) or 0)
            icmp_blocked = icmp_blocked or bool(rule_idx.get("icmp_blocked", False))
            blocked_app_paths = set(rule_idx.get("blocked_app_paths", ()))
            blocked_app_names = set(rule_idx.get("blocked_app_names", ()))
            vitorius_port_rules = list(rule_idx.get("port_rules", ()))
            for ip_item in rule_idx.get("explicit_blocked_ips", ()):
                blocked_ips_map.setdefault(ip_item, [])
        else:
            all_rules = fw_core.list_all_rules(vitorius_only=False) if fw_core and hasattr(fw_core, "list_all_rules") else []
            vitorius_rules = [r for r in all_rules if r.get("is_vitorius")]
            total_rules_cnt = len(all_rules)
            vitorius_rules_cnt = len(vitorius_rules)
            if isinstance(rule_idx, dict) and "v4_starts" in rule_idx:
                icmp_blocked = icmp_blocked or bool(rule_idx.get("icmp_blocked", False))
                blocked_app_paths = set(rule_idx.get("blocked_app_paths", ()))
                blocked_app_names = set(rule_idx.get("blocked_app_names", ()))
                vitorius_port_rules = list(rule_idx.get("port_rules", ()))
                for ip_item in rule_idx.get("explicit_blocked_ips", ()):
                    blocked_ips_map.setdefault(ip_item, [])
            else:
                rule_idx = None
                fb_sig = (
                    vitorius_rules_cnt,
                    tuple(
                        (r.get("name", ""), bool(r.get("enabled", True)), r.get("action", ""), r.get("remote_ip", ""), r.get("program", ""), r.get("port", ""))
                        for r in vitorius_rules
                    ),
                )
                with self._lock:
                    cached_fb = self._fallback_rule_cache_data if self._fallback_rule_cache_sig == fb_sig else None
                if cached_fb is not None:
                    icmp_blocked = icmp_blocked or cached_fb["icmp_blocked"]
                    blocked_ips_map = {k: list(v) for k, v in cached_fb["blocked_ips_map"].items()}
                    blocked_networks = cached_fb["blocked_networks"]
                    fallback_intervals = cached_fb["intervals"]
                    blocked_app_paths = set(cached_fb["blocked_app_paths"])
                    blocked_app_names = set(cached_fb["blocked_app_names"])
                    vitorius_port_rules = list(cached_fb["port_rules"])
                else:
                    fb_icmp = False
                    v4_ranges: List[Tuple[int, int]] = []
                    v6_ranges: List[Tuple[int, int]] = []
                    for r in vitorius_rules:
                        rname = r.get("name", "")
                        if not bool(r.get("enabled", True)):
                            continue
                        if rname.startswith("VitoriusFW_Block_ICMP"):
                            fb_icmp = True
                        elif rname.startswith("VitoriusFW_Block_Geo_"):
                            for ip_guess in _extract_rule_blocked_ips(r):
                                try:
                                    net = ipaddress.ip_network(ip_guess, strict=False)
                                    blocked_networks.append(net)
                                    pair = (int(net.network_address), int(net.broadcast_address))
                                    (v4_ranges if net.version == 4 else v6_ranges).append(pair)
                                except ValueError:
                                    pass
                        elif rname.startswith("VitoriusFW_Block_IP_") or (
                            r.get("action") == "block"
                            and str(r.get("remote_ip", "any") or "any").strip().lower() not in ("any", "*", "")
                            and str(r.get("program", "any") or "any").strip().lower() in ("any", "*", "")
                            and str(r.get("port", "any") or "any").strip().lower() in ("any", "*", "")
                        ):
                            for ip_guess in _extract_rule_blocked_ips(r):
                                blocked_ips_map.setdefault(ip_guess, []).append(r)
                                if "/" in ip_guess:
                                    try:
                                        net = ipaddress.ip_network(ip_guess, strict=False)
                                        blocked_networks.append(net)
                                        pair = (int(net.network_address), int(net.broadcast_address))
                                        (v4_ranges if net.version == 4 else v6_ranges).append(pair)
                                    except ValueError:
                                        pass
                        elif r.get("action") == "block" and (rname.startswith("VitoriusFW_App_") or r.get("program", "any") not in ("any", "*", "")):
                            prog_p = str(r.get("program", "") or "").strip()
                            if prog_p and prog_p.lower() not in ("any", "*"):
                                blocked_app_paths.add(os.path.normcase(os.path.normpath(prog_p)))
                                blocked_app_names.add(os.path.basename(prog_p).lower())
                            else:
                                blocked_app_names.add(rname.lower())
                        elif rname.startswith(("VitoriusFW_Port_", "VitoriusFW_Prof_Port_", "VitoriusFW_Prof_BlockPort_", "VitoriusFW_Svc_")):
                            vitorius_port_rules.append(r)
                    v4s, v4e = _merge_int_intervals(v4_ranges)
                    v6s, v6e = _merge_int_intervals(v6_ranges)
                    fallback_intervals = (v4s, v4e, v6s, v6e)
                    icmp_blocked = icmp_blocked or fb_icmp
                    with self._lock:
                        self._fallback_rule_cache_sig = fb_sig
                        self._fallback_rule_cache_data = {
                            "icmp_blocked": fb_icmp,
                            "blocked_ips_map": {k: list(v) for k, v in blocked_ips_map.items()},
                            "blocked_networks": list(blocked_networks),
                            "intervals": fallback_intervals,
                            "blocked_app_paths": frozenset(blocked_app_paths),
                            "blocked_app_names": frozenset(blocked_app_names),
                            "port_rules": list(vitorius_port_rules),
                        }

        blocked_lookup_cache: Dict[str, bool] = {}

        def _is_ip_blocked_fast(raw_ip: str) -> bool:
            norm = _normalize_ip(raw_ip)
            hit = blocked_lookup_cache.get(norm)
            if hit is not None:
                return hit
            if rule_idx is not None:
                res = bool(fw_core.is_ip_in_rule_index(norm, rule_idx))
            else:
                res = _ip_in_blocked_map(norm, blocked_ips_map, blocked_networks, interval_index=fallback_intervals)
            blocked_lookup_cache[norm] = res
            return res

        # Scanner items lookup (exec_path -> ScannedItem)
        scanned_items = scanner.get_cached_items() if scanner and hasattr(scanner, "get_cached_items") else []
        scanner_by_exec: Dict[str, Any] = {}
        scanner_by_name: Dict[str, Any] = {}
        for itm in scanned_items:
            if getattr(itm, "exec_path", ""):
                scanner_by_exec[os.path.normcase(os.path.normpath(itm.exec_path))] = itm
            if getattr(itm, "exec_name", ""):
                scanner_by_name[itm.exec_name.lower()] = itm
            scanner_by_name[itm.name.lower()] = itm
            if not getattr(itm, "is_enabled", True) and getattr(itm, "exec_path", ""):
                blocked_app_paths.add(os.path.normcase(os.path.normpath(itm.exec_path)))

        # ── 2. Gather Novel Subsystem Telemetry ──────────────────────────
        # TrapNet / HoneyTokens / MirageNet
        active_trap_ports: Set[int] = set()
        trap_details: List[Dict[str, Any]] = []
        trap_events: List[Dict[str, Any]] = []
        trap_stats: Dict[str, Any] = {}
        canaries: List[Dict[str, Any]] = []
        mirage_stats: Dict[str, Any] = {}
        mirage_attackers: List[Dict[str, Any]] = []
        mirage_sessions: List[Dict[str, Any]] = []
        if honeypot_mgr:
            trap_stats = honeypot_mgr.get_trap_stats() if hasattr(honeypot_mgr, "get_trap_stats") else {}
            active_trap_ports = set(trap_stats.get("active_trap_ports", []) or [])
            trap_details = honeypot_mgr.get_active_traps_detail() if hasattr(honeypot_mgr, "get_active_traps_detail") else []
            trap_events = honeypot_mgr.get_recent_events(limit=30) if hasattr(honeypot_mgr, "get_recent_events") else []
            if hasattr(honeypot_mgr, "honey_token_mgr"):
                canaries = honeypot_mgr.honey_token_mgr.get_canaries()
            if hasattr(honeypot_mgr, "miragenet"):
                mirage_stats = honeypot_mgr.miragenet.get_stats()
                mirage_attackers = honeypot_mgr.miragenet.get_deanonymized_attackers(limit=20)
                mirage_sessions = honeypot_mgr.miragenet.get_shell_sessions(limit=20)

        # ChainGuard & LineageGuard
        cg_suspicious = chainguard.get_suspicious_chains() if chainguard and hasattr(chainguard, "get_suspicious_chains") else []
        cg_by_pid = {c.pid: c for c in cg_suspicious}
        cg_stats = chainguard.get_stats() if chainguard and hasattr(chainguard, "get_stats") else {}

        lineage_guard = getattr(fw_core, "lineage_guard", None) if fw_core else None
        lg_stats = lineage_guard.get_stats() if lineage_guard and hasattr(lineage_guard, "get_stats") else {}
        lg_events = lineage_guard.get_recent_events(limit=25) if lineage_guard and hasattr(lineage_guard, "get_recent_events") else []
        lg_by_pid = {e.get("process_id"): e for e in lg_events if e.get("process_id")}

        # AegisMind™ Counter-Agentic & Unknown-Exploit Engine
        aegismind = self._get("aegismind_engine") or (getattr(fw_core, "aegismind_engine", None) if fw_core else None)
        am_stats = aegismind.get_stats() if aegismind and hasattr(aegismind, "get_stats") else {}
        am_clusters = aegismind.get_active_clusters(limit=30, min_score=0.35) if aegismind and hasattr(aegismind, "get_active_clusters") else []
        am_by_pid: Dict[int, Dict[str, Any]] = {}
        for cl in am_clusters:
            for cl_pid in (cl.get("pids") or []):
                if isinstance(cl_pid, int) and cl_pid > 4:
                    prev_cl = am_by_pid.get(cl_pid)
                    if not prev_cl or float(cl.get("convergence_score", 0.0)) > float(prev_cl.get("convergence_score", 0.0)):
                        am_by_pid[cl_pid] = cl

        # BeaconEntropyShaper
        beacon_shaper = getattr(fw_core, "beacon_shaper", None) if fw_core else None
        bs_stats = beacon_shaper.get_stats() if beacon_shaper and hasattr(beacon_shaper, "get_stats") else {}
        active_beacons = beacon_shaper.get_active_beacons() if beacon_shaper and hasattr(beacon_shaper, "get_active_beacons") else []
        beacon_by_ip: Dict[str, Dict[str, Any]] = {}
        beacon_by_proc: Dict[str, List[Dict[str, Any]]] = {}
        for b in active_beacons:
            proc_part, ip_part = _parse_beacon_endpoint(str(b.get("endpoint", "")))
            if ip_part:
                beacon_by_ip[ip_part] = b
            if proc_part and proc_part != "unknown":
                beacon_by_proc.setdefault(proc_part, []).append(b)

        # AppPrint Network DNA
        ap_stats = appprint.get_stats() if appprint and hasattr(appprint, "get_stats") else {}
        ap_fps = {fp.get("app_name", "").lower(): fp for fp in (appprint.get_fingerprints() if appprint and hasattr(appprint, "get_fingerprints") else [])}
        ap_anoms = appprint.get_anomalies(limit=30) if appprint and hasattr(appprint, "get_anomalies") else []
        ap_anom_by_app: Dict[str, List[Dict[str, Any]]] = {}
        ap_anom_by_ip: Dict[str, List[Dict[str, Any]]] = {}
        for a in ap_anoms:
            ap_anom_by_app.setdefault(str(a.get("app_name", "")).lower(), []).append(a)
            rip = _normalize_ip(str(a.get("remote_ip", "") or ""))
            if rip:
                ap_anom_by_ip.setdefault(rip, []).append(a)

        # ChronoVault, GhostGate, Quarantine, ExploitShield, Browser, Email, DarkWeb
        cv_stats = av_engine.chronovault.get_stats() if av_engine and hasattr(av_engine, "chronovault") else {}
        cv_alerts = av_engine.chronovault.get_recent_alerts(limit=15) if av_engine and hasattr(av_engine, "chronovault") else []
        gg_stats = av_engine.ghostgate.get_stats() if av_engine and hasattr(av_engine, "ghostgate") else {}
        gg_findings = av_engine.ghostgate.get_findings(limit=20) if av_engine and hasattr(av_engine, "ghostgate") else []
        gg_by_pid = {f.get("process_id"): f for f in gg_findings if f.get("process_id")}
        quarantined_items = av_engine.quarantine.list_quarantined() if av_engine and hasattr(av_engine, "quarantine") else []
        quarantined_paths: Set[str] = set()
        pending_quarantine_items: List[Dict[str, Any]] = []
        for q_item in quarantined_items:
            if not isinstance(q_item, dict):
                continue
            orig_p = str(q_item.get("original_path") or "").strip()
            if orig_p:
                quarantined_paths.add(os.path.normcase(os.path.normpath(orig_p)))
            if str(q_item.get("removal_status") or "").lower() == "pending_reboot":
                pending_quarantine_items.append(q_item)
        if av_engine and hasattr(av_engine, "get_recent_infected_paths"):
            try:
                for p_inf in av_engine.get_recent_infected_paths() or []:
                    if p_inf:
                        quarantined_paths.add(os.path.normcase(os.path.normpath(str(p_inf))))
            except Exception:
                pass

        ex_stats = exploit_shield.get_stats() if exploit_shield and hasattr(exploit_shield, "get_stats") else {}
        ex_by_pid = {e.get("pid"): e for e in ex_stats.get("recent_events", []) if e.get("pid")}

        em_stats = email_shield.get_stats() if email_shield and hasattr(email_shield, "get_stats") else {}
        dw_stats = darkweb.get_stats() if darkweb and hasattr(darkweb, "get_stats") else {}
        rt_active = _safe_callable_bool(realtime_shield, "is_running", True)

        browser_active = _safe_callable_bool(browser_shield, "is_running", False)
        browser_port = int(getattr(browser_shield, "port", 49211) or 49211) if browser_shield else 49211
        browser_threats = int(getattr(browser_shield, "threats_blocked", 0) or 0) if browser_shield else 0
        browser_ads = int(getattr(browser_shield, "ads_blocked", 0) or 0) if browser_shield else 0
        browser_domains = int(browser_shield.get_domain_count()) if browser_shield and hasattr(browser_shield, "get_domain_count") else 0

        recent_fw_events = fw_logger.get_recent_events(limit=25) if fw_logger and hasattr(fw_logger, "get_recent_events") else []

        # ── 3. Build Core & Inner-City Nodes ─────────────────────────────
        nodes: Dict[str, CyberNode] = {}
        edges: Dict[str, CyberEdge] = {}
        pulses: List[CyberPulseEvent] = []
        used_inner_pts: List[Tuple[float, float]] = [(0.0, 0.0)]
        used_perim_pts: List[Tuple[float, float]] = []
        used_lan_pts: List[Tuple[float, float]] = []
        used_outer_pts: List[Tuple[float, float]] = []

        # Central Gibson Core Spire
        eapm_score = float(eapm_stats.get("eapm_score", 0.05) or 0.05)
        citadel_role = "blocked" if panic_mode else ("alert" if eapm_score >= 0.6 else ("warning" if eapm_score >= 0.25 else "core"))
        citadel_flags = ["PANIC LOCKDOWN" if panic_mode else "SHIELD ONLINE"]
        if eapm_stats.get("financial_bastion_active"):
            citadel_flags.append("FINANCIAL BASTION")
        if icmp_blocked:
            citadel_flags.append("ICMP STEALTH")
        if rt_active:
            citadel_flags.append("REALTIME AV")

        citadel_local_ip = next(
            (i.get("ip") for i in interfaces if i.get("is_up") and i.get("ip")),
            "",
        )
        if not citadel_local_ip:
            try:
                import socket
                cand_ip = socket.gethostbyname(socket.gethostname())
                if cand_ip and not cand_ip.startswith("127."):
                    citadel_local_ip = cand_ip
            except Exception:
                pass
        nodes["core:citadel"] = CyberNode(
            node_id="core:citadel",
            kind="citadel",
            zone="CORE",
            label="GIBSON CORE CITADEL",
            subtitle=f"{active_profile} • EAPM {eapm_stats.get('eapm_pct', 5)}%",
            x=0.0, y=0.0, z=0.0,
            width=36.0, depth=36.0, height=118.0,
            color_role=citadel_role,
            risk_score=eapm_score,
            status_flags=citadel_flags,
            metadata={
                "local_ip": citadel_local_ip,
                "active_profile": active_profile,
                "panic_mode": panic_mode,
                "fw_running": fw_running,
                "outbound_blocked": outbound_blocked,
                "icmp_blocked": icmp_blocked,
                "eapm": eapm_stats,
                "rx_kbps": round(rx_kbps, 1),
                "tx_kbps": round(tx_kbps, 1),
                "interfaces": interfaces,
                "realtime_av": rt_active,
                "miragenet": mirage_stats,
                "total_rules": total_rules_cnt,
                "vitorius_rules": vitorius_rules_cnt,
                "quarantined_count": len(quarantined_items),
            },
        )

        # Inner Shield Bastion Pods (ChronoVault, Browser Bridge, Email Shield, HoneyToken Canaries, AegisMind™)
        cv_infected = bool(cv_stats.get("total_rollbacks", 0) > 0 or cv_alerts)
        gg_ex_infected = bool(gg_findings or ex_stats.get("exploits_intercepted", 0) > 0)
        em_infected = bool(em_stats.get("threats_intercepted", 0) > 0 or pending_quarantine_items)
        am_infected = bool(
            am_stats.get("contained_clusters", 0) > 0
            or am_stats.get("elevated_clusters", 0) > 0
            or am_stats.get("phantom_hits", 0) > 0
        )
        pod_specs = [
            (
                "pod:browser_shield",
                "BROWSER SHIELD :49211",
                f"{browser_threats} Threats • {browser_ads} Ads • {browser_domains:,} IOCs",
                46.0, 0.45,
                "browser" if browser_active else "warning",
                ["ONLINE" if browser_active else "OFFLINE", f"PORT {browser_port}"],
                {
                    "port": browser_port,
                    "active": browser_active,
                    "threats_blocked": browser_threats,
                    "ads_blocked": browser_ads,
                    "abuse_ch_domains": browser_domains,
                    "is_infected": False,
                },
            ),
            (
                "pod:chronovault",
                "CHRONOVAULT RAM MIRAGE",
                f"{cv_stats.get('total_rollbacks', 0)} Rollbacks • {cv_stats.get('buffered_ram_mb', 0.0)} MB",
                46.0, 2.05,
                "infected" if cv_infected else ("dev" if cv_stats.get("is_enabled", True) else "warning"),
                (["INFECTED / ROLLBACK"] if cv_infected else []) + [
                    "RAM CoW ACTIVE" if cv_stats.get("is_enabled", True) else "PAUSED",
                    f"{cv_stats.get('active_snapshots', 0)} Snaps",
                ],
                {"chronovault": cv_stats, "alerts": cv_alerts[:5], "is_infected": cv_infected},
            ),
            (
                "pod:ghostgate_exploit",
                "GHOSTGATE & EXPLOIT GUARD",
                f"ASR {ex_stats.get('active_asr_rules', 0)}/{ex_stats.get('asr_rules_count', 16)} • {len(gg_findings)} RIP Alerts",
                46.0, 3.65,
                "infected" if gg_ex_infected else "trusted",
                (["INFECTED / EXPLOIT"] if gg_ex_infected else []) + [
                    f"ASR {ex_stats.get('active_asr_rules', 0)}/16",
                    f"Audited {gg_stats.get('total_audited_threads', 0)} Threads",
                ],
                {"ghostgate": gg_stats, "exploit_shield": ex_stats, "is_infected": gg_ex_infected},
            ),
            (
                "pod:email_quarantine",
                "EMAIL SHIELD & VAULT",
                f"{em_stats.get('attachments_scanned', 0)} Scanned • {len(quarantined_items)} Vaulted",
                46.0, 5.15,
                "infected" if em_infected else ("warning" if len(quarantined_items) > 0 else "trusted"),
                (["INFECTED ATTACHMENT"] if em_infected else []) + [
                    "EMAIL WATCH" if em_stats.get("is_running") else "EMAIL IDLE",
                    f"VAULT: {len(quarantined_items)}",
                ],
                {"email_shield": em_stats, "quarantined_count": len(quarantined_items), "is_infected": em_infected},
            ),
            (
                "pod:aegismind",
                "AEGISMIND™ AI DEFENSE",
                (
                    f"{am_stats.get('elevated_clusters', 0)} Threats • "
                    f"{am_stats.get('total_containments', 0)} Contained • "
                    f"{am_stats.get('brain_total_concepts', 0)} Concepts • "
                    f"Decoy :{am_stats.get('phantom_port', 0) or 'OFF'}"
                ),
                38.0, 4.45,
                "infected" if am_infected else ("core" if am_stats.get("is_running") else "warning"),
                (["AEGISMIND INTRUSION"] if am_infected else []) + [
                    "AI SHIELD ACTIVE" if am_stats.get("is_running") else "PAUSED",
                    f"EPISODES: {am_stats.get('brain_total_episodes', 0)}",
                    f"SYSCALLS: {am_stats.get('indirect_syscalls_caught', 0)}",
                ],
                {"aegismind": am_stats, "clusters": am_clusters[:5], "is_infected": am_infected},
            ),
        ]

        for pid_key, lbl, sub, rad, ang, crole, flags, meta in pod_specs:
            px, pz = rad * math.cos(ang), rad * math.sin(ang)
            used_inner_pts.append((px, pz))
            pod_inf = bool(meta.get("is_infected"))
            nodes[pid_key] = CyberNode(
                node_id=pid_key,
                kind="service_pod",
                zone="INSIDE",
                label=lbl,
                subtitle=sub,
                x=px, y=0.0, z=pz,
                width=18.0, depth=18.0, height=44.0,
                color_role=crole,
                risk_score=0.9 if pod_inf else (0.7 if crole == "alert" else 0.1),
                status_flags=flags,
                metadata=meta,
            )
            edges[f"intel:{pid_key}->core"] = CyberEdge(
                edge_id=f"intel:{pid_key}->core",
                source_id=pid_key,
                target_id="core:citadel",
                direction="INTERNAL",
                category="shield_bridge",
                protocol="IPC",
                severity="infected" if pod_inf else ("critical" if crole == "alert" else "normal"),
                packet_rate=1.8 if pod_inf else 1.2,
                label="Shield Telemetry Bus",
                metadata={"is_infected": pod_inf},
            )

        # HoneyToken Canary Pods inside Inner Perimeter
        for idx, canary in enumerate(canaries[:6]):
            c_id = f"canary:{canary.get('token_id', idx)}"
            tripped = canary.get("status") == "TRIPPED"
            ang = 1.2 + idx * 0.9
            cx, cz = 60.0 * math.cos(ang), 60.0 * math.sin(ang)
            used_inner_pts.append((cx, cz))
            nodes[c_id] = CyberNode(
                node_id=c_id,
                kind="service_pod",
                zone="INSIDE",
                label=f"CANARY: {canary.get('token_name', 'Bait')[:22]}",
                subtitle=canary.get("status", "ACTIVE"),
                x=cx, y=0.0, z=cz,
                width=11.0, depth=11.0, height=28.0 if not tripped else 56.0,
                color_role="infected" if tripped else "dev",
                risk_score=1.0 if tripped else 0.05,
                status_flags=["INFECTED / TRIPWIRE BREACHED!" if tripped else "ARMED CANARY"],
                metadata={"canary": canary, "is_infected": tripped},
            )
            edges[f"canary:{c_id}->core"] = CyberEdge(
                edge_id=f"canary:{c_id}->core",
                source_id=c_id,
                target_id="core:citadel",
                direction="INTERNAL",
                category="canary",
                protocol="FS",
                severity="infected" if tripped else "normal",
                packet_rate=3.0 if tripped else 0.6,
                label="HoneyToken Tripwire",
                metadata={"is_infected": tripped},
            )
            if tripped:
                pulses.append(CyberPulseEvent(c_id, "critical", f"Canary Breached: {canary.get('token_name')}", now, "infected"))

        # ── 4. Active Sockets -> Process Skyscrapers & Connections ──────
        raw_conns = monitor.get_connections() if monitor and hasattr(monitor, "get_connections") else []
        self_pid = os.getpid()

        # First pass: index local LISTEN ports -> owner node_id (and exclude TrapNet sockets owned by self_pid)
        listen_port_owner: Dict[int, str] = {}
        listen_tcp_by_proc: Set[Tuple[str, int]] = set()
        listen_tcp_by_pid_port: Set[Tuple[int, int]] = set()
        listen_tcp_ports: Set[int] = set()
        listen_udp_ports: Set[int] = set()
        listening_ports: Set[int] = set()
        trap_owned_sockets: List[Any] = []
        proc_buckets: Dict[str, Dict[str, Any]] = {}
        pid_alive_cache: Dict[int, bool] = {}

        def _pid_alive_cached(target_pid: int) -> bool:
            if target_pid <= 4:
                return True
            alive = pid_alive_cache.get(target_pid)
            if alive is None:
                alive = _is_pid_alive(target_pid)
                pid_alive_cache[target_pid] = alive
            return alive

        for c in raw_conns:
            pid = int(getattr(c, "pid", 0) or 0)
            lport = int(getattr(c, "local_port", 0) or 0)
            rport = int(getattr(c, "remote_port", 0) or 0)
            lip = _normalize_ip(str(getattr(c, "local_ip", "") or ""))
            rip = _normalize_ip(str(getattr(c, "remote_ip", "") or ""))
            state = str(getattr(c, "state", "") or "").upper()
            proto = str(getattr(c, "protocol", "TCP") or "TCP").upper()
            prog = str(getattr(c, "program", "System") or "System")

            if active_trap_ports and pid == self_pid and lport in active_trap_ports:
                trap_owned_sockets.append(c)
                continue

            # Exclude TCP teardown sockets (TIME_WAIT/FIN_WAIT/CLOSE_WAIT/etc.) and exited PIDs
            # so disconnected browsers/apps vanish immediately from the 3D map.
            if proto == "TCP" and state in _TEARDOWN_SOCKET_STATES:
                continue
            if pid > 4 and not _pid_alive_cached(pid):
                continue

            p_key = f"proc:pid:{pid}" if pid > 0 else f"proc:sys:{prog.lower()}"
            is_udp_listen = (proto == "UDP" and not rip and lport > 0)
            if state == "LISTEN" and lport > 0:
                listening_ports.add(lport)
                listen_port_owner[lport] = p_key
                listen_tcp_by_proc.add((p_key, lport))
                listen_tcp_by_pid_port.add((pid, lport))
                listen_tcp_ports.add(lport)
            elif is_udp_listen:
                listening_ports.add(lport)
                listen_port_owner.setdefault(lport, p_key)
                listen_udp_ports.add(lport)

            bucket = proc_buckets.setdefault(p_key, {
                "pid": pid,
                "program": prog,
                "conns": [],
                "listen_ports": set(),
                "inbound": 0,
                "outbound": 0,
                "internal": 0,
            })
            bucket["conns"].append(c)
            if (state == "LISTEN" or is_udp_listen) and lport > 0:
                bucket["listen_ports"].add((lport, proto))

        # Ensure suspicious ChainGuard / LineageGuard / ExploitShield / GhostGate / Blocked scanner apps appear even without current sockets
        for pid, cg_chain in cg_by_pid.items():
            if not _pid_alive_cached(pid):
                continue
            p_key = f"proc:pid:{pid}"
            if p_key not in proc_buckets:
                proc_buckets[p_key] = {
                    "pid": pid,
                    "program": cg_chain.process_name,
                    "conns": [],
                    "listen_ports": set(),
                    "inbound": 0,
                    "outbound": 0,
                    "internal": 0,
                }
        for pid, lg_evt in lg_by_pid.items():
            if not _pid_alive_cached(pid):
                continue
            p_key = f"proc:pid:{pid}"
            if p_key not in proc_buckets:
                proc_buckets[p_key] = {
                    "pid": pid,
                    "program": lg_evt.get("process_name") or lg_evt.get("child_name") or "unknown",
                    "conns": [],
                    "listen_ports": set(),
                    "inbound": 0,
                    "outbound": 0,
                    "internal": 0,
                }
        for pid, ex_f in ex_by_pid.items():
            if not _pid_alive_cached(pid):
                continue
            p_key = f"proc:pid:{pid}"
            if p_key not in proc_buckets:
                proc_buckets[p_key] = {
                    "pid": pid,
                    "program": ex_f.get("process_name") or ex_f.get("program") or "unknown",
                    "conns": [],
                    "listen_ports": set(),
                    "inbound": 0,
                    "outbound": 0,
                    "internal": 0,
                }
        for pid, gg_f in gg_by_pid.items():
            if not _pid_alive_cached(pid):
                continue
            p_key = f"proc:pid:{pid}"
            if p_key not in proc_buckets:
                proc_buckets[p_key] = {
                    "pid": pid,
                    "program": gg_f.get("process_name", "unknown"),
                    "conns": [],
                    "listen_ports": set(),
                    "inbound": 0,
                    "outbound": 0,
                    "internal": 0,
                }
        for pid, am_cl in am_by_pid.items():
            if not _pid_alive_cached(pid):
                continue
            p_key = f"proc:pid:{pid}"
            if p_key not in proc_buckets:
                am_name, _, _, _ = self._get_process_meta(pid)
                proc_buckets[p_key] = {
                    "pid": pid,
                    "program": am_name if am_name and am_name != "System" else (am_cl.get("root_name") or "unknown"),
                    "conns": [],
                    "listen_ports": set(),
                    "inbound": 0,
                    "outbound": 0,
                    "internal": 0,
                }
        for itm in scanned_items:
            if not getattr(itm, "is_enabled", True):
                p_low = (itm.exec_name or itm.name or "").lower()
                p_key = f"proc:blocked:{p_low}"
                if not any(b["program"].lower() == p_low for b in proc_buckets.values()):
                    proc_buckets[p_key] = {
                        "pid": (itm.pids[0] if getattr(itm, "pids", None) else 0),
                        "program": itm.exec_name or itm.name,
                        "exe_path": getattr(itm, "exec_path", ""),
                        "conns": [],
                        "listen_ports": set(),
                        "inbound": 0,
                        "outbound": 0,
                        "internal": 0,
                        "scanner_item": itm,
                    }

        # Create Process Skyscrapers in Inner City Sectors
        proc_by_name_map: Dict[str, str] = {}
        infected_proc_keys: Set[str] = set()
        for p_key, bucket in sorted(proc_buckets.items(), key=lambda kv: (-len(kv[1]["conns"]), kv[0])):
            pid = bucket["pid"]
            prog = bucket["program"]
            p_low = prog.lower()
            meta_name, exe_path, ppid, parent_name = self._get_process_meta(pid)
            if meta_name and meta_name != "Unknown" and prog in ("Unknown", ""):
                prog = meta_name
                p_low = prog.lower()
            exe_path = exe_path or bucket.get("exe_path", "")

            sc_item = bucket.get("scanner_item") or (
                scanner_by_exec.get(os.path.normcase(os.path.normpath(exe_path))) if exe_path else None
            ) or scanner_by_name.get(p_low)

            is_blocked_app = (
                (exe_path and os.path.normcase(os.path.normpath(exe_path)) in blocked_app_paths)
                or (p_low in blocked_app_names)
                or (sc_item is not None and not getattr(sc_item, "is_enabled", True))
            )

            fp = ap_fps.get(p_low)
            anoms = ap_anom_by_app.get(p_low, [])
            cg_chain = cg_by_pid.get(pid)
            lg_evt = lg_by_pid.get(pid)
            gg_f = gg_by_pid.get(pid)
            ex_f = ex_by_pid.get(pid)
            am_cl = am_by_pid.get(pid)
            proc_beacons = beacon_by_proc.get(p_low, [])
            matched_quarantine = bool(
                exe_path and os.path.normcase(os.path.normpath(exe_path)) in quarantined_paths
            )

            infection_reasons: List[str] = []
            if cg_chain:
                infection_reasons.append("ChainGuard Attack Chain")
            if lg_evt:
                infection_reasons.append("LineageGuard Process Tampering")
            if ex_f:
                infection_reasons.append("ExploitShield Intercept")
            if gg_f:
                infection_reasons.append("GhostGate Memory Intrusion")
            if am_cl:
                infection_reasons.append(f"AegisMind™ AI/Exploit ({am_cl.get('active_phases_count', 1)} phases)")
            if proc_beacons:
                infection_reasons.append("C2 Beacon Activity")
            if matched_quarantine:
                infection_reasons.append("AV Quarantined / Infected Binary")
            is_proc_infected = bool(infection_reasons)

            # Determine City Sector angle so related apps cluster aesthetically
            if is_proc_infected or is_blocked_app:
                sec_start, sec_span = 0.0, 0.9
            elif p_low in BROWSER_EXES:
                sec_start, sec_span = 0.9, 1.2
            elif p_low in DEV_EXES:
                sec_start, sec_span = 2.1, 1.3
            elif p_low in SYSTEM_EXES or pid <= 4:
                sec_start, sec_span = 3.4, 1.4
            else:
                sec_start, sec_span = 4.8, 1.48

            conn_count = len(bucket["conns"])
            height = min(145.0, 32.0 + math.sqrt(max(1, conn_count)) * 18.0 + len(bucket["listen_ports"]) * 6.0)
            if is_proc_infected:
                height = max(height, 84.0)

            color_role = "trusted"
            risk = 0.05
            flags: List[str] = []
            if is_blocked_app:
                color_role = "blocked"
                risk = 0.85
                flags.append("FW BLOCKED")
            if cg_chain or lg_evt or ex_f or am_cl:
                color_role = "infected"
                risk = 0.95
                if cg_chain:
                    flags.append("CHAINGUARD ALERT")
                if lg_evt:
                    flags.append("LINEAGE VIOLATION")
                if ex_f:
                    flags.append("EXPLOIT BLOCKED")
                if am_cl:
                    risk = max(risk, 0.98 if am_cl.get("contained") else 0.92)
                    flags.append("AEGISMIND CONTAINED" if am_cl.get("contained") else "AEGISMIND CONVERGENCE")
            elif gg_f or matched_quarantine:
                color_role = "infected"
                risk = 0.92
                if gg_f:
                    flags.append("GHOSTGATE RIP")
                if matched_quarantine:
                    flags.append("AV INFECTED")
            elif anoms:
                color_role = "warning"
                risk = max(risk, 0.65)
                flags.append(f"DRIFT ({len(anoms)})")
            elif p_low in BROWSER_EXES:
                color_role = "browser"
                flags.append("BROWSER SHIELDED" if browser_active else "BROWSER")
            elif p_low in DEV_EXES:
                color_role = "dev"
                flags.append("DEV PROTECTED")
            elif p_low in SYSTEM_EXES or pid <= 4:
                color_role = "system"
                flags.append("OS CORE")
            else:
                flags.append("ACTIVE" if conn_count > 0 else "IDLE")

            if proc_beacons:
                color_role = "infected"
                risk = max(risk, 0.92)
                iv = proc_beacons[0].get("interval_sec", 0)
                flags.append(f"C2 BEACON ~{iv}s" if iv else "C2 BEACON")

            if is_proc_infected:
                infected_proc_keys.add(p_key)
                if "INFECTED" not in flags:
                    flags.insert(0, "INFECTED")

            if bucket["listen_ports"]:
                flags.append(f"LISTEN:{len(bucket['listen_ports'])}")

            x, z = self._assign_ring_position(
                p_key, 82.0, 178.0, sector_start=sec_start, sector_span=sec_span,
                used_points=used_inner_pts, min_sep=28.0
            )
            display_name = getattr(sc_item, "name", None) or prog
            nodes[p_key] = CyberNode(
                node_id=p_key,
                kind="process",
                zone="INSIDE",
                label=display_name,
                subtitle=f"PID {pid} • {conn_count} sock" if pid else f"{conn_count} sock",
                x=x, y=0.0, z=z,
                width=16.0 if conn_count < 8 else 21.0,
                depth=16.0 if conn_count < 8 else 21.0,
                height=height,
                color_role=color_role,
                risk_score=risk,
                status_flags=flags,
                metadata={
                    "pid": pid,
                    "program": prog,
                    "display_name": display_name,
                    "exe_path": exe_path,
                    "parent_pid": ppid,
                    "parent_name": parent_name,
                    "is_blocked": is_blocked_app,
                    "is_infected": is_proc_infected,
                    "infection_reasons": infection_reasons,
                    "listen_ports": sorted(list(bucket["listen_ports"])),
                    "conn_count": conn_count,
                    "appprint": fp,
                    "appprint_anomalies": anoms[:5],
                    "beacon": proc_beacons[0] if proc_beacons else None,
                    "chainguard": cg_chain.to_dict() if cg_chain else None,
                    "lineage_guard": lg_evt,
                    "ghostgate": gg_f,
                    "exploit": ex_f,
                    "aegismind": am_cl,
                },
            )
            proc_by_name_map.setdefault(p_low, p_key)
            if pid > 0:
                proc_by_name_map[f"pid:{pid}"] = p_key

            if risk >= 0.85:
                pulses.append(CyberPulseEvent(p_key, "critical", f"{display_name}: {', '.join(flags)}", now, color_role))

            # Connect Browser Towers internally to Browser Companion Bridge :49211
            if p_low in BROWSER_EXES and browser_active:
                edges[f"bridge:{p_key}->browser_shield"] = CyberEdge(
                    edge_id=f"bridge:{p_key}->browser_shield",
                    source_id=p_key,
                    target_id="pod:browser_shield",
                    direction="INTERNAL",
                    category="shield_bridge",
                    protocol="HTTP",
                    remote_port=browser_port,
                    state="CONNECTED",
                    severity="infected" if is_proc_infected else "normal",
                    packet_rate=1.8 if is_proc_infected else 1.4,
                    label=f"Web Shield Bridge :{browser_port}",
                    metadata={"is_infected": is_proc_infected},
                )

            # Connect Email Client Towers internally to Email Shield Vault
            if p_low in EMAIL_EXES and em_stats.get("is_running"):
                email_inf = is_proc_infected or em_infected
                edges[f"bridge:{p_key}->email_shield"] = CyberEdge(
                    edge_id=f"bridge:{p_key}->email_shield",
                    source_id=p_key,
                    target_id="pod:email_quarantine",
                    direction="INTERNAL",
                    category="shield_bridge",
                    protocol="WATCHDOG",
                    state="GUARDED",
                    severity="infected" if email_inf else "normal",
                    packet_rate=1.8 if email_inf else 0.9,
                    label="Email Attachment Watchdog",
                    metadata={"is_infected": email_inf},
                )

        # ── 5. Internal Process Ancestry Links (ChainGuard INSIDE Links) ──
        for p_key, node in list(nodes.items()):
            if node.kind != "process":
                continue
            ppid = int(node.metadata.get("parent_pid", 0) or 0)
            pname = str(node.metadata.get("parent_name", "") or "").lower()
            cg = node.metadata.get("chainguard")
            target_parent_id = None
            if ppid > 4 and f"pid:{ppid}" in proc_by_name_map:
                target_parent_id = proc_by_name_map[f"pid:{ppid}"]
            elif pname and pname in proc_by_name_map:
                target_parent_id = proc_by_name_map[pname]

            if target_parent_id and target_parent_id != p_key:
                parent_inf = target_parent_id in infected_proc_keys
                child_inf = p_key in infected_proc_keys
                is_bad_chain = bool(cg or node.metadata.get("lineage_guard") or parent_inf or child_inf)
                e_id = f"ancestry:{target_parent_id}->{p_key}"
                edges[e_id] = CyberEdge(
                    edge_id=e_id,
                    source_id=target_parent_id,
                    target_id=p_key,
                    direction="INTERNAL",
                    category="ancestry",
                    protocol="PROC",
                    state="SUSPICIOUS" if is_bad_chain else "VERIFIED",
                    severity="infected" if is_bad_chain else "normal",
                    packet_rate=2.6 if is_bad_chain else 0.7,
                    label=f"Process Lineage ({pname or 'parent'} → {node.label})" + (" [SUSPICIOUS]" if is_bad_chain else ""),
                    metadata={"chainguard": cg, "is_infected": is_bad_chain},
                )

        # ── 6. Perimeter Wall: TrapNet Decoy Towers & Firewall Port Gates ──
        # TrapNet Decoy Pyramids
        for t in trap_details[:16]:
            port = int(t.get("port", 0))
            t_id = f"decoy:{port}"
            is_act = bool(t.get("is_active", False))
            hits = int(t.get("hits_count", 0) or 0)
            tx, tz = self._assign_ring_position(
                t_id, 224.0, 244.0, sector_start=0.0, sector_span=2.0 * math.pi,
                used_points=used_perim_pts, min_sep=24.0
            )
            nodes[t_id] = CyberNode(
                node_id=t_id,
                kind="decoy_tower",
                zone="PERIMETER",
                label=f"TRAP :{port} {t.get('protocol', 'TCP')}",
                subtitle=f"{t.get('label', 'Decoy')} • {hits} hits",
                x=tx, y=0.0, z=tz,
                width=16.0, depth=16.0, height=58.0 if is_act else 26.0,
                color_role="alert" if hits > 0 and is_act else ("decoy" if is_act else "system"),
                risk_score=0.75 if hits > 0 else 0.2,
                status_flags=["ARMED DECOY" if is_act else "OFFLINE DECOY", f"{hits} HITS"],
                metadata=t,
            )
            if is_act:
                edges[f"decoy_link:{t_id}->core"] = CyberEdge(
                    edge_id=f"decoy_link:{t_id}->core",
                    source_id=t_id,
                    target_id="core:citadel",
                    direction="INTERNAL",
                    category="trapnet",
                    protocol=str(t.get("protocol", "TCP")),
                    local_port=port,
                    state="ARMED",
                    severity="warning" if hits > 0 else "normal",
                    packet_rate=1.8 if hits > 0 else 0.5,
                    label=f"TrapNet Telemetry :{port}",
                )

        # Ephemeral Dev-Port Leases (AegisChameleon)
        for lease in dev_leases[:10]:
            port = int(lease.get("port", 0))
            proto = str(lease.get("protocol", "TCP")).upper()
            l_id = f"gate:lease:{port}:{proto}"
            rem = int(lease.get("remaining_sec", 0))
            lx, lz = self._assign_ring_position(
                l_id, 212.0, 232.0, sector_start=2.0, sector_span=1.6,
                used_points=used_perim_pts, min_sep=22.0
            )
            nodes[l_id] = CyberNode(
                node_id=l_id,
                kind="port_gate",
                zone="PERIMETER",
                label=f"DEV LEASE :{port}/{proto}",
                subtitle=f"{lease.get('process_name', 'dev')} • {rem // 60}m left",
                x=lx, y=0.0, z=lz,
                width=13.0, depth=13.0, height=44.0,
                color_role="dev",
                risk_score=0.15,
                status_flags=["EPHEMERAL LEASE", f"{rem}s"],
                metadata={"lease": lease, "is_lease": True, "port": port, "protocol": proto},
            )
            p_target = proc_by_name_map.get(str(lease.get("process_name", "")).lower()) or "core:citadel"
            edges[f"lease:{l_id}->{p_target}"] = CyberEdge(
                edge_id=f"lease:{l_id}->{p_target}",
                source_id=l_id,
                target_id=p_target,
                direction="INTERNAL",
                category="loopback",
                protocol=proto,
                local_port=port,
                state="LEASED",
                severity="normal",
                packet_rate=1.3,
                label=f"Dev Lease Port :{port}/{proto}",
            )

        # Explicit Vitorius Port Gates (top 16)
        for pr in vitorius_port_rules[:16]:
            port_str = str(pr.get("port", "any"))
            proto = str(pr.get("protocol", "TCP")).upper()
            direction = str(pr.get("direction", "in")).lower()
            action = str(pr.get("action", "allow")).lower()
            g_id = f"gate:rule:{pr.get('name', port_str)}"
            if g_id in nodes:
                continue
            gx, gz = self._assign_ring_position(
                g_id, 215.0, 238.0, sector_start=0.0, sector_span=2.0 * math.pi,
                used_points=used_perim_pts, min_sep=20.0
            )
            nodes[g_id] = CyberNode(
                node_id=g_id,
                kind="port_gate",
                zone="PERIMETER",
                label=f"GATE :{port_str}/{proto}",
                subtitle=f"{direction.upper()} • {action.upper()}",
                x=gx, y=0.0, z=gz,
                width=11.0, depth=11.0, height=34.0,
                color_role="blocked" if action == "block" else "trusted",
                risk_score=0.4 if action == "block" else 0.05,
                status_flags=[f"{direction.upper()}", f"{action.upper()}"],
                metadata={"rule": pr, "port": port_str, "protocol": proto, "is_lease": False},
            )

        # ── 7. Remote Hosts & Live Socket Edges (OUTBOUND, INBOUND, INTERNAL) ──
        remote_ip_info: Dict[str, Dict[str, Any]] = {}

        def _ensure_remote_info(ip: str) -> Dict[str, Any]:
            clean = _normalize_ip(ip)
            info = remote_ip_info.get(clean)
            if info is None:
                is_lan = _is_private_or_lan(clean)
                is_blocked = _is_ip_blocked_fast(clean)
                info = {
                    "ip": clean,
                    "is_lan": is_lan,
                    "is_blocked": is_blocked,
                    "ports": set(),
                    "hit_count": 0,
                    "inbound_count": 0,
                    "outbound_count": 0,
                    "beacon": beacon_by_ip.get(clean),
                    "appprint_anomalies": ap_anom_by_ip.get(clean, []),
                    "trap_events": [],
                    "canary_poison": None,
                    "mirage_sessions": [],
                    "connected_to_infected_proc": False,
                    "first_seen": 0.0,
                    "last_seen": 0.0,
                }
                remote_ip_info[clean] = info
            return info

        # Aggregate socket flows cleanly so multiple tabs/sockets to same IP:port merge nicely
        edge_agg: Dict[Tuple[str, str, str, str, int, int], Dict[str, Any]] = {}
        active_inbound_keys: Set[Tuple[str, str, int]] = set()
        local_nic_ips: Set[str] = set()
        if monitor is not None and hasattr(monitor, "_gather_local_nic_ips"):
            try:
                local_nic_ips = set(monitor._gather_local_nic_ips())
            except Exception:
                local_nic_ips = set()

        for c in raw_conns:
            pid = int(getattr(c, "pid", 0) or 0)
            lport = int(getattr(c, "local_port", 0) or 0)
            rport = int(getattr(c, "remote_port", 0) or 0)
            rip = _normalize_ip(str(getattr(c, "remote_ip", "") or ""))
            state = str(getattr(c, "state", "") or "").upper()
            proto = str(getattr(c, "protocol", "TCP") or "TCP").upper()
            prog = str(getattr(c, "program", "System") or "System")

            if active_trap_ports and pid == self_pid and lport in active_trap_ports:
                if state != "LISTEN" and state not in _TEARDOWN_SOCKET_STATES and rip and not _is_loopback_or_unspecified(rip):
                    r_info = _ensure_remote_info(rip)
                    r_info["hit_count"] += 1
                    r_info["inbound_count"] += 1
                    r_info["ports"].add(lport)
                    r_info["trap_active"] = True
                    r_info["last_seen"] = max(r_info["last_seen"], now)
                    target_decoy = f"decoy:{lport}" if f"decoy:{lport}" in nodes else "core:citadel"
                    agg_k = (f"ext:{rip}", target_decoy, "INBOUND", proto, lport, rport)
                    rec = edge_agg.setdefault(agg_k, {"count": 0, "state": state or "TRAPPED", "category": "trapnet", "rip": rip})
                    rec["count"] += 1
                    active_inbound_keys.add((rip, proto, lport))
                continue

            if proto == "TCP" and state in _TEARDOWN_SOCKET_STATES:
                continue
            if pid > 4 and not _pid_alive_cached(pid):
                continue

            p_key = f"proc:pid:{pid}" if pid > 0 else f"proc:sys:{prog.lower()}"
            if p_key not in nodes:
                continue

            # No remote endpoint yet (pure LISTEN / unbound UDP) -> already represented on tower rooftop
            if not rip or rip in ("0.0.0.0", "::", "*"):
                continue

            # Case A: INTERNAL Loopback Connection (INSIDE <-> INSIDE)
            if _is_loopback_or_unspecified(rip) or (local_nic_ips and rip in local_nic_ips):
                target_id = None
                if rport == browser_port or lport == browser_port:
                    target_id = "pod:browser_shield"
                elif rport in listen_port_owner and listen_port_owner[rport] != p_key:
                    target_id = listen_port_owner[rport]
                elif lport in listen_port_owner and listen_port_owner[lport] != p_key:
                    target_id = listen_port_owner[lport]
                else:
                    target_id = "core:citadel"

                agg_k = (p_key, target_id, "INTERNAL", proto, lport, rport)
                rec = edge_agg.setdefault(agg_k, {"count": 0, "state": state, "category": "loopback", "rip": rip})
                rec["count"] += 1
                proc_buckets[p_key]["internal"] += 1
                continue

            # Case B: External / LAN Remote IP -> Classify INBOUND vs OUTBOUND accurately
            c_dir = str(getattr(c, "direction", "") or "").upper()
            if c_dir not in ("INBOUND", "OUTBOUND"):
                c_dir = classify_connection_direction(
                    protocol=proto,
                    local_port=lport,
                    remote_ip=rip,
                    remote_port=rport,
                    state=state,
                    pid=pid,
                    listen_tcp_by_pid_port=listen_tcp_by_pid_port,
                    listen_tcp_ports=listen_tcp_ports,
                    listen_udp_ports=listen_udp_ports,
                    local_nic_ips=local_nic_ips,
                )
            is_inbound = (
                c_dir == "INBOUND"
                or state == "SYN_RECV"
                or ((p_key, lport) in listen_tcp_by_proc)
            )
            r_info = _ensure_remote_info(rip)
            r_info["hit_count"] += 1
            r_info["last_seen"] = max(r_info["last_seen"], now)
            if p_key in infected_proc_keys:
                r_info["connected_to_infected_proc"] = True
            if is_inbound:
                r_info["inbound_count"] += 1
                r_info["ports"].add(lport)
                proc_buckets[p_key]["inbound"] += 1
                direction = "INBOUND"
                src_id = f"ext:{rip}"
                dst_id = p_key
                active_inbound_keys.add((rip, proto, lport))
            else:
                r_info["outbound_count"] += 1
                r_info["ports"].add(rport)
                proc_buckets[p_key]["outbound"] += 1
                direction = "OUTBOUND"
                src_id = p_key
                dst_id = f"ext:{rip}"

            agg_k = (src_id, dst_id, direction, proto, lport, rport)
            rec = edge_agg.setdefault(agg_k, {
                "count": 0,
                "state": state,
                "category": "socket",
                "rip": rip,
                "programs": set(),
                "pids": set(),
            })
            rec["count"] += 1
            if prog:
                rec["programs"].add(prog)
            if pid > 0:
                rec["pids"].add(pid)

        # Ingest short-lived, passive probe, and Windows Firewall dropped inbound connections
        # (never retain already-closed normal ALLOW sockets as 90s ghost edges)
        recent_inbound = (
            monitor.get_recent_inbound(max_age_sec=30.0)
            if monitor is not None and hasattr(monitor, "get_recent_inbound")
            else []
        )
        for iev in recent_inbound:
            sip = _normalize_ip(str(iev.get("source_ip", "") or ""))
            if not sip or _is_loopback_or_unspecified(sip):
                continue
            proto = str(iev.get("protocol", "TCP") or "TCP").upper()
            lport = int(iev.get("local_port", 0) or 0)
            sport = int(iev.get("source_port", 0) or 0)
            act = str(iev.get("action", "ALLOW") or "ALLOW").upper()
            iev_pid = int(iev.get("pid", 0) or 0)
            iev_prog = str(iev.get("program", "") or "")
            iev_state = str(iev.get("state", "INBOUND") or "INBOUND")
            iev_source = str(iev.get("source", "socket") or "socket")
            iev_last_seen = float(iev.get("last_seen", 0.0) or 0.0)
            hits = max(1, int(iev.get("hit_count", 1) or 1))

            if iev_source == "socket" and act != "DROP":
                continue
            if iev_pid > 4 and act != "DROP" and not _pid_alive_cached(iev_pid):
                continue

            live_blk = _is_ip_blocked_fast(sip)
            last_unblk = self.ip_history.get_last_unblocked_at(sip)
            if not live_blk and last_unblk > 0.0 and iev_last_seen <= (last_unblk + 1.0):
                if act == "DROP" or iev_source == "raw_probe":
                    continue

            if act != "DROP" and (sip, proto, lport) in active_inbound_keys:
                continue

            if active_trap_ports and lport in active_trap_ports and f"decoy:{lport}" in nodes:
                dst_id = f"decoy:{lport}"
            elif iev_pid > 0 and f"proc:pid:{iev_pid}" in nodes:
                dst_id = f"proc:pid:{iev_pid}"
            elif lport in listen_port_owner and listen_port_owner[lport] in nodes:
                dst_id = listen_port_owner[lport]
            else:
                dst_id = "core:citadel"

            r_info = _ensure_remote_info(sip)
            r_info["hit_count"] += hits
            r_info["inbound_count"] += hits
            r_info["last_seen"] = max(r_info["last_seen"], iev_last_seen or now)
            if dst_id in infected_proc_keys:
                r_info["connected_to_infected_proc"] = True
            if lport:
                r_info["ports"].add(lport)
            if act == "DROP" and live_blk:
                r_info["fw_dropped_in"] = True
            if dst_id in proc_buckets:
                proc_buckets[dst_id]["inbound"] += hits

            eff_act_drop = (act == "DROP" and live_blk)
            cat = "fw_drop_in" if eff_act_drop else ("inbound_probe" if act == "PROBE" else "inbound_recent")
            agg_k = (f"ext:{sip}", dst_id, "INBOUND", proto, lport, sport)
            rec = edge_agg.setdefault(agg_k, {
                "count": 0,
                "state": iev_state,
                "category": cat,
                "rip": sip,
                "fw_dropped": eff_act_drop,
                "programs": set(),
                "pids": set(),
            })
            rec["count"] += hits
            if iev_prog:
                rec["programs"].add(iev_prog)
            if iev_pid > 0:
                rec["pids"].add(iev_pid)

        # Add TrapNet Intrusion Events (OUTSIDE -> INSIDE decoy!)
        for tev in trap_events:
            sip = _normalize_ip(str(tev.get("source_ip", "") or ""))
            tport = int(tev.get("trap_port", 0) or 0)
            if not sip or sip == "LOCAL_PROCESS_TRIPWIRE":
                continue
            r_info = _ensure_remote_info(sip)
            r_info["trap_events"].append(tev)
            r_info["inbound_count"] += 1
            r_info["hit_count"] += 1
            r_info["last_seen"] = max(r_info["last_seen"], float(tev.get("timestamp", 0.0) or 0.0) or now)
            target_decoy = f"decoy:{tport}" if f"decoy:{tport}" in nodes else "core:citadel"
            tproto = str(tev.get("protocol", "TCP") or "TCP").upper()
            tsport = int(tev.get("source_port", 0) or 0)
            agg_k = (f"ext:{sip}", target_decoy, "INBOUND", tproto, tport, tsport)
            rec = edge_agg.setdefault(agg_k, {
                "count": 0,
                "state": "TRAPPED",
                "category": "trapnet",
                "rip": sip,
                "trap_event": tev,
                "programs": set(),
                "pids": set(),
            })
            rec["count"] += 1
            tlabel = str(tev.get("decoy_label") or tev.get("label") or f"TrapNet :{tport}")
            rec["programs"].add(tlabel)
            tev_ts = float(tev.get("timestamp", 0.0) or 0.0)
            self._record_threat_history_once(
                f"trap:{sip}:{tport}:{tsport}:{tev_ts}",
                sip,
                direction="INBOUND",
                protocol=tproto,
                local_port=tport,
                remote_port=tsport,
                service=resolve_service_name(protocol=tproto, local_port=tport, direction="INBOUND", program=tlabel),
                program=tlabel,
                state="TRAPPED",
                source="trapnet",
                details=str(tev.get("payload_preview", "") or ""),
                timestamp=tev_ts or now,
            )

        # Add MirageNet CanaryPoison De-Anonymized Attackers
        for ma in mirage_attackers:
            aip = _normalize_ip(str(ma.get("attacker_ip", "") or ""))
            if not aip:
                continue
            r_info = _ensure_remote_info(aip)
            r_info["canary_poison"] = ma
            r_info["inbound_count"] += 1
            r_info["last_seen"] = max(r_info["last_seen"], float(ma.get("timestamp", 0.0) or 0.0) or now)
            agg_k = (f"ext:{aip}", "core:citadel", "INBOUND", "CANARY", 0, 0)
            rec = edge_agg.setdefault(agg_k, {
                "count": 1,
                "state": "DE-ANONYMIZED",
                "category": "canary",
                "rip": aip,
                "mirage": ma,
                "programs": {"MirageNet Canary"},
                "pids": set(),
            })
            ma_ts = float(ma.get("timestamp", 0.0) or 0.0)
            self._record_threat_history_once(
                f"canary:{aip}:{ma_ts}",
                aip,
                direction="INBOUND",
                protocol="CANARY",
                service="MirageNet Canary",
                program="MirageNet Canary",
                state="DE-ANONYMIZED",
                source="canary",
                timestamp=ma_ts or now,
            )

        # Add MirageNet TuringHoneypot Virtual Shell Sessions
        for ms in mirage_sessions:
            ms_ip = _normalize_ip(str(ms.get("remote_ip", "") or ""))
            if not ms_ip or _is_loopback_or_unspecified(ms_ip):
                continue
            r_info = _ensure_remote_info(ms_ip)
            r_info["mirage_sessions"].append(ms)
            r_info["inbound_count"] += 1
            r_info["hit_count"] += 1
            ms_ts_raw = float(ms.get("started_at", ms.get("timestamp", 0.0)) or 0.0)
            r_info["last_seen"] = max(r_info["last_seen"], ms_ts_raw or now)
            ms_port = int(ms.get("remote_port", 0) or 0)
            target_decoy = f"decoy:{ms_port}" if f"decoy:{ms_port}" in nodes else "core:citadel"
            agg_k = (f"ext:{ms_ip}", target_decoy, "INBOUND", "SSH/TEL", ms_port, ms_port)
            rec = edge_agg.setdefault(
                agg_k,
                {
                    "count": 0,
                    "state": "SHELL TRAPPED",
                    "category": "turing_shell",
                    "rip": ms_ip,
                    "mirage_session": ms,
                    "programs": {"MirageNet Shell"},
                    "pids": set(),
                },
            )
            rec["count"] += 1
            ms_ts = float(ms.get("started_at", ms.get("timestamp", 0.0)) or 0.0)
            self._record_threat_history_once(
                f"turing:{ms_ip}:{ms_port}:{ms_ts}",
                ms_ip,
                direction="INBOUND",
                protocol="TCP",
                local_port=ms_port,
                service="MirageNet Virtual Shell",
                program="MirageNet Shell",
                state="SHELL TRAPPED",
                source="mirage_shell",
                timestamp=ms_ts or now,
            )

        # Ensure active C2 Beacon destinations appear even between polling bursts
        for b_ip, b_data in list(beacon_by_ip.items())[:20]:
            if b_ip and not _is_loopback_or_unspecified(b_ip):
                br_info = _ensure_remote_info(b_ip)
                b_port = int((b_data or {}).get("remote_port", 0) or 0)
                b_prog = str((b_data or {}).get("process_name", "") or "Unknown")
                b_ts = float((b_data or {}).get("last_seen", 0.0) or 0.0)
                br_info["last_seen"] = max(br_info["last_seen"], b_ts or now)
                self._record_threat_history_once(
                    f"beacon:{b_ip}:{b_port}:{b_prog}:{int(b_ts // 60)}",
                    b_ip,
                    direction="OUTBOUND",
                    protocol="TCP",
                    remote_port=b_port,
                    service=resolve_service_name(protocol="TCP", remote_port=b_port, direction="OUTBOUND", program=b_prog),
                    program=b_prog,
                    state="C2 BEACON",
                    source="beacon_shaper",
                    timestamp=b_ts or now,
                )

        # Add blocked firewall IPs & persisted blocked IPs (only if still blocked in live firewall rules)
        tracked_blocked = self.ip_history.get_tracked_blocked_ips(active_only=True)
        for tracked_ip in tracked_blocked:
            if _is_ip_blocked_fast(tracked_ip):
                blocked_ips_map.setdefault(tracked_ip, [])

        # Keep exact blocked_ips_count in stats, while capping idle zero-flow blocked monoliths
        # so thousands of blocked IPs never turn the 3D skyline into a slow crimson haystack.
        idle_blocked_cap = 48
        materialized_idle_blocked = 0
        for b_ip in blocked_ips_map.keys():
            if not b_ip or _is_loopback_or_unspecified(b_ip):
                continue
            if b_ip in remote_ip_info:
                continue
            if materialized_idle_blocked >= idle_blocked_cap:
                break
            _ensure_remote_info(b_ip)
            materialized_idle_blocked += 1

        # Keep recently-acted IPs (e.g. just unblocked) pinned briefly so selection doesn't jump to Citadel
        with self._lock:
            expired_pins = [pip for pip, exp in self._pinned_recent_ips.items() if now > exp]
            for pip in expired_pins:
                self._pinned_recent_ips.pop(pip, None)
            active_pins = list(self._pinned_recent_ips.keys())
        for pip in active_pins:
            if pip and not _is_loopback_or_unspecified(pip):
                _ensure_remote_info(pip)

        try:
            from backend.net_intel import get_cached_ptr, get_cached_whois
        except Exception:
            get_cached_ptr = None
            get_cached_whois = None

        try:
            from backend.geo_intel import get_cached_geo, get_known_geo_attack_ips
        except Exception:
            get_cached_geo = None
            get_known_geo_attack_ips = None

        geo_intel_mod = self._get("geo_intel")
        if geo_intel_mod is not None and hasattr(geo_intel_mod, "get_known_geo_attack_ips"):
            known_geo_attacks = geo_intel_mod.get_known_geo_attack_ips() or {}
        elif get_known_geo_attack_ips is not None:
            try:
                known_geo_attacks = get_known_geo_attack_ips() or {}
            except Exception:
                known_geo_attacks = {}
        else:
            known_geo_attacks = {}

        geo_attack_hits: List[Dict[str, Any]] = []

        try:
            from backend.telemetry_shield import get_telemetry_shield
            tel_shield = get_telemetry_shield(fw_core=fw_core)
        except Exception:
            tel_shield = None

        # Spawn External Horizon Monoliths (LAN vs WAN), prioritized and capped at 120 to keep FPS smooth
        sorted_remotes = sorted(
            remote_ip_info.items(),
            key=lambda kv: (
                not (kv[0] in known_geo_attacks and kv[1]["hit_count"] > 0),
                not (kv[0] in known_geo_attacks),
                not (
                    kv[1]["trap_events"]
                    or kv[1]["canary_poison"]
                    or kv[1]["mirage_sessions"]
                    or kv[1].get("trap_active")
                    or kv[1].get("connected_to_infected_proc")
                ),
                not bool(kv[1]["beacon"]),
                not (kv[1]["inbound_count"] > 0),
                not kv[1]["is_blocked"],
                not (kv[0] in active_pins),
                not (kv[1]["hit_count"] > 0),
                -kv[1]["hit_count"],
                kv[0],
            ),
        )
        selected_remotes = sorted_remotes[:120]
        selected_ips = [rip for rip, _ in selected_remotes]
        if hasattr(self.ip_history, "get_ip_history_batch"):
            hist_batch = self.ip_history.get_ip_history_batch(selected_ips, limit=20)
        else:
            hist_batch = {rip: self.ip_history.get_ip_history(rip, limit=20) for rip in selected_ips}

        # Spread LAN / active WAN / idle-blocked WAN cleanly so dense subnets never pile up
        wan_subnet_counts: Dict[str, int] = {}
        idle_blocked_ips = [
            rip for rip, ri in selected_remotes
            if (not ri["is_lan"]) and ri["is_blocked"] and ri["hit_count"] == 0 and not (
                rip in known_geo_attacks or ri["trap_events"] or ri["canary_poison"] or ri["mirage_sessions"] or ri["beacon"]
            )
        ]
        idle_blocked_pos: Dict[str, Tuple[float, float]] = {}
        if idle_blocked_ips:
            n_idle = len(idle_blocked_ips)
            # Clean double-arc outer quarantine ring spanning 2π evenly
            for idx_b, bip in enumerate(idle_blocked_ips):
                ang = (2.0 * math.pi * idx_b) / max(1, n_idle) + 0.17
                rad = 505.0 if (idx_b % 2 == 0) else 542.0
                idle_blocked_pos[bip] = (rad * math.cos(ang), rad * math.sin(ang))

        for rip, r_info in selected_remotes:
            r_id = f"ext:{rip}"
            is_lan = r_info["is_lan"]
            beacon = r_info["beacon"]
            anoms = r_info["appprint_anomalies"]
            traps = r_info["trap_events"]
            poison = r_info["canary_poison"]
            ms_list = r_info["mirage_sessions"]
            geo_atk_info = known_geo_attacks.get(rip)
            is_geo_attacker = bool(geo_atk_info)
            is_infected_ip = bool(
                beacon or traps or poison or ms_list or r_info.get("connected_to_infected_proc")
            )
            geo_atk_active = bool(
                is_geo_attacker and (
                    r_info["hit_count"] > 0
                    or r_info["inbound_count"] > 0
                    or r_info["outbound_count"] > 0
                    or r_info.get("fw_dropped_in")
                    or is_infected_ip
                )
            )

            # Cluster active WAN nodes gently by /16 subnet; fan out large bursts across dual rings
            subnet = _subnet_prefix(rip)
            if rip in idle_blocked_pos:
                rx, rz = idle_blocked_pos[rip]
                used_outer_pts.append((rx, rz))
            elif is_lan:
                sub_angle = _stable_unit_hash("subnet:" + subnet) * 2.0 * math.pi
                rx, rz = self._assign_ring_position(
                    r_id, 298.0, 355.0, sector_start=sub_angle - 0.55, sector_span=1.10,
                    used_points=used_lan_pts, min_sep=28.0
                )
            else:
                cnt_sub = wan_subnet_counts.get(subnet, 0)
                wan_subnet_counts[subnet] = cnt_sub + 1
                sub_angle = _stable_unit_hash("subnet:" + subnet) * 2.0 * math.pi
                if cnt_sub < 5:
                    rx, rz = self._assign_ring_position(
                        r_id, 385.0, 445.0, sector_start=sub_angle - 0.45, sector_span=0.90,
                        used_points=used_outer_pts, min_sep=32.0
                    )
                else:
                    # Golden-angle spread across outer band so large CDN/attacker bursts stay readable
                    spread_ang = sub_angle + (cnt_sub - 4) * 2.3999632297
                    spread_r = 448.0 + ((cnt_sub - 5) % 3) * 32.0
                    rx, rz = spread_r * math.cos(spread_ang), spread_r * math.sin(spread_ang)
                    used_outer_pts.append((rx, rz))

            crole = "lan" if is_lan else "wan"
            risk = 0.1
            flags: List[str] = ["LAN PEER" if is_lan else "EXTERNAL WAN"]
            if r_info.get("fw_dropped_in"):
                crole = "warning" if crole not in ("alert", "blocked", "infected", "geo_attack") else crole
                risk = max(risk, 0.7)
                flags.append("FW DROPPED IN")
            if r_info["inbound_count"] > 0 and "INBOUND PEER" not in flags:
                flags.append(f"INBOUND ({r_info['inbound_count']})")
            if r_info["is_blocked"]:
                crole = "blocked"
                risk = 0.9
                flags.append("IP BLOCKED")
            if beacon:
                crole = "infected"
                risk = 0.95
                flags.append(f"C2 BEACON ~{beacon.get('interval_sec', 0)}s")
            if traps:
                crole = "infected"
                risk = 1.0
                flags.append(f"TRAPNET ({len(traps)})")
            if poison:
                crole = "infected"
                risk = 1.0
                flags.append("CANARYPOISON")
            if ms_list:
                crole = "infected"
                risk = 1.0
                flags.append(f"MIRAGENET SHELL ({len(ms_list)})")
            if r_info.get("connected_to_infected_proc"):
                crole = "infected"
                risk = max(risk, 0.94)
                flags.append("INFECTED PROC LINK")
            if anoms and crole not in ("alert", "blocked", "infected", "geo_attack"):
                crole = "warning"
                risk = 0.65
                flags.append("APPPRINT DRIFT")
            if is_geo_attacker:
                crole = "geo_attack"
                risk = 1.0
                cc_atk = str((geo_atk_info or {}).get("country_code") or "").strip()
                flags.insert(0, f"GEO-ATTACK DB ({cc_atk})" if cc_atk else "GEO-ATTACK DB")

            hist_info = hist_batch.get(rip) or {"ip": rip, "blocked_at": 0.0, "unblocked_at": None, "block_reason": "", "records": []}
            hist_records = list(hist_info.get("records") or [])
            blocked_at_ts = float(hist_info.get("blocked_at", 0.0) or 0.0)

            tel_verdict = None
            if tel_shield is not None:
                try:
                    tel_verdict = tel_shield.classify_connection(
                        ip=rip,
                        program=", ".join(r_info.get("programs", ())) if r_info.get("programs") else "",
                        is_blocked=bool(r_info["is_blocked"]),
                        block_reason=str(hist_info.get("block_reason", "") or ""),
                    )
                    if tel_verdict.is_telemetry:
                        flags.append(
                            f"TELEMETRY {tel_verdict.action}: {tel_verdict.vendor}"
                        )
                        if not r_info["is_blocked"] and crole not in ("infected", "blocked", "geo_attack"):
                            crole = "warning"
                            risk = max(risk, 0.55)
                except Exception:
                    tel_verdict = None

            cached_whois = get_cached_whois(rip) if get_cached_whois else None
            cached_geo = get_cached_geo(rip) if get_cached_geo else None
            cached_ptr = (cached_whois.ptr_hostname if cached_whois and cached_whois.ptr_hostname else "") or (
                get_cached_ptr(rip) if get_cached_ptr else ""
            )
            org_name = (
                (cached_whois.org_name if cached_whois else "")
                or (cached_geo.org_name if cached_geo else "")
                or str((geo_atk_info or {}).get("org") or "")
            )
            asn = (
                (cached_whois.asn if cached_whois else "")
                or (cached_geo.asn if cached_geo else "")
                or str((geo_atk_info or {}).get("asn") or "")
            )
            country = (
                (cached_geo.country_code if cached_geo and cached_geo.country_code != "LOCAL" else "")
                or (cached_whois.country if cached_whois else "")
                or str((geo_atk_info or {}).get("country_code") or "")
            )
            geo_city = cached_geo.city if cached_geo else ""
            geo_country_name = (
                (cached_geo.country_name if cached_geo else "")
                or str((geo_atk_info or {}).get("country_name") or "")
            )
            geo_lat = cached_geo.latitude if cached_geo else None
            geo_lon = cached_geo.longitude if cached_geo else None

            hist_last_seens = [float(hr.get("last_seen") or 0.0) for hr in hist_records if hr.get("last_seen")]
            hist_first_seens = [
                float(hr.get("first_seen") or hr.get("last_seen") or 0.0)
                for hr in hist_records
                if (hr.get("first_seen") or hr.get("last_seen"))
            ]
            last_seen_ts = float(r_info.get("last_seen", 0.0) or 0.0)
            if r_info["hit_count"] > 0 and last_seen_ts <= 0.0:
                last_seen_ts = now
            if hist_last_seens or blocked_at_ts:
                last_seen_ts = max([last_seen_ts, blocked_at_ts] + hist_last_seens)
            first_seen_ts = min(
                [ts for ts in ([r_info.get("first_seen", 0.0), blocked_at_ts, last_seen_ts] + hist_first_seens) if ts and ts > 0.0],
                default=last_seen_ts,
            )
            hist_services: List[str] = []
            hist_programs: List[str] = []
            for hrec in hist_records:
                svc_h = str(hrec.get("service", "") or "").strip()
                prog_h = str(hrec.get("program", "") or "").strip()
                if svc_h and svc_h not in hist_services:
                    hist_services.append(svc_h)
                if prog_h and prog_h not in hist_programs and prog_h != "System":
                    hist_programs.append(prog_h)

            ports_sorted = sorted(p for p in r_info["ports"] if p)
            port_summary = ", ".join(str(p) for p in ports_sorted[:3]) or "—"
            height = min(
                135.0,
                34.0 + r_info["hit_count"] * 10.0 + (
                    32.0 if is_geo_attacker else (26.0 if (beacon or traps or ms_list or r_info["is_blocked"] or is_infected_ip) else 0.0)
                ),
            )
            if r_info["hit_count"] == 0 and (r_info["is_blocked"] or hist_records):
                svc_preview = ", ".join(hist_services[:2]) if hist_services else "Idle"
                prefix_lbl = "Blocked" if r_info["is_blocked"] else "History"
                sub_text = (
                    f"{prefix_lbl} • {svc_preview} ({len(hist_records)} logs)"
                    if hist_records
                    else f"{prefix_lbl} • No live flows"
                ) + (f" • {org_name[:18]}" if org_name else "")
            else:
                sub_text = f"Ports: {port_summary} • {r_info['hit_count']} flows" + (f" • {org_name[:20]}" if org_name else "")

            nodes[r_id] = CyberNode(
                node_id=r_id,
                kind="remote_host",
                zone="LAN" if is_lan else "OUTSIDE",
                label=rip,
                subtitle=sub_text,
                x=rx, y=0.0, z=rz,
                width=22.0 if is_geo_attacker else (20.0 if (traps or beacon or ms_list or is_infected_ip) else 16.0),
                depth=22.0 if is_geo_attacker else (20.0 if (traps or beacon or ms_list or is_infected_ip) else 16.0),
                height=height,
                color_role=crole,
                risk_score=risk,
                status_flags=flags,
                metadata={
                    "ip": rip,
                    "subnet": subnet,
                    "is_lan": is_lan,
                    "is_blocked": r_info["is_blocked"],
                    "is_infected": is_infected_ip,
                    "is_geo_attacker": is_geo_attacker,
                    "geo_attack_active": geo_atk_active,
                    "geo_attack_info": geo_atk_info,
                    "ports": ports_sorted,
                    "hit_count": r_info["hit_count"],
                    "inbound_count": r_info["inbound_count"],
                    "outbound_count": r_info["outbound_count"],
                    "fw_dropped_in": bool(r_info.get("fw_dropped_in")),
                    "beacon": beacon,
                    "appprint_anomalies": anoms[:5],
                    "trap_events": traps[:5],
                    "canary_poison": poison,
                    "mirage_sessions": ms_list[:5],
                    "ptr_hostname": cached_ptr,
                    "org_name": org_name,
                    "asn": asn,
                    "country": country,
                    "geo_city": geo_city,
                    "geo_country_name": geo_country_name,
                    "geo_lat": geo_lat,
                    "geo_lon": geo_lon,
                    "connection_history": hist_records,
                    "blocked_at": blocked_at_ts,
                    "unblocked_at": float(hist_info.get("unblocked_at", 0.0) or 0.0),
                    "first_seen": first_seen_ts,
                    "last_seen": last_seen_ts,
                    "block_reason": str(hist_info.get("block_reason", "") or ""),
                    "services": hist_services,
                    "programs": hist_programs,
                    "telemetry": tel_verdict.to_dict() if tel_verdict and tel_verdict.is_telemetry else None,
                },
            )
            if geo_atk_active:
                conn_mode = (
                    "CONNECTED (OUTBOUND)" if r_info["outbound_count"] > 0
                    else ("BLOCKED INBOUND ATTEMPT" if (r_info.get("fw_dropped_in") or r_info["is_blocked"])
                          else "INBOUND CONNECTING")
                )
                geo_attack_hits.append({
                    "ip": rip,
                    "node_id": r_id,
                    "country_code": country,
                    "country_name": geo_country_name,
                    "vector": str((geo_atk_info or {}).get("vector") or "Geo-Attack DB Match"),
                    "source": str((geo_atk_info or {}).get("source") or "Geo-Attack DB"),
                    "attacks": int((geo_atk_info or {}).get("attacks", 1) or 1),
                    "state": conn_mode,
                    "is_blocked": bool(r_info["is_blocked"] or r_info.get("fw_dropped_in")),
                    "inbound_count": r_info["inbound_count"],
                    "outbound_count": r_info["outbound_count"],
                    "ports": ports_sorted,
                })
                pulses.append(CyberPulseEvent(r_id, "critical", f"GEO-ATTACK DB: {rip} ({conn_mode})", now, "geo_attack"))
            elif risk >= 0.85:
                pulses.append(CyberPulseEvent(r_id, "critical", f"{rip}: {', '.join(flags)}", now, crole))

        # Spawn aggregate Quarantine Vault tower if idle blocked IPs exceeded the readable render cap
        rendered_blocked_cnt = sum(1 for n in nodes.values() if n.kind == "remote_host" and n.metadata.get("is_blocked"))
        hidden_blocked_overflow = max(0, len(blocked_ips_map) - rendered_blocked_cnt)
        if hidden_blocked_overflow > 0:
            nodes["quarantine:overflow"] = CyberNode(
                node_id="quarantine:overflow",
                kind="quarantine_vault",
                zone="OUTSIDE",
                label=f"QUARANTINE +{hidden_blocked_overflow}",
                subtitle=f"{len(blocked_ips_map):,} Total Blocked • {hidden_blocked_overflow:,} Vaulted",
                x=0.0, y=0.0, z=-530.0,
                width=30.0, depth=30.0, height=76.0,
                color_role="blocked",
                risk_score=0.88,
                status_flags=["AGGREGATE VAULT", f"+{hidden_blocked_overflow:,} IDLE BLOCKED"],
                metadata={
                    "ip": "",
                    "is_blocked": True,
                    "is_aggregate": True,
                    "hidden_blocked_count": hidden_blocked_overflow,
                    "total_blocked_count": len(blocked_ips_map),
                },
            )

        # Finalize connection edges
        outbound_total = 0
        inbound_total = 0
        inbound_blocked_total = 0
        internal_total = 0
        blocked_flows = 0
        tap_info_once = self.packet_tap_provider() if callable(self.packet_tap_provider) else None
        tap_target_ip = str(tap_info_once.get("target_ip", "")) if isinstance(tap_info_once, dict) else ""
        tap_target_pps = float(tap_info_once.get("pps", 0.0) or 0.0) if isinstance(tap_info_once, dict) else 0.0

        for (src_id, dst_id, direction, proto, lport, rport), rec in edge_agg.items():
            if src_id not in nodes or dst_id not in nodes:
                continue
            src_node = nodes[src_id]
            dst_node = nodes[dst_id]
            rip = _normalize_ip(rec.get("rip", ""))
            beacon = beacon_by_ip.get(rip)
            is_blk = bool(
                panic_mode
                or (outbound_blocked and direction == "OUTBOUND" and not _is_loopback_or_unspecified(rip))
                or src_node.metadata.get("is_blocked")
                or dst_node.metadata.get("is_blocked")
                or rec.get("category") in ("trapnet", "fw_drop_in")
                or rec.get("fw_dropped")
            )
            if is_blk:
                blocked_flows += rec["count"]
                if direction == "INBOUND":
                    inbound_blocked_total += rec["count"]

            is_geo_edge = bool(
                src_node.metadata.get("is_geo_attacker") or dst_node.metadata.get("is_geo_attacker")
            )
            is_inf_edge = bool(
                src_node.metadata.get("is_infected")
                or dst_node.metadata.get("is_infected")
                or beacon
                or rec.get("category") in ("trapnet", "canary", "turing_shell")
            )

            severity = "normal"
            if is_geo_edge:
                severity = "geo_attack"
            elif is_inf_edge:
                severity = "infected"
            elif is_blk:
                severity = "blocked"
            elif rec.get("category") == "inbound_probe":
                severity = "warning"
            elif src_node.risk_score >= 0.8 or dst_node.risk_score >= 0.8:
                severity = "critical"
            elif src_node.risk_score >= 0.5 or dst_node.risk_score >= 0.5:
                severity = "warning"
            elif rec["state"] == "ESTABLISHED":
                severity = "elevated"

            if direction == "OUTBOUND":
                outbound_total += rec["count"]
            elif direction == "INBOUND":
                inbound_total += rec["count"]
            else:
                internal_total += rec["count"]

            port_lbl = rport if direction == "OUTBOUND" else lport
            e_id = f"flow:{src_id}->{dst_id}:{direction}:{proto}:{lport}:{rport}"
            tap_pps = tap_target_pps if (tap_target_ip and tap_target_ip == rip) else 0.0
            pkt_rate = min(4.5, max(0.9 + math.log1p(rec["count"]) * 0.85, 1.0 + math.log1p(tap_pps) * 0.9))
            edge_progs = sorted(p for p in rec.get("programs", ()) if p and p != "System")[:4]
            edge_pids = sorted(rec.get("pids", ()))[:4]
            edge_svc = resolve_service_name(
                protocol=proto,
                local_port=lport,
                remote_port=rport,
                direction=direction,
                program=edge_progs[0] if edge_progs else "",
            )
            svc_tag = f" {edge_svc}" if edge_svc else ""
            edges[e_id] = CyberEdge(
                edge_id=e_id,
                source_id=src_id,
                target_id=dst_id,
                direction=direction,
                category=rec["category"],
                protocol=proto,
                local_port=lport,
                remote_port=rport,
                state=rec["state"],
                severity=severity,
                is_blocked=is_blk,
                is_beacon=bool(beacon),
                beacon_interval=float(beacon.get("interval_sec", 0.0)) if beacon else 0.0,
                packet_rate=pkt_rate,
                conn_count=rec["count"],
                label=f"{proto} :{port_lbl}{svc_tag} ({rec['state']})" + (f" x{rec['count']}" if rec["count"] > 1 else ""),
                metadata={
                    "remote_ip": rip,
                    "service": edge_svc,
                    "programs": edge_progs,
                    "pids": edge_pids,
                    "trap_event": rec.get("trap_event"),
                    "beacon": beacon,
                    "mirage_session": rec.get("mirage_session"),
                    "is_geo_attacker": is_geo_edge,
                    "is_infected": is_inf_edge,
                    "geo_attack_info": (
                        src_node.metadata.get("geo_attack_info")
                        or dst_node.metadata.get("geo_attack_info")
                    ),
                },
            )

        # Update process nodes with directional flow counts
        for p_key, bucket in proc_buckets.items():
            if p_key in nodes:
                nodes[p_key].metadata["inbound_count"] = bucket["inbound"]
                nodes[p_key].metadata["outbound_count"] = bucket["outbound"]
                nodes[p_key].metadata["internal_count"] = bucket["internal"]

        # ── 8. Orbital Threat Intelligence Satellites ────────────────────
        dw_comp = int(dw_stats.get("compromised_accounts", 0) or 0)
        dw_mon = int(dw_stats.get("total_monitored", 0) or 0)
        nodes["orbit:darkweb"] = CyberNode(
            node_id="orbit:darkweb",
            kind="orbital_intel",
            zone="ORBIT",
            label="DARKWEB BREACH RADAR",
            subtitle=f"{dw_comp} Compromised / {dw_mon} Watched",
            x=-130.0, y=158.0, z=-110.0,
            width=18.0, depth=18.0, height=24.0,
            color_role="alert" if dw_comp > 0 else "intel",
            risk_score=0.8 if dw_comp > 0 else 0.1,
            status_flags=[f"{dw_comp} BREACHED" if dw_comp > 0 else "CLEAN IDENTITY"],
            metadata={"darkweb": dw_stats},
        )
        edges["intel:darkweb->core"] = CyberEdge(
            edge_id="intel:darkweb->core",
            source_id="orbit:darkweb",
            target_id="core:citadel",
            direction="INTEL",
            category="shield_bridge",
            protocol="OSINT",
            severity="critical" if dw_comp > 0 else "normal",
            packet_rate=0.8,
            label="DarkWeb Threat Feed",
        )

        nodes["orbit:threat_intel"] = CyberNode(
            node_id="orbit:threat_intel",
            kind="orbital_intel",
            zone="ORBIT",
            label="ABUSE.CH & YARA INTEL",
            subtitle=f"{browser_domains:,} Malicious Domains • {mirage_stats.get('tarpit_requests_trapped', 0)} Tarpitted",
            x=135.0, y=162.0, z=-95.0,
            width=18.0, depth=18.0, height=24.0,
            color_role="intel",
            risk_score=0.1,
            status_flags=["LIVE OSINT", f"{browser_domains:,} IOCs"],
            metadata={"abuse_ch_domains": browser_domains, "miragenet": mirage_stats},
        )
        edges["intel:threat->browser"] = CyberEdge(
            edge_id="intel:threat->browser",
            source_id="orbit:threat_intel",
            target_id="pod:browser_shield",
            direction="INTEL",
            category="shield_bridge",
            protocol="FEED",
            severity="normal",
            packet_rate=0.9,
            label="Abuse.ch Domain Feed",
        )

        # Summary telemetry stats
        stats = {
            "total_nodes": len(nodes),
            "total_edges": len(edges),
            "process_towers": sum(1 for n in nodes.values() if n.kind == "process"),
            "remote_hosts": sum(1 for n in nodes.values() if n.kind == "remote_host"),
            "total_remote_hosts": len(remote_ip_info),
            "active_decoys": len(active_trap_ports),
            "outbound_flows": outbound_total,
            "inbound_flows": inbound_total,
            "inbound_blocked_flows": inbound_blocked_total,
            "internal_flows": internal_total,
            "blocked_flows": blocked_flows,
            "blocked_ips_count": len(blocked_ips_map),
            "hidden_blocked_overflow": hidden_blocked_overflow,
            "chainguard_alerts": int(cg_stats.get("active_suspicious_count", 0) or 0),
            "appprint_anomalies": int(ap_stats.get("total_anomalies_detected", 0) or 0),
            "active_beacons": len(active_beacons),
            "tarpits": int(bs_stats.get("active_tarpits_count", 0) or 0),
            "quarantined_threats": len(quarantined_items),
            "ghostgate_findings": len(gg_findings),
            "aegismind_clusters": int(am_stats.get("elevated_clusters", 0) or 0),
            "aegismind_contained": int(am_stats.get("total_containments", 0) or 0),
            "chronovault_rollbacks": int(cv_stats.get("total_rollbacks", 0) or 0),
            "exploit_blocks": int(ex_stats.get("exploits_intercepted", 0) or 0),
            "browser_threats": browser_threats,
            "browser_ads": browser_ads,
            "darkweb_breaches": dw_comp,
            "dev_leases": len(dev_leases),
            "mirage_sessions": len(mirage_sessions),
            "mirage_tarpit_hits": int(mirage_stats.get("tarpit_requests_trapped", 0) or 0),
            "geo_attack_hits": sorted(
                geo_attack_hits,
                key=lambda h: (-int(h.get("outbound_count", 0) or 0), -int(h.get("inbound_count", 0) or 0), h.get("ip", "")),
            ),
            "geo_attack_count": len(geo_attack_hits),
            "infected_nodes_count": sum(1 for n in nodes.values() if n.metadata.get("is_infected")),
        }

        snap = CyberCitySnapshot(
            timestamp=now,
            nodes=list(nodes.values()),
            edges=list(edges.values()),
            pulses=pulses,
            stats=stats,
            eapm=eapm_stats,
            active_profile=active_profile,
            panic_mode=panic_mode,
            outbound_blocked=outbound_blocked,
            icmp_blocked=icmp_blocked,
            bandwidth_rx_kbps=rx_kbps,
            bandwidth_tx_kbps=tx_kbps,
            interfaces=interfaces,
            recent_events=recent_fw_events,
        )
        with self._lock:
            self._last_snapshot = snap
        return snap

    @staticmethod
    def compute_blast_radius(
        snapshot: CyberCitySnapshot,
        root_node_id: Optional[str] = None,
        root_edge_id: Optional[str] = None,
    ) -> Tuple[Set[str], Set[str]]:
        """
        Traces the full causal inside+outside blast radius from a selected node or edge:
        returns (highlighted_node_ids, highlighted_edge_ids) across up to 2 hops
        (e.g. Grandparent -> Process -> Loopback Bridge / Remote IP -> Trap/Beacon).
        """
        node_ids = {n.node_id for n in snapshot.nodes}
        seed_nodes: Set[str] = set()
        edge_set: Set[str] = set()

        if root_edge_id:
            edge = next((e for e in snapshot.edges if e.edge_id == root_edge_id), None)
            if edge is not None:
                edge_set.add(edge.edge_id)
                seed_nodes.update((edge.source_id, edge.target_id))

        if not seed_nodes and root_node_id and root_node_id in node_ids:
            seed_nodes.add(root_node_id)

        if not seed_nodes:
            return set(), set()

        node_set: Set[str] = set(seed_nodes)
        for _ in range(2):
            next_nodes: Set[str] = set(node_set)
            for e in snapshot.edges:
                if e.source_id in node_set or e.target_id in node_set:
                    edge_set.add(e.edge_id)
                    next_nodes.add(e.source_id)
                    next_nodes.add(e.target_id)
            node_set = next_nodes
        return node_set, edge_set
