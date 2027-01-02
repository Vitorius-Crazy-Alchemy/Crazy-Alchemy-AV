"""
Vitorius Firewall Win - Network Monitor for Windows 11
Real-time network connection monitoring, accurate inbound/outbound direction
classification, Windows Firewall pfirewall.log tailing, passive inbound SYN/UDP/ICMP
probe observation, and per-adapter bandwidth tracking.
"""

from __future__ import annotations

import ctypes
import ipaddress
import logging
import os
import re
import socket
import struct
import subprocess
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from backend.ip_history import PORT_SERVICE_MAP, get_ip_history_store, resolve_service_name
from backend.network_safeguards import get_shared_inet_connections

logger = logging.getLogger('vitorius.win.monitor')

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
    logger.warning("psutil not available — network monitor using netstat fallback.")


KNOWN_SERVICES = {
    **PORT_SERVICE_MAP,
    8888: 'Alt-HTTP',
    9090: 'Web-Admin',
}

# Registered local server / daemon ports commonly targeted by inbound peers
WELL_KNOWN_SERVER_PORTS: Set[int] = {
    20, 21, 22, 23, 25, 53, 67, 68, 80, 110, 123, 135, 137, 138, 139, 143,
    443, 445, 465, 587, 993, 995, 1433, 1900, 3000, 3074, 3306, 3389,
    5000, 5353, 5357, 5432, 5900, 5985, 5986, 6379, 8000, 8080, 8443,
    8888, 9000, 9090, 25565, 27015, 27016, 27017, 32400,
}

_SIO_RCVALL = 0x98000001
_RCVALL_OFF = 0
_RCVALL_ON = 1
_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _is_admin_process() -> bool:
    if sys.platform != "win32":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def normalize_ip_addr(ip: str) -> str:
    """Strips brackets/zone-ids and unwraps IPv4-mapped IPv6 addresses (::ffff:x.x.x.x)."""
    clean = (ip or "").strip().strip("[]")
    if "%" in clean:
        clean = clean.split("%", 1)[0].strip()
    if not clean or clean == "*":
        return ""
    try:
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return clean


def is_loopback_or_unspecified_ip(ip: str) -> bool:
    clean = normalize_ip_addr(ip).lower()
    return clean in ("", "*", "0.0.0.0", "::", "127.0.0.1", "::1") or clean.startswith("127.")


def classify_connection_direction(
    protocol: str,
    local_port: int,
    remote_ip: str,
    remote_port: int,
    state: str,
    pid: int = 0,
    listen_tcp_by_pid_port: Optional[Set[Tuple[int, int]]] = None,
    listen_tcp_ports: Optional[Set[int]] = None,
    listen_udp_ports: Optional[Set[int]] = None,
    local_nic_ips: Optional[Set[str]] = None,
) -> str:
    """
    Accurately classifies a socket as LISTEN, UNBOUND, INTERNAL, INBOUND, or OUTBOUND.
    Handles cross-PID Windows handoffs (PID 4 System / HTTP.sys / svchost / PID 0 teardown),
    listening UDP sockets, and well-known local service ports.
    """
    proto_u = (protocol or "TCP").upper()
    st_u = (state or "").upper()
    rip = normalize_ip_addr(remote_ip)
    lport = int(local_port or 0)
    rport = int(remote_port or 0)

    if st_u == "LISTEN":
        return "LISTEN"
    if not rip or rip in ("0.0.0.0", "::", "*"):
        return "LISTEN" if (proto_u == "UDP" and lport > 0) else "UNBOUND"
    if is_loopback_or_unspecified_ip(rip) or (local_nic_ips and rip in local_nic_ips):
        return "INTERNAL"
    if st_u == "SYN_RECV":
        return "INBOUND"

    if proto_u == "TCP":
        if listen_tcp_by_pid_port and (int(pid or 0), lport) in listen_tcp_by_pid_port:
            return "INBOUND"
        if listen_tcp_ports and lport in listen_tcp_ports:
            if rport >= 1024 or lport < rport or int(pid or 0) in (0, 4):
                return "INBOUND"
    elif proto_u == "UDP":
        if listen_udp_ports and lport in listen_udp_ports:
            if rport >= 1024 or lport < rport or lport < 49152:
                return "INBOUND"

    # Server-port heuristic for transient/worker-owned sockets whose listener closed or belongs to kernel
    if lport > 0 and lport != rport:
        if (lport < 1024 or lport in WELL_KNOWN_SERVER_PORTS) and rport >= 1024:
            return "INBOUND"
        if lport < 49152 and rport >= 49152 and st_u in ("SYN_RECV", "ESTABLISHED", "CLOSE_WAIT", "TIME_WAIT"):
            # Only treat as inbound if lport is not a common ephemeral client-to-443/80/etc. case
            if rport not in WELL_KNOWN_SERVER_PORTS and rport >= 49152 and lport in WELL_KNOWN_SERVER_PORTS:
                return "INBOUND"

    return "OUTBOUND"


class ConnectionInfo:
    """Represents a single active network connection on Windows 11."""
    __slots__ = (
        'protocol', 'local_ip', 'local_port', 'remote_ip', 'remote_port',
        'state', 'pid', 'program', 'service', 'direction'
    )

    def __init__(self, **kwargs):
        for k in self.__slots__:
            setattr(self, k, kwargs.get(k, ''))
        if not self.service:
            try:
                lport = int(self.local_port or 0)
            except (TypeError, ValueError):
                lport = 0
            try:
                rport = int(self.remote_port or 0)
            except (TypeError, ValueError):
                rport = 0
            self.service = resolve_service_name(
                protocol=str(self.protocol or "TCP"),
                local_port=lport,
                remote_port=rport,
                direction=str(self.direction or ""),
                program=str(self.program or ""),
            )

    def to_dict(self) -> dict:
        return {k: getattr(self, k) for k in self.__slots__}


class WindowsBandwidthTracker:
    """Tracks upload and download rates per network adapter on Windows 11."""

    def __init__(self):
        self._lock = threading.Lock()
        self._prev_stats = {}
        self._prev_time = 0.0
        self._rates = {}

    def update(self) -> dict:
        if not HAS_PSUTIL:
            return {}

        current_time = time.time()
        with self._lock:
            if self._prev_stats and self._prev_time and (current_time - self._prev_time) < 0.5:
                return {k: dict(v) for k, v in self._rates.items()}

        try:
            current_stats = psutil.net_io_counters(pernic=True)
        except Exception:
            with self._lock:
                return {k: dict(v) for k, v in self._rates.items()}

        with self._lock:
            if self._prev_stats and self._prev_time:
                dt = current_time - self._prev_time
                if dt >= 0.5:
                    for iface, stats in current_stats.items():
                        # Skip loopback or pseudo interfaces
                        if "Loopback" in iface:
                            continue
                        prev = self._prev_stats.get(iface)
                        if prev:
                            rx_rate = (stats.bytes_recv - prev.bytes_recv) / dt
                            tx_rate = (stats.bytes_sent - prev.bytes_sent) / dt
                            self._rates[iface] = {
                                'rx_bytes_sec': max(0.0, rx_rate),
                                'tx_bytes_sec': max(0.0, tx_rate),
                                'rx_total': stats.bytes_recv,
                                'tx_total': stats.bytes_sent,
                            }
                    self._prev_stats = current_stats
                    self._prev_time = current_time
            else:
                self._prev_stats = current_stats
                self._prev_time = current_time

            return {k: dict(v) for k, v in self._rates.items()}


class _PfirewallLogTailer:
    """
    Incrementally parses newly appended lines from Windows Firewall pfirewall.log
    to surface DROP RECEIVE (blocked incoming) and ALLOW RECEIVE events.
    """

    DEFAULT_FIELDS = [
        "date", "time", "action", "protocol", "src-ip", "dst-ip",
        "src-port", "dst-port", "size", "tcpflags", "tcpsyn",
        "tcpack", "tcpwin", "icmptype", "icmpcode", "info", "path",
    ]

    def __init__(self, log_path: Optional[Path] = None):
        if log_path is not None:
            self.log_path = Path(log_path)
        else:
            sys_root = os.environ.get("SystemRoot", r"C:\Windows")
            self.log_path = Path(sys_root) / "System32" / "LogFiles" / "Firewall" / "pfirewall.log"
        self._offset: Optional[int] = None
        self._fields: List[str] = list(self.DEFAULT_FIELDS)
        self._perm_backoff_until: float = 0.0

    def poll_new_inbound(self, local_nic_ips: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
        if time.monotonic() < self._perm_backoff_until:
            return []
        events: List[Dict[str, Any]] = []
        try:
            if not self.log_path.is_file():
                return []
            st = self.log_path.stat()
            size = int(st.st_size)
            if self._offset is None:
                # Start near tail (last 32 KB) and discard first partial line so fields never misalign
                seek_pos = max(0, size - 32768)
                self._offset = seek_pos
                skip_first_partial = (seek_pos > 0)
            elif size < self._offset:
                # Log file rotated/truncated
                self._offset = 0
                skip_first_partial = False
            else:
                skip_first_partial = False

            if size == self._offset:
                return []

            with open(self.log_path, "rb") as fh:
                fh.seek(self._offset)
                raw_chunk = fh.read(262144)
                last_nl = raw_chunk.rfind(b"\n")
                if last_nl == -1:
                    return []
                complete_bytes = raw_chunk[:last_nl + 1]
                self._offset += len(complete_bytes)
            chunk = complete_bytes.decode("utf-8", errors="ignore")
            raw_lines = chunk.splitlines()
            if skip_first_partial and raw_lines:
                raw_lines = raw_lines[1:]

            local_set = local_nic_ips or set()
            for raw_line in raw_lines:
                line = raw_line.strip()
                if not line:
                    continue
                if line.startswith("#Fields:"):
                    cols = line[len("#Fields:"):].strip().split()
                    if cols:
                        self._fields = [c.lower() for c in cols]
                    continue
                if line.startswith("#"):
                    continue

                parts = line.split()
                if len(parts) < 8:
                    continue
                row = {
                    self._fields[i]: parts[i]
                    for i in range(min(len(self._fields), len(parts)))
                }
                path_val = row.get("path", "").upper()
                if path_val and path_val != "RECEIVE":
                    continue
                action = row.get("action", "").upper()
                if action not in ("DROP", "ALLOW"):
                    continue

                src_ip = normalize_ip_addr(row.get("src-ip", ""))
                dst_ip = normalize_ip_addr(row.get("dst-ip", ""))
                if not src_ip or is_loopback_or_unspecified_ip(src_ip) or src_ip in local_set:
                    continue

                proto = row.get("protocol", "TCP").upper()
                try:
                    sport = int(row.get("src-port", 0) or 0)
                except ValueError:
                    sport = 0
                try:
                    dport = int(row.get("dst-port", 0) or 0)
                except ValueError:
                    dport = 0

                events.append({
                    "source_ip": src_ip,
                    "source_port": sport,
                    "local_ip": dst_ip,
                    "local_port": dport,
                    "protocol": proto,
                    "action": action,
                    "state": "FW DROPPED" if action == "DROP" else "FW ALLOWED",
                    "source": "fw_log",
                })
        except PermissionError:
            self._perm_backoff_until = time.monotonic() + 60.0
        except OSError:
            pass
        except Exception as exc:
            logger.debug(f"pfirewall.log tail notice: {exc}")
        return events


def _parse_netstat_fallback() -> List[Tuple[str, str, int, str, int, str, int]]:
    """Parses `netstat -ano` if psutil socket table calls fail."""
    if sys.platform != "win32":
        return []
    rows: List[Tuple[str, str, int, str, int, str, int]] = []
    try:
        res = subprocess.run(
            ["netstat", "-ano"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=5, creationflags=_CREATE_NO_WINDOW
        )
        if res.returncode != 0 or not res.stdout:
            return []
        for raw_ln in res.stdout.splitlines():
            ln = raw_ln.strip()
            if not ln.startswith(("TCP", "UDP")):
                continue
            parts = ln.split()
            if len(parts) < 4:
                continue
            proto = parts[0].upper()
            l_str = parts[1]
            r_str = parts[2]
            if proto == "TCP" and len(parts) >= 5:
                state = parts[3].upper()
                pid_s = parts[4]
            else:
                state = "NONE"
                pid_s = parts[-1]
            try:
                pid = int(pid_s)
            except ValueError:
                pid = 0

            def _split_hp(ep: str) -> Tuple[str, int]:
                if ep in ("*:*", "*"):
                    return "", 0
                if ep.startswith("["):
                    ip_p, _, port_p = ep[1:].partition("]:")
                else:
                    ip_p, _, port_p = ep.rpartition(":")
                try:
                    pt = int(port_p) if port_p and port_p != "*" else 0
                except ValueError:
                    pt = 0
                return normalize_ip_addr(ip_p), pt

            lip, lp = _split_hp(l_str)
            rip, rp = _split_hp(r_str)
            if state == "LISTENING":
                state = "LISTEN"
            rows.append((proto, lip, lp, rip, rp, state, pid))
    except Exception:
        pass
    return rows


class WindowsNetworkMonitor:
    """Real-time network connection and socket monitor with full inbound visibility."""

    def __init__(self, fw_core: Optional[Any] = None, enable_passive_probe: bool = True):
        self.fw_core = fw_core
        self.enable_passive_probe = bool(enable_passive_probe)
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._probe_threads: List[threading.Thread] = []
        self._probe_sockets: List[socket.socket] = []
        self._probe_sock_lock = threading.Lock()
        self._probe_stop = threading.Event()
        self._connections: List[ConnectionInfo] = []
        self._bandwidth = WindowsBandwidthTracker()
        self._lock = threading.Lock()
        self._collect_lock = threading.Lock()
        self._refresh_interval = 1.0
        self._pid_name_cache: Dict[int, str] = {}
        self._pid_exe_cache: Dict[int, str] = {}
        self._known_conn_tuples: Set[Tuple[int, str, str, int, str, int]] = set()
        self._local_nic_ips: Set[str] = set()
        self._listen_ports_all: Set[int] = set()
        self._listen_owner_pid: Dict[int, Tuple[int, str]] = {}
        self._recent_inbound: Dict[Tuple[str, str, int, str], Dict[str, Any]] = {}
        self._inbound_lock = threading.Lock()
        self._fw_tailer = _PfirewallLogTailer()
        self._probe_rate_window: Deque[float] = deque(maxlen=256)
        self._nic_ips_cache: Set[str] = set()
        self._nic_ips_cache_ts: float = 0.0
        self._conn_seq: int = 0
        self._conn_stats_cache: Optional[Tuple[int, Dict[str, int]]] = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._probe_stop.clear()
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True, name="win-net-monitor")
        self._thread.start()
        if self.enable_passive_probe and sys.platform == "win32" and _is_admin_process():
            if os.environ.get("VFW_DISABLE_PASSIVE_PROBE") != "1":
                self._start_passive_inbound_probe()

    def stop(self):
        self._running = False
        self._probe_stop.set()
        with getattr(self, "_probe_sock_lock", threading.Lock()):
            sockets = list(getattr(self, "_probe_sockets", ()) or ())
            if hasattr(self, "_probe_sockets"):
                self._probe_sockets.clear()
        for psock in sockets:
            try:
                if hasattr(psock, "ioctl") and hasattr(socket, "SIO_RCVALL"):
                    psock.ioctl(socket.SIO_RCVALL, _RCVALL_OFF)
            except Exception:
                pass
            try:
                psock.close()
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None
        for pt in list(self._probe_threads):
            if pt.is_alive():
                pt.join(timeout=1.0)
        self._probe_threads = []

    def _gather_local_nic_ips(self, force: bool = False) -> Set[str]:
        now = time.monotonic()
        if not force and self._nic_ips_cache and (now - self._nic_ips_cache_ts) < 15.0:
            return set(self._nic_ips_cache)
        ips: Set[str] = set()
        if HAS_PSUTIL:
            try:
                for addrs in psutil.net_if_addrs().values():
                    for a in addrs:
                        if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
                            norm = normalize_ip_addr(a.address)
                            if norm and not is_loopback_or_unspecified_ip(norm):
                                ips.add(norm)
            except Exception:
                pass
        if ips:
            self._nic_ips_cache = set(ips)
            self._nic_ips_cache_ts = now
        elif self._nic_ips_cache:
            return set(self._nic_ips_cache)
        return ips

    def _record_inbound_event(
        self,
        source_ip: str,
        source_port: int,
        local_ip: str,
        local_port: int,
        protocol: str,
        action: str = "ALLOW",
        state: str = "INBOUND",
        pid: int = 0,
        program: str = "",
        source: str = "socket",
        timestamp: Optional[float] = None,
        record_history: bool = True,
    ):
        sip = normalize_ip_addr(source_ip)
        if not sip or is_loopback_or_unspecified_ip(sip):
            return
        now = timestamp if timestamp is not None else time.time()
        proto_u = (protocol or "TCP").upper()
        act_u = (action or "ALLOW").upper()
        lport = int(local_port or 0)
        sport = int(source_port or 0)

        with self._inbound_lock:
            if not program and lport in self._listen_owner_pid:
                own_pid, own_prog = self._listen_owner_pid[lport]
                if not pid:
                    pid = own_pid
                program = own_prog

            key = (sip, proto_u, lport, act_u)
            rec = self._recent_inbound.get(key)
            if rec is None:
                if len(self._recent_inbound) >= 320:
                    oldest = min(self._recent_inbound.items(), key=lambda kv: kv[1]["last_seen"])[0]
                    self._recent_inbound.pop(oldest, None)
                self._recent_inbound[key] = {
                    "source_ip": sip,
                    "source_port": sport,
                    "local_ip": normalize_ip_addr(local_ip),
                    "local_port": lport,
                    "protocol": proto_u,
                    "action": act_u,
                    "state": state,
                    "pid": int(pid or 0),
                    "program": program or "System",
                    "source": source,
                    "first_seen": now,
                    "last_seen": now,
                    "hit_count": 1,
                }
            else:
                rec["last_seen"] = now
                rec["hit_count"] += 1
                if sport:
                    rec["source_port"] = sport
                if state:
                    rec["state"] = state
                if pid:
                    rec["pid"] = int(pid)
                if program and program != "System":
                    rec["program"] = program
                # Preserve fw_log / DROP specificity over generic probe
                if source == "fw_log" or act_u == "DROP":
                    rec["source"] = source
                    rec["action"] = act_u

        if record_history:
            try:
                get_ip_history_store().record_observation(
                    sip,
                    direction="INBOUND",
                    protocol=proto_u,
                    local_port=lport,
                    remote_port=sport,
                    program=program or "System",
                    pid=int(pid or 0),
                    state=f"{act_u} ({state})" if state else act_u,
                    source=source,
                    timestamp=now,
                    increment=True,
                )
            except Exception:
                pass

    def clear_ip_drop_state(self, ip_or_cidr: str) -> int:
        """Purges cached DROP/raw_probe inbound alert records for ip_or_cidr after unblocking."""
        raw = (ip_or_cidr or "").strip()
        if not raw:
            return 0
        try:
            target_net = ipaddress.ip_network(raw, strict=False)
        except ValueError:
            norm = normalize_ip_addr(raw)
            if not norm:
                return 0
            try:
                target_net = ipaddress.ip_network(norm, strict=False)
            except ValueError:
                return 0

        removed = 0
        with self._inbound_lock:
            keys_to_pop = []
            for key, rec in self._recent_inbound.items():
                sip = rec.get("source_ip", "")
                if not sip:
                    continue
                try:
                    addr = ipaddress.ip_address(sip)
                except ValueError:
                    continue
                if addr.version == target_net.version and addr in target_net:
                    if rec.get("action") == "DROP" or rec.get("source") == "raw_probe":
                        keys_to_pop.append(key)
            for k in keys_to_pop:
                self._recent_inbound.pop(k, None)
                removed += 1
        return removed

    def get_recent_inbound(self, max_age_sec: float = 90.0) -> List[Dict[str, Any]]:
        cutoff = time.time() - max(5.0, float(max_age_sec))
        with self._inbound_lock:
            stale = [k for k, v in self._recent_inbound.items() if v["last_seen"] < cutoff]
            for k in stale:
                self._recent_inbound.pop(k, None)
            items = [dict(v) for v in self._recent_inbound.values()]
        items.sort(key=lambda d: (-d["last_seen"], -d["hit_count"]))
        return items

    def get_inbound_stats(self) -> Dict[str, int]:
        cutoff = time.time() - 90.0
        with self._inbound_lock:
            recent_cnt = 0
            dropped = 0
            for rec in self._recent_inbound.values():
                if rec.get("last_seen", 0.0) >= cutoff:
                    recent_cnt += 1
                    if rec.get("action") == "DROP":
                        dropped += 1
        with self._lock:
            live_in = sum(1 for c in self._connections if getattr(c, "direction", "") == "INBOUND")
            listening = sum(1 for c in self._connections if getattr(c, "direction", "") == "LISTEN")
        return {
            "live_inbound": live_in,
            "recent_inbound": recent_cnt,
            "dropped_inbound": dropped,
            "listening": listening,
        }

    def _start_passive_inbound_probe(self):
        """
        Lightweight header-only raw-socket listener recording incoming TCP SYN,
        incoming ICMP/ICMPv6 Echo, and incoming service-port UDP packets in real time.
        """
        local_ips = self._gather_local_nic_ips()
        self._local_nic_ips = local_ips
        v4_ips = [ip for ip in local_ips if "." in ip]
        if not v4_ips:
            return

        sockets_bound: List[Tuple[socket.socket, str]] = []
        for bip in v4_ips[:3]:
            s = None
            try:
                s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                s.bind((bip, 0))
                s.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                s.settimeout(0.5)
                if hasattr(s, "ioctl") and hasattr(socket, "SIO_RCVALL"):
                    s.ioctl(socket.SIO_RCVALL, _RCVALL_ON)
                sockets_bound.append((s, bip))
                s = None
            except Exception as exc:
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
                logger.debug(f"Passive inbound probe bind notice on {bip}: {exc}")

        if not sockets_bound:
            return
        with self._probe_sock_lock:
            self._probe_sockets.extend(sb for sb, _ in sockets_bound)

        def _probe_loop(sock: socket.socket):
            cached_nic_src: Any = None
            nic_bytes_set: Set[bytes] = set()
            local_fallback_bytes: Set[bytes] = {socket.inet_aton(ip) for ip in local_ips if "." in ip}
            try:
                while not self._probe_stop.is_set() and self._running:
                    try:
                        raw, _ = sock.recvfrom(2048)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not raw or len(raw) < 20 or (raw[0] >> 4) != 4:
                        continue
                    # Fast byte-level L4/header reject BEFORE any string formatting or lock acquisition
                    proto_num = raw[9]
                    if proto_num not in (1, 6, 17):
                        continue
                    dst_b = raw[16:20]
                    if dst_b[0] >= 224 or dst_b[3] == 255:
                        continue
                    src_b = raw[12:16]
                    if src_b[0] == 127 or src_b == b"\x00\x00\x00\x00":
                        continue
                    ihl = (raw[0] & 0x0F) * 4
                    if ihl < 20 or len(raw) < ihl + 4:
                        continue
                    l4 = raw[ihl:]
                    if proto_num == 6:
                        if len(l4) < 14 or (l4[13] & 0x12) != 0x02:  # SYN without ACK only
                            continue
                    elif proto_num == 1:
                        if l4[0] != 8:  # Echo Request only
                            continue
                    elif len(l4) < 8:
                        continue

                    with self._inbound_lock:
                        nic_set = self._local_nic_ips or local_ips
                        lports = self._listen_ports_all
                    if nic_set is not cached_nic_src:
                        cached_nic_src = nic_set
                        nic_bytes_set = {
                            socket.inet_aton(ip) for ip in nic_set if "." in ip
                        } or local_fallback_bytes

                    if dst_b not in nic_bytes_set or src_b in nic_bytes_set:
                        continue

                    # Rate-limit bursts using existing _probe_rate_window so floods cannot stall capture thread
                    now_m = time.monotonic()
                    if len(self._probe_rate_window) == self._probe_rate_window.maxlen and (now_m - self._probe_rate_window[0]) < 1.0:
                        continue
                    self._probe_rate_window.append(now_m)

                    src_ip = socket.inet_ntoa(src_b)
                    dst_ip = socket.inet_ntoa(dst_b)
                    sport = 0
                    dport = 0
                    proto_str = ""
                    state_str = "INBOUND"
                    action_str = "ALLOW"

                    if proto_num == 6:
                        sport, dport = struct.unpack("!HH", l4[:4])
                        proto_str = "TCP"
                        state_str = "SYN PROBE"
                    elif proto_num == 17:
                        sport, dport = struct.unpack("!HH", l4[:4])
                        if dport not in lports and dport not in WELL_KNOWN_SERVER_PORTS and dport >= 49152:
                            continue
                        proto_str = "UDP"
                        state_str = "UDP IN"
                    else:
                        proto_str = "ICMP"
                        state_str = "PING IN"

                    is_ip_blk = False
                    if self.fw_core and hasattr(self.fw_core, "is_ip_blocked"):
                        try:
                            try:
                                is_ip_blk = bool(self.fw_core.is_ip_blocked(src_ip, allow_stale=True))
                            except TypeError:
                                is_ip_blk = bool(self.fw_core.is_ip_blocked(src_ip))
                        except Exception:
                            is_ip_blk = False

                    if is_ip_blk:
                        action_str = "DROP"
                        state_str = "FW DROPPED"
                    elif proto_str in ("TCP", "UDP") and dport and dport not in lports:
                        action_str = "PROBE"

                    self._record_inbound_event(
                        source_ip=src_ip,
                        source_port=sport,
                        local_ip=dst_ip,
                        local_port=dport,
                        protocol=proto_str,
                        action=action_str,
                        state=state_str,
                        source="raw_probe",
                    )
            finally:
                with self._probe_sock_lock:
                    try:
                        self._probe_sockets.remove(sock)
                    except ValueError:
                        pass
                try:
                    if hasattr(sock, "ioctl") and hasattr(socket, "SIO_RCVALL"):
                        sock.ioctl(socket.SIO_RCVALL, _RCVALL_OFF)
                except Exception:
                    pass
                try:
                    sock.close()
                except Exception:
                    pass

        for s, bip in sockets_bound:
            th = threading.Thread(target=_probe_loop, args=(s,), daemon=True, name=f"inbound-probe-{bip}")
            th.start()
            self._probe_threads.append(th)

    def _resolve_process_meta(self, pid: Optional[int]) -> Tuple[str, str]:
        if not pid or pid == 0:
            return "System", ""
        if not HAS_PSUTIL:
            return f"PID {pid}", ""
        now = time.time()
        cached = self._pid_name_cache.get(pid)
        if cached and isinstance(cached, tuple) and (now - cached[1]) < 35.0:
            return cached[0], self._pid_exe_cache.get(pid, "")
        try:
            p = psutil.Process(pid)
            name = p.name()
            try:
                exe_path = p.exe() or ""
            except Exception:
                exe_path = ""
            if len(self._pid_name_cache) > 1024:
                self._pid_name_cache = {
                    k: v for k, v in self._pid_name_cache.items()
                    if isinstance(v, tuple) and (now - v[1]) < 45.0
                }
                self._pid_exe_cache = {k: self._pid_exe_cache[k] for k in self._pid_name_cache if k in self._pid_exe_cache}
            self._pid_name_cache[pid] = (name, now)
            self._pid_exe_cache[pid] = exe_path
            return name, exe_path
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            self._pid_name_cache[pid] = ("Unknown", now - 5.0)
            self._pid_exe_cache[pid] = ""
            return "Unknown", ""

    def _resolve_process_name(self, pid: Optional[int]) -> str:
        return self._resolve_process_meta(pid)[0]

    def _query_raw_sockets(self, max_conn_age_sec: float = 0.8) -> List[Tuple[str, str, int, str, int, str, int]]:
        raw_rows: List[Tuple[str, str, int, str, int, str, int]] = []
        if HAS_PSUTIL:
            conns = None
            try:
                conns = get_shared_inet_connections(psutil, max_age_sec=max_conn_age_sec)
            except Exception:
                conns = []
                for fam_kind in ('inet4', 'inet6'):
                    try:
                        conns.extend(psutil.net_connections(kind=fam_kind))
                    except Exception:
                        pass
                if not conns:
                    conns = None

            if conns is not None:
                for c in conns:
                    proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                    l_ip = normalize_ip_addr(c.laddr.ip) if c.laddr else ""
                    l_port = int(c.laddr.port) if c.laddr else 0
                    r_ip = normalize_ip_addr(c.raddr.ip) if c.raddr else ""
                    r_port = int(c.raddr.port) if c.raddr else 0
                    state = str(c.status or "NONE").upper()
                    pid = int(c.pid or 0)
                    raw_rows.append((proto, l_ip, l_port, r_ip, r_port, state, pid))
                return raw_rows

        return _parse_netstat_fallback()

    def _collect_connections(self, max_conn_age_sec: float = 0.4) -> List[ConnectionInfo]:
        raw_rows = self._query_raw_sockets(max_conn_age_sec=max_conn_age_sec)
        local_nic_ips = self._gather_local_nic_ips()

        # Pass 1: gather all active TCP/UDP listening ports across all PIDs
        listen_tcp_by_pid_port: Set[Tuple[int, int]] = set()
        listen_tcp_ports: Set[int] = set()
        listen_udp_ports: Set[int] = set()
        listen_owner_pid: Dict[int, Tuple[int, str]] = {}
        proc_meta_map: Dict[int, Tuple[str, str]] = {}

        for proto, l_ip, l_port, r_ip, r_port, state, pid in raw_rows:
            if pid not in proc_meta_map:
                proc_meta_map[pid] = self._resolve_process_meta(pid)
            prog = proc_meta_map[pid][0]
            if proto == "TCP" and state == "LISTEN" and l_port > 0:
                listen_tcp_by_pid_port.add((pid, l_port))
                listen_tcp_ports.add(l_port)
                listen_owner_pid.setdefault(l_port, (pid, prog))
            elif proto == "UDP" and not r_ip and l_port > 0:
                listen_udp_ports.add(l_port)
                listen_owner_pid.setdefault(l_port, (pid, prog))

        with self._inbound_lock:
            self._local_nic_ips = local_nic_ips
            self._listen_ports_all = listen_tcp_ports | listen_udp_ports
            self._listen_owner_pid = listen_owner_pid

        results: List[ConnectionInfo] = []
        new_conn_tuples: Set[Tuple[int, str, str, int, str, int]] = set()
        _IGNORED_TEARDOWN_STATES = {"TIME_WAIT", "CLOSE_WAIT", "CLOSING", "LAST_ACK", "FIN_WAIT_1", "FIN_WAIT_2", "LISTEN"}

        for proto, l_ip, l_port, r_ip, r_port, state, pid in raw_rows:
            prog, exe_path = proc_meta_map.get(pid, ("System", ""))
            direction = classify_connection_direction(
                protocol=proto,
                local_port=l_port,
                remote_ip=r_ip,
                remote_port=r_port,
                state=state,
                pid=pid,
                listen_tcp_by_pid_port=listen_tcp_by_pid_port,
                listen_tcp_ports=listen_tcp_ports,
                listen_udp_ports=listen_udp_ports,
                local_nic_ips=local_nic_ips,
            )

            results.append(ConnectionInfo(
                protocol=proto,
                local_ip=l_ip,
                local_port=l_port,
                remote_ip=r_ip,
                remote_port=r_port,
                state=state,
                pid=pid,
                program=prog,
                direction=direction,
            ))

            if direction == "INBOUND" and r_ip and not is_loopback_or_unspecified_ip(r_ip):
                self._record_inbound_event(
                    source_ip=r_ip,
                    source_port=r_port,
                    local_ip=l_ip,
                    local_port=l_port,
                    protocol=proto,
                    action="ALLOW",
                    state=state,
                    pid=pid,
                    program=prog,
                    source="socket",
                    record_history=False,
                )

            conn_tuple = (pid, proto, l_ip, l_port, r_ip, r_port)
            is_new_socket = conn_tuple not in self._known_conn_tuples
            new_conn_tuples.add(conn_tuple)

            if (
                is_new_socket
                and r_ip
                and direction in ("INBOUND", "OUTBOUND")
                and not is_loopback_or_unspecified_ip(r_ip)
            ):
                try:
                    get_ip_history_store().record_observation(
                        r_ip,
                        direction=direction,
                        protocol=proto,
                        local_port=l_port,
                        remote_port=r_port,
                        program=prog,
                        exe_path=exe_path,
                        pid=pid,
                        state=state,
                        source="socket",
                        increment=True,
                    )
                except Exception:
                    pass

            # Evaluate LineageGuard & BeaconEntropyShaper ONLY on active OUTBOUND sockets
            if (
                direction == "OUTBOUND"
                and conn_tuple not in self._known_conn_tuples
                and state not in _IGNORED_TEARDOWN_STATES
            ):
                if self.fw_core and r_ip and not is_loopback_or_unspecified_ip(r_ip):
                    try:
                        am_eng = getattr(self.fw_core, "aegismind_engine", None)
                        if hasattr(self.fw_core, "lineage_guard") and self.fw_core.lineage_guard.is_enabled():
                            lg_blocked, lg_reason = self.fw_core.lineage_guard.evaluate_socket_attempt(
                                pid=pid, remote_ip=r_ip, remote_port=r_port, process_name_override=prog
                            )
                            if lg_blocked and am_eng is not None and hasattr(am_eng, "ingest_external_signal"):
                                am_eng.ingest_external_signal(
                                    source_engine="LineageGuard",
                                    signal_type="Lineage.MacroLOLBin",
                                    phase="P2_PAYLOAD_MUTATION",
                                    weight=0.82,
                                    pid=pid,
                                    process_name=prog,
                                    exe_path=exe_path,
                                    remote_ip=r_ip,
                                    remote_port=r_port,
                                    details=lg_reason,
                                    confirmed_malicious=True,
                                )
                        if hasattr(self.fw_core, "beacon_shaper") and self.fw_core.beacon_shaper.is_enabled():
                            try:
                                bs_hit, bs_alert = self.fw_core.beacon_shaper.record_connection_event(
                                    remote_ip=r_ip,
                                    remote_port=r_port,
                                    process_name=prog,
                                    protocol=proto,
                                    exe_path=exe_path,
                                    pid=pid,
                                )
                            except TypeError:
                                bs_hit, bs_alert = self.fw_core.beacon_shaper.record_connection_event(
                                    remote_ip=r_ip, remote_port=r_port, process_name=prog
                                )
                            if bs_hit and bs_alert is not None and am_eng is not None and hasattr(am_eng, "ingest_external_signal"):
                                am_eng.ingest_external_signal(
                                    source_engine="BeaconShaper",
                                    signal_type="Network.PeriodicC2Beacon",
                                    phase="P5_EXFIL_LATERAL",
                                    weight=0.78,
                                    pid=pid,
                                    process_name=prog,
                                    exe_path=exe_path,
                                    remote_ip=r_ip,
                                    remote_port=r_port,
                                    details=(
                                        f"FFT C2 beacon (~{bs_alert.estimated_interval_sec:.1f}s, "
                                        f"PSD={bs_alert.spectral_power:.2f}) to {bs_alert.remote_host}"
                                    ),
                                    confirmed_malicious=True,
                                )
                    except Exception as bs_err:
                        logger.debug(f"BeaconShaper AegisMind dispatch notice: {bs_err}")

        self._known_conn_tuples = new_conn_tuples

        # Tail Windows Firewall pfirewall.log for dropped/allowed incoming traffic
        for fw_ev in self._fw_tailer.poll_new_inbound(local_nic_ips=local_nic_ips):
            self._record_inbound_event(
                source_ip=fw_ev["source_ip"],
                source_port=fw_ev["source_port"],
                local_ip=fw_ev["local_ip"],
                local_port=fw_ev["local_port"],
                protocol=fw_ev["protocol"],
                action=fw_ev["action"],
                state=fw_ev["state"],
                source="fw_log",
            )

        # Feed live socket telemetry into Audit Enterprise ledger cleanly
        if results:
            try:
                from backend.enterprise_audit import get_enterprise_audit
                get_enterprise_audit(fw_core=self.fw_core).record_connection_batch(results)
            except Exception:
                pass

        return results

    def refresh_now(self, force: bool = False) -> List[ConnectionInfo]:
        """Synchronously refreshes connection and bandwidth snapshots."""
        max_age = 0.05 if force else 0.8
        with self._collect_lock:
            conns = self._collect_connections(max_conn_age_sec=max_age)
            self._bandwidth.update()
            with self._lock:
                self._connections = conns
                self._conn_seq += 1
            return list(conns)

    def _monitor_loop(self):
        while self._running:
            try:
                self.refresh_now()
            except Exception as e:
                logger.debug(f"Monitor loop error: {e}")
            self._probe_stop.wait(self._refresh_interval)

    def get_connections(self) -> List[ConnectionInfo]:
        with self._lock:
            return list(self._connections)

    def get_connection_stats(self) -> Dict[str, int]:
        with self._lock:
            if self._conn_stats_cache is not None and self._conn_stats_cache[0] == self._conn_seq:
                return dict(self._conn_stats_cache[1])
            conns = self._connections
            total = len(conns)
            established = 0
            listening = 0
            inbound = 0
            outbound = 0
            tcp_count = 0
            for c in conns:
                st = c.state
                if st == 'ESTABLISHED':
                    established += 1
                elif st == 'LISTEN':
                    listening += 1
                d = getattr(c, 'direction', '')
                if d == 'INBOUND':
                    inbound += 1
                elif d == 'OUTBOUND':
                    outbound += 1
                if c.protocol == 'TCP':
                    tcp_count += 1
            stats = {
                'total': total,
                'established': established,
                'listening': listening,
                'inbound': inbound,
                'outbound': outbound,
                'tcp': tcp_count,
                'udp': total - tcp_count,
            }
            self._conn_stats_cache = (self._conn_seq, stats)
            return dict(stats)

    def get_bandwidth(self) -> dict:
        return self._bandwidth.update()

    def get_interfaces(self) -> List[dict]:
        if not HAS_PSUTIL:
            return []
        res = []
        try:
            stats = psutil.net_if_stats()
            for iface_name, stat in stats.items():
                if "Loopback" in iface_name:
                    continue
                res.append({
                    'name': iface_name,
                    'is_up': stat.isup,
                    'speed': stat.speed
                })
        except Exception:
            pass
        return res
