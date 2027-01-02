"""
Crazy Alchemy - Persistent IP Connection & Service History Store
Tracks what local applications/processes and services/ports remote IPs
connected to (both live in-memory and persisted across restarts when blocked),
so inspecting any blocked IP later reveals full connection and service context.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import socket
import threading
import time
from collections import OrderedDict
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

from backend.paths import get_runtime_data_dir

logger = logging.getLogger("crazyalchemy.ip_history")


PORT_SERVICE_MAP: Dict[int, str] = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    69: "TFTP",
    80: "HTTP",
    88: "Kerberos",
    110: "POP3",
    123: "NTP",
    135: "MS-RPC",
    137: "NetBIOS-NS",
    138: "NetBIOS-DGM",
    139: "NetBIOS-SSN",
    143: "IMAP",
    161: "SNMP",
    162: "SNMP-Trap",
    389: "LDAP",
    443: "HTTPS",
    445: "SMB",
    465: "SMTPS",
    500: "IPSec-IKE",
    514: "Syslog",
    587: "SMTP-Sub",
    636: "LDAPS",
    853: "DoT/DoQ",
    993: "IMAPS",
    995: "POP3S",
    1080: "SOCKS",
    1194: "OpenVPN",
    1433: "MSSQL",
    1521: "Oracle-DB",
    1723: "PPTP",
    1900: "UPnP/SSDP",
    2049: "NFS",
    2099: "Riot-Chat",
    3000: "Dev-HTTP",
    3074: "XboxLive",
    3306: "MySQL",
    3389: "RDP",
    3478: "STUN/TURN",
    3479: "STUN/TURN",
    3480: "STUN/TURN",
    3702: "WSD",
    4380: "Steam-Query",
    4500: "IPSec-NAT",
    5060: "SIP",
    5061: "SIPS",
    5173: "Vite-Dev",
    5222: "XMPP",
    5353: "mDNS",
    5355: "LLMNR",
    5357: "WSD-HTTP",
    5432: "PostgreSQL",
    5900: "VNC",
    5985: "WinRM",
    5986: "WinRM-HTTPS",
    6379: "Redis",
    6667: "IRC",
    8000: "HTTP-Alt",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt",
    8888: "HTTP-Alt",
    9000: "App-Port",
    9090: "Web-Admin",
    9418: "Git",
    25565: "Minecraft",
    27015: "Steam",
    27016: "Steam",
    27017: "MongoDB",
    32400: "Plex",
    50001: "Discord",
    51820: "WireGuard",
}


@lru_cache(maxsize=4096)
def _normalize_history_ip_cached(clean: str) -> str:
    if not clean or clean in ("*", "any"):
        return ""
    if "/" in clean:
        try:
            net = ipaddress.ip_network(clean, strict=False)
            if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
                v4_net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{net.prefixlen - 96}", strict=False)
                return str(v4_net.network_address) if v4_net.prefixlen == 32 else str(v4_net)
            if net.num_addresses == 1:
                return str(net.network_address)
            return str(net)
        except ValueError:
            return ""
    try:
        addr = ipaddress.ip_address(clean)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return ""


def normalize_history_ip(raw_ip: str) -> str:
    """Normalizes an IPv4/IPv6/CIDR string cleanly; returns '' if blank or invalid."""
    clean = str(raw_ip or "").strip().strip("[]")
    if "%" in clean and "/" not in clean:
        clean = clean.split("%", 1)[0].strip()
    return _normalize_history_ip_cached(clean)


@lru_cache(maxsize=2048)
def _is_ignored_ip(norm_ip: str) -> bool:
    if not norm_ip or norm_ip in ("0.0.0.0", "::", "127.0.0.1", "::1") or norm_ip.startswith("127."):
        return True
    if "/" not in norm_ip:
        try:
            addr = ipaddress.ip_address(norm_ip)
            return bool(addr.is_loopback or addr.is_unspecified)
        except ValueError:
            return False
    return False


@lru_cache(maxsize=4096)
def _lookup_servbyport_cached(port: int, proto_lower: str) -> str:
    """Cached winsock/services lookup so unregistered ephemeral ports miss only once."""
    try:
        svc = socket.getservbyport(port, proto_lower)
        return svc.upper() if svc else ""
    except OSError:
        return ""


def resolve_service_name(
    port: Optional[int] = None,
    protocol: str = "TCP",
    program: str = "",
    app_name: str = "",
    hint: str = "",
    *,
    local_port: int = 0,
    remote_port: int = 0,
    direction: str = "",
) -> str:
    """Resolves a human-readable network service name locally (zero network I/O)."""
    hint_s = str(hint or "").strip()
    if hint_s:
        return hint_s

    proto_u = str(protocol or "TCP").strip().upper()
    try:
        p_int = int(port or 0)
    except (TypeError, ValueError):
        p_int = 0
    if p_int <= 0:
        try:
            lp_int = int(local_port or 0)
        except (TypeError, ValueError):
            lp_int = 0
        try:
            rp_int = int(remote_port or 0)
        except (TypeError, ValueError):
            rp_int = 0
        dir_u = str(direction or "").strip().upper()
        if dir_u == "INBOUND":
            p_int = lp_int or rp_int
        elif dir_u == "OUTBOUND":
            p_int = rp_int or lp_int
        else:
            p_int = rp_int or lp_int

    if p_int > 0:
        if p_int == 443 and proto_u == "UDP":
            return "QUIC/HTTP3"
        if 27000 <= p_int <= 27100 and p_int != 27017:
            return "Steam"
        if 50000 <= p_int <= 65535 and proto_u == "UDP" and "discord" in (program + " " + app_name).lower():
            return "Discord-Voice"
        known = PORT_SERVICE_MAP.get(p_int)
        if known:
            return known
        if proto_u in ("TCP", "UDP"):
            svc = _lookup_servbyport_cached(p_int, proto_u.lower())
            if svc:
                return svc
        return f"Port {p_int}/{proto_u}"

    if proto_u in ("ICMP", "ICMPV4", "ICMPV6"):
        return "ICMP/Ping"
    return proto_u or "Network"


def _default_history_path() -> Path:
    return get_runtime_data_dir() / "blocked_ip_history.json"


class IPConnectionHistoryStore:
    """
    Maintains live connection+service history per remote IP in memory and
    persists history for blocked IPs to disk so inspecting blocked IPs later
    always shows what processes/endpoints and services they communicated with.
    """

    def __init__(
        self,
        storage_path: Optional[Path] = None,
        max_live_ips: int = 1200,
        max_blocked_ips: int = 500,
        max_records_per_ip: int = 32,
    ):
        self._lock = threading.RLock()
        self._io_lock = threading.Lock()
        self.storage_path: Path = Path(storage_path) if storage_path is not None else _default_history_path()
        self._max_live_ips = max(50, int(max_live_ips))
        self._max_blocked_ips = max(50, int(max_blocked_ips))
        self._max_records_per_ip = max(5, int(max_records_per_ip))

        # ip -> {rec_key_str: record_dict}
        self._live_records: Dict[str, Dict[Tuple[str, str, int, int, str], Dict[str, Any]]] = {}
        self._live_last_seen: OrderedDict[str, float] = OrderedDict()
        # ip -> {"blocked_at": float, "unblocked_at": Optional[float], "block_reason": str, "records": {key_str: dict}}
        self._blocked_entries: Dict[str, Dict[str, Any]] = {}
        self._last_unblocked_at: Dict[str, float] = {}
        self._last_disk_save: float = 0.0
        self._dirty: bool = False
        self._load_locked()

    @staticmethod
    def _rec_key(direction: str, protocol: str, local_port: int, remote_port: int, program: str) -> Tuple[str, str, int, int, str]:
        return (
            str(direction or "OUTBOUND").upper(),
            str(protocol or "TCP").upper(),
            int(local_port or 0),
            int(remote_port or 0),
            str(program or "System").strip().lower(),
        )

    @staticmethod
    def _rec_key_str(k: Tuple[str, str, int, int, str]) -> str:
        return f"{k[0]}|{k[1]}|{k[2]}|{k[3]}|{k[4]}"

    def _load_locked(self) -> None:
        try:
            if not self.storage_path.is_file():
                return
            raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            entries = raw.get("blocked_ips")
            if isinstance(entries, dict):
                for raw_ip, item in entries.items():
                    norm_ip = normalize_history_ip(raw_ip)
                    if not norm_ip or not isinstance(item, dict):
                        continue
                    recs_map: Dict[str, Dict[str, Any]] = {}
                    for rec in item.get("records") or []:
                        if not isinstance(rec, dict):
                            continue
                        rk = self._rec_key(
                            rec.get("direction", "OUTBOUND"),
                            rec.get("protocol", "TCP"),
                            int(rec.get("local_port", 0) or 0),
                            int(rec.get("remote_port", 0) or 0),
                            rec.get("program", "System"),
                        )
                        recs_map[self._rec_key_str(rk)] = dict(rec)
                    unb_ts = item.get("unblocked_at")
                    if isinstance(unb_ts, (int, float)) and unb_ts > 0:
                        self._last_unblocked_at[norm_ip] = float(unb_ts)
                    self._blocked_entries[norm_ip] = {
                        "blocked_at": float(item.get("blocked_at") or 0.0),
                        "unblocked_at": float(unb_ts) if isinstance(unb_ts, (int, float)) and unb_ts > 0 else None,
                        "block_reason": str(item.get("block_reason") or ""),
                        "records": recs_map,
                    }
        except Exception as exc:
            logger.debug(f"Could not load blocked IP history: {exc}")

    def _save_locked(self, force: bool = True) -> None:
        now = time.monotonic()
        if not force and (now - self._last_disk_save) < 15.0:
            self._dirty = True
            return
        try:
            if len(self._blocked_entries) > self._max_blocked_ips:
                ordered = sorted(
                    self._blocked_entries.items(),
                    key=lambda kv: (
                        0 if kv[1].get("unblocked_at") is None else 1,
                        -float(kv[1].get("blocked_at") or 0.0),
                    ),
                )[: self._max_blocked_ips]
                self._blocked_entries = dict(ordered)

            serializable: Dict[str, Any] = {}
            for ip, entry in self._blocked_entries.items():
                recs = sorted(
                    entry.get("records", {}).values(),
                    key=lambda r: (-float(r.get("last_seen") or 0.0), -int(r.get("hit_count") or 0)),
                )[: self._max_records_per_ip]
                serializable[ip] = {
                    "blocked_at": entry.get("blocked_at") or 0.0,
                    "unblocked_at": entry.get("unblocked_at"),
                    "block_reason": entry.get("block_reason") or "",
                    "records": recs,
                }
            payload = {"version": 1, "updated_at": time.time(), "blocked_ips": serializable}
            # Compact JSON avoids multi-MB whitespace inflation; keep writes serialized by _io_lock
            json_text = json.dumps(payload, separators=(",", ":"))
            self._last_disk_save = now
            self._dirty = False
        except Exception as exc:
            logger.debug(f"Could not serialize blocked IP history: {exc}")
            return
        try:
            with self._io_lock:
                self.storage_path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = self.storage_path.with_name(f"{self.storage_path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
                tmp_path.write_text(json_text, encoding="utf-8")
                tmp_path.replace(self.storage_path)
        except Exception as exc:
            logger.debug(f"Could not save blocked IP history: {exc}")

    @staticmethod
    def _merge_record(target_map: Dict[Any, Dict[str, Any]], key: Any, rec: Dict[str, Any], max_items: int) -> None:
        existing = target_map.get(key)
        if existing is None:
            if len(target_map) >= max_items:
                oldest_k = min(target_map.items(), key=lambda kv: float(kv[1].get("last_seen") or 0.0))[0]
                target_map.pop(oldest_k, None)
            target_map[key] = dict(rec)
            return

        existing["first_seen"] = min(
            float(existing.get("first_seen") or rec["first_seen"]),
            float(rec["first_seen"]),
        )
        existing["last_seen"] = max(
            float(existing.get("last_seen") or rec["last_seen"]),
            float(rec["last_seen"]),
        )
        existing["hit_count"] = max(int(existing.get("hit_count") or 0), 0) + max(1, int(rec.get("hit_count") or 1))
        for field_name in ("app_name", "exe_path", "service", "state", "source", "details"):
            new_val = rec.get(field_name)
            if new_val:
                if not existing.get(field_name) or field_name in ("state", "service", "app_name", "exe_path"):
                    existing[field_name] = new_val
        if rec.get("pid"):
            existing["pid"] = int(rec["pid"])
        if rec.get("program") and rec["program"] != "System":
            existing["program"] = rec["program"]

    def record_observation(
        self,
        raw_ip: str,
        *,
        direction: str,
        protocol: str = "TCP",
        local_port: int = 0,
        remote_port: int = 0,
        service: str = "",
        program: str = "",
        app_name: str = "",
        exe_path: str = "",
        pid: int = 0,
        state: str = "",
        source: str = "socket",
        details: str = "",
        timestamp: Optional[float] = None,
        hit_count: int = 1,
        increment: bool = True,
    ) -> None:
        """Records a live or historical connection/service observation for a remote IP."""
        norm_ip = normalize_history_ip(raw_ip)
        if _is_ignored_ip(norm_ip):
            return

        now = float(timestamp if timestamp is not None else time.time())
        dir_u = str(direction or "OUTBOUND").strip().upper()
        proto_u = str(protocol or "TCP").strip().upper()
        lport = int(local_port or 0)
        rport = int(remote_port or 0)
        prog_s = str(program or "System").strip() or "System"
        app_s = str(app_name or "").strip()
        svc_port = rport if dir_u == "OUTBOUND" else (lport or rport)
        svc_s = resolve_service_name(svc_port, proto_u, program=prog_s, app_name=app_s, hint=service)

        rec_key = self._rec_key(dir_u, proto_u, lport, rport, prog_s)
        rec = {
            "direction": dir_u,
            "protocol": proto_u,
            "local_port": lport,
            "remote_port": rport,
            "service_port": svc_port,
            "service": svc_s,
            "program": prog_s,
            "app_name": app_s,
            "exe_path": str(exe_path or "").strip(),
            "pid": int(pid or 0),
            "state": str(state or "").strip(),
            "source": str(source or "socket").strip(),
            "details": str(details or "").strip(),
            "first_seen": now,
            "last_seen": now,
            "hit_count": max(1, int(hit_count or 1)),
        }

        with self._lock:
            bucket = self._live_records.get(norm_ip)
            if bucket is None:
                while len(self._live_records) >= self._max_live_ips and self._live_last_seen:
                    oldest_ip, _ = self._live_last_seen.popitem(last=False)
                    self._live_records.pop(oldest_ip, None)
                bucket = {}
                self._live_records[norm_ip] = bucket
            self._live_last_seen[norm_ip] = now
            self._live_last_seen.move_to_end(norm_ip)

            existing_live = bucket.get(rec_key)
            if existing_live is not None and not increment:
                existing_live["last_seen"] = max(float(existing_live.get("last_seen") or now), now)
                if svc_s and (not existing_live.get("service") or existing_live["service"].startswith("Port ")):
                    existing_live["service"] = svc_s
                if app_s:
                    existing_live["app_name"] = app_s
                if exe_path:
                    existing_live["exe_path"] = str(exe_path).strip()
                if state:
                    existing_live["state"] = str(state).strip()
                if pid:
                    existing_live["pid"] = int(pid)
            else:
                self._merge_record(bucket, rec_key, rec, self._max_records_per_ip)

            blk_entry = self._blocked_entries.get(norm_ip)
            if blk_entry is not None and blk_entry.get("unblocked_at") is None:
                rk_str = self._rec_key_str(rec_key)
                if rk_str in blk_entry["records"] and not increment:
                    ex_b = blk_entry["records"][rk_str]
                    ex_b["last_seen"] = max(float(ex_b.get("last_seen") or now), now)
                    if app_s:
                        ex_b["app_name"] = app_s
                    if svc_s and (not ex_b.get("service") or ex_b["service"].startswith("Port ")):
                        ex_b["service"] = svc_s
                    self._dirty = True
                else:
                    self._merge_record(blk_entry["records"], rk_str, rec, self._max_records_per_ip)
                    self._save_locked(force=False)

    def mark_ip_blocked(
        self,
        raw_ip: str,
        *,
        reason: str = "",
        timestamp: Optional[float] = None,
        extra_observations: Optional[Iterable[Dict[str, Any]]] = None,
        save: bool = True,
    ) -> None:
        """Promotes live connection+service history into persistent blocked-IP storage."""
        norm_ip = normalize_history_ip(raw_ip)
        if _is_ignored_ip(norm_ip):
            return
        now = float(timestamp if timestamp is not None else time.time())

        if extra_observations:
            for obs in extra_observations:
                if isinstance(obs, dict):
                    self.record_observation(
                        norm_ip,
                        direction=str(obs.get("direction") or "OUTBOUND"),
                        protocol=str(obs.get("protocol") or "TCP"),
                        local_port=int(obs.get("local_port") or 0),
                        remote_port=int(obs.get("remote_port") or 0),
                        service=str(obs.get("service") or ""),
                        program=str(obs.get("program") or "System"),
                        app_name=str(obs.get("app_name") or ""),
                        exe_path=str(obs.get("exe_path") or ""),
                        pid=int(obs.get("pid") or 0),
                        state=str(obs.get("state") or ""),
                        source=str(obs.get("source") or "snapshot"),
                        details=str(obs.get("details") or ""),
                        timestamp=float(obs.get("timestamp") or now),
                        hit_count=int(obs.get("hit_count") or 1),
                        increment=bool(obs.get("increment", False)),
                    )

        with self._lock:
            entry = self._blocked_entries.get(norm_ip)
            if entry is None:
                entry = {
                    "blocked_at": now,
                    "unblocked_at": None,
                    "block_reason": str(reason or "Firewall Block"),
                    "records": {},
                }
                self._blocked_entries[norm_ip] = entry
            else:
                entry["blocked_at"] = now
                entry["unblocked_at"] = None
                if reason:
                    entry["block_reason"] = str(reason)

            live_bucket = self._live_records.get(norm_ip, {})
            for rk, r_dict in live_bucket.items():
                rk_str = self._rec_key_str(rk)
                if rk_str not in entry["records"]:
                    self._merge_record(entry["records"], rk_str, r_dict, self._max_records_per_ip)
                else:
                    ex = entry["records"][rk_str]
                    ex["last_seen"] = max(float(ex.get("last_seen") or 0.0), float(r_dict.get("last_seen") or 0.0))
                    ex["hit_count"] = max(int(ex.get("hit_count") or 1), int(r_dict.get("hit_count") or 1))
                    for fn in ("app_name", "exe_path", "service", "state", "details"):
                        if r_dict.get(fn) and not ex.get(fn):
                            ex[fn] = r_dict[fn]
            if save:
                self._save_locked(force=True)
            else:
                self._dirty = True

    def flush(self, force: bool = True) -> None:
        """Persists pending history changes to disk in a single atomic write."""
        with self._lock:
            if self._dirty or force:
                self._save_locked(force=force)

    def mark_ip_unblocked(self, raw_ip: str, *, timestamp: Optional[float] = None, save: bool = True) -> None:
        """Records unblock timestamp while preserving historical connection records for inspection."""
        norm_ip = normalize_history_ip(raw_ip)
        if not norm_ip:
            return
        now = float(timestamp if timestamp is not None else time.time())
        with self._lock:
            self._last_unblocked_at[norm_ip] = now
            entry = self._blocked_entries.get(norm_ip)
            if entry is not None:
                entry["unblocked_at"] = now
                if save:
                    self._save_locked(force=True)
                else:
                    self._dirty = True

    def get_last_unblocked_at(self, raw_ip: str) -> float:
        norm_ip = normalize_history_ip(raw_ip)
        if not norm_ip:
            return 0.0
        with self._lock:
            return float(self._last_unblocked_at.get(norm_ip, 0.0) or 0.0)

    def get_ip_history(self, raw_ip: str, limit: int = 20) -> Dict[str, Any]:
        """Returns merged live + persisted connection/service history for `raw_ip`."""
        norm_ip = normalize_history_ip(raw_ip)
        if not norm_ip:
            return {"ip": "", "blocked_at": 0.0, "unblocked_at": None, "block_reason": "", "records": []}

        with self._lock:
            merged: Dict[str, Dict[str, Any]] = {}
            entry = self._blocked_entries.get(norm_ip)
            blocked_at = float(entry.get("blocked_at") or 0.0) if entry else 0.0
            unblocked_at = entry.get("unblocked_at") if entry else None
            block_reason = str(entry.get("block_reason") or "") if entry else ""

            if entry:
                for rk_str, rec in entry.get("records", {}).items():
                    merged[rk_str] = dict(rec)

            for rk, rec in self._live_records.get(norm_ip, {}).items():
                rk_str = self._rec_key_str(rk)
                if rk_str not in merged:
                    merged[rk_str] = dict(rec)
                else:
                    ex = merged[rk_str]
                    ex["last_seen"] = max(float(ex.get("last_seen") or 0.0), float(rec.get("last_seen") or 0.0))
                    ex["first_seen"] = min(
                        float(ex.get("first_seen") or rec.get("first_seen") or 0.0),
                        float(rec.get("first_seen") or ex.get("first_seen") or 0.0),
                    )
                    ex["hit_count"] = max(int(ex.get("hit_count") or 1), int(rec.get("hit_count") or 1))
                    for fn in ("app_name", "exe_path", "service", "state", "details"):
                        if rec.get(fn) and not ex.get(fn):
                            ex[fn] = rec[fn]

            records = sorted(
                merged.values(),
                key=lambda r: (-float(r.get("last_seen") or 0.0), -int(r.get("hit_count") or 0)),
            )[: max(1, int(limit))]
            return {
                "ip": norm_ip,
                "blocked_at": blocked_at,
                "unblocked_at": unblocked_at,
                "block_reason": block_reason,
                "records": records,
            }

    def get_ip_history_batch(self, raw_ips: List[str], limit: int = 20) -> Dict[str, Dict[str, Any]]:
        """Returns merged live + persisted history for many IPs under a single lock acquisition."""
        lim = max(1, int(limit))
        results: Dict[str, Dict[str, Any]] = {}
        with self._lock:
            for raw_ip in raw_ips:
                norm_ip = normalize_history_ip(raw_ip)
                if not norm_ip:
                    results[raw_ip] = {"ip": "", "blocked_at": 0.0, "unblocked_at": None, "block_reason": "", "records": []}
                    continue
                entry = self._blocked_entries.get(norm_ip)
                live = self._live_records.get(norm_ip)
                if not entry and not live:
                    results[raw_ip] = {
                        "ip": norm_ip,
                        "blocked_at": 0.0,
                        "unblocked_at": None,
                        "block_reason": "",
                        "records": [],
                    }
                    continue
                blocked_at = float(entry.get("blocked_at") or 0.0) if entry else 0.0
                unblocked_at = entry.get("unblocked_at") if entry else None
                block_reason = str(entry.get("block_reason") or "") if entry else ""
                merged: Dict[str, Dict[str, Any]] = {}
                if entry:
                    for rk_str, rec in entry.get("records", {}).items():
                        merged[rk_str] = dict(rec)
                if live:
                    for rk, rec in live.items():
                        rk_str = self._rec_key_str(rk)
                        if rk_str not in merged:
                            merged[rk_str] = dict(rec)
                        else:
                            ex = merged[rk_str]
                            ex["last_seen"] = max(float(ex.get("last_seen") or 0.0), float(rec.get("last_seen") or 0.0))
                            ex["first_seen"] = min(
                                float(ex.get("first_seen") or rec.get("first_seen") or 0.0),
                                float(rec.get("first_seen") or ex.get("first_seen") or 0.0),
                            )
                            ex["hit_count"] = max(int(ex.get("hit_count") or 1), int(rec.get("hit_count") or 1))
                            for fn in ("app_name", "exe_path", "service", "state", "details"):
                                if rec.get(fn) and not ex.get(fn):
                                    ex[fn] = rec[fn]
                records = sorted(
                    merged.values(),
                    key=lambda r: (-float(r.get("last_seen") or 0.0), -int(r.get("hit_count") or 0)),
                )[:lim]
                results[raw_ip] = {
                    "ip": norm_ip,
                    "blocked_at": blocked_at,
                    "unblocked_at": unblocked_at,
                    "block_reason": block_reason,
                    "records": records,
                }
        return results

    def get_tracked_blocked_ips(self, active_only: bool = True) -> List[str]:
        """Returns IPs tracked in blocked-IP history (most recently blocked first)."""
        with self._lock:
            items = [
                (ip, entry)
                for ip, entry in self._blocked_entries.items()
                if not active_only or entry.get("unblocked_at") is None
            ]
            items.sort(key=lambda kv: -float(kv[1].get("blocked_at") or 0.0))
            return [ip for ip, _ in items]

    def clear_all(self, remove_file: bool = True) -> None:
        with self._lock:
            self._live_records.clear()
            self._live_last_seen.clear()
            self._blocked_entries.clear()
            self._last_unblocked_at.clear()
            self._dirty = False
            if remove_file:
                try:
                    self.storage_path.unlink(missing_ok=True)
                except Exception:
                    pass


_STORE_LOCK = threading.Lock()
_DEFAULT_STORE: Optional[IPConnectionHistoryStore] = None


def get_ip_history_store() -> IPConnectionHistoryStore:
    """Returns the shared persistent IPConnectionHistoryStore singleton."""
    global _DEFAULT_STORE
    with _STORE_LOCK:
        if _DEFAULT_STORE is None:
            _DEFAULT_STORE = IPConnectionHistoryStore()
        return _DEFAULT_STORE
