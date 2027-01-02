"""
Crazy Alchemy 27 (Brain Damage GEOS) - Local VPN Provider Intelligence & Correlation Engine.

100% offline, zero-cloud correlation detecting active and standby VPN connections across
20+ commercial, privacy, mesh, zero-trust, and enterprise VPN providers by fusing:
  1. Virtual tunnel network adapters & assigned tunnel IPs (psutil.net_if_stats/net_if_addrs)
  2. Running VPN client/daemon processes (rejecting untrusted Temp/Downloads spoofs)
  3. Live remote VPN gateway sockets owned by detected VPN daemons

Provides cached O(1) lookups for Dashboard, System Tray, Threat Radar Monitor,
Device Options Secure DNS, AegisMind™ AI Advisor, BeaconEntropyShaper™, AppPrint,
and AegisMind™ network containment safeguards.
"""

from __future__ import annotations

import ipaddress
import logging
import os
import threading
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.network_safeguards import (
    get_shared_inet_connections,
    is_non_routable_or_critical_ip,
    is_path_in_untrusted_staging_dir,
)

logger = logging.getLogger("crazyalchemy.vpn_intel")

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    psutil = None
    HAS_PSUTIL = False


VPN_PROTOCOL_PORTS: Set[int] = {500, 1194, 1701, 1723, 4500, 51820}

# Provider catalog: each entry defines offline process, path, adapter, and protocol markers.
VPN_PROVIDERS: Tuple[Dict[str, Any], ...] = (
    {
        "id": "nordvpn",
        "name": "NordVPN",
        "category": "Commercial VPN",
        "default_protocol": "NordLynx / OpenVPN",
        "proc_markers": ("nordvpn", "nordlynx", "nordsec-threatprotection"),
        "path_markers": ("\\nordvpn\\", "\\nordsec\\"),
        "adapter_markers": ("nordlynx", "nordvpn", "nordtun"),
    },
    {
        "id": "protonvpn",
        "name": "Proton VPN",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("protonvpn", "proton.vpn"),
        "path_markers": ("\\proton\\vpn\\", "\\protonvpn\\"),
        "adapter_markers": ("protonvpn", "proton"),
    },
    {
        "id": "mullvad",
        "name": "Mullvad VPN",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("mullvad",),
        "path_markers": ("\\mullvad vpn\\", "\\mullvad\\"),
        "adapter_markers": ("mullvad",),
    },
    {
        "id": "surfshark",
        "name": "Surfshark",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("surfshark",),
        "path_markers": ("\\surfshark\\",),
        "adapter_markers": ("surfshark",),
    },
    {
        "id": "expressvpn",
        "name": "ExpressVPN",
        "category": "Commercial VPN",
        "default_protocol": "Lightway / OpenVPN",
        "proc_markers": ("expressvpn", "lightway"),
        "path_markers": ("\\expressvpn\\",),
        "adapter_markers": ("expressvpn", "lightway"),
    },
    {
        "id": "cyberghost",
        "name": "CyberGhost VPN",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("cyberghost",),
        "path_markers": ("\\cyberghost",),
        "adapter_markers": ("cyberghost",),
    },
    {
        "id": "pia",
        "name": "Private Internet Access",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("pia-client", "pia-service", "pia-daemon", "privateinternetaccess"),
        "path_markers": ("\\private internet access\\",),
        "adapter_markers": ("wintun userspace tunnel", "pia"),
    },
    {
        "id": "windscribe",
        "name": "Windscribe",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN / IKEv2",
        "proc_markers": ("windscribe",),
        "path_markers": ("\\windscribe\\",),
        "adapter_markers": ("windscribe",),
    },
    {
        "id": "ivpn",
        "name": "IVPN",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("ivpn",),
        "path_markers": ("\\ivpn\\",),
        "adapter_markers": ("ivpn",),
    },
    {
        "id": "airvpn",
        "name": "AirVPN",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("airvpn", "eddie-ui", "eddie-cli"),
        "path_markers": ("\\airvpn\\", "\\eddie\\"),
        "adapter_markers": ("airvpn", "eddie"),
    },
    {
        "id": "mozillavpn",
        "name": "Mozilla VPN",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard",
        "proc_markers": ("mozillavpn",),
        "path_markers": ("\\mozilla vpn\\",),
        "adapter_markers": ("mozillavpn", "mozilla vpn"),
    },
    {
        "id": "bitdefendervpn",
        "name": "Bitdefender VPN",
        "category": "Commercial VPN",
        "default_protocol": "Catapult Hydra / WireGuard",
        "proc_markers": ("bdvpn", "bitdefendervpn"),
        "path_markers": ("\\bitdefender vpn\\",),
        "adapter_markers": ("bitdefender", "hydra"),
    },
    {
        "id": "adguardvpn",
        "name": "AdGuard VPN",
        "category": "Commercial VPN",
        "default_protocol": "AdGuard VPN Protocol",
        "proc_markers": ("adguardvpn",),
        "path_markers": ("\\adguardvpn\\", "\\adguard vpn\\"),
        "adapter_markers": ("adguardvpn", "adguard vpn"),
    },
    {
        "id": "ipvanish",
        "name": "IPVanish",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("ipvanish",),
        "path_markers": ("\\ipvanish\\",),
        "adapter_markers": ("ipvanish",),
    },
    {
        "id": "tunnelbear",
        "name": "TunnelBear",
        "category": "Commercial VPN",
        "default_protocol": "WireGuard / OpenVPN",
        "proc_markers": ("tunnelbear",),
        "path_markers": ("\\tunnelbear\\",),
        "adapter_markers": ("tunnelbear",),
    },
    {
        "id": "vyprvpn",
        "name": "VyprVPN",
        "category": "Commercial VPN",
        "default_protocol": "Chameleon / WireGuard",
        "proc_markers": ("vyprvpn",),
        "path_markers": ("\\vyprvpn\\",),
        "adapter_markers": ("vyprvpn",),
    },
    {
        "id": "cloudflare_warp",
        "name": "Cloudflare WARP",
        "category": "Zero-Trust VPN",
        "default_protocol": "WireGuard / MASQUE",
        "proc_markers": ("warp-svc", "cloudflare warp", "cloudflare-warp"),
        "path_markers": ("\\cloudflare\\cloudflare warp\\",),
        "adapter_markers": ("cloudflarewarp", "cloudflare warp"),
    },
    {
        "id": "tailscale",
        "name": "Tailscale",
        "category": "Mesh VPN",
        "default_protocol": "WireGuard",
        "proc_markers": ("tailscaled", "tailscale-ipn", "tailscale"),
        "path_markers": ("\\tailscale\\",),
        "adapter_markers": ("tailscale",),
    },
    {
        "id": "zerotier",
        "name": "ZeroTier",
        "category": "Mesh VPN",
        "default_protocol": "ZeroTier",
        "proc_markers": ("zerotier-one", "zerotier_desktop"),
        "path_markers": ("\\zerotier\\",),
        "adapter_markers": ("zerotier",),
    },
    {
        "id": "cisco_anyconnect",
        "name": "Cisco Secure Client / AnyConnect",
        "category": "Enterprise VPN",
        "default_protocol": "SSL / IPsec (AnyConnect)",
        "proc_markers": ("vpnagent", "vpnui", "csc_vpnagent", "csc_ui"),
        "path_markers": ("\\cisco\\cisco anyconnect", "\\cisco\\cisco secure client"),
        "adapter_markers": ("cisco anyconnect", "cisco secure client"),
    },
    {
        "id": "globalprotect",
        "name": "Palo Alto GlobalProtect",
        "category": "Enterprise VPN",
        "default_protocol": "SSL / IPsec",
        "proc_markers": ("pangps", "pangpa"),
        "path_markers": ("\\palo alto networks\\globalprotect\\",),
        "adapter_markers": ("pangp", "globalprotect"),
    },
    {
        "id": "forticlient",
        "name": "FortiClient VPN",
        "category": "Enterprise VPN",
        "default_protocol": "SSL / IPsec",
        "proc_markers": ("forticlient", "fortisslvpn", "fortitray", "fcaptmon"),
        "path_markers": ("\\fortinet\\forticlient\\",),
        "adapter_markers": ("fortissl", "fortinet"),
    },
    {
        "id": "softether",
        "name": "SoftEther VPN",
        "category": "Open-Source VPN",
        "default_protocol": "SoftEther / OpenVPN / L2TP",
        "proc_markers": ("vpnclient_x64", "vpncmgr_x64", "vpnclient"),
        "path_markers": ("\\softether vpn client\\",),
        "adapter_markers": ("vpn client adapter", "softether"),
    },
    {
        "id": "hamachi",
        "name": "LogMeIn Hamachi",
        "category": "Mesh VPN",
        "default_protocol": "Mesh VPN",
        "proc_markers": ("hamachi-2", "hamachi"),
        "path_markers": ("\\logmein hamachi\\",),
        "adapter_markers": ("hamachi",),
    },
    {
        "id": "radminvpn",
        "name": "Radmin VPN",
        "category": "Mesh VPN",
        "default_protocol": "Mesh VPN",
        "proc_markers": ("rvpn", "rvcontrolsvc"),
        "path_markers": ("\\radmin vpn\\",),
        "adapter_markers": ("radmin vpn",),
    },
    {
        "id": "wireguard",
        "name": "WireGuard",
        "category": "Open-Source VPN",
        "default_protocol": "WireGuard",
        "proc_markers": ("wireguard",),
        "path_markers": ("\\wireguard\\",),
        "adapter_markers": ("wireguard", "wg0", "wg-"),
    },
    {
        "id": "openvpn",
        "name": "OpenVPN",
        "category": "Open-Source VPN",
        "default_protocol": "OpenVPN",
        "proc_markers": ("openvpn", "ovpnagent", "ovpnhelper"),
        "path_markers": ("\\openvpn\\", "\\openvpn connect\\"),
        "adapter_markers": ("openvpn", "tap-windows", "ovpn"),
    },
)

_PROVIDER_BY_ID: Dict[str, Dict[str, Any]] = {p["id"]: p for p in VPN_PROVIDERS}

# Generic virtual/tunnel adapter hints that indicate an active VPN even if the client name isn't matched
_GENERIC_TUNNEL_ADAPTER_MARKERS: Tuple[str, ...] = (
    "wintun", "tap-windows", "openvpn", "wireguard", "tun0", "tun1", "ppp", "vpn",
    "ikev2", "sstp", "l2tp", "ipsec", "nordlynx", "lightway", "tailscale", "zerotier",
    "proton", "mullvad", "surfshark", "windscribe", "cyberghost", "cloudflarewarp",
    "globalprotect", "pangp", "fortissl", "anyconnect", "hamachi", "radmin vpn",
)

# Virtual non-VPN adapters to exclude so VM/Docker/Hyper-V switches don't cause false VPN badges
_NON_VPN_ADAPTER_MARKERS: Tuple[str, ...] = (
    "loopback", "hyper-v", "vethernet", "vmware", "virtualbox", "vbox",
    "docker", "wsl", "teredo", "isatap", "6to4", "bluetooth", "kernel debug",
    "wi-fi direct", "microsoft hosted network", "npcap", "wan miniport",
)

_EMPTY_STATUS: Dict[str, Any] = {
    "active": False,
    "state": "INACTIVE",
    "primary_provider": "",
    "primary_protocol": "",
    "providers": [],
    "tunnel_adapters": [],
    "gateway_ips": [],
    "vpn_pids": [],
    "summary_badge": "VPN: Off (Direct)",
    "checked_at": 0.0,
}


def _match_provider_for_process(proc_name: str, exe_path: str) -> Optional[Dict[str, Any]]:
    p_low = (proc_name or "").strip().lower()
    norm_exe = (exe_path or "").strip().lower().replace("/", "\\")
    if norm_exe and is_path_in_untrusted_staging_dir(norm_exe):
        return None
    for prov in VPN_PROVIDERS:
        if any(m in p_low for m in prov["proc_markers"]):
            # If exe path is readable, keep non-staging path check (already checked above)
            return prov
        if norm_exe and any(pm in norm_exe for pm in prov["path_markers"]):
            return prov
    return None


def _match_provider_for_adapter(adapter_name: str) -> Optional[Dict[str, Any]]:
    a_low = (adapter_name or "").strip().lower()
    if not a_low or any(excl in a_low for excl in _NON_VPN_ADAPTER_MARKERS):
        return None
    # Prefer specific commercial/mesh providers before generic WireGuard/OpenVPN/WinTUN
    for prov in VPN_PROVIDERS:
        if prov["id"] in ("wireguard", "openvpn"):
            continue
        if any(m in a_low for m in prov["adapter_markers"]):
            return prov
    for prov in VPN_PROVIDERS:
        if prov["id"] not in ("wireguard", "openvpn"):
            continue
        if any(m in a_low for m in prov["adapter_markers"]):
            return prov
    return None


def _is_generic_vpn_adapter(adapter_name: str) -> bool:
    a_low = (adapter_name or "").strip().lower()
    if not a_low or any(excl in a_low for excl in _NON_VPN_ADAPTER_MARKERS):
        return False
    return any(m in a_low for m in _GENERIC_TUNNEL_ADAPTER_MARKERS)


def _extract_adapter_ips(addrs: List[Any]) -> List[str]:
    ips: List[str] = []
    for addr in addrs or ():
        fam = int(getattr(addr, "family", 0) or 0)
        raw = str(getattr(addr, "address", "") or "").split("%", 1)[0].strip()
        if not raw:
            continue
        try:
            ip_obj = ipaddress.ip_address(raw)
        except ValueError:
            continue
        if ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_unspecified:
            continue
        if fam in (2, 23, 30) or ip_obj.version in (4, 6):
            if raw not in ips:
                ips.append(raw)
    return ips


class VPNIntelEngine:
    """Thread-safe local VPN provider correlation engine with short-TTL caching."""

    def __init__(self, cache_ttl_sec: float = 4.0):
        self._lock = threading.RLock()
        self._cache_ttl = max(1.0, float(cache_ttl_sec))
        self._last_ts: float = 0.0
        self._status: Dict[str, Any] = dict(_EMPTY_STATUS)
        self._pid_to_provider: Dict[int, str] = {}
        self._gw_ip_to_provider: Dict[str, str] = {}
        self._provider_names: Dict[str, str] = {p["id"]: p["name"] for p in VPN_PROVIDERS}

    def get_status(self, force: bool = False) -> Dict[str, Any]:
        now = time.monotonic()
        with self._lock:
            if not force and self._last_ts > 0.0 and (now - self._last_ts) < self._cache_ttl:
                return dict(self._status)
        status, pid_map, gw_map = self._scan_local_vpn_state()
        with self._lock:
            self._last_ts = time.monotonic()
            self._status = status
            self._pid_to_provider = pid_map
            self._gw_ip_to_provider = gw_map
            return dict(status)

    def _scan_local_vpn_state(self) -> Tuple[Dict[str, Any], Dict[int, str], Dict[str, str]]:
        if not HAS_PSUTIL:
            return dict(_EMPTY_STATUS), {}, {}

        found: Dict[str, Dict[str, Any]] = {}
        tunnel_adapters: List[Dict[str, Any]] = []
        pid_to_provider: Dict[int, str] = {}
        gw_ip_to_provider: Dict[str, str] = {}

        def _ensure_entry(prov: Dict[str, Any]) -> Dict[str, Any]:
            pid_key = prov["id"]
            if pid_key not in found:
                found[pid_key] = {
                    "id": pid_key,
                    "name": prov["name"],
                    "category": prov["category"],
                    "protocol": prov["default_protocol"],
                    "tunnel_active": False,
                    "adapter_names": [],
                    "tunnel_ips": [],
                    "pids": [],
                    "processes": [],
                    "gateway_endpoints": [],
                }
            return found[pid_key]

        # 1. Inspect network adapters for UP VPN tunnels
        try:
            if_stats = psutil.net_if_stats() or {}
            if_addrs = psutil.net_if_addrs() or {}
            for name, st in if_stats.items():
                if not getattr(st, "isup", False):
                    continue
                if any(excl in name.lower() for excl in _NON_VPN_ADAPTER_MARKERS):
                    continue
                prov = _match_provider_for_adapter(name)
                if prov is None and _is_generic_vpn_adapter(name):
                    prov = {
                        "id": "generic_vpn",
                        "name": "VPN Tunnel",
                        "category": "Virtual Tunnel",
                        "default_protocol": "IKEv2 / SSTP / TUN",
                    }
                if prov is None:
                    continue
                ips = _extract_adapter_ips(if_addrs.get(name, []))
                # Ignore adapters with zero non-link-local IP assignment unless explicitly branded
                if not ips and prov["id"] == "generic_vpn":
                    continue
                entry = _ensure_entry(prov)
                entry["tunnel_active"] = True
                if name not in entry["adapter_names"]:
                    entry["adapter_names"].append(name)
                for ip in ips:
                    if ip not in entry["tunnel_ips"]:
                        entry["tunnel_ips"].append(ip)
                tunnel_adapters.append({
                    "name": name,
                    "provider_id": prov["id"],
                    "provider_name": prov["name"],
                    "ips": ips,
                })
        except Exception as exc:
            logger.debug(f"VPN adapter inspection notice: {exc}")

        # 2. Inspect running processes for recognized VPN clients/daemons
        try:
            for proc in psutil.process_iter(["pid", "name", "exe"]):
                try:
                    info = proc.info
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                pid = int(info.get("pid") or 0)
                if pid <= 4:
                    continue
                pname = str(info.get("name") or "")
                pexe = str(info.get("exe") or "")
                prov = _match_provider_for_process(pname, pexe)
                if prov is None:
                    continue
                entry = _ensure_entry(prov)
                if pid not in entry["pids"]:
                    entry["pids"].append(pid)
                p_low = pname.lower()
                if p_low and p_low not in entry["processes"]:
                    entry["processes"].append(p_low)
                pid_to_provider[pid] = prov["id"]
        except Exception as exc:
            logger.debug(f"VPN process inspection notice: {exc}")

        # 3. Correlate active VPN gateway remote IPs from sockets owned by detected VPN daemons
        if pid_to_provider:
            try:
                conns = get_shared_inet_connections(psutil, max_age_sec=1.5)
                for c in conns:
                    if not c.pid or c.pid not in pid_to_provider or not c.raddr:
                        continue
                    r_ip = str(getattr(c.raddr, "ip", "") or "")
                    r_port = int(getattr(c.raddr, "port", 0) or 0)
                    if not r_ip or r_port <= 0:
                        continue
                    if is_non_routable_or_critical_ip(r_ip, include_private=True):
                        continue
                    prov_id = pid_to_provider[c.pid]
                    entry = found.get(prov_id)
                    if entry is not None:
                        ep = f"{r_ip}:{r_port}"
                        if ep not in entry["gateway_endpoints"] and len(entry["gateway_endpoints"]) < 16:
                            entry["gateway_endpoints"].append(ep)
                        gw_ip_to_provider[r_ip] = prov_id
                        # Refine generic protocol label if live tunnel port tells us the exact protocol
                        if r_port == 51820 and "WireGuard" not in entry["protocol"] and "NordLynx" not in entry["protocol"]:
                            entry["protocol"] = f"{entry['protocol']} (WireGuard)"
                        elif r_port == 1194 and "OpenVPN" not in entry["protocol"]:
                            entry["protocol"] = "OpenVPN"
                        elif r_port in (500, 4500) and "IKEv2" not in entry["protocol"] and "IPsec" not in entry["protocol"]:
                            entry["protocol"] = "IKEv2 / IPsec"
            except Exception as exc:
                logger.debug(f"VPN socket correlation notice: {exc}")

        # Sort active tunnels first, then specific providers ahead of generic fallback
        providers_list = sorted(
            found.values(),
            key=lambda d: (
                0 if d["tunnel_active"] else 1,
                1 if d["id"] == "generic_vpn" else 0,
                -len(d["gateway_endpoints"]),
                d["name"],
            ),
        )

        # If a specific branded provider process is running AND a generic WinTUN adapter is UP,
        # correlate that generic tunnel adapter to the branded provider for crisp attribution.
        generic_entry = next((p for p in providers_list if p["id"] == "generic_vpn" and p["tunnel_active"]), None)
        branded_procs = [p for p in providers_list if p["id"] != "generic_vpn" and p["pids"]]
        if generic_entry and len(branded_procs) == 1:
            target = branded_procs[0]
            target["tunnel_active"] = True
            for an in generic_entry["adapter_names"]:
                if an not in target["adapter_names"]:
                    target["adapter_names"].append(an)
            for ip in generic_entry["tunnel_ips"]:
                if ip not in target["tunnel_ips"]:
                    target["tunnel_ips"].append(ip)
            providers_list = [p for p in providers_list if p["id"] != "generic_vpn"]
            for ta in tunnel_adapters:
                if ta["provider_id"] == "generic_vpn":
                    ta["provider_id"] = target["id"]
                    ta["provider_name"] = target["name"]

        active_providers = [p for p in providers_list if p["tunnel_active"]]
        is_active = bool(active_providers)
        state = "ACTIVE" if is_active else ("STANDBY" if providers_list else "INACTIVE")
        primary = active_providers[0] if active_providers else (providers_list[0] if providers_list else None)
        primary_name = str(primary["name"]) if primary else ""
        primary_proto = str(primary["protocol"]) if primary else ""
        gw_ips = sorted(gw_ip_to_provider.keys())

        if state == "ACTIVE":
            adp_s = primary["adapter_names"][0] if primary and primary["adapter_names"] else "tunnel"
            badge = f"VPN: {primary_name} ({adp_s})"
        elif state == "STANDBY":
            badge = f"VPN: {primary_name} (Standby)"
        else:
            badge = "VPN: Off (Direct)"

        status = {
            "active": is_active,
            "state": state,
            "primary_provider": primary_name,
            "primary_protocol": primary_proto,
            "providers": providers_list,
            "tunnel_adapters": tunnel_adapters,
            "gateway_ips": gw_ips,
            "vpn_pids": sorted(pid_to_provider.keys()),
            "summary_badge": badge,
            "checked_at": time.time(),
        }
        return status, pid_to_provider, gw_ip_to_provider

    def is_vpn_gateway_ip(self, ip_str: str) -> bool:
        clean = (ip_str or "").strip()
        if not clean:
            return False
        self.get_status(force=False)
        with self._lock:
            return clean in self._gw_ip_to_provider

    def is_vpn_process(self, pid: int = 0, process_name: str = "", exe_path: str = "") -> Tuple[bool, str]:
        """Returns (is_recognized_vpn_process, provider_name). Rejects staging-folder spoofs."""
        if exe_path and is_path_in_untrusted_staging_dir(exe_path):
            return False, ""
        if pid and pid > 4:
            self.get_status(force=False)
            with self._lock:
                prov_id = self._pid_to_provider.get(int(pid))
            if prov_id:
                return True, self._provider_names.get(prov_id, prov_id)
        prov = _match_provider_for_process(process_name, exe_path)
        if prov is not None:
            return True, prov["name"]
        return False, ""

    def correlate_socket(
        self,
        *,
        pid: int = 0,
        process_name: str = "",
        remote_ip: str = "",
        remote_port: int = 0,
        exe_path: str = "",
    ) -> Optional[Dict[str, str]]:
        """Tags a live socket if it belongs to a recognized VPN client or active VPN gateway."""
        st = self.get_status(force=False)
        if st["state"] == "INACTIVE" and not remote_ip:
            return None
        with self._lock:
            prov_id = self._pid_to_provider.get(int(pid or 0)) if pid else None
            gw_prov_id = self._gw_ip_to_provider.get(str(remote_ip or "").strip()) if remote_ip else None
        hit_id = prov_id or gw_prov_id
        if hit_id:
            prov_obj = _PROVIDER_BY_ID.get(hit_id) or {}
            role = "Tunnel Daemon" if prov_id else "VPN Gateway"
            return {
                "provider_id": hit_id,
                "provider_name": prov_obj.get("name", self._provider_names.get(hit_id, "VPN")),
                "protocol": str(prov_obj.get("default_protocol") or "VPN"),
                "role": role,
            }
        is_vp, vp_name = self.is_vpn_process(pid=0, process_name=process_name, exe_path=exe_path)
        if is_vp:
            return {
                "provider_id": vp_name.lower().replace(" ", "_"),
                "provider_name": vp_name,
                "protocol": "VPN",
                "role": "VPN Client",
            }
        return None


_vpn_singleton_lock = threading.Lock()
_vpn_singleton: Optional[VPNIntelEngine] = None


def get_vpn_intel() -> VPNIntelEngine:
    global _vpn_singleton
    if _vpn_singleton is not None:
        return _vpn_singleton
    with _vpn_singleton_lock:
        if _vpn_singleton is None:
            _vpn_singleton = VPNIntelEngine()
        return _vpn_singleton


def get_vpn_status(force: bool = False) -> Dict[str, Any]:
    return get_vpn_intel().get_status(force=force)


def is_active_vpn_gateway_ip(ip_str: str) -> bool:
    return get_vpn_intel().is_vpn_gateway_ip(ip_str)


def is_recognized_vpn_process(pid: int = 0, process_name: str = "", exe_path: str = "") -> Tuple[bool, str]:
    return get_vpn_intel().is_vpn_process(pid=pid, process_name=process_name, exe_path=exe_path)
