"""
Crazy Alchemy - Device Options & Windows 11 Maintenance Engine
Provides safe, auditable, non-destructive-by-default PC maintenance subsystems:
1. Temp & Junk File Cleaner (scan/preview + selective cleanup)
2. Windows 11 Optimizer (reversible registry/power/UI tweaks)
3. Conservative Registry Cleaner (automatic .reg backup & restore)
4. Secure DNS Manager (Cloudflare, Quad9, Google, Control D, OpenDNS, Comodo)
   with native Windows 11 DNS-over-HTTPS (DoH) and DNS-over-TLS (DoT) options
5. Windows Event Log Cleaner (selective or full channel clearing)
6. DISM / SFC / CHKDSK / Disk SMART / SSD TRIM streaming runner
7. Extra PC Maintenance (Startup Manager, Network Stack Repair, Windows Update
   Health & Cache Reset, System Restore Points, Hibernation & Icon Cache,
   System Health & Battery Report)
"""

from __future__ import annotations

import codecs
import concurrent.futures
import ctypes
import glob
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from backend.profiles_win import BACKUP_DIR, FirewallLogger
from backend.time_utils import local_now_iso

logger = logging.getLogger("crazyalchemy.device_options")

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)*$")
_SAFE_IFACE_RE = re.compile(r"^[^\"'`$;|&<>\r\n]{1,128}$")
_SAFE_LOG_RE = re.compile(r"^[^\"'`$;|&<>\r\n]{1,256}$")


def is_admin() -> bool:
    """Checks whether the current process has Administrator privileges."""
    if sys.platform != "win32":
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _ps_quote(val: str) -> str:
    return "'" + str(val).replace("'", "''") + "'"


def _resolve_system_exe(exe_name: str) -> str:
    """Resolves a Windows system executable, preferring Sysnative for 32-bit processes on 64-bit Windows."""
    if sys.platform != "win32" or os.path.isabs(exe_name):
        return exe_name
    win_root = os.environ.get("SystemRoot", r"C:\Windows")
    for sub in ("Sysnative", "System32", os.path.join("System32", "WindowsPowerShell", "v1.0")):
        cand = os.path.join(win_root, sub, exe_name)
        if os.path.isfile(cand):
            return cand
    return exe_name


def _get_windows_oem_encoding() -> str:
    """Returns the active Windows OEM console code page (e.g. cp437, cp850, cp852)."""
    if sys.platform == "win32":
        try:
            cp = int(ctypes.windll.kernel32.GetOEMCP())
            if cp > 0:
                return f"cp{cp}"
        except Exception:
            pass
    return "utf-8"


def _looks_like_utf16le(data: bytes, hint_utf16: bool = False) -> bool:
    """Detects un-BOMmed UTF-16LE output (such as sfc.exe) without causing byte-shift mojibake."""
    if not data:
        return False
    if data.startswith(b"\xff\xfe"):
        return True
    sample = data[:256]
    if len(sample) < 2 or b"\x00" not in sample:
        return False
    even_nulls = sum(1 for i in range(0, len(sample), 2) if sample[i] == 0)
    odd_nulls = sum(1 for i in range(1, len(sample), 2) if sample[i] == 0)
    if hint_utf16:
        return odd_nulls > even_nulls
    pairs = max(1, len(sample) // 2)
    return odd_nulls >= max(1, pairs // 3) and odd_nulls > even_nulls * 2


def _decode_line_bytes(data: bytes) -> str:
    """Decodes non-UTF-16 byte output as UTF-8 first, falling back to the Windows OEM code page."""
    if not data:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        pass
    oem = _get_windows_oem_encoding()
    try:
        return data.decode(oem, errors="replace")
    except LookupError:
        return data.decode("utf-8", errors="replace")


def _decode_process_output(data: bytes) -> str:
    """Decodes Windows CLI byte output cleanly (UTF-16LE/BE, UTF-8, or OEM code page)."""
    if not data:
        return ""
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", errors="replace")
    if data.startswith(b"\xff\xfe"):
        return data[2:].decode("utf-16-le", errors="replace")
    if data.startswith(b"\xfe\xff"):
        return data[2:].decode("utf-16-be", errors="replace")
    if _looks_like_utf16le(data):
        return data.decode("utf-16-le", errors="replace")
    return _decode_line_bytes(data)


def _run_hidden(args: List[str], timeout: int = 30) -> subprocess.CompletedProcess:
    """Executes a command completely hidden without spawning a console window or script files."""
    resolved = list(args)
    if resolved:
        resolved[0] = _resolve_system_exe(resolved[0])
    kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": False,
        "timeout": timeout,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = CREATE_NO_WINDOW
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        kwargs["startupinfo"] = si
    try:
        proc = subprocess.run(resolved, **kwargs)
        return subprocess.CompletedProcess(
            args=proc.args,
            returncode=proc.returncode,
            stdout=_decode_process_output(proc.stdout or b""),
            stderr=_decode_process_output(proc.stderr or b""),
        )
    except subprocess.TimeoutExpired:
        return subprocess.CompletedProcess(args=resolved, returncode=-1, stdout="", stderr="Command timed out.")
    except Exception as exc:
        return subprocess.CompletedProcess(args=resolved, returncode=-1, stdout="", stderr=str(exc))


_PS_UTF8_PREFIX = "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false); "


def _run_ps(command: str, timeout: int = 25) -> subprocess.CompletedProcess:
    return _run_hidden(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", _PS_UTF8_PREFIX + command],
        timeout=timeout,
    )


def format_bytes(num_bytes: int) -> str:
    val = float(max(0, int(num_bytes)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.0f} B" if unit == "B" else f"{val:.2f} {unit}"
        val /= 1024.0
    return f"{val:.2f} TB"


def get_windows_build_info() -> Dict[str, Any]:
    """Returns Windows version, build number, and whether native DoH/DoT are expected."""
    info = {
        "os_name": sys.platform,
        "display_version": "",
        "build": 0,
        "ubr": 0,
        "is_win11": False,
        "supports_doh": False,
        "supports_dot": False,
    }
    if sys.platform != "win32":
        return info
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            0,
            winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100),
        ) as k:
            def _q(name: str, default: Any = ""):
                try:
                    return winreg.QueryValueEx(k, name)[0]
                except OSError:
                    return default
            product = str(_q("ProductName", "Windows"))
            display_ver = str(_q("DisplayVersion", ""))
            build_str = str(_q("CurrentBuild", _q("CurrentBuildNumber", "0")))
            build = int(build_str) if build_str.isdigit() else 0
            ubr = int(_q("UBR", 0) or 0)
            if build >= 22000 and "Windows 10" in product:
                product = product.replace("Windows 10", "Windows 11")
            info.update({
                "os_name": f"{product} {display_ver}".strip(),
                "display_version": display_ver,
                "build": build,
                "ubr": ubr,
                "is_win11": build >= 22000,
                "supports_doh": build >= 22000,
                "supports_dot": build >= 22621,
            })
    except Exception:
        pass
    return info


# ══════════════════════════════════════════════════════════════════════
# 1. SECURE DNS PROVIDERS CATALOG (Cloudflare, Quad9, Google, Control D, OpenDNS, Comodo)
# ══════════════════════════════════════════════════════════════════════

SECURE_DNS_PROVIDERS: List[Dict[str, Any]] = [
    {
        "id": "cloudflare_standard",
        "vendor": "Cloudflare",
        "name": "Cloudflare DNS (1.1.1.1 — Standard)",
        "tier": "Fastest / Privacy",
        "filtering": "None (Unfiltered)",
        "ipv4": ["1.1.1.1", "1.0.0.1"],
        "ipv6": ["2606:4700:4700::1111", "2606:4700:4700::1001"],
        "doh_url": "https://cloudflare-dns.com/dns-query",
        "dot_host": "one.one.one.one",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Ultra-fast global anycast DNS with strict privacy commitments (no query logging for ads, logs purged within 24h) and DNSSEC validation. Best choice for speed and low gaming latency.",
    },
    {
        "id": "cloudflare_malware",
        "vendor": "Cloudflare",
        "name": "Cloudflare for Families (1.1.1.2 — Malware Blocking)",
        "tier": "Security + Speed",
        "filtering": "Blocks Malware & Phishing",
        "ipv4": ["1.1.1.2", "1.0.0.2"],
        "ipv6": ["2606:4700:4700::1112", "2606:4700:4700::1002"],
        "doh_url": "https://security.cloudflare-dns.com/dns-query",
        "dot_host": "security.cloudflare-dns.com",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "All the speed and privacy of Cloudflare 1.1.1.1, plus real-time blocking of known malware, phishing, and command-and-control domains at the DNS layer.",
    },
    {
        "id": "cloudflare_family",
        "vendor": "Cloudflare",
        "name": "Cloudflare for Families (1.1.1.3 — Malware + Adult)",
        "tier": "Family Safe",
        "filtering": "Malware + Adult Content",
        "ipv4": ["1.1.1.3", "1.0.0.3"],
        "ipv6": ["2606:4700:4700::1113", "2606:4700:4700::1003"],
        "doh_url": "https://family.cloudflare-dns.com/dns-query",
        "dot_host": "family.cloudflare-dns.com",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Blocks both malware/phishing domains and adult content while keeping Cloudflare's low-latency anycast routing and full DoH/DoT encryption.",
    },
    {
        "id": "quad9_secure",
        "vendor": "Quad9",
        "name": "Quad9 Secure (9.9.9.9 — Malware Blocking + DNSSEC)",
        "tier": "Security Nonprofit",
        "filtering": "Blocks Malware, Phishing & Spyware",
        "ipv4": ["9.9.9.9", "149.112.112.112"],
        "ipv6": ["2620:fe::fe", "2620:fe::9"],
        "doh_url": "https://dns.quad9.net/dns-query",
        "dot_host": "dns.quad9.net",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Swiss nonprofit DNS aggregator combining threat intelligence from 20+ security feeds. Blocks malicious domains automatically, enforces DNSSEC, and does not collect or sell personal IP data.",
    },
    {
        "id": "quad9_unsecured",
        "vendor": "Quad9",
        "name": "Quad9 Unfiltered (9.9.9.10 — Privacy Only)",
        "tier": "Privacy Nonprofit",
        "filtering": "None (No Blocking, No DNSSEC)",
        "ipv4": ["9.9.9.10", "149.112.112.10"],
        "ipv6": ["2620:fe::10", "2620:fe::fe:10"],
        "doh_url": "https://dns10.quad9.net/dns-query",
        "dot_host": "dns10.quad9.net",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": False,
        "description": "Uses Quad9's privacy-respecting Swiss nonprofit infrastructure without threat-feed blocking or DNSSEC validation. Useful when troubleshooting false-positive blocks.",
    },
    {
        "id": "google_dns",
        "vendor": "Google",
        "name": "Google Public DNS (8.8.8.8)",
        "tier": "Reliability / Global",
        "filtering": "None (Unfiltered)",
        "ipv4": ["8.8.8.8", "8.8.4.4"],
        "ipv6": ["2001:4860:4860::8888", "2001:4860:4860::8844"],
        "doh_url": "https://dns.google/dns-query",
        "dot_host": "dns.google",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Highly reliable, globally distributed resolver operated by Google with full DNSSEC, DoH, DoT, and IPv6 support. Does not filter domains; ideal for stability and compatibility.",
    },
    {
        "id": "controld_unfiltered",
        "vendor": "Control D",
        "name": "Control D Free (p0 — Unfiltered)",
        "tier": "Privacy / Modern",
        "filtering": "None (Unfiltered)",
        "ipv4": ["76.76.2.0", "76.76.10.0"],
        "ipv6": ["2606:1a40::", "2606:1a40:1::"],
        "doh_url": "https://freedns.controld.com/p0",
        "dot_host": "p0.freedns.controld.com",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Free public anycast DNS operated by Control D (Windscribe team). Zero filtering, privacy-focused, with modern DoH and DoT encryption across IPv4 and IPv6.",
    },
    {
        "id": "controld_malware",
        "vendor": "Control D",
        "name": "Control D Free (p1 — Malware Blocking)",
        "tier": "Security + Privacy",
        "filtering": "Blocks Malware & Phishing",
        "ipv4": ["76.76.2.1", "76.76.10.1"],
        "ipv6": ["2606:1a40::1", "2606:1a40:1::1"],
        "doh_url": "https://freedns.controld.com/p1",
        "dot_host": "p1.freedns.controld.com",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Blocks known malware, ransomware, and phishing domains at the resolver level with native DoH and DoT encryption and no account required.",
    },
    {
        "id": "controld_ads",
        "vendor": "Control D",
        "name": "Control D Free (p2 — Ads, Trackers & Malware)",
        "tier": "AdBlock + Security",
        "filtering": "Malware + Ads + Trackers",
        "ipv4": ["76.76.2.2", "76.76.10.2"],
        "ipv6": ["2606:1a40::2", "2606:1a40:1::2"],
        "doh_url": "https://freedns.controld.com/p2",
        "dot_host": "p2.freedns.controld.com",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "System-wide DNS-level blocking of ads, telemetry trackers, and malware across every app and browser, backed by DoH and DoT encryption.",
    },
    {
        "id": "controld_family",
        "vendor": "Control D",
        "name": "Control D Free (Family Friendly)",
        "tier": "Family Safe",
        "filtering": "Malware + Ads + Trackers + Adult",
        "ipv4": ["76.76.2.4", "76.76.10.4"],
        "ipv6": ["2606:1a40::4", "2606:1a40:1::4"],
        "doh_url": "https://freedns.controld.com/family",
        "dot_host": "family.freedns.controld.com",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Comprehensive protection blocking malware, ads, trackers, adult content, and drug/alcohol sites with native DoH and DoT.",
    },
    {
        "id": "opendns_home",
        "vendor": "OpenDNS",
        "name": "OpenDNS Home (Cisco — Phishing Protection)",
        "tier": "Enterprise Legacy",
        "filtering": "Blocks Phishing & Known Threats",
        "ipv4": ["208.67.222.222", "208.67.220.220"],
        "ipv6": ["2620:119:35::35", "2620:119:53::53"],
        "doh_url": "https://doh.opendns.com/dns-query",
        "dot_host": "dns.opendns.com",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Cisco's long-running secure DNS with built-in phishing protection, high availability, global anycast routing, and official DoH and DoT endpoints.",
    },
    {
        "id": "opendns_familyshield",
        "vendor": "OpenDNS",
        "name": "OpenDNS FamilyShield (Cisco — Adult + Phishing)",
        "tier": "Family Safe",
        "filtering": "Adult Content + Phishing",
        "ipv4": ["208.67.222.123", "208.67.220.123"],
        "ipv6": ["2620:119:35::123", "2620:119:53::123"],
        "doh_url": "https://doh.familyshield.opendns.com/dns-query",
        "dot_host": "familyshield.opendns.com",
        "supports_doh": True,
        "supports_dot": True,
        "dnssec": True,
        "description": "Pre-configured Cisco OpenDNS resolver that automatically blocks adult websites and phishing domains with zero account setup, supporting both DoH and DoT.",
    },
    {
        "id": "comodo_secure",
        "vendor": "Comodo",
        "name": "Comodo Secure DNS (Threat Blocking)",
        "tier": "Security (Legacy UDP/TCP)",
        "filtering": "Blocks Malware, Phishing & Botnets",
        "ipv4": ["8.26.56.26", "8.20.247.20"],
        "ipv6": [],
        "doh_url": "",
        "dot_host": "",
        "supports_doh": False,
        "supports_dot": False,
        "dnssec": False,
        "description": "Comodo's free security-focused anycast DNS blocking malware, phishing, and spyware sites. Note: Comodo's free public tier only supports standard IPv4 UDP/TCP port 53 (no official public IPv6, DoH, or DoT endpoints).",
    },
]

_DNS_PROVIDER_MAP = {p["id"]: p for p in SECURE_DNS_PROVIDERS}


def get_dns_provider(provider_id: str) -> Optional[Dict[str, Any]]:
    return _DNS_PROVIDER_MAP.get(provider_id)


def _validate_ip_list(ips: Sequence[str], version: int) -> List[str]:
    valid: List[str] = []
    for raw in ips:
        clean = str(raw or "").strip()
        if not clean:
            continue
        addr = ipaddress.ip_address(clean)
        if addr.version != version:
            raise ValueError(f"Expected IPv{version} address, got {clean!r}")
        valid.append(str(addr))
    return valid


def _validate_doh_url(url: str) -> str:
    clean = str(url or "").strip()
    if not clean:
        return ""
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() != "https" or not parsed.netloc or any(ch.isspace() for ch in clean):
        raise ValueError(f"Invalid DoH HTTPS URL: {clean!r}")
    return clean


def _validate_dot_host(host: str) -> str:
    clean = str(host or "").strip()
    if not clean:
        return ""
    if not _HOSTNAME_RE.match(clean):
        raise ValueError(f"Invalid DoT hostname: {clean!r}")
    return clean


def get_network_adapters() -> List[Dict[str, Any]]:
    """Lists active/available network adapters and their current DNS configuration."""
    if sys.platform != "win32":
        return []
    ps_cmd = (
        "$adapters = Get-NetAdapter -ErrorAction SilentlyContinue | "
        "Where-Object { $_.Status -ne 'Not Present' } | Sort-Object Status, Name; "
        "$out = @(); "
        "foreach ($a in $adapters) { "
        "$d4 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses; "
        "$d6 = (Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue).ServerAddresses; "
        "$out += [PSCustomObject]@{ "
        "Name=$a.Name; Description=$a.InterfaceDescription; Status=$a.Status; "
        "Index=$a.ifIndex; LinkSpeed=$a.LinkSpeed; "
        "DnsIPv4=@($d4); DnsIPv6=@($d6) "
        "} }; "
        "$out | ConvertTo-Json -Depth 4 -Compress"
    )
    res = _run_ps(ps_cmd, timeout=15)
    if res.returncode == 0 and res.stdout.strip():
        try:
            data = json.loads(res.stdout.strip())
            if isinstance(data, dict):
                data = [data]
            return [
                {
                    "name": str(item.get("Name", "")),
                    "description": str(item.get("Description", "")),
                    "status": str(item.get("Status", "")),
                    "index": int(item.get("Index", 0) or 0),
                    "link_speed": str(item.get("LinkSpeed", "")),
                    "dns_ipv4": [str(x) for x in (item.get("DnsIPv4") or []) if x],
                    "dns_ipv6": [str(x) for x in (item.get("DnsIPv6") or []) if x],
                }
                for item in data
                if item.get("Name")
            ]
        except Exception as exc:
            logger.debug(f"Adapter JSON parse notice: {exc}")

    # Lightweight fallback using psutil when CIM/PowerShell is unavailable
    adapters: List[Dict[str, Any]] = []
    try:
        import psutil
        stats = psutil.net_if_stats()
        for name, st in sorted(stats.items()):
            if "loopback" in name.lower():
                continue
            adapters.append({
                "name": name,
                "description": name,
                "status": "Up" if st.isup else "Disconnected",
                "index": 0,
                "link_speed": f"{st.speed} Mbps" if st.speed else "",
                "dns_ipv4": [],
                "dns_ipv6": [],
            })
    except Exception:
        pass
    return adapters


def get_dns_encryption_status() -> Dict[str, Any]:
    """Reads configured Windows DoH server templates and global DoT setting."""
    status: Dict[str, Any] = {"doh_servers": [], "dot_global": "unknown", "raw_encryption": ""}
    if sys.platform != "win32":
        return status
    res = _run_ps(
        "Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue | "
        "Select-Object ServerAddress,DohTemplate,AutoUpgrade,AllowFallbackToUdp | "
        "ConvertTo-Json -Compress",
        timeout=12,
    )
    if res.returncode == 0 and res.stdout.strip():
        try:
            data = json.loads(res.stdout.strip())
            if isinstance(data, dict):
                data = [data]
            status["doh_servers"] = data
        except Exception:
            pass
    dot_res = _run_hidden(["netsh", "dnsclient", "show", "global"], timeout=10)
    if dot_res.returncode == 0:
        out = dot_res.stdout
        status["raw_encryption"] = out.strip()
        m = re.search(r"DoT[^:\r\n]*:\s*(\S+)", out, re.IGNORECASE)
        if m:
            status["dot_global"] = m.group(1).lower()
    return status


def apply_secure_dns(
    adapter_name: str,
    provider_id: str,
    *,
    enable_doh: bool = True,
    enable_dot: bool = False,
    allow_udp_fallback: bool = True,
    enable_ipv6: bool = True,
    custom_ipv4: Optional[Sequence[str]] = None,
    custom_ipv6: Optional[Sequence[str]] = None,
    custom_doh_url: str = "",
    custom_dot_host: str = "",
) -> Tuple[bool, str]:
    """Applies a Secure DNS preset or custom resolver with optional DoH and DoT encryption."""
    if sys.platform != "win32":
        return False, "Secure DNS configuration is supported on Windows only."
    adapter = str(adapter_name or "").strip()
    if not adapter or not _SAFE_IFACE_RE.match(adapter):
        return False, "Please select a valid network adapter."

    if provider_id == "custom":
        try:
            ipv4 = _validate_ip_list(custom_ipv4 or [], 4)
            ipv6 = _validate_ip_list(custom_ipv6 or [], 6) if enable_ipv6 else []
            if not ipv4 and not ipv6:
                return False, "Enter at least one valid IPv4 or IPv6 DNS server address."
            doh_url = _validate_doh_url(custom_doh_url) if enable_doh else ""
            dot_host = _validate_dot_host(custom_dot_host) if enable_dot else ""
        except ValueError as exc:
            return False, str(exc)
        label = "Custom DNS"
        supports_doh = bool(doh_url)
        supports_dot = bool(dot_host)
    else:
        prov = get_dns_provider(provider_id)
        if not prov:
            return False, f"Unknown DNS provider: {provider_id}"
        ipv4 = _validate_ip_list(prov["ipv4"], 4)
        ipv6 = _validate_ip_list(prov["ipv6"], 6) if enable_ipv6 else []
        doh_url = prov["doh_url"] if (enable_doh and prov["supports_doh"]) else ""
        dot_host = prov["dot_host"] if (enable_dot and prov["supports_dot"]) else ""
        label = prov["name"]
        supports_doh = bool(prov["supports_doh"])
        supports_dot = bool(prov["supports_dot"])

    all_ips = ipv4 + ipv6
    notes: List[str] = []

    # 1. Register DoH templates (Windows 11 native cmdlets)
    doh_ok = True
    if enable_doh and doh_url:
        fb_ps = "$true" if allow_udp_fallback else "$false"
        for ip in all_ips:
            cmd = (
                f"$ip={_ps_quote(ip)}; $tpl={_ps_quote(doh_url)}; "
                f"if (Get-DnsClientDohServerAddress -ServerAddress $ip -ErrorAction SilentlyContinue) {{ "
                f"Set-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $tpl -AutoUpgrade $true -AllowFallbackToUdp {fb_ps} -ErrorAction Stop "
                f"}} else {{ "
                f"Add-DnsClientDohServerAddress -ServerAddress $ip -DohTemplate $tpl -AutoUpgrade $true -AllowFallbackToUdp {fb_ps} -ErrorAction Stop "
                f"}}"
            )
            r = _run_ps(cmd, timeout=12)
            if r.returncode != 0:
                doh_ok = False
                notes.append(f"DoH ({ip}): {(r.stderr or r.stdout).strip()[:120]}")
        if doh_ok:
            notes.append(f"DoH enabled ({doh_url})")
    elif enable_doh and not supports_doh:
        notes.append("DoH not offered by this provider (standard UDP/TCP 53 used).")

    # 2. Configure DoT (DNS-over-TLS, TCP/853) via netsh dnsclient when requested and supported
    if enable_dot and dot_host:
        g_res = _run_hidden(["netsh", "dnsclient", "add", "global", "dot=yes"], timeout=10)
        dot_all_ok = (g_res.returncode == 0)
        if not dot_all_ok:
            # Try setting global parameter if syntax expects set global
            g_res2 = _run_hidden(["netsh", "dnsclient", "set", "global", "dot=yes"], timeout=10)
            dot_all_ok = (g_res2.returncode == 0)
        udp_fb = "yes" if allow_udp_fallback else "no"
        dot_errs: List[str] = []
        for ip in all_ips:
            er = _run_hidden(
                [
                    "netsh", "dnsclient", "add", "encryption",
                    f"server={ip}",
                    f"dothost={dot_host}",
                    "autoupgrade=yes",
                    f"udpfallback={udp_fb}",
                ],
                timeout=10,
            )
            if er.returncode != 0:
                # Try updating existing encryption entry if already present
                er2 = _run_hidden(
                    [
                        "netsh", "dnsclient", "set", "encryption",
                        f"server={ip}",
                        f"dothost={dot_host}",
                        "autoupgrade=yes",
                        f"udpfallback={udp_fb}",
                    ],
                    timeout=10,
                )
                if er2.returncode != 0:
                    dot_all_ok = False
                    msg = (er2.stderr or er2.stdout or er.stderr or er.stdout).strip()
                    if msg:
                        dot_errs.append(f"{ip}: {msg[:100]}")
        if dot_all_ok:
            notes.append(f"DoT (TLS port 853) enabled ({dot_host})")
        else:
            notes.append(
                "DoT could not be enabled natively on this Windows build"
                + (f" ({'; '.join(dot_errs[:2])})" if dot_errs else "")
                + (". DoH remains active." if (enable_doh and doh_ok and doh_url) else ".")
            )
    elif enable_dot and not supports_dot:
        notes.append("DoT (TLS) not offered by this provider.")

    # 3. Assign server addresses on the selected adapter
    ip_arr = ", ".join(_ps_quote(ip) for ip in all_ips)
    set_cmd = f"Set-DnsClientServerAddress -InterfaceAlias {_ps_quote(adapter)} -ServerAddresses @({ip_arr}) -ErrorAction Stop"
    set_res = _run_ps(set_cmd, timeout=15)
    if set_res.returncode != 0:
        err = (set_res.stderr or set_res.stdout).strip()
        return False, f"Failed to set DNS on '{adapter}': {err or 'Administrator privileges required.'}"

    # 4. Flush DNS cache so changes take effect immediately
    flush_dns_cache()
    summary = f"Applied {label} ({', '.join(all_ips)}) to '{adapter}'."
    if notes:
        summary += " " + " | ".join(notes)
    return True, summary


def reset_dns_to_dhcp(adapter_name: str) -> Tuple[bool, str]:
    """Resets DNS server assignment on the chosen adapter back to automatic (DHCP)."""
    if sys.platform != "win32":
        return False, "Supported on Windows only."
    adapter = str(adapter_name or "").strip()
    if not adapter or not _SAFE_IFACE_RE.match(adapter):
        return False, "Please select a valid network adapter."
    r = _run_ps(
        f"Set-DnsClientServerAddress -InterfaceAlias {_ps_quote(adapter)} -ResetServerAddresses -ErrorAction Stop",
        timeout=15,
    )
    if r.returncode != 0:
        err = (r.stderr or r.stdout).strip()
        return False, f"Failed to reset DNS on '{adapter}': {err or 'Administrator privileges required.'}"
    flush_dns_cache()
    return True, f"DNS on '{adapter}' reset to Automatic (DHCP) and DNS cache flushed."


def flush_dns_cache() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Supported on Windows only."
    r = _run_hidden(["ipconfig.exe", "/flushdns"], timeout=10)
    if r.returncode == 0:
        return True, (r.stdout or "DNS Resolver Cache flushed.").strip()
    return False, (r.stderr or r.stdout or "Failed to flush DNS cache.").strip()


def _normalize_ip_for_compare(ip_str: str) -> str:
    clean = str(ip_str or "").strip().lower()
    if not clean:
        return ""
    try:
        return str(ipaddress.ip_address(clean))
    except ValueError:
        return clean


def get_expected_dns_ips(cfg: Dict[str, Any]) -> Tuple[List[str], List[str]]:
    """Returns validated (ipv4_list, ipv6_list) expected for a saved secure_dns_config dict."""
    if not isinstance(cfg, dict):
        return [], []
    pid = str(cfg.get("provider_id") or "").strip()
    enable_ipv6 = bool(cfg.get("enable_ipv6", True))
    if pid == "custom":
        ipv4 = _validate_ip_list(cfg.get("custom_ipv4") or [], 4)
        ipv6 = _validate_ip_list(cfg.get("custom_ipv6") or [], 6) if enable_ipv6 else []
        return ipv4, ipv6
    prov = get_dns_provider(pid)
    if not prov:
        return [], []
    ipv4 = _validate_ip_list(prov.get("ipv4") or [], 4)
    ipv6 = _validate_ip_list(prov.get("ipv6") or [], 6) if enable_ipv6 else []
    return ipv4, ipv6


def _match_saved_adapter(adapters: Sequence[Dict[str, Any]], saved_name: str, saved_desc: str = "") -> Optional[Dict[str, Any]]:
    """Matches a saved adapter by exact alias (case-insensitive), falling back to interface description."""
    target_name = str(saved_name or "").strip().lower()
    target_desc = str(saved_desc or "").strip().lower()
    for a in adapters or ():
        if str(a.get("name") or "").strip().lower() == target_name and target_name:
            return a
    if target_desc:
        for a in adapters or ():
            if str(a.get("description") or "").strip().lower() == target_desc:
                return a
    return None


def _adapter_matches_expected_dns(adapter: Dict[str, Any], expected_v4: Sequence[str], expected_v6: Sequence[str]) -> bool:
    """Checks whether the live adapter already has the saved DNS servers configured."""
    cur_v4 = [_normalize_ip_for_compare(x) for x in (adapter.get("dns_ipv4") or []) if x]
    exp_v4 = [_normalize_ip_for_compare(x) for x in (expected_v4 or []) if x]
    if exp_v4 and cur_v4 != exp_v4:
        return False
    cur_v6 = [_normalize_ip_for_compare(x) for x in (adapter.get("dns_ipv6") or []) if x]
    exp_v6 = [_normalize_ip_for_compare(x) for x in (expected_v6 or []) if x]
    if exp_v6 and cur_v6 != exp_v6:
        return False
    return bool(exp_v4 or exp_v6)


def restore_saved_secure_dns(
    profiles_mgr: Any,
    fw_logger: Any = None,
    *,
    force: bool = False,
) -> Tuple[bool, str]:
    """
    Checks persisted `secure_dns_config` in `profiles_mgr` and re-applies it on startup/reboot
    whenever Windows DHCP, Wi-Fi reconnect, or an update reset the adapter's DNS servers.
    """
    if sys.platform != "win32":
        return False, "Supported on Windows only."
    if profiles_mgr is None or not hasattr(profiles_mgr, "get_setting"):
        return False, "Profile manager unavailable."

    cfg = profiles_mgr.get_setting("secure_dns_config", None)
    if not isinstance(cfg, dict) or not cfg.get("enabled") or not cfg.get("persist_on_reboot", True):
        return False, "No persistent Secure DNS configuration enabled."

    saved_name = str(cfg.get("adapter_name") or "").strip()
    saved_desc = str(cfg.get("adapter_description") or "").strip()
    pid = str(cfg.get("provider_id") or "").strip()
    if not saved_name and not saved_desc:
        return False, "Saved Secure DNS config is missing adapter identity."

    try:
        exp_v4, exp_v6 = get_expected_dns_ips(cfg)
    except ValueError as exc:
        return False, f"Invalid saved Secure DNS config: {exc}"
    if not exp_v4 and not exp_v6:
        return False, "Saved Secure DNS config has no valid DNS servers."

    adapters = get_network_adapters()
    matched = _match_saved_adapter(adapters, saved_name, saved_desc)
    if matched is None:
        msg = f"Saved DNS adapter '{saved_name or saved_desc}' not currently present; skipping restore."
        logger.debug(msg)
        return False, msg

    eff_adapter = str(matched.get("name") or saved_name).strip()
    if not force and _adapter_matches_expected_dns(matched, exp_v4, exp_v6):
        return True, f"Saved Secure DNS already active on '{eff_adapter}'."

    ok, msg = apply_secure_dns(
        eff_adapter,
        pid,
        enable_doh=bool(cfg.get("enable_doh", True)),
        enable_dot=bool(cfg.get("enable_dot", False)),
        allow_udp_fallback=bool(cfg.get("allow_udp_fallback", True)),
        enable_ipv6=bool(cfg.get("enable_ipv6", True)),
        custom_ipv4=cfg.get("custom_ipv4") or [],
        custom_ipv6=cfg.get("custom_ipv6") or [],
        custom_doh_url=str(cfg.get("custom_doh_url") or ""),
        custom_dot_host=str(cfg.get("custom_dot_host") or ""),
    )
    if ok:
        restored_msg = f"Restored saved Secure DNS after reboot/drift: {msg}"
        logger.info(restored_msg)
        if fw_logger is not None and hasattr(fw_logger, "log_event"):
            try:
                fw_logger.log_event("device_dns_restored", "info", restored_msg)
            except Exception:
                pass
        return True, restored_msg

    logger.warning(f"Failed to restore saved Secure DNS on '{eff_adapter}': {msg}")
    if fw_logger is not None and hasattr(fw_logger, "log_event"):
        try:
            fw_logger.log_event("device_dns_restore_failed", "warning", f"Could not restore saved DNS on '{eff_adapter}': {msg}")
        except Exception:
            pass
    return False, msg


def measure_dns_latency(provider: Dict[str, Any], timeout: float = 1.5) -> Dict[str, Any]:
    """Measures TCP connect latency (ms) to port 53, 853 (DoT), and 443 (DoH) for a DNS provider."""
    ips = provider.get("ipv4") or []
    result: Dict[str, Any] = {"id": provider["id"], "udp53_tcp_ms": None, "dot_ms": None, "doh_ms": None}
    if not ips:
        return result
    target_ip = ips[0]

    def _probe(host: str, port: int) -> Optional[float]:
        t0 = time.perf_counter()
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return round((time.perf_counter() - t0) * 1000.0, 1)
        except OSError:
            return None

    result["udp53_tcp_ms"] = _probe(target_ip, 53)
    if provider.get("supports_dot") and provider.get("dot_host"):
        result["dot_ms"] = _probe(target_ip, 853)
    if provider.get("supports_doh") and provider.get("doh_url"):
        result["doh_ms"] = _probe(target_ip, 443)
    return result


def benchmark_all_dns_providers(timeout: float = 1.2) -> Dict[str, Dict[str, Any]]:
    results: Dict[str, Dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = {ex.submit(measure_dns_latency, p, timeout): p["id"] for p in SECURE_DNS_PROVIDERS}
        for fut in concurrent.futures.as_completed(futs):
            pid = futs[fut]
            try:
                results[pid] = fut.result()
            except Exception:
                results[pid] = {"id": pid, "udp53_tcp_ms": None, "dot_ms": None, "doh_ms": None}
    return results


# ══════════════════════════════════════════════════════════════════════
# 2. TEMP & JUNK FILE CLEANER
# ══════════════════════════════════════════════════════════════════════

def _iter_temp_category_targets() -> List[Dict[str, Any]]:
    local = os.environ.get("LOCALAPPDATA", "")
    win = os.environ.get("SystemRoot", r"C:\Windows")
    temp = os.environ.get("TEMP", "")
    prog_data = os.environ.get("ProgramData", r"C:\ProgramData")
    cats = [
        {
            "id": "user_temp",
            "name": "User Temporary Files (%TEMP%)",
            "default": True,
            "description": "Old installer leftovers, unpack buffers, and temporary app files in your user Temp folder.",
            "paths": [p for p in dict.fromkeys([temp, os.path.join(local, "Temp") if local else ""]) if p],
            "patterns": [],
            "special": "",
        },
        {
            "id": "win_temp",
            "name": "Windows System Temp",
            "default": True,
            "description": "System-level temporary files stored inside C:\\Windows\\Temp.",
            "paths": [os.path.join(win, "Temp")],
            "patterns": [],
            "special": "",
        },
        {
            "id": "explorer_cache",
            "name": "Thumbnail & Icon Cache",
            "default": True,
            "description": "Stale Windows Explorer thumbnail and icon database caches (rebuilt automatically as needed).",
            "paths": [],
            "patterns": [
                os.path.join(local, "Microsoft", "Windows", "Explorer", "thumbcache_*.db"),
                os.path.join(local, "Microsoft", "Windows", "Explorer", "iconcache_*.db"),
            ] if local else [],
            "special": "",
        },
        {
            "id": "shader_cache",
            "name": "DirectX & GPU Shader Caches",
            "default": True,
            "description": "Compiled shader caches (DirectX, NVIDIA, AMD). Safe to clear when troubleshooting glitches or freeing disk space.",
            "paths": [
                p for p in [
                    os.path.join(local, "D3DSCache") if local else "",
                    os.path.join(local, "NVIDIA", "DXCache") if local else "",
                    os.path.join(local, "NVIDIA", "GLCache") if local else "",
                    os.path.join(local, "AMD", "DxCache") if local else "",
                    os.path.join(local, "AMD", "GLCache") if local else "",
                ] if p
            ],
            "patterns": [],
            "special": "",
        },
        {
            "id": "crash_dumps",
            "name": "Crash Dumps & Error Reports (WER)",
            "default": True,
            "description": "Old minidumps, user-mode CrashDumps, and Windows Error Reporting archives.",
            "paths": [
                p for p in [
                    os.path.join(local, "CrashDumps") if local else "",
                    os.path.join(win, "Minidump"),
                    os.path.join(prog_data, "Microsoft", "Windows", "WER", "ReportArchive"),
                    os.path.join(prog_data, "Microsoft", "Windows", "WER", "ReportQueue"),
                    os.path.join(local, "Microsoft", "Windows", "WER", "ReportArchive") if local else "",
                    os.path.join(local, "Microsoft", "Windows", "WER", "ReportQueue") if local else "",
                ] if p
            ],
            "patterns": [os.path.join(win, "MEMORY.DMP")],
            "special": "",
        },
        {
            "id": "browser_cache",
            "name": "Web Browser Caches (Cache Only)",
            "default": False,
            "description": "Clears cached images/scripts in Chrome, Edge, and Brave only. Never touches passwords, cookies, history, or bookmarks.",
            "paths": [
                p for p in [
                    os.path.join(local, "Google", "Chrome", "User Data", "Default", "Cache", "Cache_Data") if local else "",
                    os.path.join(local, "Google", "Chrome", "User Data", "Default", "Code Cache") if local else "",
                    os.path.join(local, "Microsoft", "Edge", "User Data", "Default", "Cache", "Cache_Data") if local else "",
                    os.path.join(local, "Microsoft", "Edge", "User Data", "Default", "Code Cache") if local else "",
                    os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Cache", "Cache_Data") if local else "",
                    os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data", "Default", "Code Cache") if local else "",
                ] if p
            ],
            "patterns": [],
            "special": "",
        },
        {
            "id": "wu_cache",
            "name": "Windows Update Download Cache",
            "default": False,
            "description": "Downloaded update staging files in SoftwareDistribution\\Download (temporarily stops wuauserv if needed).",
            "paths": [os.path.join(win, "SoftwareDistribution", "Download")],
            "patterns": [],
            "special": "wu_service",
        },
        {
            "id": "delivery_opt",
            "name": "Delivery Optimization Cache",
            "default": True,
            "description": "Cached Windows Update & Store delivery optimization peer chunks.",
            "paths": [os.path.join(win, "SoftwareDistribution", "DeliveryOptimization")],
            "patterns": [],
            "special": "",
        },
        {
            "id": "prefetch",
            "name": "Windows Prefetch Files",
            "default": False,
            "description": "Application launch prefetch traces (optional; Windows rebuilds these automatically on subsequent launches).",
            "paths": [os.path.join(win, "Prefetch")],
            "patterns": [],
            "special": "",
        },
        {
            "id": "recycle_bin",
            "name": "Recycle Bin",
            "default": False,
            "description": "Permanently empties files waiting inside the Windows Recycle Bin on all drives.",
            "paths": [],
            "patterns": [],
            "special": "recycle_bin",
        },
    ]
    return cats


def _scan_dir_size_and_files(root_dir: str, cancel_event: Optional[threading.Event] = None) -> Tuple[int, int]:
    """Fast recursive directory size/count scanner using os.scandir() (avoids per-file lstat syscalls on NTFS)."""
    total_bytes = 0
    file_count = 0
    if not root_dir or not os.path.isdir(root_dir):
        return 0, 0
    stack = [root_dir]
    while stack:
        if cancel_event and cancel_event.is_set():
            break
        cur_dir = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                for entry in it:
                    if cancel_event and cancel_event.is_set():
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            if hasattr(os.path, "isjunction") and os.path.isjunction(entry.path):
                                continue
                            stack.append(entry.path)
                        else:
                            total_bytes += int(entry.stat(follow_symlinks=False).st_size)
                            file_count += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total_bytes, file_count


def _get_recycle_bin_stats() -> Tuple[int, int]:
    if sys.platform != "win32":
        return 0, 0
    # Native Shell32 SHQueryRecycleBinW (<1ms, zero PowerShell spawn)
    try:
        import ctypes
        from ctypes import wintypes

        class _SHQUERYRBINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("i64Size", ctypes.c_longlong),
                ("i64NumItems", ctypes.c_longlong),
            ]

        info = _SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(_SHQUERYRBINFO)
        hr = ctypes.windll.shell32.SHQueryRecycleBinW(None, ctypes.byref(info))
        if hr == 0:
            return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))
    except Exception:
        pass
    cmd = (
        "$sh = New-Object -ComObject Shell.Application; "
        "$rb = $sh.Namespace(10); "
        "$items = @($rb.Items()); "
        "$sz = ($items | Measure-Object -Property Size -Sum).Sum; "
        "if (-not $sz) { $sz = 0 }; "
        "Write-Output \"$($items.Count)|$([int64]$sz)\""
    )
    r = _run_ps(cmd, timeout=12)
    if r.returncode == 0 and "|" in r.stdout:
        parts = r.stdout.strip().splitlines()[-1].split("|", 1)
        try:
            return int(parts[1]), int(parts[0])
        except ValueError:
            pass
    return 0, 0


def scan_temp_categories(cancel_event: Optional[threading.Event] = None) -> List[Dict[str, Any]]:
    """Scans all safe junk/temp categories and returns size & item counts without deleting anything."""
    results: List[Dict[str, Any]] = []
    for cat in _iter_temp_category_targets():
        if cancel_event and cancel_event.is_set():
            break
        total_b = 0
        count = 0
        if cat["special"] == "recycle_bin":
            total_b, count = _get_recycle_bin_stats()
        else:
            for d in cat["paths"]:
                b, c = _scan_dir_size_and_files(d, cancel_event)
                total_b += b
                count += c
            for pat in cat["patterns"]:
                for fp in glob.glob(pat):
                    if os.path.isfile(fp):
                        try:
                            total_b += int(os.lstat(fp).st_size)
                            count += 1
                        except OSError:
                            continue
        results.append({
            **cat,
            "bytes": total_b,
            "size_label": format_bytes(total_b),
            "file_count": count,
        })
    return results


def _clean_directory_contents(root_dir: str, cancel_event: Optional[threading.Event] = None) -> Tuple[int, int, int]:
    """Removes files and empty subdirectories inside root_dir without deleting root_dir itself."""
    freed = 0
    deleted = 0
    skipped = 0
    if not root_dir or not os.path.isdir(root_dir):
        return 0, 0, 0
    for dirpath, dirnames, filenames in os.walk(root_dir, topdown=False):
        if cancel_event and cancel_event.is_set():
            break
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            try:
                sz = int(os.lstat(fp).st_size)
            except OSError:
                sz = 0
            try:
                os.unlink(fp)
                freed += sz
                deleted += 1
            except OSError:
                skipped += 1
        if os.path.normcase(os.path.normpath(dirpath)) != os.path.normcase(os.path.normpath(root_dir)):
            try:
                os.rmdir(dirpath)
            except OSError:
                pass
    return freed, deleted, skipped


def clean_temp_categories(
    selected_ids: Sequence[str],
    progress_cb: Optional[Callable[[str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Cleans selected temp/junk categories, skipping locked files gracefully."""
    selected = set(selected_ids)
    total_freed = 0
    total_deleted = 0
    total_skipped = 0
    details: List[str] = []

    for cat in _iter_temp_category_targets():
        if cancel_event and cancel_event.is_set():
            break
        if cat["id"] not in selected:
            continue
        if progress_cb:
            progress_cb(f"Cleaning: {cat['name']}...")

        if cat["special"] == "recycle_bin":
            b_before, c_before = _get_recycle_bin_stats()
            r = _run_ps("Clear-RecycleBin -Force -ErrorAction SilentlyContinue", timeout=20)
            if r.returncode == 0:
                total_freed += b_before
                total_deleted += c_before
                details.append(f"{cat['name']}: emptied ({format_bytes(b_before)}, {c_before} items)")
            else:
                details.append(f"{cat['name']}: could not empty completely ({(r.stderr or '').strip()[:80]})")
            continue

        wu_stopped = False
        if cat["special"] == "wu_service" and sys.platform == "win32":
            sr = _run_hidden(["net", "stop", "wuauserv"], timeout=20)
            wu_stopped = (sr.returncode == 0)

        try:
            cat_freed = 0
            cat_del = 0
            cat_skip = 0
            for d in cat["paths"]:
                f_b, d_c, s_c = _clean_directory_contents(d, cancel_event)
                cat_freed += f_b
                cat_del += d_c
                cat_skip += s_c
            for pat in cat["patterns"]:
                for fp in glob.glob(pat):
                    if os.path.isfile(fp):
                        try:
                            sz = int(os.lstat(fp).st_size)
                            os.unlink(fp)
                            cat_freed += sz
                            cat_del += 1
                        except OSError:
                            cat_skip += 1
            total_freed += cat_freed
            total_deleted += cat_del
            total_skipped += cat_skip
            msg = f"{cat['name']}: freed {format_bytes(cat_freed)} ({cat_del} deleted"
            if cat_skip:
                msg += f", {cat_skip} locked/skipped"
            msg += ")"
            details.append(msg)
        finally:
            if wu_stopped:
                _run_hidden(["net", "start", "wuauserv"], timeout=20)

    return {
        "freed_bytes": total_freed,
        "freed_label": format_bytes(total_freed),
        "deleted_files": total_deleted,
        "skipped_files": total_skipped,
        "details": details,
    }


# ══════════════════════════════════════════════════════════════════════
# 3. WINDOWS 11 OPTIMIZER (Reversible, Safe Registry & Power Tweaks)
# ══════════════════════════════════════════════════════════════════════

def _reg_read(hive_name: str, subkey: str, value_name: str) -> Optional[Any]:
    if sys.platform != "win32":
        return None
    import winreg
    hive = winreg.HKEY_LOCAL_MACHINE if hive_name == "HKLM" else winreg.HKEY_CURRENT_USER
    try:
        access = winreg.KEY_READ | (getattr(winreg, "KEY_WOW64_64KEY", 0x0100) if hive_name == "HKLM" else 0)
        with winreg.OpenKey(hive, subkey, 0, access) as k:
            val, _ = winreg.QueryValueEx(k, value_name)
            return val
    except OSError:
        return None


def _reg_write(hive_name: str, subkey: str, value_name: str, value: Any, reg_type_name: str = "DWORD") -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only"
    import winreg
    hive = winreg.HKEY_LOCAL_MACHINE if hive_name == "HKLM" else winreg.HKEY_CURRENT_USER
    reg_type = winreg.REG_DWORD if reg_type_name == "DWORD" else winreg.REG_SZ
    try:
        access = winreg.KEY_SET_VALUE | winreg.KEY_CREATE_SUB_KEY | (
            getattr(winreg, "KEY_WOW64_64KEY", 0x0100) if hive_name == "HKLM" else 0
        )
        with winreg.CreateKeyEx(hive, subkey, 0, access) as k:
            winreg.SetValueEx(k, value_name, 0, reg_type, value)
        return True, "Applied"
    except PermissionError:
        return False, "Administrator privileges required"
    except OSError as exc:
        return False, str(exc)


WINDOWS11_OPTIMIZATIONS: List[Dict[str, Any]] = [
    {
        "id": "game_mode",
        "title": "Enable Windows Game Mode",
        "category": "Performance & Gaming",
        "description": "Prioritizes CPU/GPU resources for active full-screen apps/games and pauses disruptive background update restarts.",
        "risk": "Safe",
        "requires_admin": False,
        "reboot": False,
        "hive": "HKCU",
        "subkey": r"Software\Microsoft\GameBar",
        "value_name": "AutoGameModeEnabled",
        "reg_type": "DWORD",
        "opt_value": 1,
        "default_value": 1,
    },
    {
        "id": "disable_delivery_p2p",
        "title": "Disable Windows Update P2P Bandwidth Sharing",
        "category": "Network & Privacy",
        "description": "Stops Windows Delivery Optimization from uploading your cached Windows updates to other PCs on the internet.",
        "risk": "Safe",
        "requires_admin": True,
        "reboot": False,
        "hive": "HKLM",
        "subkey": r"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
        "value_name": "DODownloadMode",
        "reg_type": "DWORD",
        "opt_value": 0,
        "default_value": 1,
    },
    {
        "id": "disable_bing_search",
        "title": "Disable Bing Web Search in Start Menu",
        "category": "Responsiveness & Privacy",
        "description": "Keeps Start Menu searches local and instant without sending every keystroke to Bing cloud search.",
        "risk": "Safe",
        "requires_admin": False,
        "reboot": False,
        "hive": "HKCU",
        "subkey": r"SOFTWARE\Policies\Microsoft\Windows\Explorer",
        "value_name": "DisableSearchBoxSuggestions",
        "reg_type": "DWORD",
        "opt_value": 1,
        "default_value": 0,
    },
    {
        "id": "fast_menus",
        "title": "Faster Menu & Context-Menu Response",
        "category": "UI Responsiveness",
        "description": "Reduces Windows MenuShowDelay from 400ms to 50ms so nested menus feel snappier.",
        "risk": "Safe",
        "requires_admin": False,
        "reboot": False,
        "hive": "HKCU",
        "subkey": r"Control Panel\Desktop",
        "value_name": "MenuShowDelay",
        "reg_type": "SZ",
        "opt_value": "50",
        "default_value": "400",
    },
    {
        "id": "disable_start_suggestions",
        "title": "Disable Windows Tips & Suggested Content",
        "category": "Privacy & Clean UI",
        "description": "Turns off Windows welcome/suggested app ads in Start Menu and notifications.",
        "risk": "Safe",
        "requires_admin": False,
        "reboot": False,
        "hive": "HKCU",
        "subkey": r"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager",
        "value_name": "SystemPaneSuggestionsEnabled",
        "reg_type": "DWORD",
        "opt_value": 0,
        "default_value": 1,
    },
    {
        "id": "disable_transparency",
        "title": "Disable Window Transparency Effects",
        "category": "UI Performance",
        "description": "Reduces DWM GPU/compositor overhead by disabling Mica/Acrylic blur effects (helpful on laptops & VMs).",
        "risk": "Safe",
        "requires_admin": False,
        "reboot": False,
        "hive": "HKCU",
        "subkey": r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize",
        "value_name": "EnableTransparency",
        "reg_type": "DWORD",
        "opt_value": 0,
        "default_value": 1,
    },
    {
        "id": "disable_widgets",
        "title": "Hide Taskbar Widgets Feed",
        "category": "Memory & Clean UI",
        "description": "Removes the Widgets button and reduces idle WebView2 news feed memory usage on the taskbar.",
        "risk": "Safe",
        "requires_admin": False,
        "reboot": False,
        "hive": "HKCU",
        "subkey": r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "value_name": "TaskbarDa",
        "reg_type": "DWORD",
        "opt_value": 0,
        "default_value": 1,
    },
    {
        "id": "disable_mouse_accel",
        "title": "Disable Mouse Acceleration (Raw Precision)",
        "category": "Gaming & Input",
        "description": "Turns off 'Enhance pointer precision' (MouseSpeed=0) for consistent 1:1 mouse movement.",
        "risk": "Safe",
        "requires_admin": False,
        "reboot": False,
        "hive": "HKCU",
        "subkey": r"Control Panel\Mouse",
        "value_name": "MouseSpeed",
        "reg_type": "SZ",
        "opt_value": "0",
        "default_value": "1",
    },
    {
        "id": "enable_hags",
        "title": "Enable Hardware-Accelerated GPU Scheduling",
        "category": "Performance & Gaming",
        "description": "Lets supported GPUs manage their own VRAM scheduling for lower latency (requires reboot to take effect).",
        "risk": "Safe",
        "requires_admin": True,
        "reboot": True,
        "hive": "HKLM",
        "subkey": r"SYSTEM\CurrentControlSet\Control\GraphicsDrivers",
        "value_name": "HwSchMode",
        "reg_type": "DWORD",
        "opt_value": 2,
        "default_value": 1,
    },
    {
        "id": "disable_advertising_id",
        "title": "Disable Windows Advertising ID",
        "category": "Privacy",
        "description": "Prevents desktop and Store apps from using a per-user Advertising ID for targeted ads.",
        "risk": "Safe",
        "requires_admin": False,
        "reboot": False,
        "hive": "HKCU",
        "subkey": r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
        "value_name": "Enabled",
        "reg_type": "DWORD",
        "opt_value": 0,
        "default_value": 1,
    },
]


def get_optimization_states() -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for opt in WINDOWS11_OPTIMIZATIONS:
        cur = _reg_read(opt["hive"], opt["subkey"], opt["value_name"])
        is_applied = (str(cur) == str(opt["opt_value"])) if cur is not None else False
        items.append({**opt, "current_value": cur, "is_applied": is_applied})
    return items


def apply_optimization(opt_id: str, enable: bool = True) -> Tuple[bool, str]:
    opt = next((o for o in WINDOWS11_OPTIMIZATIONS if o["id"] == opt_id), None)
    if not opt:
        return False, f"Unknown optimization: {opt_id}"
    target_val = opt["opt_value"] if enable else opt["default_value"]
    ok, msg = _reg_write(opt["hive"], opt["subkey"], opt["value_name"], target_val, opt["reg_type"])
    if ok and opt_id == "disable_mouse_accel":
        _reg_write("HKCU", r"Control Panel\Mouse", "MouseThreshold1", "0" if enable else "6", "SZ")
        _reg_write("HKCU", r"Control Panel\Mouse", "MouseThreshold2", "0" if enable else "10", "SZ")
    if ok:
        state_lbl = "Enabled" if enable else "Reverted to default"
        reboot_note = " (reboot to apply)" if opt.get("reboot") else ""
        return True, f"{opt['title']}: {state_lbl}{reboot_note}"
    return False, f"{opt['title']}: {msg}"


def get_power_plans() -> List[Dict[str, Any]]:
    if sys.platform != "win32":
        return []
    r = _run_hidden(["powercfg.exe", "/list"], timeout=10)
    plans: List[Dict[str, Any]] = []
    if r.returncode == 0:
        pat = re.compile(r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\s+\(([^)]+)\)\s*(\*)?")
        for line in r.stdout.splitlines():
            m = pat.search(line)
            if m:
                plans.append({
                    "guid": m.group(1),
                    "name": m.group(2).strip(),
                    "active": bool(m.group(3)),
                })
    return plans


def set_power_plan(guid: str) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only"
    if not re.fullmatch(r"[0-9a-fA-F\-]{36}", str(guid or "").strip()):
        return False, "Invalid power plan GUID."
    r = _run_hidden(["powercfg.exe", "/setactive", guid.strip()], timeout=10)
    if r.returncode == 0:
        return True, "Active Windows power plan updated."
    return False, (r.stderr or r.stdout or "Failed to change power plan.").strip()


def set_hibernation(enabled: bool) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only"
    r = _run_hidden(["powercfg.exe", "/hibernate", "on" if enabled else "off"], timeout=10)
    if r.returncode == 0:
        return True, (
            "Hibernation enabled."
            if enabled
            else "Hibernation disabled (hiberfil.sys removed to free disk space)."
        )
    return False, (r.stderr or r.stdout or "Administrator privileges required.").strip()


def is_hibernation_enabled() -> Optional[bool]:
    if sys.platform != "win32":
        return None
    val = _reg_read("HKLM", r"SYSTEM\CurrentControlSet\Control\Power", "HibernateEnabled")
    if val is None:
        return None
    return bool(int(val))


def restore_saved_win11_optimizations(
    profiles_mgr: Any,
    fw_logger: Any = None,
    *,
    include_hkcu: bool = True,
    include_hklm: bool = True,
) -> Dict[str, Any]:
    """
    Re-applies persisted `win11_optimizations_config` tweaks (enabled/reverted registry tweaks,
    power plan, and hibernation) when Windows updates, OEM utilities, or reboot reset them.
    Skips HKCU when running as SYSTEM service and skips HKLM/powercfg when non-elevated.
    """
    result: Dict[str, Any] = {"restored": [], "already_ok": 0, "failed": []}
    if sys.platform != "win32":
        return result
    if profiles_mgr is None or not hasattr(profiles_mgr, "get_setting"):
        return result

    cfg = profiles_mgr.get_setting("win11_optimizations_config", None)
    if not isinstance(cfg, dict) or not cfg.get("persist_on_reboot", True):
        return result

    opt_map = {o["id"]: o for o in WINDOWS11_OPTIMIZATIONS}
    enabled_ids = [str(x) for x in (cfg.get("enabled_ids") or []) if str(x) in opt_map]
    reverted_ids = [
        str(x) for x in (cfg.get("reverted_ids") or [])
        if str(x) in opt_map and str(x) not in enabled_ids
    ]

    def _sync_opt(oid: str, target_enable: bool) -> None:
        opt = opt_map[oid]
        is_hklm = (opt["hive"] == "HKLM")
        if (is_hklm and not include_hklm) or (not is_hklm and not include_hkcu):
            return
        cur = _reg_read(opt["hive"], opt["subkey"], opt["value_name"])
        desired = opt["opt_value"] if target_enable else opt["default_value"]
        if cur is not None and str(cur) == str(desired):
            result["already_ok"] += 1
            return
        if not target_enable and cur is None:
            result["already_ok"] += 1
            return
        ok, msg = apply_optimization(oid, enable=target_enable)
        (result["restored"] if ok else result["failed"]).append(msg)

    for oid in enabled_ids:
        _sync_opt(oid, True)
    for oid in reverted_ids:
        _sync_opt(oid, False)

    if include_hklm:
        saved_guid = str(cfg.get("power_plan_guid") or "").strip().lower()
        if saved_guid and re.fullmatch(r"[0-9a-f\-]{36}", saved_guid):
            plans = get_power_plans()
            active_guid = next((str(p.get("guid") or "").lower() for p in plans if p.get("active")), "")
            available_guids = {str(p.get("guid") or "").lower(): str(p.get("name") or "") for p in plans}
            if active_guid == saved_guid:
                result["already_ok"] += 1
            elif saved_guid in available_guids:
                ok, msg = set_power_plan(saved_guid)
                p_lbl = available_guids.get(saved_guid) or str(cfg.get("power_plan_name") or saved_guid)
                (result["restored"] if ok else result["failed"]).append(
                    f"Power plan '{p_lbl}': {msg}"
                )

        saved_hib = cfg.get("hibernation_enabled", None)
        if isinstance(saved_hib, bool):
            cur_hib = is_hibernation_enabled()
            if cur_hib is saved_hib:
                result["already_ok"] += 1
            else:
                ok, msg = set_hibernation(saved_hib)
                (result["restored"] if ok else result["failed"]).append(msg)

    if result["restored"]:
        summary = f"Restored {len(result['restored'])} saved Win11 optimization(s): " + "; ".join(result["restored"])
        logger.info(summary)
        if fw_logger is not None and hasattr(fw_logger, "log_event"):
            try:
                fw_logger.log_event("device_optimize_restored", "info", summary)
            except Exception:
                pass
    if result["failed"]:
        fail_msg = "Failed restoring Win11 optimization(s): " + "; ".join(result["failed"])
        logger.warning(fail_msg)
        if fw_logger is not None and hasattr(fw_logger, "log_event"):
            try:
                fw_logger.log_event("device_optimize_restore_failed", "warning", fail_msg)
            except Exception:
                pass
    return result


# ══════════════════════════════════════════════════════════════════════
# 4. CONSERVATIVE REGISTRY CLEANER (With Automatic .reg Backup & Restore)
# ══════════════════════════════════════════════════════════════════════

_REGISTRY_BACKUP_DIR = BACKUP_DIR / "registry_backups"
_EXE_PATH_RE = re.compile(r'^\s*(?:"([^"]+\.(?:exe|com|bat|cmd|scr|dll))"|([A-Za-z]:\\[^,\s"/]+\.(?:exe|com|bat|cmd|scr|dll)))', re.IGNORECASE)
_PROTECTED_REG_MARKERS = ("crazyalchemy", "crazy alchemy", "vitorius", "windows defender", "microsoft\\windows\\currentversion\\run\\securityhealth")


def _extract_existing_drive_path(raw_cmd: str) -> Optional[str]:
    """Extracts a local fixed-drive executable path from a registry command string."""
    expanded = os.path.expandvars(str(raw_cmd or "").strip())
    if not expanded:
        return None
    low = expanded.lower()
    if any(tok in low for tok in ("msiexec", "rundll32", "regsvr32", "cmd.exe", "powershell", "http://", "https://", "shell:", "ms-")):
        return None
    m = _EXE_PATH_RE.match(expanded)
    if not m:
        return None
    cand = (m.group(1) or m.group(2) or "").strip()
    if len(cand) < 4 or cand[1:3] != ":\\":
        return None
    # Skip unmounted/removable/network drives so valid portable apps on USB aren't flagged as missing
    drive_root = cand[:3]
    if sys.platform == "win32":
        try:
            dtype = ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(drive_root))
            if dtype != 3:  # DRIVE_FIXED
                return None
        except Exception:
            pass
    if not os.path.isdir(drive_root):
        return None
    return cand


def scan_registry_issues() -> List[Dict[str, Any]]:
    """
    Conservatively scans Windows registry locations known to accumulate harmless stale references
    pointing to deleted local fixed-drive executables. Never deletes core COM/CLSID OS keys.
    """
    if sys.platform != "win32":
        return []
    import winreg

    findings: List[Dict[str, Any]] = []
    wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)

    # 1. Stale Run / RunOnce entries
    run_targets = [
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", 0),
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", 0),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", wow64),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", wow64),
    ]
    for hname, hive, subkey, flag in run_targets:
        try:
            with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | flag) as k:
                idx = 0
                while True:
                    try:
                        vname, vdata, _ = winreg.EnumValue(k, idx)
                        idx += 1
                    except OSError:
                        break
                    if not isinstance(vdata, str):
                        continue
                    full_low = f"{subkey}\\{vname} {vdata}".lower()
                    if any(m in full_low for m in _PROTECTED_REG_MARKERS):
                        continue
                    exe = _extract_existing_drive_path(vdata)
                    if exe and not os.path.exists(exe):
                        findings.append({
                            "category": "Stale Startup Entry",
                            "hive": hname,
                            "subkey": subkey,
                            "value_name": vname,
                            "value_data": vdata,
                            "kind": "value",
                            "risk": "Low",
                            "reason": f"Referenced executable not found: {exe}",
                        })
        except OSError:
            continue

    # 2. Stale MUICache entries referencing deleted local executables
    mui_key = r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, mui_key, 0, winreg.KEY_READ) as k:
            idx = 0
            while True:
                try:
                    vname, vdata, _ = winreg.EnumValue(k, idx)
                    idx += 1
                except OSError:
                    break
                if ".FriendlyAppName" not in vname and ".ApplicationCompany" not in vname:
                    continue
                exe_raw = vname.split(".FriendlyAppName")[0].split(".ApplicationCompany")[0]
                if any(m in exe_raw.lower() for m in _PROTECTED_REG_MARKERS):
                    continue
                exe = _extract_existing_drive_path(f'"{exe_raw}"')
                if exe and not os.path.exists(exe):
                    findings.append({
                        "category": "Orphaned MUI Cache",
                        "hive": "HKCU",
                        "subkey": mui_key,
                        "value_name": vname,
                        "value_data": str(vdata),
                        "kind": "value",
                        "risk": "Very Low",
                        "reason": f"Cached display label for removed binary: {exe}",
                    })
    except OSError:
        pass

    # 3. Stale SharedDLLs entries (only local fixed-drive DLLs/EXEs missing on disk)
    shared_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\SharedDLLs"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, shared_key, 0, winreg.KEY_READ | wow64) as k:
            idx = 0
            while True:
                try:
                    vname, vdata, _ = winreg.EnumValue(k, idx)
                    idx += 1
                except OSError:
                    break
                if any(m in vname.lower() for m in _PROTECTED_REG_MARKERS):
                    continue
                exe = _extract_existing_drive_path(f'"{vname}"')
                if exe and not os.path.exists(exe) and "\\winsxs\\" not in exe.lower():
                    findings.append({
                        "category": "Missing Shared DLL",
                        "hive": "HKLM",
                        "subkey": shared_key,
                        "value_name": vname,
                        "value_data": str(vdata),
                        "kind": "value",
                        "risk": "Low",
                        "reason": f"Shared library reference points to missing file: {exe}",
                    })
    except OSError:
        pass

    # 4. Orphaned App Paths keys
    for hname, hive, flag in (("HKLM", winreg.HKEY_LOCAL_MACHINE, wow64), ("HKCU", winreg.HKEY_CURRENT_USER, 0)):
        ap_root = r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" if hname == "HKLM" else r"Software\Microsoft\Windows\CurrentVersion\App Paths"
        try:
            with winreg.OpenKey(hive, ap_root, 0, winreg.KEY_READ | flag) as root_k:
                sub_cnt = winreg.QueryInfoKey(root_k)[0]
                for i in range(sub_cnt):
                    try:
                        sname = winreg.EnumKey(root_k, i)
                        if any(m in sname.lower() for m in _PROTECTED_REG_MARKERS):
                            continue
                        with winreg.OpenKey(root_k, sname, 0, winreg.KEY_READ | flag) as sk:
                            val, _ = winreg.QueryValueEx(sk, "")
                            if isinstance(val, str):
                                exe = _extract_existing_drive_path(val)
                                if exe and not os.path.exists(exe):
                                    findings.append({
                                        "category": "Broken App Path",
                                        "hive": hname,
                                        "subkey": f"{ap_root}\\{sname}",
                                        "value_name": "",
                                        "value_data": val,
                                        "kind": "subkey",
                                        "risk": "Low",
                                        "reason": f"App Path alias points to missing binary: {exe}",
                                    })
                    except OSError:
                        continue
        except OSError:
            continue

    return findings


def _backup_registry_keys(items: Sequence[Dict[str, Any]]) -> Optional[Path]:
    """Exports every distinct registry key touched by items into a timestamped .reg backup."""
    if sys.platform != "win32" or not items:
        return None
    _REGISTRY_BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    ts = time.strftime("%Y%m%d_%H%M%S")
    combined_path = _REGISTRY_BACKUP_DIR / f"registry_backup_{ts}.reg"
    seen_keys = []
    for itm in items:
        full_key = f"{itm['hive']}\\{itm['subkey']}"
        if full_key not in seen_keys:
            seen_keys.append(full_key)

    chunks = ["Windows Registry Editor Version 5.00\r\n"]
    tmp_path = _REGISTRY_BACKUP_DIR / f"_tmp_{ts}.reg"
    try:
        for fk in seen_keys:
            r = _run_hidden(["reg.exe", "export", fk, str(tmp_path), "/y"], timeout=10)
            if r.returncode == 0 and tmp_path.exists():
                raw = tmp_path.read_text(encoding="utf-16", errors="ignore")
                body = raw.split("Windows Registry Editor Version 5.00", 1)[-1].lstrip("\r\n")
                if body:
                    chunks.append(body.rstrip("\r\n") + "\r\n\r\n")
                tmp_path.unlink(missing_ok=True)
        if len(chunks) <= 1:
            return None
        combined_path.write_text("\r\n".join(chunks), encoding="utf-16", newline="")
        return combined_path
    except Exception as exc:
        logger.warning(f"Registry backup notice: {exc}")
        return None
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def clean_registry_items(items: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Backs up affected registry keys, then deletes selected stale values/subkeys."""
    if sys.platform != "win32":
        return {"cleaned": 0, "failed": len(items), "backup_path": None, "errors": ["Windows only"]}
    import winreg

    if not items:
        return {"cleaned": 0, "failed": 0, "backup_path": None, "errors": []}

    backup_path = _backup_registry_keys(items)
    if backup_path is None:
        return {
            "cleaned": 0,
            "failed": len(items),
            "backup_path": None,
            "errors": ["Could not create safety .reg backup; cleaning aborted."],
        }

    wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
    cleaned = 0
    failed = 0
    errors: List[str] = []

    for itm in items:
        hive = winreg.HKEY_LOCAL_MACHINE if itm["hive"] == "HKLM" else winreg.HKEY_CURRENT_USER
        flag = wow64 if itm["hive"] == "HKLM" else 0
        try:
            if itm.get("kind") == "subkey":
                parent, child = itm["subkey"].rsplit("\\", 1)
                with winreg.OpenKey(hive, parent, 0, winreg.KEY_ALL_ACCESS | flag) as pk:
                    winreg.DeleteKey(pk, child)
            else:
                with winreg.OpenKey(hive, itm["subkey"], 0, winreg.KEY_SET_VALUE | flag) as k:
                    winreg.DeleteValue(k, itm["value_name"])
            cleaned += 1
        except Exception as exc:
            failed += 1
            errors.append(f"{itm['hive']}\\{itm['subkey']}\\{itm['value_name']}: {exc}")

    return {
        "cleaned": cleaned,
        "failed": failed,
        "backup_path": str(backup_path),
        "errors": errors,
    }


def list_registry_backups() -> List[Dict[str, Any]]:
    if not _REGISTRY_BACKUP_DIR.exists():
        return []
    out: List[Dict[str, Any]] = []
    for p in sorted(_REGISTRY_BACKUP_DIR.glob("registry_backup_*.reg"), reverse=True):
        try:
            st = p.stat()
            out.append({
                "name": p.name,
                "path": str(p),
                "size_label": format_bytes(st.st_size),
                "modified": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
            })
        except OSError:
            continue
    return out


def restore_registry_backup(reg_path: str) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only"
    p = Path(reg_path)
    if not p.is_file() or p.suffix.lower() != ".reg":
        return False, "Backup .reg file not found."
    r = _run_hidden(["reg.exe", "import", str(p)], timeout=20)
    if r.returncode == 0:
        return True, f"Restored registry backup: {p.name}"
    return False, (r.stderr or r.stdout or "Administrator privileges required to import .reg backup.").strip()


# ══════════════════════════════════════════════════════════════════════
# 5. WINDOWS EVENT LOG CLEANER
# ══════════════════════════════════════════════════════════════════════

CORE_WINDOWS_LOGS = ["Application", "Security", "System", "Setup"]


def get_windows_log_summary() -> Dict[str, Any]:
    if sys.platform != "win32":
        return {"channel_count": 0, "evtx_bytes": 0, "evtx_label": "0 B", "channels": []}
    evtx_dir = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "winevt", "Logs")
    total_b, evtx_cnt = _scan_dir_size_and_files(evtx_dir)
    channels: List[str] = []
    r = _run_hidden(["wevtutil.exe", "el"], timeout=15)
    if r.returncode == 0:
        channels = [ln.strip() for ln in r.stdout.splitlines() if ln.strip()]
    return {
        "channel_count": len(channels) or evtx_cnt,
        "evtx_bytes": total_b,
        "evtx_label": format_bytes(total_b),
        "channels": channels,
    }


def clear_windows_logs(
    channels: Optional[Sequence[str]] = None,
    *,
    scope: str = "all",
    progress_cb: Optional[Callable[[int, int, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """Clears Windows Event Log channels via wevtutil cl."""
    if sys.platform != "win32":
        return {"cleared": 0, "failed": 0, "skipped_notes": ["Windows only"]}

    if channels is not None:
        targets = [str(c).strip() for c in channels if c and _SAFE_LOG_RE.match(str(c).strip())]
    elif scope == "core":
        targets = list(CORE_WINDOWS_LOGS)
    else:
        info = get_windows_log_summary()
        targets = [c for c in info["channels"] if _SAFE_LOG_RE.match(c)]

    total = max(1, len(targets))
    cleared = 0
    failed = 0
    notes: List[str] = []
    for idx, ch in enumerate(targets, 1):
        if cancel_event and cancel_event.is_set():
            break
        if progress_cb:
            progress_cb(idx, total, ch)
        r = _run_hidden(["wevtutil.exe", "cl", ch], timeout=10)
        if r.returncode == 0:
            cleared += 1
        else:
            failed += 1
            if len(notes) < 8:
                err = (r.stderr or r.stdout).strip().splitlines()
                notes.append(f"{ch}: {err[0] if err else 'Access denied / protected'}")
    return {"cleared": cleared, "failed": failed, "total": len(targets), "notes": notes}


# ══════════════════════════════════════════════════════════════════════
# 6. DISM, SFC, CHKDSK & STREAMING MAINTENANCE COMMAND RUNNER
# ══════════════════════════════════════════════════════════════════════

_SYS_DRIVE = (os.environ.get("SystemDrive") or "C:").rstrip("\\/") or "C:"
_SYS_DRIVE_LETTER = _SYS_DRIVE[0].upper() if _SYS_DRIVE[0].isalpha() else "C"

MAINTENANCE_COMMANDS: Dict[str, Dict[str, Any]] = {
    "dism_check": {
        "title": "DISM CheckHealth",
        "description": "Fast check of whether the Windows component store is flagged as corrupted.",
        "args": ["DISM.exe", "/English", "/Online", "/Cleanup-Image", "/CheckHealth"],
        "requires_admin": True,
    },
    "dism_scan": {
        "title": "DISM ScanHealth",
        "description": "Deep scan of the Windows component store to detect corruption (takes several minutes).",
        "args": ["DISM.exe", "/English", "/Online", "/Cleanup-Image", "/ScanHealth"],
        "requires_admin": True,
    },
    "dism_restore": {
        "title": "DISM RestoreHealth",
        "description": "Downloads/repairs corrupted Windows component store files via Windows Update.",
        "args": ["DISM.exe", "/English", "/Online", "/Cleanup-Image", "/RestoreHealth"],
        "requires_admin": True,
    },
    "dism_cleanup": {
        "title": "DISM Component Cleanup",
        "description": "Removes superseded Windows Update component backups to reclaim disk space.",
        "args": ["DISM.exe", "/English", "/Online", "/Cleanup-Image", "/StartComponentCleanup"],
        "requires_admin": True,
    },
    "sfc_scan": {
        "title": "SFC /scannow",
        "description": "Scans all protected Windows system files and repairs damaged copies.",
        "args": ["sfc.exe", "/scannow"],
        "requires_admin": True,
    },
    "chkdsk_scan": {
        "title": f"CHKDSK {_SYS_DRIVE} /scan (Online)",
        "description": f"Non-disruptive online NTFS filesystem scan on drive {_SYS_DRIVE} without requiring a reboot.",
        "args": ["chkdsk.exe", _SYS_DRIVE, "/scan"],
        "requires_admin": True,
    },
    "disk_health": {
        "title": "Disk Drive SMART & Health Check",
        "description": "Reports physical drive health, media type (SSD/NVMe/HDD), and operational status.",
        "args": [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
            _PS_UTF8_PREFIX
            + "Get-PhysicalDisk | Format-Table FriendlyName,MediaType,HealthStatus,OperationalStatus,@{N='SizeGB';E={[math]::Round($_.Size/1GB,1)}} -AutoSize; "
            + "Get-Volume | Where-Object { $_.DriveLetter } | Format-Table DriveLetter,FileSystemLabel,FileSystem,HealthStatus,@{N='FreeGB';E={[math]::Round($_.SizeRemaining/1GB,1)}},@{N='SizeGB';E={[math]::Round($_.Size/1GB,1)}} -AutoSize",
        ],
        "requires_admin": False,
    },
    "ssd_trim": {
        "title": f"Optimize & TRIM System Drive ({_SYS_DRIVE})",
        "description": f"Runs ReTrim on SSD/NVMe {_SYS_DRIVE} (or disk analysis on HDD) to keep I/O fast.",
        "args": [
            "powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command",
            _PS_UTF8_PREFIX
            + f"$p = Get-Partition -DriveLetter {_SYS_DRIVE_LETTER} -ErrorAction SilentlyContinue; "
            + "$d = if ($p) { Get-Disk -Number $p.DiskNumber -ErrorAction SilentlyContinue } else { $null }; "
            + "$pd = if ($d) { Get-PhysicalDisk | Where-Object { $_.DeviceId -eq [string]$d.Number } | Select-Object -First 1 } else { $null }; "
            + f"if ($pd -and $pd.MediaType -eq 'HDD') {{ Write-Output \"Detected HDD ($($pd.FriendlyName)); running disk analysis instead of SSD TRIM.\"; Optimize-Volume -DriveLetter {_SYS_DRIVE_LETTER} -Analyze -Verbose }} "
            + f"else {{ Optimize-Volume -DriveLetter {_SYS_DRIVE_LETTER} -ReTrim -Verbose }}",
        ],
        "requires_admin": True,
    },
}


def _terminate_process_tree(proc: subprocess.Popen) -> None:
    """Terminates a subprocess and its child processes (e.g. DismHost.exe) immediately."""
    if proc.poll() is not None:
        return
    try:
        import psutil
        parent = psutil.Process(proc.pid)
        children = parent.children(recursive=True)
        for child in children:
            try:
                child.terminate()
            except Exception:
                pass
        parent.terminate()
        _, alive = psutil.wait_procs(children + [parent], timeout=1.0)
        for p in alive:
            try:
                p.kill()
            except Exception:
                pass
        if proc.poll() is not None:
            return
    except Exception:
        pass
    if proc.poll() is None:
        try:
            proc.terminate()
        except Exception:
            pass
    if proc.poll() is None and sys.platform == "win32":
        try:
            subprocess.run(
                [_resolve_system_exe("taskkill.exe"), "/T", "/F", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                timeout=2,
            )
        except Exception:
            pass
    if proc.poll() is None:
        try:
            proc.wait(timeout=1.0)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def run_streaming_command(
    args: List[str],
    line_cb: Callable[[str], None],
    cancel_event: Optional[threading.Event] = None,
) -> int:
    """Runs a maintenance CLI command while streaming stdout/stderr with proper UTF-16LE/OEM decoding."""
    if sys.platform != "win32":
        line_cb("This maintenance tool is supported on Windows only.")
        return -1

    resolved = list(args)
    if resolved:
        resolved[0] = _resolve_system_exe(resolved[0])
    exe_base = os.path.basename(resolved[0]).lower() if resolved else ""
    hint_utf16 = exe_base in ("sfc.exe", "sfc")

    kwargs: Dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "bufsize": 0,
        "universal_newlines": False,
    }
    if sys.platform == "win32":
        kwargs["creationflags"] = CREATE_NO_WINDOW
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0
        kwargs["startupinfo"] = si

    try:
        proc = subprocess.Popen(resolved, **kwargs)
    except Exception as exc:
        line_cb(f"[ERROR] Failed to launch {resolved[0]}: {exc}")
        return -1

    cancelled = threading.Event()
    stop_watch = threading.Event()
    watchdog: Optional[threading.Thread] = None
    if cancel_event is not None:
        def _watch_cancel() -> None:
            while not stop_watch.is_set():
                if cancel_event.is_set():
                    cancelled.set()
                    _terminate_process_tree(proc)
                    return
                stop_watch.wait(0.2)

        watchdog = threading.Thread(target=_watch_cancel, daemon=True, name="devopt-cancel-watch")
        watchdog.start()

    last_emitted: Optional[str] = None

    def _emit_line(text: str) -> None:
        nonlocal last_emitted
        clean = text.strip()
        if not clean or clean == last_emitted:
            return
        last_emitted = clean
        line_cb(clean)

    try:
        assert proc.stdout is not None
        mode: Optional[str] = None  # None | "utf16" | "bytes"
        utf16_decoder: Optional[codecs.IncrementalDecoder] = None
        init_buf = bytearray()
        byte_buf = bytearray()
        text_buf = ""

        def _lock_mode(sample: bytes) -> None:
            nonlocal mode, utf16_decoder, byte_buf
            if sample.startswith(b"\xff\xfe"):
                mode = "utf16"
                utf16_decoder = codecs.getincrementaldecoder("utf-16-le")(errors="replace")
                sample = sample[2:]
            elif sample.startswith(b"\xfe\xff"):
                mode = "utf16"
                utf16_decoder = codecs.getincrementaldecoder("utf-16-be")(errors="replace")
                sample = sample[2:]
            elif sample.startswith(b"\xef\xbb\xbf"):
                mode = "bytes"
                sample = sample[3:]
            elif _looks_like_utf16le(sample, hint_utf16=hint_utf16):
                mode = "utf16"
                utf16_decoder = codecs.getincrementaldecoder("utf-16-le")(errors="replace")
            else:
                mode = "bytes"
            _feed(sample, final=False)

        def _drain_text_lines(final: bool = False) -> None:
            nonlocal text_buf
            normalized = text_buf.replace("\r\n", "\n").replace("\r", "\n")
            if final:
                for sub in normalized.split("\n"):
                    _emit_line(sub)
                text_buf = ""
                return
            parts = normalized.split("\n")
            for sub in parts[:-1]:
                _emit_line(sub)
            text_buf = parts[-1]

        def _drain_byte_lines(final: bool = False) -> None:
            nonlocal byte_buf
            if not byte_buf:
                return
            idx = 0
            n = len(byte_buf)
            while idx < n:
                r_pos = byte_buf.find(b"\r", idx)
                n_pos = byte_buf.find(b"\n", idx)
                if r_pos == -1 and n_pos == -1:
                    break
                if r_pos != -1 and (n_pos == -1 or r_pos < n_pos):
                    split_at = r_pos
                    advance = 2 if (r_pos + 1 < n and byte_buf[r_pos + 1] == 0x0A) else 1
                else:
                    split_at = n_pos
                    advance = 1
                _emit_line(_decode_line_bytes(bytes(byte_buf[idx:split_at])))
                idx = split_at + advance
            if idx:
                del byte_buf[:idx]
            if final and byte_buf:
                _emit_line(_decode_line_bytes(bytes(byte_buf)))
                byte_buf.clear()

        def _feed(chunk: bytes, final: bool = False) -> None:
            nonlocal text_buf
            if mode == "utf16" and utf16_decoder is not None:
                if chunk or final:
                    text_buf += utf16_decoder.decode(chunk, final=final)
                _drain_text_lines(final=final)
            elif mode == "bytes":
                if chunk:
                    byte_buf.extend(chunk)
                _drain_byte_lines(final=final)

        while True:
            if cancelled.is_set() or (cancel_event and cancel_event.is_set()):
                cancelled.set()
                _terminate_process_tree(proc)
                _emit_line("[CANCELLED] Command stopped by user.")
                return -2
            chunk = proc.stdout.read(4096)
            if not chunk:
                break
            if mode is None:
                init_buf.extend(chunk)
                if len(init_buf) >= 4 or b"\n" in init_buf or b"\r" in init_buf:
                    if len(init_buf) >= 2:
                        _lock_mode(bytes(init_buf))
                        init_buf.clear()
            else:
                _feed(chunk, final=False)

        if mode is None and init_buf:
            _lock_mode(bytes(init_buf))
            init_buf.clear()
        if mode is not None:
            _feed(b"", final=True)

        rc = int(proc.wait())
        if cancelled.is_set() or (cancel_event and cancel_event.is_set()):
            _emit_line("[CANCELLED] Command stopped by user.")
            return -2
        return rc
    except Exception as exc:
        if cancelled.is_set():
            _emit_line("[CANCELLED] Command stopped by user.")
            return -2
        line_cb(f"[ERROR] {exc}")
        return -1
    finally:
        stop_watch.set()
        if watchdog is not None:
            watchdog.join(timeout=1.0)
        if proc.poll() is None:
            _terminate_process_tree(proc)
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except Exception:
                pass


# ══════════════════════════════════════════════════════════════════════
# 7. EXTRA PC MAINTENANCE TOOLS (Startup, Network Reset, WU, Restore Points, Health)
# ══════════════════════════════════════════════════════════════════════

def list_startup_items() -> List[Dict[str, Any]]:
    """Lists HKCU/HKLM Run entries (with StartupApproved enabled/disabled state) and Startup folders."""
    items: List[Dict[str, Any]] = []
    if sys.platform != "win32":
        return items
    import winreg
    wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)

    def _read_approved(hive, path: str, flag: int) -> Dict[str, bool]:
        out: Dict[str, bool] = {}
        try:
            with winreg.OpenKey(hive, path, 0, winreg.KEY_READ | flag) as k:
                i = 0
                while True:
                    try:
                        vn, vd, _ = winreg.EnumValue(k, i)
                        i += 1
                        if isinstance(vd, (bytes, bytearray)) and len(vd) >= 1:
                            # Even first byte (0x02/0x06) means enabled; odd (0x03/0x07) means disabled
                            out[vn.lower()] = (vd[0] % 2 == 0)
                    except OSError:
                        break
        except OSError:
            pass
        return out

    sources = [
        ("HKCU", winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
         r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", 0),
        ("HKLM", winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
         r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run", wow64),
    ]
    for hname, hive, run_path, approved_path, flag in sources:
        approved = _read_approved(hive, approved_path, flag)
        try:
            with winreg.OpenKey(hive, run_path, 0, winreg.KEY_READ | flag) as k:
                i = 0
                while True:
                    try:
                        vn, vd, _ = winreg.EnumValue(k, i)
                        i += 1
                    except OSError:
                        break
                    items.append({
                        "name": vn,
                        "command": str(vd),
                        "location": f"{hname}\\...\\Run",
                        "hive": hname,
                        "subkey": approved_path,
                        "kind": "registry",
                        "enabled": approved.get(vn.lower(), True),
                    })
        except OSError:
            continue

    # User & Common Startup folders
    appdata = os.environ.get("APPDATA", "")
    progdata = os.environ.get("ProgramData", "")
    for label, folder in (
        ("User Startup", os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup") if appdata else ""),
        ("All Users Startup", os.path.join(progdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup") if progdata else ""),
    ):
        if not folder or not os.path.isdir(folder):
            continue
        for fn in os.listdir(folder):
            if fn.lower() == "desktop.ini":
                continue
            fp = os.path.join(folder, fn)
            if os.path.isfile(fp):
                is_dis = fn.lower().endswith(".disabled")
                items.append({
                    "name": fn[:-9] if is_dis else fn,
                    "command": fp,
                    "location": label,
                    "hive": "",
                    "subkey": "",
                    "kind": "folder",
                    "enabled": not is_dis,
                })
    return items


def set_startup_item_enabled(item: Dict[str, Any], enabled: bool) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only"
    if item.get("kind") == "registry":
        import winreg
        hive = winreg.HKEY_LOCAL_MACHINE if item["hive"] == "HKLM" else winreg.HKEY_CURRENT_USER
        flag = getattr(winreg, "KEY_WOW64_64KEY", 0x0100) if item["hive"] == "HKLM" else 0
        payload = bytes([0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]) if enabled else bytes(
            [0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        )
        try:
            with winreg.CreateKeyEx(hive, item["subkey"], 0, winreg.KEY_SET_VALUE | winreg.KEY_CREATE_SUB_KEY | flag) as k:
                winreg.SetValueEx(k, item["name"], 0, winreg.REG_BINARY, payload)
            return True, f"{item['name']} {'enabled' if enabled else 'disabled'} at startup."
        except PermissionError:
            return False, "Administrator privileges required to modify HKLM startup items."
        except OSError as exc:
            return False, str(exc)

    if item.get("kind") == "folder":
        fp = str(item.get("command", ""))
        if not os.path.isfile(fp):
            return False, "Startup shortcut no longer exists."
        target = fp[:-9] if (enabled and fp.lower().endswith(".disabled")) else (
            fp + ".disabled" if (not enabled and not fp.lower().endswith(".disabled")) else fp
        )
        try:
            os.replace(fp, target)
            return True, f"{item['name']} {'enabled' if enabled else 'disabled'}."
        except OSError as exc:
            return False, str(exc)
    return False, "Unsupported startup entry."


NETWORK_REPAIR_STEPS: List[Dict[str, Any]] = [
    {"id": "flush_dns", "label": "Flush DNS Resolver Cache", "default": True, "args": ["ipconfig.exe", "/flushdns"]},
    {"id": "register_dns", "label": "Re-register DNS Client Records", "default": True, "args": ["ipconfig.exe", "/registerdns"]},
    {"id": "clear_arp", "label": "Clear ARP Neighbor Cache", "default": True, "args": ["netsh.exe", "interface", "ip", "delete", "arpcache"]},
    {"id": "reset_proxy", "label": "Reset WinHTTP Proxy to Direct", "default": False, "args": ["netsh.exe", "winhttp", "reset", "proxy"]},
    {"id": "reset_winsock", "label": "Reset Winsock Catalog (reboot recommended)", "default": False, "args": ["netsh.exe", "winsock", "reset"]},
    {"id": "reset_tcpip", "label": "Reset TCP/IP Stack (reboot recommended)", "default": False, "args": ["netsh.exe", "int", "ip", "reset"]},
    {"id": "renew_dhcp", "label": "Release & Renew DHCP IP Lease", "default": False, "args": ["ipconfig.exe", "/renew"]},
]


def run_network_repair(selected_ids: Sequence[str], line_cb: Callable[[str], None]) -> bool:
    selected = set(selected_ids)
    all_ok = True
    for step in NETWORK_REPAIR_STEPS:
        if step["id"] not in selected:
            continue
        line_cb(f"> {step['label']}...")
        r = _run_hidden(step["args"], timeout=25)
        out = ((r.stdout or "") + "\n" + (r.stderr or "")).strip()
        if out:
            for ln in out.splitlines()[:6]:
                if ln.strip():
                    line_cb("  " + ln.strip())
        if r.returncode != 0:
            all_ok = False
    return all_ok


def check_pending_reboot() -> Dict[str, Any]:
    reasons: List[str] = []
    if sys.platform == "win32":
        try:
            import winreg
            for path, reason in (
                (r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending", "Windows Servicing update pending"),
                (r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired", "Windows Update reboot required"),
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path):
                        if reason not in reasons:
                            reasons.append(reason)
                except OSError:
                    pass
        except Exception:
            pass
        pfro = _reg_read("HKLM", r"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations")
        if pfro:
            reasons.append("Pending file rename/cleanup operations")
    return {"reboot_pending": bool(reasons), "reasons": reasons}


def create_restore_point(description: str = "Crazy Alchemy Device Maintenance") -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only"
    clean_desc = re.sub(r"[^A-Za-z0-9 _\-.()]", "", description).strip()[:80] or "Crazy Alchemy Restore Point"
    cmd = f"Enable-ComputerRestore -Drive '{_SYS_DRIVE}\\' -ErrorAction SilentlyContinue; Checkpoint-Computer -Description {_ps_quote(clean_desc)} -RestorePointType MODIFY_SETTINGS -ErrorAction Stop"
    r = _run_ps(cmd, timeout=90)
    if r.returncode == 0:
        return True, f"System Restore Point created: '{clean_desc}'"
    return False, (r.stderr or r.stdout or "Failed to create restore point (System Protection may be disabled or throttled to 1 per 24h).").strip()


def rebuild_icon_cache() -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only"
    local = os.environ.get("LOCALAPPDATA", "")
    if not local:
        return False, "LOCALAPPDATA not set."
    deleted = 0
    for pat in (
        os.path.join(local, "IconCache.db"),
        os.path.join(local, "Microsoft", "Windows", "Explorer", "iconcache_*.db"),
    ):
        for fp in glob.glob(pat):
            try:
                os.unlink(fp)
                deleted += 1
            except OSError:
                continue
    return True, f"Cleared {deleted} icon cache file(s). Restart Windows Explorer or sign out/in to fully refresh icons."


def generate_battery_report(output_path: Optional[str] = None) -> Tuple[bool, str]:
    if sys.platform != "win32":
        return False, "Windows only"
    target = Path(output_path) if output_path else (BACKUP_DIR / "battery_report.html")
    target.parent.mkdir(parents=True, exist_ok=True)
    r = _run_hidden(["powercfg.exe", "/batteryreport", "/output", str(target)], timeout=20)
    if r.returncode == 0 and target.exists():
        return True, str(target)
    return False, (r.stderr or r.stdout or "No battery detected (desktop PC) or access denied.").strip()


def get_system_health_snapshot() -> Dict[str, Any]:
    """Collects fast, non-blocking OS/CPU/RAM/Storage telemetry for the Device Options dashboard."""
    win_info = get_windows_build_info()
    snap: Dict[str, Any] = {
        "os_name": win_info["os_name"],
        "build": win_info["build"],
        "ubr": win_info["ubr"],
        "is_admin": is_admin(),
        "cpu_percent": 0.0,
        "cpu_count": os.cpu_count() or 1,
        "ram_total_gb": 0.0,
        "ram_used_gb": 0.0,
        "ram_percent": 0.0,
        "uptime_hours": 0.0,
        "drives": [],
        "battery": None,
        "reboot_pending": check_pending_reboot(),
        "hibernation": is_hibernation_enabled(),
    }
    try:
        import psutil
        snap["cpu_percent"] = float(psutil.cpu_percent(interval=None))
        vm = psutil.virtual_memory()
        snap["ram_total_gb"] = round(vm.total / (1024 ** 3), 1)
        snap["ram_used_gb"] = round((vm.total - vm.available) / (1024 ** 3), 1)
        snap["ram_percent"] = round(float(vm.percent), 1)
        snap["uptime_hours"] = round((time.time() - psutil.boot_time()) / 3600.0, 1)
        for part in psutil.disk_partitions(all=False):
            try:
                u = shutil.disk_usage(part.mountpoint)
                snap["drives"].append({
                    "mount": part.mountpoint,
                    "fstype": part.fstype or "NTFS",
                    "total_gb": round(u.total / (1024 ** 3), 1),
                    "free_gb": round(u.free / (1024 ** 3), 1),
                    "used_pct": round(((u.total - u.free) / max(1, u.total)) * 100.0, 1),
                })
            except OSError:
                continue
        batt = psutil.sensors_battery()
        if batt is not None:
            snap["battery"] = {
                "percent": round(float(batt.percent), 1),
                "plugged_in": bool(batt.power_plugged),
            }
    except Exception:
        pass
    return snap
