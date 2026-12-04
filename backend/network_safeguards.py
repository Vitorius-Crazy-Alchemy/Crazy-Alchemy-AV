"""
Shared network, gaming, anti-cheat, and critical infrastructure safeguards.

Prevents autonomous heuristics (C2 BeaconShaper, LineageGuard, ExploitShield,
GhostGate, TrapNet, and Antivirus memory scans) from terminating, suspending,
or firewall-banning legitimate online games, anti-cheats, overlays, VPNs, LAN
peers, gateways, and DNS resolvers.
"""

import ipaddress
import os
import sys
import threading
import time
from typing import Dict, Set, Tuple

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_IPV6_ULA_NET = ipaddress.ip_network("fc00::/7")

PUBLIC_DNS_RESOLVERS: Set[str] = {
    "1.1.1.1", "1.0.0.1",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
}

TRUSTED_GAMING_AND_VOICE_PROCESSES: Set[str] = {
    # Game Platforms & Launchers
    "steam.exe", "steamwebhelper.exe", "steamservice.exe", "gameoverlayui.exe",
    "epicgameslauncher.exe", "epicwebhelper.exe", "eosoverlayrenderer-win64-shipping.exe",
    "battle.net.exe", "agent.exe",
    "riotclientservices.exe", "riotclientux.exe", "riotclientuxrender.exe",
    "eadesktop.exe", "eabackgroundservice.exe", "ealauncher.exe", "origin.exe",
    "ubisoftconnect.exe", "upc.exe", "upcwebcore.exe",
    "gogalaxy.exe", "galaxyclient.exe",
    "xboxpcapp.exe", "xboxgamebar.exe", "gamebar.exe", "gamebarftserver.exe",
    "gamingservices.exe", "gamingservicesnet.exe",
    "playnite.desktopapp.exe", "heroic.exe", "itch.exe", "curseforge.exe",
    "rockstarservice.exe", "socialclubhelper.exe", "hyp.exe",
    # Anti-Cheats & Protected Game Services
    "easyanticheat.exe", "easyanticheat_eos.exe", "easyanticheat_setup.exe",
    "beservice.exe", "beservice_x64.exe", "battleye.exe",
    "eaanticheat.gameservice.exe", "eaanticheat.gameservicelauncher.exe",
    "vgc.exe", "vgtray.exe",
    "faceit.exe", "faceitclient.exe", "faceitservice.exe",
    "esportal.exe", "eseaclient.exe",
    "punkbuster.exe", "pnkbstra.exe", "pnkbstrb.exe",
    "sguard64.exe", "sguardsvc64.exe", "gamemon.des", "gamemon64.des",
    "javaw.exe", "java.exe", "minecraft.exe", "minecraftlauncher.exe",
    "robloxplayerbeta.exe",
    # Voice, Capture, Overlays, Remote Play, GPU & Peripheral Helpers
    "discord.exe", "discordptb.exe", "discordcanary.exe",
    "ts3client_win64.exe", "teamspeak.exe", "mumble.exe",
    "obs64.exe", "obs32.exe", "streamlabs obs.exe",
    "parsec.exe", "parsecd.exe", "moonlight.exe", "sunshine.exe",
    "nvcontainer.exe", "nvidia overlay.exe", "nvidia share.exe", "nvwebhelper64.exe",
    "radeonsoftware.exe", "amdow.exe",
    "rtss.exe", "rtsshooksloader64.exe", "msiafterburner.exe",
    "overwolf.exe", "overwolfbrowser.exe", "blitz.exe", "porofessor.exe", "medal.exe",
    "steelseriesgg.exe", "lghub.exe", "lghub_agent.exe",
    "gameinputsvc.exe", "gamingtcui.exe", "xboxappservices.exe",
    # OS, Security, & Developer Tools
    "system", "svchost.exe", "services.exe", "lsass.exe",
    "antigravity.exe", "language_server_windows_x64.exe",
}

GAMING_PROCESS_PREFIXES: Tuple[str, ...] = (
    "easyanticheat",
    "eaanticheat",
    "beservice",
    "battleye",
    "riotclient",
    "steam",
    "epicgames",
    "discord",
    "xbox",
    "gamingservices",
    "gameinput",
    "rtss",
    "sguard",
    "parsec",
)

GAMING_INSTALL_PATH_MARKERS: Tuple[str, ...] = (
    "\\steamapps\\",
    "\\steamlibrary\\",
    "\\steam\\",
    "\\epic games\\",
    "\\riot games\\",
    "\\riot vanguard\\",
    "\\ea games\\",
    "\\ea anticheat\\",
    "\\origin games\\",
    "\\electronic arts\\",
    "\\ubisoft\\",
    "\\rockstar games\\",
    "\\gog galaxy\\",
    "\\battle.net\\",
    "\\blizzard\\",
    "\\xboxgames\\",
    "\\windowsapps\\",
    "\\easyanticheat\\",
    "\\battleye\\",
    "\\curseforge\\",
    "\\modrinth\\",
    "\\playnite\\",
    "\\heroic\\",
    "\\games\\",
)

# Legitimate JIT, WebView2, Electron, CLR, JVM, Python, and IDE runtimes that allocate
# MEM_PRIVATE / MEM_MAPPED executable pages during normal code execution.
JIT_AND_DYNAMIC_CODE_PROCESSES: Set[str] = {
    "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe",
    "opera.exe", "opera_gx.exe", "vivaldi.exe", "thorium.exe", "waterfox.exe",
    "node.exe", "code.exe", "cursor.exe", "windsurf.exe", "electron.exe",
    "dotnet.exe", "java.exe", "javaw.exe", "python.exe", "pythonw.exe", "py.exe",
    "powershell.exe", "pwsh.exe", "devenv.exe", "msbuild.exe", "rider64.exe",
    "idea64.exe", "pycharm64.exe", "webstorm64.exe", "clion64.exe", "goland64.exe",
    "rust-analyzer.exe", "antigravity.exe",
    "discord.exe", "discordptb.exe", "discordcanary.exe",
    "teams.exe", "ms-teams.exe", "slack.exe", "spotify.exe", "steamwebhelper.exe",
    "zoom.exe", "notion.exe", "obsidian.exe", "figma.exe", "postman.exe",
    "telegram.exe", "whatsapp.exe", "signal.exe",
}

UNTRUSTED_STAGING_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\appdata\\local\\temp\\",
)

_dns_cache_lock = threading.Lock()
_cached_dns_ips: Set[str] = set()
_cached_dns_ts: float = 0.0

_sig_cache_lock = threading.Lock()
_sig_cache: Dict[str, Tuple[bool, float]] = {}


def is_jit_or_dynamic_runtime_process(process_name: str = "", exe_path: str = "") -> bool:
    """Returns True for known JIT, WebView2, CLR, script runtime, and Electron/CEF processes outside staging dirs."""
    norm_path = (exe_path or "").strip().lower().replace("/", "\\")
    if norm_path and is_path_in_untrusted_staging_dir(norm_path):
        return False
    pname = (process_name or "").strip().lower()
    return pname in JIT_AND_DYNAMIC_CODE_PROCESSES


def is_gaming_or_anticheat_process(process_name: str = "", exe_path: str = "") -> bool:
    """Returns True when a process matches known gaming, launcher, overlay, or anti-cheat traits."""
    norm_path = (exe_path or "").strip().lower().replace("/", "\\")
    if norm_path and is_path_in_untrusted_staging_dir(norm_path):
        return False

    pname = (process_name or "").strip().lower()
    if pname in ("svchost.exe", "services.exe", "lsass.exe"):
        # Never exempt spoofs of core Windows system binaries running outside System32/SysWOW64
        if not norm_path or ("\\system32\\" not in norm_path and "\\syswow64\\" not in norm_path):
            return False

    if pname in TRUSTED_GAMING_AND_VOICE_PROCESSES:
        return True
    if any(pname.startswith(prefix) for prefix in GAMING_PROCESS_PREFIXES):
        return True

    if norm_path and any(marker in norm_path for marker in GAMING_INSTALL_PATH_MARKERS):
        return True
    return False


def is_path_in_untrusted_staging_dir(exe_path: str) -> bool:
    """Returns True when an executable resides in Temp, Downloads, or Public staging folders."""
    norm = (exe_path or "").strip().lower().replace("/", "\\")
    return bool(norm and any(marker in norm for marker in UNTRUSTED_STAGING_MARKERS))


def get_active_dns_server_ips() -> Set[str]:
    """Reads configured IPv4/IPv6 DNS servers from Windows registry without spawning subprocesses."""
    global _cached_dns_ips, _cached_dns_ts
    now = time.time()
    with _dns_cache_lock:
        if _cached_dns_ts and (now - _cached_dns_ts) < 30.0:
            return set(_cached_dns_ips)

    found: Set[str] = set()
    if sys.platform == "win32":
        try:
            import winreg
            for key_base in (
                r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
                r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces",
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_base) as parent:
                        sub_count = winreg.QueryInfoKey(parent)[0]
                        for i in range(sub_count):
                            try:
                                sub_name = winreg.EnumKey(parent, i)
                                with winreg.OpenKey(parent, sub_name) as iface_key:
                                    for val_name in ("NameServer", "DhcpNameServer"):
                                        try:
                                            raw_val, _ = winreg.QueryValueEx(iface_key, val_name)
                                            for tok in str(raw_val).replace(",", " ").split():
                                                tok = tok.strip()
                                                if tok:
                                                    found.add(tok.lower())
                                        except OSError:
                                            continue
                            except OSError:
                                continue
                except OSError:
                    continue
        except Exception:
            pass

    with _dns_cache_lock:
        _cached_dns_ips = found
        _cached_dns_ts = now
        return set(_cached_dns_ips)


def is_non_routable_or_critical_ip(ip_str: str, include_private: bool = True) -> bool:
    """Returns True for loopback, LAN, CGNAT, multicast, broadcast, unspecified, or active DNS IPs."""
    clean = (ip_str or "").strip().lower()
    if not clean or clean in ("localhost", "0.0.0.0", "::", "255.255.255.255"):
        return True
    if clean in PUBLIC_DNS_RESOLVERS or clean in get_active_dns_server_ips():
        return True
    try:
        net = ipaddress.ip_network(clean, strict=False)
        if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
            return True
        if isinstance(net, ipaddress.IPv4Network):
            if net.subnet_of(_CGNAT_NET):
                return True
            if include_private and any(net.subnet_of(p_net) for p_net in _RFC1918_NETS):
                return True
        elif isinstance(net, ipaddress.IPv6Network):
            if include_private and net.subnet_of(_IPV6_ULA_NET):
                return True
        return False
    except ValueError:
        return clean.startswith("127.") or clean in ("localhost", "::1")


def is_trusted_signed_binary_cached(exe_path: str) -> bool:
    """Checks Authenticode signature with a 5-minute in-memory cache (skips staging folders)."""
    clean_path = (exe_path or "").strip().strip('"')
    if not clean_path or not os.path.isfile(clean_path):
        return False
    if is_path_in_untrusted_staging_dir(clean_path):
        return False

    key = os.path.normcase(clean_path)
    now = time.time()
    with _sig_cache_lock:
        cached = _sig_cache.get(key)
        if cached and (now - cached[1]) < 300.0:
            return cached[0]

    is_valid = False
    try:
        from backend.antivirus import verify_file_signature
        is_valid, _ = verify_file_signature(clean_path)
    except Exception:
        is_valid = False

    with _sig_cache_lock:
        if len(_sig_cache) > 512:
            _sig_cache.clear()
        _sig_cache[key] = (bool(is_valid), now)
    return bool(is_valid)
