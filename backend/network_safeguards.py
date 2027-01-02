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
from typing import Any, Dict, Optional, Set, Tuple

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_RFC1918_NETS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)
_IPV6_ULA_NET = ipaddress.ip_network("fc00::/7")
_TEREDO_NET = ipaddress.ip_network("2001::/32")
_NAT64_NET = ipaddress.ip_network("64:ff9b::/96")

_active_profile_lock = threading.Lock()
_global_active_profile: str = ""

PUBLIC_DNS_RESOLVERS: Set[str] = {
    "1.1.1.1", "1.0.0.1",
    "1.1.1.2", "1.0.0.2",
    "1.1.1.3", "1.0.0.3",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "9.9.9.10", "149.112.112.10",
    "76.76.2.0", "76.76.10.0",
    "76.76.2.1", "76.76.10.1",
    "76.76.2.2", "76.76.10.2",
    "76.76.2.4", "76.76.10.4",
    "208.67.222.222", "208.67.220.220",
    "208.67.222.123", "208.67.220.123",
    "8.26.56.26", "8.20.247.20",
    "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2606:4700:4700::1112", "2606:4700:4700::1002",
    "2606:4700:4700::1113", "2606:4700:4700::1003",
    "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2620:fe::fe", "2620:fe::9",
    "2620:fe::10", "2620:fe::fe:10",
    "2606:1a40::", "2606:1a40:1::",
    "2606:1a40::1", "2606:1a40:1::1",
    "2606:1a40::2", "2606:1a40:1::2",
    "2606:1a40::4", "2606:1a40:1::4",
    "2620:119:35::35", "2620:119:53::53",
    "2620:119:35::123", "2620:119:53::123",
}

GAMING_PROCESS_SUFFIXES: Tuple[str, ...] = (
    "-win64-shipping.exe",
    "-win32-shipping.exe",
    "-win64-test.exe",
    "-shipping.exe",
    "_shipping.exe",
    "-win64-dx12.exe",
    "-win64-vk.exe",
    ".bin.x86_64.exe",
    "_be.exe",
    "_eos.exe",
)

TRUSTED_GAMING_AND_VOICE_PROCESSES: Set[str] = {
    # Game Platforms, Launchers & Crash Reporters
    "steam.exe", "steamwebhelper.exe", "steamservice.exe", "gameoverlayui.exe",
    "steamerrorreporter.exe", "steamerrorreporter64.exe", "streaming_client.exe",
    "vrserver.exe", "vrcompositor.exe", "vrmonitor.exe", "gldriverquery64.exe",
    "epicgameslauncher.exe", "epicwebhelper.exe", "eosoverlayrenderer-win64-shipping.exe",
    "eosoverlayrenderer-win32-shipping.exe",
    "battle.net.exe", "agent.exe",
    "riotclientservices.exe", "riotclientux.exe", "riotclientuxrender.exe",
    "eadesktop.exe", "eabackgroundservice.exe", "ealauncher.exe", "origin.exe",
    "ubisoftconnect.exe", "upc.exe", "upcwebcore.exe",
    "gogalaxy.exe", "galaxyclient.exe", "galaxyclientservice.exe",
    "xboxapp.exe", "xboxpcapp.exe", "xboxgamebar.exe", "gamebar.exe", "gamebarft.exe", "gamebarftserver.exe",
    "gamingservices.exe", "gamingservicesnet.exe",
    "playnite.desktopapp.exe", "playnite.fullscreenapp.exe", "prismlauncher.exe", "modrinth app.exe",
    "heroic.exe", "itch.exe", "curseforge.exe",
    "rockstarlauncher.exe", "rockstarservice.exe", "socialclubhelper.exe", "hyp.exe",
    "unitycrashhandler64.exe", "unitycrashhandler32.exe", "crashpad_handler.exe",
    "unrealcefsubprocess.exe", "crashreportclient.exe", "crashreportclient-win64-shipping.exe",
    # Anti-Cheats & Protected Game Services
    "easyanticheat.exe", "easyanticheat_eos.exe", "easyanticheat_setup.exe",
    "start_protected_game.exe",
    "beservice.exe", "beservice_x64.exe", "bedaisy.sys", "battleye.exe",
    "eaanticheat.gameservice.exe", "eaanticheat.gameservicelauncher.exe",
    "vgc.exe", "vgk.sys", "vgtray.exe",
    "ricochet.exe", "atvi-randgrid_sr.sys",
    "faceit.exe", "faceitclient.exe", "faceitservice.exe",
    "esportal.exe", "eseaclient.exe",
    "punkbuster.exe", "pnkbstra.exe", "pnkbstrb.exe",
    "xigncode3.exe", "wellbia.exe", "nprotect.exe",
    "sguard64.exe", "sguardsvc64.exe", "gamemon.des", "gamemon64.des",
    "minecraft.exe", "minecraftlauncher.exe",
    "robloxplayerbeta.exe", "robloxstudiobeta.exe",
    # Popular Game Executables
    "cod.exe", "cs2.exe", "dota2.exe", "hl2.exe", "valorant.exe", "valorant-win64-shipping.exe",
    "leagueclient.exe", "leagueclientux.exe", "league of legends.exe",
    "fortniteclient-win64-shipping.exe", "overwatch.exe", "wow.exe", "wowclassic.exe",
    "diablo iv.exe", "destiny2.exe", "r5apex.exe", "r5apex_dx12.exe", "tslgame.exe",
    "playgtav.exe", "gtav.exe", "gta5.exe", "gta5_enhanced.exe", "rdr2.exe",
    "genshinimpact.exe", "yuanshen.exe", "starrail.exe", "zenlesszonezero.exe",
    "helldivers2.exe", "eldenring.exe", "rustclient.exe", "escapefromtarkov.exe",
    "palworld-win64-shipping.exe", "squadgame.exe", "warframe.x64.exe",
    # Voice, Capture, Overlays, Remote Play, GPU & Peripheral Helpers
    "discord.exe", "discordptb.exe", "discordcanary.exe",
    "ts3client_win64.exe", "ts5.exe", "teamspeak.exe", "mumble.exe",
    "obs64.exe", "obs32.exe", "streamlabs obs.exe",
    "parsec.exe", "parsecd.exe", "moonlight.exe", "sunshine.exe",
    "nvcontainer.exe", "nvdisplay.container.exe", "nvidia overlay.exe", "nvidia share.exe",
    "nvwebhelper64.exe", "nvtelemetrycontainer.exe", "nvbackend.exe", "geforceexperience.exe",
    "radeonsoftware.exe", "amdrsserv.exe", "amdow.exe",
    "rtss.exe", "rtsshooksloader64.exe", "msiafterburner.exe",
    "overwolf.exe", "overwolfbrowser.exe", "blitz.exe", "porofessor.exe",
    "medal.exe", "medalencoder.exe", "outplayed.exe",
    "losslessscaling.exe", "specialk32.exe", "specialk64.exe",
    "presentmon.exe", "capframex.exe", "hwinfo64.exe", "hwinfo32.exe",
    "openhardwaremonitor.exe", "librehardwaremonitor.exe", "fancontrol.exe",
    "modorganizer.exe", "vortex.exe", "redprelauncher.exe",
    "skse64_loader.exe", "f4se_loader.exe", "sfse_loader.exe", "nvse_loader.exe", "obse_loader.exe",
    "hoyolauncher.exe", "wegame.exe", "tgp_daemon.exe",
    "steelseriesgg.exe", "lghub.exe", "lghub_agent.exe", "razer synapse 3.exe", "icue.exe",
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
    "vgtray",
    "punkbuster",
    "pnkbstr",
    "unitycrashhandler",
    "crashreportclient",
    "steam",
    "epicgames",
    "ubisoft",
    "battle.net",
    "discord",
    "xbox",
    "gamingservices",
    "gameinput",
    "rtss",
    "sguard",
    "parsec",
    "faceit",
    "overwolf",
    "curseforge",
    "prismlauncher",
    "specialk",
    "reshade",
    "hoyolauncher",
)

GAMING_INSTALL_PATH_MARKERS: Tuple[str, ...] = (
    "\\steamapps\\",
    "\\steamlibrary\\",
    "\\steam\\",
    "\\epic games\\",
    "\\epic\\",
    "\\riot games\\",
    "\\riot vanguard\\",
    "\\ea games\\",
    "\\ea anticheat\\",
    "\\origin games\\",
    "\\electronic arts\\",
    "\\ubisoft\\",
    "\\ubisoft game launcher\\",
    "\\rockstar games\\",
    "\\gog galaxy\\",
    "\\gog games\\",
    "\\battle.net\\",
    "\\blizzard\\",
    "\\xboxgames\\",
    "\\windowsapps\\",
    "\\modifiablewindowsapps\\",
    "\\easyanticheat\\",
    "\\battleye\\",
    "\\faceit\\",
    "\\curseforge\\",
    "\\modrinth\\",
    "\\prismlauncher\\",
    "\\overwolf\\",
    "\\playnite\\",
    "\\heroic\\",
    "\\wargaming",
    "\\gaijin\\",
    "\\hoyoverse\\",
    "\\hoyogame\\",
    "\\mihoyo\\",
    "\\kuro game\\",
    "\\wuthering waves\\",
    "\\battlestate games\\",
    "\\robertsspaceindustries\\",
    "\\bethesda.net launcher\\",
    "\\games\\",
    "\\modorganizer\\",
    "\\vortex\\",
)

# Legitimate web browsers whose multi-tab / multi-CDN traffic, file uploads/downloads,
# WebView subprocesses, and JIT allocations must never trigger automated firewall blocks.
TRUSTED_WEB_BROWSER_PROCESSES: Set[str] = {
    "chrome.exe", "msedge.exe", "msedgewebview2.exe", "firefox.exe", "brave.exe",
    "opera.exe", "opera_gx.exe", "vivaldi.exe", "thorium.exe", "waterfox.exe",
    "chromium.exe", "arc.exe", "zen.exe", "librewolf.exe", "floorp.exe",
    "duckduckgo.exe", "comet.exe", "palemoon.exe", "seamonkey.exe", "maxthon.exe",
    "dragon.exe",
}

# Legitimate JIT, WebView2, Electron, CLR, JVM, Python, and IDE runtimes that allocate
# MEM_PRIVATE / MEM_MAPPED executable pages during normal code execution.
JIT_AND_DYNAMIC_CODE_PROCESSES: Set[str] = TRUSTED_WEB_BROWSER_PROCESSES | {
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

# Shared DLL substring markers identifying legitimate JIT/CLR/WebView/game-engine/overlay
# runtimes loaded inside host processes that legitimately execute dynamic private/mapped pages.
DYNAMIC_JIT_AND_OVERLAY_MODULE_MARKERS: Tuple[str, ...] = (
    "clr.dll", "coreclr.dll", "mscorwks.dll", "libcef.dll",
    "embeddedbrowserwebview.dll", "msedgewebview2", "qt5qml.dll",
    "qt6qml.dll", "qt5webengine", "qt6webengine", "qtwebenginecore.dll",
    "chrome.dll", "msedge.dll", "opera_browser.dll", "v8.dll", "v8_libbase.dll",
    "python3", "node.dll", "jvm.dll", "chakra.dll", "chakrahost.dll",
    "jscript9.dll", "xul.dll", "mozjs", "mono-2.0", "unityplayer.dll",
    "gameassembly.dll", "luajit", "xlua", "tolua", "slua",
    "steam_api.dll", "steam_api64.dll", "gameoverlayrenderer.dll", "gameoverlayrenderer64.dll",
    "eossdk-", "eosovh-", "discord_game_sdk.dll", "easyanticheat", "battleye",
    "reshade32.dll", "reshade64.dll", "specialk32.dll", "specialk64.dll",
    "rtsshooks", "nvspcap", "amdow.dll", "oo2core_", "fmod.dll", "fmodstudio.dll",
    "bink2w64.dll", "binkw64.dll",
)


def has_dynamic_jit_or_game_module(proc_obj: Any) -> bool:
    """Returns True if `proc_obj` maps an embedded JIT, WebView, game engine, or overlay DLL."""
    if proc_obj is None:
        return False
    try:
        for mm in proc_obj.memory_maps(grouped=True):
            mp = (getattr(mm, "path", None) or "").lower()
            if mp and any(marker in mp for marker in DYNAMIC_JIT_AND_OVERLAY_MODULE_MARKERS):
                return True
    except Exception:
        return False
    return False


UNTRUSTED_STAGING_MARKERS: Tuple[str, ...] = (
    "\\temp\\",
    "\\tmp\\",
    "\\downloads\\",
    "\\users\\public\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\local\\microsoft\\windows\\inetcache\\",
    "\\$recycle.bin\\",
)

_dns_cache_lock = threading.Lock()
_cached_dns_ips: Set[str] = set()
_cached_dns_ts: float = 0.0

_sig_cache_lock = threading.Lock()
_sig_cache: Dict[str, Tuple[bool, float]] = {}

_net_conn_cache_lock = threading.Lock()
_net_conn_cache_items: Optional[list] = None
_net_conn_cache_ts: float = 0.0
try:
    import psutil as _psutil_ref
    _REAL_PSUTIL_NET_CONNECTIONS = getattr(_psutil_ref, "net_connections", None)
except Exception:
    _REAL_PSUTIL_NET_CONNECTIONS = None


def get_shared_inet_connections(psutil_mod: Any, max_age_sec: float = 1.2) -> list:
    """
    Coalesces concurrent psutil.net_connections(kind='inet') calls across monitoring daemons
    within max_age_sec while preserving direct pass-through if psutil is mocked in tests.
    """
    global _net_conn_cache_items, _net_conn_cache_ts
    fn = getattr(psutil_mod, "net_connections", None)
    if fn is None:
        return []
    if _REAL_PSUTIL_NET_CONNECTIONS is None or fn is not _REAL_PSUTIL_NET_CONNECTIONS:
        return list(fn(kind="inet"))

    now = time.monotonic()
    with _net_conn_cache_lock:
        if _net_conn_cache_items is not None and (now - _net_conn_cache_ts) < max_age_sec:
            return list(_net_conn_cache_items)

    conns = list(fn(kind="inet"))
    with _net_conn_cache_lock:
        _net_conn_cache_items = conns
        _net_conn_cache_ts = time.monotonic()
    return list(conns)


def is_trusted_web_browser_process(process_name: str = "", exe_path: str = "") -> bool:
    """Returns True for legitimate web browsers running outside untrusted staging folders."""
    norm_path = (exe_path or "").strip().strip('"').lower().replace("/", "\\")
    if norm_path and is_path_in_untrusted_staging_dir(norm_path):
        return False
    pname = (process_name or "").strip().lower()
    if not pname and norm_path:
        pname = os.path.basename(norm_path)
    if pname == "launcher.exe":
        return "\\opera" in norm_path
    return pname in TRUSTED_WEB_BROWSER_PROCESSES


def is_jit_or_dynamic_runtime_process(process_name: str = "", exe_path: str = "") -> bool:
    """Returns True for known JIT, WebView2, CLR, script runtime, and Electron/CEF processes outside staging dirs."""
    norm_path = (exe_path or "").strip().lower().replace("/", "\\")
    if norm_path and is_path_in_untrusted_staging_dir(norm_path):
        return False
    pname = (process_name or "").strip().lower()
    return pname in JIT_AND_DYNAMIC_CODE_PROCESSES


def set_global_active_profile(profile_name: Optional[str]) -> None:
    """Tracks the active firewall profile name for engines lacking a direct profiles reference."""
    global _global_active_profile
    clean = str(profile_name or "").strip()
    with _active_profile_lock:
        _global_active_profile = clean


def get_global_active_profile() -> str:
    """Returns the last globally synchronized firewall profile name."""
    with _active_profile_lock:
        return _global_active_profile


def is_gaming_profile_active(profiles_mgr: Any = None, active_profile_name: Optional[str] = None) -> bool:
    """Returns True when the effective firewall profile is Gaming."""
    if active_profile_name is not None and str(active_profile_name).strip():
        return str(active_profile_name).strip().lower() == "gaming"
    if profiles_mgr is not None:
        try:
            if hasattr(profiles_mgr, "get_active_profile"):
                prof = profiles_mgr.get_active_profile()
            else:
                prof = getattr(profiles_mgr, "active_profile", "")
            if prof:
                return str(prof).strip().lower() == "gaming"
        except Exception:
            pass
    return get_global_active_profile().strip().lower() == "gaming"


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
    if pname and any(pname.startswith(prefix) for prefix in GAMING_PROCESS_PREFIXES):
        return True
    if pname and any(pname.endswith(suffix) for suffix in GAMING_PROCESS_SUFFIXES):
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


def _normalize_ip_token(ip_str: str) -> str:
    clean = (ip_str or "").strip().lower()
    if clean.startswith("[") and "]" in clean:
        clean = clean[1:clean.index("]")]
    elif clean.count(":") == 1 and "/" not in clean:
        clean = clean.split(":", 1)[0]
    if "%" in clean:
        clean = clean.split("%", 1)[0]
    return clean


_BASE_PROT_V4_NETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
)
_BASE_PROT_V6_NETS: Tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)
_PUBLIC_DNS_NETS: Tuple[Any, ...] = tuple(
    ipaddress.ip_network(_normalize_ip_token(_tok), strict=False)
    for _tok in PUBLIC_DNS_RESOLVERS
    if _tok
)


def is_non_routable_or_critical_ip(ip_str: str, include_private: bool = True) -> bool:
    """Returns True for loopback, LAN, CGNAT, multicast, broadcast, unspecified, supernets, or active DNS IPs."""
    clean = _normalize_ip_token(ip_str)
    if not clean or clean in ("localhost", "0.0.0.0", "::", "255.255.255.255"):
        return True
    try:
        net = ipaddress.ip_network(clean, strict=False)
        if net.prefixlen == 0:
            return True
        if isinstance(net, ipaddress.IPv6Network):
            addr = net.network_address
            if getattr(addr, "ipv4_mapped", None) is not None and net.prefixlen >= 96:
                v4_net = ipaddress.ip_network(f"{addr.ipv4_mapped}/{net.prefixlen - 96}", strict=False)
                return is_non_routable_or_critical_ip(str(v4_net), include_private=include_private)
        # Check precompiled public DNS resolver networks + dynamic active DNS IPs
        for dns_net in _PUBLIC_DNS_NETS:
            if type(dns_net) is type(net) and net.overlaps(dns_net):
                return True
        for dns_tok in get_active_dns_server_ips():
            try:
                dns_net = ipaddress.ip_network(_normalize_ip_token(dns_tok), strict=False)
                if type(dns_net) is type(net) and net.overlaps(dns_net):
                    return True
            except ValueError:
                continue
        if net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified:
            return True
        if isinstance(net, ipaddress.IPv4Network):
            if net.overlaps(_CGNAT_NET):
                return True
            if any(net.overlaps(pn) for pn in _BASE_PROT_V4_NETS):
                return True
            if include_private and any(net.overlaps(p_net) for p_net in _RFC1918_NETS):
                return True
        elif isinstance(net, ipaddress.IPv6Network):
            if any(net.overlaps(pn) for pn in _BASE_PROT_V6_NETS):
                return True
            if include_private and net.overlaps(_IPV6_ULA_NET):
                return True
        return False
    except ValueError:
        return clean.startswith("127.") or clean in ("localhost", "::1")


def is_protected_gaming_ip(ip_str: str) -> bool:
    """Returns True for non-routable/DNS IPs plus Teredo/NAT64 relay tunnels needed by Xbox Live and games."""
    if is_non_routable_or_critical_ip(ip_str, include_private=True):
        return True
    clean = _normalize_ip_token(ip_str)
    if not clean:
        return True
    try:
        net = ipaddress.ip_network(clean, strict=False)
        if isinstance(net, ipaddress.IPv6Network):
            if net.subnet_of(_TEREDO_NET) or net.subnet_of(_NAT64_NET):
                return True
    except ValueError:
        pass
    return False


def is_trusted_signed_binary_cached(exe_path: str, allow_staging: bool = False) -> bool:
    """Checks Authenticode signature with a 10-minute in-memory cache."""
    clean_path = (exe_path or "").strip().strip('"')
    if not clean_path:
        return False
    if not allow_staging and is_path_in_untrusted_staging_dir(clean_path):
        return False

    key = os.path.normcase(clean_path)
    now = time.time()
    try:
        st = os.stat(clean_path)
        if not os.path.isfile(clean_path):
            return False
        file_sig = (int(st.st_mtime_ns), int(st.st_size))
    except OSError:
        return False

    with _sig_cache_lock:
        cached = _sig_cache.get(key)
        if cached and len(cached) == 3:
            cached_ok, cached_ts, cached_fsig = cached
            if cached_fsig == file_sig and (now - cached_ts) < 600.0:
                return cached_ok

    is_valid = False
    try:
        from backend.antivirus import verify_file_signature
        is_valid, _ = verify_file_signature(clean_path)
    except Exception:
        is_valid = False

    with _sig_cache_lock:
        if len(_sig_cache) >= 2048:
            # Drop oldest half instead of wiping the entire hot cache
            stale_keys = [k for k, _ in sorted(_sig_cache.items(), key=lambda kv: kv[1][1])[:1024]]
            for sk in stale_keys:
                _sig_cache.pop(sk, None)
        _sig_cache[key] = (bool(is_valid), now, file_sig)
    return bool(is_valid)
