"""
Vitorius Firewall Win - Service & Application Scanner for Windows 11
Discovers Windows system services, listening server daemons, and installed desktop applications
via Windows Registry, netsh, sc.exe, and active network telemetry.
"""

import hashlib
import os
import re
import sys
import subprocess
import logging
from dataclasses import dataclass, field, asdict
from typing import List, Tuple, Dict, Any, Optional, Set
from backend.core_win import _normalize_exec_path, _app_rule_candidate_names, _is_same_program

logger = logging.getLogger('vitorius.win.scanner')

try:
    import winreg
    HAS_WINREG = True
except ImportError:
    HAS_WINREG = False


@dataclass
class ScannedItem:
    id: str                                     # Unique identifier, e.g. "svc:w32time" or "app:steam"
    name: str                                   # Human readable name
    category: str                               # "service" or "app"
    item_type: str                              # "windows_service", "listening_daemon", "desktop_app"
    icon: str                                   # Icon identifier
    description: str                            # Short description
    service_name: str = ""                      # Windows service name if applicable
    exec_name: str = ""                         # Binary name
    exec_path: str = ""                         # Full executable path
    ports: List[Tuple[str, str]] = field(default_factory=list) # List of (port, protocol)
    is_running: bool = False
    pids: List[int] = field(default_factory=list)
    is_enabled: bool = True                     # Allowed through firewall
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return asdict(self)


KNOWN_WINDOWS_SERVICES = {
    'sshd': {
        'name': 'OpenSSH SSH Server',
        'desc': 'Secure remote terminal server',
        'ports': [('22', 'tcp')],
        'category': 'service'
    },
    'LanmanServer': {
        'name': 'Server (SMB File Sharing)',
        'desc': 'Supports file, print, and named-pipe sharing',
        'ports': [('445', 'tcp'), ('139', 'tcp')],
        'category': 'service'
    },
    'W32Time': {
        'name': 'Windows Time Service',
        'desc': 'Maintains date and time synchronization (NTP)',
        'ports': [('123', 'udp')],
        'category': 'service'
    },
    'Dnscache': {
        'name': 'DNS Client',
        'desc': 'Resolves and caches Domain Name System names',
        'ports': [('53', 'udp')],
        'category': 'service'
    },
    'TermService': {
        'name': 'Remote Desktop Services (RDP)',
        'desc': 'Allows users to connect remotely to this computer',
        'ports': [('3389', 'tcp'), ('3389', 'udp')],
        'category': 'service'
    },
    'W3SVC': {
        'name': 'Internet Information Services (IIS)',
        'desc': 'Provides Web and HTTP server infrastructure',
        'ports': [('80', 'tcp'), ('443', 'tcp')],
        'category': 'service'
    }
}

KNOWN_DESKTOP_APPS = {
    'steam.exe': ('Steam Client', 'Digital gaming distribution client', 'app', [('27015-27030', 'udp')]),
    'discord.exe': ('Discord', 'Voice, video, and text communication service', 'app', [('50001', 'udp')]),
    'chrome.exe': ('Google Chrome', 'Web browser', 'app', []),
    'firefox.exe': ('Mozilla Firefox', 'Web browser', 'app', []),
    'brave.exe': ('Brave Browser', 'Privacy web browser', 'app', []),
    'msedge.exe': ('Microsoft Edge', 'Web browser', 'app', []),
    'qbittorrent.exe': ('qBittorrent', 'P2P BitTorrent client', 'app', [('6881', 'tcp'), ('6881', 'udp')]),
    'spotify.exe': ('Spotify Music', 'Music streaming client', 'app', []),
    'Plex Media Server.exe': ('Plex Media Server', 'Personal media streaming server', 'service', [('32400', 'tcp')]),
    'code.exe': ('Visual Studio Code', 'Development environment', 'app', []),
}


class WindowsServiceAppScanner:
    """Discovers installed applications, active network sockets, and Windows network services."""

    def __init__(self):
        self._cached_items: List[ScannedItem] = []
        self._item_cand_cache: Dict[Tuple[str, str], Tuple[str, Tuple[str, ...]]] = {}
        self._sync_cache_key: Optional[Tuple[int, int, int]] = None

    def get_cached_items(self) -> List[ScannedItem]:
        return list(self._cached_items)

    def _get_item_match_keys(self, name: str, exec_path: str) -> Tuple[str, Tuple[str, ...]]:
        """Returns cached (normcase_exec_path, block_candidate_rule_names) for fast state sync."""
        key = (name, exec_path)
        cached = self._item_cand_cache.get(key)
        if cached is not None:
            return cached
        norm_path = _normalize_exec_path(exec_path)
        norm_case = os.path.normcase(norm_path) if norm_path else ""
        block_cands, _ = _app_rule_candidate_names(name, norm_path)
        res = (norm_case, tuple(block_cands))
        if len(self._item_cand_cache) > 4096:
            self._item_cand_cache.clear()
        self._item_cand_cache[key] = res
        return res

    @staticmethod
    def _collect_active_block_rules(fw_core) -> Tuple[Set[str], Set[str]]:
        """Extracts active VitoriusFW blocked program paths (normcase) and rule names in one pass."""
        blocked_programs: Set[str] = set()
        blocked_names: Set[str] = set()
        if fw_core and hasattr(fw_core, "list_vitorius_rules"):
            try:
                for r in fw_core.list_vitorius_rules():
                    if r.get("action") == "block" and r.get("enabled", True):
                        rname = r.get("name", "")
                        if rname:
                            blocked_names.add(rname)
                        prog = (r.get("program", "") or "").strip().strip('"')
                        if prog and prog.lower() not in ("any", "*"):
                            blocked_programs.add(os.path.normcase(_normalize_exec_path(prog)))
            except Exception:
                pass
        return blocked_programs, blocked_names

    @staticmethod
    def _is_item_blocked(
        category: str,
        name: str,
        exec_path: str,
        ports: List[Tuple[str, str]],
        blocked_programs: Any,
        blocked_names: Set[str],
        match_keys: Optional[Tuple[str, Tuple[str, ...]]] = None,
    ) -> bool:
        """Determines whether an app or service is blocked by name, stem, port, or binary path."""
        if category == "service" and ports:
            if any(f"VitoriusFW_Port_{p}_{proto.upper()}_IN" in blocked_names for p, proto in ports):
                return True

        if match_keys is not None:
            norm_case, block_cands = match_keys
        else:
            norm_path = _normalize_exec_path(exec_path)
            norm_case = os.path.normcase(norm_path) if norm_path else ""
            block_cands, _ = _app_rule_candidate_names(name, norm_path)

        if any(cand in blocked_names for cand in block_cands):
            return True

        if norm_case:
            if isinstance(blocked_programs, set):
                if norm_case in blocked_programs:
                    return True
            else:
                for r in blocked_programs:
                    if _is_same_program(r.get("program", ""), norm_case):
                        return True
        return False

    def sync_blocked_states(self, fw_core, force: bool = False) -> None:
        """Synchronizes cached items' is_enabled state with live Windows Firewall rules."""
        if not self._cached_items or not fw_core:
            return
        fw_epoch = getattr(fw_core, "_cache_epoch", None)
        first_id = self._cached_items[0].id
        last_id = self._cached_items[-1].id
        sync_key = (id(fw_core), int(fw_epoch), len(self._cached_items), first_id, last_id) if fw_epoch is not None else None
        if not force and sync_key is not None and self._sync_cache_key == sync_key:
            return
        blocked_programs, blocked_names = self._collect_active_block_rules(fw_core)
        get_keys = self._get_item_match_keys
        for itm in self._cached_items:
            keys = get_keys(itm.name, itm.exec_path)
            itm.is_enabled = not self._is_item_blocked(
                itm.category, itm.name, itm.exec_path, itm.ports,
                blocked_programs, blocked_names, match_keys=keys,
            )
        self._sync_cache_key = sync_key

    def scan_registry_installed_apps(self) -> List[ScannedItem]:
        """Scans Windows Registry uninstall keys to enumerate installed software inventory."""
        if not HAS_WINREG:
            return []

        installed_items: List[ScannedItem] = []
        reg_paths = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")
        ]

        seen_names: Set[str] = set()

        for root_key, subkey_str in reg_paths:
            try:
                with winreg.OpenKey(root_key, subkey_str) as key:
                    num_subkeys = winreg.QueryInfoKey(key)[0]
                    for i in range(num_subkeys):
                        try:
                            subkey_name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, subkey_name) as app_key:
                                try:
                                    raw_dn = winreg.QueryValueEx(app_key, "DisplayName")[0]
                                    display_name = raw_dn.strip() if isinstance(raw_dn, str) else ""
                                except OSError:
                                    continue

                                if not display_name or display_name in seen_names:
                                    continue

                                # Skip Windows updates and KB packages
                                if display_name.startswith("KB") or "Security Update" in display_name:
                                    continue

                                install_loc = ""
                                try:
                                    raw_loc = winreg.QueryValueEx(app_key, "InstallLocation")[0]
                                    install_loc = raw_loc.strip().strip('"') if isinstance(raw_loc, str) else ""
                                except OSError:
                                    pass

                                icon_val = ""
                                try:
                                    raw_icon_v = winreg.QueryValueEx(app_key, "DisplayIcon")[0]
                                    raw_icon = raw_icon_v.strip().strip('"') if isinstance(raw_icon_v, str) else ""
                                    if "," in raw_icon:
                                        raw_icon = raw_icon.split(",", 1)[0].strip().strip('"')
                                    if raw_icon.lower().endswith(".exe") and os.path.isfile(raw_icon):
                                        icon_val = raw_icon
                                except OSError:
                                    pass

                                resolved_exe = self._resolve_exe_in_location(install_loc, display_name, icon_val)
                                if not resolved_exe and icon_val:
                                    resolved_exe = icon_val

                                display_version = ""
                                try:
                                    raw_ver = winreg.QueryValueEx(app_key, "DisplayVersion")[0]
                                    display_version = str(raw_ver).strip() if raw_ver is not None else ""
                                except OSError:
                                    pass

                                seen_names.add(display_name)
                                name_hash = hashlib.sha256(display_name.lower().encode("utf-8", errors="ignore")).hexdigest()[:8]
                                s_id = f"reg:{re.sub(r'[^a-zA-Z0-9_]', '_', display_name.lower())[:28]}_{name_hash}"

                                installed_items.append(ScannedItem(
                                    id=s_id,
                                    name=display_name,
                                    category="app",
                                    item_type="desktop_app",
                                    icon="application-x-executable",
                                    description=f"Installed software v{display_version}" if display_version else "Installed software",
                                    exec_path=resolved_exe,
                                    is_running=False,
                                    is_enabled=True,
                                    details={"version": display_version, "location": install_loc}
                                ))
                        except OSError:
                            continue
            except OSError:
                continue

        return installed_items

    def _resolve_exe_in_location(self, install_loc: str, app_name: str, display_icon: str = "") -> str:
        """Resolves a real .exe binary path from a Registry InstallLocation folder or DisplayIcon."""
        if install_loc and os.path.isfile(install_loc) and install_loc.lower().endswith(".exe"):
            return install_loc
        if display_icon and os.path.isfile(display_icon) and display_icon.lower().endswith(".exe"):
            low = os.path.basename(display_icon).lower()
            if not low.startswith(("unins", "uninstall")):
                return display_icon
        if install_loc and os.path.isdir(install_loc):
            tokens = [t for t in re.split(r"[^a-z0-9]+", app_name.lower()) if len(t) >= 3]
            candidates = []
            try:
                for fn in os.listdir(install_loc):
                    low = fn.lower()
                    if not low.endswith(".exe") or low.startswith(("unins", "uninstall", "setup", "update", "crash")):
                        continue
                    fp = os.path.join(install_loc, fn)
                    if os.path.isfile(fp):
                        score = sum(1 for tok in tokens if tok in low)
                        candidates.append((score, os.path.getsize(fp), fp))
            except OSError:
                pass
            if candidates:
                candidates.sort(reverse=True)
                if candidates[0][0] > 0:
                    return candidates[0][2]
        return display_icon or ""

    def scan(self, fw_core=None, profiles=None, monitor=None, honeypot_mgr=None) -> List[ScannedItem]:
        """Perform comprehensive system discovery scan on Windows 11."""
        items: List[ScannedItem] = []
        found_ids = set()
        found_names = set()
        found_execs = set()
        cur_pid = os.getpid()
        active_trap_ports: Set[int] = set()
        if honeypot_mgr:
            try:
                active_trap_ports = set(getattr(honeypot_mgr, "_active_trapped_ports", set()) or set())
                if not active_trap_ports and getattr(honeypot_mgr, "is_running", lambda: False)():
                    active_trap_ports = set(getattr(honeypot_mgr, "trap_ports", {}).keys())
            except Exception:
                active_trap_ports = set()

        blocked_rules, blocked_rule_names = self._collect_active_block_rules(fw_core)

        # 1. Discover known Windows services
        for svc_name, meta in KNOWN_WINDOWS_SERVICES.items():
            s_id = f"svc:{svc_name.lower()}"
            if s_id in found_ids:
                continue

            svc_ports = meta.get('ports', [])
            is_svc_enabled = not self._is_item_blocked(
                meta['category'], meta['name'], "", svc_ports, blocked_rules, blocked_rule_names
            )
            item = ScannedItem(
                id=s_id,
                name=meta['name'],
                category=meta['category'],
                item_type="windows_service",
                icon="network-server",
                description=meta['desc'],
                service_name=svc_name,
                ports=svc_ports,
                is_running=False,
                is_enabled=is_svc_enabled
            )
            items.append(item)
            found_ids.add(s_id)
            found_names.add(meta['name'].lower())

        # 2. Discover running processes with active network sockets
        if monitor:
            try:
                import psutil
            except ImportError:
                psutil = None

            active_conns = monitor.get_connections()
            for c in active_conns:
                # Skip TrapNet decoy listening sockets belonging to this process
                if active_trap_ports and c.pid == cur_pid and c.state == "LISTEN" and c.local_port in active_trap_ports:
                    continue

                prog = c.program
                if not prog or prog in ("System", "Unknown"):
                    continue

                p_lower = prog.lower()
                s_id = f"app:{p_lower.replace('.exe', '')}"
                if s_id in found_ids:
                    continue

                meta = KNOWN_DESKTOP_APPS.get(prog) or KNOWN_DESKTOP_APPS.get(prog.lower())
                if meta:
                    name, desc, cat, ports = meta
                else:
                    name = prog
                    desc = f"Active Windows application (PID {c.pid})"
                    cat = "app"
                    ports = [(str(c.local_port), c.protocol.lower())] if c.local_port else []

                exe_path = ""
                if psutil and c.pid:
                    try:
                        exe_path = _normalize_exec_path(psutil.Process(c.pid).exe() or "")
                    except Exception:
                        exe_path = ""

                app_blocked = self._is_item_blocked(cat, name, exe_path, ports, blocked_rules, blocked_rule_names)
                item = ScannedItem(
                    id=s_id,
                    name=name,
                    category=cat,
                    item_type="desktop_app" if cat == "app" else "listening_daemon",
                    icon="application-x-executable",
                    description=desc,
                    exec_name=prog,
                    exec_path=exe_path,
                    ports=ports,
                    is_running=True,
                    pids=[c.pid] if c.pid else [],
                    is_enabled=not app_blocked
                )
                items.append(item)
                found_ids.add(s_id)
                found_names.add(name.lower())
                if exe_path:
                    found_execs.add(os.path.normcase(exe_path))

        # 3. Discover registry installed programs
        registry_apps = self.scan_registry_installed_apps()
        for reg_app in registry_apps:
            reg_norm = os.path.normcase(_normalize_exec_path(reg_app.exec_path)) if reg_app.exec_path else ""
            if (
                reg_app.id not in found_ids
                and reg_app.name.lower() not in found_names
                and (not reg_norm or reg_norm not in found_execs)
            ):
                reg_app.exec_path = _normalize_exec_path(reg_app.exec_path) if reg_app.exec_path else ""
                reg_app.is_enabled = not self._is_item_blocked(
                    reg_app.category, reg_app.name, reg_app.exec_path, reg_app.ports, blocked_rules, blocked_rule_names
                )
                items.append(reg_app)
                found_ids.add(reg_app.id)
                found_names.add(reg_app.name.lower())
                if reg_app.exec_path:
                    found_execs.add(os.path.normcase(reg_app.exec_path))

        self._cached_items = items
        return items
