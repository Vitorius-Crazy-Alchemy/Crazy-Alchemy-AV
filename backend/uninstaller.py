"""
Crazy Alchemy v4.2.4 Symbiosis - Standalone Windows Uninstaller Engine
Enterprise-Grade Windows 11 Endpoint Security Suite Uninstaller

Handles comprehensive, clean, and complete uninstallation:
1. Process termination (Crazy Alchemy executables, service, and Python background tasks)
2. Windows background services & EventLog source removal
3. Windows Defender, Exploit Guard, and Windows Firewall restoration to factory defaults
4. Taskbar / Start Menu unpinning (IStartMenuPinnedList COM + Shell verb + multi-profile cleanup)
5. Desktop, Start Menu, Startup, Quick Launch shortcuts, Task Scheduler tasks, and Explorer context menus
6. Multi-user registry cleanup (Installed Apps, Run/RunOnce, Notifications/AppUserModelID, MuiCache, AppCompatFlags, App Paths)
7. User settings, local caches, databases, honeytokens, browser extensions, .crazyalchemy dot-dirs, and temp cleanup
8. Clean removal of installed program files directory with workspace guard & safe deferred self-deletion
"""

import ctypes
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Set, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _THIS_DIR.parent
if not getattr(sys, "frozen", False):
    for _cand in (_THIS_DIR, _PROJECT_ROOT):
        if (_cand / "backend").is_dir() and str(_cand) not in sys.path:
            sys.path.insert(0, str(_cand))

try:
    import winreg
except ImportError:
    winreg = None

logger = logging.getLogger("crazyalchemy.uninstaller")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

APP_NAME = "Crazy Alchemy"
APP_VERSION = "4.2.4"
APP_CODENAME = "Symbiosis"
PUBLISHER = "Crazy Alchemy"
EXE_NAME = "CrazyAlchemy.exe"
APP_USER_MODEL_ID = "CrazyAlchemy.SecuritySuite.4.2.4"
DEFAULT_INSTALL_DIR = Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / APP_NAME
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

_APP_NAME_TOKENS = (
    "crazy alchemy",
    "crazyalchemy",
    "vitorius firewall",
    "vitoriusfirewall",
)

_LNK_TARGET_MARKERS = (
    "crazyalchemy.securitysuite.",
    "crazyalchemy.securitysuite.4.2.4",
    "crazyalchemy.securitysuite.4.2.3",
    "crazyalchemy.securitysuite.4.2.2",
    "crazyalchemy.securitysuite.4.2.1",
    "crazyalchemy.securitysuite.4.0.2",
    "crazyalchemy.securitysuite.4.0.1",
    "crazyalchemy.securitysuite.4.0.0",
    "crazyalchemy.securitysuite.3.6.6",
    "crazyalchemy.securitysuite.3.6.5",
    "crazyalchemy.securitysuite.3.6.4",
    "crazyalchemy.securitysuite.3.6.3",
    "crazyalchemy.securitysuite.3.6.2",
    "crazyalchemy.securitysuite.3.6.1",
    "crazyalchemy.securitysuite.3.6.0",
    "crazyalchemy.securitysuite.3.5.1",
    "crazyalchemy.securitysuite.3.5.0",
    "crazyalchemy.securitysuite.3.4.8", "crazyalchemy.securitysuite.3.4.7",
    "crazyalchemy.securitysuite.3.4.6",
    "crazyalchemy.securitysuite.3.4.5",
    "crazyalchemy.securitysuite.3.4.0",
    "crazyalchemy.securitysuite.3.3.9",
    "crazyalchemy.securitysuite.3.3.8",
    "crazyalchemy.securitysuite.3.3.7",
    "crazyalchemy.exe",
    "crazyalchemy.bat",
    "vitoriusfirewallwin.exe",
    "vitoriusfirewallwin.bat",
    "vitorius_service.exe",
    "crazyalchemy.ico",
    "crazyalchemy-panic.ico",
    "crazyalchemy_service",
    "\\crazy alchemy\\",
    "\\crazyalchemy\\",
    "\\vitoriusfirewallwin\\",
    "/crazy alchemy/",
    "/crazyalchemy/",
    "/vitoriusfirewallwin/",
)

_KNOWN_SERVICE_NAMES = (
    "CrazyAlchemyService",
    "VitoriusFirewallService",
    "VitoriusFirewallCoreSvc",
)

_KNOWN_TASK_NAMES = (
    "CrazyAlchemy",
    "CrazyAlchemyAutostart",
    "CrazyAlchemyOfflineScan",
    "CrazyAlchemy_ElevationBypass",
    "VitoriusOfflineScan",
    "VitoriusFirewallWin",
    "VitoriusFirewallWinAutostart",
    "VitoriusFirewallService",
)

_RUN_VALUE_NAMES = (
    "CrazyAlchemy",
    "VitoriusFirewallWin",
    "Crazy Alchemy",
    "Vitorius Firewall Win",
)

_RUNONCE_VALUE_NAMES = (
    "CrazyAlchemyOfflineScan",
    "VitoriusOfflineScan",
)

_UNINSTALL_KEY_NAMES = (
    "CrazyAlchemy",
    "VitoriusFirewallWin",
)

_EXE_NAMES_FOR_REGISTRY = (
    "CrazyAlchemy.exe",
    "VitoriusFirewallWin.exe",
)


def is_development_workspace(path: Optional[Path]) -> bool:
    """Returns True when path looks like the developer source repository rather than an installed copy."""
    if not path:
        return False
    try:
        p = Path(path).resolve()
    except Exception:
        p = Path(path)
    markers = (
        p / ".git",
        p / ".gemini",
        p / "build_setup_exe.bat",
        p / "download_prerequisites.bat",
        p / "build" / "installer.iss",
        p / "build" / "build_win.spec",
    )
    return any(m.exists() for m in markers)


def delete_registry_tree(root_hkey, key_path: str, access: int = 0):
    """Recursively deletes a registry key and all its subkeys and values."""
    if not winreg:
        return
    try:
        open_flags = winreg.KEY_READ | (access if access else 0)
        with winreg.OpenKey(root_hkey, key_path, 0, open_flags) as key:
            while True:
                try:
                    sub = winreg.EnumKey(key, 0)
                    delete_registry_tree(root_hkey, f"{key_path}\\{sub}", access)
                except OSError:
                    break
    except OSError:
        pass

    try:
        if access:
            winreg.DeleteKeyEx(root_hkey, key_path, access, 0)
        else:
            winreg.DeleteKey(root_hkey, key_path)
    except OSError:
        pass


def _delete_matching_registry_values(
    root_hkey,
    key_path: str,
    access: int,
    predicate,
    delete_key_if_empty: bool = False,
) -> int:
    """Deletes registry values whose (name, data) match predicate; returns count deleted."""
    if not winreg:
        return 0
    removed = 0
    try:
        with winreg.OpenKey(root_hkey, key_path, 0, winreg.KEY_READ | winreg.KEY_SET_VALUE | access) as key:
            to_delete: List[str] = []
            idx = 0
            while True:
                try:
                    name, val, _ = winreg.EnumValue(key, idx)
                    idx += 1
                    if predicate(str(name), val):
                        to_delete.append(str(name))
                except OSError:
                    break
            for val_name in to_delete:
                try:
                    winreg.DeleteValue(key, val_name)
                    removed += 1
                except OSError:
                    pass
    except OSError:
        return 0

    if delete_key_if_empty:
        try:
            with winreg.OpenKey(root_hkey, key_path, 0, winreg.KEY_READ | access) as key:
                num_subkeys, num_values, _ = winreg.QueryInfoKey(key)
            if num_subkeys == 0 and num_values == 0:
                if access:
                    winreg.DeleteKeyEx(root_hkey, key_path, access, 0)
                else:
                    winreg.DeleteKey(root_hkey, key_path)
        except OSError:
            pass
    return removed


def _delete_registry_subkeys_matching(root_hkey, parent_path: str, access: int, name_predicate) -> int:
    """Deletes subkeys under parent_path whose names match name_predicate."""
    if not winreg:
        return 0
    matched: List[str] = []
    try:
        with winreg.OpenKey(root_hkey, parent_path, 0, winreg.KEY_READ | access) as parent:
            idx = 0
            while True:
                try:
                    sub = winreg.EnumKey(parent, idx)
                    idx += 1
                    if name_predicate(str(sub)):
                        matched.append(str(sub))
                except OSError:
                    break
    except OSError:
        return 0

    for sub in matched:
        delete_registry_tree(root_hkey, f"{parent_path}\\{sub}", access)
    return len(matched)


def _iter_user_registry_roots() -> List[Tuple[object, str]]:
    """
    Returns openable user registry hives: HKCU plus any loaded user SID hives under HKEY_USERS.
    Caller must NOT close HKCU, and MUST close opened HKEY_USERS subkeys (handled via helper).
    """
    if not winreg:
        return []
    roots: List[Tuple[object, str]] = [(winreg.HKEY_CURRENT_USER, "")]
    try:
        with winreg.OpenKey(winreg.HKEY_USERS, "", 0, winreg.KEY_READ) as hku:
            idx = 0
            while True:
                try:
                    sid = winreg.EnumKey(hku, idx)
                    idx += 1
                    low = sid.lower()
                    if low.startswith(".default") or low in ("s-1-5-18", "s-1-5-19", "s-1-5-20"):
                        continue
                    if low.endswith("_classes"):
                        continue
                    roots.append((winreg.HKEY_USERS, sid))
                except OSError:
                    break
    except OSError:
        pass
    return roots


def _iter_windows_profile_roots() -> List[Path]:
    """Collects unique Windows user profile directories across env vars and C:\\Users\\*."""
    seen: Set[str] = set()
    profiles: List[Path] = []

    def _add(p: Optional[Path]):
        if not p:
            return
        try:
            key = os.path.normcase(os.path.normpath(str(p)))
        except Exception:
            key = str(p).lower()
        if not key or key in seen:
            return
        if p.exists() and p.is_dir():
            seen.add(key)
            profiles.append(p)

    try:
        _add(Path.home())
    except Exception:
        pass
    user_prof = os.environ.get("USERPROFILE", "").strip()
    if user_prof:
        _add(Path(user_prof))

    for env_key, levels_up in (("APPDATA", 2), ("LOCALAPPDATA", 2)):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            cand = Path(raw)
            if len(cand.parents) >= levels_up:
                _add(cand.parents[levels_up - 1])

    skip_names = {"all users", "default", "default user", "public"}
    try:
        pub_env = os.environ.get("PUBLIC", "").strip()
        users_root = Path(pub_env).parent if pub_env else Path(os.environ.get("SystemDrive", "C:") + "\\") / "Users"
        if users_root.is_dir():
            for child in users_root.iterdir():
                if child.is_dir() and child.name.lower() not in skip_names:
                    _add(child)
    except Exception:
        pass

    return profiles


def _get_known_folder_path(csidl: int) -> Optional[Path]:
    """Resolves a Windows known shell folder path (including OneDrive redirection)."""
    if sys.platform != "win32":
        return None
    try:
        from ctypes import wintypes
        shell32 = ctypes.windll.shell32
        shell32.SHGetFolderPathW.argtypes = [wintypes.HWND, ctypes.c_int, wintypes.HANDLE, wintypes.DWORD, ctypes.c_wchar_p]
        shell32.SHGetFolderPathW.restype = ctypes.HRESULT
        buf = ctypes.create_unicode_buffer(260)
        hr = shell32.SHGetFolderPathW(None, csidl, None, 0, buf)
        if hr == 0 and buf.value:
            return Path(buf.value)
    except Exception:
        pass
    return None


def _read_lnk_com_metadata(lnk_path: Path) -> List[str]:
    """Extracts target path, arguments, icon path, and AppUserModelID via Win32 COM."""
    if sys.platform != "win32":
        return []
    extracted: List[str] = []
    try:
        from ctypes import wintypes
        ole32 = ctypes.windll.ole32
        ole32.CoInitialize(None)
        try:
            class GUID(ctypes.Structure):
                _fields_ = [
                    ("Data1", wintypes.DWORD),
                    ("Data2", wintypes.WORD),
                    ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8),
                ]

            def _guid(s: str) -> GUID:
                g = GUID()
                ole32.CLSIDFromString(ctypes.c_wchar_p(s), ctypes.byref(g))
                return g

            class IShellLinkWVtbl(ctypes.Structure):
                _fields_ = [
                    ("QueryInterface", ctypes.c_void_p),
                    ("AddRef", ctypes.c_void_p),
                    ("Release", ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
                    ("GetPath", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)),
                    ("GetIDList", ctypes.c_void_p),
                    ("SetIDList", ctypes.c_void_p),
                    ("GetDescription", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int)),
                    ("SetDescription", ctypes.c_void_p),
                    ("GetWorkingDirectory", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int)),
                    ("SetWorkingDirectory", ctypes.c_void_p),
                    ("GetArguments", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int)),
                    ("SetArguments", ctypes.c_void_p),
                    ("GetHotkey", ctypes.c_void_p),
                    ("SetHotkey", ctypes.c_void_p),
                    ("GetShowCmd", ctypes.c_void_p),
                    ("SetShowCmd", ctypes.c_void_p),
                    ("GetIconLocation", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int, ctypes.POINTER(ctypes.c_int))),
                ]

            class IShellLinkW(ctypes.Structure):
                _fields_ = [("lpVtbl", ctypes.POINTER(IShellLinkWVtbl))]

            class IPersistFileVtbl(ctypes.Structure):
                _fields_ = [
                    ("QueryInterface", ctypes.c_void_p),
                    ("AddRef", ctypes.c_void_p),
                    ("Release", ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
                    ("GetClassID", ctypes.c_void_p),
                    ("IsDirty", ctypes.c_void_p),
                    ("Load", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p, wintypes.DWORD)),
                ]

            class IPersistFile(ctypes.Structure):
                _fields_ = [("lpVtbl", ctypes.POINTER(IPersistFileVtbl))]

            p_sl = ctypes.POINTER(IShellLinkW)()
            hr = ole32.CoCreateInstance(
                ctypes.byref(_guid("{00021401-0000-0000-C000-000000000046}")),
                None, 1,
                ctypes.byref(_guid("{000214F9-0000-0000-C000-000000000046}")),
                ctypes.byref(p_sl),
            )
            if hr != 0 or not p_sl:
                return extracted
            try:
                qi = ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p)(
                    p_sl.contents.lpVtbl.contents.QueryInterface
                )
                p_pf = ctypes.POINTER(IPersistFile)()
                if qi(p_sl, ctypes.byref(_guid("{0000010b-0000-0000-C000-000000000046}")), ctypes.byref(p_pf)) == 0 and p_pf:
                    try:
                        if p_pf.contents.lpVtbl.contents.Load(p_pf, str(lnk_path), 0) == 0:
                            buf = ctypes.create_unicode_buffer(1024)
                            if p_sl.contents.lpVtbl.contents.GetPath(p_sl, buf, 1024, None, 0) == 0 and buf.value:
                                extracted.append(buf.value)
                            buf = ctypes.create_unicode_buffer(1024)
                            if p_sl.contents.lpVtbl.contents.GetArguments(p_sl, buf, 1024) == 0 and buf.value:
                                extracted.append(buf.value)
                            buf = ctypes.create_unicode_buffer(1024)
                            if p_sl.contents.lpVtbl.contents.GetWorkingDirectory(p_sl, buf, 1024) == 0 and buf.value:
                                extracted.append(buf.value)
                            buf = ctypes.create_unicode_buffer(1024)
                            icon_idx = ctypes.c_int(0)
                            if p_sl.contents.lpVtbl.contents.GetIconLocation(p_sl, buf, 1024, ctypes.byref(icon_idx)) == 0 and buf.value:
                                extracted.append(buf.value)
                            buf = ctypes.create_unicode_buffer(1024)
                            if p_sl.contents.lpVtbl.contents.GetDescription(p_sl, buf, 1024) == 0 and buf.value:
                                extracted.append(buf.value)
                    finally:
                        p_pf.contents.lpVtbl.contents.Release(p_pf)
            finally:
                p_sl.contents.lpVtbl.contents.Release(p_sl)
        finally:
            ole32.CoUninitialize()
    except Exception:
        pass
    return extracted


def _read_lnk_raw_strings(lnk_path: Path) -> str:
    """Reads ASCII and UTF-16LE strings embedded in a Windows .lnk binary (cross-platform fallback)."""
    try:
        raw = lnk_path.read_bytes()[:65536]
    except OSError:
        return ""
    ascii_part = raw.decode("latin-1", errors="ignore")
    utf16_part = raw.decode("utf-16-le", errors="ignore")
    return f"{ascii_part}\n{utf16_part}".replace("\x00", "")


def is_app_shortcut(lnk_path: Path, resolved_install_dir: Optional[Path] = None) -> bool:
    """
    Identifies whether a .lnk file belongs to Crazy Alchemy / Vitorius Firewall Win
    by filename OR resolved target / icon / arguments / AppUserModelID (catching renamed pins).
    """
    stem_low = lnk_path.stem.lower()
    if any(tok in stem_low for tok in _APP_NAME_TOKENS):
        return True

    parts = _read_lnk_com_metadata(lnk_path)
    raw_text = _read_lnk_raw_strings(lnk_path)
    combined = "\n".join(parts + [raw_text]).lower().replace("/", "\\")
    if not combined.strip():
        return False

    if any(m.replace("/", "\\") in combined for m in _LNK_TARGET_MARKERS):
        return True

    if any(script in combined for script in ("main_win.py", "vitorius_service.py", "uninstall.bat")):
        if "crazy" in combined or "vitorius" in combined:
            return True

    if resolved_install_dir:
        try:
            norm_dir = str(resolved_install_dir).rstrip("\\/").lower()
            if len(norm_dir) >= 6 and "\\" in norm_dir and (norm_dir + "\\" in combined or f'"{norm_dir}"' in combined or combined.endswith(norm_dir)):
                return True
        except Exception:
            pass

    return False


def _unpin_com_item(item_path: Path) -> bool:
    """
    Invokes native Windows IStartMenuPinnedList::RemoveFromList COM API
    on both CLSID_TaskbandPin and CLSID_StartMenuPin for live Taskbar/Start unpinning.
    """
    if sys.platform != "win32":
        return False

    any_ok = False
    try:
        from ctypes import wintypes
        ole32 = ctypes.windll.ole32
        shell32 = ctypes.windll.shell32

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", ctypes.c_ubyte * 8),
            ]

        class IUnknownVtbl(ctypes.Structure):
            _fields_ = [
                ("QueryInterface", ctypes.c_void_p),
                ("AddRef", ctypes.c_void_p),
                ("Release", ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
            ]

        class IUnknownObj(ctypes.Structure):
            _fields_ = [("lpVtbl", ctypes.POINTER(IUnknownVtbl))]

        class IStartMenuPinnedListVtbl(ctypes.Structure):
            _fields_ = [
                ("QueryInterface", ctypes.c_void_p),
                ("AddRef", ctypes.c_void_p),
                ("Release", ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
                ("RemoveFromList", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p)),
            ]

        class IStartMenuPinnedList(ctypes.Structure):
            _fields_ = [("lpVtbl", ctypes.POINTER(IStartMenuPinnedListVtbl))]

        def _guid(s: str) -> GUID:
            g = GUID()
            ole32.CLSIDFromString(ctypes.c_wchar_p(s), ctypes.byref(g))
            return g

        ole32.CoInitialize(None)
        try:
            shell32.SHCreateItemFromParsingName.argtypes = [
                ctypes.c_wchar_p, ctypes.c_void_p, ctypes.POINTER(GUID), ctypes.POINTER(ctypes.POINTER(IUnknownObj))
            ]
            shell32.SHCreateItemFromParsingName.restype = ctypes.HRESULT

            iid_shell_item = _guid("{43826D1E-E718-42EE-BC55-A1E261C37BFE}")
            p_item = ctypes.POINTER(IUnknownObj)()
            hr_item = shell32.SHCreateItemFromParsingName(str(item_path), None, ctypes.byref(iid_shell_item), ctypes.byref(p_item))
            if hr_item != 0 or not p_item:
                return False

            try:
                iid_pinned = _guid("{4CD19ADA-25A5-4A32-B3B7-347BEE5BE36B}")
                # CLSID_TaskbandPin + CLSID_StartMenuPin
                for clsid_str in (
                    "{90AA3A4E-1CBA-4233-B8BB-535773D48449}",
                    "{A2A9545D-A0C2-42B4-9708-A0B2BADD77C8}",
                ):
                    p_pin = ctypes.POINTER(IStartMenuPinnedList)()
                    hr_pin = ole32.CoCreateInstance(
                        ctypes.byref(_guid(clsid_str)),
                        None, 1,
                        ctypes.byref(iid_pinned),
                        ctypes.byref(p_pin),
                    )
                    if hr_pin == 0 and p_pin:
                        try:
                            if p_pin.contents.lpVtbl.contents.RemoveFromList(p_pin, p_item) == 0:
                                any_ok = True
                        finally:
                            p_pin.contents.lpVtbl.contents.Release(p_pin)
            finally:
                p_item.contents.lpVtbl.contents.Release(p_item)
        finally:
            ole32.CoUninitialize()
    except Exception:
        pass
    return any_ok


def _batch_unpin_via_shell_verbs(target_paths: Sequence[Path]) -> None:
    """Invokes Shell 'Unpin from taskbar' / 'Unpin from Start' verbs on existing shell items."""
    if sys.platform != "win32" or not target_paths:
        return
    existing = [str(p) for p in target_paths if p and p.exists()]
    if not existing:
        return

    env = dict(os.environ)
    env["CA_UNPIN_ITEMS"] = "|".join(existing)
    ps_cmd = (
        "$shell = New-Object -ComObject Shell.Application; "
        "foreach ($p in ($env:CA_UNPIN_ITEMS -split '\\|')) { "
        "if (-not $p -or -not (Test-Path -LiteralPath $p)) { continue }; "
        "try { "
        "$ns = $shell.Namespace((Split-Path -Parent $p)); "
        "$item = $ns.ParseName((Split-Path -Leaf $p)); "
        "if ($item) { "
        "foreach ($v in $item.Verbs()) { "
        "$vn = ($v.Name -replace '&','').Trim().ToLowerInvariant(); "
        "if ($vn -match 'unpin from taskbar|unpin from start|remove from taskbar|taskbarunpin') { $v.DoIt() } "
        "} } } catch {} }"
    )
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            env=env, capture_output=True, timeout=12, creationflags=CREATE_NO_WINDOW
        )
    except Exception:
        pass


def _notify_shell_refresh(changed_dirs: Iterable[Path] = ()) -> None:
    """Notifies Windows Explorer to refresh taskbar, shortcuts, and icon caches immediately."""
    if sys.platform != "win32":
        return
    try:
        shell32 = ctypes.windll.shell32
        # SHCNE_ASSOCCHANGED (0x08000000), SHCNF_IDLIST (0x0000)
        shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
        # SHCNE_UPDATEDIR (0x00001000), SHCNF_PATHW (0x0005)
        for d in changed_dirs:
            if d.exists():
                shell32.SHChangeNotify(0x00001000, 0x0005, str(d), None)
    except Exception:
        pass


def unpin_and_remove_taskbar_shortcuts(
    resolved_install_dir: Optional[Path] = None,
    profile_roots: Optional[Sequence[Path]] = None,
) -> List[Path]:
    """
    Unpins Crazy Alchemy from the Windows Taskbar & Start Menu and deletes all pinned,
    ImplicitAppShortcuts, Quick Launch, Desktop, Start Menu, and Startup shortcuts across all profiles.
    """
    removed: List[Path] = []
    if sys.platform != "win32" and profile_roots is None:
        return removed

    profiles = list(profile_roots) if profile_roots is not None else _iter_windows_profile_roots()

    pinned_rel_dirs = (
        Path("AppData") / "Roaming" / "Microsoft" / "Internet Explorer" / "Quick Launch" / "User Pinned" / "TaskBar",
        Path("AppData") / "Roaming" / "Microsoft" / "Internet Explorer" / "Quick Launch" / "User Pinned" / "StartMenu",
        Path("AppData") / "Roaming" / "Microsoft" / "Internet Explorer" / "Quick Launch",
    )
    implicit_rel = Path("AppData") / "Roaming" / "Microsoft" / "Internet Explorer" / "Quick Launch" / "User Pinned" / "ImplicitAppShortcuts"

    shortcut_dirs: List[Path] = []
    implicit_dirs: List[Path] = []
    app_start_folders: List[Path] = []
    seen_dirs: Set[str] = set()

    def _add_dir(dest: List[Path], p: Optional[Path]):
        if not p:
            return
        k = os.path.normcase(os.path.normpath(str(p)))
        if k not in seen_dirs and p.exists():
            seen_dirs.add(k)
            dest.append(p)

    for prof in profiles:
        for rel in pinned_rel_dirs:
            _add_dir(shortcut_dirs, prof / rel)
        _add_dir(implicit_dirs, prof / implicit_rel)
        _add_dir(shortcut_dirs, prof / "Desktop")
        _add_dir(shortcut_dirs, prof / "OneDrive" / "Desktop")
        _add_dir(shortcut_dirs, prof / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs")
        _add_dir(shortcut_dirs, prof / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
        for app_folder_name in (APP_NAME, "CrazyAlchemy", "Vitorius Firewall Win"):
            _add_dir(app_start_folders, prof / "AppData" / "Roaming" / "Microsoft" / "Windows" / "Start Menu" / "Programs" / app_folder_name)

    if profile_roots is None:
        # Known shell folders + shared system-wide shortcut folders
        for csidl in (0x0010, 0x0019, 0x0002, 0x0017, 0x0018, 0x0007, 0x001A):
            kf = _get_known_folder_path(csidl)
            if kf:
                if csidl == 0x001A:  # CSIDL_APPDATA
                    _add_dir(shortcut_dirs, kf / "Microsoft" / "Internet Explorer" / "Quick Launch" / "User Pinned" / "TaskBar")
                    _add_dir(shortcut_dirs, kf / "Microsoft" / "Internet Explorer" / "Quick Launch" / "User Pinned" / "StartMenu")
                    _add_dir(shortcut_dirs, kf / "Microsoft" / "Internet Explorer" / "Quick Launch")
                    _add_dir(implicit_dirs, kf / "Microsoft" / "Internet Explorer" / "Quick Launch" / "User Pinned" / "ImplicitAppShortcuts")
                else:
                    _add_dir(shortcut_dirs, kf)

        pub_base = Path(os.environ.get("PUBLIC", "C:\\Users\\Public"))
        prog_data = Path(os.environ.get("ProgramData", "C:\\ProgramData"))
        _add_dir(shortcut_dirs, pub_base / "Desktop")
        _add_dir(shortcut_dirs, prog_data / "Microsoft" / "Windows" / "Start Menu" / "Programs")
        _add_dir(shortcut_dirs, prog_data / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
        for app_folder_name in (APP_NAME, "CrazyAlchemy", "Vitorius Firewall Win"):
            _add_dir(app_start_folders, prog_data / "Microsoft" / "Windows" / "Start Menu" / "Programs" / app_folder_name)

    # Collect matching .lnk files across shortcut dirs & implicit subdirs
    matched_lnks: List[Path] = []
    for s_dir in shortcut_dirs:
        try:
            for lnk in s_dir.glob("*.lnk"):
                if is_app_shortcut(lnk, resolved_install_dir):
                    matched_lnks.append(lnk)
        except Exception:
            pass

    for imp_dir in implicit_dirs:
        try:
            for lnk in imp_dir.rglob("*.lnk"):
                if is_app_shortcut(lnk, resolved_install_dir):
                    matched_lnks.append(lnk)
        except Exception:
            pass

    for sm_dir in app_start_folders:
        try:
            for lnk in sm_dir.rglob("*.lnk"):
                matched_lnks.append(lnk)
        except Exception:
            pass

    # Candidate executables to unpin via IStartMenuPinnedList / Shell verb before deleting files
    exe_candidates: List[Path] = []
    for base_cand in (
        resolved_install_dir,
        DEFAULT_INSTALL_DIR,
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / APP_NAME if os.environ.get("LOCALAPPDATA") else None,
        Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "VitoriusFirewallWin",
    ):
        if base_cand and base_cand.exists():
            for fname in (EXE_NAME, "CrazyAlchemy.bat", "VitoriusFirewallWin.exe", "VitoriusFirewallWin.bat"):
                c = base_cand / fname
                if c.exists():
                    exe_candidates.append(c)

    if getattr(sys, "frozen", False):
        cur_exe = Path(sys.executable)
        if cur_exe.name.lower() in ("crazyalchemy.exe", "vitoriusfirewallwin.exe") and cur_exe.exists():
            exe_candidates.append(cur_exe)

    # 1. Invoke OS shell unpinning BEFORE unlinking files on disk
    unpin_targets = list(dict.fromkeys(matched_lnks + exe_candidates))
    for item in unpin_targets:
        _unpin_com_item(item)
    _batch_unpin_via_shell_verbs(unpin_targets)

    # 2. Delete all matched shortcut files
    refreshed_dirs: Set[Path] = set()
    for lnk in matched_lnks:
        try:
            if lnk.exists():
                try:
                    os.chmod(lnk, 0o666)
                except Exception:
                    pass
                refreshed_dirs.add(lnk.parent)
                lnk.unlink(missing_ok=True)
                removed.append(lnk)
                logger.info(f"Removed shortcut: {lnk}")
        except Exception:
            pass

    # 3. Clean empty ImplicitAppShortcuts hash folders & Start Menu app folders
    for imp_dir in implicit_dirs:
        try:
            for sub in list(imp_dir.iterdir()):
                if sub.is_dir():
                    try:
                        if not any(sub.iterdir()):
                            sub.rmdir()
                    except Exception:
                        pass
        except Exception:
            pass

    for sm_dir in app_start_folders:
        try:
            if sm_dir.exists():
                shutil.rmtree(sm_dir, ignore_errors=True)
                refreshed_dirs.add(sm_dir.parent)
                logger.info(f"Removed Start Menu folder: {sm_dir}")
        except Exception:
            pass

    _notify_shell_refresh(refreshed_dirs)
    return removed


def terminate_running_instances():
    """Gracefully closes or terminates all running Crazy Alchemy application and service processes."""
    if sys.platform != "win32":
        return

    my_pid = os.getpid()
    for proc_name in [EXE_NAME, "VitoriusFirewallWin.exe", "vitorius_service.exe", "CrazyAlchemyService.exe"]:
        try:
            subprocess.run(
                ["taskkill.exe", "/F", "/FI", f"PID ne {my_pid}", "/IM", proc_name, "/T"],
                capture_output=True, creationflags=CREATE_NO_WINDOW
            )
        except Exception:
            pass

    for win_title in ["Crazy Alchemy*", "Vitorius Firewall Win*"]:
        try:
            subprocess.run(
                ["taskkill.exe", "/F", "/FI", f"WINDOWTITLE eq {win_title}"],
                capture_output=True, creationflags=CREATE_NO_WINDOW
            )
        except Exception:
            pass

    try:
        import psutil
        my_pid = os.getpid()
        for p in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                if p.pid == my_pid:
                    continue
                name = (p.info.get("name") or "").lower()
                cmdline_parts = p.info.get("cmdline") or []
                cmdline = " ".join(cmdline_parts).lower()

                if "python" in name:
                    if any(s in cmdline for s in ["main_win.py", "vitorius_service.py"]):
                        script_idx = next(
                            (i for i, a in enumerate(cmdline_parts) if a.lower().endswith(("main_win.py", "vitorius_service.py"))),
                            -1,
                        )
                        script_args = [a.lower() for a in cmdline_parts[script_idx + 1:]] if script_idx >= 0 else []
                        if "--uninstall" not in script_args and "-u" not in script_args:
                            p.kill()
            except Exception:
                continue
    except Exception:
        pass


def stop_and_remove_windows_service():
    """Stops and deletes background Windows Services installed by Crazy Alchemy."""
    if sys.platform != "win32":
        return

    for svc in _KNOWN_SERVICE_NAMES:
        try:
            subprocess.run(["net.exe", "stop", svc], capture_output=True, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass
        try:
            subprocess.run(["sc.exe", "stop", svc], capture_output=True, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass
        try:
            subprocess.run(["sc.exe", "delete", svc], capture_output=True, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass
        if winreg:
            delete_registry_tree(
                winreg.HKEY_LOCAL_MACHINE,
                rf"SYSTEM\CurrentControlSet\Services\EventLog\Application\{svc}",
            )


def _remove_scheduled_tasks():
    """Removes known and dynamically matched Crazy Alchemy / Vitorius scheduled tasks."""
    if sys.platform != "win32":
        return

    task_names = set(_KNOWN_TASK_NAMES)
    try:
        res = subprocess.run(
            ["schtasks.exe", "/query", "/fo", "CSV", "/nh"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=8, creationflags=CREATE_NO_WINDOW
        )
        if res.returncode == 0 and res.stdout:
            for line in res.stdout.splitlines():
                if not line.strip().startswith('"'):
                    continue
                raw_name = line.split('","', 1)[0].strip('"')
                leaf = raw_name.lstrip("\\").split("\\")[-1].lower()
                if leaf.startswith("crazyalchemy") or leaf.startswith("vitorius"):
                    task_names.add(raw_name.lstrip("\\"))
    except Exception:
        pass

    for tn in sorted(task_names):
        try:
            subprocess.run(["schtasks.exe", "/Delete", "/TN", tn, "/F"], capture_output=True, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass


def revert_windows_default_configuration(target_dir: Optional[Path] = None):
    """
    Reverts all Windows system configurations modified by Crazy Alchemy back to factory defaults:
    1. Removes Crazy Alchemy / Vitorius managed Windows Firewall rules and restores default profile policy.
    2. Restores Windows Defender: removes passive mode, clears app-owned exclusions, re-enables Real-Time Protection.
    3. Flushes Windows DNS, NetBIOS, and ARP resolver caches.
    """
    if sys.platform != "win32":
        return

    if target_dir:
        for exe_cand in [
            target_dir / EXE_NAME,
            target_dir / "VitoriusFirewallWin.exe",
            target_dir / "service" / "vitorius_service.exe",
        ]:
            if exe_cand.exists():
                try:
                    subprocess.run([
                        "netsh.exe", "advfirewall", "firewall", "delete", "rule",
                        "name=all", "profile=any", f"program={exe_cand}"
                    ], capture_output=True, creationflags=CREATE_NO_WINDOW)
                except Exception:
                    pass

    for rule_name in [
        "VitoriusFW_PANIC_IN", "VitoriusFW_PANIC_OUT",
        "VFW_PANIC_IN", "VFW_PANIC_OUT",
        "CrazyAlchemy_Service", "CrazyAlchemy_UI",
        "CrazyAlchemy_FleetServer_TCP", "CrazyAlchemy_WhisperPair_UDP", "CrazyAlchemy_LanRelay_TCP",
        "VitoriusFirewallService", "VitoriusFirewallCoreSvc",
    ]:
        try:
            subprocess.run(["netsh.exe", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"], capture_output=True, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass

    try:
        ps_fw_clean = (
            "Remove-NetFirewallRule -DisplayName 'VitoriusFW_*','VFW_*','CrazyAlchemy*' "
            "-ErrorAction SilentlyContinue"
        )
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_fw_clean],
            capture_output=True, creationflags=CREATE_NO_WINDOW
        )
        subprocess.run(["netsh.exe", "advfirewall", "set", "allprofiles", "state", "on"], capture_output=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run(["netsh.exe", "advfirewall", "set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"], capture_output=True, creationflags=CREATE_NO_WINDOW)
    except Exception:
        pass

    # Clear Defender Policies (only values/entries owned by Crazy Alchemy)
    if winreg:
        wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection", 0, winreg.KEY_SET_VALUE | wow64) as k:
                try:
                    winreg.DeleteValue(k, "ForceDefenderPassiveMode")
                except OSError:
                    pass
        except Exception:
            pass

        norm_target = str(target_dir).lower() if target_dir else ""
        def _is_our_exclusion(name: str, _val) -> bool:
            low = name.lower()
            if any(tok in low for tok in ("crazyalchemy", "crazy alchemy", "vitorius", "honeytoken", "honey_token")):
                return True
            if norm_target and len(norm_target) >= 6 and norm_target in low:
                return True
            return False

        for sub in ("Paths", "Processes", "Extensions"):
            _delete_matching_registry_values(
                winreg.HKEY_LOCAL_MACHINE,
                rf"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\{sub}",
                wow64,
                _is_our_exclusion,
                delete_key_if_empty=True,
            )
        # Remove Exclusions container key only if now empty
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions", 0, winreg.KEY_READ | wow64) as ek:
                ns, nv, _ = winreg.QueryInfoKey(ek)
            if ns == 0 and nv == 0:
                winreg.DeleteKeyEx(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions", wow64, 0)
        except Exception:
            pass

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", 0, winreg.KEY_SET_VALUE | wow64) as k:
                for val in ("DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableScanOnRealtimeEnable", "DisableIOAVProtection", "DisableScriptScanning"):
                    try:
                        winreg.DeleteValue(k, val)
                    except OSError:
                        pass
        except Exception:
            pass

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender", 0, winreg.KEY_SET_VALUE | wow64) as k:
                for val in ("DisableAntiSpyware", "DisableAntiVirus", "PassiveMode"):
                    try:
                        winreg.DeleteValue(k, val)
                    except OSError:
                        pass
        except Exception:
            pass

        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows Defender", 0, winreg.KEY_SET_VALUE | wow64) as k:
                try:
                    winreg.DeleteValue(k, "PassiveMode")
                except OSError:
                    pass
        except Exception:
            pass

    try:
        from backend.exploit_shield import restore_asr_baseline_on_uninstall
        restore_asr_baseline_on_uninstall()
    except Exception:
        pass

    norm_dir_ps = str(target_dir).rstrip("\\/").replace("'", "''") if target_dir else ""
    dir_filter_ps = f" -or $_.StartsWith('{norm_dir_ps}', [System.StringComparison]::OrdinalIgnoreCase)" if norm_dir_ps else ""
    ps_commands = [
        f"$p = (Get-MpPreference).ExclusionPath | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius|HoneyToken'{dir_filter_ps} }}; if ($p) {{ Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }}",
        f"$pr = (Get-MpPreference).ExclusionProcess | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius' }}; if ($pr) {{ Remove-MpPreference -ExclusionProcess $pr -ErrorAction SilentlyContinue }}",
        f"$asrEx = (Get-MpPreference).AttackSurfaceReductionOnlyExclusions | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius'{dir_filter_ps} }}; if ($asrEx) {{ Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $asrEx -ErrorAction SilentlyContinue }}",
        "$st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st -and -not $st.IsTamperProtected -and -not $st.RealTimeProtectionEnabled) { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue }",
    ]
    try:
        subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "; ".join(ps_commands)],
            capture_output=True, creationflags=CREATE_NO_WINDOW
        )
    except Exception:
        pass

    try:
        subprocess.run(["ipconfig.exe", "/flushdns"], capture_output=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run(["netsh.exe", "interface", "ip", "delete", "arpcache"], capture_output=True, creationflags=CREATE_NO_WINDOW)
        subprocess.run(["nbtstat.exe", "-R"], capture_output=True, creationflags=CREATE_NO_WINDOW)
    except Exception:
        pass


def remove_shortcuts(resolved_install_dir: Optional[Path] = None):
    """Removes all Taskbar pinned icons, ImplicitAppShortcuts, Desktop, Start Menu, and Startup shortcuts."""
    unpin_and_remove_taskbar_shortcuts(resolved_install_dir=resolved_install_dir)


def unregister_autostart_registry():
    """Removes autostart/RunOnce registry entries from HKLM, HKCU, and all loaded HKEY_USERS hives."""
    if not winreg:
        return

    wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
    wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)

    def _clean_run_keys(root_hkey, prefix: str):
        for sub_name, val_names in (
            ("Run", _RUN_VALUE_NAMES),
            ("RunOnce", _RUNONCE_VALUE_NAMES),
        ):
            sub_path = f"{prefix}SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\{sub_name}"
            for access in (wow64, wow32, 0):
                try:
                    with winreg.OpenKey(root_hkey, sub_path, 0, winreg.KEY_SET_VALUE | access) as k:
                        for val_name in val_names:
                            try:
                                winreg.DeleteValue(k, val_name)
                            except OSError:
                                pass
                except OSError:
                    continue

    _clean_run_keys(winreg.HKEY_LOCAL_MACHINE, "")
    for root_hkey, sid in _iter_user_registry_roots():
        prefix = f"{sid}\\" if sid else ""
        _clean_run_keys(root_hkey, prefix)


def unregister_explorer_context_menu():
    """Removes right-click context menu entries from HKCR, HKLM\\SOFTWARE\\Classes, HKCU, and loaded HKU classes."""
    if not winreg:
        return

    for root_key_name in ("*", "Directory", "Directory\\Background"):
        for menu_key in ("CrazyAlchemyScan", "VitoriusScan"):
            rel = f"{root_key_name}\\shell\\{menu_key}"
            delete_registry_tree(winreg.HKEY_CLASSES_ROOT, rel)
            delete_registry_tree(winreg.HKEY_LOCAL_MACHINE, f"SOFTWARE\\Classes\\{rel}")
            delete_registry_tree(winreg.HKEY_CURRENT_USER, f"SOFTWARE\\Classes\\{rel}")
            for _, sid in _iter_user_registry_roots():
                if sid:
                    delete_registry_tree(winreg.HKEY_USERS, f"{sid}_Classes\\{rel}")
                    delete_registry_tree(winreg.HKEY_USERS, f"{sid}\\SOFTWARE\\Classes\\{rel}")


def unregister_windows_uninstall():
    """Completely removes application entries from Windows Control Panel / Installed Apps across all hives."""
    if not winreg:
        return

    wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
    wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)

    for key_name in _UNINSTALL_KEY_NAMES:
        rel_path = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"
        for access in (wow64, wow32, 0):
            delete_registry_tree(winreg.HKEY_LOCAL_MACHINE, rel_path, access)
        for root_hkey, sid in _iter_user_registry_roots():
            prefix = f"{sid}\\" if sid else ""
            for access in (wow64, wow32, 0):
                delete_registry_tree(root_hkey, f"{prefix}{rel_path}", access)
        logger.info(f"Unregistered {key_name} from Windows Installed Apps.")


def unregister_shell_and_app_traces(resolved_install_dir: Optional[Path] = None):
    """Removes Notifications/AppUserModelID, App Paths, Applications, MuiCache, and AppCompatFlags traces."""
    if not winreg:
        return

    wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
    wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)
    norm_dir = str(resolved_install_dir).rstrip("\\/").lower() if resolved_install_dir else ""

    def _is_trace_str(name: str, _val=None) -> bool:
        low = name.lower().replace("/", "\\")
        if any(tok in low for tok in ("crazyalchemy", "crazy alchemy", "vitoriusfirewall")):
            return True
        if norm_dir and len(norm_dir) >= 6 and norm_dir in low:
            return True
        return False

    # Machine-level App Paths & Applications
    for exe_name in _EXE_NAMES_FOR_REGISTRY:
        for access in (wow64, wow32, 0):
            delete_registry_tree(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{exe_name}", access)
            delete_registry_tree(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Classes\Applications\{exe_name}", access)
        delete_registry_tree(winreg.HKEY_CLASSES_ROOT, rf"Applications\{exe_name}")

    # Per-user hives (HKCU + loaded HKEY_USERS SIDs)
    for root_hkey, sid in _iter_user_registry_roots():
        prefix = f"{sid}\\" if sid else ""
        # Notification Center / AppUserModelID settings
        _delete_registry_subkeys_matching(
            root_hkey,
            f"{prefix}SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Notifications\\Settings",
            0,
            lambda sub: any(t in sub.lower() for t in ("crazyalchemy", "vitoriusfirewall", "crazy alchemy")),
        )
        for exe_name in _EXE_NAMES_FOR_REGISTRY:
            delete_registry_tree(root_hkey, f"{prefix}SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{exe_name}")
            delete_registry_tree(root_hkey, f"{prefix}SOFTWARE\\Classes\\Applications\\{exe_name}")
        if sid:
            for exe_name in _EXE_NAMES_FOR_REGISTRY:
                delete_registry_tree(winreg.HKEY_USERS, f"{sid}_Classes\\Applications\\{exe_name}")

        # Shell MuiCache & AppCompatFlags Store / Persisted
        _delete_matching_registry_values(
            root_hkey,
            f"{prefix}SOFTWARE\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
            0,
            _is_trace_str,
        )
        if sid:
            _delete_matching_registry_values(
                winreg.HKEY_USERS,
                f"{sid}_Classes\\Local Settings\\Software\\Microsoft\\Windows\\Shell\\MuiCache",
                0,
                _is_trace_str,
            )
        for compat_sub in ("Store", "Persisted"):
            _delete_matching_registry_values(
                root_hkey,
                f"{prefix}SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\AppCompatFlags\\Compatibility Assistant\\{compat_sub}",
                0,
                _is_trace_str,
            )


def _purge_temp_traces(temp_dirs: Iterable[Path]):
    """Deletes Crazy Alchemy temporary directories and log/XML files from temp directories."""
    dir_names = (
        "VitoriusFirewallWin",
        "vitorius_firewall_win",
        "CrazyAlchemy",
        "crazyalchemy",
        "crazy_alchemy",
        "vitorius_quarantine",
    )
    glob_patterns = (
        "VitoriusTweaks_*.log",
        "CrazyAlchemy_demand_*.xml",
        "CrazyAlchemy_auto_*.xml",
        "vitorius_*.tmp",
    )
    for t_dir in temp_dirs:
        if not t_dir.exists() or not t_dir.is_dir():
            continue
        for d_name in dir_names:
            cand = t_dir / d_name
            try:
                if cand.exists():
                    if cand.is_dir():
                        shutil.rmtree(cand, ignore_errors=True)
                    else:
                        cand.unlink(missing_ok=True)
            except Exception:
                pass
        for pat in glob_patterns:
            try:
                for f in t_dir.glob(pat):
                    try:
                        if f.is_dir():
                            shutil.rmtree(f, ignore_errors=True)
                        else:
                            f.unlink(missing_ok=True)
                    except Exception:
                        pass
            except Exception:
                pass


def cleanup_app_data_and_settings(
    profile_roots: Optional[Sequence[Path]] = None,
    resolved_install_dir: Optional[Path] = None,
):
    """
    Completely removes all application settings, caches, databases, logs, honeytokens,
    browser extension staging, quarantine files, temp files, and software registry keys.
    """
    profiles = list(profile_roots) if profile_roots is not None else _iter_windows_profile_roots()
    seen: Set[str] = set()
    target_paths: List[Path] = []
    temp_dirs: List[Path] = []

    def _add_target(p: Path):
        k = os.path.normcase(os.path.normpath(str(p)))
        if k not in seen:
            seen.add(k)
            target_paths.append(p)

    for prof in profiles:
        _add_target(prof / ".crazyalchemy")
        _add_target(prof / ".crazy_alchemy")
        _add_target(prof / ".vitorius_firewall_win")
        _add_target(prof / "AppData" / "Roaming" / "CrazyAlchemy")
        _add_target(prof / "AppData" / "Roaming" / "VitoriusFirewallWin")
        _add_target(prof / "AppData" / "Local" / "CrazyAlchemy")
        _add_target(prof / "AppData" / "Local" / "VitoriusFirewallWin")
        temp_dirs.append(prof / "AppData" / "Local" / "Temp")

    if profile_roots is None:
        for env_key in ("APPDATA", "LOCALAPPDATA"):
            base_val = os.environ.get(env_key, "").strip()
            if base_val:
                _add_target(Path(base_val) / "CrazyAlchemy")
                _add_target(Path(base_val) / "VitoriusFirewallWin")
        prog_data = Path(os.environ.get("ProgramData", "C:\\ProgramData"))
        _add_target(prog_data / "CrazyAlchemy")
        _add_target(prog_data / "VitoriusFirewallWin")
        temp_dirs.append(Path(tempfile.gettempdir()))
        win_dir = os.environ.get("SystemRoot", r"C:\Windows")
        temp_dirs.append(Path(win_dir) / "Temp")

    for p in target_paths:
        try:
            if p.exists():
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    p.unlink(missing_ok=True)
        except Exception:
            pass

    _purge_temp_traces(temp_dirs)

    if winreg:
        wow64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
        wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)
        for app_key in _UNINSTALL_KEY_NAMES:
            for access in (wow64, wow32, 0):
                delete_registry_tree(winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\{app_key}", access)
        for root_hkey, sid in _iter_user_registry_roots():
            prefix = f"{sid}\\" if sid else ""
            for app_key in _UNINSTALL_KEY_NAMES:
                for access in (wow64, wow32, 0):
                    delete_registry_tree(root_hkey, f"{prefix}SOFTWARE\\{app_key}", access)
        unregister_shell_and_app_traces(resolved_install_dir=resolved_install_dir)


def cleanup_installation_directory(target_dir: Optional[Path] = None, defer_dir_delete: bool = False):
    """
    Removes the program files installation folder.
    Safely skips removal if target_dir is a development repository or workspace.
    When defer_dir_delete=True (e.g. called from uninstall.bat), removes unlocked items
    while preserving uninstall.bat so the calling batch script exits cleanly before cleanup.
    """
    if not target_dir:
        return
    target_dir = Path(target_dir).resolve()
    if not target_dir.exists():
        return

    if is_development_workspace(target_dir):
        logger.info(f"Preserving development repository at {target_dir}; skipped directory removal.")
        return

    try:
        os.chdir(tempfile.gettempdir())
    except Exception:
        pass

    try:
        for root, _, files in os.walk(target_dir):
            for f in files:
                try:
                    os.chmod(os.path.join(root, f), 0o777)
                except Exception:
                    pass
    except Exception:
        pass

    for sub in ["backend", "ui", "data", "service", "prerequisites", "build", "_internal"]:
        sub_p = target_dir / sub
        if sub_p.exists():
            try:
                shutil.rmtree(sub_p, ignore_errors=True)
            except Exception:
                pass

    for item in list(target_dir.iterdir()):
        if defer_dir_delete and item.name.lower() == "uninstall.bat":
            continue
        try:
            if item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
            else:
                item.unlink(missing_ok=True)
        except Exception:
            pass

    if defer_dir_delete:
        return

    try:
        target_dir.rmdir()
        logger.info(f"Successfully removed installation directory: {target_dir}")
        return
    except Exception:
        pass

    env = dict(os.environ)
    env["CA_RM_DIR"] = str(target_dir)
    ps_cmd = "Start-Sleep -Seconds 2; Remove-Item -LiteralPath $env:CA_RM_DIR -Recurse -Force -ErrorAction SilentlyContinue"
    try:
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            env=env,
            creationflags=CREATE_NO_WINDOW | 0x00000200,
        )
    except Exception:
        pass


def resolve_installation_directory(candidate: Optional[Path] = None) -> Optional[Path]:
    """Resolves the actual target installation directory across registry and default paths."""
    if candidate and candidate.exists():
        if not is_development_workspace(candidate):
            return candidate

    if winreg:
        for key_name in _UNINSTALL_KEY_NAMES:
            key_path = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"
            for hkey in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
                for access in [winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100), winreg.KEY_READ]:
                    try:
                        with winreg.OpenKey(hkey, key_path, 0, access) as k:
                            loc, _ = winreg.QueryValueEx(k, "InstallLocation")
                            if loc and Path(loc).exists() and not is_development_workspace(Path(loc)):
                                return Path(loc)
                    except Exception:
                        pass

    for cand in [
        _PROJECT_ROOT,
        DEFAULT_INSTALL_DIR,
        Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / APP_NAME,
        Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / "VitoriusFirewallWin",
    ]:
        if cand.exists() and not is_development_workspace(cand):
            if (cand / "main_win.py").exists() or (cand / EXE_NAME).exists() or (cand / "uninstall.bat").exists():
                return cand

    return None


def run_uninstallation(
    target_dir: Optional[Path] = None,
    defer_dir_delete: bool = False,
    traces_only: bool = False,
) -> bool:
    """
    Executes complete native uninstallation of Crazy Alchemy:
    - Terminates running instances & removes services
    - Unpins Taskbar/Start icons BEFORE binaries are deleted and removes all shortcuts
    - Reverts firewall and security policies
    - Removes scheduled tasks, context menus, Installed Apps & shell traces
    - Purges user settings, .crazyalchemy, caches, quarantine, and temp files
    - Deletes installed program files (unless traces_only=True)
    """
    print("=" * 65)
    print(f"  Uninstalling {APP_NAME} v{APP_VERSION} ({APP_CODENAME})...")
    print("=" * 65)

    resolved_target = resolve_installation_directory(target_dir)
    if resolved_target:
        print(f"[*] Target Installation Directory: {resolved_target}")

    if not traces_only:
        print("[*] [1/6] Terminating active application instances...")
        terminate_running_instances()

        print("[*] [2/6] Stopping and removing background Windows Services...")
        stop_and_remove_windows_service()

    print("[*] [3/6] Reverting Windows Firewall, Defender & Security configurations to factory defaults...")
    revert_windows_default_configuration(resolved_target)

    print("[*] [4/6] Unpinning Taskbar icons, removing shortcuts, scheduled tasks, and registry traces...")
    _remove_scheduled_tasks()
    remove_shortcuts(resolved_install_dir=resolved_target)
    unregister_autostart_registry()
    unregister_explorer_context_menu()
    if not traces_only:
        unregister_windows_uninstall()

    print("[*] [5/6] Removing application settings, .crazyalchemy data, caches, and temporary files...")
    cleanup_app_data_and_settings(resolved_install_dir=resolved_target)

    if not traces_only:
        print("[*] [6/6] Removing installed program files...")
        if resolved_target:
            cleanup_installation_directory(resolved_target, defer_dir_delete=defer_dir_delete)

    print("\n" + "=" * 65)
    print(f"  [SUCCESS] {APP_NAME} uninstalled completely!")
    print("=" * 65)
    return True


if __name__ == "__main__":
    target = None
    defer_dir = "--defer-dir-delete" in sys.argv
    traces = "--traces-only" in sys.argv or "--unpin-taskbar" in sys.argv
    for arg in sys.argv[1:]:
        if not arg.startswith("-") and arg.lower() not in ("/quiet",):
            target = Path(arg)
            break
    run_uninstallation(target_dir=target, defer_dir_delete=defer_dir, traces_only=traces)
    sys.exit(0)
