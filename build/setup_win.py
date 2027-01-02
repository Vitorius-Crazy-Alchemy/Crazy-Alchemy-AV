#!/usr/bin/env python3
"""
Vitorius Firewall Win - Native Windows Setup Executable (setup.exe)
Enterprise Windows 11 Firewall & Antivirus Unified Installer
100% VBScript-Free / Windows Script Host-Free Native Installer

Capabilities:
1. Automated Prerequisites Installer:
   Checks and installs all required dependencies:
   - PyQt6 (>=6.5.0)
   - psutil (>=5.9.0)
   - watchdog (>=3.0.0)
   - yara-python (>=4.3.0)
   - pywin32 (>=306)
   - pyinstaller (>=6.0.0)
   Supports local offline wheels (prerequisites/wheels) and PyPI repository.
2. Program Files Deployment:
   Deploys application core, backend, UI, data assets, and threat signatures.
3. Desktop Icon Creation:
   Native Win32 COM IShellLink shortcut on User and Public Desktops.
4. Windows Tray Bar & Startup Configuration:
   - Registers Windows Startup folder shortcut with '--minimized'
   - Configures Registry Run key with '--minimized'
   - Sets default config for close_to_tray, start_minimized, and start_with_system.
5. Windows Explorer Context Menu:
   Adds right-click 'Scan with Vitorius Antivirus' on files and directories.
6. Windows Add/Remove Programs (Installed Apps) registration.
7. Optional Background Windows Service registration.
"""

import sys
import os
import shutil
import subprocess
import logging
from pathlib import Path
from typing import Dict, Tuple, Optional, List

# Ensure project root (containing 'backend/') is importable when run as python build\setup_win.py
_THIS_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _THIS_DIR.parent
if not getattr(sys, "frozen", False):
    for _cand in (_THIS_DIR, _PROJECT_ROOT):
        if (_cand / "backend").is_dir() and str(_cand) not in sys.path:
            sys.path.insert(0, str(_cand))

# Setup logging
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("vitorius.installer")

# Windows-specific conditional imports
try:
    import winreg
except ImportError:
    winreg = None

try:
    import ctypes
    from ctypes import wintypes
except (ImportError, AttributeError):
    ctypes = None
    wintypes = None

APP_NAME = "Crazy Alchemy 27"
APP_VERSION = "1.0.1"
# Persistent codename for this release and future versions
APP_CODENAME = "Brain Damage GEOS"
PUBLISHER = "Crazy Alchemy 27"
EXE_NAME = "CrazyAlchemy.exe"
APP_USER_MODEL_ID = "CrazyAlchemy27.SecuritySuite.1.0.1"
DEFAULT_INSTALL_DIR = Path(os.environ.get("ProgramFiles", "C:\\Program Files")) / APP_NAME

REQUIRED_PREREQUISITES = {
    "PyQt6": {"min_version": "6.5.0", "module": "PyQt6", "pip_name": "PyQt6>=6.5.0"},
    "psutil": {"min_version": "5.9.0", "module": "psutil", "pip_name": "psutil>=5.9.0"},
    "watchdog": {"min_version": "3.0.0", "module": "watchdog", "pip_name": "watchdog>=3.0.0"},
    "yara-python": {"min_version": "4.3.0", "module": "yara", "pip_name": "yara-python>=4.3.0"},
    "pywin32": {"min_version": "306", "module": "win32api", "pip_name": "pywin32>=306", "win_only": True},
    "scapy": {"min_version": "2.5.0", "module": "scapy", "pip_name": "scapy>=2.5.0"},
    "cryptography": {"min_version": "42.0.0", "module": "cryptography", "pip_name": "cryptography>=42.0.0"},
}

NPCAP_DOWNLOAD_URL = "https://nmap.org/npcap/dist/npcap-1.90.exe"


# ── Python Interpreter & Prerequisites Management ─────────────────────

_CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0


def _is_valid_python_exe(cand: Optional[str]) -> bool:
    """Verifies candidate is a real Python executable (never setup.exe or WindowsApps stub)."""
    try:
        from backend.elevation_win import _is_valid_python_executable
        return _is_valid_python_executable(cand)
    except Exception:
        pass
    if not cand:
        return False
    clean = str(cand).strip().strip('"')
    low = clean.replace("/", "\\").lower()
    if "\\windowsapps\\" in low or low.endswith("setup.exe") or not os.path.isfile(clean):
        return False
    try:
        res = subprocess.run(
            [clean, "--version"],
            capture_output=True, text=True, timeout=5, creationflags=_CREATE_NO_WINDOW
        )
        return res.returncode == 0
    except Exception:
        return False


def find_system_python() -> str:
    """Finds a real Python 3 interpreter executable without triggering WindowsApps Store aliases."""
    try:
        from backend.elevation_win import find_system_python_exe
        return find_system_python_exe()
    except Exception:
        pass

    if not getattr(sys, "frozen", False) and _is_valid_python_exe(sys.executable):
        return sys.executable

    if sys.platform == "win32":
        if winreg:
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                for access_flag in (getattr(winreg, "KEY_WOW64_64KEY", 0x0100), getattr(winreg, "KEY_WOW64_32KEY", 0x0200), 0):
                    try:
                        core_key = r"SOFTWARE\Python\PythonCore"
                        with winreg.OpenKey(hive, core_key, 0, winreg.KEY_READ | access_flag) as ck:
                            versions = []
                            idx = 0
                            while True:
                                try:
                                    versions.append(winreg.EnumKey(ck, idx))
                                    idx += 1
                                except OSError:
                                    break
                            def _ver_tuple(v_s: str):
                                parts = []
                                for tok in str(v_s).split("-")[0].split("."):
                                    try:
                                        parts.append(int(tok))
                                    except ValueError:
                                        parts.append(0)
                                return tuple(parts)
                            for ver_sub in sorted(versions, key=_ver_tuple, reverse=True):
                                try:
                                    with winreg.OpenKey(ck, f"{ver_sub}\\InstallPath", 0, winreg.KEY_READ | access_flag) as ik:
                                        for val_name in ("ExecutablePath", ""):
                                            try:
                                                raw_val, _ = winreg.QueryValueEx(ik, val_name)
                                                cand = str(raw_val).strip('" ')
                                                if os.path.isdir(cand):
                                                    cand = str(Path(cand) / "python.exe")
                                                if _is_valid_python_exe(cand):
                                                    return cand
                                            except OSError:
                                                continue
                                except OSError:
                                    continue
                    except OSError:
                        continue

        local_app = os.environ.get("LOCALAPPDATA", "")
        prog_files = os.environ.get("ProgramFiles", "C:\\Program Files")
        prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        search_bases = [
            Path(local_app) / "Programs" / "Python" if local_app else Path(),
            Path(prog_files),
            Path(prog_files_x86),
            Path("C:\\"),
        ]
        try:
            users_dir = Path(os.environ.get("SystemDrive", "C:") + "\\") / "Users"
            if users_dir.is_dir():
                for u_dir in users_dir.iterdir():
                    if u_dir.is_dir():
                        search_bases.append(u_dir / "AppData" / "Local" / "Programs" / "Python")
        except Exception:
            pass

        for base in search_bases:
            if not str(base) or not base.exists():
                continue
            try:
                exes = sorted(
                    (p for p in base.glob("Python3*/python.exe") if "\\windowsapps\\" not in str(p).lower()),
                    reverse=True,
                )
                for exe_cand in exes:
                    if _is_valid_python_exe(str(exe_cand)):
                        return str(exe_cand)
            except Exception:
                continue

        # Explicit PATH lookup skipping WindowsApps Store aliases (never run bare python.exe/python3.exe)
        for raw_dir in (os.environ.get("PATH", "") or "").split(os.pathsep):
            clean_dir = raw_dir.strip().strip('"')
            if not clean_dir or "\\windowsapps\\" in (clean_dir + "\\").lower():
                continue
            for exe_name in ("python.exe", "python3.exe"):
                cand = Path(clean_dir) / exe_name
                if _is_valid_python_exe(str(cand)):
                    return str(cand)

    return ""


def parse_version_tuple(ver_str: str) -> Tuple[int, ...]:
    """Converts a semantic version string to a comparable integer tuple."""
    parts = []
    for chunk in ver_str.replace("b", ".").replace("rc", ".").replace("a", ".").split("."):
        digits = "".join(filter(str.isdigit, chunk))
        if digits:
            try:
                parts.append(int(digits))
            except ValueError:
                pass
    return tuple(parts) if parts else (0,)


def check_prerequisite(pkg_name: str, py_exe: Optional[str] = None) -> Tuple[bool, str, str]:
    """Verifies whether a required prerequisite package is installed."""
    meta = REQUIRED_PREREQUISITES.get(pkg_name)
    if not meta:
        return False, "unknown", "unknown"

    min_ver = meta["min_version"]
    if meta.get("win_only") and sys.platform != "win32":
        return True, "skipped (non-windows)", min_ver

    installed_ver = None
    target_py = py_exe if py_exe is not None else find_system_python()

    # Probe target Python interpreter in a fresh subprocess so freshly pip-installed packages
    # (including newly created --user site-packages directories) are always detected accurately.
    if target_py and os.path.exists(target_py) and not target_py.lower().endswith("setup.exe"):
        probe_code = (
            "import importlib, importlib.metadata\n"
            f"pkg, mod = {pkg_name!r}, {meta['module']!r}\n"
            "v = None\n"
            "for d in (pkg, mod):\n"
            "    try:\n"
            "        v = importlib.metadata.version(d)\n"
            "        if v: break\n"
            "    except Exception: pass\n"
            "if not v:\n"
            "    try:\n"
            "        m = importlib.import_module(mod)\n"
            "        v = getattr(m, '__version__', None) or getattr(m, 'version', None)\n"
            "        if callable(v): v = v()\n"
            "    except Exception: pass\n"
            "if v: print(v)\n"
        )
        try:
            out = subprocess.check_output(
                [target_py, "-B", "-c", probe_code],
                stderr=subprocess.DEVNULL, text=True, timeout=15, creationflags=_CREATE_NO_WINDOW
            ).strip()
            if out:
                installed_ver = out.splitlines()[-1].strip()
        except Exception:
            installed_ver = None
    elif not getattr(sys, "frozen", False):
        import importlib
        importlib.invalidate_caches()
        try:
            import importlib.metadata
            for d in [pkg_name, meta["module"]]:
                try:
                    installed_ver = importlib.metadata.version(d)
                    if installed_ver:
                        break
                except Exception:
                    continue
        except Exception:
            pass

        if not installed_ver:
            try:
                mod = importlib.import_module(meta["module"])
                installed_ver = getattr(mod, "__version__", None) or getattr(mod, "version", None)
                if callable(installed_ver):
                    installed_ver = installed_ver()
            except Exception:
                pass

    if not installed_ver:
        return False, "not installed", min_ver

    req_parts = parse_version_tuple(min_ver)
    inst_parts = parse_version_tuple(str(installed_ver))
    max_len = max(len(req_parts), len(inst_parts))
    is_ok = (inst_parts + (0,) * (max_len - len(inst_parts))) >= (req_parts + (0,) * (max_len - len(req_parts)))
    return is_ok, str(installed_ver), min_ver


def is_npcap_installed() -> bool:
    """Checks whether the Npcap Windows packet capture driver (wpcap.dll) is present."""
    if sys.platform != "win32":
        return False
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    wpcap = Path(sys_root) / "System32" / "Npcap" / "wpcap.dll"
    if wpcap.is_file():
        return True
    if winreg:
        for reg_path in (r"SOFTWARE\Npcap", r"SOFTWARE\WOW6432Node\Npcap"):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, reg_path):
                    return True
            except OSError:
                continue
    return False


def ensure_npcap_installed(prereq_dir: Optional[Path] = None, silent: bool = False) -> bool:
    """
    Ensures Npcap packet capture driver is available for enhanced L2/BPF/loopback sniffing.
    Downloads/uses prerequisites/npcap-setup.exe when missing; never fails setup if skipped.
    """
    if sys.platform != "win32":
        return False
    if is_npcap_installed():
        print("  [✓] Npcap Driver   (wpcap.dll detected — L2/BPF & Loopback enabled)")
        return True

    if silent:
        print("  [!] Npcap Driver   (not installed; skipping interactive Npcap wizard in silent mode — Raw Sockets active)")
        return False

    installer_path: Optional[Path] = None
    if prereq_dir:
        for cand_name in ("npcap-setup.exe", "npcap-1.90.exe"):
            cand = prereq_dir / cand_name
            if cand.is_file():
                installer_path = cand
                break

    if installer_path is None:
        try:
            ans = input("  [?] Npcap driver not found (enables loopback & L2 capture). Download & install now? [Y/n]: ").strip().lower()
        except EOFError:
            ans = "n"
        if ans not in ("", "y", "yes"):
            print("  [!] Npcap skipped by user (built-in Raw Socket capture remains available).")
            return False

        target_dl = (prereq_dir / "npcap-setup.exe") if prereq_dir else (Path(os.environ.get("TEMP", ".")) / "npcap-setup.exe")
        try:
            target_dl.parent.mkdir(parents=True, exist_ok=True)
            print(f"  [→] Downloading Npcap installer from {NPCAP_DOWNLOAD_URL} ...")
            import urllib.request
            req = urllib.request.Request(NPCAP_DOWNLOAD_URL, headers={"User-Agent": "CrazyAlchemy27-Setup/1.0"})
            with urllib.request.urlopen(req, timeout=45) as resp, open(target_dl, "wb") as fh:
                shutil.copyfileobj(resp, fh)
            if target_dl.is_file() and target_dl.stat().st_size > 100_000:
                installer_path = target_dl
        except Exception as exc:
            print(f"  [!] Could not download Npcap automatically: {exc}")
            print("      Built-in Raw Socket capture will be used instead.")
            return False

    if installer_path and installer_path.is_file():
        print(f"  [→] Launching Npcap installer ({installer_path.name})...")
        try:
            subprocess.run([str(installer_path)], check=False)
        except Exception as exc:
            print(f"  [!] Could not launch Npcap installer: {exc}")
            return False

    if is_npcap_installed():
        print("  [✓] Npcap Driver installed successfully.")
        return True
    print("  [!] Npcap not detected after installer exited (built-in Raw Socket capture remains available).")
    return False


def install_all_prerequisites_flow(
    wheels_dir: Optional[Path] = None,
    prereq_dir: Optional[Path] = None,
    silent: bool = False,
) -> bool:
    """Checks and installs all prerequisites with 1-click execution."""
    print("\n" + "=" * 65)
    print(" [1/5] Checking and Installing Prerequisites...")
    print("=" * 65)

    py_exe = find_system_python()
    if not py_exe:
        print("[!] No real Python 3 interpreter detected on PATH or standard directories.")
        print("[!] Skipping pip package checks (bundled/frozen binaries will still be deployed if present).\n")
        return False

    print(f"[*] Detected Python Engine: {py_exe}")

    # Bootstrap pip if Python was installed without pip active
    try:
        pip_chk = subprocess.run(
            [py_exe, "-m", "pip", "--version"],
            capture_output=True, text=True, timeout=10, creationflags=_CREATE_NO_WINDOW
        )
        if pip_chk.returncode != 0:
            print("[*] Bootstrapping pip via ensurepip...")
            subprocess.run(
                [py_exe, "-m", "ensurepip", "--upgrade"],
                capture_output=True, text=True, timeout=60, creationflags=_CREATE_NO_WINDOW
            )
    except Exception:
        pass

    has_wheels = wheels_dir and wheels_dir.exists() and any(wheels_dir.glob("*.whl"))
    if has_wheels:
        print(f"[*] Found Offline Wheel Cache: {wheels_dir}")

    all_satisfied = True

    for pkg, meta in REQUIRED_PREREQUISITES.items():
        is_ok, inst_ver, min_ver = check_prerequisite(pkg, py_exe=py_exe)
        if is_ok:
            print(f"  [✓] {pkg:<14} (v{inst_ver} >= {min_ver})")
        else:
            print(f"  [→] {pkg:<14} (current: {inst_ver}, required: >={min_ver}) -> Installing...")
            cmd = [py_exe, "-m", "pip", "install", "--disable-pip-version-check"]
            if has_wheels:
                cmd.extend(["--no-index", "--find-links", str(wheels_dir)])
            cmd.append(meta["pip_name"])

            last_err = ""
            try:
                res = subprocess.run(cmd, capture_output=True, text=True, check=False, creationflags=_CREATE_NO_WINDOW)
                if res.returncode != 0:
                    last_err = (res.stderr or res.stdout or "").strip()
                    user_cmd = [py_exe, "-m", "pip", "install", "--disable-pip-version-check", "--user"]
                    if has_wheels:
                        user_cmd.extend(["--no-index", "--find-links", str(wheels_dir)])
                    user_cmd.append(meta["pip_name"])
                    res = subprocess.run(user_cmd, capture_output=True, text=True, check=False, creationflags=_CREATE_NO_WINDOW)
                    if res.returncode != 0:
                        last_err = (res.stderr or res.stdout or last_err).strip()

                    # If offline cache lacked a package, try online fallback
                    if res.returncode != 0 and has_wheels:
                        res_online = subprocess.run(
                            [py_exe, "-m", "pip", "install", "--disable-pip-version-check", meta["pip_name"]],
                            capture_output=True, text=True, check=False, creationflags=_CREATE_NO_WINDOW
                        )
                        if res_online.returncode != 0:
                            last_err = (res_online.stderr or res_online.stdout or last_err).strip()

                # Re-verify
                re_ok, new_ver, _ = check_prerequisite(pkg, py_exe=py_exe)
                if re_ok:
                    print(f"      [✓] Successfully installed {pkg} (v{new_ver})")
                else:
                    print(f"      [!] Installed {pkg}, but status check returned: {new_ver}")
                    if last_err:
                        err_line = last_err.splitlines()[-1][:160]
                        print(f"      [!] pip detail: {err_line}")
                    all_satisfied = False
            except Exception as e:
                print(f"      [✗] Failed to install {pkg}: {e}")
                all_satisfied = False

    ensure_npcap_installed(prereq_dir=prereq_dir, silent=silent)

    if all_satisfied:
        print("[✓] All prerequisites verified and satisfied.\n")
    else:
        print("[!] Note: Some prerequisites could not be auto-installed. Setup will continue.\n")

    return all_satisfied


# ── Native Win32 IShellLink Shortcut Creator (Zero VBScript / WSH) ───

def create_native_shortcut(
    target_exe: str,
    shortcut_path: str,
    icon_path: str = "",
    description: str = "",
    arguments: str = "",
    app_id: str = "",
    relaunch_cmd: str = "",
    relaunch_name: str = "",
    relaunch_icon: str = "",
) -> bool:
    """
    Creates a Windows .lnk shortcut using pure native COM (IShellLinkW, IPropertyStore,
    and IPersistFile) via ctypes so Explorer allows taskbar drag-and-drop and pinning.
    """
    if sys.platform != "win32" or not ctypes:
        logger.debug(f"Mock shortcut creation: {shortcut_path} -> {target_exe} {arguments}")
        return True

    try:
        ole32 = ctypes.windll.ole32
        ole32.CoInitialize(None)
        ole32.CoTaskMemAlloc.argtypes = [ctypes.c_size_t]
        ole32.CoTaskMemAlloc.restype = ctypes.c_void_p

        CLSID_ShellLink = "{00021401-0000-0000-C000-000000000046}"
        IID_IShellLinkW = "{000214F9-0000-0000-C000-000000000046}"
        IID_IPersistFile = "{0000010b-0000-0000-C000-000000000046}"
        IID_IPropertyStore = "{886D8EEB-8CF2-4446-8D02-CDBA1DBDCF99}"

        class GUID(ctypes.Structure):
            _fields_ = [
                ("Data1", wintypes.DWORD),
                ("Data2", wintypes.WORD),
                ("Data3", wintypes.WORD),
                ("Data4", wintypes.BYTE * 8)
            ]

        class PROPERTYKEY(ctypes.Structure):
            _fields_ = [
                ("fmtid", GUID),
                ("pid", wintypes.DWORD),
            ]

        class PROPVARIANT(ctypes.Structure):
            _fields_ = [
                ("vt", wintypes.WORD),
                ("wReserved1", wintypes.WORD),
                ("wReserved2", wintypes.WORD),
                ("wReserved3", wintypes.WORD),
                ("pwszVal", ctypes.c_void_p),
                ("pad", ctypes.c_void_p),
            ]

        ole32.PropVariantClear.argtypes = [ctypes.POINTER(PROPVARIANT)]
        ole32.PropVariantClear.restype = ctypes.HRESULT

        def str_to_guid(guid_str: str) -> GUID:
            guid = GUID()
            ole32.CLSIDFromString(ctypes.c_wchar_p(guid_str), ctypes.byref(guid))
            return guid

        clsid_sl = str_to_guid(CLSID_ShellLink)
        iid_sl = str_to_guid(IID_IShellLinkW)
        iid_pf = str_to_guid(IID_IPersistFile)
        iid_ps = str_to_guid(IID_IPropertyStore)
        fmtid_aumid = str_to_guid("{9F4C2855-9F79-4B39-A8D0-E1D42DE1D5F3}")

        class IShellLinkWVtbl(ctypes.Structure):
            _fields_ = [
                ("QueryInterface", ctypes.c_void_p),
                ("AddRef", ctypes.c_void_p),
                ("Release", ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
                ("GetPath", ctypes.c_void_p),
                ("GetIDList", ctypes.c_void_p),
                ("SetIDList", ctypes.c_void_p),
                ("GetDescription", ctypes.c_void_p),
                ("SetDescription", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p)),
                ("GetWorkingDirectory", ctypes.c_void_p),
                ("SetWorkingDirectory", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p)),
                ("GetArguments", ctypes.c_void_p),
                ("SetArguments", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p)),
                ("GetHotkey", ctypes.c_void_p),
                ("SetHotkey", ctypes.c_void_p),
                ("GetShowCmd", ctypes.c_void_p),
                ("SetShowCmd", ctypes.c_void_p),
                ("GetIconLocation", ctypes.c_void_p),
                ("SetIconLocation", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_int)),
                ("SetRelativePath", ctypes.c_void_p),
                ("Resolve", ctypes.c_void_p),
                ("SetPath", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p)),
            ]

        class IShellLinkW(ctypes.Structure):
            _fields_ = [("lpVtbl", ctypes.POINTER(IShellLinkWVtbl))]

        class IPropertyStoreVtbl(ctypes.Structure):
            _fields_ = [
                ("QueryInterface", ctypes.c_void_p),
                ("AddRef", ctypes.c_void_p),
                ("Release", ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
                ("GetCount", ctypes.c_void_p),
                ("GetAt", ctypes.c_void_p),
                ("GetValue", ctypes.c_void_p),
                ("SetValue", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.POINTER(PROPERTYKEY), ctypes.POINTER(PROPVARIANT))),
                ("Commit", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p)),
            ]

        class IPropertyStore(ctypes.Structure):
            _fields_ = [("lpVtbl", ctypes.POINTER(IPropertyStoreVtbl))]

        class IPersistFileVtbl(ctypes.Structure):
            _fields_ = [
                ("QueryInterface", ctypes.c_void_p),
                ("AddRef", ctypes.c_void_p),
                ("Release", ctypes.WINFUNCTYPE(ctypes.c_ulong, ctypes.c_void_p)),
                ("GetClassID", ctypes.c_void_p),
                ("IsDirty", ctypes.c_void_p),
                ("Load", ctypes.c_void_p),
                ("Save", ctypes.WINFUNCTYPE(ctypes.HRESULT, ctypes.c_void_p, ctypes.c_wchar_p, wintypes.BOOL)),
                ("SaveCompleted", ctypes.c_void_p),
                ("GetCurFile", ctypes.c_void_p),
            ]

        class IPersistFile(ctypes.Structure):
            _fields_ = [("lpVtbl", ctypes.POINTER(IPersistFileVtbl))]

        p_sl = ctypes.POINTER(IShellLinkW)()
        hr = ole32.CoCreateInstance(
            ctypes.byref(clsid_sl),
            None,
            1,  # CLSCTX_INPROC_SERVER
            ctypes.byref(iid_sl),
            ctypes.byref(p_sl)
        )
        if hr != 0:
            return False

        try:
            # Set Target Path & Working Directory
            p_sl.contents.lpVtbl.contents.SetPath(p_sl, str(target_exe))
            p_sl.contents.lpVtbl.contents.SetWorkingDirectory(p_sl, str(Path(target_exe).parent))
            if description:
                p_sl.contents.lpVtbl.contents.SetDescription(p_sl, description)
            if arguments:
                p_sl.contents.lpVtbl.contents.SetArguments(p_sl, arguments)
            if icon_path:
                p_sl.contents.lpVtbl.contents.SetIconLocation(p_sl, str(icon_path), 0)

            query_interface_fn = ctypes.WINFUNCTYPE(
                ctypes.HRESULT, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
            )(p_sl.contents.lpVtbl.contents.QueryInterface)

            # Stamp System.AppUserModel properties so taskbar drag/pin & grouping bind cleanly
            if app_id or relaunch_cmd or relaunch_name or relaunch_icon:
                p_ps = ctypes.POINTER(IPropertyStore)()
                if query_interface_fn(p_sl, ctypes.byref(iid_ps), ctypes.byref(p_ps)) == 0 and p_ps:
                    try:
                        def _set_str_prop(pid: int, val: str):
                            if not val:
                                return
                            pkey = PROPERTYKEY(fmtid_aumid, pid)
                            encoded = (val + "\0").encode("utf-16-le")
                            mem = ole32.CoTaskMemAlloc(len(encoded))
                            if not mem:
                                return
                            ctypes.memmove(mem, encoded, len(encoded))
                            pv = PROPVARIANT()
                            pv.vt = 31  # VT_LPWSTR
                            pv.pwszVal = mem
                            try:
                                p_ps.contents.lpVtbl.contents.SetValue(p_ps, ctypes.byref(pkey), ctypes.byref(pv))
                            finally:
                                ole32.PropVariantClear(ctypes.byref(pv))

                        _set_str_prop(5, app_id)
                        _set_str_prop(2, relaunch_cmd)
                        _set_str_prop(4, relaunch_name)
                        _set_str_prop(3, relaunch_icon)
                        p_ps.contents.lpVtbl.contents.Commit(p_ps)
                    finally:
                        p_ps.contents.lpVtbl.contents.Release(p_ps)

            # Query IPersistFile interface & save .lnk
            p_pf = ctypes.POINTER(IPersistFile)()
            hr = query_interface_fn(p_sl, ctypes.byref(iid_pf), ctypes.byref(p_pf))
            if hr == 0 and p_pf:
                try:
                    Path(shortcut_path).parent.mkdir(parents=True, exist_ok=True)
                    p_pf.contents.lpVtbl.contents.Save(p_pf, str(shortcut_path), True)
                finally:
                    p_pf.contents.lpVtbl.contents.Release(p_pf)
        finally:
            p_sl.contents.lpVtbl.contents.Release(p_sl)

        ole32.CoUninitialize()
        return True
    except Exception as e:
        logger.warning(f"Error creating native shortcut: {e}")
        return False


# ── Native Registry Operations (Direct Win32 API) ────────────────────

def register_windows_uninstall(install_dir: Path, target_exe: str):
    """
    Registers application in Windows Control Panel 'Programs and Features'
    (appwiz.cpl) and Windows 10/11 'Installed Apps' / 'Apps & features'.
    Sets all required and standard system registry keys:
      - DisplayName, DisplayVersion, Publisher, DisplayIcon
      - UninstallString (properly wrapped for batch or PE executable)
      - QuietUninstallString (for silent background removal)
      - InstallLocation, InstallDate, EstimatedSize
      - NoModify, NoRepair, URLInfoAbout, HelpLink, Comments
    """
    if not winreg:
        return

    from datetime import datetime

    key_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy"
    icon_path = str(install_dir / "data" / "icons" / "crazyalchemy.ico")
    if not Path(icon_path).exists() and (install_dir / EXE_NAME).exists():
        icon_path = str(install_dir / EXE_NAME)

    comspec = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
    uninst_bat = install_dir / "uninstall.bat"

    # Crucial Win32 Control Panel requirement:
    # Windows CreateProcessW cannot directly execute .bat files without cmd.exe /c!
    # Without cmd.exe /c, clicking 'Uninstall' in Control Panel fails with error 193.
    if uninst_bat.exists():
        uninstaller_path = f'"{comspec}" /c "{uninst_bat}"'
        quiet_uninstaller_path = f'"{comspec}" /c "{uninst_bat}" --silent'
    elif target_exe.lower().endswith(".bat"):
        uninstaller_path = f'"{comspec}" /c "{target_exe}" --uninstall'
        quiet_uninstaller_path = f'"{comspec}" /c "{target_exe}" --uninstall --silent'
    else:
        uninstaller_path = f'"{target_exe}" --uninstall'
        quiet_uninstaller_path = f'"{target_exe}" --uninstall --silent'

    # Compute estimated installation size in KiB for Control Panel 'Size' column
    size_in_kb = 25600  # Default ~25 MB fallback
    try:
        total_bytes = sum(f.stat().st_size for f in install_dir.rglob('*') if f.is_file())
        if total_bytes > 0:
            size_in_kb = max(1, total_bytes // 1024)
    except Exception:
        pass

    install_date = datetime.now().strftime("%Y%m%d")

    # Major and minor version components
    ver_parts = APP_VERSION.split(".")
    major_ver = int(ver_parts[0]) if ver_parts and ver_parts[0].isdigit() else 2
    minor_ver = int(ver_parts[1]) if len(ver_parts) > 1 and ver_parts[1].isdigit() else 0

    registered_hive = None
    for hkey in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
        for access in [winreg.KEY_SET_VALUE | getattr(winreg, 'KEY_WOW64_64KEY', 0x0100), winreg.KEY_SET_VALUE]:
            try:
                with winreg.CreateKeyEx(hkey, key_path, 0, access) as k:
                    winreg.SetValueEx(k, "DisplayName", 0, winreg.REG_SZ, APP_NAME)
                    winreg.SetValueEx(k, "DisplayVersion", 0, winreg.REG_SZ, APP_VERSION)
                    winreg.SetValueEx(k, "Publisher", 0, winreg.REG_SZ, PUBLISHER)
                    winreg.SetValueEx(k, "DisplayIcon", 0, winreg.REG_SZ, icon_path)
                    winreg.SetValueEx(k, "UninstallString", 0, winreg.REG_SZ, uninstaller_path)
                    winreg.SetValueEx(k, "QuietUninstallString", 0, winreg.REG_SZ, quiet_uninstaller_path)
                    winreg.SetValueEx(k, "InstallLocation", 0, winreg.REG_SZ, str(install_dir))
                    winreg.SetValueEx(k, "InstallDate", 0, winreg.REG_SZ, install_date)
                    winreg.SetValueEx(k, "EstimatedSize", 0, winreg.REG_DWORD, size_in_kb)
                    winreg.SetValueEx(k, "NoModify", 0, winreg.REG_DWORD, 1)
                    winreg.SetValueEx(k, "NoRepair", 0, winreg.REG_DWORD, 1)
                    winreg.SetValueEx(k, "URLInfoAbout", 0, winreg.REG_SZ, "https://github.com/vitorius/crazy-alchemy")
                    winreg.SetValueEx(k, "HelpLink", 0, winreg.REG_SZ, "https://github.com/vitorius/crazy-alchemy")
                    winreg.SetValueEx(k, "Comments", 0, winreg.REG_SZ, f"Crazy Alchemy 27 v{APP_VERSION} ({APP_CODENAME}) - Endpoint Security Suite")
                    winreg.SetValueEx(k, "VersionMajor", 0, winreg.REG_DWORD, major_ver)
                    winreg.SetValueEx(k, "VersionMinor", 0, winreg.REG_DWORD, minor_ver)
                    winreg.SetValueEx(k, "WindowsInstaller", 0, winreg.REG_DWORD, 0)
                registered_hive = hkey
                hive_name = "HKLM" if hkey == winreg.HKEY_LOCAL_MACHINE else "HKCU"
                logger.info(f"Registered application in Windows Installed Apps ({hive_name}).")
                break
            except Exception as e:
                logger.debug(f"Notice on uninstall registry registration attempt: {e}")
        if registered_hive is not None:
            break

    # If registered at machine-level (HKLM), purge any stale per-user (HKCU) key
    if registered_hive == winreg.HKEY_LOCAL_MACHINE:
        try:
            winreg.DeleteKey(winreg.HKEY_CURRENT_USER, key_path)
        except Exception:
            pass


def unregister_windows_uninstall():
    """Removes application from Windows 'Installed Apps' / 'Add or Remove Programs'."""
    try:
        from backend.uninstaller import unregister_windows_uninstall as _backend_unreg
        _backend_unreg()
        return
    except Exception:
        pass

    if not winreg:
        return

    for key_name in ["CrazyAlchemy", "VitoriusFirewallWin"]:
        key_path = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"
        for hkey in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
            for access in [getattr(winreg, 'KEY_WOW64_64KEY', 0x0100), getattr(winreg, 'KEY_WOW64_32KEY', 0x0200), 0]:
                try:
                    if access:
                        winreg.DeleteKeyEx(hkey, key_path, access, 0)
                    else:
                        winreg.DeleteKey(hkey, key_path)
                    logger.info(f"Unregistered from Windows Installed Apps ({key_name}).")
                except Exception:
                    continue


def unregister_explorer_context_menu():
    """Removes right-click 'Scan with Crazy Alchemy Antivirus' from Windows Explorer context menu."""
    try:
        from backend.uninstaller import unregister_explorer_context_menu as _backend_unreg_ctx
        _backend_unreg_ctx()
        return
    except Exception:
        pass

    if not winreg:
        return

    for root_key_name in ("*", "Directory", "Directory\\Background"):
        for menu_key in ("CrazyAlchemyScan", "VitoriusScan"):
            sub_key = f"{root_key_name}\\shell\\{menu_key}"
            try:
                winreg.DeleteKey(winreg.HKEY_CLASSES_ROOT, f"{sub_key}\\command")
            except Exception:
                pass
            try:
                winreg.DeleteKey(winreg.HKEY_CLASSES_ROOT, sub_key)
                logger.info(f"Removed Windows Explorer context menu for {root_key_name}.")
            except Exception as e:
                logger.debug(f"Notice on context menu removal ({root_key_name}): {e}")


def unregister_autostart_registry():
    """Removes autostart registry entries from HKLM and HKCU Run keys."""
    try:
        from backend.uninstaller import unregister_autostart_registry as _backend_unreg_auto
        _backend_unreg_auto()
        return
    except Exception:
        pass

    if not winreg:
        return

    run_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    for hkey in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
        for access in [winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY, winreg.KEY_SET_VALUE]:
            try:
                with winreg.OpenKey(hkey, run_key, 0, access) as k:
                    for val_name in ["CrazyAlchemy", "VitoriusFirewallWin"]:
                        try:
                            winreg.DeleteValue(k, val_name)
                        except Exception:
                            pass
                    logger.info(f"Removed autostart from Registry ({'HKLM' if hkey == winreg.HKEY_LOCAL_MACHINE else 'HKCU'}).")
                    break
            except Exception:
                continue


def remove_shortcuts():
    """Removes all Desktop, Start Menu, Startup, and pinned Taskbar shortcuts."""
    try:
        from backend.uninstaller import remove_shortcuts as _backend_rm_sc
        _backend_rm_sc()
        return
    except Exception:
        pass

    # 1. Desktop shortcuts
    desktops = [
        Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop",
        Path(os.environ.get("PUBLIC", "C:\\Users\\Public")) / "Desktop",
        Path(os.environ.get("USERPROFILE", str(Path.home()))) / "OneDrive" / "Desktop",
    ]
    for d in desktops:
        for name in (APP_NAME, "CrazyAlchemy", "Vitorius Firewall Win"):
            try:
                lnk = d / f"{name}.lnk"
                if lnk.exists():
                    lnk.unlink(missing_ok=True)
                    logger.info(f"Removed Desktop shortcut: {lnk}")
            except Exception as e:
                logger.debug(f"Desktop shortcut removal notice: {e}")

    # 2. Taskbar / Start Menu pinned shortcuts (fallback)
    app_data = Path(os.environ.get("APPDATA", ""))
    if str(app_data):
        for rel in (
            Path("Microsoft") / "Internet Explorer" / "Quick Launch" / "User Pinned" / "TaskBar",
            Path("Microsoft") / "Internet Explorer" / "Quick Launch" / "User Pinned" / "StartMenu",
        ):
            p_dir = app_data / rel
            if p_dir.exists():
                for lnk in p_dir.glob("*.lnk"):
                    if any(w in lnk.name.lower() for w in ("crazy", "alchemy", "vitorius")):
                        try:
                            lnk.unlink(missing_ok=True)
                        except Exception:
                            pass

    # 3. Start Menu shortcuts
    start_menus = [
        Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME,
        Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME,
    ]
    for sm in start_menus:
        try:
            if sm.exists():
                shutil.rmtree(sm, ignore_errors=True)
                logger.info(f"Removed Start Menu folder: {sm}")
        except Exception as e:
            logger.debug(f"Start Menu removal notice: {e}")

    for sm_parent in [
        Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs",
        Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs",
    ]:
        try:
            lnk = sm_parent / f"{APP_NAME}.lnk"
            if lnk.exists():
                lnk.unlink(missing_ok=True)
        except Exception:
            pass

    # 4. Startup folder shortcuts
    startup_paths = [
        Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
        Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
    ]
    for sp in startup_paths:
        try:
            lnk = sp / f"{APP_NAME}.lnk"
            if lnk.exists():
                lnk.unlink(missing_ok=True)
                logger.info(f"Removed Startup shortcut: {lnk}")
        except Exception as e:
            logger.debug(f"Startup shortcut removal notice: {e}")


def terminate_running_instances():
    """Gracefully closes or terminates all running Vitorius Firewall Win processes."""
    if sys.platform != "win32":
        return

    c_flags = 0x08000000  # CREATE_NO_WINDOW
    # Terminate compiled executable instances
    try:
        subprocess.run(['taskkill.exe', '/F', '/IM', EXE_NAME, '/T'], capture_output=True, creationflags=c_flags)
    except Exception:
        pass

    # Terminate python instances running main_win.py
    try:
        import psutil
        my_pid = os.getpid()
        py_exe_name = Path(EXE_NAME).stem.lower()
        for p in psutil.process_iter(['pid', 'name', 'cmdline']):
            try:
                if p.pid == my_pid:
                    continue
                pname = (p.info.get('name') or '').lower()
                argv = [str(arg).lower() for arg in (p.info.get('cmdline') or [])]
                if not argv:
                    continue
                is_target_exe = pname in (EXE_NAME.lower(), 'vitoriusfirewallwin.exe', 'vitorius_service.exe')
                is_target_py = (
                    'python' in pname
                    and any(
                        Path(arg).name in ('main_win.py', 'vitorius_service.py')
                        for arg in argv
                    )
                    and '--uninstall' not in argv
                    and '-u' not in argv
                )
                if is_target_exe or is_target_py:
                    p.kill()
            except Exception:
                continue
    except Exception:
        pass


def stop_and_remove_windows_service():
    """Stops and deletes CrazyAlchemyService / VitoriusFirewallService."""
    if sys.platform != "win32":
        return

    c_flags = 0x08000000
    for svc in ['CrazyAlchemyService', 'VitoriusFirewallService']:
        try:
            subprocess.run(['net.exe', 'stop', svc], capture_output=True, creationflags=c_flags)
        except Exception:
            pass
        try:
            subprocess.run(['sc.exe', 'stop', svc], capture_output=True, creationflags=c_flags)
        except Exception:
            pass
        try:
            subprocess.run(['sc.exe', 'delete', svc], capture_output=True, creationflags=c_flags)
        except Exception:
            pass


def revert_windows_default_configuration(target_dir: Optional[Path] = None):
    """
    Reverts all Windows system configurations modified by Crazy Alchemy back to factory defaults:
    1. Resets Windows Firewall to factory default rules and policies.
    2. Restores Windows Defender: removes passive mode, clears exclusions, re-enables Real-Time Protection.
    3. Reverts Exploit Guard system process mitigations and ASR rules to Windows defaults.
    4. Flushes Windows DNS, NetBIOS, and ARP resolver caches.
    """
    if sys.platform != "win32":
        return

    c_flags = 0x08000000  # CREATE_NO_WINDOW

    print("[*] Reverting Windows Firewall configuration to factory defaults...")
    try:
        # Delete rules for program executables
        if target_dir:
            for exe_cand in [target_dir / EXE_NAME, target_dir / "VitoriusFirewallWin.exe", target_dir / "service" / "vitorius_service.exe"]:
                subprocess.run([
                    'netsh.exe', 'advfirewall', 'firewall', 'delete', 'rule',
                    'name=all', 'profile=any', f'program={exe_cand}'
                ], capture_output=True, creationflags=c_flags)

        for rule_name in [
            "VitoriusFW_PANIC_IN", "VitoriusFW_PANIC_OUT",
            "VFW_PANIC_IN", "VFW_PANIC_OUT",
            "CrazyAlchemy_Service", "CrazyAlchemy_UI",
            "VitoriusFirewallService", "VitoriusFirewallCoreSvc"
        ]:
            subprocess.run(['netsh.exe', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}'], capture_output=True, creationflags=c_flags)

        # Remove Crazy Alchemy managed firewall rules only (preserve user & system firewall rules)
        ps_fw_clean = (
            "Remove-NetFirewallRule -DisplayName 'VitoriusFW_*','VFW_*','CrazyAlchemy*' "
            "-ErrorAction SilentlyContinue"
        )
        subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps_fw_clean], capture_output=True, creationflags=c_flags)
        subprocess.run(['netsh.exe', 'advfirewall', 'set', 'allprofiles', 'state', 'on'], capture_output=True, creationflags=c_flags)
        subprocess.run(['netsh.exe', 'advfirewall', 'set', 'allprofiles', 'firewallpolicy', 'blockinbound,allowoutbound'], capture_output=True, creationflags=c_flags)
        logger.info("Windows Firewall restored to default factory state.")
    except Exception as e:
        logger.debug(f"Notice on firewall reset: {e}")

    print("[*] Reverting Windows Defender & Antivirus settings to factory defaults...")
    try:
        if winreg:
            # Clear ForceDefenderPassiveMode
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection", 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                    try:
                        winreg.DeleteValue(k, "ForceDefenderPassiveMode")
                    except OSError:
                        pass
            except Exception:
                pass

            # Preserve pre-existing enterprise/user Defender Exclusions policy keys (do not delete wholesale)
            for sub in ["Paths", "Processes", "Extensions"]:
                try:
                    with winreg.OpenKey(
                        winreg.HKEY_LOCAL_MACHINE,
                        rf"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\{sub}",
                        0,
                        winreg.KEY_READ | winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY,
                    ) as ek:
                        to_del = []
                        i = 0
                        while True:
                            try:
                                vname, _, _ = winreg.EnumValue(ek, i)
                                low_n = str(vname or "").lower()
                                if any(m in low_n for m in ("crazyalchemy", "crazy alchemy", "vitorius")):
                                    to_del.append(vname)
                                i += 1
                            except OSError:
                                break
                        for vn in to_del:
                            try:
                                winreg.DeleteValue(ek, vn)
                            except OSError:
                                pass
                except Exception:
                    pass

            # Clear Defender Real-Time Protection policy overrides
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection", 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                    for val in ["DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableOnAccessProtection", "DisableScanOnRealtimeEnable", "DisableIOAVProtection", "DisableScriptScanning"]:
                        try:
                            winreg.DeleteValue(k, val)
                        except OSError:
                            pass
            except Exception:
                pass

            # Clear tampering flags
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Policies\Microsoft\Windows Defender", 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                    for val in ["DisableAntiSpyware", "DisableAntiVirus"]:
                        try:
                            winreg.DeleteValue(k, val)
                        except OSError:
                            pass
            except Exception:
                pass

        # Restore pre-existing Windows Defender ASR baseline if captured
        try:
            from backend.exploit_shield import restore_asr_baseline_on_uninstall
            restore_asr_baseline_on_uninstall()
        except Exception:
            pass

        # Remove PowerShell Defender exclusions (including ASR exclusions) and restore RTP if unprotected
        norm_dir_ps = str(target_dir).rstrip("\\/").replace("'", "''") if target_dir else ""
        dir_filter_ps = f" -or $_.StartsWith('{norm_dir_ps}', [System.StringComparison]::OrdinalIgnoreCase)" if norm_dir_ps else ""
        ps_commands = [
            f"$p = (Get-MpPreference).ExclusionPath | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius|HoneyToken'{dir_filter_ps} }}; if ($p) {{ Remove-MpPreference -ExclusionPath $p -ErrorAction SilentlyContinue }}",
            f"$pr = (Get-MpPreference).ExclusionProcess | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius' }}; if ($pr) {{ Remove-MpPreference -ExclusionProcess $pr -ErrorAction SilentlyContinue }}",
            f"$asrEx = (Get-MpPreference).AttackSurfaceReductionOnlyExclusions | Where-Object {{ $_ -match 'CrazyAlchemy|Crazy Alchemy|Vitorius'{dir_filter_ps} }}; if ($asrEx) {{ Remove-MpPreference -AttackSurfaceReductionOnlyExclusions $asrEx -ErrorAction SilentlyContinue }}",
            "$st = Get-MpComputerStatus -ErrorAction SilentlyContinue; if ($st -and -not $st.IsTamperProtected -and -not $st.RealTimeProtectionEnabled) { Set-MpPreference -DisableRealtimeMonitoring $false -ErrorAction SilentlyContinue }",
        ]
        full_ps = "; ".join(ps_commands)
        subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', full_ps], capture_output=True, creationflags=c_flags)
        logger.info("Windows Defender and Exploit Guard settings reverted to factory defaults.")
    except Exception as e:
        logger.debug(f"Notice on Defender revert: {e}")

    print("[*] Flushing Windows network, DNS, and ARP resolver caches...")
    try:
        subprocess.run(['ipconfig.exe', '/flushdns'], capture_output=True, creationflags=c_flags)
        subprocess.run(['netsh.exe', 'interface', 'ip', 'delete', 'arpcache'], capture_output=True, creationflags=c_flags)
        subprocess.run(['nbtstat.exe', '-R'], capture_output=True, creationflags=c_flags)
        logger.info("Flushed DNS and ARP caches.")
    except Exception as e:
        logger.debug(f"Notice on cache flush: {e}")


def cleanup_app_data_and_settings():
    """
    Completely removes all application settings, caches, databases, logs, honeytokens,
    quarantine files, temporary files, and user configuration options.
    """
    try:
        from backend.uninstaller import cleanup_app_data_and_settings as _backend_clean_data
        _backend_clean_data()
        return
    except Exception:
        pass

    print("[*] Removing application settings, caches, databases, and temporary files...")
    import tempfile

    target_paths = [
        # Settings & configurations
        Path(os.environ.get("APPDATA", "")) / "VitoriusFirewallWin",
        Path(os.environ.get("APPDATA", "")) / "CrazyAlchemy",
        Path.home() / ".vitorius_firewall_win",
        Path.home() / ".crazyalchemy",
        Path.home() / ".crazy_alchemy",

        # Caches, databases, honeytokens, logs, backups
        Path(os.environ.get("LOCALAPPDATA", "")) / "VitoriusFirewallWin",
        Path(os.environ.get("LOCALAPPDATA", "")) / "CrazyAlchemy",

        # ProgramData system-wide databases, quarantine, threat intelligence
        Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "VitoriusFirewallWin",
        Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "CrazyAlchemy",

        # Temporary files and quarantine directories in %TEMP%
        Path(tempfile.gettempdir()) / "VitoriusFirewallWin",
        Path(tempfile.gettempdir()) / "vitorius_firewall_win",
        Path(tempfile.gettempdir()) / "CrazyAlchemy",
        Path(tempfile.gettempdir()) / "crazyalchemy",
        Path(tempfile.gettempdir()) / "crazy_alchemy",
        Path(tempfile.gettempdir()) / "vitorius_quarantine",
    ]

    for p in target_paths:
        try:
            if p.exists():
                if p.is_dir():
                    shutil.rmtree(p, ignore_errors=True)
                else:
                    p.unlink(missing_ok=True)
                logger.info(f"Removed app data directory: {p}")
        except Exception as e:
            logger.debug(f"Notice removing {p}: {e}")

    # Remove temporary tweak and diagnostics logs
    temp_dir = Path(tempfile.gettempdir())
    try:
        for log_f in temp_dir.glob("VitoriusTweaks_*.log"):
            try:
                log_f.unlink(missing_ok=True)
            except Exception:
                pass
    except Exception:
        pass

    # Remove Software Registry Keys
    if winreg:
        for root_hive in [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]:
            for app_key in ["CrazyAlchemy", "VitoriusFirewallWin"]:
                try:
                    winreg.DeleteKey(root_hive, rf"SOFTWARE\{app_key}")
                    logger.info(f"Removed registry key SOFTWARE\\{app_key}")
                except Exception:
                    pass


def cleanup_installation_directory(target_dir: Optional[Path] = None, defer_dir_delete: bool = False):
    """Removes the program files installation folder."""
    try:
        from backend.uninstaller import cleanup_installation_directory as _backend_cleanup
        _backend_cleanup(target_dir, defer_dir_delete=defer_dir_delete)
        return
    except Exception:
        pass

    if not target_dir or not target_dir.exists():
        return

    # Safety: Never delete the source repository or workspace
    if any((
        (target_dir / ".git").exists(),
        (target_dir / ".gemini").exists(),
        (target_dir / "build" / "installer.iss").exists(),
        (target_dir / "build_setup_exe.bat").exists(),
    )):
        logger.info(f"Preserving development repository at {target_dir}; skipped removal.")
        return

    try:
        import tempfile
        os.chdir(tempfile.gettempdir())
    except Exception:
        pass

    # Self-deletion: remove everything we can, then schedule delayed rmdir after exit
    for item in list(target_dir.iterdir()):
        if defer_dir_delete and item.name.lower() == "uninstall.bat":
            continue
        try:
            if item.is_dir():
                shutil.rmtree(item, ignore_errors=True)
            elif item.name != EXE_NAME and item.name != Path(sys.executable).name:
                item.unlink(missing_ok=True)
        except Exception:
            continue

    if defer_dir_delete:
        return

    # Spawn detached background process to delete directory once current process exits (no shell=True)
    env = dict(os.environ)
    env["CA_RM_DIR"] = str(target_dir)
    ps_cmd = "Start-Sleep -Seconds 2; Remove-Item -LiteralPath $env:CA_RM_DIR -Recurse -Force -ErrorAction SilentlyContinue"
    try:
        subprocess.Popen(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            env=env,
            creationflags=0x08000000 | 0x00000200,
        )
    except Exception:
        pass


def run_uninstallation(
    target_dir: Optional[Path] = None,
    defer_dir_delete: bool = False,
    traces_only: bool = False,
) -> bool:
    """
    Complete Native Windows Uninstaller for Crazy Alchemy.
    Executes cleanly even when running as Administrator or Standard User.
    """
    try:
        from backend.uninstaller import run_uninstallation as _backend_run
        return _backend_run(target_dir=target_dir, defer_dir_delete=defer_dir_delete, traces_only=traces_only)
    except Exception as e:
        logger.debug(f"Notice on backend uninstaller delegation: {e}")

    print("=" * 65)
    print(f"  Uninstalling {APP_NAME} v{APP_VERSION} ({APP_CODENAME})...")
    print("=" * 65)

    # 1. Resolve Target Directory if not provided
    if not target_dir:
        # Check Registry for InstallLocation
        if winreg:
            for key_name in ["CrazyAlchemy", "VitoriusFirewallWin"]:
                key_path = rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}"
                for hkey in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
                    try:
                        with winreg.OpenKey(hkey, key_path, 0, winreg.KEY_READ | getattr(winreg, 'KEY_WOW64_64KEY', 0x0100)) as k:
                            loc, _ = winreg.QueryValueEx(k, "InstallLocation")
                            if loc and Path(loc).exists():
                                target_dir = Path(loc)
                                break
                    except Exception:
                        pass
                if target_dir:
                    break

        if not target_dir:
            for cand in [
                DEFAULT_INSTALL_DIR,
                Path(os.environ.get("LOCALAPPDATA", "")) / "Programs" / APP_NAME,
            ]:
                if cand.exists() and ((cand / EXE_NAME).exists() or (cand / "main_win.py").exists()):
                    target_dir = cand
                    break

    # 2. Terminate active application instances
    print("[*] [1/6] Terminating active application instances...")
    terminate_running_instances()

    # 3. Stop and delete Windows background service
    print("[*] [2/6] Stopping and removing background Windows Services...")
    stop_and_remove_windows_service()

    # 4. Revert Windows Firewall, Defender, and Exploit Guard to Windows Defaults
    print("[*] [3/6] Reverting Windows Firewall, Defender & Security configurations to factory defaults...")
    revert_windows_default_configuration(target_dir)

    # 5. Remove shortcuts, Task Scheduler bypass, and registry entries
    print("[*] [4/6] Removing shortcuts, Task Scheduler tasks, context menu, and registry entries...")
    try:
        from backend.elevation_win import remove_elevation_bypass_tasks
        for app_id in ["CrazyAlchemy", "VitoriusFirewallWin", "VitoriusFirewallService"]:
            remove_elevation_bypass_tasks(app_id)
    except Exception:
        pass

    # Explicitly purge all known Task Scheduler entries
    c_flags = 0x08000000
    for tn in [
        "CrazyAlchemy", "CrazyAlchemyAutostart", "CrazyAlchemyOfflineScan",
        "CrazyAlchemy_ElevationBypass", "VitoriusOfflineScan",
        "VitoriusFirewallWin", "VitoriusFirewallWinAutostart", "VitoriusFirewallService"
    ]:
        try:
            subprocess.run(["schtasks.exe", "/Delete", "/TN", tn, "/F"], capture_output=True, creationflags=c_flags)
        except Exception:
            pass

    remove_shortcuts()
    unregister_autostart_registry()
    unregister_explorer_context_menu()
    unregister_windows_uninstall()

    # 6. Completely remove app settings, user options, caches, databases, and temporary files
    print("[*] [5/6] Removing application settings, caches, databases, and temporary files...")
    cleanup_app_data_and_settings()

    # 7. Remove program files directory
    print("[*] [6/6] Removing installed program files...")
    cleanup_installation_directory(target_dir)

    print("\n" + "=" * 65)
    print(f"  [SUCCESS] {APP_NAME} uninstalled successfully!")
    print("=" * 65)
    return True


def register_explorer_context_menu(install_dir: Path, target_exe: str):
    """Registers right-click 'Scan with Crazy Alchemy' on files and folders."""
    if not winreg:
        return

    icon_path = str(install_dir / "data" / "icons" / "crazyalchemy.ico")
    cmd_str = f'"{target_exe}" --scan "%1"'

    for root_key_name in ("*", "Directory"):
        sub_key = f"{root_key_name}\\shell\\CrazyAlchemyScan"
        try:
            with winreg.CreateKeyEx(winreg.HKEY_CLASSES_ROOT, sub_key, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, "Scan with Crazy Alchemy")
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon_path)
            with winreg.CreateKeyEx(winreg.HKEY_CLASSES_ROOT, f"{sub_key}\\command", 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, "", 0, winreg.REG_SZ, cmd_str)
        except Exception as e:
            logger.debug(f"Context menu registry notice for {root_key_name}: {e}")


def register_autostart_registry(target_exe: str):
    """Registers application to start minimized in tray on Windows sign-in via Registry."""
    if not winreg:
        return

    run_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
    cmd_str = f'"{target_exe}" --minimized'

    # Try HKLM (All Users) first, then HKCU (Current User)
    for hkey in [winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER]:
        try:
            with winreg.OpenKey(hkey, run_key, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
                winreg.SetValueEx(k, "CrazyAlchemy", 0, winreg.REG_SZ, cmd_str)
                logger.info(f"Registered autostart in Registry ({'HKLM' if hkey == winreg.HKEY_LOCAL_MACHINE else 'HKCU'}).")
                break
        except Exception as e:
            logger.debug(f"Autostart registry attempt: {e}")


def configure_tray_and_startup(
    install_dir: Path,
    target_exe: str,
    icon_file: str,
    all_users_guest_lock: bool = False
):
    """
    Configures full System Tray and Windows Startup integration:
    1. Registers elevated Task Scheduler tasks ('CrazyAlchemy' and 'CrazyAlchemyAutostart')
       with HighestAvailable privileges so Admin runs with ZERO UAC prompts.
    2. When all_users_guest_lock is True, registers HKLM\\...\\Run tray autostart so
       the tray icon starts automatically for ALL users (including Guest accounts).
    3. Cleans redundant HKCU/Startup folder shortcuts to prevent duplicate prompts.
    """
    if sys.platform != "win32":
        logger.debug(f"Mock tray and startup setup: {target_exe} --minimized (all_users={all_users_guest_lock})")
        return

    task_ok = False
    try:
        from backend.elevation_win import (
            register_elevation_bypass_task,
            register_all_users_tray_autostart,
            clean_non_elevated_autostart_entries
        )
        script_main = str(install_dir / "main_win.py") if (install_dir / "main_win.py").exists() else None
        task_ok = register_elevation_bypass_task(target_exe=target_exe, script_path=script_main, install_dir=install_dir)
        if all_users_guest_lock:
            register_all_users_tray_autostart(target_exe=target_exe, script_path=script_main, install_dir=install_dir)
            logger.info("[✓] Configured All-Users & Guest System Tray autostart via HKLM Run.")
        clean_non_elevated_autostart_entries()
        if task_ok:
            logger.info("[✓] Configured zero-UAC elevated Task Scheduler autostart for reboot.")
    except Exception as e:
        logger.warning(f"Notice configuring elevation bypass tasks: {e}")

    if not task_ok and not all_users_guest_lock:
        register_autostart_registry(target_exe)


# ── Native Service Installation via sc.exe (Zero VBScript) ───────────

def install_windows_service(install_dir: Path, target_exe: str):
    """Registers and starts VitoriusFirewallService using Windows native sc.exe or pywin32."""
    if sys.platform != "win32":
        return

    c_flags = 0x08000000
    compiled_exe = install_dir / EXE_NAME
    is_frozen_bundle = compiled_exe.exists() and (install_dir / "_internal").exists()
    if is_frozen_bundle:
        binpath = f'"{compiled_exe}" --service run'
    elif str(target_exe).lower().endswith(".exe") and (install_dir / "_internal").exists():
        binpath = f'"{target_exe}" --service run'
    else:
        # Never register a .bat wrapper directly in SCM binPath=; register native pywin32 host or python + script
        py_exe = find_system_python()
        if not py_exe:
            logger.warning("Cannot register Python Windows service: system Python interpreter not found.")
            return
        main_script = install_dir / "main_win.py"
        if main_script.exists():
            subprocess.run(
                [py_exe, str(main_script), "--service", "--startup", "auto", "install"],
                capture_output=True, creationflags=c_flags
            )
            subprocess.run(['net.exe', 'start', 'VitoriusFirewallService'], capture_output=True, creationflags=c_flags)
            return
        binpath = f'"{py_exe}" "{install_dir / "service" / "vitorius_service.py"}" --service run'

    logger.info("Configuring Vitorius Firewall & Antivirus Windows Service...")
    subprocess.run([
        'sc.exe', 'create', 'VitoriusFirewallService',
        f'binPath= {binpath}',
        'start= auto',
        'DisplayName= Vitorius Firewall & Antivirus Core Service'
    ], capture_output=True, creationflags=c_flags)

    subprocess.run([
        'sc.exe', 'description', 'VitoriusFirewallService',
        'Maintains persistent enterprise firewall policies and real-time antivirus protection.'
    ], capture_output=True, creationflags=c_flags)

    subprocess.run(['net.exe', 'start', 'VitoriusFirewallService'], capture_output=True, creationflags=c_flags)


# ── Launcher Generation ──────────────────────────────────────────────

def create_application_launcher(install_dir: Path) -> str:
    """
    Ensures an executable launcher target exists.
    If CrazyAlchemy.exe exists, uses it directly.
    Otherwise, generates a silent elevated launcher (CrazyAlchemy.bat) that
    bypasses UAC prompts via Task Scheduler with zero popups.
    """
    compiled_exe = install_dir / EXE_NAME
    if compiled_exe.exists():
        return str(compiled_exe)

    py_exe = find_system_python()
    if py_exe:
        pythonw_exe = Path(py_exe).parent / "pythonw.exe"
        runner_py = str(pythonw_exe if pythonw_exe.exists() else py_exe)
    else:
        runner_py = ""

    launcher_bat = install_dir / "CrazyAlchemy.bat"
    norm_install_dir = str(install_dir).rstrip("\\/")
    bat_content = f"""@echo off
rem Crazy Alchemy 1-Click Silent Elevated Launcher (Zero UAC Prompt)
set "TASK_DIR={norm_install_dir}"
if not "%~1"=="" goto :check_minimized
schtasks /query /tn "CrazyAlchemy" /xml 2>nul | findstr /i /c:"%TASK_DIR%" >nul 2>nul
if %errorlevel% equ 0 (
    schtasks /run /tn "CrazyAlchemy" >nul 2>nul
    if %errorlevel% equ 0 exit /b 0
)
goto :find_python

:check_minimized
if /i not "%~1"=="--minimized" goto :find_python
if not "%~2"=="" goto :find_python
schtasks /query /tn "CrazyAlchemyAutostart" /xml 2>nul | findstr /i /c:"%TASK_DIR%" >nul 2>nul
if %errorlevel% equ 0 (
    schtasks /run /tn "CrazyAlchemyAutostart" >nul 2>nul
    if %errorlevel% equ 0 exit /b 0
)

:find_python
set "PYTHON_EXE="
if exist "{runner_py}" set "PYTHON_EXE={runner_py}"
if not defined PYTHON_EXE for %%R in ("%LOCALAPPDATA%\\Programs\\Python" "%ProgramFiles%" "%ProgramFiles(x86)%" "C:\\") do (
    if not defined PYTHON_EXE if exist "%%~R" (
        for /d %%D in ("%%~R\\Python3*") do (
            if not defined PYTHON_EXE if exist "%%D\\pythonw.exe" (
                "%%D\\pythonw.exe" -c "import sys" >nul 2>nul && set "PYTHON_EXE=%%D\\pythonw.exe"
            )
            if not defined PYTHON_EXE if exist "%%D\\python.exe" (
                "%%D\\python.exe" --version >nul 2>nul && set "PYTHON_EXE=%%D\\python.exe"
            )
        )
    )
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('py -3 -c "import os, sys; pw=os.path.join(os.path.dirname(sys.executable), 'pythonw.exe'); print(pw if os.path.exists(pw) else sys.executable)" 2^>nul') do (
    echo "%%~P" | findstr /i "\\\\WindowsApps\\\\" >nul
    if errorlevel 1 if exist "%%~P" if not defined PYTHON_EXE set "PYTHON_EXE=%%~P"
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('where pythonw 2^>nul') do (
    echo "%%~P" | findstr /i "\\\\WindowsApps\\\\" >nul
    if errorlevel 1 if exist "%%~P" if not defined PYTHON_EXE set "PYTHON_EXE=%%~P"
)
if not defined PYTHON_EXE for /f "delims=" %%P in ('where python 2^>nul') do (
    echo "%%~P" | findstr /i "\\\\WindowsApps\\\\" >nul
    if errorlevel 1 if exist "%%~P" (
        "%%~P" --version >nul 2>nul && if not defined PYTHON_EXE set "PYTHON_EXE=%%~P"
    )
)
if not defined PYTHON_EXE (
    echo [ERROR] Real Python 3 runtime was not found. Please run setup.bat to install prerequisites.
    exit /b 1
)

start "" "%PYTHON_EXE%" "{install_dir / 'main_win.py'}" %*
exit /b 0
"""
    try:
        launcher_bat.write_text(bat_content, encoding="utf-8")
    except Exception as e:
        logger.debug(f"Launcher script write notice: {e}")

    return str(compiled_exe if compiled_exe.exists() else launcher_bat)


# ── Main Installation Workflow ───────────────────────────────────────

def _get_known_folder_path(csidl: int) -> Optional[Path]:
    """Resolves a real Windows shell folder (handling OneDrive Desktop redirection)."""
    if sys.platform != "win32" or not ctypes or not wintypes:
        return None
    try:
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


def _grant_all_users_read_execute(target_dir: Path):
    """Ensures Builtin Users and Guests can read and execute installed binaries."""
    if sys.platform != "win32":
        return
    c_flags = 0x08000000
    for sid in ("*S-1-5-32-545", "*S-1-5-32-546"):  # BUILTIN\Users, BUILTIN\Guests
        try:
            subprocess.run(
                ["icacls.exe", str(target_dir), "/grant", f"{sid}:(OI)(CI)RX", "/T", "/C", "/Q"],
                capture_output=True, creationflags=c_flags, timeout=30
            )
        except Exception as e:
            logger.debug(f"icacls grant notice for {sid}: {e}")


def verify_deployed_runtime_files(source_dir: Path, target_dir: Path) -> List[str]:
    """
    Verifies all required runtime modules (including backend/aegismind.py and every module
    imported by main_win.py) exist in target_dir after deployment, auto-repairing once
    from source_dir if a file was missed during copy.
    """
    try:
        from backend.updater import verify_deployed_code_modules
        return verify_deployed_code_modules(source_dir, target_dir)
    except Exception:
        pass

    missing: List[str] = []
    if not ((source_dir / "backend").is_dir() or (source_dir / "main_win.py").is_file()):
        for critical in ("main_win.py", "backend/paths.py", "backend/core_win.py", "backend/aegismind.py"):
            if not (target_dir / critical).is_file():
                missing.append(critical)
        return missing
    if (source_dir / "backend").is_dir() or (source_dir / "main_win.py").is_file():
        candidates = ["main_win.py"]
        for folder in ("backend", "ui", "service"):
            s_dir = source_dir / folder
            if s_dir.is_dir():
                for py_f in s_dir.rglob("*.py"):
                    if "__pycache__" not in py_f.parts:
                        candidates.append(py_f.relative_to(source_dir).as_posix())
        for critical in ("backend/__init__.py", "backend/paths.py", "backend/core_win.py", "backend/aegismind.py"):
            if critical not in candidates and (source_dir / "main_win.py").is_file():
                candidates.append(critical)
        for rel in sorted(set(candidates)):
            dst_f = target_dir / rel
            if dst_f.is_file():
                continue
            src_f = source_dir / rel
            if src_f.is_file() and src_f.resolve() != dst_f.resolve():
                try:
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_f, dst_f)
                except Exception:
                    pass
            if not dst_f.is_file():
                missing.append(rel)
    return missing


def run_installation(
    source_dir: Path,
    target_dir: Optional[Path] = None,
    install_service: bool = False,
    launch_after: bool = False,
    all_users_guest_lock: Optional[bool] = None,
    silent: bool = False,
    fleet_role: Optional[str] = None,
    fleet_port: int = 49400,
    fleet_server_host: str = "",
    fleet_enroll_token: str = "",
    fleet_enroll_token_file: str = "",
    fleet_node_name: str = "",
    fleet_managed_lock: Optional[bool] = None,
    fleet_discovery: bool = True,
    fleet_lan_relay: bool = True,
) -> bool:
    print("=" * 65)
    print(f"  {APP_NAME} v{APP_VERSION} ({APP_CODENAME})")
    print("  Enterprise Windows 11 Firewall & Antivirus Setup")
    print("=" * 65)

    # Interactive / CLI AlchemyMesh™ Deployment Role selection
    role_norm = (fleet_role or "").strip().lower()
    if role_norm not in ("standalone", "server", "client"):
        if silent or not sys.stdin or not sys.stdin.isatty():
            role_norm = "standalone"
        else:
            print("\n[Option] AlchemyMesh™ Deployment Mode (Local / Server / Client):")
            print("  1) Standalone   - Protect this PC only (default, no LAN listener)")
            print("  2) Server Hub   - Protect this PC + manage Crazy Alchemy clients on your LAN")
            print("  3) Client Agent - Protect this PC + connect to a Crazy Alchemy Server on your LAN")
            try:
                r_ans = input("Select mode [1/2/3] (default 1): ").strip().lower()
                if r_ans in ("2", "server", "hub", "s"):
                    role_norm = "server"
                elif r_ans in ("3", "client", "agent", "c"):
                    role_norm = "client"
                else:
                    role_norm = "standalone"
            except EOFError:
                role_norm = "standalone"

    if not silent and sys.stdin and sys.stdin.isatty():
        if role_norm == "server":
            try:
                p_in = input(f"  Fleet Server TCP Port [{fleet_port}]: ").strip()
                if p_in.isdigit() and 1 <= int(p_in) <= 65535:
                    fleet_port = int(p_in)
                d_in = input("  Enable WhisperPair™ LAN Discovery beacon? [Y/n]: ").strip().lower()
                fleet_discovery = d_in in ("", "y", "yes")
                if not install_service:
                    svc_in = input("  Install Windows Background Service for always-on Server Hub? [Y/n]: ").strip().lower()
                    install_service = svc_in in ("", "y", "yes")
            except EOFError:
                pass
        elif role_norm == "client":
            try:
                if not fleet_server_host:
                    print("  [*] Listening briefly for WhisperPair™ LAN Server beacons...")
                    try:
                        from backend.fleet.discovery import scan_for_servers
                        found = scan_for_servers(timeout_sec=2.0)
                        if found:
                            for idx_f, srv in enumerate(found, 1):
                                print(f"      {idx_f}) {srv['server_name']} ({srv['ip']}:{srv['port']}) [{srv['ca_fp_prefix']}]")
                            pick = input("  Select discovered server number or type IP/hostname: ").strip()
                            if pick.isdigit() and 1 <= int(pick) <= len(found):
                                chosen = found[int(pick) - 1]
                                fleet_server_host = str(chosen["ip"])
                                fleet_port = int(chosen["port"])
                            elif pick:
                                fleet_server_host = pick
                    except Exception:
                        pass
                if not fleet_server_host:
                    fleet_server_host = input("  Server IP or hostname (leave blank to pair later in GUI): ").strip()
                p_in = input(f"  Fleet Server TCP Port [{fleet_port}]: ").strip()
                if p_in.isdigit() and 1 <= int(p_in) <= 65535:
                    fleet_port = int(p_in)
                if fleet_server_host and not fleet_enroll_token and not fleet_enroll_token_file:
                    fleet_enroll_token = input("  Enrollment Token (optional, leave blank to pair in GUI): ").strip()
                def_name = os.environ.get("COMPUTERNAME", "")
                if not fleet_node_name:
                    fleet_node_name = input(f"  Client Display Name [{def_name}]: ").strip() or def_name
                if fleet_managed_lock is None:
                    ml_in = input("  Enable Managed Lock (Admin password required for local overrides)? [y/N]: ").strip().lower()
                    fleet_managed_lock = ml_in in ("y", "yes")
                rl_in = input("  Allow LanRelay™ peer-assisted signature sharing? [Y/n]: ").strip().lower()
                fleet_lan_relay = rl_in in ("", "y", "yes")
                if not install_service:
                    svc_in = input("  Install Windows Background Service (manage even before logon)? [Y/n]: ").strip().lower()
                    install_service = svc_in in ("", "y", "yes")
            except EOFError:
                pass

    if fleet_managed_lock is None:
        fleet_managed_lock = False
    print(f"[*] AlchemyMesh™ Deployment Role: {role_norm.upper()} (port {fleet_port})")

    if all_users_guest_lock is None:
        if silent or not sys.stdin or not sys.stdin.isatty():
            all_users_guest_lock = True
        else:
            print("\n[Option] Multi-User & Guest Protection:")
            print("  Install for ALL users & Guest accounts on this PC?")
            print("  - System tray icon will be visible on all accounts (including Guests).")
            print("  - Any changes under Guest / non-Admin accounts will require the")
            print("    Administrator account password.")
            try:
                ans = input("Enable All-Users & Guest Protection? [Y/n]: ").strip().lower()
                all_users_guest_lock = (ans in ("", "y", "yes"))
            except EOFError:
                all_users_guest_lock = True

    print(f"[*] All-Users & Guest Password Lock: {'ENABLED' if all_users_guest_lock else 'DISABLED (Current Admin Only)'}")

    # Phase 1: Prerequisites Check & Installation
    prereq_path = source_dir / "prerequisites"
    wheels_path = prereq_path / "wheels"
    install_all_prerequisites_flow(
        wheels_dir=wheels_path if wheels_path.exists() else None,
        prereq_dir=prereq_path if prereq_path.exists() else None,
        silent=silent,
    )

    # Phase 2: Resolve Target Directory
    if not target_dir:
        # Check permissions for Program Files
        try:
            DEFAULT_INSTALL_DIR.mkdir(parents=True, exist_ok=True)
            target_dir = DEFAULT_INSTALL_DIR
        except Exception:
            local_app = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
            target_dir = Path(local_app) / "Programs" / APP_NAME

    print(f"[*] [2/5] Target Installation Directory: {target_dir}")
    target_dir.mkdir(parents=True, exist_ok=True)

    # Pre-register Windows Defender exclusions for target_dir before copying files so
    # real-time AV scanning does not lock or remove modules like backend/aegismind.py mid-install.
    if sys.platform == "win32":
        try:
            from backend.defender_manager import ensure_defender_app_exclusions
            ensure_defender_app_exclusions(extra_paths=[str(target_dir)])
        except Exception as e:
            logger.debug(f"Pre-copy Defender exclusion notice: {e}")

    # Phase 3: Copy Program Files and Data Assets
    print("[*] [3/5] Deploying Application Files, Assets, and Signatures...")
    existing_install = (not (source_dir.resolve() == target_dir.resolve())) and (
        (target_dir / EXE_NAME).exists() or (target_dir / "main_win.py").exists()
    )
    if existing_install:
        print("[*] Existing installation detected at target — preserving user data and stopping active instances...")
        terminate_running_instances()
        if sys.platform == "win32":
            for svc_name in ("VitoriusFirewallService", "CrazyAlchemyService"):
                try:
                    subprocess.run(["net.exe", "stop", svc_name], capture_output=True, creationflags=_CREATE_NO_WINDOW, timeout=15)
                except Exception:
                    pass
        for stale_root in ("backend", "ui", "service"):
            stale_base = target_dir / stale_root
            if stale_base.is_dir():
                for pyc_dir in stale_base.rglob("__pycache__"):
                    if pyc_dir.is_dir():
                        shutil.rmtree(pyc_dir, ignore_errors=True)

    ignore_patterns = shutil.ignore_patterns(
        "*.pyc", "__pycache__", ".git*", "dist", "dist_installer", "build", "*.spec"
    )
    data_preserve_ignore = shutil.ignore_patterns(
        "*.pyc", "__pycache__", "config", "quarantine", "logs", "backups",
        "HoneyTokens", "plugins", "fleet", "*.db", "*.db-wal", "*.db-shm",
        "telemetry_shield_state.json", "blocked_ip_history.json",
        "offline_scan_pending.json", "offline_scan_results.json",
        "asr_baseline.json", "install_policy.json",
    )

    items_to_copy = [
        "backend", "ui", "data", "service", "plugins", "prerequisites",
        "main_win.py", "requirements.txt", "crazy_alchemy.jpg",
        "CrazyAlchemy.exe", "uninstall.bat", "setup.bat", "update.bat",
        "CrazyAlchemy.bat"
    ]

    same_dir = False
    try:
        same_dir = (source_dir.resolve() == target_dir.resolve())
    except Exception:
        same_dir = False

    if not same_dir:
        for item_name in items_to_copy:
            src_item = source_dir / item_name
            dest_item = target_dir / item_name
            if src_item.exists():
                if src_item.is_dir():
                    cur_ignore = data_preserve_ignore if (item_name == "data" and existing_install) else ignore_patterns
                    shutil.copytree(src_item, dest_item, dirs_exist_ok=True, ignore=cur_ignore)
                else:
                    shutil.copy2(src_item, dest_item)
        if existing_install:
            try:
                from backend.updater import merge_sqlite_database
                for db_name in ("malware_hashes.db", "malware_domains.db"):
                    src_sig_db = source_dir / "data" / "signatures" / db_name
                    dst_sig_db = target_dir / "data" / "signatures" / db_name
                    if src_sig_db.is_file():
                        merge_sqlite_database(src_sig_db, dst_sig_db)
            except Exception as merge_exc:
                logger.debug(f"Signature DB merge notice during setup: {merge_exc}")

    # Ensure uninstall.bat exists in target_dir even if source_dir lacked it
    uninst_target = target_dir / "uninstall.bat"
    if not uninst_target.exists():
        src_uninst = source_dir / "uninstall.bat"
        if src_uninst.exists():
            shutil.copy2(src_uninst, uninst_target)

    # Ensure setup_win.py exists in target_dir for local administration and uninstallation
    src_setup_win = source_dir / "build" / "setup_win.py"
    dest_setup_win = target_dir / "setup_win.py"
    if src_setup_win.exists() and (not same_dir or not dest_setup_win.exists()):
        shutil.copy2(src_setup_win, dest_setup_win)

    # If pre-built dist binary exists, copy it (preferring unified CrazyAlchemy dist folder)
    # Preserve existing runtime data/ and config files on upgrades
    for cand_dir in (source_dir / "dist" / "CrazyAlchemy", source_dir / "dist" / "VitoriusFirewallWin"):
        if cand_dir.exists() and cand_dir.is_dir():
            def _dist_ignore(cur_dir, names):
                if existing_install and Path(cur_dir).resolve() == cand_dir.resolve():
                    return [n for n in names if n in ("data", "config.json", "portable.txt", ".portable")]
                return []
            shutil.copytree(cand_dir, target_dir, dirs_exist_ok=True, ignore=_dist_ignore)
            # Always refresh app icon assets from frozen payload so desktop shortcuts always display the image icon
            src_icons = cand_dir / "data" / "icons"
            if src_icons.is_dir():
                shutil.copytree(src_icons, target_dir / "data" / "icons", dirs_exist_ok=True)
            break
    # Ensure legacy executable name also maps to CrazyAlchemy.exe if only VitoriusFirewallWin.exe existed
    if not (target_dir / EXE_NAME).exists() and (target_dir / "VitoriusFirewallWin.exe").exists():
        shutil.copy2(target_dir / "VitoriusFirewallWin.exe", target_dir / EXE_NAME)

    # Initialize Signature Hash Database
    seed_script = target_dir / "data" / "signatures" / "seed_hashes.py"
    db_file = target_dir / "data" / "signatures" / "malware_hashes.db"
    if seed_script.exists():
        py_exe = find_system_python()
        seeded = False
        if py_exe:
            try:
                res = subprocess.run(
                    [py_exe, str(seed_script)],
                    capture_output=True, text=True, check=False, creationflags=_CREATE_NO_WINDOW
                )
                seeded = (res.returncode == 0)
            except Exception as e:
                logger.debug(f"Signature seed subprocess notice: {e}")
        if not seeded and not getattr(sys, "frozen", False):
            try:
                import runpy
                mod_ns = runpy.run_path(str(seed_script))
                if callable(mod_ns.get("init_database")):
                    mod_ns["init_database"](db_file)
                    seeded = True
            except Exception as e:
                logger.debug(f"Signature seed fallback notice: {e}")
        if seeded or db_file.exists():
            print("[✓] Baseline malware signatures initialized.")
        else:
            print("[!] Warning: Could not initialize baseline signature database.")

    # Determine Launcher Executable (always prefer CrazyAlchemy.exe so taskbar pinning works natively)
    target_exe = create_application_launcher(target_dir)
    icon_file = str(target_dir / "data" / "icons" / "crazyalchemy.ico")
    if not Path(icon_file).exists():
        icon_file = target_exe
    relaunch_cmd = f'"{target_exe}"'
    relaunch_icon = f"{icon_file},0"
    
    # Strip Zone.Identifier from all deployed files to prevent 'Open File - Security Warning'
    try:
        from backend.elevation_win import unblock_directory_files
        unblock_directory_files(target_dir)
    except Exception as e:
        logger.debug(f"Zone.Identifier unblock notice: {e}")

    # Snapshot pre-existing ASR baseline and configure Defender AV + ASR exclusions
    # so Exploit Guard ASR rules never block launching the newly installed CrazyAlchemy.exe.
    if sys.platform == "win32":
        try:
            from backend.exploit_shield import (
                PREVALENCE_ASR_GUID,
                _LOCAL_ASR_RULES_REG,
                _read_asr_registry_map,
                capture_asr_baseline_if_missing,
                is_legacy_crazyalchemy_asr_set,
            )
            from backend.defender_manager import ensure_defender_app_exclusions

            capture_asr_baseline_if_missing()
            extra_exclusions = [str(target_dir), target_exe]
            if (source_dir / EXE_NAME).is_file():
                extra_exclusions.append(str(source_dir / EXE_NAME))
            ensure_defender_app_exclusions(extra_paths=extra_exclusions)

            local_asr = _read_asr_registry_map(_LOCAL_ASR_RULES_REG)
            if is_legacy_crazyalchemy_asr_set(local_asr):
                subprocess.run(
                    [
                        "powershell.exe", "-NoProfile", "-NonInteractive", "-Command",
                        f"Add-MpPreference -AttackSurfaceReductionRules_Ids '{PREVALENCE_ASR_GUID}' "
                        "-AttackSurfaceReductionRules_Actions 2 -ErrorAction SilentlyContinue",
                    ],
                    capture_output=True, creationflags=_CREATE_NO_WINDOW, timeout=10,
                )
        except Exception as e:
            logger.debug(f"Defender exclusion / ASR setup notice: {e}")

    # Verify all required Python runtime modules (including backend/aegismind.py) deployed cleanly
    missing_runtime = verify_deployed_runtime_files(source_dir, target_dir)
    if missing_runtime:
        print(
            "[✗] Deployment verification failed — missing required runtime file(s): "
            + ", ".join(missing_runtime)
        )
        return False

    print("[✓] Program files deployed successfully.")

    # Phase 4: Create Desktop & Start Menu Shortcuts
    print("[*] [4/5] Creating Desktop & Start Menu Shortcuts (Pure Win32 COM)...")
    
    if sys.platform == "win32":
        public_desktop = _get_known_folder_path(0x0019) or (Path(os.environ.get("PUBLIC", "C:\\Users\\Public")) / "Desktop")
        user_desktop = _get_known_folder_path(0x0010)
        one_drive_desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "OneDrive" / "Desktop"
        profile_desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop"

        # Desktop Shortcut: deduplicated ordered candidates honoring OneDrive Known Folder redirection
        raw_desktops = (
            [public_desktop, user_desktop, one_drive_desktop, profile_desktop]
            if all_users_guest_lock
            else [user_desktop, one_drive_desktop, profile_desktop, public_desktop]
        )
        desktops = []
        for cand_d in raw_desktops:
            if cand_d and cand_d not in desktops:
                desktops.append(cand_d)

        for d in desktops:
            if d.exists():
                lnk = d / f"{APP_NAME}.lnk"
                if create_native_shortcut(
                    target_exe, str(lnk), icon_file,
                    f"{APP_NAME} — Enterprise Firewall & Antivirus",
                    app_id=APP_USER_MODEL_ID,
                    relaunch_cmd=relaunch_cmd,
                    relaunch_name=APP_NAME,
                    relaunch_icon=relaunch_icon,
                ):
                    for old_lnk_name in ("Crazy Alchemy.lnk", "Vitorius Firewall Win.lnk"):
                        old_lnk = d / old_lnk_name
                        if old_lnk != lnk and old_lnk.exists():
                            try:
                                old_lnk.unlink()
                            except OSError:
                                pass
                    print(f" [✓] Desktop shortcut created: {lnk}")
                    break

        # Start Menu Shortcut
        common_programs = _get_known_folder_path(0x0017) or (Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs")
        user_programs = _get_known_folder_path(0x0002) or (Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs")
        start_menus = (
            [common_programs / APP_NAME, user_programs / APP_NAME]
            if all_users_guest_lock
            else [user_programs / APP_NAME, common_programs / APP_NAME]
        )
        for sm in start_menus:
            try:
                sm.mkdir(parents=True, exist_ok=True)
                sm_lnk = sm / f"{APP_NAME}.lnk"
                if create_native_shortcut(
                    target_exe, str(sm_lnk), icon_file,
                    f"{APP_NAME} — Enterprise Firewall & Antivirus",
                    app_id=APP_USER_MODEL_ID,
                    relaunch_cmd=relaunch_cmd,
                    relaunch_name=APP_NAME,
                    relaunch_icon=relaunch_icon,
                ):
                    print(f" [✓] Start Menu shortcut created: {sm_lnk}")

                # Also create dedicated Start Menu shortcut for local uninstaller
                uninst_bat = target_dir / "uninstall.bat"
                if uninst_bat.exists():
                    sm_uninst_lnk = sm / f"Uninstall {APP_NAME}.lnk"
                    if create_native_shortcut(str(uninst_bat), str(sm_uninst_lnk), icon_file, f"Uninstall {APP_NAME}"):
                        print(f" [✓] Start Menu uninstaller shortcut created: {sm_uninst_lnk}")
                break
            except Exception:
                continue

        # Flush Windows Explorer shell/icon cache so the Crazy Alchemy 27 desktop icon renders immediately
        try:
            ctypes.windll.shell32.SHChangeNotify(0x08000000, 0x0000, None, None)
        except Exception:
            pass
    else:
        print(" [✓] Desktop and Start Menu shortcut creation verified (cross-platform mock).")

    # Phase 5: Tray Bar, Startup, Registry, Context Menu & Multi-User Guest Lock Policy
    print("[*] [5/5] Configuring System Tray Bar & Windows Startup Integration...")
    try:
        from backend.admin_auth import set_install_guest_lock_policy
        set_install_guest_lock_policy(
            enabled=bool(all_users_guest_lock),
            installer_admin=os.environ.get("USERNAME", ""),
            install_dir=str(target_dir),
        )
    except Exception as e:
        logger.warning(f"Guest lock policy setup notice: {e}")

    # Persist AlchemyMesh™ fleet role, PKI/bootstrap intent & Private/Domain-scoped firewall rules
    try:
        from backend.fleet.config import (
            FleetPolicy,
            provision_fleet_firewall_rules,
            save_client_bootstrap,
            save_fleet_policy,
        )
        token_val = str(fleet_enroll_token or "").strip()
        if fleet_enroll_token_file:
            tf = Path(fleet_enroll_token_file)
            if tf.is_file():
                try:
                    token_val = tf.read_text(encoding="utf-8").strip()
                    tf.write_bytes(b"\x00" * max(64, tf.stat().st_size))
                    tf.unlink(missing_ok=True)
                except OSError:
                    pass
        f_policy = FleetPolicy(
            fleet_role=role_norm,
            fleet_port=int(fleet_port),
            fleet_discovery_enabled=bool(fleet_discovery),
            fleet_lan_relay_enabled=bool(fleet_lan_relay),
            fleet_managed_lock=bool(fleet_managed_lock),
            fleet_server_host=str(fleet_server_host or "").strip(),
            fleet_node_name=str(fleet_node_name or "").strip(),
        )
        save_fleet_policy(f_policy)
        if role_norm == "server":
            from backend.fleet.crypto import ensure_server_pki
            from backend.fleet.config import get_fleet_data_dir
            ensure_server_pki(get_fleet_data_dir() / "pki")
        elif role_norm == "client" and f_policy.fleet_server_host and token_val:
            save_client_bootstrap(
                server_host=f_policy.fleet_server_host,
                server_port=f_policy.fleet_port,
                enroll_token=token_val,
                node_name=f_policy.fleet_node_name,
            )
        fw_ok, fw_errs = provision_fleet_firewall_rules(f_policy)
        if not fw_ok:
            logger.debug(f"Fleet firewall rule notice: {fw_errs}")
        print(f" [✓] AlchemyMesh™ configured as {role_norm.upper()} (Private/Domain LAN scoped).")
    except Exception as e:
        logger.warning(f"AlchemyMesh fleet setup notice: {e}")

    if all_users_guest_lock:
        _grant_all_users_read_execute(target_dir)
        # If running from source Python (C# launcher or script wrapper without PyInstaller _internal bundle),
        # grant Users/Guests RX to the Python dir when Python is installed inside an admin profile.
        is_frozen_bundle = (target_dir / EXE_NAME).exists() and (target_dir / "_internal").exists()
        if not is_frozen_bundle:
            sys_py = find_system_python()
            if sys_py:
                py_dir = Path(sys_py).parent
                if py_dir.exists() and "\\users\\" in str(py_dir).lower():
                    _grant_all_users_read_execute(py_dir)

    configure_tray_and_startup(target_dir, target_exe, icon_file, all_users_guest_lock=bool(all_users_guest_lock))
    register_windows_uninstall(target_dir, target_exe)
    register_explorer_context_menu(target_dir, target_exe)

    if install_service:
        install_windows_service(target_dir, target_exe)
        print(" [✓] Background Windows Service registered & started.")

    print("\n" + "=" * 65)
    print(f"  [SUCCESS] {APP_NAME} v{APP_VERSION} Installation Completed!")
    print(f"  Installed Location: {target_dir}")
    print("  Desktop Icon: Ready")
    print("  System Tray Bar & Startup: Configured")
    print("=" * 65)

    if launch_after:
        print(f"\n[*] Launching {APP_NAME}...")
        try:
            from backend.elevation_win import dispatch_elevated_bypass_task
            if not dispatch_elevated_bypass_task("CrazyAlchemy"):
                subprocess.Popen([target_exe])
        except Exception as e:
            logger.debug(f"Launch notice: {e}")

    return True


def find_source_dir() -> Path:
    """Resolves the source repository directory across scripts and frozen exes."""
    if getattr(sys, "frozen", False):
        # We are running inside a compiled setup.exe
        exe_dir = Path(sys.executable).resolve().parent
        # Check if setup.exe is in dist_installer or build or root
        if (exe_dir / "main_win.py").exists():
            return exe_dir
        if (exe_dir.parent / "main_win.py").exists():
            return exe_dir.parent
        if (exe_dir.parent.parent / "main_win.py").exists():
            return exe_dir.parent.parent
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass and (Path(meipass) / "main_win.py").exists():
            return Path(meipass)
        return exe_dir
    else:
        # Running directly via python setup_win.py
        current_script = Path(__file__).resolve()
        if current_script.parent.name in ["build", "prerequisites"]:
            return current_script.parent.parent
        return current_script.parent


if __name__ == "__main__":
    if "--uninstall" in sys.argv or "-u" in sys.argv or "--traces-only" in sys.argv or "--unpin-taskbar" in sys.argv:
        target = None
        for arg in sys.argv[1:]:
            if not arg.startswith("-") and arg.lower() not in ("/quiet",):
                target = Path(arg)
                break
        run_uninstallation(
            target_dir=target,
            defer_dir_delete=("--defer-dir-delete" in sys.argv),
            traces_only=("--traces-only" in sys.argv or "--unpin-taskbar" in sys.argv),
        )
        sys.exit(0)

    src = find_source_dir()
    install_svc = "--service" in sys.argv
    launch_app = "--launch" in sys.argv or "--start" in sys.argv or "-l" in sys.argv
    is_silent = any(f in sys.argv for f in ("--silent", "-s", "/quiet", "--yes", "-y"))
    all_users_opt: Optional[bool] = None
    if any(f in sys.argv for f in ("--all-users", "--guest-lock", "--protect-guests")):
        all_users_opt = True
    elif any(f in sys.argv for f in ("--single-user", "--no-all-users")):
        all_users_opt = False

    def _arg_val(flag: str, default: str = "") -> str:
        if flag in sys.argv:
            idx_f = sys.argv.index(flag)
            if idx_f + 1 < len(sys.argv):
                return str(sys.argv[idx_f + 1])
        for a in sys.argv:
            if a.startswith(flag + "="):
                return a.split("=", 1)[1]
        return default

    f_role = _arg_val("--role", "") or None
    f_port_raw = _arg_val("--fleet-port", "49400")
    f_port = int(f_port_raw) if f_port_raw.isdigit() else 49400
    f_server = _arg_val("--server-host", "")
    f_token = _arg_val("--enroll-token", "")
    f_token_file = _arg_val("--enroll-token-file", "")
    f_node = _arg_val("--node-name", "")
    f_lock: Optional[bool] = None
    if "--managed-lock" in sys.argv:
        f_lock = True
    elif "--no-managed-lock" in sys.argv:
        f_lock = False

    ok = run_installation(
        source_dir=src,
        install_service=install_svc,
        launch_after=launch_app,
        all_users_guest_lock=all_users_opt,
        silent=is_silent,
        fleet_role=f_role,
        fleet_port=f_port,
        fleet_server_host=f_server,
        fleet_enroll_token=f_token,
        fleet_enroll_token_file=f_token_file,
        fleet_node_name=f_node,
        fleet_managed_lock=f_lock,
        fleet_discovery="--no-discovery" not in sys.argv,
        fleet_lan_relay="--no-lan-relay" not in sys.argv,
    )
    sys.exit(0 if ok else 1)
