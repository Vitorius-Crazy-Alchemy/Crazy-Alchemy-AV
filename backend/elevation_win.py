"""
Crazy Alchemy - Windows Elevation & UAC Prompt Suppression Subsystem
Enterprise-Grade Windows 11 Task Scheduler Elevation Bypass

Implements standard Windows Task Scheduler HighestAvailable elevation architecture:
1. Registers on-demand task 'CrazyAlchemy' with RunLevel: HighestAvailable
   allowing instantaneous elevated launch with ZERO User Account Control (UAC) prompts.
2. Registers startup task 'CrazyAlchemyAutostart' triggered ONLOGON with RunLevel: HighestAvailable
   guaranteeing silent background tray startup after reboot with ZERO UAC prompts.
3. Automatically strips Zone.Identifier alternate data streams ('Mark of the Web')
   to prevent Windows 'Open File - Security Warning: Do you want to run this file?'.
4. Removes legacy non-elevated Registry Run and Startup folder shortcuts to eliminate
   conflicting elevation prompts upon system login.
"""

import sys
import os
import subprocess
import logging
from pathlib import Path
from typing import Optional, Tuple
from xml.sax.saxutils import escape as _xml_escape

logger = logging.getLogger("crazyalchemy.elevation")

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def is_elevated() -> bool:
    """Checks whether the current process possesses Administrator privileges."""
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.getuid() == 0 if hasattr(os, "getuid") else False


def build_task_scheduler_xml(
    command: str,
    arguments: str = "",
    work_dir: str = "",
    description: str = "Crazy Alchemy Protection Shield",
    on_logon: bool = False,
    highest_privileges: bool = True
) -> str:
    """
    Generates a compliant Task Scheduler 2.0 XML definition with HighestAvailable privileges.
    Uses InteractiveToken so the GUI application executes directly on the interactive user desktop.
    """
    run_level = "HighestAvailable" if highest_privileges else "LeastPrivilege"
    
    triggers_block = ""
    if on_logon:
        triggers_block = """    <LogonTrigger>
      <Enabled>true</Enabled>
      <Delay>PT3S</Delay>
    </LogonTrigger>"""

    args_elem = f"<Arguments>{_xml_escape(arguments)}</Arguments>" if arguments else ""
    work_dir_elem = f"<WorkingDirectory>{_xml_escape(work_dir)}</WorkingDirectory>" if work_dir else ""
    safe_cmd = _xml_escape(command)
    safe_desc = _xml_escape(description)

    multi_policy = "IgnoreNew" if on_logon else "Parallel"
    xml = f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{safe_desc}</Description>
    <Author>Crazy Alchemy</Author>
  </RegistrationInfo>
  <Triggers>
{triggers_block}
  </Triggers>
  <Principals>
    <Principal id="Author">
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>{run_level}</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>{multi_policy}</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{safe_cmd}</Command>
      {args_elem}
      {work_dir_elem}
    </Exec>
  </Actions>
</Task>
"""
    return xml


def _is_windowsapps_alias(path_str: Optional[str]) -> bool:
    """Returns True if a path points to a Microsoft Store WindowsApps execution alias."""
    norm = str(path_str or "").strip().replace("/", "\\").lower()
    return "\\windowsapps\\" in norm


def _is_valid_python_executable(cand: Optional[str]) -> bool:
    """Verifies candidate is a real Python executable (never setup.exe or a WindowsApps stub)."""
    if not cand:
        return False
    clean = str(cand).strip().strip('"')
    low = clean.lower()
    if not clean or _is_windowsapps_alias(clean) or low.endswith("setup.exe") or not os.path.isfile(clean):
        return False
    try:
        chk = subprocess.run(
            [clean, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
            creationflags=CREATE_NO_WINDOW,
        )
        return chk.returncode == 0
    except Exception:
        return False


def _iter_path_executables(exe_names: Tuple[str, ...]):
    """Yields matching executable paths from PATH while skipping WindowsApps Store aliases."""
    path_env = os.environ.get("PATH", "") or ""
    seen = set()
    for raw_dir in path_env.split(os.pathsep):
        clean_dir = raw_dir.strip().strip('"')
        if not clean_dir or _is_windowsapps_alias(clean_dir + "\\"):
            continue
        base_dir = Path(clean_dir)
        if not base_dir.is_dir():
            continue
        for exe_name in exe_names:
            cand = base_dir / exe_name
            cand_str = str(cand)
            cand_key = cand_str.lower()
            if cand_key in seen or _is_windowsapps_alias(cand_str):
                continue
            seen.add(cand_key)
            if cand.is_file():
                yield cand_str


def find_system_python_exe() -> str:
    """Resolves a real Python 3 executable without invoking WindowsApps Store aliases."""
    if not getattr(sys, "frozen", False):
        if _is_valid_python_executable(sys.executable):
            return sys.executable

    if sys.platform == "win32":
        # 1. Check PEP 514 Windows Registry PythonCore keys first (avoids spawning Store stubs)
        try:
            import winreg
            wow64_64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
            wow64_32 = getattr(winreg, "KEY_WOW64_32KEY", 0x0200)
            for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                for access_flag in (wow64_64, wow64_32, 0):
                    try:
                        with winreg.OpenKey(hive, r"SOFTWARE\Python\PythonCore", 0, winreg.KEY_READ | access_flag) as ck:
                            versions = []
                            idx = 0
                            while True:
                                try:
                                    versions.append(winreg.EnumKey(ck, idx))
                                    idx += 1
                                except OSError:
                                    break
                            def _py_ver_key(v: str):
                                import re as _re
                                return tuple(int(x) for x in _re.findall(r"\d+", v)[:4])
                            for ver_sub in sorted(versions, key=_py_ver_key, reverse=True):
                                try:
                                    with winreg.OpenKey(ck, f"{ver_sub}\\InstallPath", 0, winreg.KEY_READ | access_flag) as ik:
                                        for val_name in ("ExecutablePath", ""):
                                            try:
                                                raw_val, _ = winreg.QueryValueEx(ik, val_name)
                                                cand = str(raw_val).strip('" ')
                                                if os.path.isdir(cand):
                                                    cand = str(Path(cand) / "python.exe")
                                                if _is_valid_python_executable(cand):
                                                    return cand
                                            except OSError:
                                                continue
                                except OSError:
                                    continue
                    except OSError:
                        continue
        except Exception:
            pass

        # 2. Check standard user/system Python install directories
        search_bases = []
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            search_bases.append(Path(local_app) / "Programs" / "Python")
        prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
        prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
        search_bases.extend([Path(prog_files), Path(prog_files_x86), Path("C:\\")])
        try:
            users_dir = Path(os.environ.get("SystemDrive", "C:") + "\\") / "Users"
            if users_dir.is_dir():
                for u_dir in users_dir.iterdir():
                    if u_dir.is_dir():
                        search_bases.append(u_dir / "AppData" / "Local" / "Programs" / "Python")
        except Exception:
            pass
        for base in search_bases:
            if not base.exists():
                continue
            try:
                for cand in sorted(base.glob("Python3*/python.exe"), reverse=True):
                    cand_str = str(cand)
                    if _is_valid_python_executable(cand_str):
                        return cand_str
            except Exception:
                continue

        # 3. Resolve explicit PATH entries while skipping WindowsApps Store aliases
        for cand_str in _iter_path_executables(("python.exe", "python3.exe")):
            if _is_valid_python_executable(cand_str):
                return cand_str

        # 4. Last resort: resolved py.exe launcher (never invoke bare python.exe/python3.exe)
        py_launchers = list(_iter_path_executables(("py.exe",)))
        for fixed_py in (
            Path(os.environ.get("SystemRoot", r"C:\Windows")) / "py.exe",
            Path(local_app) / "Programs" / "Python" / "Launcher" / "py.exe" if local_app else Path(),
        ):
            if str(fixed_py) and fixed_py.is_file() and str(fixed_py) not in py_launchers:
                py_launchers.append(str(fixed_py))
        for py_launcher in py_launchers:
            try:
                out = subprocess.check_output(
                    [py_launcher, "-3", "-c", "import sys; print(sys.executable)"],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=5,
                    creationflags=CREATE_NO_WINDOW,
                ).strip()
                if _is_valid_python_executable(out):
                    return out
            except Exception:
                continue
    else:
        for cand_str in _iter_path_executables(("python3", "python")):
            if _is_valid_python_executable(cand_str):
                return cand_str

    return "" if getattr(sys, "frozen", False) else (
        sys.executable if _is_valid_python_executable(sys.executable) else ""
    )


def _find_system_python_exe() -> str:
    """Backward-compatible alias for find_system_python_exe()."""
    return find_system_python_exe()


def _resolve_launcher_command(
    target_exe: Optional[str] = None,
    script_path: Optional[str] = None,
    install_dir: Optional[Path] = None,
) -> Tuple[str, str, Path]:
    """Resolves (cmd_path, cmd_args, resolved_install_dir) without spawning a console."""
    if not install_dir:
        if script_path:
            install_dir = Path(script_path).resolve().parent
        else:
            install_dir = Path(__file__).resolve().parent.parent

    def _pythonw_command() -> str:
        py_exe = _find_system_python_exe()
        if not py_exe:
            return ""
        pythonw = Path(py_exe).parent / "pythonw.exe"
        return str(pythonw if pythonw.is_file() else py_exe)

    if not target_exe:
        exe_name_low = Path(sys.executable).name.lower() if sys.executable else ""
        if getattr(sys, "frozen", False) and exe_name_low in ("crazyalchemy.exe", "vitoriusfirewallwin.exe"):
            cmd_path = sys.executable
            cmd_args = ""
        else:
            cmd_path = _pythonw_command()
            target_script = script_path if script_path else str(install_dir / "main_win.py")
            cmd_args = f'"{target_script}"' if cmd_path else ""
    else:
        p_target = Path(target_exe)
        if p_target.suffix.lower() == ".exe":
            if (install_dir / "main_win.py").exists() and not (install_dir / "_internal").exists():
                cmd_path = _pythonw_command()
                if cmd_path:
                    cmd_args = f'"{install_dir / "main_win.py"}"'
                else:
                    cmd_path = str(p_target) if p_target.is_file() else ""
                    cmd_args = ""
            else:
                cmd_path = str(p_target)
                cmd_args = ""
        elif p_target.suffix.lower() == ".bat":
            compiled_exe = install_dir / "CrazyAlchemy.exe"
            if compiled_exe.exists() and (install_dir / "_internal").exists():
                cmd_path = str(compiled_exe)
                cmd_args = ""
            else:
                cmd_path = _pythonw_command()
                if cmd_path:
                    target_script = str(install_dir / "main_win.py")
                    cmd_args = f'"{target_script}"'
                else:
                    cmd_path = str(p_target) if p_target.is_file() else ""
                    cmd_args = ""
        else:
            cmd_path = str(p_target)
            cmd_args = ""

    return cmd_path, cmd_args, install_dir


def register_all_users_tray_autostart(
    target_exe: Optional[str] = None,
    script_path: Optional[str] = None,
    install_dir: Optional[Path] = None,
    app_name: str = "CrazyAlchemy"
) -> bool:
    """
    Registers machine-wide HKLM Run autostart with '--minimized' so the system tray
    icon launches automatically for EVERY user account on the machine (Admin, Standard,
    and Guest accounts).
    """
    if sys.platform != "win32":
        return True

    try:
        import winreg
        cmd_path, cmd_args, _ = _resolve_launcher_command(target_exe, script_path, install_dir)
        if not cmd_path:
            logger.warning(f"Cannot register all-users tray autostart for '{app_name}': valid launcher not found.")
            return False
        full_cmd = f'"{cmd_path}" {cmd_args} --minimized'.strip() if cmd_args else f'"{cmd_path}" --minimized'
        run_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        access = winreg.KEY_SET_VALUE | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, run_key, 0, access) as k:
            winreg.SetValueEx(k, app_name, 0, winreg.REG_SZ, full_cmd)
        logger.info(f"Registered all-users HKLM tray autostart for '{app_name}': {full_cmd}")
        return True
    except Exception as e:
        logger.warning(f"Failed to register all-users tray autostart: {e}")
        return False


def register_hkcu_run_autostart(
    target_exe: Optional[str] = None,
    script_path: Optional[str] = None,
    install_dir: Optional[Path] = None,
    app_name: str = "CrazyAlchemy",
    start_minimized: bool = True,
) -> bool:
    """
    Registers current-user HKCU Registry Run autostart entry as a non-elevated
    or Group-Policy fallback when Task Scheduler HighestAvailable cannot be created.
    """
    if sys.platform != "win32":
        return True

    try:
        import winreg
        cmd_path, cmd_args, _ = _resolve_launcher_command(target_exe, script_path, install_dir)
        if not cmd_path:
            logger.warning(f"Cannot register HKCU Run autostart for '{app_name}': valid launcher not found.")
            return False
        min_flag = " --minimized" if start_minimized else ""
        full_cmd = f'"{cmd_path}" {cmd_args}{min_flag}'.strip() if cmd_args else f'"{cmd_path}"{min_flag}'.strip()
        run_key = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, run_key, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, app_name, 0, winreg.REG_SZ, full_cmd)
        logger.info(f"Registered HKCU Run autostart fallback for '{app_name}': {full_cmd}")
        return True
    except Exception as e:
        logger.warning(f"Failed to register HKCU Run autostart: {e}")
        return False


def _write_secure_task_xml(install_dir: Path, prefix: str, xml_content: str) -> Path:
    """Writes Task Scheduler XML to a randomized file in a privileged directory when possible."""
    import tempfile

    candidate_dirs = [install_dir]
    prog_data = os.environ.get("ProgramData", "").strip()
    if prog_data:
        candidate_dirs.append(Path(prog_data) / "CrazyAlchemy")

    target_dir = None
    for cand in candidate_dirs:
        try:
            cand.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-16", prefix=f"{prefix}_", suffix=".xml", dir=str(cand), delete=False
            ) as tmp:
                tmp.write(xml_content)
                return Path(tmp.name)
        except Exception:
            continue

    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-16", prefix=f"{prefix}_", suffix=".xml", delete=False
    ) as tmp:
        tmp.write(xml_content)
        return Path(tmp.name)


def register_elevation_bypass_task(
    target_exe: Optional[str] = None,
    script_path: Optional[str] = None,
    install_dir: Optional[Path] = None,
    app_name: str = "CrazyAlchemy",
    include_autostart: bool = True,
    autostart_minimized: bool = True,
) -> bool:
    """
    Registers the elevated Task Scheduler entries with HighestAvailable privileges:
    1. '{app_name}': On-demand elevated launch without UAC prompt.
    2. '{app_name}Autostart': Silent elevated launch upon user login (when include_autostart=True).
    """
    if sys.platform != "win32":
        return True

    try:
        # Resolve command and script
        cmd_path, cmd_args, install_dir = _resolve_launcher_command(target_exe, script_path, install_dir)
        if not cmd_path:
            logger.warning(f"Cannot register elevation bypass tasks for '{app_name}': valid launcher not found.")
            return False

        # 1. On-Demand Task (Instant elevated GUI with zero UAC prompts)
        task_on_demand = app_name
        xml_content_demand = build_task_scheduler_xml(
            command=cmd_path,
            arguments=cmd_args,
            work_dir=str(install_dir),
            description="Crazy Alchemy Real-Time Protection (Elevated On-Demand)",
            on_logon=False,
            highest_privileges=True
        )
        xml_file_demand = _write_secure_task_xml(install_dir, f"{app_name}_demand", xml_content_demand)
        try:
            res_demand = subprocess.run(
                ["schtasks", "/create", "/tn", task_on_demand, "/xml", str(xml_file_demand), "/f"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW
            )
        finally:
            xml_file_demand.unlink(missing_ok=True)

        if res_demand.returncode == 0:
            logger.info(f"Registered elevated task '{task_on_demand}' with HighestAvailable privileges.")
        else:
            logger.warning(f"Failed to register on-demand task '{task_on_demand}': {res_demand.stderr.strip()}")

        if not include_autostart:
            return res_demand.returncode == 0

        # 2. Autostart Task (Silent elevated tray or GUI launch on login after reboot)
        task_autostart = f"{app_name}Autostart"
        min_flag = " --minimized" if autostart_minimized else ""
        autostart_args = f"{cmd_args}{min_flag}".strip() if cmd_args else ("--minimized" if autostart_minimized else "")
        xml_content_auto = build_task_scheduler_xml(
            command=cmd_path,
            arguments=autostart_args,
            work_dir=str(install_dir),
            description="Crazy Alchemy System Tray Protection (Elevated Startup)",
            on_logon=True,
            highest_privileges=True
        )
        xml_file_auto = _write_secure_task_xml(install_dir, f"{app_name}_auto", xml_content_auto)
        try:
            res_auto = subprocess.run(
                ["schtasks", "/create", "/tn", task_autostart, "/xml", str(xml_file_auto), "/f"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW
            )
        finally:
            xml_file_auto.unlink(missing_ok=True)

        if res_auto.returncode == 0:
            logger.info(f"Registered elevated autostart task '{task_autostart}' with HighestAvailable privileges.")
        else:
            logger.warning(f"Failed to register autostart task '{task_autostart}': {res_auto.stderr.strip()}")

        return res_demand.returncode == 0 and res_auto.returncode == 0
    except Exception as e:
        logger.warning(f"Error registering elevation bypass tasks: {e}")
        return False


def dispatch_elevated_bypass_task(
    task_name: str = "CrazyAlchemy",
    expected_dir: Optional[str] = None,
) -> bool:
    """
    Launches the application via the pre-authorized elevated Task Scheduler task
    when it exists and matches expected_dir (if provided).
    Executes cleanly without displaying ANY User Account Control (UAC) prompt.
    Returns True if successfully dispatched, False if the task is missing or belongs to another directory.
    """
    if sys.platform != "win32":
        return False

    norm_expected = str(expected_dir).rstrip("\\/") if expected_dir else ""
    try:
        # Fast in-process Task Scheduler COM check & dispatch (avoids spawning two schtasks.exe processes)
        coinit = False
        svc = folder = task = definition = actions = act = None
        try:
            import pythoncom
            import win32com.client
            pythoncom.CoInitialize()
            coinit = True
            svc = win32com.client.Dispatch("Schedule.Service")
            svc.Connect()
            folder = svc.GetFolder("\\")
            task = folder.GetTask(task_name)
            definition = task.Definition
            if not getattr(definition.Settings, "Enabled", True):
                return False
            if norm_expected:
                actions = definition.Actions
                matches_dir = False
                for idx in range(1, int(actions.Count) + 1):
                    act = actions.Item(idx)
                    p = str(getattr(act, "Path", "") or "")
                    a = str(getattr(act, "Arguments", "") or "")
                    w = str(getattr(act, "WorkingDirectory", "") or "")
                    norm_exp_l = norm_expected.rstrip("\\/").lower()
                    def _matches_dir(val_s: str) -> bool:
                        vl = val_s.strip().strip('"').lower()
                        if not vl:
                            return False
                        return vl == norm_exp_l or vl.startswith(norm_exp_l + "\\") or (norm_exp_l + "\\") in vl
                    if _matches_dir(p) or _matches_dir(a) or _matches_dir(w):
                        matches_dir = True
                        break
                if not matches_dir:
                    return False
            task.Run(None)
            logger.info(f"Successfully launched elevated instance via Task Scheduler task '{task_name}'.")
            return True
        except Exception:
            pass
        finally:
            act = actions = definition = task = folder = svc = None
            if coinit:
                try:
                    import pythoncom
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

        # Fallback: verify task via schtasks /xml when COM Dispatch unavailable
        query_cmd = ["schtasks", "/query", "/tn", task_name, "/xml"] if norm_expected else ["schtasks", "/query", "/tn", task_name]
        q_res = subprocess.run(query_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW)
        if q_res.returncode != 0:
            return False
        norm_low = norm_expected.lower().rstrip("\\")
        if norm_low and (norm_low + "\\") not in (q_res.stdout or "").lower() and (f'"{norm_low}"') not in (q_res.stdout or "").lower():
            return False

        run_cmd = ["schtasks", "/run", "/tn", task_name]
        r_res = subprocess.run(run_cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW)
        if r_res.returncode == 0:
            logger.info(f"Successfully launched elevated instance via Task Scheduler task '{task_name}'.")
            return True
        else:
            logger.debug(f"Task Scheduler run notice: {r_res.stderr.strip()}")
            return False
    except Exception as e:
        logger.debug(f"Elevation bypass dispatch notice: {e}")
        return False


def clean_non_elevated_autostart_entries(app_name: str = "CrazyAlchemy", remove_hklm: bool = False):
    """
    Removes legacy non-elevated autostart entries (Registry Run key and Startup folder shortcuts).
    Preserves HKLM Run only when All-Users/Guest tray mode is active and remove_hklm is False.
    """
    if sys.platform != "win32":
        return

    # 1. Clean Registry Run key
    preserve_hklm = False
    if not remove_hklm:
        try:
            from backend.admin_auth import is_all_users_guest_lock_enabled
            preserve_hklm = is_all_users_guest_lock_enabled()
        except Exception:
            preserve_hklm = False

    try:
        import winreg
        hives = [winreg.HKEY_CURRENT_USER] if preserve_hklm else [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]
        for hkey in hives:
            for access in (winreg.KEY_SET_VALUE | getattr(winreg, "KEY_WOW64_64KEY", 0x0100), winreg.KEY_SET_VALUE):
                try:
                    with winreg.OpenKey(hkey, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", 0, access) as k:
                        for key_name in [app_name, "VitoriusFirewallWin", "Crazy Alchemy", "CrazyAlchemy"]:
                            try:
                                winreg.DeleteValue(k, key_name)
                                logger.info(f"Removed non-elevated Registry autostart key '{key_name}'.")
                            except Exception:
                                pass
                except Exception:
                    pass
    except Exception as e:
        logger.debug(f"Registry autostart cleanup notice: {e}")

    # 2. Clean Startup folder shortcuts
    try:
        startup_dirs = [
            Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup",
            Path(os.environ.get("ProgramData", "C:\\ProgramData")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup"
        ]
        for s_dir in startup_dirs:
            if s_dir.exists():
                for f in s_dir.glob("*.lnk"):
                    if any(w in f.name.lower() for w in ["crazy", "alchemy", "vitorius"]):
                        try:
                            f.unlink()
                            logger.info(f"Removed non-elevated Startup folder shortcut '{f.name}'.")
                        except Exception:
                            pass
    except Exception as e:
        logger.debug(f"Startup folder shortcut cleanup notice: {e}")


def remove_elevation_bypass_tasks(app_name: str = "CrazyAlchemy") -> bool:
    """Removes elevated Task Scheduler entries during uninstallation."""
    if sys.platform != "win32":
        return True

    success = True
    for tn in [app_name, f"{app_name}Autostart", f"{app_name}OfflineScan", "VitoriusOfflineScan"]:
        try:
            res = subprocess.run(
                ["schtasks", "/delete", "/tn", tn, "/f"],
                capture_output=True, text=True, encoding="utf-8", errors="replace", creationflags=CREATE_NO_WINDOW
            )
            if res.returncode == 0:
                logger.info(f"Removed Task Scheduler entry: {tn}")
        except Exception:
            success = False
    return success


def unblock_directory_files(target_dir: Path):
    """
    Removes Zone.Identifier alternate data streams ('Mark of the Web') from all files in target_dir.
    This prevents Windows from asking 'Open File - Security Warning: Do you want to run this file?'.
    """
    if sys.platform != "win32" or not target_dir.exists():
        return

    try:
        # Use PowerShell Unblock-File with escaped single quotes
        ps_path = str(target_dir).replace("'", "''")
        ps_cmd = f"Get-ChildItem -LiteralPath '{ps_path}' -Recurse -Force -ErrorAction SilentlyContinue | Unblock-File -ErrorAction SilentlyContinue"
        subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True, creationflags=CREATE_NO_WINDOW
        )
    except Exception as e:
        logger.debug(f"Unblock files notice: {e}")
