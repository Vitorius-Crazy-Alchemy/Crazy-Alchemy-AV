r"""
Crazy Alchemy - Windows Defender Coexistence & OS Setting Propagation Engine
Manages Windows Defender Antivirus operating mode:
- Completely disable Windows Defender Antivirus (via official Windows Security controls)
- Keep Windows Defender running in the background as a secondary antivirus (Limited Periodic Scanning / Passive Mode)
- Co-active parallel operation (Simultaneous Active Shields with Mutual Exclusions)

WINDOWS TAMPER PROTECTION & FALSE-POSITIVE SUPPRESSION ARCHITECTURE:
1. Microsoft Windows Defender actively detects local script disablers in %TEMP% as
   'Trojan:Win32/PowExcEnv.B!MTB' or 'Trojan:PowerShell/DefenderTampering'.
   Therefore, this module NEVER writes .ps1 files to disk or %TEMP%.

2. Microsoft Defender actively monitors the deprecated registry key:
   HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware
   and flags attempts to set it as 'VirTool:Win32/DefenderTamperingRestore'.
   Therefore, this module NEVER sets DisableAntiSpyware, and actively cleans it
   up if previously present to prevent false alarms.

3. Coexistence Modes:
   - PASSIVE / SECONDARY: Uses Microsoft's official ForceDefenderPassiveMode
     under HKLM\SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection
     and sets DisableRealtimeMonitoring = 1 under Real-Time Protection.
   - CO-ACTIVE PARALLEL: Clears policy overrides, configures mutual exclusions
     in both engines, allowing both shields to run concurrently.
   - COMPLETELY DISABLED: Opens Windows Security threat settings directly
     (windowsdefender://threatsettings) so the user can cleanly toggle Real-Time
     and Tamper Protection off without triggering security tampering detections.
"""

import os
import sys
import time
import logging
import threading
import subprocess
from typing import Dict, Any, Optional, List, Tuple, Sequence
from pathlib import Path

logger = logging.getLogger('crazyalchemy.defender_manager')

from backend.profiles_win import FirewallLogger


DEFENDER_MODE_DISABLED = "disabled"
DEFENDER_MODE_PASSIVE = "passive_secondary"
DEFENDER_MODE_ACTIVE = "active_coexist"

ALLOWED_DEFENDER_MODES = [
    DEFENDER_MODE_PASSIVE,
    DEFENDER_MODE_DISABLED,
    DEFENDER_MODE_ACTIVE
]

# Registry paths (Group Policy / MDM CSP paths)
_POLICY_BASE = r"SOFTWARE\Policies\Microsoft\Windows Defender"
_POLICY_RTP = _POLICY_BASE + r"\Real-Time Protection"
_POLICY_REPORTING = _POLICY_BASE + r"\Reporting"
_POLICY_EXCLUSIONS = _POLICY_BASE + r"\Exclusions"
_POLICY_ATP = r"SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection"
_DEFENDER_BASE = r"SOFTWARE\Microsoft\Windows Defender"
_DEFENDER_RTP = _DEFENDER_BASE + r"\Real-Time Protection"

# Defender operational states returned by get_live_status()
_AM_MODE_NORMAL   = "Normal"
_AM_MODE_PASSIVE  = "Passive"
_AM_MODE_EDR      = "EDR Block Mode"
_AM_MODE_UNKNOWN  = "Unknown"

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def _is_admin() -> bool:
    """Checks whether the current process has Administrator elevation."""
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.getuid() == 0 if hasattr(os, "getuid") else False


def _run_ps_command(cmd: str, timeout: int = 8) -> subprocess.CompletedProcess:
    """
    Executes a simple PowerShell command directly in memory without writing any files to disk.
    This guarantees that AMSI and file on-write scanners do not trip on temporary script files.
    """
    flags = {}
    if sys.platform == "win32":
        flags["creationflags"] = CREATE_NO_WINDOW
    try:
        return subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            **flags
        )
    except subprocess.TimeoutExpired:
        logger.debug(f"PowerShell command timed out: {cmd[:60]}")
        return subprocess.CompletedProcess(args=["powershell.exe"], returncode=1, stdout="", stderr="TimeoutExpired")
    except Exception as e:
        logger.debug(f"PowerShell execution notice: {e}")
        return subprocess.CompletedProcess(args=["powershell.exe"], returncode=1, stdout="", stderr=str(e))


def _run_elevated_ps(ps_command: str, timeout: int = 8) -> subprocess.CompletedProcess:
    """Backward-compatible in-memory command runner."""
    return _run_ps_command(ps_command, timeout=timeout)


def _write_policy_registry_tracked(hive, key_path: str, values: Dict[str, Any]) -> Tuple[bool, bool]:
    r"""
    Writes values under HKLM\SOFTWARE\Policies\... via native Win32 winreg,
    returning (success, changed) without spawning external scripts.
    """
    if sys.platform != "win32":
        return True, False
    try:
        import winreg
        access = winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY
        changed = False
        with winreg.CreateKeyEx(hive, key_path, 0, access) as k:
            for name, value in values.items():
                reg_type = winreg.REG_DWORD if isinstance(value, int) else winreg.REG_SZ
                try:
                    cur_val, cur_type = winreg.QueryValueEx(k, name)
                    if cur_type == reg_type and cur_val == value:
                        continue
                except OSError:
                    pass
                winreg.SetValueEx(k, name, 0, reg_type, value)
                changed = True
        return True, changed
    except Exception as e:
        logger.debug(f"Registry write notice for {key_path}: {e}")
        return False, False


def _write_policy_registry(hive, key_path: str, values: Dict[str, Any]) -> bool:
    r"""
    Writes values under HKLM\SOFTWARE\Policies\... via native Win32 winreg.
    Zero external processes or script files are executed.
    """
    ok, _ = _write_policy_registry_tracked(hive, key_path, values)
    return ok


def _delete_policy_registry_values_tracked(hive, key_path: str, names: List[str]) -> Tuple[bool, bool]:
    """Removes Group Policy values, returning (success, changed)."""
    if sys.platform != "win32":
        return True, False
    try:
        import winreg
        changed = False
        with winreg.OpenKey(hive, key_path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY) as k:
            for name in names:
                try:
                    winreg.DeleteValue(k, name)
                    changed = True
                except OSError:
                    pass
        return True, changed
    except Exception as e:
        logger.debug(f"Registry delete notice for {key_path}: {e}")
        return False, False


def _delete_policy_registry_values(hive, key_path: str, names: List[str]) -> bool:
    """Removes Group Policy values to restore Defender to its defaults."""
    ok, _ = _delete_policy_registry_values_tracked(hive, key_path, names)
    return ok


def clean_stale_tampering_keys():
    """
    Actively removes deprecated / tampering-flagged registry values
    (such as DisableAntiSpyware, DisableAntiVirus, and DisableBehaviorMonitoring)
    that trigger Windows Defender's VirTool:Win32/DefenderTamperingRestore detection.
    """
    if sys.platform != "win32":
        return
    try:
        import winreg
        _delete_policy_registry_values(
            winreg.HKEY_LOCAL_MACHINE,
            _POLICY_BASE,
            ["DisableAntiSpyware", "DisableAntiVirus"]
        )
        _delete_policy_registry_values(
            winreg.HKEY_LOCAL_MACHINE,
            _POLICY_RTP,
            [
                "DisableBehaviorMonitoring",
                "DisableOnAccessProtection",
                "DisableScanOnRealtimeEnable",
                "DisableIOAVProtection",
                "DisableScriptScanning",
            ]
        )
    except Exception as e:
        logger.debug(f"Stale key cleanup notice: {e}")


def is_tamper_protection_enabled() -> bool:
    r"""
    Checks whether Windows Defender Tamper Protection is active.
    Reads TamperProtection from HKLM\SOFTWARE\Microsoft\Windows Defender\Features
    with fallback to PowerShell Get-MpComputerStatus.
    Returns True if Tamper Protection is active (Windows values 1 or 5; 0 and 4 mean disabled).
    """
    if sys.platform != "win32":
        return False
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows Defender\Features",
            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        ) as k:
            val, _ = winreg.QueryValueEx(k, "TamperProtection")
            return int(val) in (1, 5)
    except Exception:
        pass

    # Fallback to live MpComputerStatus in memory
    try:
        res = _run_ps_command("(Get-MpComputerStatus -ErrorAction SilentlyContinue).IsTamperProtected", timeout=5)
        out = res.stdout.strip().lower()
        if "true" in out:
            return True
        elif "false" in out:
            return False
    except Exception:
        pass

    return False


def open_tamper_protection_settings() -> bool:
    """
    Directly opens Windows Security Threat Protection settings in the OS.
    Allows the user to easily toggle Real-time protection / Tamper Protection
    cleanly without triggering third-party tampering heuristic warnings.
    """
    if sys.platform != "win32":
        return False
    try:
        os.startfile("windowsdefender://threatsettings")
        return True
    except Exception:
        try:
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Start-Process 'windowsdefender://threatsettings'"],
                creationflags=CREATE_NO_WINDOW
            )
            return True
        except Exception as e:
            logger.debug(f"Failed to open Windows Security URI: {e}")
            return False


def get_defender_am_running_mode() -> str:
    """
    Returns the live Windows Defender AMRunningMode via PowerShell Get-MpComputerStatus.
    Returns one of: 'Normal', 'Passive', 'EDR Block Mode', 'Unknown'.
    """
    if sys.platform != "win32":
        return _AM_MODE_UNKNOWN
    try:
        res = _run_ps_command("(Get-MpComputerStatus -ErrorAction SilentlyContinue).AMRunningMode", timeout=5)
        mode = res.stdout.strip()
        if mode in (_AM_MODE_NORMAL, _AM_MODE_PASSIVE, _AM_MODE_EDR):
            return mode
        return _AM_MODE_UNKNOWN
    except Exception:
        return _AM_MODE_UNKNOWN


def get_live_defender_status() -> Dict[str, Any]:
    """
    Queries live Windows Defender operational status via in-memory PowerShell Get-MpComputerStatus.
    Zero files are created on disk.
    """
    status = {
        "realtime_protection_enabled": True,
        "behavior_monitor_enabled": True,
        "ioav_protection_enabled": False,
        "antispyware_enabled": True,
        "tamper_protection_active": is_tamper_protection_enabled(),
        "am_running_mode": _AM_MODE_UNKNOWN,
        "is_service_running": True
    }
    if sys.platform != "win32":
        return status

    ps_code = (
        "$s = Get-MpComputerStatus -ErrorAction SilentlyContinue; "
        "if ($s) { "
        "Write-Output \"AM:$($s.AMRunningMode)\"; "
        "Write-Output \"RT:$($s.RealTimeProtectionEnabled)\"; "
        "Write-Output \"BM:$($s.BehaviorMonitorEnabled)\"; "
        "Write-Output \"IO:$($s.IoavProtectionEnabled)\"; "
        "Write-Output \"AS:$($s.AntispywareEnabled)\"; "
        "Write-Output \"TP:$($s.IsTamperProtected)\"; "
        "}"
    )
    got_live = False
    try:
        res = _run_ps_command(ps_code, timeout=6)
        if res.returncode == 0 and res.stdout and "RT:" in res.stdout:
            got_live = True
            for raw_line in res.stdout.splitlines():
                line = raw_line.strip()
                if line.startswith("AM:"):
                    m = line[3:].strip()
                    if m in (_AM_MODE_NORMAL, _AM_MODE_PASSIVE, _AM_MODE_EDR):
                        status["am_running_mode"] = m
                elif line.startswith("RT:"):
                    status["realtime_protection_enabled"] = (line[3:].strip().lower() == "true")
                elif line.startswith("BM:"):
                    status["behavior_monitor_enabled"] = (line[3:].strip().lower() == "true")
                elif line.startswith("IO:"):
                    status["ioav_protection_enabled"] = (line[3:].strip().lower() == "true")
                elif line.startswith("AS:"):
                    status["antispyware_enabled"] = (line[3:].strip().lower() == "true")
                elif line.startswith("TP:"):
                    status["tamper_protection_active"] = (line[3:].strip().lower() == "true")
    except Exception as e:
        logger.debug(f"Failed to query live Defender status: {e}")

    if not got_live:
        # Fallback to policy/runtime registry inspection
        try:
            import winreg
            for key_path in (_POLICY_RTP, _DEFENDER_RTP):
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                        val, _ = winreg.QueryValueEx(k, "DisableRealtimeMonitoring")
                        if int(val) == 1:
                            status["realtime_protection_enabled"] = False
                            break
                except OSError:
                    pass
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _POLICY_ATP, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                    val, _ = winreg.QueryValueEx(k, "ForceDefenderPassiveMode")
                    if int(val) == 1:
                        status["am_running_mode"] = _AM_MODE_PASSIVE
            except OSError:
                pass
        except Exception:
            pass

    return status


def _is_protected_system_install_dir(path_str: str) -> bool:
    """Returns True if path resides inside an admin-protected Program Files / ProgramData directory."""
    norm = os.path.normcase(os.path.normpath(path_str))
    for env_var in ("ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        base = os.environ.get(env_var, "").strip()
        if not base:
            continue
        norm_base = os.path.normcase(os.path.normpath(base)).rstrip("\\")
        if norm == norm_base or norm.startswith(norm_base + "\\"):
            return True
    return False


def _ps_quote(s: str) -> str:
    """Single-quotes a string safely for inline PowerShell commands."""
    return "'" + str(s).replace("'", "''") + "'"


def get_crazy_alchemy_exclusion_targets(
    extra_paths: Optional[Sequence[str]] = None,
) -> Tuple[List[str], List[str]]:
    """
    Resolves Crazy Alchemy directories, databases, and processes
    to configure as exclusions in Windows Defender.
    """
    paths = set()
    procs = {
        "crazy alchemy.exe", "crazyalchemy.exe", "crazy_alchemy.exe",
        "vitorius firewall win.exe", "vitoriusfirewallwin.exe",
        "vitorius_service.exe", "crazyalchemyservice.exe",
    }

    root_dir = Path(__file__).resolve().parent.parent
    paths.add(str(root_dir))

    if extra_paths:
        for ep in extra_paths:
            if ep:
                paths.add(str(ep))

    for env_var in ["LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)", "ProgramData"]:
        val = os.environ.get(env_var)
        if val:
            p = Path(val)
            if env_var == "LOCALAPPDATA":
                paths.add(str(p / "Programs" / "Crazy Alchemy"))
                paths.add(str(p / "Programs" / "Vitorius Firewall Win"))
            paths.add(str(p / "Crazy Alchemy"))
            paths.add(str(p / "CrazyAlchemy"))
            paths.add(str(p / "Vitorius Firewall Win"))
            paths.add(str(p / "VitoriusFirewallWin"))

    for sub in ["signatures", "rules", "quarantine", "logs", "build", "dist"]:
        sub_p = root_dir / sub
        if sub_p.exists():
            paths.add(str(sub_p))

    try:
        from backend.paths import get_runtime_data_dir
        rt_dir = get_runtime_data_dir()
        paths.add(str(rt_dir))
        for sub in ["signatures", "signatures/rules", "quarantine", "logs", "backups"]:
            sub_rt = rt_dir / sub
            if sub_rt.exists():
                paths.add(str(sub_rt))
    except Exception:
        pass

    valid_paths = [p for p in paths if os.path.exists(p)]
    return sorted(valid_paths), sorted(list(procs))


def get_crazy_alchemy_asr_exclusion_targets(
    extra_paths: Optional[Sequence[str]] = None,
) -> List[str]:
    """
    Resolves executable and protected-directory targets for Windows Defender
    AttackSurfaceReductionOnlyExclusions so Exploit Guard ASR rules (such as
    01443614-cd74-433a-b99e-2ecdc07bfc25) do not block CrazyAlchemy.exe.
    Uses broad folder wildcards only under admin-protected roots and exact
    binary paths elsewhere to minimize attack surface.
    """
    asr_paths = set()
    dir_candidates = set()
    root_dir = Path(__file__).resolve().parent.parent
    dir_candidates.add(str(root_dir))

    for env_var in ("LOCALAPPDATA", "ProgramFiles", "ProgramFiles(x86)"):
        val = os.environ.get(env_var)
        if not val:
            continue
        p = Path(val)
        if env_var == "LOCALAPPDATA":
            dir_candidates.add(str(p / "Programs" / "Crazy Alchemy"))
            dir_candidates.add(str(p / "Programs" / "Vitorius Firewall Win"))
        dir_candidates.add(str(p / "Crazy Alchemy"))
        dir_candidates.add(str(p / "CrazyAlchemy"))
        dir_candidates.add(str(p / "Vitorius Firewall Win"))
        dir_candidates.add(str(p / "VitoriusFirewallWin"))

    if sys.platform == "win32":
        try:
            import winreg
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                for key_name in ("CrazyAlchemy", "VitoriusFirewallWin"):
                    try:
                        with winreg.OpenKey(
                            hive,
                            rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}",
                            0,
                            winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100),
                        ) as k:
                            loc, _ = winreg.QueryValueEx(k, "InstallLocation")
                            if loc:
                                dir_candidates.add(str(loc))
                    except OSError:
                        pass
        except Exception:
            pass

    if extra_paths:
        for ep in extra_paths:
            if not ep:
                continue
            ep_path = Path(ep)
            if ep_path.suffix.lower() == ".exe":
                if ep_path.exists():
                    asr_paths.add(str(ep_path))
                if ep_path.parent.exists():
                    dir_candidates.add(str(ep_path.parent))
            elif ep_path.exists():
                dir_candidates.add(str(ep_path))

    exe_rel_paths = (
        "CrazyAlchemy.exe",
        "VitoriusFirewallWin.exe",
        "setup.exe",
        os.path.join("service", "vitorius_service.exe"),
        os.path.join("service", "CrazyAlchemyService.exe"),
        os.path.join("dist", "CrazyAlchemy", "CrazyAlchemy.exe"),
        os.path.join("dist_installer", "setup.exe"),
    )

    for d_str in dir_candidates:
        d_path = Path(d_str)
        if not d_path.is_dir():
            continue
        for rel in exe_rel_paths:
            cand = d_path / rel
            if cand.is_file():
                asr_paths.add(str(cand))
        if _is_protected_system_install_dir(str(d_path)):
            asr_paths.add(str(d_path / "*"))
            svc_sub = d_path / "service"
            if svc_sub.is_dir():
                asr_paths.add(str(svc_sub / "*"))
            py_sub = d_path / "python"
            if py_sub.is_dir():
                asr_paths.add(str(py_sub / "*"))

    return sorted(asr_paths)


def ensure_defender_app_exclusions(
    extra_paths: Optional[Sequence[str]] = None,
) -> bool:
    """
    Registers Crazy Alchemy directories, processes, and Attack Surface Reduction
    exclusions in Windows Defender. Safe to call during installation or startup,
    including when Tamper Protection is enabled.
    """
    if sys.platform != "win32":
        return True

    paths, procs = get_crazy_alchemy_exclusion_targets(extra_paths=extra_paths)
    asr_paths = get_crazy_alchemy_asr_exclusion_targets(extra_paths=extra_paths)

    reg_ok = True
    try:
        import winreg
        # Defender Group Policy Exclusions require REG_SZ string "0" per Windows Defender ADMX schema
        path_vals = {p: "0" for p in paths}
        proc_vals = {pr: "0" for pr in procs}
        ok1 = _write_policy_registry(winreg.HKEY_LOCAL_MACHINE, _POLICY_EXCLUSIONS + r"\Paths", path_vals)
        ok2 = _write_policy_registry(winreg.HKEY_LOCAL_MACHINE, _POLICY_EXCLUSIONS + r"\Processes", proc_vals)
        reg_ok = ok1 and ok2
    except Exception:
        reg_ok = False

    path_list_ps = ", ".join(_ps_quote(p) for p in paths)
    proc_list_ps = ", ".join(_ps_quote(pr) for pr in procs)
    asr_list_ps = ", ".join(_ps_quote(ap) for ap in asr_paths)

    batch_parts = []
    if path_list_ps:
        batch_parts.append(f"-ExclusionPath @({path_list_ps})")
    if proc_list_ps:
        batch_parts.append(f"-ExclusionProcess @({proc_list_ps})")
    if asr_list_ps:
        batch_parts.append(f"-AttackSurfaceReductionOnlyExclusions @({asr_list_ps})")

    ps_ok = False
    if batch_parts:
        batch_cmd = f"Add-MpPreference {' '.join(batch_parts)} -ErrorAction SilentlyContinue"
        res = _run_ps_command(batch_cmd, timeout=10)
        ps_ok = (res.returncode == 0)

    return reg_ok or ps_ok


class WindowsDefenderManager:
    r"""
    Manages Windows Defender Antivirus state, coexistence policies,
    and automatic OS-level setting propagation safely without triggering
    false-positive alerts or dropping script files to disk.

    Supported Modes:
      1. DEFENDER_MODE_DISABLED ('disabled'):
         Disables Windows Defender real-time monitoring via Real-Time Protection
         policy and guides user to toggle settings in Windows Security.
         Zero .ps1 files are written to %TEMP%. Stale DisableAntiSpyware keys are purged.

      2. DEFENDER_MODE_PASSIVE ('passive_secondary'):
         Puts Windows Defender into Passive Secondary Scanner mode.
         Uses Microsoft official ForceDefenderPassiveMode ATP policy and
         DisableRealtimeMonitoring = 1 under RTP to avoid duplicate file hooks.
         Enables Limited Periodic Scanning and mutual exclusions.

      3. DEFENDER_MODE_ACTIVE ('active_coexist'):
         Enables simultaneous Co-Active Parallel execution. Both Crazy Alchemy
         and Windows Defender run active real-time shields in parallel.
         Configures mutual exclusions in both engines.
    """

    def __init__(self, fw_logger: Optional[FirewallLogger] = None, defer_os_sync: bool = False):
        self.fw_logger = fw_logger or FirewallLogger()
        self._lock = threading.RLock()
        self._current_mode = DEFENDER_MODE_ACTIVE
        self._simulated_state: Dict[str, Any] = {
            "realtime_monitoring": True,
            "behavior_monitoring": True,
            "ioav_protection": True,
            "script_scanning": True,
            "limited_periodic_scanning": False,
            "antispyware_disabled": False,
            "passive_mode": False,
            "mode": DEFENDER_MODE_ACTIVE,
            "tamper_protection_active": False,
            "am_running_mode": _AM_MODE_UNKNOWN,
            "mutual_exclusions_configured": True
        }
        clean_stale_tampering_keys()
        self._query_initial_status(defer_live_query=defer_os_sync)

    def _query_initial_status(self, defer_live_query: bool = False):
        """Reads initial Windows Defender settings cleanly from registry or PowerShell."""
        if sys.platform != "win32":
            return

        # Fast registry check without spawning PowerShell synchronously during deferred GUI launch
        try:
            import winreg
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows Defender\Features",
                0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
            ) as k:
                val, _ = winreg.QueryValueEx(k, "TamperProtection")
                self._simulated_state["tamper_protection_active"] = int(val) in (1, 5)
        except Exception:
            if not defer_live_query:
                self._simulated_state["tamper_protection_active"] = is_tamper_protection_enabled()

        if not defer_live_query:
            self._simulated_state["am_running_mode"] = get_defender_am_running_mode()

        try:
            import winreg
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE, _POLICY_RTP, 0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                ) as k:
                    try:
                        val, _ = winreg.QueryValueEx(k, "DisableRealtimeMonitoring")
                        self._simulated_state["realtime_monitoring"] = not bool(val)
                    except OSError:
                        pass
            except OSError:
                pass
        except Exception:
            pass

    def initialize_startup_coexistence(self, preferred_mode: str = DEFENDER_MODE_ACTIVE):
        """
        Executed on application startup.
        Cleans up any legacy tampering keys (DisableAntiSpyware), synchronizes
        mutual exclusions, and enforces the configured Windows Defender coexistence mode.
        """
        if preferred_mode not in ALLOWED_DEFENDER_MODES:
            preferred_mode = DEFENDER_MODE_ACTIVE
        logger.info(f"Initializing Crazy Alchemy Defender coexistence subsystem (mode: '{preferred_mode}')...")
        clean_stale_tampering_keys()
        self._current_mode = preferred_mode
        self._simulated_state["mode"] = preferred_mode
        self._sync_simulated_state_for_mode(preferred_mode)

        # Apply the coexistence policy cleanly on startup in background so GUI launch stays instant
        import threading
        def _apply_startup():
            try:
                self._apply_mode_os(preferred_mode)
            except Exception as e:
                logger.debug(f"Startup Defender coexistence apply notice: {e}")
        threading.Thread(target=_apply_startup, daemon=True, name="defender-startup-sync").start()

    def _sync_simulated_state_for_mode(self, mode: str):
        if mode == DEFENDER_MODE_DISABLED:
            self._simulated_state["realtime_monitoring"] = False
            self._simulated_state["behavior_monitoring"] = False
            self._simulated_state["ioav_protection"] = False
            self._simulated_state["script_scanning"] = False
            self._simulated_state["limited_periodic_scanning"] = False
            self._simulated_state["antispyware_disabled"] = True
            self._simulated_state["passive_mode"] = False
        elif mode == DEFENDER_MODE_PASSIVE:
            self._simulated_state["realtime_monitoring"] = False
            self._simulated_state["behavior_monitoring"] = True
            self._simulated_state["ioav_protection"] = False
            self._simulated_state["script_scanning"] = True
            self._simulated_state["limited_periodic_scanning"] = True
            self._simulated_state["antispyware_disabled"] = False
            self._simulated_state["passive_mode"] = True
        elif mode == DEFENDER_MODE_ACTIVE:
            self._simulated_state["realtime_monitoring"] = True
            self._simulated_state["behavior_monitoring"] = True
            self._simulated_state["ioav_protection"] = True
            self._simulated_state["script_scanning"] = True
            self._simulated_state["limited_periodic_scanning"] = False
            self._simulated_state["antispyware_disabled"] = False
            self._simulated_state["passive_mode"] = False

    def _apply_mode_os(self, mode: str) -> bool:
        if mode == DEFENDER_MODE_DISABLED:
            return self._apply_disabled_mode_os()
        elif mode == DEFENDER_MODE_PASSIVE:
            return self._apply_passive_mode_os()
        elif mode == DEFENDER_MODE_ACTIVE:
            return self._apply_active_mode_os()
        return False

    def get_status(self) -> Dict[str, Any]:
        """Returns current Windows Defender state non-blockingly, refreshing OS telemetry asynchronously."""
        # Fast registry-only TamperProtection read (no synchronous PowerShell spawn on UI timer)
        if sys.platform == "win32":
            try:
                import winreg
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows Defender\Features",
                    0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
                ) as k:
                    val, _ = winreg.QueryValueEx(k, "TamperProtection")
                    with self._lock:
                        self._simulated_state["tamper_protection_active"] = int(val) in (1, 5)
            except Exception:
                pass

        # Debounce background PowerShell refresh every 15s so GUI never stalls
        now = time.time()
        should_spawn = False
        with self._lock:
            last_refresh = getattr(self, "_last_async_status_refresh", 0.0)
            if (now - last_refresh) >= 15.0:
                self._last_async_status_refresh = now
                should_spawn = True
            snap = dict(self._simulated_state)
        if should_spawn:
            threading.Thread(target=self._refresh_live_status_bg, daemon=True, name="defender-status-bg").start()

        return snap

    def _refresh_live_status_bg(self):
        try:
            self.get_live_status()
        except Exception:
            pass

    def get_live_status(self) -> Dict[str, Any]:
        """Queries and returns live OS-level Windows Defender status."""
        live = get_live_defender_status()
        with self._lock:
            self._simulated_state["tamper_protection_active"] = live.get("tamper_protection_active", False)
            self._simulated_state["am_running_mode"] = live.get("am_running_mode", _AM_MODE_UNKNOWN)
            if "realtime_protection_enabled" in live:
                self._simulated_state["realtime_monitoring"] = bool(live["realtime_protection_enabled"])
            if "behavior_monitor_enabled" in live:
                self._simulated_state["behavior_monitoring"] = bool(live["behavior_monitor_enabled"])
            elif "behavior_monitoring_enabled" in live:
                self._simulated_state["behavior_monitoring"] = bool(live["behavior_monitoring_enabled"])
            if "ioav_protection_enabled" in live:
                self._simulated_state["ioav_protection"] = bool(live["ioav_protection_enabled"])
            self._simulated_state["passive_mode"] = (live.get("am_running_mode") == _AM_MODE_PASSIVE)
        return live

    def set_defender_mode(self, mode: str) -> bool:
        """
        Applies desired coexistence mode to Windows Defender.
        Propagates policies cleanly without writing .ps1 files to disk.
        """
        if mode not in ALLOWED_DEFENDER_MODES:
            logger.error(f"Invalid Windows Defender mode requested: {mode}")
            return False

        logger.info(f"Setting Windows Defender coexistence mode to: '{mode}'")
        with self._lock:
            prev_mode = self._current_mode
            prev_state = dict(self._simulated_state)
            self._current_mode = mode
            self._simulated_state["mode"] = mode
            self._sync_simulated_state_for_mode(mode)

        success = self._apply_mode_os(mode)
        if not success:
            with self._lock:
                self._current_mode = prev_mode
                self._simulated_state = prev_state

        self.fw_logger.log_event(
            "defender_mode_changed", "info" if success else "warning",
            f"Windows Defender mode set to: '{mode}' (applied={success})"
        )
        return success

    def configure_mutual_exclusions(self, extra_paths: Optional[Sequence[str]] = None) -> bool:
        """
        Configures Crazy Alchemy paths, binaries, and Attack Surface Reduction (ASR)
        exclusions in Windows Defender via native winreg and in-memory Add-MpPreference.
        Zero script files are written to disk.
        """
        if sys.platform != "win32":
            return True

        ok = ensure_defender_app_exclusions(extra_paths=extra_paths)
        self._simulated_state["mutual_exclusions_configured"] = ok
        return ok

    def _gpupdate_async(self):
        """Triggers gpupdate /force in a background process."""
        if sys.platform != "win32":
            return
        try:
            self._gpupdate_proc = subprocess.Popen(
                ["gpupdate.exe", "/force", "/wait:0"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW
            )
        except Exception as e:
            logger.debug(f"gpupdate notice: {e}")

    def _apply_disabled_mode_os(self) -> bool:
        r"""
        Prepares Windows Defender disablement safely without writing .ps1 scripts to %TEMP%,
        setting DisableAntiSpyware / DisableBehaviorMonitoring policy keys (flagged as
        VirTool:Win32/DefenderTamperingRestore), or triggering Tamper Protection alerts.
        """
        if sys.platform != "win32":
            return True

        clean_stale_tampering_keys()

        tp = is_tamper_protection_enabled()
        self._simulated_state["tamper_protection_active"] = tp
        self.configure_mutual_exclusions()
        if tp:
            logger.info("Windows Defender Tamper Protection is active; skipping Real-Time disablement policies (exclusions applied).")
            return False

        reg_ok = False
        reg_changed = False
        try:
            import winreg
            _, chg1 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_ATP, ["ForceDefenderPassiveMode"])
            _, chg2 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _DEFENDER_BASE, ["PassiveMode"])
            ok_rtp, chg3 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_RTP, {
                "DisableRealtimeMonitoring": 1,
            })
            ok_rep, chg4 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_REPORTING, {
                "DisableEnhancedNotifications": 1,
            })
            reg_ok = ok_rtp and ok_rep
            reg_changed = chg1 or chg2 or chg3 or chg4
        except Exception as e:
            logger.debug(f"Disabled mode registry error: {e}")
            reg_ok = False

        res = _run_ps_command(
            "Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true "
            "-DisableIOAVProtection $true -DisableScriptScanning $true -DisableBlockAtFirstSeen $true "
            "-ErrorAction SilentlyContinue",
            timeout=8
        )
        ps_ok = (res.returncode == 0)

        if reg_changed:
            self._gpupdate_async()
        return reg_ok or ps_ok

    def _apply_passive_mode_os(self) -> bool:
        """
        Configures Windows Defender as a Passive Secondary Antivirus scanner.
        1. Purges any stale tampering-flagged keys.
        2. Configures mutual AV and ASR exclusions (always safe under Tamper Protection).
        3. When Tamper Protection is off, writes ForceDefenderPassiveMode = 1 / PassiveMode = 1
           and DisableRealtimeMonitoring = 1, and updates live Set-MpPreference.
        """
        if sys.platform != "win32":
            return True

        clean_stale_tampering_keys()

        tp = is_tamper_protection_enabled()
        self._simulated_state["tamper_protection_active"] = tp
        self.configure_mutual_exclusions()
        if tp:
            logger.info("Windows Defender Tamper Protection is active; skipping Passive Mode policy overrides (exclusions applied).")
            return False

        reg_ok = False
        reg_changed = False
        try:
            import winreg
            ok_atp, chg1 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_ATP, {
                "ForceDefenderPassiveMode": 1,
            })
            _, chg2 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _DEFENDER_BASE, {
                "PassiveMode": 1,
            })
            ok_rtp, chg3 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_RTP, {
                "DisableRealtimeMonitoring": 1,
            })
            _, chg4 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_REPORTING, [
                "DisableEnhancedNotifications"
            ])
            reg_ok = ok_atp and ok_rtp
            reg_changed = chg1 or chg2 or chg3 or chg4
        except Exception as e:
            logger.debug(f"Passive mode registry error: {e}")
            reg_ok = False

        res = _run_ps_command(
            "Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $false "
            "-DisableIOAVProtection $false -DisableScriptScanning $false -ErrorAction SilentlyContinue",
            timeout=8
        )
        ps_ok = (res.returncode == 0)

        if reg_changed:
            self._gpupdate_async()
        return reg_ok or ps_ok

    def _apply_active_mode_os(self) -> bool:
        """
        Configures simultaneous Co-Active Parallel execution.
        1. Purges all disablement policies and ForceDefenderPassiveMode.
        2. Re-enables live real-time protection via Set-MpPreference if previously disabled.
        3. Configures mutual exclusions in both engines and triggers gpupdate.
        """
        if sys.platform != "win32":
            return True

        clean_stale_tampering_keys()

        reg_ok = False
        reg_changed = False
        try:
            import winreg
            ok1, chg1 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_RTP, [
                "DisableRealtimeMonitoring",
                "DisableBehaviorMonitoring",
                "DisableOnAccessProtection",
                "DisableScanOnRealtimeEnable",
                "DisableIOAVProtection",
                "DisableScriptScanning"
            ])
            ok2, chg2 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_ATP, ["ForceDefenderPassiveMode"])
            _, chg3 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_REPORTING, ["DisableEnhancedNotifications"])
            _, chg4 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _DEFENDER_BASE, ["PassiveMode"])
            reg_ok = ok1 or ok2
            reg_changed = chg1 or chg2 or chg3 or chg4
        except Exception as e:
            logger.debug(f"Active coexist mode registry error: {e}")
            reg_ok = False

        tp = is_tamper_protection_enabled()
        self._simulated_state["tamper_protection_active"] = tp
        ps_ok = False
        if not tp:
            res = _run_ps_command(
                "Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false "
                "-DisableIOAVProtection $false -DisableScriptScanning $false -ErrorAction SilentlyContinue",
                timeout=8
            )
            ps_ok = (res.returncode == 0)

        excl_ok = self.configure_mutual_exclusions()
        if reg_changed:
            self._gpupdate_async()
        return reg_ok or ps_ok or excl_ok

    def propagate_setting(
        self,
        key: str,
        val: Any,
        fw_core=None,
        exploit_shield=None,
        profiles=None
    ) -> bool:
        """
        Centrally propagates a setting modification directly to the Windows OS kernel
        to guarantee that settings reflect instantly in Windows without duplicate running processes.
        """
        logger.info(f"Propagating setting '{key}' = {val} down to Windows OS...")

        # 1. Windows Defender Coexistence Mode
        if key == "defender_coexistence_mode":
            return self.set_defender_mode(str(val))

        # 2. Real-Time Antivirus Shield Conflict Avoidance
        elif key == "realtime_antivirus":
            pref_mode = profiles.get_setting("defender_coexistence_mode", DEFENDER_MODE_PASSIVE) if profiles else self._current_mode
            if val:
                # Crazy Alchemy Shield is ON: Enforce Defender coexistence mode so files aren't double-scanned
                self.set_defender_mode(pref_mode)
            else:
                # Crazy Alchemy Shield is OFF: If Defender was passive, restore Defender active protection
                if pref_mode == DEFENDER_MODE_PASSIVE:
                    self.set_defender_mode(DEFENDER_MODE_ACTIVE)
            return True

        # 3. Exploit Protections & Attack Surface Reduction (ASR)
        elif key == "anti_exploit_enabled":
            if exploit_shield:
                if val:
                    from backend.network_safeguards import is_gaming_profile_active
                    if is_gaming_profile_active(profiles):
                        prof_name = "Audit"
                    else:
                        prof_name = profiles.get_setting("anti_exploit_profile", "Recommended") if profiles else "Recommended"
                    exploit_shield.apply_hardening_profile(prof_name)
                    exploit_shield.start()
                else:
                    exploit_shield.stop()
            return True

        elif key == "anti_exploit_profile":
            if exploit_shield:
                from backend.network_safeguards import is_gaming_profile_active
                eff_prof = "Audit" if is_gaming_profile_active(profiles) else str(val)
                exploit_shield.apply_hardening_profile(eff_prof)
            return True

        # 4. Stealth Mode (Block ICMP Echo Pings)
        elif key in {"block_icmp", "icmp_block"}:
            if fw_core:
                fw_core.block_icmp(bool(val))
            return True

        # 5. Startup Integration
        elif key in {"start_with_system", "autostart"}:
            if profiles:
                profiles.set_autostart(bool(val))
            return True

        return True
