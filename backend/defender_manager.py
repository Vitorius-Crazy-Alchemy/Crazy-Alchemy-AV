r"""
Crazy Alchemy - Windows Defender Coexistence, Verification & Correlation Engine
Manages Windows Defender Antivirus operating mode and correlates live OS status
and Windows Defender Operational event logs with Crazy Alchemy's main security suite
(AegisMind, Enterprise Audit, Firewall Logger, and Fleet HerdPulse).

WINDOWS TAMPER PROTECTION & FALSE-POSITIVE SUPPRESSION ARCHITECTURE:
1. Microsoft Windows Defender actively detects local script disablers in %TEMP% as
   'Trojan:Win32/PowExcEnv.B!MTB' or 'Trojan:PowerShell/DefenderTampering'.
   Therefore, this module NEVER writes .ps1 files to disk or %TEMP%.

2. Microsoft Defender actively monitors the deprecated registry key:
   HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\DisableAntiSpyware
   and flags attempts to set it as 'VirTool:Win32/DefenderTamperingRestore'.
   Therefore, this module NEVER sets DisableAntiSpyware or DisableAntiVirus, and
   actively cleans them up if previously present to prevent false alarms.

3. Honest State & Tamper-Protection Auto-Enforce:
   - Desired mode (`desired_mode`) and live OS mode (`actual_effective_mode` /
     `am_running_mode` / `realtime_protection_enabled`) are ALWAYS tracked
     separately — Crazy Alchemy never pretends Passive or Disabled is active
     when Windows Defender is still scanning in Normal mode.
   - When Tamper Protection is ON, Crazy Alchemy avoids spamming blocked policy
     writes (Event ID 5013), registers mutual AV/ASR exclusions cleanly, and arms
     a lightweight registry watcher that automatically enforces the desired mode
     the instant the user switches Tamper Protection Off in Windows Security.
   - PowerShell `Set-MpPreference` / `Add-MpPreference` commands use explicit
     `try { ... -ErrorAction Stop } catch { Write-Output 'ERR:...'; exit 1 }`
     instead of swallowing failures with `-ErrorAction SilentlyContinue`.

4. Operational Event Log Correlation (`Microsoft-Windows-Windows Defender/Operational`):
   - Polls Event IDs 1116 (Detected), 1117 (Action Taken), 1118/1119 (Remediation
     Failed / Critical Failure), 5001 (RTP Disabled), 5007 (Config Changed),
     5013 (Tamper Protection Blocked), and 1000-1002 (Scan lifecycle) via
     `wevtutil.exe` (read-only, zero scripts written to disk).
   - Deduplicates by persisted `RecordId` watermark and forwards threats/drift
     into `fw_logger`, `aegismind_engine`, `enterprise_audit`, and `fleet_manager`.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

logger = logging.getLogger("crazyalchemy.defender_manager")

from backend.profiles_win import FirewallLogger


DEFENDER_MODE_DISABLED = "disabled"
DEFENDER_MODE_PASSIVE = "passive_secondary"
DEFENDER_MODE_ACTIVE = "active_coexist"

ALLOWED_DEFENDER_MODES = [
    DEFENDER_MODE_PASSIVE,
    DEFENDER_MODE_DISABLED,
    DEFENDER_MODE_ACTIVE,
]

# Sync / verification states (never conflate desired mode with actual OS state)
SYNC_SYNCED = "synced"
SYNC_ACTIVE_RTP_OFF_PASSIVE_PENDING = "active_rtp_off_passive_pending"
SYNC_PENDING_TAMPER_PROTECTION = "pending_tamper_protection"
SYNC_PENDING_SERVICE_REFRESH = "pending_service_refresh"
SYNC_REQUIRES_ADMIN = "requires_admin"
SYNC_MANUAL_ENABLE_REQUIRED = "manual_enable_required"
SYNC_PARTIAL = "partial"
SYNC_DRIFT = "drift_detected"
SYNC_ERROR = "error"
SYNC_UNKNOWN = "unknown"

# Registry paths (Group Policy / MDM CSP paths)
_POLICY_BASE = r"SOFTWARE\Policies\Microsoft\Windows Defender"
_POLICY_RTP = _POLICY_BASE + r"\Real-Time Protection"
_POLICY_REPORTING = _POLICY_BASE + r"\Reporting"
_POLICY_EXCLUSIONS = _POLICY_BASE + r"\Exclusions"
_POLICY_ATP = r"SOFTWARE\Policies\Microsoft\Windows Advanced Threat Protection"
_DEFENDER_BASE = r"SOFTWARE\Microsoft\Windows Defender"
_DEFENDER_RTP = _DEFENDER_BASE + r"\Real-Time Protection"
_DEFENDER_FEATURES = _DEFENDER_BASE + r"\Features"

# Operational Event Log channel & IDs
DEFENDER_EVENT_CHANNEL = "Microsoft-Windows-Windows Defender/Operational"
_CORRELATED_EVENT_IDS = (1000, 1001, 1002, 1116, 1117, 1118, 1119, 5001, 5007, 5013)

# Defender operational states returned by get_live_status()
_AM_MODE_NORMAL = "Normal"
_AM_MODE_PASSIVE = "Passive"
_AM_MODE_EDR = "EDR Block Mode"
_AM_MODE_UNKNOWN = "Unknown"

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


def _run_ps_command(cmd: str, timeout: int = 10) -> subprocess.CompletedProcess:
    """
    Executes a PowerShell command directly in memory without writing any files to disk.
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
            **flags,
        )
    except subprocess.TimeoutExpired:
        logger.debug(f"PowerShell command timed out: {cmd[:60]}")
        return subprocess.CompletedProcess(args=["powershell.exe"], returncode=1, stdout="", stderr="TimeoutExpired")
    except Exception as e:
        logger.debug(f"PowerShell execution notice: {e}")
        return subprocess.CompletedProcess(args=["powershell.exe"], returncode=1, stdout="", stderr=str(e))


def _run_elevated_ps(ps_command: str, timeout: int = 10) -> subprocess.CompletedProcess:
    """Backward-compatible in-memory command runner."""
    return _run_ps_command(ps_command, timeout=timeout)


def _extract_ps_error(res: subprocess.CompletedProcess) -> str:
    """Extracts a concise, real error message from a PowerShell CompletedProcess."""
    if res is None:
        return "No response from PowerShell"
    for line in (res.stdout or "").splitlines():
        s = line.strip()
        if s.startswith("ERR:"):
            return s[4:].strip()[:240]
    err = (res.stderr or "").strip()
    if err:
        return err.splitlines()[0].strip()[:240]
    if res.returncode != 0:
        return f"PowerShell exited with code {res.returncode}"
    return ""


def _write_policy_registry_tracked(hive, key_path: str, values: Dict[str, Any]) -> Tuple[bool, bool, str]:
    r"""
    Writes values under HKLM\SOFTWARE\Policies\... via native Win32 winreg,
    returning (success, changed, error_message) without spawning external scripts.
    """
    if sys.platform != "win32":
        return True, False, ""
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
        return True, changed, ""
    except Exception as e:
        logger.debug(f"Registry write notice for {key_path}: {e}")
        return False, False, str(e)


def _write_policy_registry(hive, key_path: str, values: Dict[str, Any]) -> bool:
    ok, _, _ = _write_policy_registry_tracked(hive, key_path, values)
    return ok


def _delete_policy_registry_values_tracked(hive, key_path: str, names: List[str]) -> Tuple[bool, bool, str]:
    """Removes Group Policy values, returning (success, changed, error_message)."""
    if sys.platform != "win32":
        return True, False, ""
    try:
        import winreg
        changed = False
        try:
            k = winreg.OpenKey(hive, key_path, 0, winreg.KEY_SET_VALUE | winreg.KEY_WOW64_64KEY)
        except FileNotFoundError:
            return True, False, ""
        with k:
            for name in names:
                try:
                    winreg.DeleteValue(k, name)
                    changed = True
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    if getattr(exc, "winerror", None) == 2:
                        continue
                    return False, changed, str(exc)
        return True, changed, ""
    except Exception as e:
        logger.debug(f"Registry delete notice for {key_path}: {e}")
        return False, False, str(e)


def _delete_policy_registry_values(hive, key_path: str, names: List[str]) -> bool:
    ok, _, _ = _delete_policy_registry_values_tracked(hive, key_path, names)
    return ok


def _read_tamper_protection_registry() -> Tuple[Optional[bool], Optional[int]]:
    """Fast registry-only read of TamperProtection and TamperProtectionSource."""
    if sys.platform != "win32":
        return False, 0
    try:
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            _DEFENDER_FEATURES,
            0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as k:
            val, _ = winreg.QueryValueEx(k, "TamperProtection")
            src = None
            try:
                src_v, _ = winreg.QueryValueEx(k, "TamperProtectionSource")
                src = int(src_v)
            except OSError:
                pass
            return int(val) in (1, 5), src
    except Exception:
        return None, None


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
            ["DisableAntiSpyware", "DisableAntiVirus"],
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
            ],
        )
    except Exception as e:
        logger.debug(f"Stale key cleanup notice: {e}")


def is_tamper_protection_enabled() -> bool:
    r"""
    Checks whether Windows Defender Tamper Protection is active.
    Reads TamperProtection from HKLM\SOFTWARE\Microsoft\Windows Defender\Features
    with fallback to PowerShell Get-MpComputerStatus.
    Windows values 1 or 5 mean enabled; 0 and 4 mean disabled.
    """
    if sys.platform != "win32":
        return False
    reg_tp, _ = _read_tamper_protection_registry()
    if reg_tp is not None:
        return reg_tp

    try:
        res = _run_ps_command("(Get-MpComputerStatus -ErrorAction Stop).IsTamperProtected", timeout=5)
        out = res.stdout.strip().lower()
        if "true" in out:
            return True
        if "false" in out:
            return False
    except Exception:
        pass
    return False


def open_tamper_protection_settings() -> bool:
    """Directly opens Windows Security Virus & Threat Protection settings."""
    if sys.platform != "win32":
        return False
    try:
        os.startfile("windowsdefender://threatsettings")
        return True
    except Exception:
        try:
            subprocess.Popen(
                ["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", "Start-Process 'windowsdefender://threatsettings'"],
                creationflags=CREATE_NO_WINDOW,
            )
            return True
        except Exception as e:
            logger.debug(f"Failed to open Windows Security URI: {e}")
            return False


def get_defender_am_running_mode() -> str:
    """Returns live Windows Defender AMRunningMode ('Normal', 'Passive', 'EDR Block Mode', or 'Unknown')."""
    if sys.platform != "win32":
        return _AM_MODE_UNKNOWN
    try:
        res = _run_ps_command("(Get-MpComputerStatus -ErrorAction Stop).AMRunningMode", timeout=5)
        mode = res.stdout.strip()
        if mode in (_AM_MODE_NORMAL, _AM_MODE_PASSIVE, _AM_MODE_EDR):
            return mode
        return _AM_MODE_UNKNOWN
    except Exception:
        return _AM_MODE_UNKNOWN


def get_live_defender_status() -> Dict[str, Any]:
    """
    Queries live Windows Defender operational status via in-memory PowerShell Get-MpComputerStatus
    and MpPreference (no files created on disk). Falls back cleanly to registry inspection when
    CIM is unavailable.
    """
    reg_tp, reg_tp_src = _read_tamper_protection_registry()
    status: Dict[str, Any] = {
        "realtime_protection_enabled": True,
        "behavior_monitor_enabled": True,
        "ioav_protection_enabled": False,
        "script_scanning_enabled": True,
        "block_at_first_seen_enabled": True,
        "antispyware_enabled": True,
        "antivirus_enabled": True,
        "tamper_protection_active": bool(reg_tp) if reg_tp is not None else False,
        "tamper_protection_source": reg_tp_src if reg_tp_src is not None else 0,
        "am_running_mode": _AM_MODE_UNKNOWN,
        "is_service_running": False,
        "signatures_out_of_date": False,
        "signature_version": "",
        "engine_version": "",
        "quick_scan_age_days": -1,
        "full_scan_age_days": -1,
        "policy_force_passive": False,
        "policy_disable_rtp": False,
        "live_query_ok": False,
        "live_query_error": "",
    }
    if sys.platform != "win32":
        return status

    # Check policy keys directly (fast, works even without CIM)
    try:
        import winreg
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _POLICY_ATP, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                val, _ = winreg.QueryValueEx(k, "ForceDefenderPassiveMode")
                status["policy_force_passive"] = (int(val) == 1)
        except OSError:
            pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _POLICY_RTP, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                val, _ = winreg.QueryValueEx(k, "DisableRealtimeMonitoring")
                status["policy_disable_rtp"] = (int(val) == 1)
        except OSError:
            pass
    except Exception:
        pass

    ps_code = (
        "try { "
        "$s = Get-MpComputerStatus -ErrorAction Stop; "
        "Write-Output \"AM:$($s.AMRunningMode)\"; "
        "Write-Output \"RT:$($s.RealTimeProtectionEnabled)\"; "
        "Write-Output \"BM:$($s.BehaviorMonitorEnabled)\"; "
        "Write-Output \"IO:$($s.IoavProtectionEnabled)\"; "
        "Write-Output \"AS:$($s.AntispywareEnabled)\"; "
        "Write-Output \"AV:$($s.AntivirusEnabled)\"; "
        "Write-Output \"TP:$($s.IsTamperProtected)\"; "
        "Write-Output \"SVC:$($s.AMServiceEnabled)\"; "
        "Write-Output \"SIGOUT:$($s.DefenderSignaturesOutOfDate)\"; "
        "Write-Output \"SIGVER:$($s.AntivirusSignatureVersion)\"; "
        "Write-Output \"ENGVER:$($s.AMEngineVersion)\"; "
        "Write-Output \"QAGE:$($s.QuickScanAge)\"; "
        "Write-Output \"FAGE:$($s.FullScanAge)\"; "
        "$p = Get-MpPreference -ErrorAction SilentlyContinue; "
        "if ($p) { "
        "Write-Output \"SCR:$($p.DisableScriptScanning)\"; "
        "Write-Output \"MAPS:$($p.DisableBlockAtFirstSeen)\"; "
        "} "
        "} catch { Write-Output ('ERR:' + $_.Exception.Message); exit 1 }"
    )
    try:
        res = _run_ps_command(ps_code, timeout=8)
        if res.returncode == 0 and res.stdout and "RT:" in res.stdout:
            status["live_query_ok"] = True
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
                elif line.startswith("AV:"):
                    status["antivirus_enabled"] = (line[3:].strip().lower() == "true")
                elif line.startswith("TP:"):
                    status["tamper_protection_active"] = (line[3:].strip().lower() == "true")
                elif line.startswith("SVC:"):
                    status["is_service_running"] = (line[4:].strip().lower() == "true")
                elif line.startswith("SIGOUT:"):
                    status["signatures_out_of_date"] = (line[7:].strip().lower() == "true")
                elif line.startswith("SIGVER:"):
                    status["signature_version"] = line[7:].strip()
                elif line.startswith("ENGVER:"):
                    status["engine_version"] = line[7:].strip()
                elif line.startswith("QAGE:"):
                    try:
                        status["quick_scan_age_days"] = int(line[5:].strip())
                    except ValueError:
                        pass
                elif line.startswith("FAGE:"):
                    try:
                        status["full_scan_age_days"] = int(line[5:].strip())
                    except ValueError:
                        pass
                elif line.startswith("SCR:"):
                    val = line[4:].strip().lower()
                    if val in ("true", "false"):
                        status["script_scanning_enabled"] = (val == "false")
                elif line.startswith("MAPS:"):
                    val = line[5:].strip().lower()
                    if val in ("true", "false"):
                        status["block_at_first_seen_enabled"] = (val == "false")
        else:
            status["live_query_error"] = _extract_ps_error(res)
    except Exception as e:
        status["live_query_error"] = str(e)
        logger.debug(f"Failed to query live Defender status: {e}")

    if not status["live_query_ok"]:
        # Honest fallback from registry policy keys when CIM is blocked/unavailable
        if status["policy_disable_rtp"]:
            status["realtime_protection_enabled"] = False
        if status["policy_force_passive"]:
            status["am_running_mode"] = _AM_MODE_PASSIVE
        else:
            try:
                import winreg
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _DEFENDER_RTP, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
                    val, _ = winreg.QueryValueEx(k, "DisableRealtimeMonitoring")
                    if int(val) == 1:
                        status["realtime_protection_enabled"] = False
            except OSError:
                pass

    return status


def evaluate_defender_sync_state(
    desired_mode: str,
    live: Dict[str, Any],
    *,
    is_admin: Optional[bool] = None,
    last_error: str = "",
) -> Tuple[str, str, str]:
    """
    Pure evaluator returning (actual_effective_mode, sync_state, guidance).
    Strictly reflects real OS state — never claims Passive or Disabled when RTP is still ON.
    """
    admin = _is_admin() if is_admin is None else bool(is_admin)
    am = str(live.get("am_running_mode") or _AM_MODE_UNKNOWN)
    rt = bool(live.get("realtime_protection_enabled", True))
    bm = bool(live.get("behavior_monitor_enabled", True))
    tp = bool(live.get("tamper_protection_active", False))
    tp_src = int(live.get("tamper_protection_source", 0) or 0)
    policy_passive = bool(live.get("policy_force_passive", False))
    live_ok = bool(live.get("live_query_ok", True))

    if am == _AM_MODE_PASSIVE:
        actual_mode = DEFENDER_MODE_PASSIVE
    elif not rt and not bm:
        actual_mode = DEFENDER_MODE_DISABLED
    elif not rt:
        actual_mode = "passive_rtp_off" if policy_passive else "rtp_off"
    elif rt and am in (_AM_MODE_NORMAL, _AM_MODE_EDR):
        actual_mode = DEFENDER_MODE_ACTIVE
    else:
        actual_mode = "unknown"

    tp_hint = (
        " (managed by Intune/MDM policy)"
        if tp_src == 2
        else " — open Windows Security → Virus & threat protection → Manage settings and turn Tamper Protection Off."
    )

    if not live_ok and live.get("live_query_error"):
        return (
            actual_mode,
            SYNC_UNKNOWN,
            f"Live Defender CIM query unavailable ({live.get('live_query_error')}); showing registry policy snapshot.",
        )

    if desired_mode == DEFENDER_MODE_PASSIVE:
        if am == _AM_MODE_PASSIVE:
            return (
                actual_mode,
                SYNC_SYNCED,
                "Windows Defender is running in true Passive Mode alongside Crazy Alchemy.",
            )
        if not rt:
            if policy_passive:
                return (
                    actual_mode,
                    SYNC_ACTIVE_RTP_OFF_PASSIVE_PENDING,
                    "Defender Real-Time Protection is OFF (zero duplicate file hooks) and ForceDefenderPassiveMode policy is set. "
                    "Windows 11 keeps AMRunningMode as 'Normal' until restart or Microsoft Security Center (MVI) AV registration.",
                )
            return (
                actual_mode,
                SYNC_PARTIAL,
                "Defender Real-Time Protection is OFF, but ForceDefenderPassiveMode policy is not set yet.",
            )
        if tp:
            return (
                actual_mode,
                SYNC_PENDING_TAMPER_PROTECTION,
                f"Passive Mode is queued (auto-apply armed). Windows Tamper Protection is ON{tp_hint}",
            )
        if not admin:
            return (
                actual_mode,
                SYNC_REQUIRES_ADMIN,
                "Run Crazy Alchemy as Administrator to apply Passive Mode policies and Set-MpPreference.",
            )
        detail = f" ({last_error})" if last_error else ""
        return (
            actual_mode,
            SYNC_PENDING_SERVICE_REFRESH,
            f"Passive Mode policies were written{detail}, but Defender Real-Time Protection still reports ON. Try 'Verify / Apply' or reboot.",
        )

    if desired_mode == DEFENDER_MODE_DISABLED:
        if not rt and not bm:
            return (
                actual_mode,
                SYNC_SYNCED,
                "Windows Defender Real-Time and Behavior Monitoring are OFF; Crazy Alchemy is your primary shield.",
            )
        if not rt and bm:
            return (
                actual_mode,
                SYNC_PARTIAL,
                "Real-Time Protection is OFF, but Behavior Monitoring is still reported ON by Windows Defender.",
            )
        if tp:
            return (
                actual_mode,
                SYNC_PENDING_TAMPER_PROTECTION,
                f"Disablement is queued (auto-apply armed). Windows Tamper Protection is ON{tp_hint}",
            )
        if not admin:
            return (
                actual_mode,
                SYNC_REQUIRES_ADMIN,
                "Run Crazy Alchemy as Administrator to disable Windows Defender policies.",
            )
        detail = f" ({last_error})" if last_error else ""
        return (
            actual_mode,
            SYNC_PENDING_SERVICE_REFRESH,
            f"Disablement could not turn off Real-Time Protection{detail}. Verify Tamper Protection is Off or reboot.",
        )

    # desired_mode == DEFENDER_MODE_ACTIVE
    if rt and am in (_AM_MODE_NORMAL, _AM_MODE_EDR, _AM_MODE_UNKNOWN):
        return (
            actual_mode,
            SYNC_SYNCED,
            "Both Crazy Alchemy and Windows Defender Real-Time Shields are active with mutual exclusions.",
        )
    if tp and not rt:
        return (
            actual_mode,
            SYNC_MANUAL_ENABLE_REQUIRED,
            "Defender Real-Time Protection is currently OFF while Tamper Protection is ON. Turn Real-Time Protection back On in Windows Security.",
        )
    if not admin and not rt:
        return (
            actual_mode,
            SYNC_REQUIRES_ADMIN,
            "Run Crazy Alchemy as Administrator (or enable Real-Time Protection in Windows Security) for Co-Active mode.",
        )
    if am == _AM_MODE_PASSIVE:
        return (
            actual_mode,
            SYNC_PENDING_SERVICE_REFRESH,
            "Passive policy was cleared; restart Windows so Defender transitions back from Passive to Normal mode.",
        )
    detail = f" ({last_error})" if last_error else ""
    return (
        actual_mode,
        SYNC_DRIFT,
        f"Co-Active mode expects Defender Real-Time Protection ON, but it currently reports OFF{detail}.",
    )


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
    AttackSurfaceReductionOnlyExclusions so Exploit Guard ASR rules do not block
    CrazyAlchemy.exe.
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


def verify_defender_exclusions(
    extra_paths: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    """Reads actual Defender policy/preference exclusions and reports what is present vs missing."""
    expected_paths, expected_procs = get_crazy_alchemy_exclusion_targets(extra_paths=extra_paths)
    if sys.platform != "win32":
        return {
            "verified": True,
            "expected_paths": expected_paths,
            "expected_procs": expected_procs,
            "missing_paths": [],
            "missing_procs": [],
            "error": "",
        }

    found_paths = set()
    found_procs = set()
    err = ""

    # 1. Registry Policy Exclusions
    try:
        import winreg
        for sub, target_set in ((r"\Paths", found_paths), (r"\Processes", found_procs)):
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    _POLICY_EXCLUSIONS + sub,
                    0,
                    winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                ) as k:
                    idx = 0
                    while True:
                        try:
                            name, _, _ = winreg.EnumValue(k, idx)
                            target_set.add(os.path.normcase(os.path.normpath(name)) if sub == r"\Paths" else str(name).lower())
                            idx += 1
                        except OSError:
                            break
            except OSError:
                pass
    except Exception:
        pass

    # 2. Live MpPreference Exclusions (readable when elevated)
    ps_code = (
        "try { "
        "$p = Get-MpPreference -ErrorAction Stop; "
        "foreach ($x in ($p.ExclusionPath | Where-Object { $_ })) { Write-Output ('EP:' + $x) }; "
        "foreach ($x in ($p.ExclusionProcess | Where-Object { $_ })) { Write-Output ('EPR:' + $x) }; "
        "} catch { Write-Output ('ERR:' + $_.Exception.Message); exit 1 }"
    )
    res = _run_ps_command(ps_code, timeout=6)
    if res.returncode == 0:
        for line in (res.stdout or "").splitlines():
            s = line.strip()
            if s.startswith("EP:"):
                found_paths.add(os.path.normcase(os.path.normpath(s[3:].strip())))
            elif s.startswith("EPR:"):
                found_procs.add(s[4:].strip().lower())
    else:
        err = _extract_ps_error(res)

    missing_paths = [p for p in expected_paths if os.path.normcase(os.path.normpath(p)) not in found_paths]
    missing_procs = [p for p in expected_procs if p.lower() not in found_procs]
    return {
        "verified": (len(missing_paths) == 0 and len(missing_procs) == 0 and not (err and not found_paths)),
        "expected_paths": expected_paths,
        "expected_procs": expected_procs,
        "missing_paths": missing_paths,
        "missing_procs": missing_procs,
        "error": err,
    }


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

    reg_ok = False
    try:
        import winreg
        path_vals = {p: "0" for p in paths}
        proc_vals = {pr: "0" for pr in procs}
        ok1, _, _ = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_EXCLUSIONS + r"\Paths", path_vals)
        ok2, _, _ = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_EXCLUSIONS + r"\Processes", proc_vals)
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
        batch_cmd = (
            "try { "
            f"Add-MpPreference {' '.join(batch_parts)} -ErrorAction Stop; "
            "Write-Output 'OK' "
            "} catch { Write-Output ('ERR:' + $_.Exception.Message); exit 1 }"
        )
        res = _run_ps_command(batch_cmd, timeout=12)
        ps_ok = (res.returncode == 0 and "OK" in (res.stdout or ""))
        if not ps_ok:
            logger.debug(f"Add-MpPreference notice: {_extract_ps_error(res)}")

    return reg_ok or ps_ok


def parse_defender_event_xml(xml_text: str) -> List[Dict[str, Any]]:
    """
    Safely parses XML output from `wevtutil qe "Microsoft-Windows-Windows Defender/Operational" /f:xml`.
    Accepts either a single `<Event>` or concatenated `<Event>...</Event>` documents.
    """
    if not xml_text or "<Event" not in xml_text:
        return []
    cleaned = xml_text.strip()
    wrapped = cleaned if cleaned.startswith("<Events") else f"<Events>{cleaned}</Events>"
    try:
        root = ET.fromstring(wrapped)
    except ET.ParseError:
        return []

    def _strip_ns(tag: str) -> str:
        return tag.split("}", 1)[-1] if "}" in tag else tag

    events: List[Dict[str, Any]] = []
    for ev_el in root:
        if _strip_ns(ev_el.tag) != "Event":
            continue
        record: Dict[str, Any] = {
            "event_id": 0,
            "record_id": 0,
            "time_created": "",
            "level": 4,
            "data": {},
        }
        for child in ev_el:
            cname = _strip_ns(child.tag)
            if cname == "System":
                for sc in child:
                    sname = _strip_ns(sc.tag)
                    if sname == "EventID" and sc.text:
                        try:
                            record["event_id"] = int(sc.text.strip())
                        except ValueError:
                            pass
                    elif sname == "EventRecordID" and sc.text:
                        try:
                            record["record_id"] = int(sc.text.strip())
                        except ValueError:
                            pass
                    elif sname == "Level" and sc.text:
                        try:
                            record["level"] = int(sc.text.strip())
                        except ValueError:
                            pass
                    elif sname == "TimeCreated":
                        record["time_created"] = str(sc.attrib.get("SystemTime") or "")
            elif cname == "EventData":
                data_map: Dict[str, str] = {}
                for dc in child:
                    if _strip_ns(dc.tag) == "Data":
                        key = str(dc.attrib.get("Name") or f"field_{len(data_map)}")
                        data_map[key] = (dc.text or "").strip()
                record["data"] = data_map
        if record["event_id"] > 0:
            events.append(record)
    events.sort(key=lambda r: (r["record_id"], r["time_created"]))
    return events


def _is_suite_related_path_or_setting(text: str) -> bool:
    low = (text or "").lower()
    return any(tok in low for tok in ("crazyalchemy", "crazy alchemy", "vitorius", "forcedefenderpassivemode"))


def _compute_file_sha256_safe(path_str: str) -> str:
    try:
        p = Path(path_str)
        if not p.is_file() or p.stat().st_size > 100 * 1024 * 1024:
            return ""
        h = hashlib.sha256()
        with open(p, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest().lower()
    except Exception:
        return ""


class WindowsDefenderManager:
    r"""
    Manages Windows Defender Antivirus state, honest coexistence verification,
    Tamper-Protection transition auto-apply, secondary passive quick scans, and
    Operational Event Log correlation with Crazy Alchemy's main security suite.
    """

    def __init__(
        self,
        fw_logger: Optional[FirewallLogger] = None,
        defer_os_sync: bool = False,
        aegismind_engine: Optional[Any] = None,
        enterprise_audit: Optional[Any] = None,
        fleet_manager: Optional[Any] = None,
        status_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
        state_path: Optional[Path] = None,
    ):
        self.fw_logger = fw_logger or FirewallLogger()
        self.aegismind_engine = aegismind_engine
        self.enterprise_audit = enterprise_audit
        self.fleet_manager = fleet_manager
        self.status_callback = status_callback

        if state_path is not None:
            self._state_path = Path(state_path)
        else:
            try:
                from backend.paths import get_runtime_data_dir
                self._state_path = get_runtime_data_dir() / "defender_correlation_state.json"
            except Exception:
                self._state_path = Path("data") / "defender_correlation_state.json"

        self._lock = threading.RLock()
        self._current_mode = DEFENDER_MODE_PASSIVE
        self._last_apply_ts = 0.0
        self._last_apply_result: Dict[str, Any] = {}
        self._last_error = ""
        self._exclusions_info: Dict[str, Any] = {"verified": False, "missing_paths": [], "missing_procs": []}
        self._scan_in_progress = False
        self._last_scan_result: Dict[str, Any] = {}

        # Event Log correlation state
        self._last_record_id = 0
        self._events_correlated = 0
        self._threats_detected = 0
        self._remediation_failures = 0
        self._tamper_blocks_seen = 0
        self._recent_events: List[Dict[str, Any]] = []
        self._seen_record_ids: List[int] = []
        self._load_correlation_state()

        # Background monitor / Tamper Protection watcher
        self._monitor_running = False
        self._monitor_stop = threading.Event()
        self._monitor_thread: Optional[threading.Thread] = None
        self._last_async_status_refresh = 0.0
        self._async_status_in_flight = False

        # Honest live state cache (never optimistically assumes Passive/Disabled succeeded)
        self._live_state: Dict[str, Any] = {
            "mode": DEFENDER_MODE_PASSIVE,
            "desired_mode": DEFENDER_MODE_PASSIVE,
            "actual_effective_mode": "unknown",
            "sync_state": SYNC_UNKNOWN,
            "guidance": "Checking live Windows Defender state...",
            "realtime_monitoring": True,
            "behavior_monitoring": True,
            "ioav_protection": False,
            "script_scanning": True,
            "block_at_first_seen": True,
            "limited_periodic_scanning": False,
            "antispyware_disabled": False,
            "passive_mode": False,
            "tamper_protection_active": False,
            "tamper_protection_source": 0,
            "am_running_mode": _AM_MODE_UNKNOWN,
            "signatures_out_of_date": False,
            "signature_version": "",
            "engine_version": "",
            "quick_scan_age_days": -1,
            "full_scan_age_days": -1,
            "mutual_exclusions_configured": False,
            "exclusions_verified": False,
            "missing_exclusions_count": 0,
            "last_error": "",
        }
        # Back-compat alias used by older callers/tests
        self._simulated_state = self._live_state

        clean_stale_tampering_keys()
        self._query_initial_status(defer_live_query=defer_os_sync)

    def attach_correlations(
        self,
        *,
        aegismind_engine: Optional[Any] = None,
        enterprise_audit: Optional[Any] = None,
        fleet_manager: Optional[Any] = None,
        status_callback: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> None:
        """Connects WindowsDefenderManager to AegisMind, Enterprise Audit, Fleet, and UI callbacks."""
        with self._lock:
            if aegismind_engine is not None:
                self.aegismind_engine = aegismind_engine
            if enterprise_audit is not None:
                self.enterprise_audit = enterprise_audit
            if fleet_manager is not None:
                self.fleet_manager = fleet_manager
            if status_callback is not None:
                self.status_callback = status_callback

    def _load_correlation_state(self) -> None:
        try:
            if not self._state_path.exists():
                return
            data = json.loads(self._state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._last_record_id = int(data.get("last_record_id", 0) or 0)
                self._events_correlated = int(data.get("events_correlated", 0) or 0)
                self._threats_detected = int(data.get("threats_detected", 0) or 0)
                self._remediation_failures = int(data.get("remediation_failures", 0) or 0)
                self._tamper_blocks_seen = int(data.get("tamper_blocks_seen", 0) or 0)
                recent = data.get("recent_events")
                if isinstance(recent, list):
                    self._recent_events = recent[:25]
        except Exception:
            pass

    def _save_correlation_state(self) -> None:
        try:
            self._state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self._state_path.with_name(f"{self._state_path.name}.tmp")
            payload = {
                "last_record_id": self._last_record_id,
                "events_correlated": self._events_correlated,
                "threats_detected": self._threats_detected,
                "remediation_failures": self._remediation_failures,
                "tamper_blocks_seen": self._tamper_blocks_seen,
                "recent_events": self._recent_events[:25],
            }
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(tmp, self._state_path)
        except Exception as exc:
            logger.debug(f"Could not save Defender correlation state: {exc}")

    def _query_initial_status(self, defer_live_query: bool = False):
        """Reads fast registry state immediately and optionally defers PowerShell query."""
        if sys.platform != "win32":
            return
        reg_tp, reg_src = _read_tamper_protection_registry()
        with self._lock:
            if reg_tp is not None:
                self._live_state["tamper_protection_active"] = reg_tp
            if reg_src is not None:
                self._live_state["tamper_protection_source"] = reg_src
        if not defer_live_query:
            self.get_live_status()

    def _absorb_live_status(self, live: Dict[str, Any], *, error_override: Optional[str] = None) -> Dict[str, Any]:
        """Merges live Defender OS telemetry with desired_mode and computes honest sync_state."""
        with self._lock:
            desired = self._current_mode
            err_msg = self._last_error if error_override is None else error_override
            self._last_error = err_msg
            actual_mode, sync_state, guidance = evaluate_defender_sync_state(desired, live, last_error=err_msg)
            self._live_state["desired_mode"] = desired
            self._live_state["mode"] = desired
            self._live_state["actual_effective_mode"] = actual_mode
            self._live_state["sync_state"] = sync_state
            self._live_state["guidance"] = guidance
            self._live_state["tamper_protection_active"] = bool(live.get("tamper_protection_active", False))
            self._live_state["tamper_protection_source"] = int(live.get("tamper_protection_source", 0) or 0)
            self._live_state["am_running_mode"] = str(live.get("am_running_mode", _AM_MODE_UNKNOWN))
            self._live_state["realtime_monitoring"] = bool(live.get("realtime_protection_enabled", True))
            self._live_state["behavior_monitoring"] = bool(live.get("behavior_monitor_enabled", True))
            self._live_state["ioav_protection"] = bool(live.get("ioav_protection_enabled", False))
            self._live_state["script_scanning"] = bool(live.get("script_scanning_enabled", True))
            self._live_state["block_at_first_seen"] = bool(live.get("block_at_first_seen_enabled", True))
            self._live_state["antispyware_disabled"] = not bool(live.get("antispyware_enabled", True))
            self._live_state["passive_mode"] = (live.get("am_running_mode") == _AM_MODE_PASSIVE)
            self._live_state["limited_periodic_scanning"] = (
                desired == DEFENDER_MODE_PASSIVE and not bool(live.get("realtime_protection_enabled", True))
            )
            self._live_state["signatures_out_of_date"] = bool(live.get("signatures_out_of_date", False))
            self._live_state["signature_version"] = str(live.get("signature_version", "") or "")
            self._live_state["engine_version"] = str(live.get("engine_version", "") or "")
            self._live_state["quick_scan_age_days"] = int(live.get("quick_scan_age_days", -1))
            self._live_state["full_scan_age_days"] = int(live.get("full_scan_age_days", -1))
            self._live_state["last_error"] = err_msg
            return dict(self._live_state)

    def _emit_status_callback(self) -> None:
        cb = self.status_callback
        if cb is not None:
            try:
                cb(self.get_correlation_snapshot())
            except Exception:
                pass

    def initialize_startup_coexistence(self, preferred_mode: str = DEFENDER_MODE_PASSIVE):
        """
        Executed on application startup.
        Cleans stale tampering keys, sets desired_mode, and reconciles mutual exclusions
        and Defender policy in a background thread so GUI launch stays instant.
        """
        if preferred_mode not in ALLOWED_DEFENDER_MODES:
            preferred_mode = DEFENDER_MODE_PASSIVE
        logger.info(f"Initializing Crazy Alchemy Defender coexistence subsystem (desired mode: '{preferred_mode}')...")
        clean_stale_tampering_keys()
        with self._lock:
            self._current_mode = preferred_mode
            self._live_state["mode"] = preferred_mode
            self._live_state["desired_mode"] = preferred_mode

        def _apply_startup():
            try:
                self.set_defender_mode(preferred_mode, verify=True, log_change=False)
                self.correlate_events_once()
            except Exception as e:
                logger.debug(f"Startup Defender coexistence apply notice: {e}")

        threading.Thread(target=_apply_startup, daemon=True, name="defender-startup-sync").start()

    def start_monitoring(self, poll_interval: float = 30.0) -> None:
        """Starts background Tamper Protection auto-apply watcher and Event Log correlator."""
        with self._lock:
            if self._monitor_running:
                return
            self._monitor_running = True
            self._monitor_stop.clear()
            interval = max(10.0, float(poll_interval or 30.0))
            self._monitor_thread = threading.Thread(
                target=self._monitor_loop,
                args=(interval,),
                daemon=True,
                name="defender-correlator",
            )
            self._monitor_thread.start()
        logger.info("Windows Defender correlator & Tamper-Protection watcher started.")

    def stop(self) -> None:
        """Stops the background Defender watcher cleanly."""
        with self._lock:
            if not self._monitor_running:
                return
            self._monitor_running = False
            t = self._monitor_thread
            self._monitor_thread = None
        self._monitor_stop.set()
        if t and t.is_alive():
            try:
                t.join(timeout=2.5)
            except Exception:
                pass
        logger.info("Windows Defender correlator stopped.")

    def is_running(self) -> bool:
        with self._lock:
            return self._monitor_running

    def _monitor_loop(self, interval: float) -> None:
        while not self._monitor_stop.wait(interval):
            try:
                self._check_tamper_auto_apply()
                self.correlate_events_once()
            except Exception as exc:
                logger.debug(f"Defender monitor loop notice: {exc}")

    def _check_tamper_auto_apply(self) -> bool:
        """
        Cheap registry-only check: when the user toggles Tamper Protection Off
        while a mode change is pending (`pending_tamper_protection`), automatically
        enforces the desired mode and verifies live status.
        """
        with self._lock:
            desired = self._current_mode
            sync_state = self._live_state.get("sync_state")
        if desired not in (DEFENDER_MODE_PASSIVE, DEFENDER_MODE_DISABLED):
            return False
        if sync_state != SYNC_PENDING_TAMPER_PROTECTION:
            return False

        reg_tp, _ = _read_tamper_protection_registry()
        if reg_tp is False:
            logger.info(f"Tamper Protection turned OFF — auto-applying pending Defender mode '{desired}'...")
            ok = self.set_defender_mode(desired, verify=True)
            self.fw_logger.log_event(
                "defender_auto_enforced",
                "info" if ok else "warning",
                f"Tamper Protection turned Off; Crazy Alchemy auto-applied Defender mode '{desired}' (verified={ok}).",
            )
            self._emit_status_callback()
            return ok
        return False

    def _apply_mode_os(self, mode: str) -> Tuple[bool, str]:
        if mode == DEFENDER_MODE_DISABLED:
            return self._apply_disabled_mode_os()
        if mode == DEFENDER_MODE_PASSIVE:
            return self._apply_passive_mode_os()
        if mode == DEFENDER_MODE_ACTIVE:
            return self._apply_active_mode_os()
        return False, f"Unknown mode: {mode}"

    def get_status(self) -> Dict[str, Any]:
        """Returns current honest Defender state non-blockingly, refreshing OS telemetry asynchronously."""
        if sys.platform == "win32":
            reg_tp, reg_src = _read_tamper_protection_registry()
            if reg_tp is not None:
                with self._lock:
                    prev_tp = self._live_state.get("tamper_protection_active")
                    self._live_state["tamper_protection_active"] = reg_tp
                    if reg_src is not None:
                        self._live_state["tamper_protection_source"] = reg_src
                    if prev_tp is True and reg_tp is False and self._live_state.get("sync_state") == SYNC_PENDING_TAMPER_PROTECTION:
                        # Trigger immediate async auto-apply check when UI observes TP flip off
                        threading.Thread(target=self._check_tamper_auto_apply, daemon=True, name="defender-tp-autoapply").start()

        now = time.time()
        should_spawn = False
        with self._lock:
            last_refresh = self._last_async_status_refresh
            in_flight = self._async_status_in_flight
            if not in_flight and (now - last_refresh) >= 60.0:
                self._last_async_status_refresh = now
                self._async_status_in_flight = True
                should_spawn = True
            snap = dict(self._live_state)
            snap["events_correlated"] = self._events_correlated
            snap["threats_detected"] = self._threats_detected
            snap["remediation_failures"] = self._remediation_failures
            snap["tamper_blocks_seen"] = self._tamper_blocks_seen
            snap["scan_in_progress"] = self._scan_in_progress
        if should_spawn:
            threading.Thread(target=self._refresh_live_status_bg, daemon=True, name="defender-status-bg").start()
        return snap

    def _refresh_live_status_bg(self):
        try:
            self.get_live_status()
        except Exception:
            pass
        finally:
            with self._lock:
                self._async_status_in_flight = False

    def get_live_status(self) -> Dict[str, Any]:
        """Queries and returns live OS-level Windows Defender status, updating honest sync_state."""
        live = get_live_defender_status()
        merged = self._absorb_live_status(live)
        live["desired_mode"] = merged["desired_mode"]
        live["actual_effective_mode"] = merged["actual_effective_mode"]
        live["sync_state"] = merged["sync_state"]
        live["guidance"] = merged["guidance"]
        live["exclusions_verified"] = merged["exclusions_verified"]
        live["missing_exclusions_count"] = merged["missing_exclusions_count"]
        return live

    def get_last_apply_result(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._last_apply_result)

    def get_correlation_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                **dict(self._live_state),
                "events_correlated": self._events_correlated,
                "threats_detected": self._threats_detected,
                "remediation_failures": self._remediation_failures,
                "tamper_blocks_seen": self._tamper_blocks_seen,
                "last_record_id": self._last_record_id,
                "monitor_running": self._monitor_running,
                "scan_in_progress": self._scan_in_progress,
                "recent_events": list(self._recent_events[:15]),
            }

    def get_stats(self) -> Dict[str, Any]:
        """Structured summary consumed by AegisMind Advisor, Dashboards, and Plugins."""
        return self.get_correlation_snapshot()

    def set_defender_mode(self, mode: str, *, verify: bool = True, log_change: bool = True) -> bool:
        """
        Applies desired coexistence mode to Windows Defender and verifies the REAL OS state.
        Returns True only when the requested OS changes actually applied AND (when verify=True)
        match the live Defender state (including RTP-off passive pending note on Windows 11).
        """
        if mode not in ALLOWED_DEFENDER_MODES:
            logger.error(f"Invalid Windows Defender mode requested: {mode}")
            return False

        logger.info(f"Setting Windows Defender coexistence mode to: '{mode}'")
        with self._lock:
            self._current_mode = mode
            self._live_state["desired_mode"] = mode
            self._live_state["mode"] = mode
            self._last_apply_ts = time.time()

        applied, err_msg = self._apply_mode_os(mode)
        if applied and verify and sys.platform == "win32":
            # Give Defender service a brief moment to reflect Set-MpPreference changes
            time.sleep(0.8)

        live = get_live_defender_status()
        merged = self._absorb_live_status(live, error_override=err_msg)
        sync_state = merged["sync_state"]

        # Verify exclusions accurately (skip spamming PS when TP already blocked and non-admin)
        if sys.platform == "win32" and verify:
            excl = verify_defender_exclusions()
            with self._lock:
                self._exclusions_info = excl
                self._live_state["exclusions_verified"] = bool(excl.get("verified", False))
                self._live_state["missing_exclusions_count"] = (
                    len(excl.get("missing_paths") or []) + len(excl.get("missing_procs") or [])
                )
                merged["exclusions_verified"] = self._live_state["exclusions_verified"]
                merged["missing_exclusions_count"] = self._live_state["missing_exclusions_count"]

        verified_ok = sync_state in (SYNC_SYNCED, SYNC_ACTIVE_RTP_OFF_PASSIVE_PENDING)
        result = {
            "desired_mode": mode,
            "actual_effective_mode": merged["actual_effective_mode"],
            "applied": bool(applied),
            "verified": bool(verified_ok),
            "sync_state": sync_state,
            "am_running_mode": merged["am_running_mode"],
            "realtime_protection_enabled": merged["realtime_monitoring"],
            "behavior_monitor_enabled": merged["behavior_monitoring"],
            "tamper_protection_active": merged["tamper_protection_active"],
            "exclusions_verified": merged["exclusions_verified"],
            "missing_exclusions_count": merged["missing_exclusions_count"],
            "guidance": merged["guidance"],
            "last_error": err_msg,
        }
        with self._lock:
            self._last_apply_result = result

        if log_change:
            sev = "info" if verified_ok else "warning"
            self.fw_logger.log_event(
                "defender_mode_changed",
                sev,
                f"Windows Defender mode '{mode}': sync={sync_state}, AM={merged['am_running_mode']}, "
                f"RTP={'ON' if merged['realtime_monitoring'] else 'OFF'}, TP={'ON' if merged['tamper_protection_active'] else 'OFF'}",
                details=result,
            )

        self._emit_status_callback()
        return bool(applied and (verified_ok or not verify))

    def configure_mutual_exclusions(self, extra_paths: Optional[Sequence[str]] = None) -> bool:
        """
        Configures Crazy Alchemy paths, binaries, and Attack Surface Reduction (ASR)
        exclusions in Windows Defender and verifies them.
        """
        if sys.platform != "win32":
            return True
        ok = ensure_defender_app_exclusions(extra_paths=extra_paths)
        excl = verify_defender_exclusions(extra_paths=extra_paths)
        with self._lock:
            self._exclusions_info = excl
            self._live_state["mutual_exclusions_configured"] = ok
            self._live_state["exclusions_verified"] = bool(excl.get("verified", False))
            self._live_state["missing_exclusions_count"] = (
                len(excl.get("missing_paths") or []) + len(excl.get("missing_procs") or [])
            )
        return ok

    def run_secondary_quick_scan(self, callback: Optional[Callable[[bool, str], None]] = None) -> bool:
        """
        Triggers a genuine Windows Defender secondary Quick Scan (ideal in Passive Mode)
        via official MpCmdRun.exe (preferred) or Start-MpScan in a background thread.
        """
        with self._lock:
            if self._scan_in_progress:
                return False
            self._scan_in_progress = True

        def _worker():
            ok = False
            msg = ""
            try:
                if sys.platform != "win32":
                    ok = True
                    msg = "Secondary quick scan simulated (non-Windows host)."
                else:
                    mp_candidates = [
                        os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "Windows Defender", "MpCmdRun.exe"),
                        os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "Microsoft", "Windows Defender", "Platform"),
                    ]
                    mp_exe = mp_candidates[0] if os.path.isfile(mp_candidates[0]) else ""
                    if not mp_exe and os.path.isdir(mp_candidates[1]):
                        try:
                            subs = sorted(
                                [Path(mp_candidates[1]) / d / "MpCmdRun.exe" for d in os.listdir(mp_candidates[1])],
                                key=lambda p: p.parent.name,
                                reverse=True,
                            )
                            for c in subs:
                                if c.is_file():
                                    mp_exe = str(c)
                                    break
                        except Exception:
                            pass

                    if mp_exe:
                        res = subprocess.run(
                            [mp_exe, "-Scan", "-ScanType", "1"],
                            capture_output=True, text=True, encoding="utf-8", errors="replace",
                            timeout=600, creationflags=CREATE_NO_WINDOW,
                        )
                        if res.returncode == 0:
                            ok = True
                            msg = "Windows Defender secondary Quick Scan completed cleanly (no threats found)."
                        elif res.returncode == 2:
                            ok = True
                            msg = "Windows Defender secondary Quick Scan detected threat(s) — correlating events."
                        else:
                            msg = f"Defender Quick Scan returned code {res.returncode}: {(res.stdout or res.stderr).strip()[:200]}"
                    else:
                        res = _run_ps_command(
                            "try { Start-MpScan -ScanType QuickScan -ErrorAction Stop; Write-Output 'OK' } "
                            "catch { Write-Output ('ERR:' + $_.Exception.Message); exit 1 }",
                            timeout=600,
                        )
                        ok = (res.returncode == 0 and "OK" in (res.stdout or ""))
                        msg = (
                            "Windows Defender secondary Quick Scan completed."
                            if ok else f"Quick Scan failed: {_extract_ps_error(res)}"
                        )
            except Exception as exc:
                msg = f"Quick Scan error: {exc}"
            finally:
                with self._lock:
                    self._scan_in_progress = False
                    self._last_scan_result = {"ok": ok, "message": msg, "timestamp": time.time()}
                self.fw_logger.log_event("defender_secondary_scan", "info" if ok else "warning", msg)
                try:
                    self.correlate_events_once()
                    self.get_live_status()
                except Exception:
                    pass
                if callback:
                    try:
                        callback(ok, msg)
                    except Exception:
                        pass
                self._emit_status_callback()

        threading.Thread(target=_worker, daemon=True, name="defender-quick-scan").start()
        return True

    def _gpupdate_async(self):
        """Triggers gpupdate /force in a background process."""
        if sys.platform != "win32":
            return
        try:
            self._gpupdate_proc = subprocess.Popen(
                ["gpupdate.exe", "/force", "/wait:0"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
            )
        except Exception as e:
            logger.debug(f"gpupdate notice: {e}")

    def _apply_disabled_mode_os(self) -> Tuple[bool, str]:
        if sys.platform != "win32":
            return True, ""

        clean_stale_tampering_keys()
        tp = is_tamper_protection_enabled()
        with self._lock:
            self._live_state["tamper_protection_active"] = tp
        self.configure_mutual_exclusions()
        if tp:
            msg = "Tamper Protection is ON; skipped disablement policies to avoid Event 5013 blocks (mutual exclusions applied)."
            logger.info(msg)
            return False, msg

        reg_ok = False
        reg_changed = False
        reg_err = ""
        try:
            import winreg
            _, chg1, _ = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_ATP, ["ForceDefenderPassiveMode"])
            _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _DEFENDER_BASE, ["PassiveMode"])
            ok_rtp, chg3, err3 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_RTP, {
                "DisableRealtimeMonitoring": 1,
            })
            ok_rep, chg4, err4 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_REPORTING, {
                "DisableEnhancedNotifications": 1,
            })
            reg_ok = ok_rtp and ok_rep
            reg_changed = chg1 or chg3 or chg4
            reg_err = err3 or err4
        except Exception as e:
            reg_err = str(e)
            logger.debug(f"Disabled mode registry error: {e}")

        res = _run_ps_command(
            "try { "
            "Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $true "
            "-DisableIOAVProtection $true -DisableScriptScanning $true -DisableBlockAtFirstSeen $true "
            "-ErrorAction Stop; Write-Output 'OK' "
            "} catch { Write-Output ('ERR:' + $_.Exception.Message); exit 1 }",
            timeout=10,
        )
        ps_ok = (res.returncode == 0 and "OK" in (res.stdout or ""))
        ps_err = "" if ps_ok else _extract_ps_error(res)

        if reg_changed:
            self._gpupdate_async()
        return (reg_ok or ps_ok), (ps_err or reg_err)

    def _apply_passive_mode_os(self) -> Tuple[bool, str]:
        if sys.platform != "win32":
            return True, ""

        clean_stale_tampering_keys()
        tp = is_tamper_protection_enabled()
        with self._lock:
            self._live_state["tamper_protection_active"] = tp
        self.configure_mutual_exclusions()
        if tp:
            msg = "Tamper Protection is ON; skipped Passive Mode policies to avoid Event 5013 blocks (mutual exclusions applied)."
            logger.info(msg)
            return False, msg

        reg_ok = False
        reg_changed = False
        reg_err = ""
        try:
            import winreg
            ok_atp, chg1, err1 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_ATP, {
                "ForceDefenderPassiveMode": 1,
            })
            # Best-effort: client Windows 11 protects HKLM\SOFTWARE\Microsoft\Windows Defender via TrustedInstaller
            _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _DEFENDER_BASE, {"PassiveMode": 1})
            ok_rtp, chg3, err3 = _write_policy_registry_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_RTP, {
                "DisableRealtimeMonitoring": 1,
            })
            _, chg4, _ = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_REPORTING, [
                "DisableEnhancedNotifications",
            ])
            reg_ok = ok_atp and ok_rtp
            reg_changed = chg1 or chg3 or chg4
            reg_err = err1 or err3
        except Exception as e:
            reg_err = str(e)
            logger.debug(f"Passive mode registry error: {e}")

        res = _run_ps_command(
            "try { "
            "Set-MpPreference -DisableRealtimeMonitoring $true -DisableBehaviorMonitoring $false "
            "-DisableIOAVProtection $false -DisableScriptScanning $false -DisableBlockAtFirstSeen $false "
            "-ScanScheduleDay 0 -ScanScheduleQuickScanTime ([TimeSpan]::FromHours(3)) "
            "-ErrorAction Stop; Write-Output 'OK' "
            "} catch { Write-Output ('ERR:' + $_.Exception.Message); exit 1 }",
            timeout=10,
        )
        ps_ok = (res.returncode == 0 and "OK" in (res.stdout or ""))
        ps_err = "" if ps_ok else _extract_ps_error(res)

        if reg_changed:
            self._gpupdate_async()
        return (reg_ok or ps_ok), (ps_err or reg_err)

    def _apply_active_mode_os(self) -> Tuple[bool, str]:
        if sys.platform != "win32":
            return True, ""

        clean_stale_tampering_keys()
        reg_ok = False
        reg_changed = False
        reg_err = ""
        try:
            import winreg
            ok1, chg1, err1 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_RTP, [
                "DisableRealtimeMonitoring",
                "DisableBehaviorMonitoring",
                "DisableOnAccessProtection",
                "DisableScanOnRealtimeEnable",
                "DisableIOAVProtection",
                "DisableScriptScanning",
            ])
            ok2, chg2, err2 = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_ATP, ["ForceDefenderPassiveMode"])
            _, chg3, _ = _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _POLICY_REPORTING, ["DisableEnhancedNotifications"])
            _delete_policy_registry_values_tracked(winreg.HKEY_LOCAL_MACHINE, _DEFENDER_BASE, ["PassiveMode"])
            reg_ok = ok1 and ok2
            reg_changed = chg1 or chg2 or chg3
            reg_err = err1 or err2
        except Exception as e:
            reg_err = str(e)
            logger.debug(f"Active coexist mode registry error: {e}")

        tp = is_tamper_protection_enabled()
        with self._lock:
            self._live_state["tamper_protection_active"] = tp
        ps_ok = False
        ps_err = ""
        if not tp:
            res = _run_ps_command(
                "try { "
                "Set-MpPreference -DisableRealtimeMonitoring $false -DisableBehaviorMonitoring $false "
                "-DisableIOAVProtection $false -DisableScriptScanning $false -DisableBlockAtFirstSeen $false "
                "-ErrorAction Stop; Write-Output 'OK' "
                "} catch { Write-Output ('ERR:' + $_.Exception.Message); exit 1 }",
                timeout=10,
            )
            ps_ok = (res.returncode == 0 and "OK" in (res.stdout or ""))
            ps_err = "" if ps_ok else _extract_ps_error(res)

        excl_ok = self.configure_mutual_exclusions()
        if reg_changed:
            self._gpupdate_async()
        return (reg_ok or ps_ok or excl_ok), (ps_err or reg_err)

    # ── Operational Event Log Correlation ─────────────────────────────

    def correlate_events_once(self, max_events: int = 40) -> int:
        """
        Reads recent Windows Defender Operational events via `wevtutil.exe`, deduplicates
        by RecordId watermark, and forwards threats/failures/tampering/drift to
        fw_logger, AegisMind, Enterprise Audit, and Fleet HerdPulse.
        """
        if sys.platform != "win32":
            return 0
        id_clause = " or ".join(f"EventID={eid}" for eid in _CORRELATED_EVENT_IDS)
        with self._lock:
            min_rec = self._last_record_id
        if min_rec > 0:
            xpath = f"*[System[({id_clause}) and EventRecordID>{min_rec}]]"
        else:
            xpath = f"*[System[({id_clause})]]"

        try:
            res = subprocess.run(
                ["wevtutil.exe", "qe", DEFENDER_EVENT_CHANNEL, f"/q:{xpath}", "/f:xml", f"/c:{int(max_events)}", "/rd:true"],
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=8, creationflags=CREATE_NO_WINDOW,
            )
            if res.returncode != 0 or not res.stdout:
                return 0
        except Exception as exc:
            logger.debug(f"Defender event log query notice: {exc}")
            return 0

        events = parse_defender_event_xml(res.stdout)
        if not events:
            return 0

        processed = 0
        # On first baseline read, record watermark and process only high-value threats/failures
        is_first_baseline = (min_rec == 0)
        for ev in events:
            rid = int(ev.get("record_id") or 0)
            if rid <= min_rec and min_rec > 0:
                continue
            eid = int(ev.get("event_id") or 0)
            if is_first_baseline and eid not in (1116, 1117, 1118, 1119, 5013):
                with self._lock:
                    if rid > self._last_record_id:
                        self._last_record_id = rid
                continue
            if self._ingest_defender_event(ev):
                processed += 1
            with self._lock:
                if rid > self._last_record_id:
                    self._last_record_id = rid
        self._save_correlation_state()
        return processed

    def _ingest_defender_event(self, ev: Dict[str, Any]) -> bool:
        eid = int(ev.get("event_id") or 0)
        rid = int(ev.get("record_id") or 0)
        data = ev.get("data") or {}
        ts_str = str(ev.get("time_created") or "")

        threat_name = data.get("Threat Name") or data.get("ThreatName") or ""
        sev_name = (data.get("Severity Name") or data.get("SeverityName") or "").lower()
        target_path = data.get("Path") or data.get("ResourcePath") or ""
        proc_name = data.get("Process Name") or data.get("ProcessName") or ""
        action_name = data.get("Action Name") or data.get("ActionName") or ""
        err_desc = data.get("Error Description") or data.get("ErrorDescription") or ""
        old_val = data.get("Old Value") or ""
        new_val = data.get("New Value") or ""

        # Suppress self-inflicted benign notifications for Crazy Alchemy's own policy/exclusion writes
        if eid == 5007:
            if (time.time() - self._last_apply_ts) < 15.0 or _is_suite_related_path_or_setting(old_val + " " + new_val):
                return False

        summary = ""
        event_type = ""
        severity = "info"
        phase = "P2_PAYLOAD_MUTATION"
        weight = 0.65
        confirmed = False
        inc_type = ""

        if eid == 1116:
            event_type = "defender_threat_detected"
            severity = "critical" if sev_name in ("severe", "high", "") else "warning"
            summary = f"Windows Defender detected {threat_name or 'threat'} on {target_path or proc_name or 'host'}"
            weight = 0.88 if severity == "critical" else 0.70
            confirmed = True
            inc_type = "DEFENDER_THREAT"
        elif eid == 1117:
            event_type = "defender_threat_remediated"
            severity = "info"
            summary = f"Windows Defender remediated {threat_name or 'threat'} ({action_name or 'cleaned'}): {target_path}"
            weight = 0.45
        elif eid in (1118, 1119):
            event_type = "defender_remediation_failed"
            severity = "critical"
            summary = f"Windows Defender FAILED to remediate {threat_name or 'threat'} on {target_path}: {err_desc}"
            weight = 0.94
            confirmed = True
            inc_type = "DEFENDER_REMEDIATION_FAILED"
        elif eid == 5001:
            event_type = "defender_rtp_disabled"
            with self._lock:
                desired = self._current_mode
            if desired == DEFENDER_MODE_ACTIVE:
                severity = "critical"
                summary = "Windows Defender Real-Time Protection was disabled unexpectedly while Co-Active mode is selected."
                phase = "P4_EVASION_MEMORY"
                weight = 0.76
                inc_type = "DEFENDER_DRIFT"
            else:
                severity = "info"
                summary = f"Windows Defender Real-Time Protection disabled (aligns with desired mode '{desired}')."
        elif eid == 5007:
            event_type = "defender_config_changed"
            severity = "warning"
            summary = f"Windows Defender setting changed: {old_val or '(unset)'} -> {new_val or '(unset)'}"
            phase = "P4_EVASION_MEMORY"
            weight = 0.55
            inc_type = "DEFENDER_CONFIG_DRIFT"
        elif eid == 5013:
            event_type = "defender_tamper_blocked"
            severity = "warning"
            summary = f"Windows Defender Tamper Protection blocked a change: {new_val or old_val or err_desc or 'protected setting'}"
            phase = "P4_EVASION_MEMORY"
            weight = 0.62
            inc_type = "DEFENDER_TAMPER_BLOCKED"
        elif eid in (1000, 1001, 1002):
            event_type = "defender_scan_event"
            severity = "info"
            lbl = {1000: "started", 1001: "finished", 1002: "stopped/cancelled"}[eid]
            summary = f"Windows Defender scan {lbl} (Event {eid})."
        else:
            return False

        rec_entry = {
            "record_id": rid,
            "event_id": eid,
            "time_created": ts_str,
            "severity": severity,
            "threat_name": threat_name,
            "path": target_path,
            "process_name": proc_name,
            "action": action_name,
            "summary": summary[:320],
        }
        with self._lock:
            self._events_correlated += 1
            if eid == 1116:
                self._threats_detected += 1
            elif eid in (1118, 1119):
                self._remediation_failures += 1
            elif eid == 5013:
                self._tamper_blocks_seen += 1
            self._recent_events.insert(0, rec_entry)
            if len(self._recent_events) > 25:
                self._recent_events.pop()

        if self.fw_logger and hasattr(self.fw_logger, "log_event"):
            self.fw_logger.log_event(event_type, severity, summary, details=rec_entry)

        # Fuse high-value detections/failures/tamper blocks into AegisMind
        if eid in (1116, 1118, 1119, 5013) or (eid == 5001 and inc_type == "DEFENDER_DRIFT"):
            if self.aegismind_engine is not None and hasattr(self.aegismind_engine, "ingest_external_signal"):
                try:
                    # Extract real local file path from Defender format (e.g. "file:_C:\...")
                    clean_fp = re.sub(r"^(?:file|containerfile):_?", "", target_path, flags=re.IGNORECASE).split("->")[0].strip()
                    self.aegismind_engine.ingest_external_signal(
                        source_engine="WindowsDefender",
                        signal_type=f"AV.DefenderEvent{eid}",
                        phase=phase,
                        weight=weight,
                        process_name=os.path.basename(proc_name) if proc_name else "WindowsDefender",
                        exe_path=proc_name if proc_name and os.path.isabs(proc_name) else "",
                        file_path=clean_fp if clean_fp and not _is_suite_related_path_or_setting(clean_fp) else "",
                        details=summary,
                        confirmed_malicious=confirmed,
                    )
                except Exception:
                    pass

        # Record incident into Enterprise Audit console
        if inc_type and self.enterprise_audit is not None and hasattr(self.enterprise_audit, "record_external_incident"):
            try:
                self.enterprise_audit.record_external_incident(
                    incident_key=f"defender:{eid}:{rid}",
                    incident_type=inc_type,
                    severity=severity,
                    risk_score=94 if eid in (1118, 1119) else (86 if eid == 1116 else 68),
                    process_name=os.path.basename(proc_name) if proc_name else "MsMpEng.exe",
                    file_path=target_path,
                    telemetry_vendor="WindowsDefender",
                    summary=summary,
                    details=rec_entry,
                )
            except Exception:
                pass

        # Share confirmed threat SHA-256 with Fleet HerdPulse if file still exists and isn't suite-owned
        if eid in (1116, 1118, 1119) and self.fleet_manager is not None and hasattr(self.fleet_manager, "report_ioc"):
            clean_fp = re.sub(r"^(?:file|containerfile):_?", "", target_path, flags=re.IGNORECASE).split("->")[0].strip()
            if clean_fp and os.path.isfile(clean_fp) and not _is_suite_related_path_or_setting(clean_fp):
                sha = _compute_file_sha256_safe(clean_fp)
                if sha:
                    try:
                        threading.Thread(
                            target=self.fleet_manager.report_ioc,
                            args=("sha256", sha, f"WindowsDefender:{threat_name or eid}", severity, True),
                            daemon=True,
                        ).start()
                    except Exception:
                        pass
        return True

    def propagate_setting(
        self,
        key: str,
        val: Any,
        fw_core=None,
        exploit_shield=None,
        profiles=None,
    ) -> bool:
        """
        Centrally propagates a setting modification directly to the Windows OS kernel
        to guarantee settings reflect in Windows without duplicate running processes.
        """
        logger.info(f"Propagating setting '{key}' = {val} down to Windows OS...")

        if key == "defender_coexistence_mode":
            return self.set_defender_mode(str(val))

        if key == "realtime_antivirus":
            pref_mode = profiles.get_setting("defender_coexistence_mode", DEFENDER_MODE_PASSIVE) if profiles else self._current_mode
            if val:
                return self.set_defender_mode(pref_mode)
            if pref_mode in (DEFENDER_MODE_PASSIVE, DEFENDER_MODE_DISABLED):
                return self.set_defender_mode(DEFENDER_MODE_ACTIVE)
            return True

        if key == "anti_exploit_enabled":
            if exploit_shield:
                if val:
                    from backend.network_safeguards import is_gaming_profile_active
                    prof_name = (
                        "Audit" if is_gaming_profile_active(profiles)
                        else (profiles.get_setting("anti_exploit_profile", "Recommended") if profiles else "Recommended")
                    )
                    exploit_shield.apply_hardening_profile(prof_name)
                    exploit_shield.start()
                else:
                    exploit_shield.stop()
            return True

        if key == "anti_exploit_profile":
            if exploit_shield:
                from backend.network_safeguards import is_gaming_profile_active
                eff_prof = "Audit" if is_gaming_profile_active(profiles) else str(val)
                exploit_shield.apply_hardening_profile(eff_prof)
            return True

        if key in {"block_icmp", "icmp_block"}:
            if fw_core:
                fw_core.block_icmp(bool(val))
            return True

        if key in {"start_with_system", "autostart"}:
            if profiles:
                profiles.set_autostart(bool(val))
            return True

        return True
