#!/usr/bin/env python3
"""
Vitorius Firewall Win - Main Executable Entry Point
Enterprise-Grade Windows 11 Firewall & Antivirus Security Suite
Created by Vitorius
License: MIT
"""

import sys
import os
import subprocess
from pathlib import Path
import logging

__version__ = '3.5.1'
__codename__ = 'LadyZi'
__author__ = 'Vitorius'
__license__ = 'MIT'
__title__ = 'Crazy Alchemy'
__full_title__ = 'Crazy Alchemy v3.5.1 LadyZi'

# Ensure project root is in sys.path
from backend.paths import get_resource_dir, ensure_seeded_data
PROJECT_DIR = get_resource_dir()
if str(PROJECT_DIR) not in sys.path:
    sys.path.insert(0, str(PROJECT_DIR))

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
    datefmt='%H:%M:%S'
)
logger = logging.getLogger('vitorius.win')

from backend.core_win import WindowsFirewallCore
from backend.antivirus import AntivirusEngine
from backend.antivirus_updater import SignatureUpdater
from backend.realtime_shield import RealtimeShield
from backend.monitor_win import WindowsNetworkMonitor
from backend.scanner_win import WindowsServiceAppScanner
from backend.profiles_win import WindowsProfileManager, FirewallLogger
from backend.honeypot import HoneypotManager
from backend.chainguard import ChainGuardEngine
from backend.appprint import AppPrintEngine
from backend.darkweb_monitor import DarkWebMonitor
from backend.email_shield import EmailClientShield
from backend.exploit_shield import ExploitShield
from backend.defender_manager import WindowsDefenderManager
from backend.elevation_win import (
    is_elevated, dispatch_elevated_bypass_task,
    register_elevation_bypass_task, clean_non_elevated_autostart_entries,
    unblock_directory_files
)
from backend.gui_ipc import try_forward_cli_to_running_instance


def check_and_request_elevation() -> bool:
    """
    If running on Windows without elevation:
    1. If a pre-authorized elevated Task Scheduler task exists, launch it directly
       with ZERO UAC prompts and exit immediately.
    2. Otherwise, request elevation ONCE via ShellExecuteW 'runas'.
    When running WITH elevation:
    - Automatically register/refresh the Task Scheduler bypass tasks so all
      subsequent launches and reboots execute silently with ZERO UAC prompts.
    """
    if sys.platform == "win32":
        if not is_elevated():
            if "--no-elevate" in sys.argv or os.environ.get("VFW_NO_ELEVATE") == "1":
                return False
            # Do not auto-elevate during help, version, uninstallation, update, or CLI panic
            if any(arg in sys.argv for arg in ["-h", "--help", "-v", "--version", "--uninstall", "-u", "--update", "--panic", "--unpanic"]):
                return False

            # Under Guest / Standard accounts when installed for All-Users Guest Lock:
            # launch silently in Protected Guest Mode (tray visible) without popping up a UAC prompt at logon.
            try:
                from backend.admin_auth import is_guest_or_restricted_session
                if is_guest_or_restricted_session():
                    logger.info("Guest/Standard session detected with All-Users protection active; launching without logon UAC prompt.")
                    return False
            except Exception:
                pass

            # If user wants minimized tray startup, check autostart task
            task_to_run = "CrazyAlchemyAutostart" if "--minimized" in sys.argv else "CrazyAlchemy"

            # Check if Task Scheduler bypass task exists and dispatch silently ONLY when
            # no dynamic path arguments like --scan would be lost by schtasks /run,
            # and skip re-checking when the native launcher already verified a miss.
            if (
                "--scan" not in sys.argv
                and os.environ.get("CRAZY_ALCHEMY_TASK_MISS") != "1"
                and dispatch_elevated_bypass_task(task_to_run, expected_dir=str(PROJECT_DIR))
            ):
                sys.exit(0)

            # Task not registered yet (or --scan needs arguments preserved): Request elevation ONCE
            try:
                import ctypes
                params = subprocess.list2cmdline([str(arg) for arg in sys.argv[1:]])
                script_path = str(Path(sys.argv[0]).resolve())
                arg_str = f'{subprocess.list2cmdline([script_path])} {params}'.strip()
                ret = ctypes.windll.shell32.ShellExecuteW(
                    None, "runas", sys.executable, arg_str, None, 1
                )
                if ret > 32:
                    sys.exit(0)
            except Exception as e:
                logger.debug(f"Elevation request notice: {e}")
        else:
            # Elevation task registration is deferred onto a background thread after GUI lock acquisition
            return False

    return False


def acquire_single_instance_mutex(mutex_name: str = "Local\\CrazyAlchemyWinMutex"):
    """Ensures only a single instance of Crazy Alchemy runs simultaneously per user session."""
    if sys.platform == "win32":
        try:
            import ctypes
            from ctypes import wintypes

            ERROR_ALREADY_EXISTS = 183
            ERROR_ACCESS_DENIED = 5
            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
            k32.CreateMutexW.restype = wintypes.HANDLE
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL

            handle = k32.CreateMutexW(None, True, mutex_name)
            last_error = ctypes.get_last_error()
            if last_error == ERROR_ALREADY_EXISTS:
                if handle:
                    k32.CloseHandle(handle)
                return False, None
            if last_error == ERROR_ACCESS_DENIED and not handle:
                # If access denied on Global namespace, retry with Local namespace
                handle = k32.CreateMutexW(None, True, "Local\\CrazyAlchemyWinMutex")
                if ctypes.get_last_error() == ERROR_ALREADY_EXISTS:
                    if handle:
                        k32.CloseHandle(handle)
                    return False, None
            return True, handle
        except Exception:
            return True, None
    return True, None


def main():
    if '--version' in sys.argv or '-v' in sys.argv:
        print(__full_title__)
        return 0

    # Handle in-place Update CLI request independently of GUI mutex
    if '--update' in sys.argv:
        from backend.updater import main as run_updater_cli
        upd_argv = [a for a in sys.argv[1:] if a != '--update']
        return int(run_updater_cli(upd_argv))

    # Handle Uninstallation CLI request (must run independently of GUI mutex and terminate running app)
    if '--uninstall' in sys.argv or '-u' in sys.argv or '--unpin-taskbar' in sys.argv or '--traces-only' in sys.argv:
        defer_dir = '--defer-dir-delete' in sys.argv
        traces_only = ('--traces-only' in sys.argv or '--unpin-taskbar' in sys.argv)
        uninst_target = None
        for _a in sys.argv[1:]:
            if not _a.startswith('-') and _a.lower() not in ('/quiet',):
                uninst_target = Path(_a)
                break
        try:
            from backend.uninstaller import run_uninstallation
            run_uninstallation(target_dir=uninst_target, defer_dir_delete=defer_dir, traces_only=traces_only)
        except ImportError:
            try:
                from setup_win import run_uninstallation
            except ImportError:
                from build.setup_win import run_uninstallation
            run_uninstallation(target_dir=uninst_target)
        return 0

    # Handle Windows Service command line flags first (must run independently of GUI mutex)
    if len(sys.argv) > 1 and sys.argv[1].startswith("--service"):
        from service.vitorius_service import handle_service_cli
        handle_service_cli()
        return 0

    # Handle offline reboot scanner (and lightweight --init-only seed hook for installers)
    if '--offline-scan' in sys.argv:
        if '--init-only' in sys.argv:
            ensure_seeded_data()
            return 0
        from backend.offline_scanner import run_offline_scan_cli
        return run_offline_scan_cli()

    # Handle quick command-line unpanic (should execute even if GUI instance is running)
    if '--unpanic' in sys.argv or '--disable-panic' in sys.argv:
        core = WindowsFirewallCore()
        print("Disabling Windows panic mode...")
        if core.disable_panic_mode():
            print("✓ Panic mode disabled. Windows network traffic restored.")
            FirewallLogger().log_event('panic_off', 'info', 'Panic mode disabled via CLI')
            return 0
        else:
            print("✗ Failed to disable panic mode (verify Administrator elevation).")
            return 1

    # Handle quick command-line panic (should execute even if GUI instance is running)
    if '--panic' in sys.argv or '--enable-panic' in sys.argv:
        core = WindowsFirewallCore()
        print("Enabling Windows panic mode...")
        if core.enable_panic_mode():
            print("✓ Panic mode enabled. Windows network traffic blocked.")
            FirewallLogger().log_event('panic_on', 'critical', 'Panic mode enabled via CLI')
            return 0
        else:
            print("✗ Failed to enable panic mode (verify Administrator elevation).")
            return 1

    # Forward activate / --scan requests to an already-running GUI instance BEFORE UAC/task dispatch
    if try_forward_cli_to_running_instance(sys.argv):
        return 0

    # Request Windows Administrator elevation for GUI execution if needed
    check_and_request_elevation()

    # Check Windows Administrator elevation for firewall configuration
    if sys.platform == "win32" and not is_elevated():
        logger.warning(
            "Crazy Alchemy is running WITHOUT Administrator privileges. "
            "Modifying firewall rules, IP blocking, and Panic Lockdown require elevation. "
            "Please restart with 'Run as administrator' for full defensive protection."
        )

    # Check if an offline scan is pending from a scheduled reboot
    # This acts as an ironclad safeguard if Windows skipped RunOnce/Task Scheduler
    from backend.offline_scanner import OfflineScanManager
    runtime_data_dir = ensure_seeded_data()
    startup_offline_mgr = OfflineScanManager(data_dir=runtime_data_dir)
    if startup_offline_mgr.is_pending() and '--offline-scan' not in sys.argv and '--no-offline-scan' not in sys.argv:
        logger.info("Detected pending offline scan scheduled prior to reboot. Launching offline scan now...")
        from backend.offline_scanner import run_offline_scan_cli
        return run_offline_scan_cli()

    # Enforce single instance for GUI
    has_lock, mutex_handle = acquire_single_instance_mutex()
    if not has_lock:
        try_forward_cli_to_running_instance(sys.argv, timeout=1.5, retries=6)
        print("Another instance of Crazy Alchemy is already active.")
        return 0

    # Check PyQt6 availability
    try:
        from PyQt6.QtWidgets import QApplication
        from PyQt6.QtGui import QIcon
        from ui.app_win import VitoriusFirewallMainWindow
        from ui.taskbar_win import set_app_user_model_id
    except ImportError:
        logger.error("PyQt6 is required to run Crazy Alchemy GUI.")
        print("Error: PyQt6 is not installed. Please install with: pip install PyQt6")
        return 1

    logger.info(f"Starting {__full_title__} on Windows 11...")

    # Initialize Backend Subsystems
    default_config = PROJECT_DIR / "data" / "default_config_win.json"
    profiles = WindowsProfileManager(str(default_config))
    startup_disabled_rules = set(profiles.get_setting("disabled_firewall_rules", []) or ())
    fw_core = WindowsFirewallCore(disabled_rules=startup_disabled_rules, defer_os_sync=True)
    fw_core.beacon_shaper.set_auto_block(bool(profiles.get_setting("auto_block_beacons", False)))
    fw_core.lineage_guard.set_auto_block(bool(profiles.get_setting("auto_block_lineage", False)))
    av_engine = AntivirusEngine(data_dir=runtime_data_dir)
    monitor = WindowsNetworkMonitor(fw_core=fw_core)
    fw_core.connection_monitor = monitor
    scanner = WindowsServiceAppScanner()
    fw_logger = FirewallLogger()

    # Wire Novel Pillars into Logger and Profiles
    profiles.adaptive.fw_core = fw_core
    profiles.adaptive.start()

    # Guarantee loopback rules, firewall state, elevation task sync, and active profile posture asynchronously
    # so the GUI launches immediately without blocking on netsh/schtasks calls
    import threading
    startup_prof_name = profiles.get_active_profile()
    startup_prof_data = profiles.get_profile(startup_prof_name) or {}
    fw_core.set_active_profile_context(startup_prof_name)
    should_autostart_bg = bool(profiles.get_setting("start_with_system", profiles.get_setting("autostart", True)))
    start_min_bg = bool(profiles.get_setting("start_minimized", False))
    def _apply_startup_posture():
        try:
            fw_core.is_running(force_refresh=True)
            fw_core.apply_profile_rules(startup_prof_name, startup_prof_data, disabled_rules=list(startup_disabled_rules))
            try:
                tel_shield.consolidate_bloated_telemetry_rules(threshold=60)
            except Exception as _tel_exc:
                logger.debug(f"Background telemetry rule consolidation notice: {_tel_exc}")
        except Exception as exc:
            logger.debug(f"Startup firewall posture notice: {exc}")
        if sys.platform == "win32" and is_elevated():
            try:
                script_path = str(Path(sys.argv[0]).resolve())
                register_elevation_bypass_task(
                    script_path=script_path,
                    include_autostart=should_autostart_bg,
                    autostart_minimized=start_min_bg,
                )
                clean_non_elevated_autostart_entries(remove_hklm=not should_autostart_bg)
            except Exception as exc:
                logger.debug(f"Elevation task background sync notice: {exc}")
    threading.Thread(target=_apply_startup_posture, daemon=True, name="startup-fw-posture").start()

    av_engine.chronovault.alert_callback = lambda alt: fw_logger.log_event(
        "chronovault_ransomware_rollback", "critical",
        f"ChronoVault intercepted ransomware in {alt.process_name} (PID {alt.process_id}). Rolled back {len(alt.rolled_back_files)} files!"
    )
    av_engine.ghostgate.alert_callback = lambda fnd: fw_logger.log_event(
        "ghostgate_syscall_evasion", "critical",
        f"GhostGate detected indirect syscall / unbacked execution: {fnd.process_name} (PID {fnd.process_id}) at {fnd.rip_address}"
    )

    # Initialize Signature Updater with user-configured interval (2, 5, 12, or 24 hours)
    update_interval = profiles.get_setting("signature_update_interval_hours", 12)
    if update_interval not in [2, 5, 12, 24]:
        update_interval = 12

    mb_api_key = profiles.get_threat_feed_api_key()
    if mb_api_key and hasattr(av_engine, "set_api_key"):
        av_engine.set_api_key(mb_api_key)

    av_updater = SignatureUpdater(
        db_path=runtime_data_dir / "signatures" / "malware_hashes.db",
        interval_hours=update_interval,
        fw_logger=fw_logger,
        api_key=mb_api_key,
        api_key_provider=profiles.get_threat_feed_api_key,
    )
    if profiles.get_setting("signature_auto_update", True):
        av_updater.start_auto_update()

    # Initialize Real-Time File Shield and start if enabled
    shield = RealtimeShield(
        av_engine,
        on_threat_cb=lambda t: fw_logger.log_event("threat_shield", "critical", f"Shield quarantined: {t.threat_name}")
    )
    if profiles.get_setting("realtime_antivirus", True):
        shield.start()

    # Initialize TrapNet Deception Decoy Ports (only auto-start on launch when enabled in Settings)
    honeypot_mgr = HoneypotManager(
        block_callback=fw_core.block_ip,
        alert_callback=lambda ev: fw_logger.log_event("honeypot_trap", "critical", f"Intruder banned: {ev.source_ip} on port {ev.trap_port}"),
        ban_mode=str(profiles.get_setting("honeypot_ban_mode", "alert_only") or "alert_only"),
        exclude_loopback=profiles.get_setting("honeypot_exclude_loopback", True)
    )
    fw_core.honeypot_mgr = honeypot_mgr
    profiles.adaptive.honeypot_mgr = honeypot_mgr
    if profiles.get_setting("honeypot_autostart", False):
        honeypot_mgr.start()

    # Start ChainGuard Process Lineage Validator (respecting persisted setting)
    chainguard_engine = ChainGuardEngine(
        alert_callback=lambda cg: fw_logger.log_event("chainguard_alert", "critical", f"Suspicious lineage for PID {cg.pid} ({cg.process_name}): {' -> '.join(cg.full_chain)}")
    )
    profiles.adaptive.chainguard_engine = chainguard_engine
    if profiles.get_setting("chainguard_enabled", True):
        chainguard_engine.start()

    # Start AppPrint Network DNA Profiling (respecting persisted setting)
    appprint_engine = AppPrintEngine(
        alert_callback=lambda an: fw_logger.log_event("appprint_anomaly", "warning", f"AppPrint anomaly: {an.app_name} -> {an.details}")
    )
    if profiles.get_setting("appprint_enabled", True):
        appprint_engine.start()

    # Start DarkWeb Identity & Breach Intelligence Monitor
    darkweb_monitor = DarkWebMonitor(
        data_dir=runtime_data_dir,
        fw_logger=fw_logger,
        check_interval_hours=profiles.get_setting("darkweb_check_interval_hours", 6)
    )
    if profiles.get_setting("darkweb_monitoring_enabled", True):
        darkweb_monitor.start()

    # Start Email Client Antivirus Shield (Outlook, Thunderbird, WinMail, eM Client, Mailbird)
    email_shield = EmailClientShield(
        av_engine=av_engine,
        fw_logger=fw_logger,
        alert_callback=lambda threat, client, reason: fw_logger.log_event(
            "email_shield_threat", "critical",
            f"Email Shield ({client}) intercepted threat: {threat.threat_name} ({reason})"
        ),
        enabled_clients=profiles.get_setting("email_monitored_clients", ["outlook", "thunderbird", "winmail", "emclient", "mailbird"])
    )
    if profiles.get_setting("email_shield_enabled", True):
        email_shield.start()

    # Start Anti-Exploit, Memory Protection & Attack Surface Reduction Engine
    exploit_shield = ExploitShield(
        fw_logger=fw_logger,
        alert_callback=lambda ev: fw_logger.log_event(
            "exploit_shield_threat", "critical",
            f"Exploit Shield blocked {ev.exploit_type} on PID {ev.pid} ({ev.process_name}): {ev.details}"
        ),
        auto_kill_exploits=profiles.get_setting("anti_exploit_auto_kill", True)
    )
    from backend.network_safeguards import set_global_active_profile
    set_global_active_profile(startup_prof_name)
    fw_core.set_active_profile_context(startup_prof_name)
    if profiles.get_setting("anti_exploit_enabled", True):
        startup_exploit_prof = (
            "Audit" if startup_prof_name == "Gaming"
            else profiles.get_setting("anti_exploit_profile", "Recommended")
        )
        if hasattr(exploit_shield, "prepare_startup_profile"):
            exploit_shield.prepare_startup_profile(startup_exploit_prof)
        exploit_shield.start()
        def _apply_exploit_hardening_bg():
            try:
                exploit_shield.apply_hardening_profile(startup_exploit_prof)
            except Exception as exc:
                logger.debug(f"Startup exploit profile sync notice: {exc}")
        threading.Thread(target=_apply_exploit_hardening_bg, daemon=True, name="startup-exploit-profile").start()

    # Windows Defender Antivirus Coexistence & Setting Propagation Manager
    defender_mgr = WindowsDefenderManager(fw_logger=fw_logger, defer_os_sync=True)
    defender_mgr.initialize_startup_coexistence(profiles.get_setting("defender_coexistence_mode", "passive_secondary"))

    # Offline Antivirus Scan Manager
    from backend.offline_scanner import OfflineScanManager
    offline_scanner = OfflineScanManager(
        data_dir=runtime_data_dir,
        fw_core=fw_core,
        av_engine=av_engine,
        fw_logger=fw_logger
    )

    # Telemetry Shield & Enterprise Audit shared singleton initialization
    from backend.telemetry_shield import get_telemetry_shield
    from backend.enterprise_audit import get_enterprise_audit
    telemetry_shield = get_telemetry_shield(fw_core=fw_core, profiles=profiles, fw_logger=fw_logger)
    get_enterprise_audit(fw_core=fw_core, profiles=profiles, fw_logger=fw_logger, telemetry_shield=telemetry_shield)

    # Browser Web Shield & Crazy-Style AdBlock Companion
    from backend.browser_shield import BrowserCompanionServer, ExtensionDeployer
    try:
        ExtensionDeployer.deploy_extension_files()
    except Exception as e:
        logger.debug(f"Extension deployment notice: {e}")
    browser_shield = BrowserCompanionServer(
        port=49211,
        fw_logger=fw_logger,
        profiles=profiles,
        telemetry_shield=telemetry_shield,
    )
    mb_api_key = profiles.get_threat_feed_api_key()
    if mb_api_key:
        browser_shield.set_api_key(mb_api_key)
    if profiles.get_setting("browser_protection", True):
        browser_shield.start()

    # Install global exception hook to prevent crash-to-desktop from unhandled slot exceptions
    def global_excepthook(exc_type, exc_val, exc_tb):
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_val, exc_tb)
            return
        logger.critical("Uncaught Exception in GUI loop:", exc_info=(exc_type, exc_val, exc_tb))
        try:
            from PyQt6.QtWidgets import QMessageBox, QApplication
            if QApplication.instance():
                QMessageBox.critical(
                    None,
                    "Application Notice",
                    f"An error occurred in Crazy Alchemy:\n\n{exc_val}\n\n"
                    "The application recovered cleanly and prevented a crash to desktop. See logs for details."
                )
        except Exception:
            pass

    sys.excepthook = global_excepthook

    # Register AppUserModelID BEFORE constructing QApplication so Windows groups & pins cleanly
    set_app_user_model_id()

    # Launch GUI Application
    app = QApplication(sys.argv)
    app.setApplicationName(__title__)
    app.setApplicationDisplayName(__title__)
    app_ico = PROJECT_DIR / "data" / "icons" / "crazyalchemy.ico"
    if app_ico.exists():
        app.setWindowIcon(QIcon(str(app_ico)))

    win = VitoriusFirewallMainWindow(
        fw_core=fw_core,
        av_engine=av_engine,
        av_updater=av_updater,
        monitor=monitor,
        scanner=scanner,
        profiles=profiles,
        fw_logger=fw_logger,
        project_dir=PROJECT_DIR,
        honeypot_mgr=honeypot_mgr,
        chainguard_engine=chainguard_engine,
        appprint_engine=appprint_engine,
        realtime_shield=shield,
        offline_scanner=offline_scanner,
        darkweb_monitor=darkweb_monitor,
        email_shield=email_shield,
        exploit_shield=exploit_shield,
        defender_mgr=defender_mgr,
        browser_shield=browser_shield
    )
    if hasattr(win, "notify_signature_sync_completed"):
        av_updater.on_update_callback = win.notify_signature_sync_completed

    # Check if started minimized to system tray
    start_minimized = (
        '--minimized' in sys.argv or
        '-m' in sys.argv or
        '--tray' in sys.argv or
        profiles.get_setting("start_minimized", False)
    )

    # Handle Explorer Context Menu scan
    if '--scan' in sys.argv:
        try:
            scan_idx = sys.argv.index('--scan')
            if scan_idx + 1 < len(sys.argv):
                target_path = sys.argv[scan_idx + 1]
                win.show()
                win.showNormal()
                win.raise_()
                win.activateWindow()
                win.navigate_to("antivirus")
                win.pages["antivirus"]._start_scan_thread(target_path, from_context_menu=True)
            else:
                win.show()
        except Exception as e:
            logger.debug(f"Error handling scan arg: {e}")
            win.show()
    elif not start_minimized:
        win.show()
    else:
        logger.info("Started minimized in Windows Notification Area (System Tray).")

    try:
        return app.exec()
    finally:
        try:
            if getattr(win, "gui_ipc", None):
                win.gui_ipc.stop()
        except Exception:
            pass
        if sys.platform == "win32" and mutex_handle:
            try:
                import ctypes
                from ctypes import wintypes
                k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                k32.ReleaseMutex.argtypes = [wintypes.HANDLE]
                k32.ReleaseMutex.restype = wintypes.BOOL
                k32.CloseHandle.argtypes = [wintypes.HANDLE]
                k32.CloseHandle.restype = wintypes.BOOL
                k32.ReleaseMutex(mutex_handle)
                k32.CloseHandle(mutex_handle)
            except Exception as exc:
                logger.debug(f"Mutex cleanup notice: {exc}")


def _report_fatal_startup_error(exc: BaseException):
    """Persist unhandled startup failures for GUI/pythonw launches and notify the user."""
    import ctypes
    import traceback
    from datetime import datetime

    tb_text = traceback.format_exc()
    local_app_data = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    log_dir = Path(local_app_data) / "CrazyAlchemy"
    log_file = log_dir / "startup_error.log"
    try:
        log_dir.mkdir(parents=True, exist_ok=True)
        with open(log_file, "a", encoding="utf-8") as fh:
            fh.write(f"\n[{datetime.now().isoformat()}] Unhandled startup error: {exc}\n{tb_text}\n")
    except Exception:
        pass

    if os.environ.get("QT_QPA_PLATFORM", "").lower() != "offscreen":
        try:
            msg = (
                f"Crazy Alchemy failed to start:\n{exc}\n\n"
                f"Details saved to:\n{log_file}"
            )
            ctypes.windll.user32.MessageBoxW(None, msg, "Crazy Alchemy - Startup Error", 0x10)
        except Exception:
            pass


if __name__ == '__main__':
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as _fatal_exc:
        _report_fatal_startup_error(_fatal_exc)
        sys.exit(1)
