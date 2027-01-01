"""
Crazy Alchemy - Unified Factory Reset Orchestrator
Restores application configuration, security profiles, active Windows Firewall posture,
Audit Enterprise ledger, Telemetry Shield policies, IP history, behavioral engines,
deception traps, and UI defaults back to first-launch factory state.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List

logger = logging.getLogger("crazyalchemy.factory_reset")


@dataclass
class FactoryResetReport:
    success: bool
    active_profile: str = "Home"
    steps_completed: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    settings: Dict[str, Any] = field(default_factory=dict)


def _run_step(name: str, fn: Callable[[], Any], report: FactoryResetReport) -> None:
    try:
        res = fn()
        if res is False:
            report.warnings.append(f"{name} reported partial completion")
        else:
            report.steps_completed.append(name)
    except Exception as exc:
        logger.warning(f"Factory reset step '{name}' encountered an error: {exc}")
        report.warnings.append(f"{name}: {exc}")


def factory_reset_application(
    *,
    profiles: Any = None,
    fw_core: Any = None,
    fw_logger: Any = None,
    enterprise_audit: Any = None,
    telemetry_shield: Any = None,
    ip_history: Any = None,
    honeypot_mgr: Any = None,
    chainguard_engine: Any = None,
    appprint_engine: Any = None,
    aegismind_engine: Any = None,
    browser_shield: Any = None,
    darkweb_monitor: Any = None,
    offline_scanner: Any = None,
    adaptive_profiles: Any = None,
    sync_firewall: bool = True,
    sync_os_policies: bool = True,
    reset_fleet_identity: bool = False,
) -> FactoryResetReport:
    """
    Resets every engine, persisted state DB/JSON, firewall customization, and setting
    back to first-launch factory defaults.
    """
    report = FactoryResetReport(success=True)

    # 1. Reset telemetry shield first (so OS backup registry values are restored before config wipes)
    if telemetry_shield is not None and hasattr(telemetry_shield, "reset_to_defaults"):
        _run_step(
            "telemetry_shield",
            lambda: telemetry_shield.reset_to_defaults(
                revert_os_hardening=bool(sync_os_policies),
                dry_run_os=not bool(sync_os_policies),
            ),
            report,
        )

    # 2. Reset adaptive profiles (Dev-Port Leases & Financial Bastion) BEFORE resetting profiles to "Home"
    # so disabling Financial Bastion cannot overwrite the freshly reset "Home" profile.
    adapt = adaptive_profiles or (getattr(profiles, "adaptive", None) if profiles is not None else None)
    if adapt is not None:
        def _reset_adaptive():
            if hasattr(adapt, "get_active_leases") and hasattr(adapt, "revoke_dev_port_lease"):
                for lease in list(adapt.get_active_leases() or []):
                    lid = str(lease.get("lease_id", "") or "")
                    if lid:
                        adapt.revoke_dev_port_lease(lid)
            if hasattr(adapt, "set_financial_bastion"):
                stats = adapt.get_stats() if hasattr(adapt, "get_stats") else {}
                if stats.get("financial_bastion_active"):
                    adapt.set_financial_bastion(False, reason="Factory reset")
            return True

        _run_step("adaptive_profiles", _reset_adaptive, report)

    # 3. Reset security profiles, active profile ("Home"), disabled_firewall_rules, and all persisted settings
    if profiles is not None:
        def _reset_profiles():
            if hasattr(profiles, "reset_all_to_factory_defaults"):
                ok = profiles.reset_all_to_factory_defaults(sync_autostart_registry=bool(sync_os_policies))
            elif hasattr(profiles, "reset_profiles_to_default"):
                ok = profiles.reset_profiles_to_default()
            else:
                ok = False
            report.active_profile = str(
                profiles.get_active_profile() if hasattr(profiles, "get_active_profile") else "Home"
            ) or "Home"
            raw_cfg = getattr(profiles, "_config", None)
            if isinstance(raw_cfg, dict) and isinstance(raw_cfg.get("settings"), dict):
                report.settings = dict(raw_cfg["settings"])
            return ok

        _run_step("profiles_and_settings", _reset_profiles, report)

    # 4. Reset live Windows Firewall customizations back to clean Home default posture
    if sync_firewall and fw_core is not None:
        def _reset_firewall():
            if hasattr(fw_core, "get_panic_mode") and fw_core.get_panic_mode():
                if hasattr(fw_core, "disable_panic_mode"):
                    fw_core.disable_panic_mode()
            if hasattr(fw_core, "clear_blocked_ips"):
                fw_core.clear_blocked_ips()
            if hasattr(fw_core, "list_vitorius_rules") and hasattr(fw_core, "delete_rule_by_name"):
                for r in list(fw_core.list_vitorius_rules() or []):
                    rname = str(r.get("name", "") or "")
                    if rname:
                        fw_core.delete_rule_by_name(rname)
            if hasattr(fw_core, "block_icmp"):
                fw_core.block_icmp(False)

            target_prof = report.active_profile or "Home"
            prof_data = (
                profiles.get_profile(target_prof)
                if profiles is not None and hasattr(profiles, "get_profile")
                else None
            )
            if isinstance(prof_data, dict) and hasattr(fw_core, "apply_profile_rules"):
                return fw_core.apply_profile_rules(target_prof, prof_data, disabled_rules=[])
            return True

        _run_step("firewall_posture", _reset_firewall, report)

    # 5. Reset Audit Enterprise database & caches
    if enterprise_audit is not None and hasattr(enterprise_audit, "reset_to_defaults"):
        _run_step("enterprise_audit", enterprise_audit.reset_to_defaults, report)

    # 6. Clear IP Connection History
    hist_store = ip_history
    if hist_store is None:
        try:
            from backend.ip_history import get_ip_history_store
            hist_store = get_ip_history_store()
        except Exception:
            hist_store = None
    if hist_store is not None and hasattr(hist_store, "clear_all"):
        _run_step("ip_history", lambda: hist_store.clear_all(remove_file=True) or True, report)

    # 7. Clear TrapNet honeypot traps, canary files & events + MirageNet state
    if honeypot_mgr is not None:
        def _reset_honeypot():
            if hasattr(honeypot_mgr, "stop"):
                honeypot_mgr.stop()
            if hasattr(honeypot_mgr, "clear_events"):
                honeypot_mgr.clear_events()
            tok_mgr = getattr(honeypot_mgr, "honey_token_mgr", None)
            if tok_mgr is not None and hasattr(tok_mgr, "disarm_all_canaries"):
                tok_mgr.disarm_all_canaries(clear_db=True)
            return True

        _run_step("deception_honeypot", _reset_honeypot, report)

    # 8. Clear ChainGuard / AppPrint / BeaconEntropyShaper / LineageGuard telemetry & learned state
    if chainguard_engine is not None and hasattr(chainguard_engine, "clear_events"):
        _run_step("chainguard", lambda: chainguard_engine.clear_events() or True, report)

    if appprint_engine is not None:
        def _reset_appprint():
            if hasattr(appprint_engine, "clear_anomalies"):
                appprint_engine.clear_anomalies()
            if hasattr(appprint_engine, "reset_all_fingerprints"):
                appprint_engine.reset_all_fingerprints()
            return True

        _run_step("appprint", _reset_appprint, report)

    beacon_shaper = getattr(fw_core, "beacon_shaper", None) if fw_core is not None else None
    if beacon_shaper is not None:
        def _reset_beacons():
            if hasattr(beacon_shaper, "set_auto_block"):
                beacon_shaper.set_auto_block(False)
            if hasattr(beacon_shaper, "clear_telemetry"):
                beacon_shaper.clear_telemetry()
            return True

        _run_step("beacon_shaper", _reset_beacons, report)

    lineage_guard = getattr(fw_core, "lineage_guard", None) if fw_core is not None else None
    if lineage_guard is not None:
        def _reset_lineage():
            if hasattr(lineage_guard, "set_auto_block"):
                lineage_guard.set_auto_block(False)
            if hasattr(lineage_guard, "clear_events"):
                lineage_guard.clear_events()
            return True

        _run_step("lineage_guard", _reset_lineage, report)

    am_eng = aegismind_engine or (getattr(fw_core, "aegismind_engine", None) if fw_core is not None else None)
    if am_eng is not None:
        def _reset_aegismind():
            if hasattr(am_eng, "reset_to_defaults"):
                am_eng.reset_to_defaults()
            return True

        _run_step("aegismind_engine", _reset_aegismind, report)

    # 9. Reset Browser Shield runtime overrides & counters
    if browser_shield is not None:
        def _reset_browser():
            if hasattr(browser_shield, "_runtime_config") and isinstance(browser_shield._runtime_config, dict):
                browser_shield._runtime_config.clear()
            if hasattr(browser_shield, "threats_blocked"):
                browser_shield.threats_blocked = 0
            if hasattr(browser_shield, "ads_blocked"):
                browser_shield.ads_blocked = 0
            if hasattr(browser_shield, "update_config"):
                browser_shield.update_config({
                    "browser_protection": True,
                    "browser_malware_protection": True,
                    "browser_abuse_ch_domain_block": True,
                    "adblock_enabled": True,
                    "miner_protection": True,
                    "telemetry_protection": True,
                })
            return True

        _run_step("browser_shield", _reset_browser, report)

    # 10. Clear DarkWeb monitored emails & Offline Scan schedule
    if darkweb_monitor is not None and hasattr(darkweb_monitor, "get_monitored_emails") and hasattr(darkweb_monitor, "remove_email"):
        def _reset_darkweb():
            for row in list(darkweb_monitor.get_monitored_emails() or []):
                em = str(row.get("email", "") or "")
                if em:
                    darkweb_monitor.remove_email(em)
            return True

        _run_step("darkweb_monitor", _reset_darkweb, report)

    if sync_os_policies and offline_scanner is not None:
        def _reset_offline():
            pending_fn = getattr(offline_scanner, "is_pending", None) or getattr(offline_scanner, "has_pending_scan", None)
            if callable(pending_fn) and pending_fn() and hasattr(offline_scanner, "cancel_scan"):
                res = offline_scanner.cancel_scan()
                return bool(res[0]) if isinstance(res, tuple) else bool(res)
            return True

        _run_step("offline_scanner", _reset_offline, report)

    # 11. Preserve AlchemyMesh™ fleet role/PKI identity by default unless explicitly requested
    if reset_fleet_identity:
        def _reset_fleet():
            from backend.fleet.config import (
                FleetPolicy, ROLE_STANDALONE, get_fleet_data_dir,
                remove_fleet_firewall_rules, save_fleet_policy,
            )
            import shutil as _sh
            remove_fleet_firewall_rules()
            save_fleet_policy(FleetPolicy(fleet_role=ROLE_STANDALONE))
            fdir = get_fleet_data_dir()
            if fdir.exists():
                _sh.rmtree(fdir, ignore_errors=True)
            return True

        _run_step("fleet_identity", _reset_fleet, report)
    else:
        report.steps_completed.append("fleet_identity_preserved")

    # 12. Clear Firewall Event Logs LAST so prior teardown logs don't pollute fresh state
    if fw_logger is not None and hasattr(fw_logger, "clear_logs"):
        _run_step("firewall_logs", fw_logger.clear_logs, report)

    report.success = (len(report.warnings) == 0)
    return report
