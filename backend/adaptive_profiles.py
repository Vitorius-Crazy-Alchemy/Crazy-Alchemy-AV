"""
Crazy Alchemy - AegisChameleon™
Intent-Aware Ephemeral Dynamic Hardening & Environmental Adversary Pressure Metric (EAPM).

Provides adaptive, context-driven security profiles:
1. Financial Bastion Mode: Ephemeral zero-trust hardening during banking/crypto sessions.
2. Ephemeral Dev-Port Leases: Cryptographically timed firewall leases (e.g. 2 hours) for developer ports.
3. Environmental Adversary Pressure Metric (EAPM): Real-time normalized 0.0-1.0 threat pressure score.
4. Autonomous Multi-Tier Defensive Escalation (Baseline -> Stealth -> Lockdown -> Panic Fortress).
"""

import time
import logging
import threading
from pathlib import Path
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Any, Set

logger = logging.getLogger('crazyalchemy.profiles.adaptive')

SENSITIVE_FINANCIAL_BINARIES: Set[str] = {
    "electrum.exe", "exodus.exe", "ledger live.exe", "trezor suite.exe",
    "wasabi.exe", "monero-wallet-gui.exe", "bitwarden.exe", "1password.exe",
    "keepass.exe", "keepassxc.exe"
}


@dataclass
class DevPortLease:
    lease_id: str
    port: int
    protocol: str
    process_name: str
    granted_at: float
    duration_sec: int
    rule_name: str
    is_active: bool = True

    @property
    def remaining_sec(self) -> int:
        elapsed = time.time() - self.granted_at
        return max(0, int(self.duration_sec - elapsed))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "lease_id": self.lease_id,
            "port": self.port,
            "protocol": self.protocol,
            "process_name": self.process_name,
            "granted_at": self.granted_at,
            "duration_sec": self.duration_sec,
            "remaining_sec": self.remaining_sec,
            "rule_name": self.rule_name,
            "is_active": self.is_active and self.remaining_sec > 0
        }


class AegisChameleonEngine:
    """
    Context-Aware Ephemeral Profile & EAPM Orchestrator.
    Dynamically morphs defensive posture based on user intent and external threat pressure.
    """

    def __init__(
        self,
        fw_core: Optional[Any] = None,
        profile_mgr: Optional[Any] = None,
        honeypot_mgr: Optional[Any] = None,
        chainguard_engine: Optional[Any] = None,
    ):
        self._lock = threading.RLock()
        self.fw_core = fw_core
        self.profile_mgr = profile_mgr
        self.honeypot_mgr = honeypot_mgr
        self.chainguard_engine = chainguard_engine

        # Financial Bastion state
        self._financial_bastion_active: bool = False
        self._bastion_triggered_by: str = ""
        self._prev_profile_before_bastion: str = "Home"

        # Ephemeral Dev-Port Leases: lease_id -> DevPortLease
        self._leases: Dict[str, DevPortLease] = {}
        self._lease_counter = 0

        # EAPM metrics & background loop
        self._current_eapm: float = 0.05
        self._wifi_pressure: float = 0.0
        self._trapnet_pressure: float = 0.0
        self._ancestry_pressure: float = 0.0
        self._usb_pressure: float = 0.0
        self._aegismind_pressure: float = 0.0

        self._running = False
        self._thread: Optional[threading.Thread] = None

    def start(self):
        with self._lock:
            if self._running:
                return
            self._running = True
            self._thread = threading.Thread(target=self._orchestration_loop, daemon=True, name="aegis-chameleon")
            self._thread.start()

    def _init_lock_check(self):
        pass

    def stop(self):
        with self._lock:
            self._running = False
            active_leases = [l for l in self._leases.values() if l.is_active]
        for lease in active_leases:
            try:
                self.revoke_dev_port_lease(lease.lease_id)
            except Exception:
                pass
        if self._thread:
            self._thread.join(timeout=2)
            self._thread = None

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            active_leases = [l.to_dict() for l in self._leases.values() if l.is_active and l.remaining_sec > 0]
            tier_name = self._get_tier_name(self._current_eapm)
            return {
                "eapm_score": round(self._current_eapm, 3),
                "eapm_pct": int(self._current_eapm * 100),
                "tier_name": tier_name,
                "financial_bastion_active": self._financial_bastion_active,
                "bastion_triggered_by": self._bastion_triggered_by,
                "active_dev_leases_count": len(active_leases),
                "wifi_pressure": round(self._wifi_pressure, 2),
                "trapnet_pressure": round(self._trapnet_pressure, 2),
                "ancestry_pressure": round(self._ancestry_pressure, 2)
            }

    def get_active_leases(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [l.to_dict() for l in self._leases.values() if l.is_active and l.remaining_sec > 0]

    def _get_tier_name(self, score: float) -> str:
        if score < 0.25:
            return "Tier 1: Baseline Guard"
        elif score < 0.60:
            return "Tier 2: Stealth Hardening"
        elif score < 0.85:
            return "Tier 3: Hostile Lockdown"
        else:
            return "Tier 4: Panic Fortress"

    # ── Financial Bastion Mode ──────────────────────────────────────────

    def set_financial_bastion(self, active: bool, reason: str = "Manual User Toggle") -> bool:
        """Enforces or releases Financial Bastion Mode without redundant profile re-application."""
        with self._lock:
            if not hasattr(self, "_bastion_op_lock"):
                self._bastion_op_lock = threading.Lock()
            op_lock = self._bastion_op_lock
        with op_lock:
            want_active = bool(active)
            with self._lock:
                if want_active == self._financial_bastion_active:
                    return True

                prev_active = self._financial_bastion_active
                prev_trigger = self._bastion_triggered_by
                prev_saved_profile = self._prev_profile_before_bastion

                cur_profile = (
                    self.profile_mgr.get_active_profile()
                    if self.profile_mgr and hasattr(self.profile_mgr, "get_active_profile")
                    else "Home"
                ) or "Home"

                self._financial_bastion_active = want_active
                self._bastion_triggered_by = reason if want_active else ""
                if want_active:
                    self._prev_profile_before_bastion = cur_profile
                    target_profile = "Maximum Security"
                else:
                    # Only restore the saved baseline if still on Maximum Security (respect manual switches)
                    target_profile = (
                        (self._prev_profile_before_bastion or "Home")
                        if cur_profile == "Maximum Security"
                        else cur_profile
                    )

            # Apply profile outside self._lock to avoid lock ordering inversion with profile_mgr._lock
            if want_active:
                logger.critical(f"🛡️ [AegisChameleon] ENGAGING FINANCIAL BASTION MODE! Reason: {reason}")
            else:
                logger.info("🛡️ [AegisChameleon] Disengaging Financial Bastion Mode. Restoring baseline profile.")

            if target_profile != cur_profile and self.profile_mgr and hasattr(self.profile_mgr, "apply_profile"):
                try:
                    ok = self.profile_mgr.apply_profile(target_profile)
                    if ok is False:
                        raise RuntimeError(f"apply_profile('{target_profile}') returned False")
                except Exception as e:
                    logger.error(f"Failed to apply profile '{target_profile}' during Financial Bastion toggle: {e}")
                    if hasattr(self.profile_mgr, "set_active_profile"):
                        try:
                            self.profile_mgr.set_active_profile(cur_profile)
                        except Exception:
                            pass
                    with self._lock:
                        self._financial_bastion_active = prev_active
                        self._bastion_triggered_by = prev_trigger
                        self._prev_profile_before_bastion = prev_saved_profile
                    return False

            return True

    # ── Ephemeral Dev-Port Leases ────────────────────────────────────────

    def grant_dev_port_lease(
        self,
        port: int,
        protocol: str = "TCP",
        duration_sec: int = 7200,
        process_name: str = "dev_server"
    ) -> str:
        """
        Grants a cryptographically timed temporary firewall rule lease.
        The rule is registered in Windows Firewall and automatically expunged when the timer expires.
        """
        try:
            port = int(port)
            duration_sec = int(duration_sec)
        except (TypeError, ValueError):
            logger.warning(f"Rejected Dev-Port Lease with invalid port/duration: port={port!r} duration={duration_sec!r}")
            return ""
        proto_upper = str(protocol or "TCP").strip().upper()
        if not (1 <= port <= 65535):
            logger.warning(f"Rejected Dev-Port Lease with out-of-range port: {port}")
            return ""
        if proto_upper not in ("TCP", "UDP"):
            logger.warning(f"Rejected Dev-Port Lease with unsupported protocol: {protocol!r}")
            return ""
        if duration_sec <= 0:
            logger.warning(f"Rejected Dev-Port Lease with non-positive duration: {duration_sec}")
            return ""
        with self._lock:
            self._lease_counter += 1
            ts_tag = int(time.time())
            lease_id = f"devlease_{ts_tag}_{self._lease_counter}"
            # Include timestamp + counter in rule_name so restarts/overlapping leases cannot collide
            rule_name = f"VitoriusFW_DevLease_{port}_{proto_upper}_{ts_tag}_{self._lease_counter}"

            lease = DevPortLease(
                lease_id=lease_id,
                port=port,
                protocol=proto_upper,
                process_name=process_name,
                granted_at=time.time(),
                duration_sec=duration_sec,
                rule_name=rule_name
            )
            self._leases[lease_id] = lease

        # Add firewall rule via WindowsFirewallCore
        if self.fw_core and hasattr(self.fw_core, "add_port_rule"):
            try:
                ok = self.fw_core.add_port_rule(
                    port=str(port),
                    protocol=protocol,
                    action="allow",
                    direction="in",
                    rule_name=rule_name,
                )
                if ok:
                    logger.info(f"⏳ [AegisChameleon] Granted Dev-Port Lease: Port {port}/{protocol} for {duration_sec}s ({process_name})")
                else:
                    logger.warning(f"Dev-Port Lease firewall rule creation returned False for {port}/{protocol}")
                    with self._lock:
                        lease.is_active = False
                        self._leases.pop(lease_id, None)
                    return ""
            except Exception as e:
                logger.error(f"Failed to add dev port lease rule: {e}")
                with self._lock:
                    lease.is_active = False
                    self._leases.pop(lease_id, None)
                return ""

        return lease_id

    def revoke_dev_port_lease(self, lease_id: str) -> bool:
        """Revokes a dev-port lease immediately and removes the firewall rule."""
        with self._lock:
            lease = self._leases.get(lease_id)
            if not lease:
                return False
            rule_name = lease.rule_name

        removed = True
        if self.fw_core and hasattr(self.fw_core, "delete_rule_by_name"):
            try:
                res = self.fw_core.delete_rule_by_name(rule_name)
                removed = True if res is None else bool(res)
                if removed:
                    logger.info(f"🔒 [AegisChameleon] Expunged Dev-Port Lease rule: {rule_name}")
            except Exception as e:
                removed = False
                logger.error(f"Failed to remove dev port lease rule: {e}")

        if removed:
            with self._lock:
                lease_obj = self._leases.get(lease_id)
                if lease_obj:
                    lease_obj.is_active = False
        return removed

    # ── EAPM Calculation & Autonomous Loop ─────────────────────────────

    def _orchestration_loop(self):
        """Background thread updating EAPM pressure and checking dev lease expiry."""
        while self._running:
            try:
                # 1. Collect expired dev-port leases under lock and prune inactive history
                expired_leases: List[DevPortLease] = []
                with self._lock:
                    stale_ids = []
                    for lid, lease in self._leases.items():
                        if lease.is_active and lease.remaining_sec <= 0:
                            lease.is_active = False
                            expired_leases.append(lease)
                        elif not lease.is_active:
                            stale_ids.append(lid)
                    for lid in stale_ids:
                        self._leases.pop(lid, None)

                for lease in expired_leases:
                    removed = True
                    if self.fw_core and hasattr(self.fw_core, "delete_rule_by_name"):
                        try:
                            res = self.fw_core.delete_rule_by_name(lease.rule_name)
                            removed = True if res is None else bool(res)
                            if removed:
                                logger.info(f"⏰ [AegisChameleon] Dev-Port Lease EXPIRED. Auto-sealed port {lease.port}/{lease.protocol}.")
                        except Exception:
                            removed = False
                    if not removed:
                        # Keep lease marked active so next tick retries deleting the firewall rule
                        with self._lock:
                            lease.is_active = True

                # 2. Check for active Financial/Crypto applications
                self._check_financial_processes()

                # 3. Calculate live EAPM pressure score
                self._recalculate_eapm()

            except Exception as e:
                logger.debug(f"AegisChameleon orchestration error: {e}")

            time.sleep(3.0)

    def _check_financial_processes(self):
        """Auto-triggers Financial Bastion if crypto wallets or password managers are active (opt-in only)."""
        with self._lock:
            if self._financial_bastion_active:
                return

        # Do not automatically hijack profiles unless explicitly enabled in user settings
        if self.profile_mgr and hasattr(self.profile_mgr, "get_setting"):
            if not self.profile_mgr.get_setting("auto_financial_bastion_enabled", False):
                return
        from backend.network_safeguards import is_gaming_profile_active
        if is_gaming_profile_active(self.profile_mgr):
            return

        try:
            import psutil
            for p in psutil.process_iter(['name']):
                pname = (p.info.get('name') or "").lower()
                if pname in SENSITIVE_FINANCIAL_BINARIES:
                    self.set_financial_bastion(True, reason=f"Detected running sensitive wallet/vault: {pname}")
                    break
        except Exception:
            pass

    def _recalculate_eapm(self):
        """Computes multi-factor environmental adversary pressure index [0.0, 1.0]."""
        ancestry_pressure = 0.0
        trapnet_pressure = 0.0

        try:
            blocked = 0
            if self.fw_core and hasattr(self.fw_core, "lineage_guard") and self.fw_core.lineage_guard:
                blocked += int(self.fw_core.lineage_guard.get_stats().get("blocked_chains", 0) or 0)
            if self.chainguard_engine and hasattr(self.chainguard_engine, "get_stats"):
                cg_stats = self.chainguard_engine.get_stats() or {}
                blocked += int(cg_stats.get("anomalies_detected", cg_stats.get("active_suspicious_count", 0)) or 0)
            ancestry_pressure = min(1.0, blocked * 0.25)
        except Exception:
            pass

        try:
            hp = self.honeypot_mgr or (getattr(self.fw_core, "honeypot_mgr", None) if self.fw_core else None)
            if hp:
                hp_stats = hp.get_trap_stats() if hasattr(hp, "get_trap_stats") else (hp.get_stats() if hasattr(hp, "get_stats") else {})
                hp_stats = hp_stats or {}
                hits = int(hp_stats.get("total_traps", hp_stats.get("total_hits", 0)) or 0)
                active_bans = int(hp_stats.get("auto_blocked_count", hp_stats.get("active_bans", 0)) or 0)
                trapnet_pressure = min(1.0, hits * 0.08 + active_bans * 0.15)
        except Exception:
            pass

        with self._lock:
            self._ancestry_pressure = ancestry_pressure
            self._trapnet_pressure = trapnet_pressure
            bastion_floor = 0.65 if self._financial_bastion_active else 0.0
            aegismind_floor = min(1.0, max(0.0, self._aegismind_pressure) * 0.85) if self._aegismind_pressure > 0.0 else 0.0
            self._current_eapm = min(
                1.0,
                max(
                    bastion_floor,
                    aegismind_floor,
                    0.20 * self._wifi_pressure +
                    0.35 * self._trapnet_pressure +
                    0.35 * self._ancestry_pressure +
                    0.10 * self._usb_pressure +
                    0.25 * self._aegismind_pressure + 0.05
                ),
            )

    def boost_aegismind_pressure(self, pressure: float) -> None:
        """Applies AegisMind™ cross-domain causal convergence pressure into EAPM scoring."""
        try:
            val = min(1.0, max(0.0, float(pressure)))
        except (TypeError, ValueError):
            val = 0.0
        with self._lock:
            self._aegismind_pressure = val
        self._recalculate_eapm()
