"""
Crazy Alchemy - BeaconEntropyShaper™
Fast Fourier Transform (FFT) Inter-Packet Interval Analyzer & Phantom C2 Tarpit.

Provides mathematical detection and neutralization of covert periodic C2 beacons:
1. Tracks connection inter-arrival deltas (Δt) per remote destination host/domain.
2. Fast Fourier Transform (FFT) & Power Spectral Density (PSD) analysis to identify synthetic beacon jitter.
3. Coefficient of Variation (CV) modeling distinguishing human traffic from automated heartbeats.
4. Phantom Tarpit Active Defense: traps hostile C2 communication in zero-window rate-clamps.
"""

import math
import os
import time
import logging
import threading
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, field

from backend.network_safeguards import (
    TRUSTED_GAMING_AND_VOICE_PROCESSES,
    TRUSTED_WEB_BROWSER_PROCESSES,
    is_gaming_or_anticheat_process,
    is_gaming_profile_active,
    is_protected_gaming_ip,
    is_trusted_signed_binary_cached,
)

logger = logging.getLogger('crazyalchemy.firewall.beaconshaper')

TRUSTED_BEACON_PROCESSES: Set[str] = {
    "antigravity.exe", "code.exe", "cursor.exe", "git.exe", "system",
    "devenv.exe", "idea64.exe", "pycharm64.exe", "clion64.exe",
    "rider64.exe", "webstorm64.exe", "rust-analyzer.exe",
    "onedrive.exe", "teams.exe", "ms-teams.exe", "outlook.exe", "thunderbird.exe",
    "slack.exe", "dropbox.exe", "spotify.exe", "zoom.exe",
} | TRUSTED_WEB_BROWSER_PROCESSES | TRUSTED_GAMING_AND_VOICE_PROCESSES


@dataclass
class BeaconTargetTelemetry:
    remote_host: str
    connection_timestamps: List[float] = field(default_factory=list)
    intervals: List[float] = field(default_factory=list)
    dominant_frequency_hz: float = 0.0
    estimated_beacon_interval_sec: float = 0.0
    spectral_peak_power: float = 0.0
    coefficient_of_variation: float = 1.0
    is_beacon_confirmed: bool = False
    is_tarpitted: bool = False
    last_seen: float = 0.0


@dataclass
class BeaconAlert:
    remote_host: str
    process_name: str
    estimated_interval_sec: float
    confidence_score: float
    action_taken: str  # "TARPITTED", "BLOCKED", "ALERT"
    spectral_power: float
    timestamp: float

    def to_dict(self) -> Dict[str, Any]:
        return {
            "remote_host": self.remote_host,
            "process_name": self.process_name,
            "estimated_interval_sec": round(self.estimated_interval_sec, 2),
            "confidence_score": round(self.confidence_score, 3),
            "action_taken": self.action_taken,
            "spectral_power": round(self.spectral_power, 3),
            "timestamp": self.timestamp,
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp))
        }


class BeaconEntropyShaper:
    """
    Mathematical C2 Beacon Frequency Shaper & Phantom Tarpit Engine.
    Examines packet arrival intervals to unmask covert TLS/HTTPS heartbeats.
    """

    def __init__(self, tarpit_callback: Optional[Any] = None, auto_block: bool = False):
        self._lock = threading.RLock()
        self.tarpit_callback = tarpit_callback

        # Host telemetry: "remote_ip:port" -> BeaconTargetTelemetry
        self._targets: Dict[str, BeaconTargetTelemetry] = {}
        self._alerts: List[BeaconAlert] = []
        self._total_beacons_trapped = 0
        self._is_enabled = True
        self._auto_block = bool(auto_block)

    def set_auto_block(self, enabled: bool):
        with self._lock:
            self._auto_block = bool(enabled)

    def is_auto_block_enabled(self) -> bool:
        with self._lock:
            return self._auto_block

    def is_enabled(self) -> bool:
        with self._lock:
            return self._is_enabled

    def set_enabled(self, enabled: bool):
        with self._lock:
            self._is_enabled = bool(enabled)

    def clear_telemetry(self):
        """Clears tracked endpoint telemetry, beacon alerts, and trap counters."""
        with self._lock:
            self._targets.clear()
            self._alerts.clear()
            self._total_beacons_trapped = 0

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "is_enabled": self._is_enabled,
                "monitored_endpoints": len(self._targets),
                "total_beacons_trapped": self._total_beacons_trapped,
                "active_tarpits_count": sum(1 for t in self._targets.values() if t.is_tarpitted),
                "recent_alerts_count": len(self._alerts)
            }

    def get_active_beacons(self) -> List[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            res = []
            for k, v in self._targets.items():
                if v.is_beacon_confirmed:
                    if v.last_seen > 0 and (now - v.last_seen) > 21600:
                        v.is_beacon_confirmed = False
                        v.is_tarpitted = False
                        continue
                    proc_part, addr_part = k.split("|", 1) if "|" in k else ("", k)
                    remote_port = 0
                    addr_s = addr_part.strip()
                    if addr_s.startswith("]") is False and addr_s.startswith("[") and "]:" in addr_s:
                        try:
                            remote_port = int(addr_s.rsplit("]:", 1)[1])
                        except ValueError:
                            remote_port = 0
                    elif ":" in addr_s and addr_s.count(":") == 1:
                        try:
                            remote_port = int(addr_s.rsplit(":", 1)[1])
                        except ValueError:
                            remote_port = 0
                    res.append({
                        "endpoint": k,
                        "process_name": proc_part or "Unknown",
                        "remote_port": remote_port,
                        "last_seen": v.last_seen,
                        "interval_sec": round(v.estimated_beacon_interval_sec, 2),
                        "spectral_peak": round(v.spectral_peak_power, 3),
                        "cv": round(v.coefficient_of_variation, 3),
                        "is_tarpitted": v.is_tarpitted,
                        "action_taken": "IP Blocked (Firewall)" if v.is_tarpitted else "Monitoring",
                        "samples_count": len(v.intervals)
                    })
            return res

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return [a.to_dict() for a in self._alerts[-limit:][::-1]]

    def record_connection_event(
        self,
        remote_ip: str,
        remote_port: int,
        process_name: str = "Unknown",
        protocol: str = "TCP",
        exe_path: str = "",
        pid: int = 0,
    ) -> Tuple[bool, Optional[BeaconAlert]]:
        """
        Records an outbound TCP socket connection timestamp and re-computes
        interval Discrete Fourier Transform (DFT) to detect periodic C2 check-ins.
        Skips UDP datagram traffic, non-routable/critical infrastructure IPs,
        gaming/anti-cheat processes, and Authenticode-signed trusted binaries.
        """
        with self._lock:
            enabled = self._is_enabled
        if not enabled or not remote_ip or (pid and pid == os.getpid()):
            return False, None

        # Only evaluate TCP outbound sessions; games/voice/QUIC/STUN constantly cycle ephemeral UDP sockets
        if (protocol or "TCP").strip().upper() != "TCP":
            return False, None

        if is_gaming_profile_active():
            return False, None

        if is_protected_gaming_ip(remote_ip):
            return False, None

        proc_clean = (process_name or "").lower()
        exe_norm = (exe_path or "").lower().replace("/", "\\")
        try:
            from backend.antivirus import is_antivirus_process, is_antivirus_program_file
            if exe_path and is_antivirus_program_file(exe_path):
                return False, None
            if pid and pid > 4 and proc_clean in {
                "crazy alchemy.exe", "crazyalchemy.exe", "crazy_alchemy.exe",
                "crazyalchemyservice.exe", "vitorius_service.exe", "vitoriusfirewallwin.exe",
                "python.exe", "pythonw.exe", "python3.exe", "py.exe", "pyw.exe",
            }:
                import psutil
                if is_antivirus_process(psutil.Process(pid)):
                    return False, None
        except Exception:
            pass
        if proc_clean == "svchost.exe":
            win_root = os.environ.get("SystemRoot", r"C:\Windows").lower().replace("/", "\\").rstrip("\\")
            if exe_norm.startswith(f"{win_root}\\system32\\") or exe_norm.startswith(f"{win_root}\\syswow64\\"):
                return False, None
        elif proc_clean in TRUSTED_BEACON_PROCESSES or is_gaming_or_anticheat_process(proc_clean, exe_path):
            return False, None

        if exe_path and is_trusted_signed_binary_cached(exe_path):
            return False, None

        try:
            from backend.vpn_intel import is_active_vpn_gateway_ip, is_recognized_vpn_process
            if is_active_vpn_gateway_ip(remote_ip):
                return False, None
            is_vpn, _vpn_name = is_recognized_vpn_process(pid=pid, process_name=proc_clean, exe_path=exe_path)
            if is_vpn:
                return False, None
        except Exception:
            pass

        endpoint_key = f"[{remote_ip}]:{remote_port}" if ":" in remote_ip else f"{remote_ip}:{remote_port}"
        target_key = f"{proc_clean or 'unknown'}|{endpoint_key}"
        now = time.time()

        with self._lock:
            if target_key not in self._targets:
                if len(self._targets) >= 512:
                    # Evict oldest unconfirmed target first, or oldest overall
                    evict_candidates = [
                        (t.last_seen, k) for k, t in self._targets.items() if not t.is_beacon_confirmed
                    ] or [(t.last_seen, k) for k, t in self._targets.items()]
                    evict_candidates.sort()
                    for _, k_old in evict_candidates[:max(1, len(self._targets) - 480)]:
                        self._targets.pop(k_old, None)
                self._targets[target_key] = BeaconTargetTelemetry(remote_host=endpoint_key)

            target = self._targets[target_key]
            # If seen recently (e.g. within 1.5s), don't record duplicate timestamp
            if target.connection_timestamps and (now - target.connection_timestamps[-1]) < 1.5:
                return False, None

            prev_last_seen = target.last_seen
            target.last_seen = now
            target.connection_timestamps.append(now)

            # Keep window of last 24 timestamps
            if len(target.connection_timestamps) > 24:
                target.connection_timestamps.pop(0)

            # Calculate intervals
            if len(target.connection_timestamps) >= 2:
                ts = target.connection_timestamps
                target.intervals = [ts[i] - ts[i - 1] for i in range(1, len(ts))]

            # Need at least 10 interval samples to avoid short-burst false positives
            if len(target.intervals) < 10:
                return False, None

            # Calculate mean and standard deviation
            intervals = target.intervals
            n = len(intervals)
            mean_int = sum(intervals) / n
            if mean_int < 0.5:  # Ignore ultra-rapid connection bursts (e.g. web page asset downloads)
                return False, None

            variance = sum((x - mean_int) ** 2 for x in intervals) / n
            std_dev = math.sqrt(variance)
            cv = std_dev / mean_int if mean_int > 0 else 1.0
            target.coefficient_of_variation = cv
            ts_snapshot = list(target.connection_timestamps)

        # Compute DFT spectral peak outside self._lock so high-connection bursts never block readers
        peak_power, dom_freq = self._compute_spectral_peak(ts_snapshot)

        with self._lock:
            target.spectral_peak_power = peak_power
            target.dominant_frequency_hz = dom_freq

            # Expire stale confirmed entries older than 6 hours so the 512-entry map cannot saturate permanently
            if target.is_beacon_confirmed and prev_last_seen > 0 and (now - prev_last_seen) > 21600:
                target.is_beacon_confirmed = False
                target.is_tarpitted = False
            # Require low jitter variance AND strong periodicity (handles jittered beacons cleanly)
            # over >= 10 intervals with realistic beacon cadence (mean >= 3.0s)
            is_periodic = (cv < 0.28 and peak_power >= 0.78) or (cv < 0.22 and peak_power >= 0.25)
            if mean_int >= 3.0 and is_periodic and not target.is_beacon_confirmed:
                target.is_beacon_confirmed = True
                target.estimated_beacon_interval_sec = mean_int
                tarpit_cb = self.tarpit_callback
                auto_blk = self._auto_block
            else:
                return False, None

        tarpitted = False
        action_taken = "DETECTED (Monitor Only)"
        if tarpit_cb and auto_blk:
            try:
                try:
                    cb_res = tarpit_cb(remote_ip, remote_port, process_name, exe_path=exe_path, pid=pid)
                except TypeError:
                    cb_res = tarpit_cb(remote_ip, remote_port, process_name)
                tarpitted = True if cb_res is None else bool(cb_res)
                action_taken = "TARPITTED" if tarpitted else "DETECTED (Protected/Unblocked)"
            except Exception as e:
                action_taken = "DETECTED (Tarpit Error)"
                logger.error(f"Tarpit callback error: {e}")

        alert = BeaconAlert(
            remote_host=endpoint_key,
            process_name=process_name,
            estimated_interval_sec=mean_int,
            confidence_score=min(0.99, max(0.60, 1.0 - cv + (peak_power * 0.3))),
            action_taken=action_taken,
            spectral_power=peak_power,
            timestamp=now
        )

        with self._lock:
            t_obj = self._targets.get(target_key)
            if t_obj is not None:
                t_obj.is_tarpitted = tarpitted
            if tarpitted:
                self._total_beacons_trapped += 1
            self._alerts.append(alert)
            if len(self._alerts) > 500:
                self._alerts = self._alerts[-500:]

        log_fn = logger.critical if tarpitted else logger.warning
        log_fn(
            f"📡 [BeaconShaper] COVERT C2 BEACON DETECTED! Endpoint '{endpoint_key}' ({process_name}) "
            f"exhibits periodic check-ins every ~{mean_int:.1f}s (CV={cv:.2f}, SpectralPower={peak_power:.2f}). "
            f"Action: {action_taken}"
        )

        return True, alert

    def _compute_spectral_peak(self, timestamps: List[float]) -> Tuple[float, float]:
        """
        Computes coherent phase spectral power (Rayleigh Z / DFT) over connection
        arrival times t_k relative to t_0, avoiding subharmonic aliasing on constant periods.
        Returns (normalized_peak_power, dominant_frequency_hz).
        """
        m = len(timestamps)
        if m < 5:
            return 0.0, 0.0

        t0 = timestamps[0]
        rel_times = [t - t0 for t in timestamps]
        intervals = [timestamps[i] - timestamps[i - 1] for i in range(1, m)]
        sorted_int = sorted(intervals)
        median_int = sorted_int[len(sorted_int) // 2]
        if median_int < 1.0:
            return 0.0, 0.0

        # Search candidate fundamental periods near observed inter-arrival cadence (0.65x..1.5x median)
        min_period = max(2.0, median_int * 0.65)
        max_period = min(3600.0, max(min_period + 2.0, median_int * 1.5))
        step = max(0.5, (max_period - min_period) / 60.0)

        candidate_periods: List[float] = []
        p = min_period
        while p <= max_period + 1e-6:
            candidate_periods.append(p)
            p += step
        if median_int >= 2.0:
            candidate_periods.append(median_int)

        max_power = 0.0
        dom_f = 0.0
        m_sq = float(m * m)

        for period in candidate_periods:
            f = 1.0 / period
            real_sum = sum(math.cos(2.0 * math.pi * f * dt) for dt in rel_times)
            imag_sum = sum(math.sin(2.0 * math.pi * f * dt) for dt in rel_times)
            power = (real_sum * real_sum + imag_sum * imag_sum) / m_sq
            if power > max_power + 1e-9 or (abs(power - max_power) <= 1e-9 and period > (1.0 / dom_f if dom_f > 0 else 0.0)):
                max_power = power
                dom_f = f

        return min(1.0, max_power), dom_f
