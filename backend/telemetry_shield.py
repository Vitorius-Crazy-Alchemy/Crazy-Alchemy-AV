"""
Vitorius Firewall Win / Crazy Alchemy - Telemetry Shield Engine
Categorized detection, classification, firewall/OS/browser protection, and audit
integration for Windows telemetry, vendor diagnostics, analytics SDKs, and trackers.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import subprocess
import sys
import threading
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from backend.time_utils import local_now_iso

logger = logging.getLogger("vitorius.win.telemetry_shield")


# ── Categorized Telemetry Catalogs ────────────────────────────────────

# domain_suffix -> (category, vendor, description, severity)
TELEMETRY_DOMAIN_CATALOG: Dict[str, Tuple[str, str, str, str]] = {
    # 1. Windows & Microsoft OS / Office / Edge Telemetry
    "vortex.data.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Windows diagnostic telemetry endpoint", "high"),
    "vortex-win.data.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Windows 10/11 telemetry upload stream", "high"),
    "vortex-cy2.data.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Microsoft Connected User Experiences endpoint", "high"),
    "settings-win.data.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Windows settings & telemetry config sync", "medium"),
    "watson.telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Windows Error Reporting telemetry upload", "medium"),
    "telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Microsoft core telemetry service", "high"),
    "oca.telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Online Crash Analysis telemetry", "medium"),
    "sqm.telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Software Quality Metrics beacon", "medium"),
    "telecommand.telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Microsoft remote telemetry command channel", "high"),
    "telemetry.appex.bing.net": ("os_telemetry", "Microsoft Bing Telemetry", "AppEx / MSN / Search telemetry endpoint", "medium"),
    "pipe.aria.microsoft.com": ("os_telemetry", "Microsoft Aria", "Office / OneDrive Aria telemetry collector", "high"),
    "self.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Microsoft 1DS client telemetry pipeline", "high"),
    "mobile.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Windows mobile/laptop client event telemetry", "high"),
    "browser.events.data.microsoft.com": ("os_telemetry", "Microsoft Edge", "Microsoft Edge browser telemetry stream", "high"),
    "in.appcenter.ms": ("os_telemetry", "Microsoft AppCenter", "AppCenter analytics & crash telemetry", "medium"),
    "dc.services.visualstudio.com": ("os_telemetry", "Microsoft AppInsights", "Visual Studio / .NET Application Insights telemetry", "medium"),
    "ris.api.iris.microsoft.com": ("os_telemetry", "Microsoft Iris", "Windows Spotlight & recommendation telemetry", "medium"),
    "nav.smartscreen.microsoft.com": ("os_telemetry", "Microsoft SmartScreen", "SmartScreen URL telemetry probe", "low"),

    # 2. Hardware, GPU, OEM & Vendor App Telemetry
    "gfe.nvidia.com": ("vendor_telemetry", "NVIDIA GeForce", "GeForce Experience telemetry & analytics", "medium"),
    "events.gfe.nvidia.com": ("vendor_telemetry", "NVIDIA GeForce", "NVIDIA client telemetry event ingestion", "high"),
    "telemetry.gfe.nvidia.com": ("vendor_telemetry", "NVIDIA GeForce", "NVIDIA GeForce telemetry stream", "high"),
    "ls.dtrace.nvidia.com": ("vendor_telemetry", "NVIDIA Telemetry", "NVIDIA DTrace / driver crash telemetry", "medium"),
    "cc-api-data.adobe.io": ("vendor_telemetry", "Adobe Creative Cloud", "Adobe CC usage telemetry & analytics", "high"),
    "sstats.adobe.com": ("vendor_telemetry", "Adobe Analytics", "Adobe Omniture / SiteCatalyst beacon", "high"),
    "incoming.telemetry.mozilla.org": ("vendor_telemetry", "Mozilla Telemetry", "Firefox diagnostic telemetry pipeline", "medium"),
    "telemetry-incoming.r53.services.mozilla.com": ("vendor_telemetry", "Mozilla Telemetry", "Mozilla telemetry ingest edge", "medium"),
    "crash-stats.mozilla.com": ("vendor_telemetry", "Mozilla CrashStats", "Mozilla crash report telemetry", "low"),
    "metrics.icloud.com": ("vendor_telemetry", "Apple Metrics", "Apple iCloud / iTunes telemetry metrics", "medium"),
    "metrics.mzstatic.com": ("vendor_telemetry", "Apple Metrics", "Apple media services analytics endpoint", "medium"),
    "telemetry.dropbox.com": ("vendor_telemetry", "Dropbox Telemetry", "Dropbox desktop client telemetry", "medium"),
    "telemetry.jetbrains.com": ("vendor_telemetry", "JetBrains Telemetry", "IDE usage telemetry collector", "low"),
    "telemetry.sdk.xboxlive.com": ("vendor_telemetry", "Xbox Live SDK", "Gaming & Xbox Live diagnostic telemetry", "medium"),
    "prod.telemetry.ros.rockstargames.com": ("vendor_telemetry", "Rockstar Telemetry", "Game launcher telemetry collector", "medium"),

    # 3. Crash Reporters, Observability & App Analytics SDKs
    "sentry.io": ("crash_analytics", "Sentry", "Application crash & breadcrumbs telemetry", "medium"),
    "ingest.sentry.io": ("crash_analytics", "Sentry", "Sentry event ingestion collector", "medium"),
    "browser-intake-datadoghq.com": ("crash_analytics", "Datadog RUM", "Datadog real-user monitoring telemetry", "high"),
    "http-intake.logs.datadoghq.com": ("crash_analytics", "Datadog Logs", "Datadog remote log telemetry", "high"),
    "crashlytics.com": ("crash_analytics", "Google Crashlytics", "Mobile/desktop crash analytics", "medium"),
    "firebase-settings.crashlytics.com": ("crash_analytics", "Firebase Crashlytics", "Firebase telemetry configuration", "medium"),
    "app-measurement.com": ("crash_analytics", "Google App Measurement", "App telemetry & conversion SDK", "high"),
    "bugsnag.com": ("crash_analytics", "Bugsnag", "Error & session telemetry SDK", "medium"),
    "rollbar.com": ("crash_analytics", "Rollbar", "Remote error & state telemetry", "medium"),
    "raygun.com": ("crash_analytics", "Raygun", "Application performance & crash tracking", "medium"),
    "newrelic.com": ("crash_analytics", "New Relic", "Browser & APM telemetry beacon", "medium"),
    "bam.nr-data.net": ("crash_analytics", "New Relic Beacon", "New Relic browser telemetry sink", "medium"),
    "logentries.com": ("crash_analytics", "Rapid7 Logentries", "Remote event logging beacon", "medium"),
    "logrocket.io": ("crash_analytics", "LogRocket", "Session replay & telemetry stream", "high"),

    # 4. Browser Trackers, Session Replay & AdTech Beacons
    "google-analytics.com": ("browser_tracker", "Google Analytics", "Cross-site web analytics tracker", "high"),
    "analytics.google.com": ("browser_tracker", "Google Analytics 4", "GA4 event measurement stream", "high"),
    "googletagmanager.com": ("browser_tracker", "Google Tag Manager", "Tracking container & tag loader", "medium"),
    "hotjar.com": ("browser_tracker", "Hotjar Replay", "Mouse movement & session replay tracker", "high"),
    "script.hotjar.com": ("browser_tracker", "Hotjar Replay", "Hotjar recording payload loader", "high"),
    "scorecardresearch.com": ("adtech_beacon", "Comscore", "Cross-site audience measurement beacon", "high"),
    "quantserve.com": ("adtech_beacon", "Quantcast", "Audience profiling tracking pixel", "high"),
    "mc.yandex.ru": ("browser_tracker", "Yandex Metrica", "Web telemetry & session replay beacon", "high"),
    "metrika.yandex.ru": ("browser_tracker", "Yandex Metrica", "Yandex analytics tracking script", "high"),
    "mouseflow.com": ("browser_tracker", "Mouseflow", "Keystroke & cursor session recorder", "high"),
    "statcounter.com": ("browser_tracker", "StatCounter", "Visitor fingerprinting & analytics beacon", "medium"),
    "branch.io": ("browser_tracker", "Branch Metrics", "Cross-app attribution & fingerprint tracker", "high"),
    "adjust.com": ("adtech_beacon", "Adjust", "Device attribution & behavioral tracker", "high"),
    "appsflyer.com": ("adtech_beacon", "AppsFlyer", "Attribution telemetry collector", "high"),
    "mixpanel.com": ("browser_tracker", "Mixpanel", "User event funnel telemetry", "high"),
    "segment.io": ("browser_tracker", "Twilio Segment", "Customer data & identity telemetry hub", "high"),
    "segment.com": ("browser_tracker", "Twilio Segment", "Segment tracking API endpoint", "high"),
    "heapanalytics.com": ("browser_tracker", "Heap Analytics", "Autocapture UI event telemetry", "high"),
    "connect.facebook.net": ("adtech_beacon", "Meta Pixel", "Meta cross-site social tracking SDK", "high"),
    "pixel.facebook.com": ("adtech_beacon", "Meta Pixel", "Meta conversion & tracking pixel", "high"),
    "analytics.twitter.com": ("adtech_beacon", "X / Twitter Analytics", "Cross-site social conversion pixel", "high"),
    "analytics.tiktok.com": ("adtech_beacon", "TikTok Pixel", "TikTok telemetry & behavioral pixel", "high"),
    "bat.bing.com": ("adtech_beacon", "Microsoft Ads UET", "Bing Ads conversion tracking beacon", "high"),
    "ads.linkedin.com": ("adtech_beacon", "LinkedIn Insight", "LinkedIn advertising conversion tracker", "high"),
    "px.ads.linkedin.com": ("adtech_beacon", "LinkedIn Insight", "LinkedIn pixel collector", "high"),
    "clarity.ms": ("browser_tracker", "Microsoft Clarity", "Heatmap & session replay telemetry", "high"),
    "crazyegg.com": ("browser_tracker", "CrazyEgg", "Click heatmap & user session tracker", "medium"),
    "fullstory.com": ("browser_tracker", "FullStory", "DOM & session replay telemetry recorder", "high"),
    "amplitude.com": ("browser_tracker", "Amplitude", "Product behavioral telemetry API", "high"),
    "onesignal.com": ("browser_tracker", "OneSignal", "Push engagement & device profiling SDK", "medium"),
    "smartlook.com": ("browser_tracker", "Smartlook", "Screen recording analytics beacon", "high"),
    "inspectlet.com": ("browser_tracker", "Inspectlet", "Session replay & form telemetry", "high"),
    "optimizely.com": ("browser_tracker", "Optimizely", "A/B experimentation telemetry", "medium"),
    "pendo.io": ("browser_tracker", "Pendo", "Product usage analytics tracker", "medium"),
    "doubleclick.net": ("adtech_beacon", "Google DoubleClick", "Cross-site ad & telemetry profiling network", "high"),
    "googlesyndication.com": ("adtech_beacon", "Google AdSense", "Ad serving & impression telemetry", "medium"),
    "googleadservices.com": ("adtech_beacon", "Google AdServices", "Conversion tracking & click telemetry", "medium"),
    "adnxs.com": ("adtech_beacon", "Xandr AppNexus", "Programmatic RTB ad tracking", "high"),
    "criteo.com": ("adtech_beacon", "Criteo", "Cross-site retargeting telemetry", "high"),
    "taboola.com": ("adtech_beacon", "Taboola", "Content recommendation tracking pixel", "medium"),
    "outbrain.com": ("adtech_beacon", "Outbrain", "Sponsored feed behavioral tracking", "medium"),
}

# Process image name (lowercase) -> (category, vendor, description, severity)
TELEMETRY_PROCESS_CATALOG: Dict[str, Tuple[str, str, str, str]] = {
    "compattelrunner.exe": ("os_telemetry", "Microsoft CompatTel", "Windows Compatibility Telemetry Runner", "high"),
    "diagtrack.exe": ("os_telemetry", "Microsoft DiagTrack", "Connected User Experiences & Telemetry daemon", "high"),
    "devicecensus.exe": ("os_telemetry", "Microsoft DeviceCensus", "Windows hardware/usage inventory telemetry", "medium"),
    "wermgr.exe": ("os_telemetry", "Windows Error Reporting", "Windows Error Reporting background uploader", "medium"),
    "werfault.exe": ("os_telemetry", "Windows Error Reporting", "Crash dump collector & telemetry reporter", "medium"),
    "feedbackhub.exe": ("os_telemetry", "Windows Feedback", "Windows Feedback Hub telemetry client", "low"),
    "utcsvc.exe": ("os_telemetry", "Microsoft UTC", "Unified Telemetry Client service", "high"),
    "mousocoreworker.exe": ("os_telemetry", "Windows Update USO", "Update telemetry & diagnostic check worker", "low"),
    "nvtelemetrycontainer.exe": ("vendor_telemetry", "NVIDIA Telemetry", "NVIDIA Container Telemetry uploader", "high"),
    "nvbackend.exe": ("vendor_telemetry", "NVIDIA GeForce", "NVIDIA GeForce telemetry & update beacon", "medium"),
    "ccxprocess.exe": ("vendor_telemetry", "Adobe Creative Cloud", "Adobe CCX background telemetry daemon", "medium"),
    "adobeipcbroker.exe": ("vendor_telemetry", "Adobe Telemetry", "Adobe IPC & analytics broker", "medium"),
    "adobearm.exe": ("vendor_telemetry", "Adobe Updater", "Adobe Reader update & usage telemetry", "low"),
    "armsvc.exe": ("vendor_telemetry", "Adobe Update Service", "Adobe update telemetry service", "low"),
    "crashpad_handler.exe": ("crash_analytics", "Crashpad Telemetry", "Application crash telemetry uploader", "low"),
    "googleupdate.exe": ("vendor_telemetry", "Google Update", "Google software telemetry & update ping", "low"),
    "microsoftedgeupdate.exe": ("os_telemetry", "Edge Update", "Edge background update & usage ping", "low"),
    "telemetry.exe": ("vendor_telemetry", "Generic Telemetry", "Standalone telemetry daemon process", "high"),
}

# Hostname substring heuristics for unrecognized telemetry domains
_TELEMETRY_HOST_RE = re.compile(
    r"(?:^|[.-])(telemetry|metrics|analytics|tracking|tracker|beacon|crashlytics|"
    r"app-measurement|events\.data|watson\.|sqm\.|diagtrack|mixpanel|hotjar|fullstory|clarity\.ms)(?:[.-]|$)",
    re.IGNORECASE,
)

TELEMETRY_URL_PATHS: Tuple[str, ...] = (
    "yandex.ru/metrika",
    "facebook.com/tr",
    "google-analytics.com/g/collect",
    "clarity.ms/collect",
    "/v1/telemetry",
    "/telemetry/v1",
    "/api/v1/track",
)

# Dedicated telemetry sinkhole IPs when unambiguously known (never overload generic shared CDNs)
KNOWN_TELEMETRY_IPS: Dict[str, Tuple[str, str, str]] = {
    # Microsoft Diagnostics / legacy telemetry fixed collectors often queried in enterprise tests
    "13.107.5.88": ("os_telemetry", "Microsoft Telemetry", "Known Microsoft telemetry collector"),
    "20.42.65.88": ("os_telemetry", "Microsoft Events", "Known Microsoft 1DS events endpoint"),
    "20.42.73.28": ("os_telemetry", "Microsoft Telemetry", "Known Microsoft diagnostic collector"),
    "52.182.143.210": ("os_telemetry", "Microsoft Vortex", "Known Microsoft Vortex telemetry endpoint"),
    "198.51.100.42": ("browser_tracker", "Tracker Simulation", "RFC 5737 TEST-NET telemetry test endpoint"),
}

VALID_TELEMETRY_MODES: Tuple[str, ...] = ("monitor", "strict", "paranoid")


def _extract_host(raw: str) -> str:
    txt = str(raw or "").strip().lower()
    if not txt:
        return ""
    if "://" in txt:
        try:
            txt = urllib.parse.urlparse(txt).hostname or txt
        except Exception:
            pass
    txt = txt.split("/")[0].split(":")[0].strip(".")
    return txt


@dataclass
class TelemetryVerdict:
    is_telemetry: bool = False
    category: str = ""
    vendor: str = ""
    matched_indicator: str = ""
    matched_by: str = ""  # domain | process | url_path | ip | custom | heuristic
    severity: str = "info"
    action: str = "NONE"  # BLOCKED | EXPOSED | PERMITTED | AUDIT_ONLY | NONE
    description: str = ""
    risk_score: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class TelemetryEventRecord:
    timestamp: float
    timestamp_str: str
    ip: str
    hostname: str
    process_name: str
    pid: int
    port: int
    category: str
    vendor: str
    action: str
    matched_by: str
    details: str
    severity: str = "medium"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class TelemetryShieldEngine:
    """
    Unified Telemetry Protection & Recognition Engine.
    - Classifies domains, URLs, processes, and IPs across OS, Vendor, Crash SDK, and AdTech telemetry.
    - Integrates with WindowsFirewallCore, BrowserCompanionServer, and OS Privacy Registry/Services.
    - Feeds recognizable telemetry verdicts & events into Audit Enterprise and Gibson 3D Map.
    """

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        fw_core: Any = None,
        profiles: Any = None,
        fw_logger: Any = None,
    ):
        if data_dir is None:
            try:
                from backend.paths import get_runtime_data_dir
                data_dir = get_runtime_data_dir()
            except Exception:
                data_dir = Path.home() / ".vitorius_firewall_win"
        self.data_dir = Path(data_dir)
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

        self.fw_core = fw_core
        self.profiles = profiles
        self.fw_logger = fw_logger

        self.state_file = self.data_dir / "telemetry_shield_state.json"
        self._lock = threading.RLock()

        # IP <-> hostname evidence from DNS/SNI/PTR/BrowserCompanion
        self._ip_hosts: Dict[str, Tuple[str, str, float]] = {}
        self._host_ips: Dict[str, Set[str]] = {}

        # User-defined custom telemetry rules
        self._custom_domains: Set[str] = set()
        self._custom_ips: Set[str] = set()
        self._custom_processes: Set[str] = set()
        self._allowlisted_domains: Set[str] = set()

        # Live telemetry event ledger + counters
        self._events: List[TelemetryEventRecord] = []
        self._dedup_last_seen: Dict[Tuple[str, str, str, str], float] = {}
        self._detected_counts: Dict[str, int] = {"blocked": 0, "exposed": 0, "total": 0}
        self._vendor_hits: Dict[str, Dict[str, int]] = {}
        self._os_backup: Dict[str, Any] = {}
        self._audit_sink: Optional[Callable[[TelemetryEventRecord], None]] = None

        self._load_state()

    def attach_audit_sink(self, cb: Optional[Callable[[TelemetryEventRecord], None]]) -> None:
        with self._lock:
            self._audit_sink = cb

    def _load_state(self) -> None:
        if not self.state_file.exists():
            return
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            if not isinstance(raw, dict):
                return
            with self._lock:
                self._custom_domains = {
                    _extract_host(x) for x in raw.get("custom_domains", []) if _extract_host(x)
                }
                self._custom_ips = {
                    str(x).strip() for x in raw.get("custom_ips", []) if str(x).strip()
                }
                self._custom_processes = {
                    str(x).strip().lower() for x in raw.get("custom_processes", []) if str(x).strip()
                }
                self._allowlisted_domains = {
                    _extract_host(x) for x in raw.get("allowlisted_domains", []) if _extract_host(x)
                }
                if isinstance(raw.get("os_backup"), dict):
                    self._os_backup = dict(raw["os_backup"])
        except Exception as exc:
            logger.debug(f"Could not load telemetry shield state: {exc}")

    def _save_state(self) -> None:
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            with self._lock:
                payload = {
                    "custom_domains": sorted(self._custom_domains),
                    "custom_ips": sorted(self._custom_ips),
                    "custom_processes": sorted(self._custom_processes),
                    "allowlisted_domains": sorted(self._allowlisted_domains),
                    "os_backup": self._os_backup,
                    "updated_at": local_now_iso(timespec="seconds"),
                }
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            os.replace(tmp, self.state_file)
        except Exception as exc:
            logger.debug(f"Could not persist telemetry shield state: {exc}")

    # ── Settings Helpers ──────────────────────────────────────────────

    def _get_setting(self, key: str, default: Any = True) -> Any:
        if self.profiles and hasattr(self.profiles, "get_setting"):
            return self.profiles.get_setting(key, default)
        return default

    def is_enabled(self) -> bool:
        return bool(self._get_setting("telemetry_protection_enabled", True))

    def get_mode(self) -> str:
        mode = str(self._get_setting("telemetry_protection_mode", "strict") or "strict").strip().lower()
        return mode if mode in VALID_TELEMETRY_MODES else "strict"

    def set_config(
        self,
        *,
        enabled: Optional[bool] = None,
        mode: Optional[str] = None,
        block_os_domains: Optional[bool] = None,
        block_vendor_trackers: Optional[bool] = None,
        block_browser_beacons: Optional[bool] = None,
    ) -> None:
        updates: Dict[str, Any] = {}
        if enabled is not None:
            updates["telemetry_protection_enabled"] = bool(enabled)
        if mode is not None and str(mode).lower() in VALID_TELEMETRY_MODES:
            updates["telemetry_protection_mode"] = str(mode).lower()
        if block_os_domains is not None:
            updates["telemetry_block_os_domains"] = bool(block_os_domains)
        if block_vendor_trackers is not None:
            updates["telemetry_block_vendor_trackers"] = bool(block_vendor_trackers)
        if block_browser_beacons is not None:
            updates["telemetry_block_browser_beacons"] = bool(block_browser_beacons)
        if updates and self.profiles and hasattr(self.profiles, "update_settings"):
            self.profiles.update_settings(updates)

    def reset_to_defaults(self, *, revert_os_hardening: bool = True, dry_run_os: bool = False) -> bool:
        """Clears custom telemetry rules, allowlists, events, counters, and reverts OS telemetry locks."""
        if revert_os_hardening and self._os_backup:
            try:
                self.harden_windows_telemetry(enable=False, dry_run=dry_run_os)
            except Exception as exc:
                logger.debug(f"Could not revert Windows telemetry OS hardening during reset: {exc}")

        with self._lock:
            self._ip_hosts.clear()
            self._host_ips.clear()
            self._custom_domains.clear()
            self._custom_ips.clear()
            self._custom_processes.clear()
            self._allowlisted_domains.clear()
            self._events.clear()
            self._dedup_last_seen.clear()
            self._detected_counts = {"blocked": 0, "exposed": 0, "total": 0}
            self._vendor_hits.clear()
            self._os_backup.clear()

        try:
            self.state_file.unlink(missing_ok=True)
        except Exception as exc:
            logger.debug(f"Could not remove telemetry shield state file: {exc}")

        if self.profiles and hasattr(self.profiles, "update_settings"):
            try:
                self.profiles.update_settings({
                    "telemetry_protection_enabled": True,
                    "telemetry_protection_mode": "strict",
                    "telemetry_block_os_domains": True,
                    "telemetry_block_vendor_trackers": True,
                    "telemetry_block_browser_beacons": True,
                    "telemetry_harden_windows_os": False,
                })
            except Exception:
                pass
        return True

    def get_all_tracker_domains(self) -> Set[str]:
        """Exports combined built-in + user-defined tracker/telemetry domains (excluding allowlist)."""
        with self._lock:
            combined = set(TELEMETRY_DOMAIN_CATALOG.keys()) | set(self._custom_domains)
            combined -= self._allowlisted_domains
        return combined

    # ── Custom Rule Management ────────────────────────────────────────

    def add_custom_rule(self, indicator_type: str, value: str) -> bool:
        val = str(value or "").strip()
        if not val:
            return False
        kind = str(indicator_type or "").strip().lower()
        with self._lock:
            if kind == "domain":
                host = _extract_host(val)
                if not host or "." not in host:
                    return False
                self._allowlisted_domains.discard(host)
                self._custom_domains.add(host)
            elif kind == "ip":
                try:
                    norm_ip = str(ipaddress.ip_address(val.strip("[]")))
                except ValueError:
                    return False
                self._custom_ips.add(norm_ip)
            elif kind == "process":
                pname = Path(val).name.lower()
                if not pname:
                    return False
                self._custom_processes.add(pname)
            elif kind == "allow_domain":
                host = _extract_host(val)
                if not host:
                    return False
                self._allowlisted_domains.add(host)
            else:
                return False
        self._save_state()
        return True

    def remove_custom_rule(self, indicator_type: str, value: str) -> bool:
        val = str(value or "").strip()
        kind = str(indicator_type or "").strip().lower()
        removed = False
        with self._lock:
            if kind == "domain":
                h = _extract_host(val)
                removed = h in self._custom_domains
                self._custom_domains.discard(h)
            elif kind == "ip":
                removed = val in self._custom_ips
                self._custom_ips.discard(val)
            elif kind == "process":
                p = val.lower()
                removed = p in self._custom_processes
                self._custom_processes.discard(p)
            elif kind == "allow_domain":
                h = _extract_host(val)
                removed = h in self._allowlisted_domains
                self._allowlisted_domains.discard(h)
        if removed:
            self._save_state()
        return removed

    def get_custom_rules(self) -> Dict[str, List[str]]:
        with self._lock:
            return {
                "domains": sorted(self._custom_domains),
                "ips": sorted(self._custom_ips),
                "processes": sorted(self._custom_processes),
                "allowlisted_domains": sorted(self._allowlisted_domains),
            }

    # ── Hostname / DNS / SNI Observation Cache ────────────────────────

    def observe_hostname(self, ip: str, hostname: str, source: str = "dns") -> None:
        raw_ip = str(ip or "").strip().strip("[]")
        host = _extract_host(hostname)
        if not raw_ip or not host or "." not in host:
            return
        try:
            norm_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            return
        with self._lock:
            self._ip_hosts[norm_ip] = (host, str(source or "dns"), time.time())
            ips = self._host_ips.setdefault(host, set())
            ips.add(norm_ip)
            if len(self._ip_hosts) > 6000:
                oldest = sorted(self._ip_hosts.items(), key=lambda kv: kv[1][2])[:1500]
                for k, (old_h, _, _) in oldest:
                    self._ip_hosts.pop(k, None)
                    if old_h in self._host_ips:
                        self._host_ips[old_h].discard(k)
                        if not self._host_ips[old_h]:
                            self._host_ips.pop(old_h, None)

    def get_observed_hostname(self, ip: str) -> str:
        raw_ip = str(ip or "").strip().strip("[]")
        with self._lock:
            entry = self._ip_hosts.get(raw_ip)
            if entry:
                return entry[0]
        return ""

    # ── Classification Engine ─────────────────────────────────────────

    def classify_domain_or_url(self, url_or_domain: str) -> TelemetryVerdict:
        raw = str(url_or_domain or "").strip()
        host = _extract_host(raw)
        if not host:
            return TelemetryVerdict()

        with self._lock:
            if self._matches_suffix(host, self._allowlisted_domains):
                return TelemetryVerdict()
            custom_dom_hit = self._matches_suffix(host, self._custom_domains)

        if custom_dom_hit:
            return TelemetryVerdict(
                is_telemetry=True,
                category="custom_telemetry",
                vendor="User Watchlist Telemetry",
                matched_indicator=host,
                matched_by="custom",
                severity="high",
                description=f"User telemetry domain match: {host}",
                risk_score=78,
            )

        # Exact or suffix catalog lookup
        cat_match = self._lookup_domain_catalog(host)
        if cat_match is not None:
            cat, vendor, desc, sev = cat_match
            return TelemetryVerdict(
                is_telemetry=True,
                category=cat,
                vendor=vendor,
                matched_indicator=host,
                matched_by="domain",
                severity=sev,
                description=desc,
                risk_score=85 if sev == "high" else (65 if sev == "medium" else 40),
            )

        # URL path match
        low_raw = raw.lower()
        for pat in TELEMETRY_URL_PATHS:
            if pat in low_raw:
                return TelemetryVerdict(
                    is_telemetry=True,
                    category="browser_tracker",
                    vendor="Web Telemetry Beacon",
                    matched_indicator=pat,
                    matched_by="url_path",
                    severity="high",
                    description=f"Tracking beacon URL pattern: {pat}",
                    risk_score=75,
                )

        # Keyword pattern heuristic on hostname (skip clean benign roots already tested above)
        if _TELEMETRY_HOST_RE.search(host):
            vendor = "Microsoft Telemetry" if host.endswith(".microsoft.com") else "Third-Party Telemetry"
            cat = "os_telemetry" if "microsoft" in host or "windows" in host else "vendor_telemetry"
            return TelemetryVerdict(
                is_telemetry=True,
                category=cat,
                vendor=vendor,
                matched_indicator=host,
                matched_by="heuristic",
                severity="medium",
                description=f"Heuristic telemetry endpoint hostname: {host}",
                risk_score=60,
            )

        return TelemetryVerdict()

    def classify_connection(
        self,
        *,
        ip: str = "",
        port: int = 0,
        protocol: str = "TCP",
        program: str = "",
        exe_path: str = "",
        hostname: str = "",
        is_blocked: bool = False,
        block_reason: str = "",
    ) -> TelemetryVerdict:
        """
        Determines whether a network connection or process endpoint is telemetry-related,
        combining hostname/SNI/PTR, telemetry process identity, known telemetry IPs,
        and current firewall block posture into an Audit-ready verdict.
        """
        norm_ip = str(ip or "").strip().strip("[]")
        eff_host = _extract_host(hostname) or self.get_observed_hostname(norm_ip)
        if not eff_host and norm_ip:
            try:
                from backend.net_intel import get_cached_ptr
                ptr = get_cached_ptr(norm_ip)
                if ptr:
                    eff_host = _extract_host(ptr)
            except Exception:
                pass

        verdict = TelemetryVerdict()

        # 1. Domain / SNI / PTR signal
        if eff_host:
            verdict = self.classify_domain_or_url(eff_host)

        # 2. Telemetry Process signal
        p_name = Path(str(program or exe_path or "")).name.strip().lower()
        if not verdict.is_telemetry and p_name:
            with self._lock:
                is_custom_proc = p_name in self._custom_processes
            if is_custom_proc:
                verdict = TelemetryVerdict(
                    is_telemetry=True,
                    category="custom_telemetry",
                    vendor="User Telemetry Process",
                    matched_indicator=p_name,
                    matched_by="process",
                    severity="high",
                    description=f"User-monitored telemetry process: {p_name}",
                    risk_score=80,
                )
            elif p_name in TELEMETRY_PROCESS_CATALOG:
                cat, vendor, desc, sev = TELEMETRY_PROCESS_CATALOG[p_name]
                verdict = TelemetryVerdict(
                    is_telemetry=True,
                    category=cat,
                    vendor=vendor,
                    matched_indicator=p_name,
                    matched_by="process",
                    severity=sev,
                    description=desc,
                    risk_score=82 if sev == "high" else (62 if sev == "medium" else 42),
                )

        # 3. Direct telemetry IP / custom IP / previously telemetry-reasoned block
        if not verdict.is_telemetry and norm_ip:
            with self._lock:
                is_custom_ip = norm_ip in self._custom_ips
            if is_custom_ip:
                verdict = TelemetryVerdict(
                    is_telemetry=True,
                    category="custom_telemetry",
                    vendor="Custom Telemetry Target",
                    matched_indicator=norm_ip,
                    matched_by="custom",
                    severity="high",
                    description=f"User-flagged telemetry IP {norm_ip}",
                    risk_score=80,
                )
            elif norm_ip in KNOWN_TELEMETRY_IPS:
                cat, vendor, desc = KNOWN_TELEMETRY_IPS[norm_ip]
                verdict = TelemetryVerdict(
                    is_telemetry=True,
                    category=cat,
                    vendor=vendor,
                    matched_indicator=norm_ip,
                    matched_by="ip",
                    severity="high",
                    description=desc,
                    risk_score=80,
                )
            elif block_reason and "telemetry" in block_reason.lower():
                verdict = TelemetryVerdict(
                    is_telemetry=True,
                    category="os_telemetry",
                    vendor="Telemetry Shield Rule",
                    matched_indicator=norm_ip,
                    matched_by="ip",
                    severity="high",
                    description=block_reason,
                    risk_score=75,
                )

        if not verdict.is_telemetry:
            return verdict

        # Resolve enforcement action state so Audit Enterprise recognizes Blocked vs Exposed!
        if is_blocked or (self.fw_core and norm_ip and hasattr(self.fw_core, "is_ip_blocked") and self.fw_core.is_ip_blocked(norm_ip)):
            verdict.action = "BLOCKED"
        elif self.is_enabled() and self.get_mode() != "monitor":
            verdict.action = "EXPOSED"
        else:
            verdict.action = "AUDIT_ONLY"
        return verdict

    def should_block_category(self, category: str) -> bool:
        if not self.is_enabled():
            return False
        mode = self.get_mode()
        if mode == "monitor":
            return False
        if mode == "paranoid":
            return True
        if category == "os_telemetry":
            return bool(self._get_setting("telemetry_block_os_domains", True))
        if category in ("vendor_telemetry", "crash_analytics", "custom_telemetry"):
            return bool(self._get_setting("telemetry_block_vendor_trackers", True))
        if category in ("browser_tracker", "adtech_beacon"):
            return bool(self._get_setting("telemetry_block_browser_beacons", True))
        return True

    def evaluate_browser_request(self, url: str, domain: str) -> Optional[Dict[str, Any]]:
        """Called by BrowserCompanionServer to apply categorized telemetry protection & audit logging."""
        verdict = self.classify_domain_or_url(url or domain)
        if not verdict.is_telemetry:
            return None
        should_blk = self.should_block_category(verdict.category)
        action = "BLOCKED" if should_blk else "EXPOSED"
        self.record_telemetry_event(
            ip="",
            hostname=_extract_host(domain or url),
            process_name="Browser Companion",
            pid=0,
            port=443,
            verdict=verdict,
            action_override=action,
            details=verdict.description,
        )
        if should_blk:
            return {
                "blocked": True,
                "category": "tracker" if verdict.category in ("browser_tracker", "adtech_beacon") else "telemetry",
                "vendor": verdict.vendor,
                "telemetry_category": verdict.category,
                "reason": f"Telemetry Shield ({verdict.vendor}): {verdict.description}",
                "action": "block",
            }
        return None

    def record_telemetry_event(
        self,
        *,
        ip: str = "",
        hostname: str = "",
        process_name: str = "",
        pid: int = 0,
        port: int = 0,
        verdict: TelemetryVerdict,
        action_override: Optional[str] = None,
        details: str = "",
    ) -> None:
        if not verdict.is_telemetry:
            return
        now = time.time()
        action = action_override or verdict.action or "EXPOSED"
        dedup_k = (str(ip or hostname), str(process_name or "").lower(), verdict.vendor, action)
        with self._lock:
            prev = self._dedup_last_seen.get(dedup_k, 0.0)
            if (now - prev) < 10.0:
                return
            self._dedup_last_seen[dedup_k] = now
            if len(self._dedup_last_seen) > 4096:
                cutoff = now - 300.0
                self._dedup_last_seen = {k: t for k, t in self._dedup_last_seen.items() if t >= cutoff}

            rec = TelemetryEventRecord(
                timestamp=now,
                timestamp_str=local_now_iso(timespec="seconds"),
                ip=str(ip or ""),
                hostname=str(hostname or verdict.matched_indicator or ""),
                process_name=str(process_name or "System"),
                pid=int(pid or 0),
                port=int(port or 0),
                category=verdict.category,
                vendor=verdict.vendor,
                action=action,
                matched_by=verdict.matched_by,
                details=details or verdict.description,
                severity=verdict.severity,
            )
            self._events.insert(0, rec)
            if len(self._events) > 500:
                self._events = self._events[:500]

            self._detected_counts["total"] += 1
            if action == "BLOCKED":
                self._detected_counts["blocked"] += 1
            else:
                self._detected_counts["exposed"] += 1

            vh = self._vendor_hits.setdefault(verdict.vendor, {"blocked": 0, "exposed": 0, "total": 0})
            vh["total"] += 1
            if action == "BLOCKED":
                vh["blocked"] += 1
            else:
                vh["exposed"] += 1
            sink = self._audit_sink

        if sink is not None:
            try:
                sink(rec)
            except Exception:
                pass

    # ── Firewall & OS Telemetry Hardening ─────────────────────────────

    def block_telemetry_ip(self, ip: str, vendor: str = "Telemetry Endpoint") -> bool:
        """Blocks a specific telemetry IP via WindowsFirewallCore with an auditable Telemetry reason."""
        if not self.fw_core or not hasattr(self.fw_core, "block_ip"):
            return False
        ok = bool(self.fw_core.block_ip(ip, reason=f"Telemetry Shield Block: {vendor}"))
        if ok:
            v = self.classify_connection(ip=ip, is_blocked=True, block_reason=f"Telemetry Shield Block: {vendor}")
            if not v.is_telemetry:
                v = TelemetryVerdict(
                    is_telemetry=True,
                    category="telemetry_blocked",
                    vendor=vendor,
                    matched_indicator=ip,
                    matched_by="ip",
                    severity="high",
                    action="BLOCKED",
                    description=f"Manually blocked telemetry IP ({vendor})",
                    risk_score=75,
                )
            self.record_telemetry_event(
                ip=ip, hostname=self.get_observed_hostname(ip), verdict=v, action_override="BLOCKED"
            )
            if self.fw_logger and hasattr(self.fw_logger, "log_event"):
                self.fw_logger.log_event(
                    "telemetry_ip_blocked",
                    "warning",
                    f"Telemetry Shield blocked endpoint IP {ip} ({vendor})",
                    {"ip": ip, "vendor": vendor},
                )
        return ok

    def block_telemetry_process(self, program: str, exe_path: str) -> bool:
        """Blocks a telemetry process binary from making network connections."""
        if not self.fw_core or not hasattr(self.fw_core, "block_app") or not exe_path:
            return False
        ok = bool(self.fw_core.block_app(program or Path(exe_path).name, exe_path))
        if ok and self.fw_logger and hasattr(self.fw_logger, "log_event"):
            self.fw_logger.log_event(
                "telemetry_app_blocked",
                "warning",
                f"Telemetry Shield blocked network access for telemetry executable {program} ({exe_path})",
                {"program": program, "exe_path": exe_path},
            )
        return ok

    def apply_known_telemetry_blocks(self) -> int:
        """Blocks known standalone telemetry IPs & user custom telemetry IPs via firewall."""
        if not self.fw_core or not hasattr(self.fw_core, "block_ip"):
            return 0
        count = 0
        targets: List[Tuple[str, str]] = [(ip, meta[1]) for ip, meta in KNOWN_TELEMETRY_IPS.items()]
        with self._lock:
            for cip in self._custom_ips:
                targets.append((cip, "Custom Telemetry Watchlist"))
        for ip, vendor in targets:
            # Skip RFC 5737 test IP in live firewall apply unless added by user
            if ip == "198.51.100.42" and ip not in self._custom_ips:
                continue
            try:
                if self.fw_core.block_ip(ip, reason=f"Telemetry Shield: {vendor}"):
                    count += 1
            except Exception:
                pass
        return count

    def audit_os_telemetry_posture(self) -> Dict[str, Any]:
        """Reads Windows OS telemetry & advertising privacy registry/service settings (read-only)."""
        posture: Dict[str, Any] = {
            "platform": sys.platform,
            "allow_telemetry_policy": None,  # 0 = Security/Off
            "advertising_id_disabled": None,
            "tailored_experiences_disabled": None,
            "diagtrack_status": "UNKNOWN",
            "dmwappush_status": "UNKNOWN",
            "hardened_controls": 0,
            "total_controls": 4,
            "privacy_os_score": 0,
        }
        if sys.platform != "win32":
            return posture

        try:
            import winreg

            def _read_reg(hive, subkey: str, val_name: str) -> Any:
                try:
                    with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
                        v, _ = winreg.QueryValueEx(k, val_name)
                        return v
                except OSError:
                    return None

            allow_tel = _read_reg(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                "AllowTelemetry",
            )
            adv_enabled = _read_reg(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
                "Enabled",
            )
            tailored = _read_reg(
                winreg.HKEY_CURRENT_USER,
                r"Software\Microsoft\Windows\CurrentVersion\Privacy",
                "TailoredExperiencesWithDiagnosticDataEnabled",
            )
            posture["allow_telemetry_policy"] = allow_tel
            posture["advertising_id_disabled"] = (adv_enabled == 0) if adv_enabled is not None else False
            posture["tailored_experiences_disabled"] = (tailored == 0) if tailored is not None else False
        except Exception as exc:
            logger.debug(f"OS telemetry registry audit note: {exc}")

        if sys.platform == "win32":
            for svc, field_key in (("DiagTrack", "diagtrack_status"), ("dmwappushservice", "dmwappush_status")):
                try:
                    res = subprocess.run(
                        ["sc", "query", svc],
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        errors="replace",
                        timeout=3,
                        creationflags=0x08000000,
                    )
                    out = (res.stdout or "").upper()
                    if "RUNNING" in out:
                        posture[field_key] = "RUNNING"
                    elif "STOPPED" in out:
                        posture[field_key] = "STOPPED"
                except Exception:
                    pass

        hardened = 0
        if posture["allow_telemetry_policy"] in (0, 1):
            hardened += 1
        if posture["advertising_id_disabled"] is True:
            hardened += 1
        if posture["tailored_experiences_disabled"] is True:
            hardened += 1
        if posture["diagtrack_status"] == "STOPPED":
            hardened += 1
        posture["hardened_controls"] = hardened
        posture["privacy_os_score"] = int(round((hardened / 4.0) * 100))
        return posture

    def harden_windows_telemetry(self, enable: bool = True, *, dry_run: bool = False) -> Tuple[bool, str]:
        """
        Applies (enable=True) or reverts (enable=False) Windows OS telemetry & advertising privacy policies.
        Saves prior registry values so restoration is completely reversible.
        """
        if sys.platform != "win32" or dry_run:
            return True, (
                "Telemetry OS privacy policy hardening prepared."
                if enable
                else "Telemetry OS privacy policy restored."
            )
        try:
            import winreg

            targets = [
                (
                    "HKLM_AllowTelemetry",
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Policies\Microsoft\Windows\DataCollection",
                    "AllowTelemetry",
                    0,
                ),
                (
                    "HKCU_AdvertisingInfo",
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo",
                    "Enabled",
                    0,
                ),
                (
                    "HKCU_TailoredExp",
                    winreg.HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Privacy",
                    "TailoredExperiencesWithDiagnosticDataEnabled",
                    0,
                ),
            ]
            applied_any = False
            errors: List[str] = []

            if enable:
                for label, hive, subkey, name, new_val in targets:
                    try:
                        # Record prior state before modifying
                        if label not in self._os_backup:
                            try:
                                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as rk:
                                    prev_v, _ = winreg.QueryValueEx(rk, name)
                                    self._os_backup[label] = {"existed": True, "value": int(prev_v)}
                            except OSError:
                                self._os_backup[label] = {"existed": False, "value": None}

                        with winreg.CreateKeyEx(hive, subkey, 0, winreg.KEY_SET_VALUE) as wk:
                            winreg.SetValueEx(wk, name, 0, winreg.REG_DWORD, int(new_val))
                            applied_any = True
                    except PermissionError:
                        errors.append(f"{label} (Administrator required)")
                    except Exception as exc:
                        errors.append(f"{label} ({exc})")
                self._save_state()
                if self.profiles and hasattr(self.profiles, "set_setting"):
                    self.profiles.set_setting("telemetry_harden_windows_os", True)
                if applied_any:
                    if self.fw_logger and hasattr(self.fw_logger, "log_event"):
                        self.fw_logger.log_event(
                            "telemetry_os_hardened",
                            "info",
                            "Applied Windows OS Telemetry & Advertising ID privacy hardening.",
                        )
                    note = f" (partial: {'; '.join(errors)})" if errors else ""
                    return True, f"Windows Telemetry OS Privacy Lock enabled{note}."
                return False, f"Failed to apply OS telemetry lock: {'; '.join(errors)}"
            else:
                for label, hive, subkey, name, _ in targets:
                    try:
                        prev = self._os_backup.get(label)
                        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_SET_VALUE) as wk:
                            if isinstance(prev, dict) and prev.get("existed"):
                                winreg.SetValueEx(wk, name, 0, winreg.REG_DWORD, int(prev["value"]))
                            else:
                                try:
                                    winreg.DeleteValue(wk, name)
                                except FileNotFoundError:
                                    pass
                        applied_any = True
                    except FileNotFoundError:
                        applied_any = True
                    except PermissionError:
                        errors.append(f"{label} (Administrator required)")
                    except Exception as exc:
                        errors.append(f"{label} ({exc})")
                self._os_backup.clear()
                self._save_state()
                if self.profiles and hasattr(self.profiles, "set_setting"):
                    self.profiles.set_setting("telemetry_harden_windows_os", False)
                return (
                    applied_any,
                    "Windows Telemetry OS Privacy Lock reverted." if applied_any else f"Revert error: {'; '.join(errors)}",
                )
        except Exception as exc:
            return False, f"OS telemetry hardening error: {exc}"

    # ── Stats & Privacy Posture Summary ───────────────────────────────

    def get_privacy_posture(self, *, include_os_audit: bool = False) -> Dict[str, Any]:
        with self._lock:
            total = int(self._detected_counts["total"])
            blocked = int(self._detected_counts["blocked"])
            exposed = int(self._detected_counts["exposed"])
            recent = [e.to_dict() for e in self._events[:100]]
            vendor_summary = {
                k: dict(v)
                for k, v in sorted(self._vendor_hits.items(), key=lambda kv: -kv[1]["total"])[:20]
            }
            custom_cnt = len(self._custom_domains) + len(self._custom_ips) + len(self._custom_processes)

        enabled = self.is_enabled()
        mode = self.get_mode()
        block_os = bool(self._get_setting("telemetry_block_os_domains", True))
        block_vendor = bool(self._get_setting("telemetry_block_vendor_trackers", True))
        block_browser = bool(self._get_setting("telemetry_block_browser_beacons", True))
        harden_os = bool(self._get_setting("telemetry_harden_windows_os", False))

        # Compute deterministic posture score (0..100)
        score = 0
        if enabled:
            score += 25
            if mode == "paranoid":
                score += 20
            elif mode == "strict":
                score += 15
            if block_os:
                score += 15
            if block_vendor:
                score += 15
            if block_browser:
                score += 15
            if harden_os:
                score += 10
        if total > 0:
            block_ratio = blocked / float(total)
            score = int(round(score * 0.75 + block_ratio * 25.0))
        score = max(0, min(100, score))

        os_posture = self.audit_os_telemetry_posture() if include_os_audit else {}

        return {
            "enabled": enabled,
            "mode": mode,
            "block_os_domains": block_os,
            "block_vendor_trackers": block_vendor,
            "block_browser_beacons": block_browser,
            "harden_windows_os": harden_os,
            "catalog_domains_count": len(TELEMETRY_DOMAIN_CATALOG),
            "catalog_processes_count": len(TELEMETRY_PROCESS_CATALOG),
            "custom_rules_count": custom_cnt,
            "total_detected": total,
            "total_blocked": blocked,
            "total_exposed": exposed,
            "privacy_score_pct": score,
            "vendor_breakdown": vendor_summary,
            "recent_events": recent,
            "os_posture": os_posture,
        }

    # ── Internal Matching ─────────────────────────────────────────────

    @staticmethod
    def _matches_suffix(domain: str, targets: Set[str]) -> bool:
        if not domain or not targets:
            return False
        if domain in targets:
            return True
        parts = domain.split(".")
        for i in range(1, len(parts) - 1):
            if ".".join(parts[i:]) in targets:
                return True
        return False

    @staticmethod
    def _lookup_domain_catalog(domain: str) -> Optional[Tuple[str, str, str, str]]:
        if domain in TELEMETRY_DOMAIN_CATALOG:
            return TELEMETRY_DOMAIN_CATALOG[domain]
        parts = domain.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in TELEMETRY_DOMAIN_CATALOG:
                return TELEMETRY_DOMAIN_CATALOG[parent]
        return None


_SHIELD_LOCK = threading.Lock()
_DEFAULT_TELEMETRY_SHIELD: Optional[TelemetryShieldEngine] = None


def get_telemetry_shield(
    fw_core: Any = None,
    profiles: Any = None,
    fw_logger: Any = None,
) -> TelemetryShieldEngine:
    global _DEFAULT_TELEMETRY_SHIELD
    with _SHIELD_LOCK:
        if _DEFAULT_TELEMETRY_SHIELD is None:
            _DEFAULT_TELEMETRY_SHIELD = TelemetryShieldEngine(
                fw_core=fw_core,
                profiles=profiles,
                fw_logger=fw_logger,
            )
        else:
            if fw_core is not None and _DEFAULT_TELEMETRY_SHIELD.fw_core is None:
                _DEFAULT_TELEMETRY_SHIELD.fw_core = fw_core
            if profiles is not None and _DEFAULT_TELEMETRY_SHIELD.profiles is None:
                _DEFAULT_TELEMETRY_SHIELD.profiles = profiles
            if fw_logger is not None and _DEFAULT_TELEMETRY_SHIELD.fw_logger is None:
                _DEFAULT_TELEMETRY_SHIELD.fw_logger = fw_logger
        return _DEFAULT_TELEMETRY_SHIELD
