"""
Vitorius Firewall Win / Crazy Alchemy - Telemetry Shield Engine
Categorized detection, classification, firewall/OS/browser protection, and audit
integration for Windows telemetry, vendor diagnostics, analytics SDKs, and trackers.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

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
    "asimov-win.settings.data.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Asimov telemetry settings endpoint", "high"),
    "watson.telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Windows Error Reporting telemetry upload", "medium"),
    "watson.events.data.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Watson crash & telemetry collector", "high"),
    "telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Microsoft core telemetry service", "high"),
    "oca.telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Online Crash Analysis telemetry", "medium"),
    "sqm.telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Software Quality Metrics beacon", "medium"),
    "telecommand.telemetry.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Microsoft remote telemetry command channel", "high"),
    "telemetry.appex.bing.net": ("os_telemetry", "Microsoft Bing Telemetry", "AppEx / MSN / Search telemetry endpoint", "medium"),
    "pipe.aria.microsoft.com": ("os_telemetry", "Microsoft Aria", "Office / OneDrive Aria telemetry collector", "high"),
    "self.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Microsoft 1DS client telemetry pipeline", "high"),
    "v10.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Windows 10/11 1DS telemetry event stream", "high"),
    "v20.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Windows 11 1DS telemetry event collector", "high"),
    "v10c.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Microsoft commercial diagnostic event stream", "high"),
    "eu-v10.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Microsoft EU regional diagnostic telemetry collector", "high"),
    "us-v10.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Microsoft US regional diagnostic telemetry collector", "high"),
    "mobile.events.data.microsoft.com": ("os_telemetry", "Microsoft Events", "Windows mobile/laptop client event telemetry", "high"),
    "browser.events.data.microsoft.com": ("os_telemetry", "Microsoft Edge", "Microsoft Edge browser telemetry stream", "high"),
    "in.appcenter.ms": ("os_telemetry", "Microsoft AppCenter", "AppCenter analytics & crash telemetry", "medium"),
    "dc.services.visualstudio.com": ("os_telemetry", "Microsoft AppInsights", "Visual Studio / .NET Application Insights telemetry", "medium"),
    "ris.api.iris.microsoft.com": ("os_telemetry", "Microsoft Iris", "Windows Spotlight & recommendation telemetry", "medium"),
    "telemetry.remoteapp.windowsazure.com": ("os_telemetry", "Microsoft Telemetry", "Azure RemoteApp client telemetry", "medium"),
    "diagnostics.support.microsoft.com": ("os_telemetry", "Microsoft Telemetry", "Microsoft support diagnostic telemetry", "medium"),
    "ceuswatcab01.blob.core.windows.net": ("os_telemetry", "Microsoft Telemetry", "Windows error-report CAB upload sink", "medium"),
    "ceuswatcab02.blob.core.windows.net": ("os_telemetry", "Microsoft Telemetry", "Windows error-report CAB upload sink", "medium"),
    "eaus2watcab01.blob.core.windows.net": ("os_telemetry", "Microsoft Telemetry", "Windows error-report CAB upload sink", "medium"),
    "eaus2watcab02.blob.core.windows.net": ("os_telemetry", "Microsoft Telemetry", "Windows error-report CAB upload sink", "medium"),
    "weus2watcab01.blob.core.windows.net": ("os_telemetry", "Microsoft Telemetry", "Windows error-report CAB upload sink", "medium"),
    "weus2watcab02.blob.core.windows.net": ("os_telemetry", "Microsoft Telemetry", "Windows error-report CAB upload sink", "medium"),
    "nav.smartscreen.microsoft.com": ("os_telemetry", "Microsoft SmartScreen", "SmartScreen URL telemetry probe", "low"),

    # 2. Hardware, GPU, OEM & Vendor App Telemetry
    "gfe.nvidia.com": ("vendor_telemetry", "NVIDIA GeForce", "GeForce Experience telemetry & analytics", "medium"),
    "events.gfe.nvidia.com": ("vendor_telemetry", "NVIDIA GeForce", "NVIDIA client telemetry event ingestion", "high"),
    "telemetry.gfe.nvidia.com": ("vendor_telemetry", "NVIDIA GeForce", "NVIDIA GeForce telemetry stream", "high"),
    "telemetry.nvidia.com": ("vendor_telemetry", "NVIDIA Telemetry", "NVIDIA desktop/driver telemetry collector", "high"),
    "services.gfe.nvidia.com": ("vendor_telemetry", "NVIDIA GeForce", "NVIDIA GeForce client telemetry & services", "medium"),
    "loggertsa.nvidia.com": ("vendor_telemetry", "NVIDIA Telemetry", "NVIDIA telemetry log ingestion", "medium"),
    "ls.dtrace.nvidia.com": ("vendor_telemetry", "NVIDIA Telemetry", "NVIDIA DTrace / driver crash telemetry", "medium"),
    "cc-api-data.adobe.io": ("vendor_telemetry", "Adobe Creative Cloud", "Adobe CC usage telemetry & analytics", "high"),
    "sstats.adobe.com": ("vendor_telemetry", "Adobe Analytics", "Adobe Omniture / SiteCatalyst beacon", "high"),
    "telemetry.adobe.com": ("vendor_telemetry", "Adobe Telemetry", "Adobe desktop telemetry service", "high"),
    "lcs-cops.adobe.io": ("vendor_telemetry", "Adobe Telemetry", "Adobe Creative Cloud entitlement/telemetry beacon", "medium"),
    "lcs-ro.adobe.io": ("vendor_telemetry", "Adobe Telemetry", "Adobe license & telemetry collector", "medium"),
    "2o7.net": ("vendor_telemetry", "Adobe Analytics", "Adobe Omniture analytics tracking domain", "high"),
    "omtrdc.net": ("vendor_telemetry", "Adobe Analytics", "Adobe Experience Cloud telemetry beacon", "high"),
    "incoming.telemetry.mozilla.org": ("vendor_telemetry", "Mozilla Telemetry", "Firefox diagnostic telemetry pipeline", "medium"),
    "telemetry.mozilla.org": ("vendor_telemetry", "Mozilla Telemetry", "Mozilla Firefox telemetry hub", "medium"),
    "telemetry.mozilla.com": ("vendor_telemetry", "Mozilla Telemetry", "Mozilla telemetry endpoint", "medium"),
    "telemetry-incoming.r53.services.mozilla.com": ("vendor_telemetry", "Mozilla Telemetry", "Mozilla telemetry ingest edge", "medium"),
    "crash-stats.mozilla.com": ("vendor_telemetry", "Mozilla CrashStats", "Mozilla crash report telemetry", "low"),
    "crash-reports.mozilla.com": ("vendor_telemetry", "Mozilla CrashStats", "Firefox crash report uploader", "low"),
    "tracking.services.mozilla.com": ("vendor_telemetry", "Mozilla Telemetry", "Mozilla service telemetry tracker", "medium"),
    "metrics.icloud.com": ("vendor_telemetry", "Apple Metrics", "Apple iCloud / iTunes telemetry metrics", "medium"),
    "metrics.apple.com": ("vendor_telemetry", "Apple Metrics", "Apple desktop telemetry & diagnostics", "medium"),
    "analytics.apple.com": ("vendor_telemetry", "Apple Metrics", "Apple analytics telemetry collector", "medium"),
    "diagnostics.apple.com": ("vendor_telemetry", "Apple Metrics", "Apple device diagnostic upload endpoint", "medium"),
    "metrics.mzstatic.com": ("vendor_telemetry", "Apple Metrics", "Apple media services analytics endpoint", "medium"),
    "analytics.mzstatic.com": ("vendor_telemetry", "Apple Metrics", "Apple App/Media analytics beacon", "medium"),
    "telemetry.dropbox.com": ("vendor_telemetry", "Dropbox Telemetry", "Dropbox desktop client telemetry", "medium"),
    "telemetry.jetbrains.com": ("vendor_telemetry", "JetBrains Telemetry", "IDE usage telemetry collector", "low"),
    "firebaselogging.googleapis.com": ("vendor_telemetry", "Google Firebase", "Google Firebase client logging & telemetry", "medium"),
    "log.tiktokv.com": ("vendor_telemetry", "ByteDance TikTok", "TikTok event logging telemetry", "high"),
    "mcs.tiktokv.com": ("vendor_telemetry", "ByteDance TikTok", "TikTok mobile/desktop metrics collector", "high"),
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

# Dedicated telemetry IPs from Microsoft (WindowsSpyBlocker + verified telemetry collectors) and major vendors.
# Avoid generic shared Search/Gaming/CDN edge Anycast IPs unless scoped carefully.
KNOWN_TELEMETRY_IPS: Dict[str, Tuple[str, str, str]] = {
    # Microsoft Diagnostics / Telemetry Fixed & WindowsSpyBlocker Verified Collectors
    "4.153.25.230": ("os_telemetry", "Microsoft AppCenter", "in.appcenter.ms analytics collector"),
    "13.64.90.137": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.66.56.243": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.68.31.193": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.68.82.8": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.68.92.143": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.68.233.9": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.69.109.130": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.69.109.131": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.69.131.175": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.73.26.107": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.74.169.109": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.78.130.220": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.78.232.226": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.78.233.133": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.88.21.125": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.92.194.212": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.104.215.69": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.105.28.32": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.105.28.48": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "13.107.5.88": ("os_telemetry", "Microsoft Telemetry", "Known Microsoft telemetry collector"),
    "20.42.65.88": ("os_telemetry", "Microsoft Events", "Known Microsoft 1DS events endpoint"),
    "20.42.73.28": ("os_telemetry", "Microsoft Telemetry", "Known Microsoft diagnostic collector"),
    "20.44.86.43": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "20.49.150.241": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "20.50.88.238": ("os_telemetry", "Microsoft AppInsights", "dc.services.visualstudio.com telemetry endpoint"),
    "20.54.232.160": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "20.60.20.4": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "20.67.186.184": ("os_telemetry", "Microsoft Iris", "ris.api.iris.microsoft.com telemetry endpoint"),
    "20.69.137.228": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "20.76.201.171": ("os_telemetry", "Microsoft Telemetry", "telemetry.microsoft.com telemetry endpoint"),
    "20.184.175.5": ("os_telemetry", "Microsoft Events", "self.events.data.microsoft.com telemetry endpoint"),
    "20.190.169.24": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "20.190.169.25": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "23.99.49.121": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "23.102.4.253": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "23.102.5.5": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "23.102.21.4": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "23.103.182.126": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.68.222.212": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.69.153.67": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.70.184.83": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.70.220.248": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.77.228.47": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.77.228.87": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.77.228.92": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.77.232.101": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.78.128.150": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.79.85.125": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.79.150.125": ("os_telemetry", "Microsoft Vortex", "vortex-win.data.microsoft.com telemetry endpoint"),
    "40.79.163.154": ("os_telemetry", "Microsoft Edge", "browser.events.data.microsoft.com telemetry endpoint"),
    "40.88.32.150": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.112.209.200": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.115.3.210": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.115.119.185": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.119.211.203": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.124.34.70": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.126.41.96": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "40.126.41.160": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "51.11.192.54": ("os_telemetry", "Microsoft Events", "v20.events.data.microsoft.com telemetry endpoint"),
    "51.104.136.2": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "51.105.218.222": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "51.140.40.236": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "51.140.157.153": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "51.143.53.152": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "51.143.111.7": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "51.143.111.81": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "51.144.227.73": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.138.204.217": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.147.198.201": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.155.94.78": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.157.234.37": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.158.208.111": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.164.241.205": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.169.189.83": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.170.83.19": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.174.22.246": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.178.147.240": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.178.151.212": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.178.223.23": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.182.141.63": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.182.143.210": ("os_telemetry", "Microsoft Vortex", "Known Microsoft Vortex telemetry endpoint"),
    "52.183.114.173": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.184.221.185": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.229.39.152": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.230.85.180": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.230.222.68": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.236.42.239": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.236.43.202": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "52.255.188.83": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "57.153.246.3": ("os_telemetry", "Microsoft Telemetry", "settings-win.data.microsoft.com telemetry endpoint"),
    "65.52.100.7": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.52.100.9": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker & telemetry.microsoft.com IP"),
    "65.52.100.11": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.52.100.91": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.52.100.92": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.52.100.93": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.52.100.94": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.52.161.64": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.29.238": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.83.120": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.113.11": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.113.12": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.113.13": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.176.90": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.252.43": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.252.63": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.252.70": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.252.71": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.252.72": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.252.93": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.252.190": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "65.55.252.202": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "66.119.147.131": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "74.144.159.200": ("os_telemetry", "Microsoft Events", "v20.events.data.microsoft.com telemetry endpoint"),
    "74.151.238.97": ("os_telemetry", "Microsoft Events", "v10.events.data.microsoft.com telemetry endpoint"),
    "74.151.238.139": ("os_telemetry", "Microsoft Vortex", "vortex.data.microsoft.com telemetry endpoint"),
    "104.41.207.73": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.42.151.234": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.43.137.66": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.43.139.21": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.43.139.144": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.43.140.223": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.43.193.48": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.43.228.53": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.43.228.202": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.43.237.169": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.45.11.195": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.45.214.112": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.46.1.211": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.46.38.64": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.46.162.224": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.46.162.226": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.210.4.77": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.210.40.87": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.210.212.243": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.214.35.244": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "104.214.78.152": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.6.87": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.6.103": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.230": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.234": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.237": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.243": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.246": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.247": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.249": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.252": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.34.255": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "131.253.40.37": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "134.170.30.202": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "134.170.30.203": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "134.170.30.204": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "134.170.30.221": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "134.170.52.151": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "134.170.235.16": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "135.233.45.223": ("os_telemetry", "Microsoft Telemetry", "oca.telemetry.microsoft.com collector IP"),
    "135.234.160.244": ("os_telemetry", "Microsoft Telemetry", "watson.telemetry.microsoft.com collector IP"),
    "157.56.74.250": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.91.77": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.106.184": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.106.185": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.106.189": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.113.217": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.121.89": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.124.87": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.149.250": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.194.72": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.194.73": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "157.56.194.74": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "168.61.24.141": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "168.61.146.25": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "168.61.149.17": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "168.61.161.212": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "168.61.172.71": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "168.62.187.13": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "168.63.100.61": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "168.63.108.233": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "191.236.155.80": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "191.237.218.239": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "191.239.50.18": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "191.239.50.77": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "191.239.52.100": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "191.239.54.52": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),
    "207.68.166.254": ("os_telemetry", "Microsoft Telemetry", "WindowsSpyBlocker verified MS telemetry IP"),

    # NVIDIA Telemetry
    "18.195.56.114": ("vendor_telemetry", "NVIDIA GeForce", "events.gfe.nvidia.com telemetry endpoint"),
    "54.70.130.254": ("vendor_telemetry", "NVIDIA Telemetry", "telemetry.nvidia.com telemetry endpoint"),
    "72.25.64.8": ("vendor_telemetry", "NVIDIA GeForce", "gfe.nvidia.com telemetry endpoint"),
    "72.25.64.38": ("vendor_telemetry", "NVIDIA GeForce", "gfe.nvidia.com telemetry endpoint"),

    # Adobe Creative Cloud & Analytics Telemetry
    "52.31.167.175": ("vendor_telemetry", "Adobe Creative Cloud", "cc-api-data.adobe.io telemetry endpoint"),
    "52.48.202.212": ("vendor_telemetry", "Adobe Creative Cloud", "cc-api-data.adobe.io telemetry endpoint"),
    "52.212.178.60": ("vendor_telemetry", "Adobe Creative Cloud", "cc-api-data.adobe.io telemetry endpoint"),
    "63.140.62.34": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),
    "63.140.62.120": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),
    "63.140.62.128": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),
    "63.140.62.139": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),
    "63.140.62.166": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),
    "63.140.62.172": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),
    "63.140.62.200": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),
    "63.140.62.210": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),
    "63.140.62.236": ("vendor_telemetry", "Adobe Analytics", "sstats.adobe.com analytics beacon"),

    # Mozilla Telemetry
    "34.54.185.247": ("vendor_telemetry", "Mozilla Telemetry", "incoming.telemetry.mozilla.org telemetry endpoint"),

    # Apple iCloud / Media Telemetry Metrics
    "17.248.211.23": ("vendor_telemetry", "Apple Metrics", "metrics.icloud.com telemetry endpoint"),
    "17.248.211.129": ("vendor_telemetry", "Apple Metrics", "metrics.icloud.com telemetry endpoint"),
    "17.248.211.130": ("vendor_telemetry", "Apple Metrics", "metrics.icloud.com telemetry endpoint"),
    "17.248.211.132": ("vendor_telemetry", "Apple Metrics", "metrics.icloud.com telemetry endpoint"),
    "17.248.211.133": ("vendor_telemetry", "Apple Metrics", "metrics.icloud.com telemetry endpoint"),
    "92.122.16.24": ("vendor_telemetry", "Apple Metrics", "metrics.mzstatic.com analytics endpoint"),

    # Dropbox Telemetry
    "162.125.21.2": ("vendor_telemetry", "Dropbox Telemetry", "telemetry.dropbox.com telemetry endpoint"),

    # Datadog RUM Telemetry
    "3.233.158.24": ("crash_analytics", "Datadog RUM", "browser-intake-datadoghq.com collector"),
    "3.233.158.25": ("crash_analytics", "Datadog RUM", "browser-intake-datadoghq.com collector"),
    "3.233.158.26": ("crash_analytics", "Datadog RUM", "browser-intake-datadoghq.com collector"),

    # ByteDance / TikTok Analytics & Event Telemetry
    "104.117.76.19": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.117.76.33": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.117.76.57": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.117.76.88": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.117.76.89": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.117.76.91": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.117.76.99": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.117.76.107": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.117.76.120": ("browser_tracker", "TikTok Analytics", "analytics.tiktok.com collector"),
    "104.76.220.131": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),
    "104.76.220.137": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),
    "104.76.220.139": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),
    "104.76.220.147": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),
    "104.76.220.153": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),
    "104.76.220.171": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),
    "104.76.220.178": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),
    "104.76.220.185": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),
    "104.76.220.225": ("vendor_telemetry", "ByteDance TikTok", "log.tiktokv.com telemetry endpoint"),

    # RFC 5737 TEST-NET simulation endpoint
    "198.51.100.42": ("browser_tracker", "Tracker Simulation", "RFC 5737 TEST-NET telemetry test endpoint"),
}

# Verified online telemetry feeds used by "Search Online & Update"
TELEMETRY_ONLINE_FEEDS: Tuple[Dict[str, Any], ...] = (
    {
        "id": "ms_spyblocker_ips",
        "name": "Microsoft Telemetry IPs (WindowsSpyBlocker)",
        "url": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/firewall/spy.txt",
        "kind": "ip_list",
        "category": "os_telemetry",
        "vendor": "Microsoft Telemetry (WindowsSpyBlocker)",
        "opt_in": False,
    },
    {
        "id": "ms_spyblocker_extra",
        "name": "Microsoft Extended Telemetry IPs (WindowsSpyBlocker Extra)",
        "url": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/firewall/extra.txt",
        "kind": "ip_list",
        "category": "os_telemetry",
        "vendor": "Microsoft Extended Telemetry",
        "opt_in": True,
    },
    {
        "id": "ms_spyblocker_hosts",
        "name": "Microsoft Telemetry Domains (WindowsSpyBlocker Hosts)",
        "url": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
        "kind": "hosts_list",
        "category": "os_telemetry",
        "vendor": "Microsoft Telemetry",
        "opt_in": False,
    },
    {
        "id": "hagezi_winoffice",
        "name": "Windows & Office Native Telemetry (Hagezi)",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/native.winoffice.txt",
        "kind": "domain_list",
        "category": "os_telemetry",
        "vendor": "Microsoft Windows/Office Telemetry",
        "opt_in": False,
    },
    {
        "id": "hagezi_apple",
        "name": "Apple Native Telemetry & Metrics (Hagezi)",
        "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/domains/native.apple.txt",
        "kind": "domain_list",
        "category": "vendor_telemetry",
        "vendor": "Apple Telemetry",
        "opt_in": False,
    },
)

# Domains safe to resolve directly into IP telemetry watchlists (skips generic Google/Cloudflare/gaming CDN edges)
_SAFE_DNS_RESOLVE_PREFIXES: Tuple[str, ...] = (
    "data.microsoft.com",
    "telemetry.microsoft.com",
    "iris.microsoft.com",
    "pipe.aria.microsoft.com",
    "services.visualstudio.com",
    "appcenter.ms",
    "gfe.nvidia.com",
    "telemetry.nvidia.com",
    "nvidia.com",
    "adobe.io",
    "sstats.adobe.com",
    "telemetry.adobe.com",
    "telemetry.mozilla.org",
    "telemetry.mozilla.com",
    "metrics.icloud.com",
    "metrics.apple.com",
    "analytics.apple.com",
    "metrics.mzstatic.com",
    "telemetry.dropbox.com",
    "telemetry.jetbrains.com",
    "browser-intake-datadoghq.com",
    "analytics.tiktok.com",
    "tiktokv.com",
)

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

        # User-defined custom telemetry rules & online-synced threat intelligence
        self._custom_domains: Set[str] = set()
        self._custom_ips: Set[str] = set()
        self._custom_processes: Set[str] = set()
        self._allowlisted_domains: Set[str] = set()
        self._synced_ips: Dict[str, Tuple[str, str, str]] = {}
        self._synced_domains: Dict[str, Tuple[str, str, str, str]] = {}
        self._synced_domains_snap: Dict[str, Tuple[str, str, str, str]] = {}
        self._os_posture_cache: Optional[Tuple[float, Dict[str, Any]]] = None
        self._last_online_sync_ts: float = 0.0
        self._last_online_sync_summary: str = ""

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
                raw_s_ips = raw.get("synced_ips")
                if isinstance(raw_s_ips, dict):
                    loaded_s_ips: Dict[str, Tuple[str, str, str]] = {}
                    for ip_k, meta_v in raw_s_ips.items():
                        if isinstance(meta_v, (list, tuple)) and len(meta_v) >= 3:
                            loaded_s_ips[str(ip_k).strip()] = (
                                str(meta_v[0]), str(meta_v[1]), str(meta_v[2])
                            )
                    self._synced_ips = loaded_s_ips
                raw_s_doms = raw.get("synced_domains")
                if isinstance(raw_s_doms, dict):
                    loaded_s_doms: Dict[str, Tuple[str, str, str, str]] = {}
                    for d_k, meta_v in raw_s_doms.items():
                        hk = _extract_host(d_k)
                        if hk and isinstance(meta_v, (list, tuple)) and len(meta_v) >= 4:
                            loaded_s_doms[hk] = (
                                str(meta_v[0]), str(meta_v[1]), str(meta_v[2]), str(meta_v[3])
                            )
                    self._synced_domains = loaded_s_doms
                    self._synced_domains_snap = dict(loaded_s_doms)
                try:
                    self._last_online_sync_ts = float(raw.get("last_online_sync_ts") or 0.0)
                except (TypeError, ValueError):
                    self._last_online_sync_ts = 0.0
                self._last_online_sync_summary = str(raw.get("last_online_sync_summary") or "")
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
                    "synced_ips": {k: list(v) for k, v in self._synced_ips.items()},
                    "synced_domains": {k: list(v) for k, v in self._synced_domains.items()},
                    "last_online_sync_ts": self._last_online_sync_ts,
                    "last_online_sync_summary": self._last_online_sync_summary,
                    "os_backup": self._os_backup,
                    "updated_at": local_now_iso(timespec="seconds"),
                }
            tmp = self.state_file.with_name(f".{self.state_file.name}.{os.getpid()}.{threading.get_ident()}.tmp")
            tmp.write_text(json.dumps(payload, separators=(",", ":")), encoding="utf-8")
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
            self._synced_ips.clear()
            self._synced_domains.clear()
            self._synced_domains_snap = {}
            self._os_posture_cache = None
            self._last_online_sync_ts = 0.0
            self._last_online_sync_summary = ""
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
        """Exports combined built-in, online-synced, and user-defined tracker/telemetry domains."""
        with self._lock:
            combined = (
                set(TELEMETRY_DOMAIN_CATALOG.keys())
                | set(self._synced_domains.keys())
                | set(self._custom_domains)
            )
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
                try:
                    norm_val = str(ipaddress.ip_address(val.strip("[]")))
                except ValueError:
                    norm_val = val
                removed = norm_val in self._custom_ips
                self._custom_ips.discard(norm_val)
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
        try:
            norm_ip = str(ipaddress.ip_address(raw_ip))
        except ValueError:
            norm_ip = raw_ip
        with self._lock:
            entry = self._ip_hosts.get(norm_ip)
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

        # Exact or suffix catalog lookup (built-in + online-synced)
        cat_match = self._lookup_domain_catalog(host)
        if cat_match is None:
            synced_doms_snap = self._synced_domains_snap
            if synced_doms_snap:
                cat_match = self._lookup_domain_map(host, synced_doms_snap)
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
        raw_p = str(program or exe_path or "").strip()
        p_name = raw_p.replace("/", "\\").rsplit("\\", 1)[-1].lower() if raw_p else ""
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

        # 3. Direct telemetry IP / custom IP / synced IP / previously telemetry-reasoned block
        if not verdict.is_telemetry and norm_ip:
            with self._lock:
                is_custom_ip = norm_ip in self._custom_ips
                synced_hit = self._synced_ips.get(norm_ip)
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
            elif synced_hit is not None:
                cat, vendor, desc = synced_hit
                verdict = TelemetryVerdict(
                    is_telemetry=True,
                    category=cat,
                    vendor=vendor,
                    matched_indicator=norm_ip,
                    matched_by="online_feed",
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
        _ip_blk_live = False
        if not is_blocked and self.fw_core and norm_ip and hasattr(self.fw_core, "is_ip_blocked"):
            try:
                _ip_blk_live = bool(self.fw_core.is_ip_blocked(norm_ip, allow_stale=True))
            except TypeError:
                _ip_blk_live = bool(self.fw_core.is_ip_blocked(norm_ip))
        if is_blocked or _ip_blk_live:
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

    def get_telemetry_ip_set(self, *, include_builtin: bool = True) -> Set[str]:
        """Returns normalized telemetry IPs across online-synced, custom, and optional built-in catalogs."""
        with self._lock:
            ips: Set[str] = set(self._synced_ips.keys()) | set(self._custom_ips)
        if include_builtin:
            ips.update(ip for ip in KNOWN_TELEMETRY_IPS.keys() if ip != "198.51.100.42")
        return ips

    def is_known_telemetry_ip(self, ip: str, *, include_builtin: bool = True) -> bool:
        """Returns True if ip belongs to the Telemetry Shield synced, custom, or built-in IP catalogs."""
        norm_ip = str(ip or "").strip().strip("[]")
        if not norm_ip:
            return False
        with self._lock:
            if norm_ip in self._synced_ips or norm_ip in self._custom_ips:
                return True
        return bool(include_builtin and norm_ip in KNOWN_TELEMETRY_IPS and norm_ip != "198.51.100.42")

    # ── Firewall & OS Telemetry Hardening ─────────────────────────────

    def block_telemetry_ip(self, ip: str, vendor: str = "Telemetry Endpoint") -> bool:
        """Blocks a specific telemetry IP via WindowsFirewallCore with an auditable Telemetry reason."""
        if not self.fw_core or not hasattr(self.fw_core, "block_ip"):
            return False
        from backend.network_safeguards import is_gaming_profile_active, is_protected_gaming_ip
        if is_protected_gaming_ip(ip):
            logger.info(f"Skipping Telemetry Shield firewall IP block on protected address {ip} ({vendor})")
            return False
        vendor_low = str(vendor or "").lower()
        if is_gaming_profile_active(getattr(self, "profiles", None)) and any(
            tok in vendor_low for tok in ("xbox", "rockstar", "sentry", "crashlytics", "bugsnag", "nvidia", "discord", "steam", "epic")
        ):
            logger.info(f"Skipping Telemetry Shield firewall IP block during Gaming profile for {ip} ({vendor})")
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
        from backend.network_safeguards import is_gaming_or_anticheat_process
        if is_gaming_or_anticheat_process(program or Path(exe_path).name, exe_path):
            logger.info(f"Skipping Telemetry Shield process block for gaming/companion binary: {program} ({exe_path})")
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

    def apply_known_telemetry_blocks(self, only_ips: Optional[Iterable[str]] = None) -> int:
        """Blocks known standalone telemetry IPs, online-synced telemetry IPs, and custom IPs via chunked firewall rules."""
        if not self.fw_core or not (
            hasattr(self.fw_core, "block_telemetry_ips") or hasattr(self.fw_core, "block_ip")
        ):
            return 0
        from backend.network_safeguards import is_gaming_profile_active, is_protected_gaming_ip
        if is_gaming_profile_active(getattr(self, "profiles", None)):
            logger.info("Skipping bulk Telemetry Shield IP blocks while Gaming profile is active.")
            return 0

        only_set: Optional[Set[str]] = {str(x).strip() for x in only_ips if str(x).strip()} if only_ips is not None else None
        merged_targets: Dict[str, str] = {ip: meta[1] for ip, meta in KNOWN_TELEMETRY_IPS.items()}
        with self._lock:
            for sip, meta in self._synced_ips.items():
                merged_targets.setdefault(sip, meta[1])
            custom_snapshot = set(self._custom_ips)
            for cip in custom_snapshot:
                merged_targets[cip] = "Custom Telemetry Watchlist"

        filtered_items: List[Tuple[str, str]] = []
        for ip, vendor in merged_targets.items():
            if only_set is not None and ip not in only_set:
                continue
            # Skip RFC 5737 test IP in live firewall apply unless added by user
            if ip == "198.51.100.42" and ip not in custom_snapshot:
                continue
            if is_protected_gaming_ip(ip):
                continue
            filtered_items.append((ip, vendor))

        if not filtered_items:
            return 0

        if hasattr(self.fw_core, "block_telemetry_ips"):
            try:
                ok, blocked_cnt = self.fw_core.block_telemetry_ips(
                    [ip for ip, _vendor in filtered_items],
                    replace_existing=(only_set is None),
                    consolidate_legacy=True,
                )
                if ok:
                    return int(blocked_cnt or len(filtered_items))
            except Exception as exc:
                logger.debug(f"Chunked telemetry block fallback to per-IP: {exc}")

        if not hasattr(self.fw_core, "block_ip"):
            return 0

        count = 0
        for ip, vendor in filtered_items:
            try:
                if self.fw_core.block_ip(ip, reason=f"Telemetry Shield: {vendor}"):
                    count += 1
            except Exception:
                pass
        return count

    def consolidate_bloated_telemetry_rules(self, threshold: int = 80) -> int:
        """
        Consolidates legacy individual VitoriusFW_Block_IP_* rules belonging to known/synced
        telemetry endpoints into compact chunked VitoriusFW_Block_Tel_* rules when rule bloat
        exceeds threshold, preventing Windows Firewall mpssvc bloat.
        """
        if not self.fw_core or not hasattr(self.fw_core, "list_vitorius_rules"):
            return 0
        if not hasattr(self.fw_core, "block_telemetry_ips"):
            return 0
        try:
            telemetry_ips = self.get_telemetry_ip_set(include_builtin=True)
            if not telemetry_ips:
                return 0
            existing = self.fw_core.list_vitorius_rules() or []
            matching_legacy_ips: Set[str] = set()
            legacy_rule_count = 0
            for r in existing:
                rn = str(r.get("name", "") or "")
                if not (rn.startswith("VitoriusFW_Block_IP_") or rn.startswith("VFW_Block_IP_")):
                    continue
                rip = str(r.get("remote_ip", "") or "").strip()
                if rip in telemetry_ips:
                    matching_legacy_ips.add(rip)
                    legacy_rule_count += 1
            if legacy_rule_count < max(2, int(threshold)):
                return 0
            ok, consolidated_cnt = self.fw_core.block_telemetry_ips(
                sorted(matching_legacy_ips),
                replace_existing=False,
                consolidate_legacy=True,
            )
            if ok:
                logger.info(
                    f"Consolidated {legacy_rule_count} individual telemetry firewall rules into compact chunked rules "
                    f"({consolidated_cnt} IPs)."
                )
                return legacy_rule_count
        except Exception as exc:
            logger.debug(f"Telemetry rule consolidation notice: {exc}")
        return 0

    # ── Online Telemetry Intelligence Search & Feed Update ────────────

    @staticmethod
    def _is_safe_dns_resolve_domain(domain: str) -> bool:
        dom = _extract_host(domain)
        if not dom or "." not in dom:
            return False
        return any(dom == pfx or dom.endswith("." + pfx) for pfx in _SAFE_DNS_RESOLVE_PREFIXES)

    @staticmethod
    def _fetch_telemetry_feed_text(url: str, timeout: int = 12, max_bytes: int = 2 * 1024 * 1024) -> str:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme.lower() != "https" or not parsed.netloc:
            raise ValueError(f"Unsupported feed URL scheme: {url}")
        try:
            from backend.antivirus_updater import urlopen_with_windows_ca as _urlopen_tls
        except Exception:
            _urlopen_tls = urllib.request.urlopen

        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "CrazyAlchemy27-TelemetryShield/1.0 (Windows 11 x64)",
                "Accept": "text/plain, */*",
            },
        )
        with _urlopen_tls(req, timeout=timeout) as resp:
            if getattr(resp, "status", 200) not in (200, 206):
                raise RuntimeError(f"HTTP {getattr(resp, 'status', '?')} from {url}")
            raw = resp.read(max_bytes)
        return raw.decode("utf-8", errors="ignore")

    @staticmethod
    def _parse_feed_entries(raw_text: str, kind: str) -> List[str]:
        results: List[str] = []
        seen: Set[str] = set()
        for raw_line in raw_text.splitlines():
            line = raw_line.split("#", 1)[0].split("!", 1)[0].strip()
            if not line:
                continue
            if kind == "ip_list":
                tok = line.split()[0].strip()
                try:
                    if "/" in tok:
                        net = ipaddress.ip_network(tok, strict=False)
                        norm = str(net)
                    else:
                        norm = str(ipaddress.ip_address(tok.strip("[]")))
                except ValueError:
                    continue
                if norm not in seen:
                    seen.add(norm)
                    results.append(norm)
            elif kind in ("hosts_list", "domain_list"):
                parts = line.split()
                raw_dom = parts[1] if (kind == "hosts_list" and len(parts) >= 2) else parts[0]
                if raw_dom.startswith("||") and "^" in raw_dom:
                    raw_dom = raw_dom[2:].split("^", 1)[0]
                dom = _extract_host(raw_dom)
                if not dom or "." not in dom or dom in ("localhost", "localhost.localdomain", "broadcasthost"):
                    continue
                if dom.startswith(("0.", "127.")) or len(dom) > 253:
                    continue
                try:
                    ipaddress.ip_address(dom)
                    continue
                except ValueError:
                    pass
                if dom not in seen:
                    seen.add(dom)
                    results.append(dom)
        return results

    def search_telemetry_indicators(
        self,
        query: str = "",
        *,
        include_builtin: bool = True,
        include_synced: bool = True,
        include_custom: bool = True,
        kind: str = "all",
    ) -> List[Dict[str, Any]]:
        """Searches built-in, online-synced, and custom telemetry IPs, domains, and processes."""
        q_tokens = [tok for tok in str(query or "").strip().lower().split() if tok]
        results: List[Dict[str, Any]] = []

        def _matches(*fields: str) -> bool:
            if not q_tokens:
                return True
            haystack = " ".join(str(f or "").lower() for f in fields)
            return all(tok in haystack for tok in q_tokens)

        with self._lock:
            synced_ips = dict(self._synced_ips)
            synced_doms = dict(self._synced_domains)
            custom_ips = set(self._custom_ips)
            custom_doms = set(self._custom_domains)
            custom_procs = set(self._custom_processes)

        rule_idx = None
        if self.fw_core and hasattr(self.fw_core, "get_cyber_map_rule_index") and hasattr(self.fw_core, "is_ip_in_rule_index"):
            try:
                rule_idx = self.fw_core.get_cyber_map_rule_index()
            except Exception:
                rule_idx = None

        def _is_tel_ip_blocked(ip_val: str) -> bool:
            if not self.fw_core:
                return False
            if rule_idx is not None:
                return bool(self.fw_core.is_ip_in_rule_index(ip_val, rule_idx))
            if hasattr(self.fw_core, "is_ip_blocked"):
                try:
                    return bool(self.fw_core.is_ip_blocked(ip_val, allow_stale=True))
                except TypeError:
                    return bool(self.fw_core.is_ip_blocked(ip_val))
            return False

        if kind in ("all", "ip"):
            if include_builtin:
                for ip, (cat, vendor, desc) in KNOWN_TELEMETRY_IPS.items():
                    if ip == "198.51.100.42" and ip not in custom_ips:
                        continue
                    if _matches(ip, cat, vendor, desc, "built-in"):
                        is_blk = _is_tel_ip_blocked(ip)
                        results.append({
                            "indicator": ip, "kind": "ip", "category": cat, "vendor": vendor,
                            "description": desc, "source": "Built-in", "blocked": is_blk,
                        })
            if include_synced:
                for ip, (cat, vendor, desc) in synced_ips.items():
                    if ip in KNOWN_TELEMETRY_IPS:
                        continue
                    if _matches(ip, cat, vendor, desc, "online"):
                        is_blk = _is_tel_ip_blocked(ip)
                        results.append({
                            "indicator": ip, "kind": "ip", "category": cat, "vendor": vendor,
                            "description": desc, "source": "Online Synced", "blocked": is_blk,
                        })
            if include_custom:
                for ip in sorted(custom_ips):
                    if _matches(ip, "custom", "user"):
                        is_blk = _is_tel_ip_blocked(ip)
                        results.append({
                            "indicator": ip, "kind": "ip", "category": "custom_telemetry", "vendor": "Custom Rule",
                            "description": f"User custom telemetry IP {ip}", "source": "Custom", "blocked": is_blk,
                        })

        if kind in ("all", "domain"):
            if include_builtin:
                for dom, (cat, vendor, desc, _sev) in TELEMETRY_DOMAIN_CATALOG.items():
                    if _matches(dom, cat, vendor, desc, "built-in"):
                        results.append({
                            "indicator": dom, "kind": "domain", "category": cat, "vendor": vendor,
                            "description": desc, "source": "Built-in", "blocked": self.should_block_category(cat),
                        })
            if include_synced:
                for dom, (cat, vendor, desc, _sev) in synced_doms.items():
                    if dom in TELEMETRY_DOMAIN_CATALOG:
                        continue
                    if _matches(dom, cat, vendor, desc, "online"):
                        results.append({
                            "indicator": dom, "kind": "domain", "category": cat, "vendor": vendor,
                            "description": desc, "source": "Online Synced", "blocked": self.should_block_category(cat),
                        })
            if include_custom:
                for dom in sorted(custom_doms):
                    if _matches(dom, "custom", "user"):
                        results.append({
                            "indicator": dom, "kind": "domain", "category": "custom_telemetry", "vendor": "Custom Rule",
                            "description": f"User custom telemetry domain {dom}", "source": "Custom", "blocked": True,
                        })

        if kind in ("all", "process"):
            if include_builtin:
                for pname, (cat, vendor, desc, _sev) in TELEMETRY_PROCESS_CATALOG.items():
                    if _matches(pname, cat, vendor, desc, "built-in"):
                        results.append({
                            "indicator": pname, "kind": "process", "category": cat, "vendor": vendor,
                            "description": desc, "source": "Built-in", "blocked": False,
                        })
            if include_custom:
                for pname in sorted(custom_procs):
                    if _matches(pname, "custom", "user"):
                        results.append({
                            "indicator": pname, "kind": "process", "category": "custom_telemetry", "vendor": "Custom Rule",
                            "description": f"User custom telemetry process {pname}", "source": "Custom", "blocked": False,
                        })

        results.sort(key=lambda r: (0 if r["kind"] == "ip" else (1 if r["kind"] == "domain" else 2), r["vendor"], r["indicator"]))
        return results

    def search_and_update_online(
        self,
        *,
        query: str = "",
        include_community_feeds: bool = True,
        include_extended_ms: bool = False,
        resolve_vendor_dns: bool = True,
        apply_to_firewall: bool = False,
        timeout: int = 12,
        progress_cb: Optional[Callable[[str], None]] = None,
    ) -> Dict[str, Any]:
        """
        Searches verified online telemetry feeds (Microsoft WindowsSpyBlocker, Hagezi Native)
        and resolves live DNS IPs for Microsoft & vendor telemetry collectors, safely merging
        new indicators into the local Telemetry Shield catalog without duplicating or blocking
        protected gaming/LAN/DNS infrastructure.
        """
        from backend.network_safeguards import is_gaming_profile_active, is_protected_gaming_ip

        def _notify(msg: str) -> None:
            if progress_cb:
                try:
                    progress_cb(msg)
                except Exception:
                    pass

        q_clean = str(query or "").strip()
        q_low = q_clean.lower()
        new_ips_map: Dict[str, Tuple[str, str, str]] = {}
        new_doms_map: Dict[str, Tuple[str, str, str, str]] = {}
        sources_ok: List[str] = []
        sources_failed: List[str] = []

        # 1. Fetch community telemetry feeds
        if include_community_feeds:
            for feed in TELEMETRY_ONLINE_FEEDS:
                if feed.get("opt_in") and not include_extended_ms:
                    continue
                # If user entered a specific vendor/domain filter (e.g. "nvidia"), still fetch matching feeds
                feed_hay = f"{feed['name']} {feed['vendor']} {feed['category']}".lower()
                if q_low and q_low not in feed_hay:
                    # Also allow Microsoft queries like "windows", "telemetry", "ms", "1ds", "vortex"
                    if not ("microsoft" in feed["vendor"].lower() and any(k in q_low for k in ("ms", "win", "microsoft", "vortex", "telemetry", "diag", "office"))):
                        continue

                _notify(f"Fetching {feed['name']}...")
                try:
                    txt = self._fetch_telemetry_feed_text(feed["url"], timeout=timeout)
                    parsed = self._parse_feed_entries(txt, feed["kind"])
                    if feed["kind"] == "ip_list":
                        added_here = 0
                        for ip_str in parsed:
                            if is_protected_gaming_ip(ip_str):
                                continue
                            if ip_str not in KNOWN_TELEMETRY_IPS:
                                new_ips_map[ip_str] = (
                                    feed["category"],
                                    feed["vendor"],
                                    f"Synced from {feed['name']}",
                                )
                                added_here += 1
                        sources_ok.append(f"{feed['name']} ({added_here} new / {len(parsed)} total IPs)")
                    else:
                        # Limit massive domain feeds cleanly to prevent bloated state JSON while capturing relevant telemetry
                        added_d = 0
                        for dom in parsed[:2500]:
                            if q_low and "." not in q_low and q_low not in dom and q_low not in feed["vendor"].lower():
                                continue
                            if dom not in TELEMETRY_DOMAIN_CATALOG:
                                new_doms_map[dom] = (
                                    feed["category"],
                                    feed["vendor"],
                                    f"Synced from {feed['name']}",
                                    "medium",
                                )
                                added_d += 1
                        sources_ok.append(f"{feed['name']} ({added_d} new domains)")
                except Exception as exc:
                    sources_failed.append(f"{feed['name']}: {exc}")
                    logger.debug(f"Online telemetry feed notice ({feed['id']}): {exc}")

        # 2. Resolve live DNS IPs for Microsoft and multi-vendor telemetry collectors
        if resolve_vendor_dns:
            with self._lock:
                allowlisted = set(self._allowlisted_domains)
                all_doms: Dict[str, Tuple[str, str, str, str]] = dict(TELEMETRY_DOMAIN_CATALOG)
                all_doms.update(self._synced_domains)
                all_doms.update(new_doms_map)

            dns_targets: List[Tuple[str, str, str]] = []
            for dom, meta in all_doms.items():
                if self._matches_suffix(dom, allowlisted):
                    continue
                if not self._is_safe_dns_resolve_domain(dom):
                    continue
                hay = f"{dom} {meta[0]} {meta[1]} {meta[2]}".lower()
                if q_low and q_low not in hay:
                    continue
                dns_targets.append((dom, meta[0], meta[1]))

            # If user directly entered an explicit telemetry-like hostname in query, also resolve it
            if q_low and "." in q_low and " " not in q_low:
                direct_host = _extract_host(q_low)
                if direct_host and not self._matches_suffix(direct_host, allowlisted) and self._is_safe_dns_resolve_domain(direct_host):
                    if not any(d == direct_host for d, _, _ in dns_targets):
                        dns_targets.insert(0, (direct_host, "vendor_telemetry", f"DNS Lookup ({direct_host})"))

            dns_targets = dns_targets[:60]
            if dns_targets:
                _notify(f"Resolving live IPs for {len(dns_targets)} telemetry endpoints...")

                def _resolve_one(item: Tuple[str, str, str]) -> Tuple[str, str, str, List[str]]:
                    dom, cat, vendor = item
                    found: List[str] = []
                    try:
                        infos = socket.getaddrinfo(dom, 443, type=socket.SOCK_STREAM)
                        for res_tup in infos:
                            ip_raw = str(res_tup[4][0]).split("%", 1)[0]
                            try:
                                norm_ip = str(ipaddress.ip_address(ip_raw))
                            except ValueError:
                                continue
                            if not is_protected_gaming_ip(norm_ip):
                                found.append(norm_ip)
                    except Exception:
                        pass
                    return dom, cat, vendor, sorted(set(found))

                resolved_ip_count = 0
                with ThreadPoolExecutor(max_workers=8, thread_name_prefix="tel_dns_sync") as pool:
                    for dom, cat, vendor, ips in pool.map(_resolve_one, dns_targets):
                        for ip_str in ips:
                            self.observe_hostname(ip_str, dom, source="telemetry_online_sync")
                            if ip_str not in KNOWN_TELEMETRY_IPS:
                                new_ips_map.setdefault(
                                    ip_str,
                                    (cat, vendor, f"Live DNS resolved collector for {dom}"),
                                )
                            resolved_ip_count += 1
                if resolved_ip_count > 0:
                    sources_ok.append(f"Live Telemetry DNS ({resolved_ip_count} endpoint IPs across {len(dns_targets)} hosts)")

        # 3. Merge into persisted state cleanly
        newly_added_ips = 0
        newly_added_doms = 0
        new_ip_keys: List[str] = []
        now_ts = time.time()
        with self._lock:
            for ip_k, meta in new_ips_map.items():
                if ip_k not in self._synced_ips and ip_k not in KNOWN_TELEMETRY_IPS:
                    newly_added_ips += 1
                    new_ip_keys.append(ip_k)
                self._synced_ips[ip_k] = meta
            for dom_k, meta in new_doms_map.items():
                if dom_k not in self._synced_domains and dom_k not in TELEMETRY_DOMAIN_CATALOG:
                    newly_added_doms += 1
                self._synced_domains[dom_k] = meta
            self._synced_domains_snap = dict(self._synced_domains)
            if sources_ok:
                self._last_online_sync_ts = now_ts
                self._last_online_sync_summary = (
                    f"+{newly_added_ips} new IPs, +{newly_added_doms} new domains "
                    f"({local_now_iso(timespec='seconds')})"
                )
            total_ips_catalog = len(KNOWN_TELEMETRY_IPS) + len(self._synced_ips)
            total_doms_catalog = len(TELEMETRY_DOMAIN_CATALOG) + len(self._synced_domains)
        self._save_state()

        fw_blocked = 0
        if apply_to_firewall and new_ip_keys and not is_gaming_profile_active(getattr(self, "profiles", None)):
            fw_blocked = self.apply_known_telemetry_blocks(only_ips=new_ip_keys)

        if self.fw_logger and hasattr(self.fw_logger, "log_event"):
            self.fw_logger.log_event(
                "telemetry_online_update",
                "info",
                f"Telemetry Shield online update: +{newly_added_ips} IPs, +{newly_added_doms} domains (Total IPs: {total_ips_catalog})",
                {"query": q_clean, "sources_ok": sources_ok, "sources_failed": sources_failed, "fw_blocked": fw_blocked},
            )

        matched = self.search_telemetry_indicators(query=q_clean, kind="all")
        return {
            "ok": bool(sources_ok) or (not include_community_feeds and not resolve_vendor_dns),
            "query": q_clean,
            "new_ips_added": newly_added_ips,
            "new_domains_added": newly_added_doms,
            "total_ips_catalog": total_ips_catalog,
            "total_domains_catalog": total_doms_catalog,
            "sources_succeeded": sources_ok,
            "sources_failed": sources_failed,
            "firewall_blocked_count": fw_blocked,
            "matched_results": matched[:500],
        }

    def audit_os_telemetry_posture(self, force: bool = False) -> Dict[str, Any]:
        """Reads Windows OS telemetry & advertising privacy registry/service settings (read-only, cached)."""
        now_m = time.monotonic()
        if not force and self._os_posture_cache is not None and (now_m - self._os_posture_cache[0]) < 45.0:
            return dict(self._os_posture_cache[1])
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

            wow64_64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)

            def _read_reg(hive, subkey: str, val_name: str) -> Any:
                try:
                    access = winreg.KEY_READ | (wow64_64 if hive == winreg.HKEY_LOCAL_MACHINE else 0)
                    with winreg.OpenKey(hive, subkey, 0, access) as k:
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
                resolved = False
                try:
                    import psutil as _psutil
                    st = str(_psutil.win_service_get(svc).status() or "").strip().upper()
                    if st in ("RUNNING", "STOPPED"):
                        posture[field_key] = st
                        resolved = True
                except Exception:
                    pass
                if not resolved:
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
        self._os_posture_cache = (time.monotonic(), dict(posture))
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
                wow64_64 = getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
                for label, hive, subkey, name, new_val in targets:
                    try:
                        # Record prior state before modifying
                        with self._lock:
                            has_backup = label in self._os_backup
                        if not has_backup:
                            try:
                                with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ | wow64_64) as rk:
                                    prev_v, _ = winreg.QueryValueEx(rk, name)
                                    with self._lock:
                                        self._os_backup[label] = {"existed": True, "value": int(prev_v)}
                            except OSError:
                                with self._lock:
                                    self._os_backup[label] = {"existed": False, "value": None}

                        with winreg.CreateKeyEx(hive, subkey, 0, winreg.KEY_SET_VALUE | wow64_64) as wk:
                            winreg.SetValueEx(wk, name, 0, winreg.REG_DWORD, int(new_val))
                            applied_any = True
                    except PermissionError:
                        errors.append(f"{label} (Administrator required)")
                    except Exception as exc:
                        errors.append(f"{label} ({exc})")
                self._save_state()
                self._os_posture_cache = None
                if applied_any:
                    if self.profiles and hasattr(self.profiles, "set_setting"):
                        self.profiles.set_setting("telemetry_harden_windows_os", True)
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
                reverted_labels: List[str] = []
                for label, hive, subkey, name, _ in targets:
                    try:
                        with self._lock:
                            prev = self._os_backup.get(label)
                        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_SET_VALUE | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)) as wk:
                            if isinstance(prev, dict) and prev.get("existed"):
                                winreg.SetValueEx(wk, name, 0, winreg.REG_DWORD, int(prev["value"]))
                            else:
                                try:
                                    winreg.DeleteValue(wk, name)
                                except FileNotFoundError:
                                    pass
                        applied_any = True
                        reverted_labels.append(label)
                    except FileNotFoundError:
                        applied_any = True
                        reverted_labels.append(label)
                    except PermissionError:
                        errors.append(f"{label} (Administrator required)")
                    except Exception as exc:
                        errors.append(f"{label} ({exc})")
                with self._lock:
                    for lbl in reverted_labels:
                        self._os_backup.pop(lbl, None)
                    self._os_posture_cache = None
                self._save_state()
                if not errors and self.profiles and hasattr(self.profiles, "set_setting"):
                    self.profiles.set_setting("telemetry_harden_windows_os", False)
                if errors:
                    return False, f"Partial/failed revert: {'; '.join(errors)}"
                return (
                    applied_any,
                    "Windows Telemetry OS Privacy Lock reverted." if applied_any else "Nothing to revert.",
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
            total_ips_cnt = len(KNOWN_TELEMETRY_IPS) + len(self._synced_ips)
            total_doms_cnt = len(TELEMETRY_DOMAIN_CATALOG) + len(self._synced_domains)
            synced_ips_cnt = len(self._synced_ips)
            synced_doms_cnt = len(self._synced_domains)
            last_sync_ts = self._last_online_sync_ts
            last_sync_summary = self._last_online_sync_summary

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
            "catalog_domains_count": total_doms_cnt,
            "catalog_ips_count": total_ips_cnt,
            "catalog_processes_count": len(TELEMETRY_PROCESS_CATALOG),
            "synced_ips_count": synced_ips_cnt,
            "synced_domains_count": synced_doms_cnt,
            "last_online_sync_ts": last_sync_ts,
            "last_online_sync_summary": last_sync_summary,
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
    def _lookup_domain_map(domain: str, mapping: Dict[str, Tuple[str, str, str, str]]) -> Optional[Tuple[str, str, str, str]]:
        if domain in mapping:
            return mapping[domain]
        parts = domain.split(".")
        for i in range(1, len(parts) - 1):
            parent = ".".join(parts[i:])
            if parent in mapping:
                return mapping[parent]
        return None

    @staticmethod
    def _lookup_domain_catalog(domain: str) -> Optional[Tuple[str, str, str, str]]:
        return TelemetryShieldEngine._lookup_domain_map(domain, TELEMETRY_DOMAIN_CATALOG)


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
