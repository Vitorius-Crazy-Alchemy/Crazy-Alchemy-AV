"""
Vitorius Antivirus - Email Client Antivirus Shield
Dedicated protection engine for desktop email clients:
- Microsoft Outlook (Office 365, 2016-2021)
- Mozilla Thunderbird
- Windows Mail / Outlook for Windows (New Outlook)
- eM Client
- Mailbird

Intercepts, analyzes, and neutralizes malicious attachments, phishing payloads,
macro-weaponized documents, spoofed filenames, and disguised executables before
execution, and correlates extracted threat IOCs with Browser Shield and the
main security suite (AegisMind, Enterprise Audit, Fleet HerdPulse).
"""

import os
import sys
import re
import time
import hashlib
import logging
import threading
import urllib.parse
import concurrent.futures
from pathlib import Path
from typing import Dict, Any, List, Optional, Set, Callable, Tuple
from dataclasses import dataclass

logger = logging.getLogger('vitorius.win.email_shield')

from backend.antivirus import AntivirusEngine, ThreatDetection, verify_file_signature
from backend.profiles_win import FirewallLogger

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False


# Internal mail client config/state files & subdirs that must NEVER be quarantined as attachments
INTERNAL_MAIL_CLIENT_FILES: Set[str] = {
    "prefs.js", "user.js", "session.json", "xulstore.json",
    "compatibility.ini", "addons.json", "extensions.json", "search.json.mozlz4",
    "favicons.sqlite", "places.sqlite", "cookies.sqlite", "global-messages-db.sqlite",
    "parent.lock", "lock"
}
INTERNAL_MAIL_CLIENT_EXTS: Set[str] = {
    ".msf", ".sqlite", ".sqlite-wal", ".sqlite-shm", ".db", ".mozlz4", ".lock", ".ost", ".pst"
}
PARTIAL_DOWNLOAD_EXTS: Set[str] = {
    ".crdownload", ".part", ".opdownload", ".partial"
}
INTERNAL_MAIL_PROFILE_DIR_MARKERS: Tuple[str, ...] = (
    "\\thunderbird\\profiles\\", "\\extensions\\", "\\storage\\", "\\crashes\\", "\\minidumps\\",
    "\\ebwebview\\", "\\webview2\\", "\\code cache\\", "\\service worker\\",
    "\\gpucache\\", "\\dawngpucache\\", "\\grshadercache\\", "\\indexeddb\\",
    "\\cef\\", "\\cache_data\\", "\\inetcache\\ie\\",
)
INTERNAL_MAIL_APP_STATE_DIRS: Tuple[str, ...] = (
    "\\microsoft\\olk\\",
    "\\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\\",
    "\\em client\\",
    "\\mailbird\\",
)
INTERNAL_MAIL_ATTACHMENT_SUBDIRS: Tuple[str, ...] = (
    "\\attachments\\", "\\attachment\\", "\\temp\\", "\\tmp\\", "\\downloads\\"
)

# Dangerous extensions commonly weaponized in phishing & email-borne attacks
DANGEROUS_EXTENSIONS: Set[str] = {
    ".exe", ".scr", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
    ".bat", ".cmd", ".hta", ".pif", ".cpl", ".jar", ".ps1", ".psm1",
    ".msc", ".reg", ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".chm",
    ".msi", ".msp", ".xll", ".xlam", ".docm", ".xlsm", ".pptm",
    ".one", ".appref-ms", ".application", ".jnlp", ".wsc", ".sct",
    ".slk", ".iqy", ".dqy",
}

_ALL_DANGEROUS_NO_DOT = "|".join(sorted((e.lstrip(".") for e in DANGEROUS_EXTENSIONS), key=len, reverse=True))

# Regex to detect double extension spoofing (including spaces/dots padding like invoice.pdf .exe)
DOUBLE_EXT_REGEX = re.compile(
    rf"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|bmp|txt|csv|rtf|zip|rar|7z|mp[34]|wav)[\s.]+\.?(?:{_ALL_DANGEROUS_NO_DOT})$",
    re.IGNORECASE
)
# Classic direct double extension without gap (e.g. invoice.pdf.exe)
_DOUBLE_EXT_DIRECT_REGEX = re.compile(
    rf"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|bmp|txt|csv|rtf|zip|rar|7z|mp[34]|wav)\.(?:{_ALL_DANGEROUS_NO_DOT})$",
    re.IGNORECASE
)

# Unicode Bidirectional Override / Invisible Direction spoofing characters (e.g. invoice\u202egpj.exe)
_BIDI_CONTROL_CHARS: Tuple[str, ...] = (
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200e", "\u200f",
)

_DISGUISED_PE_EXTS: Set[str] = {
    ".pdf", ".docx", ".xlsx", ".pptx", ".jpg", ".jpeg", ".png",
    ".gif", ".txt", ".csv", ".rtf", ".svg", ".zip", ".mp3", ".mp4",
}

_URL_INSPECT_EXTS: Set[str] = {
    ".html", ".htm", ".shtml", ".xhtml", ".mht", ".mhtml",
    ".svg", ".eml", ".msg", ".url", ".txt",
}

_URL_REGEX = re.compile(r"https?://[^\s\"'<>)\]\\,;]+", re.IGNORECASE)
_FORM_ACTION_REGEX = re.compile(r"<form\b[^>]*action\s*=\s*[\"']?(https?://[^\"'\s>]+)", re.IGNORECASE)
_PHISHING_CUE_REGEX = re.compile(
    r"\b(password|verify\s+your|sign\s*in|log\s*in|account\s+suspended|wallet|seed\s+phrase|"
    r"metamask|coinbase|binance|paypal|office\s*365|microsoft\s+account|docusign|urgent\s+invoice)\b",
    re.IGNORECASE,
)

# Domains that must never be pushed to BrowserShield as correlated malicious block entries
_SAFE_CORRELATION_DOMAINS: Set[str] = {
    "localhost", "127.0.0.1", "::1",
    "google.com", "gmail.com", "googleapis.com", "googleusercontent.com",
    "gstatic.com", "drive.google.com", "docs.google.com", "mail.google.com",
    "microsoft.com", "outlook.com", "outlook.live.com", "live.com", "hotmail.com",
    "office.com", "office365.com", "microsoftonline.com", "onedrive.live.com",
    "sharepoint.com", "windows.net", "azureedge.net", "bing.com",
    "apple.com", "icloud.com", "yahoo.com", "ymail.com", "proton.me", "protonmail.com",
    "mozilla.org", "mozilla.com", "thunderbird.net", "w3.org", "schema.org",
    "github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "gitlab.com",
    "dropbox.com", "cloudflare.com", "amazonaws.com", "cloudfront.net",
    "discord.com", "discordapp.com", "cdn.discordapp.com", "media.discordapp.net",
    "pastebin.com", "archive.org", "vercel.app", "netlify.app", "pages.dev", "workers.dev",
    "crazyalchemy.local", "phishtank.org", "antiphishing.org", "virustotal.com",
}


def _has_bidi_override(file_name: str) -> bool:
    return any(ch in file_name for ch in _BIDI_CONTROL_CHARS)


def _is_double_extension(file_name: str) -> bool:
    cleaned = file_name.strip().rstrip(". ")
    if _DOUBLE_EXT_DIRECT_REGEX.search(cleaned):
        return True
    # Check padded form: e.g. "invoice.pdf .exe" or "invoice.pdf...exe"
    return bool(re.search(
        rf"\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|bmp|txt|csv|rtf|zip|rar|7z|mp[34]|wav)[\s.]{{1,16}}(?:{_ALL_DANGEROUS_NO_DOT})$",
        cleaned,
        re.IGNORECASE,
    ))


def _extract_domain(url_or_domain: str) -> str:
    if not url_or_domain:
        return ""
    raw = str(url_or_domain).strip()
    if not raw:
        return ""
    try:
        candidate = raw if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw) else ("http://" + raw)
        host = urllib.parse.urlparse(candidate).hostname or ""
    except Exception:
        host = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    return host.strip().rstrip(".").lower()


def _is_safe_correlation_domain(domain: str) -> bool:
    dom = _extract_domain(domain)
    if not dom or "." not in dom or len(dom) < 4:
        return True
    if dom in _SAFE_CORRELATION_DOMAINS:
        return True
    parts = dom.split(".")
    for i in range(1, len(parts) - 1):
        if ".".join(parts[i:]) in _SAFE_CORRELATION_DOMAINS:
            return True
    return False


def _extract_zone_identifier_urls(file_path: str) -> List[str]:
    """Reads Windows NTFS Zone.Identifier ADS to recover download origin URLs for correlation."""
    if sys.platform != "win32" or not file_path:
        return []
    urls: List[str] = []
    try:
        ads_path = f"{file_path}:Zone.Identifier"
        with open(ads_path, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read(4096)
        for line in content.splitlines():
            stripped = line.strip()
            low = stripped.lower()
            if low.startswith(("hosturl=", "referrerurl=")):
                val = stripped.split("=", 1)[1].strip()
                if val.lower().startswith(("http://", "https://")) and val not in urls:
                    urls.append(val)
    except OSError:
        pass
    return urls


def _extract_urls_from_file(file_path: str, max_bytes: int = 262144) -> Tuple[List[str], str]:
    """Reads a bounded slice of text-like attachments and extracts embedded http(s) URLs."""
    try:
        with open(file_path, "rb") as f:
            raw = f.read(max_bytes)
    except OSError:
        return [], ""
    text = raw.decode("utf-8", errors="ignore")
    if "\x00" in text and len(text) > 0:
        # Handle UTF-16LE encoded HTML/EML/URL payloads safely
        alt = raw.decode("utf-16-le", errors="ignore")
        if alt.count("http") > text.count("http"):
            text = alt
    seen: Set[str] = set()
    urls: List[str] = []
    for match in _URL_REGEX.findall(text):
        cleaned = match.rstrip(".,;:!?'\")>]")
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            urls.append(cleaned)
            if len(urls) >= 64:
                break
    return urls, text


def _detect_html_svg_phishing(ext: str, text: str, urls: List[str]) -> Optional[str]:
    """
    Conservative high-confidence phishing/dropper detection for HTML and SVG attachments.
    Avoids false positives on clean newsletters, email signatures, and documentation.
    """
    if not text:
        return None
    low = text.lower()
    if ext == ".svg":
        has_script_exec = (
            ("<script" in low and any(k in low for k in ("location.href", "window.location", "document.write", "atob(", "fromcharcode")))
            or (bool(re.search(r"onload\s*=", low)) and "location" in low and "http" in low)
        )
        if has_script_exec:
            return "Weaponized SVG attachment with script/redirect payload"
        return None

    if ext in {".html", ".htm", ".shtml", ".xhtml", ".mht", ".mhtml"}:
        # Check 1: External password-harvesting form targeting a non-safe domain
        has_password_input = bool(re.search(r"type\s*=\s*[\"']?password[\"']?", low))
        if has_password_input and "<form" in low:
            for action_url in _FORM_ACTION_REGEX.findall(text):
                action_dom = _extract_domain(action_url)
                if action_dom and not _is_safe_correlation_domain(action_dom) and _PHISHING_CUE_REGEX.search(text):
                    return f"Credential-harvesting HTML form submitting password to external host ({action_dom})"

        # Check 2: Obfuscated JavaScript auto-download / HTML smuggling dropper
        has_script = "<script" in low
        has_obf = ("eval(atob(" in low) or ("atob(" in low and ("fromcharcode" in low or "unescape(" in low))
        has_smuggle = any(k in low for k in ("mssaveoropenblob", "createobjecturl(", ".download=", "application/octet-stream"))
        if has_script and ((has_obf and has_smuggle) or ("eval(atob(" in low and "window.location" in low)):
            return "Obfuscated HTML smuggling/redirect script detected"

    return None


@dataclass
class EmailClientDef:
    id: str
    name: str
    process_names: List[str]
    cache_dirs: List[str]
    icon: str
    registry_key: Optional[str] = None


class EmailAttachmentHandler:
    """Handles real-time filesystem creation/modification of email client attachments."""

    def __init__(self, email_shield: 'EmailClientShield'):
        self.shield = email_shield
        self._recently_scanned: Dict[str, Tuple[float, Tuple[int, int]]] = {}
        self._lock = threading.Lock()
        self._stopped = False
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="email-attach-scan")

    def reset(self):
        with self._lock:
            self._stopped = False
            if self._executor is None:
                self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="email-attach-scan")

    def shutdown(self):
        with self._lock:
            self._stopped = True
            ex = self._executor
            self._executor = None
        if ex is not None:
            ex.shutdown(wait=False, cancel_futures=True)

    def process_path(self, file_path: str, client_name: str = "Email Client"):
        if not file_path:
            return
        # Fast pure-string filter BEFORE os.stat() / executor submission / sleep so
        # mail-client SQLite WAL, WebView2, and cache writes never saturate the 4-worker pool
        file_name = os.path.basename(file_path)
        name_lower = file_name.lower()
        ext = os.path.splitext(file_name)[1].lower()
        if name_lower in INTERNAL_MAIL_CLIENT_FILES or ext in INTERNAL_MAIL_CLIENT_EXTS or ext in PARTIAL_DOWNLOAD_EXTS:
            return
        norm_path = os.path.abspath(file_path).lower().replace("/", "\\")
        if any(marker in norm_path for marker in INTERNAL_MAIL_PROFILE_DIR_MARKERS):
            if not any(sub in norm_path for sub in INTERNAL_MAIL_ATTACHMENT_SUBDIRS):
                if ext in {"", ".js", ".mjs", ".css", ".json", ".ini", ".rdf", ".dat", ".tmp", ".log", ".pak", ".bin", ".pma"}:
                    return
        if any(app_dir in norm_path for app_dir in INTERNAL_MAIL_APP_STATE_DIRS):
            if not any(sub in norm_path for sub in INTERNAL_MAIL_ATTACHMENT_SUBDIRS):
                if ext in {"", ".js", ".mjs", ".css", ".json", ".ini", ".dat", ".tmp", ".lnk", ".reg", ".msc"}:
                    return
        if not os.path.isfile(file_path):
            return

        try:
            st = os.stat(file_path)
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            return
        now = time.time()
        with self._lock:
            if getattr(self, "_stopped", False):
                return
            prev = self._recently_scanned.get(file_path)
            if isinstance(prev, tuple):
                last_ts, last_sig = prev
                if (now - last_ts) < 2.0 and last_sig == sig:
                    return
            elif isinstance(prev, (int, float)) and (now - prev) < 2.0:
                return
            self._recently_scanned[file_path] = (now, sig)
            if len(self._recently_scanned) > 1024:
                cutoff = now - 30.0
                self._recently_scanned = {
                    p: v for p, v in self._recently_scanned.items()
                    if (v[0] if isinstance(v, tuple) else v) >= cutoff
                }
            ex = self._executor
            if ex is None:
                ex = concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="email-attach-scan")
                self._executor = ex

        try:
            ex.submit(self._scan_attachment_worker, file_path, client_name)
        except RuntimeError:
            pass

    def _scan_attachment_worker(self, file_path: str, client_name: str):
        # Retry briefly if Outlook/Thunderbird still holds an exclusive write lock
        for delay in (0.2, 0.5, 1.0):
            time.sleep(delay)
            if not os.path.isfile(file_path):
                return
            try:
                with open(file_path, "rb") as _probe:
                    _probe.read(1)
                break
            except PermissionError:
                continue
            except OSError:
                return
        self.shield.inspect_attachment(file_path, client_name=client_name)


if HAS_WATCHDOG:
    class EmailWatchdogBridge(FileSystemEventHandler):
        def __init__(self, handler: EmailAttachmentHandler, client_name: str):
            super().__init__()
            self.handler = handler
            self.client_name = client_name

        def on_created(self, event):
            if not event.is_directory:
                self.handler.process_path(event.src_path, self.client_name)

        def on_modified(self, event):
            if not event.is_directory:
                self.handler.process_path(event.src_path, self.client_name)

        def on_moved(self, event):
            if not event.is_directory and getattr(event, "dest_path", None):
                self.handler.process_path(event.dest_path, self.client_name)


class EmailClientShield:
    """
    Real-time antimalware shield specifically guarding desktop email clients.
    Watches attachment extraction caches, intercepts malicious payloads, extracts
    embedded phishing/malware URLs, and correlates IOCs with BrowserShield and
    the main security suite.
    """

    SUPPORTED_CLIENTS: List[EmailClientDef] = [
        EmailClientDef(
            id="outlook",
            name="Microsoft Outlook",
            process_names=["outlook.exe"],
            cache_dirs=[
                os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook"),
                os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Outlook"),
                os.path.expandvars(r"%APPDATA%\Microsoft\Outlook")
            ],
            icon="📧",
            registry_key=r"Software\Clients\Mail\Microsoft Outlook"
        ),
        EmailClientDef(
            id="thunderbird",
            name="Mozilla Thunderbird",
            process_names=["thunderbird.exe"],
            cache_dirs=[
                os.path.expandvars(r"%APPDATA%\Thunderbird\Profiles"),
                os.path.expandvars(r"%LOCALAPPDATA%\Thunderbird\Profiles")
            ],
            icon="🐦",
            registry_key=r"Software\Clients\Mail\Mozilla Thunderbird"
        ),
        EmailClientDef(
            id="winmail",
            name="Windows Mail / Outlook for Windows",
            process_names=["olk.exe", "HxMail.exe", "HxOutlook.exe"],
            cache_dirs=[
                os.path.expandvars(r"%LOCALAPPDATA%\Packages\microsoft.windowscommunicationsapps_8wekyb3d8bbwe\LocalState"),
                os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Olk")
            ],
            icon="📬"
        ),
        EmailClientDef(
            id="emclient",
            name="eM Client",
            process_names=["mailclient.exe"],
            cache_dirs=[
                os.path.expandvars(r"%APPDATA%\eM Client")
            ],
            icon="📨"
        ),
        EmailClientDef(
            id="mailbird",
            name="Mailbird",
            process_names=["mailbird.exe"],
            cache_dirs=[
                os.path.expandvars(r"%LOCALAPPDATA%\Mailbird")
            ],
            icon="🕊️"
        ),
    ]

    def __init__(
        self,
        av_engine: AntivirusEngine,
        fw_logger: Optional[FirewallLogger] = None,
        alert_callback: Optional[Callable[[ThreatDetection, str, str], None]] = None,
        enabled_clients: Optional[List[str]] = None,
        browser_shield: Optional[Any] = None,
        aegismind_engine: Optional[Any] = None,
        enterprise_audit: Optional[Any] = None,
        fleet_manager: Optional[Any] = None,
        domain_ioc_callback: Optional[Callable[[str, str, str, str], None]] = None,
    ):
        self.av_engine = av_engine
        self.fw_logger = fw_logger or FirewallLogger()
        self.alert_callback = alert_callback
        self.browser_shield = browser_shield
        self.aegismind_engine = aegismind_engine
        self.enterprise_audit = enterprise_audit
        self.fleet_manager = fleet_manager
        self.domain_ioc_callback = domain_ioc_callback

        self.enabled_clients: Set[str] = set(enabled_clients) if enabled_clients else {
            c.id for c in self.SUPPORTED_CLIENTS
        }

        self._lock = threading.Lock()
        self._running = False
        self._observer: Optional[Any] = None
        self._poll_stop_event: Optional[threading.Event] = None
        self._poll_thread: Optional[threading.Thread] = None
        self._handler = EmailAttachmentHandler(self)

        self._attachments_scanned = 0
        self._threats_intercepted = 0
        self._phishing_links_blocked = 0
        self._correlated_domains: Set[str] = set()
        self._quarantined_hashes: Set[str] = set()
        self._recent_events: List[Dict[str, Any]] = []

    def attach_correlations(
        self,
        *,
        browser_shield: Optional[Any] = None,
        aegismind_engine: Optional[Any] = None,
        enterprise_audit: Optional[Any] = None,
        fleet_manager: Optional[Any] = None,
        domain_ioc_callback: Optional[Callable[[str, str, str, str], None]] = None,
    ) -> None:
        """Connects EmailClientShield to peer security engines for bidirectional IOC correlation."""
        with self._lock:
            if browser_shield is not None:
                self.browser_shield = browser_shield
            if aegismind_engine is not None:
                self.aegismind_engine = aegismind_engine
            if enterprise_audit is not None:
                self.enterprise_audit = enterprise_audit
            if fleet_manager is not None:
                self.fleet_manager = fleet_manager
            if domain_ioc_callback is not None:
                self.domain_ioc_callback = domain_ioc_callback

    def _compute_file_hashes_safe(self, file_path: str) -> Tuple[str, str]:
        if self.av_engine and hasattr(self.av_engine, "compute_hashes"):
            try:
                sha, md5 = self.av_engine.compute_hashes(file_path)
                if sha or md5:
                    return str(sha or "").lower(), str(md5 or "").lower()
            except Exception:
                pass
        candidates = [file_path]
        if sys.platform == "win32":
            abs_p = os.path.abspath(file_path)
            if not abs_p.startswith("\\\\?\\"):
                if abs_p.startswith("\\\\"):
                    candidates.append("\\\\?\\UNC\\" + abs_p[2:])
                else:
                    candidates.append("\\\\?\\" + abs_p)
        for cand in candidates:
            try:
                sha256 = hashlib.sha256()
                md5 = hashlib.md5()
                with open(cand, "rb") as f:
                    while True:
                        chunk = f.read(65536)
                        if not chunk:
                            break
                        sha256.update(chunk)
                        md5.update(chunk)
                return sha256.hexdigest().lower(), md5.hexdigest().lower()
            except Exception:
                continue
        return "", ""

    def _check_url_against_threat_intel(self, url: str) -> Optional[Tuple[str, str, str]]:
        """
        Checks an embedded or Zone.Identifier URL against BrowserShield / Abuse.ch
        threat intelligence ONLY for malware, phishing, or cryptomining categories
        (never flagging ads/trackers inside legitimate newsletters).
        Returns (domain, category, reason) or None.
        """
        dom = _extract_domain(url)
        if not dom:
            return None
        bs = self.browser_shield
        if bs is not None:
            abuse_mgr = getattr(bs, "abuse_domain_mgr", None)
            if abuse_mgr is not None and hasattr(abuse_mgr, "is_domain_blocked"):
                try:
                    is_bad, details = abuse_mgr.is_domain_blocked(dom)
                    if is_bad:
                        fam = (details or {}).get("malware_family", "Malware")
                        src = (details or {}).get("source", "Abuse.ch")
                        return dom, "malware", f"{src} threat domain ({fam}): {dom}"
                except Exception:
                    pass
            if hasattr(bs, "check_url_threat"):
                try:
                    verdict = bs.check_url_threat(url, dom)
                    if isinstance(verdict, dict) and verdict.get("blocked"):
                        cat = str(verdict.get("category") or "").lower()
                        if cat in ("malware", "phishing", "cryptominer"):
                            return dom, cat, str(verdict.get("reason") or f"Flagged {cat} domain: {dom}")
                except Exception:
                    pass
        return None

    def _correlate_domain(self, domain: str, *, reason: str, category: str, severity: str, sha256: str = "") -> bool:
        """Publishes a confirmed suspicious email domain to BrowserShield, callback, and HerdPulse."""
        dom = _extract_domain(domain)
        if _is_safe_correlation_domain(dom):
            return False
        pushed = False
        with self._lock:
            if len(self._correlated_domains) < 2000:
                self._correlated_domains.add(dom)
        bs = self.browser_shield
        if bs is not None and hasattr(bs, "register_correlated_domain"):
            try:
                pushed = bool(bs.register_correlated_domain(
                    dom,
                    source="EmailShield",
                    reason=reason,
                    category=category,
                    severity=severity,
                    sha256=sha256,
                ))
            except Exception as exc:
                logger.debug(f"EmailShield->BrowserShield correlation notice for {dom}: {exc}")
        cb = self.domain_ioc_callback
        if cb is not None:
            try:
                cb(dom, category, reason, severity)
                pushed = True
            except Exception:
                pass
        fm = self.fleet_manager
        if fm is not None and hasattr(fm, "report_ioc"):
            try:
                threading.Thread(
                    target=fm.report_ioc,
                    args=("domain", dom, reason[:180], severity, severity == "critical"),
                    daemon=True,
                ).start()
            except Exception:
                pass
        return pushed

    def get_supported_clients(self) -> List[Dict[str, Any]]:
        """Returns metadata for all supported desktop email applications."""
        installed = self.detect_installed_clients()
        installed_ids = {c["id"] for c in installed}
        with self._lock:
            monitored = set(self.enabled_clients)

        res = []
        for c in self.SUPPORTED_CLIENTS:
            res.append({
                "id": c.id,
                "name": c.name,
                "icon": c.icon,
                "is_installed": c.id in installed_ids,
                "is_monitored": c.id in monitored,
                "process_names": c.process_names,
                "cache_dirs": c.cache_dirs
            })
        return res

    def detect_installed_clients(self) -> List[Dict[str, Any]]:
        """Identifies which email clients are installed on the local system."""
        found = []

        running_names = set()
        try:
            import psutil
            for p in psutil.process_iter(['name']):
                try:
                    name = p.info.get('name')
                    if name:
                        running_names.add(name.lower())
                except Exception:
                    pass
        except Exception:
            pass

        for c in self.SUPPORTED_CLIENTS:
            is_detected = False
            if any(proc.lower() in running_names for proc in c.process_names):
                is_detected = True

            if sys.platform == "win32" and not is_detected and c.registry_key:
                try:
                    import winreg
                    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                        try:
                            with winreg.OpenKey(hive, c.registry_key):
                                is_detected = True
                                break
                        except OSError:
                            pass
                except Exception:
                    pass

            if not is_detected:
                for d in c.cache_dirs:
                    if os.path.exists(d):
                        is_detected = True
                        break

            if is_detected:
                found.append({
                    "id": c.id,
                    "name": c.name,
                    "icon": c.icon
                })

        return found

    def set_client_monitored(self, client_id: str, monitored: bool):
        """Enables or disables scanning for a specific email client."""
        with self._lock:
            if monitored:
                self.enabled_clients.add(client_id)
            else:
                self.enabled_clients.discard(client_id)
            was_running = self._running

        logger.info(f"Email client '{client_id}' monitoring set to: {monitored}")
        if was_running:
            self.stop()
            self.start()

    def inspect_attachment(self, file_path: str, client_name: str = "Email Client") -> Optional[ThreatDetection]:
        """
        Scans an incoming email attachment for hash matches, spoofed extensions/bidi
        overrides, disguised executables, weaponized HTML/SVG phishing payloads, and
        embedded/origin URL threat-intelligence hits. Quarantines and correlates IOCs.
        """
        if not os.path.isfile(file_path):
            return None

        file_name = os.path.basename(file_path)
        name_lower = file_name.lower()
        norm_path = os.path.abspath(file_path).lower().replace("/", "\\")
        ext = os.path.splitext(file_name)[1].lower()

        # Skip mail-client config files, mail databases, partial downloads, and excluded paths
        if self.av_engine.is_excluded(file_path):
            return None
        if name_lower in INTERNAL_MAIL_CLIENT_FILES or ext in INTERNAL_MAIL_CLIENT_EXTS or ext in PARTIAL_DOWNLOAD_EXTS:
            return None
        if any(marker in norm_path for marker in INTERNAL_MAIL_PROFILE_DIR_MARKERS):
            if not any(sub in norm_path for sub in INTERNAL_MAIL_ATTACHMENT_SUBDIRS):
                if ext in {"", ".js", ".mjs", ".css", ".json", ".ini", ".rdf", ".dat", ".tmp", ".log", ".pak", ".bin", ".pma"}:
                    return None
        if any(app_dir in norm_path for app_dir in INTERNAL_MAIL_APP_STATE_DIRS):
            if not any(sub in norm_path for sub in INTERNAL_MAIL_ATTACHMENT_SUBDIRS):
                if ext in {"", ".js", ".mjs", ".css", ".json", ".ini", ".dat", ".tmp", ".lnk", ".reg", ".msc"}:
                    return None

        with self._lock:
            self._attachments_scanned += 1

        threat: Optional[ThreatDetection] = None
        heur_reason: Optional[str] = None
        matched_domains: List[str] = []
        matched_category: str = "malware"
        zone_urls = _extract_zone_identifier_urls(file_path)
        embedded_urls: List[str] = []
        embedded_text = ""

        # 1. Primary Hash & Signature Engine
        try:
            threat = self.av_engine.scan_file(file_path)
        except Exception as e:
            logger.debug(f"Error scanning attachment {file_path}: {e}")

        # 2. Heuristic & Content/URL Correlation Analysis if signature clean
        if not threat:
            # Check 2a: Unicode Bidirectional Override filename spoofing (e.g. invoice\u202egpj.exe)
            if _has_bidi_override(file_name):
                heur_reason = f"Unicode bidirectional override spoofing detected in attachment filename ({file_name!r})"
                sha, md5 = self._compute_file_hashes_safe(file_path)
                threat = ThreatDetection(
                    file_path=file_path,
                    file_name=file_name,
                    threat_name="Email.Trojan.BidiSpoof",
                    threat_category="Email.Malware",
                    severity="critical",
                    detection_engine="email_heuristic",
                    hash_sha256=sha,
                    hash_md5=md5,
                    detected_at=time.time(),
                )

            # Check 2b: Double extension deception (e.g. invoice.pdf.exe or invoice.pdf .exe)
            elif _is_double_extension(file_name):
                heur_reason = f"Spoofed double-extension executable disguised as document ({file_name})"
                sha, md5 = self._compute_file_hashes_safe(file_path)
                threat = ThreatDetection(
                    file_path=file_path,
                    file_name=file_name,
                    threat_name="Email.Trojan.DoubleExtension",
                    threat_category="Email.Malware",
                    severity="critical",
                    detection_engine="email_heuristic",
                    hash_sha256=sha,
                    hash_md5=md5,
                    detected_at=time.time(),
                )

            # Check 2c: Disguised PE binary ('MZ' header inside document/image/archive extension)
            elif ext in _DISGUISED_PE_EXTS:
                try:
                    with open(file_path, "rb") as f:
                        magic = f.read(2)
                    if magic == b"MZ":
                        heur_reason = f"Binary executable disguised with benign document extension ({ext})"
                        sha, md5 = self._compute_file_hashes_safe(file_path)
                        threat = ThreatDetection(
                            file_path=file_path,
                            file_name=file_name,
                            threat_name="Email.Trojan.DisguisedPE",
                            threat_category="Email.Malware",
                            severity="critical",
                            detection_engine="email_heuristic",
                            hash_sha256=sha,
                            hash_md5=md5,
                            detected_at=time.time(),
                        )
                except Exception:
                    pass

            # Check 2d: Dangerous script/executable attachment extension (skip valid signed files)
            if not threat and ext in DANGEROUS_EXTENSIONS:
                is_signed, _ = verify_file_signature(file_path)
                if not is_signed:
                    heur_reason = f"High-risk executable/script email attachment ({ext})"
                    sha, md5 = self._compute_file_hashes_safe(file_path)
                    threat = ThreatDetection(
                        file_path=file_path,
                        file_name=file_name,
                        threat_name=f"Email.HighRiskAttachment{ext.upper()}",
                        threat_category="Email.BlockedPayload",
                        severity="high",
                        detection_engine="email_heuristic",
                        hash_sha256=sha,
                        hash_md5=md5,
                        detected_at=time.time(),
                    )

            # Check 2e: Embedded URL threat-intel & high-confidence HTML/SVG phishing inspection
            if not threat and ext in _URL_INSPECT_EXTS:
                embedded_urls, embedded_text = _extract_urls_from_file(file_path)
                for url in embedded_urls:
                    hit = self._check_url_against_threat_intel(url)
                    if hit:
                        dom, cat, reason = hit
                        matched_category = cat
                        if dom not in matched_domains:
                            matched_domains.append(dom)
                        if not heur_reason:
                            heur_reason = f"Embedded malicious link correlated with Web Shield: {reason}"

                if matched_domains:
                    with self._lock:
                        self._phishing_links_blocked += len(matched_domains)
                    sha, md5 = self._compute_file_hashes_safe(file_path)
                    threat = ThreatDetection(
                        file_path=file_path,
                        file_name=file_name,
                        threat_name="Email.Phishing.CorrelatedMaliciousLink",
                        threat_category="Email.Phishing",
                        severity="critical",
                        detection_engine="email_url_correlation",
                        hash_sha256=sha,
                        hash_md5=md5,
                        detected_at=time.time(),
                    )
                else:
                    phish_reason = _detect_html_svg_phishing(ext, embedded_text, embedded_urls)
                    if phish_reason:
                        heur_reason = phish_reason
                        matched_category = "phishing"
                        for action_url in _FORM_ACTION_REGEX.findall(embedded_text):
                            dom = _extract_domain(action_url)
                            if dom and not _is_safe_correlation_domain(dom) and dom not in matched_domains:
                                matched_domains.append(dom)
                        if not matched_domains:
                            for u in embedded_urls:
                                dom = _extract_domain(u)
                                if dom and not _is_safe_correlation_domain(dom) and dom not in matched_domains:
                                    matched_domains.append(dom)
                                    if len(matched_domains) >= 5:
                                        break
                        sha, md5 = self._compute_file_hashes_safe(file_path)
                        threat = ThreatDetection(
                            file_path=file_path,
                            file_name=file_name,
                            threat_name="Email.Phishing.CredentialHarvester" if "form" in phish_reason.lower() else "Email.Phishing.WeaponizedDocument",
                            threat_category="Email.Phishing",
                            severity="high",
                            detection_engine="email_heuristic",
                            hash_sha256=sha,
                            hash_md5=md5,
                            detected_at=time.time(),
                        )

            # Check 2f: Windows Zone.Identifier download origin URL correlation
            if not threat and zone_urls:
                for z_url in zone_urls:
                    hit = self._check_url_against_threat_intel(z_url)
                    if hit:
                        dom, cat, reason = hit
                        matched_category = cat
                        if dom not in matched_domains:
                            matched_domains.append(dom)
                        heur_reason = f"Attachment origin URL flagged by Web Shield: {reason}"
                        sha, md5 = self._compute_file_hashes_safe(file_path)
                        threat = ThreatDetection(
                            file_path=file_path,
                            file_name=file_name,
                            threat_name="Email.Malware.MaliciousOriginURL",
                            threat_category="Email.Malware",
                            severity="critical",
                            detection_engine="email_url_correlation",
                            hash_sha256=sha,
                            hash_md5=md5,
                            detected_at=time.time(),
                        )
                        break

        # If malicious or high-risk, remediate cleanly & correlate across BrowserShield + Main App
        if threat:
            if not getattr(threat, "hash_sha256", ""):
                sha, md5 = self._compute_file_hashes_safe(file_path)
                if sha:
                    threat.hash_sha256 = sha
                if md5 and not getattr(threat, "hash_md5", ""):
                    threat.hash_md5 = md5

            # Recover Zone.Identifier origin domains on any malicious attachment so BrowserShield blocks the dropper host
            for z_url in zone_urls:
                dom = _extract_domain(z_url)
                if dom and not _is_safe_correlation_domain(dom) and dom not in matched_domains:
                    matched_domains.append(dom)

            q_ok = self.av_engine.quarantine.quarantine_file(file_path, threat)
            if not q_ok:
                logger.info(f"EMAIL SHIELD SUPPRESSED/ABORTED: {threat.threat_name} on {file_path} ({self.av_engine.quarantine.last_error})")
                return None

            sha256_val = str(getattr(threat, "hash_sha256", "") or "").lower()
            eff_reason = heur_reason or "Identified by local malware signature database"

            correlated_pushed: List[str] = []
            for dom in matched_domains[:10]:
                if self._correlate_domain(
                    dom,
                    reason=f"Flagged via {client_name}: {threat.threat_name} ({eff_reason})",
                    category=matched_category,
                    severity=threat.severity,
                    sha256=sha256_val,
                ):
                    correlated_pushed.append(dom)
                elif not _is_safe_correlation_domain(dom):
                    correlated_pushed.append(dom)

            with self._lock:
                self._threats_intercepted += 1
                if sha256_val and len(self._quarantined_hashes) < 4096:
                    self._quarantined_hashes.add(sha256_val)
                ev = {
                    "timestamp": time.time(),
                    "file_name": file_name,
                    "file_path": file_path,
                    "threat_name": threat.threat_name,
                    "client_name": client_name,
                    "severity": threat.severity,
                    "sha256": sha256_val,
                    "correlated_domains": list(correlated_pushed),
                    "reason": eff_reason,
                }
                self._recent_events.insert(0, ev)
                if len(self._recent_events) > 50:
                    self._recent_events.pop()

            logger.critical(
                f"EMAIL SHIELD INTERCEPTED: {threat.threat_name} from {client_name} -> {file_path}"
            )

            # Log to firewall audit stream
            self.fw_logger.log_event(
                "email_threat_intercepted",
                "critical",
                f"Email Shield ({client_name}) quarantined malicious attachment: {file_name} ({threat.threat_name})",
                details={
                    "file": file_path,
                    "client": client_name,
                    "sha256": sha256_val,
                    "correlated_domains": correlated_pushed,
                    "reason": eff_reason,
                }
            )

            # Record correlated incident into Enterprise Audit console
            if self.enterprise_audit is not None and hasattr(self.enterprise_audit, "record_external_incident"):
                try:
                    inc_suffix = sha256_val[:16] if sha256_val else re.sub(r"[^a-z0-9]+", "_", file_name.lower())[:24]
                    self.enterprise_audit.record_external_incident(
                        incident_key=f"email_threat:{threat.threat_name}:{inc_suffix}",
                        incident_type="EMAIL_THREAT",
                        severity=threat.severity,
                        risk_score=92 if threat.severity == "critical" else 78,
                        process_name=client_name,
                        file_path=file_path,
                        telemetry_vendor="EmailShield",
                        summary=f"Email Shield ({client_name}) blocked {threat.threat_name}: {file_name}",
                        details={
                            "reason": eff_reason,
                            "sha256": sha256_val,
                            "correlated_domains": correlated_pushed,
                            "detection_engine": threat.detection_engine,
                        },
                    )
                except Exception as exc:
                    logger.debug(f"EmailShield->EnterpriseAudit notice: {exc}")

            # Share file hash IOC with Fleet HerdPulse if attached
            if sha256_val and self.fleet_manager is not None and hasattr(self.fleet_manager, "report_ioc"):
                try:
                    threading.Thread(
                        target=self.fleet_manager.report_ioc,
                        args=("sha256", sha256_val, f"EmailShield:{threat.threat_name}", threat.severity, threat.severity == "critical"),
                        daemon=True,
                    ).start()
                except Exception:
                    pass

            # Trigger notification callback (main_win fuses to AegisMind via alert_callback);
            # fall back to direct AegisMind fusion only when no alert_callback is supplied.
            if self.alert_callback:
                try:
                    self.alert_callback(threat, client_name, eff_reason)
                except Exception as cb_err:
                    logger.debug(f"Error calling email shield alert callback: {cb_err}")
            elif self.aegismind_engine is not None and hasattr(self.aegismind_engine, "ingest_external_signal"):
                try:
                    self.aegismind_engine.ingest_external_signal(
                        source_engine="EmailShield",
                        signal_type="AV.EmailAttachmentThreat",
                        phase="P2_PAYLOAD_MUTATION",
                        weight=0.86 if threat.severity == "critical" else 0.72,
                        process_name=str(client_name or "email_client"),
                        file_path=file_path,
                        details=f"Email Shield ({client_name}) intercepted {threat.threat_name}: {eff_reason}",
                        confirmed_malicious=threat.severity == "critical",
                    )
                except Exception:
                    pass

        return threat

    def _scan_dir_recursive(self, root_dir: str, seen_mtimes: Dict[str, int], is_baseline_ready: bool, client_name: str):
        """Scans a cache directory via os.scandir(), skipping symlinks and junctions."""
        stack = [root_dir]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_symlink():
                                continue
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                fp = entry.path
                                mtime = entry.stat(follow_symlinks=False).st_mtime_ns
                                prev = seen_mtimes.get(fp)
                                seen_mtimes[fp] = mtime
                                if is_baseline_ready and (prev is None or prev != mtime):
                                    self._handler.process_path(fp, client_name)
                        except OSError:
                            continue
            except OSError:
                continue

    def _poll_loop(self):
        """Polling fallback when watchdog is unavailable."""
        seen_mtimes: Dict[str, int] = {}
        initialized_dirs: Set[str] = set()
        stop_ev = self._poll_stop_event or threading.Event()
        while not stop_ev.wait(3.0):
            watch_targets: List[Tuple[str, str]] = []
            with self._lock:
                if not self._running:
                    break
                for client in self.SUPPORTED_CLIENTS:
                    if client.id in self.enabled_clients:
                        for d in client.cache_dirs:
                            if os.path.exists(d):
                                watch_targets.append((d, client.name))

            for d, client_name in watch_targets:
                is_baseline_ready = d in initialized_dirs
                self._scan_dir_recursive(d, seen_mtimes, is_baseline_ready, client_name)
                initialized_dirs.add(d)

            if len(seen_mtimes) > 8192:
                stale = [p for p in seen_mtimes if not os.path.exists(p)]
                for p in stale:
                    seen_mtimes.pop(p, None)
                if len(seen_mtimes) > 8192:
                    for old_k in list(seen_mtimes.keys())[:len(seen_mtimes) - 6144]:
                        seen_mtimes.pop(old_k, None)

    def start(self):
        """Starts real-time monitoring of enabled email client directories."""
        with self._lock:
            if self._running:
                return
            self._handler.reset()

            watched_count = 0
            if HAS_WATCHDOG:
                observer = Observer()
                for client in self.SUPPORTED_CLIENTS:
                    if client.id not in self.enabled_clients:
                        continue

                    bridge = EmailWatchdogBridge(self._handler, client.name)
                    for d in client.cache_dirs:
                        if os.path.exists(d):
                            try:
                                observer.schedule(bridge, d, recursive=True)
                                watched_count += 1
                                logger.info(f"Email Shield monitoring [{client.name}]: {d}")
                            except Exception as e:
                                logger.debug(f"Could not watch email dir {d}: {e}")

                if watched_count > 0:
                    try:
                        observer.start()
                        self._observer = observer
                        self._running = True
                        logger.info(f"Email Client Antivirus Shield ACTIVE ({watched_count} directories watched).")
                    except Exception as e:
                        logger.error(f"Failed to start Email Shield observer: {e}")
                        self._observer = None
                        self._running = False
                else:
                    self._observer = None
                    self._running = True
                    logger.info("Email Client Antivirus Shield ACTIVE in standby (0 local email client directories found).")
            else:
                self._poll_stop_event = threading.Event()
                self._running = True
                self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True, name="email-shield-poll")
                self._poll_thread.start()
                logger.info("Email Client Antivirus Shield active in polling mode.")

    def stop(self):
        """Stops real-time email client monitoring."""
        with self._lock:
            if not self._running:
                return
            self._running = False
            obs = self._observer
            self._observer = None
            poll_ev = self._poll_stop_event
            self._poll_stop_event = None
            poll_t = self._poll_thread
            self._poll_thread = None

        if obs:
            try:
                obs.stop()
                obs.join(timeout=3)
            except Exception:
                pass
        if poll_ev:
            poll_ev.set()
        if poll_t:
            try:
                poll_t.join(timeout=3)
            except Exception:
                pass
        self._handler.shutdown()

        logger.info("Email Client Antivirus Shield STOPPED.")

    def is_running(self) -> bool:
        """Returns True if the email shield is actively running."""
        with self._lock:
            return self._running

    def get_stats(self) -> Dict[str, Any]:
        """Returns overview statistics of email shield operations & cross-engine correlations."""
        with self._lock:
            return {
                "is_running": self._running,
                "supported_clients_count": len(self.SUPPORTED_CLIENTS),
                "monitored_clients_count": len(self.enabled_clients),
                "attachments_scanned": self._attachments_scanned,
                "threats_intercepted": self._threats_intercepted,
                "phishing_links_blocked": self._phishing_links_blocked,
                "correlated_domains_count": len(self._correlated_domains),
                "quarantined_hashes_count": len(self._quarantined_hashes),
                "recent_events": list(self._recent_events[:25]),
            }
