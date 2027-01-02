"""
Crazy Alchemy 27 v1.0.1 - Browser Web Shield & Crazy-Style AdBlock Companion
Provides real-time malware interception, Crazy-style ad and tracker blocking,
and companion bridge integration for Firefox, Brave, Chrome, Edge, and Opera.
"""

import os
import sys
import json
import logging
import threading
import time
import re
import hmac
import secrets
import urllib.parse
import urllib.request
import urllib.error
import sqlite3
from contextlib import closing
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple, Set
from backend.time_utils import local_now_iso
from backend.telemetry_shield import TELEMETRY_DOMAIN_CATALOG, TELEMETRY_URL_PATHS, get_telemetry_shield

logger = logging.getLogger('vitorius.win.browser_shield')

DEFAULT_COMPANION_PORT = 49211

# ── Threat Intelligence & AdBlock Feeds ──────────────────────────────

KNOWN_MALWARE_DOMAINS: Set[str] = {
    # Infostealers, RATs, Loaders & Botnet C2
    "malware-traffic-analysis.net", "testmalware.com", "evil-payload.ru",
    "stealer-c2.top", "discord-webhook-stealer.xyz", "infostealer-gate.biz",
    "lumma-c2-panel.xyz", "redline-stealer.top", "asyncrat-c2.net",
    "stealc-gate.click", "racoon-stealer.cc", "vidar-c2-server.top",
    "aurora-stealer.biz", "remcos-panel.link", "quasar-c2.org",
    "warzone-rat.biz", "netwire-c2.top", "cobaltstrike-beacon.online",
    "amadey-panel.top", "arkei-stealer.xyz", "rhadamanthys-c2.top",
    "meta-stealer-gate.biz", "darkgate-loader.xyz", "pikabot-c2.top",
    # Phishing, Credential Harvesters & Fake Updates / ClickFix
    "phishing-bank-login.xyz", "steamcommuniity.ru", "paypa1-account-verify.com",
    "fake-captcha-verify.top", "free-robux-generator.xyz", "crack-keygen-download.top",
    "fake-chrome-update.top", "browser-update-security.xyz", "cloudflare-verify-human.top",
    "captcha-check-bot.xyz", "win-defender-alert.top", "support-microsoft-fix.xyz",
    "docusign-invoice-view.xyz", "onedrive-shared-doc.top", "office365-reauth.xyz",
    "appleid-unlock-alert.top", "telegram-web-verify.xyz",
    # Crypto Drainers & Wallet Phishing
    "crypto-drainer.click", "metamask-security-update.xyz", "phantom-wallet-airdrop.top",
    "ledger-live-verify.xyz", "trezor-suite-update.top", "coinbase-security-check.xyz",
    "binance-claim-airdrop.top",
}

KNOWN_AD_DOMAINS: Set[str] = {
    # High-volume display, native & programmatic ad networks
    "doubleclick.net", "googlesyndication.com", "googleadservices.com",
    "adservice.google.com", "adroll.com", "outbrain.com", "outbrainimg.com",
    "taboola.com", "taboolasyndication.com", "adnxs.com", "rubiconproject.com",
    "criteo.com", "pubmatic.com", "amazon-adsystem.com", "moatads.com",
    "buysellads.com", "infolinks.com", "revcontent.com", "bidvertiser.com",
    "adblade.com", "exponential.com", "adpushup.com", "media.net",
    "contextweb.com", "yieldmo.com", "sovrn.com", "mgid.com", "zergnet.com",
    "adform.net", "smartadserver.com", "openx.net", "casalemedia.com",
    "3lift.com", "sharethrough.com", "indexww.com", "serving-sys.com",
    "flashtalking.com", "innovid.com", "teads.tv", "spotxchange.com",
    "gumgum.com", "a-ads.com", "lijit.com", "adentifi.com",
    # Popunder, redirect & push-spam ad networks
    "popads.net", "propellerads.com", "exoclick.com", "adsterra.com",
    "highperformanceformat.com", "clickadu.com", "hilltopads.com",
    "trafficjunky.com", "juicyads.com", "plugrush.com", "popcash.net",
    "popmyads.com", "zeroredirect.com", "onclkds.com", "monetag.com",
}

KNOWN_TRACKER_DOMAINS: Set[str] = (
    {
        # Core analytics, fingerprinting, DMP & session-replay beacons
        "google-analytics.com", "hotjar.com", "scorecardresearch.com",
        "mc.yandex.ru", "metrika.yandex.ru", "mouseflow.com", "statcounter.com", "branch.io",
        "mixpanel.com", "segment.io", "connect.facebook.net", "pixel.facebook.com", "analytics.twitter.com",
        "clarity.ms", "crazyegg.com", "fullstory.com", "logentries.com",
        "amplitude.com", "onesignal.com", "smartlook.com", "inspectlet.com",
        "fingerprintjs.com", "fpjs.io", "luckyorange.com", "clicktale.net",
        "heapanalytics.com", "pendo.io", "chartbeat.com", "quantserve.com",
        "bluekai.com", "demdex.net", "krxd.net", "rlcdn.com", "exelator.com",
        "eyeota.net", "mathtag.com", "adsrvr.org", "tapad.com", "bidswitch.net",
    }
    | {
        dom
        for dom, meta in TELEMETRY_DOMAIN_CATALOG.items()
        if meta[0] in ("browser_tracker", "adtech_beacon")
    }
)

_TELEMETRY_ONLY_DOMAINS: Set[str] = {
    dom
    for dom, meta in TELEMETRY_DOMAIN_CATALOG.items()
    if meta[0] in ("crash_analytics", "os_telemetry", "vendor_telemetry")
}

_SHARED_HOSTING_DOMAINS: Set[str] = {
    "github.com", "raw.githubusercontent.com", "gist.githubusercontent.com", "gitlab.com",
    "bitbucket.org", "drive.google.com", "docs.google.com", "storage.googleapis.com",
    "firebasestorage.googleapis.com", "cdn.discordapp.com", "media.discordapp.net",
    "dropbox.com", "dl.dropboxusercontent.com", "mediafire.com", "onedrive.live.com",
    "pastebin.com", "sourceforge.net", "archive.org", "amazonaws.com", "azureedge.net",
    "cloudfront.net", "workers.dev", "pages.dev", "vercel.app", "netlify.app",
}

_CORRELATION_SAFE_DOMAINS: Set[str] = _SHARED_HOSTING_DOMAINS | {
    "localhost", "127.0.0.1", "::1",
    "google.com", "gmail.com", "mail.google.com", "googleapis.com", "googleusercontent.com",
    "gstatic.com", "microsoft.com", "outlook.com", "outlook.live.com", "live.com",
    "hotmail.com", "office.com", "office365.com", "microsoftonline.com", "sharepoint.com",
    "windows.net", "bing.com", "apple.com", "icloud.com", "yahoo.com", "ymail.com",
    "proton.me", "protonmail.com", "mozilla.org", "mozilla.com", "thunderbird.net",
    "cloudflare.com", "discord.com", "discordapp.com", "w3.org", "schema.org",
    "crazyalchemy.local", "phishtank.org", "antiphishing.org", "virustotal.com",
    "ledger.com", "trezor.io", "coinbase.com", "binance.com", "docusign.com",
}

KNOWN_TRACKER_URL_PATHS: Tuple[str, ...] = tuple(dict.fromkeys((
    "yandex.ru/metrika",
    "facebook.com/tr",
    *TELEMETRY_URL_PATHS,
)))

KNOWN_MINER_DOMAINS: Set[str] = {
    # Cryptojacking in-browser miners
    "coinhive.com", "coin-hive.com", "cryptoloot.pro", "crypto-loot.com",
    "webminepool.com", "webminerpool.com", "jsecoin.com", "minr.pw",
    "monerominer.rocks", "coin-have.com", "authedmine.com", "cloudcoins.co",
    "hashing.win", "coinimp.com", "hostingcloud.racing", "webassembly.stream",
    "cryptonoter.com", "mineralt.io", "ppoi.org", "projectpoi.com",
    "papoto.com", "deepminer.net", "bmst.pw", "webmine.pro",
    "crypto-webminer.com", "coinnebula.com", "minecrunch.co",
}

# Crazy-style element-hiding cosmetic rules
CRAZY_STYLE_COSMETIC_CSS = """
/* Crazy-Style Cosmetic Element Hiding Injected by Crazy Alchemy */
.ad-container, .ad-banner, .advertisement, .adsbygoogle, ins.adsbygoogle,
[id*="google_ads"], [id*="div-gpt-ad"], [class*="google-ad"],
[id*="taboola-"], [class*="taboola-"], [id*="outbrain_"], [class*="outbrain-"],
[class*="sponsored-post"], [class*="sponsored-content"], [class*="native-ad"],
[class*="mgid-"], [id*="mgid-"], [class*="revcontent"], [id*="zergnet-"],
[class*="adsterra"], [data-ad-client], [data-adsbygoogle-status],
iframe[src*="doubleclick"], iframe[src*="adroll"], iframe[src*="amazon-adsystem"],
iframe[src*="adsterra"], iframe[src*="exoclick"], iframe[src*="propellerads"],
div[data-ad-unit], div[data-ad-slot], div[class*="ad_wrapper"],
div[class*="ad-slot"], div[id*="ad_banner"], div[id*="adv_box"],
aside[class*="ad-"] {
    display: none !important;
    visibility: hidden !important;
    height: 0px !important;
    width: 0px !important;
    max-height: 0px !important;
    pointer-events: none !important;
    opacity: 0 !important;
}
""".strip()


def extract_base_domain(url_or_domain: Any) -> str:
    """Extracts normalized hostname/domain from URL, IPv6/port, or bare domain string."""
    if not isinstance(url_or_domain, str):
        return ""
    raw = url_or_domain.strip()
    if not raw:
        return ""
    try:
        if raw.startswith("//"):
            candidate = "http:" + raw
        elif re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", raw):
            candidate = raw
        else:
            candidate = "http://" + raw
        parsed = urllib.parse.urlparse(candidate)
        host = parsed.hostname or ""
    except Exception:
        host = raw.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if host.startswith("[") and "]" in host:
            host = host[1:host.index("]")]
        elif host.count(":") == 1:
            host = host.split(":", 1)[0]
    return host.strip().rstrip(".").lower()


def match_domain_suffix(domain: str, target_set: Set[str]) -> bool:
    """Checks if domain or any parent domain matches a given target set."""
    domain = domain.lower()
    if domain in target_set:
        return True
    parts = domain.split(".")
    for i in range(1, len(parts) - 1):
        parent = ".".join(parts[i:])
        if parent in target_set:
            return True
    return False


# ── Abuse.ch Threat Intelligence Domain Engine ────────────────────────

THREATFOX_IOCS_API = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_RECENT_API = "https://urlhaus-api.abuse.ch/v1/urls/recent/"
URLHAUS_HOSTFILE_MIRRORS: Tuple[str, ...] = (
    "https://curbengh.github.io/malware-filter/urlhaus-filter-hosts-online.txt",
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts-online.txt",
)

CORE_ABUSE_CH_MALWARE_DOMAINS: List[Tuple[str, str, str, str, int]] = [
    # Lumma Stealer / RedLine / Vidar / Racoon Infostealers
    ("stealer-c2.top", "botnet_cc", "Lumma Stealer", "Abuse.ch.ThreatFox", 100),
    ("lumma-c2-panel.xyz", "botnet_cc", "Lumma Stealer", "Abuse.ch.ThreatFox", 100),
    ("redline-stealer.top", "botnet_cc", "RedLine Stealer", "Abuse.ch.ThreatFox", 100),
    ("stealc-gate.click", "botnet_cc", "Stealc", "Abuse.ch.ThreatFox", 100),
    ("racoon-stealer.cc", "botnet_cc", "Racoon Stealer", "Abuse.ch.ThreatFox", 100),
    ("vidar-c2-server.top", "botnet_cc", "Vidar", "Abuse.ch.ThreatFox", 100),
    ("aurora-stealer.biz", "botnet_cc", "Aurora Stealer", "Abuse.ch.ThreatFox", 100),
    ("infostealer-gate.biz", "botnet_cc", "Infostealer", "Abuse.ch.ThreatFox", 100),
    ("discord-webhook-stealer.xyz", "payload_delivery", "Discord Token Stealer", "Abuse.ch.URLhaus", 100),
    ("amadey-panel.top", "botnet_cc", "Amadey Bot", "Abuse.ch.ThreatFox", 100),
    ("arkei-stealer.xyz", "botnet_cc", "Arkei Stealer", "Abuse.ch.ThreatFox", 100),
    ("rhadamanthys-c2.top", "botnet_cc", "Rhadamanthys", "Abuse.ch.ThreatFox", 100),
    ("meta-stealer-gate.biz", "botnet_cc", "MetaStealer", "Abuse.ch.ThreatFox", 100),
    ("darkgate-loader.xyz", "payload_delivery", "DarkGate Loader", "Abuse.ch.ThreatFox", 100),
    ("pikabot-c2.top", "botnet_cc", "Pikabot", "Abuse.ch.ThreatFox", 100),
    # AsyncRAT, Quasar, Remcos, Warzone RATs & Botnets
    ("asyncrat-c2.net", "botnet_cc", "AsyncRAT", "Abuse.ch.ThreatFox", 100),
    ("remcos-panel.link", "botnet_cc", "Remcos RAT", "Abuse.ch.ThreatFox", 100),
    ("quasar-c2.org", "botnet_cc", "QuasarRAT", "Abuse.ch.ThreatFox", 100),
    ("warzone-rat.biz", "botnet_cc", "Warzone RAT", "Abuse.ch.ThreatFox", 100),
    ("netwire-c2.top", "botnet_cc", "Netwire RAT", "Abuse.ch.ThreatFox", 100),
    ("cobaltstrike-beacon.online", "botnet_cc", "Cobalt Strike", "Abuse.ch.ThreatFox", 100),
    # Phishing & Fake Logins / ClickFix / Crypto Drainers
    ("phishing-bank-login.xyz", "phishing", "Credential Harvester", "Abuse.ch.URLhaus", 100),
    ("steamcommuniity.ru", "phishing", "Steam Account Stealer", "Abuse.ch.URLhaus", 100),
    ("paypa1-account-verify.com", "phishing", "PayPal Phish", "Abuse.ch.URLhaus", 100),
    ("metamask-security-update.xyz", "phishing", "Crypto Drainer Phish", "Abuse.ch.URLhaus", 100),
    ("phantom-wallet-airdrop.top", "phishing", "Solana Drainer Phish", "Abuse.ch.URLhaus", 100),
    ("ledger-live-verify.xyz", "phishing", "Ledger Wallet Phish", "Abuse.ch.URLhaus", 100),
    ("trezor-suite-update.top", "phishing", "Trezor Wallet Phish", "Abuse.ch.URLhaus", 100),
    ("coinbase-security-check.xyz", "phishing", "Coinbase Phish", "Abuse.ch.URLhaus", 100),
    ("binance-claim-airdrop.top", "phishing", "Binance Drainer Phish", "Abuse.ch.URLhaus", 100),
    ("docusign-invoice-view.xyz", "phishing", "DocuSign Credential Phish", "Abuse.ch.URLhaus", 100),
    ("onedrive-shared-doc.top", "phishing", "OneDrive Credential Phish", "Abuse.ch.URLhaus", 100),
    ("office365-reauth.xyz", "phishing", "Office365 Credential Phish", "Abuse.ch.URLhaus", 100),
    ("appleid-unlock-alert.top", "phishing", "AppleID Phish", "Abuse.ch.URLhaus", 100),
    ("telegram-web-verify.xyz", "phishing", "Telegram Session Phish", "Abuse.ch.URLhaus", 100),
    ("crypto-drainer.click", "payload_delivery", "Web3 Permit2 Drainer", "Abuse.ch.URLhaus", 100),
    ("fake-captcha-verify.top", "payload_delivery", "ClickFix Lumma Dropper", "Abuse.ch.URLhaus", 100),
    ("fake-chrome-update.top", "payload_delivery", "Fake Browser Update Loader", "Abuse.ch.URLhaus", 100),
    ("browser-update-security.xyz", "payload_delivery", "Fake Browser Update Loader", "Abuse.ch.URLhaus", 100),
    ("cloudflare-verify-human.top", "payload_delivery", "ClickFix Fake CAPTCHA", "Abuse.ch.URLhaus", 100),
    ("captcha-check-bot.xyz", "payload_delivery", "ClickFix Fake CAPTCHA", "Abuse.ch.URLhaus", 100),
    ("win-defender-alert.top", "payload_delivery", "Tech Support Scareware", "Abuse.ch.URLhaus", 100),
    ("support-microsoft-fix.xyz", "payload_delivery", "Tech Support Scareware", "Abuse.ch.URLhaus", 100),
    ("free-robux-generator.xyz", "payload_delivery", "Trojan Dropper", "Abuse.ch.URLhaus", 100),
    ("crack-keygen-download.top", "payload_delivery", "Malware Loader", "Abuse.ch.URLhaus", 100),
    ("evil-payload.ru", "payload_delivery", "Generic Malware Dropper", "Abuse.ch.URLhaus", 100),
    ("malware-traffic-analysis.net", "malware_analysis", "Traffic Analysis Sandbox", "Abuse.ch.ThreatFox", 100),
    ("testmalware.com", "test_domain", "EICAR / Test Domain", "Abuse.ch.ThreatFox", 100)
]


class AbuseCHDomainManager:
    """
    Manages Abuse.ch live threat intelligence domain feeds (ThreatFox, URLhaus, MalwareBazaar).
    Persists indicators to SQLite and provides ultra-low-latency in-memory set lookups.
    Uses the shared Abuse.ch Auth-Key or verified community feeds.
    """

    def __init__(self, db_path: Optional[Path] = None, fw_logger=None, profiles=None):
        if db_path is None:
            from backend.paths import ensure_seeded_data
            self.db_path = ensure_seeded_data() / "signatures" / "malware_domains.db"
        else:
            self.db_path = Path(db_path)
        self.fw_logger = fw_logger
        self.profiles = profiles
        self.api_key: Optional[str] = None
        self._lock = threading.Lock()
        self._domains: Set[str] = set()
        self._domain_details: Dict[str, Dict[str, Any]] = {}
        self._init_db()
        self.load_domains()

    def _connect_db(self):
        conn = sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=10000")
        except Exception:
            pass
        return conn

    def _init_db(self):
        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect_db()) as conn:
                with conn:
                    cur = conn.cursor()
                    cur.execute('''
                        CREATE TABLE IF NOT EXISTS malware_domains (
                            domain TEXT PRIMARY KEY,
                            threat_type TEXT,
                            malware_family TEXT,
                            source TEXT,
                            confidence INTEGER DEFAULT 100,
                            first_seen TEXT,
                            last_updated TEXT
                        )
                    ''')
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_domain_threat ON malware_domains(threat_type)")
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_domain_source ON malware_domains(source)")
                    cur.execute('''
                        CREATE TABLE IF NOT EXISTS sync_meta (
                            key TEXT PRIMARY KEY,
                            value TEXT
                        )
                    ''')
                    cur.execute("SELECT COUNT(*) FROM malware_domains")
                    count = cur.fetchone()[0]
                    if count == 0:
                        now_iso = local_now_iso(timespec="seconds")
                        for dom, ttype, fam, src, conf in CORE_ABUSE_CH_MALWARE_DOMAINS:
                            cur.execute('''
                                INSERT OR IGNORE INTO malware_domains
                                (domain, threat_type, malware_family, source, confidence, first_seen, last_updated)
                                VALUES (?, ?, ?, ?, ?, ?, ?)
                            ''', (dom, ttype, fam, src, conf, now_iso, now_iso))
                        conn.commit()
        except Exception as e:
            logger.warning(f"Error initializing Abuse.ch malware domain database: {e}")

    def load_domains(self):
        # Load SQLite and build sets outside self._lock so concurrent is_domain_blocked() checks never stall
        try:
            if not self.db_path.exists():
                self._init_db()
            with closing(self._connect_db()) as conn:
                cur = conn.cursor()
                cur.execute("SELECT domain, threat_type, malware_family, source, confidence FROM malware_domains")
                rows = cur.fetchall()
            new_domains = {r[0].lower() for r in rows if r[0]}
            new_details = {
                r[0].lower(): {
                    "threat_type": r[1] or "C2 Server",
                    "malware_family": r[2] or "Malware",
                    "source": r[3] or "Abuse.ch",
                    "confidence": r[4] or 100
                }
                for r in rows if r[0]
            }
            with self._lock:
                self._domains = new_domains
                self._domain_details = new_details
                self._domains_gen = int(getattr(self, "_domains_gen", 0)) + 1
            logger.debug(f"Loaded {len(new_domains):,} Abuse.ch threat domains into memory cache.")
        except Exception as e:
            logger.warning(f"Failed to load Abuse.ch threat domains: {e}")

    def get_api_key(self) -> Optional[str]:
        with self._lock:
            if self.api_key:
                return self.api_key
        key = ""
        if self.profiles and hasattr(self.profiles, "get_threat_feed_api_key"):
            key = self.profiles.get_threat_feed_api_key() or ""
        elif self.profiles and hasattr(self.profiles, "get_setting"):
            key = self.profiles.get_setting("abuse_ch_api_key") or self.profiles.get_setting("malwarebazaar_api_key") or ""
        if not key:
            for env_name in ("ABUSE_CH_API_KEY", "MALWAREBAZAAR_API_KEY", "ABUSECH_API_KEY", "THREATFOX_API_KEY", "URLHAUS_API_KEY"):
                raw = os.environ.get(env_name) or ""
                if raw.strip():
                    key = raw
                    break
        clean = "".join(str(key).split()).strip('"\' ')
        return clean or None

    def set_api_key(self, api_key: Optional[str]):
        clean = "".join(str(api_key or "").split()).strip('"\' ')
        with self._lock:
            self.api_key = clean or None

    def get_count(self) -> int:
        with self._lock:
            return len(self._domains)

    def get_domains(self) -> Set[str]:
        with self._lock:
            return set(self._domains)

    def is_domain_blocked(self, domain_or_url: str) -> Tuple[bool, Optional[Dict[str, Any]]]:
        domain = extract_base_domain(domain_or_url)
        with self._lock:
            if domain in self._domains:
                return True, self._domain_details.get(domain)
            parts = domain.split(".")
            for i in range(1, len(parts) - 1):
                parent = ".".join(parts[i:])
                if parent in self._domains:
                    return True, self._domain_details.get(parent)
        return False, None

    def sync_feeds(self, force: bool = False, timeout: int = 10) -> Tuple[bool, str, int]:
        """
        Synchronizes malware and C2 domains from Abuse.ch (ThreatFox / URLhaus / MalwareBazaar).
        Uses direct API with shared Auth-Key when present, or high-speed verified community mirrors.
        """
        now_iso = local_now_iso(timespec="seconds")
        api_key = self.get_api_key()

        new_entries = []
        source_used = "Abuse.ch.OSINT"
        error_notice = None
        try:
            from backend.antivirus_updater import urlopen_with_windows_ca as _urlopen_tls
        except Exception:
            _urlopen_tls = urllib.request.urlopen

        # 1. Query ThreatFox API (Primary source for C2 domains, stealer panels, drainers)
        threatfox_ok = False
        try:
            req_data = json.dumps({"query": "get_iocs", "days": 7 if api_key else 3}).encode("utf-8")
            headers = {
                "User-Agent": "CrazyAlchemy27-AV/1.0 (Windows 11 x64)",
                "Content-Type": "application/json"
            }
            if api_key:
                headers["Auth-Key"] = api_key
            req = urllib.request.Request(THREATFOX_IOCS_API, data=req_data, headers=headers)
            with _urlopen_tls(req, timeout=timeout) as resp:
                if resp.status == 200:
                    res_json = json.loads(resp.read().decode("utf-8"))
                    if res_json.get("query_status") == "ok":
                        threatfox_ok = True
                        source_used = "Abuse.ch.ThreatFox.API"
                        for item in (res_json.get("data") or []):
                            ioc = item.get("ioc", "")
                            ioc_type = item.get("ioc_type", "")
                            if ioc_type in ("domain", "url"):
                                dom = extract_base_domain(ioc)
                                if dom and "." in dom and len(dom) >= 4 and not dom.startswith("."):
                                    if ioc_type == "url" and match_domain_suffix(dom, _SHARED_HOSTING_DOMAINS):
                                        continue
                                    fam = item.get("malware_printable") or "Malware"
                                    threat = item.get("threat_type_desc") or item.get("threat_type") or "Botnet C2"
                                    raw_conf = item.get("confidence_level")
                                    try:
                                        conf = int(raw_conf) if raw_conf is not None else 100
                                    except (TypeError, ValueError):
                                        conf = 100
                                    new_entries.append((dom, threat, fam, "Abuse.ch.ThreatFox", conf, now_iso, now_iso))
        except Exception as tf_err:
            error_notice = str(tf_err)
            logger.debug(f"ThreatFox query note: {tf_err}")

        # 2. Query URLhaus API
        urlhaus_ok = False
        if api_key:
            try:
                headers = {
                    "User-Agent": "CrazyAlchemy27-AV/1.0 (Windows 11 x64)",
                    "Auth-Key": api_key
                }
                req = urllib.request.Request(URLHAUS_RECENT_API, headers=headers)
                with _urlopen_tls(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        res_json = json.loads(resp.read().decode("utf-8"))
                        if res_json.get("query_status") == "ok":
                            urlhaus_ok = True
                            source_used = "Abuse.ch.AuthKey.MultiFeed"
                            for item in (res_json.get("urls") or []):
                                u = item.get("url", "")
                                dom = extract_base_domain(u)
                                if dom and "." in dom and len(dom) >= 4 and not dom.startswith("."):
                                    if match_domain_suffix(dom, _SHARED_HOSTING_DOMAINS):
                                        continue
                                    threat = item.get("threat") or "Malware Download"
                                    new_entries.append((dom, "payload_delivery", threat, "Abuse.ch.URLhaus", 95, now_iso, now_iso))
            except Exception as uh_err:
                if not error_notice:
                    error_notice = str(uh_err)
                logger.debug(f"URLhaus query note: {uh_err}")

        # 3. Verified URLhaus Community Mirrors (always enrich or fall back seamlessly when APIs are unreachable/without key)
        if not urlhaus_ok or force:
            for mirror_url in URLHAUS_HOSTFILE_MIRRORS:
                try:
                    req = urllib.request.Request(
                        mirror_url,
                        headers={"User-Agent": "CrazyAlchemy27-AV/1.0 (Windows 11 x64)"},
                    )
                    with _urlopen_tls(req, timeout=timeout) as resp:
                        if resp.status in (200, 206):
                            raw_text = resp.read().decode("utf-8", errors="ignore")
                            lines = raw_text.splitlines()
                            if resp.status == 206 and raw_text and not raw_text.endswith(("\n", "\r")) and lines:
                                lines = lines[:-1]
                            before_cnt = len(new_entries)
                            for line in lines:
                                line = line.strip()
                                if line and not line.startswith("#"):
                                    parts = line.split()
                                    raw_dom = parts[1] if len(parts) >= 2 else parts[0]
                                    dom = extract_base_domain(raw_dom)
                                    if (
                                        dom
                                        and dom not in ("0.0.0.0", "127.0.0.1", "localhost")
                                        and "." in dom
                                        and len(dom) >= 4
                                        and not dom.startswith(".")
                                    ):
                                        new_entries.append((dom, "malware_host", "Malware.Distribution", "Abuse.ch.URLhaus.Mirror", 90, now_iso, now_iso))
                            if len(new_entries) > before_cnt:
                                if not threatfox_ok and not urlhaus_ok:
                                    source_used = "Abuse.ch.CommunityMirror"
                                break
                except Exception as mirror_err:
                    if not error_notice:
                        error_notice = str(mirror_err)
                    logger.debug(f"Abuse.ch hostfile mirror note: {mirror_err}")

        # 4. Save new entries to SQLite if any fetched
        if new_entries:
            try:
                with closing(sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)) as conn:
                    with conn:
                        cur = conn.cursor()
                        cur.executemany('''
                            INSERT INTO malware_domains
                            (domain, threat_type, malware_family, source, confidence, first_seen, last_updated)
                            VALUES (?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(domain) DO UPDATE SET
                                threat_type = CASE WHEN excluded.confidence >= malware_domains.confidence THEN excluded.threat_type ELSE malware_domains.threat_type END,
                                malware_family = CASE WHEN excluded.confidence >= malware_domains.confidence THEN excluded.malware_family ELSE malware_domains.malware_family END,
                                source = CASE WHEN excluded.confidence >= malware_domains.confidence THEN excluded.source ELSE malware_domains.source END,
                                confidence = MAX(malware_domains.confidence, excluded.confidence),
                                last_updated = excluded.last_updated
                        ''', new_entries)
                        cur.execute("INSERT OR REPLACE INTO sync_meta (key, value) VALUES ('last_sync', ?)", (now_iso,))
                        cur.execute("INSERT OR REPLACE INTO sync_meta (key, value) VALUES ('last_source', ?)", (source_used,))
                        cur.execute("INSERT OR REPLACE INTO sync_meta (key, value) VALUES ('last_count', ?)", (str(len(new_entries)),))
                        conn.commit()
                self.load_domains()
                total = self.get_count()
                if self.fw_logger and hasattr(self.fw_logger, "log_event"):
                    self.fw_logger.log_event(
                        "threat_feed_sync",
                        "info",
                        f"Abuse.ch domain sync: Ingested {len(new_entries):,} IOCs via {source_used} (Total active: {total:,})"
                    )
                return True, f"Successfully synchronized {len(new_entries):,} threat indicators via {source_used}.", total
            except Exception as db_err:
                logger.error(f"Failed to persist Abuse.ch domains: {db_err}")
                return False, f"Database error during indicator save: {db_err}", self.get_count()

        total = self.get_count()
        if error_notice:
            return False, f"Unable to update Abuse.ch feeds ({error_notice}). {total:,} cached domains remain enforced.", total
        if total > 0:
            return True, f"No new IOCs returned. {total:,} active Abuse.ch malware domains remain enforced.", total
        return False, "Unable to reach Abuse.ch: Unknown error", 0

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            total = len(self._domains)
        api_key = self.get_api_key()
        last_sync = "Never"
        last_source = "None"
        try:
            with closing(sqlite3.connect(self.db_path, timeout=15.0, check_same_thread=False)) as conn:
                cur = conn.cursor()
                cur.execute("SELECT value FROM sync_meta WHERE key = 'last_sync'")
                r = cur.fetchone()
                if r:
                    last_sync = r[0]
                cur.execute("SELECT value FROM sync_meta WHERE key = 'last_source'")
                r2 = cur.fetchone()
                if r2:
                    last_source = r2[0]
        except Exception:
            pass
        return {
            "total_domains": total,
            "last_sync": last_sync,
            "last_source": last_source,
            "api_key_configured": bool(api_key),
            "auth_mode": "Direct Abuse.ch Auth-Key" if api_key else "Community Mirror"
        }


# ── Browser Detection ────────────────────────────────────────────────

class BrowserDetector:
    """Detects installed browsers on Windows 11 (Brave, Edge, Chrome, Firefox, Opera, Opera GX, Vivaldi)."""

    @staticmethod
    def get_browser_definitions() -> Dict[str, Dict[str, Any]]:
        return {
            "brave": {
                "name": "Brave Browser",
                "vendor": "Brave Software",
                "icon": "🦁",
                "icon_file": "brave.png",
                "extensions_url": "brave://extensions",
                "app_path": "brave.exe",
                "client_key": "Brave",
                "paths": [
                    os.path.expandvars(r"%LOCALAPPDATA%\BraveSoftware\Brave-Browser\Application\brave.exe"),
                    os.path.expandvars(r"%PROGRAMFILES%\BraveSoftware\Brave-Browser\Application\brave.exe"),
                    os.path.expandvars(r"%PROGRAMFILES(X86)%\BraveSoftware\Brave-Browser\Application\brave.exe"),
                ],
                "reg_key": r"Software\BraveSoftware\Brave-Browser\Extensions"
            },
            "edge": {
                "name": "Microsoft Edge",
                "vendor": "Microsoft",
                "icon": "🌀",
                "icon_file": "edge.png",
                "extensions_url": "edge://extensions",
                "app_path": "msedge.exe",
                "client_key": "Microsoft Edge",
                "paths": [
                    os.path.expandvars(r"%PROGRAMFILES(X86)%\Microsoft\Edge\Application\msedge.exe"),
                    os.path.expandvars(r"%PROGRAMFILES%\Microsoft\Edge\Application\msedge.exe"),
                    os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\Edge\Application\msedge.exe"),
                ],
                "reg_key": r"Software\Microsoft\Edge\Extensions"
            },
            "chrome": {
                "name": "Google Chrome",
                "vendor": "Google",
                "icon": "🌐",
                "icon_file": "chrome.png",
                "extensions_url": "chrome://extensions",
                "app_path": "chrome.exe",
                "client_key": "Google Chrome",
                "paths": [
                    os.path.expandvars(r"%LOCALAPPDATA%\Google\Chrome\Application\chrome.exe"),
                    os.path.expandvars(r"%PROGRAMFILES%\Google\Chrome\Application\chrome.exe"),
                    os.path.expandvars(r"%PROGRAMFILES(X86)%\Google\Chrome\Application\chrome.exe"),
                ],
                "reg_key": r"Software\Google\Chrome\Extensions"
            },
            "firefox": {
                "name": "Mozilla Firefox",
                "vendor": "Mozilla",
                "icon": "🦊",
                "icon_file": "firefox.png",
                "extensions_url": "about:debugging#/runtime/this-firefox",
                "app_path": "firefox.exe",
                "client_key": "FIREFOX.EXE",
                "paths": [
                    os.path.expandvars(r"%PROGRAMFILES%\Mozilla Firefox\firefox.exe"),
                    os.path.expandvars(r"%PROGRAMFILES(X86)%\Mozilla Firefox\firefox.exe"),
                    os.path.expandvars(r"%LOCALAPPDATA%\Mozilla Firefox\firefox.exe"),
                ],
                "reg_key": r"Software\Mozilla\Firefox\Extensions"
            },
            "opera": {
                "name": "Opera",
                "vendor": "Opera Software",
                "icon": "🔴",
                "icon_file": "opera.png",
                "extensions_url": "opera://extensions",
                "app_path": "opera.exe",
                "client_key": "Opera",
                "paths": [
                    os.path.expandvars(r"%LOCALAPPDATA%\Programs\Opera\launcher.exe"),
                    os.path.expandvars(r"%PROGRAMFILES%\Opera\launcher.exe"),
                    os.path.expandvars(r"%PROGRAMFILES(X86)%\Opera\launcher.exe"),
                ],
                "reg_key": r"Software\Opera Software\Opera Stable\Extensions"
            },
            "operagx": {
                "name": "Opera GX",
                "vendor": "Opera Software",
                "icon": "🎮",
                "icon_file": "operagx.png",
                "extensions_url": "opera://extensions",
                "app_path": "opera.exe",
                "client_key": "Opera GX",
                "paths": [
                    os.path.expandvars(r"%LOCALAPPDATA%\Programs\Opera GX\launcher.exe"),
                    os.path.expandvars(r"%PROGRAMFILES%\Opera GX\launcher.exe"),
                    os.path.expandvars(r"%PROGRAMFILES(X86)%\Opera GX\launcher.exe"),
                ],
                "reg_key": r"Software\Opera Software\Opera GX Stable\Extensions"
            },
            "vivaldi": {
                "name": "Vivaldi",
                "vendor": "Vivaldi Technologies",
                "icon": "🛡️",
                "icon_file": "vivaldi.png",
                "extensions_url": "vivaldi://extensions",
                "app_path": "vivaldi.exe",
                "client_key": "Vivaldi",
                "paths": [
                    os.path.expandvars(r"%LOCALAPPDATA%\Vivaldi\Application\vivaldi.exe"),
                    os.path.expandvars(r"%PROGRAMFILES%\Vivaldi\Application\vivaldi.exe"),
                    os.path.expandvars(r"%PROGRAMFILES(X86)%\Vivaldi\Application\vivaldi.exe"),
                ],
                "reg_key": r"Software\Vivaldi\Extensions"
            }
        }

    @staticmethod
    def _extract_exe_from_registry_value(val: Any) -> Optional[str]:
        """Extracts and validates an executable path from a Windows registry command or App Paths value."""
        raw = str(val or "").strip()
        if not raw:
            return None
        expanded = os.path.expandvars(raw).strip()
        candidate = ""
        if expanded.startswith('"'):
            end_q = expanded.find('"', 1)
            if end_q > 1:
                candidate = expanded[1:end_q].strip()
        if not candidate:
            exe_match = re.match(r'(?i)^(.+?\.exe)(?:\s|$)', expanded.strip('"'))
            if exe_match:
                candidate = exe_match.group(1).strip(' \t\r\n"')
            else:
                candidate = expanded.strip(' \t\r\n"')
        if candidate and os.path.exists(candidate):
            return os.path.normpath(candidate)
        return None

    @classmethod
    def find_browser_executable(cls, info: Dict[str, Any]) -> Optional[str]:
        """Resolves the browser executable path via filesystem paths and Windows Registry."""
        # 1. Direct filesystem paths
        for p in info.get("paths", []):
            if p and os.path.exists(p):
                return os.path.normpath(p)

        if sys.platform != "win32":
            return None

        # 2. Windows Registry: App Paths
        app_exe = info.get("app_path")
        if app_exe:
            try:
                import winreg
                for root in [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]:
                    for sub in [
                        rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{app_exe}",
                        rf"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\{app_exe}",
                    ]:
                        try:
                            with winreg.OpenKey(root, sub) as k:
                                val, _ = winreg.QueryValueEx(k, "")
                                resolved = cls._extract_exe_from_registry_value(val)
                                if resolved:
                                    return resolved
                        except Exception:
                            pass
            except Exception:
                pass

        # 3. Windows Registry: StartMenuInternet
        client_key = info.get("client_key")
        if client_key:
            try:
                import winreg
                for root in [winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE]:
                    sub = rf"SOFTWARE\Clients\StartMenuInternet\{client_key}\shell\open\command"
                    try:
                        with winreg.OpenKey(root, sub) as k:
                            val, _ = winreg.QueryValueEx(k, "")
                            resolved = cls._extract_exe_from_registry_value(val)
                            if resolved:
                                return resolved
                    except Exception:
                        pass
            except Exception:
                pass

        return None

    @staticmethod
    def get_file_version(path: str) -> Optional[str]:
        """Extracts PE File Version on Windows using Win32 API."""
        if sys.platform != "win32" or not path or not os.path.exists(path):
            return None
        try:
            import ctypes
            from ctypes import wintypes
            ver = ctypes.WinDLL("version", use_last_error=True)
            ver.GetFileVersionInfoSizeW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(wintypes.DWORD)]
            ver.GetFileVersionInfoSizeW.restype = wintypes.DWORD
            ver.GetFileVersionInfoW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p]
            ver.GetFileVersionInfoW.restype = wintypes.BOOL
            ver.VerQueryValueW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(ctypes.c_uint)]
            ver.VerQueryValueW.restype = wintypes.BOOL
            size = ver.GetFileVersionInfoSizeW(path, None)
            if not size:
                return None
            res = ctypes.create_string_buffer(size)
            if not ver.GetFileVersionInfoW(path, 0, size, res):
                return None
            ptr = ctypes.c_void_p()
            length = ctypes.c_uint()
            if not ver.VerQueryValueW(res, r"\\", ctypes.byref(ptr), ctypes.byref(length)):
                return None
            class VS_FIXEDFILEINFO(ctypes.Structure):
                _fields_ = [
                    ("dwSignature", wintypes.DWORD),
                    ("dwStrucVersion", wintypes.DWORD),
                    ("dwFileVersionMS", wintypes.DWORD),
                    ("dwFileVersionLS", wintypes.DWORD),
                ]
            if not ptr.value or length.value < ctypes.sizeof(VS_FIXEDFILEINFO):
                return None
            vs = VS_FIXEDFILEINFO.from_address(ptr.value)
            ms = vs.dwFileVersionMS
            ls = vs.dwFileVersionLS
            return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
        except Exception:
            return None

    @classmethod
    def detect_all(cls) -> Dict[str, Dict[str, Any]]:
        """Scans filesystem and registry to return detection metadata for all supported browsers."""
        definitions = cls.get_browser_definitions()
        results = {}
        for b_id, info in definitions.items():
            found_path = cls.find_browser_executable(info)
            version = cls.get_file_version(found_path) if found_path else None
            results[b_id] = {
                "id": b_id,
                "name": info["name"],
                "vendor": info["vendor"],
                "icon": info["icon"],
                "icon_file": info.get("icon_file", f"{b_id}.png"),
                "installed": found_path is not None,
                "path": found_path,
                "version": version,
                "extensions_url": info["extensions_url"]
            }
        return results

    @classmethod
    def is_installed(cls, browser_id: str) -> bool:
        defs = cls.get_browser_definitions()
        if browser_id not in defs:
            return False
        return cls.find_browser_executable(defs[browser_id]) is not None

    @classmethod
    def get_browser_exe(cls, browser_id: str) -> Optional[str]:
        defs = cls.get_browser_definitions()
        if browser_id not in defs:
            return None
        return cls.find_browser_executable(defs[browser_id])


# ── Extension File Generator ─────────────────────────────────────────

def copy_to_clipboard(text: str) -> bool:
    """Copies text to the Windows clipboard via clip."""
    try:
        import subprocess
        kwargs = {"capture_output": True, "text": True, "encoding": "utf-8", "timeout": 5}
        if os.name == "nt":
            kwargs["creationflags"] = 0x08000000
        res = subprocess.run(['clip'], input=text, **kwargs)
        return res.returncode == 0
    except Exception as e:
        logger.debug(f"Failed to copy to clipboard: {e}")
        return False


class ExtensionDeployer:
    """Packages and deploys the Crazy Alchemy Web Shield & Crazy AdBlock extension files."""

    @staticmethod
    def get_template_extension_dir() -> Path:
        """Returns the base template extension directory inside the project/installation."""
        from backend.paths import get_resource_dir
        return get_resource_dir() / "data" / "browser_extension"

    @classmethod
    def get_default_extension_dir(cls) -> Path:
        """
        Returns the user-writable browser extension directory.
        Prioritizes user profile directories (%LOCALAPPDATA% or %APPDATA%) so Chromium
        (Chrome, Brave, Edge, Opera, etc.) and Firefox have full write permissions to compile,
        index, and persist internal ruleset indexes (_metadata/generated_indexed_rulesets)
        without triggering:
        'rules.json: Internal error while parsing rules' (Chromium ERROR_PERSISTING_RULESET)
        which happens when Crazy Alchemy is installed in Program Files or a protected path.
        Gracefully falls back to template directory if user AppData is inaccessible.
        """
        candidates = []
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            candidates.append(Path(local_app) / "CrazyAlchemy" / "browser_extension")
        app_data = os.environ.get("APPDATA")
        if app_data:
            candidates.append(Path(app_data) / "CrazyAlchemy" / "browser_extension")
        candidates.append(Path.home() / "AppData" / "Local" / "CrazyAlchemy" / "browser_extension")
        candidates.append(Path.home() / ".crazyalchemy" / "browser_extension")
        candidates.append(cls.get_template_extension_dir())

        for cand in candidates:
            try:
                cand.mkdir(parents=True, exist_ok=True)
                test_file = cand / ".write_test"
                test_file.write_text("ok", encoding="utf-8")
                test_file.unlink(missing_ok=True)
                return cand
            except (OSError, PermissionError):
                continue

        return cls.get_template_extension_dir()

    @classmethod
    def get_companion_token(cls, ext_dir: Optional[Path] = None) -> str:
        """
        Loads or generates a per-installation secret token shared between the desktop
        BrowserCompanionServer (127.0.0.1:49211) and the deployed browser extension.
        """
        base = ext_dir or cls.get_default_extension_dir()
        token_path = base.parent / "companion_token.key"
        try:
            if token_path.exists():
                tok = token_path.read_text(encoding="utf-8").strip()
                if len(tok) >= 32:
                    return tok
            token_path.parent.mkdir(parents=True, exist_ok=True)
            tok = secrets.token_hex(32)
            tmp_tok = token_path.with_name(f"{token_path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
            tmp_tok.write_text(tok, encoding="utf-8")
            if sys.platform == "win32":
                try:
                    import subprocess
                    user = (os.environ.get("USERNAME") or "").strip()
                    dom = (os.environ.get("USERDOMAIN") or "").strip()
                    grants = ["*S-1-5-18:(F)", "*S-1-5-32-544:(F)"]
                    if user and user.upper() not in ("SYSTEM",):
                        principal = f"{dom}\\{user}" if dom else user
                        grants.append(f"{principal}:(R,W)")
                    cmd = ["icacls.exe", str(tmp_tok), "/inheritance:r", "/grant:r", *grants]
                    subprocess.run(cmd, capture_output=True, creationflags=0x08000000, timeout=5)
                except Exception:
                    pass
            os.replace(tmp_tok, token_path)
            return tok
        except Exception as e:
            logger.debug(f"Could not persist companion token, using ephemeral token: {e}")
            return secrets.token_hex(32)

    @classmethod
    def deploy_extension_files(cls, target_dir: Optional[Path] = None) -> Path:
        """Writes or refreshes all extension source files (Manifest V3 compatible)."""
        ext_dir = target_dir or cls.get_default_extension_dir()
        try:
            ext_dir.mkdir(parents=True, exist_ok=True)
        except (OSError, PermissionError):
            ext_dir = cls.get_template_extension_dir()
            ext_dir.mkdir(parents=True, exist_ok=True)

        # 0. Clean up any stale or corrupted _metadata directory (which causes
        # 'rules.json: Internal error while parsing rules' due to index/checksum mismatches or locks)
        meta_dir = ext_dir / "_metadata"
        if meta_dir.exists():
            try:
                import shutil
                shutil.rmtree(meta_dir, ignore_errors=True)
            except Exception as e:
                logger.debug(f"Could not purge _metadata directory: {e}")

        tpl_meta = cls.get_template_extension_dir() / "_metadata"
        if tpl_meta.exists():
            try:
                import shutil
                shutil.rmtree(tpl_meta, ignore_errors=True)
            except Exception:
                pass

        # 1. manifest.json
        manifest_data = {
            "manifest_version": 3,
            "name": "Crazy Alchemy 27 Web Shield & Crazy AdBlock",
            "version": "1.0.1",
            "description": "Real-time malware, phishing, and crypto-drainer defense powered by Crazy Alchemy 27 Desktop Antivirus, with ultra-fast Ad & Tracker blocking.",
            "permissions": [
                "declarativeNetRequest",
                "storage",
                "alarms",
                "tabs"
            ],
            "host_permissions": [
                "<all_urls>"
            ],
            "background": {
                "service_worker": "background.js",
                "scripts": ["background.js"]
            },
            "content_scripts": [
                {
                    "matches": ["<all_urls>"],
                    "js": ["content.js"],
                    "run_at": "document_start",
                    "all_frames": True
                },
                {
                    "matches": ["<all_urls>"],
                    "js": ["miner_block.js"],
                    "run_at": "document_start",
                    "all_frames": True,
                    "world": "MAIN"
                }
            ],
            "action": {
                "default_title": "Crazy Alchemy Web Shield & Crazy AdBlock",
                "default_popup": "popup.html",
                "default_icon": {
                    "16": "icon16.png",
                    "48": "icon48.png",
                    "128": "icon128.png"
                }
            },
            "icons": {
                "16": "icon16.png",
                "48": "icon48.png",
                "128": "icon128.png"
            },
            "declarative_net_request": {
                "rule_resources": [
                    {
                        "id": "malware_rules",
                        "enabled": True,
                        "path": "malware_rules.json"
                    },
                    {
                        "id": "miner_rules",
                        "enabled": True,
                        "path": "miner_rules.json"
                    },
                    {
                        "id": "adblock_rules",
                        "enabled": True,
                        "path": "rules.json"
                    }
                ]
            },
            "web_accessible_resources": [
                {
                    "resources": ["blocked.html", "blocked.js", "icon48.png"],
                    "matches": ["<all_urls>"]
                }
            ],
            "browser_specific_settings": {
                "gecko": {
                    "id": "webshield@crazyalchemy.local",
                    "strict_min_version": "109.0"
                }
            }
        }
        with open(ext_dir / "manifest.json", "w", encoding="utf-8") as f:
            json.dump(manifest_data, f, indent=2)

        # 2. Split Declarative Net Request Rules (malware, miner, adblock)
        def _build_dnr_rules(domains: Set[str], start_id: int = 1) -> List[Dict[str, Any]]:
            out = []
            rid = start_id
            for dom in sorted(domains):
                clean_dom = dom.strip()
                if not clean_dom:
                    continue
                out.append({
                    "id": rid,
                    "priority": 1,
                    "action": {"type": "block"},
                    "condition": {
                        "urlFilter": f"||{clean_dom}^",
                        "resourceTypes": ["main_frame", "sub_frame", "script", "xmlhttprequest", "image", "other"]
                    }
                })
                rid += 1
            return out

        malware_rules = _build_dnr_rules(KNOWN_MALWARE_DOMAINS, start_id=1)
        miner_rules = _build_dnr_rules(KNOWN_MINER_DOMAINS, start_id=1)
        rules = _build_dnr_rules(KNOWN_AD_DOMAINS | KNOWN_TRACKER_DOMAINS, start_id=1)

        with open(ext_dir / "malware_rules.json", "w", encoding="utf-8") as f:
            json.dump(malware_rules, f, indent=2)
        with open(ext_dir / "miner_rules.json", "w", encoding="utf-8") as f:
            json.dump(miner_rules, f, indent=2)
        with open(ext_dir / "rules.json", "w", encoding="utf-8") as f:
            json.dump(rules, f, indent=2)

        # Also synchronize template directory if writable and distinct from ext_dir
        try:
            tpl_dir = cls.get_template_extension_dir()
            if tpl_dir.exists() and tpl_dir.resolve() != ext_dir.resolve():
                with open(tpl_dir / "manifest.json", "w", encoding="utf-8") as f:
                    json.dump(manifest_data, f, indent=2)
                with open(tpl_dir / "malware_rules.json", "w", encoding="utf-8") as f:
                    json.dump(malware_rules, f, indent=2)
                with open(tpl_dir / "miner_rules.json", "w", encoding="utf-8") as f:
                    json.dump(miner_rules, f, indent=2)
                with open(tpl_dir / "rules.json", "w", encoding="utf-8") as f:
                    json.dump(rules, f, indent=2)
        except Exception:
            pass

        # 3. background.js
        companion_token = cls.get_companion_token(ext_dir)
        fallback_bad_json = json.dumps(sorted(KNOWN_MALWARE_DOMAINS))
        background_js = """
// Crazy Alchemy 27 Web Shield & Crazy AdBlock Service Worker
const COMPANION_URL = "http://127.0.0.1:49211";
const COMPANION_TOKEN = __COMPANION_TOKEN__;
const STATIC_MALWARE_DOMAINS = __STATIC_MALWARE_DOMAINS__;
const COSMETIC_SYNC_INTERVAL_MS = 300000; // 5 min offline IOC cache refresh

let settings = {
    malware_protection: true,
    adblock_enabled: true,
    miner_protection: true,
    whitelist: []
};
let stats = {
    threats_blocked: 0,
    ads_blocked: 0
};
let desktopStats = {
    threats_blocked: 0,
    ads_blocked: 0,
    abuse_ch_domains: 0,
    correlated_domains_count: 0,
    email_threats_intercepted: 0,
    email_attachments_scanned: 0,
    email_phishing_links_blocked: 0,
    email_shield_active: false
};
let correlatedDomains = [];
let lastRulesSyncTs = 0;
let lastCorrelatedCount = -1;
const recentNavChecks = new Map();

function normalizeHost(host) {
    return String(host || "").trim().replace(/\\.+$/, "").toLowerCase();
}

function isWhitelisted(domain) {
    const clean = normalizeHost(domain);
    if (!clean || !Array.isArray(settings.whitelist)) return false;
    return settings.whitelist.some((entry) => {
        const w = normalizeHost(entry).replace(/^\\*\\./, "");
        return w && (clean === w || clean.endsWith("." + w));
    });
}

function updateBadge() {
    if (!chrome.action || !chrome.action.setBadgeText) return;
    if (settings.malware_protection === false && settings.adblock_enabled === false && settings.miner_protection === false) {
        chrome.action.setBadgeText({ text: "OFF" });
        chrome.action.setBadgeBackgroundColor({ color: "#6e7681" });
    } else if (settings.malware_protection === false) {
        chrome.action.setBadgeText({ text: "PAU" });
        chrome.action.setBadgeBackgroundColor({ color: "#d29922" });
    } else if (companionOnline) {
        chrome.action.setBadgeText({ text: "ON" });
        chrome.action.setBadgeBackgroundColor({ color: "#2e7d32" });
    } else {
        chrome.action.setBadgeText({ text: "LOC" });
        chrome.action.setBadgeBackgroundColor({ color: "#e65100" });
    }
}

// Load stats, settings & cached correlated threat domains from storage
let companionOnline = false;
function syncRulesets() {
    if (typeof chrome !== "undefined" && chrome.declarativeNetRequest && chrome.declarativeNetRequest.updateEnabledRulesets) {
        const enableIds = [];
        const disableIds = [];
        (settings.malware_protection !== false ? enableIds : disableIds).push("malware_rules");
        (settings.miner_protection !== false ? enableIds : disableIds).push("miner_rules");
        (settings.adblock_enabled !== false ? enableIds : disableIds).push("adblock_rules");
        chrome.declarativeNetRequest.updateEnabledRulesets({
            enableRulesetIds: enableIds,
            disableRulesetIds: disableIds
        }).catch(() => {});
    }
}

const storageReady = new Promise((resolve) => {
    chrome.storage.local.get(["settings", "stats", "desktopStats", "correlatedDomains"], (res) => {
        if (res && res.settings) Object.assign(settings, res.settings);
        if (res && res.stats) Object.assign(stats, res.stats);
        if (res && res.desktopStats) Object.assign(desktopStats, res.desktopStats);
        if (res && Array.isArray(res.correlatedDomains)) correlatedDomains = res.correlatedDomains;
        syncRulesets();
        updateBadge();
        resolve();
    });
});

function authHeaders(extra = {}) {
    return Object.assign({ "X-CA-Token": COMPANION_TOKEN }, extra);
}

async function syncCorrelatedCache(force = false) {
    const now = Date.now();
    if (!force && (now - lastRulesSyncTs) < COSMETIC_SYNC_INTERVAL_MS && lastCorrelatedCount === desktopStats.correlated_domains_count) {
        return;
    }
    try {
        const r = await fetch(`${COMPANION_URL}/api/adblock_rules`, { headers: authHeaders() });
        if (r.ok) {
            const payload = await r.json();
            if (payload && Array.isArray(payload.correlated_domains)) {
                correlatedDomains = payload.correlated_domains.slice(0, 1500).map(normalizeHost).filter(Boolean);
                lastRulesSyncTs = now;
                lastCorrelatedCount = desktopStats.correlated_domains_count;
                chrome.storage.local.set({ correlatedDomains });
            }
        }
    } catch (e) {}
}

// Periodic heartbeat & config sync with Crazy Alchemy Desktop
async function pingCompanion() {
    await storageReady;
    try {
        const resp = await fetch(`${COMPANION_URL}/api/status`, {
            headers: authHeaders()
        });
        if (resp.ok) {
            let statusData = {};
            try {
                statusData = await resp.json();
            } catch (e) {}

            const authenticated = statusData && statusData.authenticated !== false;
            if (!authenticated) {
                companionOnline = false;
                updateBadge();
                return;
            }
            companionOnline = true;
            desktopStats = {
                threats_blocked: Number(statusData.threats_blocked || 0),
                ads_blocked: Number(statusData.ads_blocked || 0),
                abuse_ch_domains: Number(statusData.abuse_ch_domains || 0),
                correlated_domains_count: Number(statusData.correlated_domains_count || 0),
                email_threats_intercepted: Number(statusData.email_threats_intercepted || 0),
                email_attachments_scanned: Number(statusData.email_attachments_scanned || 0),
                email_phishing_links_blocked: Number(statusData.email_phishing_links_blocked || 0),
                email_shield_active: Boolean(statusData.email_shield_active)
            };
            chrome.storage.local.set({ desktopStats });
            updateBadge();
            syncCorrelatedCache(lastCorrelatedCount !== desktopStats.correlated_domains_count);

            try {
                const cfgRes = await fetch(`${COMPANION_URL}/api/config`, { headers: authHeaders() });
                if (cfgRes.ok) {
                    const cfg = await cfgRes.json();
                    let changed = false;
                    if (typeof cfg.browser_protection === "boolean" || typeof cfg.browser_malware_protection === "boolean") {
                        const effectiveMalware = (cfg.browser_protection !== false) && (cfg.browser_malware_protection !== false);
                        if (effectiveMalware !== settings.malware_protection) {
                            settings.malware_protection = effectiveMalware;
                            changed = true;
                        }
                    }
                    if (typeof cfg.adblock_enabled === "boolean" && cfg.adblock_enabled !== settings.adblock_enabled) {
                        settings.adblock_enabled = cfg.adblock_enabled;
                        changed = true;
                    }
                    if (typeof cfg.miner_protection === "boolean" && cfg.miner_protection !== settings.miner_protection) {
                        settings.miner_protection = cfg.miner_protection;
                        changed = true;
                    }
                    if (changed) {
                        chrome.storage.local.set({ settings });
                        syncRulesets();
                        updateBadge();
                    }
                }
            } catch (e) {}
        } else {
            companionOnline = false;
            updateBadge();
        }
    } catch (e) {
        companionOnline = false;
        updateBadge();
    }
}
if (typeof chrome !== "undefined" && chrome.alarms) {
    chrome.alarms.create("ca_heartbeat", { periodInMinutes: 0.5 });
    chrome.alarms.onAlarm.addListener((alarm) => {
        if (alarm.name === "ca_heartbeat") pingCompanion();
    });
} else {
    setInterval(pingCompanion, 15000);
}
pingCompanion();

function shouldSkipDuplicateNav(tabId, url) {
    const now = Date.now();
    const key = `${tabId}|${url}`;
    const prev = recentNavChecks.get(key);
    if (prev && (now - prev) < 5000) return true;
    recentNavChecks.set(key, now);
    if (recentNavChecks.size > 256) {
        for (const [k, ts] of recentNavChecks.entries()) {
            if ((now - ts) > 15000) recentNavChecks.delete(k);
        }
    }
    return false;
}

// Intercept navigations (including SPA & redirect URL updates) for Malware / Phishing Defense
chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
    const candidateUrl = changeInfo.url || (changeInfo.status === "loading" ? tab.url : "");
    if (!candidateUrl || !candidateUrl.startsWith("http")) return;
    if (shouldSkipDuplicateNav(tabId, candidateUrl)) return;

    await storageReady;
    if (!settings.malware_protection) return;

    try {
        const origUrl = candidateUrl;
        const urlObj = new URL(origUrl);
        const domain = normalizeHost(urlObj.hostname);
        if (!domain) return;

        // Check normalized/subdomain whitelist
        if (isWhitelisted(domain)) return;

        let blocked = false;
        let reason = "Malicious domain";
        let category = "malware";

        try {
            const ctrl = typeof AbortController !== "undefined" ? new AbortController() : null;
            const tid = ctrl ? setTimeout(() => ctrl.abort(), 3500) : null;
            const checkRes = await fetch(`${COMPANION_URL}/api/check_url`, {
                method: "POST",
                headers: authHeaders({ "Content-Type": "application/json" }),
                body: JSON.stringify({ url: origUrl, domain: domain }),
                signal: ctrl ? ctrl.signal : undefined
            });
            if (tid) clearTimeout(tid);
            if (checkRes.ok) {
                const data = await checkRes.json();
                if (data && data.blocked && ["malware", "phishing", "cryptominer"].includes(data.category)) {
                    blocked = true;
                    reason = data.reason || reason;
                    category = data.category || category;
                }
            } else {
                throw new Error("companion_http_" + checkRes.status);
            }
        } catch (err) {
            // Standalone local fallback (static threat list + cached EmailShield/app correlated IOCs)
            const hitStatic = STATIC_MALWARE_DOMAINS.some((b) => domain === b || domain.endsWith("." + b));
            const hitCorrelated = correlatedDomains.some((b) => domain === b || domain.endsWith("." + b));
            if (hitStatic || hitCorrelated) {
                blocked = true;
                category = hitCorrelated ? "phishing" : "malware";
                reason = hitCorrelated
                    ? "Cached threat intelligence correlated from Email Shield / Crazy Alchemy Desktop."
                    : "Blocked by local Crazy Alchemy Web Shield threat list.";
            }
        }

        if (blocked) {
            try {
                const curTab = await chrome.tabs.get(tabId);
                if (!curTab || !curTab.url || curTab.url !== origUrl) return;
            } catch (e) {
                return;
            }
            stats.threats_blocked++;
            chrome.storage.local.set({ stats });

            const blockedUrl = chrome.runtime.getURL("blocked.html") +
                `?url=${encodeURIComponent(origUrl)}&reason=${encodeURIComponent(reason)}&category=${encodeURIComponent(category)}`;
            chrome.tabs.update(tabId, { url: blockedUrl });

            try {
                fetch(`${COMPANION_URL}/api/report_threat`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify({ url: origUrl, domain, threat_type: category, reason })
                }).catch(() => {});
            } catch (e) {}
        }
    } catch (e) {}
});

// Listen for messages from content.js and popup.js
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || !msg.type) return false;
    storageReady.then(async () => {
        if (msg.type === "ADS_BLOCKED_REPORT") {
            const count = Math.max(1, Math.min(1000, parseInt(msg.count, 10) || 1));
            stats.ads_blocked += count;
            chrome.storage.local.set({ stats });
            try {
                fetch(`${COMPANION_URL}/api/report_ad`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify({ count })
                }).catch(() => {});
            } catch (e) {}
            sendResponse({ success: true, total: stats.ads_blocked });
        } else if (msg.type === "GET_STATUS") {
            sendResponse({
                settings,
                stats,
                desktop_stats: desktopStats,
                companion_online: companionOnline,
                correlated_count: Math.max(correlatedDomains.length, desktopStats.correlated_domains_count || 0)
            });
        } else if (msg.type === "UPDATE_SETTINGS") {
            const prevSettings = Object.assign({}, settings);
            const nextPatch = msg.settings || {};
            try {
                const postRes = await fetch(`${COMPANION_URL}/api/config`, {
                    method: "POST",
                    headers: authHeaders({ "Content-Type": "application/json" }),
                    body: JSON.stringify(nextPatch)
                });
                if (!postRes.ok) {
                    const errMsg = postRes.status === 403
                        ? "Administrator authorization required under Guest Lock"
                        : `Companion rejected update (HTTP ${postRes.status})`;
                    sendResponse({ success: false, error: errMsg, settings: prevSettings });
                    return;
                }
            } catch (e) {
                // Offline local mode allowed only when companion is unreachable
            }
            Object.assign(settings, nextPatch);
            if (Array.isArray(nextPatch.whitelist)) {
                settings.whitelist = nextPatch.whitelist.map(normalizeHost).filter(Boolean);
            }
            chrome.storage.local.set({ settings });
            syncRulesets();
            updateBadge();
            sendResponse({ success: true, settings });
        }
    });
    return true;
});
""".strip().replace("__COMPANION_TOKEN__", json.dumps(companion_token)).replace("__STATIC_MALWARE_DOMAINS__", fallback_bad_json)
        with open(ext_dir / "background.js", "w", encoding="utf-8") as f:
            f.write(background_js)

        # 4. content.js (Crazy-Style Cosmetic Filter & CoinMiner Stopper)
        content_js = """
// Crazy Alchemy 27 Crazy-Style In-Page AdBlock & Miner Neutralizer
(function() {
    'use strict';

    const COSMETIC_STYLE_ID = 'crazy-alchemy-adblock-styles';
    const AD_SELECTORS = [
        '.ad-container', '.ad-banner', '.advertisement', '.adsbygoogle', 'ins.adsbygoogle',
        '[id*="google_ads"]', '[id*="div-gpt-ad"]', '[class*="google-ad"]',
        '[id*="taboola-"]', '[class*="taboola-"]', '[id*="outbrain_"]', '[class*="outbrain-"]',
        '[class*="sponsored-post"]', '[class*="sponsored-content"]', '[class*="native-ad"]',
        '[class*="mgid-"]', '[id*="mgid-"]', '[class*="revcontent"]', '[id*="zergnet-"]',
        '[class*="adsterra"]', '[data-ad-client]', '[data-adsbygoogle-status]',
        'iframe[src*="doubleclick"]', 'iframe[src*="adroll"]', 'iframe[src*="amazon-adsystem"]',
        'iframe[src*="adsterra"]', 'iframe[src*="exoclick"]', 'iframe[src*="propellerads"]',
        'div[data-ad-unit]', 'div[data-ad-slot]', 'div[class*="ad_wrapper"]',
        'div[class*="ad-slot"]', 'div[id*="ad_banner"]', 'div[id*="adv_box"]',
        'aside[class*="ad-"]'
    ].join(', ');

    const countedEls = typeof WeakSet !== 'undefined' ? new WeakSet() : null;
    let reportedCount = 0;
    let pollTimer = null;
    let scanTimer = null;
    let observer = null;
    let activeHostWhitelisted = false;

    function isHostWhitelisted(whitelist) {
        const host = (window.location && window.location.hostname ? window.location.hostname : '').trim().replace(/\\.+$/, '').toLowerCase();
        if (!host || !Array.isArray(whitelist)) return false;
        return whitelist.some((entry) => {
            const w = String(entry || '').trim().replace(/^\\*\\./, '').replace(/\\.+$/, '').toLowerCase();
            return w && (host === w || host.endsWith('.' + w));
        });
    }

    function applyCosmeticBlock() {
        if (document.getElementById(COSMETIC_STYLE_ID)) return;
        const mountTarget = document.head || document.documentElement;
        if (!mountTarget) {
            if (document.readyState === 'loading') {
                document.addEventListener('DOMContentLoaded', applyCosmeticBlock, { once: true });
            }
            return;
        }
        const style = document.createElement('style');
        style.id = COSMETIC_STYLE_ID;
        style.textContent = `
            ${AD_SELECTORS} {
                display: none !important;
                visibility: hidden !important;
                height: 0px !important;
                width: 0px !important;
                max-height: 0px !important;
                pointer-events: none !important;
                opacity: 0 !important;
            }
        `;
        mountTarget.appendChild(style);
    }

    function removeCosmeticBlock() {
        const el = document.getElementById(COSMETIC_STYLE_ID);
        if (el && el.parentNode) el.parentNode.removeChild(el);
        if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
        if (scanTimer) { clearTimeout(scanTimer); scanTimer = null; }
        if (observer) { observer.disconnect(); observer = null; }
    }

    function scanAndCountAds() {
        if (activeHostWhitelisted) return;
        let nodes;
        try {
            nodes = document.querySelectorAll(AD_SELECTORS);
        } catch (e) {
            return;
        }
        let delta = 0;
        if (countedEls) {
            for (const el of nodes) {
                if (!countedEls.has(el)) {
                    countedEls.add(el);
                    delta++;
                }
            }
        } else if (nodes.length > reportedCount) {
            delta = nodes.length - reportedCount;
            reportedCount = nodes.length;
        }
        if (delta > 0 && typeof chrome !== 'undefined' && chrome.runtime && chrome.runtime.sendMessage) {
            chrome.runtime.sendMessage({ type: "ADS_BLOCKED_REPORT", count: delta }, () => {
                if (chrome.runtime.lastError) {}
            });
        }
    }

    function scheduleScan() {
        if (scanTimer) return;
        scanTimer = setTimeout(() => {
            scanTimer = null;
            scanAndCountAds();
        }, 750);
    }

    function startAdObserver() {
        applyCosmeticBlock();
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', scanAndCountAds, { once: true });
        } else {
            scanAndCountAds();
        }
        if (!observer && typeof MutationObserver !== 'undefined') {
            const root = document.documentElement || document;
            try {
                observer = new MutationObserver(scheduleScan);
                observer.observe(root, { childList: true, subtree: true });
            } catch (e) {}
        }
        if (!pollTimer) pollTimer = setInterval(scanAndCountAds, 10000);
    }

    function initWithSettings(s) {
        activeHostWhitelisted = isHostWhitelisted(s && s.whitelist);
        if (activeHostWhitelisted) {
            removeCosmeticBlock();
            return;
        }
        if (!s || s.miner_protection !== false) {
            for (const g of ['CoinHive', 'CryptoLoot', 'CoinImp', 'DeepMiner', 'JSEcoin']) {
                try { if (window[g]) window[g] = undefined; } catch (e) {}
            }
        }
        if (!s || s.adblock_enabled !== false) {
            startAdObserver();
        } else {
            removeCosmeticBlock();
        }
    }

    if (typeof chrome !== "undefined" && chrome.storage && chrome.storage.onChanged) {
        chrome.storage.onChanged.addListener((changes, area) => {
            if (area === 'local' && changes.settings && changes.settings.newValue) {
                initWithSettings(changes.settings.newValue);
            }
        });
    }

    if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "GET_STATUS" }, (resp) => {
            if (chrome.runtime.lastError || !resp || !resp.settings) {
                initWithSettings({ adblock_enabled: true, miner_protection: true, whitelist: [] });
            } else {
                initWithSettings(resp.settings);
            }
        });
    } else {
        initWithSettings({ adblock_enabled: true, miner_protection: true, whitelist: [] });
    }
})();
""".strip()
        with open(ext_dir / "content.js", "w", encoding="utf-8") as f:
            f.write(content_js)

        # 4b. miner_block.js (MAIN-world CoinMiner global neutralizer)
        miner_block_js = """
// Crazy Alchemy 27 MAIN-world Cryptominer Neutralizer
(function() {
    'use strict';
    for (const name of [
        'CoinHive', 'CryptoLoot', 'JSEcoin', 'CRLT',
        'CoinImp', 'DeepMiner', 'WebMinePool', 'ProjectPoi',
        'CryptoNoter', 'MoneroMiner', 'minero'
    ]) {
        try {
            Object.defineProperty(window, name, {
                get() { return undefined; },
                set() {},
                configurable: false
            });
        } catch (e) {}
    }
})();
""".strip()
        with open(ext_dir / "miner_block.js", "w", encoding="utf-8") as f:
            f.write(miner_block_js)

        # 5. blocked.html & blocked.js (MV3 CSP-safe warning page)
        blocked_html = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Threat Intercepted - Crazy Alchemy Shield</title>
    <style>
        body {
            background-color: #0d1117;
            color: #c9d1d9;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            margin: 0;
            display: flex;
            align-items: center;
            justify-content: center;
            height: 100vh;
        }
        .card {
            background-color: #161b22;
            border: 1px solid #f85149;
            border-radius: 12px;
            padding: 36px 40px;
            max-width: 580px;
            box-shadow: 0 16px 40px rgba(0,0,0,0.6);
            text-align: center;
        }
        .icon {
            font-size: 56px;
            margin-bottom: 12px;
        }
        h1 {
            color: #ff7b72;
            font-size: 24px;
            margin: 0 0 10px 0;
        }
        p {
            font-size: 14px;
            color: #8b949e;
            line-height: 1.6;
        }
        .url-box {
            background-color: #0d1117;
            border: 1px solid #30363d;
            border-radius: 6px;
            padding: 10px;
            font-family: monospace;
            font-size: 13px;
            color: #e6edf3;
            word-break: break-all;
            margin: 18px 0;
        }
        .btn-group {
            display: flex;
            gap: 12px;
            justify-content: center;
            margin-top: 24px;
        }
        button {
            padding: 10px 20px;
            border-radius: 6px;
            border: none;
            font-size: 14px;
            font-weight: bold;
            cursor: pointer;
        }
        .btn-primary {
            background-color: #238636;
            color: white;
        }
        .btn-secondary {
            background-color: #21262d;
            color: #8b949e;
            border: 1px solid #30363d;
        }
    </style>
</head>
<body>
    <div class="card">
        <div class="icon">🛡️⚠️</div>
        <h1>Dangerous Website Blocked</h1>
        <p id="block-reason">Crazy Alchemy Web Shield & Antivirus prevented this connection because the target domain was identified as harboring malware, phishing, or crypto-stealing scripts.</p>
        <div class="url-box" id="target-url">Blocked URL Loading...</div>
        <div class="btn-group">
            <button class="btn-primary" id="btn-back">Back to Safety (Recommended)</button>
            <button class="btn-secondary" id="btn-close">Close Tab</button>
        </div>
    </div>
    <script src="blocked.js"></script>
</body>
</html>
""".strip()
        with open(ext_dir / "blocked.html", "w", encoding="utf-8") as f:
            f.write(blocked_html)

        blocked_js = """
document.addEventListener('DOMContentLoaded', () => {
    const params = new URLSearchParams(window.location.search);
    const url = params.get('url') || 'Unknown URL';
    const reason = params.get('reason');
    const category = params.get('category');
    document.getElementById('target-url').textContent = url;
    if (reason) {
        const prefix = category ? `[${category.toUpperCase()}] ` : '';
        document.getElementById('block-reason').textContent = prefix + reason;
    }
    const btnBack = document.getElementById('btn-back');
    if (btnBack) btnBack.addEventListener('click', () => history.back());
    const btnClose = document.getElementById('btn-close');
    if (btnClose) btnClose.addEventListener('click', () => window.close());
});
""".strip()
        with open(ext_dir / "blocked.js", "w", encoding="utf-8") as f:
            f.write(blocked_js)

        # 6. popup.html
        popup_html = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Crazy Alchemy Shields</title>
    <style>
        body {
            width: 320px;
            background-color: #121820;
            color: #e6edf3;
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            margin: 0;
            padding: 16px;
            user-select: none;
        }
        .header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            border-bottom: 1px solid #21262d;
            padding-bottom: 12px;
            margin-bottom: 12px;
        }
        .title {
            font-size: 14px;
            font-weight: bold;
            color: #58a6ff;
        }
        .pill {
            font-size: 11px;
            padding: 3px 8px;
            border-radius: 12px;
            background-color: #1e3a2f;
            color: #81c784;
            font-weight: bold;
        }
        .stats-grid {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 10px;
            margin-bottom: 16px;
        }
        .stat-card {
            background-color: #1a222d;
            border: 1px solid #30363d;
            border-radius: 8px;
            padding: 10px;
            text-align: center;
        }
        .stat-num {
            font-size: 20px;
            font-weight: bold;
            color: #388bfd;
        }
        .stat-lbl {
            font-size: 11px;
            color: #8b949e;
            margin-top: 2px;
        }
        .row {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 10px;
            font-size: 13px;
        }
        .switch {
            position: relative;
            display: inline-block;
            width: 34px;
            height: 18px;
        }
        .switch input { opacity: 0; width: 0; height: 0; }
        .slider {
            position: absolute; cursor: pointer; top: 0; left: 0; right: 0; bottom: 0;
            background-color: #30363d; transition: .3s; border-radius: 18px;
        }
        .slider:before {
            position: absolute; content: ""; height: 12px; width: 12px; left: 3px; bottom: 3px;
            background-color: white; transition: .3s; border-radius: 50%;
        }
        input:checked + .slider { background-color: #238636; }
        input:checked + .slider:before { transform: translateX(16px); }
        .footer {
            border-top: 1px solid #21262d;
            padding-top: 10px;
            margin-top: 12px;
            text-align: center;
            font-size: 11px;
            color: #6e7681;
        }
    </style>
</head>
<body>
    <div class="header">
        <div class="title">🛡️ Crazy Alchemy Web Shield</div>
        <div class="pill" id="status-pill">Active</div>
    </div>
    <div class="stats-grid">
        <div class="stat-card">
            <div class="stat-num" id="stat-threats">0</div>
            <div class="stat-lbl">Threats Blocked</div>
        </div>
        <div class="stat-card">
            <div class="stat-num" id="stat-ads">0</div>
            <div class="stat-lbl">Ads & Trackers</div>
        </div>
    </div>
    <div style="display:flex;justify-content:space-between;font-size:11px;color:#8b949e;background:#1a222d;border:1px solid #30363d;border-radius:6px;padding:6px 10px;margin-bottom:12px;">
        <span>🔗 Correlated IOCs: <strong id="stat-correlated" style="color:#58a6ff;">0</strong></span>
        <span>📧 Email Shield: <strong id="stat-email" style="color:#81c784;">0</strong></span>
    </div>
    <div class="row">
        <span>Malware & Phishing Defense</span>
        <label class="switch">
            <input type="checkbox" id="chk-malware" checked>
            <span class="slider"></span>
        </label>
    </div>
    <div class="row">
        <span>Crazy-Style Ad & Tracker Blocker</span>
        <label class="switch">
            <input type="checkbox" id="chk-adblock" checked>
            <span class="slider"></span>
        </label>
    </div>
    <div class="row">
        <span>Anti-Cryptojacking Shield</span>
        <label class="switch">
            <input type="checkbox" id="chk-miner" checked>
            <span class="slider"></span>
        </label>
    </div>
    <div class="footer">
        Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS) Desktop Suite
    </div>
    <script src="popup.js"></script>
</body>
</html>
""".strip()
        with open(ext_dir / "popup.html", "w", encoding="utf-8") as f:
            f.write(popup_html)

        # 7. popup.js
        popup_js = """
document.addEventListener('DOMContentLoaded', () => {
    chrome.runtime.sendMessage({ type: "GET_STATUS" }, (resp) => {
        if (chrome.runtime.lastError || !resp) return;
        const localThreats = Number(resp.stats?.threats_blocked || 0);
        const desktopThreats = Number(resp.desktop_stats?.threats_blocked || 0);
        const localAds = Number(resp.stats?.ads_blocked || 0);
        const desktopAds = Number(resp.desktop_stats?.ads_blocked || 0);
        document.getElementById('stat-threats').textContent = Math.max(localThreats, desktopThreats).toLocaleString();
        document.getElementById('stat-ads').textContent = Math.max(localAds, desktopAds).toLocaleString();

        const corrEl = document.getElementById('stat-correlated');
        if (corrEl) {
            const corrCnt = Number(resp.correlated_count || resp.desktop_stats?.correlated_domains_count || 0);
            corrEl.textContent = corrCnt.toLocaleString();
        }
        const emailEl = document.getElementById('stat-email');
        if (emailEl) {
            const emCnt = Number(resp.desktop_stats?.email_threats_intercepted || 0);
            emailEl.textContent = emCnt.toLocaleString();
        }

        const pill = document.getElementById('status-pill');
        const s = resp.settings || {};
        if (pill) {
            if (s.malware_protection === false && s.adblock_enabled === false && s.miner_protection === false) {
                pill.textContent = 'Paused';
                pill.style.backgroundColor = '#30363d';
                pill.style.color = '#8b949e';
            } else if (s.malware_protection === false) {
                pill.textContent = 'Partial';
                pill.style.backgroundColor = '#5c4100';
                pill.style.color = '#e3b341';
            } else {
                pill.textContent = resp.companion_online ? 'Connected' : 'Local';
                pill.style.backgroundColor = resp.companion_online ? '#238636' : '#e65100';
                pill.style.color = '#ffffff';
            }
        }

        document.getElementById('chk-malware').checked = s.malware_protection !== false;
        document.getElementById('chk-adblock').checked = s.adblock_enabled !== false;
        document.getElementById('chk-miner').checked = s.miner_protection !== false;
    });

    function saveSettings() {
        const newSettings = {
            malware_protection: document.getElementById('chk-malware').checked,
            adblock_enabled: document.getElementById('chk-adblock').checked,
            miner_protection: document.getElementById('chk-miner').checked
        };
        chrome.runtime.sendMessage({ type: "UPDATE_SETTINGS", settings: newSettings }, (resp) => {
            if (!chrome.runtime.lastError && resp && resp.success === false && resp.settings) {
                document.getElementById('chk-malware').checked = resp.settings.malware_protection !== false;
                document.getElementById('chk-adblock').checked = resp.settings.adblock_enabled !== false;
                document.getElementById('chk-miner').checked = resp.settings.miner_protection !== false;
            }
        });
    }

    document.getElementById('chk-malware').addEventListener('change', saveSettings);
    document.getElementById('chk-adblock').addEventListener('change', saveSettings);
    document.getElementById('chk-miner').addEventListener('change', saveSettings);
});
""".strip()
        with open(ext_dir / "popup.js", "w", encoding="utf-8") as f:
            f.write(popup_js)

        # 8. Generate PNG Icons (16, 48, 128)
        cls._generate_icons(ext_dir)

        logger.info(f"Deployed browser extension files to: {ext_dir}")
        return ext_dir

    @classmethod
    def _generate_icons(cls, ext_dir: Path):
        """Generates standard extension PNG icons using the official app icon or template assets."""
        from backend.paths import get_resource_dir
        sizes = [16, 48, 128]
        app_icon_dir = get_resource_dir() / "data" / "icons"
        tpl_dir = cls.get_template_extension_dir()

        import shutil
        copied_all = True
        for size in sizes:
            dst = ext_dir / f"icon{size}.png"
            # 1. Try template directory first if distinct
            src_tpl = tpl_dir / f"icon{size}.png"
            if src_tpl.exists() and src_tpl.resolve() != dst.resolve():
                try:
                    shutil.copy2(src_tpl, dst)
                    continue
                except Exception:
                    pass
            # 2. Try app_icon_dir
            src = app_icon_dir / f"icon_{size}x{size}.png"
            if src.exists():
                try:
                    shutil.copy2(src, dst)
                    continue
                except Exception:
                    pass
            if not dst.exists():
                copied_all = False

        if copied_all:
            return

        # Attempt with PyQt6 if available as fallback
        success = False
        try:
            from PyQt6.QtGui import QImage, QPainter, QColor, QFont
            from PyQt6.QtCore import Qt, QRect
            for size in sizes:
                img = QImage(size, size, QImage.Format.Format_ARGB32)
                img.fill(QColor(0, 0, 0, 0))
                p = QPainter(img)
                # Dark obsidian emblem with crimson/gold accent fallback
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor(15, 15, 18))
                p.drawRoundedRect(1, 1, size - 2, size - 2, size // 5, size // 5)
                p.setBrush(QColor(168, 28, 34))
                p.drawRoundedRect(size // 4, size // 4, size // 2, size // 2, size // 6, size // 6)
                p.end()
                img.save(str(ext_dir / f"icon{size}.png"))
            success = True
        except Exception:
            pass

        if not success:
            # Fallback: write basic valid 1x1 / 16x16 PNG bytes
            basic_png_bytes = bytes([
                0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D,
                0x49, 0x48, 0x44, 0x52, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10,
                0x08, 0x06, 0x00, 0x00, 0x00, 0x1F, 0xF3, 0xFF, 0x61, 0x00, 0x00, 0x00,
                0x19, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x60, 0x60, 0x60, 0xF8,
                0xCF, 0xC0, 0xC0, 0xC0, 0x00, 0x82, 0x02, 0x13, 0x00, 0x03, 0x10, 0x00,
                0x01, 0x93, 0x94, 0xD4, 0x54, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
                0x44, 0xAE, 0x42, 0x60, 0x82
            ])
            for size in sizes:
                icon_path = ext_dir / f"icon{size}.png"
                if not icon_path.exists():
                    with open(icon_path, "wb") as f:
                        f.write(basic_png_bytes)

    @classmethod
    def install_for_browser(cls, browser_id: str) -> Tuple[bool, str]:
        """
        Installs/registers the extension for the specified browser.
        Registers external extension registry keys where supported and copies
        the extension folder path to the clipboard.
        """
        ext_dir = cls.deploy_extension_files()
        ext_path_str = str(ext_dir)

        # Copy extension path to Windows clipboard for easy 1-click loading
        copy_to_clipboard(ext_path_str)

        defs = BrowserDetector.get_browser_definitions()
        if browser_id not in defs:
            return False, f"Unknown browser identifier: {browser_id}"

        b_info = defs[browser_id]
        b_name = b_info["name"]

        msg = (
            f"✅ Extension prepared for {b_name}!\n\n"
            f"Folder path copied to clipboard:\n{ext_path_str}\n\n"
            f"1. In {b_name}, navigate to: {b_info['extensions_url']}\n"
            f"2. Enable 'Developer mode' (toggle switch in upper right).\n"
            f"3. Click 'Load unpacked' and paste this folder path."
        )
        return True, msg

    @classmethod
    def launch_browser_extensions_page(cls, browser_id: str) -> bool:
        """Launches the specified browser directly to its extensions page."""
        exe = BrowserDetector.get_browser_exe(browser_id)
        defs = BrowserDetector.get_browser_definitions()
        if browser_id not in defs:
            return False

        ext_dir = cls.deploy_extension_files()
        copy_to_clipboard(str(ext_dir))

        ext_url = defs[browser_id]["extensions_url"]
        try:
            import subprocess
            CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
            if exe and os.path.exists(exe):
                subprocess.Popen([exe, ext_url], creationflags=CREATE_NO_WINDOW)
            else:
                import webbrowser
                webbrowser.open(ext_url)
            return True
        except Exception as e:
            logger.error(f"Failed to launch browser {browser_id}: {e}")
            return False


# ── Companion HTTP Server ────────────────────────────────────────────

class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = (sys.platform != "win32")


MAX_COMPANION_BODY_BYTES = 1024 * 1024  # 1 MiB
_TRUSTED_EXT_PREFIXES = (
    "chrome-extension://",
    "moz-extension://",
    "edge-extension://",
    "extension://",
    "safari-web-extension://",
)


class BrowserCompanionHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler for Crazy Alchemy Extension API on 127.0.0.1:49211."""

    def log_message(self, format, *args):
        # Suppress noisy standard HTTP access logging
        pass

    def _send_cors_headers(self):
        origin = (self.headers.get("Origin") or "").strip()
        if origin and origin.startswith(_TRUSTED_EXT_PREFIXES):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization, X-CA-Token")

    def _notify_probe(self, reason: str):
        server = getattr(self.server, "app_server", None)
        cb = getattr(server, "aegismind_callback", None) if server else None
        if cb:
            try:
                origin = (self.headers.get("Origin") or "").strip()
                eff_reason = (
                    f"trusted_ext_origin:{reason}"
                    if origin and origin.startswith(_TRUSTED_EXT_PREFIXES)
                    else reason
                )
                client_ip = str(self.client_address[0]) if self.client_address else "127.0.0.1"
                client_port = int(self.client_address[1]) if self.client_address and len(self.client_address) > 1 else 0
                cb("BrowserCompanion", eff_reason, client_ip=client_ip, client_port=client_port)
            except Exception:
                pass

    def _is_authorized(self) -> bool:
        server = getattr(self.server, "app_server", None)
        expected = getattr(server, "auth_token", None) if server else None
        if not expected:
            return False
        provided = (self.headers.get("X-CA-Token") or "").strip()
        if not provided:
            auth_hdr = (self.headers.get("Authorization") or "").strip()
            if auth_hdr.lower().startswith("bearer "):
                provided = auth_hdr[7:].strip()
        return bool(provided) and hmac.compare_digest(provided, expected)

    def do_OPTIONS(self):
        self.send_response(200)
        self._send_cors_headers()
        self.end_headers()

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path == "/api/status":
            server = getattr(self.server, "app_server", None)
            if self._is_authorized():
                corr_stats = server.get_correlation_stats() if server and hasattr(server, "get_correlation_stats") else {}
                data = {
                    "status": "online",
                    "version": "1.0.1",
                    "codename": "Brain Damage GEOS",
                    "app": "Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS)",
                    "threats_blocked": server.threats_blocked if server else 0,
                    "ads_blocked": server.ads_blocked if server else 0,
                    "abuse_ch_domains": server.get_domain_count() if server else 0,
                    "abuse_ch_stats": server.get_abuse_ch_stats() if server else {},
                    "active_profile": server.get_active_profile() if server else "Home",
                    **corr_stats,
                }
            else:
                data = {"status": "online", "version": "1.0.1", "authenticated": False}
            self._send_json(200, data)
        elif not self._is_authorized():
            self._notify_probe(f"unauthorized_get:{path}")
            self._send_json(403, {"error": "Forbidden: missing or invalid companion token"})
        elif path == "/api/config":
            server = getattr(self.server, "app_server", None)
            cfg = server.get_config() if server else {}
            self._send_json(200, cfg)
        elif path == "/api/browsers":
            browsers = BrowserDetector.detect_all()
            self._send_json(200, browsers)
        elif path == "/api/adblock_rules":
            server = getattr(self.server, "app_server", None)
            corr_domains = [
                entry["domain"]
                for entry in (server.get_correlated_domains(limit=1500) if server and hasattr(server, "get_correlated_domains") else [])
                if entry.get("domain")
            ]
            data = {
                "cosmetic_css": CRAZY_STYLE_COSMETIC_CSS,
                "ad_domains": list(KNOWN_AD_DOMAINS),
                "tracker_domains": list(KNOWN_TRACKER_DOMAINS),
                "miner_domains": list(KNOWN_MINER_DOMAINS),
                "abuse_ch_domains": list(server.abuse_domain_mgr.get_domains()) if server else list(KNOWN_MALWARE_DOMAINS),
                "correlated_domains": corr_domains,
            }
            self._send_json(200, data)
        elif path == "/api/correlated_domains":
            server = getattr(self.server, "app_server", None)
            entries = server.get_correlated_domains(limit=500) if server and hasattr(server, "get_correlated_domains") else []
            self._send_json(200, {"count": len(entries), "domains": entries})
        elif path == "/api/sync_abuse_domains":
            server = getattr(self.server, "app_server", None)
            if server:
                ok, msg, count = server.sync_abuse_ch_domains(force=True)
                self._send_json(200, {"success": ok, "message": msg, "count": count})
            else:
                self._send_json(500, {"error": "Server not attached"})
        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def do_POST(self):
        try:
            self.connection.settimeout(5.0)
        except Exception:
            pass
        if not self._is_authorized():
            self._notify_probe(f"unauthorized_post:{self.path}")
            self._send_json(403, {"error": "Forbidden: missing or invalid companion token"})
            return

        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if "chunked" in (self.headers.get("Transfer-Encoding") or "").lower():
            self._send_json(501, {"error": "Chunked transfer encoding not supported"})
            return

        try:
            length = int(self.headers.get("Content-Length", 0))
        except (TypeError, ValueError):
            self._send_json(400, {"error": "Invalid Content-Length header"})
            return

        if length < 0 or length > MAX_COMPANION_BODY_BYTES:
            self._send_json(413, {"error": "Request body too large"})
            return

        try:
            body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
        except OSError:
            self._send_json(408, {"error": "Request body read timed out"})
            return
        try:
            req_data = json.loads(body)
            if not isinstance(req_data, dict):
                req_data = {}
        except Exception:
            self._send_json(400, {"error": "Invalid JSON body"})
            return

        server = getattr(self.server, "app_server", None)

        if path == "/api/check_url":
            raw_url = req_data.get("url", "")
            raw_dom = req_data.get("domain", "")
            url = raw_url if isinstance(raw_url, str) else ""
            # Never allow caller-supplied domain to mask the URL's real host
            url_dom = extract_base_domain(url)
            domain = url_dom or (raw_dom if isinstance(raw_dom, str) else "")
            result = server.check_url_threat(url, domain) if server else {"blocked": False}
            self._send_json(200, result)

        elif path == "/api/report_threat":
            if server:
                server.record_threat_blocked(req_data)
            self._send_json(200, {"success": True})

        elif path == "/api/report_ad":
            if server:
                ok = server.record_ad_blocked(req_data.get("count", 1))
                if not ok:
                    self._send_json(400, {"error": "Invalid ad count"})
                    return
            self._send_json(200, {"success": True})

        elif path == "/api/config":
            if server:
                try:
                    from backend.admin_auth import is_guest_or_restricted_session
                    if is_guest_or_restricted_session():
                        self._send_json(403, {"error": "Administrator authorization required under Guest Lock"})
                        return
                except Exception:
                    self._send_json(403, {"error": "Authorization policy check failed"})
                    return
                server.update_config(req_data)
            self._send_json(200, {"success": True})

        else:
            self._send_json(404, {"error": "Endpoint not found"})

    def _send_json(self, code: int, data: Dict[str, Any]):
        body = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._send_cors_headers()
        self.end_headers()
        self.wfile.write(body)


class BrowserCompanionServer:
    """Manages the background HTTP companion server on 127.0.0.1:49211."""

    _ALLOWED_CONFIG_MAP = {
        "browser_protection": "browser_protection",
        "malware_protection": "browser_malware_protection",
        "browser_malware_protection": "browser_malware_protection",
        "browser_abuse_ch_domain_block": "browser_abuse_ch_domain_block",
        "adblock_enabled": "browser_adblock",
        "browser_adblock": "browser_adblock",
        "miner_protection": "browser_miner_block",
        "browser_miner_block": "browser_miner_block",
        "telemetry_protection": "telemetry_protection_enabled",
        "telemetry_protection_enabled": "telemetry_protection_enabled",
    }

    def __init__(
        self,
        port: int = DEFAULT_COMPANION_PORT,
        fw_logger=None,
        profiles=None,
        auth_token: Optional[str] = None,
        telemetry_shield=None,
        aegismind_callback=None,
        aegismind_engine=None,
        enterprise_audit=None,
        fleet_manager=None,
        email_shield=None,
        on_threat_callback=None,
        correlated_store_path: Optional[Path] = None,
    ):
        self.port = port
        self.fw_logger = fw_logger
        self.profiles = profiles
        self.telemetry_shield = telemetry_shield
        self.aegismind_callback = aegismind_callback
        self.aegismind_engine = aegismind_engine
        self.enterprise_audit = enterprise_audit
        self.fleet_manager = fleet_manager
        self.email_shield = email_shield
        self.on_threat_callback = on_threat_callback
        self.auth_token = auth_token or ExtensionDeployer.get_companion_token()
        self.threats_blocked = 0
        self.ads_blocked = 0
        self.is_running = False
        self._lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._httpd: Optional[ThreadedHTTPServer] = None
        self._thread: Optional[threading.Thread] = None
        self._runtime_config: Dict[str, Any] = {}
        self._recent_threats: List[Dict[str, Any]] = []
        self._correlated_domains: Dict[str, Dict[str, Any]] = {}

        # Abuse.ch Live Threat Intelligence Domain Manager
        self.abuse_domain_mgr = AbuseCHDomainManager(
            fw_logger=self.fw_logger,
            profiles=self.profiles
        )
        self._correlated_store_path: Path = (
            Path(correlated_store_path)
            if correlated_store_path is not None
            else (self.abuse_domain_mgr.db_path.parent / "correlated_threat_domains.json")
        )
        self._load_correlated_domains()

    def attach_correlations(
        self,
        *,
        aegismind_engine=None,
        enterprise_audit=None,
        fleet_manager=None,
        email_shield=None,
        on_threat_callback=None,
    ) -> None:
        """Connects BrowserCompanionServer to peer security engines for unified correlation."""
        with self._lock:
            if aegismind_engine is not None:
                self.aegismind_engine = aegismind_engine
                if self.aegismind_callback is None and hasattr(aegismind_engine, "record_control_plane_probe"):
                    self.aegismind_callback = aegismind_engine.record_control_plane_probe
            if enterprise_audit is not None:
                self.enterprise_audit = enterprise_audit
            if fleet_manager is not None:
                self.fleet_manager = fleet_manager
            if email_shield is not None:
                self.email_shield = email_shield
            if on_threat_callback is not None:
                self.on_threat_callback = on_threat_callback

    def _load_correlated_domains(self) -> None:
        try:
            if not self._correlated_store_path.exists():
                return
            raw = json.loads(self._correlated_store_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                loaded: Dict[str, Dict[str, Any]] = {}
                for dom, meta in list(raw.items())[:2000]:
                    clean_dom = extract_base_domain(dom)
                    if clean_dom and isinstance(meta, dict) and not match_domain_suffix(clean_dom, _CORRELATION_SAFE_DOMAINS):
                        loaded[clean_dom] = meta
                with self._lock:
                    self._correlated_domains = loaded
        except Exception as exc:
            logger.debug(f"Could not load correlated threat domains: {exc}")

    def _save_correlated_domains_locked(self) -> None:
        try:
            self._correlated_store_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = self._correlated_store_path.with_name(f"{self._correlated_store_path.name}.tmp")
            tmp_path.write_text(json.dumps(self._correlated_domains, indent=2), encoding="utf-8")
            os.replace(tmp_path, self._correlated_store_path)
        except Exception as exc:
            logger.debug(f"Could not persist correlated threat domains: {exc}")

    def register_correlated_domain(
        self,
        domain: str,
        *,
        source: str = "EmailShield",
        reason: str = "",
        category: str = "phishing",
        severity: str = "high",
        sha256: str = "",
        persist: bool = True,
    ) -> bool:
        """
        Adds a suspicious/malicious domain discovered by EmailShield, AegisMind, or BrowserShield
        into the live shared blocklist enforced by BrowserCompanionServer and pushed to the extension.
        Refuses to block safe infrastructure / shared-hosting / major webmail domains.
        """
        clean_dom = extract_base_domain(domain)
        if not clean_dom or "." not in clean_dom or len(clean_dom) < 4:
            return False
        if match_domain_suffix(clean_dom, _CORRELATION_SAFE_DOMAINS):
            return False

        now_ts = time.time()
        with self._lock:
            existing = self._correlated_domains.get(clean_dom)
            if existing:
                existing["last_seen"] = now_ts
                existing["hits"] = int(existing.get("hits", 1) or 1) + 1
                if reason:
                    existing["reason"] = str(reason)[:300]
                if sha256:
                    existing["sha256"] = str(sha256).lower()[:64]
            else:
                if len(self._correlated_domains) >= 2000:
                    oldest = min(self._correlated_domains.items(), key=lambda kv: float(kv[1].get("last_seen", 0.0)))[0]
                    self._correlated_domains.pop(oldest, None)
                self._correlated_domains[clean_dom] = {
                    "domain": clean_dom,
                    "source": str(source or "EmailShield")[:48],
                    "category": str(category or "phishing").lower()[:32],
                    "severity": str(severity or "high").lower()[:16],
                    "reason": str(reason or f"Correlated threat domain from {source}")[:300],
                    "sha256": str(sha256 or "").lower()[:64],
                    "first_seen": now_ts,
                    "last_seen": now_ts,
                    "hits": 1,
                }
            if persist:
                self._save_correlated_domains_locked()
        return True

    def _lookup_correlated_domain(self, domain: str) -> Optional[Dict[str, Any]]:
        clean_dom = extract_base_domain(domain)
        if not clean_dom:
            return None
        with self._lock:
            if clean_dom in self._correlated_domains:
                return dict(self._correlated_domains[clean_dom])
            parts = clean_dom.split(".")
            for i in range(1, len(parts) - 1):
                parent = ".".join(parts[i:])
                if parent in self._correlated_domains:
                    return dict(self._correlated_domains[parent])
        return None

    def get_correlated_domains(self, limit: int = 200) -> List[Dict[str, Any]]:
        with self._lock:
            items = list(self._correlated_domains.values())
        items.sort(key=lambda x: float(x.get("last_seen", 0.0)), reverse=True)
        return items[:max(1, int(limit or 200))]

    def get_correlation_stats(self) -> Dict[str, Any]:
        with self._lock:
            corr_count = len(self._correlated_domains)
            recent_cnt = len(self._recent_threats)
        em_stats: Dict[str, Any] = {}
        em = self.email_shield
        if em is not None and hasattr(em, "get_stats"):
            try:
                em_stats = em.get_stats() or {}
            except Exception:
                em_stats = {}
        return {
            "correlated_domains_count": corr_count,
            "recent_threats_count": recent_cnt,
            "email_shield_active": bool(em_stats.get("is_running", False)),
            "email_attachments_scanned": int(em_stats.get("attachments_scanned", 0) or 0),
            "email_threats_intercepted": int(em_stats.get("threats_intercepted", 0) or 0),
            "email_phishing_links_blocked": int(em_stats.get("phishing_links_blocked", 0) or 0),
        }

    def clear_correlated_domains(self, persist: bool = True) -> None:
        with self._lock:
            self._correlated_domains.clear()
            if persist:
                self._save_correlated_domains_locked()

    def start(self) -> bool:
        """Starts the companion server in a background daemon thread."""
        with self._lock:
            if self.is_running:
                return True
            try:
                self._httpd = ThreadedHTTPServer(("127.0.0.1", self.port), BrowserCompanionHandler)
                self._httpd.app_server = self
                self.is_running = True
                self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
                self._thread.start()
                logger.info(f"Browser companion bridge listening on http://127.0.0.1:{self.port}")
                return True
            except Exception as e:
                logger.error(f"Failed to start browser companion server: {e}")
                self.is_running = False
                return False

    def stop(self):
        """Stops the companion server gracefully."""
        with self._lock:
            self.is_running = False
            httpd = self._httpd
            thread = self._thread
            self._httpd = None
            self._thread = None
        if httpd:
            try:
                httpd.shutdown()
                httpd.server_close()
            except Exception:
                pass
        if thread and thread.is_alive():
            thread.join(timeout=2.0)
        logger.info("Browser companion bridge stopped.")

    def get_active_profile(self) -> str:
        if self.profiles and hasattr(self.profiles, "get_active_profile"):
            return self.profiles.get_active_profile()
        return "Home"

    def get_config(self) -> Dict[str, Any]:
        cfg = {
            "browser_protection": True,
            "browser_malware_protection": True,
            "browser_abuse_ch_domain_block": True,
            "adblock_enabled": True,
            "miner_protection": True,
            "telemetry_protection": True,
        }
        if self.profiles and hasattr(self.profiles, "get_setting"):
            cfg["browser_protection"] = self.profiles.get_setting("browser_protection", True)
            cfg["browser_malware_protection"] = self.profiles.get_setting("browser_malware_protection", True)
            cfg["browser_abuse_ch_domain_block"] = self.profiles.get_setting("browser_abuse_ch_domain_block", True)
            cfg["adblock_enabled"] = self.profiles.get_setting("browser_adblock", True)
            cfg["miner_protection"] = self.profiles.get_setting("browser_miner_block", True)
            cfg["telemetry_protection"] = self.profiles.get_setting("telemetry_protection_enabled", True)
        else:
            with self._lock:
                cfg.update(self._runtime_config)
        return cfg

    def update_config(self, updates: Dict[str, Any]):
        if not isinstance(updates, dict):
            return
        sanitized_runtime: Dict[str, bool] = {}
        profile_updates: Dict[str, bool] = {}
        for k, v in updates.items():
            if k in self._ALLOWED_CONFIG_MAP and (isinstance(v, bool) or v in (0, 1)):
                bool_val = bool(v)
                mapped_key = self._ALLOWED_CONFIG_MAP[k]
                profile_updates[mapped_key] = bool_val
                if k in ("malware_protection", "browser_malware_protection"):
                    sanitized_runtime["browser_malware_protection"] = bool_val
                elif k in ("adblock_enabled", "browser_adblock"):
                    sanitized_runtime["adblock_enabled"] = bool_val
                elif k in ("miner_protection", "browser_miner_block"):
                    sanitized_runtime["miner_protection"] = bool_val
                elif k in ("telemetry_protection", "telemetry_protection_enabled"):
                    sanitized_runtime["telemetry_protection"] = bool_val
                else:
                    sanitized_runtime[k] = bool_val

        with self._lock:
            self._runtime_config.update(sanitized_runtime)
        if profile_updates and self.profiles and hasattr(self.profiles, "update_settings"):
            self.profiles.update_settings(profile_updates)

    def get_api_key(self) -> Optional[str]:
        return self.abuse_domain_mgr.get_api_key()

    def set_api_key(self, api_key: Optional[str]):
        self.abuse_domain_mgr.set_api_key(api_key)

    def sync_abuse_ch_domains(self, force: bool = False) -> Tuple[bool, str, int]:
        if not self._sync_lock.acquire(blocking=False):
            return True, "Threat intelligence sync already in progress.", self.get_domain_count()
        try:
            return self.abuse_domain_mgr.sync_feeds(force=force)
        finally:
            self._sync_lock.release()

    def get_abuse_ch_stats(self) -> Dict[str, Any]:
        return self.abuse_domain_mgr.get_stats()

    def get_domain_count(self) -> int:
        return self.abuse_domain_mgr.get_count()

    def check_url_threat(self, url: str, domain: str) -> Dict[str, Any]:
        """Audits both URL host and supplied domain across Abuse.ch, correlated Email/App IOCs, malware, miners, ads, and telemetry."""
        cand_domains = []
        for raw_d in (extract_base_domain(url), extract_base_domain(domain)):
            if raw_d and raw_d not in cand_domains:
                cand_domains.append(raw_d)
        domain = cand_domains[0] if cand_domains else ""
        cfg = self.get_config()

        # 0. Check Abuse.ch Threat Intelligence Domain Interception
        if cfg.get("browser_protection", True) and cfg.get("browser_abuse_ch_domain_block", True):
            for check_dom in (cand_domains or ([url] if url else [])):
                is_bad, details = self.abuse_domain_mgr.is_domain_blocked(check_dom)
                if is_bad:
                    fam = details.get("malware_family", "Malware") if details else "Malware"
                    threat = details.get("threat_type", "Botnet C2") if details else "Threat"
                    src = details.get("source", "Abuse.ch") if details else "Abuse.ch"
                    return {
                        "blocked": True,
                        "category": "malware",
                        "source": src,
                        "reason": f"{src} Threat Intelligence: Blocked active {fam} ({threat}).",
                        "action": "block"
                    }

        # 0b. Check Cross-Engine Correlated Threat Domains (EmailShield, BrowserShield, AegisMind, Fleet)
        if cfg.get("browser_protection", True) and cfg.get("browser_malware_protection", True):
            for check_dom in cand_domains:
                corr = self._lookup_correlated_domain(check_dom)
                if corr:
                    src = corr.get("source", "EmailShield")
                    cat = corr.get("category", "phishing")
                    rsn = corr.get("reason") or f"Domain flagged by {src}."
                    return {
                        "blocked": True,
                        "category": cat if cat in ("malware", "phishing", "cryptominer") else "phishing",
                        "source": src,
                        "reason": f"Correlated from {src}: {rsn}",
                        "action": "block"
                    }

        # 1. Check Malware, ClickFix, Crypto-Drainers & Phishing across ALL candidate domains
        if cfg.get("browser_protection", True) and cfg.get("browser_malware_protection", True):
            for check_dom in cand_domains:
                if match_domain_suffix(check_dom, KNOWN_MALWARE_DOMAINS):
                    return {
                        "blocked": True,
                        "category": "malware",
                        "source": "WebShield",
                        "reason": "Threat intelligence flagged domain as active malware or phishing vector.",
                        "action": "block"
                    }

                # Check suspicious brand-impersonation / infostealer / ClickFix label patterns
                # (without substring-blocking benign security sites such as 'phishtank.org' or 'antiphishing.*')
                if re.search(
                    r"(?:^|[.-])("
                    r"stealer|drainer|metamask-update|paypa1|steamcommuniity|phishing-bank|"
                    r"login-verify|verify-wallet|fake-captcha|fake-chrome-update|cloudflare-verify|"
                    r"captcha-check|win-defender-alert|ledger-live-verify|trezor-suite-update|"
                    r"office365-reauth|appleid-unlock|docusign-invoice|claim-airdrop|"
                    r"wallet-connect-verify|telegram-web-verify"
                    r")(?:[.-]|$)",
                    check_dom,
                ):
                    return {
                        "blocked": True,
                        "category": "malware",
                        "source": "WebShieldHeuristic",
                        "reason": "Heuristic brand impersonation, ClickFix, or infostealer pattern detected.",
                        "action": "block"
                    }

                # Punycode homograph brand impersonation check
                if "xn--" in check_dom and re.search(
                    r"(paypa|microsof|googl|amazn|metamask|coinbase|binance|steam|apple|ledger|trezor)",
                    check_dom,
                ):
                    return {
                        "blocked": True,
                        "category": "phishing",
                        "source": "WebShieldIDN",
                        "reason": "Suspicious punycode homograph domain impersonating a protected brand.",
                        "action": "block"
                    }

        # 2. Check Cryptojacking Miners across ALL candidate domains (honoring miner_protection toggle)
        if cfg.get("browser_protection", True) and cfg.get("miner_protection", True):
            for check_dom in cand_domains:
                if match_domain_suffix(check_dom, KNOWN_MINER_DOMAINS):
                    return {
                        "blocked": True,
                        "category": "cryptominer",
                        "source": "WebShieldMiner",
                        "reason": "In-browser WebAssembly cryptocurrency miner detected.",
                        "action": "block"
                    }

        # 3. Check Ads & Trackers + Telemetry Shield recognition across ALL candidate domains
        url_lower = (url or "").lower()
        tel_enabled = bool(cfg.get("telemetry_protection", True))
        adblock_enabled = bool(cfg.get("adblock_enabled", True))
        t_shield = (
            self.telemetry_shield or get_telemetry_shield(profiles=self.profiles, fw_logger=self.fw_logger)
            if tel_enabled else None
        )
        if adblock_enabled:
            for check_dom in cand_domains:
                if match_domain_suffix(check_dom, KNOWN_AD_DOMAINS):
                    if t_shield is not None:
                        t_shield.evaluate_browser_request(url, check_dom)
                    return {
                        "blocked": True,
                        "category": "ad",
                        "reason": "Crazy-style ad serving network neutralized.",
                        "action": "block"
                    }

        tel_res = t_shield.evaluate_browser_request(url, domain) if t_shield is not None else None
        if tel_enabled and tel_res is not None:
            return tel_res

        if adblock_enabled and (
            any(match_domain_suffix(check_dom, KNOWN_TRACKER_DOMAINS) for check_dom in cand_domains)
            or any(p in url_lower for p in KNOWN_TRACKER_URL_PATHS)
        ):
            return {
                "blocked": True,
                "category": "tracker",
                "reason": "User tracking beacon and telemetry script blocked.",
                "action": "block"
            }

        return {"blocked": False, "category": "clean", "action": "allow"}

    def record_threat_blocked(self, data: Dict[str, Any]):
        """Increments threat count, logs event, and correlates across Email/AegisMind/Audit/Fleet."""
        if not isinstance(data, dict):
            return
        url = str(data.get("url", "") or "")
        domain = extract_base_domain(url) or extract_base_domain(str(data.get("domain", "") or ""))
        reason = str(data.get("reason", "Malware or phishing URL blocked by Web Shield") or "")
        category = str(data.get("threat_type", "malware") or "malware").lower()
        now_ts = time.time()

        with self._lock:
            self.threats_blocked += 1
            self._recent_threats.insert(0, {
                "timestamp": now_ts,
                "url": url,
                "domain": domain,
                "category": category,
                "reason": reason,
            })
            if len(self._recent_threats) > 50:
                self._recent_threats.pop()

        if domain and category in ("malware", "phishing", "cryptominer"):
            self.register_correlated_domain(
                domain,
                source="BrowserShield",
                reason=reason,
                category=category,
                severity="critical" if category in ("malware", "phishing") else "high",
            )

        if self.fw_logger and hasattr(self.fw_logger, "log_event"):
            self.fw_logger.log_event(
                "browser_threat_blocked",
                "critical" if category in ("malware", "phishing") else "warning",
                f"Web Shield intercepted {category.upper()} threat on: {domain or url}",
                {"url": url, "domain": domain, "category": category, "reason": reason}
            )

        # Fuse browser threat event into AegisMind brain
        if self.aegismind_engine is not None and hasattr(self.aegismind_engine, "ingest_external_signal"):
            try:
                self.aegismind_engine.ingest_external_signal(
                    source_engine="BrowserShield",
                    signal_type="Web.BrowserThreatBlocked",
                    phase="P1_RECON_PROBE",
                    weight=0.76 if category in ("malware", "phishing") else 0.62,
                    process_name="Browser Companion",
                    details=f"Browser Shield intercepted {category.upper()} on {domain or url}: {reason}",
                    confirmed_malicious=category in ("malware", "phishing"),
                )
            except Exception:
                pass

        # Record incident into Enterprise Audit console
        if self.enterprise_audit is not None and hasattr(self.enterprise_audit, "record_external_incident"):
            try:
                dom_key = re.sub(r"[^a-z0-9.-]+", "_", (domain or "unknown").lower())[:64]
                self.enterprise_audit.record_external_incident(
                    incident_key=f"browser_threat:{category}:{dom_key}",
                    incident_type="BROWSER_THREAT",
                    severity="critical" if category in ("malware", "phishing") else "high",
                    risk_score=86 if category in ("malware", "phishing") else 70,
                    process_name="Browser Companion",
                    telemetry_vendor="BrowserShield",
                    summary=f"Web Shield blocked {category.upper()} threat on {domain or url}",
                    details={"url": url, "domain": domain, "category": category, "reason": reason},
                )
            except Exception:
                pass

        # Share domain IOC with Fleet HerdPulse when available
        if domain and category in ("malware", "phishing") and not match_domain_suffix(domain, _CORRELATION_SAFE_DOMAINS):
            if self.fleet_manager is not None and hasattr(self.fleet_manager, "report_ioc"):
                try:
                    threading.Thread(
                        target=self.fleet_manager.report_ioc,
                        args=("domain", domain, f"BrowserShield:{category}:{reason[:120]}", "high", True),
                        daemon=True,
                    ).start()
                except Exception:
                    pass

        if self.on_threat_callback:
            try:
                self.on_threat_callback(data)
            except Exception:
                pass

    def record_ad_blocked(self, count: Any = 1) -> bool:
        """Validates and increments ad and tracker neutralization count."""
        try:
            if isinstance(count, bool):
                return False
            parsed = int(count)
        except (TypeError, ValueError):
            return False
        if parsed < 1 or parsed > 1000:
            return False
        with self._lock:
            self.ads_blocked += parsed
        return True
