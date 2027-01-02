"""
Vitorius GeoIntel — Global IP Geolocation, World Map Cartography,
Geolocation Cyber-Risk Ranking, Country CIDR Blocking, and Multi-Source
Known-Network Attack-Origin Checker.

Zero external pip dependencies: uses Python stdlib + backend.net_intel +
Windows CA TLS context (when available) with thread-safe TTL caches.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Dict, Iterable, List, Optional, Set, Tuple

from backend.net_intel import (
    WhoisResult,
    classify_ip_scope,
    get_cached_whois,
    normalize_target_ip,
    whois_lookup_ip,
)
from backend.network_safeguards import PUBLIC_DNS_RESOLVERS, get_active_dns_server_ips

logger = logging.getLogger("crazyalchemy.geo_intel")

_USER_AGENT = "CrazyAlchemy27/1.0 (Gibson3D-GeoIntel; Windows)"
_GEO_CACHE_TTL_SEC = 1800.0
_GEO_CACHE_MAX = 1024
_CIDR_CACHE_TTL_SEC = 3600.0
_CIDR_CACHE_MAX = 64
_GEO_ATTACK_MAX_MEM = 4096

_geo_cache_lock = threading.Lock()
_geo_cache: "OrderedDict[str, Tuple[float, GeoIpResult]]" = OrderedDict()

_manual_geo_lock = threading.Lock()
_manual_geo_overrides: Dict[str, str] = {}  # normalized_ip -> ISO country code

_cidr_cache_lock = threading.Lock()
_cidr_cache: "OrderedDict[str, Tuple[float, Tuple[List[str], List[str], str]]]" = OrderedDict()
_collapsed_cidr_cache: "OrderedDict[Tuple[Any, ...], List[str]]" = OrderedDict()

_attack_report_lock = threading.Lock()
_last_attack_report: Optional["AttackOriginReport"] = None
_known_geo_attack_ips: Dict[str, Dict[str, Any]] = {}
_geo_attack_cache_loaded: bool = False
_geo_attack_gen: int = 0
_geo_attack_snapshot_cache: Optional[Tuple[Any, Dict[str, Dict[str, Any]]]] = None
_feed_country_rollup_cache: Optional[Tuple[Any, Tuple[Dict[str, int], Dict[str, int], Dict[str, Set[str]], Dict[str, List[str]]]]] = None
_GEO_ATTACK_CACHE_TTL_SEC = 48.0 * 3600.0


def _geo_attack_cache_path() -> Path:
    """Returns persistent disk path for cached Geo-Attack database IPs."""
    env_dir = os.environ.get("CRAZYALCHEMY_DATA_DIR") or os.environ.get("VITORIUS_DATA_DIR") or ""
    if env_dir.strip():
        return Path(env_dir.strip()) / "geo_attack_db_cache.json"
    try:
        from backend.paths import get_runtime_data_dir
        return get_runtime_data_dir() / "geo_attack_db_cache.json"
    except Exception:
        pass
    local_app = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA") or ""
    if local_app.strip():
        return Path(local_app.strip()) / "CrazyAlchemy" / "data" / "geo_attack_db_cache.json"
    return Path.home() / ".crazyalchemy" / "data" / "geo_attack_db_cache.json"


def _urlopen(req: urllib.request.Request, timeout: float = 6.0):
    """Executes HTTPS/HTTP requests using Windows trusted CA store when available."""
    try:
        from backend.antivirus_updater import urlopen_with_windows_ca
    except ImportError:
        ctx = ssl.create_default_context()
        return urllib.request.urlopen(req, timeout=timeout, context=ctx)
    return urlopen_with_windows_ca(req, timeout=int(max(2, round(timeout))))


# ─────────────────────────────────────────────────────────────────────────────
# Vector World Map Continent & Island Polygons: (lon, lat) in [-180..180, -90..90]
# ─────────────────────────────────────────────────────────────────────────────
WORLD_MAP_POLYGONS: Tuple[Tuple[Tuple[float, float], ...], ...] = (
    # North & Central America
    (
        (-168.0, 65.5), (-162.0, 70.5), (-156.0, 71.3), (-141.0, 69.8), (-133.0, 69.5),
        (-125.0, 70.2), (-110.0, 68.5), (-96.0, 69.0), (-86.0, 67.5), (-82.0, 63.0),
        (-94.0, 59.0), (-90.0, 57.0), (-79.0, 52.0), (-78.0, 62.5), (-65.0, 60.5),
        (-56.0, 52.0), (-60.0, 46.0), (-67.0, 44.5), (-70.0, 42.0), (-75.0, 38.0),
        (-76.0, 35.0), (-81.0, 31.0), (-80.2, 25.5), (-82.5, 28.0), (-84.5, 30.0),
        (-90.0, 29.0), (-97.2, 26.0), (-96.0, 19.2), (-90.5, 21.3), (-87.0, 21.4),
        (-88.2, 16.0), (-83.5, 14.5), (-83.0, 10.0), (-78.0, 8.5), (-80.0, 7.5),
        (-85.5, 10.5), (-92.2, 14.5), (-105.5, 20.5), (-110.0, 23.0), (-114.5, 31.5),
        (-117.1, 32.5), (-122.4, 37.8), (-124.5, 43.0), (-124.7, 48.4), (-130.0, 54.5),
        (-136.0, 58.5), (-150.0, 60.5), (-161.0, 56.0), (-165.0, 61.0), (-168.0, 65.5),
    ),
    # Greenland
    (
        (-73.0, 78.0), (-55.0, 82.0), (-30.0, 83.2), (-18.0, 81.5), (-22.0, 70.0),
        (-38.0, 65.5), (-44.0, 60.0), (-51.0, 64.0), (-54.0, 70.0), (-68.0, 76.0),
        (-73.0, 78.0),
    ),
    # Cuba / Hispaniola
    ((-84.9, 21.8), (-81.5, 23.1), (-74.2, 20.2), (-77.5, 19.9), (-84.9, 21.8)),
    ((-74.5, 19.8), (-68.4, 18.6), (-71.5, 17.6), (-74.5, 19.8)),
    # South America
    (
        (-78.0, 8.5), (-75.5, 10.8), (-71.5, 12.2), (-62.0, 10.7), (-51.0, 1.5),
        (-48.5, -1.0), (-35.0, -5.8), (-34.8, -8.0), (-38.5, -13.0), (-41.0, -22.0),
        (-48.5, -27.5), (-53.4, -33.7), (-57.5, -38.0), (-65.0, -43.0), (-67.5, -54.8),
        (-71.5, -53.8), (-75.5, -47.0), (-73.5, -40.0), (-71.6, -33.0), (-70.5, -23.0),
        (-77.2, -12.0), (-81.3, -4.7), (-79.9, -2.0), (-77.8, 4.0), (-78.0, 8.5),
    ),
    # Great Britain & Ireland
    ((-5.5, 50.1), (-3.0, 51.5), (-4.8, 55.0), (-5.8, 58.6), (-2.0, 57.6), (-1.5, 55.0), (1.7, 52.5), (1.3, 51.1), (-5.5, 50.1)),
    ((-10.4, 51.6), (-9.8, 54.3), (-6.0, 55.2), (-6.2, 52.2), (-10.4, 51.6)),
    # Iceland
    ((-24.0, 65.5), (-18.0, 66.5), (-13.6, 65.0), (-20.0, 63.4), (-24.0, 65.5)),
    # Continental Europe + Scandinavia + Eurasia Mainland
    (
        (-9.5, 38.7), (-9.0, 43.0), (-1.8, 43.4), (-4.7, 48.4), (2.0, 51.0),
        (8.5, 54.0), (8.2, 57.0), (10.5, 57.7), (12.0, 55.5), (10.5, 57.8),
        (5.0, 60.5), (14.0, 68.0), (26.0, 71.1), (31.0, 70.0), (40.0, 67.5),
        (44.0, 66.0), (60.0, 69.5), (72.0, 73.0), (104.0, 77.5), (135.0, 73.0),
        (165.0, 69.5), (179.0, 66.5), (170.0, 60.5), (162.0, 59.5), (156.5, 51.0),
        (160.0, 56.0), (143.0, 59.0), (137.0, 54.0), (141.0, 52.0), (135.0, 44.0),
        (129.0, 40.0), (129.0, 35.1), (126.5, 35.0), (126.0, 38.0), (121.5, 39.0),
        (122.0, 37.0), (120.5, 34.0), (121.9, 31.0), (120.5, 27.0), (114.2, 22.3),
        (108.5, 21.5), (109.2, 13.0), (105.0, 8.6), (100.5, 13.5), (103.8, 1.3),
        (100.0, 5.5), (96.5, 16.5), (91.5, 22.0), (86.0, 20.0), (80.3, 13.0),
        (77.5, 8.1), (72.8, 19.0), (68.5, 23.5), (62.0, 25.2), (56.3, 26.5),
        (50.0, 29.8), (56.5, 25.0), (59.8, 22.5), (54.0, 17.0), (44.0, 12.6),
        (39.0, 21.5), (34.5, 28.0), (32.5, 31.2), (35.5, 33.8), (36.0, 36.8),
        (27.0, 38.4), (29.0, 41.2), (41.5, 41.6), (38.0, 45.0), (33.5, 44.5),
        (30.5, 46.4), (28.0, 42.5), (26.0, 40.5), (23.7, 38.0), (20.0, 39.5),
        (14.0, 45.6), (16.0, 41.2), (18.4, 40.1), (15.6, 38.0), (12.5, 41.9),
        (9.0, 44.4), (3.2, 42.4), (-0.5, 38.5), (-5.6, 36.0), (-9.5, 38.7),
    ),
    # Africa
    (
        (-6.0, 35.8), (3.0, 36.8), (10.5, 37.2), (12.0, 33.0), (25.0, 31.6),
        (32.5, 31.2), (35.0, 26.0), (43.3, 12.6), (51.3, 11.9), (49.0, 5.0),
        (41.0, -2.0), (40.5, -10.5), (35.0, -20.0), (32.9, -26.0), (28.0, -33.0),
        (18.4, -34.4), (15.0, -26.0), (12.0, -16.0), (13.2, -8.8), (9.5, 4.0),
        (3.4, 6.4), (-7.8, 4.4), (-13.5, 8.5), (-17.5, 14.7), (-16.5, 21.0),
        (-13.2, 27.5), (-9.5, 30.5), (-6.0, 35.8),
    ),
    # Madagascar
    ((49.3, -12.0), (50.4, -15.5), (47.2, -25.0), (44.0, -25.2), (44.4, -18.0), (49.3, -12.0)),
    # Japan
    ((130.5, 31.5), (132.5, 33.5), (136.5, 34.7), (140.9, 36.0), (141.5, 41.0), (145.5, 43.4), (141.8, 45.4), (139.8, 41.5), (136.8, 37.0), (131.0, 34.2), (130.5, 31.5)),
    # Taiwan & Philippines
    ((120.2, 22.0), (121.9, 25.1), (121.5, 23.0), (120.2, 22.0)),
    ((120.0, 18.5), (122.4, 16.5), (124.0, 12.5), (126.4, 7.0), (122.0, 6.9), (120.5, 14.0), (120.0, 18.5)),
    # Sumatra / Java / Borneo / New Guinea
    ((95.3, 5.5), (105.8, -5.9), (104.0, -5.0), (97.5, 1.5), (95.3, 5.5)),
    ((105.5, -6.1), (114.5, -8.4), (114.2, -7.2), (106.5, -6.0), (105.5, -6.1)),
    ((109.0, 1.8), (117.5, 6.8), (118.9, 4.2), (116.0, -3.8), (110.2, -3.0), (109.0, 1.8)),
    ((132.0, -2.0), (141.0, -2.6), (150.5, -10.3), (143.0, -9.0), (136.0, -4.8), (132.0, -2.0)),
    # Australia & Tasmania
    (
        (114.1, -21.8), (122.2, -17.9), (130.8, -12.4), (136.8, -12.2), (136.0, -15.5),
        (141.8, -17.0), (142.5, -10.7), (145.5, -15.5), (153.5, -28.2), (151.2, -33.9),
        (149.8, -37.5), (144.8, -38.4), (138.5, -35.0), (135.5, -34.8), (129.0, -31.8),
        (121.9, -33.9), (115.1, -34.3), (115.8, -31.9), (113.5, -25.5), (114.1, -21.8),
    ),
    ((144.8, -40.8), (148.3, -41.2), (147.0, -43.6), (145.2, -42.5), (144.8, -40.8)),
    # New Zealand
    ((172.7, -34.5), (178.5, -37.7), (175.3, -41.4), (174.0, -41.3), (168.4, -46.6), (166.5, -45.8), (171.0, -42.0), (174.5, -38.5), (172.7, -34.5)),
)


@dataclass(frozen=True)
class CountryProfile:
    code: str
    name: str
    region: str
    lat: float
    lon: float
    baseline_risk: int          # 0..100
    scanner_botnet: int         # 0..100
    abuse_hosting: int          # 0..100
    malware_c2: int             # 0..100
    bruteforce: int             # 0..100
    threat_notes: str


def _c(
    code: str,
    name: str,
    region: str,
    lat: float,
    lon: float,
    risk: int,
    scan: int,
    abuse: int,
    c2: int,
    brute: int,
    notes: str,
) -> CountryProfile:
    return CountryProfile(
        code=code.upper(),
        name=name,
        region=region,
        lat=float(lat),
        lon=float(lon),
        baseline_risk=int(max(1, min(99, risk))),
        scanner_botnet=int(max(1, min(99, scan))),
        abuse_hosting=int(max(1, min(99, abuse))),
        malware_c2=int(max(1, min(99, c2))),
        bruteforce=int(max(1, min(99, brute))),
        threat_notes=notes,
    )


# Comprehensive global ISO-3166-1 catalog (~198 sovereign & major territories)
# Baseline risk scores combine empirical scanner density, bulletproof/abuse hosting,
# C2/malware prevalence, and brute-force telemetry; dynamic telemetry adds on top.
_RAW_COUNTRIES: Tuple[CountryProfile, ...] = (
    # Critical / Highest Cyber-Threat Origin Jurisdictions (80-98)
    _c("KP", "North Korea", "East Asia", 40.3, 127.5, 97, 86, 98, 99, 88, "State-aligned APT, crypto heists, wipers, sanctioned relays"),
    _c("RU", "Russia", "Eastern Europe", 61.5, 95.0, 95, 95, 96, 97, 94, "Bulletproof hosting, ransomware ops, mass SSH/RDP brute-force"),
    _c("CN", "China", "East Asia", 35.9, 104.2, 92, 97, 86, 90, 96, "Mass port scanning, IoT botnets, state/APT & credential spraying"),
    _c("IR", "Iran", "Middle East", 32.4, 53.7, 89, 84, 88, 92, 85, "APT scanning, destructive wiper campaigns, proxy relays"),
    _c("BY", "Belarus", "Eastern Europe", 53.7, 27.9, 86, 82, 88, 86, 84, "Bulletproof transit ASNs, ransomware affiliates, SSH scanners"),
    _c("VN", "Vietnam", "Southeast Asia", 14.1, 108.3, 83, 88, 78, 80, 86, "High Mirai/IoT botnet density, SSH brute-force & infostealers"),
    _c("UA", "Ukraine", "Eastern Europe", 48.4, 31.2, 80, 81, 82, 79, 80, "Compromised VPS relays, botnet proxies, brute-force scanning"),
    _c("BR", "Brazil", "Latin America", -14.2, -51.9, 79, 86, 72, 76, 84, "Large residential/ISP botnet footprint, banking trojans, scanners"),
    _c("IN", "India", "South Asia", 20.6, 78.9, 78, 85, 70, 74, 83, "High-volume credential stuffing, SSH/RDP brute-force, compromised routers"),
    _c("ID", "Indonesia", "Southeast Asia", -0.8, 113.9, 77, 84, 72, 73, 81, "Compromised MikroTik/IoT fleets, mass web & SSH scanners"),
    _c("RO", "Romania", "Eastern Europe", 45.9, 24.9, 76, 75, 80, 76, 74, "Abuse-tolerant VPS relays, credential abuse, C2 staging"),
    _c("PK", "Pakistan", "South Asia", 30.4, 69.3, 75, 78, 72, 74, 76, "Phishing infrastructure, compromised servers, scanning activity"),
    _c("MD", "Moldova", "Eastern Europe", 47.4, 28.4, 75, 72, 82, 74, 71, "Offshore/bulletproof VPS hosting & anonymizer nodes"),
    _c("NG", "Nigeria", "Africa", 9.1, 8.7, 74, 70, 75, 76, 74, "BEC/phishing relays, credential harvesting, compromised cloud hosts"),
    _c("HK", "Hong Kong", "East Asia", 22.3, 114.2, 74, 79, 75, 73, 76, "High-density VPS/transit proxy hub used in C2 & brute-force"),
    _c("TR", "Turkey", "Middle East", 38.9, 35.2, 73, 77, 70, 71, 75, "Compromised web/ISP hosts, SSH/RDP brute-force campaigns"),
    _c("BG", "Bulgaria", "Eastern Europe", 42.7, 25.5, 72, 71, 76, 72, 70, "High abuse-per-IP hosting density and proxy exit relays"),

    # High Threat Volume / Major Cloud & Proxy Relay Hubs (60-71)
    _c("TH", "Thailand", "Southeast Asia", 15.9, 100.9, 70, 75, 66, 68, 73, "Infected consumer broadband & IoT scanners"),
    _c("BD", "Bangladesh", "South Asia", 23.7, 90.4, 70, 74, 68, 69, 72, "Compromised router/ISP nodes, brute-force & phishing relays"),
    _c("SY", "Syria", "Middle East", 34.8, 38.9, 69, 64, 74, 72, 65, "Sanctioned relays, phishing & irregular routing origins"),
    _c("VE", "Venezuela", "Latin America", 6.4, -66.6, 69, 72, 68, 67, 70, "Botnet proxies & unpatched ISP endpoints"),
    _c("MX", "Mexico", "Latin America", 23.6, -102.5, 68, 74, 62, 66, 72, "Residential botnets & automated SSH/SMB scanners"),
    _c("AR", "Argentina", "Latin America", -38.4, -63.6, 67, 72, 63, 64, 70, "Botnet scanning & credential stuffing sources"),
    _c("CO", "Colombia", "Latin America", 4.6, -74.3, 67, 71, 63, 65, 69, "ISP IoT botnets & credential brute-forcing"),
    _c("UA_ALT", "Unknown / Unattributed", "Global", 0.0, 0.0, 66, 66, 66, 66, 66, "Unattributed external relay"),  # filtered below if needed
    _c("NL", "Netherlands", "Europe", 52.1, 5.3, 66, 72, 68, 66, 69, "Massive cheap VPS/hosting footprint frequently abused for C2 & scanners"),
    _c("US", "United States", "North America", 38.9, -97.0, 65, 74, 60, 64, 70, "Largest global cloud/VPS concentration; high raw scanner & C2 relay volume"),
    _c("EG", "Egypt", "Africa", 26.8, 30.8, 65, 70, 62, 62, 68, "Compromised broadband & RDP/SSH scanners"),
    _c("PH", "Philippines", "Southeast Asia", 12.9, 121.8, 64, 69, 61, 62, 66, "IoT botnet & phishing proxy infrastructure"),
    _c("MA", "Morocco", "Africa", 31.8, -7.1, 63, 67, 60, 61, 65, "Broadband botnets & web vulnerability scanners"),
    _c("KZ", "Kazakhstan", "Central Asia", 48.0, 66.9, 63, 62, 66, 64, 61, "Regional proxy & cryptomining C2 relays"),
    _c("UZ", "Uzbekistan", "Central Asia", 41.4, 64.6, 62, 61, 65, 62, 60, "Scanning & unpatched host proxies"),
    _c("DE", "Germany", "Europe", 51.2, 10.4, 61, 68, 56, 60, 66, "Large Hetzner/cloud VPS footprint exploited by automated scanners"),
    _c("KH", "Cambodia", "Southeast Asia", 12.6, 104.9, 61, 58, 66, 64, 58, "Scam/phishing call-center & proxy infrastructure"),
    _c("MM", "Myanmar", "Southeast Asia", 21.9, 95.9, 61, 58, 67, 63, 57, "Cyber-fraud & proxy relay operations"),
    _c("ZA", "South Africa", "Africa", -30.6, 22.9, 60, 65, 58, 59, 62, "Compromised SMB/cloud servers & SSH scanners"),
    _c("MY", "Malaysia", "Southeast Asia", 4.2, 101.9, 60, 64, 57, 59, 61, "Compromised web hosts & IoT scanning nodes"),
    _c("KR", "South Korea", "East Asia", 35.9, 127.8, 60, 67, 52, 58, 65, "High-bandwidth compromised hosts & port scanners"),
    _c("SG", "Singapore", "Southeast Asia", 1.35, 103.8, 60, 66, 56, 60, 62, "Major APAC cloud/VPS transit hub leveraged for attack relays"),

    # Elevated Risk Jurisdictions (45-59)
    _c("FR", "France", "Europe", 46.2, 2.2, 59, 65, 55, 57, 63, "High OVH/VPS server density often abused for scanning & proxies"),
    _c("GB", "United Kingdom", "Europe", 54.0, -2.5, 58, 63, 54, 57, 61, "Major cloud/colocation transit hub; moderate abuse hosting"),
    _c("TW", "Taiwan", "East Asia", 23.7, 121.0, 58, 64, 52, 57, 60, "Targeted & repurposed edge routers / NAS botnets"),
    _c("IT", "Italy", "Europe", 41.9, 12.6, 57, 62, 53, 55, 60, "Residential IoT botnets & web-app scanners"),
    _c("PL", "Poland", "Europe", 51.9, 19.1, 57, 60, 56, 56, 58, "VPS/datacenter attack relays & credential scanners"),
    _c("LT", "Lithuania", "Europe", 55.2, 23.9, 56, 56, 60, 57, 54, "Low-cost VPS hosting frequently used as proxy hops"),
    _c("LV", "Latvia", "Europe", 56.9, 24.6, 56, 55, 61, 56, 53, "Offshore VPS & VPN exit relay density"),
    _c("RS", "Serbia", "Eastern Europe", 44.0, 21.0, 55, 56, 57, 54, 55, "Regional hosting & RDP brute-force origins"),
    _c("DZ", "Algeria", "Africa", 28.0, 1.7, 55, 58, 53, 53, 56, "Broadband botnets & credential stuffing"),
    _c("TN", "Tunisia", "Africa", 33.9, 9.5, 54, 57, 52, 52, 55, "Compromised consumer routers & scanners"),
    _c("IQ", "Iraq", "Middle East", 33.2, 43.7, 54, 55, 56, 54, 52, "Unpatched ISP subnets & proxy scanning"),
    _c("PE", "Peru", "Latin America", -9.2, -75.0, 54, 58, 51, 52, 56, "IoT botnets & RDP scanning"),
    _c("CL", "Chile", "Latin America", -35.7, -71.5, 53, 57, 49, 51, 55, "Residential/cloud scanner volume"),
    _c("EC", "Ecuador", "Latin America", -1.8, -78.2, 53, 56, 51, 51, 54, "Compromised consumer gateways & SSH scans"),
    _c("SA", "Saudi Arabia", "Middle East", 23.9, 45.1, 52, 56, 48, 51, 53, "High broadband footprint with moderate botnet activity"),
    _c("AE", "United Arab Emirates", "Middle East", 23.4, 53.8, 52, 54, 52, 52, 50, "Cloud transit & commercial VPS relay usage"),
    _c("CA", "Canada", "North America", 56.1, -106.3, 51, 57, 46, 50, 54, "Cloud/VPS hosting nodes & occasional botnet relays"),
    _c("ES", "Spain", "Europe", 40.5, -3.7, 51, 56, 48, 49, 53, "Broadband IoT & web vulnerability scanners"),
    _c("CZ", "Czechia", "Europe", 49.8, 15.5, 50, 52, 51, 49, 50, "European VPS/transit nodes"),
    _c("HU", "Hungary", "Europe", 47.2, 19.5, 50, 52, 50, 49, 50, "Regional hosting relays & brute-force nodes"),
    _c("EE", "Estonia", "Europe", 58.6, 25.0, 49, 49, 52, 48, 48, "VPN/VPS exit nodes"),
    _c("GR", "Greece", "Europe", 39.1, 21.8, 49, 52, 47, 47, 50, "Compromised web servers & broadband scanners"),
    _c("JP", "Japan", "East Asia", 36.2, 138.3, 48, 54, 42, 47, 51, "High internet footprint; compromised routers/servers"),
    _c("AU", "Australia", "Oceania", -25.3, 133.8, 47, 52, 42, 46, 49, "Cloud relays & compromised SMB instances"),
    _c("KE", "Kenya", "Africa", -0.02, 37.9, 47, 48, 46, 46, 48, "Mobile/ISP proxy abuse & phishing"),
    _c("GH", "Ghana", "Africa", 7.9, -1.0, 47, 46, 48, 48, 46, "Fraud/phishing relays"),
    _c("AZ", "Azerbaijan", "Central Asia", 40.1, 47.6, 47, 47, 48, 47, 46, "Regional scanning & proxy relays"),
    _c("GE", "Georgia", "Eastern Europe", 42.3, 43.4, 46, 46, 48, 46, 45, "Regional VPS/VPN relays"),
    _c("AM", "Armenia", "Eastern Europe", 40.1, 45.0, 46, 46, 48, 46, 45, "Regional transit relays"),
    _c("LA", "Laos", "Southeast Asia", 19.9, 102.5, 46, 44, 49, 46, 44, "Proxy/scam infrastructure spillover"),
    _c("AL", "Albania", "Europe", 41.2, 20.2, 45, 46, 46, 44, 45, "Regional broadband scanners"),
    _c("BA", "Bosnia and Herzegovina", "Europe", 43.9, 17.7, 45, 45, 46, 44, 45, "Regional ISP & VPS relays"),
    _c("MK", "North Macedonia", "Europe", 41.6, 21.7, 45, 45, 46, 44, 45, "Regional scanning & relay nodes"),

    # Moderate Risk Jurisdictions (30-44)
    _c("PT", "Portugal", "Europe", 39.4, -8.2, 44, 47, 41, 42, 45, "Low-moderate broadband scanner noise"),
    _c("BE", "Belgium", "Europe", 50.5, 4.5, 44, 47, 42, 43, 44, "Transit & colocation relay noise"),
    _c("SK", "Slovakia", "Europe", 48.7, 19.7, 43, 44, 43, 42, 43, "Moderate VPS/ISP scanning"),
    _c("HR", "Croatia", "Europe", 45.1, 15.2, 42, 43, 42, 41, 42, "Moderate regional traffic"),
    _c("SI", "Slovenia", "Europe", 46.2, 15.0, 40, 41, 40, 39, 40, "Low-moderate cloud/VPS footprint"),
    _c("AT", "Austria", "Europe", 47.5, 14.6, 42, 44, 41, 41, 42, "Transit & hosting nodes"),
    _c("SE", "Sweden", "Europe", 60.1, 18.6, 43, 46, 42, 42, 43, "VPN exit nodes & cloud hosting"),
    _c("DK", "Denmark", "Europe", 56.3, 9.5, 39, 41, 38, 38, 40, "Strong CERT governance; low abuse"),
    _c("IE", "Ireland", "Europe", 53.1, -7.7, 44, 48, 40, 43, 45, "Major hyperscaler EMEA region (AWS/Azure/Google) relays"),
    _c("IL", "Israel", "Middle East", 31.0, 34.8, 44, 47, 41, 43, 44, "Cloud & security research scanning"),
    _c("PA", "Panama", "Latin America", 8.5, -80.8, 44, 42, 48, 44, 42, "Offshore VPN/hosting concentration"),
    _c("CR", "Costa Rica", "Latin America", 9.7, -83.8, 41, 42, 41, 40, 41, "Moderate consumer/hosting footprint"),
    _c("DO", "Dominican Republic", "Latin America", 18.7, -70.2, 42, 44, 41, 40, 43, "Broadband botnet & phishing noise"),
    _c("GT", "Guatemala", "Latin America", 15.8, -90.2, 42, 44, 41, 40, 43, "Compromised residential endpoints"),
    _c("HN", "Honduras", "Latin America", 15.2, -86.2, 41, 42, 41, 40, 41, "Residential scanner noise"),
    _c("BO", "Bolivia", "Latin America", -16.3, -63.6, 40, 42, 39, 39, 41, "Moderate ISP scanner activity"),
    _c("PY", "Paraguay", "Latin America", -23.4, -58.4, 40, 41, 40, 39, 40, "Moderate ISP noise"),
    _c("UY", "Uruguay", "Latin America", -32.5, -55.8, 36, 38, 34, 35, 37, "Relatively clean broadband & hosting"),
    _c("LB", "Lebanon", "Middle East", 33.9, 35.9, 44, 45, 44, 44, 43, "Regional proxy & compromised host noise"),
    _c("JO", "Jordan", "Middle East", 30.6, 36.2, 41, 42, 40, 40, 41, "Moderate broadband scanner noise"),
    _c("KW", "Kuwait", "Middle East", 29.3, 47.5, 39, 41, 38, 38, 39, "Low-moderate ISP noise"),
    _c("QA", "Qatar", "Middle East", 25.4, 51.2, 37, 39, 36, 36, 37, "Low-moderate regional traffic"),
    _c("BH", "Bahrain", "Middle East", 26.0, 50.6, 37, 38, 36, 36, 37, "Low-moderate regional traffic"),
    _c("OM", "Oman", "Middle East", 21.5, 55.9, 36, 37, 35, 35, 36, "Low-moderate ISP noise"),
    _c("YE", "Yemen", "Middle East", 15.6, 48.5, 43, 41, 45, 43, 41, "Unpatched networks & proxy relays"),
    _c("AF", "Afghanistan", "South Asia", 33.9, 67.7, 44, 42, 46, 44, 42, "Unmonitored edge networks"),
    _c("NP", "Nepal", "South Asia", 28.4, 84.1, 41, 43, 39, 39, 42, "Moderate ISP botnet noise"),
    _c("LK", "Sri Lanka", "South Asia", 7.9, 80.8, 40, 42, 38, 39, 41, "Moderate broadband scanner noise"),
    _c("MN", "Mongolia", "East Asia", 46.9, 103.8, 39, 40, 39, 38, 39, "Low-moderate scanning activity"),
    _c("KG", "Kyrgyzstan", "Central Asia", 41.2, 74.8, 43, 43, 45, 42, 42, "Regional proxy & scanner nodes"),
    _c("TJ", "Tajikistan", "Central Asia", 38.9, 71.3, 42, 41, 44, 41, 41, "Regional proxy noise"),
    _c("TM", "Turkmenistan", "Central Asia", 39.0, 59.6, 40, 38, 42, 40, 38, "Small closely controlled AS space"),
    _c("LY", "Libya", "Africa", 26.3, 17.2, 43, 43, 44, 42, 42, "Unpatched ISP routers"),
    _c("SD", "Sudan", "Africa", 12.9, 30.2, 42, 42, 43, 41, 41, "Compromised residential endpoints"),
    _c("ET", "Ethiopia", "Africa", 9.1, 40.5, 38, 39, 38, 37, 38, "Low external IP footprint"),
    _c("TZ", "Tanzania", "Africa", -6.4, 34.9, 39, 40, 38, 38, 39, "Low-moderate mobile/ISP footprint"),
    _c("UG", "Uganda", "Africa", 1.4, 32.3, 38, 39, 38, 37, 38, "Low-moderate ISP footprint"),
    _c("CM", "Cameroon", "Africa", 7.4, 12.4, 41, 40, 42, 41, 40, "Phishing & proxy relay incidents"),
    _c("CI", "Cote d'Ivoire", "Africa", 7.5, -5.5, 42, 41, 43, 42, 41, "Regional phishing/fraud relays"),
    _c("SN", "Senegal", "Africa", 14.5, -14.5, 38, 39, 38, 37, 38, "Low-moderate regional traffic"),
    _c("AO", "Angola", "Africa", -11.2, 17.9, 39, 40, 39, 38, 39, "Low-moderate ISP noise"),
    _c("MZ", "Mozambique", "Africa", -18.7, 35.5, 37, 38, 36, 36, 37, "Low external attack volume"),
    _c("ZM", "Zambia", "Africa", -13.1, 27.8, 36, 37, 36, 35, 36, "Low external attack volume"),
    _c("ZW", "Zimbabwe", "Africa", -19.0, 29.2, 37, 38, 37, 36, 37, "Low external attack volume"),
    _c("MU", "Mauritius", "Africa", -20.3, 57.6, 36, 35, 38, 36, 35, "Offshore hosting hub; low raw volume"),
    _c("SC", "Seychelles", "Africa", -4.7, 55.5, 44, 38, 52, 44, 38, "Offshore bulletproof/VPN registrar presence"),
    _c("BZ", "Belize", "Latin America", 17.2, -88.5, 43, 38, 50, 43, 38, "Offshore hosting & privacy registrars"),
    _c("VG", "British Virgin Islands", "Latin America", 18.4, -64.6, 39, 34, 45, 39, 34, "Offshore corporate/proxy blocks"),
    _c("KY", "Cayman Islands", "Latin America", 19.3, -81.3, 34, 32, 36, 34, 32, "Financial offshore jurisdiction"),
    _c("CY", "Cyprus", "Europe", 35.1, 33.4, 44, 43, 48, 44, 42, "Regional hosting & offshore proxy relays"),
    _c("MT", "Malta", "Europe", 35.9, 14.4, 38, 38, 40, 38, 37, "Gaming & hosting relays"),
    _c("ME", "Montenegro", "Europe", 42.7, 19.4, 38, 39, 38, 37, 38, "Low regional footprint"),
    _c("LU", "Luxembourg", "Europe", 49.8, 6.1, 35, 37, 34, 35, 35, "European transit & privacy relays"),

    # Low Risk Jurisdictions (8-33)
    _c("NO", "Norway", "Europe", 60.5, 8.5, 29, 32, 26, 28, 30, "Strong ISP hygiene & CERT remediation"),
    _c("FI", "Finland", "Europe", 61.9, 25.7, 31, 34, 28, 30, 32, "High security hygiene (some Hetzner FI cloud relays)"),
    _c("CH", "Switzerland", "Europe", 46.8, 8.2, 32, 34, 32, 31, 32, "Strong governance; privacy VPN exit nodes"),
    _c("NZ", "New Zealand", "Oceania", -40.9, 174.9, 28, 30, 26, 27, 29, "Low attack origin volume, fast takedowns"),
    _c("IS", "Iceland", "Europe", 64.9, -19.0, 27, 28, 27, 26, 27, "Small clean AS footprint"),
    _c("GL", "Greenland", "North America", 71.7, -42.6, 14, 14, 14, 14, 14, "Minimal public IP footprint"),
    _c("FO", "Faroe Islands", "Europe", 61.9, -6.9, 15, 15, 15, 15, 15, "Minimal public IP footprint"),
    _c("LI", "Liechtenstein", "Europe", 47.2, 9.6, 18, 18, 18, 18, 18, "Microstate with tight enterprise filtering"),
    _c("AD", "Andorra", "Europe", 42.5, 1.5, 19, 20, 18, 18, 19, "Microstate with small ISP footprint"),
    _c("MC", "Monaco", "Europe", 43.7, 7.4, 18, 18, 18, 18, 18, "Microstate with monitored telecoms"),
    _c("SM", "San Marino", "Europe", 43.9, 12.5, 17, 17, 17, 17, 17, "Microstate with small AS space"),
    _c("VA", "Vatican City", "Europe", 41.9, 12.5, 10, 10, 10, 10, 10, "Smallest sovereign ASN; negligible attack traffic"),
    _c("GI", "Gibraltar", "Europe", 36.1, -5.3, 29, 29, 30, 28, 29, "Small commercial/gaming enclave"),
    _c("PR", "Puerto Rico", "North America", 18.2, -66.6, 33, 36, 30, 32, 34, "Moderate broadband traffic"),
    _c("JM", "Jamaica", "Latin America", 18.1, -77.3, 33, 34, 32, 33, 33, "Low-moderate ISP footprint"),
    _c("TT", "Trinidad and Tobago", "Latin America", 10.7, -61.2, 31, 32, 30, 30, 31, "Low attack origin footprint"),
    _c("BB", "Barbados", "Latin America", 13.2, -59.5, 25, 25, 25, 25, 25, "Small island telecom space"),
    _c("BS", "Bahamas", "Latin America", 25.0, -77.4, 28, 28, 29, 27, 28, "Small island telecom space"),
    _c("CU", "Cuba", "Latin America", 21.5, -77.8, 34, 33, 36, 34, 33, "Limited broadband density"),
    _c("HT", "Haiti", "Latin America", 19.0, -72.3, 30, 30, 31, 29, 30, "Small external IP space"),
    _c("SV", "El Salvador", "Latin America", 13.8, -88.9, 35, 36, 34, 34, 35, "Moderate consumer router noise"),
    _c("NI", "Nicaragua", "Latin America", 12.9, -85.2, 34, 35, 33, 33, 34, "Low-moderate ISP noise"),
    _c("GY", "Guyana", "Latin America", 4.9, -58.9, 27, 27, 27, 27, 27, "Small telecom space"),
    _c("SR", "Suriname", "Latin America", 3.9, -56.0, 26, 26, 26, 26, 26, "Small telecom space"),
    _c("FJ", "Fiji", "Oceania", -17.7, 178.1, 24, 24, 24, 24, 24, "Small Pacific island network"),
    _c("PG", "Papua New Guinea", "Oceania", -6.3, 143.9, 26, 26, 26, 26, 26, "Small external IP space"),
    _c("NC", "New Caledonia", "Oceania", -20.9, 165.6, 20, 20, 20, 20, 20, "Small clean island network"),
    _c("PF", "French Polynesia", "Oceania", -17.7, -149.4, 19, 19, 19, 19, 19, "Small clean island network"),
    _c("WS", "Samoa", "Oceania", -13.8, -172.1, 16, 16, 16, 16, 16, "Minimal external traffic"),
    _c("TO", "Tonga", "Oceania", -21.2, -175.2, 16, 16, 16, 16, 16, "Minimal external traffic"),
    _c("VU", "Vanuatu", "Oceania", -15.4, 166.9, 18, 18, 18, 18, 18, "Minimal external traffic"),
    _c("SB", "Solomon Islands", "Oceania", -9.6, 160.2, 18, 18, 18, 18, 18, "Minimal external traffic"),
    _c("BN", "Brunei", "Southeast Asia", 4.5, 114.7, 26, 27, 25, 25, 26, "Small low-noise AS footprint"),
    _c("MO", "Macau", "East Asia", 22.2, 113.5, 34, 35, 33, 33, 34, "Small urban transit AS"),
    _c("TL", "Timor-Leste", "Southeast Asia", -8.9, 125.7, 22, 22, 22, 22, 22, "Minimal IP allocation"),
    _c("BT", "Bhutan", "South Asia", 27.5, 90.4, 19, 19, 19, 19, 19, "Minimal external attack traffic"),
    _c("MV", "Maldives", "South Asia", 3.2, 73.2, 23, 23, 23, 23, 23, "Small island ISP footprint"),
    _c("PS", "Palestine", "Middle East", 31.9, 35.2, 34, 34, 34, 34, 34, "Limited regional routing"),
    _c("BW", "Botswana", "Africa", -22.3, 24.7, 25, 25, 25, 25, 25, "Low external attack footprint"),
    _c("NA", "Namibia", "Africa", -22.9, 18.5, 24, 24, 24, 24, 24, "Low external attack footprint"),
    _c("RW", "Rwanda", "Africa", -1.9, 29.9, 24, 24, 24, 24, 24, "Low external attack footprint"),
    _c("MG", "Madagascar", "Africa", -18.8, 46.9, 28, 29, 27, 27, 28, "Small external ISP footprint"),
    _c("MW", "Malawi", "Africa", -13.3, 34.3, 24, 24, 24, 24, 24, "Low external attack footprint"),
    _c("BJ", "Benin", "Africa", 9.3, 2.3, 29, 28, 30, 29, 28, "Small West African network"),
    _c("TG", "Togo", "Africa", 8.6, 0.8, 27, 27, 27, 27, 27, "Small West African network"),
    _c("BF", "Burkina Faso", "Africa", 12.2, -1.6, 26, 26, 26, 26, 26, "Minimal attack footprint"),
    _c("ML", "Mali", "Africa", 17.6, -4.0, 26, 26, 26, 26, 26, "Minimal attack footprint"),
    _c("NE", "Niger", "Africa", 17.6, 8.1, 24, 24, 24, 24, 24, "Minimal attack footprint"),
    _c("TD", "Chad", "Africa", 15.5, 18.7, 23, 23, 23, 23, 23, "Minimal attack footprint"),
    _c("MR", "Mauritania", "Africa", 21.0, -10.9, 24, 24, 24, 24, 24, "Minimal attack footprint"),
    _c("GM", "Gambia", "Africa", 13.4, -15.3, 23, 23, 23, 23, 23, "Minimal attack footprint"),
    _c("SL", "Sierra Leone", "Africa", 8.5, -11.8, 24, 24, 24, 24, 24, "Minimal attack footprint"),
    _c("LR", "Liberia", "Africa", 6.4, -9.4, 24, 24, 24, 24, 24, "Minimal attack footprint"),
    _c("GN", "Guinea", "Africa", 9.9, -9.7, 25, 25, 25, 25, 25, "Minimal attack footprint"),
    _c("GW", "Guinea-Bissau", "Africa", 11.8, -15.2, 22, 22, 22, 22, 22, "Minimal attack footprint"),
    _c("CV", "Cabo Verde", "Africa", 16.5, -23.0, 21, 21, 21, 21, 21, "Small island ISP"),
    _c("GA", "Gabon", "Africa", -0.8, 11.6, 26, 26, 26, 26, 26, "Small telecom footprint"),
    _c("CG", "Congo", "Africa", -0.2, 15.8, 26, 26, 26, 26, 26, "Small telecom footprint"),
    _c("CD", "DR Congo", "Africa", -4.0, 21.8, 29, 29, 29, 29, 29, "Low-moderate ISP footprint"),
    _c("GQ", "Equatorial Guinea", "Africa", 1.7, 10.3, 22, 22, 22, 22, 22, "Minimal external traffic"),
    _c("CF", "Central African Republic", "Africa", 6.6, 20.9, 21, 21, 21, 21, 21, "Minimal external traffic"),
    _c("SS", "South Sudan", "Africa", 6.9, 31.3, 22, 22, 22, 22, 22, "Minimal external traffic"),
    _c("ER", "Eritrea", "Africa", 15.2, 39.8, 20, 20, 20, 20, 20, "Minimal internet penetration"),
    _c("DJ", "Djibouti", "Africa", 11.8, 42.6, 23, 23, 23, 23, 23, "Subsea cable landing station"),
    _c("SO", "Somalia", "Africa", 5.2, 46.2, 27, 27, 28, 27, 27, "Limited unmonitored edge traffic"),
    _c("BI", "Burundi", "Africa", -3.4, 29.9, 22, 22, 22, 22, 22, "Minimal external traffic"),
    _c("LS", "Lesotho", "Africa", -29.6, 28.2, 21, 21, 21, 21, 21, "Minimal external traffic"),
    _c("SZ", "Eswatini", "Africa", -26.5, 31.5, 22, 22, 22, 22, 22, "Minimal external traffic"),
    _c("KM", "Comoros", "Africa", -11.6, 43.3, 18, 18, 18, 18, 18, "Minimal external traffic"),
    _c("ST", "Sao Tome and Principe", "Africa", 0.2, 6.6, 17, 17, 17, 17, 17, "Minimal external traffic"),
    _c("RE", "Reunion", "Africa", -21.1, 55.5, 20, 20, 20, 20, 20, "Clean French overseas telecom"),
    _c("AQ", "Antarctica", "Antarctica", -82.8, 135.0, 8, 8, 8, 8, 8, "Research stations only; lowest cyber risk"),
)

COUNTRY_CATALOG: Dict[str, CountryProfile] = {
    c.code: c for c in _RAW_COUNTRIES if c.code != "UA_ALT"
}


def get_country_profile(code: str) -> Optional[CountryProfile]:
    cc = str(code or "").strip().upper()
    if cc == "UK":
        cc = "GB"
    return COUNTRY_CATALOG.get(cc)


def resolve_country_name(code: str) -> str:
    prof = get_country_profile(code)
    return prof.name if prof else (code.upper() if code else "Unknown")


def resolve_country_coords(code: str) -> Optional[Tuple[float, float]]:
    prof = get_country_profile(code)
    return (prof.lat, prof.lon) if prof else None


def danger_tier_for_score(score: float) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 62:
        return "HIGH"
    if score >= 45:
        return "ELEVATED"
    if score >= 30:
        return "MODERATE"
    return "LOW"


_COUNTRY_NAME_LOWER_SORTED: Tuple[Tuple[str, str], ...] = tuple(
    sorted(
        ((prof.name.lower(), cc) for cc, prof in COUNTRY_CATALOG.items()),
        key=lambda item: -len(item[0]),
    )
)


def _extract_country_from_text(text: str) -> str:
    """Attempts to map a country name or trailing ISO-2 code inside free-form geolocation text."""
    raw = str(text or "").strip()
    if not raw:
        return ""
    up = raw.upper()
    if up in COUNTRY_CATALOG:
        return up
    low = raw.lower()
    # Match full country names first with word boundaries (avoids 'San Jose, CA, United States' -> Canada)
    for name_low, cc in _COUNTRY_NAME_LOWER_SORTED:
        if re.search(rf"(?<![a-z]){re.escape(name_low)}(?![a-z])", low):
            return cc
    # Only accept an ISO-2 code when it is an explicit trailing comma/paren token
    m_trail = re.search(r"(?:,\s*|\(\s*)([A-Z]{2})\)?\s*$", up)
    if m_trail and m_trail.group(1) in COUNTRY_CATALOG:
        return m_trail.group(1)
    return ""


@dataclass
class GeoIpResult:
    ip: str
    success: bool
    country_code: str = ""
    country_name: str = ""
    region: str = ""
    city: str = ""
    latitude: Optional[float] = None
    longitude: Optional[float] = None
    asn: str = ""
    org_name: str = ""
    isp: str = ""
    timezone: str = ""
    source: str = ""
    scope: str = "WAN"
    danger_score: int = 0
    danger_tier: str = "UNKNOWN"
    manual_override: bool = False
    cached: bool = False
    error: str = ""
    fetched_at: float = 0.0

    @property
    def display_location(self) -> str:
        parts = [p for p in (self.city, self.region, self.country_name or self.country_code) if p]
        return ", ".join(parts) if parts else (self.scope if self.scope != "WAN" else "Unknown Location")


def set_manual_geo_override(raw_ip: str, country_code: str) -> Optional[GeoIpResult]:
    """Manually assigns an origin country to an IP (e.g., offline annotation or custom pin)."""
    try:
        ip_str = normalize_target_ip(raw_ip)
    except ValueError:
        return None
    cc = str(country_code or "").strip().upper()
    if not cc:
        with _manual_geo_lock:
            _manual_geo_overrides.pop(ip_str, None)
        with _geo_cache_lock:
            _geo_cache.pop(ip_str, None)
        return None
    prof = get_country_profile(cc)
    if not prof:
        return None
    with _manual_geo_lock:
        _manual_geo_overrides[ip_str] = prof.code
    res = GeoIpResult(
        ip=ip_str,
        success=True,
        country_code=prof.code,
        country_name=prof.name,
        region=prof.region,
        city="(Manual Pin)",
        latitude=prof.lat,
        longitude=prof.lon,
        source="Manual Selection",
        scope=classify_ip_scope(ip_str),
        danger_score=prof.baseline_risk,
        danger_tier=danger_tier_for_score(prof.baseline_risk),
        manual_override=True,
        fetched_at=time.time(),
    )
    _store_geo_cache(ip_str, res)
    return res


def clear_manual_geo_override(raw_ip: str) -> None:
    try:
        ip_str = normalize_target_ip(raw_ip)
    except ValueError:
        return
    with _manual_geo_lock:
        _manual_geo_overrides.pop(ip_str, None)
    with _geo_cache_lock:
        entry = _geo_cache.get(ip_str)
        if entry and entry[1].manual_override:
            _geo_cache.pop(ip_str, None)


def _store_geo_cache(ip_str: str, res: GeoIpResult) -> None:
    with _geo_cache_lock:
        if ip_str in _geo_cache:
            _geo_cache.move_to_end(ip_str)
        elif len(_geo_cache) >= _GEO_CACHE_MAX:
            _geo_cache.popitem(last=False)
        _geo_cache[ip_str] = (time.monotonic(), res)


def get_cached_geo(raw_ip: str) -> Optional[GeoIpResult]:
    """Returns a cached GeoIpResult (or manual override / cached WHOIS country) without network I/O."""
    try:
        ip_str = normalize_target_ip(raw_ip)
    except ValueError:
        return None

    with _manual_geo_lock:
        ov_cc = _manual_geo_overrides.get(ip_str)
    if ov_cc:
        prof = get_country_profile(ov_cc)
        if prof:
            return GeoIpResult(
                ip=ip_str,
                success=True,
                country_code=prof.code,
                country_name=prof.name,
                region=prof.region,
                city="(Manual Pin)",
                latitude=prof.lat,
                longitude=prof.lon,
                source="Manual Selection",
                scope=classify_ip_scope(ip_str),
                danger_score=prof.baseline_risk,
                danger_tier=danger_tier_for_score(prof.baseline_risk),
                manual_override=True,
                cached=True,
                fetched_at=time.time(),
            )

    now_mono = time.monotonic()
    with _geo_cache_lock:
        entry = _geo_cache.get(ip_str)
        if entry and (now_mono - entry[0]) < _GEO_CACHE_TTL_SEC:
            return replace(entry[1], cached=True)

    # Check if net_intel already has cached WHOIS country for this IP
    w = get_cached_whois(ip_str)
    if w and w.success and w.country:
        prof = get_country_profile(w.country)
        if prof:
            return GeoIpResult(
                ip=ip_str,
                success=True,
                country_code=prof.code,
                country_name=prof.name,
                region=prof.region,
                latitude=prof.lat,
                longitude=prof.lon,
                asn=w.asn,
                org_name=w.org_name,
                source=f"Cached {w.source or 'WHOIS'}",
                scope=w.scope,
                danger_score=prof.baseline_risk,
                danger_tier=danger_tier_for_score(prof.baseline_risk),
                cached=True,
                fetched_at=w.fetched_at or time.time(),
            )
    return None


def _finalize_geo_result(res: GeoIpResult) -> GeoIpResult:
    cc = (res.country_code or "").upper().strip()
    if cc == "UK":
        cc = "GB"
    prof = get_country_profile(cc) if cc else None
    if prof:
        res.country_code = prof.code
        if not res.country_name:
            res.country_name = prof.name
        if not res.region:
            res.region = prof.region
        if res.latitude is None or res.longitude is None:
            res.latitude = prof.lat
            res.longitude = prof.lon
        res.danger_score = prof.baseline_risk
        res.danger_tier = danger_tier_for_score(prof.baseline_risk)
    elif res.country_name:
        inferred = _extract_country_from_text(res.country_name)
        if inferred:
            return _finalize_geo_result(replace(res, country_code=inferred))
    return res


def _parse_geojs_item(item: Dict[str, Any]) -> Optional[GeoIpResult]:
    if not isinstance(item, dict):
        return None
    ip_str = str(item.get("ip") or "").strip()
    cc = str(item.get("country_code") or "").strip().upper()
    cname = str(item.get("country") or "").strip()
    if not cc and not cname:
        return None
    lat = None
    lon = None
    try:
        if item.get("latitude") not in (None, ""):
            lat = float(str(item["latitude"]).replace("\u2013", "-").strip())
        if item.get("longitude") not in (None, ""):
            lon = float(str(item["longitude"]).replace("\u2013", "-").strip())
    except (ValueError, TypeError):
        lat, lon = None, None

    asn_raw = item.get("asn")
    asn_str = f"AS{asn_raw}" if asn_raw not in (None, "", 0, "0") and not str(asn_raw).upper().startswith("AS") else str(asn_raw or "")
    org = str(item.get("organization_name") or "").strip()
    if org.lower() == "unknown":
        org = ""
    if not org:
        org = str(item.get("organization") or "").strip()

    return _finalize_geo_result(
        GeoIpResult(
            ip=ip_str,
            success=True,
            country_code=cc,
            country_name=cname,
            region=str(item.get("region") or "").strip(),
            city=str(item.get("city") or "").strip(),
            latitude=lat,
            longitude=lon,
            asn=asn_str,
            org_name=org,
            isp=org,
            timezone=str(item.get("timezone") or "").strip(),
            source="GeoJS (HTTPS)",
            scope="WAN",
            fetched_at=time.time(),
        )
    )


def _query_geojs_single(ip_str: str, timeout: float = 4.5) -> Optional[GeoIpResult]:
    url = f"https://get.geojs.io/v1/ip/geo/{urllib.parse.quote(ip_str)}.json"
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"})
    with _urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read(128 * 1024).decode("utf-8", errors="replace"))
    if isinstance(data, dict):
        if not data.get("ip"):
            data["ip"] = ip_str
        return _parse_geojs_item(data)
    return None


def _query_ipwhois_single(ip_str: str, timeout: float = 4.5) -> Optional[GeoIpResult]:
    url = f"https://ipwho.is/{urllib.parse.quote(ip_str)}"
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"})
    with _urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read(128 * 1024).decode("utf-8", errors="replace"))
    if not isinstance(data, dict) or data.get("success") is False:
        return None
    conn = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    asn_v = conn.get("asn")
    asn_str = f"AS{asn_v}" if asn_v else ""
    lat = None
    lon = None
    try:
        if data.get("latitude") is not None and data.get("longitude") is not None:
            lat = float(data["latitude"])
            lon = float(data["longitude"])
    except (ValueError, TypeError):
        lat, lon = None, None
    return _finalize_geo_result(
        GeoIpResult(
            ip=ip_str,
            success=True,
            country_code=str(data.get("country_code") or "").strip().upper(),
            country_name=str(data.get("country") or "").strip(),
            region=str(data.get("region") or "").strip(),
            city=str(data.get("city") or "").strip(),
            latitude=lat,
            longitude=lon,
            asn=asn_str,
            org_name=str(conn.get("org") or conn.get("isp") or "").strip(),
            isp=str(conn.get("isp") or "").strip(),
            source="ipwho.is (HTTPS)",
            scope="WAN",
            fetched_at=time.time(),
        )
    )


def geolocate_ip(
    raw_ip: str,
    allow_network: bool = True,
    deep_fallback: bool = True,
    use_cache: bool = True,
    timeout: float = 4.5,
) -> GeoIpResult:
    """
    Resolves IP origin geolocation using manual override -> cache -> GeoJS -> ipwho.is -> RDAP/WHOIS fallback.
    Non-public IPs (LAN, Loopback, Link-Local, CGNAT) resolve offline immediately.
    """
    try:
        ip_str = normalize_target_ip(raw_ip)
    except ValueError as exc:
        return GeoIpResult(ip=str(raw_ip or "").strip(), success=False, error=str(exc), fetched_at=time.time())

    if use_cache:
        cached = get_cached_geo(ip_str)
        if cached is not None:
            return cached

    scope = classify_ip_scope(ip_str)
    if scope != "WAN":
        res = GeoIpResult(
            ip=ip_str,
            success=True,
            country_code="LOCAL",
            country_name=f"Local / {scope}",
            region="Private / Non-Routable Segment",
            city="This Host / LAN",
            source="Offline RFC Scope",
            scope=scope,
            danger_score=5 if scope in ("LOOPBACK", "LAN") else 15,
            danger_tier="LOW",
            fetched_at=time.time(),
        )
        if use_cache:
            _store_geo_cache(ip_str, res)
        return res

    if not allow_network:
        return GeoIpResult(
            ip=ip_str,
            success=False,
            scope=scope,
            error="Cached geolocation unavailable (manual check required).",
            fetched_at=time.time(),
        )

    errors: List[str] = []
    # Provider 1: GeoJS HTTPS
    try:
        g_res = _query_geojs_single(ip_str, timeout=timeout)
        if g_res and g_res.success:
            _store_geo_cache(ip_str, g_res)
            return g_res
    except Exception as exc:
        errors.append(f"GeoJS: {exc}")

    # Provider 2 (try harder): ipwho.is HTTPS
    if deep_fallback:
        try:
            iw_res = _query_ipwhois_single(ip_str, timeout=timeout)
            if iw_res and iw_res.success:
                _store_geo_cache(ip_str, iw_res)
                return iw_res
        except Exception as exc:
            errors.append(f"ipwho.is: {exc}")

        # Provider 3 (try harder): RIR WHOIS + RDAP fallback -> Country centroid
        try:
            w_res: WhoisResult = whois_lookup_ip(ip_str, timeout=timeout, use_cache=True, include_ptr=False)
            if w_res.success and w_res.country:
                res = _finalize_geo_result(
                    GeoIpResult(
                        ip=ip_str,
                        success=True,
                        country_code=w_res.country,
                        asn=w_res.asn,
                        org_name=w_res.org_name or w_res.network_name,
                        source=f"RIR Fallback ({w_res.source or 'WHOIS'})",
                        scope=w_res.scope,
                        fetched_at=time.time(),
                    )
                )
                if res.country_code:
                    _store_geo_cache(ip_str, res)
                    return res
        except Exception as exc:
            errors.append(f"WHOIS/RDAP: {exc}")

    return GeoIpResult(
        ip=ip_str,
        success=False,
        scope=scope,
        error="; ".join(errors) or "Unable to geolocate IP.",
        fetched_at=time.time(),
    )


def geolocate_ips_batch(
    raw_ips: Iterable[str],
    allow_network: bool = True,
    deep_fallback: bool = True,
    max_network_queries: int = 80,
    timeout: float = 5.5,
) -> Dict[str, GeoIpResult]:
    """
    Efficiently geolocates multiple IPs via GeoJS batch endpoint, falling back to
    single-IP providers and WHOIS/RDAP for any unresolved items.
    """
    results: Dict[str, GeoIpResult] = {}
    need_net: List[str] = []

    for raw in raw_ips:
        try:
            ip_str = normalize_target_ip(raw)
        except ValueError:
            continue
        if ip_str in results:
            continue
        cached = get_cached_geo(ip_str)
        if cached is not None:
            results[ip_str] = cached
            continue
        scope = classify_ip_scope(ip_str)
        if scope != "WAN":
            results[ip_str] = geolocate_ip(ip_str, allow_network=False)
            continue
        need_net.append(ip_str)

    if not allow_network or not need_net:
        return results

    targets = need_net[:max(1, max_network_queries)]
    unresolved: List[str] = []

    # GeoJS supports multi-IP batch query (?ip=ip1,ip2,...) up to ~25 per request
    for idx in range(0, len(targets), 25):
        chunk = targets[idx : idx + 25]
        try:
            q_ips = ",".join(chunk)
            url = f"https://get.geojs.io/v1/ip/geo.json?ip={urllib.parse.quote(q_ips, safe=',')}"
            req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"})
            with _urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
            items = payload if isinstance(payload, list) else ([payload] if isinstance(payload, dict) else [])
            seen_chunk: Set[str] = set()
            for item in items:
                parsed = _parse_geojs_item(item)
                if parsed and parsed.ip:
                    try:
                        norm = normalize_target_ip(parsed.ip)
                    except ValueError:
                        norm = parsed.ip
                    parsed.ip = norm
                    results[norm] = parsed
                    _store_geo_cache(norm, parsed)
                    seen_chunk.add(norm)
            for ip_c in chunk:
                if ip_c not in seen_chunk:
                    unresolved.append(ip_c)
        except Exception:
            unresolved.extend(chunk)

    # Try harder fallback for any unresolved IPs (parallel bounded workers)
    if deep_fallback and unresolved:
        with ThreadPoolExecutor(max_workers=6, thread_name_prefix="geo_fallback") as pool:
            futs = {
                pool.submit(geolocate_ip, ip_u, True, True, False, 3.8): ip_u
                for ip_u in unresolved[:35]
            }
            for fut in as_completed(futs):
                ip_u = futs[fut]
                try:
                    g_res = fut.result()
                    if g_res and g_res.success:
                        results[ip_u] = g_res
                except Exception:
                    pass

    return results


# ─────────────────────────────────────────────────────────────────────────────
# Geolocation Ranking (Most Dangerous -> Least Dangerous) & Country CIDRs
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class GeolocationRiskRow:
    country_code: str
    country_name: str
    region: str
    lat: float
    lon: float
    baseline_risk: int
    dynamic_risk: int
    danger_tier: str
    scanner_botnet: int
    abuse_hosting: int
    malware_c2: int
    bruteforce: int
    threat_notes: str
    live_host_hits: int = 0
    live_threat_ips: int = 0
    global_attack_hits: int = 0
    global_attacker_ips: int = 0
    active_ips: List[str] = field(default_factory=list)
    threat_ips: List[str] = field(default_factory=list)
    is_geo_blocked: bool = False
    geo_blocked_rules: int = 0


def build_ranked_geolocations(
    snapshot: Any = None,
    blocked_geos: Optional[Dict[str, Dict[str, Any]]] = None,
    attack_report: Optional["AttackOriginReport"] = None,
    honeypot_mgr: Any = None,
) -> List[GeolocationRiskRow]:
    """
    Ranks all known global geolocations strictly from MOST DANGEROUS to LEAST DANGEROUS,
    fusing baseline cyber-threat profiles with live local telemetry and known-network attack counts.
    """
    b_geos = blocked_geos or {}
    report = attack_report if attack_report is not None else get_last_attack_report()

    live_hits_by_cc: Dict[str, int] = {}
    active_ips_by_cc: Dict[str, List[str]] = {}
    active_ips_seen: Dict[str, Set[str]] = {}
    threat_ips_by_cc: Dict[str, List[str]] = {}
    threat_ips_seen: Dict[str, Set[str]] = {}

    # 1. Inspect current CyberCitySnapshot nodes (WAN hosts, TrapNet, Beacons, CanaryPoison, Blocked)
    if snapshot is not None:
        for n in getattr(snapshot, "nodes", []) or []:
            if getattr(n, "kind", "") != "remote_host":
                continue
            md = getattr(n, "metadata", {}) or {}
            ip = str(md.get("ip") or getattr(n, "label", "")).strip()
            if not ip:
                continue
            cc = str(md.get("country") or "").strip().upper()
            if not cc:
                cached_g = get_cached_geo(ip)
                if cached_g and cached_g.country_code and cached_g.country_code != "LOCAL":
                    cc = cached_g.country_code
            if not cc and md.get("canary_poison"):
                cc = _extract_country_from_text(str(md["canary_poison"].get("geolocation", "")))
            if not cc or cc not in COUNTRY_CATALOG:
                continue

            a_seen = active_ips_seen.setdefault(cc, set())
            if ip not in a_seen:
                a_seen.add(ip)
                active_ips_by_cc.setdefault(cc, []).append(ip)

            is_hostile = bool(
                getattr(n, "risk_score", 0.0) >= 0.6
                or md.get("is_blocked")
                or md.get("beacon")
                or md.get("trap_events")
                or md.get("canary_poison")
                or md.get("mirage_sessions")
            )
            if is_hostile:
                t_seen = threat_ips_seen.setdefault(cc, set())
                if ip not in t_seen:
                    t_seen.add(ip)
                    threat_ips_by_cc.setdefault(cc, []).append(ip)
                hits = max(1, int(md.get("hit_count", 1) or 1))
                live_hits_by_cc[cc] = live_hits_by_cc.get(cc, 0) + hits

    # 2. Inspect MirageNet CanaryPoison directly (may hold historical de-anonymized geolocations)
    if honeypot_mgr is not None and hasattr(honeypot_mgr, "miragenet"):
        try:
            for ma in honeypot_mgr.miragenet.get_deanonymized_attackers(limit=50) or []:
                aip = str(ma.get("attacker_ip") or "").strip()
                cc = _extract_country_from_text(str(ma.get("geolocation") or ""))
                if not cc and aip:
                    cg = get_cached_geo(aip)
                    cc = cg.country_code if cg else ""
                if cc and cc in COUNTRY_CATALOG and aip:
                    t_seen = threat_ips_seen.setdefault(cc, set())
                    if aip not in t_seen:
                        t_seen.add(aip)
                        threat_ips_by_cc.setdefault(cc, []).append(aip)
                    live_hits_by_cc[cc] = live_hits_by_cc.get(cc, 0) + 5
        except Exception:
            pass

    # 3. Correlate Attack-Origin Checker report + persisted/synced Geo-Attack DB cache
    global_hits_by_cc: Dict[str, int] = {}
    global_ips_by_cc: Dict[str, int] = {}
    global _feed_country_rollup_cache
    with _attack_report_lock:
        _load_geo_attack_cache_unlocked()
        rollup_key = (_geo_attack_gen, id(report), id(_last_attack_report), len(_known_geo_attack_ips))
        cached_rollup = _feed_country_rollup_cache
    if cached_rollup is not None and cached_rollup[0] == rollup_key:
        g_hits_base, g_ips_base, seen_base, t_base = cached_rollup[1]
        global_hits_by_cc = dict(g_hits_base)
        global_ips_by_cc = dict(g_ips_base)
        for cc_k, ip_list in t_base.items():
            t_seen = threat_ips_seen.setdefault(cc_k, set())
            t_out = threat_ips_by_cc.setdefault(cc_k, [])
            for ip_s in ip_list:
                if ip_s not in t_seen:
                    t_seen.add(ip_s)
                    t_out.append(ip_s)
    else:
        g_hits_base: Dict[str, int] = {}
        g_ips_base: Dict[str, int] = {}
        seen_base: Dict[str, Set[str]] = {}
        t_seen_base: Dict[str, Set[str]] = {}
        t_base: Dict[str, List[str]] = {}
        if report is not None:
            for row in report.countries:
                cc = row.country_code
                g_hits_base[cc] = row.total_attacks
                g_ips_base[cc] = row.unique_attacker_ips
                seen_set = seen_base.setdefault(cc, set())
                t_seen = t_seen_base.setdefault(cc, set())
                t_list = t_base.setdefault(cc, [])
                for t_ip in row.top_ips:
                    ip_s = str(t_ip.get("ip") or "").strip()
                    if ip_s:
                        seen_set.add(ip_s)
                        if ip_s not in t_seen:
                            t_seen.add(ip_s)
                            t_list.append(ip_s)

        known_feed_ips = get_known_geo_attack_ips()
        for ip_s, rec in known_feed_ips.items():
            if not ip_s or not isinstance(rec, dict):
                continue
            cc = str(rec.get("country_code") or "").strip().upper()
            if cc == "UK":
                cc = "GB"
            if not cc or cc not in COUNTRY_CATALOG:
                cg = get_cached_geo(ip_s)
                if cg and cg.success and cg.country_code in COUNTRY_CATALOG:
                    cc = cg.country_code
                else:
                    continue
            t_seen = t_seen_base.setdefault(cc, set())
            if ip_s not in t_seen:
                t_seen.add(ip_s)
                t_base.setdefault(cc, []).append(ip_s)
            seen_set = seen_base.setdefault(cc, set())
            if not rec.get("is_local") and ip_s not in seen_set:
                seen_set.add(ip_s)
                g_ips_base[cc] = g_ips_base.get(cc, 0) + 1
                g_hits_base[cc] = g_hits_base.get(cc, 0) + max(1, int(rec.get("attacks", 1) or 1))
        with _attack_report_lock:
            _feed_country_rollup_cache = (rollup_key, (g_hits_base, g_ips_base, seen_base, t_base))
        global_hits_by_cc = dict(g_hits_base)
        global_ips_by_cc = dict(g_ips_base)
        for cc_k, ip_list in t_base.items():
            t_seen = threat_ips_seen.setdefault(cc_k, set())
            t_out = threat_ips_by_cc.setdefault(cc_k, [])
            for ip_s in ip_list:
                if ip_s not in t_seen:
                    t_seen.add(ip_s)
                    t_out.append(ip_s)

    rows: List[GeolocationRiskRow] = []
    for cc, prof in COUNTRY_CATALOG.items():
        l_hits = live_hits_by_cc.get(cc, 0)
        t_ips = threat_ips_by_cc.get(cc, [])
        a_ips = active_ips_by_cc.get(cc, [])
        g_hits = global_hits_by_cc.get(cc, 0)
        g_ips = global_ips_by_cc.get(cc, 0)

        # Dynamic boost: live local threats carry strong weight; global attack feed density boosts moderately
        local_boost = min(22, len(t_ips) * 6 + min(10, l_hits))
        global_boost = min(12, g_ips * 2 + (4 if g_hits >= 500 else (2 if g_hits >= 50 else 0)))
        dyn = int(min(100, prof.baseline_risk + local_boost + global_boost))

        geo_blk_info = b_geos.get(cc, {})
        rows.append(
            GeolocationRiskRow(
                country_code=cc,
                country_name=prof.name,
                region=prof.region,
                lat=prof.lat,
                lon=prof.lon,
                baseline_risk=prof.baseline_risk,
                dynamic_risk=dyn,
                danger_tier=danger_tier_for_score(dyn),
                scanner_botnet=prof.scanner_botnet,
                abuse_hosting=prof.abuse_hosting,
                malware_c2=prof.malware_c2,
                bruteforce=prof.bruteforce,
                threat_notes=prof.threat_notes,
                live_host_hits=l_hits,
                live_threat_ips=len(t_ips),
                global_attack_hits=g_hits,
                global_attacker_ips=g_ips,
                active_ips=a_ips[:30],
                threat_ips=t_ips[:50],
                is_geo_blocked=bool(geo_blk_info.get("blocked", False)),
                geo_blocked_rules=int(geo_blk_info.get("rule_count", 0) or 0),
            )
        )

    # Sort strictly from MOST DANGEROUS geolocation -> LEAST DANGEROUS geolocation
    rows.sort(
        key=lambda r: (
            -r.dynamic_risk,
            -r.live_host_hits,
            -r.global_attack_hits,
            -r.baseline_risk,
            r.country_name,
        )
    )
    return rows


def collapse_country_cidrs(
    raw_prefixes: Iterable[str],
    exclude_ips: Optional[Iterable[str]] = None,
    include_ipv6: bool = False,
) -> List[str]:
    """
    Normalizes, filters out RFC1918/loopback/multicast/critical DNS servers, and collapses
    overlapping/adjacent country IP prefixes into the smallest exact Windows Firewall CIDR list.
    """
    protected_v4: Set[ipaddress.IPv4Address] = set()
    for ip_raw in list(PUBLIC_DNS_RESOLVERS) + list(get_active_dns_server_ips()) + list(exclude_ips or []):
        try:
            addr = ipaddress.ip_address(str(ip_raw).strip())
            if isinstance(addr, ipaddress.IPv4Address) and not (
                addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast
            ):
                protected_v4.add(addr)
        except ValueError:
            continue

    v4_nets: List[ipaddress.IPv4Network] = []
    v6_nets: List[ipaddress.IPv6Network] = []

    for tok in raw_prefixes:
        s = str(tok or "").strip()
        if not s:
            continue
        try:
            if "-" in s and "/" not in s:
                a_s, b_s = [p.strip() for p in s.split("-", 1)]
                a_ip = ipaddress.ip_address(a_s)
                b_ip = ipaddress.ip_address(b_s)
                if a_ip.version == b_ip.version and int(a_ip) <= int(b_ip):
                    for net in ipaddress.summarize_address_range(a_ip, b_ip):
                        if isinstance(net, ipaddress.IPv4Network):
                            if not (net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified):
                                v4_nets.append(net)
                        elif include_ipv6 and isinstance(net, ipaddress.IPv6Network):
                            if not (net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified):
                                v6_nets.append(net)
                continue

            net = ipaddress.ip_network(s, strict=False)
            if isinstance(net, ipaddress.IPv4Network):
                if not (net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified):
                    v4_nets.append(net)
            elif include_ipv6 and isinstance(net, ipaddress.IPv6Network):
                if not (net.is_private or net.is_loopback or net.is_link_local or net.is_multicast or net.is_unspecified):
                    v6_nets.append(net)
        except ValueError:
            continue

    collapsed_v4 = list(ipaddress.collapse_addresses(v4_nets))
    if protected_v4 and collapsed_v4:
        safe_v4: List[ipaddress.IPv4Network] = []
        for net in collapsed_v4:
            hits = [p for p in protected_v4 if p in net]
            if not hits:
                safe_v4.append(net)
                continue
            pieces: List[ipaddress.IPv4Network] = [net]
            for p_addr in hits:
                p_net = ipaddress.ip_network(f"{p_addr}/32")
                next_pieces: List[ipaddress.IPv4Network] = []
                for piece in pieces:
                    if p_addr in piece and piece.prefixlen < 32:
                        next_pieces.extend(piece.address_exclude(p_net))
                    elif p_addr not in piece:
                        next_pieces.append(piece)
                pieces = next_pieces
            safe_v4.extend(pieces)
        collapsed_v4 = list(ipaddress.collapse_addresses(safe_v4))

    out = [str(n) for n in collapsed_v4]
    if include_ipv6 and v6_nets:
        out.extend(str(n) for n in ipaddress.collapse_addresses(v6_nets))
    return out


def fetch_country_cidrs(
    country_code: str,
    include_ipv6: bool = False,
    exclude_ips: Optional[Iterable[str]] = None,
    timeout: float = 12.0,
) -> Tuple[bool, List[str], str]:
    """
    Fetches official RIR IPv4 (and optional IPv6) CIDR prefixes for `country_code`
    from RIPEstat Country Resource List and collapses them safely.
    """
    cc = str(country_code or "").strip().upper()
    if cc == "UK":
        cc = "GB"
    if not cc or len(cc) != 2 or not cc.isalpha():
        return False, [], f"Invalid ISO country code: {country_code!r}"

    now_mono = time.monotonic()
    excl_key = frozenset(str(x).strip() for x in (exclude_ips or ())) if exclude_ips else frozenset()
    try:
        dns_key = frozenset(get_active_dns_server_ips())
    except Exception:
        dns_key = frozenset()
    collapse_key = (cc, bool(include_ipv6), excl_key, dns_key)
    with _cidr_cache_lock:
        cached = _cidr_cache.get(cc)
        if cached and (now_mono - cached[0]) < _CIDR_CACHE_TTL_SEC:
            _cidr_cache.move_to_end(cc)
            c_ready = _collapsed_cidr_cache.get(collapse_key)
            if c_ready is not None:
                _collapsed_cidr_cache.move_to_end(collapse_key)
                return True, list(c_ready), f"{cached[1][2]} (cached)"
            v4_raw, v6_raw, src = cached[1]
            collapsed = collapse_country_cidrs(
                v4_raw + (v6_raw if include_ipv6 else []),
                exclude_ips=exclude_ips,
                include_ipv6=include_ipv6,
            )
            while len(_collapsed_cidr_cache) >= _CIDR_CACHE_MAX:
                _collapsed_cidr_cache.popitem(last=False)
            _collapsed_cidr_cache[collapse_key] = list(collapsed)
            return True, collapsed, f"{src} (cached)"
        elif cached:
            _cidr_cache.pop(cc, None)

    url = f"https://stat.ripe.net/data/country-resource-list/data.json?resource={cc.lower()}&v4_format=prefix"
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"})
    try:
        with _urlopen(req, timeout=timeout) as resp:
            payload = json.loads(resp.read(8 * 1024 * 1024).decode("utf-8", errors="replace"))
        resources = ((payload or {}).get("data") or {}).get("resources") or {}
        v4_list = [str(x) for x in (resources.get("ipv4") or []) if x]
        v6_list = [str(x) for x in (resources.get("ipv6") or []) if x]
        if not v4_list and not v6_list:
            return False, [], f"RIPEstat returned zero IP allocations for {cc}."
        collapsed = collapse_country_cidrs(
            v4_list + (v6_list if include_ipv6 else []),
            exclude_ips=exclude_ips,
            include_ipv6=include_ipv6,
        )
        with _cidr_cache_lock:
            stale_keys = [k for k, v in _cidr_cache.items() if (now_mono - v[0]) >= _CIDR_CACHE_TTL_SEC]
            for sk in stale_keys:
                _cidr_cache.pop(sk, None)
            while len(_cidr_cache) >= _CIDR_CACHE_MAX:
                _cidr_cache.popitem(last=False)
            _cidr_cache[cc] = (now_mono, (v4_list, v6_list, "RIPEstat RIR Allocations"))
            for ck in [k for k in _collapsed_cidr_cache if k[0] == cc]:
                _collapsed_cidr_cache.pop(ck, None)
            _collapsed_cidr_cache[collapse_key] = list(collapsed)
        return True, collapsed, "RIPEstat RIR Allocations"
    except Exception as exc:
        return False, [], f"RIPEstat query failed for {cc}: {exc}"


# ─────────────────────────────────────────────────────────────────────────────
# Deep Multi-Source Known-Network Attack-Origin Checker ("Try Harder")
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class AttackOriginCountryRow:
    country_code: str
    country_name: str
    region: str
    lat: float
    lon: float
    total_attacks: int
    unique_attacker_ips: int
    local_hits: int
    global_hits: int
    danger_score: int
    danger_tier: str
    targeted_networks: List[str] = field(default_factory=list)
    sources_matched: List[str] = field(default_factory=list)
    top_ips: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class AttackOriginReport:
    checked_at: float
    target_scope: str
    custom_filter: str
    mode: str
    total_attacks: int
    total_ips_analyzed: int
    total_ips_geolocated: int
    feeds_succeeded: List[str] = field(default_factory=list)
    feeds_failed: List[str] = field(default_factory=list)
    known_networks_checked: List[str] = field(default_factory=list)
    countries: List[AttackOriginCountryRow] = field(default_factory=list)
    notes: str = ""


def get_last_attack_report() -> Optional[AttackOriginReport]:
    with _attack_report_lock:
        return _last_attack_report


def build_attack_report_from_cache(fw_core: Any = None) -> Optional[AttackOriginReport]:
    """Builds an AttackOriginReport from persisted/synced Geo-Attack DB entries without network I/O."""
    known = get_known_geo_attack_ips()
    if not known:
        return None
    has_is_ip_blocked = fw_core is not None and hasattr(fw_core, "is_ip_blocked")
    by_cc: Dict[str, Dict[str, Any]] = {}
    geolocated_ips = 0
    for ip_s, rec in known.items():
        cc = str(rec.get("country_code") or "").strip().upper()
        if cc == "UK":
            cc = "GB"
        prof = get_country_profile(cc) if cc else None
        if prof is None:
            cg = get_cached_geo(ip_s)
            if cg and cg.success and cg.country_code in COUNTRY_CATALOG:
                prof = get_country_profile(cg.country_code)
        if prof is None:
            continue
        geolocated_ips += 1
        b = by_cc.setdefault(
            prof.code,
            {
                "prof": prof,
                "total_attacks": 0,
                "local_hits": 0,
                "global_hits": 0,
                "vectors": set(),
                "sources": set(),
                "ips": [],
            },
        )
        atk_cnt = max(1, int(rec.get("attacks", 1) or 1))
        b["total_attacks"] += atk_cnt
        if rec.get("is_local"):
            b["local_hits"] += atk_cnt
        else:
            b["global_hits"] += atk_cnt
        if rec.get("vector"):
            b["vectors"].add(str(rec["vector"]))
        if rec.get("source"):
            b["sources"].add(str(rec["source"]))
        is_blk = bool(rec.get("is_blocked"))
        if not is_blk and has_is_ip_blocked:
            try:
                is_blk = bool(fw_core.is_ip_blocked(ip_s))
            except Exception:
                pass
        b["ips"].append({
            "ip": ip_s,
            "attacks": atk_cnt,
            "vector": str(rec.get("vector") or ""),
            "source": str(rec.get("source") or ""),
            "org": str(rec.get("org") or ""),
            "asn": str(rec.get("asn") or ""),
            "is_local": bool(rec.get("is_local")),
            "is_blocked": is_blk,
        })
    if not by_cc:
        return None
    countries: List[AttackOriginCountryRow] = []
    for cc, b in by_cc.items():
        prof = b["prof"]
        ip_list = sorted(b["ips"], key=lambda x: (-int(x["is_local"]), -int(x["attacks"]), x["ip"]))
        local_boost = min(22, len([x for x in ip_list if x["is_local"]]) * 6 + min(10, b["local_hits"]))
        global_boost = min(14, len(ip_list) * 2 + (5 if b["global_hits"] >= 500 else 2))
        dyn = int(min(100, prof.baseline_risk + local_boost + global_boost))
        countries.append(
            AttackOriginCountryRow(
                country_code=cc,
                country_name=prof.name,
                region=prof.region,
                lat=prof.lat,
                lon=prof.lon,
                total_attacks=b["total_attacks"],
                unique_attacker_ips=len(ip_list),
                local_hits=b["local_hits"],
                global_hits=b["global_hits"],
                danger_score=dyn,
                danger_tier=danger_tier_for_score(dyn),
                targeted_networks=sorted(b["vectors"])[:6],
                sources_matched=sorted(b["sources"]),
                top_ips=ip_list[:50],
            )
        )
    countries.sort(
        key=lambda r: (-r.local_hits, -r.total_attacks, -r.unique_attacker_ips, -r.danger_score, r.country_name)
    )
    return AttackOriginReport(
        checked_at=time.time(),
        target_scope="ALL",
        custom_filter="",
        mode="Synced Global Threat Feeds (Manual Block Only)",
        total_attacks=sum(r.total_attacks for r in countries),
        total_ips_analyzed=len(known),
        total_ips_geolocated=geolocated_ips,
        feeds_succeeded=sorted({s for c in countries for s in c.sources_matched})[:6],
        countries=countries,
    )


def _record_geo_attack_entry(
    target_map: Dict[str, Dict[str, Any]],
    ip_raw: str,
    info: Dict[str, Any],
    now_ts: Optional[float] = None,
) -> None:
    try:
        ip_norm = normalize_target_ip(str(ip_raw or "").strip())
    except ValueError:
        return
    if classify_ip_scope(ip_norm) != "WAN":
        return

    ts = float(now_ts if now_ts is not None else info.get("updated_at") or time.time())
    existing = target_map.get(ip_norm)
    cc = str(info.get("country_code") or info.get("country") or "").strip().upper()
    if cc == "UK":
        cc = "GB"
    cname = str(info.get("country_name") or "").strip()
    if not cname and cc:
        prof = get_country_profile(cc)
        if prof:
            cname = prof.name
    vec = str(info.get("vector") or "").strip()
    src = str(info.get("source") or "").strip()
    dscore = int(info.get("danger_score", 0) or 0)
    dtier = str(info.get("danger_tier") or (danger_tier_for_score(dscore) if dscore else "HIGH")).strip()
    attacks = max(1, int(info.get("attacks", 1) or 1))
    is_local = bool(info.get("is_local", False))
    is_blocked = bool(info.get("is_blocked", False))

    if existing is None:
        target_map[ip_norm] = {
            "ip": ip_norm,
            "country_code": cc,
            "country_name": cname,
            "danger_score": dscore,
            "danger_tier": dtier,
            "attacks": attacks,
            "vector": vec or "Geo-Attack Threat Feed",
            "source": src or "Geo-Attack DB",
            "org": str(info.get("org") or "").strip(),
            "asn": str(info.get("asn") or "").strip(),
            "is_local": is_local,
            "is_blocked": is_blocked,
            "updated_at": ts,
        }
    else:
        existing["attacks"] = max(int(existing.get("attacks", 1) or 1), attacks)
        existing["danger_score"] = max(int(existing.get("danger_score", 0) or 0), dscore)
        if existing["danger_score"]:
            existing["danger_tier"] = danger_tier_for_score(existing["danger_score"])
        if cc and not existing.get("country_code"):
            existing["country_code"] = cc
        if cname and not existing.get("country_name"):
            existing["country_name"] = cname
        if vec and vec not in str(existing.get("vector", "")):
            existing["vector"] = f"{existing['vector']}; {vec}" if existing.get("vector") else vec
        if src and src not in str(existing.get("source", "")):
            existing["source"] = f"{existing['source']}, {src}" if existing.get("source") else src
        if info.get("org") and not existing.get("org"):
            existing["org"] = str(info["org"]).strip()
        if info.get("asn") and not existing.get("asn"):
            existing["asn"] = str(info["asn"]).strip()
        existing["is_local"] = bool(existing.get("is_local") or is_local)
        existing["is_blocked"] = bool(existing.get("is_blocked") or is_blocked)
        existing["updated_at"] = max(float(existing.get("updated_at", 0.0) or 0.0), ts)


def _save_geo_attack_cache_unlocked() -> None:
    try:
        cache_p = _geo_attack_cache_path()
        cache_p.parent.mkdir(parents=True, exist_ok=True)
        # Keep up to 4096 highest-priority / freshest entries on disk
        entries = sorted(
            _known_geo_attack_ips.values(),
            key=lambda x: (-int(bool(x.get("is_local"))), -int(x.get("attacks", 0) or 0), -float(x.get("updated_at", 0.0) or 0.0)),
        )[:4096]
        payload = {
            "saved_at": time.time(),
            "entries": entries,
        }
        tmp_p = cache_p.with_suffix(".tmp")
        tmp_p.write_text(json.dumps(payload), encoding="utf-8")
        tmp_p.replace(cache_p)
    except Exception:
        pass


def _load_geo_attack_cache_unlocked() -> None:
    global _geo_attack_cache_loaded
    if _geo_attack_cache_loaded:
        return
    _geo_attack_cache_loaded = True
    try:
        cache_p = _geo_attack_cache_path()
        if not cache_p.is_file():
            return
        data = json.loads(cache_p.read_text(encoding="utf-8"))
        entries = data.get("entries") if isinstance(data, dict) else None
        if not isinstance(entries, list):
            return
        cutoff = time.time() - _GEO_ATTACK_CACHE_TTL_SEC
        for item in entries:
            if not isinstance(item, dict):
                continue
            ts = float(item.get("updated_at") or data.get("saved_at") or 0.0)
            if ts and ts < cutoff:
                continue
            _record_geo_attack_entry(_known_geo_attack_ips, str(item.get("ip") or ""), item, now_ts=ts or time.time())
    except Exception:
        pass


def _trim_known_geo_attack_ips_unlocked() -> None:
    """Caps _known_geo_attack_ips in memory to _GEO_ATTACK_MAX_MEM highest-priority entries."""
    if len(_known_geo_attack_ips) <= _GEO_ATTACK_MAX_MEM:
        return
    keep = sorted(
        _known_geo_attack_ips.items(),
        key=lambda kv: (
            -int(bool(kv[1].get("is_local"))),
            -int(kv[1].get("attacks", 0) or 0),
            -float(kv[1].get("updated_at", 0.0) or 0.0),
        ),
    )[:_GEO_ATTACK_MAX_MEM]
    _known_geo_attack_ips.clear()
    _known_geo_attack_ips.update(keep)


def register_geo_attack_ips(entries: Iterable[Dict[str, Any]], persist: bool = False) -> int:
    """Registers Geo-Attack IP entries into the fast thread-safe lookup index."""
    global _geo_attack_gen, _geo_attack_snapshot_cache, _feed_country_rollup_cache
    added_or_updated = 0
    now_ts = time.time()
    with _attack_report_lock:
        _load_geo_attack_cache_unlocked()
        for item in entries:
            if not isinstance(item, dict):
                continue
            ip_val = str(item.get("ip") or "").strip()
            if not ip_val:
                continue
            _record_geo_attack_entry(_known_geo_attack_ips, ip_val, item, now_ts=now_ts)
            added_or_updated += 1
        if added_or_updated > 0:
            _trim_known_geo_attack_ips_unlocked()
            _geo_attack_gen += 1
            _geo_attack_snapshot_cache = None
            _feed_country_rollup_cache = None
        if persist:
            _save_geo_attack_cache_unlocked()
    return added_or_updated


def clear_geo_attack_db_cache(remove_disk_cache: bool = True) -> None:
    """Clears in-memory (and optionally disk) Geo-Attack DB cache and report."""
    global _last_attack_report, _geo_attack_cache_loaded, _geo_attack_gen, _geo_attack_snapshot_cache, _feed_country_rollup_cache
    with _attack_report_lock:
        _last_attack_report = None
        _known_geo_attack_ips.clear()
        _geo_attack_cache_loaded = True
        _geo_attack_gen += 1
        _geo_attack_snapshot_cache = None
        _feed_country_rollup_cache = None


    if remove_disk_cache:
        try:
            cache_p = _geo_attack_cache_path()
            if cache_p.exists():
                cache_p.unlink()
        except Exception:
            pass


def get_known_geo_attack_ips() -> Dict[str, Dict[str, Any]]:
    """
    Returns {normalized_wan_ip: metadata} for every IP currently known in the
    Geo-Attack database (latest AttackOriginReport + persisted feed/attacker index).
    """
    global _geo_attack_snapshot_cache
    with _attack_report_lock:
        _load_geo_attack_cache_unlocked()
        ver = (_geo_attack_gen, id(_last_attack_report), len(_known_geo_attack_ips))
        if _geo_attack_snapshot_cache is not None and _geo_attack_snapshot_cache[0] == ver:
            return dict(_geo_attack_snapshot_cache[1])
        out: Dict[str, Dict[str, Any]] = {ip: dict(rec) for ip, rec in _known_geo_attack_ips.items()}
        rep = _last_attack_report
        if rep is not None:
            for crow in getattr(rep, "countries", []) or []:
                for ip_rec in getattr(crow, "top_ips", []) or []:
                    if not isinstance(ip_rec, dict):
                        continue
                    enriched = dict(ip_rec)
                    enriched.setdefault("country_code", getattr(crow, "country_code", ""))
                    enriched.setdefault("country_name", getattr(crow, "country_name", ""))
                    enriched.setdefault("danger_score", getattr(crow, "danger_score", 0))
                    enriched.setdefault("danger_tier", getattr(crow, "danger_tier", ""))
                    _record_geo_attack_entry(out, str(ip_rec.get("ip") or ""), enriched, now_ts=float(getattr(rep, "checked_at", time.time()) or time.time()))
        _geo_attack_snapshot_cache = (ver, out)
        return dict(out)


def lookup_geo_attack_ip(ip_str: str) -> Optional[Dict[str, Any]]:
    """Returns Geo-Attack DB entry if ip_str matches a known attacker IP, else None."""
    try:
        ip_norm = normalize_target_ip(str(ip_str or "").strip())
    except ValueError:
        return None
    if classify_ip_scope(ip_norm) != "WAN":
        return None
    with _attack_report_lock:
        _load_geo_attack_cache_unlocked()
        ver = (_geo_attack_gen, id(_last_attack_report), len(_known_geo_attack_ips))
        if _geo_attack_snapshot_cache is not None and _geo_attack_snapshot_cache[0] == ver:
            rec = _geo_attack_snapshot_cache[1].get(ip_norm)
            if rec:
                return dict(rec)
        rec = _known_geo_attack_ips.get(ip_norm)
        if rec:
            return dict(rec)
    known = get_known_geo_attack_ips()
    rec = known.get(ip_norm)
    return dict(rec) if rec else None


def sync_geo_attack_feed_db(timeout: float = 5.5) -> Tuple[int, List[str], List[str]]:
    """
    Lightweight Geo-Attack DB feed refresh (SANS DShield, Feodo C2, Blocklist.de)
    without per-IP RDAP/WHOIS scanning. Updates and persists get_known_geo_attack_ips().
    """
    feed_jobs = (
        ("DShield", lambda: _fetch_sans_dshield_attackers(timeout=timeout)),
        ("Feodo", lambda: _fetch_feodo_c2_attackers(timeout=timeout)),
        ("BlocklistSSH", lambda: _fetch_blocklist_de_feed("ssh", "SSH Brute-Force (:22)", limit=80, timeout=timeout)),
        ("BlocklistLogin", lambda: _fetch_blocklist_de_feed("bruteforcelogin", "Web Login Brute-Force", limit=60, timeout=timeout)),
        ("BlocklistBots", lambda: _fetch_blocklist_de_feed("bots", "Automated Bot Scanners", limit=80, timeout=timeout)),
    )
    feeds_ok: List[str] = []
    feeds_err: List[str] = []
    collected: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=len(feed_jobs), thread_name_prefix="geo_db_sync") as pool:
        futs = [pool.submit(fn) for _, fn in feed_jobs]
        for fut in as_completed(futs):
            try:
                fname, items, err = fut.result()
                if items:
                    feeds_ok.append(fname)
                    collected.extend(items)
                else:
                    feeds_err.append(f"{fname}: {err}")
            except Exception as exc:
                feeds_err.append(str(exc))

    if collected:
        # Fast-batch geolocate feed IPs lacking a country code (e.g. Blocklist.de lists)
        # so global threats propagate cleanly to World Map hotspots and Geo Blocker.
        missing_cc_ips = list(dict.fromkeys(
            str(it.get("ip") or "").strip()
            for it in collected
            if it.get("ip") and not str(it.get("country") or "").strip()
        ))
        if missing_cc_ips:
            try:
                geo_resolved = geolocate_ips_batch(
                    missing_cc_ips,
                    allow_network=True,
                    deep_fallback=False,
                    max_network_queries=120,
                )
                for it in collected:
                    ip_s = str(it.get("ip") or "").strip()
                    if not str(it.get("country") or "").strip() and ip_s in geo_resolved:
                        gr = geo_resolved[ip_s]
                        if gr and gr.success and gr.country_code and gr.country_code != "LOCAL":
                            it["country"] = gr.country_code
                            if gr.country_name and not it.get("country_name"):
                                it["country_name"] = gr.country_name
                            if gr.org_name and not it.get("org"):
                                it["org"] = gr.org_name
                            if gr.asn and not it.get("asn"):
                                it["asn"] = gr.asn
            except Exception:
                pass
        register_geo_attack_ips(collected, persist=True)
    return len(collected), feeds_ok, feeds_err


def _fetch_sans_dshield_attackers(timeout: float = 6.5) -> Tuple[str, List[Dict[str, Any]], str]:
    """Queries SANS ISC DShield global sensor attack telemetry."""
    headers = {
        "User-Agent": "CrazyAlchemy27Gibson3D/1.0 (SecurityTelemetry; contact=security@vitorius.local)",
        "Accept": "application/json",
    }
    urls = (
        ("SANS DShield /sources/attacks", "https://isc.sans.edu/api/sources/attacks/90?json"),
        ("SANS DShield /topips", "https://isc.sans.edu/api/topips/records/60?json"),
    )
    last_err = ""
    for feed_name, url in urls:
        try:
            req = urllib.request.Request(url, headers=headers)
            with _urlopen(req, timeout=timeout) as resp:
                raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
            data = json.loads(raw)
            if not isinstance(data, list):
                continue
            out: List[Dict[str, Any]] = []
            for row in data:
                if not isinstance(row, dict):
                    continue
                ip_raw = row.get("ip") or row.get("source")
                if not ip_raw:
                    continue
                try:
                    ip_norm = normalize_target_ip(str(ip_raw))
                except ValueError:
                    continue
                attacks_cnt = int(row.get("attacks") or row.get("reports") or row.get("count") or 1)
                targets_cnt = int(row.get("targets") or 1)
                out.append({
                    "ip": ip_norm,
                    "attacks": max(1, attacks_cnt),
                    "targets": max(1, targets_cnt),
                    "country": str(row.get("country") or row.get("ascountry") or "").strip().upper(),
                    "vector": "Global Sensor Nets (DShield)",
                    "source": "SANS ISC DShield",
                })
            if out:
                return feed_name, out, ""
        except Exception as exc:
            last_err = str(exc)
    return "SANS ISC DShield", [], last_err or "No data returned"


def _fetch_feodo_c2_attackers(timeout: float = 6.5) -> Tuple[str, List[Dict[str, Any]], str]:
    """Queries Abuse.ch Feodo Tracker active botnet C2 IP blocklist."""
    url = "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json"
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT, "Accept": "application/json"})
    try:
        with _urlopen(req, timeout=timeout) as resp:
            raw = resp.read(1024 * 1024).decode("utf-8", errors="replace")
        data = json.loads(raw)
        if not isinstance(data, list):
            return "Abuse.ch Feodo Tracker", [], "Unexpected JSON payload"
        out: List[Dict[str, Any]] = []
        for row in data[:120]:
            if not isinstance(row, dict):
                continue
            ip_raw = row.get("ip_address")
            if not ip_raw:
                continue
            try:
                ip_norm = normalize_target_ip(str(ip_raw))
            except ValueError:
                continue
            malware = str(row.get("malware") or "Botnet C2").strip()
            port = row.get("port") or 443
            out.append({
                "ip": ip_norm,
                "attacks": 250 if str(row.get("status") or "").lower() == "online" else 120,
                "targets": 1,
                "country": str(row.get("country") or "").strip().upper(),
                "org": str(row.get("as_name") or "").strip(),
                "asn": f"AS{row.get('as_number')}" if row.get("as_number") else "",
                "vector": f"Botnet C2 ({malware} :{port})",
                "source": "Abuse.ch Feodo",
            })
        return "Abuse.ch Feodo Tracker", out, ""
    except Exception as exc:
        return "Abuse.ch Feodo Tracker", [], str(exc)


def _fetch_blocklist_de_feed(sublist: str, vector_label: str, limit: int = 35, timeout: float = 5.5) -> Tuple[str, List[Dict[str, Any]], str]:
    """Queries Blocklist.de Fail2Ban attack feeds (ssh, bruteforcelogin, bots)."""
    url = f"https://lists.blocklist.de/lists/{sublist}.txt"
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
    try:
        with _urlopen(req, timeout=timeout) as resp:
            raw = resp.read(512 * 1024).decode("utf-8", errors="replace")
        out: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for line in raw.splitlines():
            cand = line.strip()
            if not cand or cand.startswith("#"):
                continue
            try:
                ip_norm = normalize_target_ip(cand)
            except ValueError:
                continue
            if ip_norm in seen or classify_ip_scope(ip_norm) != "WAN":
                continue
            seen.add(ip_norm)
            out.append({
                "ip": ip_norm,
                "attacks": 80,
                "targets": 1,
                "country": "",
                "vector": vector_label,
                "source": f"Blocklist.de/{sublist}",
            })
            if len(out) >= limit:
                break
        return f"Blocklist.de ({sublist})", out, ""
    except Exception as exc:
        return f"Blocklist.de ({sublist})", [], str(exc)


def _ip_matches_network_filter(ip_str: str, custom_net: Optional[ipaddress._BaseNetwork], filter_text: str) -> bool:
    if custom_net is not None:
        try:
            return ipaddress.ip_address(ip_str) in custom_net
        except ValueError:
            return False
    if filter_text:
        return filter_text in ip_str.lower()
    return True


def check_attack_origins_to_known_networks(
    target_scope: str = "ALL",
    custom_filter: str = "",
    snapshot: Any = None,
    honeypot_mgr: Any = None,
    fw_core: Any = None,
    fw_logger: Any = None,
    deep_mode: bool = True,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> AttackOriginReport:
    """
    Multi-source "try harder" analyzer determining which geolocations originate the most
    attacks to known networks (this host's subnets/shields + global sensor/honeypot networks).

    `target_scope`:
      - "ALL"        : Local Known Networks + Global Sensor/C2/BruteForce Feeds
      - "LOCAL"      : Local Host NICs, Subnets, TrapNet, MirageNet, Beacons, Firewall Blocks
      - "SSH_RDP"    : Remote Access Brute-Force (:22, :23, :3389, :5900)
      - "BOTNET_C2"  : Botnet C2 & Malware Infrastructure (Feodo, Beacons, Bots)
      - "BRUTEFORCE" : Web / Login / Scanner Brute-Force Networks
      - "CUSTOM"     : Match custom CIDR / IP / Country / Vector filter
    """
    global _last_attack_report

    def _prog(msg: str):
        if progress_cb:
            try:
                progress_cb(msg)
            except Exception:
                pass

    scope_norm = str(target_scope or "ALL").upper().strip()
    flt_raw = str(custom_filter or "").strip()
    custom_net = None
    if flt_raw:
        try:
            custom_net = ipaddress.ip_network(flt_raw, strict=False)
        except ValueError:
            custom_net = None

    known_networks_checked: List[str] = []
    local_subnets: List[ipaddress._BaseNetwork] = []
    if snapshot is not None:
        for nic in getattr(snapshot, "interfaces", []) or []:
            ip_val = str(nic.get("ip") or nic.get("address") or "").strip()
            name_val = str(nic.get("name") or "NIC").strip()
            if ip_val:
                known_networks_checked.append(f"{name_val} ({ip_val})")
                try:
                    addr = ipaddress.ip_address(ip_val)
                    if isinstance(addr, ipaddress.IPv4Address) and not addr.is_loopback:
                        local_subnets.append(ipaddress.ip_network(f"{addr}/24", strict=False))
                except ValueError:
                    pass
    if not known_networks_checked:
        known_networks_checked.append("Local Host Protected Perimeter")

    raw_events: List[Dict[str, Any]] = []
    feeds_succeeded: List[str] = ["Local Host Shields & Telemetry"]
    feeds_failed: List[str] = []

    _prog("Stage 1/4: Inspecting local known networks, TrapNet, MirageNet, Beacons & Firewall logs...")

    # ── Stage 1: Local Host & Known Network Telemetry ────────────────────
    if snapshot is not None:
        for n in getattr(snapshot, "nodes", []) or []:
            if getattr(n, "kind", "") != "remote_host":
                continue
            md = getattr(n, "metadata", {}) or {}
            ip = str(md.get("ip") or getattr(n, "label", "")).strip()
            if not ip or classify_ip_scope(ip) != "WAN":
                continue
            is_attack = bool(
                getattr(n, "risk_score", 0.0) >= 0.55
                or md.get("is_blocked")
                or md.get("beacon")
                or md.get("trap_events")
                or md.get("canary_poison")
                or md.get("mirage_sessions")
                or md.get("appprint_anomalies")
            )
            if not is_attack:
                continue
            ports = [int(p) for p in (md.get("ports") or []) if p]
            vec_parts: List[str] = []
            if md.get("trap_events"):
                vec_parts.append(f"TrapNet ({len(md['trap_events'])} hits)")
            if md.get("mirage_sessions"):
                vec_parts.append(f"MirageNet Shell ({len(md['mirage_sessions'])})")
            if md.get("canary_poison"):
                vec_parts.append("CanaryPoison Exfil")
            if md.get("beacon"):
                vec_parts.append("C2 Beacon")
            if md.get("is_blocked"):
                vec_parts.append("Firewall Blocked")
            if not vec_parts:
                vec_parts.append("Hostile WAN Flow")

            raw_events.append({
                "ip": ip,
                "attacks": max(1, int(md.get("hit_count", 1) or 1)) * 10,
                "targets": 1,
                "country": str(md.get("country") or "").strip().upper(),
                "org": str(md.get("org_name") or "").strip(),
                "asn": str(md.get("asn") or "").strip(),
                "ports": ports,
                "vector": "Local Host: " + " + ".join(vec_parts),
                "source": "Local Host Telemetry",
                "is_local": True,
                "is_blocked": bool(md.get("is_blocked")),
            })

    if honeypot_mgr is not None:
        try:
            for tev in (honeypot_mgr.get_recent_events(limit=80) if hasattr(honeypot_mgr, "get_recent_events") else []):
                sip = str(tev.get("source_ip") or "").strip()
                if sip and sip != "LOCAL_PROCESS_TRIPWIRE":
                    try:
                        sip_norm = normalize_target_ip(sip)
                    except ValueError:
                        continue
                    if classify_ip_scope(sip_norm) == "WAN":
                        tp = int(tev.get("trap_port", 0) or 0)
                        raw_events.append({
                            "ip": sip_norm,
                            "attacks": 25,
                            "targets": 1,
                            "country": "",
                            "ports": [tp] if tp else [],
                            "vector": f"Local TrapNet :{tp} ({tev.get('attack_type') or 'Probe'})",
                            "source": "TrapNet Decoy",
                            "is_local": True,
                        })
        except Exception:
            pass
        if hasattr(honeypot_mgr, "miragenet"):
            try:
                for ma in honeypot_mgr.miragenet.get_deanonymized_attackers(limit=50) or []:
                    aip = str(ma.get("attacker_ip") or "").strip()
                    if aip:
                        raw_events.append({
                            "ip": aip,
                            "attacks": 40,
                            "targets": 1,
                            "country": _extract_country_from_text(str(ma.get("geolocation") or "")),
                            "org": str(ma.get("isp_organization") or "").strip(),
                            "vector": f"Local CanaryPoison ({ma.get('token_name') or 'Token'})",
                            "source": "MirageNet CanaryPoison",
                            "is_local": True,
                        })
                for ms in honeypot_mgr.miragenet.get_shell_sessions(limit=50) or []:
                    ms_ip = str(ms.get("remote_ip") or "").strip()
                    if ms_ip:
                        try:
                            ms_norm = normalize_target_ip(ms_ip)
                        except ValueError:
                            continue
                        if classify_ip_scope(ms_norm) == "WAN":
                            ms_port = int(ms.get("remote_port", 22) or 22)
                            raw_events.append({
                                "ip": ms_norm,
                                "attacks": 35,
                                "targets": 1,
                                "country": "",
                                "ports": [ms_port],
                                "vector": f"Local MirageNet Shell :{ms_port}",
                                "source": "MirageNet TuringHoneypot",
                                "is_local": True,
                            })
            except Exception:
                pass

    # Include individually blocked WAN IPs from Windows Firewall rules
    if fw_core is not None and hasattr(fw_core, "list_vitorius_rules"):
        try:
            for r in fw_core.list_vitorius_rules() or []:
                rn = str(r.get("name", "") or "")
                if not rn.startswith("VitoriusFW_Block_IP_") or not r.get("enabled", True):
                    continue
                rip_raw = str(r.get("remote_ip", "") or "")
                for tok in rip_raw.split(","):
                    t = tok.strip()
                    if not t or "/" in t or t.lower() in ("any", "*"):
                        continue
                    try:
                        ip_n = normalize_target_ip(t)
                        if classify_ip_scope(ip_n) == "WAN":
                            raw_events.append({
                                "ip": ip_n,
                                "attacks": 15,
                                "targets": 1,
                                "country": "",
                                "vector": "Firewall Blocked IP",
                                "source": "Windows Firewall Blocklist",
                                "is_local": True,
                                "is_blocked": True,
                            })
                    except ValueError:
                        pass
        except Exception:
            pass

    # Also parse recent blocked IP events from FirewallLogger if available
    if fw_logger is not None and hasattr(fw_logger, "get_recent_events"):
        try:
            for ev in fw_logger.get_recent_events(limit=120) or []:
                sev = str(ev.get("severity") or "").lower()
                msg = str(ev.get("message") or "")
                if sev not in ("warning", "critical"):
                    continue
                for ip_m in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", msg):
                    try:
                        ip_n = normalize_target_ip(ip_m)
                        if classify_ip_scope(ip_n) == "WAN":
                            raw_events.append({
                                "ip": ip_n,
                                "attacks": 12,
                                "targets": 1,
                                "country": "",
                                "vector": "Local Security Log Event",
                                "source": "Firewall Log",
                                "is_local": True,
                            })
                    except ValueError:
                        pass
        except Exception:
            pass

    # ── Stage 2: Query Multi-Source Global Known-Network Attack Feeds ────
    if scope_norm != "LOCAL":
        _prog("Stage 2/4: Querying SANS ISC DShield, Abuse.ch Feodo Tracker & Blocklist.de...")
        feed_jobs: List[Tuple[str, Callable[..., Tuple[str, List[Dict[str, Any]], str]]]] = []
        if scope_norm in ("ALL", "CUSTOM", "SSH_RDP", "BRUTEFORCE"):
            feed_jobs.append(("DShield", _fetch_sans_dshield_attackers))
        if scope_norm in ("ALL", "CUSTOM", "BOTNET_C2"):
            feed_jobs.append(("Feodo", _fetch_feodo_c2_attackers))
        if scope_norm in ("ALL", "CUSTOM", "SSH_RDP"):
            feed_jobs.append(("BlocklistSSH", lambda: _fetch_blocklist_de_feed("ssh", "SSH Brute-Force (:22)", limit=40)))
        if scope_norm in ("ALL", "CUSTOM", "BRUTEFORCE"):
            feed_jobs.append(("BlocklistLogin", lambda: _fetch_blocklist_de_feed("bruteforcelogin", "Web Login Brute-Force", limit=35)))
        if scope_norm in ("ALL", "CUSTOM", "BOTNET_C2"):
            feed_jobs.append(("BlocklistBots", lambda: _fetch_blocklist_de_feed("bots", "Automated Bot Scanners", limit=35)))

        known_networks_checked.extend([
            "SANS ISC Global Sensor Nets",
            "Abuse.ch Feodo C2 Monitors",
            "Blocklist.de SSH/HTTP/Bot Honeypots",
        ])

        with ThreadPoolExecutor(max_workers=len(feed_jobs) or 1, thread_name_prefix="attack_feeds") as pool:
            futs = [pool.submit(fn) for _, fn in feed_jobs]
            for fut in as_completed(futs):
                try:
                    fname, items, err = fut.result()
                    if items:
                        feeds_succeeded.append(fname)
                        raw_events.extend(items)
                    else:
                        feeds_failed.append(f"{fname}: {err}")
                except Exception as exc:
                    feeds_failed.append(f"Feed worker: {exc}")

    # Filter events if scope is specialized (SSH_RDP / BOTNET_C2 / BRUTEFORCE / CUSTOM)
    filtered_events: List[Dict[str, Any]] = []
    flt_low = flt_raw.lower()
    for ev in raw_events:
        ip_s = str(ev.get("ip") or "")
        vec_low = str(ev.get("vector") or "").lower()
        ports = ev.get("ports") or []
        if scope_norm == "SSH_RDP":
            if not (any(p in (22, 23, 3389, 5900) for p in ports) or "ssh" in vec_low or "rdp" in vec_low or "dshield" in vec_low or "trapnet" in vec_low):
                continue
        elif scope_norm == "BOTNET_C2":
            if not ("c2" in vec_low or "bot" in vec_low or "feodo" in vec_low or "beacon" in vec_low):
                continue
        elif scope_norm == "BRUTEFORCE":
            if not ("brute" in vec_low or "login" in vec_low or "dshield" in vec_low or "trapnet" in vec_low):
                continue
        if custom_net is not None:
            # Match either attacking IP in CIDR OR local subnet match if user entered local subnet
            is_local_net = any(
                custom_net.overlaps(ls) for ls in local_subnets
            ) if local_subnets else False
            if is_local_net:
                if not ev.get("is_local"):
                    continue
            elif not _ip_matches_network_filter(ip_s, custom_net, flt_low):
                continue
        elif flt_low:
            blob = f"{ip_s} {vec_low} {ev.get('country', '')} {ev.get('org', '')}".lower()
            if flt_low not in blob:
                continue
        filtered_events.append(ev)

    # ── Stage 3: Deep Batch GeoIP + RDAP/WHOIS Fallback ("Try Harder") ──
    unique_ips = list(dict.fromkeys(str(ev["ip"]) for ev in filtered_events if ev.get("ip")))
    known_cc_ips: Set[str] = set()
    for ev in filtered_events:
        cc_ev = str(ev.get("country") or "").strip().upper()
        if cc_ev and get_country_profile(cc_ev) is not None:
            known_cc_ips.add(str(ev["ip"]))
    ips_needing_geo = [ip for ip in unique_ips if ip not in known_cc_ips]
    _prog(f"Stage 3/4: Geolocating {len(ips_needing_geo)} attacking IPs ({len(unique_ips)} total, GeoJS batch + RDAP/WHOIS fallback)...")
    geo_map = geolocate_ips_batch(
        ips_needing_geo,
        allow_network=(scope_norm != "LOCAL"),
        deep_fallback=deep_mode,
        max_network_queries=200 if deep_mode else 60,
    )

    # ── Stage 4: Aggregate by Geolocation & Correlate Blocked State ─────
    _prog("Stage 4/4: Ranking geolocations by attack density & targeted known networks...")
    by_cc: Dict[str, Dict[str, Any]] = {}
    geolocated_ips: Set[str] = set()
    ip_blocked_cache: Dict[str, bool] = {}
    has_is_ip_blocked = fw_core is not None and hasattr(fw_core, "is_ip_blocked")

    for ev in filtered_events:
        ip_s = str(ev["ip"])
        g_res = geo_map.get(ip_s)
        cc = str(ev.get("country") or "").strip().upper()
        if not cc and g_res and g_res.success:
            cc = g_res.country_code
        if cc == "UK":
            cc = "GB"
        prof = get_country_profile(cc)
        if not prof:
            continue

        geolocated_ips.add(ip_s)
        bucket = by_cc.setdefault(
            prof.code,
            {
                "prof": prof,
                "total_attacks": 0,
                "local_hits": 0,
                "global_hits": 0,
                "vectors": set(),
                "sources": set(),
                "ips": {},  # ip -> dict
            },
        )
        atk_cnt = int(ev.get("attacks", 1) or 1)
        bucket["total_attacks"] += atk_cnt
        if ev.get("is_local"):
            bucket["local_hits"] += atk_cnt
        else:
            bucket["global_hits"] += atk_cnt
        if ev.get("vector"):
            bucket["vectors"].add(str(ev["vector"]))
        if ev.get("source"):
            bucket["sources"].add(str(ev["source"]))

        ip_rec = bucket["ips"].setdefault(
            ip_s,
            {
                "ip": ip_s,
                "attacks": 0,
                "vector": str(ev.get("vector") or ""),
                "source": str(ev.get("source") or ""),
                "org": str(ev.get("org") or (g_res.org_name if g_res else "") or ""),
                "asn": str(ev.get("asn") or (g_res.asn if g_res else "") or ""),
                "city": str((g_res.city if g_res else "") or ""),
                "is_local": bool(ev.get("is_local")),
                "is_blocked": bool(ev.get("is_blocked")),
            },
        )
        ip_rec["attacks"] += atk_cnt
        if ev.get("is_local"):
            ip_rec["is_local"] = True
        if not ip_rec["is_blocked"] and has_is_ip_blocked:
            blk_val = ip_blocked_cache.get(ip_s)
            if blk_val is None:
                try:
                    blk_val = bool(fw_core.is_ip_blocked(ip_s))
                except Exception:
                    blk_val = False
                ip_blocked_cache[ip_s] = blk_val
            if blk_val:
                ip_rec["is_blocked"] = True

    country_rows: List[AttackOriginCountryRow] = []
    for cc, b in by_cc.items():
        prof = b["prof"]
        ip_list = sorted(b["ips"].values(), key=lambda x: (-int(x["is_local"]), -int(x["attacks"]), x["ip"]))
        local_boost = min(22, len([x for x in ip_list if x["is_local"]]) * 6 + min(10, b["local_hits"]))
        global_boost = min(14, len(ip_list) * 2 + (5 if b["global_hits"] >= 500 else 2))
        dyn = int(min(100, prof.baseline_risk + local_boost + global_boost))
        country_rows.append(
            AttackOriginCountryRow(
                country_code=cc,
                country_name=prof.name,
                region=prof.region,
                lat=prof.lat,
                lon=prof.lon,
                total_attacks=b["total_attacks"],
                unique_attacker_ips=len(ip_list),
                local_hits=b["local_hits"],
                global_hits=b["global_hits"],
                danger_score=dyn,
                danger_tier=danger_tier_for_score(dyn),
                targeted_networks=sorted(b["vectors"])[:6],
                sources_matched=sorted(b["sources"]),
                top_ips=ip_list[:50],
            )
        )

    country_rows.sort(
        key=lambda r: (
            -r.local_hits,
            -r.total_attacks,
            -r.unique_attacker_ips,
            -r.danger_score,
            r.country_name,
        )
    )

    mode = "Live Multi-Feed + Local Telemetry" if len(feeds_succeeded) > 1 else (
        "Local Host Telemetry Only" if scope_norm == "LOCAL" else "Offline / Local Telemetry (Live Feeds Unreachable)"
    )
    notes = ""
    if not country_rows and scope_norm != "LOCAL" and feeds_failed:
        notes = "External threat feeds unreachable and no hostile WAN attacks observed on host."
    elif not country_rows:
        notes = "No matching attacks detected for the selected known network filter."

    report = AttackOriginReport(
        checked_at=time.time(),
        target_scope=scope_norm,
        custom_filter=flt_raw,
        mode=mode,
        total_attacks=sum(r.total_attacks for r in country_rows),
        total_ips_analyzed=len(unique_ips),
        total_ips_geolocated=len(geolocated_ips),
        feeds_succeeded=feeds_succeeded,
        feeds_failed=feeds_failed,
        known_networks_checked=known_networks_checked,
        countries=country_rows,
        notes=notes,
    )
    now_rep = report.checked_at
    with _attack_report_lock:
        global _geo_attack_gen
        _load_geo_attack_cache_unlocked()
        _last_attack_report = report
        _geo_attack_gen += 1
        for crow in country_rows:
            cc_b = by_cc.get(crow.country_code, {})
            cc_ip_vals = list(cc_b.get("ips", {}).values()) if isinstance(cc_b, dict) else []
            for ip_rec in (cc_ip_vals or crow.top_ips):
                enriched = dict(ip_rec)
                enriched["country_code"] = crow.country_code
                enriched["country_name"] = crow.country_name
                enriched["danger_score"] = crow.danger_score
                enriched["danger_tier"] = crow.danger_tier
                _record_geo_attack_entry(_known_geo_attack_ips, str(ip_rec.get("ip") or ""), enriched, now_ts=now_rep)
        for ev in filtered_events:
            ip_s = str(ev.get("ip") or "").strip()
            if ip_s and ip_s not in _known_geo_attack_ips:
                cc_ev = str(ev.get("country") or "").strip().upper()
                prof_ev = get_country_profile(cc_ev) if cc_ev else None
                _record_geo_attack_entry(
                    _known_geo_attack_ips,
                    ip_s,
                    {
                        "ip": ip_s,
                        "country_code": cc_ev,
                        "country_name": prof_ev.name if prof_ev else "",
                        "danger_score": prof_ev.baseline_risk if prof_ev else 70,
                        "danger_tier": danger_tier_for_score(prof_ev.baseline_risk) if prof_ev else "HIGH",
                        "attacks": int(ev.get("attacks", 1) or 1),
                        "vector": str(ev.get("vector") or ""),
                        "source": str(ev.get("source") or ""),
                        "org": str(ev.get("org") or ""),
                        "asn": str(ev.get("asn") or ""),
                        "is_local": bool(ev.get("is_local")),
                        "is_blocked": bool(ev.get("is_blocked")),
                    },
                    now_ts=now_rep,
                )
        _save_geo_attack_cache_unlocked()
    return report
