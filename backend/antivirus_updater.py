"""
Crazy Alchemy Antivirus - Online Incremental & Full Signature Updater
Fetches malware hash signatures from Abuse.ch threat repositories (MalwareBazaar, ThreatFox, URLhaus)
and dynamically discovered high-speed community mirrors using full streaming ingestion (never truncated
to small byte chunks) and ETag/Git-SHA incremental state tracking.
Supports scheduled auto-updating every 2, 5, 12, or 24 hours.
"""

import os
import sys
import csv
import io
import gzip
import zlib
import codecs
import email.utils
import hashlib
import re
import socket
import ssl
import http.client
from concurrent.futures import ThreadPoolExecutor, as_completed, wait as _futures_wait
import ipaddress
import subprocess
import sqlite3
import tempfile
import zipfile
import json
import logging
import time
import threading
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from typing import Dict, Any, Tuple, Optional, List, Set, Iterator, Callable
from backend.time_utils import local_now_iso

logger = logging.getLogger('vitorius.win.updater')

# Free API endpoints, bulk exports and community threat intelligence mirrors
MALWAREBAZAAR_RECENT_API = "https://mb-api.abuse.ch/api/v1/"
MALWAREBAZAAR_EXPORT_RECENT_URL = "https://mb-api.abuse.ch/v2/files/exports/{api_key}/recent.csv"
MALWAREBAZAAR_EXPORT_FULL_URL = "https://mb-api.abuse.ch/v2/files/exports/{api_key}/full.csv.zip"
THREATFOX_EXPORT_RECENT_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{api_key}/recent.csv"
THREATFOX_EXPORT_FULL_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{api_key}/full.csv.zip"
THREATFOX_IOCS_API = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_PAYLOADS_API = "https://urlhaus-api.abuse.ch/v1/payloads/recent/"
URLHAUS_MIRROR_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/sources/urlhaus.abuse.ch.sha256.txt"
MALWAREBAZAAR_MIRROR_RECENT_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/sources/bazaar.abuse.ch.sha256.txt"
COMMUNITY_SHA256_FEED_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt"
COMMUNITY_SHA256_FEED_PART2_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt"

GITHUB_MALICIOUS_HASH_TREE_API = "https://api.github.com/repos/romainmarcoux/malicious-hash/git/trees/main?recursive=1"
GITHUB_MALICIOUS_HASH_RAW_BASE = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/"

_USER_AGENT = "CrazyAlchemy27-AV/1.0 (Windows 11 x64)"
_HEX_CHARS = frozenset("0123456789abcdef")
_GENERIC_FAMILIES = frozenset({"", "Trojan.Generic", "Malware", "Malware.Payload", "Generic", "Generic.Malware", "Malware.Generic"})
_RETRYABLE_HTTP_CODES = frozenset({408, 425, 429, 500, 502, 503, 504})
_SSL_CTX_LOCK = threading.Lock()
_CACHED_SSL_CTX: Optional[ssl.SSLContext] = None
_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9.\-:]+$")
_WINERROR_10013_RE = re.compile(r"\b(?:WinError\s+10013|WSAEACCES)\b", re.IGNORECASE)
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.IGNORECASE)
_FULL_EXPORT_RESUME_MAX_AGE_SEC = 86400.0
_FULL_EXPORT_MAX_RESUMES = 32
_FULL_EXPORT_META_SAVE_INTERVAL_BYTES = 4 * 1024 * 1024
_FULL_EXPORT_DEFAULT_WORKERS = 32
_FULL_EXPORT_MIN_INITIAL_WORKERS = 16
_FULL_EXPORT_MAX_WORKERS_CAP = 64
_FULL_EXPORT_CHUNK_SIZE = 2 * 1024 * 1024
_FULL_EXPORT_LARGE_CHUNK_SIZE = 4 * 1024 * 1024
_FULL_EXPORT_PROBE_BYTES = 65536
_FULL_EXPORT_CHUNK_MAX_RETRIES = 5
_FULL_EXPORT_RAMP_CHUNKS_PER_STEP = 4
_FULL_EXPORT_RAMP_STEP = 4
_COMMUNITY_DEFAULT_WORKERS = 24
_MAX_REDIRECTS = 8
_SENSITIVE_HEADERS = frozenset({"auth-key", "api-key", "authorization"})


def _get_download_worker_count(default: int = _FULL_EXPORT_DEFAULT_WORKERS) -> int:
    """Returns configured parallel download worker count (env-overridable, clamped 1..64)."""
    raw = os.environ.get("CRAZYALCHEMY_DOWNLOAD_THREADS", "").strip()
    if raw:
        try:
            val = int(raw)
            return max(1, min(_FULL_EXPORT_MAX_WORKERS_CAP, val))
        except ValueError:
            pass
    return max(1, min(_FULL_EXPORT_MAX_WORKERS_CAP, int(default)))


def _get_community_worker_count() -> int:
    return min(_COMMUNITY_DEFAULT_WORKERS, _get_download_worker_count(_COMMUNITY_DEFAULT_WORKERS))


def _merge_ranges(ranges: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Merges overlapping or adjacent half-open [start, end) byte intervals."""
    valid = sorted((int(s), int(e)) for s, e in ranges if int(e) > int(s) and int(s) >= 0)
    if not valid:
        return []
    merged: List[Tuple[int, int]] = [valid[0]]
    for s, e in valid[1:]:
        ps, pe = merged[-1]
        if s <= pe:
            if e > pe:
                merged[-1] = (ps, e)
        else:
            merged.append((s, e))
    return merged


def _total_covered_bytes(ranges: List[Tuple[int, int]]) -> int:
    return sum(e - s for s, e in _merge_ranges(ranges))


def _missing_ranges(total: int, completed: List[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """Returns sorted half-open [start, end) byte gaps inside [0, total)."""
    if total <= 0:
        return []
    gaps: List[Tuple[int, int]] = []
    cursor = 0
    for s, e in _merge_ranges(completed):
        if s >= total:
            break
        if s > cursor:
            gaps.append((cursor, min(s, total)))
        if e > cursor:
            cursor = min(e, total)
    if cursor < total:
        gaps.append((cursor, total))
    return gaps


def _split_ranges(gaps: List[Tuple[int, int]], chunk_size: int) -> List[Tuple[int, int]]:
    """Splits [start, end) gaps into bounded segments of at most chunk_size bytes."""
    step = max(65536, int(chunk_size))
    out: List[Tuple[int, int]] = []
    for s, e in gaps:
        pos = s
        while pos < e:
            nxt = min(e, pos + step)
            out.append((pos, nxt))
            pos = nxt
    return out


def _choose_export_chunk_size(remaining_bytes: int, expected_total: int, max_workers: int) -> int:
    """Chooses segment size balancing high parallelism with minimal HTTP request overhead."""
    if remaining_bytes <= 0:
        return _FULL_EXPORT_CHUNK_SIZE
    if remaining_bytes <= 16 * 1024 * 1024:
        target = max(1, min(max_workers, 16))
        return max(262144, min(_FULL_EXPORT_CHUNK_SIZE, (remaining_bytes + target - 1) // target))
    if expected_total >= 512 * 1024 * 1024:
        return _FULL_EXPORT_LARGE_CHUNK_SIZE
    return _FULL_EXPORT_CHUNK_SIZE


def _should_use_system_proxy(url: str) -> bool:
    """Returns True if an environment/OS HTTP(S) proxy applies to the given URL."""
    try:
        parsed = urllib.parse.urlparse(url)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname or ""
        if not host or scheme not in ("http", "https"):
            return False
        proxies = urllib.request.getproxies() or {}
        if scheme not in proxies and "all" not in proxies:
            return False
        if urllib.request.proxy_bypass(host):
            return False
        return True
    except Exception:
        return False


def _strip_sensitive_headers(headers: Dict[str, str]) -> Dict[str, str]:
    return {k: v for k, v in headers.items() if k.lower() not in _SENSITIVE_HEADERS}


def _close_thread_conns(conn_map: Dict[Tuple[str, str], http.client.HTTPConnection]) -> None:
    for conn in list(conn_map.values()):
        try:
            conn.close()
        except Exception:
            pass
    conn_map.clear()


def _open_keepalive_request(
    url: str,
    method: str,
    headers: Dict[str, str],
    timeout: float,
    conn_map: Optional[Dict[Tuple[str, str], http.client.HTTPConnection]] = None,
    orig_host: Optional[str] = None,
):
    """
    Executes an HTTP/HTTPS request using persistent per-thread keep-alive sockets (with Windows CA
    store verification and cross-host Auth-Key stripping on redirects). Falls back to
    urlopen_with_windows_ca when a system proxy applies.
    Returns (status, hdrs_dict_lower, final_url, final_send_auth, body_obj, close_fn).
    """
    cur_url = url
    cur_headers = dict(headers or {})
    parsed_initial = urllib.parse.urlparse(url)
    base_host = (orig_host or parsed_initial.hostname or "").lower()
    if (parsed_initial.hostname or "").lower() != base_host:
        cur_headers = _strip_sensitive_headers(cur_headers)

    for _hop in range(_MAX_REDIRECTS + 1):
        parsed = urllib.parse.urlparse(cur_url)
        scheme = (parsed.scheme or "").lower()
        host = parsed.hostname or ""
        if scheme not in ("http", "https") or not host:
            raise ValueError(f"Unsupported URL scheme or host: {scheme!r}")
        if (host.lower() != base_host):
            cur_headers = _strip_sensitive_headers(cur_headers)

        if _should_use_system_proxy(cur_url):
            req = urllib.request.Request(cur_url, headers=cur_headers, method=method)
            try:
                resp = urlopen_with_windows_ca(req, timeout=int(max(5, round(timeout))))
                status = int(getattr(resp, "status", 200) or 200)
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                final_url = resp.geturl() or cur_url
                final_host = (urllib.parse.urlparse(final_url).hostname or "").lower()
                return status, hdrs, final_url, (final_host == base_host), resp, (lambda force_close_conn=False, _r=resp: _r.close())
            except urllib.error.HTTPError as he:
                status = int(he.code)
                hdrs = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
                final_url = he.geturl() or cur_url
                final_host = (urllib.parse.urlparse(final_url).hostname or "").lower()
                return status, hdrs, final_url, (final_host == base_host), he, (lambda force_close_conn=False, _h=he: _h.close())

        port = parsed.port or (443 if scheme == "https" else 80)
        netloc_key = (scheme, parsed.netloc.lower())
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"

        req_hdrs = dict(cur_headers)
        has_conn_hdr = any(k.lower() == "connection" for k in req_hdrs)
        if not has_conn_hdr:
            req_hdrs["Connection"] = "keep-alive"

        resp = None
        conn = None
        reused = False
        aia_warmed = False
        for attempt in range(2):
            conn = conn_map.get(netloc_key) if conn_map is not None else None
            reused = conn is not None
            if conn is None:
                if scheme == "https":
                    conn = http.client.HTTPSConnection(
                        host, port=port, timeout=timeout, context=build_windows_ssl_context()
                    )
                else:
                    conn = http.client.HTTPConnection(host, port=port, timeout=timeout)
                if conn_map is not None:
                    conn_map[netloc_key] = conn
            else:
                conn.timeout = timeout
                if getattr(conn, "sock", None) is not None:
                    try:
                        conn.sock.settimeout(timeout)
                    except OSError:
                        pass

            try:
                conn.request(method, path, headers=req_hdrs)
                resp = conn.getresponse()
                break
            except (http.client.HTTPException, OSError, ssl.SSLError) as err:
                try:
                    conn.close()
                except Exception:
                    pass
                if conn_map is not None and conn_map.get(netloc_key) is conn:
                    conn_map.pop(netloc_key, None)
                if sys.platform == "win32" and not aia_warmed and "CERTIFICATE_VERIFY_FAILED" in str(err):
                    aia_warmed = True
                    _warm_windows_aia_origin(cur_url)
                    build_windows_ssl_context(force_refresh=True)
                    continue
                if reused and attempt == 0:
                    continue
                raise

        if resp is None:
            raise IOError("Failed to obtain HTTP response")

        status = int(resp.status)
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn_token = hdrs.get("connection", "").lower()

        if status in (301, 302, 303, 307, 308):
            location = hdrs.get("location")
            try:
                resp.read(4096)
                resp.close()
            except Exception:
                pass
            if "close" in conn_token or conn_map is None:
                try:
                    conn.close()
                except Exception:
                    pass
                if conn_map is not None and conn_map.get(netloc_key) is conn:
                    conn_map.pop(netloc_key, None)
            if not location:
                raise IOError(f"HTTP {status} redirect missing Location header")
            next_url = urllib.parse.urljoin(cur_url, location)
            next_host = (urllib.parse.urlparse(next_url).hostname or "").lower()
            if next_host != base_host:
                cur_headers = _strip_sensitive_headers(cur_headers)
            cur_url = next_url
            continue

        def _close_resp(force_close_conn: bool = False, _resp=resp, _conn=conn, _key=netloc_key, _ct=conn_token):
            try:
                _resp.close()
            except Exception:
                pass
            should_drop = force_close_conn or ("close" in _ct) or (conn_map is None) or (not _resp.isclosed())
            if should_drop:
                try:
                    _conn.close()
                except Exception:
                    pass
                if conn_map is not None and conn_map.get(_key) is _conn:
                    conn_map.pop(_key, None)

        final_host = (urllib.parse.urlparse(cur_url).hostname or "").lower()
        return status, hdrs, cur_url, (final_host == base_host), resp, _close_resp

    raise IOError("Too many HTTP redirects")


def _select_if_range_token(etag: str, last_modified: str) -> str:
    """Returns a strong RFC 9110 If-Range validator (strong ETag preferred, else Last-Modified)."""
    clean_etag = (etag or "").strip()
    if clean_etag and not clean_etag.startswith("W/") and not clean_etag.startswith("w/"):
        return clean_etag
    return (last_modified or "").strip()


def _parse_content_range(header_val: Optional[str]) -> Optional[Tuple[int, int, Optional[int]]]:
    """Parses HTTP Content-Range 'bytes start-end/total' into (start, end, total_or_None)."""
    if not header_val:
        return None
    m = _CONTENT_RANGE_RE.match(str(header_val).strip())
    if not m:
        return None
    start = int(m.group(1))
    end = int(m.group(2))
    if end < start:
        return None
    total_raw = m.group(3)
    total = int(total_raw) if total_raw.isdigit() else None
    return start, end, total

THREAT_FEED_HOSTNAMES: Tuple[str, ...] = (
    "mb-api.abuse.ch",
    "threatfox-api.abuse.ch",
    "urlhaus-api.abuse.ch",
    "feodotracker.abuse.ch",
    "auth.abuse.ch",
    "bazaar.abuse.ch",
    "raw.githubusercontent.com",
    "api.github.com",
)
_FEED_IP_CACHE_LOCK = threading.Lock()
_FEED_IP_CACHE_TS: float = 0.0
_FEED_IP_TO_HOST: Dict[str, str] = {}


def is_socket_permission_error(err: BaseException) -> bool:
    """Returns True when an exception chain represents Winsock WSAEACCES / WinError 10013."""
    seen: Set[int] = set()
    cur: Optional[BaseException] = err
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        if getattr(cur, "winerror", None) == 10013 or getattr(cur, "errno", None) == 10013:
            return True
        if _WINERROR_10013_RE.search(str(cur)):
            return True
        reason = getattr(cur, "reason", None)
        if isinstance(reason, BaseException):
            cur = reason
            continue
        cur = getattr(cur, "__cause__", None) or getattr(cur, "__context__", None)
    return False


def _resolve_host_ips_safe(hostname: str) -> List[str]:
    """Resolves unique IP strings for a hostname and caches known threat-feed endpoint mappings."""
    host = (hostname or "").strip().lower()
    if not host:
        return []
    try:
        infos = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        ips = sorted({str(info[4][0]).split("%", 1)[0] for info in infos if info and info[4]})
    except Exception:
        return []
    if ips and host in THREAT_FEED_HOSTNAMES:
        with _FEED_IP_CACHE_LOCK:
            for ip in ips:
                _FEED_IP_TO_HOST[ip] = host
    return ips


def match_threat_feed_host_for_ip(
    ip_or_cidr: str,
    *,
    allow_dns_resolve: bool = True,
    ttl_sec: float = 300.0,
    timeout_sec: float = 2.0,
) -> Optional[str]:
    """Returns the matching Crazy Alchemy threat-feed hostname if ip_or_cidr covers it, else None."""
    global _FEED_IP_CACHE_TS
    clean = (ip_or_cidr or "").strip().strip("[]")
    if not clean:
        return None
    try:
        target_net = ipaddress.ip_network(clean, strict=False)
    except ValueError:
        return None

    now = time.monotonic()
    with _FEED_IP_CACHE_LOCK:
        need_refresh = allow_dns_resolve and (not _FEED_IP_CACHE_TS or (now - _FEED_IP_CACHE_TS) >= ttl_sec)
        cached_map = dict(_FEED_IP_TO_HOST)

    if need_refresh:
        pool = ThreadPoolExecutor(max_workers=min(8, len(THREAT_FEED_HOSTNAMES)), thread_name_prefix="feed_dns_chk")
        try:
            futs = {pool.submit(_resolve_host_ips_safe, h): h for h in THREAT_FEED_HOSTNAMES}
            done, _ = _futures_wait(futs.keys(), timeout=max(0.2, timeout_sec))
            fresh_map: Dict[str, str] = {}
            for fut in done:
                host = futs[fut]
                try:
                    for ip in fut.result():
                        fresh_map[ip] = host
                except Exception:
                    continue
            with _FEED_IP_CACHE_LOCK:
                if fresh_map:
                    _FEED_IP_TO_HOST.update(fresh_map)
                    _FEED_IP_CACHE_TS = time.monotonic()
                cached_map = dict(_FEED_IP_TO_HOST)
        finally:
            pool.shutdown(wait=False)

    for ip_str, host in cached_map.items():
        try:
            addr = ipaddress.ip_address(ip_str)
            if addr.version == target_net.version and addr in target_net:
                return host
        except ValueError:
            continue
    return None


def format_network_error(url: str, err: BaseException, fw_core=None) -> str:
    """Formats network errors with actionable firewall/IP diagnostics for WinError 10013."""
    base_msg = str(err)
    if not is_socket_permission_error(err):
        return base_msg
    if not _WINERROR_10013_RE.search(base_msg):
        base_msg = f"[WinError 10013] {base_msg}"
    host = ""
    try:
        host = (urllib.parse.urlparse(url).hostname or "").strip().lower()
    except Exception:
        host = ""
    ips = _resolve_host_ips_safe(host) if host else []
    blocked_ips: List[str] = []
    if fw_core is not None and hasattr(fw_core, "is_ip_blocked"):
        for ip in ips:
            try:
                if fw_core.is_ip_blocked(ip):
                    blocked_ips.append(ip)
            except Exception:
                pass
    try:
        proxy_keys = sorted((urllib.request.getproxies() or {}).keys())
    except Exception:
        proxy_keys = []
    if blocked_ips:
        return (
            f"{base_msg} — {host} ({', '.join(blocked_ips)}) is blocked by a Crazy Alchemy "
            f"Windows Firewall rule (VitoriusFW_Block_IP_{blocked_ips[0]}_OUT). "
            f"Unblock it in Rules or the Gibson 3D Map and retry."
        )
    target_desc = f"{host} ({', '.join(ips)})" if (host and ips) else (host or url)
    proxy_note = f"; active proxy={','.join(proxy_keys)}" if proxy_keys else ""
    return (
        f"{base_msg} — socket access to {target_desc} was denied by Windows Firewall "
        f"(check outbound VitoriusFW_Block_IP_* rules), security software, or network permissions{proxy_note}."
    )


def _parse_retry_after(header_val: Optional[str]) -> Optional[float]:
    """Parses an HTTP Retry-After header (seconds or HTTP-date) into delay seconds."""
    if not header_val:
        return None
    raw = str(header_val).strip()
    if not raw:
        return None
    if raw.isdigit():
        return float(max(0, int(raw)))
    try:
        dt = email.utils.parsedate_to_datetime(raw)
        if dt is not None:
            return max(0.0, dt.timestamp() - time.time())
    except Exception:
        pass
    return None


class _SafeCrossHostRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Strips sensitive Abuse.ch Auth-Key headers when redirecting to a different host (e.g. CDN/S3)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        try:
            old_host = (urllib.parse.urlparse(req.full_url).hostname or "").lower()
            new_host = (urllib.parse.urlparse(newurl).hostname or "").lower()
            if old_host != new_host:
                for hdr_map in (new_req.headers, new_req.unredirected_hdrs):
                    for k in list(hdr_map.keys()):
                        if k.lower() in ("auth-key", "api-key", "authorization"):
                            del hdr_map[k]
        except Exception:
            pass
        return new_req


def _build_safe_opener(ctx: ssl.SSLContext):
    return urllib.request.build_opener(
        _SafeCrossHostRedirectHandler(),
        urllib.request.HTTPSHandler(context=ctx),
    )

# Raise CSV field limit safely on 32-bit/64-bit Windows builds so oversized metadata lines never abort bulk CSV imports
for _csv_limit in (16 * 1024 * 1024, 4 * 1024 * 1024, 1024 * 1024):
    try:
        csv.field_size_limit(_csv_limit)
        break
    except (OverflowError, ValueError):
        continue


def _normalize_auth_key(api_key: Optional[str]) -> Optional[str]:
    if not api_key:
        return None
    clean = "".join(str(api_key).split()).strip('"\' ')
    return clean or None


def _invalidate_windows_ssl_cache() -> None:
    global _CACHED_SSL_CTX
    with _SSL_CTX_LOCK:
        _CACHED_SSL_CTX = None
_TRIVIAL_BENIGN_HASHES = frozenset({
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # empty SHA-256
    "d41d8cd98f00b204e9800998ecf8427e",                                  # empty MD5
    "01ba4719c80b6fe911b091a7c05124b64eeece964e09c058ef8f9805daca546b",  # "\n" SHA-256
    "68b329da9893e34099c7d8ad5cb9c940",                                  # "\n" MD5
    "7eb70257593da06f682a3ddda54a9d260d4fc514f645237f5ca74b08f8da61a6",  # "\r\n" SHA-256
    "009520053b00386d1173f3988c55d192",                                  # "\r\n" MD5
    "36a9e7f1c95b82ffb99743e0c5c4ce95d83c9a430aac59f84ef3cbfab6145068",  # " " SHA-256
    "7215ee9c7d9dc229d2921a40e899ec5f",                                  # " " MD5
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",                          # empty SHA-1
    "adc83b19e793491b1c6ea0fd8b46cd9f32e592fc",                          # "\n" SHA-1
    "b858cb282617fb0956d960215c8e84d1ccf909c6",                          # " " SHA-1 (fallback via hashlib below)
    "0" * 64,
    "0" * 40,
    "0" * 32,
}) | frozenset({
    hashlib.sha1(b"\r\n").hexdigest(),
    hashlib.sha1(b" ").hexdigest(),
})


def build_windows_ssl_context(force_refresh: bool = False) -> ssl.SSLContext:
    """Creates (and caches) a strict TLS context enriched with Windows ROOT and CA stores."""
    global _CACHED_SSL_CTX
    with _SSL_CTX_LOCK:
        if _CACHED_SSL_CTX is not None and not force_refresh:
            return _CACHED_SSL_CTX
        ctx = ssl.create_default_context()
        if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
            for store_name in ("ROOT", "CA"):
                try:
                    for cert_bytes, enc, _ in ssl.enum_certificates(store_name):
                        if enc == "x509_asn":
                            try:
                                ctx.load_verify_locations(cadata=cert_bytes)
                            except Exception:
                                pass
                except Exception:
                    pass
        _CACHED_SSL_CTX = ctx
        return ctx


def _warm_windows_aia_origin(url: str) -> None:
    """
    On Windows, prompts Schannel/CryptoAPI AIA caching for the bare HTTPS origin (without any path or headers)
    when Python hits a missing intermediate CA error, keeping full TLS verification enabled.
    """
    if sys.platform != "win32":
        return
    try:
        parsed = urllib.parse.urlparse(url)
        host = parsed.hostname or ""
        if parsed.scheme != "https" or not host or not _HOSTNAME_RE.match(host):
            return
        netloc = parsed.netloc
        if "'" in netloc or '"' in netloc or any(ch.isspace() for ch in netloc):
            return
        origin = f"https://{netloc}/"
        subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                f"try {{ Invoke-WebRequest -Uri '{origin}' -Method Head -UseBasicParsing -TimeoutSec 8 | Out-Null }} catch {{}}"
            ],
            capture_output=True,
            creationflags=0x08000000,
            timeout=12,
        )
    except Exception:
        pass


def urlopen_with_windows_ca(req: urllib.request.Request, timeout: int = 20):
    """
    Executes urllib.request.urlopen using Windows' trusted ROOT and CA stores, automatically
    warming missing AIA intermediate certs once if CERTIFICATE_VERIFY_FAILED occurs on Windows.
    Strips sensitive Auth-Key headers on cross-host redirects.
    """
    ctx = build_windows_ssl_context()
    try:
        return _build_safe_opener(ctx).open(req, timeout=timeout)
    except TypeError:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.URLError as err:
        if sys.platform == "win32" and "CERTIFICATE_VERIFY_FAILED" in str(err):
            full_url = req.full_url if hasattr(req, "full_url") else str(req)
            _warm_windows_aia_origin(full_url)
            ctx2 = build_windows_ssl_context(force_refresh=True)
            return _build_safe_opener(ctx2).open(req, timeout=timeout)
        raise


# Supported periodic auto-update intervals (in hours)
ALLOWED_UPDATE_INTERVALS: List[int] = [2, 5, 12, 24]
DEFAULT_UPDATE_INTERVAL_HOURS: int = 12


class SignatureUpdater:
    """
    Manages online synchronization of malware hash signatures across Abuse.ch repositories
    (MalwareBazaar bulk export & API, ThreatFox IOCs, and URLhaus payloads) as well as
    dynamically discovered high-speed community hash feeds.
    """

    def __init__(
        self,
        db_path: Path,
        interval_hours: int = DEFAULT_UPDATE_INTERVAL_HOURS,
        fw_logger=None,
        on_update_callback=None,
        api_key: Optional[str] = None,
        api_key_provider: Optional[Callable[[], Optional[str]]] = None,
        fw_core=None,
        allow_internet_sync_cb: Optional[Callable[[], bool]] = None,
        av_engine=None,
    ):
        self.db_path = Path(db_path)
        self.fw_logger = fw_logger
        self.fw_core = fw_core
        self.av_engine = av_engine
        self.on_update_callback = on_update_callback
        self._api_key_provider = api_key_provider
        self._allow_internet_sync_cb = allow_internet_sync_cb
        self.api_key = _normalize_auth_key(api_key) or _normalize_auth_key(
            os.environ.get("MALWAREBAZAAR_API_KEY")
            or os.environ.get("ABUSE_CH_API_KEY")
            or os.environ.get("ABUSECH_API_KEY")
        )

        self.interval_hours = interval_hours if interval_hours in ALLOWED_UPDATE_INTERVALS else DEFAULT_UPDATE_INTERVAL_HOURS

        self._lock = threading.Lock()
        self._sync_lock = threading.Lock()
        self._wake_event = threading.Event()
        self._force_next_full = False
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_attempt: Optional[str] = None
        self._last_status: Optional[str] = None
        self._last_source_errors: Dict[str, str] = {}
        self._last_source_retry_after: Dict[str, float] = {}
        self._last_dl_speed_bps: float = 0.0
        self._last_dl_workers: int = 0
        self._last_dl_peak_workers: int = 0
        self._stats_cache: Optional[Tuple[tuple, Dict[str, Any]]] = None

    def set_api_key_provider(self, provider: Optional[Callable[[], Optional[str]]]):
        """Sets a dynamic callable used to recover the stored Auth-Key across configs."""
        with self._lock:
            self._api_key_provider = provider

    def set_api_key(self, api_key: Optional[str], wake: bool = True):
        """Sets or clears the Abuse.ch / MalwareBazaar Auth-Key and optionally wakes auto-sync."""
        clean = _normalize_auth_key(api_key)
        changed = False
        with self._lock:
            if clean != self.api_key:
                changed = True
            self.api_key = clean
            if changed:
                self._last_source_retry_after.clear()
                if clean:
                    self._force_next_full = True
        if changed and self.db_path.exists():
            self._clear_full_export_cooldowns()
        if wake and changed and clean and self._running:
            self._wake_event.set()
        logger.info("Threat intelligence Auth-Key configured.")

    def _clear_full_export_cooldowns(self) -> None:
        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            conn.execute(
                "DELETE FROM sync_meta WHERE key IN ('mb_full_retry_after', 'tf_full_retry_after')"
            )
            conn.commit()
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def get_api_key(self) -> Optional[str]:
        """Returns the configured Abuse.ch / MalwareBazaar Auth-Key, checking provider and env."""
        with self._lock:
            if self.api_key:
                return self.api_key
            provider = self._api_key_provider
        if provider:
            try:
                provided = _normalize_auth_key(provider())
                if provided:
                    with self._lock:
                        if not self.api_key:
                            self.api_key = provided
                    return provided
            except Exception:
                pass
        for env_name in ("MALWAREBAZAAR_API_KEY", "ABUSE_CH_API_KEY", "ABUSECH_API_KEY", "THREATFOX_API_KEY", "URLHAUS_API_KEY"):
            cand = _normalize_auth_key(os.environ.get(env_name))
            if cand:
                return cand
        return None

    def request_immediate_sync(self, force_full: bool = False):
        """Wakes the background auto-updater immediately (or marks next pass full)."""
        if force_full:
            with self._lock:
                self._force_next_full = True
        self._wake_event.set()

    def set_interval(self, hours: int) -> bool:
        """
        Sets the auto-update interval. Must be one of 2, 5, 12, or 24 hours.
        Returns True if updated successfully, False if interval is invalid.
        """
        if hours not in ALLOWED_UPDATE_INTERVALS:
            logger.warning(f"Invalid auto-update interval: {hours}. Allowed intervals: {ALLOWED_UPDATE_INTERVALS}")
            return False

        with self._lock:
            self.interval_hours = hours

        self._wake_event.set()
        logger.info(f"Virus scanner auto-update interval set to every {hours} hours.")
        if self.fw_logger:
            self.fw_logger.log_event(
                "updater_interval_changed", "info",
                f"Virus scanner auto-update frequency configured to every {hours} hours"
            )
        return True

    def get_interval(self) -> int:
        """Returns the current auto-update interval in hours."""
        with self._lock:
            return self.interval_hours

    def start_auto_update(self, interval_hours: Optional[int] = None, on_update_callback=None):
        """Starts periodic background signature synchronization thread."""
        with self._lock:
            if interval_hours is not None:
                if interval_hours in ALLOWED_UPDATE_INTERVALS:
                    self.interval_hours = interval_hours
                else:
                    logger.warning(f"Ignored invalid interval {interval_hours}; using {self.interval_hours}h")

            if on_update_callback is not None:
                self.on_update_callback = on_update_callback

            if self._running:
                return

            self._running = True
            self._wake_event.clear()
            self._thread = threading.Thread(target=self._auto_update_loop, daemon=True, name="signature-auto-updater")
            self._thread.start()

        logger.info(f"Malware signature auto-updater started (every {self.interval_hours} hours).")

    def stop_auto_update(self):
        """Stops periodic background signature synchronization thread."""
        with self._lock:
            if not self._running:
                return
            self._running = False
        self._wake_event.set()

        if self._thread:
            self._thread.join(timeout=3)
        logger.info("Malware signature auto-updater stopped.")

    def is_auto_update_running(self) -> bool:
        """Returns True if the background auto-update thread is active."""
        with self._lock:
            return self._running

    def _needs_initial_full_sync(self) -> bool:
        """
        Determines whether the signature DB has never completed a full sync (or still needs
        an authenticated MalwareBazaar Full export pull since an Auth-Key became active,
        respecting any active Abuse.ch daily-quota / auth cooldown).
        """
        api_key = self.get_api_key()
        if not self.db_path.exists():
            return True
        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=5.0)
            cur = conn.cursor()
            cur.execute(
                "SELECT key, value FROM sync_meta WHERE key IN ('full_sync', 'mb_full_sync', 'mb_full_retry_after')"
            )
            meta = {row[0]: row[1] for row in cur.fetchall()}
            if not meta.get("full_sync"):
                return True
            if api_key and not meta.get("mb_full_sync"):
                retry_raw = meta.get("mb_full_retry_after")
                if retry_raw:
                    try:
                        if float(retry_raw) > time.time():
                            return False
                    except (TypeError, ValueError):
                        pass
                return True
            return False
        except sqlite3.OperationalError:
            return True
        except Exception:
            return False
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _auto_update_loop(self):
        """Continuous background loop executing initial full bootstrap & periodic signature updates."""
        logger.info(f"Signature auto-update loop active (interval: every {self.interval_hours} hours).")
        # Brief settle wait on startup so GUI finishes painting first (still wakes instantly on event)
        self._wake_event.wait(timeout=2.0)
        consecutive_failures = 0
        retry_delays = (20, 90, 300, 900)

        while True:
            with self._lock:
                if not self._running:
                    break
                current_interval = self.interval_hours
                force_full = self._force_next_full
                self._force_next_full = False
                cb = self.on_update_callback

            ok = False
            msg = ""
            count = 0
            try:
                if self._allow_internet_sync_cb is not None:
                    try:
                        if not self._allow_internet_sync_cb():
                            self._last_status = "Managed by AlchemyMesh™ Server Hub (Abuse.ch quota preserved)"
                            self._wake_event.wait(timeout=300)
                            continue
                    except Exception:
                        pass
                self._last_attempt = local_now_iso()
                need_full = force_full or self._needs_initial_full_sync()
                if need_full:
                    ok, msg, count = self.full_update_signatures()
                else:
                    ok, msg, count = self.update_signatures()
                self._last_status = msg

                if self.fw_logger:
                    self.fw_logger.log_event(
                        "signature_auto_update",
                        "info" if ok else "warning",
                        f"Signature {'initial/full' if need_full else 'scheduled'} update ({current_interval}h): {msg} (+{count} signatures)"
                    )

                if cb:
                    try:
                        cb(ok, msg, count)
                    except Exception as cb_err:
                        logger.debug(f"Error in auto-update callback: {cb_err}")

            except Exception as e:
                logger.error(f"Error during scheduled signature update: {e}")
                msg = str(e)
                self._last_status = msg
                ok = False

            # Check if an authenticated full sync is still pending despite partial mirror success
            still_needs_auth_full = bool(self.get_api_key()) and self._needs_initial_full_sync()

            if ok and not still_needs_auth_full:
                consecutive_failures = 0
                wait_seconds = max(60, current_interval * 3600)
            else:
                delay_idx = min(consecutive_failures, len(retry_delays) - 1)
                wait_seconds = retry_delays[delay_idx]
                consecutive_failures += 1

            self._wake_event.clear()
            woke = self._wake_event.wait(timeout=wait_seconds)
            if woke:
                with self._lock:
                    if not self._running:
                        return
                # Small debounce so rapid setting updates settle before syncing
                time.sleep(0.2)

    def _open_db(self, timeout: float = 30.0) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=timeout)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute("PRAGMA cache_size=-32768")
            conn.execute("PRAGMA busy_timeout=15000")
        except Exception:
            pass
        return conn

    def _invalidate_stats_cache(self):
        self._stats_cache = None

    def get_stats(self) -> Dict[str, Any]:
        """Returns database statistics using file-stat validation to avoid blocking UI ticks on full table scans."""
        stats: Dict[str, Any] = {
            "total_signatures": 0,
            "last_sync": "Never",
            "full_sync": None,
            "mb_full_sync": None,
            "version": "1.0.2",
            "auto_update_enabled": self._running,
            "interval_hours": self.interval_hours,
            "allowed_intervals": list(ALLOWED_UPDATE_INTERVALS),
            "last_attempt": self._last_attempt,
            "last_status": self._last_status,
            "sync_in_progress": self._sync_lock.locked(),
        }

        if not self.db_path.exists():
            return stats

        wal_path = Path(str(self.db_path) + "-wal")
        try:
            st = self.db_path.stat()
            wal_st = wal_path.stat() if wal_path.exists() else None
            stat_key = (
                st.st_mtime_ns,
                st.st_size,
                wal_st.st_mtime_ns if wal_st else 0,
                wal_st.st_size if wal_st else 0,
            )
        except OSError:
            stat_key = None

        cached = self._stats_cache
        if stat_key and cached and cached[0] == stat_key:
            out = dict(cached[1])
            out["auto_update_enabled"] = self._running
            out["interval_hours"] = self.interval_hours
            out["last_attempt"] = self._last_attempt
            out["last_status"] = self._last_status
            out["sync_in_progress"] = self._sync_lock.locked()
            return out

        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=4.0)
            try:
                conn.execute("PRAGMA busy_timeout=3000")
            except Exception:
                pass
            cur = conn.cursor()

            meta: Dict[str, str] = {}
            try:
                cur.execute("SELECT key, value FROM sync_meta WHERE key IN ('last_sync', 'full_sync', 'mb_full_sync', 'total_signatures_cached')")
                meta = {row[0]: row[1] for row in cur.fetchall()}
            except sqlite3.OperationalError:
                pass

            if meta.get("last_sync"):
                stats["last_sync"] = meta["last_sync"]
            stats["full_sync"] = meta.get("full_sync")
            stats["mb_full_sync"] = meta.get("mb_full_sync")

            cached_cnt = meta.get("total_signatures_cached")
            if cached_cnt and str(cached_cnt).isdigit():
                stats["total_signatures"] = int(cached_cnt)
            elif self._sync_lock.locked():
                # Avoid competing full-table SELECT COUNT(*) while bulk sync is actively writing
                if cached:
                    stats["total_signatures"] = cached[1].get("total_signatures", 0)
            else:
                try:
                    cur.execute("SELECT COUNT(*) FROM signatures")
                    row = cur.fetchone()
                    if row:
                        stats["total_signatures"] = int(row[0])
                except sqlite3.OperationalError:
                    if cached:
                        stats["total_signatures"] = cached[1].get("total_signatures", 0)

            if stat_key:
                self._stats_cache = (stat_key, dict(stats))
            return stats
        except Exception as e:
            if cached:
                out = dict(cached[1])
                out["sync_in_progress"] = self._sync_lock.locked()
                return out
            logger.debug(f"Notice querying signature stats: {e}")
            stats["last_sync"] = "Never"
            return stats
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _notify_av_engine_updated(self) -> None:
        if self.av_engine is not None and hasattr(self.av_engine, "invalidate_hash_db_cache"):
            try:
                self.av_engine.invalidate_hash_db_cache()
            except Exception:
                pass

    def _ensure_tables_and_get_cols(self, cur) -> List[str]:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS signatures (
                hash_sha256 TEXT PRIMARY KEY,
                hash_md5 TEXT,
                hash_sha1 TEXT DEFAULT '',
                malware_family TEXT NOT NULL,
                threat_category TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'critical',
                source TEXT NOT NULL,
                date_added TEXT NOT NULL
            )
        """)
        cur.execute("PRAGMA table_info(signatures)")
        sig_cols = [r[1] for r in cur.fetchall()]
        if "hash_sha256" in sig_cols:
            if "hash_sha1" not in sig_cols:
                try:
                    cur.execute("ALTER TABLE signatures ADD COLUMN hash_sha1 TEXT DEFAULT ''")
                    sig_cols.append("hash_sha1")
                except sqlite3.OperationalError:
                    pass
            cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_md5 ON signatures(hash_md5)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_family ON signatures(malware_family)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_category ON signatures(threat_category)")
            try:
                db_small = (not self.db_path.exists()) or self.db_path.stat().st_size <= 64 * 1024 * 1024
            except OSError:
                db_small = False
            if db_small and "hash_sha1" in sig_cols:
                cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_sha1 ON signatures(hash_sha1)")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sync_meta (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at TEXT
            )
        """)
        try:
            sm_cols = [r[1] for r in cur.execute("PRAGMA table_info(sync_meta)").fetchall()]
            if sm_cols and "updated_at" not in sm_cols:
                cur.execute("ALTER TABLE sync_meta ADD COLUMN updated_at TEXT")
        except sqlite3.OperationalError:
            pass
        cur.execute("""
            CREATE TABLE IF NOT EXISTS feed_state (
                feed_url TEXT PRIMARY KEY,
                etag TEXT,
                blob_sha TEXT,
                entries_seen INTEGER DEFAULT 0,
                completed INTEGER DEFAULT 0,
                updated_at TEXT
            )
        """)
        cur.execute("PRAGMA table_info(signatures)")
        return [r[1] for r in cur.fetchall()]

    def _insert_signature(self, cur, cols: List[str], sha256: str, md5: str, family: str, category: str, severity: str, source: str, date_str: str) -> int:
        """Single-row insertion helper kept for compatibility."""
        if not sha256 and not md5:
            return 0
        sha_clean = (sha256 or '').lower().strip()
        md5_clean = (md5 or '').lower().strip()
        fam_clean = family or 'Trojan.Generic'
        cat_clean = category or 'Malware'
        sev_clean = severity or 'critical'
        src_clean = source or 'MalwareBazaar'

        if 'hash_sha256' in cols:
            cur.execute(
                "INSERT OR IGNORE INTO signatures (hash_sha256, hash_md5, malware_family, threat_category, severity, source, date_added) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sha_clean, md5_clean, fam_clean, cat_clean, sev_clean, src_clean, date_str)
            )
        else:
            cur.execute(
                "INSERT OR IGNORE INTO signatures (sha256, md5, signature, category, severity, source, added_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sha_clean, md5_clean, fam_clean, cat_clean, sev_clean, src_clean, date_str)
            )
        return 1 if cur.rowcount > 0 else 0

    def _batch_insert_signatures(
        self,
        cur,
        cols: List[str],
        entries: List[Tuple[str, ...]],
        date_str: str
    ) -> int:
        """
        High-performance deduplicating batch signature inserter.
        Each entry is either (sha256, md5, family, category, severity, source) or
        (sha256, md5, sha1, family, category, severity, source).
        Uses O(1) connection.total_changes tracking and transaction-batched executemany
        for sub-second ingestion of tens of thousands of records without full-table COUNT scans.
        Returns count of new signatures actually inserted into SQLite.
        """
        if not entries:
            return 0

        has_sha1_col = "hash_sha1" in cols
        unique_map: Dict[str, Tuple[str, str, str, str, str, str, str, str]] = {}
        rich_updates: List[Tuple[str, str, str, str, str, str, str]] = []
        for entry in entries:
            if len(entry) >= 7:
                sha, md5, sha1, fam, cat, sev, src = entry[:7]
            else:
                sha, md5, fam, cat, sev, src = entry[:6]
                sha1 = ""
            sha_clean = (sha or "").strip().lower()
            md5_clean = (md5 or "").strip().lower()
            sha1_clean = (sha1 or "").strip().lower()

            if sha_clean in _TRIVIAL_BENIGN_HASHES or not self._is_hex_hash(sha_clean, 64):
                sha_clean = ""
            if md5_clean in _TRIVIAL_BENIGN_HASHES or not self._is_hex_hash(md5_clean, 32):
                md5_clean = ""
            if sha1_clean in _TRIVIAL_BENIGN_HASHES or not self._is_hex_hash(sha1_clean, 40):
                sha1_clean = ""
            if not sha_clean and not md5_clean and not sha1_clean:
                continue

            if sha_clean:
                dedup_key = sha_clean
            elif md5_clean:
                dedup_key = f"md5:{md5_clean}"
            else:
                dedup_key = f"sha1:{sha1_clean}"
            pk_val = dedup_key
            fam_clean = (fam or "").strip() or "Trojan.Generic"
            cat_clean = (cat or "").strip() or "Malware"
            sev_clean = (sev or "").strip() or "critical"
            src_clean = (src or "").strip() or "MalwareBazaar"

            prev = unique_map.get(dedup_key)
            if prev is not None:
                # Prefer richer family/MD5/SHA-1 metadata when duplicates appear in the same batch
                if prev[3] in _GENERIC_FAMILIES and fam_clean not in _GENERIC_FAMILIES:
                    unique_map[dedup_key] = (
                        pk_val, md5_clean or prev[1], sha1_clean or prev[2], fam_clean, cat_clean, sev_clean, src_clean, date_str
                    )
                elif (not prev[1] and md5_clean) or (not prev[2] and sha1_clean):
                    unique_map[dedup_key] = (
                        pk_val, md5_clean or prev[1], sha1_clean or prev[2], prev[3], prev[4], prev[5], prev[6], date_str
                    )
                continue

            unique_map[dedup_key] = (
                pk_val, md5_clean, sha1_clean, fam_clean, cat_clean, sev_clean, src_clean, date_str
            )
            if fam_clean not in _GENERIC_FAMILIES or (len(sha_clean) == 64 and (len(md5_clean) == 32 or len(sha1_clean) == 40)):
                rich_updates.append((md5_clean, sha1_clean, fam_clean, cat_clean, sev_clean, src_clean, pk_val))

        batch_list = list(unique_map.values())
        if not batch_list:
            return 0

        conn = getattr(cur, "connection", None)
        use_total_changes = conn is not None and hasattr(conn, "total_changes")
        if use_total_changes:
            changes_before = conn.total_changes
        else:
            cur.execute("SELECT COUNT(*) FROM signatures")
            changes_before = cur.fetchone()[0]

        chunk_size = 5000
        modern_schema = 'hash_sha256' in cols
        for i in range(0, len(batch_list), chunk_size):
            chunk = batch_list[i:i + chunk_size]
            if modern_schema and has_sha1_col:
                cur.executemany(
                    "INSERT OR IGNORE INTO signatures "
                    "(hash_sha256, hash_md5, hash_sha1, malware_family, threat_category, severity, source, date_added) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    chunk
                )
            elif modern_schema:
                cur.executemany(
                    "INSERT OR IGNORE INTO signatures "
                    "(hash_sha256, hash_md5, malware_family, threat_category, severity, source, date_added) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [(pk, m, f, c, s, src, dt) for (pk, m, _sh1, f, c, s, src, dt) in chunk]
                )
            else:
                cur.executemany(
                    "INSERT OR IGNORE INTO signatures "
                    "(sha256, md5, signature, category, severity, source, added_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    [(pk, m, f, c, s, src, dt) for (pk, m, _sh1, f, c, s, src, dt) in chunk]
                )

        if use_total_changes:
            added_new = max(0, conn.total_changes - changes_before)
        else:
            cur.execute("SELECT COUNT(*) FROM signatures")
            added_new = max(0, cur.fetchone()[0] - changes_before)

        # Enrich previously generic mirror records when rich MalwareBazaar/ThreatFox/Seed metadata arrives
        # Skip unnecessary UPDATE passes when every single row in this batch was freshly inserted
        if modern_schema and rich_updates and added_new < len(batch_list):
            for i in range(0, len(rich_updates), chunk_size):
                r_chunk = rich_updates[i:i + chunk_size]
                if has_sha1_col:
                    cur.executemany(
                        "UPDATE signatures SET "
                        "hash_md5 = CASE WHEN (hash_md5 IS NULL OR hash_md5 = '') AND ? != '' THEN ? ELSE hash_md5 END, "
                        "hash_sha1 = CASE WHEN (hash_sha1 IS NULL OR hash_sha1 = '') AND ? != '' THEN ? ELSE hash_sha1 END, "
                        "malware_family = CASE WHEN malware_family IN ('Trojan.Generic', 'Malware', 'Malware.Payload', 'Generic', 'Generic.Malware', 'Malware.Generic', '') AND ? NOT IN ('Trojan.Generic', 'Malware', 'Malware.Payload', 'Generic', 'Generic.Malware', 'Malware.Generic', '') THEN ? ELSE malware_family END, "
                        "threat_category = CASE WHEN threat_category IN ('Malware', 'Payload Delivery') AND ? NOT IN ('Malware', '') THEN ? ELSE threat_category END, "
                        "severity = CASE WHEN severity != 'critical' AND ? = 'critical' THEN 'critical' ELSE severity END, "
                        "source = CASE WHEN source LIKE '%Mirror%' OR source LIKE 'Community.%' THEN ? ELSE source END "
                        "WHERE hash_sha256 = ? AND ((hash_md5 IS NULL OR hash_md5 = '') OR (hash_sha1 IS NULL OR hash_sha1 = '') OR malware_family IN ('Trojan.Generic', 'Malware', 'Malware.Payload', 'Generic', 'Generic.Malware', 'Malware.Generic'))",
                        [
                            (m, m, sh1, sh1, f, f, c, c, s, src, pk)
                            for (m, sh1, f, c, s, src, pk) in r_chunk
                        ]
                    )
                else:
                    cur.executemany(
                        "UPDATE signatures SET "
                        "hash_md5 = CASE WHEN (hash_md5 IS NULL OR hash_md5 = '') AND ? != '' THEN ? ELSE hash_md5 END, "
                        "malware_family = CASE WHEN malware_family IN ('Trojan.Generic', 'Malware', 'Malware.Payload', 'Generic', 'Generic.Malware', 'Malware.Generic', '') AND ? NOT IN ('Trojan.Generic', 'Malware', 'Malware.Payload', 'Generic', 'Generic.Malware', 'Malware.Generic', '') THEN ? ELSE malware_family END, "
                        "threat_category = CASE WHEN threat_category IN ('Malware', 'Payload Delivery') AND ? NOT IN ('Malware', '') THEN ? ELSE threat_category END, "
                        "severity = CASE WHEN severity != 'critical' AND ? = 'critical' THEN 'critical' ELSE severity END, "
                        "source = CASE WHEN source LIKE '%Mirror%' OR source LIKE 'Community.%' THEN ? ELSE source END "
                        "WHERE hash_sha256 = ? AND ((hash_md5 IS NULL OR hash_md5 = '') OR malware_family IN ('Trojan.Generic', 'Malware', 'Malware.Payload', 'Generic', 'Generic.Malware', 'Malware.Generic'))",
                        [
                            (m, m, f, f, c, c, s, src, pk)
                            for (m, _sh1, f, c, s, src, pk) in r_chunk
                        ]
                    )

        return added_new

    @staticmethod
    def _clean_cell(val: str) -> str:
        return (val or "").strip().strip('"\' \t\r\n')

    _HEX_RES = {
        32: re.compile(r"^[0-9a-f]{32}$"),
        40: re.compile(r"^[0-9a-f]{40}$"),
        64: re.compile(r"^[0-9a-f]{64}$"),
    }

    @classmethod
    def _is_hex_hash(cls, val: str, expected_len: int) -> bool:
        if len(val) != expected_len:
            return False
        rx = cls._HEX_RES.get(expected_len)
        if rx is not None:
            return rx.match(val) is not None
        return all(c in _HEX_CHARS for c in val)

    def _record_source_error(self, label: str, detail: str) -> None:
        with self._lock:
            self._last_source_errors[label] = detail

    def _format_source_error(self, url: str, err: BaseException) -> str:
        return format_network_error(url, err, fw_core=self.fw_core)

    @staticmethod
    def _iter_resilient_csv_stream(text_stream) -> Iterator[List[str]]:
        """
        Parses a CSV text stream line-by-line while stripping NUL/BOM bytes.
        Per-line parsing prevents a single malformed quote or oversized comment line in
        multi-million-row exports from aborting the remainder of the database stream.
        """
        first_line = True
        for raw_line in text_stream:
            if not raw_line:
                continue
            clean_line = raw_line.replace("\x00", "")
            if first_line:
                clean_line = clean_line.lstrip("\ufeff")
                first_line = False
            if not clean_line.strip():
                continue
            try:
                for row in csv.reader([clean_line], skipinitialspace=True):
                    if row:
                        yield row
            except csv.Error:
                parts = [c.strip().strip('"\' ') for c in clean_line.rstrip("\r\n").split(",")]
                if parts:
                    yield parts

    @staticmethod
    def _extract_error_snippet(raw_bytes: bytes) -> str:
        """Extracts a concise diagnostic message from unexpected JSON or HTML error payloads."""
        txt = raw_bytes.decode("utf-8", errors="ignore").strip()
        if not txt:
            return "Empty response"
        if txt.startswith("{"):
            try:
                obj = json.loads(txt)
                for k in ("error", "query_status", "message", "detail"):
                    if obj.get(k):
                        return str(obj[k])[:140]
            except Exception:
                pass
        return " ".join(txt.split())[:140]

    def _get_export_cache_paths(self, label: str) -> Tuple[Path, Path]:
        slug = re.sub(r"[^a-z0-9_]+", "_", (label or "export").lower()).strip("_") or "export"
        base_dir = self.db_path.parent
        return base_dir / f".{slug}.part", base_dir / f".{slug}.part.meta.json"

    @staticmethod
    def _cleanup_partial_files(part_path: Optional[Path], meta_path: Optional[Path]) -> None:
        for p in (meta_path, part_path):
            if p is not None:
                try:
                    p.unlink(missing_ok=True)
                except OSError:
                    pass

    @staticmethod
    def _save_partial_meta(
        meta_path: Optional[Path],
        url_hash: str,
        etag: str,
        last_modified: str,
        expected_total: Optional[int],
        downloaded: int,
        accepts_ranges: bool,
        completed_ranges: Optional[List[Tuple[int, int]]] = None,
    ) -> None:
        if meta_path is None:
            return
        merged = _merge_ranges(completed_ranges) if completed_ranges is not None else ([(0, int(downloaded))] if downloaded > 0 else [])
        total_cov = _total_covered_bytes(merged) if merged else int(downloaded)
        if total_cov <= 0:
            return
        try:
            payload = {
                "url_hash": url_hash,
                "etag": etag,
                "last_modified": last_modified,
                "expected_total": expected_total,
                "downloaded": total_cov,
                "accepts_ranges": bool(accepts_ranges),
                "completed_ranges": [[s, e] for s, e in merged],
                "saved_at": time.time(),
            }
            tmp_meta = meta_path.with_suffix(meta_path.suffix + ".tmp")
            tmp_meta.write_text(json.dumps(payload), encoding="utf-8")
            os.replace(tmp_meta, meta_path)
        except OSError:
            pass

    def _load_partial_state_ranges(
        self,
        part_path: Path,
        meta_path: Path,
        url_hash: str,
    ) -> Tuple[List[Tuple[int, int]], Optional[int], str, str, bool]:
        """
        Loads a validated disk-backed partial full-export state (both legacy contiguous `downloaded`
        and multi-range `completed_ranges`) without ever persisting raw Auth-Keys.
        """
        try:
            if not part_path.exists() or not meta_path.exists():
                return [], None, "", "", False
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if not isinstance(meta, dict) or meta.get("url_hash") != url_hash:
                self._cleanup_partial_files(part_path, meta_path)
                return [], None, "", "", False
            saved_at = float(meta.get("saved_at") or 0.0)
            if (time.time() - saved_at) >= _FULL_EXPORT_RESUME_MAX_AGE_SEC:
                self._cleanup_partial_files(part_path, meta_path)
                return [], None, "", "", False
            etag = str(meta.get("etag") or "").strip()
            last_mod = str(meta.get("last_modified") or "").strip()
            accepts_ranges = bool(meta.get("accepts_ranges"))
            exp_raw = meta.get("expected_total")
            expected_total = int(exp_raw) if isinstance(exp_raw, int) and exp_raw > 0 else None
            if not accepts_ranges or not _select_if_range_token(etag, last_mod):
                self._cleanup_partial_files(part_path, meta_path)
                return [], None, "", "", False

            actual_size = part_path.stat().st_size
            raw_ranges = meta.get("completed_ranges")
            ranges: List[Tuple[int, int]] = []
            if isinstance(raw_ranges, list) and raw_ranges:
                for item in raw_ranges:
                    if not isinstance(item, (list, tuple)) or len(item) != 2:
                        continue
                    s, e = int(item[0]), int(item[1])
                    if s < 0 or e <= s:
                        continue
                    if expected_total is not None and e > expected_total:
                        self._cleanup_partial_files(part_path, meta_path)
                        return [], None, "", "", False
                    if e > actual_size:
                        self._cleanup_partial_files(part_path, meta_path)
                        return [], None, "", "", False
                    ranges.append((s, e))
                ranges = _merge_ranges(ranges)
                if not ranges:
                    self._cleanup_partial_files(part_path, meta_path)
                    return [], None, "", "", False
            else:
                downloaded = int(meta.get("downloaded") or 0)
                if downloaded <= 0 or actual_size != downloaded:
                    self._cleanup_partial_files(part_path, meta_path)
                    return [], None, "", "", False
                if expected_total is not None and downloaded > expected_total:
                    self._cleanup_partial_files(part_path, meta_path)
                    return [], None, "", "", False
                ranges = [(0, downloaded)]
            return ranges, expected_total, etag, last_mod, accepts_ranges
        except Exception:
            self._cleanup_partial_files(part_path, meta_path)
            return [], None, "", "", False

    def _load_partial_state(
        self,
        part_path: Path,
        meta_path: Path,
        url_hash: str,
    ) -> Tuple[int, Optional[int], str, str, bool]:
        """Backward-compatible wrapper returning contiguous downloaded prefix bytes."""
        ranges, expected_total, etag, last_mod, accepts_ranges = self._load_partial_state_ranges(
            part_path, meta_path, url_hash
        )
        prefix = ranges[0][1] if (ranges and ranges[0][0] == 0) else 0
        return prefix, expected_total, etag, last_mod, accepts_ranges

    def _format_dl_telemetry(self) -> str:
        spd = getattr(self, "_last_dl_speed_bps", 0.0) or 0.0
        wrk = int(getattr(self, "_last_dl_workers", 0) or 0)
        parts: List[str] = []
        if spd >= 1024 * 1024:
            parts.append(f"{spd / (1024 * 1024):.1f} MB/s")
        elif spd >= 1024:
            parts.append(f"{spd / 1024:.0f} KB/s")
        if wrk > 1:
            parts.append(f"{wrk} threads")
        return (" • " + " • ".join(parts)) if parts else ""

    @staticmethod
    def _is_quota_429(ra_sec: Optional[float], snippet: str) -> bool:
        if ra_sec is not None and ra_sec >= 60.0:
            return True
        low = (snippet or "").lower()
        return any(tok in low for tok in ("daily", "quota", "00:00 utc", "4 times", "per account"))

    def _download_full_export_parallel(
        self,
        url: str,
        headers: Optional[Dict[str, str]],
        label: str,
        tmp_file,
        part_path: Optional[Path],
        meta_path: Optional[Path],
        url_hash: str,
        completed_ranges: List[Tuple[int, int]],
        expected_total: Optional[int],
        etag: str,
        last_modified: str,
        accepts_ranges: bool,
        req_timeout: int,
        progress_cb: Optional[Callable[[int, Optional[int], bool], None]] = None,
    ) -> Dict[str, Any]:
        """
        Downloads a full Abuse.ch archive using adaptive multi-threaded HTTP Range segments
        with persistent keep-alive TLS sockets, safe redirect caching (stripping Auth-Key
        cross-host), exact byte-interval resume metadata, zero wasted bytes on HEAD/probe,
        and instant abort/fallback on non-rangeable responses or daily quota 429s.
        """
        from collections import deque

        base_headers: Dict[str, str] = {"User-Agent": _USER_AGENT, "Accept-Encoding": "identity"}
        if headers:
            base_headers.update(headers)
        orig_host = (urllib.parse.urlparse(url).hostname or "").lower()

        max_workers = _get_download_worker_count(_FULL_EXPORT_DEFAULT_WORKERS)
        chunk_timeout = float(min(max(25, req_timeout), 45))
        head_timeout = float(min(max(10, req_timeout), 20))
        self._last_dl_speed_bps = 0.0
        self._last_dl_workers = 0
        self._last_dl_peak_workers = 0

        resolved_url = url
        resolved_send_auth = True
        url_gen = 0
        re_resolves = 0
        max_re_resolves = 4
        resolve_lock = threading.Lock()
        main_conns: Dict[Tuple[str, str], http.client.HTTPConnection] = {}
        range_reset_done = False

        def _make_req_headers(use_auth: bool, extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
            hdrs = dict(base_headers) if use_auth else _strip_sensitive_headers(base_headers)
            if extra:
                hdrs.update(extra)
            return hdrs

        def _reset_partial_state() -> None:
            nonlocal completed_ranges, expected_total, etag, last_modified, accepts_ranges
            tmp_file.seek(0)
            tmp_file.truncate(0)
            tmp_file.flush()
            completed_ranges = []
            expected_total = None
            etag = ""
            last_modified = ""
            accepts_ranges = False
            if meta_path is not None:
                try:
                    meta_path.unlink(missing_ok=True)
                except OSError:
                    pass

        try:
            # 1. Zero-byte HEAD check to resolve redirects once and detect hourly rotation cleanly
            try:
                h_status, h_hdrs, h_url, h_auth, h_body, h_close = _open_keepalive_request(
                    resolved_url, "HEAD", _make_req_headers(resolved_send_auth), head_timeout,
                    conn_map=main_conns, orig_host=orig_host,
                )
                try:
                    try:
                        h_body.read(512)
                    except Exception:
                        pass
                finally:
                    h_close(force_close_conn=(h_status >= 400))

                if h_status == 200:
                    resolved_url = h_url
                    resolved_send_auth = h_auth
                    h_ar = h_hdrs.get("accept-ranges", "").lower().strip()
                    h_enc = h_hdrs.get("content-encoding", "").lower().strip()
                    h_etag = (h_hdrs.get("etag") or "").strip()
                    h_lm = (h_hdrs.get("last-modified") or "").strip()
                    h_cl_raw = (h_hdrs.get("content-length") or "").strip()
                    h_total = int(h_cl_raw) if h_cl_raw.isdigit() else None

                    if h_ar == "none" or h_enc not in ("", "identity"):
                        return {"status": "fallback_single", "keep_partial": False, "force_identity": True}

                    if completed_ranges:
                        old_tok = _select_if_range_token(etag, last_modified)
                        new_tok = _select_if_range_token(h_etag, h_lm)
                        rotated = (
                            (expected_total is not None and h_total is not None and h_total != expected_total)
                            or (old_tok and new_tok and old_tok != new_tok)
                            or (h_ar != "" and "bytes" not in h_ar)
                        )
                        if rotated:
                            logger.info(f"{label} upstream archive updated; restarting cleanly with {max_workers} threads.")
                            _reset_partial_state()
                    if h_total and h_total > 0:
                        expected_total = h_total
                    if h_etag:
                        etag = h_etag
                    if h_lm:
                        last_modified = h_lm
                    if "bytes" in h_ar:
                        accepts_ranges = True
                elif h_status in (401, 403) and h_auth:
                    err_detail = f"HTTP {h_status}: Invalid or unauthorized Auth-Key"
                    self._record_source_error(label, err_detail)
                    with self._lock:
                        self._last_source_retry_after[label] = time.time() + 3600.0
                    logger.warning(f"{label} {err_detail}")
                    return {"status": "fatal", "keep_partial": False}
                elif h_status == 429:
                    ra_sec = _parse_retry_after(h_hdrs.get("retry-after"))
                    if ra_sec is None:
                        ra_sec = 21600.0
                    with self._lock:
                        self._last_source_retry_after[label] = time.time() + max(60.0, ra_sec)
                    mins = int(round(ra_sec / 60.0))
                    self._record_source_error(label, f"HTTP 429 (Abuse.ch quota/rate limit; retry in ~{mins} min)")
                    return {"status": "fatal", "keep_partial": bool(completed_ranges and accepts_ranges and _select_if_range_token(etag, last_modified))}
                # Note: cross-host 403/405/501 (e.g. GET-only presigned S3 URLs) simply falls through to GET probe
            except Exception as head_err:
                if is_socket_permission_error(head_err):
                    msg = self._format_source_error(url, head_err)
                    self._record_source_error(label, msg)
                    logger.warning(f"{label} blocked by socket permissions/firewall: {msg}")
                    return {"status": "fatal", "keep_partial": bool(completed_ranges and accepts_ranges and _select_if_range_token(etag, last_modified))}

            # 2. If HEAD didn't give expected_total/accepts_ranges (or to confirm Range support keeping every byte), run 64 KB GET probe
            probe_retries = 0
            while not (expected_total and expected_total > 0 and accepts_ranges):
                if completed_ranges and expected_total is not None:
                    gaps = _missing_ranges(expected_total, completed_ranges)
                    if not gaps:
                        return {
                            "status": "complete",
                            "downloaded": expected_total,
                            "expected_total": expected_total,
                            "etag": etag,
                            "last_modified": last_modified,
                            "accepts_ranges": accepts_ranges,
                            "completed_ranges": completed_ranges,
                        }
                    p_start = gaps[0][0]
                    p_end_excl = min(gaps[0][1], p_start + _FULL_EXPORT_PROBE_BYTES)
                    if_tok = _select_if_range_token(etag, last_modified)
                else:
                    p_start = 0
                    p_end_excl = _FULL_EXPORT_PROBE_BYTES
                    if_tok = ""

                extra_hdrs = {"Range": f"bytes={p_start}-{p_end_excl - 1}"}
                if if_tok:
                    extra_hdrs["If-Range"] = if_tok

                try:
                    p_status, p_hdrs, p_url, p_auth, p_body, p_close = _open_keepalive_request(
                        resolved_url, "GET", _make_req_headers(resolved_send_auth, extra_hdrs), chunk_timeout,
                        conn_map=main_conns, orig_host=orig_host,
                    )
                except Exception as p_err:
                    if is_socket_permission_error(p_err):
                        msg = self._format_source_error(url, p_err)
                        self._record_source_error(label, msg)
                        return {"status": "fatal", "keep_partial": bool(completed_ranges and accepts_ranges and _select_if_range_token(etag, last_modified))}
                    probe_retries += 1
                    if probe_retries <= 3:
                        time.sleep(1.5 * probe_retries)
                        continue
                    msg = self._format_source_error(url, p_err)
                    self._record_source_error(label, msg)
                    return {"status": "fallback_single", "keep_partial": bool(completed_ranges and accepts_ranges and _select_if_range_token(etag, last_modified)), "force_identity": True}

                if p_status == 206:
                    p_enc = p_hdrs.get("content-encoding", "").lower().strip()
                    if p_enc not in ("", "identity"):
                        p_close(force_close_conn=True)
                        return {"status": "fallback_single", "keep_partial": False, "force_identity": True}
                    parsed_cr = _parse_content_range(p_hdrs.get("content-range"))
                    if parsed_cr is None or parsed_cr[0] != p_start or parsed_cr[2] is None:
                        p_close(force_close_conn=True)
                        return {"status": "fallback_single", "keep_partial": False, "force_identity": True}
                    cr_start, cr_end, cr_total = parsed_cr
                    if expected_total is not None and cr_total != expected_total:
                        p_close(force_close_conn=True)
                        if not range_reset_done:
                            range_reset_done = True
                            _reset_partial_state()
                            continue
                        self._record_source_error(label, "Remote archive changed during resume")
                        return {"status": "fatal", "keep_partial": False}

                    # Read & persist probe bytes immediately (0 bytes wasted)
                    p_limit = min(cr_end + 1, p_end_excl)
                    cursor = cr_start
                    non_csv_err = None
                    try:
                        while cursor < p_limit:
                            want = min(65536, p_limit - cursor)
                            buf = p_body.read(want)
                            if not buf:
                                break
                            if cursor == 0 and buf:
                                peek = buf.lstrip()
                                if peek.startswith(b"{") or peek.lower().startswith((b"<!doctype", b"<html")):
                                    non_csv_err = self._extract_error_snippet(peek[:1024])
                                    break
                            tmp_file.seek(cursor)
                            tmp_file.write(buf)
                            cursor += len(buf)
                    except http.client.IncompleteRead as ir:
                        if ir.partial:
                            part_b = ir.partial[:max(0, p_limit - cursor)]
                            if part_b:
                                tmp_file.seek(cursor)
                                tmp_file.write(part_b)
                                cursor += len(part_b)
                    except Exception:
                        p_close(force_close_conn=True)
                    else:
                        p_close(force_close_conn=(cursor < cr_end + 1 or non_csv_err is not None))

                    if non_csv_err is not None:
                        self._record_source_error(label, f"Server returned non-CSV response: {non_csv_err}")
                        return {"status": "corrupt", "keep_partial": False}

                    resolved_url = p_url
                    resolved_send_auth = p_auth
                    expected_total = cr_total
                    accepts_ranges = True
                    if p_hdrs.get("etag"):
                        etag = p_hdrs["etag"].strip()
                    if p_hdrs.get("last-modified"):
                        last_modified = p_hdrs["last-modified"].strip()
                    if cursor > cr_start:
                        completed_ranges = _merge_ranges(completed_ranges + [(cr_start, cursor)])
                        tmp_file.flush()
                        if meta_path is not None and _select_if_range_token(etag, last_modified):
                            self._save_partial_meta(
                                meta_path, url_hash, etag, last_modified, expected_total,
                                _total_covered_bytes(completed_ranges), True, completed_ranges=completed_ranges,
                            )
                        if progress_cb:
                            progress_cb(_total_covered_bytes(completed_ranges), expected_total, p_start > 0)
                    break

                if p_status == 200:
                    if completed_ranges and not range_reset_done:
                        # Hourly dump rotated (If-Range triggered 200) — drop old partial cleanly and re-probe once!
                        p_close(force_close_conn=True)
                        range_reset_done = True
                        logger.info(f"{label} upstream archive rotated during resume; restarting with {max_workers} threads.")
                        _reset_partial_state()
                        continue
                    p_close(force_close_conn=True)
                    return {"status": "fallback_single", "keep_partial": False, "force_identity": True}

                if p_status == 416:
                    p_close(force_close_conn=True)
                    if not range_reset_done:
                        range_reset_done = True
                        _reset_partial_state()
                        continue
                    return {"status": "fallback_single", "keep_partial": False, "force_identity": True}

                try:
                    raw_err = p_body.read(512)
                except Exception:
                    raw_err = b""
                p_close(force_close_conn=True)
                snippet = self._extract_error_snippet(raw_err) if raw_err else ""
                if p_status in (401, 403):
                    if not p_auth and resolved_url != url and re_resolves < max_re_resolves:
                        re_resolves += 1
                        resolved_url = url
                        resolved_send_auth = True
                        continue
                    self._record_source_error(label, f"HTTP {p_status}: {snippet or 'Unauthorized Auth-Key'}")
                    with self._lock:
                        self._last_source_retry_after[label] = time.time() + 3600.0
                    return {"status": "fatal", "keep_partial": False}
                if p_status == 429:
                    ra_sec = _parse_retry_after(p_hdrs.get("retry-after"))
                    if self._is_quota_429(ra_sec, snippet):
                        wait_s = ra_sec if ra_sec is not None else 21600.0
                        with self._lock:
                            self._last_source_retry_after[label] = time.time() + max(60.0, wait_s)
                        mins = int(round(wait_s / 60.0))
                        self._record_source_error(label, f"HTTP 429: {snippet or 'rate limit'} (Abuse.ch quota; retry in ~{mins} min)")
                        return {"status": "fatal", "keep_partial": bool(completed_ranges and accepts_ranges and _select_if_range_token(etag, last_modified))}
                    probe_retries += 1
                    if probe_retries <= 3:
                        time.sleep(min(25.0, max(1.0, ra_sec or 3.0)))
                        continue
                    self._record_source_error(label, f"HTTP 429: {snippet or 'rate limited'}")
                    return {"status": "fatal", "keep_partial": bool(completed_ranges and accepts_ranges and _select_if_range_token(etag, last_modified))}
                if p_status in _RETRYABLE_HTTP_CODES and probe_retries < 4:
                    probe_retries += 1
                    ra_sec = _parse_retry_after(p_hdrs.get("retry-after"))
                    delay = min(20.0, ra_sec) if (ra_sec is not None and ra_sec <= 60.0) else min(12.0, 1.5 * (2 ** (probe_retries - 1)))
                    time.sleep(delay)
                    continue
                self._record_source_error(label, f"HTTP {p_status}: {snippet or 'Export request failed'}")
                return {"status": "fatal", "keep_partial": bool(completed_ranges and accepts_ranges and _select_if_range_token(etag, last_modified))}

            # 3. Check if already complete after HEAD/probe
            assert expected_total is not None and expected_total > 0
            gaps = _missing_ranges(expected_total, completed_ranges)
            if not gaps:
                return {
                    "status": "complete",
                    "downloaded": expected_total,
                    "expected_total": expected_total,
                    "etag": etag,
                    "last_modified": last_modified,
                    "accepts_ranges": accepts_ranges,
                    "completed_ranges": completed_ranges,
                }

            # 4. Adaptive Multi-Threaded Segmented Range Download
            remaining_bytes = sum(e - s for s, e in gaps)
            was_resumed = bool(completed_ranges)
            chunk_size = _choose_export_chunk_size(remaining_bytes, expected_total, max_workers)
            segments = _split_ranges(gaps, chunk_size)
            pool_size = max(1, min(max_workers, len(segments)))
            initial_workers = min(pool_size, _FULL_EXPORT_MIN_INITIAL_WORKERS)
            if remaining_bytes <= 16 * 1024 * 1024:
                initial_workers = pool_size

            work_q: deque = deque((s, e, 0, 0) for s, e in segments)  # (start, end_excl, retries, partial_drops)
            state_lock = threading.Lock()
            state_cond = threading.Condition(state_lock)
            abort_event = threading.Event()
            validator_tok = _select_if_range_token(etag, last_modified)

            shared: Dict[str, Any] = {
                "completed_ranges": list(completed_ranges),
                "covered_bytes": _total_covered_bytes(completed_ranges),
                "session_bytes": 0,
                "bytes_since_meta": 0,
                "last_prog_ts": time.monotonic(),
                "start_ts": time.monotonic(),
                "speed_samples": deque(),  # (ts, bytes_delta)
                "in_flight": 0,
                "target_workers": initial_workers,
                "peak_workers": initial_workers,
                "clean_chunks_since_ramp": 0,
                "throttled": False,
                "backoff_until": 0.0,
                "fallback_single": False,
                "upstream_changed": False,
                "corrupt": False,
                "fatal_error": None,
                "keep_partial": False,
            }

            logger.info(
                f"{label} downloading {remaining_bytes / (1024 * 1024):.1f} MB remaining "
                f"in {len(segments)} parallel segments (starting {initial_workers} threads, max {pool_size})..."
            )

            def _update_speed_and_progress(force: bool = False) -> None:
                now_m = time.monotonic()
                samples = shared["speed_samples"]
                cutoff = now_m - 4.0
                while samples and samples[0][0] < cutoff:
                    samples.popleft()
                if samples:
                    win_bytes = sum(b for _, b in samples)
                    dt = max(0.25, now_m - samples[0][0])
                    self._last_dl_speed_bps = win_bytes / dt
                else:
                    dt_all = max(0.25, now_m - shared["start_ts"])
                    self._last_dl_speed_bps = shared["session_bytes"] / dt_all
                self._last_dl_workers = shared["target_workers"]
                self._last_dl_peak_workers = shared["peak_workers"]
                if progress_cb and (force or (now_m - shared["last_prog_ts"]) >= 0.35):
                    shared["last_prog_ts"] = now_m
                    cov = shared["covered_bytes"]
                    progress_cb(cov, expected_total, was_resumed)

            def _persist_meta_locked(force: bool = False) -> None:
                if meta_path is None or not accepts_ranges or not validator_tok:
                    return
                if not force and shared["bytes_since_meta"] < _FULL_EXPORT_META_SAVE_INTERVAL_BYTES:
                    return
                try:
                    tmp_file.flush()
                except Exception:
                    return
                merged_now = _merge_ranges(shared["completed_ranges"])
                shared["completed_ranges"] = merged_now
                shared["covered_bytes"] = _total_covered_bytes(merged_now)
                shared["bytes_since_meta"] = 0
                self._save_partial_meta(
                    meta_path, url_hash, etag, last_modified, expected_total,
                    shared["covered_bytes"], accepts_ranges, completed_ranges=merged_now,
                )

            def _record_written_locked(start_pos: int, data: bytes) -> None:
                tmp_file.seek(start_pos)
                tmp_file.write(data)
                n = len(data)
                shared["completed_ranges"].append((start_pos, start_pos + n))
                shared["covered_bytes"] += n
                shared["session_bytes"] += n
                shared["bytes_since_meta"] += n
                now_m = time.monotonic()
                shared["speed_samples"].append((now_m, n))
                if len(shared["completed_ranges"]) > 64:
                    shared["completed_ranges"] = _merge_ranges(shared["completed_ranges"])
                    shared["covered_bytes"] = _total_covered_bytes(shared["completed_ranges"])
                _update_speed_and_progress(force=False)
                _persist_meta_locked(force=False)

            def _throttle_down_locked(delay_sec: float) -> None:
                shared["throttled"] = True
                shared["clean_chunks_since_ramp"] = 0
                if shared["target_workers"] > 1:
                    shared["target_workers"] = max(1, shared["target_workers"] // 2)
                shared["backoff_until"] = max(shared["backoff_until"], time.monotonic() + delay_sec)
                state_cond.notify_all()

            def _on_clean_chunk_locked() -> None:
                if not shared["throttled"] and shared["target_workers"] < pool_size:
                    shared["clean_chunks_since_ramp"] += 1
                    if shared["clean_chunks_since_ramp"] >= _FULL_EXPORT_RAMP_CHUNKS_PER_STEP:
                        shared["clean_chunks_since_ramp"] = 0
                        shared["target_workers"] = min(pool_size, shared["target_workers"] + _FULL_EXPORT_RAMP_STEP)
                        shared["peak_workers"] = max(shared["peak_workers"], shared["target_workers"])
                        state_cond.notify_all()

            def _re_resolve_url(stale_gen: int, seg_start: int, seg_end: int) -> Tuple[str, bool, int]:
                nonlocal resolved_url, resolved_send_auth, url_gen, re_resolves
                with resolve_lock:
                    if url_gen != stale_gen:
                        return resolved_url, resolved_send_auth, url_gen
                    if re_resolves >= max_re_resolves:
                        return resolved_url, resolved_send_auth, url_gen
                    re_resolves += 1
                    r_conns: Dict[Tuple[str, str], http.client.HTTPConnection] = {}
                    try:
                        rh = _make_req_headers(True, {"Range": f"bytes={seg_start}-{min(seg_end - 1, seg_start + 63)}"})
                        rs, rhdrs, rurl, rauth, rbody, rclose = _open_keepalive_request(
                            url, "GET", rh, head_timeout, conn_map=r_conns, orig_host=orig_host
                        )
                        try:
                            if rs == 206:
                                resolved_url = rurl
                                resolved_send_auth = rauth
                                url_gen += 1
                        finally:
                            rclose(force_close_conn=True)
                    finally:
                        _close_thread_conns(r_conns)
                    return resolved_url, resolved_send_auth, url_gen

            def _worker_loop() -> None:
                local_conns: Dict[Tuple[str, str], http.client.HTTPConnection] = {}
                try:
                    while not abort_event.is_set():
                        sleep_wait = 0.0
                        with state_cond:
                            while not abort_event.is_set():
                                if not work_q:
                                    return
                                if shared["in_flight"] >= shared["target_workers"]:
                                    state_cond.wait(timeout=0.25)
                                    continue
                                wait_b = shared["backoff_until"] - time.monotonic()
                                if wait_b > 0:
                                    sleep_wait = min(wait_b, 2.0)
                                    break
                                seg_start, seg_end, retries, partial_drops = work_q.popleft()
                                shared["in_flight"] += 1
                                break
                            else:
                                return
                        if sleep_wait > 0:
                            abort_event.wait(timeout=sleep_wait)
                            continue

                        cursor = seg_start
                        bytes_this = 0
                        req_ok = False
                        force_close_sock = False
                        requeue_item = None
                        try:
                            with resolve_lock:
                                cur_url = resolved_url
                                cur_send_auth = resolved_send_auth
                                cur_gen = url_gen

                            extra = {"Range": f"bytes={seg_start}-{seg_end - 1}"}
                            if validator_tok:
                                extra["If-Range"] = validator_tok

                            status, hdrs, final_url, final_auth, body_obj, close_fn = _open_keepalive_request(
                                cur_url, "GET", _make_req_headers(cur_send_auth, extra), chunk_timeout,
                                conn_map=local_conns, orig_host=orig_host,
                            )

                            if status == 206:
                                c_enc = hdrs.get("content-encoding", "").lower().strip()
                                parsed_cr = _parse_content_range(hdrs.get("content-range"))
                                if c_enc not in ("", "identity") or parsed_cr is None or parsed_cr[0] != seg_start:
                                    close_fn(force_close_conn=True)
                                    with state_cond:
                                        shared["fallback_single"] = True
                                        shared["keep_partial"] = bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                    abort_event.set()
                                    continue
                                _cr_s, cr_e, cr_tot = parsed_cr
                                if cr_tot is not None and cr_tot != expected_total:
                                    close_fn(force_close_conn=True)
                                    with state_cond:
                                        shared["upstream_changed"] = True
                                    abort_event.set()
                                    continue
                                seg_limit = min(cr_e + 1, seg_end)
                                if seg_limit <= seg_start:
                                    close_fn(force_close_conn=True)
                                    raise IOError(f"Invalid Content-Range end {cr_e} for start {seg_start}")

                                try:
                                    while cursor < seg_limit and not abort_event.is_set():
                                        buf = body_obj.read(min(262144, seg_limit - cursor))
                                        if not buf:
                                            break
                                        if len(buf) > (seg_limit - cursor):
                                            buf = buf[:seg_limit - cursor]
                                        with state_lock:
                                            _record_written_locked(cursor, buf)
                                        cursor += len(buf)
                                        bytes_this += len(buf)
                                except http.client.IncompleteRead as ir:
                                    force_close_sock = True
                                    if ir.partial and not abort_event.is_set():
                                        part_b = ir.partial[:max(0, seg_limit - cursor)]
                                        if part_b:
                                            with state_lock:
                                                _record_written_locked(cursor, part_b)
                                            cursor += len(part_b)
                                            bytes_this += len(part_b)
                                except (http.client.HTTPException, OSError, EOFError, ssl.SSLError) as r_err:
                                    force_close_sock = True
                                    if is_socket_permission_error(r_err):
                                        msg = self._format_source_error(url, r_err)
                                        self._record_source_error(label, msg)
                                        with state_cond:
                                            shared["fatal_error"] = msg
                                            shared["keep_partial"] = bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                        abort_event.set()
                                        continue
                                finally:
                                    close_fn(force_close_conn=(force_close_sock or abort_event.is_set() or cursor < cr_e + 1))

                                if abort_event.is_set():
                                    continue

                                if cursor >= seg_end:
                                    req_ok = True
                                elif bytes_this > 0 and cursor == cr_e + 1:
                                    # Valid bounded sub-range; fetch remainder without burning retries
                                    req_ok = True
                                    requeue_item = (cursor, seg_end, retries, partial_drops)
                                elif bytes_this > 0 and partial_drops < 16:
                                    requeue_item = (cursor, seg_end, retries, partial_drops + 1)
                                elif retries < _FULL_EXPORT_CHUNK_MAX_RETRIES:
                                    requeue_item = (cursor, seg_end, retries + 1, partial_drops)
                                    time.sleep(min(8.0, 1.0 * (2 ** retries)))
                                else:
                                    msg = f"Truncated transfer ({shared['covered_bytes']}/{expected_total} bytes)"
                                    self._record_source_error(label, msg)
                                    with state_cond:
                                        shared["fatal_error"] = msg
                                        shared["keep_partial"] = bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                    abort_event.set()

                            elif status == 200:
                                close_fn(force_close_conn=True)
                                with state_cond:
                                    shared["upstream_changed"] = True
                                    shared["keep_partial"] = False
                                abort_event.set()

                            elif status == 416:
                                close_fn(force_close_conn=True)
                                with state_cond:
                                    shared["upstream_changed"] = True
                                    shared["keep_partial"] = False
                                abort_event.set()

                            elif status in (401, 403, 404, 410):
                                try:
                                    raw_e = body_obj.read(512)
                                except Exception:
                                    raw_e = b""
                                close_fn(force_close_conn=True)
                                if not cur_send_auth and cur_url != url and re_resolves < max_re_resolves and retries < _FULL_EXPORT_CHUNK_MAX_RETRIES:
                                    _re_resolve_url(cur_gen, cursor, seg_end)
                                    requeue_item = (cursor, seg_end, retries + 1, partial_drops)
                                else:
                                    snippet = self._extract_error_snippet(raw_e) if raw_e else f"HTTP {status}"
                                    msg = f"HTTP {status}: {snippet}"
                                    self._record_source_error(label, msg)
                                    if status in (401, 403):
                                        with self._lock:
                                            self._last_source_retry_after[label] = time.time() + 3600.0
                                    with state_cond:
                                        shared["fatal_error"] = msg
                                        shared["keep_partial"] = status not in (401, 403) and bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                    abort_event.set()

                            elif status == 429:
                                try:
                                    raw_e = body_obj.read(512)
                                except Exception:
                                    raw_e = b""
                                close_fn(force_close_conn=True)
                                snippet = self._extract_error_snippet(raw_e) if raw_e else ""
                                ra_sec = _parse_retry_after(hdrs.get("retry-after"))
                                if self._is_quota_429(ra_sec, snippet):
                                    wait_s = ra_sec if ra_sec is not None else 21600.0
                                    with self._lock:
                                        self._last_source_retry_after[label] = time.time() + max(60.0, wait_s)
                                    mins = int(round(wait_s / 60.0))
                                    msg = f"HTTP 429: {snippet or 'rate limit'} (Abuse.ch quota/rate limit; retry in ~{mins} min)"
                                    self._record_source_error(label, msg)
                                    with state_cond:
                                        shared["fatal_error"] = msg
                                        shared["keep_partial"] = bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                    abort_event.set()
                                elif retries < _FULL_EXPORT_CHUNK_MAX_RETRIES:
                                    delay = min(25.0, max(1.5, ra_sec or (2.0 * (retries + 1))))
                                    with state_cond:
                                        _throttle_down_locked(delay)
                                    requeue_item = (cursor, seg_end, retries + 1, partial_drops)
                                else:
                                    msg = f"HTTP 429: {snippet or 'rate limited'}"
                                    self._record_source_error(label, msg)
                                    with state_cond:
                                        shared["fatal_error"] = msg
                                        shared["keep_partial"] = bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                    abort_event.set()

                            elif status in _RETRYABLE_HTTP_CODES and retries < _FULL_EXPORT_CHUNK_MAX_RETRIES:
                                try:
                                    body_obj.read(512)
                                except Exception:
                                    pass
                                close_fn(force_close_conn=True)
                                ra_sec = _parse_retry_after(hdrs.get("retry-after"))
                                delay = min(20.0, ra_sec) if (ra_sec is not None and ra_sec <= 60.0) else min(12.0, 1.5 * (2 ** retries))
                                if status == 503:
                                    with state_cond:
                                        _throttle_down_locked(delay)
                                else:
                                    abort_event.wait(timeout=delay)
                                requeue_item = (cursor, seg_end, retries + 1, partial_drops)
                            else:
                                try:
                                    raw_e = body_obj.read(512)
                                except Exception:
                                    raw_e = b""
                                close_fn(force_close_conn=True)
                                snippet = self._extract_error_snippet(raw_e) if raw_e else f"HTTP {status}"
                                msg = f"HTTP {status}: {snippet}"
                                self._record_source_error(label, msg)
                                with state_cond:
                                    shared["fatal_error"] = msg
                                    shared["keep_partial"] = bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                abort_event.set()
                        except Exception as w_err:
                            if is_socket_permission_error(w_err):
                                msg = self._format_source_error(url, w_err)
                                self._record_source_error(label, msg)
                                with state_cond:
                                    shared["fatal_error"] = msg
                                    shared["keep_partial"] = bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                abort_event.set()
                            elif bytes_this > 0 and partial_drops < 16:
                                requeue_item = (cursor, seg_end, retries, partial_drops + 1)
                            elif retries < _FULL_EXPORT_CHUNK_MAX_RETRIES:
                                requeue_item = (cursor, seg_end, retries + 1, partial_drops)
                                abort_event.wait(timeout=min(10.0, 1.25 * (2 ** retries)))
                            else:
                                msg = self._format_source_error(url, w_err)
                                self._record_source_error(label, msg)
                                with state_cond:
                                    shared["fatal_error"] = msg
                                    shared["keep_partial"] = bool(accepts_ranges and validator_tok and shared["covered_bytes"] > 0)
                                abort_event.set()
                        finally:
                            with state_cond:
                                shared["in_flight"] -= 1
                                if requeue_item is not None and not abort_event.is_set():
                                    # Prioritize remaining sub-ranges of current segment so gaps close quickly
                                    work_q.appendleft(requeue_item)
                                if req_ok and not abort_event.is_set():
                                    _on_clean_chunk_locked()
                                state_cond.notify_all()
                finally:
                    _close_thread_conns(local_conns)

            with ThreadPoolExecutor(max_workers=pool_size, thread_name_prefix="sig_dl") as pool:
                futs = [pool.submit(_worker_loop) for _ in range(pool_size)]
                for fut in futs:
                    try:
                        fut.result()
                    except Exception:
                        pass

            with state_lock:
                final_ranges = _merge_ranges(shared["completed_ranges"])
                final_cov = _total_covered_bytes(final_ranges)
                shared["completed_ranges"] = final_ranges
                shared["covered_bytes"] = final_cov
                _update_speed_and_progress(force=True)
                if accepts_ranges and validator_tok and final_cov > 0 and meta_path is not None:
                    try:
                        tmp_file.flush()
                    except Exception:
                        pass
                    self._save_partial_meta(
                        meta_path, url_hash, etag, last_modified, expected_total,
                        final_cov, accepts_ranges, completed_ranges=final_ranges,
                    )

            if shared["upstream_changed"]:
                return {"status": "restart", "keep_partial": False}
            if shared["fallback_single"]:
                return {"status": "fallback_single", "keep_partial": shared["keep_partial"], "force_identity": True}
            if shared["corrupt"]:
                return {"status": "corrupt", "keep_partial": False}
            if not _missing_ranges(expected_total, final_ranges):
                elapsed = max(0.05, time.monotonic() - shared["start_ts"])
                rate_mb = (shared["session_bytes"] / (1024 * 1024)) / elapsed
                logger.info(
                    f"{label} parallel download complete ({expected_total / (1024 * 1024):.1f} MB, "
                    f"avg {rate_mb:.2f} MB/s, peak {shared['peak_workers']} threads)."
                )
                return {
                    "status": "complete",
                    "downloaded": expected_total,
                    "expected_total": expected_total,
                    "etag": etag,
                    "last_modified": last_modified,
                    "accepts_ranges": accepts_ranges,
                    "completed_ranges": final_ranges,
                }
            return {
                "status": "fatal",
                "keep_partial": shared["keep_partial"],
                "error": shared["fatal_error"] or f"Truncated transfer ({final_cov}/{expected_total} bytes)",
            }
        finally:
            _close_thread_conns(main_conns)

    def _iter_remote_csv_rows(
        self,
        url: str,
        timeout: int = 45,
        headers: Optional[Dict[str, str]] = None,
        label: str = "Abuse.ch Export",
        progress_cb: Optional[Callable[[int, Optional[int], bool], None]] = None,
    ) -> Iterator[List[str]]:
        """
        Streams a remote Abuse.ch CSV, .gz, or .zip export. Full exports use adaptive
        multi-threaded HTTP Range downloading with exact interval resume metadata; smaller
        exports and non-rangeable servers use validator-safe single-stream resume with
        full Content-Length / archive completeness checks and resilient CSV line decoding.
        """
        is_full_export = ("full" in label.lower() or "/full." in url.lower())
        max_resumes = _FULL_EXPORT_MAX_RESUMES if is_full_export else 4
        req_timeout = max(timeout, 90 if is_full_export else (60 if url.lower().endswith(".zip") else timeout))
        tmp_file = None
        decoded_tmp = None
        part_path: Optional[Path] = None
        meta_path: Optional[Path] = None
        url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
        keep_partial_on_exit = False
        corrupt_discarded = False
        archive_parsed_ok = False
        is_zip = url.lower().endswith(".zip")
        is_gzip = url.lower().endswith(".gz")
        completed_ranges: List[Tuple[int, int]] = []
        downloaded = 0
        expected_total: Optional[int] = None
        etag = ""
        last_modified = ""
        accepts_ranges = False
        last_content_enc = ""
        self._last_dl_speed_bps = 0.0
        self._last_dl_workers = 0
        self._last_dl_peak_workers = 0

        try:
            if is_full_export:
                try:
                    self.db_path.parent.mkdir(parents=True, exist_ok=True)
                    cand_part, cand_meta = self._get_export_cache_paths(label)
                    completed_ranges, expected_total, etag, last_modified, accepts_ranges = self._load_partial_state_ranges(
                        cand_part, cand_meta, url_hash
                    )
                    downloaded = _total_covered_bytes(completed_ranges)
                    if completed_ranges:
                        tmp_file = open(cand_part, "r+b")
                    else:
                        tmp_file = open(cand_part, "w+b")
                    part_path, meta_path = cand_part, cand_meta
                except OSError:
                    part_path = None
                    meta_path = None
                    completed_ranges = []
                    downloaded = 0
                    expected_total = None
                    etag = ""
                    last_modified = ""
                    accepts_ranges = False
                    tmp_file = tempfile.TemporaryFile()
            else:
                tmp_file = tempfile.TemporaryFile()

            archive_ready = False
            range_reset_done = False
            range_unsupported = False
            force_identity = False
            resumes_used = 0
            subranges_used = 0
            max_subranges = max(128, max_resumes * 4)
            no_progress_errors = 0

            # If a previous run finished downloading the exact full archive before parsing, validate & reuse it
            if (
                expected_total is not None
                and expected_total > 0
                and completed_ranges
                and not _missing_ranges(expected_total, completed_ranges)
            ):
                tmp_file.seek(0)
                if is_zip and zipfile.is_zipfile(tmp_file):
                    tmp_file.seek(0)
                    with zipfile.ZipFile(tmp_file) as zf_chk:
                        if zf_chk.namelist():
                            archive_ready = True
                            downloaded = expected_total
                            logger.info(f"{label} reusing completed cached archive ({downloaded:,} bytes).")
                if not archive_ready:
                    tmp_file.seek(0)
                    tmp_file.truncate(0)
                    completed_ranges = []
                    downloaded = 0
                    expected_total = None
                    etag = ""
                    last_modified = ""
                    accepts_ranges = False
                    self._cleanup_partial_files(part_path, meta_path)
                    if part_path is not None:
                        tmp_file.close()
                        tmp_file = open(part_path, "w+b")

            # Fast path for full exports: adaptive multi-threaded segmented HTTP Range download
            if not archive_ready and is_full_export and _get_download_worker_count(_FULL_EXPORT_DEFAULT_WORKERS) >= 1:
                parallel_restarts = 0
                while parallel_restarts < 2 and not archive_ready:
                    p_res = self._download_full_export_parallel(
                        url=url,
                        headers=headers,
                        label=label,
                        tmp_file=tmp_file,
                        part_path=part_path,
                        meta_path=meta_path,
                        url_hash=url_hash,
                        completed_ranges=completed_ranges,
                        expected_total=expected_total,
                        etag=etag,
                        last_modified=last_modified,
                        accepts_ranges=accepts_ranges,
                        req_timeout=req_timeout,
                        progress_cb=progress_cb,
                    )
                    p_status = p_res.get("status")
                    if p_status == "complete":
                        downloaded = int(p_res["downloaded"])
                        expected_total = int(p_res["expected_total"])
                        etag = str(p_res.get("etag") or etag)
                        last_modified = str(p_res.get("last_modified") or last_modified)
                        accepts_ranges = bool(p_res.get("accepts_ranges", True))
                        completed_ranges = list(p_res.get("completed_ranges") or [(0, downloaded)])
                        tmp_file.flush()
                        tmp_file.seek(0)
                        magic = tmp_file.read(16)
                        tmp_file.seek(0)
                        if magic.startswith(b"PK"):
                            is_zip = True
                        if magic.startswith(b"\x1f\x8b"):
                            is_gzip = True
                        if is_zip:
                            try:
                                if not zipfile.is_zipfile(tmp_file):
                                    raise zipfile.BadZipFile("Downloaded archive incomplete or invalid ZIP")
                                tmp_file.seek(0)
                                with zipfile.ZipFile(tmp_file) as zf_chk:
                                    if not zf_chk.namelist():
                                        raise zipfile.BadZipFile("ZIP archive is empty")
                            except zipfile.BadZipFile as bz_err:
                                self._record_source_error(label, str(bz_err))
                                logger.warning(f"{label} corrupt archive discarded: {bz_err}")
                                corrupt_discarded = True
                                self._cleanup_partial_files(part_path, meta_path)
                                return
                        with self._lock:
                            self._last_source_errors.pop(label, None)
                        archive_ready = True
                        break
                    if p_status == "restart":
                        parallel_restarts += 1
                        tmp_file.seek(0)
                        tmp_file.truncate(0)
                        completed_ranges = []
                        downloaded = 0
                        expected_total = None
                        etag = ""
                        last_modified = ""
                        accepts_ranges = False
                        if meta_path is not None:
                            try:
                                meta_path.unlink(missing_ok=True)
                            except OSError:
                                pass
                        continue
                    if p_status == "corrupt":
                        corrupt_discarded = True
                        self._cleanup_partial_files(part_path, meta_path)
                        return
                    if p_status == "fatal":
                        keep_partial_on_exit = bool(p_res.get("keep_partial"))
                        logger.warning(f"{label} parallel download stopped: {p_res.get('error') or self._last_source_errors.get(label, '')}")
                        return
                    # p_status == "fallback_single"
                    force_identity = bool(p_res.get("force_identity", True))
                    range_unsupported = True
                    tmp_file.seek(0)
                    tmp_file.truncate(0)
                    completed_ranges = []
                    downloaded = 0
                    expected_total = None
                    etag = ""
                    last_modified = ""
                    accepts_ranges = False
                    if meta_path is not None:
                        try:
                            meta_path.unlink(missing_ok=True)
                        except OSError:
                            pass
                    break

            while not archive_ready:
                bytes_this_attempt = 0
                resumed_this_attempt = False
                if_range_tok = _select_if_range_token(etag, last_modified)
                can_resume_encoding = last_content_enc in ("", "identity")
                want_range = (
                    downloaded > 0
                    and can_resume_encoding
                    and not range_unsupported
                    and bool(if_range_tok)
                )
                req_headers = {
                    "User-Agent": _USER_AGENT,
                    "Accept-Encoding": "identity" if (is_zip or want_range or force_identity) else "gzip, deflate",
                }
                if headers:
                    req_headers.update(headers)
                if want_range:
                    req_headers["Range"] = f"bytes={downloaded}-"
                    req_headers["If-Range"] = if_range_tok
                    resumed_this_attempt = True
                    if progress_cb:
                        progress_cb(downloaded, expected_total, True)
                    logger.info(
                        f"{label} resuming at {downloaded:,}/{expected_total or '?'} bytes "
                        f"(resume {resumes_used}/{max_resumes})..."
                    )

                req = urllib.request.Request(url, headers=req_headers)
                try:
                    with urlopen_with_windows_ca(req, timeout=req_timeout) as resp:
                        status = getattr(resp, "status", 200) or 200
                        hdr_ar = (resp.headers.get("Accept-Ranges") or "").lower().strip()
                        if "bytes" in hdr_ar:
                            accepts_ranges = True
                        resp_etag = (resp.headers.get("ETag") or "").strip()
                        resp_lm = (resp.headers.get("Last-Modified") or "").strip()
                        content_enc = (resp.headers.get("Content-Encoding") or "").lower().strip()
                        cl_hdr = resp.headers.get("Content-Length")
                        cr_hdr = resp.headers.get("Content-Range")
                        chunk_expected_end: Optional[int] = None

                        if status == 200:
                            if downloaded > 0:
                                # Server ignored Range or If-Range detected that the hourly dump changed
                                if resumed_this_attempt and range_reset_done:
                                    # Server repeatedly ignored Range; stop attempting Range resumes
                                    range_unsupported = True
                                tmp_file.seek(0)
                                tmp_file.truncate(0)
                                downloaded = 0
                                expected_total = None
                                etag = ""
                                last_modified = ""
                                is_zip = url.lower().endswith(".zip")
                                is_gzip = url.lower().endswith(".gz")
                                range_reset_done = True
                                resumed_this_attempt = False
                                if meta_path is not None:
                                    try:
                                        meta_path.unlink(missing_ok=True)
                                    except OSError:
                                        pass
                            last_content_enc = content_enc
                            if "bytes" in hdr_ar:
                                accepts_ranges = True
                            elif hdr_ar == "none":
                                accepts_ranges = False
                                range_unsupported = True
                            else:
                                accepts_ranges = False
                            if resp_etag:
                                etag = resp_etag
                            if resp_lm:
                                last_modified = resp_lm
                            if cl_hdr and cl_hdr.strip().isdigit():
                                expected_total = int(cl_hdr.strip())
                                chunk_expected_end = expected_total
                        elif status == 206:
                            parsed_cr = _parse_content_range(cr_hdr)
                            if parsed_cr is None:
                                raise IOError(f"Invalid Content-Range header during resume: {cr_hdr!r}")
                            cr_start, cr_end, cr_total = parsed_cr
                            if cr_start != downloaded:
                                raise IOError(
                                    f"Mismatched Content-Range start ({cr_start} != expected {downloaded})"
                                )
                            if expected_total is not None and cr_total is not None and cr_total != expected_total:
                                # Upstream file changed size — restart cleanly instead of splicing bytes
                                tmp_file.seek(0)
                                tmp_file.truncate(0)
                                downloaded = 0
                                expected_total = None
                                etag = ""
                                last_modified = ""
                                is_zip = url.lower().endswith(".zip")
                                is_gzip = url.lower().endswith(".gz")
                                if meta_path is not None:
                                    try:
                                        meta_path.unlink(missing_ok=True)
                                    except OSError:
                                        pass
                                if not range_reset_done:
                                    range_reset_done = True
                                    continue
                                raise IOError("Remote archive changed during resume")
                            if cr_total is not None:
                                expected_total = cr_total
                            accepts_ranges = True
                            last_content_enc = content_enc
                            if resp_etag:
                                etag = resp_etag
                            if resp_lm:
                                last_modified = resp_lm
                            chunk_expected_end = cr_end + 1
                            tmp_file.seek(downloaded)
                        else:
                            self._record_source_error(label, f"HTTP {status}")
                            return

                        first_chunk = resp.read(65536)
                        if not first_chunk and downloaded == 0:
                            self._record_source_error(label, "Empty response body")
                            no_progress_errors += 1
                            if not is_full_export and no_progress_errors < 3:
                                time.sleep(2 * no_progress_errors)
                                continue
                            return

                        if downloaded == 0 and first_chunk:
                            peek = first_chunk.lstrip()
                            if last_content_enc in ("", "identity") and (
                                peek.startswith(b"{") or peek.lower().startswith((b"<!doctype", b"<html"))
                            ):
                                err_txt = self._extract_error_snippet(peek[:1024])
                                self._record_source_error(label, f"Server returned non-CSV response: {err_txt}")
                                logger.warning(f"{label} returned error payload: {err_txt}")
                                corrupt_discarded = True
                                return
                            if first_chunk.startswith(b"PK"):
                                is_zip = True
                            if "gzip" in last_content_enc or first_chunk.startswith(b"\x1f\x8b"):
                                is_gzip = True

                        last_prog_ts = time.monotonic()
                        bytes_since_meta = 0
                        if first_chunk:
                            tmp_file.write(first_chunk)
                            c_len = len(first_chunk)
                            downloaded += c_len
                            bytes_this_attempt += c_len
                            bytes_since_meta += c_len
                            if progress_cb:
                                progress_cb(downloaded, expected_total, resumed_this_attempt)

                        try:
                            while True:
                                chunk = resp.read(262144)
                                if not chunk:
                                    break
                                tmp_file.write(chunk)
                                c_len = len(chunk)
                                downloaded += c_len
                                bytes_this_attempt += c_len
                                bytes_since_meta += c_len
                                now_m = time.monotonic()
                                if progress_cb and (now_m - last_prog_ts) >= 0.5:
                                    last_prog_ts = now_m
                                    progress_cb(downloaded, expected_total, resumed_this_attempt)
                                if (
                                    is_full_export
                                    and meta_path is not None
                                    and accepts_ranges
                                    and bytes_since_meta >= _FULL_EXPORT_META_SAVE_INTERVAL_BYTES
                                ):
                                    tmp_file.flush()
                                    self._save_partial_meta(
                                        meta_path, url_hash, etag, last_modified, expected_total, downloaded, accepts_ranges
                                    )
                                    bytes_since_meta = 0
                        except http.client.IncompleteRead as ir:
                            if ir.partial:
                                tmp_file.write(ir.partial)
                                p_len = len(ir.partial)
                                downloaded += p_len
                                bytes_this_attempt += p_len
                                bytes_since_meta += p_len
                                tmp_file.flush()
                                if is_full_export and meta_path is not None and accepts_ranges and _select_if_range_token(etag, last_modified):
                                    self._save_partial_meta(
                                        meta_path, url_hash, etag, last_modified, expected_total, downloaded, accepts_ranges
                                    )
                            raise IOError(f"Truncated transfer ({downloaded}/{expected_total or chunk_expected_end or '?'} bytes)") from ir

                        if chunk_expected_end is not None and downloaded < chunk_expected_end:
                            raise IOError(f"Truncated transfer ({downloaded}/{expected_total or chunk_expected_end} bytes)")

                    # A bounded HTTP 206 sub-range that completed cleanly is NOT a truncated transfer;
                    # continue fetching the next byte range without recording an error or burning resumes.
                    if (
                        status == 206
                        and chunk_expected_end is not None
                        and downloaded == chunk_expected_end
                        and expected_total is not None
                        and downloaded < expected_total
                    ):
                        if bytes_this_attempt <= 0 or subranges_used >= max_subranges:
                            raise IOError(f"Truncated transfer ({downloaded}/{expected_total} bytes)")
                        subranges_used += 1
                        no_progress_errors = 0
                        tmp_file.flush()
                        if is_full_export and meta_path is not None and accepts_ranges and _select_if_range_token(etag, last_modified):
                            self._save_partial_meta(
                                meta_path, url_hash, etag, last_modified, expected_total, downloaded, accepts_ranges
                            )
                        continue

                    if expected_total is not None and downloaded < expected_total:
                        raise IOError(f"Truncated transfer ({downloaded}/{expected_total} bytes)")

                    tmp_file.flush()
                    if is_full_export and meta_path is not None and accepts_ranges and _select_if_range_token(etag, last_modified):
                        self._save_partial_meta(
                            meta_path, url_hash, etag, last_modified, expected_total, downloaded, accepts_ranges
                        )

                    # Decompress HTTP Content-Encoding BEFORE inspecting archive magic (handles gzip/deflate-wrapped .zip/.csv)
                    if "gzip" in last_content_enc or "deflate" in last_content_enc:
                        tmp_file.seek(0)
                        decoded_tmp = tempfile.TemporaryFile()
                        if "gzip" in last_content_enc:
                            with gzip.GzipFile(fileobj=tmp_file) as gz_http:
                                shutil_buf = gz_http.read(262144)
                                while shutil_buf:
                                    decoded_tmp.write(shutil_buf)
                                    shutil_buf = gz_http.read(262144)
                        else:
                            raw_deflate = tmp_file.read()
                            try:
                                decoded_tmp.write(zlib.decompress(raw_deflate))
                            except zlib.error:
                                decoded_tmp.write(zlib.decompress(raw_deflate, -zlib.MAX_WBITS))
                        tmp_file.close()
                        tmp_file = decoded_tmp
                        decoded_tmp = None
                        self._cleanup_partial_files(part_path, meta_path)
                        part_path = None
                        meta_path = None
                        tmp_file.seek(0)
                        magic = tmp_file.read(16)
                        tmp_file.seek(0)
                        is_gzip = magic.startswith(b"\x1f\x8b")
                        is_zip = magic.startswith(b"PK")
                        peek_dec = magic.lstrip()
                        if peek_dec.startswith(b"{") or peek_dec.lower().startswith((b"<!doctype", b"<html")):
                            err_txt = self._extract_error_snippet(tmp_file.read(1024))
                            self._record_source_error(label, f"Server returned non-CSV response: {err_txt}")
                            logger.warning(f"{label} returned error payload: {err_txt}")
                            corrupt_discarded = True
                            return

                    tmp_file.seek(0)
                    if is_zip:
                        if not zipfile.is_zipfile(tmp_file):
                            raise zipfile.BadZipFile("Downloaded archive incomplete or invalid ZIP")
                        tmp_file.seek(0)
                        with zipfile.ZipFile(tmp_file) as zf_chk:
                            if not zf_chk.namelist():
                                raise zipfile.BadZipFile("ZIP archive is empty")
                    with self._lock:
                        self._last_source_errors.pop(label, None)
                    archive_ready = True
                    break

                except urllib.error.HTTPError as e:
                    err_detail = f"HTTP {e.code}: {e.reason}"
                    try:
                        body = e.read(512)
                        if body:
                            err_detail = f"HTTP {e.code}: {self._extract_error_snippet(body)}"
                    except Exception:
                        pass
                    if e.code == 416 and downloaded > 0 and not range_reset_done:
                        range_reset_done = True
                        tmp_file.seek(0)
                        tmp_file.truncate(0)
                        downloaded = 0
                        expected_total = None
                        etag = ""
                        last_modified = ""
                        last_content_enc = ""
                        is_zip = url.lower().endswith(".zip")
                        is_gzip = url.lower().endswith(".gz")
                        self._cleanup_partial_files(part_path, meta_path)
                        if part_path is not None:
                            tmp_file.close()
                            tmp_file = open(part_path, "w+b")
                        continue
                    self._record_source_error(label, err_detail)
                    if e.code in (401, 403):
                        with self._lock:
                            self._last_source_retry_after[label] = time.time() + 3600.0
                        logger.warning(f"{label} HTTP {e.code}: Invalid or unauthorized Auth-Key.")
                        return
                    if e.code == 429:
                        if is_full_export and downloaded > 0 and accepts_ranges and _select_if_range_token(etag, last_modified):
                            tmp_file.flush()
                            self._save_partial_meta(
                                meta_path, url_hash, etag, last_modified, expected_total, downloaded, accepts_ranges
                            )
                            keep_partial_on_exit = True
                        ra_sec = _parse_retry_after(e.headers.get("Retry-After") if e.headers else None)
                        if ra_sec is None:
                            ra_sec = 21600.0 if is_full_export else 30.0
                        with self._lock:
                            self._last_source_retry_after[label] = time.time() + max(60.0, ra_sec)
                        mins = int(round(ra_sec / 60.0))
                        self._record_source_error(
                            label,
                            f"{err_detail} (Abuse.ch quota/rate limit; retry in ~{mins} min)" if ra_sec >= 60 else err_detail,
                        )
                        if not is_full_export and ra_sec <= 25 and no_progress_errors < 2:
                            no_progress_errors += 1
                            delay = max(1, int(ra_sec))
                            logger.info(f"{label} HTTP 429; retrying in {delay}s...")
                            time.sleep(delay)
                            continue
                        logger.warning(f"{label} HTTP 429 rate-limited/quota exceeded (retry after ~{int(ra_sec)}s).")
                        return
                    if e.code in _RETRYABLE_HTTP_CODES and no_progress_errors < (4 if is_full_export else 2):
                        no_progress_errors += 1
                        ra_sec = _parse_retry_after(e.headers.get("Retry-After") if e.headers else None)
                        delay = min(25, int(ra_sec)) if (ra_sec is not None and ra_sec <= 60) else min(15, 3 * no_progress_errors)
                        logger.info(f"{label} temporary HTTP {e.code}; retrying in {delay}s...")
                        time.sleep(delay)
                        continue
                    if is_full_export and downloaded > 0 and accepts_ranges and _select_if_range_token(etag, last_modified):
                        tmp_file.flush()
                        self._save_partial_meta(
                            meta_path, url_hash, etag, last_modified, expected_total, downloaded, accepts_ranges
                        )
                        keep_partial_on_exit = True
                    logger.warning(f"{label} {err_detail}")
                    return
                except (http.client.HTTPException, zipfile.BadZipFile, zlib.error, EOFError, IOError, OSError, urllib.error.URLError) as e:
                    err_msg = self._format_source_error(url, e)
                    self._record_source_error(label, err_msg)
                    if is_socket_permission_error(e):
                        if is_full_export and downloaded > 0 and accepts_ranges and _select_if_range_token(etag, last_modified):
                            tmp_file.flush()
                            self._save_partial_meta(
                                meta_path, url_hash, etag, last_modified, expected_total, downloaded, accepts_ranges
                            )
                            keep_partial_on_exit = True
                        logger.warning(f"{label} blocked by socket permissions/firewall: {err_msg}")
                        return
                    if isinstance(e, (zipfile.BadZipFile, zlib.error)):
                        # Corrupt archive cannot be safely Range-resumed; discard partial cache immediately
                        corrupt_discarded = True
                        self._cleanup_partial_files(part_path, meta_path)
                        if is_full_export:
                            logger.warning(f"{label} corrupt archive discarded: {err_msg}")
                            return
                        tmp_file.seek(0)
                        tmp_file.truncate(0)
                        downloaded = 0
                        expected_total = None
                        etag = ""
                        last_modified = ""
                        last_content_enc = ""
                        is_zip = url.lower().endswith(".zip")
                        is_gzip = url.lower().endswith(".gz")
                        force_identity = True
                        no_progress_errors += 1
                        if no_progress_errors < 3:
                            delay = 3 * no_progress_errors
                            logger.info(f"{label} invalid archive ({e}); retrying in {delay}s...")
                            time.sleep(delay)
                            continue
                        logger.warning(f"{label} fetch error: {err_msg}")
                        return

                    if last_content_enc not in ("", "identity"):
                        # Avoid gzip/deflate Content-Length mismatches and enable clean Range resume on retry
                        force_identity = True

                    resumable_now = (
                        downloaded > 0
                        and last_content_enc in ("", "identity")
                        and not range_unsupported
                        and bool(_select_if_range_token(etag, last_modified))
                    )
                    if is_full_export and resumable_now and accepts_ranges:
                        tmp_file.flush()
                        self._save_partial_meta(
                            meta_path, url_hash, etag, last_modified, expected_total, downloaded, accepts_ranges
                        )
                        keep_partial_on_exit = True

                    if bytes_this_attempt > 0 and resumes_used < max_resumes and resumable_now:
                        resumes_used += 1
                        no_progress_errors = 0
                        delay = 1.5
                        logger.info(
                            f"{label} interrupted at {downloaded:,}/{expected_total or '?'} bytes ({e}); "
                            f"resuming via Range ({resumes_used}/{max_resumes})..."
                        )
                        time.sleep(delay)
                        continue

                    no_progress_limit = 5 if is_full_export else 3
                    no_progress_errors += 1
                    if no_progress_errors < no_progress_limit:
                        if not resumable_now:
                            tmp_file.seek(0)
                            tmp_file.truncate(0)
                            downloaded = 0
                            expected_total = None
                            etag = ""
                            last_modified = ""
                            last_content_enc = ""
                            is_zip = url.lower().endswith(".zip")
                            is_gzip = url.lower().endswith(".gz")
                            keep_partial_on_exit = False
                        delay = min(15, 2 * no_progress_errors)
                        logger.info(
                            f"{label} interrupted ({e}); retrying in {delay}s ({no_progress_errors}/{no_progress_limit})..."
                        )
                        time.sleep(delay)
                        continue
                    logger.warning(
                        f"{label} fetch error (downloaded {downloaded:,}/{expected_total or '?'} bytes): {err_msg}"
                    )
                    return
                except Exception as e:
                    self._record_source_error(label, str(e))
                    logger.warning(f"{label} fetch notice: {e}")
                    return

            if not archive_ready or downloaded == 0:
                return

            tmp_file.seek(0)
            try:
                if is_zip:
                    with zipfile.ZipFile(tmp_file) as zf:
                        csv_members = [
                            info.filename for info in zf.infolist()
                            if not info.is_dir() and info.filename.lower().endswith(".csv")
                        ]
                        if not csv_members:
                            csv_members = [info.filename for info in zf.infolist() if not info.is_dir()]
                        if not csv_members:
                            corrupt_discarded = True
                            self._record_source_error(label, "ZIP archive contained no CSV files")
                            return
                        for member_name in csv_members:
                            with zf.open(member_name) as member:
                                text_stream = io.TextIOWrapper(member, encoding="utf-8", errors="ignore", newline="")
                                yield from self._iter_resilient_csv_stream(text_stream)
                elif is_gzip:
                    with gzip.GzipFile(fileobj=tmp_file) as gz:
                        text_stream = io.TextIOWrapper(gz, encoding="utf-8", errors="ignore", newline="")
                        yield from self._iter_resilient_csv_stream(text_stream)
                else:
                    text_stream = io.TextIOWrapper(tmp_file, encoding="utf-8", errors="ignore", newline="")
                    yield from self._iter_resilient_csv_stream(text_stream)
                archive_parsed_ok = True
            except (zipfile.BadZipFile, zlib.error, EOFError, OSError) as parse_err:
                corrupt_discarded = True
                keep_partial_on_exit = False
                self._record_source_error(label, f"Corrupt or incomplete archive while parsing: {parse_err}")
                logger.warning(f"{label} failed during archive extraction (cache discarded): {parse_err}")
                return
        finally:
            if decoded_tmp is not None:
                try:
                    decoded_tmp.close()
                except Exception:
                    pass
            if tmp_file is not None:
                try:
                    tmp_file.close()
                except Exception:
                    pass
            if is_full_export and part_path is not None:
                if archive_parsed_ok or corrupt_discarded or not keep_partial_on_exit:
                    self._cleanup_partial_files(part_path, meta_path)

    def _parse_malwarebazaar_rows(
        self, rows: Iterator[List[str]], source_label: str = "MalwareBazaar.Export"
    ) -> Iterator[Tuple[str, str, str, str, str, str, str]]:
        """Extracts normalized SHA-256/MD5/SHA-1 signature tuples from MalwareBazaar CSV export rows."""
        sha_idx, md5_idx, sha1_idx, sig_idx, type_idx = 1, 2, 3, 8, 6
        seen_data_row = False
        for row in rows:
            if not row:
                continue
            first_cell = row[0].lstrip("\ufeff ")
            if first_cell.startswith("#") or not seen_data_row:
                cand_sha = self._clean_cell(row[sha_idx]).lower() if len(row) > sha_idx else ""
                if first_cell.startswith("#") or not self._is_hex_hash(cand_sha, 64):
                    cols = [c.strip().strip('#"\'\ufeff ').lower() for c in row]
                    if first_cell.startswith("#") or "sha256_hash" in cols:
                        if "sha256_hash" in cols:
                            sha_idx = cols.index("sha256_hash")
                            if "md5_hash" in cols:
                                md5_idx = cols.index("md5_hash")
                            if "sha1_hash" in cols:
                                sha1_idx = cols.index("sha1_hash")
                            if "signature" in cols:
                                sig_idx = cols.index("signature")
                            if "file_type_guess" in cols:
                                type_idx = cols.index("file_type_guess")
                        continue

            if len(row) <= sha_idx:
                continue

            sha = self._clean_cell(row[sha_idx]).lower()
            md5 = self._clean_cell(row[md5_idx]).lower() if len(row) > md5_idx else ""
            sha1 = self._clean_cell(row[sha1_idx]).lower() if len(row) > sha1_idx else ""
            if not self._is_hex_hash(sha, 64) and not self._is_hex_hash(md5, 32) and not self._is_hex_hash(sha1, 40):
                continue
            seen_data_row = True

            sig = self._clean_cell(row[sig_idx]) if len(row) > sig_idx else ""
            if sig in ("n/a", "None", "null"):
                sig = ""
            ftype = self._clean_cell(row[type_idx]) if len(row) > type_idx else ""
            family = sig or ftype or "Trojan.Generic"
            yield (
                sha if self._is_hex_hash(sha, 64) else "",
                md5 if self._is_hex_hash(md5, 32) else "",
                sha1 if self._is_hex_hash(sha1, 40) else "",
                family,
                "Malware",
                "critical",
                source_label,
            )

    def _parse_threatfox_rows(
        self, rows: Iterator[List[str]], source_label: str = "Abuse.ch.ThreatFox"
    ) -> Iterator[Tuple[str, str, str, str, str, str]]:
        """Extracts SHA-256 and MD5 file hash IOCs from ThreatFox CSV export rows."""
        ioc_idx, type_idx, fam_idx, threat_idx = 2, 3, 7, 4
        seen_data_row = False
        for row in rows:
            if not row:
                continue
            first_cell = row[0].lstrip("\ufeff ")
            if first_cell.startswith("#") or not seen_data_row:
                cand_ioc = self._clean_cell(row[ioc_idx]).lower() if len(row) > ioc_idx else ""
                if first_cell.startswith("#") or (
                    not self._is_hex_hash(cand_ioc, 64) and not self._is_hex_hash(cand_ioc, 32)
                ):
                    cols = [c.strip().strip('#"\'\ufeff ').lower() for c in row]
                    if first_cell.startswith("#") or "ioc_type" in cols:
                        if "ioc_value" in cols:
                            ioc_idx = cols.index("ioc_value")
                        elif "ioc" in cols:
                            ioc_idx = cols.index("ioc")
                        if "ioc_type" in cols:
                            type_idx = cols.index("ioc_type")
                        if "malware_printable" in cols:
                            fam_idx = cols.index("malware_printable")
                        if "threat_type" in cols:
                            threat_idx = cols.index("threat_type")
                        continue

            if len(row) <= max(ioc_idx, type_idx):
                continue

            ioc_val = self._clean_cell(row[ioc_idx]).lower()
            ioc_type = self._clean_cell(row[type_idx]).lower()
            fam = (self._clean_cell(row[fam_idx]) if len(row) > fam_idx else "") or "Malware"
            ttype = (self._clean_cell(row[threat_idx]) if len(row) > threat_idx else "") or "Malware"

            if ioc_type in ("sha256_hash", "sha256") and self._is_hex_hash(ioc_val, 64):
                seen_data_row = True
                yield (ioc_val, "", fam, ttype, "critical", source_label)
            elif ioc_type in ("md5_hash", "md5") and self._is_hex_hash(ioc_val, 32):
                seen_data_row = True
                yield ("", ioc_val, fam, ttype, "critical", source_label)

    def _ingest_entry_stream_to_db(
        self,
        cur,
        cols: List[str],
        entries_iter: Iterator[Tuple[str, str, str, str, str, str]],
        date_str: str,
        batch_size: int = 25000,
        commit_per_batch: bool = True,
        on_batch_cb: Optional[Callable[[int, int], None]] = None
    ) -> Tuple[int, int]:
        """Streams potentially very large entry iterators into SQLite in bounded chunks. Returns (fetched_count, added_count)."""
        fetched = 0
        added = 0
        buf: List[Tuple[str, str, str, str, str, str]] = []
        conn = getattr(cur, "connection", None)
        for entry in entries_iter:
            buf.append(entry)
            fetched += 1
            if len(buf) >= batch_size:
                added += self._batch_insert_signatures(cur, cols, buf, date_str)
                buf.clear()
                if commit_per_batch and conn is not None:
                    conn.commit()
                if on_batch_cb:
                    on_batch_cb(fetched, added)
        if buf:
            added += self._batch_insert_signatures(cur, cols, buf, date_str)
            buf.clear()
            if commit_per_batch and conn is not None:
                conn.commit()
            if on_batch_cb:
                on_batch_cb(fetched, added)
        return fetched, added

    def _iter_malwarebazaar_export(
        self,
        api_key: str,
        timeout: int = 45,
        full: bool = False,
        progress_cb: Optional[Callable[[int, Optional[int], bool], None]] = None,
    ) -> Iterator[Tuple[str, str, str, str, str, str]]:
        """Streams Abuse.ch MalwareBazaar CSV/ZIP export tuples without materializing the full dataset in RAM."""
        clean_key = _normalize_auth_key(api_key)
        if not clean_key:
            return
        safe_key = urllib.parse.quote(clean_key, safe="")
        url = (MALWAREBAZAAR_EXPORT_FULL_URL if full else MALWAREBAZAAR_EXPORT_RECENT_URL).format(api_key=safe_key)
        label = "MalwareBazaar Full Export" if full else "MalwareBazaar Recent Export"
        rows = self._iter_remote_csv_rows(
            url,
            timeout=max(timeout, 120 if full else 45),
            headers={"Auth-Key": clean_key},
            label=label,
            progress_cb=progress_cb,
        )
        src_label = "MalwareBazaar.Full" if full else "MalwareBazaar.Export"
        yield from self._parse_malwarebazaar_rows(rows, source_label=src_label)

    def _fetch_malwarebazaar_export(self, api_key: str, timeout: int = 25, full: bool = False) -> List[Tuple[str, str, str, str, str, str]]:
        """
        Fetches Abuse.ch MalwareBazaar recent additions (last 48 hours) or full bulk CSV export.
        Requires an authenticated Auth-Key. Returns list of (sha256, md5, family, category, severity, source).
        """
        if not api_key:
            return []
        entries = list(self._iter_malwarebazaar_export(api_key, timeout=timeout, full=full))
        logger.info(f"Retrieved {len(entries):,} threat hashes from MalwareBazaar {'full' if full else 'recent'} bulk export.")
        return entries

    def _fetch_malwarebazaar_api(self, api_key: Optional[str], selector: str = "100", timeout: int = 15) -> List[Tuple[str, str, str, str, str, str]]:
        """Queries official Abuse.ch MalwareBazaar JSON API for recent malware samples."""
        data_payload = f"query=get_recent&selector={selector}".encode('utf-8')
        headers = {
            "User-Agent": _USER_AGENT,
            "Content-Type": "application/x-www-form-urlencoded"
        }
        clean_key = _normalize_auth_key(api_key)
        if clean_key:
            headers["Auth-Key"] = clean_key

        req = urllib.request.Request(MALWAREBAZAAR_RECENT_API, data=data_payload, headers=headers)
        entries: List[Tuple[str, str, str, str, str, str]] = []
        try:
            with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                if resp.status == 200:
                    res_json = json.loads(resp.read().decode('utf-8'))
                    if res_json.get('query_status') == 'ok':
                        for item in res_json.get('data', []):
                            sha = (item.get('sha256_hash') or '').strip().lower()
                            md5 = (item.get('md5_hash') or '').strip().lower()
                            sha1 = (item.get('sha1_hash') or '').strip().lower()
                            sig = (item.get('signature') or '').strip()
                            if sig in ("n/a", "None", "null"):
                                sig = ""
                            family = sig or (item.get('file_type') or '').strip() or 'Trojan.Generic'
                            category = (item.get('delivery_method') or '').strip() or 'Malware'
                            if self._is_hex_hash(sha, 64) or self._is_hex_hash(md5, 32) or self._is_hex_hash(sha1, 40):
                                entries.append((
                                    sha if self._is_hex_hash(sha, 64) else "",
                                    md5 if self._is_hex_hash(md5, 32) else "",
                                    sha1 if self._is_hex_hash(sha1, 40) else "",
                                    family,
                                    category,
                                    'critical',
                                    'MalwareBazaar.API',
                                ))
                    elif res_json.get("query_status") not in ("no_results", "illegal_selector"):
                        self._record_source_error("MalwareBazaar API", str(res_json.get("query_status")))
            logger.info(f"Retrieved {len(entries):,} hashes from MalwareBazaar API (selector={selector}).")
        except urllib.error.HTTPError as he:
            self._record_source_error("MalwareBazaar API", f"HTTP {he.code}: {he.reason}")
            logger.debug(f"MalwareBazaar API (selector={selector}) HTTP {he.code}")
        except Exception as e:
            err_msg = self._format_source_error(MALWAREBAZAAR_RECENT_API, e)
            self._record_source_error("MalwareBazaar API", err_msg)
            logger.debug(f"MalwareBazaar API (selector={selector}) notice: {err_msg}")
        return entries

    def _iter_threatfox_hashes(
        self,
        api_key: Optional[str],
        timeout: int = 45,
        prefer_full: bool = True,
        progress_cb: Optional[Callable[[int, Optional[int], bool], None]] = None,
    ) -> Iterator[Tuple[str, str, str, str, str, str]]:
        """Streams malware file hashes from Abuse.ch ThreatFox (full export -> recent export -> live IOCs API)."""
        yielded_any = False
        clean_key = _normalize_auth_key(api_key)
        if clean_key:
            safe_key = urllib.parse.quote(clean_key, safe="")
            export_candidates = (
                [(THREATFOX_EXPORT_FULL_URL, "full"), (THREATFOX_EXPORT_RECENT_URL, "recent")]
                if prefer_full else
                [(THREATFOX_EXPORT_RECENT_URL, "recent")]
            )
            for tpl, kind in export_candidates:
                url = tpl.format(api_key=safe_key)
                rows = self._iter_remote_csv_rows(
                    url,
                    timeout=max(timeout, 90 if kind == "full" else 45),
                    headers={"Auth-Key": clean_key},
                    label=f"ThreatFox {kind} Export",
                    progress_cb=(progress_cb if kind == "full" else None),
                )
                for item in self._parse_threatfox_rows(rows):
                    yielded_any = True
                    yield item
                if yielded_any:
                    return

        # Live ThreatFox IOCs API fallback
        try:
            req_data = json.dumps({"query": "get_iocs", "days": 7}).encode("utf-8")
            headers = {
                "User-Agent": _USER_AGENT,
                "Content-Type": "application/json"
            }
            if clean_key:
                headers["Auth-Key"] = clean_key
            req = urllib.request.Request(THREATFOX_IOCS_API, data=req_data, headers=headers)
            with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                if resp.status == 200:
                    res_json = json.loads(resp.read().decode("utf-8"))
                    if res_json.get("query_status") == "ok":
                        for item in res_json.get("data", []):
                            ioc = (item.get("ioc") or "").strip().lower()
                            ioc_type = (item.get("ioc_type") or "").strip().lower()
                            fam = item.get("malware_printable") or "Malware"
                            threat = item.get("threat_type_desc") or item.get("threat_type") or "Malware"
                            if ioc_type in ("sha256_hash", "sha256") and self._is_hex_hash(ioc, 64):
                                yield (ioc, "", fam, threat, "critical", "ThreatFox.API")
                            elif ioc_type in ("md5_hash", "md5") and self._is_hex_hash(ioc, 32):
                                yield ("", ioc, fam, threat, "critical", "ThreatFox.API")
        except Exception as e:
            err_msg = self._format_source_error(THREATFOX_IOCS_API, e)
            self._record_source_error("ThreatFox API", err_msg)
            logger.debug(f"ThreatFox IOCs API query notice: {err_msg}")

    def _fetch_threatfox_hashes(self, api_key: Optional[str], timeout: int = 25, prefer_full: bool = True) -> List[Tuple[str, str, str, str, str, str]]:
        """Fetches malware file hashes from Abuse.ch ThreatFox as a list."""
        entries = list(self._iter_threatfox_hashes(api_key, timeout=timeout, prefer_full=prefer_full))
        if entries:
            logger.info(f"Retrieved {len(entries):,} file hashes from ThreatFox.")
        return entries

    def _fetch_urlhaus_payloads(self, api_key: Optional[str], timeout: int = 25) -> List[Tuple[str, str, str, str, str, str]]:
        """
        Fetches malware payload hashes from Abuse.ch URLhaus API (and full URLhaus community hash mirror fallback).
        """
        entries: List[Tuple[str, str, str, str, str, str]] = []
        clean_key = _normalize_auth_key(api_key)

        if clean_key:
            try:
                headers = {"User-Agent": _USER_AGENT, "Auth-Key": clean_key}
                req = urllib.request.Request(URLHAUS_PAYLOADS_API, headers=headers)
                with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        res_json = json.loads(resp.read().decode("utf-8"))
                        if res_json.get("query_status") == "ok":
                            for p in res_json.get("payloads", []):
                                sha = (p.get("sha256_hash") or "").strip().lower()
                                md5 = (p.get("md5_hash") or "").strip().lower()
                                sig = p.get("signature") or "Malware.Payload"
                                ftype = p.get("file_type") or "Payload"
                                if self._is_hex_hash(sha, 64) or self._is_hex_hash(md5, 32):
                                    entries.append((
                                        sha if self._is_hex_hash(sha, 64) else "",
                                        md5 if self._is_hex_hash(md5, 32) else "",
                                        sig, ftype, "critical", "URLhaus.Payload"
                                    ))
                if entries:
                    logger.info(f"Retrieved {len(entries):,} payload hashes from URLhaus API.")
                    return entries
            except urllib.error.HTTPError as he:
                self._record_source_error("URLhaus API", f"HTTP {he.code}: {he.reason}")
                logger.debug(f"URLhaus payloads API HTTP {he.code}")
            except Exception as e:
                err_msg = self._format_source_error(URLHAUS_PAYLOADS_API, e)
                self._record_source_error("URLhaus API", err_msg)
                logger.debug(f"URLhaus payloads API query notice: {err_msg}")

        # Fallback to full public URLhaus SHA-256 hash mirror (streaming, never 2MB-truncated)
        status, _, lines_iter = self._open_remote_hash_stream(URLHAUS_MIRROR_URL, timeout=timeout)
        if status in (200, 206) and lines_iter is not None:
            try:
                for line in lines_iter:
                    h = line.strip().lower()
                    if self._is_hex_hash(h, 64):
                        entries.append((h, "", "Malware.Payload", "Payload Delivery", "high", "URLhaus.Mirror"))
            except Exception as e:
                err_msg = self._format_source_error(URLHAUS_MIRROR_URL, e)
                self._record_source_error("URLhaus Mirror", err_msg)
                logger.warning(f"URLhaus mirror stream interrupted: {err_msg}")
            if entries:
                logger.info(f"Retrieved {len(entries):,} payload hashes from URLhaus mirror feed.")

        return entries

    def _discover_community_feeds(
        self,
        timeout: int = 15,
        include_md5: bool = True
    ) -> Tuple[List[Dict[str, Optional[str]]], bool]:
        """
        Discovers all available malware hash files from romainmarcoux/malicious-hash via GitHub Tree API,
        falling back to static source feeds + sequential shard probing (-aa, -ab, -ac, ...).
        Returns (feeds_list, used_tree_api).
        """
        feeds: List[Dict[str, Optional[str]]] = []
        try:
            req = urllib.request.Request(
                GITHUB_MALICIOUS_HASH_TREE_API,
                headers={
                    "User-Agent": _USER_AGENT,
                    "Accept": "application/vnd.github+json",
                }
            )
            with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                if resp.status == 200:
                    data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    tree = data.get("tree") or []
                    if data.get("truncated"):
                        logger.debug("GitHub Tree API response was truncated; falling back to shard probing.")
                        tree = []
                    source_feeds: List[Dict[str, Optional[str]]] = []
                    sha256_shards: List[Dict[str, Optional[str]]] = []
                    md5_shards: List[Dict[str, Optional[str]]] = []

                    for node in tree:
                        if node.get("type") != "blob":
                            continue
                        rel = str(node.get("path") or "")
                        blob_sha = node.get("sha")
                        low = rel.lower()

                        if low.startswith("sources/") and low.endswith(".sha256.txt"):
                            name = Path(rel).name.replace(".sha256.txt", "")
                            source_feeds.append({
                                "url": f"{GITHUB_MALICIOUS_HASH_RAW_BASE}{rel}",
                                "source": f"Mirror.{name}",
                                "hash_type": "sha256",
                                "blob_sha": blob_sha,
                                "is_probe": False,
                            })
                        elif include_md5 and low.startswith("sources/") and low.endswith(".md5.txt"):
                            name = Path(rel).name.replace(".md5.txt", "")
                            source_feeds.append({
                                "url": f"{GITHUB_MALICIOUS_HASH_RAW_BASE}{rel}",
                                "source": f"Mirror.{name}",
                                "hash_type": "md5",
                                "blob_sha": blob_sha,
                                "is_probe": False,
                            })
                        elif low.startswith("sources/") and low.endswith(".sha1.txt"):
                            name = Path(rel).name.replace(".sha1.txt", "")
                            source_feeds.append({
                                "url": f"{GITHUB_MALICIOUS_HASH_RAW_BASE}{rel}",
                                "source": f"Mirror.{name}.SHA1",
                                "hash_type": "sha1",
                                "blob_sha": blob_sha,
                                "is_probe": False,
                            })
                        elif low.startswith("full-hash-sha256-") and low.endswith(".txt"):
                            suffix = low[len("full-hash-sha256-"):-4]
                            sha256_shards.append({
                                "url": f"{GITHUB_MALICIOUS_HASH_RAW_BASE}{rel}",
                                "source": f"Community.SHA256.{suffix}",
                                "hash_type": "sha256",
                                "blob_sha": blob_sha,
                                "is_probe": False,
                            })
                        elif include_md5 and low.startswith("full-hash-md5-") and low.endswith(".txt"):
                            suffix = low[len("full-hash-md5-"):-4]
                            md5_shards.append({
                                "url": f"{GITHUB_MALICIOUS_HASH_RAW_BASE}{rel}",
                                "source": f"Community.MD5.{suffix}",
                                "hash_type": "md5",
                                "blob_sha": blob_sha,
                                "is_probe": False,
                            })

                    source_feeds.sort(key=lambda x: str(x["url"]))
                    sha256_shards.sort(key=lambda x: str(x["url"]))
                    md5_shards.sort(key=lambda x: str(x["url"]))
                    feeds = source_feeds + sha256_shards + md5_shards
                    if feeds:
                        logger.info(
                            f"Discovered {len(feeds)} community threat feeds "
                            f"({len(source_feeds)} sources, {len(sha256_shards)} SHA-256 shards, {len(md5_shards)} MD5 shards)."
                        )
                        return feeds, True
        except Exception as e:
            logger.debug(f"GitHub Tree API discovery fallback notice: {e}")

        # Fallback list when GitHub API is rate-limited/unavailable:
        # curated sources + sequential shard probing (-aa .. -az) that stops cleanly on first 404
        feeds = [
            {"url": MALWAREBAZAAR_MIRROR_RECENT_URL, "source": "MalwareBazaar.Mirror", "hash_type": "sha256", "blob_sha": None, "is_probe": False},
            {"url": URLHAUS_MIRROR_URL, "source": "URLhaus.Mirror", "hash_type": "sha256", "blob_sha": None, "is_probe": False},
            {"url": f"{GITHUB_MALICIOUS_HASH_RAW_BASE}sources/threatfox.abuse.ch.sha256.txt", "source": "ThreatFox.Mirror", "hash_type": "sha256", "blob_sha": None, "is_probe": False},
            {"url": COMMUNITY_SHA256_FEED_URL, "source": "Community.SHA256.aa", "hash_type": "sha256", "blob_sha": None, "is_probe": False},
            {"url": COMMUNITY_SHA256_FEED_PART2_URL, "source": "Community.SHA256.ab", "hash_type": "sha256", "blob_sha": None, "is_probe": False},
        ]
        # Probe additional sequential SHA-256 shards (ac..az, ba..bz), stopping on first 404
        sha_suffixes = [f"a{ch}" for ch in "cdefghijklmnopqrstuvwxyz"] + [f"b{ch}" for ch in "abcdefghijklmnopqrstuvwxyz"]
        for sfx in sha_suffixes:
            feeds.append({
                "url": f"{GITHUB_MALICIOUS_HASH_RAW_BASE}full-hash-sha256-{sfx}.txt",
                "source": f"Community.SHA256.{sfx}",
                "hash_type": "sha256",
                "blob_sha": None,
                "is_probe": True,
                "probe_group": "sha256",
            })
        if include_md5:
            for idx, ch in enumerate("abcdefghijklmnopqrstuvwxyz"):
                feeds.append({
                    "url": f"{GITHUB_MALICIOUS_HASH_RAW_BASE}full-hash-md5-a{ch}.txt",
                    "source": f"Community.MD5.a{ch}",
                    "hash_type": "md5",
                    "blob_sha": None,
                    "is_probe": idx > 0,
                    "probe_group": "md5",
                })
        return feeds, False

    def _open_remote_hash_stream(
        self,
        url: str,
        timeout: int = 30,
        if_none_match: Optional[str] = None,
        max_bytes: Optional[int] = None,
        force_identity: bool = False,
    ) -> Tuple[int, Optional[str], Optional[Iterator[str]]]:
        """
        Opens a remote text hash feed stream with transparent gzip/deflate decompression
        and partial-line-safe chunked UTF-8 line iteration.
        Never imposes a byte Range cap unless max_bytes (>0) is explicitly requested.
        Returns (http_status, etag_header, line_iterator_or_None).
        """
        headers = {
            "User-Agent": _USER_AGENT,
            "Accept-Encoding": "identity" if force_identity else "gzip, deflate",
        }
        if if_none_match:
            headers["If-None-Match"] = if_none_match
        if max_bytes is not None and max_bytes > 0:
            headers["Range"] = f"bytes=0-{max_bytes}"

        req = urllib.request.Request(url, headers=headers)
        try:
            resp = urlopen_with_windows_ca(req, timeout=timeout)
        except urllib.error.HTTPError as e:
            if e.code == 304:
                return 304, if_none_match, None
            return e.code, None, None
        except Exception as e:
            logger.debug(f"Stream open notice ({url}): {e}")
            return 0, None, None

        status = getattr(resp, "status", 200) or 200
        etag = resp.headers.get("ETag")
        content_enc = (resp.headers.get("Content-Encoding") or "").lower().strip()
        cl_hdr = resp.headers.get("Content-Length")
        expected_len = (
            int(cl_hdr.strip())
            if (cl_hdr and cl_hdr.strip().isdigit() and max_bytes is None and content_enc in ("", "identity"))
            else None
        )

        def _line_gen() -> Iterator[str]:
            decomp = None
            if "gzip" in content_enc:
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif "deflate" in content_enc:
                decomp = zlib.decompressobj()
            utf8_dec = codecs.getincrementaldecoder("utf-8")(errors="ignore")
            carry = ""
            raw_bytes_read = 0
            try:
                while True:
                    chunk = resp.read(262144)
                    if not chunk:
                        break
                    raw_bytes_read += len(chunk)
                    if decomp is not None:
                        try:
                            chunk = decomp.decompress(chunk)
                        except zlib.error:
                            if "deflate" in content_enc:
                                decomp = zlib.decompressobj(-zlib.MAX_WBITS)
                                chunk = decomp.decompress(chunk)
                            else:
                                raise
                    elif carry == "" and chunk.startswith(b"\x1f\x8b"):
                        # Handle gzipped raw payloads even when Content-Encoding header is omitted
                        decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                        chunk = decomp.decompress(chunk)
                    if not chunk:
                        continue
                    text = utf8_dec.decode(chunk, final=False)
                    if not text:
                        continue
                    carry += text
                    lines = carry.splitlines(keepends=False)
                    if not carry.endswith(("\n", "\r")):
                        carry = lines.pop() if lines else carry
                    else:
                        carry = ""
                    for line in lines:
                        yield line

                if expected_len is not None and raw_bytes_read < expected_len:
                    raise IOError(f"Truncated transfer ({raw_bytes_read}/{expected_len} bytes)")

                if decomp is not None:
                    tail = decomp.flush()
                    if tail:
                        carry += utf8_dec.decode(tail, final=False)
                carry += utf8_dec.decode(b"", final=True)
                if carry:
                    for line in carry.splitlines():
                        yield line
            finally:
                try:
                    resp.close()
                except Exception:
                    pass

        return status, etag, _line_gen()

    def _iter_feed_tuples(
        self,
        lines_iter: Iterator[str],
        src_name: str,
        hash_type: str = "sha256"
    ) -> Iterator[Tuple[str, ...]]:
        """Parses raw hash lines from a stream into normalized signature tuples."""
        h_type = (hash_type or "sha256").lower()
        is_md5 = h_type == "md5"
        is_sha1 = h_type == "sha1"
        expected_len = 32 if is_md5 else (40 if is_sha1 else 64)
        for line in lines_iter:
            h = line.strip().lower()
            if not h or h.startswith("#"):
                continue
            # Support optional whitespace/CSV trailing comments
            if " " in h or "\t" in h:
                h = h.split()[0]
            if "," in h:
                h = h.split(",")[0].strip()
            if self._is_hex_hash(h, expected_len):
                if is_md5:
                    yield ("", h, "", "Trojan.Generic", "Malware", "high", src_name)
                elif is_sha1:
                    yield ("", "", h, "Trojan.Generic", "Malware", "high", src_name)
                else:
                    yield (h, "", "", "Trojan.Generic", "Malware", "high", src_name)

    def _fetch_community_mirrors(
        self,
        max_bytes: Optional[int] = None,
        timeout: int = 25,
        include_extended: bool = True
    ) -> List[Tuple[str, str, str, str, str, str]]:
        """
        Fetches verified community malware hash feeds without truncating to small chunks
        unless max_bytes is explicitly specified by caller.
        """
        feeds, _ = self._discover_community_feeds(timeout=min(timeout, 15), include_md5=include_extended)
        if not include_extended:
            feeds = [
                f for f in feeds
                if f.get("source") in ("MalwareBazaar.Mirror", "URLhaus.Mirror", "Mirror.bazaar.abuse.ch", "Mirror.urlhaus.abuse.ch", "Community.SHA256.aa")
                or "aa.txt" in str(f.get("url", ""))
            ]

        entries: List[Tuple[str, str, str, str, str, str]] = []
        stopped_probe_groups: Set[str] = set()
        for f in feeds:
            p_group = f.get("probe_group")
            if p_group and p_group in stopped_probe_groups:
                continue
            url = str(f["url"])
            src_name = str(f["source"])
            h_type = str(f.get("hash_type") or "sha256")
            status, _, lines_iter = self._open_remote_hash_stream(url, timeout=timeout, max_bytes=max_bytes)
            if status in (200, 206) and lines_iter is not None:
                try:
                    entries.extend(self._iter_feed_tuples(lines_iter, src_name, h_type))
                except Exception as stream_err:
                    logger.warning(f"Community mirror stream interrupted for {src_name}: {stream_err}")
                    self._record_source_error(src_name, str(stream_err))
            elif status == 404 and f.get("is_probe") and p_group:
                stopped_probe_groups.add(str(p_group))

        if entries:
            logger.info(f"Retrieved {len(entries):,} hashes from community mirrors.")
        return entries

    @staticmethod
    def _load_feed_state(cur) -> Dict[str, Dict[str, Any]]:
        state: Dict[str, Dict[str, Any]] = {}
        try:
            for row in cur.execute("SELECT feed_url, etag, blob_sha, entries_seen, completed FROM feed_state").fetchall():
                state[row[0]] = {
                    "etag": row[1],
                    "blob_sha": row[2],
                    "entries_seen": row[3] or 0,
                    "completed": bool(row[4]),
                }
        except sqlite3.OperationalError:
            pass
        return state

    def _download_community_feed_to_temp(
        self,
        url: str,
        src_name: str,
        etag_hdr: Optional[str],
        timeout: int,
    ) -> Tuple[int, Optional[str], Optional[Any], Optional[str]]:
        """
        Downloads a community hash feed into a TemporaryFile with automatic retry,
        transparent gzip/deflate decompression, Content-Length verification, and
        identity-encoding Range resume if a stream truncates mid-transfer.
        Returns (http_status, new_etag, temp_file_or_None, error_str_or_None).
        """
        last_status = 0
        last_err: Optional[str] = None
        for attempt in range(1, 4):
            force_id = attempt > 1
            status, new_etag, lines_iter = self._open_remote_hash_stream(
                url,
                timeout=max(timeout, 35),
                if_none_match=etag_hdr,
                max_bytes=None,
                force_identity=force_id,
            )
            last_status = status
            if status == 304:
                return 304, etag_hdr, None, None
            if status == 404:
                return 404, None, None, "HTTP 404"
            if status not in (200, 206) or lines_iter is None:
                last_err = f"HTTP {status or 'network error'}"
                if status in (0, 429, 500, 502, 503, 504) and attempt < 3:
                    time.sleep(min(6, 1.5 * attempt))
                    continue
                return status, None, None, last_err

            tmp = tempfile.TemporaryFile(mode="w+t", encoding="utf-8", errors="ignore", newline="")
            try:
                wrote_any = False
                for line in lines_iter:
                    tmp.write(line)
                    tmp.write("\n")
                    wrote_any = True
                tmp.flush()
                tmp.seek(0)
                if not wrote_any:
                    tmp.close()
                    return status, new_etag, None, None
                return status, new_etag, tmp, None
            except Exception as stream_err:
                try:
                    tmp.close()
                except Exception:
                    pass
                last_err = str(stream_err)
                logger.warning(f"Stream interrupted for {src_name} (attempt {attempt}/3): {stream_err}")
                if attempt < 3:
                    time.sleep(min(6, 1.5 * attempt))
        return last_status, None, None, last_err

    def _sync_community_feeds_to_db(
        self,
        cur,
        cols: List[str],
        now_iso: str,
        timeout: int = 30,
        force_full: bool = False,
        include_md5: bool = True,
        progress_cb: Optional[Callable[[int, int, str, int], None]] = None
    ) -> Tuple[int, int, int, bool]:
        """
        Discovers and downloads all community feeds concurrently using up to 24 worker threads,
        then ingests completed feeds into SQLite on the single writer thread in bounded WAL
        transactions. Uses GitHub blob SHA / HTTP ETag for incremental skipping when feeds are
        already completely synced.
        Returns (fetched_count, added_count, feeds_verified_or_synced, any_network_ok).
        """
        feeds, _ = self._discover_community_feeds(timeout=min(timeout, 15), include_md5=include_md5)
        feed_state = {} if force_full else self._load_feed_state(cur)
        conn = cur.connection

        total_fetched = 0
        total_added = 0
        synced_or_verified = 0
        any_network_ok = False
        stopped_probe_groups: Set[str] = set()

        total_feeds = max(1, len(feeds))
        completed_idx = 0
        pending_parallel: List[Tuple[Dict[str, Optional[str]], Optional[str], Optional[Dict[str, Any]]]] = []
        pending_probes: List[Tuple[Dict[str, Optional[str]], Optional[str], Optional[Dict[str, Any]]]] = []

        for feed in feeds:
            url = str(feed["url"])
            src_name = str(feed["source"])
            blob_sha = feed.get("blob_sha")
            prev = feed_state.get(url)

            # Skip download only if previous complete ingestion matches exact upstream blob SHA
            if not force_full and prev and prev.get("completed") and blob_sha and prev.get("blob_sha") == blob_sha:
                completed_idx += 1
                synced_or_verified += 1
                any_network_ok = True
                if progress_cb:
                    progress_cb(completed_idx, total_feeds, f"Verified unchanged {src_name}", total_added)
                continue

            etag_hdr = prev.get("etag") if (not force_full and prev and prev.get("completed")) else None
            if feed.get("is_probe"):
                pending_probes.append((feed, etag_hdr, prev))
            else:
                pending_parallel.append((feed, etag_hdr, prev))

        # 1. Parallel download of all known/tree-discovered community feeds, single-writer SQLite ingest
        if pending_parallel:
            comm_workers = max(1, min(_get_community_worker_count(), len(pending_parallel)))
            if progress_cb:
                progress_cb(
                    completed_idx,
                    total_feeds,
                    f"Downloading {len(pending_parallel)} community feeds ({comm_workers} threads)...",
                    total_added,
                )
            with ThreadPoolExecutor(max_workers=comm_workers, thread_name_prefix="comm_dl") as pool:
                fut_map = {
                    pool.submit(self._download_community_feed_to_temp, str(feed["url"]), str(feed["source"]), etag_hdr, timeout): (feed, etag_hdr, prev)
                    for feed, etag_hdr, prev in pending_parallel
                }
                for fut in as_completed(fut_map):
                    feed, etag_hdr, prev = fut_map[fut]
                    url = str(feed["url"])
                    src_name = str(feed["source"])
                    h_type = str(feed.get("hash_type") or "sha256")
                    blob_sha = feed.get("blob_sha")
                    completed_idx += 1
                    tmp_file = None
                    try:
                        status, new_etag, tmp_file, err_str = fut.result()
                    except Exception as f_err:
                        status, new_etag, tmp_file, err_str = 0, None, None, str(f_err)

                    try:
                        if status == 304:
                            synced_or_verified += 1
                            any_network_ok = True
                            cur.execute(
                                "INSERT OR REPLACE INTO feed_state (feed_url, etag, blob_sha, entries_seen, completed, updated_at) "
                                "VALUES (?, ?, ?, ?, 1, ?)",
                                (url, etag_hdr, blob_sha, prev.get("entries_seen", 0) if prev else 0, now_iso)
                            )
                            conn.commit()
                            with self._lock:
                                self._last_source_errors.pop(src_name, None)
                            continue

                        if status not in (200, 206) or err_str is not None:
                            self._record_source_error(src_name, err_str or f"HTTP {status or 'network error'}")
                            continue

                        if tmp_file is None:
                            continue

                        if progress_cb:
                            progress_cb(completed_idx, total_feeds, f"Indexing {src_name} ({comm_workers} threads)...", total_added)

                        def _on_batch(f_cnt: int, a_cnt: int, _src=src_name, _idx=completed_idx):
                            if progress_cb:
                                progress_cb(_idx, total_feeds, f"Indexing {_src} ({f_cnt:,} hashes)...", total_added + a_cnt)

                        fetched_this, added_this = self._ingest_entry_stream_to_db(
                            cur,
                            cols,
                            self._iter_feed_tuples(tmp_file, src_name, h_type),
                            now_iso,
                            batch_size=25000,
                            commit_per_batch=True,
                            on_batch_cb=_on_batch,
                        )
                        with self._lock:
                            self._last_source_errors.pop(src_name, None)
                        total_fetched += fetched_this
                        total_added += added_this
                        if fetched_this > 0:
                            synced_or_verified += 1
                            any_network_ok = True
                            cur.execute(
                                "INSERT OR REPLACE INTO feed_state (feed_url, etag, blob_sha, entries_seen, completed, updated_at) "
                                "VALUES (?, ?, ?, ?, 1, ?)",
                                (url, new_etag, blob_sha, fetched_this, now_iso)
                            )
                            conn.commit()
                    finally:
                        if tmp_file is not None:
                            try:
                                tmp_file.close()
                            except Exception:
                                pass

        # 2. Sequential fallback shard probing (only when GitHub Tree API failed), stopping on first 404
        for feed, etag_hdr, prev in pending_probes:
            p_group = feed.get("probe_group")
            if p_group and p_group in stopped_probe_groups:
                continue
            url = str(feed["url"])
            src_name = str(feed["source"])
            h_type = str(feed.get("hash_type") or "sha256")
            blob_sha = feed.get("blob_sha")
            completed_idx += 1
            if progress_cb:
                progress_cb(min(completed_idx, total_feeds), total_feeds, f"Checking {src_name}...", total_added)

            status, new_etag, tmp_file, err_str = self._download_community_feed_to_temp(url, src_name, etag_hdr, timeout)
            try:
                if status == 304:
                    synced_or_verified += 1
                    any_network_ok = True
                    cur.execute(
                        "INSERT OR REPLACE INTO feed_state (feed_url, etag, blob_sha, entries_seen, completed, updated_at) "
                        "VALUES (?, ?, ?, ?, 1, ?)",
                        (url, etag_hdr, blob_sha, prev.get("entries_seen", 0) if prev else 0, now_iso)
                    )
                    conn.commit()
                    continue
                if status == 404 and p_group:
                    stopped_probe_groups.add(str(p_group))
                    continue
                if status not in (200, 206) or err_str is not None or tmp_file is None:
                    continue
                fetched_this, added_this = self._ingest_entry_stream_to_db(
                    cur,
                    cols,
                    self._iter_feed_tuples(tmp_file, src_name, h_type),
                    now_iso,
                    batch_size=25000,
                    commit_per_batch=True,
                )
                with self._lock:
                    self._last_source_errors.pop(src_name, None)
                total_fetched += fetched_this
                total_added += added_this
                if fetched_this > 0:
                    synced_or_verified += 1
                    any_network_ok = True
                    cur.execute(
                        "INSERT OR REPLACE INTO feed_state (feed_url, etag, blob_sha, entries_seen, completed, updated_at) "
                        "VALUES (?, ?, ?, ?, 1, ?)",
                        (url, new_etag, blob_sha, fetched_this, now_iso)
                    )
                    conn.commit()
            finally:
                if tmp_file is not None:
                    try:
                        tmp_file.close()
                    except Exception:
                        pass

        return total_fetched, total_added, synced_or_verified, any_network_ok

    def update_signatures(self, timeout: int = 25, progress_callback=None) -> Tuple[bool, str, int]:
        """
        Fetches latest malware deltas and complete un-synced threat feeds from MalwareBazaar,
        ThreatFox, URLhaus, and dynamically discovered community repositories.
        Streams all feeds directly to SQLite in bounded transactions (no 2MB truncation).
        Returns (success_bool, message, new_signatures_count).
        """
        def _notify(pct: int, text: str):
            if progress_callback:
                try:
                    progress_callback(pct, text)
                except TypeError:
                    progress_callback(text)

        with self._sync_lock:
            api_key = self.get_api_key()
            now_iso = local_now_iso()
            sources_used: List[str] = []
            added_count = 0
            total_count = 0
            any_network_ok = False
            with self._lock:
                self._last_source_errors.clear()

            try:
                conn = self._open_db(timeout=30.0)
                try:
                    cur = conn.cursor()
                    cols = self._ensure_tables_and_get_cols(cur)
                    conn.commit()

                    if api_key:
                        # 1. MalwareBazaar Recent Authenticated Export + Live API (streamed)
                        _notify(10, "Streaming MalwareBazaar recent export & live API...")
                        mb_fetched, mb_added = self._ingest_entry_stream_to_db(
                            cur, cols, self._iter_malwarebazaar_export(api_key, timeout=max(timeout, 45), full=False),
                            now_iso, batch_size=25000, commit_per_batch=True
                        )
                        if mb_fetched > 0:
                            added_count += mb_added
                            any_network_ok = True
                            sources_used.append("MalwareBazaar Export")

                        mb_api_seen: Set[str] = set()
                        mb_api_entries: List[Tuple[str, str, str, str, str, str]] = []
                        for sel in ("time", "100"):
                            for item in self._fetch_malwarebazaar_api(api_key, selector=sel, timeout=timeout):
                                k = item[0] or item[1]
                                if k and k not in mb_api_seen:
                                    mb_api_seen.add(k)
                                    mb_api_entries.append(item)
                        if mb_api_entries:
                            added_count += self._batch_insert_signatures(cur, cols, mb_api_entries, now_iso)
                            conn.commit()
                            any_network_ok = True
                            sources_used.append("MalwareBazaar API")

                        # 2. ThreatFox IOC Hashes (streamed)
                        _notify(25, "Streaming ThreatFox threat IOCs...")
                        tf_fetched, tf_added = self._ingest_entry_stream_to_db(
                            cur, cols, self._iter_threatfox_hashes(api_key, timeout=max(timeout, 45), prefer_full=False),
                            now_iso, batch_size=25000, commit_per_batch=True
                        )
                        if tf_fetched > 0:
                            added_count += tf_added
                            any_network_ok = True
                            sources_used.append("ThreatFox")

                        # 3. URLhaus Payload Hashes
                        _notify(35, "Fetching URLhaus live payload hashes...")
                        uh_hashes = self._fetch_urlhaus_payloads(api_key, timeout=timeout)
                        if uh_hashes:
                            added_count += self._batch_insert_signatures(cur, cols, uh_hashes, now_iso)
                            conn.commit()
                            any_network_ok = True
                            sources_used.append("URLhaus")

                    # 4. Community Threat Mirrors (ALL complete shards + ETag/SHA incremental sync)
                    _notify(45, "Checking community threat hash feeds...")
                    def _on_comm_prog(idx: int, tot: int, status_txt: str, live_added: int):
                        pct = 45 + int((idx / max(1, tot)) * 50)
                        _notify(min(95, pct), status_txt)

                    c_fetched, c_added, c_feeds, c_ok = self._sync_community_feeds_to_db(
                        cur, cols, now_iso, timeout=max(timeout, 35),
                        force_full=False, include_md5=True, progress_cb=_on_comm_prog
                    )
                    if c_ok:
                        any_network_ok = True
                        added_count += c_added
                        sources_used.append(f"Community Mirrors ({c_feeds} feeds)")

                    if not any_network_ok:
                        conn.commit()
                        self._invalidate_stats_cache()
                        with self._lock:
                            err_items = [f"{k}: {v}" for k, v in list(self._last_source_errors.items())[:3]]
                        detail = "; ".join(err_items)
                        if detail:
                            return False, f"Update server unavailable ({detail}). Existing threat definitions remain active.", 0
                        network_error = "Threat repositories unreachable" if not api_key else "Threat repositories unreachable or key unauthorized"
                        return False, f"Update server unavailable: {network_error}. Existing threat definitions remain active.", 0

                    cur.execute("INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('last_sync', ?, ?)", (now_iso, now_iso))
                    cur.execute("SELECT COUNT(*) FROM signatures")
                    row = cur.fetchone()
                    total_count = int(row[0]) if row else 0
                    cur.execute("INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('total_signatures_cached', ?, ?)", (str(total_count), now_iso))
                    conn.commit()
                    try:
                        conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                    except Exception:
                        pass
                    self._invalidate_stats_cache()
                    self._notify_av_engine_updated()
                finally:
                    conn.close()

                src_str = " + ".join(sources_used) if sources_used else "Threat Intelligence Feeds"
                if added_count > 0:
                    msg = f"Successfully synchronized ({src_str}). Added {added_count:,} new signatures ({total_count:,} total active)."
                else:
                    msg = f"Signatures are up to date ({total_count:,} active threat signatures verified across {src_str})."

                if api_key:
                    with self._lock:
                        auth_err = next((f"{k}: {v}" for k, v in self._last_source_errors.items() if "401" in v or "403" in v), None)
                    if auth_err:
                        msg += f" Note: {auth_err}."
                    try:
                        from backend.browser_shield import AbuseCHDomainManager
                        d_mgr = AbuseCHDomainManager(fw_logger=self.fw_logger)
                        d_mgr.set_api_key(api_key)
                        d_mgr.sync_feeds(force=False)
                    except Exception as d_err:
                        logger.debug(f"Antivirus updater domain sync notice: {d_err}")

                _notify(100, "Signature update complete.")
                logger.info(msg)
                return True, msg, added_count
            except Exception as e:
                logger.error(f"Database write error during update: {e}")
                return False, f"Database write error: {e}", 0

    def full_update_signatures(self, timeout: int = 45, progress_callback=None) -> Tuple[bool, str, int]:
        """
        Executes a comprehensive Full Database Update across all threat repositories:
        1. Ingests curated enterprise malware definitions (CORE_BASELINE_THREATS).
        2. When Auth-Key is configured:
           - Streams MalwareBazaar complete dataset archive (full.csv.zip) FIRST (falling back to recent.csv if needed) + live API.
           - Streams ThreatFox complete IOC dataset (full.csv.zip).
           - Ingests URLhaus payload hashes.
        3. Discovers and streams ALL complete/updated community hash feeds (SHA-256 shards, MD5 shards, source mirrors).
        4. Tracks per-source completion truthfully so failed full downloads retry automatically rather than marking full sync done.
        """
        def _notify(pct: int, text: str):
            if progress_callback:
                try:
                    progress_callback(pct, text)
                except TypeError:
                    progress_callback(text)

        with self._sync_lock:
            now_iso = local_now_iso()
            sources_used: List[str] = []
            added_count = 0
            total_count = 0
            any_network_ok = False
            mb_full_ok = False
            with self._lock:
                self._last_source_errors.clear()
                self._last_source_retry_after.clear()

            try:
                conn = self._open_db(timeout=60.0)
                try:
                    cur = conn.cursor()
                    cols = self._ensure_tables_and_get_cols(cur)
                    cur.execute("SELECT COUNT(*) FROM (SELECT 1 FROM signatures LIMIT 50000)")
                    approx_existing = int(cur.fetchone()[0])
                    meta_rows = cur.execute(
                        "SELECT key, value FROM sync_meta WHERE key IN ('mb_full_retry_after', 'tf_full_retry_after')"
                    ).fetchall()
                    cooldown_meta = {r[0]: r[1] for r in meta_rows}
                    conn.commit()

                    # 1. Ingest Core Baseline Threats Catalog
                    _notify(5, "Loading Core Baseline Threat definitions...")
                    try:
                        from data.signatures.seed_hashes import CORE_BASELINE_THREATS
                        baseline_entries = [
                            (sha, md5, fam, cat, sev, src)
                            for (sha, md5, fam, cat, sev, src) in CORE_BASELINE_THREATS
                        ]
                        if baseline_entries:
                            added_count += self._batch_insert_signatures(cur, cols, baseline_entries, now_iso)
                            conn.commit()
                            sources_used.append("Baseline Seeds")
                    except Exception as e:
                        logger.debug(f"Baseline catalog load notice: {e}")

                    # 2. Stream Abuse.ch Full Archives FIRST when Auth-Key is configured
                    api_key = self.get_api_key()
                    now_ts = time.time()
                    mb_cooldown_until = 0.0
                    tf_cooldown_until = 0.0
                    try:
                        mb_cooldown_until = float(cooldown_meta.get("mb_full_retry_after") or 0.0)
                    except (TypeError, ValueError):
                        pass
                    try:
                        tf_cooldown_until = float(cooldown_meta.get("tf_full_retry_after") or 0.0)
                    except (TypeError, ValueError):
                        pass

                    if api_key:
                        if mb_cooldown_until > now_ts:
                            wait_min = max(1, int(round((mb_cooldown_until - now_ts) / 60.0)))
                            self._record_source_error(
                                "MalwareBazaar Full Export",
                                f"Abuse.ch full export cooldown active (~{wait_min} min remaining); using recent export & API",
                            )
                            _notify(25, "MalwareBazaar full export cooling down; fetching recent export...")
                        else:
                            _notify(12, "Downloading MalwareBazaar full database archive (full.csv.zip)...")
                            def _on_mb_dl(dl_bytes: int, total_bytes: Optional[int], resumed: bool):
                                dl_mb = dl_bytes / (1024 * 1024)
                                verb = "Resuming" if resumed else "Downloading"
                                telem = self._format_dl_telemetry()
                                if total_bytes and total_bytes > 0:
                                    tot_mb = total_bytes / (1024 * 1024)
                                    pct = 12 + min(14, int((dl_bytes / total_bytes) * 14))
                                    _notify(pct, f"{verb} MalwareBazaar Full ({dl_mb:.1f} / {tot_mb:.1f} MB{telem})...")
                                else:
                                    _notify(12, f"{verb} MalwareBazaar Full ({dl_mb:.1f} MB{telem})...")

                            mb_fetched, mb_added = self._ingest_entry_stream_to_db(
                                cur, cols, self._iter_malwarebazaar_export(api_key, timeout=max(timeout, 120), full=True, progress_cb=_on_mb_dl),
                                now_iso, batch_size=25000, commit_per_batch=True,
                                on_batch_cb=lambda f, a: _notify(26 + min(14, int(f / 80000)), f"Indexing MalwareBazaar Full ({f:,} hashes)...")
                            )
                            if mb_fetched > 0:
                                mb_full_ok = True
                                added_count += mb_added
                                any_network_ok = True
                                sources_used.append(f"MalwareBazaar Full ({mb_fetched:,})")
                                cur.execute("DELETE FROM sync_meta WHERE key = 'mb_full_retry_after'")
                                conn.commit()
                            else:
                                with self._lock:
                                    mb_ra = self._last_source_retry_after.get("MalwareBazaar Full Export")
                                if mb_ra and mb_ra > time.time():
                                    cur.execute(
                                        "INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('mb_full_retry_after', ?, ?)",
                                        (str(mb_ra), now_iso),
                                    )
                                    conn.commit()
                        mb_host_blocked = False
                        if not mb_full_ok:
                            # Fallback to recent.csv only if full.csv.zip did not succeed and was NOT 401/403/WinError 10013
                            with self._lock:
                                mb_err = self._last_source_errors.get("MalwareBazaar Full Export", "")
                            mb_host_blocked = bool(_WINERROR_10013_RE.search(mb_err))
                            if "401" not in mb_err and "403" not in mb_err and not mb_host_blocked:
                                _notify(25, "Full archive unavailable; fetching MalwareBazaar recent export...")
                                mb_rec_fetched, mb_rec_added = self._ingest_entry_stream_to_db(
                                    cur, cols, self._iter_malwarebazaar_export(api_key, timeout=max(timeout, 45), full=False),
                                    now_iso, batch_size=25000, commit_per_batch=True
                                )
                                if mb_rec_fetched > 0:
                                    added_count += mb_rec_added
                                    any_network_ok = True
                                    sources_used.append(f"MalwareBazaar Recent ({mb_rec_fetched:,})")

                        if not mb_host_blocked:
                            _notify(42, "Checking MalwareBazaar live API deltas...")
                            mb_api = self._fetch_malwarebazaar_api(api_key, selector="100", timeout=timeout)
                            if mb_api:
                                added_count += self._batch_insert_signatures(cur, cols, mb_api, now_iso)
                                conn.commit()
                                any_network_ok = True
                                sources_used.append("MalwareBazaar API")

                        _notify(50, "Downloading ThreatFox IOC dataset & URLhaus payloads...")
                        def _on_tf_dl(dl_bytes: int, total_bytes: Optional[int], resumed: bool):
                            dl_mb = dl_bytes / (1024 * 1024)
                            verb = "Resuming" if resumed else "Downloading"
                            telem = self._format_dl_telemetry()
                            if total_bytes and total_bytes > 0:
                                tot_mb = total_bytes / (1024 * 1024)
                                pct = 50 + min(8, int((dl_bytes / total_bytes) * 8))
                                _notify(pct, f"{verb} ThreatFox Full ({dl_mb:.1f} / {tot_mb:.1f} MB{telem})...")
                            else:
                                _notify(50, f"{verb} ThreatFox Full ({dl_mb:.1f} MB{telem})...")

                        tf_fetched, tf_added = self._ingest_entry_stream_to_db(
                            cur, cols, self._iter_threatfox_hashes(api_key, timeout=max(timeout, 90), prefer_full=(tf_cooldown_until <= now_ts), progress_cb=_on_tf_dl),
                            now_iso, batch_size=25000, commit_per_batch=True
                        )
                        if tf_fetched > 0:
                            added_count += tf_added
                            any_network_ok = True
                            sources_used.append(f"ThreatFox ({tf_fetched:,})")
                            if tf_cooldown_until <= now_ts:
                                cur.execute("DELETE FROM sync_meta WHERE key = 'tf_full_retry_after'")
                                conn.commit()
                        with self._lock:
                            tf_ra = self._last_source_retry_after.get("ThreatFox full Export")
                        if tf_ra and tf_ra > time.time():
                            cur.execute(
                                "INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('tf_full_retry_after', ?, ?)",
                                (str(tf_ra), now_iso),
                            )
                            conn.commit()

                        uh_hashes = self._fetch_urlhaus_payloads(api_key, timeout=timeout)
                        if uh_hashes:
                            added_count += self._batch_insert_signatures(cur, cols, uh_hashes, now_iso)
                            conn.commit()
                            any_network_ok = True
                            sources_used.append("URLhaus")

                    # 3. Discover and stream all missing or updated community threat hash shards
                    _notify(60, "Streaming community threat hash shards & mirrors...")
                    def _on_full_comm(idx: int, tot: int, status_txt: str, live_added: int):
                        pct = 60 + int((idx / max(1, tot)) * 34)
                        _notify(min(94, pct), status_txt)

                    # Force full re-pull when DB is still small (<50k), otherwise use exact GitHub blob SHA to skip unchanged completed shards
                    force_comm_full = (approx_existing < 50000)
                    c_fetched, c_added, c_feeds, c_ok = self._sync_community_feeds_to_db(
                        cur, cols, now_iso, timeout=max(timeout, 45),
                        force_full=force_comm_full, include_md5=True, progress_cb=_on_full_comm
                    )
                    if c_ok:
                        any_network_ok = True
                        added_count += c_added
                        sources_used.append(f"Community Feeds ({c_feeds} feeds)")

                    if "hash_sha1" in cols:
                        cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_sha1 ON signatures(hash_sha1)")

                    cur.execute("SELECT COUNT(*) FROM signatures")
                    row = cur.fetchone()
                    total_count = int(row[0]) if row else 0
                    cur.execute("INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('total_signatures_cached', ?, ?)", (str(total_count), now_iso))

                    if any_network_ok:
                        cur.execute("INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('last_sync', ?, ?)", (now_iso, now_iso))
                    if mb_full_ok:
                        cur.execute("INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('mb_full_sync', ?, ?)", (now_iso, now_iso))
                    if any_network_ok and (not api_key or mb_full_ok):
                        cur.execute("INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('full_sync', ?, ?)", (now_iso, now_iso))
                    conn.commit()
                    self._invalidate_stats_cache()
                    self._notify_av_engine_updated()
                finally:
                    conn.close()

                with self._lock:
                    source_errs = dict(self._last_source_errors)

                mb_full_err = source_errs.get("MalwareBazaar Full Export", "")
                auth_rejected = any(("401" in v or "403" in v or "Unauthorized" in v) for v in source_errs.values())

                if not any_network_ok:
                    err_summary = "; ".join(f"{k}: {v}" for k, v in list(source_errs.items())[:3])
                    detail_str = f" ({err_summary})" if err_summary else ""
                    return False, f"Full update could not reach remote threat feeds{detail_str}. {total_count:,} local signatures remain active.", added_count

                if api_key:
                    _notify(96, "Synchronizing live malicious web domains...")
                    try:
                        from backend.browser_shield import AbuseCHDomainManager
                        d_mgr = AbuseCHDomainManager(fw_logger=self.fw_logger)
                        d_mgr.set_api_key(api_key)
                        d_mgr.sync_feeds(force=True)
                    except Exception as d_err:
                        logger.debug(f"Antivirus updater domain sync notice: {d_err}")

                _notify(100, "Full signature synchronization complete.")
                src_str = " + ".join(sources_used)

                if api_key and not mb_full_ok:
                    reason = mb_full_err or "MalwareBazaar full dump did not complete (rate limit or network interruption)"
                    if auth_rejected:
                        msg = (
                            f"Abuse.ch Auth-Key rejected ({reason}). Verify your key at auth.abuse.ch. "
                            f"Loaded {added_count:,} community signatures ({total_count:,} total via {src_str})."
                        )
                        logger.warning(msg)
                        return (False if c_added == 0 and total_count < 1000 else True), msg, added_count
                    msg = (
                        f"Partial Full Update: Loaded {added_count:,} new signatures ({total_count:,} total via {src_str}), "
                        f"but Abuse.ch Full Export was incomplete ({reason})."
                    )
                    logger.warning(msg)
                    return True, msg, added_count

                msg = f"Full Database Update Complete: Ingested {added_count:,} new definitions ({total_count:,} total active threat signatures from {src_str})."
                logger.info(msg)
                return True, msg, added_count
            except Exception as e:
                logger.error(f"Full update signatures failure: {e}")
                return False, f"Full database update error: {e}", 0
