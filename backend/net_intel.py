"""
Vitorius NetIntel — Pure-Stdlib IP WHOIS, RDAP, Reverse DNS & Live Traceroute Engine.

Powers Gibson 3D Map's remote-host inspection tools without adding any external
package dependencies. Uses:
  - strict IPv4 / IPv6 normalization via `ipaddress` (zero shell interpolation)
  - RFC / special-purpose IP detection before external queries
  - TCP port 43 WHOIS referral chain (IANA -> ARIN/RIPE/APNIC/LACNIC/AFRINIC)
  - HTTPS RDAP (`https://rdap.org/ip/<ip>`) fallback & structured field enrichment
  - non-blocking bounded reverse DNS PTR lookup
  - cancellable streaming `tracert` (Windows) / `traceroute` (POSIX) subprocess runner
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from typing import Any, Callable, Dict, List, Optional, Tuple


_CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_WHOIS_CACHE_TTL_SEC = 600.0
_WHOIS_CACHE_MAX = 256
_PTR_CACHE_TTL_SEC = 300.0
_PTR_CACHE_MAX = 512

_whois_cache_lock = threading.Lock()
_whois_cache: Dict[str, Tuple[float, "WhoisResult"]] = {}

_ptr_cache_lock = threading.Lock()
_ptr_cache: Dict[str, Tuple[float, str]] = {}


@dataclass
class WhoisResult:
    ip: str
    success: bool
    error: str = ""
    source: str = ""
    ptr_hostname: str = ""
    ip_version: int = 4
    scope: str = "WAN"
    network_name: str = ""
    cidr: str = ""
    asn: str = ""
    as_name: str = ""
    org_name: str = ""
    country: str = ""
    registry: str = ""
    abuse_emails: List[str] = field(default_factory=list)
    whois_server: str = ""
    rdap_url: str = ""
    created: str = ""
    updated: str = ""
    raw_text: str = ""
    fetched_at: float = 0.0
    cached: bool = False


@dataclass
class TracerouteHop:
    hop_num: int
    ip: str = ""
    hostname: str = ""
    rtts_ms: List[Optional[float]] = field(default_factory=list)
    avg_rtt_ms: Optional[float] = None
    timed_out: bool = False
    scope: str = "WAN"
    raw_line: str = ""


@dataclass
class TracerouteResult:
    target_ip: str
    success: bool
    hops: List[TracerouteHop] = field(default_factory=list)
    completed: bool = False
    reached_target: bool = False
    cancelled: bool = False
    error: str = ""
    raw_lines: List[str] = field(default_factory=list)
    elapsed_sec: float = 0.0


def normalize_target_ip(raw: str) -> str:
    """
    Validates and normalizes an IPv4/IPv6 string (handling '[ip]:port', 'ip:port',
    '%zone', and IPv4-mapped '::ffff:x.x.x.x'). Raises ValueError if invalid.
    """
    text = str(raw or "").strip()
    if not text:
        raise ValueError("IP address is empty.")

    cand = text
    if cand.startswith("["):
        end_idx = cand.find("]")
        if end_idx <= 1:
            raise ValueError(f"Malformed bracketed IP: {text!r}")
        cand = cand[1:end_idx]

    if "%" in cand:
        cand = cand.split("%", 1)[0].strip()

    try:
        addr = ipaddress.ip_address(cand)
    except ValueError:
        # Support IPv4:port without brackets (exactly one colon and numeric port)
        if cand.count(":") == 1:
            host_part, port_part = cand.rsplit(":", 1)
            if port_part.isdigit():
                addr = ipaddress.ip_address(host_part)
                if addr.version != 4:
                    raise ValueError(f"Invalid IP address: {text!r}")
            else:
                raise ValueError(f"Invalid IP address: {text!r}")
        else:
            raise ValueError(f"Invalid IP address: {text!r}")

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_unspecified:
        raise ValueError(f"Unspecified address cannot be queried: {addr}")

    return str(addr)


def classify_ip_scope(ip_str: str) -> str:
    """Returns 'LOOPBACK', 'LINK_LOCAL', 'CGNAT', 'LAN', 'MULTICAST', 'RESERVED', 'WAN', or 'TIMEOUT'."""
    if not ip_str:
        return "TIMEOUT"
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return "UNKNOWN"

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if addr.is_loopback:
        return "LOOPBACK"
    if addr.is_link_local:
        return "LINK_LOCAL"
    if addr.version == 4 and addr in _CGNAT_NET:
        return "CGNAT"
    if addr.is_multicast:
        return "MULTICAST"
    if addr.is_private:
        return "LAN"
    if addr.is_reserved or addr.is_unspecified:
        return "RESERVED"
    return "WAN"


def _describe_non_public_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> Tuple[str, str, str, str]:
    """Returns (scope, network_name, cidr, rfc_desc) for non-routable/special IP blocks."""
    scope = classify_ip_scope(str(addr))
    if addr.is_loopback:
        cidr = "127.0.0.0/8" if addr.version == 4 else "::1/128"
        return scope, "Local Loopback Host", cidr, "RFC 1122 / RFC 4291 Loopback"
    if addr.is_link_local:
        cidr = "169.254.0.0/16" if addr.version == 4 else "fe80::/10"
        return scope, "Link-Local / APIPA Segment", cidr, "RFC 3927 / RFC 4291 Link-Local"
    if addr.version == 4 and addr in _CGNAT_NET:
        return scope, "Carrier-Grade NAT (Shared Address Space)", "100.64.0.0/10", "RFC 6598 Shared CGNAT Space"
    if addr.is_multicast:
        cidr = "224.0.0.0/4" if addr.version == 4 else "ff00::/8"
        return scope, "Multicast Address Space", cidr, "IANA Multicast Allocation"
    if addr.is_private:
        if addr.version == 4:
            for net in (
                ipaddress.ip_network("10.0.0.0/8"),
                ipaddress.ip_network("172.16.0.0/12"),
                ipaddress.ip_network("192.168.0.0/16"),
            ):
                if addr in net:
                    return scope, "Private Local Area Network", str(net), "RFC 1918 Private Internet Allocation"
        return scope, "Unique Local IPv6 Network", "fc00::/7", "RFC 4193 Unique Local Address"
    cidr = f"{addr}/{'32' if addr.version == 4 else '128'}"
    return scope, "Reserved / Special-Use Block", cidr, "IANA Special-Purpose Registry"


def get_cached_ptr(raw_ip: str) -> str:
    """Returns a cached reverse-DNS PTR hostname without performing network I/O."""
    try:
        norm = normalize_target_ip(raw_ip)
    except ValueError:
        return ""
    now = time.monotonic()
    with _ptr_cache_lock:
        entry = _ptr_cache.get(norm)
        if entry and (now - entry[0]) < _PTR_CACHE_TTL_SEC:
            return entry[1]
    return ""


def reverse_dns_lookup(ip_str: str, timeout: float = 1.2) -> str:
    """Performs a bounded-timeout reverse DNS PTR lookup with an in-memory TTL cache."""
    try:
        norm = normalize_target_ip(ip_str)
    except ValueError:
        return ""

    now = time.monotonic()
    with _ptr_cache_lock:
        entry = _ptr_cache.get(norm)
        if entry and (now - entry[0]) < _PTR_CACHE_TTL_SEC:
            return entry[1]

    holder: Dict[str, str] = {"host": ""}
    done = threading.Event()

    def _resolve():
        try:
            host, _, _ = socket.gethostbyaddr(norm)
            holder["host"] = str(host or "").strip(".")
        except Exception:
            holder["host"] = ""
        finally:
            done.set()

    t = threading.Thread(target=_resolve, daemon=True, name="net_intel_ptr")
    t.start()
    done.wait(timeout=max(0.15, float(timeout)))
    host_val = holder["host"]

    if done.is_set():
        with _ptr_cache_lock:
            if len(_ptr_cache) >= _PTR_CACHE_MAX:
                oldest = min(_ptr_cache.items(), key=lambda kv: kv[1][0])[0]
                _ptr_cache.pop(oldest, None)
            _ptr_cache[norm] = (time.monotonic(), host_val)

    return host_val


def _clean_whois_host(raw_ref: str) -> str:
    host = (raw_ref or "").strip().lower()
    host = re.sub(r"^(?:whois|rwhois)://", "", host)
    host = host.split("/", 1)[0].strip()
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.strip()
    if not host or any(c.isspace() for c in host):
        return ""
    # Guard against SSRF / loopback / non-global referrals (including IPv4-mapped IPv6 & CGNAT)
    if host in ("localhost", "0.0.0.0", "::", "127.0.0.1", "::1"):
        return ""
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if not addr.is_global:
            return ""
    except ValueError:
        if "." not in host:
            return ""
    return host


def _infer_registry(server_or_url: str) -> str:
    s = (server_or_url or "").lower()
    if "arin" in s:
        return "ARIN"
    if "ripe" in s:
        return "RIPE NCC"
    if "apnic" in s:
        return "APNIC"
    if "lacnic" in s:
        return "LACNIC"
    if "afrinic" in s:
        return "AFRINIC"
    if "jpnic" in s or "nic.ad.jp" in s:
        return "JPNIC"
    if "twnic" in s:
        return "TWNIC"
    if "krnic" in s:
        return "KRNIC"
    if "iana" in s:
        return "IANA"
    return ""


def _whois_tcp_query(server: str, query_str: str, timeout: float = 4.0) -> str:
    """Queries TCP port 43 on a single WHOIS server, capped at 256 KB."""
    host = _clean_whois_host(server)
    if not host:
        raise ValueError(f"Invalid WHOIS server host: {server!r}")

    # Resolve DNS first and reject any non-global target IP to block SSRF / DNS rebinding
    infos = socket.getaddrinfo(host, 43, type=socket.SOCK_STREAM)
    connect_ip = ""
    for fam, _st, _proto, _cn, sockaddr in infos:
        cand_ip = sockaddr[0]
        try:
            addr = ipaddress.ip_address(cand_ip.split("%", 1)[0])
            if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
                addr = addr.ipv4_mapped
            if not addr.is_global:
                raise ValueError(f"WHOIS host '{host}' resolved to non-global address {cand_ip}")
            if not connect_ip:
                connect_ip = cand_ip
        except ValueError:
            raise
    if not connect_ip:
        raise ValueError(f"WHOIS host '{host}' did not resolve to a routable address")

    chunks: List[bytes] = []
    total_bytes = 0
    max_bytes = 256 * 1024
    with socket.create_connection((connect_ip, 43), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall((query_str + "\r\n").encode("ascii", errors="ignore"))
        while total_bytes < max_bytes:
            data = sock.recv(8192)
            if not data:
                break
            chunks.append(data)
            total_bytes += len(data)
    return b"".join(chunks).decode("utf-8", errors="replace")


def _extract_referral_server(text: str, current_server: str) -> str:
    for pattern in (
        r"(?im)^\s*(?:refer|whois)\s*:\s*(\S+)",
        r"(?im)^\s*ReferralServer\s*:\s*(\S+)",
    ):
        for m in re.finditer(pattern, text):
            cand = _clean_whois_host(m.group(1))
            if cand and cand != current_server.lower():
                return cand
    return ""


def _query_whois_chain(ip_str: str, timeout: float = 5.0) -> Tuple[str, str]:
    """
    Follows IANA -> RIR referral chain over TCP port 43.
    Returns (final_server, raw_response_text).
    """
    deadline = time.monotonic() + max(1.5, timeout)

    def _rem_timeout() -> float:
        return max(0.8, deadline - time.monotonic())

    server = "whois.iana.org"
    iana_text = _whois_tcp_query(server, ip_str, timeout=min(3.0, _rem_timeout()))
    next_server = _extract_referral_server(iana_text, server)
    if not next_server:
        return server, iana_text

    best_server = next_server
    best_text = ""
    visited = {server}
    cur = next_server

    for _ in range(2):
        if not cur or cur in visited or time.monotonic() >= deadline:
            break
        visited.add(cur)
        q = f"n + {ip_str}" if "whois.arin.net" in cur else ip_str
        resp = _whois_tcp_query(cur, q, timeout=min(3.5, _rem_timeout()))
        if resp.strip():
            best_server = cur
            best_text = resp
        referral = _extract_referral_server(resp, cur)
        if not referral:
            break
        cur = referral

    return best_server, best_text or iana_text


def _range_to_cidr(start_s: str, end_s: str) -> str:
    try:
        a1 = ipaddress.ip_address(start_s.strip())
        a2 = ipaddress.ip_address(end_s.strip())
        if a1.version == a2.version and int(a1) <= int(a2):
            nets = list(ipaddress.summarize_address_range(a1, a2))
            if nets:
                return ", ".join(str(n) for n in nets[:2])
    except Exception:
        pass
    return ""


def _parse_whois_text(raw_text: str, server_host: str) -> Dict[str, Any]:
    """Parses ARIN/RIPE/APNIC/LACNIC/AFRINIC raw WHOIS text into structured fields."""
    fields: Dict[str, List[str]] = {}
    for line in raw_text.splitlines():
        s = line.strip()
        if not s or s.startswith(("%", "#")):
            continue
        if ":" not in s:
            continue
        k, v = s.split(":", 1)
        k_low = k.strip().lower()
        v_str = v.strip()
        if v_str:
            fields.setdefault(k_low, []).append(v_str)

    def _first(*keys: str) -> str:
        for k in keys:
            vals = fields.get(k)
            if vals:
                return vals[0]
        return ""

    net_name = _first("netname", "network-name")
    cidr = _first("cidr", "route", "route6")
    if not cidr:
        rng = _first("inetnum", "inet6num", "netrange")
        if "-" in rng:
            parts = rng.split("-", 1)
            cidr = _range_to_cidr(parts[0], parts[1]) or rng
        elif "/" in rng:
            cidr = rng

    org_name = _first("orgname", "org-name", "organization", "owner", "org", "mnt-by")
    if not org_name:
        descr_vals = fields.get("descr", [])
        if descr_vals:
            org_name = descr_vals[0]

    asn_raw = _first("originas", "origin", "aut-num")
    asn = ""
    if asn_raw:
        m_as = re.search(r"(AS\d+)", asn_raw, re.IGNORECASE)
        asn = m_as.group(1).upper() if m_as else asn_raw

    as_name = _first("as-name", "asname")
    country = _first("country").upper()[:4]
    created = _first("regdate", "created")
    updated = _first("updated", "last-modified", "changed")

    abuse_candidates: List[str] = []
    for k in ("orgabuseemail", "abuse-mailbox", "e-mail", "orgtechemail", "notify"):
        for val in fields.get(k, []):
            for em in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", val):
                if em.lower() not in [x.lower() for x in abuse_candidates]:
                    abuse_candidates.append(em)

    if not abuse_candidates:
        for em in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", raw_text):
            low = em.lower()
            if "abuse" in low and low not in [x.lower() for x in abuse_candidates]:
                abuse_candidates.append(em)

    return {
        "network_name": net_name,
        "cidr": cidr,
        "asn": asn,
        "as_name": as_name,
        "org_name": org_name,
        "country": country,
        "registry": _infer_registry(server_host),
        "abuse_emails": abuse_candidates[:4],
        "created": created,
        "updated": updated,
    }


def _extract_vcard_info(vcard_array: Any) -> Tuple[str, List[str]]:
    """Extracts (fn_name, emails) from an RDAP jCard `vcardArray`."""
    fn_name = ""
    emails: List[str] = []
    if not isinstance(vcard_array, list) or len(vcard_array) < 2:
        return fn_name, emails
    props = vcard_array[1]
    if not isinstance(props, list):
        return fn_name, emails
    for prop in props:
        if not isinstance(prop, list) or len(prop) < 4:
            continue
        pname = str(prop[0]).lower()
        val = prop[3]
        if pname == "fn" and isinstance(val, str) and not fn_name:
            fn_name = val.strip()
        elif pname == "email" and isinstance(val, str):
            em = val.strip()
            if em and em not in emails:
                emails.append(em)
    return fn_name, emails


def parse_rdap_json(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Extracts normalized network, org, ASN, country, and abuse fields from an RDAP IP payload."""
    net_name = str(payload.get("name") or payload.get("handle") or "").strip()
    country = str(payload.get("country") or "").strip().upper()
    port43 = str(payload.get("port43") or "").strip()

    cidrs: List[str] = []
    for item in payload.get("cidr0_cidrs", []) or []:
        if not isinstance(item, dict):
            continue
        prefix = item.get("v4prefix") or item.get("v6prefix")
        length = item.get("length")
        if prefix is not None and length is not None:
            cidrs.append(f"{prefix}/{length}")
    if not cidrs and payload.get("startAddress") and payload.get("endAddress"):
        c_str = _range_to_cidr(str(payload["startAddress"]), str(payload["endAddress"]))
        if c_str:
            cidrs.append(c_str)

    created = ""
    updated = ""
    for ev in payload.get("events", []) or []:
        if not isinstance(ev, dict):
            continue
        action = str(ev.get("eventAction") or "").lower()
        date_val = str(ev.get("eventDate") or "").strip()
        if action == "registration" and not created:
            created = date_val
        elif action in ("last changed", "last update of rdap database") and not updated:
            updated = date_val

    org_candidates: List[Tuple[int, str]] = []
    abuse_emails: List[str] = []
    other_emails: List[str] = []

    def _walk_entities(entities: List[Any]):
        for ent in entities:
            if not isinstance(ent, dict):
                continue
            roles = [str(r).lower() for r in (ent.get("roles") or [])]
            fn, emails = _extract_vcard_info(ent.get("vcardArray"))
            if fn:
                prio = 0 if "registrant" in roles else (1 if "administrative" in roles else 2)
                org_candidates.append((prio, fn))
            for em in emails:
                if "abuse" in roles or "abuse" in em.lower():
                    if em.lower() not in [x.lower() for x in abuse_emails]:
                        abuse_emails.append(em)
                else:
                    if em.lower() not in [x.lower() for x in other_emails]:
                        other_emails.append(em)
            nested = ent.get("entities")
            if isinstance(nested, list):
                _walk_entities(nested)

    if isinstance(payload.get("entities"), list):
        _walk_entities(payload["entities"])

    org_candidates.sort(key=lambda t: t[0])
    org_name = org_candidates[0][1] if org_candidates else ""

    asn = ""
    arin_as = payload.get("arin_originas0_originautnums")
    if isinstance(arin_as, list) and arin_as:
        asn = f"AS{arin_as[0]}"

    self_url = ""
    for lnk in payload.get("links", []) or []:
        if isinstance(lnk, dict) and lnk.get("rel") == "self":
            self_url = str(lnk.get("href") or "")
            break

    registry = _infer_registry(port43) or _infer_registry(self_url)
    all_emails = (abuse_emails + other_emails)[:4]

    return {
        "network_name": net_name,
        "cidr": ", ".join(cidrs[:2]),
        "asn": asn,
        "org_name": org_name,
        "country": country,
        "registry": registry,
        "abuse_emails": all_emails,
        "whois_server": _clean_whois_host(port43),
        "rdap_url": self_url,
        "created": created,
        "updated": updated,
    }


def _query_rdap(ip_str: str, timeout: float = 5.0) -> Tuple[Dict[str, Any], str]:
    """Fetches structured RDAP JSON for an IP from rdap.org bootstrap."""
    url = f"https://rdap.org/ip/{ip_str}"
    req = urllib.request.Request(
        url,
        headers={
            "Accept": "application/rdap+json, application/json",
            "User-Agent": "VitoriusCrazyAlchemy/4.2.4",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read(256 * 1024).decode("utf-8", errors="replace")
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("Unexpected RDAP JSON structure")
    parsed = parse_rdap_json(payload)
    if not parsed.get("rdap_url"):
        parsed["rdap_url"] = getattr(resp, "url", url) or url
    return parsed, raw


def _format_rdap_summary_text(parsed: Dict[str, Any], ip_str: str) -> str:
    lines = [
        f"% RDAP Structured Record for {ip_str}",
        f"Registry:      {parsed.get('registry') or '—'}",
        f"Network:       {parsed.get('network_name') or '—'}",
        f"CIDR:          {parsed.get('cidr') or '—'}",
        f"Organization:  {parsed.get('org_name') or '—'}",
        f"Country:       {parsed.get('country') or '—'}",
        f"ASN:           {parsed.get('asn') or '—'}",
        f"Abuse Email:   {', '.join(parsed.get('abuse_emails') or []) or '—'}",
        f"Created:       {parsed.get('created') or '—'}",
        f"Updated:       {parsed.get('updated') or '—'}",
        f"RDAP Self URL: {parsed.get('rdap_url') or '—'}",
    ]
    return "\n".join(lines)


def whois_lookup_ip(
    raw_ip: str,
    timeout: float = 5.5,
    use_cache: bool = True,
    include_ptr: bool = True,
) -> WhoisResult:
    """
    Performs an IP WHOIS + RDAP (and optional PTR) lookup without requiring external packages.
    Non-routable IPs (LAN, Loopback, Link-Local, CGNAT) are resolved immediately offline.
    """
    try:
        ip_str = normalize_target_ip(raw_ip)
        addr = ipaddress.ip_address(ip_str)
    except ValueError as exc:
        return WhoisResult(
            ip=str(raw_ip or "").strip(),
            success=False,
            error=str(exc),
            fetched_at=time.time(),
        )

    now_mono = time.monotonic()
    if use_cache:
        cached_res = None
        with _whois_cache_lock:
            cached_entry = _whois_cache.get(ip_str)
            if cached_entry and (now_mono - cached_entry[0]) < _WHOIS_CACHE_TTL_SEC:
                cached_res = replace(cached_entry[1], cached=True)
        if cached_res is not None:
            if include_ptr and not cached_res.ptr_hostname:
                with _ptr_cache_lock:
                    already_resolved = ip_str in _ptr_cache
                if not already_resolved:
                    cached_res.ptr_hostname = reverse_dns_lookup(ip_str, timeout=0.9)
                    cached_res.cached = False
                    _store_whois_cache(ip_str, cached_res)
            return cached_res

    scope = classify_ip_scope(ip_str)
    if scope != "WAN":
        ptr = reverse_dns_lookup(ip_str, timeout=0.9) if include_ptr else ""
        _, net_name, cidr, rfc_desc = _describe_non_public_ip(addr)
        raw_local = "\n".join([
            f"% Local / Special-Purpose IP Allocation ({scope})",
            f"IP Address:   {ip_str}",
            f"PTR Hostname: {ptr or '—'}",
            f"Scope:        {scope}",
            f"CIDR Block:   {cidr}",
            f"Network:      {net_name}",
            f"Reference:    {rfc_desc}",
            "",
            "No external RIR WHOIS query was sent because this address is non-routable on the public Internet.",
        ])
        res = WhoisResult(
            ip=ip_str,
            success=True,
            source="Local / RFC",
            ptr_hostname=ptr,
            ip_version=addr.version,
            scope=scope,
            network_name=net_name,
            cidr=cidr,
            org_name=rfc_desc,
            registry="LOCAL",
            raw_text=raw_local,
            fetched_at=time.time(),
        )
        if use_cache:
            _store_whois_cache(ip_str, res)
        return res

    # Query TCP:43 WHOIS referral chain, HTTPS RDAP, and optional PTR concurrently
    ptr_box: Dict[str, str] = {"ptr": ""}
    whois_box: Dict[str, Any] = {"ok": False, "server": "", "raw": "", "parsed": {}, "err": ""}
    rdap_box: Dict[str, Any] = {"ok": False, "parsed": {}, "raw": "", "err": ""}

    def _run_ptr():
        ptr_box["ptr"] = reverse_dns_lookup(ip_str, timeout=min(1.8, timeout))

    def _run_whois():
        try:
            srv, raw_txt = _query_whois_chain(ip_str, timeout=timeout)
            whois_box["server"] = srv
            whois_box["raw"] = raw_txt
            whois_box["parsed"] = _parse_whois_text(raw_txt, srv)
            whois_box["ok"] = bool(raw_txt.strip())
        except Exception as exc:
            whois_box["err"] = f"WHOIS port 43: {exc}"

    def _run_rdap():
        try:
            parsed, raw_json = _query_rdap(ip_str, timeout=timeout)
            rdap_box["parsed"] = parsed
            rdap_box["raw"] = raw_json
            rdap_box["ok"] = True
        except Exception as exc:
            rdap_box["err"] = f"RDAP HTTPS: {exc}"

    threads = [
        threading.Thread(target=_run_whois, daemon=True, name="netintel_whois43"),
        threading.Thread(target=_run_rdap, daemon=True, name="netintel_rdap"),
    ]
    if include_ptr:
        threads.insert(0, threading.Thread(target=_run_ptr, daemon=True, name="netintel_ptr"))
    for t in threads:
        t.start()
    deadline = time.monotonic() + timeout + 0.8
    for t in threads:
        rem = max(0.05, deadline - time.monotonic())
        t.join(timeout=rem)

    w_ok = bool(whois_box["ok"])
    r_ok = bool(rdap_box["ok"])
    if not w_ok and not r_ok:
        err_parts = [x for x in (whois_box["err"], rdap_box["err"]) if x]
        return WhoisResult(
            ip=ip_str,
            success=False,
            ptr_hostname=ptr_box["ptr"],
            ip_version=addr.version,
            scope=scope,
            error="; ".join(err_parts) or "Lookup timed out or network unavailable.",
            fetched_at=time.time(),
        )

    wp = whois_box["parsed"]
    rp = rdap_box["parsed"]
    if w_ok and r_ok:
        source = "WHOIS + RDAP"
    elif r_ok:
        source = "RDAP (HTTPS)"
    else:
        source = "WHOIS (TCP:43)"

    emails: List[str] = []
    for em in list(rp.get("abuse_emails") or []) + list(wp.get("abuse_emails") or []):
        if em.lower() not in [e.lower() for e in emails]:
            emails.append(em)

    raw_text = whois_box["raw"].strip()
    if not raw_text and r_ok:
        raw_text = _format_rdap_summary_text(rp, ip_str)

    res = WhoisResult(
        ip=ip_str,
        success=True,
        source=source,
        ptr_hostname=ptr_box["ptr"],
        ip_version=addr.version,
        scope=scope,
        network_name=rp.get("network_name") or wp.get("network_name") or "",
        cidr=rp.get("cidr") or wp.get("cidr") or "",
        asn=wp.get("asn") or rp.get("asn") or "",
        as_name=wp.get("as_name") or "",
        org_name=rp.get("org_name") or wp.get("org_name") or "",
        country=rp.get("country") or wp.get("country") or "",
        registry=rp.get("registry") or wp.get("registry") or "",
        abuse_emails=emails[:4],
        whois_server=whois_box["server"] or rp.get("whois_server") or "",
        rdap_url=rp.get("rdap_url") or "",
        created=rp.get("created") or wp.get("created") or "",
        updated=rp.get("updated") or wp.get("updated") or "",
        raw_text=raw_text,
        fetched_at=time.time(),
    )
    if use_cache:
        _store_whois_cache(ip_str, res)
    return res


def get_cached_whois(raw_ip: str) -> Optional[WhoisResult]:
    """Returns a cached WhoisResult if still fresh, without performing network I/O."""
    try:
        norm = normalize_target_ip(raw_ip)
    except ValueError:
        return None
    now = time.monotonic()
    with _whois_cache_lock:
        entry = _whois_cache.get(norm)
        if entry and (now - entry[0]) < _WHOIS_CACHE_TTL_SEC:
            return replace(entry[1], cached=True)
    return None


def _store_whois_cache(ip_str: str, res: WhoisResult) -> None:
    with _whois_cache_lock:
        if len(_whois_cache) >= _WHOIS_CACHE_MAX:
            oldest = min(_whois_cache.items(), key=lambda kv: kv[1][0])[0]
            _whois_cache.pop(oldest, None)
        _whois_cache[ip_str] = (time.monotonic(), res)


_HOP_LINE_RE = re.compile(r"^\s*(\d{1,2})\s+(.+)$")
_RTT_OR_STAR_RE = re.compile(r"(?:(<\s*\d+|\d+(?:[.,]\d+)?)\s*ms|(?<!\S)\*(?!\S))", re.IGNORECASE)
_BRACKET_IP_RE = re.compile(r"\[([0-9a-fA-F:.%]+)\]")


def _extract_ip_from_hop_tail(rest: str) -> Tuple[str, str]:
    """
    Extracts (hop_ip, inline_hostname) from the trailing region of a traceroute line.
    Works across Windows (`tracert`) and POSIX (`traceroute`) IPv4/IPv6 output.
    """
    # Strip RTT probes so digits like '12 ms' never look like host tokens
    tail = _RTT_OR_STAR_RE.sub(" ", rest).strip()
    if not tail:
        return "", ""

    # 1. Check bracketed IP first (e.g., 'dns.google [8.8.8.8]' or '[2606:4700::1111]')
    m_br = _BRACKET_IP_RE.search(tail)
    if m_br:
        raw_cand = m_br.group(1)
        try:
            ip_norm = normalize_target_ip(raw_cand)
            before = tail[:m_br.start()].strip()
            hostname = before.split()[-1] if before else ""
            if hostname == ip_norm:
                hostname = ""
            return ip_norm, hostname
        except ValueError:
            pass

    # 2. Scan whitespace-separated tokens from right to left for a valid IP
    tokens = tail.split()
    for idx in range(len(tokens) - 1, -1, -1):
        tok = tokens[idx].strip("[](),;")
        if "." not in tok and ":" not in tok:
            continue
        try:
            ip_norm = normalize_target_ip(tok)
            hostname = ""
            if idx > 0:
                prev_tok = tokens[idx - 1].strip()
                if prev_tok and "." in prev_tok and not prev_tok.endswith("ms"):
                    try:
                        ipaddress.ip_address(prev_tok.strip("[]"))
                    except ValueError:
                        hostname = prev_tok
            return ip_norm, hostname
        except ValueError:
            continue

    return "", ""


def parse_traceroute_line(line: str) -> Optional[TracerouteHop]:
    """
    Parses a single output line from Windows `tracert` or POSIX `traceroute` into a `TracerouteHop`.
    Locale-independent for timeouts ('* * * Request timed out.' or any non-English equivalent).
    """
    raw = str(line or "").rstrip("\r\n")
    m = _HOP_LINE_RE.match(raw)
    if not m:
        return None

    hop_num = int(m.group(1))
    rest = m.group(2).strip()
    if hop_num < 1 or hop_num > 64 or not rest:
        return None

    rtts: List[Optional[float]] = []
    for rm in _RTT_OR_STAR_RE.finditer(rest):
        if len(rtts) >= 3:
            break
        val_tok = rm.group(1)
        if val_tok is None:
            rtts.append(None)
        else:
            cleaned = val_tok.replace(" ", "")
            if cleaned.startswith("<"):
                rtts.append(0.5)
            else:
                try:
                    rtts.append(round(float(cleaned.replace(",", ".")), 2))
                except ValueError:
                    rtts.append(None)

    hop_ip, inline_host = _extract_ip_from_hop_tail(rest)
    if not rtts and not hop_ip:
        # Ignore unrelated lines that just happen to start with a number (e.g. banners)
        return None

    valid_rtts = [r for r in rtts if r is not None]
    avg_rtt = round(sum(valid_rtts) / len(valid_rtts), 2) if valid_rtts else None
    timed_out = not bool(hop_ip)
    scope = classify_ip_scope(hop_ip) if hop_ip else "TIMEOUT"

    return TracerouteHop(
        hop_num=hop_num,
        ip=hop_ip,
        hostname=inline_host,
        rtts_ms=rtts,
        avg_rtt_ms=avg_rtt,
        timed_out=timed_out,
        scope=scope,
        raw_line=raw.strip(),
    )


def run_traceroute_ip(
    raw_ip: str,
    max_hops: int = 30,
    timeout_ms: int = 1500,
    on_hop: Optional[Callable[[TracerouteHop], None]] = None,
    on_ptr: Optional[Callable[[int, str], None]] = None,
    cancel_event: Optional[threading.Event] = None,
    resolve_ptr: bool = True,
) -> TracerouteResult:
    """
    Streams a live traceroute to `raw_ip` (`tracert -d` on Windows, `traceroute -n` on POSIX).
    Safe against command injection: target is validated via `ipaddress` and shell=False is enforced.
    """
    t0 = time.monotonic()
    try:
        target = normalize_target_ip(raw_ip)
    except ValueError as exc:
        return TracerouteResult(target_ip=str(raw_ip or "").strip(), success=False, error=str(exc))

    hops_clamped = max(1, min(64, int(max_hops)))
    wait_clamped = max(250, min(5000, int(timeout_ms)))

    if os.name == "nt":
        cmd = ["tracert", "-d", "-w", str(wait_clamped), "-h", str(hops_clamped), target]
    else:
        wait_sec = max(1, (wait_clamped + 999) // 1000)
        cmd = ["traceroute", "-n", "-m", str(hops_clamped), "-w", str(wait_sec), target]

    hops: List[TracerouteHop] = []
    raw_lines: List[str] = []
    stop_watcher = threading.Event()
    proc: Optional[subprocess.Popen] = None

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            creationflags=_CREATE_NO_WINDOW,
        )
    except FileNotFoundError:
        return TracerouteResult(
            target_ip=target,
            success=False,
            error=f"Traceroute executable '{cmd[0]}' not found on this system.",
            elapsed_sec=round(time.monotonic() - t0, 2),
        )
    except Exception as exc:
        return TracerouteResult(
            target_ip=target,
            success=False,
            error=f"Failed to start traceroute: {exc}",
            elapsed_sec=round(time.monotonic() - t0, 2),
        )

    if cancel_event is not None:
        def _watch_cancel():
            while not stop_watcher.is_set() and proc.poll() is None:
                if cancel_event.is_set():
                    try:
                        proc.terminate()
                    except Exception:
                        pass
                    # Give tracert a moment to exit cleanly before force killing
                    if not stop_watcher.wait(0.35) and proc.poll() is None:
                        try:
                            proc.kill()
                        except Exception:
                            pass
                    break
                stop_watcher.wait(0.1)

        threading.Thread(target=_watch_cancel, daemon=True, name="netintel_trace_cancel").start()

    ptr_executor: Optional[ThreadPoolExecutor] = (
        ThreadPoolExecutor(max_workers=4, thread_name_prefix="netintel_hop_ptr") if resolve_ptr else None
    )
    ptr_futures: List[Tuple[TracerouteHop, Any]] = []

    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            if cancel_event is not None and cancel_event.is_set():
                break
            stripped = line.rstrip("\r\n")
            if stripped.strip():
                raw_lines.append(stripped)
            hop = parse_traceroute_line(stripped)
            if hop is not None:
                hops.append(hop)
                if on_hop is not None:
                    try:
                        on_hop(hop)
                    except Exception:
                        pass
                if ptr_executor is not None and hop.ip and not hop.hostname and not hop.timed_out:
                    fut = ptr_executor.submit(reverse_dns_lookup, hop.ip, 0.7)
                    ptr_futures.append((hop, fut))
                if hop.ip == target:
                    break
    finally:
        stop_watcher.set()
        if proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=0.5)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass
        else:
            try:
                proc.wait(timeout=0.5)
            except Exception:
                pass

        for hop, fut in ptr_futures:
            try:
                host = fut.result(timeout=0.75)
                if host:
                    hop.hostname = host
                    if on_ptr is not None and not (cancel_event and cancel_event.is_set()):
                        try:
                            on_ptr(hop.hop_num, host)
                        except Exception:
                            pass
            except Exception:
                pass
        if ptr_executor is not None:
            ptr_executor.shutdown(wait=False)

    cancelled = bool(cancel_event is not None and cancel_event.is_set())
    reached = any(h.ip == target for h in hops)
    return TracerouteResult(
        target_ip=target,
        success=not cancelled and bool(hops or reached),
        hops=hops,
        completed=not cancelled,
        reached_target=reached,
        cancelled=cancelled,
        error="" if (hops or cancelled) else ("No hops received." if not raw_lines else raw_lines[-1]),
        raw_lines=raw_lines,
        elapsed_sec=round(time.monotonic() - t0, 2),
    )
