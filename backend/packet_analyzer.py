"""
Crazy Alchemy - 167 Forensics IP Packet Capture & Dissection Engine.

Provides a tiered Windows packet capture pipeline:
1. Npcap (wpcap.dll via ctypes) when installed -> L2 Ethernet + kernel BPF + Loopback.
2. Built-in Windows Raw Sockets (SOCK_RAW + SIO_RCVALL) -> zero external drivers.
3. Graceful metadata-only fallback when running without Administrator elevation.

Includes pure-Python L3/L4/L7 dissectors (IPv4, IPv6, TCP, UDP, ICMP/ICMPv6,
DNS, HTTP, TLS ClientHello/ServerHello SNI+ALPN, QUIC, SSH/FTP/SMTP/SMB banners),
process-to-socket PID attribution via psutil, Follow-Stream reassembly, display
filter evaluation, and standard libpcap (.pcap) export.
"""

from __future__ import annotations

import collections
import ctypes
import ctypes.util
import gzip
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import shlex
import socket
import struct
import threading
import time
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Set, Tuple

logger = logging.getLogger("crazyalchemy.packet_analyzer")

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

from backend.net_intel import classify_ip_scope, normalize_target_ip


def _safe_decompress_gzip(raw: bytes, max_out: int = 262144) -> Optional[bytes]:
    """Decompresses gzip streams with strict memory caps to defeat zip-bomb DoS."""
    if not raw or max_out <= 0:
        return None
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(raw[:131072], max_out)
        rem = max_out - len(out)
        if rem > 0:
            out += dec.flush(rem)
        return out[:max_out]
    except Exception:
        return None


LINKTYPE_NULL = 0
LINKTYPE_ETHERNET = 1
LINKTYPE_RAW = 101

_SIO_RCVALL = 0x98000001
_RCVALL_OFF = 0
_RCVALL_ON = 1

_ICMP_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    4: "Source Quench",
    5: "Redirect",
    8: "Echo Request",
    9: "Router Advertisement",
    10: "Router Solicitation",
    11: "Time Exceeded",
    12: "Parameter Problem",
    13: "Timestamp Request",
    14: "Timestamp Reply",
}

_ICMPV6_TYPES = {
    1: "Destination Unreachable",
    2: "Packet Too Big",
    3: "Time Exceeded",
    4: "Parameter Problem",
    128: "Echo Request",
    129: "Echo Reply",
    133: "Router Solicitation",
    134: "Router Advertisement",
    135: "Neighbor Solicitation",
    136: "Neighbor Advertisement",
}

_DNS_QTYPES = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}

_DNS_RCODES = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}

_TLS_VERSIONS = {
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3",
}

_TLS_CIPHERS = {
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
}

_HTTP_PREFIXES = (
    b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ",
    b"OPTIONS ", b"PATCH ", b"CONNECT ", b"TRACE ", b"HTTP/1.", b"HTTP/2.",
)

_KNOWN_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 143: "IMAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    587: "SMTP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL",
    3306: "MYSQL", 3389: "RDP", 5353: "mDNS", 5432: "POSTGRES",
    5900: "VNC", 6379: "REDIS", 8080: "HTTP-ALT", 8443: "HTTPS-ALT",
}


def is_npcap_available() -> bool:
    """Returns True if Windows Npcap wpcap.dll can be found and loaded."""
    if os.name != "nt":
        return False
    sys_root = os.environ.get("SystemRoot", r"C:\Windows")
    wpcap = Path(sys_root) / "System32" / "Npcap" / "wpcap.dll"
    return wpcap.is_file()


def _is_admin() -> bool:
    if os.name != "nt":
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def compute_shannon_entropy(data: bytes) -> float:
    """Computes Shannon entropy (0.0 .. 8.0 bits/byte) for payload classification."""
    if not data:
        return 0.0
    sample = data[:1024]
    counts: Dict[int, int] = {}
    for b in sample:
        counts[b] = counts.get(b, 0) + 1
    total = float(len(sample))
    ent = 0.0
    for c in counts.values():
        p = c / total
        ent -= p * math.log2(p)
    return round(ent, 2)


def classify_payload_content(data: bytes, protocol_hint: str = "", _depth: int = 0) -> Tuple[str, str]:
    """
    Returns (content_tag, preview_text) summarizing what is transferring inside a payload.
    """
    if not data:
        return "Empty (Control / Header Only)", ""

    if data.startswith(b"MZ") and len(data) > 64:
        return "Windows PE Executable (MZ)", _ascii_preview(data)
    if data.startswith(b"\x7fELF"):
        return "ELF Executable Binary", _ascii_preview(data)
    if data.startswith(b"PK\x03\x04"):
        return "ZIP / Office Archive (PK)", _ascii_preview(data)
    if data.startswith(b"%PDF-"):
        return "PDF Document (%PDF)", _ascii_preview(data)
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG Image", _ascii_preview(data)
    if data.startswith(b"\xff\xd8\xff"):
        return "JPEG Image", _ascii_preview(data)
    if data.startswith(b"\x1f\x8b\x08") and _depth < 3:
        decomp = _safe_decompress_gzip(data[:65536], max_out=262144)
        if decomp is not None:
            sub_tag, sub_prev = classify_payload_content(decomp, protocol_hint=protocol_hint, _depth=_depth + 1)
            return f"GZIP ({sub_tag})", sub_prev
        return "GZIP Compressed Stream", _ascii_preview(data)

    stripped = data.lstrip()
    if stripped.startswith((b"{", b"[")) and len(stripped) >= 2:
        try:
            decoded = data.decode("utf-8", errors="strict")
            parsed = json.loads(decoded)
            return "JSON Payload", json.dumps(parsed, indent=2)[:4000]
        except Exception:
            pass

    printable = sum(1 for b in data[:512] if 32 <= b <= 126 or b in (9, 10, 13))
    ratio = printable / float(min(len(data), 512))
    if ratio >= 0.80:
        text = data.decode("utf-8", errors="replace")
        return "Plaintext / ASCII", text[:4000]

    ent = compute_shannon_entropy(data)
    if protocol_hint in ("TLS", "QUIC") or ent >= 7.1:
        return f"Encrypted / High-Entropy ({ent:.2f} b/B)", _ascii_preview(data)
    return f"Binary Data ({ent:.2f} b/B)", _ascii_preview(data)


def _is_tls_grease(val: int) -> bool:
    """RFC 8701 TLS GREASE values have equal high/low nibbles matching 0x?A?A."""
    return (val & 0x0F0F) == 0x0A0A and ((val >> 8) == (val & 0xFF))


_KNOWN_JA3_STACKS: Dict[str, str] = {
    "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-13-18-51-45-43-27-17513,29-23-24,0": "Chrome / Chromium Browser",
    "771,4865-4867-4866-49195-49199-52393-52392-49196-49200-49162-49161-49171-49172-156-157-47-53,0-23-65281-10-11-35-16-5-34-51-43-13-45-28-21,29-23-24-25-256-257,0": "Mozilla Firefox",
    "cd08e31494f9531f560d64c695473da9": "Python / OpenSSL Client",
    "b32309a26951912be7dba376398abc3b": "Chrome / Chromium",
    "3b5074b1b5d032e5620f69f9f700ff0e": "Windows Schannel / Edge / .NET",
    "e7d705a3286e19ea42f587b344ee6865": "Tor / Go / Non-Browser Stack",
    "a0e9f5d64349fb13191bc781f81f42e1": "Metasploit / Cobalt / Go-HTTP",
}

_BROWSER_PROC_HINTS = ("chrome", "msedge", "firefox", "brave", "opera", "vivaldi", "browser", "iexplore", "safari", "webview")

_SECRET_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("HTTP Basic Credentials", re.compile(r"(?i)Authorization\s*:\s*Basic\s+([A-Za-z0-9+/=]{6,})")),
    ("Bearer / JWT Token", re.compile(r"(?i)Authorization\s*:\s*Bearer\s+([A-Za-z0-9._\-]{10,})")),
    ("Raw JWT Token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}")),
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GitHub / API Token", re.compile(r"\b(?:ghp|gho|ghu|ghs|glpat|xoxb|xoxp|AIza)[A-Za-z0-9_\-]{12,}\b")),
    ("OpenAI / Secret Key", re.compile(r"\bsk-[A-Za-z0-9_\-]{16,}\b")),
    ("Cleartext Password Param", re.compile(r"(?i)(?:password|passwd|pwd|secret|api_key|apikey|token)=([^\s&;\"']{4,})")),
)


def _mask_secret(raw: str) -> str:
    s = raw.strip()
    if len(s) <= 8:
        return s[:2] + "***"
    return s[:4] + "***" + s[-3:]


def _extract_x509_ascii_hints(cert_bytes: bytes) -> List[str]:
    """Extracts readable CN / DNS SAN hostnames from a TLS 1.2 DER certificate record."""
    hints: List[str] = []
    for match in re.findall(rb"[a-zA-Z0-9][a-zA-Z0-9\-\*\.]{3,60}\.[a-zA-Z]{2,10}", cert_bytes[:6000]):
        try:
            s = match.decode("ascii").lower().strip(".")
            if any(c.isalpha() for c in s) and ".." not in s and s not in hints:
                hints.append(s)
        except Exception:
            pass
        if len(hints) >= 6:
            break
    return hints


def scan_payload_wire_anomalies(
    payload: bytes,
    protocol: str,
    process_name: str = "",
    domain: str = "",
    ja3_hash: str = "",
    ja3_stack: str = "",
    entropy: float = 0.0,
) -> List[Tuple[str, str, str]]:
    """
    Inspects wire payload & protocol telemetry for security anomalies.
    Returns list of (code, severity, summary) tuples.
    """
    anomalies: List[Tuple[str, str, str]] = []
    if not payload and not ja3_hash and not domain:
        return anomalies

    # 1. Executable / Malware Payload on Clear Transport
    if protocol not in ("TLS", "QUIC") and payload:
        if payload.startswith(b"MZ") and len(payload) > 64:
            anomalies.append(("CLEARTEXT_EXE", "error", "Windows PE executable ('MZ') transferred over unencrypted transport!"))
        elif payload.startswith(b"\x7fELF"):
            anomalies.append(("CLEARTEXT_ELF", "error", "ELF binary transferred over unencrypted transport!"))
        elif len(payload) >= 16:
            low_head = payload[:1024].lower()
            for marker, label in (
                (b"powershell -w hidden", "Hidden PowerShell Execution Payload"),
                (b"-encodedcommand", "Encoded PowerShell Command Stager"),
                (b"frombase64string(", "Base64 Execution Stager"),
                (b"cmd.exe /c", "Remote Shell Command (cmd.exe /c)"),
                (b"/bin/sh -i", "Interactive Unix Shell Reverse Command"),
            ):
                if marker in low_head:
                    anomalies.append(("SUSPICIOUS_CMD", "error", f"Shell/exploit command pattern on wire: {label}"))
                    break

    # 2. Plaintext Credential / API Key Leak Guard (never leak full secret in preview)
    if protocol not in ("TLS", "QUIC") and payload:
        printable_chunk = payload[:4096].decode("utf-8", errors="ignore")
        if printable_chunk:
            for label, pat in _SECRET_PATTERNS:
                m = pat.search(printable_chunk)
                if m:
                    val = m.group(1) if m.lastindex else m.group(0)
                    anomalies.append(("SECRET_LEAK", "error", f"Cleartext {label} exposed on wire: {_mask_secret(val)}"))
                    break

    # 3. DNS Tunneling / DGA High-Entropy Subdomain Detection
    if protocol in ("DNS", "mDNS") and domain:
        first_lbl = domain.split(".", 1)[0]
        if len(first_lbl) >= 28:
            lbl_ent = compute_shannon_entropy(first_lbl.encode("ascii", errors="ignore"))
            if lbl_ent >= 3.65:
                anomalies.append((
                    "DNS_TUNNEL",
                    "warning",
                    f"High-entropy DNS label ({len(first_lbl)} chars, {lbl_ent:.2f} b/B) — possible DNS tunneling / DGA: {domain[:48]}",
                ))

    # 4. JA3 Process-Identity Mismatch Detection
    if ja3_hash and process_name:
        proc_low = process_name.lower()
        is_browser_proc = any(b in proc_low for b in _BROWSER_PROC_HINTS)
        stack_low = (ja3_stack or "").lower()
        if is_browser_proc and ("python" in stack_low or "tor" in stack_low or "cobalt" in stack_low):
            anomalies.append((
                "JA3_SPOOF",
                "error",
                f"JA3 fingerprint mismatch: '{process_name}' emitted non-browser TLS stack ({ja3_stack}, JA3={ja3_hash[:12]})",
            ))
        elif ("notepad" in proc_low or "calc" in proc_low or "svchost" in proc_low) and ja3_hash:
            if "chrome" in stack_low or "firefox" in stack_low or "cobalt" in stack_low or "python" in stack_low:
                anomalies.append((
                    "JA3_MISMATCH",
                    "error",
                    f"Process '{process_name}' TLS JA3 ({ja3_hash[:12]} {ja3_stack}) inconsistent with native Windows binary!",
                ))

    # 5. Unencrypted High-Entropy Blob over Plain Port
    if protocol in ("TCP", "UDP", "HTTP") and len(payload) >= 256 and entropy >= 7.65:
        anomalies.append((
            "OBFUSCATED_BLOB",
            "warning",
            f"High-entropy obfuscated/encrypted data ({entropy:.2f} b/B) over {protocol} port",
        ))

    return anomalies


def _ascii_preview(data: bytes, max_len: int = 1024) -> str:
    chunk = data[:max_len]
    return "".join(chr(b) if (32 <= b <= 126 or b in (9, 10, 13)) else "." for b in chunk)


def format_hex_dump(data: bytes, max_bytes: int = 2048) -> str:
    """Formats bytes into a classic 167 Forensics offset | hex | ASCII dump."""
    if not data:
        return "(0 bytes)"
    view = data[:max_bytes]
    lines: List[str] = []
    for offset in range(0, len(view), 16):
        chunk = view[offset:offset + 16]
        hex_left = " ".join(f"{b:02x}" for b in chunk[:8])
        hex_right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{hex_left:<23}  {hex_right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{offset:04x}  {hex_part}  |{ascii_part}|")
    if len(data) > max_bytes:
        lines.append(f"... ({len(data) - max_bytes} more bytes truncated)")
    return "\n".join(lines)


def _read_dns_name(msg: bytes, offset: int, depth: int = 0) -> Tuple[str, int]:
    """Safely decodes a DNS compressed domain name with pointer-loop protection."""
    if depth > 12 or offset < 0 or offset >= len(msg):
        return "", offset
    labels: List[str] = []
    cur = offset
    jumped = False
    end_offset = offset
    seen: Set[int] = set()

    while cur < len(msg):
        if cur in seen:
            break
        seen.add(cur)
        length = msg[cur]
        if length == 0:
            if not jumped:
                end_offset = cur + 1
            break
        if (length & 0xC0) == 0xC0:
            if cur + 1 >= len(msg):
                break
            ptr = ((length & 0x3F) << 8) | msg[cur + 1]
            if not jumped:
                end_offset = cur + 2
            jumped = True
            cur = ptr
            depth += 1
            if depth > 16:
                break
            continue
        cur += 1
        if cur + length > len(msg):
            break
        labels.append(msg[cur:cur + length].decode("utf-8", errors="replace"))
        cur += length
        if not jumped:
            end_offset = cur

    return ".".join(labels), max(end_offset, offset + 1)


def _parse_dns_payload(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 12:
        return None
    try:
        txid, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", data[:12])
    except struct.error:
        return None
    if qdcount > 32 or ancount > 64:
        return None

    is_response = bool(flags & 0x8000)
    rcode = flags & 0x000F
    offset = 12
    questions: List[Tuple[str, str]] = []
    for _ in range(qdcount):
        if offset >= len(data):
            break
        qname, offset = _read_dns_name(data, offset)
        if offset + 4 > len(data):
            break
        qtype, _qclass = struct.unpack("!HH", data[offset:offset + 4])
        offset += 4
        questions.append((qname or ".", _DNS_QTYPES.get(qtype, f"TYPE{qtype}")))

    answers: List[str] = []
    for _ in range(min(ancount, 12)):
        if offset >= len(data):
            break
        _aname, offset = _read_dns_name(data, offset)
        if offset + 10 > len(data):
            break
        atype, _aclass, ttl, rdlen = struct.unpack("!HHIH", data[offset:offset + 10])
        offset += 10
        if offset + rdlen > len(data):
            break
        rdata = data[offset:offset + rdlen]
        offset += rdlen
        tname = _DNS_QTYPES.get(atype, f"TYPE{atype}")
        if atype == 1 and len(rdata) == 4:
            answers.append(f"A {socket.inet_ntoa(rdata)} (TTL {ttl}s)")
        elif atype == 28 and len(rdata) == 16:
            answers.append(f"AAAA {socket.inet_ntop(socket.AF_INET6, rdata)} (TTL {ttl}s)")
        elif atype in (2, 5, 12):
            cname, _ = _read_dns_name(data, offset - rdlen)
            answers.append(f"{tname} {cname}")
        elif atype == 16 and rdlen >= 1:
            txt_len = rdata[0]
            answers.append(f"TXT {rdata[1:1 + txt_len].decode('utf-8', errors='replace')}")
        elif atype == 15 and rdlen >= 3:
            pref = struct.unpack("!H", rdata[:2])[0]
            mx_host, _ = _read_dns_name(data, offset - rdlen + 2)
            answers.append(f"MX({pref}) {mx_host}")
        elif atype == 33 and rdlen >= 7:
            prio, weight, srv_port = struct.unpack("!HHH", rdata[:6])
            srv_tgt, _ = _read_dns_name(data, offset - rdlen + 6)
            answers.append(f"SRV {srv_tgt}:{srv_port} (p={prio}, w={weight})")
        elif atype in (64, 65) and rdlen >= 3:
            sprio = struct.unpack("!H", rdata[:2])[0]
            stgt, _ = _read_dns_name(data, offset - rdlen + 2)
            answers.append(f"{tname} prio={sprio} {stgt or '.'}")
        else:
            answers.append(f"{tname} ({rdlen}B)")

    return {
        "txid": f"0x{txid:04x}",
        "is_response": is_response,
        "rcode": _DNS_RCODES.get(rcode, str(rcode)),
        "questions": questions,
        "answers": answers,
        "counts": f"Q={qdcount}, A={ancount}, NS={nscount}, AR={arcount}",
    }


def _parse_tls_payload(data: bytes) -> Optional[Dict[str, Any]]:
    """Extracts TLS record type, version, SNI hostname, ALPN, and cipher info."""
    if len(data) < 5:
        return None
    ctype = data[0]
    if ctype not in (20, 21, 22, 23):
        return None
    rec_ver = struct.unpack("!H", data[1:3])[0]
    if rec_ver not in (0x0300, 0x0301, 0x0302, 0x0303, 0x0304):
        return None
    rec_len = struct.unpack("!H", data[3:5])[0]
    rec_ver_str = _TLS_VERSIONS.get(rec_ver, f"0x{rec_ver:04x}")

    if ctype == 20:
        return {"record_type": "ChangeCipherSpec", "version": rec_ver_str, "length": rec_len}
    if ctype == 21:
        lvl = data[5] if len(data) > 5 else 0
        desc = data[6] if len(data) > 6 else 0
        return {
            "record_type": "Alert",
            "version": rec_ver_str,
            "length": rec_len,
            "alert": f"level={lvl}, code={desc}",
        }
    if ctype == 23:
        return {"record_type": "Application Data (Encrypted)", "version": rec_ver_str, "length": rec_len}

    # Handshake (22)
    if len(data) < 9:
        return {"record_type": "Handshake (Fragmented)", "version": rec_ver_str, "length": rec_len}
    hs_type = data[5]
    hs_len = int.from_bytes(data[6:9], "big")

    if hs_type == 1 and len(data) >= 43:  # ClientHello
        client_ver = struct.unpack("!H", data[9:11])[0]
        pos = 11 + 32  # skip random
        if pos >= len(data):
            return {"record_type": "ClientHello", "version": _TLS_VERSIONS.get(client_ver, rec_ver_str)}
        sid_len = data[pos]
        pos += 1 + sid_len
        if pos + 2 > len(data):
            return {"record_type": "ClientHello", "version": _TLS_VERSIONS.get(client_ver, rec_ver_str)}
        cs_len = struct.unpack("!H", data[pos:pos + 2])[0]
        ciphers_raw: List[str] = []
        for ci in range(pos + 2, min(len(data) - 1, pos + 2 + cs_len), 2):
            c_val = struct.unpack("!H", data[ci:ci + 2])[0]
            if not _is_tls_grease(c_val):
                ciphers_raw.append(str(c_val))
        pos += 2 + cs_len
        if pos >= len(data):
            return {"record_type": "ClientHello", "version": _TLS_VERSIONS.get(client_ver, rec_ver_str)}
        comp_len = data[pos]
        pos += 1 + comp_len

        sni = ""
        alpns: List[str] = []
        supported_vers: List[str] = []
        ext_ids_raw: List[str] = []
        curves_raw: List[str] = []
        ec_pts_raw: List[str] = []
        if pos + 2 <= len(data):
            ext_total = struct.unpack("!H", data[pos:pos + 2])[0]
            pos += 2
            ext_end = min(len(data), pos + ext_total)
            while pos + 4 <= ext_end:
                ext_type, ext_len = struct.unpack("!HH", data[pos:pos + 4])
                pos += 4
                ext_data = data[pos:min(ext_end, pos + ext_len)]
                pos += ext_len
                if not _is_tls_grease(ext_type):
                    ext_ids_raw.append(str(ext_type))
                if ext_type == 0x0000 and len(ext_data) >= 5:  # SNI
                    sni_list_len = struct.unpack("!H", ext_data[0:2])[0]
                    p2 = 2
                    while p2 + 3 <= min(len(ext_data), 2 + sni_list_len):
                        name_type = ext_data[p2]
                        name_len = struct.unpack("!H", ext_data[p2 + 1:p2 + 3])[0]
                        p2 += 3
                        if name_type == 0 and p2 + name_len <= len(ext_data):
                            sni = ext_data[p2:p2 + name_len].decode("utf-8", errors="replace")
                            break
                        p2 += name_len
                elif ext_type == 0x000A and len(ext_data) >= 2:  # supported_groups (curves)
                    glen = struct.unpack("!H", ext_data[0:2])[0]
                    for gi in range(2, min(len(ext_data) - 1, 2 + glen), 2):
                        gval = struct.unpack("!H", ext_data[gi:gi + 2])[0]
                        if not _is_tls_grease(gval):
                            curves_raw.append(str(gval))
                elif ext_type == 0x000B and len(ext_data) >= 2:  # ec_point_formats
                    plen_ec = ext_data[0]
                    for pi in range(1, min(len(ext_data), 1 + plen_ec)):
                        ec_pts_raw.append(str(ext_data[pi]))
                elif ext_type == 0x0010 and len(ext_data) >= 2:  # ALPN
                    alpn_len = struct.unpack("!H", ext_data[0:2])[0]
                    p2 = 2
                    while p2 < min(len(ext_data), 2 + alpn_len):
                        plen = ext_data[p2]
                        p2 += 1
                        if p2 + plen <= len(ext_data):
                            alpns.append(ext_data[p2:p2 + plen].decode("ascii", errors="replace"))
                        p2 += plen
                elif ext_type == 0x002B and len(ext_data) >= 3:  # supported_versions
                    vlen = ext_data[0]
                    for vi in range(1, min(len(ext_data) - 1, 1 + vlen), 2):
                        vcode = struct.unpack("!H", ext_data[vi:vi + 2])[0]
                        if not _is_tls_grease(vcode) and vcode in _TLS_VERSIONS:
                            supported_vers.append(_TLS_VERSIONS[vcode])

        ja3_str = f"{client_ver},{'-'.join(ciphers_raw)},{'-'.join(ext_ids_raw)},{'-'.join(curves_raw)},{'-'.join(ec_pts_raw)}"
        ja3_hash = hashlib.md5(ja3_str.encode("ascii")).hexdigest()
        ja3_stack = _KNOWN_JA3_STACKS.get(ja3_str) or _KNOWN_JA3_STACKS.get(ja3_hash, "")
        ver_label = supported_vers[0] if supported_vers else _TLS_VERSIONS.get(client_ver, rec_ver_str)
        return {
            "record_type": "ClientHello",
            "version": ver_label,
            "sni": sni,
            "alpn": alpns,
            "ja3_hash": ja3_hash,
            "ja3_stack": ja3_stack,
            "cipher_count": cs_len // 2,
            "length": hs_len,
        }

    if hs_type == 2 and len(data) >= 44:  # ServerHello (check extension 0x002B for TLS 1.3!)
        srv_ver = struct.unpack("!H", data[9:11])[0]
        pos = 11 + 32
        cipher_str = ""
        ver_label = _TLS_VERSIONS.get(srv_ver, rec_ver_str)
        if pos < len(data):
            sid_len = data[pos]
            pos += 1 + sid_len
            if pos + 2 <= len(data):
                cs_code = struct.unpack("!H", data[pos:pos + 2])[0]
                cipher_str = _TLS_CIPHERS.get(cs_code, f"0x{cs_code:04x}")
                pos += 2
            if pos + 1 <= len(data):
                pos += 1  # compression method
            if pos + 2 <= len(data):
                ext_tot = struct.unpack("!H", data[pos:pos + 2])[0]
                pos += 2
                ext_end = min(len(data), pos + ext_tot)
                while pos + 4 <= ext_end:
                    et, el = struct.unpack("!HH", data[pos:pos + 4])
                    pos += 4
                    edata = data[pos:min(ext_end, pos + el)]
                    pos += el
                    if et == 0x002B and len(edata) >= 2:
                        neg_ver = struct.unpack("!H", edata[0:2])[0]
                        if neg_ver in _TLS_VERSIONS:
                            ver_label = _TLS_VERSIONS[neg_ver]
        return {
            "record_type": "ServerHello",
            "version": ver_label,
            "cipher": cipher_str,
            "length": hs_len,
        }

    if hs_type == 11:
        cert_hosts = _extract_x509_ascii_hints(data[9:])
        return {
            "record_type": "Certificate",
            "version": rec_ver_str,
            "cert_domains": ", ".join(cert_hosts) if cert_hosts else "",
            "length": hs_len,
        }

    hs_names = {
        4: "NewSessionTicket",
        11: "Certificate",
        12: "ServerKeyExchange",
        14: "ServerHelloDone",
        16: "ClientKeyExchange",
        20: "Finished",
    }
    return {
        "record_type": hs_names.get(hs_type, f"Handshake ({hs_type})"),
        "version": rec_ver_str,
        "length": hs_len,
    }


def _parse_http_payload(data: bytes) -> Optional[Dict[str, Any]]:
    if data.startswith(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"):
        return {
            "first_line": "PRI * HTTP/2.0 (HTTP/2 Connection Preface)",
            "is_response": False,
            "method": "PREFACE",
            "path": "*",
            "host": "",
            "user_agent": "",
            "content_type": "HTTP/2 Multiplex",
            "headers": {"Protocol": "HTTP/2 Cleartext / h2c"},
            "body_preview": "",
        }
    if not data or not any(data.startswith(p) for p in _HTTP_PREFIXES):
        return None
    head_bytes, _, body_bytes = data.partition(b"\r\n\r\n")
    lines = head_bytes.decode("utf-8", errors="replace").splitlines()
    if not lines:
        return None
    first_line = lines[0].strip()
    headers: Dict[str, str] = {}
    for ln in lines[1:32]:
        if ":" in ln:
            k, v = ln.split(":", 1)
            headers[k.strip()] = v.strip()
    is_response = first_line.startswith("HTTP/")
    method = ""
    path = ""
    if not is_response:
        parts = first_line.split(" ", 2)
        if len(parts) >= 2:
            method, path = parts[0], parts[1]
    body_preview = ""
    if body_bytes:
        cenc = headers.get("Content-Encoding", headers.get("content-encoding", "")).lower()
        decoded_body = body_bytes
        if "gzip" in cenc or body_bytes.startswith(b"\x1f\x8b\x08"):
            decomp_body = _safe_decompress_gzip(body_bytes, max_out=262144)
            if decomp_body is not None:
                decoded_body = decomp_body
        body_preview = decoded_body[:2048].decode("utf-8", errors="replace")
    return {
        "first_line": first_line,
        "is_response": is_response,
        "method": method,
        "path": path,
        "host": headers.get("Host", headers.get("host", "")),
        "user_agent": headers.get("User-Agent", headers.get("user-agent", "")),
        "content_type": headers.get("Content-Type", headers.get("content-type", "")),
        "headers": headers,
        "body_preview": body_preview,
    }


def _parse_quic_payload(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 7:
        return None
    first = data[0]
    if (first & 0x80) == 0x80 and (first & 0x40) == 0x40:
        version = struct.unpack("!I", data[1:5])[0]
        ptype_bits = (first & 0x30) >> 4
        ptypes = {0: "Initial", 1: "0-RTT", 2: "Handshake", 3: "Retry"}
        ver_str = "QUIC v1" if version == 1 else ("QUIC v2" if version == 0x6B3343CF else f"0x{version:08x}")
        dcid_len = data[5]
        dcid = data[6:6 + min(dcid_len, 20)].hex()
        return {"header": "Long", "packet_type": ptypes.get(ptype_bits, "Long"), "version": ver_str, "dcid": dcid}
    return None


@dataclass
class PacketRecord:
    index: int
    timestamp: float
    rel_time: float
    direction: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    ip_version: int
    protocol: str
    transport: str
    length: int
    payload_len: int
    pid: int = 0
    process_name: str = ""
    info: str = ""
    severity: str = "normal"
    layers: List[Tuple[str, List[Tuple[str, str]]]] = field(default_factory=list)
    payload_preview: str = ""
    content_tag: str = ""
    entropy: float = 0.0
    domain: str = ""
    stream_key: Optional[Tuple[str, int, str, int, str]] = None
    tcp_flags: str = ""
    raw_bytes: bytes = b""
    link_type: int = LINKTYPE_RAW
    payload_bytes: bytes = b""
    ja3_hash: str = ""
    ja3_stack: str = ""
    anomalies: List[Tuple[str, str, str]] = field(default_factory=list)


def extract_ip_pair(raw_bytes: bytes, link_type: int = LINKTYPE_RAW) -> Optional[Tuple[int, str, str, int]]:
    """
    Fast pre-filter helper returning (ip_version, src_ip, dst_ip, l3_offset) or None.
    """
    l3_off = 0
    if link_type == LINKTYPE_ETHERNET:
        if len(raw_bytes) < 14:
            return None
        ethertype = struct.unpack("!H", raw_bytes[12:14])[0]
        l3_off = 14
        if ethertype == 0x8100 and len(raw_bytes) >= 18:  # 802.1Q VLAN
            ethertype = struct.unpack("!H", raw_bytes[16:18])[0]
            l3_off = 18
        if ethertype not in (0x0800, 0x86DD):
            return None
    elif link_type == LINKTYPE_NULL:
        if len(raw_bytes) < 4:
            return None
        l3_off = 4

    if l3_off >= len(raw_bytes):
        return None
    ver = raw_bytes[l3_off] >> 4
    if ver == 4:
        if len(raw_bytes) < l3_off + 20:
            return None
        src_ip = socket.inet_ntoa(raw_bytes[l3_off + 12:l3_off + 16])
        dst_ip = socket.inet_ntoa(raw_bytes[l3_off + 16:l3_off + 20])
        return 4, src_ip, dst_ip, l3_off
    if ver == 6:
        if len(raw_bytes) < l3_off + 40:
            return None
        src_ip = _norm_ip_fast(socket.inet_ntop(socket.AF_INET6, raw_bytes[l3_off + 8:l3_off + 24]))
        dst_ip = _norm_ip_fast(socket.inet_ntop(socket.AF_INET6, raw_bytes[l3_off + 24:l3_off + 40]))
        return 6, src_ip, dst_ip, l3_off
    return None


def _norm_ip_fast(ip: str) -> str:
    try:
        addr = ipaddress.ip_address(ip)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(addr)
    except ValueError:
        return ip


def dissect_raw_packet(
    raw_bytes: bytes,
    target_ip: str = "",
    local_ips: Optional[Set[str]] = None,
    index: int = 1,
    timestamp: Optional[float] = None,
    rel_time: float = 0.0,
    link_type: int = LINKTYPE_RAW,
    snaplen: int = 2048,
    process_resolver: Optional[Callable[[str, int], Tuple[int, str]]] = None,
) -> Optional[PacketRecord]:
    """Dissects raw Ethernet, Null/Loopback, or IP bytes into a structured PacketRecord."""
    ts = timestamp if timestamp is not None else time.time()

    # Handle Ethernet ARP (0x0806) frames cleanly when captured over Npcap
    if link_type == LINKTYPE_ETHERNET and len(raw_bytes) >= 42:
        eth_off = 14
        ethertype = struct.unpack("!H", raw_bytes[12:14])[0]
        if ethertype == 0x8100 and len(raw_bytes) >= 46:
            ethertype = struct.unpack("!H", raw_bytes[16:18])[0]
            eth_off = 18
        if ethertype == 0x0806 and len(raw_bytes) >= eth_off + 28:
            arp_op = struct.unpack("!H", raw_bytes[eth_off + 6:eth_off + 8])[0]
            sha = ":".join(f"{b:02x}" for b in raw_bytes[eth_off + 8:eth_off + 14])
            spa = socket.inet_ntoa(raw_bytes[eth_off + 14:eth_off + 18])
            tha = ":".join(f"{b:02x}" for b in raw_bytes[eth_off + 18:eth_off + 24])
            tpa = socket.inet_ntoa(raw_bytes[eth_off + 24:eth_off + 28])
            if target_ip and target_ip != "*" and target_ip not in (spa, tpa):
                return None
            op_name = "Request" if arp_op == 1 else ("Reply" if arp_op == 2 else f"Op {arp_op}")
            is_gratuitous = (spa == tpa and spa != "0.0.0.0")
            info_txt = (
                f"Gratuitous ARP ({spa} is at {sha})" if is_gratuitous
                else (f"Who has {tpa}? Tell {spa}" if arp_op == 1 else f"{spa} is at {sha}")
            )
            layers_arp = [
                (f"Frame #{index} ({len(raw_bytes)} bytes, ARP)", [
                    ("Frame Index", str(index)),
                    ("Timestamp", time.strftime("%H:%M:%S", time.localtime(ts)) + f".{int((ts % 1) * 1000):03d}"),
                    ("Direction", "LOCAL"),
                ]),
                ("Ethernet II", [
                    ("Source MAC", ":".join(f"{b:02x}" for b in raw_bytes[6:12])),
                    ("Destination MAC", ":".join(f"{b:02x}" for b in raw_bytes[0:6])),
                    ("EtherType", "0x0806 (ARP)"),
                ]),
                (f"Address Resolution Protocol ({op_name})", [
                    ("Opcode", f"{arp_op} ({op_name})"),
                    ("Sender MAC / IP", f"{sha} ({spa})"),
                    ("Target MAC / IP", f"{tha} ({tpa})"),
                ]),
            ]
            anoms_arp = [("GRATUITOUS_ARP", "warning", f"Gratuitous ARP announcement for {spa} ({sha})")] if is_gratuitous else []
            return PacketRecord(
                index=index,
                timestamp=ts,
                rel_time=rel_time,
                direction="LOCAL",
                src_ip=spa,
                dst_ip=tpa,
                src_port=0,
                dst_port=0,
                ip_version=4,
                protocol="ARP",
                transport="ARP",
                length=len(raw_bytes),
                payload_len=28,
                info=info_txt,
                severity="warning" if is_gratuitous else "normal",
                layers=layers_arp,
                payload_preview=info_txt,
                content_tag=f"ARP {op_name}",
                raw_bytes=raw_bytes[:snaplen],
                link_type=link_type,
                anomalies=anoms_arp,
            )

    pair = extract_ip_pair(raw_bytes, link_type=link_type)
    if pair is None:
        return None
    ip_ver, src_ip, dst_ip, l3_off = pair
    local_set = local_ips or set()

    layers: List[Tuple[str, List[Tuple[str, str]]]] = []
    if link_type == LINKTYPE_ETHERNET and len(raw_bytes) >= 14:
        dst_mac = ":".join(f"{b:02x}" for b in raw_bytes[0:6])
        src_mac = ":".join(f"{b:02x}" for b in raw_bytes[6:12])
        layers.append(("Ethernet II", [
            ("Source MAC", src_mac),
            ("Destination MAC", dst_mac),
            ("Frame Length", f"{len(raw_bytes)} bytes"),
        ]))

    proto_num = 0
    l4_off = l3_off
    ip_total_len = len(raw_bytes) - l3_off

    if ip_ver == 4:
        ihl = (raw_bytes[l3_off] & 0x0F) * 4
        if ihl < 20 or l3_off + ihl > len(raw_bytes):
            return None
        dscp_ecn, tot_len, ip_id, flags_frag, ttl, proto_num, ip_cksum = struct.unpack(
            "!BHHHBBH", raw_bytes[l3_off + 1:l3_off + 12]
        )
        ip_total_len = min(tot_len, len(raw_bytes) - l3_off) if tot_len >= ihl else (len(raw_bytes) - l3_off)
        l4_off = l3_off + ihl
        df_flag = bool(flags_frag & 0x4000)
        mf_flag = bool(flags_frag & 0x2000)
        frag_off = (flags_frag & 0x1FFF) * 8
        layers.append((f"Internet Protocol v4 ({src_ip} → {dst_ip})", [
            ("Source IP", src_ip),
            ("Destination IP", dst_ip),
            ("Header / Total Length", f"{ihl} / {tot_len} bytes"),
            ("TTL", str(ttl)),
            ("Protocol", f"{proto_num}"),
            ("Identification / Flags", f"0x{ip_id:04x} (DF={df_flag}, MF={mf_flag}, Frag={frag_off})"),
            ("Header Checksum", f"0x{ip_cksum:04x}"),
        ]))
    else:
        payload_len_v6, next_hdr, hop_lim = struct.unpack("!HBB", raw_bytes[l3_off + 4:l3_off + 8])
        l4_off = l3_off + 40
        proto_num = next_hdr
        # Skip standard IPv6 extension headers when present
        ext_hops = 0
        while proto_num in (0, 43, 44, 51, 60) and l4_off + 8 <= len(raw_bytes) and ext_hops < 6:
            nxt = raw_bytes[l4_off]
            ext_len = 8 if proto_num == 44 else ((raw_bytes[l4_off + 1] + 1) * 8)
            if l4_off + ext_len > len(raw_bytes):
                break
            l4_off += ext_len
            proto_num = nxt
            ext_hops += 1
        ip_total_len = min(40 + payload_len_v6, len(raw_bytes) - l3_off)
        layers.append((f"Internet Protocol v6 ({src_ip} → {dst_ip})", [
            ("Source IP", src_ip),
            ("Destination IP", dst_ip),
            ("Payload Length", f"{payload_len_v6} bytes"),
            ("Hop Limit", str(hop_lim)),
            ("Next Header", str(proto_num)),
        ]))

    # Determine direction relative to host / target IP
    if src_ip == target_ip and dst_ip == target_ip:
        direction = "LOCAL"
    elif dst_ip == target_ip and src_ip in local_set and target_ip not in local_set:
        direction = "OUT"
    elif src_ip == target_ip and dst_ip in local_set and target_ip not in local_set:
        direction = "IN"
    elif dst_ip == target_ip:
        direction = "OUT" if src_ip in local_set else "IN"
    elif src_ip == target_ip:
        direction = "IN" if dst_ip in local_set else "OUT"
    elif src_ip in local_set:
        direction = "OUT"
    elif dst_ip in local_set:
        direction = "IN"
    else:
        src_priv = classify_ip_scope(src_ip) in ("LAN", "CGNAT", "LOOPBACK")
        dst_priv = classify_ip_scope(dst_ip) in ("LAN", "CGNAT", "LOOPBACK")
        if src_priv and not dst_priv:
            direction = "OUT"
        elif dst_priv and not src_priv:
            direction = "IN"
        else:
            direction = "OTHER"

    pkt_end = min(len(raw_bytes), l3_off + ip_total_len)
    l4_bytes = raw_bytes[l4_off:pkt_end]

    src_port = 0
    dst_port = 0
    transport = "OTHER"
    protocol = f"IP/{proto_num}"
    tcp_flags = ""
    payload = b""
    info = ""
    severity = "normal"

    if proto_num == 6 and len(l4_bytes) >= 20:  # TCP
        transport = "TCP"
        protocol = "TCP"
        src_port, dst_port, seq, ack, off_flags, win, tcp_cksum, _urg = struct.unpack("!HHIIHHHH", l4_bytes[:20])
        data_off = ((off_flags >> 12) & 0x0F) * 4
        if data_off < 20:
            data_off = 20
        flags_bits = off_flags & 0x01FF
        flag_names = []
        for mask, fname in (
            (0x002, "SYN"), (0x010, "ACK"), (0x001, "FIN"),
            (0x004, "RST"), (0x008, "PSH"), (0x020, "URG"),
            (0x040, "ECE"), (0x080, "CWR"),
        ):
            if flags_bits & mask:
                flag_names.append(fname)
        tcp_flags = ",".join(flag_names) or "NONE"
        payload = l4_bytes[data_off:] if data_off <= len(l4_bytes) else b""

        if "RST" in flag_names:
            severity = "error"
        elif "SYN" in flag_names or "FIN" in flag_names:
            severity = "handshake"

        layers.append((f"Transmission Control Protocol (TCP :{src_port} → :{dst_port})", [
            ("Source Port", str(src_port)),
            ("Destination Port", str(dst_port)),
            ("Sequence Number", str(seq)),
            ("Acknowledgment Number", str(ack)),
            ("Flags", f"[{tcp_flags}]"),
            ("Window Size", str(win)),
            ("Header / Payload", f"{data_off} / {len(payload)} bytes"),
            ("Checksum", f"0x{tcp_cksum:04x}"),
        ]))
        info = f"{src_port} → {dst_port} [{tcp_flags}] Seq={seq} Ack={ack} Win={win} Len={len(payload)}"

    elif proto_num == 17 and len(l4_bytes) >= 8:  # UDP
        transport = "UDP"
        protocol = "UDP"
        src_port, dst_port, udp_len, udp_cksum = struct.unpack("!HHHH", l4_bytes[:8])
        payload = l4_bytes[8:min(len(l4_bytes), udp_len)] if udp_len >= 8 else l4_bytes[8:]
        layers.append((f"User Datagram Protocol (UDP :{src_port} → :{dst_port})", [
            ("Source Port", str(src_port)),
            ("Destination Port", str(dst_port)),
            ("UDP Length", f"{udp_len} bytes (Payload {len(payload)} bytes)"),
            ("Checksum", f"0x{udp_cksum:04x}"),
        ]))
        info = f"{src_port} → {dst_port} Len={len(payload)}"

    elif proto_num == 1 and len(l4_bytes) >= 4:  # ICMP
        transport = "ICMP"
        protocol = "ICMP"
        itype, icode, icksum = struct.unpack("!BBH", l4_bytes[:4])
        tname = _ICMP_TYPES.get(itype, f"Type {itype}")
        extra_id = ""
        if itype in (0, 8, 13, 14) and len(l4_bytes) >= 8:
            iid, iseq = struct.unpack("!HH", l4_bytes[4:8])
            extra_id = f" id=0x{iid:04x}, seq={iseq}"
        payload = l4_bytes[8:] if len(l4_bytes) > 8 else b""
        if itype in (3, 4, 11, 12):
            severity = "warning"
        layers.append((f"ICMP ({tname})", [
            ("Type", f"{itype} ({tname})"),
            ("Code", str(icode)),
            ("Checksum", f"0x{icksum:04x}"),
        ]))
        info = f"{tname} (type={itype}, code={icode}){extra_id}"

    elif proto_num == 58 and len(l4_bytes) >= 4:  # ICMPv6
        transport = "ICMPv6"
        protocol = "ICMPv6"
        itype, icode, icksum = struct.unpack("!BBH", l4_bytes[:4])
        tname = _ICMPV6_TYPES.get(itype, f"Type {itype}")
        payload = l4_bytes[8:] if len(l4_bytes) > 8 else b""
        if itype in (1, 2, 3, 4):
            severity = "warning"
        layers.append((f"ICMPv6 ({tname})", [
            ("Type", f"{itype} ({tname})"),
            ("Code", str(icode)),
            ("Checksum", f"0x{icksum:04x}"),
        ]))
        info = f"{tname} (type={itype}, code={icode})"
    else:
        payload = l4_bytes
        info = f"IP Protocol {proto_num} ({len(payload)} bytes)"

    # Correlate local port -> PID / Windows Application
    pid = 0
    proc_name = ""
    if process_resolver is not None and transport in ("TCP", "UDP"):
        local_port = src_port if direction == "OUT" else (dst_port if direction == "IN" else (src_port or dst_port))
        if local_port:
            pid, proc_name = process_resolver(transport, local_port)

    # ── L7 Application Decoding ("What Is Transferring") ────────────────
    domain = ""
    payload_preview = ""
    content_tag = ""
    entropy = compute_shannon_entropy(payload)

    if payload:
        # 1. DNS / mDNS
        if transport in ("UDP", "TCP") and (53 in (src_port, dst_port) or 5353 in (src_port, dst_port)):
            dns_bytes = payload[2:] if (transport == "TCP" and len(payload) > 2) else payload
            dns = _parse_dns_payload(dns_bytes)
            if dns:
                protocol = "mDNS" if 5353 in (src_port, dst_port) else "DNS"
                severity = "dns"
                q_desc = ", ".join(f"{qt} {qn}" for qn, qt in dns["questions"]) or "(no question)"
                if dns["questions"]:
                    domain = dns["questions"][0][0]
                if dns["is_response"]:
                    ans_desc = "; ".join(dns["answers"][:3]) or dns["rcode"]
                    info = f"Response {dns['txid']}: {q_desc} -> {ans_desc}"
                    if dns["rcode"] not in ("NOERROR",):
                        severity = "warning"
                else:
                    info = f"Query {dns['txid']}: {q_desc}"
                dns_rows = [
                    ("Transaction ID", dns["txid"]),
                    ("Role", "Response" if dns["is_response"] else "Query"),
                    ("Status (RCODE)", dns["rcode"]),
                    ("Questions", q_desc),
                ]
                if dns["answers"]:
                    dns_rows.append(("Answers", " | ".join(dns["answers"][:6])))
                    try:
                        from backend.geo_intel import lookup_geo_attack_ip
                        for ans_s in dns["answers"][:6]:
                            if ans_s.startswith(("A ", "AAAA ")):
                                ans_ip = ans_s.split(" ", 2)[1]
                                atk_hit = lookup_geo_attack_ip(ans_ip)
                                if atk_hit:
                                    dns_rows.append(("Geo-Attack Pre-Connect Alert", f"{ans_ip} ({atk_hit.get('country_code') or '?'}: {atk_hit.get('vector') or 'Known Attacker'})"))
                                    domain = f"{domain or ans_ip} [GEO-ATK:{ans_ip}]"
                                    break
                    except Exception:
                        pass
                layers.append((f"{protocol} ({'Response' if dns['is_response'] else 'Query'})", dns_rows))
                content_tag = f"{protocol} {'Response' if dns['is_response'] else 'Query'}"
                payload_preview = "\n".join([f"{k}: {v}" for k, v in dns_rows])

        # 2. HTTP (Plaintext)
        if not content_tag and transport == "TCP":
            http = _parse_http_payload(payload)
            if http:
                protocol = "HTTP"
                severity = "http"
                domain = http["host"]
                if http["is_response"] and http["first_line"].split(" ")[1:2] in (["403"], ["404"], ["500"], ["502"], ["503"]):
                    severity = "warning"
                info = http["first_line"] + (f" [Host: {domain}]" if domain else "")
                http_rows = [("Line", http["first_line"])]
                for hk, hv in list(http["headers"].items())[:14]:
                    http_rows.append((hk, hv))
                layers.append(("Hypertext Transfer Protocol (HTTP)", http_rows))
                content_tag = f"HTTP ({http['content_type'] or ('Response' if http['is_response'] else http['method'])})"
                payload_preview = "\n".join([http["first_line"]] + [f"{k}: {v}" for k, v in http["headers"].items()])
                if http["body_preview"]:
                    payload_preview += f"\n\n{http['body_preview']}"

        # 3. TLS / HTTPS
        ja3_hash = ""
        ja3_stack = ""
        if not content_tag and transport == "TCP":
            tls = _parse_tls_payload(payload)
            if tls:
                protocol = "TLS"
                severity = "tls" if severity == "normal" else severity
                rtype = tls.get("record_type", "TLS")
                ver = tls.get("version", "")
                sni = tls.get("sni", "")
                ja3_hash = str(tls.get("ja3_hash") or "")
                ja3_stack = str(tls.get("ja3_stack") or "")
                if sni:
                    domain = sni
                elif tls.get("cert_domains"):
                    domain = str(tls["cert_domains"]).split(",", 1)[0].strip()
                if rtype == "ClientHello":
                    alpn = ", ".join(tls.get("alpn") or [])
                    ja3_note = f" [JA3:{ja3_hash[:10]}]" if ja3_hash else ""
                    info = f"{ver} ClientHello" + (f" (SNI: {sni})" if sni else "") + (f" [ALPN: {alpn}]" if alpn else "") + ja3_note
                elif rtype == "ServerHello":
                    info = f"{ver} ServerHello" + (f" ({tls.get('cipher')})" if tls.get("cipher") else "")
                elif rtype == "Certificate":
                    info = f"{ver} Certificate" + (f" ({tls.get('cert_domains')})" if tls.get("cert_domains") else "")
                elif rtype == "Alert":
                    severity = "warning"
                    info = f"{ver} Alert ({tls.get('alert', '')})"
                else:
                    info = f"{ver} {rtype}, Len={len(payload)}"
                tls_rows = [(k.replace("_", " ").title(), str(v)) for k, v in tls.items() if v not in ("", [], None)]
                layers.append((f"Transport Layer Security ({rtype})", tls_rows))
                content_tag = f"{ver} {rtype}" + (f" • {sni}" if sni else "")
                payload_preview = "\n".join(f"{k}: {v}" for k, v in tls_rows)

        # 4. QUIC (UDP :443 / :8443)
        if not content_tag and transport == "UDP" and (443 in (src_port, dst_port) or 8443 in (src_port, dst_port)):
            quic = _parse_quic_payload(payload)
            if quic:
                protocol = "QUIC"
                severity = "tls"
                info = f"{quic['version']} {quic['packet_type']} DCID={quic['dcid'][:16]} Len={len(payload)}"
                layers.append(("QUIC Transport", [
                    ("Version", quic["version"]),
                    ("Packet Type", quic["packet_type"]),
                    ("Destination CID", quic["dcid"]),
                ]))
                content_tag = f"{quic['version']} {quic['packet_type']}"
            else:
                protocol = "QUIC"
                severity = "tls"
                info = f"QUIC Protected Short Payload ({src_port} → {dst_port}) Len={len(payload)}"
                content_tag = f"QUIC Encrypted ({entropy:.2f} b/B)"

        # 5. Service Banners / Port Labels / DHCP / NTP / SMB2 / Fallback Classification
        if not content_tag:
            svc_label = _KNOWN_PORTS.get(dst_port) or _KNOWN_PORTS.get(src_port) or ""
            if svc_label and protocol in ("TCP", "UDP"):
                if svc_label in ("HTTPS", "HTTPS-ALT") and transport == "TCP":
                    protocol = "TLS"
                    severity = "tls" if severity == "normal" else severity
                elif svc_label in ("SSH", "FTP", "SMTP", "SMB", "RDP", "NTP", "DHCP"):
                    protocol = svc_label
            tag, preview = classify_payload_content(payload, protocol_hint=protocol)
            content_tag = tag
            payload_preview = preview
            if protocol in ("SSH", "FTP", "SMTP") and preview:
                first_txt = preview.splitlines()[0][:80].strip()
                if first_txt:
                    info = f"{protocol}: {first_txt}"
            elif protocol == "SMB" and payload.startswith(b"\xfeSMB") and len(payload) >= 16:
                smb2_cmd = struct.unpack("<H", payload[12:14])[0]
                smb2_cmds = {
                    0: "NEGOTIATE", 1: "SESSION_SETUP", 2: "LOGOFF", 3: "TREE_CONNECT",
                    4: "TREE_DISCONNECT", 5: "CREATE", 6: "CLOSE", 8: "READ", 9: "WRITE",
                }
                cname = smb2_cmds.get(smb2_cmd, f"CMD 0x{smb2_cmd:02x}")
                info = f"SMB2/3 {cname} ({src_port} → {dst_port}) Len={len(payload)}"
            elif protocol == "SMB" and payload.startswith(b"\xffSMB"):
                info = f"SMB1 Message ({src_port} → {dst_port}) Len={len(payload)}"
            elif protocol == "NTP" and len(payload) >= 48:
                ntp_mode = payload[0] & 0x07
                modes = {3: "Client Request", 4: "Server Response", 5: "Broadcast", 6: "Control"}
                info = f"NTP v{(payload[0] >> 3) & 0x07} {modes.get(ntp_mode, f'Mode {ntp_mode}')} Stratum={payload[1]}"
            elif protocol == "DHCP" and len(payload) >= 240:
                op_d = payload[0]
                info = f"DHCP {'Request (BOOTREQUEST)' if op_d == 1 else ('Reply (BOOTREPLY)' if op_d == 2 else f'Op {op_d}')}"
            elif len(payload) > 0:
                info = f"{info} [{content_tag}]"

    else:
        ja3_hash = ""
        ja3_stack = ""
        content_tag = "Control / Header Only"

    # Handle DNS pre-connect Geo-Attack answer anomaly cleanly inside wire_anomalies
    extra_anomalies: List[Tuple[str, str, str]] = []
    if protocol in ("DNS", "mDNS") and "[GEO-ATK:" in domain:
        extra_anomalies.append(("DNS_RESOLVES_GEO_ATTACKER", "error", f"DNS resolved to IP in Geo-Attack Database: {domain}"))
        domain = domain.split(" [GEO-ATK:", 1)[0]

    wire_anomalies = extra_anomalies + scan_payload_wire_anomalies(
        payload=payload,
        protocol=protocol,
        process_name=proc_name,
        domain=domain,
        ja3_hash=ja3_hash,
        ja3_stack=ja3_stack,
        entropy=entropy,
    )
    if wire_anomalies:
        if any(sev == "error" for _, sev, _ in wire_anomalies):
            severity = "error"
        elif severity not in ("error",):
            severity = "warning"
        layers.append((
            f"🛡️ Wire Forensics ({len(wire_anomalies)} Alert{'s' if len(wire_anomalies) != 1 else ''})",
            [(code, summary) for code, _sev, summary in wire_anomalies],
        ))
        info = f"🚨 [{wire_anomalies[0][0]}] {info}"

    # Canonical bidirectional stream key for Follow Stream
    stream_key: Optional[Tuple[str, int, str, int, str]] = None
    if transport in ("TCP", "UDP"):
        ep_a = (src_ip, src_port)
        ep_b = (dst_ip, dst_port)
        if ep_a <= ep_b:
            stream_key = (ep_a[0], ep_a[1], ep_b[0], ep_b[1], transport)
        else:
            stream_key = (ep_b[0], ep_b[1], ep_a[0], ep_a[1], transport)

    frame_rows = [
        ("Frame Index", str(index)),
        ("Timestamp", time.strftime("%H:%M:%S", time.localtime(ts)) + f".{int((ts % 1) * 1000):03d}"),
        ("Direction", direction),
        ("Total Length", f"{len(raw_bytes)} bytes (Payload {len(payload)} bytes)"),
        ("Owning App", f"{proc_name} (PID {pid})" if pid else (proc_name or "Unattributed / Kernel")),
        ("Content / Entropy", f"{content_tag} (Entropy: {entropy:.2f} bits/byte)"),
    ]
    layers.insert(0, (f"Frame #{index} ({len(raw_bytes)} bytes, {direction})", frame_rows))

    return PacketRecord(
        index=index,
        timestamp=ts,
        rel_time=rel_time,
        direction=direction,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        ip_version=ip_ver,
        protocol=protocol,
        transport=transport,
        length=len(raw_bytes),
        payload_len=len(payload),
        pid=pid,
        process_name=proc_name,
        info=info,
        severity=severity,
        layers=layers,
        payload_preview=payload_preview,
        content_tag=content_tag,
        entropy=entropy,
        domain=domain,
        stream_key=stream_key,
        tcp_flags=tcp_flags,
        raw_bytes=raw_bytes[:snaplen],
        link_type=link_type,
        payload_bytes=payload[:snaplen],
        ja3_hash=ja3_hash,
        ja3_stack=ja3_stack,
        anomalies=wire_anomalies,
    )


def _eval_filter_and_clause(pkt: PacketRecord, tokens: List[str]) -> bool:
    if not tokens:
        return True
    i = 0
    while i < len(tokens):
        negate = False
        while i < len(tokens) and tokens[i].lower() in ("!", "not"):
            negate = not negate
            i += 1
        if i >= len(tokens):
            return False

        tok = tokens[i]
        low = tok.lower()
        if low in ("&&", "and"):
            i += 1
            continue
        if low.startswith("!") and len(low) > 1:
            negate = not negate
            tok = tok[1:]
            low = tok.lower()

        term_ok = True
        if low in ("port", "sport", "dport", "len", "length", "app", "proc", "contains", "sni", "host", "proto", "ip", "src", "dst", "dir", "entropy", "ja3") and i + 1 < len(tokens):
            nxt = tokens[i + 1]
            op = "=="
            val_idx = i + 1
            if nxt in ("==", "!=", ">", ">=", "<", "<="):
                if i + 2 < len(tokens):
                    op = nxt
                    val_idx = i + 2
                else:
                    return False
            val = tokens[val_idx]
            val_low = val.lower()

            if low == "port":
                try:
                    p = int(val)
                    matched = (pkt.src_port == p or pkt.dst_port == p)
                    term_ok = (not matched) if op == "!=" else matched
                except ValueError:
                    term_ok = False
            elif low == "sport":
                try:
                    p = int(val)
                    term_ok = (pkt.src_port != p) if op == "!=" else (pkt.src_port == p)
                except ValueError:
                    term_ok = False
            elif low == "dport":
                try:
                    p = int(val)
                    term_ok = (pkt.dst_port != p) if op == "!=" else (pkt.dst_port == p)
                except ValueError:
                    term_ok = False
            elif low == "ip":
                matched = (val in (pkt.src_ip, pkt.dst_ip))
                term_ok = (not matched) if op == "!=" else matched
            elif low == "src":
                matched = (val == pkt.src_ip)
                term_ok = (not matched) if op == "!=" else matched
            elif low == "dst":
                matched = (val == pkt.dst_ip)
                term_ok = (not matched) if op == "!=" else matched
            elif low == "dir":
                d_norm = "IN" if val_low.startswith("in") else ("OUT" if val_low.startswith("out") else val.upper())
                matched = (pkt.direction.upper() == d_norm)
                term_ok = (not matched) if op == "!=" else matched
            elif low in ("len", "length", "entropy"):
                try:
                    metric = float(pkt.entropy if low == "entropy" else pkt.length)
                    n = float(val)
                    if op == "==":
                        term_ok = (metric == n)
                    elif op == "!=":
                        term_ok = (metric != n)
                    elif op == ">":
                        term_ok = (metric > n)
                    elif op == ">=":
                        term_ok = (metric >= n)
                    elif op == "<":
                        term_ok = (metric < n)
                    elif op == "<=":
                        term_ok = (metric <= n)
                    else:
                        term_ok = False
                except ValueError:
                    term_ok = False
            elif low == "app" or low == "proc":
                matched = (val_low in (pkt.process_name or "").lower())
                term_ok = (not matched) if op == "!=" else matched
            elif low in ("sni", "host"):
                matched = (val_low in (pkt.domain or "").lower() or val_low in pkt.info.lower())
                term_ok = (not matched) if op == "!=" else matched
            elif low == "ja3":
                matched = (val_low in (pkt.ja3_hash or "").lower() or val_low in (pkt.ja3_stack or "").lower())
                term_ok = (not matched) if op == "!=" else matched
            elif low == "proto":
                matched = (val_low in pkt.protocol.lower() or val_low == pkt.transport.lower())
                term_ok = (not matched) if op == "!=" else matched
            elif low == "contains":
                blob = f"{pkt.info} {pkt.domain} {pkt.payload_preview} {pkt.content_tag} {pkt.process_name}".lower()
                matched = (val_low in blob)
                term_ok = (not matched) if op == "!=" else matched

            i = val_idx + 1
        else:
            if low in ("tcp", "udp", "dns", "mdns", "tls", "http", "quic", "icmp", "icmpv6", "ssh", "smb", "ftp", "smtp", "arp", "dhcp", "ntp"):
                term_ok = (pkt.protocol.lower() == low or pkt.transport.lower() == low)
            elif low in ("in", "inbound"):
                term_ok = (pkt.direction == "IN")
            elif low in ("out", "outbound"):
                term_ok = (pkt.direction == "OUT")
            elif low in ("errors", "error", "err", "rst"):
                term_ok = (pkt.severity in ("error", "warning") or "RST" in pkt.tcp_flags)
            elif low in ("anomaly", "anomalies", "alert", "alerts", "secret", "forensics"):
                term_ok = bool(pkt.anomalies)
            elif low.startswith("flags."):
                flag_key = low.split(".", 1)[1].upper()
                term_ok = (flag_key in pkt.tcp_flags)
            else:
                blob = (
                    f"{pkt.protocol} {pkt.transport} {pkt.src_ip}:{pkt.src_port} "
                    f"{pkt.dst_ip}:{pkt.dst_port} {pkt.process_name} {pkt.domain} "
                    f"{pkt.ja3_hash} {pkt.ja3_stack} {pkt.info} {pkt.content_tag} {pkt.payload_preview}"
                ).lower()
                term_ok = (low in blob)
            i += 1

        if negate:
            term_ok = not term_ok
        if not term_ok:
            return False
    return True


def matches_display_filter(pkt: PacketRecord, filter_expr: str) -> bool:
    """
    Evaluates a 167 Forensics display filter with AND/OR/NOT logic:
    Examples: 'tls || dns', '!dns && len > 200', 'port 443', 'entropy > 7.5', 'anomaly'.
    """
    expr = (filter_expr or "").strip()
    if not expr or expr.lower() == "all":
        return True

    try:
        tokens = shlex.split(expr)
    except ValueError:
        tokens = expr.split()

    if not tokens:
        return True

    # Split top-level OR groups ('||' or 'or') cleanly
    or_groups: List[List[str]] = [[]]
    for tok in tokens:
        if tok.lower() in ("||", "or"):
            or_groups.append([])
        else:
            or_groups[-1].append(tok)

    return any(_eval_filter_and_clause(pkt, grp) for grp in or_groups if grp)


def write_pcap_file(path: str | Path, packets: Iterable[PacketRecord]) -> int:
    """
    Writes captured packets to a standard libpcap (.pcap) file.
    Normalizes mixed link types to LINKTYPE_RAW (101) when necessary.
    Returns number of packets written.
    """
    pkt_list = [p for p in packets if p.raw_bytes]
    if not pkt_list:
        link_type = LINKTYPE_RAW
    else:
        ltypes = {p.link_type for p in pkt_list}
        link_type = next(iter(ltypes)) if len(ltypes) == 1 else LINKTYPE_RAW

    count = 0
    with open(path, "wb") as fh:
        # Libpcap global header (little-endian, microsecond resolution)
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, link_type))
        for p in pkt_list:
            data = p.raw_bytes
            if link_type == LINKTYPE_RAW and p.link_type != LINKTYPE_RAW:
                pair = extract_ip_pair(data, link_type=p.link_type)
                if pair is None:
                    continue
                data = data[pair[3]:]
            sec = int(p.timestamp)
            usec = int((p.timestamp - sec) * 1_000_000)
            incl_len = len(data)
            orig_len = max(incl_len, p.length if link_type == p.link_type else incl_len)
            fh.write(struct.pack("<IIII", sec, usec, incl_len, orig_len))
            fh.write(data)
            count += 1
    return count


def read_pcap_file(
    path: str | Path,
    target_ip: str = "*",
    max_packets: int = 10000,
    snaplen: int = 4096,
    local_ips: Optional[Set[str]] = None,
) -> Tuple[int, List[PacketRecord]]:
    """
    Parses a standard libpcap (.pcap) file into PacketRecord entries.
    Supports little/big endian, microsecond/nanosecond resolution, and Ethernet / Null / Raw IP link types.
    Returns (link_type, records).
    """
    p_obj = Path(path)
    if p_obj.stat().st_size > 256 * 1024 * 1024:
        raise ValueError("PCAP file exceeds 256 MB safety limit.")
    raw_file = p_obj.read_bytes()
    if len(raw_file) < 24:
        raise ValueError("File is too small to be a valid .pcap capture.")
    magic_le = struct.unpack("<I", raw_file[:4])[0]
    if magic_le in (0xA1B2C3D4, 0xA1B23C4D):
        endian = "<"
        nano = (magic_le == 0xA1B23C4D)
    elif magic_le in (0xD4C3B2A1, 0x4D3CB2A1):
        endian = ">"
        nano = (magic_le == 0x4D3CB2A1)
    else:
        raise ValueError("Unsupported capture format (only standard libpcap .pcap is supported).")

    _magic, _maj, _min, _tz, _sig, _snap, link_type = struct.unpack(f"{endian}IHHiIII", raw_file[:24])
    if link_type not in (LINKTYPE_ETHERNET, LINKTYPE_RAW, LINKTYPE_NULL):
        if link_type == 108:  # OpenBSD Loop
            link_type = LINKTYPE_NULL
        else:
            link_type = LINKTYPE_ETHERNET if link_type == 1 else LINKTYPE_RAW

    local_set = set(local_ips) if local_ips is not None else PacketCaptureSession._gather_local_ips()
    pos = 24
    idx = 0
    t0: Optional[float] = None
    out: List[PacketRecord] = []
    limit = max(1, int(max_packets))

    while pos + 16 <= len(raw_file) and len(out) < limit:
        ts_sec, ts_sub, incl_len, orig_len = struct.unpack(f"{endian}IIII", raw_file[pos:pos + 16])
        pos += 16
        if incl_len == 0 or pos + incl_len > len(raw_file):
            break
        pkt_bytes = raw_file[pos:pos + incl_len]
        pos += incl_len
        ts = float(ts_sec) + float(ts_sub) / (1_000_000_000.0 if nano else 1_000_000.0)
        if t0 is None:
            t0 = ts
        if target_ip and target_ip != "*":
            pair = extract_ip_pair(pkt_bytes, link_type=link_type)
            if pair is not None and target_ip not in (pair[1], pair[2]):
                continue
        idx += 1
        rec = dissect_raw_packet(
            raw_bytes=pkt_bytes,
            target_ip=target_ip or "*",
            local_ips=local_set,
            index=idx,
            timestamp=ts,
            rel_time=max(0.0, ts - t0),
            link_type=link_type,
            snaplen=snaplen,
        )
        if rec is not None:
            if orig_len > len(pkt_bytes):
                rec.length = int(orig_len)
            out.append(rec)
    return link_type, out


class _NpcapWrapper:
    """Minimal ctypes binding to Npcap wpcap.dll (zero external pip dependencies)."""

    class _SockAddr(ctypes.Structure):
        _fields_ = [("sa_family", ctypes.c_ushort), ("sa_data", ctypes.c_char * 26)]

    class _PcapAddr(ctypes.Structure):
        pass

    class _PcapIf(ctypes.Structure):
        pass

    class _BpfProgram(ctypes.Structure):
        _fields_ = [("bf_len", ctypes.c_uint), ("bf_insns", ctypes.c_void_p)]

    class _PcapPktHdr(ctypes.Structure):
        _fields_ = [
            ("ts_sec", ctypes.c_long),
            ("ts_usec", ctypes.c_long),
            ("caplen", ctypes.c_uint32),
            ("len", ctypes.c_uint32),
        ]

    def __init__(self):
        sys_root = os.environ.get("SystemRoot", r"C:\Windows")
        npcap_dir = Path(sys_root) / "System32" / "Npcap"
        wpcap_path = npcap_dir / "wpcap.dll"
        if not wpcap_path.is_file():
            raise FileNotFoundError("Npcap wpcap.dll not found")

        if hasattr(os, "add_dll_directory"):
            os.add_dll_directory(str(npcap_dir))
        self.lib = ctypes.CDLL(str(wpcap_path))

        if not hasattr(self._PcapAddr, "_fields_"):
            self._PcapAddr._fields_ = [
                ("next", ctypes.POINTER(self._PcapAddr)),
                ("addr", ctypes.POINTER(self._SockAddr)),
                ("netmask", ctypes.POINTER(self._SockAddr)),
                ("broadaddr", ctypes.POINTER(self._SockAddr)),
                ("dstaddr", ctypes.POINTER(self._SockAddr)),
            ]
        if not hasattr(self._PcapIf, "_fields_"):
            self._PcapIf._fields_ = [
                ("next", ctypes.POINTER(self._PcapIf)),
                ("name", ctypes.c_char_p),
                ("description", ctypes.c_char_p),
                ("addresses", ctypes.POINTER(self._PcapAddr)),
                ("flags", ctypes.c_uint),
            ]

        self.lib.pcap_findalldevs.argtypes = [ctypes.POINTER(ctypes.POINTER(self._PcapIf)), ctypes.c_char_p]
        self.lib.pcap_findalldevs.restype = ctypes.c_int
        self.lib.pcap_freealldevs.argtypes = [ctypes.POINTER(self._PcapIf)]
        self.lib.pcap_freealldevs.restype = None

        self.lib.pcap_open_live.argtypes = [ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_char_p]
        self.lib.pcap_open_live.restype = ctypes.c_void_p
        self.lib.pcap_close.argtypes = [ctypes.c_void_p]
        self.lib.pcap_close.restype = None
        if hasattr(self.lib, "pcap_breakloop"):
            self.lib.pcap_breakloop.argtypes = [ctypes.c_void_p]
            self.lib.pcap_breakloop.restype = None

        self.lib.pcap_datalink.argtypes = [ctypes.c_void_p]
        self.lib.pcap_datalink.restype = ctypes.c_int

        self.lib.pcap_compile.argtypes = [ctypes.c_void_p, ctypes.POINTER(self._BpfProgram), ctypes.c_char_p, ctypes.c_int, ctypes.c_uint32]
        self.lib.pcap_compile.restype = ctypes.c_int
        self.lib.pcap_setfilter.argtypes = [ctypes.c_void_p, ctypes.POINTER(self._BpfProgram)]
        self.lib.pcap_setfilter.restype = ctypes.c_int
        self.lib.pcap_freecode.argtypes = [ctypes.POINTER(self._BpfProgram)]
        self.lib.pcap_freecode.restype = None

        self.lib.pcap_next_ex.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.POINTER(self._PcapPktHdr)),
            ctypes.POINTER(ctypes.POINTER(ctypes.c_ubyte)),
        ]
        self.lib.pcap_next_ex.restype = ctypes.c_int

    def find_devices_for_ip(
        self,
        local_ip: str,
        is_loopback: bool,
        capture_all: bool = False,
    ) -> List[Tuple[str, str]]:
        errbuf = ctypes.create_string_buffer(256)
        alldevs = ctypes.POINTER(self._PcapIf)()
        if self.lib.pcap_findalldevs(ctypes.byref(alldevs), errbuf) != 0:
            return []
        matches: List[Tuple[str, str]] = []
        all_non_loop: List[Tuple[str, str]] = []
        loop_devs: List[Tuple[str, str]] = []
        seen_names: Set[str] = set()
        try:
            dev = alldevs
            while dev:
                d = dev.contents
                name = d.name.decode("utf-8", errors="replace") if d.name else ""
                desc = d.description.decode("utf-8", errors="replace") if d.description else name
                if not name or name in seen_names:
                    dev = d.next
                    continue
                seen_names.add(name)
                is_loop_dev = ("loopback" in name.lower() or "loopback" in desc.lower())
                if is_loop_dev:
                    loop_devs.append((name, desc))
                    if is_loopback:
                        matches.append((name, desc))
                else:
                    addr_ptr = d.addresses
                    matched_local = False
                    has_ip = False
                    while addr_ptr:
                        a = addr_ptr.contents
                        if a.addr:
                            # Read 2-byte sa_family first to avoid over-reading 16-byte sockaddr_in
                            fam = struct.unpack("<H", bytes(ctypes.cast(a.addr, ctypes.POINTER(ctypes.c_ubyte * 2)).contents))[0]
                            ip_str = ""
                            if fam == socket.AF_INET:
                                raw_sa = bytes(ctypes.cast(a.addr, ctypes.POINTER(ctypes.c_ubyte * 16)).contents)
                                has_ip = True
                                ip_str = socket.inet_ntoa(raw_sa[4:8])
                            elif fam == socket.AF_INET6:
                                raw_sa = bytes(ctypes.cast(a.addr, ctypes.POINTER(ctypes.c_ubyte * 28)).contents)
                                has_ip = True
                                ip_str = _norm_ip_fast(socket.inet_ntop(socket.AF_INET6, raw_sa[8:24]))
                            if ip_str and local_ip and ip_str == local_ip:
                                matched_local = True
                                break
                        addr_ptr = a.next
                    if matched_local:
                        matches.append((name, desc))
                    elif has_ip:
                        all_non_loop.append((name, desc))
                    elif not any(v in desc.lower() for v in ("wan miniport", "qos", "wfp")):
                        all_non_loop.append((name, desc))
                dev = d.next
        finally:
            self.lib.pcap_freealldevs(alldevs)
        if is_loopback:
            return matches or loop_devs
        if capture_all:
            combined = matches + [d for d in all_non_loop if d not in matches] + loop_devs
            return combined[:4]
        return matches or all_non_loop[:4]


class PacketCaptureSession:
    """
    Thread-safe live & offline packet capture session scoped to a single IP or all traffic ('*').
    Automatically picks Npcap (wpcap.dll) when installed, or falls back to
    built-in Windows Raw Sockets (SOCK_RAW + SIO_RCVALL).
    """

    def __init__(
        self,
        target_ip: str = "*",
        max_packets: int = 5000,
        snaplen: int = 2048,
        prefer_npcap: bool = True,
        process_lookup_fallback: Optional[Callable[[str, int], Tuple[int, str]]] = None,
    ):
        raw_tgt = (target_ip or "*").strip()
        if raw_tgt in ("*", "ALL", "all", "0.0.0.0/0", "::/0"):
            self.target_ip = "*"
            self.capture_all = True
            self.ip_scope = "ALL"
        else:
            self.target_ip = normalize_target_ip(raw_tgt)
            self.capture_all = False
            self.ip_scope = classify_ip_scope(self.target_ip)
        self.max_packets = max(200, int(max_packets))
        self.snaplen = max(256, int(snaplen))
        self.prefer_npcap = bool(prefer_npcap)
        self._process_lookup_fallback = process_lookup_fallback

        self._lock = threading.RLock()
        self._packets: Deque[PacketRecord] = collections.deque(maxlen=self.max_packets)
        self._streams: Dict[Tuple[str, int, str, int, str], List[Tuple[str, float, bytes]]] = {}
        self._stream_telemetry: Dict[Tuple[str, int, str, int, str], Dict[str, Any]] = {}
        self._anomalies: Deque[Dict[str, Any]] = collections.deque(maxlen=400)
        self._running = False
        self._paused = False
        self._stop_event = threading.Event()
        self._threads: List[threading.Thread] = []
        self._npcap_handles: List[Tuple[Any, Any]] = []
        self._raw_sockets: List[socket.socket] = []
        self._start_time = 0.0
        self._seq = 0

        # Live aggregate counters
        self.packets_in = 0
        self.packets_out = 0
        self.bytes_in = 0
        self.bytes_out = 0
        self.errors_count = 0
        self.protocol_counts: Dict[str, int] = {}
        self.domain_counts: Dict[str, int] = {}
        self.app_counts: Dict[str, int] = {}
        self.ja3_counts: Dict[str, int] = {}
        self._rate_window: Deque[Tuple[float, str, int]] = collections.deque(maxlen=4096)

        self.capture_mode = "idle"  # npcap | raw_socket | pcap_offline | metadata_only | idle
        self.backend_label = "Idle"
        self.status_message = ""
        self._local_ips: Set[str] = self._gather_local_ips()
        self._proc_cache: Tuple[float, Dict[Tuple[str, int], Tuple[int, str]]] = (0.0, {})
        self._sticky_proc_cache: Dict[Tuple[str, int], Tuple[float, int, str]] = {}

    @staticmethod
    def _gather_local_ips() -> Set[str]:
        ips: Set[str] = {"127.0.0.1", "::1"}
        if HAS_PSUTIL:
            try:
                for addrs in psutil.net_if_addrs().values():
                    for a in addrs:
                        if a.family in (socket.AF_INET, socket.AF_INET6) and a.address:
                            clean = a.address.split("%", 1)[0]
                            ips.add(_norm_ip_fast(clean))
            except Exception:
                pass
        return ips

    def _resolve_outbound_local_ip(self) -> str:
        if self.capture_all:
            return ""
        try:
            ip_obj = ipaddress.ip_address(self.target_ip)
            fam = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET
            s = socket.socket(fam, socket.SOCK_DGRAM)
            try:
                s.connect((self.target_ip, 80))
                local_ip = s.getsockname()[0].split("%", 1)[0]
                return _norm_ip_fast(local_ip)
            finally:
                s.close()
        except Exception:
            return ""

    def _resolve_process(self, transport: str, local_port: int) -> Tuple[int, str]:
        if not local_port:
            return 0, ""
        now = time.time()
        key = (transport, local_port)
        with self._lock:
            ts, table = self._proc_cache
            if (now - ts) < 1.0 and table is not None:
                if key in table:
                    pid_v, name_v = table[key]
                    self._sticky_proc_cache[key] = (now, pid_v, name_v)
                    return pid_v, name_v
                # Trust fresh snapshot for misses as well to avoid thrashing net_connections per packet
                sticky = self._sticky_proc_cache.get(key)
                if sticky and (now - sticky[0]) < 15.0:
                    return sticky[1], sticky[2]
                return 0, ""

        new_table: Dict[Tuple[str, int], Tuple[int, str]] = {}
        pid_names: Dict[int, str] = {}
        if HAS_PSUTIL:
            try:
                for c in psutil.net_connections(kind="inet"):
                    if not c.laddr:
                        continue
                    proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
                    pid = int(c.pid or 0)
                    if pid <= 0:
                        continue
                    pname = pid_names.get(pid)
                    if pname is None:
                        try:
                            pname = psutil.Process(pid).name() or f"PID {pid}"
                        except Exception:
                            pname = f"PID {pid}"
                        pid_names[pid] = pname
                    new_table[(proto, int(c.laddr.port))] = (pid, pname)
            except Exception:
                pass

        res = new_table.get(key, (0, ""))
        if not res[0] and callable(self._process_lookup_fallback):
            try:
                fb = self._process_lookup_fallback(transport, local_port)
                if fb and fb[0]:
                    res = (int(fb[0]), str(fb[1] or ""))
                    new_table[key] = res
            except Exception:
                pass

        with self._lock:
            # Always update snapshot timestamp (even if empty/error) so packet thread never thrashes net_connections per packet
            self._proc_cache = (now, new_table)
            if res[0]:
                self._sticky_proc_cache[key] = (now, res[0], res[1])
                if len(self._sticky_proc_cache) > 512:
                    oldest = min(self._sticky_proc_cache.items(), key=lambda kv: kv[1][0])[0]
                    self._sticky_proc_cache.pop(oldest, None)
                return res
            sticky = self._sticky_proc_cache.get(key)
            if sticky and (now - sticky[0]) <= 30.0:
                return sticky[1], sticky[2]
            return 0, ""

    def start(self) -> Tuple[bool, str]:
        with self._lock:
            if self._running:
                return True, self.status_message
            self._stop_event.clear()
            self._paused = False
            self._start_time = time.time()

            is_loopback = (self.ip_scope == "LOOPBACK")
            local_ip = self._resolve_outbound_local_ip()

            if self.prefer_npcap and is_npcap_available():
                ok, msg = self._start_npcap(local_ip, is_loopback)
                if ok:
                    self._running = True
                    return True, msg
                logger.debug(f"Npcap start fallback notice: {msg}")

            if not _is_admin():
                self.capture_mode = "metadata_only"
                self.backend_label = "Metadata Only (Not Elevated)"
                self.status_message = (
                    "Administrator privileges are required for live packet capture. "
                    "Showing active socket & subsystem telemetry."
                )
                self._running = False
                return False, self.status_message

            if is_loopback:
                self.capture_mode = "metadata_only"
                self.backend_label = "Loopback (Npcap Required)"
                self.status_message = (
                    "Windows Raw Sockets do not capture loopback (127.0.0.1 / ::1). "
                    "Install Npcap via setup.bat to sniff localhost packets."
                )
                self._running = False
                return False, self.status_message

            ok, msg = self._start_raw_sockets(local_ip)
            self._running = ok
            return ok, msg

    def _start_npcap(self, local_ip: str, is_loopback: bool) -> Tuple[bool, str]:
        try:
            wpcap = _NpcapWrapper()
            devs = wpcap.find_devices_for_ip(
                local_ip, is_loopback=is_loopback, capture_all=self.capture_all
            )
            if not devs:
                return False, "No matching Npcap capture adapter found."

            opened: List[Tuple[Any, int, str]] = []
            last_err = ""
            expr_str = "ip or ip6 or arp" if self.capture_all else f"host {self.target_ip}"
            expr_bytes = expr_str.encode("ascii")

            for dev_name, dev_desc in devs[:4]:
                errbuf = ctypes.create_string_buffer(256)
                handle = wpcap.lib.pcap_open_live(dev_name.encode("utf-8"), 65535, 0, 100, errbuf)
                if not handle:
                    last_err = errbuf.value.decode("utf-8", errors="replace") or "pcap_open_live failed"
                    continue
                bpf_prog = wpcap._BpfProgram()
                if wpcap.lib.pcap_compile(handle, ctypes.byref(bpf_prog), expr_bytes, 1, 0) == 0:
                    wpcap.lib.pcap_setfilter(handle, ctypes.byref(bpf_prog))
                    wpcap.lib.pcap_freecode(ctypes.byref(bpf_prog))
                dlt = wpcap.lib.pcap_datalink(handle)
                ltype = LINKTYPE_NULL if dlt in (0, 108) else LINKTYPE_ETHERNET
                opened.append((handle, ltype, dev_desc))

            if not opened:
                return False, last_err or "pcap_open_live failed on all candidate adapters"

            self._threads = []
            self._npcap_lock = getattr(self, "_npcap_lock", None) or threading.Lock()
            with self._npcap_lock:
                self._npcap_entries = [
                    {"lib": wpcap.lib, "handle": h, "lock": threading.Lock(), "closed": False}
                    for h, _, _ in opened
                ]
                self._npcap_handles = [(wpcap.lib, h) for h, _, _ in opened]

            for idx_d, (entry, (handle, link_type, dev_desc)) in enumerate(zip(self._npcap_entries, opened)):
                def _loop(ent=entry, lt=link_type):
                    h = ent["handle"]
                    hdr_ptr = ctypes.POINTER(wpcap._PcapPktHdr)()
                    data_ptr = ctypes.POINTER(ctypes.c_ubyte)()
                    try:
                        while not self._stop_event.is_set():
                            rc = wpcap.lib.pcap_next_ex(h, ctypes.byref(hdr_ptr), ctypes.byref(data_ptr))
                            if rc == 1 and hdr_ptr and data_ptr:
                                if self._paused:
                                    self._stop_event.wait(0.08)
                                    continue
                                hdr = hdr_ptr.contents
                                cap_n = min(int(hdr.caplen), 65535)
                                raw = bytes(ctypes.string_at(data_ptr, cap_n))
                                ts = float(hdr.ts_sec) + float(hdr.ts_usec) / 1_000_000.0
                                self._ingest_raw(raw, link_type=lt, timestamp=ts)
                            elif rc < 0:
                                break
                    finally:
                        h_to_close = None
                        with ent["lock"]:
                            if ent["handle"] and not ent["closed"]:
                                ent["closed"] = True
                                h_to_close = ent["handle"]
                                ent["handle"] = None
                        if h_to_close:
                            try:
                                wpcap.lib.pcap_close(h_to_close)
                            except Exception:
                                pass

                th = threading.Thread(target=_loop, daemon=True, name=f"npcap-tap-{idx_d}")
                th.start()
                self._threads.append(th)

            self.capture_mode = "npcap"
            desc_summary = opened[0][2][:26] + (f" +{len(opened) - 1}" if len(opened) > 1 else "")
            self.backend_label = f"Npcap ({desc_summary})"
            self.status_message = f"Live Npcap capture on {len(opened)} adapter(s) (BPF: {expr_str})"
            return True, self.status_message
        except Exception as exc:
            return False, str(exc)

    def _start_raw_sockets(self, local_ip: str) -> Tuple[bool, str]:
        ip_ver = 0 if self.capture_all else ipaddress.ip_address(self.target_ip).version
        ipv4_bips: List[str] = []
        ipv6_bips: List[str] = []
        if ip_ver in (0, 4):
            if local_ip and "." in local_ip and not local_ip.startswith("127."):
                ipv4_bips.append(local_ip)
            for cand in sorted(self._local_ips):
                if "." in cand and not cand.startswith("127.") and cand not in ipv4_bips:
                    ipv4_bips.append(cand)
        if ip_ver in (0, 6):
            if local_ip and ":" in local_ip and local_ip != "::1":
                ipv6_bips.append(local_ip)
            for cand in sorted(self._local_ips):
                if ":" in cand and cand != "::1" and not cand.startswith("fe80:") and cand not in ipv6_bips:
                    ipv6_bips.append(cand)
        bind_ips: List[str] = ipv4_bips[:3] + ipv6_bips[:2]

        if not bind_ips:
            self.capture_mode = "metadata_only"
            self.backend_label = "No Active NIC"
            self.status_message = "No active local network interface found for raw socket capture."
            return False, self.status_message

        sockets_started: List[Tuple[socket.socket, str]] = []
        last_err = ""
        for bip in bind_ips:
            try:
                if ":" not in bip:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
                    sock.bind((bip, 0))
                    sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
                else:
                    sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_IPV6)
                    sock.bind((bip, 0))
                    try:
                        sock.setsockopt(socket.IPPROTO_IPV6, getattr(socket, "IPV6_HDRINCL", 2), 1)
                    except OSError:
                        pass
                sock.settimeout(0.4)
                if hasattr(sock, "ioctl") and hasattr(socket, "SIO_RCVALL"):
                    sock.ioctl(socket.SIO_RCVALL, _RCVALL_ON)
                sockets_started.append((sock, bip))
            except Exception as exc:
                last_err = str(exc)
                logger.debug(f"Raw socket bind failed on {bip}: {exc}")

        if not sockets_started:
            self.capture_mode = "metadata_only"
            self.backend_label = "Raw Socket Unavailable"
            self.status_message = f"Could not open raw capture socket ({last_err})."
            return False, self.status_message

        self._threads = []
        self._raw_sockets = [s for s, _ in sockets_started]

        def _raw_loop(sock: socket.socket):
            try:
                while not self._stop_event.is_set():
                    try:
                        raw, _addr = sock.recvfrom(65535)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    if not raw or self._paused:
                        continue
                    self._ingest_raw(raw, link_type=LINKTYPE_RAW, timestamp=time.time())
            finally:
                try:
                    if hasattr(sock, "ioctl") and hasattr(sock, "SIO_RCVALL"):
                        sock.ioctl(socket.SIO_RCVALL, _RCVALL_OFF)
                except Exception:
                    pass
                try:
                    sock.close()
                except Exception:
                    pass

        for sock, bip in sockets_started:
            th = threading.Thread(target=_raw_loop, args=(sock,), daemon=True, name=f"raw-tap-{bip}")
            th.start()
            self._threads.append(th)

        self.capture_mode = "raw_socket"
        iface_str = ", ".join(b for _, b in sockets_started)
        self.backend_label = f"Raw Socket ({iface_str})"
        flt_desc = "all interfaces" if self.capture_all else self.target_ip
        self.status_message = f"Live Windows Raw Socket capture on {iface_str} (filter: {flt_desc})"
        return True, self.status_message

    def _record_packet_locked(self, rec: PacketRecord) -> None:
        self._packets.append(rec)
        if rec.direction == "OUT":
            self.packets_out += 1
            self.bytes_out += rec.length
        else:
            self.packets_in += 1
            self.bytes_in += rec.length
        if rec.severity in ("error", "warning"):
            self.errors_count += 1
        self.protocol_counts[rec.protocol] = self.protocol_counts.get(rec.protocol, 0) + 1
        if rec.domain:
            self.domain_counts[rec.domain] = self.domain_counts.get(rec.domain, 0) + 1
            if len(self.domain_counts) > 2048:
                self.domain_counts = dict(sorted(self.domain_counts.items(), key=lambda kv: -kv[1])[:1024])
        if rec.process_name:
            app_lbl = f"{rec.process_name} ({rec.pid})" if rec.pid else rec.process_name
            self.app_counts[app_lbl] = self.app_counts.get(app_lbl, 0) + 1
            if len(self.app_counts) > 1024:
                self.app_counts = dict(sorted(self.app_counts.items(), key=lambda kv: -kv[1])[:512])
        if rec.ja3_hash:
            jkey = f"{rec.ja3_hash[:12]} ({rec.ja3_stack})" if rec.ja3_stack else rec.ja3_hash[:12]
            self.ja3_counts[jkey] = self.ja3_counts.get(jkey, 0) + 1
            if len(self.ja3_counts) > 1024:
                self.ja3_counts = dict(sorted(self.ja3_counts.items(), key=lambda kv: -kv[1])[:512])
        self._rate_window.append((rec.timestamp, rec.direction, rec.length))

        for code, sev, summary in rec.anomalies:
            remote_ep = rec.dst_ip if rec.direction == "OUT" else rec.src_ip
            remote_p = rec.dst_port if rec.direction == "OUT" else rec.src_port
            self._anomalies.append({
                "pkt_index": rec.index,
                "timestamp": rec.timestamp,
                "code": code,
                "severity": sev,
                "summary": summary,
                "remote_ip": remote_ep,
                "remote_port": remote_p,
                "protocol": rec.protocol,
                "process_name": rec.process_name,
                "pid": rec.pid,
                "stream_key": rec.stream_key,
            })

        if rec.stream_key:
            sk = rec.stream_key
            if rec.payload_bytes:
                stream = self._streams.setdefault(sk, [])
                if len(stream) < 128:
                    stream.append((rec.direction, rec.timestamp, rec.payload_bytes))
                if len(self._streams) > 128:
                    oldest_key = next(iter(self._streams))
                    if oldest_key != sk:
                        self._streams.pop(oldest_key, None)

            st_meta = self._stream_telemetry.setdefault(
                sk,
                {
                    "stream_key": sk,
                    "tx_bytes": 0,
                    "rx_bytes": 0,
                    "tx_pkts": 0,
                    "rx_pkts": 0,
                    "syn_ts": None,
                    "handshake_rtt_ms": None,
                    "timestamps": collections.deque(maxlen=32),
                    "out_payload_ts": collections.deque(maxlen=32),
                    "events": collections.deque(maxlen=64),
                    "domain": "",
                    "process_name": "",
                    "pid": 0,
                    "ja3_hash": "",
                    "ja3_stack": "",
                },
            )
            if rec.direction == "OUT":
                st_meta["tx_bytes"] += rec.length
                st_meta["tx_pkts"] += 1
            else:
                st_meta["rx_bytes"] += rec.length
                st_meta["rx_pkts"] += 1
            if rec.domain and not st_meta["domain"]:
                st_meta["domain"] = rec.domain
            if rec.process_name and not st_meta["process_name"]:
                st_meta["process_name"] = rec.process_name
                st_meta["pid"] = rec.pid
            if rec.ja3_hash and not st_meta["ja3_hash"]:
                st_meta["ja3_hash"] = rec.ja3_hash
                st_meta["ja3_stack"] = rec.ja3_stack
            if rec.tcp_flags:
                if rec.tcp_flags == "SYN" and st_meta["syn_ts"] is None:
                    st_meta["syn_ts"] = rec.timestamp
                elif "SYN" in rec.tcp_flags and "ACK" in rec.tcp_flags and st_meta["syn_ts"] is not None and st_meta["handshake_rtt_ms"] is None:
                    rtt = max(0.0, (rec.timestamp - st_meta["syn_ts"]) * 1000.0)
                    if rtt <= 15000.0:
                        st_meta["handshake_rtt_ms"] = round(rtt, 2)
            st_meta["timestamps"].append(rec.timestamp)
            if rec.direction == "OUT" and rec.payload_len > 0:
                st_meta["out_payload_ts"].append(rec.timestamp)
            st_meta["events"].append((rec.rel_time, rec.direction, rec.protocol, rec.info, rec.length, rec.tcp_flags))
            if len(self._stream_telemetry) > 128:
                oldest_tm = next(iter(self._stream_telemetry))
                if oldest_tm != sk:
                    self._stream_telemetry.pop(oldest_tm, None)

    def _ingest_raw(self, raw_bytes: bytes, link_type: int, timestamp: float) -> Optional[PacketRecord]:
        pair = extract_ip_pair(raw_bytes, link_type=link_type)
        if pair is None:
            is_arp = False
            if link_type == LINKTYPE_ETHERNET and len(raw_bytes) >= 42:
                et = struct.unpack("!H", raw_bytes[12:14])[0]
                if et == 0x0806:
                    is_arp = True
                elif et == 0x8100 and len(raw_bytes) >= 46 and struct.unpack("!H", raw_bytes[16:18])[0] == 0x0806:
                    is_arp = True
            if not is_arp:
                return None
        else:
            _ver, sip, dip, _off = pair
            if not self.capture_all and sip != self.target_ip and dip != self.target_ip:
                return None

        with self._lock:
            self._seq += 1
            idx = self._seq
            rel = max(0.0, timestamp - (self._start_time or timestamp))

        rec = dissect_raw_packet(
            raw_bytes=raw_bytes,
            target_ip=self.target_ip,
            local_ips=self._local_ips,
            index=idx,
            timestamp=timestamp,
            rel_time=rel,
            link_type=link_type,
            snaplen=self.snaplen,
            process_resolver=self._resolve_process,
        )
        if rec is None:
            return None

        with self._lock:
            self._record_packet_locked(rec)
        if rec.domain and (rec.protocol or "").upper() not in ("DNS", "MDNS", "LLMNR"):
            try:
                from backend.telemetry_shield import get_telemetry_shield
                remote_ep = rec.dst_ip if rec.direction == "OUT" else rec.src_ip
                if remote_ep:
                    get_telemetry_shield().observe_hostname(remote_ep, rec.domain, source=rec.protocol or "wire")
            except Exception:
                pass
        return rec

    def load_pcap_file(self, path: str | Path) -> Tuple[int, str]:
        """Loads and dissects an offline .pcap capture directly into this session."""
        if self._running:
            self.stop()
        link_type, records = read_pcap_file(
            path=path,
            target_ip=self.target_ip,
            max_packets=self.max_packets,
            snaplen=max(self.snaplen, 4096),
            local_ips=self._local_ips,
        )
        with self._lock:
            self.clear()
            self._running = False
            self._paused = False
            if records:
                self._start_time = records[0].timestamp
            for rec in records:
                self._seq = max(self._seq, rec.index)
                self._record_packet_locked(rec)
            self.capture_mode = "pcap_offline"
            fname = Path(path).name
            self.backend_label = f"Offline PCAP ({fname[:22]})"
            self.status_message = f"Loaded {len(records)} packet(s) from {fname} (link_type={link_type})"
            return len(records), self.status_message

    def set_paused(self, paused: bool):
        with self._lock:
            self._paused = bool(paused)

    def is_running(self) -> bool:
        return self._running and not self._stop_event.is_set()

    def is_paused(self) -> bool:
        return self._paused

    def stop(self):
        self._stop_event.set()
        self._running = False
        with getattr(self, "_npcap_lock", threading.Lock()):
            entries = list(getattr(self, "_npcap_entries", ()) or ())
            self._npcap_entries = []
        for ent in entries:
            try:
                with ent["lock"]:
                    lib = ent.get("lib")
                    handle = ent.get("handle")
                    if not ent.get("closed") and lib is not None and handle and hasattr(lib, "pcap_breakloop"):
                        lib.pcap_breakloop(handle)
            except Exception:
                pass
        for sock in list(self._raw_sockets):
            try:
                if hasattr(sock, "ioctl") and hasattr(socket, "SIO_RCVALL"):
                    sock.ioctl(socket.SIO_RCVALL, _RCVALL_OFF)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass
        for th in list(self._threads):
            if th.is_alive():
                th.join(timeout=1.5)
        self._threads = []
        self._npcap_handles = []
        self._raw_sockets = []

    def clear(self):
        with self._lock:
            self._packets.clear()
            self._streams.clear()
            self._stream_telemetry.clear()
            self._anomalies.clear()
            self._rate_window.clear()
            self.packets_in = 0
            self.packets_out = 0
            self.bytes_in = 0
            self.bytes_out = 0
            self.errors_count = 0
            self.protocol_counts.clear()
            self.domain_counts.clear()
            self.app_counts.clear()
            self.ja3_counts.clear()
            self._seq = 0
            self._start_time = time.time()

    def get_packets_since(self, last_index: int) -> List[PacketRecord]:
        with self._lock:
            if not self._packets:
                return []
            if last_index <= 0:
                return list(self._packets)
            newest_idx = self._packets[-1].index
            if newest_idx <= last_index:
                return []
            oldest_idx = self._packets[0].index
            if last_index < oldest_idx:
                return list(self._packets)
            # O(delta) slice from tail when indices are contiguous
            delta = newest_idx - last_index
            n_pkts = len(self._packets)
            if delta <= n_pkts:
                tail = [self._packets[i] for i in range(n_pkts - delta, n_pkts) if self._packets[i].index > last_index]
                if tail and tail[0].index <= last_index + 1:
                    return tail
            return [p for p in self._packets if p.index > last_index]

    def get_all_packets(self) -> List[PacketRecord]:
        with self._lock:
            return list(self._packets)

    def get_packet_by_index(self, index: int) -> Optional[PacketRecord]:
        with self._lock:
            if not self._packets:
                return None
            oldest_idx = self._packets[0].index
            newest_idx = self._packets[-1].index
            if index < oldest_idx or index > newest_idx:
                return None
            guess = index - oldest_idx
            if 0 <= guess < len(self._packets) and self._packets[guess].index == index:
                return self._packets[guess]
            for p in self._packets:
                if p.index == index:
                    return p
            return None

    def get_stream_chunks(self, stream_key: Tuple[str, int, str, int, str]) -> List[Tuple[str, float, bytes]]:
        with self._lock:
            return list(self._streams.get(stream_key, []))

    @staticmethod
    def _compute_stream_sonar_locked(st: Dict[str, Any]) -> Dict[str, Any]:
        tx_b = int(st.get("tx_bytes", 0))
        rx_b = int(st.get("rx_bytes", 0))
        exfil_ratio = round(tx_b / float(max(1, rx_b)), 2)
        is_exfil = bool(tx_b >= 32768 and exfil_ratio >= 4.5)

        out_pts = list(st.get("out_payload_ts", []))
        ts_list = out_pts if len(out_pts) >= 6 else list(st.get("timestamps", []))
        beacon_cv = None
        beacon_mean_sec = None
        is_micro_beacon = False
        if len(ts_list) >= 6:
            deltas = [ts_list[i + 1] - ts_list[i] for i in range(len(ts_list) - 1) if ts_list[i + 1] > ts_list[i]]
            if len(deltas) >= 5:
                mean_d = sum(deltas) / float(len(deltas))
                if 0.4 <= mean_d <= 120.0:
                    var_d = sum((d - mean_d) ** 2 for d in deltas) / float(len(deltas))
                    cv = math.sqrt(var_d) / mean_d
                    beacon_cv = round(cv, 3)
                    beacon_mean_sec = round(mean_d, 2)
                    if cv <= 0.22:
                        is_micro_beacon = True

        verdict = "Normal Session"
        if is_micro_beacon and is_exfil:
            verdict = "Critical: Periodic C2 Exfiltration"
        elif is_exfil:
            verdict = f"High Upload Exfil Ratio ({exfil_ratio:.1f}x TX/RX)"
        elif is_micro_beacon:
            verdict = f"Periodic Micro-Beacon (~{beacon_mean_sec}s, CV={beacon_cv})"
        elif rx_b > max(tx_b, 1) * 4 and rx_b >= 16384:
            verdict = "Bulk Download / Response Stream"
        elif st.get("domain"):
            verdict = f"Interactive ({st['domain']})"

        return {
            "stream_key": st["stream_key"],
            "tx_bytes": tx_b,
            "rx_bytes": rx_b,
            "tx_pkts": st["tx_pkts"],
            "rx_pkts": st["rx_pkts"],
            "exfil_ratio": exfil_ratio,
            "is_exfil": is_exfil,
            "handshake_rtt_ms": st.get("handshake_rtt_ms"),
            "beacon_mean_sec": beacon_mean_sec,
            "beacon_cv": beacon_cv,
            "is_micro_beacon": is_micro_beacon,
            "domain": st.get("domain", ""),
            "process_name": st.get("process_name", ""),
            "pid": st.get("pid", 0),
            "ja3_hash": st.get("ja3_hash", ""),
            "ja3_stack": st.get("ja3_stack", ""),
            "verdict": verdict,
        }

    def get_stream_timeline(self, stream_key: Tuple[str, int, str, int, str]) -> Optional[Dict[str, Any]]:
        """Returns sequence-ladder events + RTT + exfil/micro-beacon metrics for a stream."""
        with self._lock:
            st = self._stream_telemetry.get(stream_key)
            if not st:
                return None
            out = self._compute_stream_sonar_locked(st)
            out["events"] = list(st["events"])
            return out

    def get_forensics_report(self) -> Dict[str, Any]:
        """Returns consolidated Wire Forensics findings, behavioral sonar streams, and JA3 profiles."""
        with self._lock:
            streams_analyzed: List[Dict[str, Any]] = []
            exfil_streams: List[Dict[str, Any]] = []
            beacon_streams: List[Dict[str, Any]] = []
            for st in self._stream_telemetry.values():
                info = self._compute_stream_sonar_locked(st)
                streams_analyzed.append(info)
                if info["is_exfil"]:
                    exfil_streams.append(info)
                if info["is_micro_beacon"]:
                    beacon_streams.append(info)
            streams_analyzed.sort(key=lambda x: -(x["tx_bytes"] + x["rx_bytes"]))
            return {
                "anomalies": list(self._anomalies),
                "exfil_streams": exfil_streams,
                "beacon_streams": beacon_streams,
                "streams": streams_analyzed[:16],
                "ja3_profiles": sorted(self.ja3_counts.items(), key=lambda kv: -kv[1])[:8],
            }

    def get_summary(self) -> Dict[str, Any]:
        now = time.time()
        with self._lock:
            cutoff = now - 2.0
            while self._rate_window and self._rate_window[0][0] < cutoff:
                self._rate_window.popleft()
            rx_2s = sum(sz for _, d, sz in self._rate_window if d != "OUT")
            tx_2s = sum(sz for _, d, sz in self._rate_window if d == "OUT")
            pps = len(self._rate_window) / 2.0
            top_protos = sorted(self.protocol_counts.items(), key=lambda kv: -kv[1])[:4]
            top_domains = sorted(self.domain_counts.items(), key=lambda kv: -kv[1])[:5]
            top_apps = sorted(self.app_counts.items(), key=lambda kv: -kv[1])[:3]
            sonar_alerts = 0
            for st in self._stream_telemetry.values():
                info = self._compute_stream_sonar_locked(st)
                if info["is_exfil"] or info["is_micro_beacon"]:
                    sonar_alerts += 1
            return {
                "target_ip": self.target_ip,
                "running": self.is_running(),
                "paused": self._paused,
                "capture_mode": self.capture_mode,
                "backend_label": self.backend_label,
                "status_message": self.status_message,
                "total_packets": self.packets_in + self.packets_out,
                "packets_in": self.packets_in,
                "packets_out": self.packets_out,
                "bytes_in": self.bytes_in,
                "bytes_out": self.bytes_out,
                "rx_kbps": (rx_2s / 2.0) / 1024.0,
                "tx_kbps": (tx_2s / 2.0) / 1024.0,
                "pps": round(pps, 1),
                "errors_count": self.errors_count,
                "forensic_alert_count": len(self._anomalies) + sonar_alerts,
                "protocols": top_protos,
                "domains": top_domains,
                "apps": top_apps,
            }
