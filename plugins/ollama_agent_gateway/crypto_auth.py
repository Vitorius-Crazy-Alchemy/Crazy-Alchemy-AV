"""
Security, PKI (ECDSA-P256 CA / TLS 1.2+ / optional mTLS), Scoped Token Store,
HMAC-SHA256 Replay Protection, Rate Limiting & Auth Lockout for the
Ollama Encrypted AI Agent Gateway plugin.

Never silently downgrades TLS or accepts unverified client certificates when mTLS is enabled.
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("crazyalchemy.plugin.ollama_gateway.auth")

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
VALID_SCOPES = ("read", "admin")
REPLAY_MAX_AGE_SEC = 120
AUTH_FAIL_WINDOW_SEC = 60.0
AUTH_FAIL_MAX = 8
AUTH_BAN_SEC = 60.0

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAS_CRYPTOGRAPHY = True
except ImportError:
    x509 = None  # type: ignore
    HAS_CRYPTOGRAPHY = False


def _get_current_user_sid_win() -> Optional[str]:
    if sys.platform != "win32":
        return None
    try:
        import win32api
        import win32security
        tok = win32security.OpenProcessToken(
            win32api.GetCurrentProcess(), win32security.TOKEN_QUERY
        )
        try:
            sid = win32security.GetTokenInformation(tok, win32security.TokenUser)[0]
            return win32security.ConvertSidToStringSid(sid)
        finally:
            win32api.CloseHandle(tok)
    except Exception:
        pass
    try:
        res = subprocess.run(
            ["whoami.exe", "/user", "/fo", "csv", "/nh"],
            capture_output=True,
            text=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=5,
        )
        if res.returncode == 0 and res.stdout.strip():
            parts = [p.strip().strip('"') for p in res.stdout.strip().splitlines()[0].split(",")]
            if len(parts) >= 2 and parts[1].startswith("S-1-"):
                return parts[1]
    except Exception:
        pass
    return None


def harden_private_dir(path: Path) -> None:
    """
    Restricts directory access to SYSTEM, Administrators, and the current user SID
    so non-elevated dev/desktop runs never lock themselves out of their own plugin PKI.
    """
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        return
    grants = ["*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"]
    user_sid = _get_current_user_sid_win()
    if user_sid:
        user_grant = f"*{user_sid}:(OI)(CI)F"
        if user_grant not in grants:
            grants.append(user_grant)
    else:
        # Never strip inheritance if we cannot verify the current owner SID.
        return
    try:
        subprocess.run(
            ["icacls.exe", str(path), "/inheritance:r", "/grant:r", *grants],
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=10,
        )
    except Exception as exc:
        logger.debug(f"ACL harden notice for {path}: {exc}")


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    tmp.write_bytes(data)
    last_exc: Optional[OSError] = None
    for attempt in range(5):
        try:
            os.replace(tmp, path)
            last_exc = None
            break
        except PermissionError as exc:
            last_exc = exc
            time.sleep(0.015 * (attempt + 1))
    if last_exc is not None:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise last_exc
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _atomic_write_json(path: Path, obj: Any) -> None:
    _atomic_write_bytes(path, json.dumps(obj, indent=2).encode("utf-8"))


def cert_fingerprint_sha256(pem_bytes: bytes) -> str:
    data = pem_bytes.strip()
    if b"-----BEGIN CERTIFICATE-----" in data:
        try:
            der = ssl.PEM_cert_to_DER_cert(data.decode("ascii"))
            return hashlib.sha256(der).hexdigest()
        except Exception:
            pass
    return hashlib.sha256(data).hexdigest()


def format_fingerprint(fp_hex: str) -> str:
    clean = (fp_hex or "").upper().replace(":", "")
    return ":".join(clean[i : i + 2] for i in range(0, min(len(clean), 64), 2))


def _collect_san_entries(extra_hosts: Optional[List[str]] = None) -> Tuple[List[str], List[ipaddress._BaseAddress]]:
    dns_names: List[str] = ["localhost"]
    ips: List[ipaddress._BaseAddress] = [
        ipaddress.ip_address("127.0.0.1"),
        ipaddress.ip_address("::1"),
    ]
    try:
        hn = socket.gethostname()
        if hn and hn.lower() != "localhost":
            dns_names.append(hn)
        for info in socket.getaddrinfo(hn, None):
            ip_s = info[4][0].split("%", 1)[0]
            try:
                ip_obj = ipaddress.ip_address(ip_s)
                if not ip_obj.is_unspecified and ip_obj not in ips:
                    ips.append(ip_obj)
            except ValueError:
                pass
    except OSError:
        pass
    for raw in extra_hosts or []:
        h = str(raw or "").strip()
        if not h or h in ("0.0.0.0", "::", "*"):
            continue
        try:
            ip_obj = ipaddress.ip_address(h)
            if not ip_obj.is_unspecified and ip_obj not in ips:
                ips.append(ip_obj)
        except ValueError:
            if h not in dns_names:
                dns_names.append(h[:253])
    return dns_names, ips


def _sanitize_cn(raw: str, fallback: str) -> str:
    clean = "".join(ch for ch in str(raw or "").strip() if ch.isalnum() or ch in "-_. ")
    return (clean[:64].strip() or fallback)


def _hash_token(salt_hex: str, token: str) -> str:
    material = f"{salt_hex}:{token}".encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def sign_hmac_request(
    hmac_secret_hex: str,
    method: str,
    path_with_query: str,
    body_bytes: bytes,
    key_id: str,
    timestamp: Optional[int] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Produces replay-protected HMAC-SHA256 headers for gateway requests."""
    ts = int(timestamp if timestamp is not None else time.time())
    nc = nonce or secrets.token_hex(16)
    body_hash = hashlib.sha256(body_bytes or b"").hexdigest()
    msg = f"{method.upper()}\n{path_with_query}\n{ts}\n{nc}\n{key_id}\n{body_hash}".encode("utf-8")
    sig = hmac.new(bytes.fromhex(hmac_secret_hex), msg, hashlib.sha256).hexdigest()
    return {
        "X-CA-Key-Id": key_id,
        "X-CA-Timestamp": str(ts),
        "X-CA-Nonce": nc,
        "X-CA-Signature": sig,
    }


class ReplayCache:
    """Thread-safe bounded nonce replay cache."""

    def __init__(self, max_age_sec: int = REPLAY_MAX_AGE_SEC, max_entries: int = 8192):
        self.max_age_sec = max_age_sec
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: Dict[str, float] = {}

    def check_and_record(self, key_id: str, ts_val: float, nonce: str) -> Tuple[bool, str]:
        import math
        if not math.isfinite(ts_val):
            return False, "invalid_timestamp"
        now = time.time()
        if abs(now - ts_val) > self.max_age_sec:
            return False, "timestamp_skew"
        clean_nonce = str(nonce or "").strip()
        if len(clean_nonce) < 12 or len(clean_nonce) > 128:
            return False, "invalid_nonce"
        cache_key = f"{key_id}:{clean_nonce}"
        with self._lock:
            if len(self._seen) >= self.max_entries:
                cutoff = now - self.max_age_sec
                self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
                if len(self._seen) >= self.max_entries:
                    oldest = sorted(self._seen.items(), key=lambda kv: kv[1])[: self.max_entries // 4]
                    for ok_k, _ in oldest:
                        self._seen.pop(ok_k, None)
            if cache_key in self._seen:
                return False, "replayed_nonce"
            self._seen[cache_key] = now
        return True, "ok"


class RateLimiterAndBanGuard:
    """Per-IP sliding-window rate limiter and temporary brute-force auth ban guard."""

    def __init__(self, rpm_limit: int = 60, max_tracked: int = 4096):
        self.rpm_limit = max(5, min(6000, int(rpm_limit or 60)))
        self.max_tracked = max_tracked
        self._lock = threading.Lock()
        self._hits: Dict[str, Deque[float]] = {}
        self._fails: Dict[str, Deque[float]] = {}
        self._banned_until: Dict[str, float] = {}

    def set_rpm_limit(self, rpm_limit: int) -> None:
        with self._lock:
            self.rpm_limit = max(5, min(6000, int(rpm_limit or 60)))

    def _evict_if_needed(self, mapping: Dict[str, Any], now: float) -> None:
        if len(mapping) < self.max_tracked:
            return
        drop_n = max(1, self.max_tracked // 4)
        for k in list(mapping.keys())[:drop_n]:
            mapping.pop(k, None)
        expired_bans = [ip for ip, until in self._banned_until.items() if until <= now]
        for ip in expired_bans:
            self._banned_until.pop(ip, None)

    def check_request_allowed(self, client_ip: str, bucket_key: str = "") -> Tuple[bool, str, int]:
        now = time.time()
        with self._lock:
            ban_until = self._banned_until.get(client_ip, 0.0)
            if ban_until > now:
                return False, "temporarily_banned_auth_failures", int(ban_until - now) + 1
            if ban_until:
                self._banned_until.pop(client_ip, None)

            key = bucket_key or client_ip
            self._evict_if_needed(self._hits, now)
            dq = self._hits.setdefault(key, deque())
            cutoff = now - 60.0
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.rpm_limit:
                retry = max(1, int(60.0 - (now - dq[0])))
                return False, "rate_limit_exceeded", retry
            dq.append(now)
        return True, "ok", 0

    def record_auth_failure(self, client_ip: str) -> bool:
        """Records an authentication failure; returns True if the IP was just temporarily banned."""
        now = time.time()
        with self._lock:
            self._evict_if_needed(self._fails, now)
            dq = self._fails.setdefault(client_ip, deque())
            cutoff = now - AUTH_FAIL_WINDOW_SEC
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= AUTH_FAIL_MAX:
                self._banned_until[client_ip] = now + AUTH_BAN_SEC
                dq.clear()
                return True
        return False

    def clear_failures(self, client_ip: str) -> None:
        with self._lock:
            self._fails.pop(client_ip, None)


class GatewayPKI:
    """Manages self-hosted ECDSA-P256 Root CA, server TLS cert, client cert issuance, and CRL."""

    def __init__(self, pki_dir: Path):
        self.pki_dir = Path(pki_dir)
        self.ca_cert_path = self.pki_dir / "ca.crt"
        self.ca_key_path = self.pki_dir / "ca.key"
        self.server_cert_path = self.pki_dir / "server.crt"
        self.server_key_path = self.pki_dir / "server.key"
        self.meta_path = self.pki_dir / "pki_meta.json"
        self.issued_path = self.pki_dir / "issued_clients.json"
        self.revoked_path = self.pki_dir / "revoked_serials.json"
        self.clients_dir = self.pki_dir / "clients"
        self._lock = threading.RLock()
        self._revoked_serials: Set[str] = set()
        self._issued_clients: List[Dict[str, Any]] = []
        self._meta: Dict[str, Any] = {}
        self.pki_dir.mkdir(parents=True, exist_ok=True)
        harden_private_dir(self.pki_dir)
        self._load_tracking()

    def _load_tracking(self) -> None:
        if self.revoked_path.is_file():
            try:
                raw = json.loads(self.revoked_path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    self._revoked_serials = {str(s).lstrip("0").lower() for s in raw if str(s).strip()}
            except Exception:
                self._revoked_serials = set()
        if self.issued_path.is_file():
            try:
                raw = json.loads(self.issued_path.read_text(encoding="utf-8"))
                if isinstance(raw, list):
                    self._issued_clients = [x for x in raw if isinstance(x, dict)]
            except Exception:
                self._issued_clients = []
        if self.meta_path.is_file():
            try:
                raw = json.loads(self.meta_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict):
                    self._meta = raw
            except Exception:
                self._meta = {}

    def _cert_has_strict_x509_extensions(self, cert_path: Path, *, is_ca: bool = False) -> bool:
        """Checks RFC 5280 extensions required by Python 3.13+ / OpenSSL VERIFY_X509_STRICT."""
        if not HAS_CRYPTOGRAPHY:
            return True
        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            akid = cert.extensions.get_extension_for_class(x509.AuthorityKeyIdentifier).value
            if not akid.key_identifier:
                return False
            ku = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if is_ca:
                return bool(ku.key_cert_sign and ku.crl_sign)
            return bool(ku.digital_signature)
        except Exception:
            return False

    def _issuer_akid(self, ca_cert: Any, ca_key: Any) -> Any:
        try:
            ca_ski = ca_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
            return x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
        except Exception:
            return x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key())

    def ensure_ready(self, extra_hosts: Optional[List[str]] = None) -> Dict[str, Any]:
        """Ensures Root CA and server TLS certificate exist with strict RFC 5280 extensions; refuses plaintext fallback."""
        with self._lock:
            files_exist = (
                self.ca_cert_path.is_file()
                and self.ca_key_path.is_file()
                and self.server_cert_path.is_file()
                and self.server_key_path.is_file()
                and bool(self._meta.get("ca_fingerprint"))
            )
            if files_exist:
                ca_ok = self._cert_has_strict_x509_extensions(self.ca_cert_path, is_ca=True)
                srv_ok = self._cert_has_strict_x509_extensions(self.server_cert_path, is_ca=False)
                if ca_ok and srv_ok:
                    return dict(self._meta)
                if ca_ok and not srv_ok and HAS_CRYPTOGRAPHY:
                    logger.warning("Existing server.crt lacks RFC 5280 SKID/AKID/KeyUsage; re-issuing under existing Root CA.")
                    ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
                    ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
                    hosts = list(extra_hosts or []) + list(self._meta.get("san_ips") or []) + list(self._meta.get("san_dns") or [])
                    srv_fp, dns_names, ips = self._issue_server_cert_locked(ca_cert, ca_key, hosts)
                    self._meta["server_fingerprint"] = srv_fp
                    self._meta["san_dns"] = dns_names
                    self._meta["san_ips"] = [str(ip) for ip in ips]
                    self._meta["rotated_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
                    _atomic_write_json(self.meta_path, self._meta)
                    return dict(self._meta)
                if not ca_ok and HAS_CRYPTOGRAPHY:
                    stamp = int(time.time())
                    logger.warning(
                        "Existing ca.crt lacks RFC 5280 SKID/AKID/KeyUsage required by Python 3.13+ "
                        "VERIFY_X509_STRICT; backing up legacy PKI and generating compliant certificates."
                    )
                    for p in (self.ca_cert_path, self.ca_key_path, self.server_cert_path, self.server_key_path):
                        if p.is_file():
                            try:
                                p.replace(p.with_name(f"{p.name}.legacy.{stamp}.bak"))
                            except OSError:
                                pass
                    for rec in self._issued_clients:
                        rec["legacy_ca"] = True
                    if self._issued_clients:
                        _atomic_write_json(self.issued_path, self._issued_clients)
            if not HAS_CRYPTOGRAPHY:
                raise RuntimeError(
                    "The 'cryptography' package (>=42.0.0) is required for TLS CA/cert generation. "
                    "Refusing to start an unencrypted listener."
                )
            now = _dt.datetime.now(_dt.timezone.utc)
            ca_id = secrets.token_hex(6)
            ca_key = ec.generate_private_key(ec.SECP256R1())
            ca_subject = x509.Name([
                x509.NameAttribute(NameOID.COMMON_NAME, f"CrazyAlchemy Ollama Gateway CA ({ca_id})"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Crazy Alchemy"),
            ])
            ca_ski = x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key())
            ca_aki = x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ca_ski)
            ca_cert = (
                x509.CertificateBuilder()
                .subject_name(ca_subject)
                .issuer_name(ca_subject)
                .public_key(ca_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - _dt.timedelta(minutes=5))
                .not_valid_after(now + _dt.timedelta(days=3650))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True, key_cert_sign=True, crl_sign=True,
                        content_commitment=False, key_encipherment=False, data_encipherment=False,
                        key_agreement=False, encipher_only=False, decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(ca_ski, critical=False)
                .add_extension(ca_aki, critical=False)
                .sign(ca_key, hashes.SHA256())
            )
            ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
            ca_key_pem = ca_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            _atomic_write_bytes(self.ca_cert_path, ca_cert_pem)
            _atomic_write_bytes(self.ca_key_path, ca_key_pem)

            srv_fp, dns_names, ips = self._issue_server_cert_locked(ca_cert, ca_key, extra_hosts)
            self._meta = {
                "ca_id": ca_id,
                "ca_fingerprint": cert_fingerprint_sha256(ca_cert_pem),
                "server_fingerprint": srv_fp,
                "san_dns": dns_names,
                "san_ips": [str(ip) for ip in ips],
                "crypto_mode": "tls-ecdsa-p256",
                "x509_strict_rfc5280": True,
                "created_at": now.isoformat(),
                "rotated_at": now.isoformat(),
            }
            _atomic_write_json(self.meta_path, self._meta)
            harden_private_dir(self.pki_dir)
            return dict(self._meta)

    def _issue_server_cert_locked(
        self, ca_cert: Any, ca_key: Any, extra_hosts: Optional[List[str]] = None
    ) -> Tuple[str, List[str], List[ipaddress._BaseAddress]]:
        now = _dt.datetime.now(_dt.timezone.utc)
        srv_key = ec.generate_private_key(ec.SECP256R1())
        dns_names, ips = _collect_san_entries(extra_hosts)
        san_entries: List[Any] = [x509.DNSName(d) for d in dns_names] + [x509.IPAddress(i) for i in ips]
        srv_ski = x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key())
        srv_aki = self._issuer_akid(ca_cert, ca_key)
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "CrazyAlchemy-Ollama-Gateway")]))
            .issuer_name(ca_cert.subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True, key_cert_sign=False, crl_sign=False,
                    content_commitment=False, key_encipherment=False, data_encipherment=False,
                    key_agreement=False, encipher_only=False, decipher_only=False,
                ),
                critical=True,
            )
            .add_extension(srv_ski, critical=False)
            .add_extension(srv_aki, critical=False)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        srv_cert_pem = srv_cert.public_bytes(serialization.Encoding.PEM)
        srv_key_pem = srv_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        _atomic_write_bytes(self.server_cert_path, srv_cert_pem)
        _atomic_write_bytes(self.server_key_path, srv_key_pem)
        return cert_fingerprint_sha256(srv_cert_pem), dns_names, ips

    def regenerate_server_cert(self, extra_hosts: Optional[List[str]] = None) -> Dict[str, Any]:
        """Re-issues the server TLS cert under the existing Root CA (keeps pinned clients working)."""
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError("The 'cryptography' package is required to regenerate certificates.")
        with self._lock:
            self.ensure_ready(extra_hosts=extra_hosts)
            ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
            srv_fp, dns_names, ips = self._issue_server_cert_locked(ca_cert, ca_key, extra_hosts)
            self._meta["server_fingerprint"] = srv_fp
            self._meta["san_dns"] = dns_names
            self._meta["san_ips"] = [str(ip) for ip in ips]
            self._meta["rotated_at"] = _dt.datetime.now(_dt.timezone.utc).isoformat()
            _atomic_write_json(self.meta_path, self._meta)
            return dict(self._meta)

    def ensure_san_contains(self, host: str) -> None:
        h = str(host or "").strip()
        if not h or h in ("0.0.0.0", "::", "*", "127.0.0.1", "::1", "localhost"):
            return
        with self._lock:
            self.ensure_ready()
            if h in (self._meta.get("san_ips") or []) or h in (self._meta.get("san_dns") or []):
                return
        self.regenerate_server_cert(extra_hosts=[h])

    def issue_client_cert(self, label: str, days: int = 365, export_dir: Optional[Path] = None) -> Dict[str, Any]:
        """Generates an ECDSA-P256 client key + CA-signed CLIENT_AUTH certificate."""
        if not HAS_CRYPTOGRAPHY:
            raise RuntimeError("The 'cryptography' package is required to issue mTLS client certificates.")
        days = max(1, min(825, int(days or 365)))
        cn = _sanitize_cn(label, f"agent-{secrets.token_hex(4)}")
        with self._lock:
            self.ensure_ready()
            ca_cert = x509.load_pem_x509_certificate(self.ca_cert_path.read_bytes())
            ca_key = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
            cli_key = ec.generate_private_key(ec.SECP256R1())
            now = _dt.datetime.now(_dt.timezone.utc)
            serial = x509.random_serial_number()
            serial_hex = format(serial, "x").lstrip("0").lower()
            cli_ski = x509.SubjectKeyIdentifier.from_public_key(cli_key.public_key())
            cli_aki = self._issuer_akid(ca_cert, ca_key)
            cert = (
                x509.CertificateBuilder()
                .subject_name(x509.Name([
                    x509.NameAttribute(NameOID.COMMON_NAME, cn),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Crazy Alchemy AI Agent Client"),
                ]))
                .issuer_name(ca_cert.subject)
                .public_key(cli_key.public_key())
                .serial_number(serial)
                .not_valid_before(now - _dt.timedelta(minutes=5))
                .not_valid_after(now + _dt.timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(
                    x509.KeyUsage(
                        digital_signature=True, key_cert_sign=False, crl_sign=False,
                        content_commitment=False, key_encipherment=False, data_encipherment=False,
                        key_agreement=False, encipher_only=False, decipher_only=False,
                    ),
                    critical=True,
                )
                .add_extension(cli_ski, critical=False)
                .add_extension(cli_aki, critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                .sign(ca_key, hashes.SHA256())
            )
            cert_pem = cert.public_bytes(serialization.Encoding.PEM)
            key_pem = cli_key.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            slug = "".join(ch if ch.isalnum() or ch in "-_" else "_" for ch in cn.lower())[:40]
            out_dir = Path(export_dir) if export_dir is not None else (self.clients_dir / f"{slug}_{serial_hex[:8]}")
            out_dir.mkdir(parents=True, exist_ok=True)
            if export_dir is None:
                harden_private_dir(self.clients_dir)
                harden_private_dir(out_dir)
            cert_file = out_dir / f"{slug}.crt"
            key_file = out_dir / f"{slug}.key"
            ca_file = out_dir / "ca.crt"
            _atomic_write_bytes(cert_file, cert_pem)
            _atomic_write_bytes(key_file, key_pem)
            _atomic_write_bytes(ca_file, self.ca_cert_path.read_bytes())

            rec = {
                "cn": cn,
                "serial_hex": serial_hex,
                "fingerprint": cert_fingerprint_sha256(cert_pem),
                "issued_at": now.isoformat(),
                "expires_at": (now + _dt.timedelta(days=days)).isoformat(),
                "revoked": False,
                "bundle_dir": str(out_dir),
                "cert_path": str(cert_file),
                "key_path": str(key_file),
                "ca_path": str(ca_file),
            }
            self._issued_clients.append(rec)
            _atomic_write_json(self.issued_path, self._issued_clients)
            return dict(rec)

    def revoke_client_serial(self, serial_hex: str) -> bool:
        norm = str(serial_hex or "").lstrip("0").lower().strip()
        if not norm:
            return False
        with self._lock:
            self._revoked_serials.add(norm)
            _atomic_write_json(self.revoked_path, sorted(self._revoked_serials))
            changed = False
            for rec in self._issued_clients:
                if str(rec.get("serial_hex") or "").lstrip("0").lower() == norm:
                    rec["revoked"] = True
                    changed = True
            _atomic_write_json(self.issued_path, self._issued_clients)
            return True if (changed or norm in self._revoked_serials) else False

    def is_serial_revoked(self, serial_hex: Optional[str]) -> bool:
        if not serial_hex:
            return False
        norm = str(serial_hex).lstrip("0").lower().strip()
        with self._lock:
            return norm in self._revoked_serials

    def list_issued_clients(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._issued_clients]

    def get_meta(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._meta)

    def build_server_ssl_context(self, require_mtls: bool = False) -> ssl.SSLContext:
        """
        Builds hardened TLS 1.2+/1.3 SSLContext.
        Raises RuntimeError if server cert/key are missing (never downgrades to plaintext).
        """
        self.ensure_ready()
        if not (self.server_cert_path.is_file() and self.server_key_path.is_file()):
            raise RuntimeError("Server TLS certificate or key missing.")
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        for flag_name in ("OP_NO_COMPRESSION", "OP_NO_SSLv2", "OP_NO_SSLv3", "OP_NO_TLSv1", "OP_NO_TLSv1_1"):
            opt = getattr(ssl, flag_name, 0)
            if opt:
                ctx.options |= opt
        try:
            ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20:!aNULL:!MD5:!RC4:!3DES:!CBC")
        except ssl.SSLError:
            pass
        ctx.load_cert_chain(certfile=str(self.server_cert_path), keyfile=str(self.server_key_path))
        if self.ca_cert_path.is_file():
            ctx.load_verify_locations(cafile=str(self.ca_cert_path))
        ctx.verify_mode = ssl.CERT_REQUIRED if require_mtls else ssl.CERT_NONE
        return ctx

    def verify_peer_certificate_der(self, der_bytes: Optional[bytes]) -> Tuple[bool, str, str, str]:
        """Validates peer cert revocation & EKU; returns (ok, reason, common_name, serial_hex)."""
        if not der_bytes:
            return False, "missing_client_certificate", "", ""
        if not HAS_CRYPTOGRAPHY:
            return False, "cryptography_unavailable", "", ""
        try:
            cert = x509.load_der_x509_certificate(der_bytes)
            serial_hex = format(cert.serial_number, "x").lstrip("0").lower()
            cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
            cn = str(cn_attrs[0].value) if cn_attrs else "unknown-client"
            now = _dt.datetime.now(_dt.timezone.utc)
            nvb = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(tzinfo=_dt.timezone.utc)
            nva = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=_dt.timezone.utc)
            if now < nvb or now > nva:
                return False, "client_cert_expired_or_not_yet_valid", cn, serial_hex
            if self.is_serial_revoked(serial_hex):
                return False, "client_cert_revoked", cn, serial_hex
            try:
                eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
                if ExtendedKeyUsageOID.CLIENT_AUTH not in eku:
                    return False, "client_cert_missing_client_auth_eku", cn, serial_hex
            except x509.ExtensionNotFound:
                pass
            return True, "ok", cn, serial_hex
        except Exception as exc:
            return False, f"invalid_client_cert: {exc}", "", ""


@dataclass
class AuthPrincipal:
    key_id: str
    label: str
    scope: str
    client_ip: str
    client_cn: str = ""
    client_serial: str = ""
    hmac_verified: bool = False
    mtls_verified: bool = False

    def is_admin(self) -> bool:
        return self.scope == "admin"


class TokenStore:
    """Stores scoped API tokens as salted SHA-256 hashes + per-key HMAC secrets."""

    def __init__(self, secrets_dir: Path):
        self.secrets_dir = Path(secrets_dir)
        self.tokens_path = self.secrets_dir / "tokens.json"
        self.bootstrap_path = self.secrets_dir / "bootstrap_tokens.json"
        self._lock = threading.RLock()
        self._tokens: Dict[str, Dict[str, Any]] = {}
        self._replay = ReplayCache()
        self.secrets_dir.mkdir(parents=True, exist_ok=True)
        harden_private_dir(self.secrets_dir)
        self._load()
        self._ensure_bootstrap_tokens()

    def _load(self) -> None:
        if not self.tokens_path.is_file():
            self._tokens = {}
            return
        try:
            raw = json.loads(self.tokens_path.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._tokens = {str(k): v for k, v in raw.items() if isinstance(v, dict)}
        except Exception as exc:
            logger.warning(f"Token store load notice: {exc}")
            self._tokens = {}

    def _save_locked(self) -> None:
        _atomic_write_json(self.tokens_path, self._tokens)

    def _ensure_bootstrap_tokens(self) -> None:
        with self._lock:
            if self._tokens:
                return
            admin_info = self.create_token("default-admin", scope="admin")
            read_info = self.create_token("default-read", scope="read")
            bootstrap = {
                "notice": (
                    "Initial one-time credentials created on first launch. Copy them to your AI agent "
                    "and clear this file via the plugin UI ('Clear Saved Bootstrap Tokens')."
                ),
                "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
                "admin": {
                    "key_id": admin_info["key_id"],
                    "token": admin_info["token"],
                    "hmac_secret_hex": admin_info["hmac_secret_hex"],
                    "scope": "admin",
                },
                "read": {
                    "key_id": read_info["key_id"],
                    "token": read_info["token"],
                    "hmac_secret_hex": read_info["hmac_secret_hex"],
                    "scope": "read",
                },
            }
            _atomic_write_json(self.bootstrap_path, bootstrap)
            harden_private_dir(self.secrets_dir)

    def get_bootstrap_tokens(self) -> Optional[Dict[str, Any]]:
        if not self.bootstrap_path.is_file():
            return None
        try:
            raw = json.loads(self.bootstrap_path.read_text(encoding="utf-8"))
            return raw if isinstance(raw, dict) else None
        except Exception:
            return None

    def clear_bootstrap_tokens(self) -> bool:
        try:
            if self.bootstrap_path.exists():
                self.bootstrap_path.unlink()
            return True
        except OSError:
            return False

    def create_token(self, label: str, scope: str = "read") -> Dict[str, Any]:
        sc = str(scope or "read").strip().lower()
        if sc not in VALID_SCOPES:
            raise ValueError(f"Invalid scope '{scope}'; expected 'read' or 'admin'.")
        clean_label = str(label or f"{sc}-agent").strip()[:64]
        key_id = f"k_{secrets.token_hex(6)}"
        raw_token = f"cagw_{secrets.token_urlsafe(32)}"
        salt_hex = secrets.token_hex(16)
        hmac_secret_hex = secrets.token_hex(32)
        now = time.time()
        entry = {
            "key_id": key_id,
            "label": clean_label,
            "scope": sc,
            "salt_hex": salt_hex,
            "token_hash_hex": _hash_token(salt_hex, raw_token),
            "hmac_secret_hex": hmac_secret_hex,
            "created_at": now,
            "last_used_at": 0.0,
            "revoked": False,
        }
        with self._lock:
            self._tokens[key_id] = entry
            self._save_locked()
        return {
            "key_id": key_id,
            "label": clean_label,
            "scope": sc,
            "token": raw_token,
            "hmac_secret_hex": hmac_secret_hex,
            "created_at": now,
        }

    def rotate_token(self, key_id: str) -> Dict[str, Any]:
        with self._lock:
            entry = self._tokens.get(key_id)
            if not entry:
                raise KeyError(f"Unknown key_id: {key_id}")
            raw_token = f"cagw_{secrets.token_urlsafe(32)}"
            salt_hex = secrets.token_hex(16)
            hmac_secret_hex = secrets.token_hex(32)
            entry["salt_hex"] = salt_hex
            entry["token_hash_hex"] = _hash_token(salt_hex, raw_token)
            entry["hmac_secret_hex"] = hmac_secret_hex
            entry["revoked"] = False
            entry["rotated_at"] = time.time()
            self._save_locked()
            return {
                "key_id": key_id,
                "label": entry["label"],
                "scope": entry["scope"],
                "token": raw_token,
                "hmac_secret_hex": hmac_secret_hex,
            }

    def revoke_token(self, key_id: str) -> bool:
        with self._lock:
            entry = self._tokens.get(key_id)
            if not entry:
                return False
            entry["revoked"] = True
            self._save_locked()
            return True

    def list_tokens_public(self) -> List[Dict[str, Any]]:
        """Returns token metadata WITHOUT hashes or HMAC secrets."""
        with self._lock:
            out = []
            for entry in sorted(self._tokens.values(), key=lambda e: float(e.get("created_at") or 0), reverse=True):
                ts = float(entry.get("created_at") or 0)
                lu = float(entry.get("last_used_at") or 0)
                out.append({
                    "key_id": entry["key_id"],
                    "label": entry["label"],
                    "scope": entry["scope"],
                    "revoked": bool(entry.get("revoked", False)),
                    "created_at_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(ts)) if ts else "—",
                    "last_used_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(lu)) if lu else "Never",
                })
            return out

    def authenticate_request(
        self,
        *,
        headers: Dict[str, str],
        method: str,
        path_with_query: str,
        body_bytes: bytes,
        require_hmac: bool,
        client_ip: str,
        client_cn: str = "",
        client_serial: str = "",
        mtls_verified: bool = False,
    ) -> Tuple[Optional[AuthPrincipal], str]:
        low = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
        auth_hdr = low.get("authorization", "").strip()
        raw_token = ""
        if auth_hdr.lower().startswith("bearer "):
            raw_token = auth_hdr[7:].strip()
        elif low.get("x-ca-token"):
            raw_token = low.get("x-ca-token", "").strip()

        if not raw_token:
            return None, "missing_bearer_token"

        matched_entry: Optional[Dict[str, Any]] = None
        with self._lock:
            # Constant-time scan across all non-revoked entries to avoid early-exit timing oracle.
            for entry in self._tokens.values():
                if entry.get("revoked"):
                    continue
                cand_hash = _hash_token(entry["salt_hex"], raw_token)
                if hmac.compare_digest(cand_hash, entry["token_hash_hex"]):
                    matched_entry = dict(entry)

        if matched_entry is None:
            return None, "invalid_or_revoked_token"

        key_id = matched_entry["key_id"]
        sig_hdr = low.get("x-ca-signature", "").strip()
        hmac_verified = False

        if require_hmac or sig_hdr:
            hdr_kid = low.get("x-ca-key-id", "").strip()
            ts_str = low.get("x-ca-timestamp", "").strip()
            nonce = low.get("x-ca-nonce", "").strip()
            if not (hdr_kid and ts_str and nonce and sig_hdr):
                return None, "missing_hmac_headers"
            if not hmac.compare_digest(hdr_kid, key_id):
                return None, "hmac_key_id_mismatch"
            import math
            try:
                ts_val = float(ts_str)
            except ValueError:
                return None, "invalid_hmac_timestamp"
            if not math.isfinite(ts_val):
                return None, "invalid_hmac_timestamp"
            if abs(time.time() - ts_val) > self._replay.max_age_sec:
                return None, "timestamp_skew"
            expected_sig = sign_hmac_request(
                matched_entry["hmac_secret_hex"],
                method,
                path_with_query,
                body_bytes,
                key_id,
                timestamp=int(ts_val),
                nonce=nonce,
            )["X-CA-Signature"]
            if not hmac.compare_digest(sig_hdr.lower(), expected_sig.lower()):
                return None, "bad_hmac_signature"
            ok_rep, rep_err = self._replay.check_and_record(key_id, ts_val, nonce)
            if not ok_rep:
                return None, rep_err
            hmac_verified = True

        now = time.time()
        with self._lock:
            live = self._tokens.get(key_id)
            if live is not None:
                prev_lu = float(live.get("last_used_at") or 0.0)
                live["last_used_at"] = now
                if now - prev_lu >= 15.0:
                    try:
                        self._save_locked()
                    except OSError as exc:
                        logger.debug(f"Token last_used_at flush skipped: {exc}")

        return (
            AuthPrincipal(
                key_id=key_id,
                label=str(matched_entry.get("label") or key_id),
                scope=str(matched_entry.get("scope") or "read"),
                client_ip=client_ip,
                client_cn=client_cn,
                client_serial=client_serial,
                hmac_verified=hmac_verified,
                mtls_verified=mtls_verified,
            ),
            "ok",
        )


def is_loopback_host(host: str) -> bool:
    h = str(host or "").strip().lower()
    if h in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False
