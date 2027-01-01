"""
Crazy Alchemy - AlchemyMesh™ PKI, Signing, SAS Pairing & Replay Protection

Two honest, non-downgrading security backends:
  1. `mtls-ed25519` (RECOMMENDED, automatic when `cryptography>=42.0.0` is installed):
       - Self-hosted ECDSA-P256 Root CA + server TLS cert + per-client CSR/certs
       - Mutual TLS (`ssl.CERT_REQUIRED`) on all post-enrollment endpoints
       - Detached Ed25519 signatures on every Merkle manifest & relay ticket
  2. `hmac-sha256` (zero-external-dep fallback when `cryptography` is not installed):
       - Uses existing PEM cert/key (or openssl-generated cert if available) for TLS,
         or loopback-only dev envelope when explicitly enabled
       - Per-node 256-bit HMAC-SHA256 request signing + timestamp + nonce replay cache
       - Cluster HMAC-SHA256 manifest signing & relay ticket verification

NEVER invents custom asymmetric crypto or silently downgrades an enrolled node.
"""

from __future__ import annotations

import base64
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
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from backend.fleet.config import harden_private_dir

logger = logging.getLogger("crazyalchemy.fleet.crypto")

CRYPTO_MODE_MTLS = "mtls-ed25519"
CRYPTO_MODE_HMAC = "hmac-sha256"

try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
    HAS_CRYPTOGRAPHY = True
except ImportError:
    x509 = None  # type: ignore
    HAS_CRYPTOGRAPHY = False

# NATO-inspired readable wordlist for WhisperPair™ SAS verification
_SAS_WORDS = (
    "AMBER", "ANVIL", "ATLAS", "BEACON", "BIRCH", "CEDAR", "CIPHER", "COBALT",
    "COMET", "COPPER", "CORAL", "CREST", "DELTA", "DRIFT", "EMBER", "FALCON",
    "FLINT", "FORGE", "FROST", "GLACIER", "GRANITE", "HARBOR", "HAWK", "INDIGO",
    "IRON", "JADE", "KESTREL", "LANTERN", "LARCH", "LOTUS", "MAGNET", "MAPLE",
    "MARBLE", "MINT", "NEBULA", "NORTH", "OAK", "ONYX", "OPAL", "ORBIT",
    "OSPREY", "PEBBLE", "PINE", "PRISM", "PULSE", "QUARTZ", "RAVEN", "REEF",
    "RIDGE", "RIVER", "RUBY", "SABLE", "SHIELD", "SIERRA", "SILVER", "SLATE",
    "SOLAR", "SPARK", "SPIRE", "SPRUCE", "STORM", "SUMMIT", "TALON", "THISTLE",
)


def preferred_crypto_mode() -> str:
    return CRYPTO_MODE_MTLS if HAS_CRYPTOGRAPHY else CRYPTO_MODE_HMAC


def canonical_json_bytes(obj: Any) -> bytes:
    """Deterministic UTF-8 canonical JSON representation for signing and hashing."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def hash_token(token: str) -> str:
    """Salted-less SHA-256 digest of a high-entropy (128-bit+) enrollment token."""
    return hashlib.sha256(str(token or "").strip().encode("utf-8")).hexdigest()


def generate_enroll_token() -> str:
    """Generates a readable, high-entropy enrollment token (128-bit+)."""
    raw = secrets.token_urlsafe(18)
    return f"CA-{raw}"


def derive_sas_code(server_fingerprint: str, token_hash: str, client_material: str) -> str:
    """
    Derives a deterministic WhisperPair™ Short Authentication String (e.g. AMBER-FALCON-42)
    displayed on BOTH Server and Client during enrollment to defeat LAN MITM spoofing.
    """
    material = f"{server_fingerprint}|{token_hash}|{client_material}".encode("utf-8")
    digest = hashlib.sha256(material).digest()
    w1 = _SAS_WORDS[digest[0] % len(_SAS_WORDS)]
    w2 = _SAS_WORDS[digest[1] % len(_SAS_WORDS)]
    num = ((digest[2] << 8) | digest[3]) % 100
    return f"{w1}-{w2}-{num:02d}"


def cert_fingerprint_sha256(pem_bytes: bytes) -> str:
    """Computes SHA-256 fingerprint of a PEM certificate (DER-decoded if valid PEM)."""
    data = pem_bytes.strip()
    if b"-----BEGIN CERTIFICATE-----" in data:
        try:
            der = ssl.PEM_cert_to_DER_cert(data.decode("ascii"))
            return hashlib.sha256(der).hexdigest()
        except Exception:
            pass
    return hashlib.sha256(data).hexdigest()


class ReplayCache:
    """Thread-safe bounded nonce replay cache for HMAC-authenticated requests."""

    def __init__(self, max_age_sec: int = 120, max_entries: int = 8192):
        self.max_age_sec = max_age_sec
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: Dict[str, float] = {}

    def check_and_record(self, node_id: str, ts_val: float, nonce: str) -> Tuple[bool, str]:
        import math
        if not math.isfinite(ts_val):
            return False, "invalid_timestamp"
        now = time.time()
        if abs(now - ts_val) > self.max_age_sec:
            return False, "timestamp_skew"
        clean_nonce = str(nonce or "").strip()
        if len(clean_nonce) < 12 or len(clean_nonce) > 128:
            return False, "invalid_nonce"
        key = f"{node_id}:{clean_nonce}"
        with self._lock:
            if len(self._seen) >= self.max_entries:
                cutoff = now - self.max_age_sec
                self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
                if len(self._seen) >= self.max_entries:
                    oldest = sorted(self._seen.items(), key=lambda kv: kv[1])[: self.max_entries // 4]
                    for ok_k, _ in oldest:
                        self._seen.pop(ok_k, None)
            if key in self._seen:
                return False, "replayed_nonce"
            self._seen[key] = now
        return True, "ok"


def sign_hmac_request(
    node_secret_hex: str,
    method: str,
    path: str,
    body_bytes: bytes,
    node_id: str,
    timestamp: Optional[int] = None,
    nonce: Optional[str] = None,
) -> Dict[str, str]:
    """Produces replay-protected HMAC-SHA256 authentication headers."""
    ts = int(timestamp if timestamp is not None else time.time())
    nc = nonce or secrets.token_hex(16)
    body_hash = hashlib.sha256(body_bytes or b"").hexdigest()
    msg = f"{method.upper()}\n{path}\n{ts}\n{nc}\n{node_id}\n{body_hash}".encode("utf-8")
    sig = hmac.new(bytes.fromhex(node_secret_hex), msg, hashlib.sha256).hexdigest()
    return {
        "X-Fleet-Node-Id": node_id,
        "X-Fleet-Timestamp": str(ts),
        "X-Fleet-Nonce": nc,
        "X-Fleet-Signature": sig,
    }


def verify_hmac_request(
    node_secret_hex: str,
    method: str,
    path: str,
    body_bytes: bytes,
    headers: Dict[str, str],
    replay_cache: Optional[ReplayCache] = None,
) -> Tuple[bool, str]:
    node_id = headers.get("x-fleet-node-id", "")
    ts_str = headers.get("x-fleet-timestamp", "")
    nonce = headers.get("x-fleet-nonce", "")
    got_sig = headers.get("x-fleet-signature", "")
    if not (node_id and ts_str and nonce and got_sig):
        return False, "missing_auth_headers"
    import math
    try:
        ts_val = float(ts_str)
    except ValueError:
        return False, "invalid_timestamp"
    if not math.isfinite(ts_val):
        return False, "invalid_timestamp"
    if abs(time.time() - ts_val) > (replay_cache.max_age_sec if replay_cache is not None else 120):
        return False, "timestamp_skew"
    expected = sign_hmac_request(
        node_secret_hex, method, path, body_bytes, node_id, timestamp=int(ts_val), nonce=nonce
    )["X-Fleet-Signature"]
    if not hmac.compare_digest(got_sig.lower(), expected.lower()):
        return False, "bad_signature"
    if replay_cache is not None:
        ok, err = replay_cache.check_and_record(node_id, ts_val, nonce)
        if not ok:
            return False, err
    return True, "ok"


def _local_san_ips() -> List[ipaddress._BaseAddress]:
    ips: List[ipaddress._BaseAddress] = [
        ipaddress.ip_address("127.0.0.1"),
        ipaddress.ip_address("::1"),
    ]
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ip_s = info[4][0].split("%", 1)[0]
            try:
                obj = ipaddress.ip_address(ip_s)
                if obj not in ips:
                    ips.append(obj)
            except ValueError:
                pass
    except OSError:
        pass
    return ips


def _write_private_file(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_bytes(data)
    os.replace(tmp, path)
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def _try_generate_openssl_server_cert(pki_dir: Path, common_name: str) -> bool:
    """Attempts ECDSA-P256 self-signed server cert generation if OpenSSL CLI is on PATH."""
    openssl = shutil.which("openssl")
    if not openssl:
        return False
    cert_p = pki_dir / "server.crt"
    key_p = pki_dir / "server.key"
    try:
        res = subprocess.run(
            [
                openssl, "req", "-x509", "-newkey", "ec",
                "-pkeyopt", "ec_paramgen_curve:prime256v1",
                "-nodes", "-days", "825",
                "-subj", f"/CN={common_name}",
                "-keyout", str(key_p), "-out", str(cert_p),
            ],
            capture_output=True, timeout=15,
            creationflags=0x08000000 if os.name == "nt" else 0,
        )
        return res.returncode == 0 and cert_p.is_file() and key_p.is_file()
    except Exception as exc:
        logger.debug(f"OpenSSL CLI cert generation notice: {exc}")
        return False


def ensure_server_pki(pki_dir: Path, server_name: str = "CrazyAlchemy-FleetHub") -> Dict[str, Any]:
    """
    Initializes or loads Server identity, CA certificate, signing keys, and TLS certs.
    Returns metadata dictionary describing active mode, fingerprints, and file paths.
    """
    pki_dir = Path(pki_dir)
    pki_dir.mkdir(parents=True, exist_ok=True)
    harden_private_dir(pki_dir)

    meta_path = pki_dir / "server_pki_meta.json"
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            if isinstance(meta, dict) and meta.get("server_id") and meta.get("crypto_mode"):
                # Never silently downgrade an existing mTLS PKI if cryptography is missing
                if meta["crypto_mode"] == CRYPTO_MODE_MTLS and not HAS_CRYPTOGRAPHY:
                    raise RuntimeError(
                        "Existing server PKI uses mtls-ed25519, which requires 'cryptography>=42.0.0'. "
                        "Refusing to silently downgrade security mode."
                    )
                return meta
        except RuntimeError:
            raise
        except Exception as exc:
            logger.debug(f"Server PKI meta reload notice: {exc}")

    server_id = f"srv-{secrets.token_hex(8)}"
    cluster_hmac_key = secrets.token_hex(32)
    _write_private_file(pki_dir / "cluster_hmac.key", cluster_hmac_key.encode("ascii"))

    if HAS_CRYPTOGRAPHY:
        now = _dt.datetime.now(_dt.timezone.utc)
        # 1. Root CA (ECDSA P-256, 10y)
        ca_key = ec.generate_private_key(ec.SECP256R1())
        ca_subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, f"CrazyAlchemy Root CA ({server_id})"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Crazy Alchemy AlchemyMesh"),
        ])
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
            .sign(ca_key, hashes.SHA256())
        )
        ca_cert_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
        ca_key_pem = ca_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        _write_private_file(pki_dir / "ca.crt", ca_cert_pem)
        _write_private_file(pki_dir / "ca.key", ca_key_pem)

        # 2. Server TLS cert signed by Root CA (825d)
        srv_key = ec.generate_private_key(ec.SECP256R1())
        san_entries: List[x509.GeneralName] = [
            x509.DNSName("localhost"),
            x509.DNSName(socket.gethostname() or "crazyalchemy-server"),
        ]
        for ip_obj in _local_san_ips():
            san_entries.append(x509.IPAddress(ip_obj))
        srv_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, server_name[:64])]))
            .issuer_name(ca_subject)
            .public_key(srv_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - _dt.timedelta(minutes=5))
            .not_valid_after(now + _dt.timedelta(days=825))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(ca_key, hashes.SHA256())
        )
        srv_cert_pem = srv_cert.public_bytes(serialization.Encoding.PEM)
        srv_key_pem = srv_key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
        _write_private_file(pki_dir / "server.crt", srv_cert_pem)
        _write_private_file(pki_dir / "server.key", srv_key_pem)

        # 3. Ed25519 manifest & swarm-ticket signing key
        ed_priv = ed25519.Ed25519PrivateKey.generate()
        ed_priv_raw = ed_priv.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
        )
        ed_pub_raw = ed_priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        _write_private_file(pki_dir / "manifest_ed25519.key", ed_priv_raw)
        _write_private_file(pki_dir / "manifest_ed25519.pub", ed_pub_raw)

        ca_fp = cert_fingerprint_sha256(ca_cert_pem)
        meta = {
            "server_id": server_id,
            "server_name": server_name,
            "crypto_mode": CRYPTO_MODE_MTLS,
            "tls_enabled": True,
            "ca_fingerprint": ca_fp,
            "ed25519_pub_b64": base64.b64encode(ed_pub_raw).decode("ascii"),
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        }
    else:
        tls_ok = (pki_dir / "server.crt").is_file() and (pki_dir / "server.key").is_file()
        if not tls_ok:
            tls_ok = _try_generate_openssl_server_cert(pki_dir, server_name[:64])
        if tls_ok:
            ca_fp = cert_fingerprint_sha256((pki_dir / "server.crt").read_bytes())
        else:
            ca_fp = hashlib.sha256(bytes.fromhex(cluster_hmac_key)).hexdigest()
            logger.warning(
                "cryptography package not installed and openssl CLI unavailable — "
                "TLS disabled until 'pip install cryptography>=42.0.0'. "
                "Server will restrict HMAC-authenticated envelope strictly to loopback unless overridden."
            )
        meta = {
            "server_id": server_id,
            "server_name": server_name,
            "crypto_mode": CRYPTO_MODE_HMAC,
            "tls_enabled": bool(tls_ok),
            "ca_fingerprint": ca_fp,
            "ed25519_pub_b64": "",
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        }

    _write_private_file(meta_path, json.dumps(meta, indent=2).encode("utf-8"))
    return meta


def generate_client_key_and_csr(node_name: str) -> Tuple[Optional[bytes], Optional[bytes]]:
    """Generates a client ECDSA-P256 private key and CSR locally (key never leaves client)."""
    if not HAS_CRYPTOGRAPHY:
        return None, None
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node_name[:64])]))
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    csr_pem = csr.public_bytes(serialization.Encoding.PEM)
    return key_pem, csr_pem


def sign_client_csr(pki_dir: Path, csr_pem: bytes, node_id: str, days: int = 365) -> Tuple[bytes, str]:
    """Signs a client CSR with the Server Root CA, embedding node_id in Subject CN."""
    if not HAS_CRYPTOGRAPHY:
        raise RuntimeError("cryptography package required for X.509 CSR signing")
    ca_cert = x509.load_pem_x509_certificate((Path(pki_dir) / "ca.crt").read_bytes())
    ca_key = serialization.load_pem_private_key((Path(pki_dir) / "ca.key").read_bytes(), password=None)
    csr = x509.load_pem_x509_csr(csr_pem)
    if not csr.is_signature_valid:
        raise ValueError("Invalid CSR signature")
    now = _dt.datetime.now(_dt.timezone.utc)
    serial = x509.random_serial_number()
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, node_id),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Crazy Alchemy Client"),
        ]))
        .issuer_name(ca_cert.subject)
        .public_key(csr.public_key())
        .serial_number(serial)
        .not_valid_before(now - _dt.timedelta(minutes=5))
        .not_valid_after(now + _dt.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.PEM), format(serial, "x")


def sign_manifest(pki_dir: Path, manifest_core: Dict[str, Any]) -> Dict[str, Any]:
    """Returns detached signature block for a Merkle manifest (Ed25519 or HMAC-SHA256)."""
    payload = canonical_json_bytes(manifest_core)
    meta = json.loads((Path(pki_dir) / "server_pki_meta.json").read_text(encoding="utf-8"))
    if meta.get("crypto_mode") == CRYPTO_MODE_MTLS and HAS_CRYPTOGRAPHY:
        raw_key = (Path(pki_dir) / "manifest_ed25519.key").read_bytes()
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(raw_key)
        sig = priv.sign(payload)
        return {"alg": "ed25519", "sig_b64": base64.b64encode(sig).decode("ascii")}
    hmac_key_hex = (Path(pki_dir) / "cluster_hmac.key").read_text(encoding="ascii").strip()
    sig = hmac.new(bytes.fromhex(hmac_key_hex), payload, hashlib.sha256).hexdigest()
    return {"alg": "hmac-sha256", "sig_hex": sig}


def verify_manifest_signature(
    manifest_core: Dict[str, Any],
    sig_block: Dict[str, Any],
    *,
    ed25519_pub_b64: str = "",
    cluster_hmac_key_hex: str = "",
    expected_mode: str = "",
) -> bool:
    """Verifies detached signature on a Merkle manifest (refuses algorithm downgrade)."""
    if not isinstance(sig_block, dict):
        return False
    alg = str(sig_block.get("alg") or "")
    if expected_mode == CRYPTO_MODE_MTLS and alg != "ed25519":
        return False
    payload = canonical_json_bytes(manifest_core)
    if alg == "ed25519":
        if not HAS_CRYPTOGRAPHY or not ed25519_pub_b64:
            return False
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(ed25519_pub_b64))
            pub.verify(base64.b64decode(sig_block["sig_b64"]), payload)
            return True
        except Exception:
            return False
    if alg == "hmac-sha256":
        if not cluster_hmac_key_hex:
            return False
        got = str(sig_block.get("sig_hex") or "")
        exp = hmac.new(bytes.fromhex(cluster_hmac_key_hex), payload, hashlib.sha256).hexdigest()
        return hmac.compare_digest(got.lower(), exp.lower())
    return False


def build_server_ssl_context(pki_dir: Path, require_client_cert: bool = False) -> Optional[ssl.SSLContext]:
    """Builds TLS 1.2+/1.3 SSLContext for the FleetServerHub (or None if TLS cert absent)."""
    pki_dir = Path(pki_dir)
    srv_cert = pki_dir / "server.crt"
    srv_key = pki_dir / "server.key"
    if not (srv_cert.is_file() and srv_key.is_file()):
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(certfile=str(srv_cert), keyfile=str(srv_key))
    ca_cert = pki_dir / "ca.crt"
    if ca_cert.is_file():
        ctx.load_verify_locations(cafile=str(ca_cert))
        # Use CERT_OPTIONAL at socket layer so /enroll accepts new clients while
        # authenticated endpoints enforce client cert presence + serial CRL check.
        ctx.verify_mode = ssl.CERT_REQUIRED if require_client_cert else ssl.CERT_OPTIONAL
    else:
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def build_client_ssl_context(
    ca_cert_path: Optional[Path] = None,
    client_cert_path: Optional[Path] = None,
    client_key_path: Optional[Path] = None,
    insecure_enroll_only: bool = False,
) -> ssl.SSLContext:
    """Builds TLS client context verifying against pinned Server CA (or enroll-only TOFU)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = False
    if insecure_enroll_only or not (ca_cert_path and Path(ca_cert_path).is_file()):
        ctx.verify_mode = ssl.CERT_NONE
    else:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.load_verify_locations(cafile=str(ca_cert_path))
    if client_cert_path and client_key_path and Path(client_cert_path).is_file() and Path(client_key_path).is_file():
        ctx.load_cert_chain(certfile=str(client_cert_path), keyfile=str(client_key_path))
    return ctx


def extract_peer_cert_info(ssl_sock) -> Tuple[Optional[str], Optional[str]]:
    """Returns (common_name, serial_hex) from an authenticated mTLS peer cert."""
    if ssl_sock is None or not hasattr(ssl_sock, "getpeercert"):
        return None, None
    try:
        cert = ssl_sock.getpeercert()
        if not cert:
            return None, None
        cn = None
        for rdn in cert.get("subject", ()):
            for attr, val in rdn:
                if attr == "commonName":
                    cn = str(val)
                    break
        serial_hex = str(cert.get("serialNumber", "")).lstrip("0").lower() or None
        return cn, serial_hex
    except Exception:
        return None, None


def extract_peer_cert_serial_from_der(der_bytes: Optional[bytes]) -> Optional[str]:
    if not der_bytes or not HAS_CRYPTOGRAPHY:
        return None
    try:
        cert = x509.load_der_x509_certificate(der_bytes)
        return format(cert.serial_number, "x")
    except Exception:
        return None


def make_relay_ticket(
    pki_dir: Path,
    artifact_domain: str,
    root_hash: str,
    peer_host: str,
    peer_port: int,
    ttl_sec: int = 300,
) -> Dict[str, Any]:
    """Issues a short-lived signed LanRelay™ swarm ticket authorizing peer chunk fetching."""
    core = {
        "domain": artifact_domain,
        "root_hash": root_hash,
        "peer_host": peer_host,
        "peer_port": int(peer_port),
        "expires_at": int(time.time()) + max(30, int(ttl_sec)),
    }
    sig = sign_manifest(pki_dir, core)
    return {"ticket": core, "sig": sig}


def verify_relay_ticket(
    ticket_bundle: Dict[str, Any],
    *,
    ed25519_pub_b64: str = "",
    cluster_hmac_key_hex: str = "",
    expected_mode: str = "",
) -> Tuple[bool, str]:
    if not isinstance(ticket_bundle, dict):
        return False, "invalid_ticket"
    core = ticket_bundle.get("ticket")
    sig = ticket_bundle.get("sig")
    if not isinstance(core, dict) or not isinstance(sig, dict):
        return False, "malformed_ticket"
    if time.time() > float(core.get("expires_at", 0)):
        return False, "ticket_expired"
    if not verify_manifest_signature(
        core, sig,
        ed25519_pub_b64=ed25519_pub_b64,
        cluster_hmac_key_hex=cluster_hmac_key_hex,
        expected_mode=expected_mode,
    ):
        return False, "bad_ticket_signature"
    return True, "ok"
