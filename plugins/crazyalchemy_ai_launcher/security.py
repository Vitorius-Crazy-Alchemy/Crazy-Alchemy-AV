"""
Security helpers for the CrazyAlchemyAI Swarm Launcher plugin:
  - Windows current-user ACL hardening & DPAPI secret protection for pasted keys/tokens/HMAC
  - SHA-256 pinning & verification for ca.crt (DER or PEM), Bearer tokens, and folder files
  - Flexible parser supporting JSON dicts, `sha256  path` lines, or `path: sha256` lines
"""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_IGNORED_DIRS = {"__pycache__", "workspace", ".git", ".venv", "venv"}
_IGNORED_FILES = {"ca_config.json", "thumbs.db", ".ds_store"}


def harden_private_dir(path: Path) -> None:
    path = Path(path)
    path.mkdir(parents=True, exist_ok=True)
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        return
    try:
        user = os.environ.get("USERNAME") or ""
        if not user:
            return
        domain = os.environ.get("USERDOMAIN") or ""
        principal = f"{domain}\\{user}" if domain else user
        subprocess.run(
            ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(OI)(CI)F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except Exception:
        pass


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", ctypes.c_uint32), ("pbData", ctypes.POINTER(ctypes.c_char))]


def _dpapi_protect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob = _DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "CrazyAlchemyAI", None, None, None, 0, ctypes.byref(out_blob)):
        raise OSError("DPAPI CryptProtectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(data: bytes) -> bytes:
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_blob = _DATA_BLOB(len(data), ctypes.cast(ctypes.create_string_buffer(data, len(data)), ctypes.POINTER(ctypes.c_char)))
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
        raise OSError("DPAPI CryptUnprotectData failed")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def save_secrets(path: Path, secrets_dict: Dict[str, str]) -> str:
    """Stores pasted tokens/HMAC secrets using Windows DPAPI (or chmod 0600 fallback)."""
    p = Path(path)
    harden_private_dir(p.parent)
    raw = json.dumps(secrets_dict, ensure_ascii=False).encode("utf-8")
    mode = "acl_json"
    if sys.platform == "win32":
        try:
            blob = _dpapi_protect(raw)
            payload = json.dumps({"scheme": "dpapi", "blob_b64": base64.b64encode(blob).decode("ascii")}).encode("utf-8")
            mode = "dpapi"
        except Exception:
            payload = raw
    else:
        payload = raw
    tmp = p.with_suffix(".tmp")
    tmp.write_bytes(payload)
    if sys.platform != "win32":
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
    os.replace(tmp, p)
    return mode


def load_secrets(path: Path) -> Tuple[Dict[str, str], str]:
    p = Path(path)
    if not p.is_file():
        return {}, "none"
    try:
        raw = p.read_bytes()
        obj = json.loads(raw.decode("utf-8"))
        if isinstance(obj, dict) and obj.get("scheme") == "dpapi" and obj.get("blob_b64"):
            dec = _dpapi_unprotect(base64.b64decode(obj["blob_b64"]))
            data = json.loads(dec.decode("utf-8"))
            return ({str(k): str(v) for k, v in data.items()} if isinstance(data, dict) else {}), "dpapi"
        if isinstance(obj, dict):
            return {str(k): str(v) for k, v in obj.items() if k != "scheme"}, "acl_json"
    except Exception:
        return {}, "error"
    return {}, "none"


def normalize_bearer_token(raw: str) -> str:
    """Strips whitespace, accidental JSON quotes/trailing commas, and a leading 'Bearer ' prefix."""
    s = str(raw or "").strip()
    if s.endswith(","):
        s = s[:-1].strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
        s = s[1:-1].strip()
    if s.lower().startswith("bearer "):
        s = s[7:].strip()
        if len(s) >= 2 and s[0] == s[-1] and s[0] in ('"', "'"):
            s = s[1:-1].strip()
    return s


def validate_bearer_token_format(label: str, raw: str) -> Tuple[bool, bool, str]:
    """
    Checks pasted Bearer token shape without revealing secret content.
    Returns (ok, is_warning, message).
    """
    tok = normalize_bearer_token(raw)
    if not tok:
        return True, False, f"{label} not set."
    if any(ch.isspace() for ch in tok) or '"' in tok or "'" in tok:
        return False, False, f"{label} contains whitespace or quotes — paste only the single raw token."
    if tok.startswith("k_"):
        return False, False, (
            f"{label} looks like a Key ID ('k_...'), not a Bearer token ('cagw_...'). "
            "Paste the 'token' field, not 'key_id'."
        )
    if not tok.startswith("cagw_"):
        return True, True, (
            f"{label} does not start with 'cagw_' — verify you pasted the Bearer token "
            "(not the Key ID or HMAC secret)."
        )
    if len(tok) < 20:
        return False, False, f"{label} appears truncated (too short for a gateway Bearer token)."
    return True, False, f"{label} format OK (len={len(tok)})."


def build_pinned_ssl_context(ca_path: str = "", expected_ca_sha256: str = "") -> Tuple[Optional[ssl.SSLContext], str]:
    """Builds a TLS 1.2+ SSLContext and verifies the optional CA SHA-256 pin."""
    ok_pin, pin_msg = verify_ca_pin(ca_path, expected_ca_sha256)
    if not ok_pin:
        return None, pin_msg
    key_path = str(ca_path or "").strip()
    try:
        if key_path and Path(key_path).is_file():
            ctx = ssl.create_default_context(cafile=key_path)
        else:
            ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        return ctx, "OK"
    except Exception as exc:
        return None, f"TLS context error: {exc}"


def probe_gateway_endpoint(
    gateway_url: str,
    path: str,
    *,
    bearer_token: str,
    ssl_ctx: ssl.SSLContext,
    hmac_key_id: str = "",
    hmac_secret_hex: str = "",
    timeout_s: float = 8.0,
) -> Tuple[int, Dict[str, Any]]:
    """
    Performs a single authenticated GET probe against the gateway without logging secrets.
    Returns (http_status, json_dict). http_status==0 indicates transport/TLS failure.
    """
    tok = normalize_bearer_token(bearer_token)
    headers: Dict[str, str] = {
        "Accept": "application/json",
        "Authorization": f"Bearer {tok}",
    }
    if hmac_key_id and hmac_secret_hex:
        ts = int(time.time())
        nonce = secrets.token_hex(16)
        bh = hashlib.sha256(b"").hexdigest()
        msg = f"GET\n{path}\n{ts}\n{nonce}\n{hmac_key_id}\n{bh}".encode("utf-8")
        sig = hmac.new(bytes.fromhex(hmac_secret_hex), msg, hashlib.sha256).hexdigest()
        headers.update({
            "X-CA-Key-Id": hmac_key_id,
            "X-CA-Timestamp": str(ts),
            "X-CA-Nonce": nonce,
            "X-CA-Signature": sig,
        })
    url = str(gateway_url or "").rstrip("/") + path
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, context=ssl_ctx, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(raw)
                return int(resp.status), (data if isinstance(data, dict) else {"data": data})
            except Exception:
                return int(resp.status), {"raw": raw[:300]}
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(raw)
            out = data if isinstance(data, dict) else {"error": str(data)[:240]}
        except Exception:
            out = {"error": raw[:240]}
        if exc.headers and exc.headers.get("Retry-After"):
            out.setdefault("retry_after_sec", exc.headers.get("Retry-After"))
        return int(exc.code), out
    except Exception as exc:
        return 0, {"error": f"{type(exc).__name__}: {exc}"}


def normalize_sha256(raw: str) -> str:
    s = str(raw or "").strip().lower().replace(":", "").replace(" ", "").replace("-", "")
    if s.startswith("sha256"):
        s = s[6:].lstrip(":=")
    return s


def is_valid_sha256(raw: str) -> bool:
    return bool(_HEX64_RE.match(normalize_sha256(raw)))


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest().lower()


def compute_cert_fingerprints(ca_path: Path) -> Tuple[str, str]:
    """Returns (der_sha256, pem_sha256) matching Crazy Alchemy gateway's DER fingerprint."""
    data = Path(ca_path).read_bytes()
    pem_sha = hashlib.sha256(data).hexdigest().lower()
    der_sha = ""
    try:
        der = ssl.PEM_cert_to_DER_cert(data.decode("ascii", errors="ignore"))
        der_sha = hashlib.sha256(der).hexdigest().lower()
    except Exception:
        der_sha = ""
    return der_sha, pem_sha


def verify_ca_pin(ca_path: str, expected_sha256: str) -> Tuple[bool, str]:
    exp = normalize_sha256(expected_sha256)
    if not exp:
        return True, "CA SHA-256 pin not set (optional)."
    if not _HEX64_RE.match(exp):
        return False, "Expected CA SHA-256 pin must be 64 hex characters."
    p = Path(ca_path or "")
    if not p.is_file():
        return False, f"CA cert file not found: {ca_path!r}"
    der_sha, pem_sha = compute_cert_fingerprints(p)
    if hmac.compare_digest(pem_sha, exp) or (der_sha and hmac.compare_digest(der_sha, exp)):
        return True, f"CA cert SHA-256 verified ({(der_sha or pem_sha)[:16]}...)."
    return False, f"CA cert SHA-256 MISMATCH (expected {exp[:12]}..., got {(der_sha or pem_sha)[:12]}...)."


def verify_secret_sha256(label: str, secret_val: str, expected_sha256: str) -> Tuple[bool, str]:
    exp = normalize_sha256(expected_sha256)
    if not exp:
        return True, f"{label} hash pin not set (optional)."
    if not _HEX64_RE.match(exp):
        return False, f"{label} expected SHA-256 must be 64 hex characters."
    if not secret_val:
        return False, f"{label} hash pin is set, but no {label} value was pasted."
    actual = hashlib.sha256(secret_val.encode("utf-8")).hexdigest().lower()
    if hmac.compare_digest(actual, exp):
        return True, f"{label} SHA-256 matches pasted token ({actual[:12]}...)."
    return False, f"{label} SHA-256 MISMATCH against pasted token (expected {exp[:12]}..., got {actual[:12]}...)."


def compute_folder_hashes(folder: Path) -> Dict[str, str]:
    """Deterministically hashes CrazyAlchemyAI code & config template files."""
    base = Path(folder).resolve()
    hashes: Dict[str, str] = {}
    for root, dirs, files in os.walk(base):
        dirs[:] = [d for d in sorted(dirs) if d.lower() not in _IGNORED_DIRS]
        for fname in sorted(files):
            low = fname.lower()
            if low in _IGNORED_FILES or low.endswith((".pyc", ".pyo", ".log", ".tmp")):
                continue
            fp = Path(root) / fname
            if not fp.is_file():
                continue
            rel = fp.resolve().relative_to(base).as_posix()
            if low.endswith((".py", ".bat", ".json", ".md")) and fp.stat().st_size <= 2 * 1024 * 1024:
                hashes[rel] = compute_file_sha256(fp)
    return hashes


def parse_expected_hashes(text: str) -> Tuple[Dict[str, str], str]:
    """Accepts JSON object, `sha256  path`, or `path: sha256` lines."""
    raw = str(text or "").strip()
    if not raw:
        return {}, ""
    if raw.startswith("{"):
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {}, f"Invalid JSON hash map: {exc}"
        if not isinstance(obj, dict):
            return {}, "Hash JSON must be an object mapping relative paths to SHA-256 hex."
        out: Dict[str, str] = {}
        for k, v in obj.items():
            h = normalize_sha256(str(v))
            rel = str(k).replace("\\", "/").strip().lstrip("./")
            if not rel or ".." in rel.split("/"):
                return {}, f"Invalid relative path in hash map: {k!r}"
            if not _HEX64_RE.match(h):
                return {}, f"Invalid SHA-256 hash for '{rel}'."
            out[rel] = h
        return out, ""

    out = {}
    for idx, line in enumerate(raw.splitlines(), start=1):
        ln = line.strip()
        if not ln or ln.startswith("#"):
            continue
        parts = ln.split(None, 1)
        if len(parts) == 2 and _HEX64_RE.match(normalize_sha256(parts[0])):
            h = normalize_sha256(parts[0])
            rel = parts[1].strip().lstrip("*").replace("\\", "/").lstrip("./")
        elif ":" in ln:
            rel_raw, h_raw = ln.rsplit(":", 1)
            rel = rel_raw.strip().replace("\\", "/").lstrip("./")
            h = normalize_sha256(h_raw)
            if not _HEX64_RE.match(h):
                return {}, f"Line {idx}: invalid SHA-256 hash."
        else:
            return {}, f"Line {idx}: expected '<sha256> <path>' or '<path>: <sha256>'."
        if not rel or ".." in rel.split("/"):
            return {}, f"Line {idx}: unsafe relative path '{rel}'."
        out[rel] = h
    return out, ""


def format_hashes_text(hashes: Dict[str, str]) -> str:
    if not hashes:
        return ""
    return json.dumps({k: hashes[k] for k in sorted(hashes.keys())}, indent=2)


def verify_folder_hashes(folder: Path, expected: Dict[str, str]) -> Tuple[bool, List[str]]:
    """Checks pinned SHA-256 hashes and reports missing, modified, or unexpected .py files."""
    if not expected:
        return True, ["No folder hash baseline pinned yet."]
    base = Path(folder).resolve()
    actual = compute_folder_hashes(base)
    issues: List[str] = []
    for rel, exp_h in sorted(expected.items()):
        norm_rel = rel.replace("\\", "/").lstrip("./")
        norm_exp = normalize_sha256(exp_h)
        act_h = actual.get(norm_rel)
        if act_h is None:
            issues.append(f"MISSING: {norm_rel}")
        elif not hmac.compare_digest(act_h, norm_exp):
            issues.append(f"MODIFIED: {norm_rel} (expected {norm_exp[:10]}..., got {act_h[:10]}...)")
    for rel in sorted(actual.keys()):
        if rel not in expected and rel.lower().endswith(".py"):
            issues.append(f"UNPINNED_SCRIPT: {rel}")
    return (len(issues) == 0), (issues or [f"Verified {len(expected)} pinned files (SHA-256 OK)."])


def is_loopback_url(url: str) -> bool:
    try:
        parsed = urllib.parse.urlparse(str(url or "").strip())
        host = (parsed.hostname or "").lower()
        if host == "localhost":
            return True
        return ipaddress.ip_address(host).is_loopback
    except Exception:
        return False


def validate_gateway_url(url: str, *, require_https: bool = True) -> Tuple[bool, str]:
    raw = str(url or "").strip()
    if not raw:
        return False, "Gateway URL cannot be empty."
    try:
        parsed = urllib.parse.urlparse(raw)
    except Exception:
        return False, "Invalid gateway URL syntax."
    if require_https and parsed.scheme != "https":
        return False, "Gateway URL must use https:// (TLS required)."
    if parsed.scheme not in ("https", "http"):
        return False, "Gateway URL must use https:// or http://."
    if not parsed.hostname:
        return False, "Gateway URL is missing a hostname."
    if parsed.username or parsed.password:
        return False, "Do not embed credentials inside the Gateway URL."
    return True, "OK"
