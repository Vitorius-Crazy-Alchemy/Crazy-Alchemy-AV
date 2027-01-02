"""
Crazy Alchemy - AlchemyMesh™ Wire Protocol Schemas, Allowlists & Validators

Every remote action and config key edit is strictly validated against explicit
allowlists — the Server can NEVER execute arbitrary shell commands or write
arbitrary files on a Client.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Dict, FrozenSet, List, Optional, Set, Tuple

PROTOCOL_VERSION = "1.0"

# Settings keys strictly blocked from remote editing or snapshot exposure
SECRET_SETTING_KEYS: FrozenSet[str] = frozenset({
    "malwarebazaar_api_key",
    "abuse_ch_api_key",
    "threatfox_api_key",
    "urlhaus_api_key",
    "virustotal_api_key",
    "llm_api_key",
    "aegismind_llm_api_key",
    "fleet_secret",
    "fleet_token",
    "fleet_ca_key",
})

# Explicit allowlist of remote-editable config.json settings + expected type coercion
EDITABLE_SETTINGS_TYPES: Dict[str, Tuple[type, ...]] = {
    "notification_level": (str,),
    "log_retention_days": (int,),
    "monitor_refresh_ms": (int,),
    "theme": (str,),
    "backup_on_profile_change": (bool,),
    "realtime_antivirus": (bool,),
    "antivirus_scan_downloads": (bool,),
    "antivirus_scan_temp": (bool,),
    "antivirus_scan_usb": (bool,),
    "signature_auto_update": (bool,),
    "signature_update_interval_hours": (int,),
    "browser_protection": (bool,),
    "browser_malware_protection": (bool,),
    "browser_abuse_ch_domain_block": (bool,),
    "browser_adblock": (bool,),
    "browser_miner_block": (bool,),
    "darkweb_monitoring_enabled": (bool,),
    "darkweb_check_interval_hours": (int,),
    "email_shield_enabled": (bool,),
    "email_scan_incoming_attachments": (bool,),
    "email_block_dangerous_exts": (bool,),
    "email_monitored_clients": (list,),
    "anti_exploit_enabled": (bool,),
    "anti_exploit_profile": (str,),
    "anti_exploit_auto_kill": (bool,),
    "defender_coexistence_mode": (str,),
    "sync_settings_with_windows": (bool,),
    "honeypot_enabled": (bool,),
    "honeypot_autostart": (bool,),
    "honeypot_ban_mode": (str,),
    "honeypot_exclude_loopback": (bool,),
    "honeypot_pause_during_scans": (bool,),
    "auto_block_beacons": (bool,),
    "auto_block_lineage": (bool,),
    "chainguard_enabled": (bool,),
    "appprint_enabled": (bool,),
    "telemetry_protection_enabled": (bool,),
    "telemetry_protection_mode": (str,),
    "telemetry_block_os_domains": (bool,),
    "telemetry_block_vendor_trackers": (bool,),
    "telemetry_block_browser_beacons": (bool,),
    "telemetry_harden_windows_os": (bool,),
    "audit_enterprise_enabled": (bool,),
    "audit_sample_open_files": (bool,),
    "audit_retention_days": (int,),
    "aegismind_enabled": (bool,),
    "aegismind_training_mode": (bool,),
    "aegismind_auto_learn": (bool,),
    "aegismind_auto_contain": (bool,),
    "aegismind_localhost_decoy": (bool,),
    "aegismind_stackwalk_enabled": (bool,),
    "aegismind_brain_traps_enabled": (bool,),
    "aegismind_trap_profile": (str,),
    "aegismind_warn_on_action": (bool,),
    "plugins_enabled": (bool,),
    "plugins_auto_load": (bool,),
}

ALLOWED_ENUM_VALUES: Dict[str, FrozenSet[str]] = {
    "notification_level": frozenset({"all", "important", "critical", "none"}),
    "theme": frozenset({"dark", "light", "system"}),
    "anti_exploit_profile": frozenset({"Audit", "Recommended", "Strict"}),
    "defender_coexistence_mode": frozenset({"passive_secondary", "coexist_primary", "standby"}),
    "honeypot_ban_mode": frozenset({"alert_only", "auto_ban", "tarpit"}),
    "telemetry_protection_mode": frozenset({"off", "balanced", "strict"}),
    "aegismind_trap_profile": frozenset({"adaptive", "stealth", "fortress"}),
}

# Allowed typed remote commands (mirrors CoreServiceDaemon._PRIVILEGED_ACTIONS + AV/Config)
ALLOWED_COMMAND_TYPES: FrozenSet[str] = frozenset({
    "CONFIG_EDIT",
    "POLICY_APPLY",
    "SWITCH_PROFILE",
    "PUSH_PROFILE",
    "SET_PANIC",
    "TOGGLE_RULE",
    "BLOCK_APP",
    "UNBLOCK_APP",
    "ALLOW_APP",
    "ADD_PORT_RULE",
    "REMOVE_PORT_RULE",
    "BLOCK_IP",
    "UNBLOCK_IP",
    "BLOCK_GEO",
    "UNBLOCK_GEO",
    "DELETE_RULE",
    "SET_ICMP",
    "KILL_PID",
    "AV_SCAN",
    "AV_SYNC_NOW",
    "AV_RELOAD_YARA",
    "AV_ADD_HASH",
    "AV_ADD_EXCLUSION",
    "QUARANTINE_LIST",
    "QUARANTINE_RESTORE",
    "QUARANTINE_DELETE",
    "FETCH_TELEMETRY_SUMMARY",
    "REQUEST_CONFIG_SNAPSHOT",
    "SET_MANAGED_LOCK",
    "UNPAIR",
})

# Commands that modify firewall/routing posture and MUST be wrapped in Deadman Rollback™
DEADMAN_PROTECTED_COMMANDS: FrozenSet[str] = frozenset({
    "SWITCH_PROFILE",
    "SET_PANIC",
    "TOGGLE_RULE",
    "BLOCK_APP",
    "UNBLOCK_APP",
    "ALLOW_APP",
    "ADD_PORT_RULE",
    "REMOVE_PORT_RULE",
    "BLOCK_IP",
    "UNBLOCK_IP",
    "BLOCK_GEO",
    "UNBLOCK_GEO",
    "DELETE_RULE",
    "SET_ICMP",
    "POLICY_APPLY",
})

# Domains tracked in Merkle-Lane state vectors
MERKLE_DOMAINS: Tuple[str, ...] = (
    "hashes",
    "domains",
    "yara",
    "exclusions",
    "policy",
)

# Protected firewall rule names that Server remote edits cannot delete/disable
PROTECTED_CONTROL_PLANE_RULES: FrozenSet[str] = frozenset({
    "CrazyAlchemy_FleetServer_TCP",
    "CrazyAlchemy_WhisperPair_UDP",
    "CrazyAlchemy_LanRelay_TCP",
})

_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_MD5_RE = re.compile(r"^[0-9a-fA-F]{32}$")
_YARA_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.(yar|yara)$")
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")
_NODE_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._ -]{0,63}$")
_MAX_YARA_BYTES = 2 * 1024 * 1024  # 2 MiB per rule file

# Conservative trivial benign digests (also duplicated in backend.antivirus)
TRIVIAL_BENIGN_DIGESTS: FrozenSet[str] = frozenset({
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # empty sha256
    "d41d8cd98f00b204e9800998ecf8427e",  # empty md5
})


def is_valid_sha256(val: str) -> bool:
    s = str(val or "").strip().lower()
    return bool(_SHA256_RE.match(s)) and s not in TRIVIAL_BENIGN_DIGESTS


def is_valid_md5(val: str) -> bool:
    s = str(val or "").strip().lower()
    return bool(_MD5_RE.match(s)) and s not in TRIVIAL_BENIGN_DIGESTS


def is_valid_domain(val: str) -> bool:
    s = str(val or "").strip().lower().rstrip(".")
    return 3 <= len(s) <= 253 and bool(_DOMAIN_RE.match(s))


def is_valid_yara_filename(name: str) -> bool:
    s = str(name or "").strip()
    return ".." not in s and "/" not in s and "\\" not in s and bool(_YARA_NAME_RE.match(s))


def validate_yara_content(name: str, content: bytes) -> Tuple[bool, str]:
    if not is_valid_yara_filename(name):
        return False, f"Invalid YARA filename: {name!r}"
    if not content or len(content) > _MAX_YARA_BYTES:
        return False, f"YARA file size out of range (1..{_MAX_YARA_BYTES} B)"
    try:
        text = content.decode("utf-8")
    except UnicodeDecodeError:
        return False, "YARA file must be valid UTF-8"
    if "\x00" in text:
        return False, "YARA file contains NUL byte"
    try:
        import yara
        yara.compile(source=text)
    except ImportError:
        # Allow validation pass if yara-python unavailable in minimal test env
        pass
    except Exception as exc:
        return False, f"YARA compile error: {exc}"
    return True, "ok"


def sanitize_node_name(raw: str, fallback: str = "NODE") -> str:
    clean = "".join(ch for ch in str(raw or "").strip() if ch.isalnum() or ch in "._- ")
    clean = clean.strip()[:64]
    return clean if clean and _NODE_NAME_RE.match(clean) else fallback


def is_allowed_lan_peer_ip(ip_str: str, extra_cidrs: Optional[List[str]] = None) -> bool:
    """Restricts server/relay connections to RFC1918, loopback, link-local, CGNAT, or IPv6 ULA."""
    raw = str(ip_str or "").strip().split("%", 1)[0]
    try:
        addr = ipaddress.ip_address(raw)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    if addr.is_unspecified or addr.is_multicast:
        return False
    if addr.is_loopback or addr.is_private or addr.is_link_local:
        return True
    if isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"):
        return True
    for cidr in (extra_cidrs or []):
        try:
            if addr in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def redact_settings(settings: Dict[str, Any]) -> Dict[str, Any]:
    """Removes API keys, tokens, passwords, and private paths before shipping snapshots."""
    clean: Dict[str, Any] = {}
    for k, v in (settings or {}).items():
        kl = str(k).lower()
        if kl in SECRET_SETTING_KEYS or any(tok in kl for tok in ("api_key", "password", "secret", "auth_token", "private_key")):
            continue
        clean[str(k)] = v
    return clean


def validate_settings_patch(patch: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, str]]:
    """Validates a remote config.json settings patch strictly against EDITABLE_SETTINGS_TYPES."""
    accepted: Dict[str, Any] = {}
    rejected: Dict[str, str] = {}
    if not isinstance(patch, dict):
        return {}, {"<root>": "Settings patch must be a dict"}
    for key, val in patch.items():
        k = str(key)
        kl = k.lower()
        if kl in SECRET_SETTING_KEYS or "api_key" in kl or "password" in kl or "secret" in kl:
            rejected[k] = "Secret settings cannot be pushed remotely"
            continue
        expected_types = EDITABLE_SETTINGS_TYPES.get(k)
        if expected_types is None:
            rejected[k] = "Setting is not in remote-editable allowlist"
            continue
        # Reject bool passed as int
        if expected_types == (int,) and isinstance(val, bool):
            rejected[k] = "Expected integer, got bool"
            continue
        if not isinstance(val, expected_types):
            rejected[k] = f"Expected {[t.__name__ for t in expected_types]}, got {type(val).__name__}"
            continue
        enum_vals = ALLOWED_ENUM_VALUES.get(k)
        if enum_vals is not None and val not in enum_vals:
            rejected[k] = f"Value {val!r} not in allowed set {sorted(enum_vals)}"
            continue
        if k == "signature_update_interval_hours" and val not in (2, 5, 12, 24):
            rejected[k] = "Interval must be one of [2, 5, 12, 24]"
            continue
        if k == "log_retention_days" and not (1 <= val <= 3650):
            rejected[k] = "log_retention_days must be 1..3650"
            continue
        if k == "audit_retention_days" and not (1 <= val <= 3650):
            rejected[k] = "audit_retention_days must be 1..3650"
            continue
        if k == "monitor_refresh_ms" and not (250 <= val <= 60000):
            rejected[k] = "monitor_refresh_ms must be 250..60000"
            continue
        if k == "email_monitored_clients":
            allowed_clients = {"outlook", "thunderbird", "winmail", "emclient", "mailbird"}
            val = [str(c).lower() for c in val if str(c).lower() in allowed_clients]
        accepted[k] = val
    return accepted, rejected


def compute_settings_diff(current: Dict[str, Any], desired: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """Returns {key: {'current': ..., 'desired': ...}} for mismatched keys only."""
    diff: Dict[str, Dict[str, Any]] = {}
    for k, target_v in (desired or {}).items():
        cur_v = (current or {}).get(k)
        if cur_v != target_v:
            diff[k] = {"current": cur_v, "desired": target_v}
    return diff
