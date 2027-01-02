"""
Vitorius Firewall Win - Profile Manager & Audit Logger for Windows 11
Manages security profiles, persistent configuration, and structured audit logs.
"""

import json
import os
import sys
import shutil
import logging
import time
import threading
from datetime import datetime
from pathlib import Path
from typing import Optional, Dict, Any, List, Tuple, Callable
from backend.adaptive_profiles import AegisChameleonEngine
from backend.time_utils import local_now_iso, format_timestamp_local

logger = logging.getLogger('vitorius.win.profiles')

def _is_machine_wide_policy_active() -> bool:
    """Checks if machine-wide protection (elevated/SYSTEM/Guest Lock) requires ProgramData storage."""
    if os.environ.get("USERNAME", "").strip().upper() == "SYSTEM":
        return True
    try:
        from backend.admin_auth import is_all_users_guest_lock_enabled
        if is_all_users_guest_lock_enabled():
            return True
    except Exception:
        pass
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return False


def get_base_dirs() -> tuple[Path, Path]:
    try:
        from backend.paths import is_portable_mode, get_app_root_dir
        app_root = get_app_root_dir()
        if is_portable_mode(app_root):
            p_cfg = app_root / "config.json"
            if p_cfg.exists():
                cfg = app_root
            else:
                cfg = app_root / "data" / "config"
            data = app_root / "data"
            cfg.mkdir(parents=True, exist_ok=True)
            data.mkdir(parents=True, exist_ok=True)
            return cfg, data
    except Exception:
        pass

    prog_data = os.environ.get("PROGRAMDATA")
    appdata = os.environ.get("APPDATA")
    localappdata = os.environ.get("LOCALAPPDATA")

    if _is_machine_wide_policy_active() and prog_data:
        cfg = Path(prog_data) / "CrazyAlchemy" / "config"
        data = Path(prog_data) / "CrazyAlchemy" / "data"
        # Migrate legacy user config once into protected ProgramData when writable
        try:
            cfg.mkdir(parents=True, exist_ok=True)
            data.mkdir(parents=True, exist_ok=True)
            test_file = data / ".write_test"
            test_file.touch()
            test_file.unlink(missing_ok=True)
            legacy_cfg = (Path(appdata) / "VitoriusFirewallWin" / "config.json") if appdata else None
            target_cfg = cfg / "config.json"
            if legacy_cfg and legacy_cfg.exists() and not target_cfg.exists():
                shutil.copy2(legacy_cfg, target_cfg)
            return cfg, data
        except (OSError, PermissionError):
            pass

    if appdata and localappdata:
        cfg = Path(appdata) / "VitoriusFirewallWin"
        data = Path(localappdata) / "VitoriusFirewallWin"
    else:
        cfg = Path.home() / ".vitorius_firewall_win"
        data = cfg / "data"

    try:
        cfg.mkdir(parents=True, exist_ok=True)
        data.mkdir(parents=True, exist_ok=True)
        # Verify write permission
        test_file = data / ".write_test"
        test_file.touch()
        test_file.unlink(missing_ok=True)
    except (OSError, PermissionError):
        cfg = Path.home() / ".vitorius_firewall_win"
        data = cfg / "data"
        try:
            cfg.mkdir(parents=True, exist_ok=True)
            data.mkdir(parents=True, exist_ok=True)
        except Exception:
            pass
    return cfg, data

CONFIG_DIR, DATA_DIR = get_base_dirs()
CONFIG_FILE = CONFIG_DIR / "config.json"
LOG_DIR = DATA_DIR / "logs"
BACKUP_DIR = DATA_DIR / "backups"
try:
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
except Exception:
    pass

BUILTIN_FACTORY_PROFILES = {
    "Home": {
        "description": "Standard protection for trusted private/home networks. Permits local sharing and discovery.",
        "windows_profile": "Private",
        "tier": "standard",
        "icon": "user-home",
        "allowed_services": ["FileAndPrinterSharing", "mDNS", "CoreNetworking", "RemoteDesktopLocal", "SteamClient", "GamingPlatforms", "DiscordVoice"],
        "blocked_ports": [],
        "allowed_ports": [],
        "logging": "minimal",
        "icmp_block": False,
        "block_inbound": True,
        "allow_outbound": True
    },
    "Public": {
        "description": "Enhanced defensive posture for untrusted public Wi-Fi hotspots, hotels, and cafes.",
        "windows_profile": "Public",
        "tier": "standard",
        "icon": "network-wireless",
        "allowed_services": ["CoreNetworking"],
        "blocked_ports": [],
        "allowed_ports": [],
        "logging": "standard",
        "icmp_block": True,
        "block_inbound": True,
        "allow_outbound": True
    },
    "Corporate": {
        "description": "Enterprise-grade security adhering to SOC 2 compliance. Comprehensive auditing, zero-trust inbound blocks, and verified corporate services.",
        "windows_profile": "Domain,Private",
        "tier": "premium",
        "icon": "network-server",
        "allowed_services": ["DNS", "HTTPS", "HTTP", "SSH", "CorporateWork", "CoreNetworking", "NTP"],
        "blocked_ports": [],
        "allowed_ports": [
            {"port": "443", "protocol": "tcp", "direction": "out"},
            {"port": "80", "protocol": "tcp", "direction": "out"},
            {"port": "22", "protocol": "tcp", "direction": "out"},
            {"port": "8443", "protocol": "tcp", "direction": "out"},
            {"port": "8080", "protocol": "tcp", "direction": "out"}
        ],
        "logging": "full",
        "icmp_block": True,
        "block_inbound": True,
        "allow_outbound": True,
        "rate_limit": True,
        "compliance": "SOC2"
    },
    "Gaming": {
        "description": "High-performance posture optimized for ultra-low packet latency, game server browsers, voice chat (Discord), and major gaming platforms.",
        "windows_profile": "All",
        "tier": "standard",
        "icon": "input-gaming",
        "allowed_services": ["CoreNetworking", "mDNS", "SteamClient", "GamingPlatforms", "DiscordVoice", "UPnP"],
        "blocked_ports": [],
        "allowed_ports": [],
        "logging": "minimal",
        "icmp_block": False,
        "block_inbound": True,
        "allow_outbound": True
    },
    "Maximum Security": {
        "description": "Strict fortress lockdown posture aligned with HIPAA & Zero-Trust guidelines. Restricts inbound and unwhitelisted ports while preserving loopback and core services.",
        "windows_profile": "All",
        "tier": "premium",
        "icon": "security-high",
        "allowed_services": ["DNS", "HTTPS", "HTTP", "CoreNetworking", "Loopback"],
        "blocked_ports": [],
        "allowed_ports": [
            {"port": "443", "protocol": "tcp", "direction": "out"},
            {"port": "80", "protocol": "tcp", "direction": "out"},
            {"port": "53", "protocol": "udp", "direction": "out"},
            {"port": "53", "protocol": "tcp", "direction": "out"}
        ],
        "logging": "full",
        "icmp_block": True,
        "block_inbound": True,
        "allow_outbound": True,
        "compliance": "HIPAA"
    }
}


class FirewallLogger:
    """Thread-safe event auditor logging security and threat events."""

    def __init__(self, log_file: Optional[Path] = None):
        self._lock = threading.Lock()
        self.log_file = Path(log_file) if log_file is not None else (LOG_DIR / "security_events.jsonl")
        self._events_cache_stat: Optional[tuple] = None
        self._events_cache_list: List[Dict[str, Any]] = []
        self._max_cached_events = 2000
        self._max_log_bytes = 10 * 1024 * 1024  # 10 MB log rotation

    def log_event(self, event_type: str, severity: str, message: str, details: Optional[dict] = None):
        entry = {
            "timestamp": local_now_iso(),
            "event_type": event_type,
            "severity": severity,  # "info", "warning", "critical"
            "message": message,
            "details": details or {}
        }
        try:
            with self._lock:
                self.log_file.parent.mkdir(parents=True, exist_ok=True)
                try:
                    if self.log_file.exists() and self.log_file.stat().st_size >= self._max_log_bytes:
                        bak = self.log_file.with_suffix(".jsonl.1")
                        os.replace(self.log_file, bak)
                        self._events_cache_stat = None
                        self._events_cache_list = []
                except OSError:
                    pass
                with open(self.log_file, "a", encoding="utf-8") as f:
                    f.write(json.dumps(entry, separators=(",", ":")) + "\n")
                # Prepend in place when cache is warm instead of forcing a full-file re-read on every event
                if self._events_cache_stat is not None:
                    self._events_cache_list.insert(0, entry)
                    if len(self._events_cache_list) > self._max_cached_events:
                        del self._events_cache_list[self._max_cached_events:]
                    try:
                        st = self.log_file.stat()
                        self._events_cache_stat = (st.st_mtime_ns, st.st_size)
                    except OSError:
                        self._events_cache_stat = None
        except Exception as e:
            logger.error(f"Failed to append to log file: {e}")

    def get_recent_events(self, limit: int = 100) -> List[Dict[str, Any]]:
        if limit <= 0:
            return []
        with self._lock:
            if not self.log_file.exists():
                self._events_cache_stat = None
                self._events_cache_list = []
                return []
            try:
                st = self.log_file.stat()
                stat_key = (st.st_mtime_ns, st.st_size)
                if self._events_cache_stat == stat_key and limit <= len(self._events_cache_list):
                    return list(self._events_cache_list[:limit])

                read_cap = min(max(limit, 500), self._max_cached_events)
                # Tail-read only the end of large log files instead of scanning unbounded history
                tail_bytes = max(512 * 1024, read_cap * 1024)
                events: List[Dict[str, Any]] = []
                with open(self.log_file, "rb") as f:
                    if st.st_size > tail_bytes:
                        f.seek(st.st_size - tail_bytes)
                        f.readline()  # discard partial leading line
                    raw = f.read()
                for line in raw.decode("utf-8", errors="ignore").splitlines():
                    line = line.strip()
                    if line:
                        try:
                            events.append(json.loads(line))
                        except json.JSONDecodeError:
                            continue
                newest_first = events[::-1][: self._max_cached_events]
                self._events_cache_list = newest_first
                self._events_cache_stat = stat_key
                return list(newest_first[:limit])
            except Exception as e:
                logger.error(f"Failed to read events: {e}")
                return []

    def clear_logs(self) -> bool:
        """Clears all logged security events."""
        try:
            with self._lock:
                if self.log_file.exists():
                    self.log_file.unlink()
                self._events_cache_stat = None
                self._events_cache_list = []
            return True
        except Exception as e:
            logger.error(f"Failed to clear log file: {e}")
            return False

    @staticmethod
    def _csv_safe(val: Any) -> str:
        s = str(val if val is not None else "")
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + s
        return s

    def export_logs_csv(self, export_path: str) -> bool:
        """Exports security event history to a standard CSV file."""
        import csv
        events = self.get_recent_events(limit=5000)
        try:
            with open(export_path, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["Timestamp", "Severity", "Event Type", "Message", "Details"])
                for e in events:
                    writer.writerow([
                        self._csv_safe(format_timestamp_local(e.get("timestamp", ""), assume_utc_for_naive=True)),
                        self._csv_safe(e.get("severity", "")),
                        self._csv_safe(e.get("event_type", "")),
                        self._csv_safe(e.get("message", "")),
                        self._csv_safe(json.dumps(e.get("details", {})))
                    ])
            return True
        except Exception as e:
            logger.error(f"Failed to export CSV logs: {e}")
            return False


class WindowsProfileManager:
    """Manages active security profiles, CRUD operations, backups, and persisted user settings."""

    def __init__(self, default_config_path: Optional[str] = None, config_file: Optional[Path] = None):
        self.config_file = config_file or CONFIG_FILE
        if default_config_path:
            self.default_config_path = default_config_path
        else:
            cand = Path(__file__).resolve().parent.parent / "data" / "default_config_win.json"
            self.default_config_path = str(cand) if cand.exists() else None
        self._lock = threading.RLock()
        self._config: Dict[str, Any] = {}
        self._active_profile: str = ""
        self.post_save_callbacks: List[Callable[[], None]] = []
        self._load_config()

        # Novel Pillar 3: AegisChameleon™ Intent-Aware Morphing & EAPM
        self.adaptive = AegisChameleonEngine(profile_mgr=self)

    def _load_config(self):
        if self.config_file.exists():
            try:
                with open(self.config_file, 'r', encoding='utf-8') as f:
                    self._config = json.load(f)
                self._active_profile = self._config.get("active_profile", "")
                if "profiles" not in self._config or not self._config["profiles"]:
                    self._config["profiles"] = json.loads(json.dumps(BUILTIN_FACTORY_PROFILES))
                if not self._active_profile or self._active_profile not in self._config["profiles"]:
                    self._active_profile = "Home" if "Home" in self._config["profiles"] else next(iter(self._config["profiles"]))
                # Migrate legacy Gaming profile so VPN/Domain/Public/Private adapters, mDNS, and UPnP all work cleanly
                migrated_any = False
                gaming_prof = self._config.get("profiles", {}).get("Gaming")
                if isinstance(gaming_prof, dict):
                    changed_gaming = False
                    wp = str(gaming_prof.get("windows_profile", "")).strip().lower()
                    if wp in ("private", "private,public"):
                        gaming_prof["windows_profile"] = "All"
                        changed_gaming = True
                    svcs = list(gaming_prof.get("allowed_services") or [])
                    for req_svc in ("CoreNetworking", "mDNS", "SteamClient", "GamingPlatforms", "DiscordVoice", "UPnP"):
                        if req_svc not in svcs:
                            svcs.append(req_svc)
                            changed_gaming = True
                    if changed_gaming:
                        gaming_prof["allowed_services"] = svcs
                        migrated_any = True
                # Migrate legacy built-in Corporate / Maximum Security allowed_ports missing explicit outbound direction
                legacy_outbound_ports = {
                    "Corporate": {("443", "tcp"), ("80", "tcp"), ("22", "tcp"), ("8443", "tcp"), ("8080", "tcp")},
                    "Maximum Security": {("443", "tcp"), ("80", "tcp"), ("53", "udp"), ("53", "tcp")},
                }
                for p_key, expected_pairs in legacy_outbound_ports.items():
                    prof_obj = self._config.get("profiles", {}).get(p_key)
                    if not isinstance(prof_obj, dict):
                        continue
                    ap_list = prof_obj.get("allowed_ports")
                    if not isinstance(ap_list, list):
                        continue
                    new_ap = []
                    changed_ap = False
                    for entry in ap_list:
                        if (
                            isinstance(entry, dict)
                            and "direction" not in entry
                            and "dir" not in entry
                            and (str(entry.get("port", "")).strip(), str(entry.get("protocol", "")).strip().lower()) in expected_pairs
                        ):
                            fixed_entry = dict(entry)
                            fixed_entry["direction"] = "out"
                            new_ap.append(fixed_entry)
                            changed_ap = True
                        else:
                            new_ap.append(entry)
                    if changed_ap:
                        prof_obj["allowed_ports"] = new_ap
                        migrated_any = True
                if migrated_any:
                    self.save_config()
                from backend.network_safeguards import set_global_active_profile
                set_global_active_profile(self._active_profile)
                return
            except Exception as e:
                logger.warning(f"Error loading config, falling back to defaults: {e}")

        # Load from defaults
        loaded_from_default = False
        if self.default_config_path and os.path.exists(self.default_config_path):
            try:
                with open(self.default_config_path, 'r', encoding='utf-8') as f:
                    self._config = json.load(f)
                self._active_profile = self._config.get("active_profile", "Home")
                loaded_from_default = True
            except Exception as e:
                logger.warning(f"Failed to parse default config file {self.default_config_path}: {e}")

        if not loaded_from_default:
            self._config = self._build_fallback_factory_config()
            self._active_profile = "Home"

        self.save_config()

    def save_config(self):
        try:
            with self._lock:
                self._config["active_profile"] = self._active_profile
                payload = json.dumps(self._config, indent=2)
                # Ensure parent directories exist
                self.config_file.parent.mkdir(parents=True, exist_ok=True)
                tmp_path = self.config_file.with_name(
                    f".{self.config_file.name}.{os.getpid()}.{threading.get_ident()}.tmp"
                )
                with open(tmp_path, 'w', encoding='utf-8') as f:
                    f.write(payload)
                    f.flush()
                    try:
                        os.fsync(f.fileno())
                    except OSError:
                        pass
                os.replace(tmp_path, self.config_file)
            for cb in list(getattr(self, "post_save_callbacks", ())):
                try:
                    cb()
                except Exception:
                    pass
        except Exception as e:
            logger.error(f"Error saving config file: {e}")

    # ── Profiles CRUD ───────────────────────────────────────────────

    def get_profiles(self) -> Dict[str, Any]:
        """Returns dictionary of all configured profiles."""
        return self._config.get("profiles", {})

    def get_profile(self, name: str) -> Optional[Dict[str, Any]]:
        """Returns definition for specified profile name or None if not found."""
        return self.get_profiles().get(name)

    def get_active_profile(self) -> str:
        """Returns the name of the currently active profile."""
        return self._active_profile

    def set_active_profile(self, name: str) -> bool:
        """Sets the active security profile if it exists."""
        with self._lock:
            if name in self.get_profiles():
                self._active_profile = name
                from backend.network_safeguards import set_global_active_profile
                set_global_active_profile(name)
                self.save_config()
                return True
        return False

    def apply_profile(self, name: str, exploit_shield=None) -> bool:
        """Enforces profile activation and propagates rules to Windows Firewall Core."""
        if not self.set_active_profile(name):
            return False
        ok = True
        if hasattr(self, 'adaptive') and hasattr(self.adaptive, 'fw_core') and self.adaptive.fw_core:
            if hasattr(self.adaptive.fw_core, "set_active_profile_context"):
                self.adaptive.fw_core.set_active_profile_context(name)
            prof_data = self.get_profile(name) or {}
            disabled_rules = self.get_setting("disabled_firewall_rules", [])
            ok = bool(self.adaptive.fw_core.apply_profile_rules(name, prof_data, disabled_rules=disabled_rules))
        if exploit_shield is not None and hasattr(exploit_shield, "apply_hardening_profile"):
            try:
                if name == "Gaming":
                    exploit_shield.apply_hardening_profile("Audit")
                elif name in ("Maximum Security", "Corporate"):
                    exploit_shield.apply_hardening_profile("Strict")
                else:
                    exploit_shield.apply_hardening_profile(self.get_setting("anti_exploit_profile", "Recommended"))
            except Exception as exc:
                logger.debug(f"Exploit shield profile propagation notice: {exc}")
        return ok

    @staticmethod
    def _is_valid_port_spec(entry: Any) -> bool:
        """Validates a port/range string or dict against strict TCP/UDP port numbers (1-65535)."""
        valid_protos = {"tcp", "udp", "any"}
        valid_dirs = {"in", "out"}
        if isinstance(entry, dict):
            port_val = str(entry.get("port", "")).strip()
            proto_val = str(entry.get("protocol", "tcp")).strip().lower()
            if proto_val not in valid_protos:
                return False
            if "direction" in entry and str(entry.get("direction", "")).strip().lower() not in valid_dirs:
                return False
            if "dir" in entry and str(entry.get("dir", "")).strip().lower() not in valid_dirs:
                return False
        elif isinstance(entry, str):
            raw = entry.strip()
            if "/" in raw:
                parts = [part.strip() for part in raw.split("/")]
                if len(parts) > 3:
                    return False
                port_val = parts[0]
                proto_val = parts[1].lower() if len(parts) >= 2 and parts[1] else "tcp"
                if proto_val not in valid_protos:
                    return False
                if len(parts) == 3 and parts[2].lower() not in valid_dirs:
                    return False
            else:
                port_val = raw
        elif isinstance(entry, int):
            return 1 <= entry <= 65535
        else:
            return False

        if not port_val:
            return False
        if "-" in port_val:
            parts = port_val.split("-")
            if len(parts) != 2 or not (parts[0].isdigit() and parts[1].isdigit()):
                return False
            start_p, end_p = int(parts[0]), int(parts[1])
            return 1 <= start_p <= end_p <= 65535
        if not port_val.isdigit():
            return False
        p_num = int(port_val)
        return 1 <= p_num <= 65535

    def validate_profile_schema(self, data: Dict[str, Any]) -> Tuple[bool, str]:
        """Validates that a profile data dictionary adheres to the expected schema."""
        if not isinstance(data, dict):
            return False, "Profile data must be a JSON dictionary."

        # Optional string fields
        for s_field in ("description", "tier", "icon", "logging", "compliance"):
            if s_field in data and not isinstance(data[s_field], str):
                return False, f"'{s_field}' must be a string."
        if "rate_limit" in data and not isinstance(data["rate_limit"], bool):
            return False, "'rate_limit' must be a boolean (true/false)."
        if "windows_profile" in data:
            if not isinstance(data["windows_profile"], str):
                return False, "'windows_profile' must be a string."
            allowed_wp = {"Private", "Public", "Domain", "All"}
            tokens = [t.strip() for t in data["windows_profile"].split(",") if t.strip()]
            if not tokens or any(t not in allowed_wp for t in tokens):
                return False, "'windows_profile' contains invalid network profile names."

        # Boolean flags
        for b_field in ("icmp_block", "block_inbound", "allow_outbound"):
            if b_field in data and not isinstance(data[b_field], bool):
                return False, f"'{b_field}' must be a boolean (true/false)."

        # Service and port lists
        if "allowed_services" in data:
            if not isinstance(data["allowed_services"], list):
                return False, "'allowed_services' must be a list."
            for svc in data["allowed_services"]:
                if not isinstance(svc, str) or not svc.strip() or not svc.replace("_", "").isalnum():
                    return False, f"Invalid service identifier: {svc!r}"

        for p_field in ("allowed_ports", "blocked_ports"):
            if p_field in data:
                if not isinstance(data[p_field], list):
                    return False, f"'{p_field}' must be a list."
                for entry in data[p_field]:
                    if not self._is_valid_port_spec(entry):
                        return False, f"Invalid port specification in '{p_field}': {entry!r}"

        return True, "Valid"

    def create_profile(self, name: str, profile_data: Dict[str, Any]) -> Tuple[bool, str]:
        """Creates a new custom security profile."""
        name = str(name).strip()
        if not name:
            return False, "Profile name cannot be empty."

        valid, err = self.validate_profile_schema(profile_data)
        if not valid:
            return False, f"Schema validation error: {err}"

        # Populate safe normalized record
        normalized = {
            "description": str(profile_data.get("description", "Custom security profile")),
            "windows_profile": str(profile_data.get("windows_profile", "Private")),
            "tier": str(profile_data.get("tier", "custom")).lower(),
            "icon": str(profile_data.get("icon", "security-high")),
            "allowed_services": list(profile_data.get("allowed_services", [])),
            "blocked_ports": list(profile_data.get("blocked_ports", [])),
            "allowed_ports": list(profile_data.get("allowed_ports", [])),
            "logging": str(profile_data.get("logging", "standard")),
            "icmp_block": bool(profile_data.get("icmp_block", False)),
            "block_inbound": bool(profile_data.get("block_inbound", True)),
            "allow_outbound": bool(profile_data.get("allow_outbound", True))
        }
        if "compliance" in profile_data:
            normalized["compliance"] = str(profile_data["compliance"])
        if "rate_limit" in profile_data:
            normalized["rate_limit"] = bool(profile_data["rate_limit"])

        with self._lock:
            profiles = self._config.setdefault("profiles", {})
            if name in profiles:
                return False, f"Profile '{name}' already exists."
            profiles[name] = normalized
            self.save_config()
        logger.info(f"Created custom security profile: {name}")
        return True, "Profile created successfully."

    def update_profile(self, name: str, profile_data: Dict[str, Any]) -> Tuple[bool, str]:
        """Updates an existing security profile."""
        valid, err = self.validate_profile_schema(profile_data)
        if not valid:
            return False, f"Schema validation error: {err}"

        allowed_keys = {
            "description", "windows_profile", "tier", "icon",
            "allowed_services", "blocked_ports", "allowed_ports",
            "logging", "icmp_block", "block_inbound", "allow_outbound",
            "rate_limit", "compliance",
        }
        filtered_update = {k: v for k, v in profile_data.items() if k in allowed_keys}
        if "tier" in filtered_update:
            filtered_update["tier"] = str(filtered_update["tier"]).lower()

        with self._lock:
            profiles = self._config.setdefault("profiles", {})
            if name not in profiles:
                return False, f"Profile '{name}' not found."
            profiles[name].update(filtered_update)
            self.save_config()
        logger.info(f"Updated security profile: {name}")
        return True, "Profile updated successfully."

    def delete_profile(self, name: str, force: bool = False) -> Tuple[bool, str]:
        """Deletes a profile. Active profile and default factory profiles are protected."""
        with self._lock:
            profiles = self._config.setdefault("profiles", {})
            if name not in profiles:
                return False, f"Profile '{name}' not found."

            if name == self._active_profile:
                return False, f"Cannot delete the currently active profile '{name}'. Switch to another profile first."

            if not force and name in BUILTIN_FACTORY_PROFILES:
                return False, f"Cannot delete factory built-in profile '{name}'."

            del profiles[name]
            self.save_config()
        logger.info(f"Deleted security profile: {name}")
        return True, f"Profile '{name}' deleted successfully."

    @staticmethod
    def _build_fallback_factory_config() -> Dict[str, Any]:
        return {
            "version": "1.0.1",
            "codename": "Brain Damage GEOS",
            "app_name": "Crazy Alchemy 27 v1.0.1 (Brain Damage GEOS)",
            "active_profile": "Home",
            "profiles": json.loads(json.dumps(BUILTIN_FACTORY_PROFILES)),
            "settings": {
                "start_with_system": True,
                "autostart": True,
                "start_minimized": False,
                "close_to_tray": True,
                "backup_on_profile_change": True,
                "theme": "system",
                "honeypot_enabled": False,
                "honeypot_autostart": False,
                "browser_protection": True,
                "browser_malware_protection": True,
                "browser_abuse_ch_domain_block": True,
                "browser_adblock": True,
                "browser_miner_block": True,
                "gibson_manual_ip_scan_only": True,
                "gibson_trace_resolve_ptr": False,
                "gibson_whois_include_ptr": False,
                "gibson_auto_enrich_wan": False,
                "gibson_world_map_manual_only": True,
                "gibson_world_map_visible": True,
                "gibson_packet_max_buffer": 5000,
                "gibson_packet_snaplen": 2048,
                "gibson_packet_prefer_npcap": True,
                "gibson_hide_blocked_ips": False,
                "gibson_hide_ip_window": "none",
                "telemetry_protection_enabled": True,
                "telemetry_protection_mode": "strict",
                "telemetry_block_os_domains": True,
                "telemetry_block_vendor_trackers": True,
                "telemetry_block_browser_beacons": True,
                "telemetry_harden_windows_os": False,
                "audit_enterprise_enabled": True,
                "audit_sample_open_files": True,
                "audit_retention_days": 90,
                "audit_sensitive_watch_paths": [],
                "aegismind_enabled": True,
                "aegismind_training_mode": False,
                "aegismind_auto_learn": True,
                "aegismind_auto_contain": True,
                "aegismind_localhost_decoy": True,
                "aegismind_stackwalk_enabled": True,
                "aegismind_brain_traps_enabled": False,
                "aegismind_trap_profile": "adaptive",
                "aegismind_warn_on_action": True,
                "aegismind_llm_enabled": False,
                "aegismind_llm_endpoint": "http://localhost:11434/v1/chat/completions",
                "aegismind_llm_model": "",
                "plugins_enabled": True,
                "plugins_auto_load": True,
            },
        }

    def get_factory_default_config(self) -> Dict[str, Any]:
        """Returns a clean deep copy of the complete factory default configuration."""
        if self.default_config_path and os.path.exists(self.default_config_path):
            try:
                with open(self.default_config_path, 'r', encoding='utf-8') as f:
                    cfg = json.load(f)
                    if isinstance(cfg, dict) and isinstance(cfg.get("profiles"), dict):
                        return cfg
            except Exception as e:
                logger.warning(f"Error loading factory defaults from {self.default_config_path}: {e}")
        return self._build_fallback_factory_config()

    def reset_profiles_to_default(self) -> bool:
        """Restores all profiles back to factory defaults."""
        cfg = self.get_factory_default_config()
        defaults = cfg.get("profiles") or json.loads(json.dumps(BUILTIN_FACTORY_PROFILES))

        with self._lock:
            self._config["profiles"] = defaults
            if self._active_profile not in defaults:
                self._active_profile = "Home"
            self.save_config()
        logger.info("Restored security profiles to factory default configuration.")
        return True

    def reset_all_to_factory_defaults(self, *, sync_autostart_registry: bool = True) -> bool:
        """Restores profiles, active profile, disabled rule overrides, and all settings to first-launch defaults."""
        cfg = self.get_factory_default_config()
        with self._lock:
            self._config = cfg
            profiles_dict = cfg.get("profiles") or {}
            default_prof = str(cfg.get("active_profile") or "Home")
            if default_prof not in profiles_dict:
                default_prof = "Home" if "Home" in profiles_dict else next(iter(profiles_dict), "Home")
            self._active_profile = default_prof
            self._config["active_profile"] = self._active_profile
            self._config.setdefault("settings", {})["disabled_firewall_rules"] = []
            self._config.pop("disabled_rules", None)
            self.save_config()

        if sync_autostart_registry:
            try:
                s = self._config.get("settings") or {}
                enable_auto = bool(s.get("start_with_system", s.get("autostart", True)))
                start_min = bool(s.get("start_minimized", False))
                set_autostart_registry(enable_auto, start_minimized=start_min)
            except Exception as exc:
                logger.warning(f"Failed syncing autostart registry on factory reset: {exc}")

        logger.info("Restored complete configuration (profiles, active profile, and settings) to factory defaults.")
        return True

    def export_profile(self, name: str, file_path: str) -> bool:
        """Exports a single security profile definition to a JSON file."""
        prof = self.get_profile(name)
        if not prof:
            return False
        payload = {
            "format": "crazy_alchemy_profile",
            "version": "1.0.0",
            "exported_at": local_now_iso(),
            "profile_name": name,
            "profile_data": prof
        }
        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                json.dump(payload, f, indent=2)
            return True
        except Exception as e:
            logger.error(f"Failed to export profile '{name}' to {file_path}: {e}")
            return False

    def import_profile(self, file_path: str, overwrite: bool = False) -> Tuple[bool, str, Optional[str]]:
        """Imports a security profile definition from a JSON file."""
        if not os.path.exists(file_path):
            return False, f"File does not exist: {file_path}", None
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                data = json.load(f)

            if isinstance(data, dict) and "profile_name" in data and "profile_data" in data:
                p_name = str(data["profile_name"]).strip()
                p_data = data["profile_data"]
            elif isinstance(data, dict) and len(data) == 1 and isinstance(next(iter(data.values())), dict):
                p_name = next(iter(data.keys())).strip()
                p_data = next(iter(data.values()))
            else:
                return False, "Unrecognized profile file format.", None

            if not p_name:
                return False, "Invalid profile name in imported file.", None

            profiles = self.get_profiles()
            if p_name in profiles and not overwrite:
                return False, f"Profile '{p_name}' already exists. Enable overwrite to replace.", p_name

            valid, err = self.validate_profile_schema(p_data)
            if not valid:
                return False, f"Imported profile failed validation: {err}", p_name

            if p_name in profiles:
                self.update_profile(p_name, p_data)
            else:
                self.create_profile(p_name, p_data)

            return True, f"Successfully imported profile '{p_name}'.", p_name
        except Exception as e:
            logger.error(f"Failed to import profile from {file_path}: {e}")
            return False, f"Import failed: {e}", None

    # ── User Settings & Shared Threat-Feed API Key Resolution ──────

    @staticmethod
    def normalize_api_key(raw_key: Optional[str]) -> str:
        """Cleans accidental whitespace or surrounding quotes from a pasted Abuse.ch Auth-Key."""
        if not raw_key:
            return ""
        return "".join(str(raw_key).split()).strip('"\' ')

    @classmethod
    def _iter_known_config_paths(cls) -> List[Path]:
        """Collects candidate config.json locations across portable, ProgramData, Roaming, Local, and dot-dirs."""
        candidates: List[Path] = []
        try:
            from backend.paths import get_app_root_dir, get_resource_dir
            app_root = get_app_root_dir()
            res_root = get_resource_dir()
            for base in (app_root, res_root):
                candidates.extend([
                    base / "config.json",
                    base / "data" / "config" / "config.json",
                    base / "data" / "default_config_win.json",
                ])
        except Exception:
            pass

        prog_data = os.environ.get("PROGRAMDATA")
        app_data = os.environ.get("APPDATA")
        local_app = os.environ.get("LOCALAPPDATA")
        if prog_data:
            candidates.append(Path(prog_data) / "CrazyAlchemy" / "config" / "config.json")
        if app_data:
            candidates.append(Path(app_data) / "VitoriusFirewallWin" / "config.json")
            candidates.append(Path(app_data) / "CrazyAlchemy" / "config.json")
        if local_app:
            candidates.append(Path(local_app) / "CrazyAlchemy" / "config.json")
            candidates.append(Path(local_app) / "VitoriusFirewallWin" / "config.json")
        candidates.extend([
            Path.home() / ".crazyalchemy" / "config.json",
            Path.home() / ".vitorius_firewall_win" / "config.json",
        ])

        seen: set[str] = set()
        unique: List[Path] = []
        for p in candidates:
            norm = os.path.normcase(os.path.normpath(str(p)))
            if norm not in seen:
                seen.add(norm)
                unique.append(p)
        return unique

    def get_threat_feed_api_key(self) -> str:
        """
        Resolves the user's Abuse.ch / MalwareBazaar Auth-Key consistently across
        active profile settings, alternate portable/user/ProgramData configs, and environment variables.
        """
        key_fields = (
            "malwarebazaar_api_key",
            "abuse_ch_api_key",
            "threatfox_api_key",
            "urlhaus_api_key",
            "threat_feed_api_key",
        )
        # 1. Active profile settings
        settings = self._config.get("settings", {})
        if settings.get("threat_feed_api_key_cleared"):
            return ""
        for kf in key_fields:
            val = self.normalize_api_key(settings.get(kf))
            if val:
                return val

        # 2. Environment variables
        for env_name in ("MALWAREBAZAAR_API_KEY", "ABUSE_CH_API_KEY", "ABUSECH_API_KEY", "THREATFOX_API_KEY", "URLHAUS_API_KEY"):
            val = self.normalize_api_key(os.environ.get(env_name))
            if val:
                return val

        # TTL cache (including negative "" result) so unset keys don't re-read 10 JSON files + registry every call
        now_m = time.monotonic()
        cached_k = getattr(self, "_api_key_probe_cache", None)
        if cached_k is not None and (now_m - cached_k[0]) < 45.0:
            return cached_k[1]

        is_default_cfg = False
        try:
            is_default_cfg = (Path(self.config_file).resolve() == Path(CONFIG_FILE).resolve())
        except Exception:
            is_default_cfg = (str(self.config_file) == str(CONFIG_FILE))

        # 3. Sibling config files (bridges portable <-> elevated <-> non-elevated runs)
        if is_default_cfg:
            for cfg_p in self._iter_known_config_paths():
                try:
                    if cfg_p.resolve() == Path(self.config_file).resolve():
                        continue
                except Exception:
                    pass
                if not cfg_p.exists():
                    continue
                try:
                    data = json.loads(cfg_p.read_text(encoding="utf-8"))
                    s_dict = data.get("settings", {}) if isinstance(data, dict) else {}
                    for kf in key_fields:
                        val = self.normalize_api_key(s_dict.get(kf))
                        if val:
                            self._api_key_probe_cache = (now_m, val)
                            self.update_settings({"malwarebazaar_api_key": val, "abuse_ch_api_key": val})
                            return val
                except Exception:
                    continue

        # 4. Windows Registry fallback (HKCU / HKLM SOFTWARE\CrazyAlchemy)
        if is_default_cfg and sys.platform == "win32":
            try:
                import winreg
                for hive in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                    for access in (winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100), winreg.KEY_READ):
                        try:
                            with winreg.OpenKey(hive, r"SOFTWARE\CrazyAlchemy", 0, access) as k:
                                for reg_val in ("ThreatFeedApiKey", "AbuseChApiKey", "MalwareBazaarApiKey"):
                                    try:
                                        raw_v, _ = winreg.QueryValueEx(k, reg_val)
                                        val = self.normalize_api_key(raw_v)
                                        if val:
                                            self._api_key_probe_cache = (now_m, val)
                                            self.update_settings({"malwarebazaar_api_key": val, "abuse_ch_api_key": val})
                                            return val
                                    except OSError:
                                        continue
                        except OSError:
                            continue
            except Exception:
                pass

        self._api_key_probe_cache = (now_m, "")
        return ""

    def set_threat_feed_api_key(self, raw_key: Optional[str]) -> str:
        """
        Persists (or clears) the Abuse.ch Auth-Key across active settings, portable/user/ProgramData
        configs when writable, and environment variables so portable & installed runs always share it.
        """
        clean_key = self.normalize_api_key(raw_key)
        self.update_settings({
            "malwarebazaar_api_key": clean_key,
            "abuse_ch_api_key": clean_key,
            "threat_feed_api_key_cleared": not bool(clean_key),
        })

        try:
            is_default_cfg = (Path(self.config_file).resolve() == Path(CONFIG_FILE).resolve())
        except Exception:
            is_default_cfg = (str(self.config_file) == str(CONFIG_FILE))
        if not is_default_cfg:
            return clean_key

        # Keep alternate user/ProgramData config files aligned if they already exist and are writable
        for cfg_p in self._iter_known_config_paths():
            if cfg_p.name == "default_config_win.json":
                continue
            try:
                if cfg_p.resolve() == Path(self.config_file).resolve():
                    continue
            except Exception:
                pass
            if cfg_p.exists():
                try:
                    data = json.loads(cfg_p.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        s_dict = data.setdefault("settings", {})
                        s_dict["malwarebazaar_api_key"] = clean_key
                        s_dict["abuse_ch_api_key"] = clean_key
                        cfg_p.write_text(json.dumps(data, indent=2), encoding="utf-8")
                except Exception:
                    pass

        # Update HKCU fallback when user clears or sets key so stale registry entries don't resurrect
        if sys.platform == "win32":
            try:
                import winreg
                with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, r"SOFTWARE\CrazyAlchemy", 0, winreg.KEY_SET_VALUE) as k:
                    winreg.SetValueEx(k, "AbuseChApiKey", 0, winreg.REG_SZ, clean_key)
            except Exception:
                pass

        return clean_key

    def get_setting(self, key: str, default: Any = None) -> Any:
        settings = self._config.get("settings", {})
        if key == "start_with_system" and "start_with_system" not in settings:
            return settings.get("autostart", default)
        if key == "autostart" and "autostart" not in settings:
            return settings.get("start_with_system", default)
        if key in ("malwarebazaar_api_key", "abuse_ch_api_key"):
            val = self.normalize_api_key(settings.get(key))
            if val:
                return val
            resolved = self.get_threat_feed_api_key()
            return resolved if resolved else default
        return settings.get(key, default)

    def update_settings(self, updates: Dict[str, Any]):
        with self._lock:
            if "settings" not in self._config:
                self._config["settings"] = {}
            self._config["settings"].update(updates)
            self.save_config()

    def set_setting(self, key: str, value: Any) -> None:
        """Updates a single persisted application setting."""
        self.update_settings({key: value})

    def set_autostart(self, enable: bool) -> bool:
        """Updates autostart setting and synchronizes Windows Startup / Run registry."""
        self.update_settings({"start_with_system": enable, "autostart": enable})
        start_min = bool(self.get_setting("start_minimized", False))
        return set_autostart_registry(enable, start_minimized=start_min)

    # ── Firewall Rules Backup & Restore ──────────────────────────────

    def backup_rules(self) -> Optional[str]:
        """Export Windows Firewall policy to timestamped backup file."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_path = BACKUP_DIR / f"wfw_backup_{timestamp}.wfw"
        try:
            import subprocess
            kwargs = {"check": True, "capture_output": True, "timeout": 10}
            if os.name == "nt":
                kwargs["creationflags"] = 0x08000000
            subprocess.run(['netsh', 'advfirewall', 'export', str(backup_path)], **kwargs)
            return str(backup_path)
        except Exception as e:
            logger.error(f"Failed to export firewall rules: {e}")
            return None

    def restore_rules(self, backup_path: str) -> bool:
        """Import Windows Firewall policy from backup file."""
        if not os.path.exists(backup_path):
            return False
        try:
            import subprocess
            kwargs = {"check": True, "capture_output": True, "timeout": 10}
            if os.name == "nt":
                kwargs["creationflags"] = 0x08000000
            subprocess.run(['netsh', 'advfirewall', 'import', backup_path], **kwargs)
            return True
        except Exception as e:
            logger.error(f"Failed to import firewall rules: {e}")
            return False


def set_autostart_registry(enable: bool, start_minimized: bool = True) -> bool:
    """
    Enables or disables auto-starting Crazy Alchemy on Windows sign-in.
    Registers Task Scheduler HighestAvailable task (CrazyAlchemyAutostart) when elevated,
    or falls back to HKCU Software\\Microsoft\\Windows\\CurrentVersion\\Run cleanly.
    """
    if sys.platform != "win32":
        return True

    success = False
    script_main = str(Path(__file__).resolve().parent.parent / "main_win.py")
    try:
        from backend.elevation_win import (
            is_elevated,
            register_elevation_bypass_task,
            register_hkcu_run_autostart,
            register_all_users_tray_autostart,
            clean_non_elevated_autostart_entries,
        )
        if enable:
            if is_elevated():
                task_ok = register_elevation_bypass_task(
                    script_path=script_main,
                    include_autostart=True,
                    autostart_minimized=start_minimized,
                )
                if task_ok:
                    clean_non_elevated_autostart_entries()
                    success = True
                    logger.info("Configured elevated autostart task for zero-UAC reboot startup.")
                try:
                    from backend.admin_auth import is_all_users_guest_lock_enabled
                    if is_all_users_guest_lock_enabled():
                        register_all_users_tray_autostart(script_path=script_main)
                except Exception:
                    pass
            if not success:
                success = register_hkcu_run_autostart(
                    script_path=script_main,
                    start_minimized=start_minimized,
                )
        else:
            import subprocess
            CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
            subprocess.run(["schtasks", "/delete", "/tn", "CrazyAlchemyAutostart", "/f"],
                           capture_output=True, creationflags=CREATE_NO_WINDOW)
            clean_non_elevated_autostart_entries(remove_hklm=True)
            logger.info("Removed Windows autostart task and registry entries.")
            success = True
    except Exception as e:
        logger.debug(f"Autostart configuration notice: {e}")

    # Invalidate cached autostart state after any mutation attempt
    global _AUTOSTART_CACHE
    _AUTOSTART_CACHE = (0.0, False)
    return success


_AUTOSTART_CACHE: Tuple[float, bool] = (0.0, False)


def is_autostart_registered() -> bool:
    """Checks if autostart task exists in Task Scheduler or registry (with timeout & 15s TTL cache)."""
    global _AUTOSTART_CACHE
    if sys.platform != "win32":
        return False
    now_m = time.monotonic()
    if _AUTOSTART_CACHE[0] > 0.0 and (now_m - _AUTOSTART_CACHE[0]) < 15.0:
        return _AUTOSTART_CACHE[1]
    found = False
    try:
        import subprocess
        CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
        res = subprocess.run(["schtasks", "/query", "/tn", "CrazyAlchemyAutostart"],
                             capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=5)
        if res.returncode == 0:
            found = True
    except Exception:
        pass
    if not found:
        try:
            import winreg
            run_key = r"Software\Microsoft\Windows\CurrentVersion\Run"
            for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
                try:
                    with winreg.OpenKey(root, run_key, 0, winreg.KEY_READ) as k:
                        for name in ["CrazyAlchemy", "VitoriusFirewallWin"]:
                            try:
                                val, _ = winreg.QueryValueEx(k, name)
                                if val:
                                    found = True
                                    break
                            except Exception:
                                pass
                except Exception:
                    continue
                if found:
                    break
        except Exception:
            pass
    _AUTOSTART_CACHE = (now_m, found)
    return found


# Module-level aliases for backward compatibility
def backup_rules() -> Optional[str]:
    return WindowsProfileManager().backup_rules()

def restore_rules(backup_path: str) -> bool:
    return WindowsProfileManager().restore_rules(backup_path)
