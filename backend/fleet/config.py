"""
Crazy Alchemy - Fleet Policy Configuration & Windows Firewall Provisioning

Stores fleet role and settings cleanly inside the existing protected
`install_policy.json` (and mirrors role/host/port to HKLM\\SOFTWARE\\CrazyAlchemy)
so installers, updaters, services, and GUIs share one authoritative source.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import socket
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.paths import ensure_seeded_data, get_runtime_data_dir

logger = logging.getLogger("crazyalchemy.fleet.config")

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

DEFAULT_FLEET_PORT = 49400
DEFAULT_DISCOVERY_PORT = 49401
DEFAULT_RELAY_PORT = 49402

ROLE_STANDALONE = "standalone"
ROLE_SERVER = "server"
ROLE_CLIENT = "client"
VALID_ROLES = (ROLE_STANDALONE, ROLE_SERVER, ROLE_CLIENT)

FW_RULE_SERVER_TCP = "CrazyAlchemy_FleetServer_TCP"
FW_RULE_DISCOVERY_UDP = "CrazyAlchemy_WhisperPair_UDP"
FW_RULE_RELAY_TCP = "CrazyAlchemy_LanRelay_TCP"
ALL_FLEET_FW_RULES = (FW_RULE_SERVER_TCP, FW_RULE_DISCOVERY_UDP, FW_RULE_RELAY_TCP)

REG_POLICY_SUBKEY = r"SOFTWARE\CrazyAlchemy"


def _default_node_name() -> str:
    try:
        name = os.environ.get("COMPUTERNAME") or socket.gethostname() or "UNKNOWN-NODE"
        clean = "".join(ch for ch in str(name).strip() if ch.isalnum() or ch in "-_.")
        return clean[:64] or "UNKNOWN-NODE"
    except Exception:
        return "UNKNOWN-NODE"


@dataclass
class FleetPolicy:
    fleet_role: str = ROLE_STANDALONE
    fleet_port: int = DEFAULT_FLEET_PORT
    fleet_discovery_port: int = DEFAULT_DISCOVERY_PORT
    fleet_relay_port: int = DEFAULT_RELAY_PORT
    fleet_discovery_enabled: bool = True
    fleet_lan_relay_enabled: bool = True
    fleet_managed_lock: bool = False
    fleet_server_host: str = ""
    fleet_node_name: str = ""
    fleet_bind_host: str = "0.0.0.0"
    fleet_allow_internet_fallback: bool = True
    fleet_internet_fallback_hours: int = 48
    fleet_herdpulse_auto_inoculate: bool = False
    fleet_heartbeat_interval_sec: int = 15
    fleet_deadman_timeout_sec: int = 45
    fleet_allow_dev_plain_loopback: bool = False

    def __post_init__(self) -> None:
        role = str(self.fleet_role or ROLE_STANDALONE).strip().lower()
        self.fleet_role = role if role in VALID_ROLES else ROLE_STANDALONE
        self.fleet_port = _clamp_port(self.fleet_port, DEFAULT_FLEET_PORT)
        self.fleet_discovery_port = _clamp_port(self.fleet_discovery_port, DEFAULT_DISCOVERY_PORT)
        self.fleet_relay_port = _clamp_port(self.fleet_relay_port, DEFAULT_RELAY_PORT)
        self.fleet_server_host = str(self.fleet_server_host or "").strip()
        self.fleet_node_name = str(self.fleet_node_name or "").strip()[:64] or _default_node_name()
        self.fleet_bind_host = str(self.fleet_bind_host or "0.0.0.0").strip() or "0.0.0.0"
        self.fleet_internet_fallback_hours = max(1, min(720, int(self.fleet_internet_fallback_hours or 48)))
        self.fleet_heartbeat_interval_sec = max(3, min(300, int(self.fleet_heartbeat_interval_sec or 15)))
        self.fleet_deadman_timeout_sec = max(10, min(600, int(self.fleet_deadman_timeout_sec or 45)))
        self.fleet_discovery_enabled = bool(self.fleet_discovery_enabled)
        self.fleet_lan_relay_enabled = bool(self.fleet_lan_relay_enabled)
        self.fleet_managed_lock = bool(self.fleet_managed_lock)
        self.fleet_allow_internet_fallback = bool(self.fleet_allow_internet_fallback)
        self.fleet_herdpulse_auto_inoculate = bool(self.fleet_herdpulse_auto_inoculate)
        self.fleet_allow_dev_plain_loopback = bool(self.fleet_allow_dev_plain_loopback)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "FleetPolicy":
        if not isinstance(data, dict):
            return cls()
        kwargs: Dict[str, Any] = {}
        valid_fields = cls.__dataclass_fields__.keys()
        for k in valid_fields:
            if k in data and data[k] is not None:
                kwargs[k] = data[k]
        return cls(**kwargs)


def _clamp_port(val: Any, fallback: int) -> int:
    try:
        p = int(val)
        if 1 <= p <= 65535:
            return p
    except Exception:
        pass
    return fallback


def get_fleet_data_dir(data_dir: Optional[Path] = None) -> Path:
    """Returns guaranteed-writable directory for fleet state, PKI keys, CAS store, and DBs."""
    base = Path(data_dir) if data_dir is not None else ensure_seeded_data(get_runtime_data_dir())
    fleet_dir = base / "fleet"
    for sub in ("", "pki", "cas", "cas/chunks", "cas/manifests", "staging", "backups"):
        try:
            (fleet_dir / sub).mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            logger.debug(f"Fleet dir create notice ({sub}): {exc}")
    return fleet_dir


def get_fleet_policy_path(data_dir: Optional[Path] = None) -> Path:
    """
    Resolves policy JSON path. Isolated data_dir overrides use `<data_dir>/fleet/policy.json`
    so tests and portable installs never collide with machine-wide ProgramData.
    """
    if data_dir is not None or (os.environ.get("CRAZYALCHEMY_DATA_DIR") or "").strip():
        return get_fleet_data_dir(data_dir) / "policy.json"
    prog_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(prog_data) / "CrazyAlchemy" / "install_policy.json"


def harden_private_dir(path: Path) -> None:
    """Restricts a directory holding private keys / node secrets to SYSTEM & Administrators."""
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
        return
    try:
        subprocess.run(
            [
                "icacls.exe", str(path), "/inheritance:r",
                "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
            ],
            capture_output=True,
            creationflags=CREATE_NO_WINDOW,
            timeout=10,
        )
    except Exception as exc:
        logger.debug(f"ACL harden notice for {path}: {exc}")


def load_fleet_policy(data_dir: Optional[Path] = None) -> FleetPolicy:
    """Loads fleet policy from isolated override, ProgramData install_policy.json, or HKLM."""
    merged: Dict[str, Any] = {}

    if data_dir is None and not (os.environ.get("CRAZYALCHEMY_DATA_DIR") or "").strip() and sys.platform == "win32":
        try:
            import winreg
            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG_POLICY_SUBKEY, 0, access) as k:
                for reg_name, field_name in (
                    ("FleetRole", "fleet_role"),
                    ("FleetPort", "fleet_port"),
                    ("FleetServerHost", "fleet_server_host"),
                    ("FleetNodeName", "fleet_node_name"),
                    ("FleetManagedLock", "fleet_managed_lock"),
                ):
                    try:
                        val, _ = winreg.QueryValueEx(k, reg_name)
                        if field_name == "fleet_managed_lock":
                            merged[field_name] = bool(int(val))
                        else:
                            merged[field_name] = val
                    except OSError:
                        pass
        except OSError:
            pass

    p = get_fleet_policy_path(data_dir)
    if p.exists():
        try:
            raw = json.loads(p.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                for k in FleetPolicy.__dataclass_fields__.keys():
                    if k in raw:
                        merged[k] = raw[k]
        except Exception as exc:
            logger.debug(f"Fleet policy read notice ({p}): {exc}")

    return FleetPolicy.from_dict(merged)


def save_fleet_policy(policy: FleetPolicy, data_dir: Optional[Path] = None, write_registry: bool = True) -> bool:
    """Atomically persists fleet policy while preserving unrelated install_policy.json keys."""
    saved = False
    is_isolated = data_dir is not None or bool((os.environ.get("CRAZYALCHEMY_DATA_DIR") or "").strip())

    if write_registry and not is_isolated and sys.platform == "win32":
        try:
            import winreg
            access = winreg.KEY_SET_VALUE | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, REG_POLICY_SUBKEY, 0, access) as k:
                winreg.SetValueEx(k, "FleetRole", 0, winreg.REG_SZ, policy.fleet_role)
                winreg.SetValueEx(k, "FleetPort", 0, winreg.REG_DWORD, int(policy.fleet_port))
                winreg.SetValueEx(k, "FleetServerHost", 0, winreg.REG_SZ, policy.fleet_server_host)
                winreg.SetValueEx(k, "FleetNodeName", 0, winreg.REG_SZ, policy.fleet_node_name)
                winreg.SetValueEx(k, "FleetManagedLock", 0, winreg.REG_DWORD, 1 if policy.fleet_managed_lock else 0)
            saved = True
        except Exception as exc:
            logger.debug(f"HKLM fleet policy write notice: {exc}")

    try:
        p = get_fleet_policy_path(data_dir)
        p.parent.mkdir(parents=True, exist_ok=True)
        existing: Dict[str, Any] = {}
        if p.exists():
            try:
                loaded = json.loads(p.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except Exception:
                existing = {}
        existing.update(policy.to_dict())
        tmp = p.with_name(f"{p.name}.{os.getpid()}.tmp")
        tmp.write_text(json.dumps(existing, indent=2), encoding="utf-8")
        os.replace(tmp, p)
        if not is_isolated and sys.platform == "win32":
            try:
                from backend.admin_auth import get_install_guest_lock_policy
                # Preserve the same ProgramData ACL layout as admin_auth.py
                subprocess.run(
                    [
                        "icacls.exe", str(p.parent), "/inheritance:r",
                        "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
                        "*S-1-5-32-545:(OI)(CI)RX", "*S-1-5-32-546:(OI)(CI)RX",
                    ],
                    capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=5,
                )
            except Exception:
                pass
        saved = True
    except Exception as exc:
        logger.warning(f"Failed to persist fleet policy: {exc}")
    return saved


def save_client_bootstrap(
    server_host: str,
    server_port: int,
    enroll_token: str,
    node_name: str = "",
    data_dir: Optional[Path] = None,
) -> Path:
    """Stores pending one-shot enrollment intent; token is wiped right after pairing completes."""
    fleet_dir = get_fleet_data_dir(data_dir)
    harden_private_dir(fleet_dir)
    path = fleet_dir / "client_bootstrap.json"
    payload = {
        "server_host": str(server_host or "").strip(),
        "server_port": _clamp_port(server_port, DEFAULT_FLEET_PORT),
        "enroll_token": str(enroll_token or "").strip(),
        "node_name": str(node_name or "").strip()[:64] or _default_node_name(),
    }
    tmp = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    os.replace(tmp, path)
    if sys.platform != "win32":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    return path


def load_client_bootstrap(data_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    path = get_fleet_data_dir(data_dir) / "client_bootstrap.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("server_host") and data.get("enroll_token"):
            return data
    except Exception as exc:
        logger.debug(f"Bootstrap read notice: {exc}")
    return None


def shred_client_bootstrap(data_dir: Optional[Path] = None) -> None:
    """Overwrites and removes client_bootstrap.json once enrollment succeeds."""
    path = get_fleet_data_dir(data_dir) / "client_bootstrap.json"
    if not path.exists():
        return
    try:
        size = max(64, path.stat().st_size)
        path.write_bytes(b"\x00" * size)
        path.unlink(missing_ok=True)
    except OSError as exc:
        logger.debug(f"Bootstrap shred notice: {exc}")


def build_fleet_firewall_commands(policy: FleetPolicy) -> List[List[str]]:
    """
    Returns netsh advfirewall commands scoping all AlchemyMesh rules strictly to
    Private & Domain profiles and LocalSubnet — never Public Wi-Fi or WAN.
    """
    cmds: List[List[str]] = []
    for name in ALL_FLEET_FW_RULES:
        cmds.append(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])

    if policy.fleet_role == ROLE_SERVER:
        cmds.append([
            "netsh", "advfirewall", "firewall", "add", "rule",
            f"name={FW_RULE_SERVER_TCP}",
            "dir=in", "action=allow", "protocol=TCP",
            f"localport={int(policy.fleet_port)}",
            "profile=private,domain", "remoteip=LocalSubnet",
            "description=Crazy Alchemy AlchemyMesh Fleet Server (LAN Private/Domain only)",
        ])
        if policy.fleet_discovery_enabled:
            cmds.append([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={FW_RULE_DISCOVERY_UDP}",
                "dir=in", "action=allow", "protocol=UDP",
                f"localport={int(policy.fleet_discovery_port)}",
                "profile=private,domain", "remoteip=LocalSubnet",
                "description=Crazy Alchemy WhisperPair LAN Discovery Beacon",
            ])
    elif policy.fleet_role == ROLE_CLIENT:
        if policy.fleet_lan_relay_enabled:
            cmds.append([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={FW_RULE_RELAY_TCP}",
                "dir=in", "action=allow", "protocol=TCP",
                f"localport={int(policy.fleet_relay_port)}",
                "profile=private,domain", "remoteip=LocalSubnet",
                "description=Crazy Alchemy LanRelay Peer Signature Fan-Out (Signed Chunks Only)",
            ])
        if policy.fleet_discovery_enabled:
            cmds.append([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={FW_RULE_DISCOVERY_UDP}",
                "dir=in", "action=allow", "protocol=UDP",
                f"localport={int(policy.fleet_discovery_port)}",
                "profile=private,domain", "remoteip=LocalSubnet",
                "description=Crazy Alchemy WhisperPair LAN Discovery Listener",
            ])
    return cmds


def provision_fleet_firewall_rules(policy: FleetPolicy) -> Tuple[bool, List[str]]:
    """Applies Private/Domain-scoped Windows Firewall rules for the configured fleet role."""
    errors: List[str] = []
    if sys.platform != "win32":
        return True, errors
    for cmd in build_fleet_firewall_commands(policy):
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, creationflags=CREATE_NO_WINDOW, timeout=15)
            # 'delete rule' returns non-zero when rule didn't exist yet — ignore delete misses.
            if "delete" not in cmd and res.returncode != 0:
                err = (res.stderr or res.stdout or "").strip()
                if err:
                    errors.append(f"{cmd[5]}: {err}")
        except Exception as exc:
            if "delete" not in cmd:
                errors.append(str(exc))
    return (len(errors) == 0), errors


def remove_fleet_firewall_rules() -> bool:
    """Deletes all AlchemyMesh firewall rules cleanly (used on uninstall or switch to standalone)."""
    if sys.platform != "win32":
        return True
    ok = True
    for name in ALL_FLEET_FW_RULES:
        try:
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"],
                capture_output=True, creationflags=CREATE_NO_WINDOW, timeout=10,
            )
        except Exception:
            ok = False
    return ok


def handle_fleet_init_cli(argv: List[str], data_dir: Optional[Path] = None) -> int:
    """
    CLI entry point invoked by Inno Setup / setup_win.py / admin scripts:
      CrazyAlchemy.exe --fleet-init --role server --fleet-port 49400
      CrazyAlchemy.exe --fleet-init --role client --server-host 192.168.1.10 --enroll-token-file ...
    """
    parser = argparse.ArgumentParser(prog="CrazyAlchemy --fleet-init", add_help=True)
    parser.add_argument("--role", choices=VALID_ROLES, default=ROLE_STANDALONE)
    parser.add_argument("--fleet-port", type=int, default=DEFAULT_FLEET_PORT)
    parser.add_argument("--discovery-port", type=int, default=DEFAULT_DISCOVERY_PORT)
    parser.add_argument("--relay-port", type=int, default=DEFAULT_RELAY_PORT)
    parser.add_argument("--server-host", default="")
    parser.add_argument("--node-name", default="")
    parser.add_argument("--enroll-token", default="")
    parser.add_argument("--enroll-token-file", default="")
    parser.add_argument("--managed-lock", action="store_true")
    parser.add_argument("--no-managed-lock", action="store_true")
    parser.add_argument("--no-discovery", action="store_true")
    parser.add_argument("--no-lan-relay", action="store_true")
    parser.add_argument("--skip-firewall", action="store_true")
    args = parser.parse_args([a for a in argv if a != "--fleet-init"])

    policy = FleetPolicy(
        fleet_role=args.role,
        fleet_port=args.fleet_port,
        fleet_discovery_port=args.discovery_port,
        fleet_relay_port=args.relay_port,
        fleet_discovery_enabled=not args.no_discovery,
        fleet_lan_relay_enabled=not args.no_lan_relay,
        fleet_managed_lock=bool(args.managed_lock and not args.no_managed_lock),
        fleet_server_host=args.server_host,
        fleet_node_name=args.node_name,
    )
    ok = save_fleet_policy(policy, data_dir=data_dir)
    if not ok:
        print("[!] Failed to persist fleet policy.", file=sys.stderr)
        return 1

    # Read and shred enrollment token file when provided (avoids lingering on cmdline)
    token = str(args.enroll_token or "").strip()
    if args.enroll_token_file:
        tf = Path(args.enroll_token_file)
        if tf.is_file():
            try:
                token = tf.read_text(encoding="utf-8").strip()
                tf.write_bytes(b"\x00" * max(64, tf.stat().st_size))
                tf.unlink(missing_ok=True)
            except OSError as exc:
                logger.debug(f"Token file cleanup notice: {exc}")

    if policy.fleet_role == ROLE_CLIENT and policy.fleet_server_host and token:
        save_client_bootstrap(
            server_host=policy.fleet_server_host,
            server_port=policy.fleet_port,
            enroll_token=token,
            node_name=policy.fleet_node_name,
            data_dir=data_dir,
        )

    if policy.fleet_role == ROLE_SERVER:
        from backend.fleet.crypto import ensure_server_pki
        ensure_server_pki(get_fleet_data_dir(data_dir) / "pki")

    if not args.skip_firewall:
        fw_ok, fw_errs = provision_fleet_firewall_rules(policy)
        if not fw_ok:
            logger.warning(f"Fleet firewall rule notices: {fw_errs}")

    print(f"[✓] AlchemyMesh™ role configured: {policy.fleet_role} (port {policy.fleet_port})")
    return 0
