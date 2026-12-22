"""
Crazy Alchemy - WhisperPair™ Zero-Config LAN Discovery Beacon

Uses UDP multicast (239.255.77.84:49401, TTL=1 so packets never cross routers)
to advertise ONLY public server metadata:
  server_id, server_name, port, protocol_ver, ca_fp_prefix, crypto_mode

NEVER transmits secrets, API keys, or enrollment tokens over multicast.
"""

from __future__ import annotations

import json
import logging
import socket
import struct
import threading
import time
from typing import Any, Dict, List, Optional

from backend.fleet.protocol import PROTOCOL_VERSION, is_allowed_lan_peer_ip, sanitize_node_name

logger = logging.getLogger("crazyalchemy.fleet.discovery")

DEFAULT_DISCOVERY_GROUP = "239.255.77.84"
DEFAULT_DISCOVERY_PORT = 49401
MAGIC = "CA_ALCHEMYMESH_V1"


def build_beacon_payload(
    server_id: str,
    server_name: str,
    fleet_port: int,
    ca_fingerprint: str,
    crypto_mode: str,
) -> bytes:
    msg = {
        "magic": MAGIC,
        "protocol": PROTOCOL_VERSION,
        "server_id": str(server_id)[:64],
        "server_name": sanitize_node_name(server_name, "CrazyAlchemy-Hub"),
        "port": int(fleet_port),
        "ca_fp_prefix": str(ca_fingerprint or "")[:16],
        "crypto_mode": str(crypto_mode or ""),
        "ts": int(time.time()),
    }
    return json.dumps(msg, separators=(",", ":")).encode("utf-8")


def parse_beacon_payload(raw: bytes, sender_ip: str) -> Optional[Dict[str, Any]]:
    if not is_allowed_lan_peer_ip(sender_ip):
        return None
    if not raw or len(raw) > 2048:
        return None
    try:
        data = json.loads(raw.decode("utf-8", errors="strict"))
    except Exception:
        return None
    if not isinstance(data, dict) or data.get("magic") != MAGIC:
        return None
    try:
        port = int(data.get("port", 0))
    except (ValueError, TypeError):
        return None
    if not (1 <= port <= 65535):
        return None
    server_id = str(data.get("server_id") or "").strip()[:64]
    if not server_id:
        return None
    return {
        "server_id": server_id,
        "server_name": sanitize_node_name(str(data.get("server_name") or ""), "FleetHub"),
        "ip": sender_ip,
        "port": port,
        "ca_fp_prefix": str(data.get("ca_fp_prefix") or "")[:16],
        "crypto_mode": str(data.get("crypto_mode") or "")[:32],
        "protocol": str(data.get("protocol") or ""),
        "seen_at": time.time(),
    }


class WhisperPairBeaconEmitter:
    """Periodically emits LAN-only (TTL=1) WhisperPair™ multicast discovery beacons."""

    def __init__(
        self,
        server_id: str,
        server_name: str,
        fleet_port: int,
        ca_fingerprint: str,
        crypto_mode: str,
        group: str = DEFAULT_DISCOVERY_GROUP,
        port: int = DEFAULT_DISCOVERY_PORT,
        interval_sec: float = 3.0,
    ):
        self.server_id = server_id
        self.server_name = server_name
        self.fleet_port = int(fleet_port)
        self.ca_fingerprint = ca_fingerprint
        self.crypto_mode = crypto_mode
        self.group = group
        self.port = int(port)
        self.interval_sec = max(0.5, float(interval_sec))
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="whisperpair-emitter")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=1.5)

    def _run(self) -> None:
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, struct.pack("b", 1))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, struct.pack("b", 1))
            payload = build_beacon_payload(
                self.server_id, self.server_name, self.fleet_port,
                self.ca_fingerprint, self.crypto_mode,
            )
            while not self._stop.is_set():
                try:
                    sock.sendto(payload, (self.group, self.port))
                except OSError as exc:
                    logger.debug(f"WhisperPair beacon send notice: {exc}")
                self._stop.wait(timeout=self.interval_sec)
        except Exception as exc:
            logger.debug(f"WhisperPair emitter notice: {exc}")
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def scan_for_servers(
    timeout_sec: float = 2.5,
    group: str = DEFAULT_DISCOVERY_GROUP,
    port: int = DEFAULT_DISCOVERY_PORT,
) -> List[Dict[str, Any]]:
    """Listens briefly for WhisperPair™ multicast beacons and returns unique LAN servers."""
    found: Dict[str, Dict[str, Any]] = {}
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", int(port)))
        mreq = struct.pack("4sl", socket.inet_aton(group), socket.INADDR_ANY)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, mreq)
        deadline = time.monotonic() + max(0.2, float(timeout_sec))
        while time.monotonic() < deadline:
            remaining = max(0.05, deadline - time.monotonic())
            sock.settimeout(remaining)
            try:
                raw, addr = sock.recvfrom(4096)
            except socket.timeout:
                break
            except OSError:
                break
            parsed = parse_beacon_payload(raw, str(addr[0]))
            if parsed:
                found[parsed["server_id"]] = parsed
    except Exception as exc:
        logger.debug(f"WhisperPair scan notice: {exc}")
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    return sorted(found.values(), key=lambda s: s.get("server_name", ""))
