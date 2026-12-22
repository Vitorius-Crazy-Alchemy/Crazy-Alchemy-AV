"""
Crazy Alchemy - AlchemyMesh™ Zero-Broker LAN Fleet Control Plane

Provides dual-role Server / Client / Standalone fleet management:
  - Merkle-Lane content-addressed artifact store (CA-CAS)
  - WhisperPair™ UDP multicast discovery & SAS anti-spoof pairing
  - LanRelay™ authenticated peer-assisted signature fan-out
  - Deadman Rollback™ unbrickable remote firewall/policy edits
  - CanaryGate™ staged rollout health circuit breaker
  - HerdPulse™ cross-LAN IOC correlation & inoculation
  - LedgerLog™ tamper-evident hash-chained event streaming
"""

from __future__ import annotations

PROTOCOL_VERSION = "1.0"
DEFAULT_FLEET_PORT = 49400
DEFAULT_DISCOVERY_PORT = 49401
DEFAULT_RELAY_PORT = 49402
DEFAULT_DISCOVERY_GROUP = "239.255.77.84"

ROLE_STANDALONE = "standalone"
ROLE_SERVER = "server"
ROLE_CLIENT = "client"
VALID_ROLES = (ROLE_STANDALONE, ROLE_SERVER, ROLE_CLIENT)

FW_RULE_SERVER_TCP = "CrazyAlchemy_FleetServer_TCP"
FW_RULE_DISCOVERY_UDP = "CrazyAlchemy_WhisperPair_UDP"
FW_RULE_RELAY_TCP = "CrazyAlchemy_LanRelay_TCP"

from backend.fleet.config import (
    FleetPolicy,
    get_fleet_data_dir,
    load_fleet_policy,
    save_fleet_policy,
    provision_fleet_firewall_rules,
    remove_fleet_firewall_rules,
    handle_fleet_init_cli,
)

__all__ = [
    "PROTOCOL_VERSION",
    "DEFAULT_FLEET_PORT",
    "DEFAULT_DISCOVERY_PORT",
    "DEFAULT_RELAY_PORT",
    "DEFAULT_DISCOVERY_GROUP",
    "ROLE_STANDALONE",
    "ROLE_SERVER",
    "ROLE_CLIENT",
    "VALID_ROLES",
    "FW_RULE_SERVER_TCP",
    "FW_RULE_DISCOVERY_UDP",
    "FW_RULE_RELAY_TCP",
    "FleetPolicy",
    "get_fleet_data_dir",
    "load_fleet_policy",
    "save_fleet_policy",
    "provision_fleet_firewall_rules",
    "remove_fleet_firewall_rules",
    "handle_fleet_init_cli",
]
