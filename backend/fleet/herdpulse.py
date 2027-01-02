"""
Crazy Alchemy - HerdPulse™ Cross-LAN Collective Threat Inoculation

When one Client detects a new malware hash, TrapNet intruder IP, malicious domain,
or confirmed AegisMind P4/P5 incident, HerdPulse™ correlates sightings across the LAN
and lets the Server inoculate every other Client in 1 click (or automatically when
`auto_inoculate` is enabled and corroboration thresholds are met).
"""

from __future__ import annotations

import logging
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.fleet.protocol import is_allowed_lan_peer_ip, is_valid_domain, is_valid_md5, is_valid_sha256

logger = logging.getLogger("crazyalchemy.fleet.herdpulse")

VALID_IOC_TYPES = frozenset({"sha256", "md5", "ip", "domain"})


def validate_ioc_candidate(ioc_type: str, ioc_value: str) -> Tuple[bool, str]:
    t = str(ioc_type or "").strip().lower()
    v = str(ioc_value or "").strip()
    if t not in VALID_IOC_TYPES:
        return False, f"Unsupported IOC type: {t}"
    if t == "sha256":
        return (is_valid_sha256(v), "Invalid or trivial SHA-256")
    if t == "md5":
        return (is_valid_md5(v), "Invalid or trivial MD5")
    if t == "domain":
        return (is_valid_domain(v), "Invalid domain")
    if t == "ip":
        # Safety: NEVER let HerdPulse inoculate (block) LAN/loopback/link-local peers!
        import ipaddress
        try:
            addr = ipaddress.ip_address(v)
            if (
                addr.is_loopback
                or addr.is_private
                or addr.is_link_local
                or addr.is_multicast
                or addr.is_unspecified
                or (isinstance(addr, ipaddress.IPv4Address) and addr in ipaddress.ip_network("100.64.0.0/10"))
            ):
                return False, "Refusing to create fleet block IOC for protected/LAN IP"
            return True, "ok"
        except ValueError:
            return False, "Invalid IP address"
    return False, "Unknown IOC"


class HerdPulseCorrelator:
    """Server-side IOC correlator & fleet inoculation dispatcher."""

    def __init__(
        self,
        server_db: Any,
        *,
        auto_inoculate: bool = False,
        corroboration_threshold: int = 2,
        on_inoculate: Optional[Callable[[Dict[str, Any]], Dict[str, Any]]] = None,
    ):
        self.db = server_db
        self.auto_inoculate = bool(auto_inoculate)
        self.corroboration_threshold = max(1, int(corroboration_threshold))
        self.on_inoculate = on_inoculate

    def ingest_candidate(
        self,
        node_id: str,
        ioc_type: str,
        ioc_value: str,
        family_or_reason: str = "",
        severity: str = "high",
        confirmed_malicious: bool = False,
    ) -> Dict[str, Any]:
        ok, err = validate_ioc_candidate(ioc_type, ioc_value)
        if not ok:
            return {"accepted": False, "error": err}
        norm_type = str(ioc_type).strip().lower()
        norm_val = str(ioc_value).strip().lower()
        sev = str(severity or "high").lower()
        if sev not in ("low", "medium", "high", "critical"):
            sev = "high"

        rec = self.db.record_herdpulse_ioc(
            ioc_type=norm_type,
            ioc_value=norm_val,
            family_or_reason=str(family_or_reason or "HerdPulse IOC")[:128],
            severity=sev,
            node_id=node_id,
        )

        inoculated = False
        should_auto = (
            self.auto_inoculate
            and rec.get("status") == "candidate"
            and (int(rec.get("sighting_count") or 0) >= self.corroboration_threshold or bool(confirmed_malicious))
        )
        if should_auto and self.on_inoculate is not None:
            try:
                res = self.on_inoculate(rec)
                if isinstance(res, dict) and res.get("action") in ("noop", "skipped", "error"):
                    pass
                else:
                    self.db.set_herdpulse_status(rec["ioc_id"], "inoculated")
                    rec["status"] = "inoculated"
                    inoculated = True
            except Exception as exc:
                logger.warning(f"HerdPulse auto-inoculate error: {exc}")

        return {"accepted": True, "ioc": rec, "auto_inoculated": inoculated}

    def inoculate_now(self, ioc_id: str) -> Tuple[bool, str]:
        matches = [r for r in self.db.list_herdpulse_iocs() if r["ioc_id"] == ioc_id]
        if not matches:
            return False, "IOC not found"
        rec = matches[0]
        if self.on_inoculate is None:
            return False, "Inoculation handler not configured"
        res = self.on_inoculate(rec)
        if isinstance(res, dict) and res.get("action") in ("noop", "skipped", "error"):
            return False, f"Inoculation skipped ({res.get('reason') or res.get('action')})"
        self.db.set_herdpulse_status(ioc_id, "inoculated")
        return True, f"Inoculated fleet against {rec['ioc_type']}:{rec['ioc_value'][:24]}"
