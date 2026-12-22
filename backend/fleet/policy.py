"""
Crazy Alchemy - Desired-State Policy Packs, Drift Detection & CanaryGate™

Computes deterministic Merkle-style digests of policy-owned settings so clients
detect drift instantaneously, and evaluates CanaryGate™ health invariants before
promoting fleet-wide rollouts beyond the canary ring.
"""

from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, List, Optional, Tuple

from backend.fleet.crypto import canonical_json_bytes
from backend.fleet.protocol import compute_settings_diff, validate_settings_patch


def compute_policy_digest(policy_pack: Dict[str, Any]) -> str:
    core = {
        "policy_id": str(policy_pack.get("policy_id") or ""),
        "version": int(policy_pack.get("version") or 1),
        "profile_name": str(policy_pack.get("profile_name") or ""),
        "settings": dict(sorted((policy_pack.get("settings") or {}).items())),
        "firewall_rules": list(policy_pack.get("firewall_rules") or []),
    }
    return hashlib.sha256(canonical_json_bytes(core)).hexdigest()


def evaluate_node_drift(
    current_settings: Dict[str, Any],
    current_profile: str,
    policy_pack: Dict[str, Any],
) -> Dict[str, Any]:
    desired_settings, _ = validate_settings_patch(policy_pack.get("settings") or {})
    settings_diff = compute_settings_diff(current_settings or {}, desired_settings)
    desired_prof = str(policy_pack.get("profile_name") or "").strip()
    profile_drift = bool(desired_prof and desired_prof != str(current_profile or "").strip())
    drifted = bool(settings_diff or profile_drift)
    return {
        "drifted": drifted,
        "status": "drifted" if drifted else "online",
        "settings_diff": settings_diff,
        "profile_drift": {
            "current": current_profile,
            "desired": desired_prof,
        } if profile_drift else None,
        "policy_digest": compute_policy_digest(policy_pack),
    }


def evaluate_canary_health(
    job: Dict[str, Any],
    nodes_by_id: Dict[str, Dict[str, Any]],
    *,
    now_epoch: Optional[float] = None,
) -> Tuple[str, str]:
    """
    Evaluates CanaryGate™ invariants for a job currently in `canary` state.
    Returns (action, reason):
      - ('hold', reason)      -> still observing canary ring
      - ('promote', reason)   -> canary ring healthy through hold window -> roll out to fleet
      - ('halt', reason)      -> regression detected -> pause rollout & alert admin
    """
    if str(job.get("status")) != "canary":
        return "none", ""
    now_ep = float(now_epoch if now_epoch is not None else time.time())
    targets = job.get("targets") or []
    canary_targets = [t for t in targets if t.get("ring") == "canary"]
    if not canary_targets:
        return "promote", "No canary targets assigned"

    for ct in canary_targets:
        st = str(ct.get("status") or "queued")
        nid = str(ct.get("node_id") or "")
        if st in ("failed", "rolled_back"):
            return "halt", f"Canary node {nid} reported status={st}"
        node = nodes_by_id.get(nid)
        if not node:
            continue
        if st == "ok":
            seen_ep = float(node.get("last_seen_epoch") or 0)
            if seen_ep > 0 and (now_ep - seen_ep) > 90:
                return "halt", f"Canary node {nid} stopped checking in after edit"
            import json
            try:
                health = json.loads(node.get("health_json") or "{}")
            except Exception:
                health = {}
            if health.get("winerror_10013_detected"):
                return "halt", f"Canary node {nid} triggered WinError 10013 self-block"
            if int(health.get("aegismind_fp_spike") or 0) >= 3:
                return "halt", f"Canary node {nid} reported AegisMind FP spike"
            if health.get("service_crashed"):
                return "halt", f"Canary node {nid} reported service crash"

    if not all(str(ct.get("status")) == "ok" for ct in canary_targets):
        return "hold", "Waiting for canary nodes to complete execution"

    started = float(job.get("canary_started_epoch") or 0)
    hold_sec = int(job.get("canary_hold_sec") or 0)
    if hold_sec > 0 and started > 0 and (now_ep - started) < hold_sec:
        rem = int(hold_sec - (now_ep - started))
        return "hold", f"Observing canary health ({rem}s remaining)"

    return "promote", "All canary invariants green"
