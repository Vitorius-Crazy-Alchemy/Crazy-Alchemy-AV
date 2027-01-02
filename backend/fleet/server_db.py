"""
Crazy Alchemy - Fleet Server SQLite Storage (fleet_server.db & fleet_logs.db)

Separates operational state (nodes, tokens, policy packs, jobs, HerdPulse IOCs)
from high-volume LedgerLog™ event streams so log ingestion never contends with
control-plane heartbeats or edits.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sqlite3
import threading
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.fleet.crypto import canonical_json_bytes, hash_token
from backend.time_utils import local_now_iso

GENESIS_LOG_HASH = "0" * 64


def compute_log_chain_hash(prev_hash: str, entry: Dict[str, Any]) -> str:
    """Computes deterministic LedgerLog™ chain hash over (prev_hash || canonical entry)."""
    payload = f"{prev_hash}|".encode("utf-8") + canonical_json_bytes(entry)
    return hashlib.sha256(payload).hexdigest()


class FleetServerDB:
    """Thread-safe SQLite storage manager for AlchemyMesh™ Server Hub."""

    def __init__(self, fleet_dir: Path):
        self.fleet_dir = Path(fleet_dir)
        self.fleet_dir.mkdir(parents=True, exist_ok=True)
        self.state_db = self.fleet_dir / "fleet_server.db"
        self.logs_db = self.fleet_dir / "fleet_logs.db"
        self._state_lock = threading.RLock()
        self._logs_lock = threading.RLock()
        self._init_schemas()

    def _connect(self, path: Path) -> sqlite3.Connection:
        conn = sqlite3.connect(str(path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        except sqlite3.OperationalError:
            pass
        return conn

    def _init_schemas(self) -> None:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS nodes (
                    node_id TEXT PRIMARY KEY,
                    display_name TEXT NOT NULL,
                    hostname TEXT DEFAULT '',
                    ip_address TEXT DEFAULT '',
                    os_version TEXT DEFAULT '',
                    app_version TEXT DEFAULT '',
                    group_name TEXT DEFAULT 'Default',
                    policy_id TEXT DEFAULT '',
                    crypto_mode TEXT DEFAULT 'hmac-sha256',
                    node_secret_hex TEXT DEFAULT '',
                    cert_serial TEXT DEFAULT '',
                    role_lock INTEGER DEFAULT 0,
                    status TEXT DEFAULT 'offline',
                    last_seen TEXT DEFAULT '',
                    last_seen_epoch REAL DEFAULT 0,
                    hash_count INTEGER DEFAULT 0,
                    domain_count INTEGER DEFAULT 0,
                    yara_digest TEXT DEFAULT '',
                    active_profile TEXT DEFAULT '',
                    panic_mode INTEGER DEFAULT 0,
                    config_rev INTEGER DEFAULT 0,
                    merkle_roots_json TEXT DEFAULT '{}',
                    last_log_seq INTEGER DEFAULT 0,
                    last_log_hash TEXT DEFAULT '',
                    log_tamper_flag INTEGER DEFAULT 0,
                    health_json TEXT DEFAULT '{}',
                    config_snapshot_json TEXT DEFAULT '{}',
                    tags_json TEXT DEFAULT '[]',
                    relay_port INTEGER DEFAULT 0,
                    relay_enabled INTEGER DEFAULT 0,
                    enrolled_at TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS pending_enrollments (
                    req_id TEXT PRIMARY KEY,
                    token_id TEXT NOT NULL,
                    node_name TEXT NOT NULL,
                    hostname TEXT DEFAULT '',
                    ip_address TEXT DEFAULT '',
                    os_version TEXT DEFAULT '',
                    app_version TEXT DEFAULT '',
                    hw_id TEXT DEFAULT '',
                    csr_pem TEXT DEFAULT '',
                    client_nonce TEXT DEFAULT '',
                    sas_code TEXT NOT NULL,
                    crypto_mode TEXT NOT NULL,
                    default_group TEXT DEFAULT 'Default',
                    status TEXT DEFAULT 'pending', -- pending | approved | rejected | expired
                    issued_node_id TEXT DEFAULT '',
                    issued_cert_pem TEXT DEFAULT '',
                    issued_secret_hex TEXT DEFAULT '',
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );

                CREATE TABLE IF NOT EXISTS enroll_tokens (
                    token_id TEXT PRIMARY KEY,
                    token_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at REAL NOT NULL,
                    max_uses INTEGER DEFAULT 1,
                    used_count INTEGER DEFAULT 0,
                    auto_approve INTEGER DEFAULT 0,
                    default_group TEXT DEFAULT 'Default',
                    created_by TEXT DEFAULT 'admin'
                );

                CREATE TABLE IF NOT EXISTS revoked_certs (
                    cert_serial TEXT PRIMARY KEY,
                    node_id TEXT,
                    revoked_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS policy_packs (
                    policy_id TEXT PRIMARY KEY,
                    name TEXT NOT NULL UNIQUE,
                    version INTEGER DEFAULT 1,
                    settings_json TEXT NOT NULL,
                    profile_name TEXT DEFAULT '',
                    firewall_rules_json TEXT DEFAULT '[]',
                    exclusions_json TEXT DEFAULT '[]',
                    description TEXT DEFAULT '',
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS jobs (
                    job_id TEXT PRIMARY KEY,
                    job_type TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    created_by TEXT DEFAULT 'admin',
                    created_at TEXT NOT NULL,
                    created_epoch REAL NOT NULL,
                    canary_ring_json TEXT DEFAULT '[]',
                    canary_hold_sec INTEGER DEFAULT 0,
                    canary_started_epoch REAL DEFAULT 0,
                    deadman_sec INTEGER DEFAULT 45,
                    rollback_payload_json TEXT DEFAULT '{}',
                    status TEXT DEFAULT 'queued',
                    summary TEXT DEFAULT ''
                );

                CREATE TABLE IF NOT EXISTS job_targets (
                    job_id TEXT NOT NULL,
                    node_id TEXT NOT NULL,
                    ring TEXT DEFAULT 'all', -- canary | rest | all
                    status TEXT DEFAULT 'queued', -- queued | dispatched | ok | failed | rolled_back | skipped
                    command_id TEXT DEFAULT '',
                    result_json TEXT DEFAULT '{}',
                    updated_at TEXT NOT NULL,
                    PRIMARY KEY (job_id, node_id)
                );

                CREATE TABLE IF NOT EXISTS custom_hashes (
                    hash_sha256 TEXT PRIMARY KEY,
                    hash_md5 TEXT DEFAULT '',
                    malware_family TEXT NOT NULL,
                    threat_category TEXT NOT NULL,
                    severity TEXT DEFAULT 'critical',
                    source TEXT DEFAULT 'FleetAdmin',
                    date_added TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS herdpulse_iocs (
                    ioc_id TEXT PRIMARY KEY,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL,
                    family_or_reason TEXT DEFAULT '',
                    severity TEXT DEFAULT 'high',
                    reported_by_json TEXT DEFAULT '[]',
                    sighting_count INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'candidate', -- candidate | inoculated | dismissed
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    UNIQUE(ioc_type, ioc_value)
                );

                CREATE TABLE IF NOT EXISTS server_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT
                );
            """)
            conn.commit()

        with self._logs_lock, closing(self._connect(self.logs_db)) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS fleet_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    node_id TEXT NOT NULL,
                    node_name TEXT DEFAULT '',
                    seq INTEGER NOT NULL,
                    record_hash TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    timestamp TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    source_engine TEXT DEFAULT 'firewall',
                    message TEXT NOT NULL,
                    details_json TEXT DEFAULT '{}',
                    ingested_at TEXT NOT NULL,
                    UNIQUE(node_id, seq)
                );
                CREATE INDEX IF NOT EXISTS idx_fe_node_ts ON fleet_events(node_id, id DESC);
                CREATE INDEX IF NOT EXISTS idx_fe_sev_ts ON fleet_events(severity, id DESC);
                CREATE INDEX IF NOT EXISTS idx_fe_type_ts ON fleet_events(event_type, id DESC);
            """)
            conn.commit()

    # ── Meta helpers ──────────────────────────────────────────────────

    def get_meta(self, key: str, default: str = "") -> str:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute("SELECT value FROM server_meta WHERE key = ?", (key,)).fetchone()
            return str(row["value"]) if row else default

    def set_meta(self, key: str, value: str) -> None:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute("INSERT OR REPLACE INTO server_meta (key, value) VALUES (?, ?)", (key, str(value)))
            conn.commit()

    def bump_artifact_version(self, domain: str) -> int:
        key = f"artifact_ver:{domain}"
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute("SELECT value FROM server_meta WHERE key = ?", (key,)).fetchone()
            nxt = (int(row["value"]) if row else 0) + 1
            conn.execute("INSERT OR REPLACE INTO server_meta (key, value) VALUES (?, ?)", (key, str(nxt)))
            conn.commit()
            return nxt

    # ── Enrollment tokens & pending requests ──────────────────────────

    def create_enroll_token(
        self,
        token_plaintext: str,
        *,
        ttl_sec: int = 900,
        max_uses: int = 1,
        auto_approve: bool = False,
        default_group: str = "Default",
        created_by: str = "admin",
    ) -> Dict[str, Any]:
        token_id = f"tok-{uuid.uuid4().hex[:10]}"
        now_ep = time.time()
        exp_ep = now_ep + max(60, int(ttl_sec))
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute(
                """INSERT INTO enroll_tokens
                   (token_id, token_hash, created_at, expires_at, max_uses, used_count, auto_approve, default_group, created_by)
                   VALUES (?, ?, ?, ?, ?, 0, ?, ?, ?)""",
                (
                    token_id, hash_token(token_plaintext), local_now_iso(), exp_ep,
                    max(1, int(max_uses)), 1 if auto_approve else 0, default_group or "Default", created_by,
                ),
            )
            conn.commit()
        return {
            "token_id": token_id,
            "expires_at": exp_ep,
            "max_uses": max(1, int(max_uses)),
            "auto_approve": bool(auto_approve),
            "default_group": default_group or "Default",
        }

    def validate_and_consume_token(self, token_plaintext: str) -> Optional[Dict[str, Any]]:
        t_hash = hash_token(token_plaintext)
        now_ep = time.time()
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM enroll_tokens WHERE token_hash = ? AND expires_at >= ? AND used_count < max_uses",
                (t_hash, now_ep),
            ).fetchone()
            if not row:
                conn.rollback()
                return None
            cur = conn.execute(
                "UPDATE enroll_tokens SET used_count = used_count + 1 WHERE token_id = ? AND used_count < max_uses AND expires_at >= ?",
                (row["token_id"], now_ep),
            )
            if cur.rowcount != 1:
                conn.rollback()
                return None
            conn.commit()
            return dict(row)

    def create_pending_enrollment(self, **kwargs: Any) -> Dict[str, Any]:
        req_id = f"enr-{uuid.uuid4().hex[:12]}"
        now_ep = time.time()
        exp_ep = now_ep + 300
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute(
                """INSERT INTO pending_enrollments
                   (req_id, token_id, node_name, hostname, ip_address, os_version, app_version,
                    hw_id, csr_pem, client_nonce, sas_code, crypto_mode, default_group, status, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)""",
                (
                    req_id, kwargs["token_id"], kwargs["node_name"],
                    kwargs.get("hostname", ""), kwargs.get("ip_address", ""),
                    kwargs.get("os_version", ""), kwargs.get("app_version", ""),
                    kwargs.get("hw_id", ""), kwargs.get("csr_pem", ""),
                    kwargs.get("client_nonce", ""), kwargs["sas_code"],
                    kwargs["crypto_mode"], kwargs.get("default_group", "Default"),
                    now_ep, exp_ep,
                ),
            )
            conn.commit()
        return {"req_id": req_id, "sas_code": kwargs["sas_code"], "expires_at": exp_ep}

    def list_pending_enrollments(self) -> List[Dict[str, Any]]:
        now_ep = time.time()
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute("UPDATE pending_enrollments SET status='expired' WHERE status='pending' AND expires_at < ?", (now_ep,))
            conn.commit()
            rows = conn.execute(
                "SELECT * FROM pending_enrollments WHERE status='pending' ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def get_pending_enrollment(self, req_id: str) -> Optional[Dict[str, Any]]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute("SELECT * FROM pending_enrollments WHERE req_id = ?", (req_id,)).fetchone()
            return dict(row) if row else None

    def finalize_pending_enrollment(
        self,
        req_id: str,
        *,
        approved: bool,
        node_id: str = "",
        cert_pem: str = "",
        cert_serial: str = "",
        secret_hex: str = "",
    ) -> Optional[Dict[str, Any]]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute("SELECT * FROM pending_enrollments WHERE req_id = ?", (req_id,)).fetchone()
            if not row or row["status"] != "pending":
                return None
            if not approved:
                conn.execute("UPDATE pending_enrollments SET status='rejected' WHERE req_id = ?", (req_id,))
                conn.commit()
                return {"status": "rejected", "req_id": req_id}
            conn.execute(
                """UPDATE pending_enrollments
                   SET status='approved', issued_node_id=?, issued_cert_pem=?, issued_secret_hex=?
                   WHERE req_id = ?""",
                (node_id, cert_pem, secret_hex, req_id),
            )
            conn.execute(
                """INSERT OR REPLACE INTO nodes
                   (node_id, display_name, hostname, ip_address, os_version, app_version,
                    group_name, crypto_mode, node_secret_hex, cert_serial, status, last_seen,
                    last_seen_epoch, enrolled_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'online', ?, ?, ?)""",
                (
                    node_id, row["node_name"], row["hostname"], row["ip_address"],
                    row["os_version"], row["app_version"], row["default_group"] or "Default",
                    row["crypto_mode"], secret_hex, cert_serial,
                    local_now_iso(), time.time(), local_now_iso(),
                ),
            )
            conn.commit()
            return {"status": "approved", "node_id": node_id, "req_id": req_id}

    def list_tokens(self) -> List[Dict[str, Any]]:
        now_ep = time.time()
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            rows = conn.execute(
                "SELECT token_id, created_at, expires_at, max_uses, used_count, auto_approve, default_group, created_by "
                "FROM enroll_tokens WHERE expires_at >= ? ORDER BY expires_at DESC",
                (now_ep,),
            ).fetchall()
            return [dict(r) for r in rows]

    # ── Nodes & Revocation ────────────────────────────────────────────

    def get_node(self, node_id: str) -> Optional[Dict[str, Any]]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute("SELECT * FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
            return dict(row) if row else None

    def list_nodes(self, online_timeout_sec: int = 60) -> List[Dict[str, Any]]:
        now_ep = time.time()
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            rows = conn.execute("SELECT * FROM nodes ORDER BY display_name ASC").fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                d.pop("node_secret_hex", None)  # never expose node secrets in list APIs/UI
                if d["status"] not in ("revoked", "pending"):
                    seen_ep = float(d.get("last_seen_epoch") or 0)
                    if seen_ep <= 0 or (now_ep - seen_ep) > online_timeout_sec:
                        d["effective_status"] = "offline"
                    elif d["status"] == "drifted":
                        d["effective_status"] = "drifted"
                    else:
                        d["effective_status"] = "online"
                else:
                    d["effective_status"] = d["status"]
                out.append(d)
            return out

    def update_node_heartbeat(self, node_id: str, ip_address: str, payload: Dict[str, Any]) -> None:
        now_ep = time.time()
        now_iso = local_now_iso()
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            cur = conn.execute("SELECT status FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
            if not cur or cur["status"] == "revoked":
                return
            next_status = str(payload.get("drift_status") or "online")
            if next_status not in ("online", "drifted"):
                next_status = "online"
            conn.execute(
                """UPDATE nodes SET
                   ip_address = ?,
                   app_version = COALESCE(NULLIF(?, ''), app_version),
                   os_version = COALESCE(NULLIF(?, ''), os_version),
                   hostname = COALESCE(NULLIF(?, ''), hostname),
                   status = ?,
                   last_seen = ?,
                   last_seen_epoch = ?,
                   hash_count = ?,
                   domain_count = ?,
                   yara_digest = ?,
                   active_profile = ?,
                   panic_mode = ?,
                   config_rev = ?,
                   merkle_roots_json = ?,
                   health_json = ?,
                   relay_port = ?,
                   relay_enabled = ?,
                   role_lock = ?
                   WHERE node_id = ?""",
                (
                    ip_address,
                    str(payload.get("app_version") or ""),
                    str(payload.get("os_version") or ""),
                    str(payload.get("hostname") or ""),
                    next_status,
                    now_iso,
                    now_ep,
                    int(payload.get("hash_count") or 0),
                    int(payload.get("domain_count") or 0),
                    str(payload.get("yara_digest") or "")[:64],
                    str(payload.get("active_profile") or "")[:64],
                    1 if payload.get("panic_mode") else 0,
                    int(payload.get("config_rev") or 0),
                    json.dumps(payload.get("merkle_roots") or {}),
                    json.dumps(payload.get("health") or {}),
                    int(payload.get("relay_port") or 0),
                    1 if payload.get("relay_enabled") else 0,
                    1 if payload.get("managed_lock") else 0,
                    node_id,
                ),
            )
            conn.commit()

    def update_node_config_snapshot(self, node_id: str, snapshot: Dict[str, Any]) -> None:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute(
                "UPDATE nodes SET config_snapshot_json = ?, config_rev = ? WHERE node_id = ?",
                (json.dumps(snapshot), int(snapshot.get("config_rev") or 0), node_id),
            )
            conn.commit()

    def set_node_group(self, node_id: str, group_name: str) -> None:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute("UPDATE nodes SET group_name = ? WHERE node_id = ?", (str(group_name or "Default")[:48], node_id))
            conn.commit()

    def assign_policy_to_node(self, node_id: str, policy_id: str) -> None:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute("UPDATE nodes SET policy_id = ? WHERE node_id = ?", (policy_id, node_id))
            conn.commit()

    def revoke_node(self, node_id: str) -> bool:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute("SELECT cert_serial FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
            if not row:
                return False
            serial = str(row["cert_serial"] or "").strip()
            if serial:
                conn.execute(
                    "INSERT OR REPLACE INTO revoked_certs (cert_serial, node_id, revoked_at) VALUES (?, ?, ?)",
                    (serial.lower(), node_id, local_now_iso()),
                )
            conn.execute("UPDATE nodes SET status='revoked', node_secret_hex='' WHERE node_id = ?", (node_id,))
            conn.commit()
            return True

    def is_cert_revoked(self, serial_hex: str) -> bool:
        clean = str(serial_hex or "").lstrip("0").lower()
        if not clean:
            return False
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute("SELECT 1 FROM revoked_certs WHERE LOWER(LTRIM(cert_serial, '0')) = ?", (clean,)).fetchone()
            return row is not None

    def get_relay_peers(self, exclude_node_id: str, domain: str, root_hash: str, max_peers: int = 3) -> List[Dict[str, Any]]:
        """Returns up to N fresh, online LanRelay™ peers that already hold the verified root_hash."""
        cutoff = time.time() - 90
        peers: List[Dict[str, Any]] = []
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            rows = conn.execute(
                """SELECT node_id, ip_address, relay_port, merkle_roots_json
                   FROM nodes
                   WHERE node_id != ? AND status IN ('online', 'drifted')
                     AND relay_enabled = 1 AND relay_port > 0 AND last_seen_epoch >= ?""",
                (exclude_node_id, cutoff),
            ).fetchall()
            for r in rows:
                try:
                    roots = json.loads(r["merkle_roots_json"] or "{}")
                except Exception:
                    roots = {}
                if roots.get(domain) == root_hash and r["ip_address"]:
                    peers.append({
                        "node_id": r["node_id"],
                        "ip": r["ip_address"],
                        "port": int(r["relay_port"]),
                    })
                    if len(peers) >= max_peers:
                        break
        return peers

    # ── Policy Packs ──────────────────────────────────────────────────

    def upsert_policy_pack(
        self,
        name: str,
        settings: Dict[str, Any],
        *,
        profile_name: str = "",
        firewall_rules: Optional[List[Dict[str, Any]]] = None,
        exclusions: Optional[List[Dict[str, Any]]] = None,
        description: str = "",
    ) -> Dict[str, Any]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            existing = conn.execute("SELECT policy_id, version FROM policy_packs WHERE name = ?", (name,)).fetchone()
            if existing:
                pid = str(existing["policy_id"])
                ver = int(existing["version"]) + 1
            else:
                pid = f"pol-{uuid.uuid4().hex[:10]}"
                ver = 1
            now_iso = local_now_iso()
            conn.execute(
                """INSERT OR REPLACE INTO policy_packs
                   (policy_id, name, version, settings_json, profile_name, firewall_rules_json, exclusions_json, description, updated_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    pid, name, ver, json.dumps(settings or {}), profile_name,
                    json.dumps(firewall_rules or []), json.dumps(exclusions or []),
                    description, now_iso,
                ),
            )
            conn.commit()
        return self.get_policy_pack(pid) or {"policy_id": pid, "name": name, "version": ver}

    def get_policy_pack(self, policy_id: str) -> Optional[Dict[str, Any]]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute("SELECT * FROM policy_packs WHERE policy_id = ?", (policy_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["settings"] = json.loads(d.get("settings_json") or "{}")
            d["firewall_rules"] = json.loads(d.get("firewall_rules_json") or "[]")
            d["exclusions"] = json.loads(d.get("exclusions_json") or "[]")
            return d

    def list_policy_packs(self) -> List[Dict[str, Any]]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            rows = conn.execute("SELECT * FROM policy_packs ORDER BY name ASC").fetchall()
            out = []
            for row in rows:
                d = dict(row)
                d["settings"] = json.loads(d.get("settings_json") or "{}")
                d["firewall_rules"] = json.loads(d.get("firewall_rules_json") or "[]")
                d["exclusions"] = json.loads(d.get("exclusions_json") or "[]")
                out.append(d)
            return out

    # ── Jobs & CanaryGate™ ────────────────────────────────────────────

    def create_job(
        self,
        job_type: str,
        payload: Dict[str, Any],
        target_node_ids: List[str],
        *,
        created_by: str = "admin",
        canary_node_ids: Optional[List[str]] = None,
        canary_hold_sec: int = 0,
        deadman_sec: int = 45,
        rollback_payload: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        job_id = f"job-{uuid.uuid4().hex[:10]}"
        now_ep = time.time()
        now_iso = local_now_iso()
        canary_set = set(canary_node_ids or []) & set(target_node_ids)
        init_status = "canary" if canary_set else "queued"

        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute(
                """INSERT INTO jobs
                   (job_id, job_type, payload_json, created_by, created_at, created_epoch,
                    canary_ring_json, canary_hold_sec, canary_started_epoch, deadman_sec,
                    rollback_payload_json, status)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    job_id, job_type, json.dumps(payload), created_by, now_iso, now_ep,
                    json.dumps(sorted(canary_set)), int(canary_hold_sec),
                    now_ep if canary_set else 0, int(deadman_sec),
                    json.dumps(rollback_payload or {}), init_status,
                ),
            )
            for nid in sorted(set(target_node_ids)):
                ring = "canary" if nid in canary_set else ("rest" if canary_set else "all")
                conn.execute(
                    """INSERT INTO job_targets (job_id, node_id, ring, status, command_id, result_json, updated_at)
                       VALUES (?, ?, ?, 'queued', ?, '{}', ?)""",
                    (job_id, nid, ring, f"cmd-{job_id}-{nid[:8]}", now_iso),
                )
            conn.commit()
        return self.get_job(job_id) or {"job_id": job_id, "status": init_status}

    def get_job(self, job_id: str) -> Optional[Dict[str, Any]]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            j = conn.execute("SELECT * FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if not j:
                return None
            d = dict(j)
            d["payload"] = json.loads(d.get("payload_json") or "{}")
            d["canary_ring"] = json.loads(d.get("canary_ring_json") or "[]")
            d["rollback_payload"] = json.loads(d.get("rollback_payload_json") or "{}")
            t_rows = conn.execute("SELECT * FROM job_targets WHERE job_id = ?", (job_id,)).fetchall()
            d["targets"] = [dict(tr) for tr in t_rows]
            return d

    def list_jobs(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            rows = conn.execute("SELECT * FROM jobs ORDER BY created_epoch DESC LIMIT ?", (int(limit),)).fetchall()
            if not rows:
                return []
            # Single batched lookup avoids N+1 SELECT queries per job
            job_ids = [r["job_id"] for r in rows]
            targets_by_job: Dict[str, List[Dict[str, Any]]] = {jid: [] for jid in job_ids}
            ph = ",".join("?" for _ in job_ids)
            t_rows = conn.execute(
                f"SELECT job_id, node_id, ring, status, updated_at FROM job_targets WHERE job_id IN ({ph})",
                job_ids,
            ).fetchall()
            for tr in t_rows:
                td = dict(tr)
                jid = td.pop("job_id")
                targets_by_job.setdefault(jid, []).append(td)
            out = []
            for r in rows:
                d = dict(r)
                d["targets"] = targets_by_job.get(r["job_id"], [])
                out.append(d)
            return out

    def pop_pending_commands_for_node(self, node_id: str) -> List[Dict[str, Any]]:
        """
        Dispatches queued commands for a node — respecting CanaryGate™ ring ordering
        (non-canary 'rest' targets are held until the canary ring passes!).
        """
        commands: List[Dict[str, Any]] = []
        now_iso = local_now_iso()
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            rows = conn.execute(
                """SELECT jt.job_id, jt.command_id, jt.ring, j.job_type, j.payload_json, j.deadman_sec, j.status AS job_status
                   FROM job_targets jt
                   JOIN jobs j ON j.job_id = jt.job_id
                   WHERE jt.node_id = ? AND jt.status = 'queued'
                     AND j.status IN ('queued', 'canary', 'running')
                     AND (jt.ring IN ('all', 'canary') OR j.status = 'running')
                   ORDER BY j.created_epoch ASC""",
                (node_id,),
            ).fetchall()
            for r in rows:
                conn.execute(
                    "UPDATE job_targets SET status = 'dispatched', updated_at = ? WHERE job_id = ? AND node_id = ?",
                    (now_iso, r["job_id"], node_id),
                )
                commands.append({
                    "command_id": r["command_id"],
                    "job_id": r["job_id"],
                    "type": r["job_type"],
                    "payload": json.loads(r["payload_json"] or "{}"),
                    "deadman_sec": int(r["deadman_sec"] or 45),
                })
            conn.commit()
        return commands

    def record_command_result(self, command_id: str, node_id: str, status: str, result: Dict[str, Any]) -> Optional[str]:
        norm = status if status in ("ok", "failed", "rolled_back", "skipped") else "failed"
        now_iso = local_now_iso()
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute(
                "SELECT job_id FROM job_targets WHERE command_id = ? AND node_id = ?",
                (command_id, node_id),
            ).fetchone()
            if not row:
                return None
            job_id = str(row["job_id"])
            conn.execute(
                "UPDATE job_targets SET status = ?, result_json = ?, updated_at = ? WHERE job_id = ? AND node_id = ?",
                (norm, json.dumps(result or {}), now_iso, job_id, node_id),
            )
            self._reconcile_job_status_locked(conn, job_id)
            conn.commit()
            return job_id

    def promote_canary_job(self, job_id: str) -> bool:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            j = conn.execute("SELECT status FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
            if not j or j["status"] != "canary":
                return False
            conn.execute("UPDATE jobs SET status = 'running', summary = 'Canary passed — promoted to fleet' WHERE job_id = ?", (job_id,))
            conn.commit()
            return True

    def pause_or_halt_job(self, job_id: str, status: str, summary: str) -> None:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute("UPDATE jobs SET status = ?, summary = ? WHERE job_id = ?", (status, summary[:256], job_id))
            conn.commit()

    def _reconcile_job_status_locked(self, conn: sqlite3.Connection, job_id: str) -> None:
        j = conn.execute("SELECT status, canary_hold_sec FROM jobs WHERE job_id = ?", (job_id,)).fetchone()
        if not j:
            return
        targets = conn.execute("SELECT ring, status FROM job_targets WHERE job_id = ?", (job_id,)).fetchall()
        if not targets:
            return
        if j["status"] == "canary":
            canary_t = [t for t in targets if t["ring"] == "canary"]
            if any(t["status"] in ("failed", "rolled_back") for t in canary_t):
                conn.execute(
                    "UPDATE jobs SET status = 'paused_regressed', summary = 'CanaryGate halted rollout: canary failure/rollback' WHERE job_id = ?",
                    (job_id,),
                )
            elif canary_t and all(t["status"] == "ok" for t in canary_t) and int(j["canary_hold_sec"] or 0) == 0:
                has_rest = any(t["ring"] == "rest" for t in targets)
                new_st = "running" if has_rest else "completed"
                conn.execute("UPDATE jobs SET status = ?, summary = 'Canary passed' WHERE job_id = ?", (new_st, job_id))
            return
        if all(t["status"] in ("ok", "failed", "rolled_back", "skipped") for t in targets):
            if any(t["status"] == "rolled_back" for t in targets):
                st = "rolled_back"
            elif all(t["status"] == "ok" for t in targets):
                st = "completed"
            else:
                st = "failed"
            conn.execute("UPDATE jobs SET status = ? WHERE job_id = ?", (st, job_id))

    # ── HerdPulse™ IOCs ───────────────────────────────────────────────

    def record_herdpulse_ioc(
        self,
        ioc_type: str,
        ioc_value: str,
        family_or_reason: str,
        severity: str,
        node_id: str,
    ) -> Dict[str, Any]:
        now_iso = local_now_iso()
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            row = conn.execute(
                "SELECT * FROM herdpulse_iocs WHERE ioc_type = ? AND ioc_value = ?",
                (ioc_type, ioc_value),
            ).fetchone()
            if row:
                reporters = json.loads(row["reported_by_json"] or "[]")
                if node_id not in reporters:
                    reporters.append(node_id)
                count = len(reporters)
                conn.execute(
                    """UPDATE herdpulse_iocs
                       SET reported_by_json = ?, sighting_count = ?, last_seen = ?,
                           family_or_reason = COALESCE(NULLIF(?, ''), family_or_reason)
                       WHERE ioc_id = ?""",
                    (json.dumps(reporters), count, now_iso, family_or_reason, row["ioc_id"]),
                )
                ioc_id = row["ioc_id"]
            else:
                ioc_id = f"ioc-{uuid.uuid4().hex[:10]}"
                conn.execute(
                    """INSERT INTO herdpulse_iocs
                       (ioc_id, ioc_type, ioc_value, family_or_reason, severity, reported_by_json,
                        sighting_count, status, first_seen, last_seen)
                       VALUES (?, ?, ?, ?, ?, ?, 1, 'candidate', ?, ?)""",
                    (ioc_id, ioc_type, ioc_value, family_or_reason, severity, json.dumps([node_id]), now_iso, now_iso),
                )
            conn.commit()
            res = conn.execute("SELECT * FROM herdpulse_iocs WHERE ioc_id = ?", (ioc_id,)).fetchone()
            d = dict(res)
            d["reported_by"] = json.loads(d.get("reported_by_json") or "[]")
            return d

    def list_herdpulse_iocs(self, status_filter: str = "") -> List[Dict[str, Any]]:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            if status_filter:
                rows = conn.execute(
                    "SELECT * FROM herdpulse_iocs WHERE status = ? ORDER BY last_seen DESC",
                    (status_filter,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM herdpulse_iocs ORDER BY last_seen DESC LIMIT 500").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["reported_by"] = json.loads(d.get("reported_by_json") or "[]")
                out.append(d)
            return out

    def set_herdpulse_status(self, ioc_id: str, status: str) -> bool:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            cur = conn.execute("UPDATE herdpulse_iocs SET status = ? WHERE ioc_id = ?", (status, ioc_id))
            conn.commit()
            return cur.rowcount > 0

    # ── LedgerLog™ Events (tamper-evident hash-chained) ───────────────

    def ingest_log_batch(self, node_id: str, node_name: str, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Verifies monotonic seq and rolling SHA-256 chain hash for every event.
        Flags LOG_TAMPER_DETECTED on the node if a gap or forged chain digest appears.
        """
        ingested = 0
        tamper_detected = False
        tamper_reason = ""
        now_iso = local_now_iso()

        with self._state_lock:
            with closing(self._connect(self.state_db)) as sconn:
                nrow = sconn.execute("SELECT last_log_seq, last_log_hash FROM nodes WHERE node_id = ?", (node_id,)).fetchone()
                last_seq = int(nrow["last_log_seq"] or 0) if nrow else 0
                last_hash = str(nrow["last_log_hash"] or GENESIS_LOG_HASH) if nrow else GENESIS_LOG_HASH

            with self._logs_lock, closing(self._connect(self.logs_db)) as lconn:
                for item in sorted(events, key=lambda e: int(e.get("seq", 0))):
                    try:
                        seq = int(item.get("seq", 0))
                        prev_hash = str(item.get("prev_hash") or "")
                        rec_hash = str(item.get("record_hash") or "")
                        entry = item.get("entry") or {}
                        if seq <= 0 or not isinstance(entry, dict):
                            continue
                        if seq <= last_seq:
                            # Duplicate idempotent resend — ignore cleanly
                            continue
                        if seq != last_seq + 1:
                            tamper_detected = True
                            tamper_reason = f"Sequence gap: expected {last_seq + 1}, got {seq}"
                            break
                        elif prev_hash != last_hash:
                            tamper_detected = True
                            tamper_reason = f"Chain break at seq {seq}: prev_hash mismatch"
                            break
                        expected_rec_hash = compute_log_chain_hash(prev_hash, entry)
                        if rec_hash != expected_rec_hash:
                            tamper_detected = True
                            tamper_reason = f"Digest mismatch at seq {seq}"
                            break

                        cur = lconn.execute(
                            """INSERT OR IGNORE INTO fleet_events
                               (node_id, node_name, seq, record_hash, prev_hash, timestamp,
                                severity, event_type, source_engine, message, details_json, ingested_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                            (
                                node_id,
                                node_name,
                                seq,
                                rec_hash,
                                prev_hash,
                                str(entry.get("timestamp") or now_iso),
                                str(entry.get("severity") or "info").lower(),
                                str(entry.get("event_type") or "event"),
                                str(entry.get("source_engine") or "firewall"),
                                str(entry.get("message") or ""),
                                json.dumps(entry.get("details") or {}),
                                now_iso,
                            ),
                        )
                        if cur.rowcount > 0:
                            ingested += 1
                        last_seq = seq
                        last_hash = rec_hash
                    except Exception:
                        tamper_detected = True
                        tamper_reason = "Malformed event envelope"
                        break
                lconn.commit()

            with closing(self._connect(self.state_db)) as sconn:
                if tamper_detected:
                    sconn.execute(
                        "UPDATE nodes SET last_log_seq = ?, last_log_hash = ?, log_tamper_flag = 1 WHERE node_id = ?",
                        (last_seq, last_hash, node_id),
                    )
                else:
                    sconn.execute(
                        "UPDATE nodes SET last_log_seq = ?, last_log_hash = ? WHERE node_id = ?",
                        (last_seq, last_hash, node_id),
                    )
                sconn.commit()

        return {
            "ingested": ingested,
            "last_seq": last_seq,
            "tamper_detected": tamper_detected,
            "tamper_reason": tamper_reason,
        }

    def clear_node_tamper_flag(self, node_id: str) -> None:
        with self._state_lock, closing(self._connect(self.state_db)) as conn:
            conn.execute("UPDATE nodes SET log_tamper_flag = 0 WHERE node_id = ?", (node_id,))
            conn.commit()

    def query_logs(
        self,
        *,
        node_id: str = "",
        severity: str = "",
        search: str = "",
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if node_id and node_id not in ("all", "*"):
            clauses.append("node_id = ?")
            params.append(node_id)
        if severity and severity.lower() not in ("all", ""):
            clauses.append("severity = ?")
            params.append(severity.lower())
        if search:
            like = f"%{search}%"
            clauses.append("(message LIKE ? OR event_type LIKE ? OR node_name LIKE ?)")
            params.extend((like, like, like))
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM fleet_events {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(max(1, min(5000, int(limit))))
        with self._logs_lock, closing(self._connect(self.logs_db)) as conn:
            rows = conn.execute(sql, tuple(params)).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    d["details"] = json.loads(d.get("details_json") or "{}")
                except Exception:
                    d["details"] = {}
                out.append(d)
            return out

    def export_logs_csv(self, export_path: Path, **filters: Any) -> bool:
        rows = self.query_logs(limit=5000, **filters)
        try:
            with open(export_path, "w", newline="", encoding="utf-8") as fh:
                w = csv.writer(fh)
                w.writerow(["Timestamp", "Node", "Node ID", "Seq", "Severity", "Event Type", "Message", "Details"])
                for e in rows:
                    w.writerow([
                        e.get("timestamp", ""), e.get("node_name", ""), e.get("node_id", ""),
                        e.get("seq", 0), e.get("severity", ""), e.get("event_type", ""),
                        e.get("message", ""), e.get("details_json", "{}"),
                    ])
            return True
        except OSError:
            return False

    def prune_old_logs(self, retention_days: int = 90) -> int:
        from datetime import datetime, timedelta
        cutoff = (datetime.now() - timedelta(days=max(1, int(retention_days)))).isoformat()
        with self._logs_lock, closing(self._connect(self.logs_db)) as conn:
            cur = conn.execute("DELETE FROM fleet_events WHERE ingested_at < ?", (cutoff,))
            conn.commit()
            return cur.rowcount
