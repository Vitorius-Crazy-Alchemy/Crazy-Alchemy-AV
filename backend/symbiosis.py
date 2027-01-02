"""
Crazy Alchemy - Alchemy Symbiosis™ Dual-Sovereign Autonomous Control Plane.

Bridges AegisMind™'s deterministic Bayesian security kernel with local/external
Ollama multi-agent swarms into a bidirectional, mutually auditable defense organism:

  1. Dual-Sovereign Autonomy Modes:
       - ADVISORY         : AI investigates, debates, and advises only (no mutations)
       - CO_PILOT         : Safe/low-risk actions autonomous; high-impact need quorum
       - DUAL_AUTONOMOUS  : Both AegisMind & verified AI swarm act autonomously under
                            hard OS/LAN/gaming invariants + reversible receipts
       - SWARM_LEAD       : External AI swarm actively drives hunting, traps & defense
       - AEGIS_OVERRIDE   : Emergency kill-switch; Crazy Alchemy reclaims full control

  2. Symbiotic Immune-Identity (Zero Self-Attack Guarantee):
       Registered AI agents maintain PID + create_time + heartbeat attestation.
       Pure burst/mutation cadence signals on verified friendly agents do not cause
       false-positive self-containment — while ANY hard-critical/deception/memory
       signal immediately revokes trust and restores full hostile enforcement.

  3. Reverse Mission Dispatch (Crazy Alchemy -> AI Agents):
       AegisMind proactively creates deduplicated autonomous missions on notable
       events, trap hits, and elevated clusters, waking long-polling agents via
       an in-process Condition variable in milliseconds.

  4. Adversarial Dual-Brain Security Court:
       Stores structured Prosecutor / Defender / Judge transcripts paired with
       real AegisMind counterfactual (`whatif`) ablations and safety-invariant checks.

  5. Digital Twin Action Receipts & Reversible Rollback Stack:
       Every autonomous mutation records pre-state, post-state, posture delta, and
       an exact undo spec so either Crazy Alchemy or a verifier agent can roll back.

  6. Shared Epistemic Blackboard & Outcome-Driven Evolution:
       SQLite WAL-backed shared memory & bounded parameter tuning feeding both
       AegisMind's RL feedback loop and Ollama agent system prompts.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger("crazyalchemy.symbiosis")

AUTONOMY_MODES: Tuple[str, ...] = (
    "ADVISORY",
    "CO_PILOT",
    "DUAL_AUTONOMOUS",
    "SWARM_LEAD",
    "AEGIS_OVERRIDE",
)

MISSION_STATUSES: Tuple[str, ...] = (
    "PENDING",
    "CLAIMED",
    "COMPLETED",
    "FAILED",
    "EXPIRED",
)

# Signals that are ONLY suppressed from false-positive auto-containment on
# verified, actively heartbeating sibling agents (never suppressed for unknowns!).
_AGENT_BENIGN_CADENCE_SIGNALS: Set[str] = {
    "Agentic.ToolLoopBurst",
    "Agentic.CadenceBurst",
    "Agentic.PayloadMutationLoop",
    "Mutation.PayloadDrift",
    "Anomaly.BehavioralDNADrift",
}

# Hard-critical / deception / memory / tamper signals that IMMEDIATELY revoke
# a registered agent's Symbiosis trust and trigger normal hostile enforcement.
_TRUST_REVOKING_SIGNALS: Set[str] = {
    "HoneyToken.ReadAttribution",
    "Deception.PhantomSecretHarvest",
    "Deception.CanaryTokenReplay",
    "Memory.IndirectSyscallStack",
    "Memory.UnbackedExec",
    "Integrity.ControlFileTampered",
    "Command.ShadowCopyDeletion",
    "Command.BackupCatalogDeletion",
    "Command.EventLogClearing",
    "Command.AMSIBypassAttempt",
    "Command.ETWPatchingAttempt",
    "Command.DefenderTampering",
    "Command.DefenderExclusionTampering",
    "Command.SuiteServiceTampering",
    "Command.ComsvcsMiniDump",
    "Command.LSASSMiniDumpAPI",
    "Command.LSASSCredentialExtraction",
    "Command.SAMHiveAccess",
    "Command.SECURITYHiveAccess",
    "Command.ActiveDirectoryNTDSDump",
    "Command.RegistryHiveDump",
    "Command.RemoteMemoryInjectionAPI",
    "Command.RemoteThreadInjectionAPI",
    "Command.NtCreateThreadExInjection",
    "Command.NtAllocateVirtualMemory",
    "Command.APCInjectionAPI",
}

# High-impact mutating tools that require Court consensus in CO_PILOT mode
HIGH_IMPACT_TOOLS: Set[str] = {
    "block_ip",
    "unblock_ip",
    "contain_cluster",
    "release_cluster",
    "disarm_traps",
    "set_mode",
    "set_autocontain",
    "set_autolearn",
    "train_cluster_safe",
    "confirm_threat",
}

# Low-risk reversible tools allowed in CO_PILOT without waiting for a full court
LOW_RISK_MUTATING_TOOLS: Set[str] = {
    "ack_warnings",
    "rotate_traps",
    "deploy_traps",
    "set_warnings",
    "run_reflection",
    "save_suggestion",
    "rollback_receipt",
}

DEFAULT_STATE: Dict[str, Any] = {
    "autonomy_mode": "DUAL_AUTONOMOUS",
    "lease_holder": "",
    "lease_expires_at": 0.0,
    "max_actions_per_min": 20,
    "max_posture_drop_rollback": 15,
    "heartbeat_ttl_sec": 90.0,
    "fast_model": "",
    "deep_model": "",
    "court_model": "",
    "court_min_confidence": 0.65,
    "auto_dispatch_missions": True,
    "updated_at": 0.0,
}


def _safe_json(obj: Any, fallback: str = "{}") -> str:
    try:
        return json.dumps(obj, ensure_ascii=False, default=str)
    except Exception:
        return fallback


def _load_json(raw: Any, fallback: Any) -> Any:
    if raw is None or raw == "":
        return fallback
    try:
        return json.loads(str(raw))
    except Exception:
        return fallback


def _compute_undo_spec(
    tool_name: str,
    args: Dict[str, Any],
    pre_state: Dict[str, Any],
) -> Tuple[str, Dict[str, Any], bool]:
    """Computes the exact deterministic inverse tool & args for a mutating tool."""
    t = str(tool_name or "").strip().lower()
    a = dict(args or {})
    pre = dict(pre_state or {})
    am = pre.get("am") if isinstance(pre.get("am"), dict) else {}

    if t == "contain_cluster" and a.get("cluster_id"):
        return "release_cluster", {"cluster_id": str(a["cluster_id"])}, True
    if t == "release_cluster" and a.get("cluster_id"):
        return "contain_cluster", {"cluster_id": str(a["cluster_id"])}, True
    if t == "block_ip" and a.get("ip"):
        return "unblock_ip", {"ip": str(a["ip"])}, True
    if t == "unblock_ip" and a.get("ip"):
        return "block_ip", {"ip": str(a["ip"])}, True
    if t == "set_mode":
        prev_mode = "sandbox" if am.get("training_mode") else "guard"
        return "set_mode", {"mode": prev_mode}, True
    if t == "set_autocontain":
        prev_state = "on" if am.get("auto_contain", True) else "off"
        return "set_autocontain", {"state": prev_state}, True
    if t == "set_autolearn":
        prev_state = "on" if am.get("auto_learn", True) else "off"
        return "set_autolearn", {"state": prev_state}, True
    if t == "set_warnings":
        prev_state = "on" if am.get("warn_on_action", True) else "off"
        return "set_warnings", {"state": prev_state}, True
    if t == "deploy_traps":
        if am.get("brain_traps_enabled"):
            return "deploy_traps", {"profile": str(am.get("trap_profile") or "adaptive")}, True
        return "disarm_traps", {}, True
    if t == "disarm_traps":
        if am.get("brain_traps_enabled"):
            return "deploy_traps", {"profile": str(am.get("trap_profile") or "adaptive")}, True
        return "", {}, False
    if t == "confirm_threat" and a.get("cluster_id") and a.get("contain", True):
        return "release_cluster", {"cluster_id": str(a["cluster_id"])}, True
    return "", {}, False


def _verdict_allows_tool(decision: str, tool_name: str) -> bool:
    """Ensures CO_PILOT Court verdicts actually authorize the requested high-impact action."""
    dec = str(decision or "").strip().upper()
    tool = str(tool_name or "").strip().lower()
    if tool in ("contain_cluster", "confirm_threat"):
        return dec in ("CONTAIN", "CONFIRM_THREAT")
    if tool in ("release_cluster", "train_cluster_safe"):
        return dec in ("RELEASE_AND_TRAIN_SAFE", "NO_ACTION")
    if tool == "block_ip":
        return dec in ("BLOCK_IP", "CONTAIN", "CONFIRM_THREAT")
    if tool == "unblock_ip":
        return dec in ("RELEASE_AND_TRAIN_SAFE", "NO_ACTION")
    if tool == "disarm_traps":
        return dec in ("NO_ACTION", "RELEASE_AND_TRAIN_SAFE")
    if tool in ("set_mode", "set_autocontain", "set_autolearn"):
        return dec not in ("", "ESCALATE_HUMAN")
    return True


class SymbiosisHub:
    """
    SQLite WAL-backed dual-sovereign coordination hub connecting Crazy Alchemy
    (AegisMindEngine, GUI, PluginManager) and autonomous Ollama AI agents.
    """

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        db_path: Optional[Path] = None,
        profiles: Optional[Any] = None,
        aegismind_engine: Optional[Any] = None,
        fw_logger: Optional[Any] = None,
        initial_mode: str = "",
    ):
        if db_path is not None:
            self.db_path = Path(db_path)
        else:
            if data_dir is None:
                from backend.paths import get_runtime_data_dir
                data_dir = get_runtime_data_dir()
            self.db_path = Path(data_dir) / "symbiosis.db"

        self.profiles = profiles
        self.aegismind_engine = aegismind_engine
        self.fw_logger = fw_logger

        self._lock = threading.RLock()
        self._event_cond = threading.Condition(self._lock)
        self._mission_cond = threading.Condition(self._lock)
        self._action_timestamps: List[float] = []
        self._mission_dedup: Dict[str, float] = {}
        self._latest_event_seq: int = 0
        self._last_bb_prune_ts: float = 0.0
        self._last_lease_expire_ts: float = 0.0
        self._mission_callback: Optional[Callable[[Dict[str, Any]], None]] = None
        self._stopped = False

        # In-memory fast caches (eliminates per-signal SQLite opens & 19-connect snapshots)
        self._conn: Optional[sqlite3.Connection] = None
        self._last_data_version: int = -1
        self._last_dv_check_ts: float = 0.0
        self._state_cache: Dict[str, Any] = dict(DEFAULT_STATE)
        self._heartbeat_ttl_sec: float = float(DEFAULT_STATE["heartbeat_ttl_sec"])
        self._trusted_pids: Dict[int, Tuple[str, float, float]] = {}  # pid -> (agent_id, create_time, last_hb)

        self._init_db()
        self._seed_state_if_needed(initial_mode=initial_mode)
        self._sync_caches()

    # ── SQLite Connection & Schema ───────────────────────────────────────

    def _get_conn_locked(self) -> sqlite3.Connection:
        """Returns the persistent WAL SQLite connection (caller must hold self._lock)."""
        if self._conn is not None:
            return self._conn
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=5000")
            conn.execute("PRAGMA temp_store=MEMORY")
        except Exception:
            pass
        self._conn = conn
        return conn

    def _maybe_refresh_external_changes_locked(self, *, min_interval_s: float = 0.0) -> None:
        """Detects external process writes via cheap PRAGMA data_version check."""
        now = time.monotonic()
        if min_interval_s > 0.0 and (now - self._last_dv_check_ts) < min_interval_s:
            return
        self._last_dv_check_ts = now
        try:
            conn = self._get_conn_locked()
            row = conn.execute("PRAGMA data_version").fetchone()
            dv = int(row[0]) if row else -1
            if self._last_data_version >= 0 and dv != self._last_data_version:
                self._sync_caches_locked(conn)
            self._last_data_version = dv
        except Exception:
            pass

    def _init_db(self) -> None:
        with self._lock:
            conn = self._get_conn_locked()
            try:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS symbiosis_state (
                        key TEXT PRIMARY KEY,
                        value_json TEXT NOT NULL,
                        updated_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS symbiosis_agents (
                        agent_id TEXT PRIMARY KEY,
                        name TEXT NOT NULL,
                        role TEXT NOT NULL,
                        pid INTEGER DEFAULT 0,
                        create_time REAL DEFAULT 0,
                        capabilities_json TEXT DEFAULT '[]',
                        model TEXT DEFAULT '',
                        host_ip TEXT DEFAULT '127.0.0.1',
                        scope TEXT DEFAULT 'read',
                        status TEXT DEFAULT 'ACTIVE',
                        trust_state TEXT DEFAULT 'VERIFIED',
                        trust_score REAL DEFAULT 1.0,
                        last_heartbeat REAL NOT NULL,
                        tasks_completed INTEGER DEFAULT 0,
                        actions_executed INTEGER DEFAULT 0,
                        actions_rolled_back INTEGER DEFAULT 0,
                        activity TEXT DEFAULT 'idle',
                        meta_json TEXT DEFAULT '{}'
                    );

                    CREATE TABLE IF NOT EXISTS symbiosis_missions (
                        mission_id TEXT PRIMARY KEY,
                        mission_type TEXT NOT NULL,
                        priority TEXT NOT NULL DEFAULT 'P2',
                        title TEXT NOT NULL,
                        target_cluster_id TEXT DEFAULT '',
                        target_ip TEXT DEFAULT '',
                        payload_json TEXT DEFAULT '{}',
                        created_by TEXT DEFAULT 'aegismind',
                        assigned_agent_id TEXT DEFAULT '',
                        status TEXT NOT NULL DEFAULT 'PENDING',
                        lease_until REAL DEFAULT 0,
                        result_json TEXT DEFAULT '{}',
                        created_at REAL NOT NULL,
                        updated_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS symbiosis_verdicts (
                        verdict_id TEXT PRIMARY KEY,
                        mission_id TEXT DEFAULT '',
                        target_type TEXT NOT NULL,
                        target_id TEXT NOT NULL,
                        prosecutor_json TEXT DEFAULT '{}',
                        defender_json TEXT DEFAULT '{}',
                        judge_json TEXT DEFAULT '{}',
                        counterfactual_json TEXT DEFAULT '{}',
                        decision TEXT NOT NULL,
                        confidence REAL DEFAULT 0.0,
                        consensus_score REAL DEFAULT 0.0,
                        executed_action TEXT DEFAULT '',
                        receipt_id TEXT DEFAULT '',
                        created_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS symbiosis_receipts (
                        receipt_id TEXT PRIMARY KEY,
                        agent_id TEXT DEFAULT '',
                        tool_name TEXT NOT NULL,
                        args_json TEXT DEFAULT '{}',
                        pre_state_json TEXT DEFAULT '{}',
                        post_state_json TEXT DEFAULT '{}',
                        undo_tool TEXT DEFAULT '',
                        undo_args_json TEXT DEFAULT '{}',
                        posture_before INTEGER DEFAULT 0,
                        posture_after INTEGER DEFAULT 0,
                        status TEXT NOT NULL DEFAULT 'APPLIED',
                        reversible INTEGER DEFAULT 0,
                        verify_deadline REAL DEFAULT 0,
                        verdict_id TEXT DEFAULT '',
                        error_text TEXT DEFAULT '',
                        created_at REAL NOT NULL,
                        rolled_back_at REAL DEFAULT 0
                    );

                    CREATE TABLE IF NOT EXISTS symbiosis_blackboard (
                        entry_key TEXT PRIMARY KEY,
                        namespace TEXT NOT NULL DEFAULT 'epistemic',
                        value_json TEXT NOT NULL,
                        confidence REAL DEFAULT 0.8,
                        author_agent_id TEXT DEFAULT 'aegismind',
                        tags_json TEXT DEFAULT '[]',
                        ttl_expires_at REAL DEFAULT 0,
                        updated_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS symbiosis_evolution (
                        evo_id TEXT PRIMARY KEY,
                        metric_key TEXT NOT NULL,
                        prev_value_json TEXT DEFAULT 'null',
                        new_value_json TEXT DEFAULT 'null',
                        reason TEXT DEFAULT '',
                        evidence_json TEXT DEFAULT '{}',
                        created_at REAL NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS symbiosis_events (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        ts REAL NOT NULL,
                        kind TEXT NOT NULL,
                        severity TEXT NOT NULL DEFAULT 'info',
                        source TEXT NOT NULL DEFAULT 'symbiosis',
                        summary TEXT NOT NULL,
                        payload_json TEXT DEFAULT '{}'
                    );

                    CREATE INDEX IF NOT EXISTS idx_sym_missions_status ON symbiosis_missions(status, priority, created_at);
                    CREATE INDEX IF NOT EXISTS idx_sym_events_ts ON symbiosis_events(ts);
                    CREATE INDEX IF NOT EXISTS idx_sym_receipts_created ON symbiosis_receipts(created_at DESC);
                    """
                )
                conn.commit()
            except Exception:
                self._reset_conn_locked()
                raise

    def _reset_conn_locked(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def _seed_state_if_needed(self, initial_mode: str = "") -> None:
        now = time.time()
        mode = str(initial_mode or "").strip().upper()
        if not mode and self.profiles is not None and hasattr(self.profiles, "get_setting"):
            try:
                mode = str(self.profiles.get_setting("symbiosis_autonomy_mode", "") or "").strip().upper()
            except Exception:
                mode = ""
        with self._lock:
            conn = self._get_conn_locked()
            for k, v in DEFAULT_STATE.items():
                row = conn.execute("SELECT key FROM symbiosis_state WHERE key = ?", (k,)).fetchone()
                if row is None:
                    val = mode if (k == "autonomy_mode" and mode in AUTONOMY_MODES) else v
                    if k == "updated_at":
                        val = now
                    conn.execute(
                        "INSERT OR REPLACE INTO symbiosis_state (key, value_json, updated_at) VALUES (?, ?, ?)",
                        (k, _safe_json(val), now),
                    )
            row_seq = conn.execute("SELECT COALESCE(MAX(seq), 0) AS mx FROM symbiosis_events").fetchone()
            self._latest_event_seq = int(row_seq["mx"]) if row_seq else 0
            conn.commit()
            dv_row = conn.execute("PRAGMA data_version").fetchone()
            self._last_data_version = int(dv_row[0]) if dv_row else 0

    def _sync_caches_locked(self, conn: sqlite3.Connection) -> None:
        rows = conn.execute(
            "SELECT agent_id, pid, create_time, last_heartbeat, trust_state, status FROM symbiosis_agents"
        ).fetchall()
        cache: Dict[int, Tuple[str, float, float]] = {}
        for r in rows:
            pid = int(r["pid"] or 0)
            if pid > 0 and r["trust_state"] == "VERIFIED" and r["status"] == "ACTIVE":
                prev = cache.get(pid)
                hb = float(r["last_heartbeat"] or 0.0)
                if prev is None or hb >= prev[2]:
                    cache[pid] = (str(r["agent_id"]), float(r["create_time"] or 0.0), hb)
        self._trusted_pids = cache

        st_rows = conn.execute("SELECT key, value_json FROM symbiosis_state").fetchall()
        st_cache = dict(DEFAULT_STATE)
        for sr in st_rows:
            st_cache[str(sr["key"])] = _load_json(sr["value_json"], DEFAULT_STATE.get(str(sr["key"])))
        self._state_cache = st_cache
        try:
            self._heartbeat_ttl_sec = max(15.0, float(st_cache.get("heartbeat_ttl_sec", 90.0) or 90.0))
        except (TypeError, ValueError):
            self._heartbeat_ttl_sec = 90.0
        row_seq = conn.execute("SELECT COALESCE(MAX(seq), 0) AS mx FROM symbiosis_events").fetchone()
        if row_seq:
            self._latest_event_seq = max(self._latest_event_seq, int(row_seq["mx"] or 0))

    def _sync_caches(self) -> None:
        with self._lock:
            conn = self._get_conn_locked()
            self._sync_caches_locked(conn)
            dv_row = conn.execute("PRAGMA data_version").fetchone()
            self._last_data_version = int(dv_row[0]) if dv_row else 0

    def _get_state_val(self, key: str, default: Any = None) -> Any:
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.0)
            return self._state_cache.get(key, default)

    def _set_state_vals(self, updates: Dict[str, Any]) -> None:
        now = time.time()
        with self._lock:
            conn = self._get_conn_locked()
            for k, v in updates.items():
                conn.execute(
                    "INSERT OR REPLACE INTO symbiosis_state (key, value_json, updated_at) VALUES (?, ?, ?)",
                    (str(k), _safe_json(v), now),
                )
                self._state_cache[str(k)] = v
            conn.execute(
                "INSERT OR REPLACE INTO symbiosis_state (key, value_json, updated_at) VALUES (?, ?, ?)",
                ("updated_at", _safe_json(now), now),
            )
            self._state_cache["updated_at"] = now
            if "heartbeat_ttl_sec" in updates:
                try:
                    self._heartbeat_ttl_sec = max(15.0, float(updates["heartbeat_ttl_sec"]))
                except (TypeError, ValueError):
                    pass
            conn.commit()

    def stop(self) -> None:
        """Wakes any waiting long-poll threads cleanly during app shutdown."""
        with self._lock:
            self._stopped = True
            self._event_cond.notify_all()
            self._mission_cond.notify_all()
            self._reset_conn_locked()

    def attach_aegismind(self, engine: Any) -> None:
        self.aegismind_engine = engine

    def set_mission_callback(self, cb: Optional[Callable[[Dict[str, Any]], None]]) -> None:
        """Optional callback fired whenever a new autonomous mission is created (e.g., PluginManager hook)."""
        self._mission_callback = cb

    # ── Events & Real-Time Long-Poll Bus ─────────────────────────────────

    def emit_event(
        self,
        kind: str,
        summary: str,
        *,
        severity: str = "info",
        source: str = "symbiosis",
        payload: Optional[Dict[str, Any]] = None,
    ) -> int:
        now = time.time()
        with self._lock:
            conn = self._get_conn_locked()
            cur = conn.execute(
                "INSERT INTO symbiosis_events (ts, kind, severity, source, summary, payload_json) VALUES (?, ?, ?, ?, ?, ?)",
                (now, str(kind)[:64], str(severity)[:20], str(source)[:64], str(summary)[:500], _safe_json(payload or {})),
            )
            seq = int(cur.lastrowid or 0)
            # Keep bounded history (latest 2000 events)
            if seq % 200 == 0:
                conn.execute(
                    "DELETE FROM symbiosis_events WHERE seq NOT IN (SELECT seq FROM symbiosis_events ORDER BY seq DESC LIMIT 2000)"
                )
            conn.commit()
            self._latest_event_seq = max(self._latest_event_seq, seq)
            self._event_cond.notify_all()
            return seq

    def list_events(self, *, since_seq: int = 0, limit: int = 50) -> List[Dict[str, Any]]:
        lim = max(1, min(200, int(limit or 50)))
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.25)
            conn = self._get_conn_locked()
            if since_seq > 0:
                rows = conn.execute(
                    "SELECT * FROM symbiosis_events WHERE seq > ? ORDER BY seq ASC LIMIT ?",
                    (int(since_seq), lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM symbiosis_events ORDER BY seq DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [
                {
                    "seq": int(r["seq"]),
                    "ts": float(r["ts"]),
                    "time_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(r["ts"]))),
                    "kind": str(r["kind"]),
                    "severity": str(r["severity"]),
                    "source": str(r["source"]),
                    "summary": str(r["summary"]),
                    "payload": _load_json(r["payload_json"], {}),
                }
                for r in rows
            ]

    def wait_events(self, *, since_seq: int = 0, timeout_s: float = 12.0, limit: int = 50) -> Tuple[List[Dict[str, Any]], int]:
        cap_t = max(0.0, min(25.0, float(timeout_s or 0.0)))
        deadline = time.monotonic() + cap_t
        with self._event_cond:
            while not self._stopped:
                # Handle DB reset/recreation where caller holds a stale high seq
                if since_seq > self._latest_event_seq:
                    break
                if since_seq < self._latest_event_seq:
                    break
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                self._event_cond.wait(timeout=min(1.0, remaining))
            latest = self._latest_event_seq
        eff_since = 0 if since_seq > latest else since_seq
        evts = self.list_events(since_seq=eff_since, limit=limit) if eff_since >= 0 else []
        if eff_since == 0 and evts:
            evts = list(reversed(evts))
        return evts, latest

    # ── Autonomy Mode & Lease Control ────────────────────────────────────

    def get_autonomy_mode(self) -> str:
        exp = float(self._get_state_val("lease_expires_at", 0.0) or 0.0)
        if exp > 0.0 and time.time() > exp:
            self._set_state_vals({"autonomy_mode": "DUAL_AUTONOMOUS", "lease_holder": "", "lease_expires_at": 0.0})
            self.emit_event("autonomy_lease_expired", "Autonomy lease expired — reverted to DUAL_AUTONOMOUS", severity="info", source="symbiosis")
            return "DUAL_AUTONOMOUS"
        m = str(self._get_state_val("autonomy_mode", "DUAL_AUTONOMOUS") or "DUAL_AUTONOMOUS").upper()
        return m if m in AUTONOMY_MODES else "DUAL_AUTONOMOUS"

    def set_autonomy_mode(self, mode: str, *, actor: str = "operator", lease_holder: str = "", lease_sec: float = 0.0) -> Tuple[bool, str]:
        norm = str(mode or "").strip().upper()
        if norm not in AUTONOMY_MODES:
            return False, f"Invalid autonomy mode '{mode}'. Valid: {', '.join(AUTONOMY_MODES)}"
        prev = self.get_autonomy_mode()
        updates: Dict[str, Any] = {"autonomy_mode": norm}
        if lease_holder:
            updates["lease_holder"] = str(lease_holder)[:64]
            updates["lease_expires_at"] = time.time() + max(0.0, float(lease_sec or 0.0))
        else:
            updates["lease_holder"] = ""
            updates["lease_expires_at"] = 0.0
        self._set_state_vals(updates)
        if self.profiles is not None and hasattr(self.profiles, "update_settings"):
            try:
                self.profiles.update_settings({"symbiosis_autonomy_mode": norm})
            except Exception:
                pass
        sev = "warning" if norm == "AEGIS_OVERRIDE" else "info"
        msg = f"Autonomy mode changed {prev} -> {norm} by {actor}"
        self.emit_event("autonomy_mode_changed", msg, severity=sev, source=actor, payload={"prev": prev, "mode": norm})
        if self.fw_logger and hasattr(self.fw_logger, "log_event"):
            try:
                self.fw_logger.log_event("symbiosis_mode", sev, msg)
            except Exception:
                pass
        return True, msg

    def get_policy_config(self) -> Dict[str, Any]:
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.0)
            st = dict(self._state_cache)
        exp = float(st.get("lease_expires_at", 0.0) or 0.0)
        if exp > 0.0 and time.time() > exp:
            mode = self.get_autonomy_mode()
            lease_holder = ""
            exp = 0.0
        else:
            raw_m = str(st.get("autonomy_mode", "DUAL_AUTONOMOUS") or "DUAL_AUTONOMOUS").upper()
            mode = raw_m if raw_m in AUTONOMY_MODES else "DUAL_AUTONOMOUS"
            lease_holder = str(st.get("lease_holder", "") or "")
        return {
            "autonomy_mode": mode,
            "lease_holder": lease_holder,
            "lease_expires_at": exp,
            "max_actions_per_min": int(st.get("max_actions_per_min", 20) or 20),
            "max_posture_drop_rollback": int(st.get("max_posture_drop_rollback", 15) or 15),
            "heartbeat_ttl_sec": float(st.get("heartbeat_ttl_sec", 90.0) or 90.0),
            "fast_model": str(st.get("fast_model", "") or ""),
            "deep_model": str(st.get("deep_model", "") or ""),
            "court_model": str(st.get("court_model", "") or ""),
            "court_min_confidence": float(st.get("court_min_confidence", 0.65) or 0.65),
            "auto_dispatch_missions": bool(st.get("auto_dispatch_missions", True)),
        }

    def update_policy_config(self, updates: Dict[str, Any]) -> Dict[str, Any]:
        allowed = {
            "max_actions_per_min",
            "max_posture_drop_rollback",
            "heartbeat_ttl_sec",
            "fast_model",
            "deep_model",
            "court_model",
            "court_min_confidence",
            "auto_dispatch_missions",
        }
        clean: Dict[str, Any] = {}
        for k, v in (updates or {}).items():
            if k not in allowed:
                continue
            if k == "max_actions_per_min":
                clean[k] = max(1, min(120, int(v)))
            elif k == "max_posture_drop_rollback":
                clean[k] = max(5, min(60, int(v)))
            elif k == "heartbeat_ttl_sec":
                clean[k] = max(15.0, min(600.0, float(v)))
            elif k == "court_min_confidence":
                clean[k] = max(0.35, min(0.98, float(v)))
            elif k == "auto_dispatch_missions":
                clean[k] = bool(v)
            else:
                clean[k] = str(v or "").strip()[:120]
        if clean:
            self._set_state_vals(clean)
        return self.get_policy_config()

    def check_action_permitted(
        self,
        tool_name: str,
        *,
        is_mutating: bool,
        scope: str,
        verdict_id: str = "",
        is_rollback: bool = False,
        target_id: str = "",
        verdict_ttl_sec: float = 600.0,
    ) -> Tuple[bool, str]:
        """Enforces Dual-Sovereign control matrix & rate budget before any mutation."""
        if not is_mutating:
            return True, "read_only_ok"
        if scope != "admin":
            return False, f"Admin scope required for mutating tool '{tool_name}'."
        if is_rollback:
            return True, "rollback_always_allowed"

        mode = self.get_autonomy_mode()
        if mode == "AEGIS_OVERRIDE":
            return False, "AEGIS_OVERRIDE active — Crazy Alchemy reclaimed sovereign control."
        if mode == "ADVISORY":
            return False, "ADVISORY mode active — mutating actions are blocked (read & propose only)."
        if mode == "CO_PILOT" and tool_name in HIGH_IMPACT_TOOLS:
            if not verdict_id:
                return False, f"CO_PILOT requires a Security Court verdict_id before executing high-impact tool '{tool_name}'."
            verdict = self.get_verdict(verdict_id)
            min_conf = float(self._get_state_val("court_min_confidence", 0.65) or 0.65)
            v_conf = float(verdict.get("confidence", 0.0)) if verdict else 0.0
            import math as _math
            if not verdict or not _math.isfinite(v_conf) or v_conf < min_conf:
                return False, f"Court verdict '{verdict_id}' missing or below confidence floor ({min_conf:.2f})."
            v_dec = str(verdict.get("decision") or "").upper()
            if not _verdict_allows_tool(v_dec, tool_name):
                return False, f"Court verdict '{verdict_id}' decision '{v_dec}' does not authorize '{tool_name}'."
            v_created = float(verdict.get("created_at") or 0.0)
            if v_created <= 0.0 or not _math.isfinite(v_created) or (time.time() - v_created) > float(verdict_ttl_sec):
                return False, f"Court verdict '{verdict_id}' has expired."
            if str(verdict.get("receipt_id") or "").strip():
                return False, f"Court verdict '{verdict_id}' has already been consumed."
            v_target = str(verdict.get("target_id") or "").strip()
            exp_target = str(target_id or "").strip()
            # Global control tools (set_mode/set_autocontain/set_autolearn/disarm_traps) take no target_id
            _global_tools = {"set_mode", "set_autocontain", "set_autolearn", "disarm_traps"}
            if tool_name in _global_tools:
                if v_target and v_target not in ("global", "system", tool_name):
                    return False, f"Court verdict '{verdict_id}' target '{v_target}' is not valid for '{tool_name}'."
            elif not exp_target or not v_target or v_target != exp_target:
                return False, f"Court verdict '{verdict_id}' target '{v_target}' does not match '{exp_target}'."

        # Rate budget guard prevents runaway agent loops
        now = time.time()
        cap = int(self._get_state_val("max_actions_per_min", 20) or 20)
        with self._lock:
            self._action_timestamps = [t for t in self._action_timestamps if now - t < 60.0]
            if len(self._action_timestamps) >= cap:
                return False, f"Symbiosis autonomous action budget exceeded ({cap}/min) — pause & reassess."
            self._action_timestamps.append(now)
        return True, f"permitted:{mode}"

    # ── Agent Registry & Symbiotic Immune-Identity ───────────────────────

    def register_agent(
        self,
        *,
        name: str,
        role: str = "general",
        agent_id: str = "",
        pid: int = 0,
        create_time: float = 0.0,
        capabilities: Optional[List[str]] = None,
        model: str = "",
        host_ip: str = "127.0.0.1",
        scope: str = "read",
        meta: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        aid = str(agent_id or "").strip()[:64] or f"ag_{secrets.token_hex(6)}"
        clean_name = str(name or aid).strip()[:64]
        clean_role = str(role or "general").strip().lower()[:32]
        eff_pid = max(0, int(pid or 0))
        eff_ctime = float(create_time or 0.0)
        # Preserve existing revocation state if same agent re-registers!
        emit_evt = True
        with self._lock:
            conn = self._get_conn_locked()
            existing = conn.execute(
                "SELECT pid, status, trust_state, trust_score, tasks_completed, actions_executed, actions_rolled_back "
                "FROM symbiosis_agents WHERE agent_id = ?",
                (aid,),
            ).fetchone()
            if existing is not None:
                trust_state = str(existing["trust_state"])
                trust_score = float(existing["trust_score"])
                tasks_done = int(existing["tasks_completed"] or 0)
                acts_done = int(existing["actions_executed"] or 0)
                acts_rb = int(existing["actions_rolled_back"] or 0)
                if int(existing["pid"] or 0) == eff_pid and str(existing["status"]) == "ACTIVE":
                    emit_evt = False
            else:
                trust_state = "VERIFIED"
                trust_score = 1.0
                tasks_done = acts_done = acts_rb = 0
            conn.execute(
                """
                INSERT OR REPLACE INTO symbiosis_agents (
                    agent_id, name, role, pid, create_time, capabilities_json, model,
                    host_ip, scope, status, trust_state, trust_score, last_heartbeat,
                    tasks_completed, actions_executed, actions_rolled_back, activity, meta_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'ACTIVE', ?, ?, ?, ?, ?, ?, 'registered', ?)
                """,
                (
                    aid, clean_name, clean_role, eff_pid, eff_ctime,
                    _safe_json(list(capabilities or [])[:24], "[]"),
                    str(model or "")[:80], str(host_ip or "127.0.0.1")[:64],
                    str(scope or "read")[:16], trust_state, trust_score, now,
                    tasks_done, acts_done, acts_rb, _safe_json(meta or {}),
                ),
            )
            conn.commit()
            if eff_pid > 0 and trust_state == "VERIFIED":
                self._trusted_pids[eff_pid] = (aid, eff_ctime, now)
        if emit_evt:
            self.emit_event(
                "agent_registered",
                f"Agent '{clean_name}' ({clean_role}, pid={eff_pid}) registered [{trust_state}]",
                severity="info" if trust_state == "VERIFIED" else "warning",
                source=aid,
                payload={"agent_id": aid, "role": clean_role, "pid": eff_pid, "model": model, "trust_state": trust_state},
            )
        return self.get_agent(aid) or {"agent_id": aid, "trust_state": trust_state}

    def heartbeat(
        self,
        agent_id: str,
        *,
        activity: str = "",
        model: str = "",
        pid: Optional[int] = None,
        create_time: Optional[float] = None,
    ) -> Optional[Dict[str, Any]]:
        now = time.time()
        aid = str(agent_id or "").strip()
        if not aid:
            return None
        with self._lock:
            conn = self._get_conn_locked()
            row = conn.execute("SELECT * FROM symbiosis_agents WHERE agent_id = ?", (aid,)).fetchone()
            if row is None:
                return None
            old_pid = int(row["pid"] or 0)
            new_pid = int(pid) if (pid is not None and int(pid) >= 0) else old_pid
            new_ctime = float(row["create_time"] or 0.0)
            if create_time is not None and float(create_time) > 0:
                new_ctime = float(create_time)
            elif new_pid != old_pid:
                new_ctime = 0.0
            new_model = str(model)[:80] if model else str(row["model"] or "")
            new_act = str(activity)[:120] if activity else str(row["activity"] or "idle")
            conn.execute(
                "UPDATE symbiosis_agents SET last_heartbeat = ?, activity = ?, model = ?, pid = ?, create_time = ?, status = 'ACTIVE' WHERE agent_id = ?",
                (now, new_act, new_model, new_pid, new_ctime, aid),
            )
            conn.commit()
            if new_pid != old_pid and old_pid in self._trusted_pids and self._trusted_pids[old_pid][0] == aid:
                self._trusted_pids.pop(old_pid, None)
            if new_pid > 0 and str(row["trust_state"]) == "VERIFIED":
                self._trusted_pids[new_pid] = (aid, new_ctime, now)
        return self.get_agent(aid)

    def mark_agent_offline(self, agent_id: str, reason: str = "stopped") -> bool:
        """Immediately transitions an agent to STOPPED and removes its PID from immune-identity cache."""
        aid = str(agent_id or "").strip()
        if not aid:
            return False
        with self._lock:
            conn = self._get_conn_locked()
            cur = conn.execute(
                "UPDATE symbiosis_agents SET status = 'STOPPED', activity = ? WHERE agent_id = ? AND status != 'STOPPED'",
                (str(reason or "stopped")[:120], aid),
            )
            conn.commit()
            changed = (cur.rowcount or 0) > 0
            if changed:
                self._sync_caches_locked(conn)
        if changed:
            self.emit_event("agent_stopped", f"Agent '{aid}' stopped ({reason})", severity="info", source=aid)
        return changed

    def mark_agents_offline_for_pid(self, pid: int, reason: str = "process_exited") -> int:
        """Immediately marks all agents tied to a stopped/exited swarm PID offline."""
        p = int(pid or 0)
        if p <= 0:
            return 0
        with self._lock:
            conn = self._get_conn_locked()
            cur = conn.execute(
                "UPDATE symbiosis_agents SET status = 'STOPPED', activity = ? WHERE pid = ? AND status != 'STOPPED'",
                (str(reason or "process_exited")[:120], p),
            )
            conn.commit()
            cnt = int(cur.rowcount or 0)
            if cnt > 0:
                self._trusted_pids.pop(p, None)
                self._sync_caches_locked(conn)
        if cnt > 0:
            self.emit_event("agent_stopped", f"Marked {cnt} agent(s) for PID {p} offline ({reason})", severity="info", source="symbiosis")
        return cnt

    def lookup_agent_by_pid(self, pid: int, create_time: float = 0.0) -> Optional[Dict[str, Any]]:
        """Read-only lookup of a registered Symbiosis agent by PID (never mutates trust state)."""
        p = int(pid or 0)
        if p <= 0:
            return None
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.5)
            conn = self._get_conn_locked()
            row = conn.execute(
                "SELECT * FROM symbiosis_agents WHERE pid = ? ORDER BY last_heartbeat DESC LIMIT 1",
                (p,),
            ).fetchone()
            if row is None:
                return None
            rec_ctime = float(row["create_time"] or 0.0)
            if rec_ctime > 0 and create_time > 0 and abs(rec_ctime - create_time) > 3.0:
                return None
            return self._agent_row_to_dict(row, ttl_sec=self._heartbeat_ttl_sec)

    def get_agent(self, agent_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.5)
            conn = self._get_conn_locked()
            r = conn.execute("SELECT * FROM symbiosis_agents WHERE agent_id = ?", (str(agent_id),)).fetchone()
            if r is None:
                return None
            return self._agent_row_to_dict(r, ttl_sec=self._heartbeat_ttl_sec)

    def _agent_row_to_dict(self, r: sqlite3.Row, ttl_sec: Optional[float] = None) -> Dict[str, Any]:
        now = time.time()
        ttl = float(ttl_sec if ttl_sec is not None else self._heartbeat_ttl_sec)
        last_hb = float(r["last_heartbeat"] or 0.0)
        online = (now - last_hb) <= ttl and str(r["status"]) == "ACTIVE"
        return {
            "agent_id": str(r["agent_id"]),
            "name": str(r["name"]),
            "role": str(r["role"]),
            "pid": int(r["pid"] or 0),
            "create_time": float(r["create_time"] or 0.0),
            "capabilities": _load_json(r["capabilities_json"], []),
            "model": str(r["model"] or ""),
            "host_ip": str(r["host_ip"] or ""),
            "scope": str(r["scope"] or "read"),
            "status": "ONLINE" if online else ("OFFLINE" if str(r["status"]) == "STOPPED" else "STALE"),
            "trust_state": str(r["trust_state"]),
            "trust_score": round(float(r["trust_score"] or 0.0), 3),
            "last_heartbeat": last_hb,
            "last_heartbeat_str": time.strftime("%H:%M:%S", time.localtime(last_hb)) if last_hb > 0 else "—",
            "age_sec": round(max(0.0, now - last_hb), 1),
            "tasks_completed": int(r["tasks_completed"] or 0),
            "actions_executed": int(r["actions_executed"] or 0),
            "actions_rolled_back": int(r["actions_rolled_back"] or 0),
            "activity": str(r["activity"] or "idle"),
            "meta": _load_json(r["meta_json"], {}),
        }

    def list_agents(self, include_stale: bool = True) -> List[Dict[str, Any]]:
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.5)
            conn = self._get_conn_locked()
            rows = conn.execute("SELECT * FROM symbiosis_agents ORDER BY last_heartbeat DESC LIMIT 50").fetchall()
            items = [self._agent_row_to_dict(r, ttl_sec=self._heartbeat_ttl_sec) for r in rows]
            return items if include_stale else [a for a in items if a["status"] == "ONLINE"]

    def revoke_agent_trust(self, agent_id: str, reason: str) -> None:
        aid = str(agent_id or "").strip()
        if not aid:
            return
        with self._lock:
            conn = self._get_conn_locked()
            conn.execute(
                "UPDATE symbiosis_agents SET trust_state = 'REVOKED', trust_score = 0.0, activity = ? WHERE agent_id = ?",
                (f"REVOKED: {reason[:90]}", aid),
            )
            conn.commit()
            self._sync_caches_locked(conn)
        self.emit_event("agent_trust_revoked", f"Revoked Symbiosis trust for {aid}: {reason}", severity="critical", source="aegismind", payload={"agent_id": aid, "reason": reason})

    def restore_agent_trust(self, agent_id: str, actor: str = "operator") -> bool:
        aid = str(agent_id or "").strip()
        with self._lock:
            conn = self._get_conn_locked()
            cur = conn.execute(
                "UPDATE symbiosis_agents SET trust_state = 'VERIFIED', trust_score = 0.85, activity = 'trust_restored' WHERE agent_id = ?",
                (aid,),
            )
            conn.commit()
            changed = cur.rowcount > 0
            if changed:
                self._sync_caches_locked(conn)
        if changed:
            self.emit_event("agent_trust_restored", f"Restored trust for {aid} by {actor}", severity="info", source=actor)
        return changed

    def is_trusted_agent_pid(self, pid: int, create_time: float = 0.0, signal_type: str = "") -> Tuple[bool, str]:
        """
        Symbiotic Immune-Identity check called by AegisMindEngine.
        Returns (suppress_false_positive_containment, agent_id).
        Pure O(1) in-memory check (zero SQLite overhead per signal!).
        HARD-CRITICAL / DECEPTION signals IMMEDIATELY revoke trust and return (False, agent_id).
        """
        p = int(pid or 0)
        if p <= 0:
            return False, ""
        with self._lock:
            entry = self._trusted_pids.get(p)
            ttl = self._heartbeat_ttl_sec
        if entry is None:
            return False, ""
        agent_id, rec_ctime, last_hb = entry
        if time.time() - last_hb > ttl:
            return False, ""
        # Prevent PID reuse spoofing if both create_times are known
        if rec_ctime > 0 and create_time > 0 and abs(rec_ctime - create_time) > 3.0:
            return False, ""
        if signal_type in _TRUST_REVOKING_SIGNALS:
            self.revoke_agent_trust(agent_id, f"Triggered hard-critical signal {signal_type}")
            return False, agent_id
        if signal_type and signal_type in _AGENT_BENIGN_CADENCE_SIGNALS:
            return True, agent_id
        return False, agent_id

    # ── Reverse Mission Dispatch (Crazy Alchemy <-> AI Agents) ───────────

    def expire_stale_leases(self, *, force: bool = False) -> int:
        now = time.time()
        with self._lock:
            if not force and (now - self._last_lease_expire_ts) < 5.0:
                return 0
            self._last_lease_expire_ts = now
            conn = self._get_conn_locked()
            cur = conn.execute(
                "UPDATE symbiosis_missions SET status = 'PENDING', assigned_agent_id = '', lease_until = 0, updated_at = ? "
                "WHERE status = 'CLAIMED' AND lease_until > 0 AND lease_until < ?",
                (now, now),
            )
            conn.commit()
            if cur.rowcount > 0:
                self._mission_cond.notify_all()
            return int(cur.rowcount or 0)

    def create_mission(
        self,
        *,
        mission_type: str,
        title: str,
        priority: str = "P2",
        target_cluster_id: str = "",
        target_ip: str = "",
        payload: Optional[Dict[str, Any]] = None,
        created_by: str = "aegismind",
        dedup_window_sec: float = 120.0,
    ) -> Optional[Dict[str, Any]]:
        now = time.time()
        mtype = str(mission_type or "HUNT_ANOMALY").strip().upper()[:48]
        pri = str(priority or "P2").strip().upper()
        if pri not in ("P0", "P1", "P2", "P3"):
            pri = "P2"
        dedup_key = f"{mtype}:{target_cluster_id}:{target_ip}"
        with self._lock:
            if dedup_window_sec > 0 and (target_cluster_id or target_ip):
                last_ts = self._mission_dedup.get(dedup_key, 0.0)
                if now - last_ts < dedup_window_sec:
                    return None
                self._mission_dedup[dedup_key] = now
                if len(self._mission_dedup) > 512:
                    cutoff = now - 600.0
                    self._mission_dedup = {k: v for k, v in self._mission_dedup.items() if v >= cutoff}

            mid = f"ms_{int(now * 1000)}_{secrets.token_hex(3)}"
            conn = self._get_conn_locked()
            conn.execute(
                """
                INSERT INTO symbiosis_missions (
                    mission_id, mission_type, priority, title, target_cluster_id, target_ip,
                    payload_json, created_by, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
                """,
                (
                    mid, mtype, pri, str(title)[:200],
                    str(target_cluster_id or "")[:64], str(target_ip or "")[:64],
                    _safe_json(payload or {}), str(created_by)[:64], now, now,
                ),
            )
            conn.commit()
            self._mission_cond.notify_all()
        self.emit_event(
            "mission_created",
            f"[{pri}] {mtype}: {title}",
            severity="warning" if pri in ("P0", "P1") else "info",
            source=created_by,
            payload={"mission_id": mid, "mission_type": mtype, "priority": pri, "target_cluster_id": target_cluster_id},
        )
        created = self.get_mission(mid)
        cb = self._mission_callback
        if cb is not None and created is not None:
            try:
                cb(created)
            except Exception:
                pass
        return created

    def _mission_row_to_dict(self, r: sqlite3.Row) -> Dict[str, Any]:
        return {
            "mission_id": str(r["mission_id"]),
            "mission_type": str(r["mission_type"]),
            "priority": str(r["priority"]),
            "title": str(r["title"]),
            "target_cluster_id": str(r["target_cluster_id"] or ""),
            "target_ip": str(r["target_ip"] or ""),
            "payload": _load_json(r["payload_json"], {}),
            "created_by": str(r["created_by"] or ""),
            "assigned_agent_id": str(r["assigned_agent_id"] or ""),
            "status": str(r["status"]),
            "lease_until": float(r["lease_until"] or 0.0),
            "result": _load_json(r["result_json"], {}),
            "created_at": float(r["created_at"]),
            "updated_at": float(r["updated_at"]),
            "created_str": time.strftime("%H:%M:%S", time.localtime(float(r["created_at"]))),
        }

    def get_mission(self, mission_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.25)
            conn = self._get_conn_locked()
            r = conn.execute("SELECT * FROM symbiosis_missions WHERE mission_id = ?", (str(mission_id),)).fetchone()
            return self._mission_row_to_dict(r) if r else None

    def list_missions(self, *, status: str = "", limit: int = 40) -> List[Dict[str, Any]]:
        self.expire_stale_leases()
        lim = max(1, min(150, int(limit or 40)))
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.25)
            conn = self._get_conn_locked()
            if status and status.upper() in MISSION_STATUSES:
                rows = conn.execute(
                    "SELECT * FROM symbiosis_missions WHERE status = ? ORDER BY priority ASC, created_at DESC LIMIT ?",
                    (status.upper(), lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM symbiosis_missions ORDER BY CASE status WHEN 'PENDING' THEN 0 WHEN 'CLAIMED' THEN 1 ELSE 2 END, priority ASC, created_at DESC LIMIT ?",
                    (lim,),
                ).fetchall()
            return [self._mission_row_to_dict(r) for r in rows]

    def wait_for_missions(self, *, timeout_s: float = 10.0, limit: int = 10) -> List[Dict[str, Any]]:
        cap_t = max(0.0, min(25.0, float(timeout_s or 0.0)))
        deadline = time.monotonic() + cap_t
        with self._mission_cond:
            while not self._stopped:
                pending = self.list_missions(status="PENDING", limit=limit)
                if pending:
                    return pending
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return []
                self._mission_cond.wait(timeout=min(1.0, remaining))
        return []

    def claim_mission(self, mission_id: str, agent_id: str, lease_sec: float = 180.0) -> Tuple[bool, Optional[Dict[str, Any]], str]:
        self.expire_stale_leases()
        now = time.time()
        aid = str(agent_id or "").strip()
        if not aid:
            return False, None, "agent_id required"
        lease_end = now + max(15.0, min(600.0, float(lease_sec or 180.0)))
        with self._lock:
            conn = self._get_conn_locked()
            row = conn.execute("SELECT status, assigned_agent_id FROM symbiosis_missions WHERE mission_id = ?", (str(mission_id),)).fetchone()
            if row is None:
                return False, None, "Mission not found."
            if row["status"] in ("COMPLETED", "FAILED", "EXPIRED"):
                return False, None, f"Mission already finished ({row['status']})."
            if row["status"] != "PENDING" and str(row["assigned_agent_id"]) != aid:
                return False, None, f"Mission already {row['status']} by {row['assigned_agent_id']}."
            conn.execute(
                "UPDATE symbiosis_missions SET status = 'CLAIMED', assigned_agent_id = ?, lease_until = ?, updated_at = ? WHERE mission_id = ?",
                (aid, lease_end, now, str(mission_id)),
            )
            conn.commit()
        m = self.get_mission(mission_id)
        return True, m, "claimed"

    def complete_mission(
        self,
        mission_id: str,
        agent_id: str,
        *,
        status: str = "COMPLETED",
        result: Optional[Dict[str, Any]] = None,
        lesson: Optional[Dict[str, Any]] = None,
    ) -> Tuple[bool, Optional[Dict[str, Any]], str]:
        now = time.time()
        st = str(status or "COMPLETED").strip().upper()
        if st not in ("COMPLETED", "FAILED"):
            st = "COMPLETED"
        aid = str(agent_id or "").strip()
        with self._lock:
            conn = self._get_conn_locked()
            row = conn.execute(
                "SELECT mission_id, title, status, assigned_agent_id FROM symbiosis_missions WHERE mission_id = ?",
                (str(mission_id),),
            ).fetchone()
            if row is None:
                return False, None, "Mission not found."
            if row["status"] not in ("PENDING", "CLAIMED"):
                return False, None, f"Mission already {row['status']}."
            assigned = str(row["assigned_agent_id"] or "")
            if assigned and assigned != aid:
                return False, None, f"Mission is assigned to '{assigned}', not '{aid}'."
            conn.execute(
                "UPDATE symbiosis_missions SET status = ?, result_json = ?, lease_until = 0, updated_at = ? WHERE mission_id = ?",
                (st, _safe_json(result or {}), now, str(mission_id)),
            )
            if aid and st == "COMPLETED":
                conn.execute(
                    "UPDATE symbiosis_agents SET tasks_completed = tasks_completed + 1, last_heartbeat = ? WHERE agent_id = ?",
                    (now, aid),
                )
            conn.commit()
            title = str(row["title"])
        if isinstance(lesson, dict) and lesson.get("key") and "value" in lesson:
            self.blackboard_put(
                str(lesson["key"]),
                lesson["value"],
                namespace=str(lesson.get("namespace") or "epistemic"),
                confidence=float(lesson.get("confidence", 0.75)),
                author_agent_id=aid or "swarm",
                tags=lesson.get("tags") if isinstance(lesson.get("tags"), list) else [],
            )
        self.emit_event(
            f"mission_{st.lower()}",
            f"Mission {st}: {title} (by {aid or 'agent'})",
            severity="info" if st == "COMPLETED" else "warning",
            source=aid or "swarm",
            payload={"mission_id": mission_id, "status": st},
        )
        return True, self.get_mission(mission_id), st.lower()

    # ── Adversarial Dual-Brain Security Court ────────────────────────────

    def record_verdict(
        self,
        *,
        target_type: str,
        target_id: str,
        decision: str,
        confidence: float,
        prosecutor: Optional[Dict[str, Any]] = None,
        defender: Optional[Dict[str, Any]] = None,
        judge: Optional[Dict[str, Any]] = None,
        counterfactual: Optional[Dict[str, Any]] = None,
        consensus_score: Optional[float] = None,
        mission_id: str = "",
        executed_action: str = "",
        receipt_id: str = "",
    ) -> Dict[str, Any]:
        import math as _math
        now = time.time()
        vid = f"vd_{int(now * 1000)}_{secrets.token_hex(3)}"
        raw_conf = float(confidence if confidence is not None else 0.0)
        conf = max(0.0, min(1.0, raw_conf)) if _math.isfinite(raw_conf) else 0.0
        raw_cons = float(consensus_score if consensus_score is not None else conf)
        cons = max(0.0, min(1.0, raw_cons)) if _math.isfinite(raw_cons) else conf
        dec = str(decision or "WATCH_AND_TRAP").strip().upper()[:48]
        with self._lock:
            conn = self._get_conn_locked()
            conn.execute(
                """
                INSERT INTO symbiosis_verdicts (
                    verdict_id, mission_id, target_type, target_id,
                    prosecutor_json, defender_json, judge_json, counterfactual_json,
                    decision, confidence, consensus_score, executed_action, receipt_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vid, str(mission_id or "")[:64], str(target_type or "cluster")[:32],
                    str(target_id or "")[:96],
                    _safe_json(prosecutor or {}), _safe_json(defender or {}),
                    _safe_json(judge or {}), _safe_json(counterfactual or {}),
                    dec, conf, cons, str(executed_action or "")[:120],
                    str(receipt_id or "")[:64], now,
                ),
            )
            conn.commit()
        self.emit_event(
            "court_verdict",
            f"Court verdict on {target_type}:{target_id} -> {dec} ({int(conf * 100)}%)",
            severity="warning" if dec in ("CONTAIN", "BLOCK_IP", "CONFIRM_THREAT") else "info",
            source="security_court",
            payload={"verdict_id": vid, "target_id": target_id, "decision": dec, "confidence": conf},
        )
        return self.get_verdict(vid) or {"verdict_id": vid, "decision": dec, "confidence": conf}

    def _verdict_row_to_dict(self, r: sqlite3.Row) -> Dict[str, Any]:
        return {
            "verdict_id": str(r["verdict_id"]),
            "mission_id": str(r["mission_id"] or ""),
            "target_type": str(r["target_type"]),
            "target_id": str(r["target_id"]),
            "prosecutor": _load_json(r["prosecutor_json"], {}),
            "defender": _load_json(r["defender_json"], {}),
            "judge": _load_json(r["judge_json"], {}),
            "counterfactual": _load_json(r["counterfactual_json"], {}),
            "decision": str(r["decision"]),
            "confidence": round(float(r["confidence"] or 0.0), 3),
            "consensus_score": round(float(r["consensus_score"] or 0.0), 3),
            "executed_action": str(r["executed_action"] or ""),
            "receipt_id": str(r["receipt_id"] or ""),
            "created_at": float(r["created_at"]),
            "created_str": time.strftime("%H:%M:%S", time.localtime(float(r["created_at"]))),
        }

    def get_verdict(self, verdict_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._get_conn_locked()
            r = conn.execute("SELECT * FROM symbiosis_verdicts WHERE verdict_id = ?", (str(verdict_id),)).fetchone()
            return self._verdict_row_to_dict(r) if r else None

    def list_verdicts(self, limit: int = 30) -> List[Dict[str, Any]]:
        lim = max(1, min(100, int(limit or 30)))
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.25)
            conn = self._get_conn_locked()
            rows = conn.execute("SELECT * FROM symbiosis_verdicts ORDER BY created_at DESC LIMIT ?", (lim,)).fetchall()
            return [self._verdict_row_to_dict(r) for r in rows]

    # ── Digital Twin Receipts & Reversible Rollback Stack ────────────────

    def record_receipt(
        self,
        *,
        agent_id: str,
        tool_name: str,
        args: Dict[str, Any],
        pre_state: Optional[Dict[str, Any]] = None,
        post_state: Optional[Dict[str, Any]] = None,
        status: str = "APPLIED",
        verdict_id: str = "",
        error_text: str = "",
        verify_window_sec: float = 120.0,
    ) -> Dict[str, Any]:
        now = time.time()
        rid = f"rc_{int(now * 1000)}_{secrets.token_hex(3)}"
        pre = dict(pre_state or {})
        post = dict(post_state or {})
        undo_tool, undo_args, reversible = _compute_undo_spec(tool_name, args, pre)
        p_before = int(pre["posture_score"]) if pre.get("posture_score") is not None else 0
        p_after = int(post["posture_score"]) if post.get("posture_score") is not None else p_before
        if status != "APPLIED":
            reversible = False
        with self._lock:
            conn = self._get_conn_locked()
            conn.execute(
                """
                INSERT INTO symbiosis_receipts (
                    receipt_id, agent_id, tool_name, args_json, pre_state_json, post_state_json,
                    undo_tool, undo_args_json, posture_before, posture_after,
                    status, reversible, verify_deadline, verdict_id, error_text, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid, str(agent_id or "gateway")[:64], str(tool_name)[:64],
                    _safe_json(args or {}), _safe_json(pre), _safe_json(post),
                    undo_tool, _safe_json(undo_args), p_before, p_after,
                    str(status)[:24], 1 if reversible else 0,
                    now + max(10.0, float(verify_window_sec or 120.0)),
                    str(verdict_id or "")[:64], str(error_text or "")[:300], now,
                ),
            )
            if agent_id and status == "APPLIED":
                conn.execute(
                    "UPDATE symbiosis_agents SET actions_executed = actions_executed + 1 WHERE agent_id = ?",
                    (str(agent_id),),
                )
            if verdict_id and status == "APPLIED":
                conn.execute(
                    "UPDATE symbiosis_verdicts SET receipt_id = ?, executed_action = ? WHERE verdict_id = ?",
                    (rid, str(tool_name)[:120], str(verdict_id)[:64]),
                )
            conn.commit()
        self.emit_event(
            "action_receipt",
            f"{tool_name} ({status}) by {agent_id or 'agent'} [posture {p_before}->{p_after}]",
            severity="warning" if status == "APPLIED" else "info",
            source=agent_id or "gateway",
            payload={"receipt_id": rid, "tool": tool_name, "status": status, "reversible": reversible, "delta": p_after - p_before},
        )
        return self.get_receipt(rid) or {"receipt_id": rid, "status": status, "reversible": reversible}

    def _receipt_row_to_dict(self, r: sqlite3.Row) -> Dict[str, Any]:
        return {
            "receipt_id": str(r["receipt_id"]),
            "agent_id": str(r["agent_id"] or ""),
            "tool_name": str(r["tool_name"]),
            "args": _load_json(r["args_json"], {}),
            "pre_state": _load_json(r["pre_state_json"], {}),
            "post_state": _load_json(r["post_state_json"], {}),
            "undo_tool": str(r["undo_tool"] or ""),
            "undo_args": _load_json(r["undo_args_json"], {}),
            "posture_before": int(r["posture_before"] or 0),
            "posture_after": int(r["posture_after"] or 0),
            "posture_delta": int(r["posture_after"] or 0) - int(r["posture_before"] or 0),
            "status": str(r["status"]),
            "reversible": bool(r["reversible"]),
            "verdict_id": str(r["verdict_id"] or ""),
            "error_text": str(r["error_text"] or ""),
            "created_at": float(r["created_at"]),
            "created_str": time.strftime("%H:%M:%S", time.localtime(float(r["created_at"]))),
            "rolled_back_at": float(r["rolled_back_at"] or 0.0),
        }

    def get_receipt(self, receipt_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            conn = self._get_conn_locked()
            r = conn.execute("SELECT * FROM symbiosis_receipts WHERE receipt_id = ?", (str(receipt_id),)).fetchone()
            return self._receipt_row_to_dict(r) if r else None

    def list_receipts(self, limit: int = 40) -> List[Dict[str, Any]]:
        lim = max(1, min(150, int(limit or 40)))
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.25)
            conn = self._get_conn_locked()
            rows = conn.execute("SELECT * FROM symbiosis_receipts ORDER BY created_at DESC LIMIT ?", (lim,)).fetchall()
            return [self._receipt_row_to_dict(r) for r in rows]

    def execute_rollback(
        self,
        receipt_id: str,
        executor_cb: Callable[[str, Dict[str, Any]], Tuple[bool, str]],
        *,
        actor: str = "operator",
        reason: str = "",
    ) -> Tuple[bool, str, Optional[Dict[str, Any]]]:
        with self._lock:
            rec = self.get_receipt(receipt_id)
            if not rec:
                return False, f"Receipt '{receipt_id}' not found.", None
            if rec["status"] == "ROLLED_BACK":
                return True, f"Receipt '{receipt_id}' was already rolled back.", rec
            if rec["status"] == "ROLLING_BACK":
                return False, f"Receipt '{receipt_id}' rollback is already in progress.", rec
            if not rec["reversible"] or not rec["undo_tool"]:
                return False, f"Receipt '{receipt_id}' ({rec['tool_name']}) is not reversible.", rec
            conn = self._get_conn_locked()
            conn.execute(
                "UPDATE symbiosis_receipts SET status = 'ROLLING_BACK' WHERE receipt_id = ?",
                (str(receipt_id),),
            )
            conn.commit()
        ok, msg = executor_cb(rec["undo_tool"], dict(rec["undo_args"] or {}))
        now = time.time()
        new_status = "ROLLED_BACK" if ok else "ROLLBACK_FAILED"
        with self._lock:
            conn = self._get_conn_locked()
            conn.execute(
                "UPDATE symbiosis_receipts SET status = ?, reversible = ?, rolled_back_at = ?, error_text = ? WHERE receipt_id = ?",
                (new_status, 0 if ok else 1, now if ok else 0.0, ("" if ok else str(msg)[:300]), str(receipt_id)),
            )
            if ok and rec.get("agent_id"):
                conn.execute(
                    "UPDATE symbiosis_agents SET actions_rolled_back = actions_rolled_back + 1 WHERE agent_id = ?",
                    (rec["agent_id"],),
                )
            conn.commit()
        self.emit_event(
            "receipt_rolled_back" if ok else "receipt_rollback_failed",
            f"Rollback {receipt_id} ({rec['tool_name']} -> {rec['undo_tool']}): {new_status} {reason}".strip(),
            severity="warning",
            source=actor,
            payload={"receipt_id": receipt_id, "undo_tool": rec["undo_tool"], "ok": ok},
        )
        return ok, f"Rollback {new_status}: {msg}", self.get_receipt(receipt_id)

    # ── Shared Epistemic Blackboard & Evolution ──────────────────────────

    def blackboard_put(
        self,
        key: str,
        value: Any,
        *,
        namespace: str = "epistemic",
        confidence: float = 0.8,
        author_agent_id: str = "aegismind",
        tags: Optional[List[str]] = None,
        ttl_sec: float = 0.0,
    ) -> Dict[str, Any]:
        import math as _math
        now = time.time()
        clean_key = str(key or "").strip()[:120]
        if not clean_key:
            raise ValueError("blackboard key cannot be empty")
        raw_ttl = float(ttl_sec or 0.0)
        expires = (now + raw_ttl) if (_math.isfinite(raw_ttl) and raw_ttl > 0) else 0.0
        raw_bb_conf = float(confidence if confidence is not None else 0.0)
        clean_bb_conf = max(0.0, min(1.0, raw_bb_conf)) if _math.isfinite(raw_bb_conf) else 0.0
        with self._lock:
            conn = self._get_conn_locked()
            conn.execute(
                """
                INSERT OR REPLACE INTO symbiosis_blackboard
                (entry_key, namespace, value_json, confidence, author_agent_id, tags_json, ttl_expires_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_key, str(namespace or "epistemic")[:32],
                    _safe_json(value), clean_bb_conf,
                    str(author_agent_id or "aegismind")[:64],
                    _safe_json(list(tags or [])[:12], "[]"), expires, now,
                ),
            )
            conn.commit()
        return {"key": clean_key, "namespace": namespace, "value": value, "confidence": clean_bb_conf, "author": author_agent_id}

    def blackboard_get(self, key: str) -> Optional[Dict[str, Any]]:
        now = time.time()
        with self._lock:
            conn = self._get_conn_locked()
            r = conn.execute("SELECT * FROM symbiosis_blackboard WHERE entry_key = ?", (str(key),)).fetchone()
            if r is None:
                return None
            exp = float(r["ttl_expires_at"] or 0.0)
            if exp > 0 and exp < now:
                conn.execute("DELETE FROM symbiosis_blackboard WHERE entry_key = ?", (str(key),))
                conn.commit()
                return None
            return {
                "key": str(r["entry_key"]),
                "namespace": str(r["namespace"]),
                "value": _load_json(r["value_json"], None),
                "confidence": float(r["confidence"] or 0.0),
                "author": str(r["author_agent_id"] or ""),
                "tags": _load_json(r["tags_json"], []),
                "updated_at": float(r["updated_at"]),
                "updated_str": time.strftime("%H:%M:%S", time.localtime(float(r["updated_at"]))),
            }

    def blackboard_list(self, *, namespace: str = "", limit: int = 40) -> List[Dict[str, Any]]:
        now = time.time()
        lim = max(1, min(150, int(limit or 40)))
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.25)
            conn = self._get_conn_locked()
            if (now - self._last_bb_prune_ts) >= 60.0:
                self._last_bb_prune_ts = now
                conn.execute("DELETE FROM symbiosis_blackboard WHERE ttl_expires_at > 0 AND ttl_expires_at < ?", (now,))
                conn.commit()
            if namespace:
                rows = conn.execute(
                    "SELECT * FROM symbiosis_blackboard WHERE namespace = ? AND (ttl_expires_at = 0 OR ttl_expires_at >= ?) ORDER BY updated_at DESC LIMIT ?",
                    (str(namespace), now, lim),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM symbiosis_blackboard WHERE (ttl_expires_at = 0 OR ttl_expires_at >= ?) ORDER BY updated_at DESC LIMIT ?",
                    (now, lim),
                ).fetchall()
            return [
                {
                    "key": str(r["entry_key"]),
                    "namespace": str(r["namespace"]),
                    "value": _load_json(r["value_json"], None),
                    "confidence": round(float(r["confidence"] or 0.0), 3),
                    "author": str(r["author_agent_id"] or ""),
                    "tags": _load_json(r["tags_json"], []),
                    "updated_at": float(r["updated_at"]),
                    "updated_str": time.strftime("%H:%M:%S", time.localtime(float(r["updated_at"]))),
                }
                for r in rows
            ]

    def record_evolution(
        self,
        *,
        metric_key: str,
        prev_value: Any,
        new_value: Any,
        reason: str,
        evidence: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        now = time.time()
        eid = f"ev_{int(now * 1000)}_{secrets.token_hex(2)}"
        with self._lock:
            conn = self._get_conn_locked()
            conn.execute(
                """
                INSERT INTO symbiosis_evolution (evo_id, metric_key, prev_value_json, new_value_json, reason, evidence_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (eid, str(metric_key)[:80], _safe_json(prev_value), _safe_json(new_value), str(reason)[:300], _safe_json(evidence or {}), now),
            )
            conn.commit()
        self.emit_event("symbiosis_evolved", f"Tuned {metric_key}: {prev_value} -> {new_value} ({reason[:80]})", source="evolver")
        return {"evo_id": eid, "metric_key": metric_key, "prev_value": prev_value, "new_value": new_value, "reason": reason}

    def list_evolution(self, limit: int = 25) -> List[Dict[str, Any]]:
        lim = max(1, min(100, int(limit or 25)))
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.25)
            conn = self._get_conn_locked()
            rows = conn.execute("SELECT * FROM symbiosis_evolution ORDER BY created_at DESC LIMIT ?", (lim,)).fetchall()
            return [
                {
                    "evo_id": str(r["evo_id"]),
                    "metric_key": str(r["metric_key"]),
                    "prev_value": _load_json(r["prev_value_json"], None),
                    "new_value": _load_json(r["new_value_json"], None),
                    "reason": str(r["reason"] or ""),
                    "evidence": _load_json(r["evidence_json"], {}),
                    "created_at": float(r["created_at"]),
                    "created_str": time.strftime("%H:%M:%S", time.localtime(float(r["created_at"]))),
                }
                for r in rows
            ]

    # ── AegisMind Event Ingestion (Reverse Autonomy Trigger) ─────────────

    def ingest_aegismind_event(self, evt: Any) -> None:
        """
        Called by AegisMindEngine when a notable event occurs.
        1. Immediately revokes Symbiosis trust if a registered agent fired a hard-critical signal.
        2. Emits a real-time event onto the Symbiosis long-poll stream.
        3. Autonomously dispatches deduplicated missions for external/local AI agents.
        """
        if evt is None:
            return
        sig = str(getattr(evt, "signal_type", "") or "signal")
        proc = str(getattr(evt, "process_name", "") or "")
        pid = int(getattr(evt, "pid", 0) or 0)
        cid = str(getattr(evt, "cluster_id", "") or "")
        rip = str(getattr(evt, "remote_ip", "") or "")
        action = str(getattr(evt, "action_taken", "") or "")
        ai_prob = float(getattr(evt, "ai_threat_prob", 0.0) or 0.0)
        details = str(getattr(evt, "details", "") or "")

        # Check trust-revoking violation on registered friendly agents
        if pid > 0 and sig in _TRUST_REVOKING_SIGNALS:
            self.is_trusted_agent_pid(pid, signal_type=sig)

        sev = "critical" if (ai_prob >= 0.85 or "Frozen" in action or "Containment" in action) else "warning"
        self.emit_event(
            "aegismind_signal",
            f"{sig} ({proc}, PID {pid}) AI={int(ai_prob * 100)}% -> {action}",
            severity=sev,
            source="aegismind",
            payload={
                "signal_type": sig,
                "process_name": proc,
                "pid": pid,
                "cluster_id": cid,
                "remote_ip": rip,
                "ai_threat_prob": round(ai_prob, 3),
                "action_taken": action,
                "details": details[:300],
            },
        )

        if not bool(self._get_state_val("auto_dispatch_missions", True)):
            return
        mode = self.get_autonomy_mode()
        if mode == "AEGIS_OVERRIDE":
            return

        if "Frozen" in action or "Containment" in action:
            self.create_mission(
                mission_type="POST_CONTAIN_AUDIT",
                priority="P1",
                title=f"Audit containment of {proc} (cluster {cid or pid})",
                target_cluster_id=cid,
                target_ip=rip,
                payload={"signal_type": sig, "ai_threat_prob": ai_prob, "action_taken": action, "details": details[:300]},
                created_by="aegismind",
                dedup_window_sec=180.0,
            )
        elif sig in ("HoneyToken.ReadAttribution", "Deception.PhantomSecretHarvest", "Deception.PhantomLocalhostProbe"):
            self.create_mission(
                mission_type="TRAP_ATTRIBUTION",
                priority="P0" if sig != "Deception.PhantomLocalhostProbe" else "P1",
                title=f"Investigate trap hit: {sig} by {proc} (PID {pid})",
                target_cluster_id=cid,
                target_ip=rip,
                payload={"signal_type": sig, "ai_threat_prob": ai_prob, "details": details[:300]},
                created_by="aegismind",
                dedup_window_sec=120.0,
            )
        elif cid and ai_prob >= 0.60:
            self.create_mission(
                mission_type="INVESTIGATE_CLUSTER",
                priority="P1" if ai_prob >= 0.80 else "P2",
                title=f"Court review cluster {cid} ({proc}, AI {int(ai_prob * 100)}%)",
                target_cluster_id=cid,
                target_ip=rip,
                payload={"signal_type": sig, "ai_threat_prob": ai_prob, "details": details[:300]},
                created_by="aegismind",
                dedup_window_sec=180.0,
            )

    # ── Prompt Grounding & Full Snapshot ─────────────────────────────────

    def get_epistemic_brief(self, max_chars: int = 1800) -> str:
        """Compact shared memory brief injected into Ollama agents for continuous co-learning."""
        policy = self.get_policy_config()
        agents = self.list_agents(include_stale=False)
        notes = self.blackboard_list(namespace="epistemic", limit=6)
        verdicts = self.list_verdicts(limit=4)
        lines = [
            f"SYMBIOSIS_MODE={policy['autonomy_mode']} | ONLINE_AGENTS={len(agents)} | COURT_MIN_CONF={policy['court_min_confidence']:.2f}",
        ]
        if agents:
            lines.append("TRUSTED_AGENTS=" + ", ".join(f"{a['name']}(pid={a['pid']},role={a['role']},{a['trust_state']})" for a in agents[:6]))
        if notes:
            lines.append("SHARED_LESSONS=" + " | ".join(f"{n['key']}:{str(n['value'])[:120]}" for n in notes))
        if verdicts:
            lines.append("RECENT_VERDICTS=" + " | ".join(f"{v['target_id']}->{v['decision']}({int(v['confidence']*100)}%)" for v in verdicts))
        txt = "\n".join(lines)
        return txt[:max_chars]

    def get_state_snapshot(self) -> Dict[str, Any]:
        with self._lock:
            self._maybe_refresh_external_changes_locked(min_interval_s=0.0)
            now = time.time()
            # Expire stale mission leases inline inside the single transaction
            if (now - self._last_lease_expire_ts) >= 5.0:
                self._last_lease_expire_ts = now
                conn = self._get_conn_locked()
                cur = conn.execute(
                    "UPDATE symbiosis_missions SET status = 'PENDING', assigned_agent_id = '', lease_until = 0, updated_at = ? "
                    "WHERE status = 'CLAIMED' AND lease_until > 0 AND lease_until < ?",
                    (now, now),
                )
                if cur.rowcount > 0:
                    conn.commit()
                    self._mission_cond.notify_all()
            else:
                conn = self._get_conn_locked()

            if (now - self._last_bb_prune_ts) >= 60.0:
                self._last_bb_prune_ts = now
                conn.execute("DELETE FROM symbiosis_blackboard WHERE ttl_expires_at > 0 AND ttl_expires_at < ?", (now,))
                conn.commit()

            st = dict(self._state_cache)
            ttl = self._heartbeat_ttl_sec
            ag_rows = conn.execute("SELECT * FROM symbiosis_agents ORDER BY last_heartbeat DESC LIMIT 50").fetchall()
            agents = [self._agent_row_to_dict(r, ttl_sec=ttl) for r in ag_rows]
            ms_rows = conn.execute(
                "SELECT * FROM symbiosis_missions ORDER BY CASE status WHEN 'PENDING' THEN 0 WHEN 'CLAIMED' THEN 1 ELSE 2 END, priority ASC, created_at DESC LIMIT 25"
            ).fetchall()
            missions = [self._mission_row_to_dict(r) for r in ms_rows]
            vd_rows = conn.execute("SELECT * FROM symbiosis_verdicts ORDER BY created_at DESC LIMIT 20").fetchall()
            verdicts = [self._verdict_row_to_dict(r) for r in vd_rows]
            rc_rows = conn.execute("SELECT * FROM symbiosis_receipts ORDER BY created_at DESC LIMIT 25").fetchall()
            receipts = [self._receipt_row_to_dict(r) for r in rc_rows]
            bb_rows = conn.execute(
                "SELECT * FROM symbiosis_blackboard WHERE (ttl_expires_at = 0 OR ttl_expires_at >= ?) ORDER BY updated_at DESC LIMIT 25",
                (now,),
            ).fetchall()
            blackboard = [
                {
                    "key": str(r["entry_key"]),
                    "namespace": str(r["namespace"]),
                    "value": _load_json(r["value_json"], None),
                    "confidence": round(float(r["confidence"] or 0.0), 3),
                    "author": str(r["author_agent_id"] or ""),
                    "tags": _load_json(r["tags_json"], []),
                    "updated_at": float(r["updated_at"]),
                    "updated_str": time.strftime("%H:%M:%S", time.localtime(float(r["updated_at"]))),
                }
                for r in bb_rows
            ]
            ev_rows = conn.execute("SELECT * FROM symbiosis_evolution ORDER BY created_at DESC LIMIT 15").fetchall()
            evolution = [
                {
                    "evo_id": str(r["evo_id"]),
                    "metric_key": str(r["metric_key"]),
                    "prev_value": _load_json(r["prev_value_json"], None),
                    "new_value": _load_json(r["new_value_json"], None),
                    "reason": str(r["reason"] or ""),
                    "evidence": _load_json(r["evidence_json"], {}),
                    "created_at": float(r["created_at"]),
                    "created_str": time.strftime("%H:%M:%S", time.localtime(float(r["created_at"]))),
                }
                for r in ev_rows
            ]
            latest_seq = self._latest_event_seq

        exp = float(st.get("lease_expires_at", 0.0) or 0.0)
        if exp > 0.0 and time.time() > exp:
            mode = self.get_autonomy_mode()
            lease_holder = ""
            exp = 0.0
        else:
            raw_m = str(st.get("autonomy_mode", "DUAL_AUTONOMOUS") or "DUAL_AUTONOMOUS").upper()
            mode = raw_m if raw_m in AUTONOMY_MODES else "DUAL_AUTONOMOUS"
            lease_holder = str(st.get("lease_holder", "") or "")
        policy = {
            "autonomy_mode": mode,
            "lease_holder": lease_holder,
            "lease_expires_at": exp,
            "max_actions_per_min": int(st.get("max_actions_per_min", 20) or 20),
            "max_posture_drop_rollback": int(st.get("max_posture_drop_rollback", 15) or 15),
            "heartbeat_ttl_sec": float(st.get("heartbeat_ttl_sec", 90.0) or 90.0),
            "fast_model": str(st.get("fast_model", "") or ""),
            "deep_model": str(st.get("deep_model", "") or ""),
            "court_model": str(st.get("court_model", "") or ""),
            "court_min_confidence": float(st.get("court_min_confidence", 0.65) or 0.65),
            "auto_dispatch_missions": bool(st.get("auto_dispatch_missions", True)),
        }
        return {
            "policy": policy,
            "autonomy_mode": policy["autonomy_mode"],
            "online_agents": sum(1 for a in agents if a["status"] == "ONLINE"),
            "pending_missions": sum(1 for m in missions if m["status"] == "PENDING"),
            "latest_event_seq": latest_seq,
            "agents": agents,
            "missions": missions,
            "verdicts": verdicts,
            "receipts": receipts,
            "blackboard": blackboard,
            "evolution": evolution,
            "db_path": str(self.db_path),
        }
