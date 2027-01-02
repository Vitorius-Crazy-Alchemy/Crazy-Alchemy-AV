"""
Crazy Alchemy - AegisMind™ Local AI Security Advisor & Command Agent.

100% offline, zero-API-key conversational advisor & command console wired directly
into AegisMind™ and all Crazy Alchemy subsystems:
  - Live Security Posture Score (0-100) synthesized from real firewall, threat,
    trap, warning, DarkWeb, ChainGuard, AppPrint, and brain metrics.
  - Natural-language Q&A (status, threats, traps, warnings, brain insights,
    explaining phases/syscalls/IPs, command/file analysis, improvement advice).
  - Safe slash-command agent (/status, /threats, /traps deploy|disarm|rotate,
    /warnings, /ack, /mode guard|sandbox, /autocontain, /autolearn, /reflect,
    /analyze, /block, /unblock, /contain, /release, /advise, /suggest, etc.)
    enforcing explicit admin authorization on every state-changing action.
  - Persistent App Improvement Suggestion Backlog stored in SQLite WAL
    (`aegismind_baselines.db`) with Markdown/JSON roadmap export.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from backend.aegismind_agent import AegisMindAgent
from backend.network_safeguards import is_non_routable_or_critical_ip, is_protected_gaming_ip

logger = logging.getLogger("crazyalchemy.aegismind.advisor")

_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_CLUSTER_ID_RE = re.compile(r"\b\d+:\d+\b")

_CONCEPT_EXPLANATIONS: Dict[str, str] = {
    "p1": (
        "**P1_RECON_PROBE (Recon & Discovery)** — Early probing phase: host/network discovery tools "
        "(`whoami`, `nltest`, `arp`), TrapNet decoy port hits, or probes against the Phantom Localhost MCP decoy."
    ),
    "p2": (
        "**P2_PAYLOAD_MUTATION (Payload Drift & LOLBins)** — Interpreter/script iteration loops, "
        "high-entropy encoded commands, download cradles, staging executions, and macro-to-shell launches."
    ),
    "p3": (
        "**P3_CREDENTIAL_HARVEST (Credential & Canary Access)** — Reading SSH/AWS/browser/DPAPI vaults, "
        "opening HoneyToken canary tripwires, LSASS/SAM access, or ransomware entropy spikes."
    ),
    "p4": (
        "**P4_EVASION_MEMORY (Syscall & Unbacked Memory)** — Indirect syscalls (`ntdll` gadget returning "
        "into `MEM_PRIVATE`), RW→RX unbacked memory execution, AMSI/ETW tampering, or shadow-copy deletion."
    ),
    "p5": (
        "**P5_EXFIL_LATERAL (Exfil & Lateral Movement)** — Outbound WAN connections after prior suspicious "
        "phases, lateral SMB/WinRM/RDP scanning, or periodic C2 beacons."
    ),
    "indirect syscall": (
        "**Indirect Syscall Auditing** walks suspended thread stacks (`[RSP]`) to catch code that jumps into "
        "legitimate `ntdll.dll` (`MEM_IMAGE`) syscall stubs from unbacked memory (`MEM_PRIVATE`) to evade EDR hooks."
    ),
    "phantom": (
        "**Phantom Localhost MCP/Admin Decoy** runs an unadvertised ephemeral HTTP server on `127.0.0.1:<port>` "
        "posing as an internal AI-agent tool gateway. Any local process that discovers and probes it is PID-attributed, "
        "fed CanaryPoison tokens, gently tarpitted, and escalated."
    ),
    "honeytoken": (
        "**HoneyToken Canaries** are fake credential/vault bait files monitored by both integrity hashes and "
        "AegisMind's open-handle attribution loop. No legitimate app needs to touch them."
    ),
    "bayesian": (
        "**Online Bayesian Log-Odds Learner** maintains threat vs. safe evidence weights across 7 feature families "
        "(`motif`, `sig`, `chain`, `seq`, `tok`, `ng2`, `net`), capped per family so benign words can never hide "
        "a critical exploit signal."
    ),
    "welford": (
        "**Welford Behavioral DNA Profiler** computes streaming mean and variance per entity for spawn rate, "
        "command entropy, payload length, and network fanout—detecting out-of-distribution spikes as σ Z-scores."
    ),
    "time-machine": (
        "**Counterfactual Time-Machine Lab** lets you replay any cluster or scenario step-by-step, flip environment "
        "knobs or mute individual signals, and see the exact Bayesian waterfall and tipping point without affecting live defense."
    ),
    "symbiosis": (
        "**Alchemy Symbiosis™** is Crazy Alchemy's dual-sovereign control plane linking AegisMind™'s deterministic "
        "security kernel with local/external AI swarm agents via immune-identity PID attestation, reverse mission "
        "dispatch, Adversarial Security Court verdicts, and reversible Digital Twin action receipts."
    ),
    "swarm": (
        "**CrazyAlchemyAI Swarm** runs 5 cooperative personas (`CA-Researcher`, `CA-SecurityCourt`, `CA-Planner`, "
        "`CA-Executor`, `CA-Evolver`) managed by the AI Swarm Launcher plugin. It auto-links with Symbiosis directly "
        "in-process and via the encrypted Ollama Gateway (`https://127.0.0.1:49410`)."
    ),
    "court": (
        "**Adversarial Dual-Brain Security Court** runs a Prosecutor / Defender (Devil's Advocate) / Chief Judge "
        "debate grounded in real cluster forensics and counterfactual `whatif` ablation before approving high-impact actions."
    ),
    "receipt": (
        "**Digital Twin Action Receipts** capture pre-state, post-state, posture delta, and an exact undo spec for "
        "every autonomous mutation so you can roll it back anytime with `/rollback <receipt_id>`."
    ),
    "autonomy": (
        "**Symbiosis Autonomy Modes**: `ADVISORY` (read/propose only), `CO_PILOT` (Court verdict required for high-impact "
        "tools), `DUAL_AUTONOMOUS` (both act under hard invariants + receipts), `SWARM_LEAD`, and `AEGIS_OVERRIDE` (kill-switch)."
    ),
    "gateway": (
        "**Ollama Encrypted AI Agent Gateway** hosts a TLS 1.2+/1.3 HTTPS server on `https://127.0.0.1:49410` bridging "
        # Refresh baseline/tool count text (actual registry has 37 tools)
        "external AI agents to Ollama and all 37 AegisMind™ + Symbiosis tools."
    ),
    "aegismind": (
        "**AegisMind™** is Crazy Alchemy's deterministic Bayesian + Welford DNA + causal Markov security engine, "
        "paired with TrapNet decoys, indirect-syscall stack auditing, and Alchemy Symbiosis™ AI coordination."
    ),
}

_CATEGORY_KEYWORDS: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("Deception", ("trap", "decoy", "canary", "honeypot", "honeytoken", "phantom", "mirage", "tarpit")),
    ("AI/Brain", ("brain", "model", "learn", "llm", "ollama", "chatbot", "agent", "bayesian", "dna", "predict", "memory", "concept")),
    ("Network", ("firewall", "port", "ip", "dns", "vpn", "packet", "beacon", "socket", "lan", "wan", "proxy", "block")),
    ("Defense", ("contain", "freeze", "quarantine", "ransom", "exploit", "syscall", "av", "antivirus", "protect", "shield", "defender")),
    ("Forensics", ("export", "report", "pdf", "json", "log", "timeline", "audit", "dossier", "hash", "replay")),
    ("UI/UX", ("ui", "theme", "color", "button", "tab", "chart", "graph", "sidebar", "notification", "toast", "sound", "banner", "dark", "light")),
)


def _infer_category(text: str) -> str:
    low = (text or "").lower()
    for cat, kws in _CATEGORY_KEYWORDS:
        if any(k in low for k in kws):
            return cat
    return "General"


def _infer_priority(text: str) -> str:
    low = (text or "").lower()
    if any(k in low for k in ("critical", "urgent", "security hole", "crash", "bug", "broken", "immediately", "asap", "must")):
        return "HIGH"
    if any(k in low for k in ("nice to have", "minor", "cosmetic", "eventually", "someday", "low")):
        return "LOW"
    return "MEDIUM"


class AegisMindAdvisor:
    """
    Local conversational security advisor, slash-command executor & app-improvement
    backlog manager backed by SQLite WAL (`aegismind_baselines.db`).
    """

    def __init__(
        self,
        aegismind_engine: Optional[Any] = None,
        main_win: Optional[Any] = None,
        db_path: Optional[Path] = None,
        admin_auth_cb: Optional[Callable[[str], bool]] = None,
    ):
        self.engine = aegismind_engine
        self.main_win = main_win
        self.admin_auth_cb = admin_auth_cb
        self._lock = threading.RLock()

        if db_path is not None:
            self.db_path = Path(db_path)
        elif aegismind_engine is not None and getattr(aegismind_engine, "_baseline_db_path", None):
            self.db_path = Path(aegismind_engine._baseline_db_path)
        else:
            from backend.paths import get_runtime_data_dir
            self.db_path = Path(get_runtime_data_dir()) / "aegismind_baselines.db"

        self._init_db()
        self.agent = AegisMindAgent(self)
        self._ensure_welcome_message()

    # ── SQLite Persistence ──────────────────────────────────────────────────

    def _connect(self) -> sqlite3.Connection:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
        except Exception:
            pass
        return conn

    def _init_db(self) -> None:
        conn: Optional[sqlite3.Connection] = None
        try:
            conn = self._connect()
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS advisor_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp REAL NOT NULL,
                    role TEXT NOT NULL,
                    text TEXT NOT NULL,
                    meta_json TEXT NOT NULL DEFAULT '{}'
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS advisor_suggestions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at REAL NOT NULL,
                    source TEXT NOT NULL DEFAULT 'user',
                    category TEXT NOT NULL DEFAULT 'General',
                    priority TEXT NOT NULL DEFAULT 'MEDIUM',
                    title TEXT NOT NULL,
                    details TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'OPEN'
                )
                """
            )
            conn.commit()
        except Exception as exc:
            logger.debug(f"AegisMindAdvisor DB init notice: {exc}")
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _ensure_welcome_message(self) -> None:
        if self.get_history(limit=1):
            return
        self._append_message(
            role="advisor",
            text=(
                "Hello! I'm your **AegisMind™ Security Agent & Principal Advisor** — powered by a local "
                "Tier-3 SOC reasoning core (live threat hunting, MITRE ATT&CK mapping, Incident Commander "
                "playbooks, multi-turn memory, counterfactual what-if analysis, and optional opt-in Local LLM).\n\n"
                "Try `/hunt`, `/brief`, `/mitre`, `/playbook`, `/traps deploy adaptive`, `/analyze <cmd>`, "
                "or save app ideas with `/suggest <your idea>`."
            ),
            meta={
                "suggestions": [
                    "/brief",
                    "/hunt",
                    "/mitre",
                    "/traps",
                    "/advise",
                    "/help",
                ]
            },
        )

    def _append_message(self, role: str, text: str, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        now = time.time()
        meta_obj = dict(meta or {})
        msg_id = 0
        conn: Optional[sqlite3.Connection] = None
        with self._lock:
            try:
                conn = self._connect()
                cur = conn.execute(
                    "INSERT INTO advisor_messages (timestamp, role, text, meta_json) VALUES (?, ?, ?, ?)",
                    (now, str(role), str(text), json.dumps(meta_obj, ensure_ascii=False)),
                )
                msg_id = int(cur.lastrowid or 0)
                # Keep history compact (latest 200 entries)
                conn.execute(
                    "DELETE FROM advisor_messages WHERE id NOT IN (SELECT id FROM advisor_messages ORDER BY id DESC LIMIT 200)"
                )
                conn.commit()
            except Exception as exc:
                logger.debug(f"Advisor append_message notice: {exc}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return {
            "id": msg_id,
            "timestamp": now,
            "time_str": time.strftime("%H:%M:%S", time.localtime(now)),
            "role": str(role),
            "text": str(text),
            "meta": meta_obj,
        }

    def get_history(self, limit: int = 80) -> List[Dict[str, Any]]:
        conn: Optional[sqlite3.Connection] = None
        rows = []
        with self._lock:
            try:
                conn = self._connect()
                rows = conn.execute(
                    "SELECT id, timestamp, role, text, meta_json FROM advisor_messages ORDER BY id DESC LIMIT ?",
                    (max(1, int(limit)),),
                ).fetchall()
            except Exception as exc:
                logger.debug(f"Advisor get_history notice: {exc}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        out: List[Dict[str, Any]] = []
        for mid, ts, role, text, meta_raw in reversed(rows):
            try:
                meta = json.loads(meta_raw) if meta_raw else {}
            except Exception:
                meta = {}
            out.append({
                "id": int(mid),
                "timestamp": float(ts),
                "time_str": time.strftime("%H:%M:%S", time.localtime(float(ts))),
                "role": str(role),
                "text": str(text),
                "meta": meta if isinstance(meta, dict) else {},
            })
        return out

    def clear_history(self) -> None:
        conn: Optional[sqlite3.Connection] = None
        with self._lock:
            try:
                conn = self._connect()
                conn.execute("DELETE FROM advisor_messages")
                conn.commit()
            except Exception:
                pass
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        self._ensure_welcome_message()

    # ── Suggestions Backlog API ─────────────────────────────────────────────

    def add_suggestion(
        self,
        title: str,
        *,
        details: str = "",
        source: str = "user",
        category: str = "",
        priority: str = "",
    ) -> Dict[str, Any]:
        clean_title = (title or "").strip()[:180]
        if not clean_title:
            raise ValueError("Suggestion text cannot be empty.")
        eff_cat = (category or "").strip() or _infer_category(f"{clean_title} {details}")
        eff_pri = (priority or "").strip().upper() or _infer_priority(f"{clean_title} {details}")
        if eff_pri not in ("HIGH", "MEDIUM", "LOW"):
            eff_pri = "MEDIUM"
        now = time.time()
        sid = 0
        conn: Optional[sqlite3.Connection] = None
        with self._lock:
            try:
                conn = self._connect()
                cur = conn.execute(
                    """
                    INSERT INTO advisor_suggestions (created_at, source, category, priority, title, details, status)
                    VALUES (?, ?, ?, ?, ?, ?, 'OPEN')
                    """,
                    (now, str(source), eff_cat, eff_pri, clean_title, str(details or "")[:1000]),
                )
                sid = int(cur.lastrowid or 0)
                conn.commit()
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return {
            "id": sid,
            "created_at": now,
            "created_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(now)),
            "source": str(source),
            "category": eff_cat,
            "priority": eff_pri,
            "title": clean_title,
            "details": str(details or ""),
            "status": "OPEN",
        }

    def list_suggestions(self, status_filter: str = "") -> List[Dict[str, Any]]:
        conn: Optional[sqlite3.Connection] = None
        rows = []
        with self._lock:
            try:
                conn = self._connect()
                if status_filter:
                    rows = conn.execute(
                        "SELECT id, created_at, source, category, priority, title, details, status "
                        "FROM advisor_suggestions WHERE UPPER(status) = UPPER(?) ORDER BY id DESC",
                        (status_filter,),
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id, created_at, source, category, priority, title, details, status "
                        "FROM advisor_suggestions ORDER BY CASE status WHEN 'OPEN' THEN 0 WHEN 'DONE' THEN 1 ELSE 2 END, id DESC"
                    ).fetchall()
            except Exception as exc:
                logger.debug(f"Advisor list_suggestions notice: {exc}")
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass
        return [
            {
                "id": int(r[0]),
                "created_at": float(r[1]),
                "created_str": time.strftime("%Y-%m-%d %H:%M", time.localtime(float(r[1]))),
                "source": str(r[2]),
                "category": str(r[3]),
                "priority": str(r[4]),
                "title": str(r[5]),
                "details": str(r[6]),
                "status": str(r[7]),
            }
            for r in rows
        ]

    def set_suggestion_status(self, suggestion_id: int, status: str) -> bool:
        norm = str(status or "OPEN").upper()
        if norm not in ("OPEN", "DONE", "DROPPED"):
            return False
        conn: Optional[sqlite3.Connection] = None
        with self._lock:
            try:
                conn = self._connect()
                cur = conn.execute(
                    "UPDATE advisor_suggestions SET status = ? WHERE id = ?",
                    (norm, int(suggestion_id)),
                )
                conn.commit()
                return cur.rowcount > 0
            except Exception:
                return False
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

    def delete_suggestion(self, suggestion_id: int) -> bool:
        conn: Optional[sqlite3.Connection] = None
        with self._lock:
            try:
                conn = self._connect()
                cur = conn.execute("DELETE FROM advisor_suggestions WHERE id = ?", (int(suggestion_id),))
                conn.commit()
                return cur.rowcount > 0
            except Exception:
                return False
            finally:
                if conn is not None:
                    try:
                        conn.close()
                    except Exception:
                        pass

    def export_roadmap_markdown(self) -> str:
        """Exports live posture findings + user saved suggestions as a clean Markdown roadmap."""
        snap = self.collect_snapshot()
        recs = self.generate_recommendations(snap)
        ideas = self.list_suggestions()
        lines = [
            "# Crazy Alchemy — AegisMind™ Advisor Roadmap & Suggestions",
            f"Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"Security Posture Score: **{snap['posture_score']}/100** ({snap['posture_grade']})",
            "",
            "## Saved Feature & Improvement Backlog",
        ]
        if not ideas:
            lines.append("- _(No saved user suggestions yet.)_")
        else:
            for item in ideas:
                chk = "x" if item["status"] == "DONE" else " "
                lines.append(
                    f"- [{chk}] **#{item['id']} [{item['priority']}] ({item['category']})** "
                    f"{item['title']} — _{item['status']}, added {item['created_str']}_"
                )
                if item["details"]:
                    lines.append(f"  - {item['details']}")
        lines.append("")
        lines.append("## Live Advisor Hardening Recommendations")
        if not recs:
            lines.append("- All monitored checks look solid.")
        else:
            for r in recs:
                lines.append(f"- **[{r['priority']}] {r['title']}** — {r['reason']} (`{r['action_cmd']}`)")
        return "\n".join(lines) + "\n"

    # ── Live Telemetry Snapshot & Posture Score ─────────────────────────────

    def collect_snapshot(self) -> Dict[str, Any]:
        """Collects a safe read-only snapshot across AegisMind and attached Crazy Alchemy subsystems."""
        mw = self.main_win
        eng = self.engine or (getattr(mw, "aegismind_engine", None) if mw else None)
        fw = getattr(mw, "fw_core", None) if mw else (getattr(eng, "fw_core", None) if eng else None)
        profs = getattr(mw, "profiles", None) if mw else (getattr(eng, "profiles", None) if eng else None)
        mon = getattr(mw, "monitor", None) if mw else None
        av = getattr(mw, "av_engine", None) if mw else (getattr(eng, "av_engine", None) if eng else None)
        hp = getattr(mw, "honeypot_mgr", None) if mw else (getattr(eng, "honeypot_mgr", None) if eng else None)
        dw = getattr(mw, "darkweb_monitor", None) if mw else None
        cg = getattr(mw, "chainguard_engine", None) if mw else None

        subsystem_errors: List[str] = []
        am_stats: Dict[str, Any] = {}
        if eng and hasattr(eng, "get_stats"):
            try:
                am_stats = eng.get_stats() or {}
            except Exception as exc:
                subsystem_errors.append(f"aegismind:{type(exc).__name__}")
                am_stats = {}

        fw_sum: Dict[str, Any] = {}
        panic_mode = False
        if fw:
            try:
                fw_sum = fw.get_summary() or {}
            except Exception as exc:
                subsystem_errors.append(f"fw_core:{type(exc).__name__}")
            try:
                panic_mode = bool(fw.get_panic_mode())
            except Exception as exc:
                subsystem_errors.append(f"fw_panic:{type(exc).__name__}")

        active_profile = "Unknown"
        if profs and hasattr(profs, "get_active_profile"):
            try:
                active_profile = str(profs.get_active_profile() or "Home")
            except Exception as exc:
                subsystem_errors.append(f"profiles:{type(exc).__name__}")

        live_conns = 0
        if mon and hasattr(mon, "get_connection_stats"):
            try:
                live_conns = int((mon.get_connection_stats() or {}).get("total", 0))
            except Exception as exc:
                subsystem_errors.append(f"monitor:{type(exc).__name__}")

        quarantined_cnt = 0
        if av and hasattr(av, "quarantine"):
            try:
                quarantined_cnt = len(av.quarantine.list_quarantined() or [])
            except Exception as exc:
                subsystem_errors.append(f"antivirus:{type(exc).__name__}")

        dw_breached = 0
        if dw and hasattr(dw, "get_stats"):
            try:
                dw_breached = int((dw.get_stats() or {}).get("compromised_accounts", 0))
            except Exception as exc:
                subsystem_errors.append(f"darkweb:{type(exc).__name__}")

        cg_active = 0
        if cg and hasattr(cg, "get_stats"):
            try:
                cg_active = int((cg.get_stats() or {}).get("active_suspicious_count", 0))
            except Exception as exc:
                subsystem_errors.append(f"chainguard:{type(exc).__name__}")

        hp_traps = 0
        if hp and hasattr(hp, "get_trap_stats"):
            try:
                hp_traps = int((hp.get_trap_stats() or {}).get("total_traps", 0))
            except Exception as exc:
                subsystem_errors.append(f"honeypot:{type(exc).__name__}")

        extra_subsystems: Dict[str, Any] = {}
        if mw is not None:
            for attr_name in ("exploit_shield", "lineage_guard", "packet_analyzer", "telemetry_shield", "defender_mgr"):
                sub = getattr(mw, attr_name, None)
                if sub is None:
                    continue
                try:
                    if hasattr(sub, "get_stats"):
                        extra_subsystems[attr_name] = sub.get_stats() or {}
                    elif hasattr(sub, "get_summary"):
                        extra_subsystems[attr_name] = sub.get_summary() or {}
                    elif hasattr(sub, "is_enabled"):
                        extra_subsystems[attr_name] = {"enabled": bool(sub.is_enabled())}
                except Exception as exc:
                    subsystem_errors.append(f"{attr_name}:{type(exc).__name__}")

        # Compute transparent 0-100 Security Posture Score
        score = 100
        deductions: List[str] = []
        if not am_stats.get("is_enabled", False):
            score -= 30
            deductions.append("AegisMind engine paused (-30)")
        elif not am_stats.get("is_running", False):
            score -= 12
            deductions.append("AegisMind worker standby (-12)")
        if am_stats.get("training_mode", False):
            score -= 12
            deductions.append("Training Sandbox mode — audit only (-12)")
        if not am_stats.get("auto_contain", False):
            score -= 10
            deductions.append("Auto-Contain disabled (-10)")
        if not am_stats.get("warn_on_action", True):
            score -= 8
            deductions.append("Defense warnings muted (-8)")
        if not am_stats.get("brain_traps_enabled", False):
            score -= 8
            deductions.append("Brain-Managed Trap Mesh not deployed (-8)")
        if not am_stats.get("enable_stackwalk", True):
            score -= 6
            deductions.append("Indirect-syscall stack auditor off (-6)")
        if not am_stats.get("enable_localhost_decoy", True):
            score -= 5
            deductions.append("Phantom Localhost MCP decoy off (-5)")

        elevated = int(am_stats.get("elevated_clusters", 0))
        unack = int(am_stats.get("unack_warnings_count", 0))
        if elevated > 0:
            pen = min(24, elevated * 8)
            score -= pen
            deductions.append(f"{elevated} elevated threat cluster(s) (-{pen})")
        if unack > 0:
            pen = min(10, unack * 3)
            score -= pen
            deductions.append(f"{unack} unacknowledged warning(s) (-{pen})")
        if dw_breached > 0:
            pen = min(12, dw_breached * 4)
            score -= pen
            deductions.append(f"{dw_breached} DarkWeb breached account(s) (-{pen})")
        if cg_active > 0:
            pen = min(10, cg_active * 3)
            score -= pen
            deductions.append(f"{cg_active} ChainGuard active alert(s) (-{pen})")
        def_info = extra_subsystems.get("defender_mgr") or {}
        def_rem_fail = int(def_info.get("remediation_failures", 0) or 0)
        if def_rem_fail > 0:
            pen = min(15, def_rem_fail * 8)
            score -= pen
            deductions.append(f"{def_rem_fail} unmitigated Windows Defender remediation failure(s) (-{pen})")
        if def_info.get("sync_state") == "drift_detected":
            score -= 8
            deductions.append("Windows Defender drifted from desired Co-Active mode (-8)")
        if panic_mode:
            score = max(score, 85)  # Locked down is safe, though isolated

        score = max(0, min(100, score))
        grade = (
            "HARDENED" if score >= 90
            else ("PROTECTED" if score >= 75 else ("ATTENTION" if score >= 55 else "AT RISK"))
        )
        vpn_state: Dict[str, Any] = {"active": False, "state": "INACTIVE", "summary_badge": "VPN: Off (Direct)"}
        try:
            from backend.vpn_intel import get_vpn_status
            vpn_state = get_vpn_status(force=False)
        except Exception as exc:
            subsystem_errors.append(f"vpn:{type(exc).__name__}")

        return {
            "posture_score": score,
            "posture_grade": grade,
            "deductions": deductions,
            "active_profile": active_profile,
            "panic_mode": panic_mode,
            "default_zone": str(fw_sum.get("default_zone", "—")),
            "blocked_ips": int(fw_sum.get("blocked_ips", 0)),
            "open_ports": int(fw_sum.get("total_ports", 0)),
            "live_conns": live_conns,
            "quarantined_cnt": quarantined_cnt,
            "dw_breached": dw_breached,
            "cg_active": cg_active,
            "hp_traps": hp_traps,
            "vpn": vpn_state,
            "extra_subsystems": extra_subsystems,
            "subsystem_errors": subsystem_errors,
            "am": am_stats,
        }

    def generate_recommendations(self, snap: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """Generates prioritized live hardening & next-build suggestions from real telemetry."""
        s = snap or self.collect_snapshot()
        am = s.get("am") or {}
        recs: List[Dict[str, Any]] = []

        if int(am.get("unack_warnings_count", 0)) > 0:
            recs.append({
                "priority": "HIGH",
                "title": f"Review {am['unack_warnings_count']} unacknowledged defense warning(s)",
                "reason": "Inspect what trap or threat fired and clear the alert badge once verified.",
                "action_cmd": "/warnings",
            })
        def_info = (s.get("extra_subsystems") or {}).get("defender_mgr") or {}
        if int(def_info.get("remediation_failures", 0) or 0) > 0:
            recs.append({
                "priority": "HIGH",
                "title": f"Review {def_info['remediation_failures']} Windows Defender remediation failure(s)",
                "reason": "Defender detected a threat but failed to clean it (Event 1118/1119); threat may remain active.",
                "action_cmd": "/defender",
            })
        elif def_info.get("sync_state") == "pending_tamper_protection":
            recs.append({
                "priority": "MEDIUM",
                "title": f"Finalize Windows Defender '{def_info.get('desired_mode')}' mode",
                "reason": "Tamper Protection is ON; auto-apply is armed to switch Defender the moment you toggle it Off in Windows Security.",
                "action_cmd": "/defender",
            })
        elif def_info.get("sync_state") == "drift_detected":
            recs.append({
                "priority": "HIGH",
                "title": "Resolve Windows Defender Co-Active mode drift",
                "reason": "Desired mode expects Defender Real-Time Protection ON, but it reports OFF.",
                "action_cmd": "/defender",
            })
        if int(am.get("elevated_clusters", 0)) > 0:
            recs.append({
                "priority": "HIGH",
                "title": f"Investigate {am['elevated_clusters']} elevated threat cluster(s)",
                "reason": "Active lineage clusters need review or containment before progressing kill-chain phases.",
                "action_cmd": "/threats",
            })
        if not am.get("brain_traps_enabled", False):
            recs.append({
                "priority": "HIGH",
                "title": "Deploy AegisMind™ Brain-Managed Traps",
                "reason": "Adaptive decoy ports + HoneyToken canaries let AegisMind auto-block scanners & warn you early.",
                "action_cmd": "/traps deploy adaptive",
            })
        if am.get("training_mode", False):
            recs.append({
                "priority": "MEDIUM",
                "title": "Switch from Training Sandbox to Active Guard",
                "reason": "Currently audit-only; confirmed threats won't be frozen or blocked automatically.",
                "action_cmd": "/mode guard",
            })
        if not am.get("auto_contain", False):
            recs.append({
                "priority": "MEDIUM",
                "title": "Re-enable Automatic Process-Tree Containment",
                "reason": "Prevents fast autonomous scripts or ransomware from completing before manual review.",
                "action_cmd": "/autocontain on",
            })
        if not am.get("warn_on_action", True):
            recs.append({
                "priority": "MEDIUM",
                "title": "Turn Defense Warnings back ON",
                "reason": "You won't receive desktop toast notifications when a trap fires or IP is blocked.",
                "action_cmd": "/warnings on",
            })
        if int(am.get("learned_baselines_count", 0)) < 2:
            recs.append({
                "priority": "LOW",
                "title": "Train trusted apps in DNA & Baselines",
                "reason": "Teaching your dev tools/apps reduces false positives and strengthens Welford drift accuracy.",
                "action_cmd": "/suggest Add 1-click baseline discovery wizard for common apps",
            })
        if int(am.get("brain_policy_contexts", 0)) < 2:
            recs.append({
                "priority": "LOW",
                "title": "Add outcome feedback & scheduled reflection",
                "reason": "Running reflection cycles synthesizes compound attack motifs from recorded episodes.",
                "action_cmd": "/reflect",
            })
        if int(s.get("dw_breached", 0)) > 0:
            recs.append({
                "priority": "HIGH",
                "title": f"Rotate credentials for {s['dw_breached']} breached DarkWeb account(s)",
                "reason": "DarkWeb Monitor flagged exposed credential dumps linked to monitored email addresses.",
                "action_cmd": "/suggest Add guided credential-rotation checklist for DarkWeb hits",
            })
        return recs[:6]

    # ── Admin Auth Helper ───────────────────────────────────────────────────

    def _authorize(self, action_desc: str) -> bool:
        if self.admin_auth_cb is not None:
            try:
                return bool(self.admin_auth_cb(action_desc))
            except Exception:
                return False
        if self.main_win is not None and hasattr(self.main_win, "authorize_admin_change"):
            try:
                return bool(self.main_win.authorize_admin_change(action_desc))
            except Exception:
                return False
        return True

    def _persist_settings(self, updates: Dict[str, Any]) -> None:
        profs = getattr(self.main_win, "profiles", None) if self.main_win else None
        if profs is None and self.engine is not None:
            profs = getattr(self.engine, "profiles", None)
        if profs and hasattr(profs, "update_settings"):
            try:
                profs.update_settings(updates)
            except Exception:
                pass

    def _log_action(self, event_type: str, severity: str, msg: str) -> None:
        fl = getattr(self.main_win, "fw_logger", None) if self.main_win else None
        if fl is None and self.engine is not None:
            fl = getattr(self.engine, "fw_logger", None)
        if fl and hasattr(fl, "log_event"):
            try:
                fl.log_event(event_type, severity, msg)
            except Exception:
                pass

    # ── Main Chat & Command Entrypoint ──────────────────────────────────────

    def handle_user_input(self, raw_text: str) -> Dict[str, Any]:
        """Processes a user chat message or /command, persists both turns, and returns advisor reply."""
        text = (raw_text or "").strip()
        if not text:
            return {"role": "advisor", "text": "Type a question or `/help` to see available commands.", "meta": {}}

        self._append_message("user", text)

        if text.startswith("/"):
            reply_text, meta = self._handle_slash_command(text)
        else:
            reply_text, meta = self._handle_natural_language(text)

        if meta.get("clear_done"):
            return {"role": "advisor", "text": reply_text, "meta": meta}

        return self._append_message("advisor", reply_text, meta=meta)

    # ── Slash Commands ──────────────────────────────────────────────────────

    def _handle_slash_command(self, raw: str) -> Tuple[str, Dict[str, Any]]:
        parts = raw.split()
        cmd = parts[0].lower()
        rest = raw[len(parts[0]):].strip()
        args = [p.strip() for p in parts[1:] if p.strip()]
        eng = self.engine

        if cmd in ("/help", "/?"):
            return (
                "**AegisMind™ Advisor Command Reference**\n"
                "```\n"
                "/status                          Full security briefing & 0-100 posture score\n"
                "/brief                           CISO Executive + Technical briefing\n"
                "/hunt [all|unsigned|network|lolbins|listeners]   Live host threat hunt\n"
                "/mitre                           Live MITRE ATT&CK tactic/technique matrix\n"
                "/triage [cluster_id]             Tier-3 competing-hypothesis triage & falsification\n"
                "/trace [cluster_id]              Deep forensic trace & reasoning waterfall\n"
                "/whatif <cid> [without <sig>]    Counterfactual ablation from chat\n"
                "/playbook [topic|cluster_id]     Tier-3 Incident Commander response playbook\n"
                "/memory                          Show active investigation working memory\n"
                "/llm [status|off]                Optional local LLM brain status\n"
                "/symbiosis                       Dual-sovereign autonomy status & online agents\n"
                "/agents  |  /swarm               Show live Symbiosis & AI Swarm plugin agents\n"
                "/plugins                         Show installed plugins, versions & gateway state\n"
                "/vpn                             Show detected VPN provider, tunnel adapter & gateway IPs\n"
                "/defender                        Show Windows Defender mode correlation, sync state & events\n"
                "/autonomy <mode>                 Set ADVISORY|CO_PILOT|DUAL_AUTONOMOUS|SWARM_LEAD|AEGIS_OVERRIDE\n"
                "/court [cluster_id]              Convene Adversarial Dual-Brain Security Court\n"
                "/missions                        List pending & recent autonomous missions\n"
                "/receipts                        List reversible action receipts (Digital Twin Undo)\n"
                "/rollback <receipt_id>           Undo a reversible autonomous AI action\n"
                "/threats                         Active elevated & contained clusters\n"
                "/warnings                        Unacknowledged & recent trap/defense warnings\n"
                "/ack                             Acknowledge all warnings & clear badge\n"
                "/traps                           Brain-Managed Trap Mesh status & inventory\n"
                "/traps deploy [adaptive|stealth|fortress]   Arm Brain-Managed Traps (admin)\n"
                "/traps disarm                    Remove AegisMind-owned traps only (admin)\n"
                "/traps rotate                    Re-evaluate traps against live threats (admin)\n"
                "/mode guard | /mode sandbox      Active Guard vs. Audit-Only Sandbox (admin)\n"
                "/autocontain on | off            Toggle auto process-tree containment (admin)\n"
                "/autolearn on | off              Toggle continuous AI learning (admin)\n"
                "/warnings on | off               Toggle desktop warning toasts (admin)\n"
                "/testwarn                        Send a harmless [TEST] desktop warning\n"
                "/reflect                         Run sleep-cycle memory consolidation\n"
                "/brain                           Bayesian concepts, episodes & RL policy stats\n"
                "/analyze <command or file path>  Run counterfactual AI check (zero side effects)\n"
                "/block <public-ip>               Block safe public IP (admin)\n"
                "/unblock <ip>                    Unblock an IP (admin)\n"
                "/contain <cluster_id>            Freeze & contain a live cluster (admin)\n"
                "/release <cluster_id>            Release & train-safe a cluster (admin)\n"
                "/advise                          Prioritized live hardening & feature advice\n"
                "/suggest <idea>                  Save an app improvement idea to backlog\n"
                "/suggestions                     View saved backlog ideas\n"
                "/suggest done <id> | drop <id>   Update a saved suggestion status\n"
                "/clear                           Reset chat history (keeps saved ideas)\n"
                "```\n"
                "You can also talk naturally: *\"what's going on?\"*, *\"am I safe?\"*, *\"what should I build next?\"*, "
                "or *\"I suggest adding sound alerts\"*.",
                {"suggestions": ["/status", "/advise", "/traps", "/suggestions"]},
            )

        if cmd == "/status":
            return self._fmt_status(), {"suggestions": ["/hunt", "/brief", "/mitre", "/advise"]}

        if cmd == "/brief":
            return self.agent.format_ciso_briefing(), {"suggestions": ["/hunt", "/mitre", "/playbook", "/advise"]}

        if cmd == "/hunt":
            scope = args[0].lower() if args else "all"
            return self.agent.format_hunt_report(scope), {"suggestions": ["/mitre", "/playbook", "/brief", "/status"]}

        if cmd == "/mitre":
            return self.agent.format_mitre_report(), {"suggestions": ["/hunt", "/triage", "/playbook", "/brief"]}

        if cmd == "/triage":
            cid = args[0] if args else ""
            return self.agent.format_triage_report(cid), {"suggestions": [f"/whatif {cid}".strip(), f"/playbook {cid}".strip(), f"/court {cid}".strip(), "/threats"]}

        if cmd == "/trace":
            cid = args[0] if args else ""
            return self.agent.format_cluster_forensics(cid), {"suggestions": [f"/whatif {cid}".strip(), f"/playbook {cid}".strip(), "/mitre"]}

        if cmd == "/whatif":
            return self.agent.format_whatif(rest), {"suggestions": ["/trace", "/playbook", "/threats"]}

        if cmd == "/playbook":
            return self.agent.format_playbook(rest), {"suggestions": ["/hunt", "/mitre", "/status"]}

        if cmd == "/memory":
            m = self.agent.memory.to_summary_dict()
            lines = [
                "**Agent Working Memory (Multi-Turn Context):**",
                f"- Active Cluster: `{m['last_cluster_id'] or 'none'}` | Process: `{m['last_process_name'] or 'none'}` (PID `{m['last_pid']}`)",
                f"- Focused IP: `{m['last_ip'] or 'none'}` | Topic: `{m['last_topic'] or 'none'}`",
                f"- ATT&CK IDs: {', '.join(f'`{t}`' for t in m['last_mitre_ids']) or 'none'}",
                f"- Last Hunt: `{m['last_hunt_count']}` finding(s) at `{m['last_hunt_ts_str'] or 'never'}`",
            ]
            if m["last_reasoning_trace"]:
                lines.append("\n**Last reasoning steps:**\n" + "\n".join(f"- {s}" for s in m["last_reasoning_trace"]))
            return "\n".join(lines), {"suggestions": ["/hunt", "/mitre", "/brief"]}

        if cmd == "/llm":
            if args and args[0].lower() == "off":
                self._persist_settings({"aegismind_llm_enabled": False})
                return "Optional Local LLM bridge turned **OFF**. Running 100% on Local Genius Core.", {"refresh_ui": True}
            cfg = self.agent._get_llm_config()
            return (
                f"**Local LLM Brain Bridge:** `{'ENABLED' if cfg['enabled'] else 'OFF (default — air-gapped)'}`\n"
                f"- Endpoint: `{cfg['endpoint']}`\n"
                f"- Model: `{cfg['model'] or '(not set)'}`\n\n"
                "Click **⚙️ AI Brain** in the toolbar to configure Ollama / LM Studio / OpenAI-compatible servers.",
                {"suggestions": ["/brief", "/hunt", "/help"]},
            )

        if cmd == "/threats":
            return self._fmt_threats(), {"suggestions": ["/trace", "/mitre", "/playbook"]}

        if cmd == "/warnings":
            if args and args[0].lower() in ("on", "off"):
                if not eng:
                    return "AegisMind engine is not initialized.", {}
                nv = args[0].lower() == "on"
                if not self._authorize(f"{'enable' if nv else 'disable'} AegisMind™ defense warnings"):
                    return "Action canceled — admin authorization required.", {}
                eng.set_warn_on_action(nv)
                self._persist_settings({"aegismind_warn_on_action": nv})
                return f"Defense warnings turned **{'ON' if nv else 'OFF'}**.", {"refresh_ui": True, "suggestions": ["/testwarn", "/status"]}
            return self._fmt_warnings(), {"suggestions": ["/ack", "/testwarn", "/traps"]}

        if cmd == "/ack":
            if not eng:
                return "AegisMind engine is not initialized.", {}
            cnt = eng.acknowledge_warnings()
            return f"Acknowledged **{cnt}** warning(s) and cleared the alert badge.", {"refresh_ui": True, "suggestions": ["/status", "/warnings"]}

        if cmd == "/testwarn":
            if not eng:
                return "AegisMind engine is not initialized.", {}
            rec = eng.trigger_test_warning()
            return f"Sent harmless test warning: **{rec.get('title', 'TEST')}** (no block, no learning).", {"refresh_ui": True, "suggestions": ["/ack", "/traps"]}

        if cmd == "/traps":
            if not eng:
                return "AegisMind engine is not initialized.", {}
            if not args:
                return self._fmt_traps(), {"suggestions": ["/traps deploy adaptive", "/traps rotate", "/warnings"]}
            sub = args[0].lower()
            if sub == "deploy":
                prof = args[1].lower() if len(args) > 1 and args[1].lower() in ("adaptive", "stealth", "fortress") else "adaptive"
                if not self._authorize(f"deploy AegisMind™ Brain-Managed Traps ({prof})"):
                    return "Action canceled — admin authorization required.", {}
                rep = eng.deploy_brain_traps(profile=prof)
                self._persist_settings({"aegismind_brain_traps_enabled": True, "aegismind_trap_profile": prof})
                return (
                    f"Deployed **Brain-Managed Traps ({prof.title()})**:\n"
                    f"- Armed decoy ports: `{rep.get('armed_ports') or []}`\n"
                    f"- HoneyToken canaries: `{len(rep.get('armed_canaries') or [])}`\n"
                    f"- Phantom MCP decoy: `127.0.0.1:{rep.get('phantom_port') or 'OFF'}`\n"
                    f"- Skipped busy ports: `{rep.get('skipped_ports') or []}`\n"
                    f"- Brain reason: {rep.get('rationale', '')}",
                    {"refresh_ui": True, "suggestions": ["/traps", "/testwarn", "/status"]},
                )
            if sub == "disarm":
                if not self._authorize("disarm AegisMind™ Brain-Managed Traps"):
                    return "Action canceled — admin authorization required.", {}
                rep = eng.disarm_brain_traps()
                self._persist_settings({"aegismind_brain_traps_enabled": False})
                return (
                    f"Disarmed AegisMind-owned traps: removed **{rep.get('removed_ports', 0)}** port(s) and "
                    f"**{rep.get('removed_canaries', 0)}** canary lure(s). Manual TrapNet decoys were untouched.",
                    {"refresh_ui": True, "suggestions": ["/traps deploy adaptive", "/status"]},
                )
            if sub == "rotate":
                if not eng.is_brain_traps_enabled():
                    return "Brain-Managed Traps are currently OFF. Run `/traps deploy adaptive` first.", {"suggestions": ["/traps deploy adaptive"]}
                rep = eng.reconcile_brain_traps(force=True)
                return f"Brain re-evaluated traps:\n{rep.get('rationale', '')}\nArmed ports: `{rep.get('armed_ports') or []}`", {"refresh_ui": True, "suggestions": ["/traps"]}
            return "Usage: `/traps`, `/traps deploy [adaptive|stealth|fortress]`, `/traps disarm`, or `/traps rotate`.", {}

        if cmd == "/mode":
            if not eng or not args or args[0].lower() not in ("guard", "active", "sandbox", "training"):
                return "Usage: `/mode guard` or `/mode sandbox`.", {}
            is_sandbox = args[0].lower() in ("sandbox", "training")
            lbl = "Training Sandbox (Audit-Only)" if is_sandbox else "Active Autonomous Guard"
            if not self._authorize(f"switch AegisMind™ to {lbl}"):
                return "Action canceled — admin authorization required.", {}
            eng.set_training_mode(is_sandbox)
            self._persist_settings({"aegismind_training_mode": is_sandbox})
            self._log_action("aegismind_mode_changed", "info", f"Advisor switched AegisMind to {lbl}")
            return f"Switched AegisMind™ mode to **{lbl}**.", {"refresh_ui": True, "suggestions": ["/status", "/advise"]}

        if cmd == "/autocontain":
            if not eng or not args or args[0].lower() not in ("on", "off"):
                return "Usage: `/autocontain on` or `/autocontain off`.", {}
            nv = args[0].lower() == "on"
            if not self._authorize(f"{'enable' if nv else 'disable'} AegisMind™ auto-containment"):
                return "Action canceled — admin authorization required.", {}
            eng.set_auto_contain(nv)
            self._persist_settings({"aegismind_auto_contain": nv})
            return f"Automatic process-tree containment turned **{'ON' if nv else 'OFF'}**.", {"refresh_ui": True, "suggestions": ["/status"]}

        if cmd == "/autolearn":
            if not eng or not args or args[0].lower() not in ("on", "off"):
                return "Usage: `/autolearn on` or `/autolearn off`.", {}
            nv = args[0].lower() == "on"
            if not self._authorize(f"{'enable' if nv else 'disable'} AegisMind™ continuous learning"):
                return "Action canceled — admin authorization required.", {}
            eng.set_auto_learn(nv)
            self._persist_settings({"aegismind_auto_learn": nv})
            return f"Continuous online AI learning turned **{'ON' if nv else 'OFF'}**.", {"refresh_ui": True, "suggestions": ["/brain"]}

        if cmd == "/reflect":
            if not eng:
                return "AegisMind engine is not initialized.", {}
            res = eng.run_cognitive_reflection()
            return (
                "Completed **sleep-cycle cognitive consolidation**:\n"
                f"- Synthesized compound motif patterns: **{res.get('synthesized_patterns', 0)}**\n"
                f"- Pruned stale transient tokens: **{res.get('pruned_transient_tokens', 0)}**",
                {"refresh_ui": True, "suggestions": ["/brain", "/status"]},
            )

        if cmd == "/brain":
            return self._fmt_brain(), {"suggestions": ["/reflect", "/status", "/advise"]}

        if cmd == "/analyze":
            if not rest:
                return "Usage: `/analyze <command line or local file path>`", {}
            return self._fmt_analyze(rest), {"suggestions": ["/status", "/advise"]}

        if cmd == "/block":
            if not args:
                return "Usage: `/block <public-ip>`", {}
            return self._exec_block_ip(args[0])

        if cmd == "/unblock":
            if not args:
                return "Usage: `/unblock <ip>`", {}
            return self._exec_unblock_ip(args[0])

        if cmd == "/contain":
            if not eng or not args:
                return "Usage: `/contain <cluster_id>` (get IDs from `/threats`)", {}
            cid = args[0]
            if not self._authorize(f"freeze and contain cluster {cid}"):
                return "Action canceled — admin authorization required.", {}
            ok, msg = eng.contain_cluster_now(cid)
            return f"{'Contained' if ok else 'Notice'}: {msg}", {"refresh_ui": True, "suggestions": ["/threats", "/warnings"]}

        if cmd == "/release":
            if not eng or not args:
                return "Usage: `/release <cluster_id>`", {}
            cid = args[0]
            if not self._authorize(f"release and train-safe cluster {cid}"):
                return "Action canceled — admin authorization required.", {}
            ok, msg = eng.release_contained_cluster(cid, allowlist=True)
            return f"{'Released' if ok else 'Notice'}: {msg}", {"refresh_ui": True, "suggestions": ["/threats", "/brain"]}

        if cmd == "/advise":
            return self._fmt_advise(), {"suggestions": ["/suggestions", "/traps deploy adaptive", "/status"]}

        if cmd == "/suggest":
            if not rest:
                return "Usage: `/suggest <your idea for Crazy Alchemy>`, `/suggest done <id>`, or `/suggest drop <id>`", {}
            if len(args) >= 2 and args[0].lower() in ("done", "drop") and args[1].isdigit():
                target_id = int(args[1])
                new_st = "DONE" if args[0].lower() == "done" else "DROPPED"
                ok = self.set_suggestion_status(target_id, new_st)
                if ok:
                    return f"Marked suggestion **#{target_id}** as **{new_st}**.", {"refresh_ui": True, "suggestions": ["/suggestions"]}
                return f"Could not find suggestion **#{target_id}**.", {}
            item = self.add_suggestion(rest, source="user")
            return (
                f"Saved suggestion **#{item['id']}** to your Crazy Alchemy roadmap backlog!\n"
                f"- Category: **{item['category']}** | Priority: **{item['priority']}** | Status: `OPEN`\n"
                f"- Idea: {item['title']}\n\n"
                "You can view, prioritize, mark done, or export all saved ideas as a Markdown roadmap from the right panel.",
                {"refresh_ui": True, "suggestions": ["/suggestions", "/advise"]},
            )

        if cmd == "/suggestions":
            return self._fmt_suggestions(), {"suggestions": ["/advise", "/help"]}

        if cmd == "/clear":
            self.clear_history()
            return "Chat history cleared (your saved app suggestions remain safe).", {"clear_done": True, "refresh_ui": True}

        if cmd in ("/symbiosis", "/agents", "/swarm"):
            return self._fmt_symbiosis(), {"suggestions": ["/plugins", "/missions", "/receipts", "/court"]}

        if cmd == "/plugins":
            return self._fmt_plugins(), {"suggestions": ["/agents", "/symbiosis", "/status"]}

        if cmd == "/vpn":
            return self._fmt_vpn(), {"suggestions": ["/status", "/advise"]}

        if cmd == "/defender":
            return self._fmt_defender(), {"suggestions": ["/status", "/advise"]}

        if cmd == "/autonomy":
            hub = self.agent._get_symbiosis_hub()
            if not hub:
                return "Alchemy Symbiosis™ hub is not initialized.", {}
            if not args:
                return f"Current autonomy mode: **`{hub.get_autonomy_mode()}`**. Options: `ADVISORY`, `CO_PILOT`, `DUAL_AUTONOMOUS`, `SWARM_LEAD`, `AEGIS_OVERRIDE`.", {}
            new_mode = args[0].upper()
            if new_mode != "AEGIS_OVERRIDE" and not self._authorize(f"switch Symbiosis autonomy mode to {new_mode}"):
                return "Action canceled — admin authorization required.", {}
            ok, msg = hub.set_autonomy_mode(new_mode, actor="advisor_operator")
            return msg, {"refresh_ui": ok, "suggestions": ["/symbiosis", "/missions", "/receipts"]}

        if cmd == "/court":
            cid = args[0] if args else ""
            ok, md, meta_c = self.agent.run_in_app_court(target_id=cid, target_type="cluster")
            return md, {"refresh_ui": ok, "suggestions": ["/symbiosis", "/receipts", "/threats"]}

        if cmd == "/missions":
            hub = self.agent._get_symbiosis_hub()
            if not hub:
                return "Alchemy Symbiosis™ hub is not initialized.", {}
            ms = hub.list_missions(limit=10)
            if not ms:
                return "No autonomous missions queued right now.", {"suggestions": ["/symbiosis", "/hunt"]}
            lines = [f"**Autonomous Symbiosis Missions ({len(ms)} shown):**"]
            for m in ms:
                lines.append(f"- `[{m['priority']}]` **{m['status']}** `{m['mission_type']}` — {m['title']} _({m['mission_id']})_")
            return "\n".join(lines), {"suggestions": ["/symbiosis", "/court"]}

        if cmd == "/receipts":
            hub = self.agent._get_symbiosis_hub()
            if not hub:
                return "Alchemy Symbiosis™ hub is not initialized.", {}
            rs = hub.list_receipts(limit=10)
            if not rs:
                return "No autonomous action receipts recorded yet.", {"suggestions": ["/symbiosis"]}
            lines = [f"**Digital Twin Action Receipts ({len(rs)} shown):**"]
            for r in rs:
                undo = f" (undo: `/rollback {r['receipt_id']}`)" if r["reversible"] else ""
                lines.append(f"- `{r['receipt_id']}` **{r['tool_name']}** [{r['status']}] Δposture `{r['posture_delta']:+d}`{undo}")
            return "\n".join(lines), {"suggestions": ["/symbiosis"]}

        if cmd == "/rollback":
            hub = self.agent._get_symbiosis_hub()
            if not hub or not args:
                return "Usage: `/rollback <receipt_id>` (see `/receipts`)", {}
            rid = args[0]
            if not self._authorize(f"roll back Symbiosis receipt {rid}"):
                return "Action canceled — admin authorization required.", {}
            def _undo(u_tool: str, u_args: Dict[str, Any]) -> Tuple[bool, str]:
                out_u, meta_u = self.agent.execute_tool(u_tool, u_args)
                low_u = str(out_u or "").strip().lower()
                failed = (isinstance(meta_u, dict) and meta_u.get("ok") is False) or any(
                    low_u.startswith(p) for p in ("notice:", "action canceled", "error", "refused", "invalid", "unhandled", "unavailable", "could not", "tool ", "usage:", "provide ", "unknown", "failed", "cannot ")
                ) or any(
                    frag in low_u for frag in ("is not a valid ip", "is not initialized", "is not available", "no longer active")
                )
                return (not failed), str(out_u or "")
            ok, msg, _ = hub.execute_rollback(rid, _undo, actor="advisor_operator")
            return msg, {"refresh_ui": ok, "suggestions": ["/receipts", "/status"]}

        return (
            f"Unknown command `{cmd}`. Type `/help` for all commands, or just ask me in plain English!",
            {"suggestions": ["/help", "/status", "/advise"]},
        )

    # ── Natural-Language Router ─────────────────────────────────────────────

    def _handle_natural_language_local_only(self, text: str) -> Tuple[str, Dict[str, Any]]:
        """Handles natural-language queries locally without calling the LLM or running mutations."""
        return self._handle_natural_language(text, _allow_llm=False, _allow_mutations=False)

    def _match_grounded_fastpath(self, text: str) -> Optional[Tuple[str, Dict[str, Any]]]:
        """Deterministic, zero-hallucination local answers for Symbiosis, Swarm, Plugins & Concepts."""
        low = (text or "").lower().strip()
        if not low:
            return None
        if re.search(r"\b(?:explain|what\s+is|what\s+does|how\s+does)\b", low) and not (
            _CLUSTER_ID_RE.search(text) or _IP_RE.search(text) or re.search(r"\bpid\s+\d+\b", low)
        ):
            for key, explanation in _CONCEPT_EXPLANATIONS.items():
                if re.search(rf"(?<![a-z0-9_]){re.escape(key)}(?![a-z0-9_])", low):
                    return explanation, {"suggestions": ["/symbiosis", "/agents", "/status", "/help"]}

        # Do not hijack threat-hunting or playbook questions that happen to mention "rogue agents" / "ai agents"
        is_hunt_or_pb = bool(re.search(r"\b(?:hunt|playbook|triage|remediate|contain|freeze)\b", low))
        if not is_hunt_or_pb and (
            any(k in low for k in ("running agent", "online agent", "ai swarm", "swarm agent", "connected agent", "recognize agent", "recognise agent", "see agent"))
            or re.search(r"\b(?:agents|swarm|symbiosis)\b", low)
        ):
            return self._fmt_symbiosis(), {"suggestions": ["/plugins", "/missions", "/receipts", "/court"]}

        if re.search(r"\b(?:plugins?|gateway|legacy_v1|49410)\b", low):
            return self._fmt_plugins(), {"suggestions": ["/agents", "/symbiosis", "/status"]}

        if not is_hunt_or_pb and re.search(r"\b(?:vpn|wireguard|openvpn|nordvpn|protonvpn|mullvad|surfshark|tailscale|zerotier|warp)\b", low):
            return self._fmt_vpn(), {"suggestions": ["/status", "/advise"]}

        if re.search(r"\b(?:missions?|mission\s+queue)\b", low):
            return self._handle_slash_command("/missions")

        if re.search(r"\b(?:receipts?|rollbacks?|undo)\b", low):
            return self._handle_slash_command("/receipts")

        if re.search(r"\b(?:verdicts?|security\s+court)\b", low):
            return self._fmt_verdicts(), {"suggestions": ["/court", "/symbiosis", "/receipts"]}

        if re.search(r"\b(?:autonomy|aegis_override|aegis\s+override|dual_autonomous|co_pilot|swarm_lead|advisory\s+mode)\b", low):
            hub = self.agent._get_symbiosis_hub()
            cur_mode = hub.get_autonomy_mode() if hub else "UNAVAILABLE"
            return (
                f"Current Symbiosis autonomy mode: **`{cur_mode}`**.\n"
                "Switch anytime with `/autonomy <ADVISORY|CO_PILOT|DUAL_AUTONOMOUS|SWARM_LEAD|AEGIS_OVERRIDE>`.",
                {"suggestions": ["/symbiosis", "/autonomy DUAL_AUTONOMOUS", "/autonomy AEGIS_OVERRIDE"]},
            )
        return None

    def is_grounded_fastpath(self, text: str) -> bool:
        """Returns True if the query has a 100%-grounded deterministic local handler."""
        low = (text or "").lower().strip()
        if re.search(r"\b(?:explain|what\s+is|what\s+does|how\s+does)\b", low) and not (
            _CLUSTER_ID_RE.search(text) or _IP_RE.search(text) or re.search(r"\bpid\s+\d+\b", low)
        ):
            if any(re.search(rf"(?<![a-z0-9_]){re.escape(k)}(?![a-z0-9_])", low) for k in _CONCEPT_EXPLANATIONS):
                return True
        is_hunt_or_pb = bool(re.search(r"\b(?:hunt|playbook|triage|remediate|contain|freeze)\b", low))
        if not is_hunt_or_pb and (
            any(k in low for k in ("running agent", "online agent", "ai swarm", "swarm agent", "connected agent", "recognize agent", "recognise agent", "see agent"))
            or re.search(r"\b(?:agents|swarm|symbiosis)\b", low)
        ):
            return True
        if re.search(r"\b(?:plugins?|gateway|legacy_v1|49410|missions?|mission\s+queue|receipts?|rollbacks?|undo|verdicts?|security\s+court|autonomy|aegis_override|dual_autonomous|co_pilot|swarm_lead)\b", low):
            return True
        return False

    def _handle_natural_language(self, text: str, *, _allow_llm: bool = True, _allow_mutations: bool = True) -> Tuple[str, Dict[str, Any]]:
        low = text.lower().strip()

        # Natural suggestion saving (skip operational requests like "please add 1.2.3.4 to blocklist" or "build a playbook")
        sug_match = re.match(
            r"^(?:i\s+suggest|suggestion\s*:|feature\s+request\s*:|we\s+should\s+(?:add|make|build)|please\s+(?:add|make|build)|idea\s*:|todo\s*:)\s+(.+)",
            text,
            re.IGNORECASE,
        )
        if sug_match and not (
            _IP_RE.search(sug_match.group(1))
            or re.search(r"\b(?:blocklist|whitelist|allowlist|playbook|trap|traps|exclusion|rule\s+for)\b", sug_match.group(1), re.IGNORECASE)
        ):
            idea = sug_match.group(1).strip()
            item = self.add_suggestion(idea, source="user")
            return (
                f"Got it! Saved **#{item['id']}** (`{item['category']}` / `{item['priority']}`) to your app backlog:\n"
                f"> {item['title']}\n\n"
                "Want more ideas based on your live setup? Run `/advise`.",
                {"refresh_ui": True, "suggestions": ["/suggestions", "/advise"]},
            )

        # Instant, 100%-grounded live queries for Symbiosis / AI Swarm / Plugins / Gateway
        # (never hallucinated and never waits for slow LLM generation!)
        fp_out = self._match_grounded_fastpath(text)
        if fp_out is not None:
            return fp_out

        # Optional user-enabled Local LLM Brain (with safe tool calling & seamless offline fallback)
        if _allow_llm:
            llm_out = self.agent.try_llm_reply(text)
            if llm_out is not None:
                return llm_out

        # Genius multi-turn coreference, threat hunting, MITRE, playbooks & CISO briefings
        agent_out = self.agent.handle_followup_or_genius_nl(text, allow_mutations=_allow_mutations)
        if agent_out is not None:
            return agent_out

        # Direct analyze request
        ana_match = re.match(r"^(?:analyze|inspect|check\s+command|scan\s+command)\s+(.+)", text, re.IGNORECASE)
        if ana_match:
            target = ana_match.group(1).strip()
            if len(target) >= 4 and not any(w in target.lower() for w in ("my system", "status", "traps", "warnings")):
                return self._fmt_analyze(target), {"suggestions": ["/status", "/advise"]}

        # Block/unblock valid IP in plain English (ignore version strings like 1.0.0.1 / 4.3.3.1 or invalid octets)
        ip_m = None
        for _cand_m in _IP_RE.finditer(text):
            _cand_ip = _cand_m.group(0)
            try:
                _octs = [int(x) for x in _cand_ip.split(".")]
                if len(_octs) == 4 and all(0 <= x <= 255 for x in _octs) and not _cand_ip.startswith(("1.0.0.", "4.3.3.")):
                    ip_m = _cand_m
                    break
            except ValueError:
                continue
        if _allow_mutations and ip_m and re.search(r"\b(?:block|ban|unblock|unban)\b", low):
            if re.search(r"\b(?:unblock|unban)\b", low):
                return self._exec_unblock_ip(ip_m.group(0))
            return self._exec_block_ip(ip_m.group(0))

        # IP investigation ("who is 1.2.3.4" / "what about 1.2.3.4")
        if ip_m:
            return self.agent.format_deep_ip(ip_m.group(0)), {"suggestions": [f"/block {ip_m.group(0)}", "/hunt network", "/playbook lateral"]}

        # Natural trap deployment / disarm
        if _allow_mutations and any(k in low for k in ("deploy trap", "enable trap", "turn on trap", "arm trap", "start trap")):
            prof = "fortress" if "fortress" in low else ("stealth" if "stealth" in low else "adaptive")
            return self._handle_slash_command(f"/traps deploy {prof}")
        if _allow_mutations and any(k in low for k in ("disarm trap", "disable trap", "turn off trap", "stop trap")):
            return self._handle_slash_command("/traps disarm")

        # Natural acknowledge
        if _allow_mutations and any(k in low for k in ("acknowledge", "clear warning", "dismiss warning")):
            return self._handle_slash_command("/ack")

        # Help / identity / version
        if any(k in low for k in ("what can you do", "who are you", "what are you")) or re.search(r"\b(?:help|commands|version)\b", low):
            return self._handle_slash_command("/help")

        # Explain bare concept keys
        if low in _CONCEPT_EXPLANATIONS:
            return _CONCEPT_EXPLANATIONS[low], {"suggestions": ["/brain", "/symbiosis", "/status"]}

        # Ollama / LLM / model status
        if re.search(r"\b(?:ollama|llm|models?|qwen|gemma)\b", low):
            return self._handle_slash_command("/llm")

        # Firewall / profile / ports / zone / panic
        if re.search(r"\b(?:firewall|blocked\s+ips?|open\s+ports?|profile|zone|panic|gaming)\b", low):
            return self._fmt_firewall(), {"suggestions": ["/status", "/hunt network", "/traps"]}

        # Windows Defender coexistence / passive mode / correlation
        if re.search(r"\b(?:windows\s+defender|defender|tamper\s+protection|passive\s+mode)\b", low):
            return self._fmt_defender(), {"suggestions": ["/defender", "/status", "/advise"]}

        # Antivirus / quarantine / DarkWeb
        if re.search(r"\b(?:antivirus|quarantine|dark\s*web|breach(?:es|ed)?|malware\s+scan)\b", low):
            return self._fmt_protection_summary(), {"suggestions": ["/status", "/hunt", "/brief"]}

        # Recent events / logs
        if re.search(r"\b(?:recent\s+events?|logs?|history|activity)\b", low):
            return self._fmt_recent_events(), {"suggestions": ["/warnings", "/threats", "/symbiosis"]}

        # Suggestions / roadmap / what to build next
        if any(k in low for k in ("build next", "suggest", "improve", "roadmap", "recommend", "what need", "feature", "missing", "gap")):
            return self._fmt_advise(), {"suggestions": ["/suggestions", "/status", "/traps deploy adaptive"]}

        # Brain / learning / memory
        if any(k in low for k in ("brain", "learned", "concept", "episode", "memory", "precision", "policy", "smart", "dna")):
            return self._fmt_brain(), {"suggestions": ["/reflect", "/status", "/advise"]}

        # Traps / decoys / canary
        if any(k in low for k in ("trap", "decoy", "honeypot", "canary", "honeytoken", "phantom")):
            return self._fmt_traps(), {"suggestions": ["/traps deploy adaptive", "/warnings", "/testwarn"]}

        # Warnings / alerts
        if any(k in low for k in ("warning", "alert", "notification", "toast", "notify")):
            return self._fmt_warnings(), {"suggestions": ["/testwarn", "/ack", "/traps"]}

        # Threats / attacks / clusters / suspicious
        if any(k in low for k in ("threat", "attack", "hack", "cluster", "suspicious", "malware", "virus", "compromis", "freeze", "contain")):
            return self._fmt_threats(), {"suggestions": ["/status", "/warnings", "/traps"]}

        # System overview / status (word-boundary safe: avoids matching "this", "token", "blocked", "they", "high"!)
        if any(k in low for k in ("going on", "how is", "am i safe", "am i ok", "is it safe")) or re.search(
            r"\b(?:status|safe|ok|okay|overview|brief|health|summary|report|hi|hello|hey|sup|yo)\b", low
        ):
            return self._fmt_status(), {"suggestions": ["/agents", "/threats", "/traps", "/advise"]}

        # Fallback: helpful status + command pointers (including live agents & plugins!)
        snap = self.collect_snapshot()
        hub = self.agent._get_symbiosis_hub()
        online_ag = len(hub.list_agents(include_stale=False)) if hub else 0
        return (
            f"Your system is currently **{snap['posture_grade']} ({snap['posture_score']}/100)** with "
            f"**{online_ag}** online Symbiosis agent(s), "
            f"**{snap['am'].get('elevated_clusters', 0)}** elevated threat cluster(s), and "
            f"**{snap['am'].get('unack_warnings_count', 0)}** unacknowledged warning(s).\n\n"
            "Try asking about *running agents*, *plugins/gateway*, *threats*, *firewall*, *traps*, *warnings*, "
            "*brain memory*, *ollama*, *what to build next*, or run `/help`.",
            {"suggestions": ["/agents", "/plugins", "/status", "/help"]},
        )

    def _fmt_symbiosis(self) -> str:
        hub = self.agent._get_symbiosis_hub()
        pm = self.agent._get_plugin_manager()
        lines: List[str] = []
        if hub:
            snap = hub.get_state_snapshot()
            lines.append(f"**Alchemy Symbiosis™ Status — Mode: `{snap['autonomy_mode']}`**")
            lines.append(
                f"- Online Agents: **{snap['online_agents']}** | Pending Missions: **{snap['pending_missions']}** | "
                f"Verdicts: **{len(snap['verdicts'])}** | Receipts: **{len(snap['receipts'])}** | Event Seq: `#{snap['latest_event_seq']}`"
            )
            agents = snap.get("agents") or []
            if agents:
                for a in agents[:10]:
                    lines.append(
                        f"- `{a['agent_id']}` **{a['name']}** ({a['role']}, PID `{a['pid']}`, model `{a['model'] or '—'}`) — "
                        f"`{a['status']}` / `{a['trust_state']}` _({a['activity']})_"
                    )
            else:
                lines.append("- _No agents registered in SymbiosisHub yet._")
        else:
            lines.append("Alchemy Symbiosis™ hub is not initialized.")

        if pm and hasattr(pm, "get_plugin"):
            launcher = pm.get_plugin("com.crazyalchemy.ai-swarm-launcher")
            if launcher and launcher.instance and hasattr(launcher.instance, "get_status_dict"):
                try:
                    lst = launcher.instance.get_status_dict()
                    sw = lst.get("swarm_status") or {}
                    gw_sym = str(sw.get("symbiosis_mode") or "?")
                    pid_tag = f" (PID `{lst.get('pid')}`)" if lst.get("pid") else ""
                    lines.append(
                        f"\n**AI Swarm Launcher Plugin (`v{launcher.manifest.version}`):** "
                        f"{'RUNNING' if lst.get('running') else 'STOPPED'}{pid_tag} "
                        f"| Gateway Symbiosis: `{gw_sym}` | Model: `{sw.get('pinned_model') or '—'}`"
                    )
                    if gw_sym == "LEGACY_V1":
                        lines.append("- **Cause detected:** Running Ollama Gateway plugin is outdated (v1.0.x lacks `/v1/symbiosis/*`). Restart Crazy Alchemy or install the bundled v1.1.2 `.caplugin`.")
                    elif gw_sym == "AUTH_ERROR":
                        lines.append("- **Cause detected:** Gateway rejected Bearer token (HTTP 401/403). Update tokens in the Launcher plugin and run **Verify Integrity Now**.")
                except Exception:
                    pass
            gw_pl = pm.get_plugin("com.crazyalchemy.ollama-agent-gateway")
            if gw_pl:
                gw_running = bool(gw_pl.instance and getattr(gw_pl.instance, "gateway", None) and gw_pl.instance.gateway.is_running())
                lines.append(f"**Ollama Gateway Plugin (`v{gw_pl.manifest.version}`):** loaded=`{gw_pl.loaded}`, listening=`{gw_running}`")
        return "\n".join(lines)

    def _fmt_plugins(self) -> str:
        pm = self.agent._get_plugin_manager()
        if not pm or not hasattr(pm, "list_plugins"):
            return "Plugin Manager is not available."
        plugins = pm.list_plugins()
        if not plugins:
            return "No plugins installed."
        lines = [f"**Installed Plugins ({len(plugins)}):**"]
        for p in plugins:
            state = "LOADED" if p.loaded else ("ERROR" if p.last_error else ("ENABLED" if p.enabled else "DISABLED"))
            extra = ""
            if p.manifest.plugin_id == "com.crazyalchemy.ollama-agent-gateway" and p.instance and getattr(p.instance, "gateway", None):
                extra = f" | listening=`{p.instance.gateway.is_running()}`"
            elif p.manifest.plugin_id == "com.crazyalchemy.ai-swarm-launcher" and p.instance and hasattr(p.instance, "get_status_dict"):
                try:
                    sd = p.instance.get_status_dict()
                    extra = f" | swarm=`{'RUNNING PID ' + str(sd['pid']) if sd.get('running') else 'STOPPED'}`"
                except Exception:
                    pass
            lines.append(f"- **{p.manifest.name}** (`{p.manifest.plugin_id}`) `v{p.manifest.version}` — **{state}**{extra}")
            if p.last_error:
                lines.append(f"  _Last error: {p.last_error[:140]}_")
        return "\n".join(lines)

    def _fmt_verdicts(self) -> str:
        hub = self.agent._get_symbiosis_hub()
        if not hub:
            return "Alchemy Symbiosis™ hub is not initialized."
        vs = hub.list_verdicts(limit=10)
        if not vs:
            return "No Security Court verdicts recorded yet. Run `/court` when a threat cluster is active."
        lines = [f"**Recent Security Court Verdicts ({len(vs)} shown):**"]
        for v in vs:
            rat = str((v.get("judge") or {}).get("rationale") or "")[:120]
            lines.append(f"- `[{v['created_str']}]` `{v['target_id']}` → **{v['decision']}** ({int(v['confidence'] * 100)}%) — _{rat}_")
        return "\n".join(lines)

    def _fmt_firewall(self) -> str:
        s = self.collect_snapshot()
        return (
            f"**Firewall & Network Snapshot:**\n"
            f"- Profile: **{s['active_profile']}** | Zone: `{s['default_zone']}` | Panic Lockdown: `{'ON' if s['panic_mode'] else 'OFF'}`\n"
            f"- Live Sockets: **{s['live_conns']}** | Blocked IPs: **{s['blocked_ips']}** | Open Ports: **{s['open_ports']}**\n"
            f"- DarkWeb Breached: **{s['dw_breached']}** | ChainGuard Alerts: **{s['cg_active']}**"
        )

    def _fmt_protection_summary(self) -> str:
        s = self.collect_snapshot()
        am = s["am"]
        return (
            f"**Protection Summary (Posture `{s['posture_score']}/100` — {s['posture_grade']}):**\n"
            f"- Quarantined Files: **{s['quarantined_cnt']}** | DarkWeb Breaches: **{s['dw_breached']}**\n"
            f"- AegisMind™: `{'ACTIVE' if am.get('is_enabled') else 'PAUSED'}` | Traps: `{'ON' if am.get('brain_traps_enabled') else 'OFF'}` | Elevated Clusters: **{am.get('elevated_clusters', 0)}**"
        )

    def _fmt_recent_events(self) -> str:
        hub = self.agent._get_symbiosis_hub()
        lines: List[str] = []
        if hub:
            evts = hub.list_events(limit=8)
            if evts:
                lines.append("**Recent Symbiosis Events:**")
                for e in evts:
                    lines.append(f"- `[{e['time_str']}]` **{e['kind']}** ({e['source']}) — {e['summary'][:130]}")
        if self.engine:
            a_evts = self.engine.get_recent_events(limit=6)
            if a_evts:
                lines.append("\n**Recent AegisMind™ Signals:**")
                for e in a_evts:
                    lines.append(f"- `[{e.get('timestamp_str', '')}]` `{e.get('signal_type', '')}` ({e.get('process_name', '')}) → {e.get('action_taken', '')}")
        return "\n".join(lines) if lines else "No recent events recorded."

    # ── Formatted Live Replies ──────────────────────────────────────────────

    def _fmt_status(self) -> str:
        s = self.collect_snapshot()
        am = s["am"]
        state = (
            "TRAINING SANDBOX (audit-only)" if (am.get("is_enabled") and am.get("training_mode"))
            else ("ACTIVE GUARD" if (am.get("is_enabled") and am.get("is_running")) else ("PAUSED" if not am.get("is_enabled") else "STANDBY"))
        )
        traps_lbl = f"ON ({am.get('trap_profile', 'adaptive')}, {am.get('brain_managed_ports_count', 0)} ports / {am.get('brain_managed_canaries_count', 0)} canaries)" if am.get("brain_traps_enabled") else "OFF"
        vpn_info = s.get("vpn") or {}
        vpn_lbl = str(vpn_info.get("summary_badge") or "VPN: Off (Direct)")
        lines = [
            f"**Security Posture: {s['posture_score']}/100 — {s['posture_grade']}**",
            f"- Profile: **{s['active_profile']}** | Zone: `{s['default_zone']}` | Panic Lockdown: `{'ON' if s['panic_mode'] else 'OFF'}` | **{vpn_lbl}**",
            f"- Network: **{s['live_conns']}** live sockets | **{s['blocked_ips']}** blocked IPs | **{s['open_ports']}** open ports",
            f"- AegisMind™: **{state}** | Auto-Contain: `{'ON' if am.get('auto_contain') else 'OFF'}` | Auto-Learn: `{'ON' if am.get('auto_learn') else 'OFF'}`",
            f"- Brain Traps: **{traps_lbl}** | Phantom MCP: `127.0.0.1:{am.get('phantom_port') or 'OFF'}` | Warnings: `{'ON' if am.get('warn_on_action', True) else 'OFF'}`",
            f"- Threats: **{am.get('elevated_clusters', 0)}** elevated / **{am.get('contained_clusters', 0)}** contained | Unack Warnings: **{am.get('unack_warnings_count', 0)}** | Quarantined: **{s['quarantined_cnt']}**",
            f"- AI Memory: **{am.get('brain_total_concepts', 0)}** concepts, **{am.get('brain_total_episodes', 0)}** episodes, **{am.get('brain_dna_profiles', 0)}** DNA profiles (precision **{am.get('brain_policy_precision_pct', 100.0)}%**)",
        ]
        if s["deductions"]:
            lines.append("\n**Score deductions:** " + "; ".join(s["deductions"]))
        else:
            lines.append("\nEverything monitored is hardened and green.")
        return "\n".join(lines)

    def _fmt_defender(self) -> str:
        mw = self.main_win
        mgr = getattr(mw, "defender_mgr", None) if mw else None
        if not mgr:
            return "Windows Defender correlation manager is not initialized."
        st = mgr.get_correlation_snapshot() if hasattr(mgr, "get_correlation_snapshot") else (mgr.get_stats() if hasattr(mgr, "get_stats") else {})
        lines = [
            f"**Windows Defender Correlation — Sync: `{st.get('sync_state', 'unknown')}`**",
            f"- Desired Mode: **{st.get('desired_mode', 'unknown')}** | Actual Effective: `{st.get('actual_effective_mode', 'unknown')}` | AMRunningMode: `{st.get('am_running_mode', 'Unknown')}`",
            f"- Real-Time Protection: `{'ON' if st.get('realtime_monitoring', True) else 'OFF'}` | Behavior Monitor: `{'ON' if st.get('behavior_monitoring', True) else 'OFF'}` | Tamper Protection: `{'ON' if st.get('tamper_protection_active', False) else 'OFF'}`",
            f"- Exclusions Verified: `{'Yes' if st.get('exclusions_verified') else 'No'}` (missing: `{st.get('missing_exclusions_count', 0)}`) | Signatures Out-of-Date: `{'YES' if st.get('signatures_out_of_date') else 'No'}`",
            f"- Correlated Events: **{st.get('events_correlated', 0)}** | Threats Detected: **{st.get('threats_detected', 0)}** | Remediation Failures: **{st.get('remediation_failures', 0)}** | Tamper Blocks: **{st.get('tamper_blocks_seen', 0)}**",
        ]
        guidance = str(st.get("guidance") or "").strip()
        if guidance:
            lines.append(f"- Guidance: {guidance}")
        rec = st.get("recent_events") or []
        if rec:
            lines.append("\n**Recent Correlated Defender Events:**")
            for ev in rec[:6]:
                lines.append(f"- `[ID {ev.get('event_id')}]` ({ev.get('severity', 'info')}) {ev.get('summary', '')}")
        return "\n".join(lines)

    def _fmt_vpn(self) -> str:
        try:
            from backend.vpn_intel import get_vpn_status
            vst = get_vpn_status(force=True)
        except Exception as exc:
            return f"VPN correlation engine unavailable: `{exc}`"
        state = str(vst.get("state") or "INACTIVE")
        if state == "INACTIVE":
            return (
                "**VPN Status: Off (Direct Connection)**\n"
                "- No recognized VPN client daemon or active virtual tunnel adapter detected.\n"
                "- Supports 25+ providers (NordVPN, Proton VPN, Mullvad, Surfshark, ExpressVPN, CyberGhost, PIA, Windscribe, Tailscale, Cloudflare WARP, ZeroTier, WireGuard, OpenVPN, Cisco, GlobalProtect, FortiClient, and more)."
            )
        lines = [
            f"**VPN Status: {state}** — **{vst.get('primary_provider') or 'VPN'}** (`{vst.get('primary_protocol') or 'Tunnel'}`)",
        ]
        for prov in (vst.get("providers") or [])[:6]:
            t_lbl = "TUNNEL UP" if prov.get("tunnel_active") else "STANDBY"
            adps = ", ".join(prov.get("adapter_names") or []) or "no adapter up"
            tips = ", ".join(prov.get("tunnel_ips") or []) or "—"
            gws = ", ".join((prov.get("gateway_endpoints") or [])[:4]) or "—"
            procs = ", ".join((prov.get("processes") or [])[:4]) or "—"
            lines.append(
                f"- **{prov.get('name')}** [{t_lbl}] ({prov.get('category')}, `{prov.get('protocol')}`)\n"
                f"  Adapter: `{adps}` | Tunnel IP: `{tips}` | Gateway: `{gws}` | Process: `{procs}`"
            )
        return "\n".join(lines)

    def _fmt_threats(self) -> str:
        if not self.engine:
            return "AegisMind engine is not initialized."
        clusters = self.engine.get_active_clusters(limit=8, min_score=0.18)
        if not clusters:
            return (
                "**No elevated threat clusters right now.**\n"
                "AegisMind is actively watching process lineages, memory stacks, handles, and deception surfaces."
            )
        lines = [f"**Active AegisMind™ Clusters ({len(clusters)}):**"]
        for c in clusters:
            pred = c.get("predicted_next_phase") or "—"
            state = "FROZEN" if c.get("contained") else c.get("recommended_action", "OBSERVE")
            reasons = ", ".join((c.get("ai_reasoning") or [])[:2]) or c.get("recent_summary", "")
            lines.append(
                f"- `{c.get('cluster_id')}` **{c.get('root_name')}** (PID `{c.get('root_pid')}`) — "
                f"AI **{c.get('ai_threat_pct', 0)}%**, conv `{c.get('convergence_score', 0)}`, "
                f"state `{state}`, next `{pred}`\n  _{reasons}_"
            )
        lines.append("\nUse `/contain <cluster_id>` or `/release <cluster_id>`, or open **Causal Observatory** for the full graph.")
        return "\n".join(lines)

    def _fmt_warnings(self) -> str:
        if not self.engine:
            return "AegisMind engine is not initialized."
        warns = self.engine.get_warnings(limit=10)
        unack = sum(1 for w in warns if not w.get("acknowledged"))
        if not warns:
            return (
                f"No defense or trap warnings recorded yet (warnings setting: **{'ON' if self.engine.is_warn_on_action_enabled() else 'OFF'}**).\n"
                "Run `/testwarn` anytime to confirm desktop toast notifications work."
            )
        lines = [f"**Recent Defense & Trap Warnings ({unack} unacknowledged shown):**"]
        for w in warns[:8]:
            dot = "●" if not w.get("acknowledged") else "○"
            lines.append(f"- {dot} `[{w.get('time_str')}]` **{w.get('severity', '').upper()}** — {w.get('title')} → _{w.get('action_taken')}_")
        return "\n".join(lines)

    def _fmt_traps(self) -> str:
        if not self.engine:
            return "AegisMind engine is not initialized."
        ts = self.engine.get_brain_traps_status()
        state = "ACTIVE" if ts.get("enabled") else "OFF"
        lines = [
            f"**Brain-Managed Trap Mesh: {state}** (profile: `{ts.get('profile')}`)",
            f"- Phantom MCP Decoy: `127.0.0.1:{ts.get('phantom_port') or 'OFF'}`",
            f"- Managed Decoy Ports: **{ts.get('managed_ports_count', 0)}** | HoneyToken Canaries: **{ts.get('managed_canaries_count', 0)}** | Auto-Bans: **{ts.get('trap_auto_blocks', 0)}**",
            f"- Brain Rationale: {ts.get('rationale', '—')}",
        ]
        items = ts.get("managed_items") or []
        if items:
            lines.append("\n**Armed items:**")
            for m in items[:10]:
                lines.append(f"- `{m['kind']}` **{m['target']}** (`{m['status']}`) — {m['label']}")
        return "\n".join(lines)

    def _fmt_brain(self) -> str:
        if not self.engine:
            return "AegisMind engine is not initialized."
        b = self.engine.get_brain_overview()
        concepts = self.engine.get_learned_concepts(limit=6)
        pol = self.engine.get_policy_matrix(limit=3)
        lines = [
            "**AegisMind™ Cognitive Brain Overview:**",
            f"- Concepts: **{b.get('total_concepts', 0)}** (**{b.get('threat_concepts', 0)}** threat / **{b.get('safe_concepts', 0)}** safe)",
            f"- Episodes: **{b.get('threat_episodes', 0)}** threat / **{b.get('safe_episodes', 0)}** safe | Recalls: **{b.get('total_recalls', 0)}**",
            f"- Causal Markov Edges: **{b.get('causal_transitions', 0)}** | DNA Profiles: **{b.get('dna_profiles', 0)}** | Policy Precision: **{b.get('policy_precision_pct', 100.0)}%**",
        ]
        if concepts:
            lines.append("\n**Top weighted concepts:**")
            for c in concepts:
                lines.append(f"- `{c['feature_key']}` → **{c['polarity']}** (`{c['log_odds']:+.2f}`, {c['source']})")
        if pol:
            lines.append("\n**Active RL policy contexts:** " + ", ".join(f"`{p['context_key']}` ({p['policy_bias']:+.3f})" for p in pol))
        return "\n".join(lines)

    def _fmt_analyze(self, target: str) -> str:
        if not self.engine:
            return "AegisMind engine is not initialized."
        decoded_chunks: List[str] = []
        try:
            from backend.aegismind_brain import _deobfuscate_command_line
            _canon, decoded_chunks, _was_obf = _deobfuscate_command_line(target)
        except Exception:
            decoded_chunks = []
        sim = self.engine.simulate_counterfactual(command_or_path=target, compute_ablations=True, compute_replay=False)
        res = sim.get("result") or {}
        tp = sim.get("tipping_point")
        factors = res.get("top_factors") or ["No elevated factors"]
        mitre = []
        try:
            from backend.aegismind_agent import map_mitre_techniques
            mitre = map_mitre_techniques([target] + decoded_chunks + list(factors))
        except Exception:
            mitre = []
        if hasattr(self, "agent") and self.agent is not None:
            self.agent.memory.last_command = target[:500]
            if mitre:
                self.agent.memory.last_mitre_ids = [m["technique_id"] for m in mitre[:6]]
            self.agent.memory.updated_at = time.time()
        lines = [
            f"**Counterfactual AI Analysis** (`{target[:90]}`):",
            f"- Threat Probability: **{res.get('threat_pct', 0)}%** (logit `{res.get('total_logit', 0):+.2f}`)",
            f"- Recommended Action: **`{res.get('recommended_action', 'OBSERVE')}`**",
            f"- Predicted Next Phase: `{res.get('predicted_next_phase') or 'None'}`",
            "- Top Factors: " + "; ".join(factors[:4]),
        ]
        if decoded_chunks:
            lines.append(f"- **Decoded Payload Preview:** `{decoded_chunks[0][:180]}`")
        if mitre:
            lines.append("- **MITRE ATT&CK:** " + ", ".join(f"`{m['technique_id']}`" for m in mitre[:6]))
        if tp:
            lines.append(f"- **Tipping Point:** removing `{tp['item']}` shifts risk `{tp['delta_pct']:+d}%` → `{tp['new_action']}`")
        return "\n".join(lines)

    def _fmt_lookup_ip(self, ip_str: str) -> str:
        try:
            ipaddress.ip_address(ip_str)
        except ValueError:
            return f"`{ip_str}` is not a valid IP address."
        mw = self.main_win
        fw = getattr(mw, "fw_core", None) if mw else (getattr(self.engine, "fw_core", None) if self.engine else None)
        ip_hist = getattr(mw, "ip_history", None) if mw else None
        hits = []
        cluster_hits = []
        if self.engine:
            for e in self.engine.get_recent_events(limit=120):
                if str(e.get("remote_ip") or "") == ip_str:
                    hits.append(f"`[{e.get('timestamp_str')}]` {e.get('signal_type')} — {e.get('action_taken')}")
            for cl in self.engine.get_active_clusters(limit=30, min_score=0.0):
                if ip_str in (cl.get("remote_ips_seen") or cl.get("remote_ips") or []):
                    cluster_hits.append(f"`{cl.get('cluster_id')}` ({cl.get('root_name')})")
        lines = [f"**IP Investigation: `{ip_str}`**"]
        if is_non_routable_or_critical_ip(ip_str, include_private=True):
            lines.append("- Scope: **Private / Loopback / Critical** (protected from auto-blocking).")
        elif is_protected_gaming_ip(ip_str):
            lines.append("- Scope: **Protected Gaming Infrastructure** (protected from auto-blocking).")
        else:
            lines.append("- Scope: **Public WAN** (eligible for `/block` if hostile).")
        if fw and hasattr(fw, "is_ip_blocked"):
            try:
                lines.append(f"- Firewall Status: **{'BLOCKED' if fw.is_ip_blocked(ip_str) else 'NOT BLOCKED'}**")
            except Exception:
                pass
        if cluster_hits:
            lines.append("- Active Clusters Contacting IP: " + ", ".join(cluster_hits[:5]))
        if ip_hist and hasattr(ip_hist, "get_ip_summary"):
            try:
                h_sum = ip_hist.get_ip_summary(ip_str)
                if h_sum:
                    lines.append(f"- Historical Connections: {h_sum}")
            except Exception:
                pass
        if hits:
            lines.append(f"- Recent AegisMind hits (**{len(hits)}**):")
            for h in hits[:6]:
                lines.append(f"  - {h}")
        else:
            lines.append("- No recent AegisMind events reference this IP.")
        return "\n".join(lines)

    def _fmt_advise(self) -> str:
        snap = self.collect_snapshot()
        recs = self.generate_recommendations(snap)
        ideas = self.list_suggestions(status_filter="OPEN")
        lines = [f"**Advisor Recommendations (Posture: {snap['posture_score']}/100 — {snap['posture_grade']}):**"]
        if recs:
            for r in recs:
                lines.append(f"- **[{r['priority']}]** {r['title']} — _{r['reason']}_ → `{r['action_cmd']}`")
        else:
            lines.append("- All core live security settings are hardened!")

        lines.append("\n**High-leverage ideas you can add to the Crazy Alchemy roadmap:**")
        lines.append("- `/suggest Add scheduled daily security digest & anomaly email/toast summary`")
        lines.append("- `/suggest Add 1-click PC-wide incident rollback snapshot after containment`")
        lines.append("- `/suggest Add per-app trust review queue for newly spawned unsigned binaries`")
        if ideas:
            lines.append(f"\nYou currently have **{len(ideas)}** open idea(s) saved in your backlog (`/suggestions`).")
        return "\n".join(lines)

    def _fmt_suggestions(self) -> str:
        items = self.list_suggestions()
        if not items:
            return (
                "No app suggestions saved yet.\n"
                "Try `/suggest Add weekly PDF security report` or say *\"I suggest adding sound alerts\"*!"
            )
        lines = [f"**Saved Crazy Alchemy Improvement Backlog ({len(items)} item(s)):**"]
        for it in items[:15]:
            badge = "✅" if it["status"] == "DONE" else ("🗑️" if it["status"] == "DROPPED" else "📝")
            lines.append(f"- {badge} **#{it['id']} [{it['priority']}] ({it['category']})** {it['title']} — `{it['status']}`")
        lines.append("\nUse `/suggest done <id>` or `/suggest drop <id>`, or click **Export Roadmap** on the right.")
        return "\n".join(lines)

    def _exec_block_ip(self, ip_str: str) -> Tuple[str, Dict[str, Any]]:
        try:
            ipaddress.ip_address(ip_str)
        except ValueError:
            return f"`{ip_str}` is not a valid IP address.", {}
        if is_non_routable_or_critical_ip(ip_str, include_private=True) or is_protected_gaming_ip(ip_str):
            return f"Refused to block **`{ip_str}`** — it is a loopback, LAN, DNS, or protected gaming IP.", {}
        fw = getattr(self.main_win, "fw_core", None) if self.main_win else (getattr(self.engine, "fw_core", None) if self.engine else None)
        if not fw or not hasattr(fw, "block_ip"):
            return "Firewall core is not available to block IPs.", {}
        if not self._authorize(f"block IP {ip_str} via AegisMind Advisor"):
            return "Action canceled — admin authorization required.", {}
        ok = bool(fw.block_ip(ip_str, reason="Blocked via AegisMind Advisor"))
        if ok:
            self._log_action("advisor_ip_blocked", "warning", f"AegisMind Advisor blocked IP {ip_str}")
            return f"Blocked **`{ip_str}`** in the firewall.", {"refresh_ui": True, "suggestions": [f"/unblock {ip_str}", "/status"]}
        return f"Could not block `{ip_str}`.", {}

    def _exec_unblock_ip(self, ip_str: str) -> Tuple[str, Dict[str, Any]]:
        try:
            ipaddress.ip_address(ip_str)
        except ValueError:
            return f"`{ip_str}` is not a valid IP address.", {}
        fw = getattr(self.main_win, "fw_core", None) if self.main_win else (getattr(self.engine, "fw_core", None) if self.engine else None)
        if not fw or not hasattr(fw, "unblock_ip"):
            return "Firewall core is not available to unblock IPs.", {}
        if not self._authorize(f"unblock IP {ip_str} via AegisMind Advisor"):
            return "Action canceled — admin authorization required.", {}
        ok = bool(fw.unblock_ip(ip_str))
        if ok:
            self._log_action("advisor_ip_unblocked", "info", f"AegisMind Advisor unblocked IP {ip_str}")
            return f"Unblocked **`{ip_str}`** in the firewall.", {"refresh_ui": True, "suggestions": ["/status"]}
        return f"Could not unblock `{ip_str}` (may not be blocked).", {}
