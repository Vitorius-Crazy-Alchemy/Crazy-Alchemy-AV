"""
Vitorius Firewall Win / Crazy Alchemy - Audit Enterprise Engine
Enterprise-grade persistent security telemetry & causal correlation ledger:
  - Full historical IP inventory (live + persisted across restarts)
  - Process-to-IP linkage (PID, executable path, parent process, trust state, ports)
  - Sensitive File Access tracking (open file handles, ChronoVault, HoneyTokens, Watchlist)
  - Telemetry Protection recognition (verdict, vendor, blocked vs exposed status per IP/process)
  - Novel Exfil-DNA Toxic-Combo Causality + Known-Good Baseline Drift Diff + 1-Click Seal
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import logging
import os
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from backend.ip_history import normalize_history_ip, resolve_service_name
from backend.net_intel import classify_ip_scope
from backend.telemetry_shield import TelemetryShieldEngine, TelemetryVerdict, get_telemetry_shield
from backend.time_utils import local_now_iso

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    psutil = None
    HAS_PSUTIL = False

logger = logging.getLogger("vitorius.win.enterprise_audit")


# ── File Sensitivity Classifier ───────────────────────────────────────

_NOISY_EXTENSIONS = frozenset({
    ".dll", ".mui", ".nlp", ".ttf", ".otf", ".ttc", ".fon", ".pak", ".bin",
    ".dat", ".idx", ".log", ".etl", ".evtx", ".lock", ".tmp", ".lnk", ".ico",
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".woff", ".woff2",
})

_NOISY_PATH_SEGMENTS = (
    "\\windows\\system32\\catroot",
    "\\windows\\winsxs\\",
    "\\windows\\fonts\\",
    "\\windows\\assembly\\",
    "\\cache\\cache_data\\",
    "\\code cache\\",
    "\\gpucache\\",
    "\\dawncache\\",
    "\\crashpad\\",
    "\\shader_cache\\",
    "\\site-packages\\",
    "\\__pycache__\\",
)

_CRITICAL_PATH_PATTERNS: Tuple[Tuple[str, str], ...] = (
    ("\\.ssh\\id_", "SSH Private Key"),
    ("id_rsa", "SSH Private Key"),
    ("id_ed25519", "SSH Private Key"),
    ("id_ecdsa", "SSH Private Key"),
    (".kdbx", "KeePass Password Vault"),
    ("wallet.dat", "Crypto Wallet File"),
    ("\\keystore\\", "Crypto Keystore"),
    ("\\.aws\\credentials", "AWS Credentials"),
    ("\\.aws\\config", "AWS CLI Config"),
    ("\\.azure\\accesstokens", "Azure Access Tokens"),
    ("\\.kube\\config", "Kubernetes Cluster Config"),
    ("\\.docker\\config.json", "Docker Registry Credentials"),
    ("\\.npmrc", "NPM Auth Token"),
    ("\\.pypirc", "PyPI Auth Token"),
    ("\\.netrc", "Netrc Credentials"),
    ("\\.git-credentials", "Git Credentials Store"),
    ("\\windows\\system32\\config\\sam", "Windows SAM Registry Hive"),
    ("\\windows\\system32\\config\\security", "Windows SECURITY Hive"),
    ("ntds.dit", "Active Directory NTDS Database"),
    ("\\user data\\default\\login data", "Browser Saved Passwords DB"),
    ("\\user data\\default\\cookies", "Browser Session Cookies DB"),
    ("\\user data\\default\\network\\cookies", "Browser Session Cookies DB"),
    ("\\user data\\default\\local state", "Browser DPAPI Master Key State"),
    ("\\user data\\default\\web data", "Browser Autofill & Card DB"),
    ("\\firefox\\profiles\\", "Firefox Credential Profile"),
    ("logins.json", "Firefox Saved Logins"),
    ("key4.db", "Browser/NSS Master Key DB"),
    ("cookies.sqlite", "Firefox Session Cookies DB"),
)

_HIGH_NAME_KEYWORDS: Tuple[Tuple[str, str], ...] = (
    (".env", "Environment Secrets File"),
    (".pem", "PEM Private Certificate/Key"),
    (".key", "Cryptographic Private Key"),
    (".pfx", "PKCS#12 Certificate Store"),
    (".p12", "PKCS#12 Key Container"),
    (".ppk", "PuTTY Private Key"),
    (".ovpn", "OpenVPN Client Profile"),
    (".rdp", "Remote Desktop Profile"),
    ("password", "Password Document/Vault"),
    ("secret", "Secrets File"),
    ("credential", "Credential File"),
    ("seedphrase", "Crypto Recovery Seed"),
    ("metamask", "MetaMask Wallet Storage"),
    ("phantom", "Phantom Wallet Storage"),
    ("exodus", "Exodus Wallet Storage"),
    ("electrum", "Electrum Wallet Storage"),
    ("privatekey", "Private Key Material"),
    ("api_key", "API Key Material"),
)

_MEDIUM_EXTENSIONS: Tuple[Tuple[str, str], ...] = (
    (".sqlite", "SQLite Database"),
    (".sqlite3", "SQLite Database"),
    (".db", "Application Database"),
    (".sql", "SQL Dump / Script"),
    (".xlsx", "Financial / Spreadsheet Doc"),
    (".docx", "Confidential Document"),
    (".pdf", "Document File"),
    (".pst", "Outlook Mail Archive"),
    (".ost", "Outlook Offline Mail Store"),
)

_LEGIT_BROWSER_EXES = frozenset({
    "chrome.exe", "msedge.exe", "brave.exe", "firefox.exe", "opera.exe", "vivaldi.exe", "waterfox.exe",
})


def _fast_basename_ext(path_str: str) -> Tuple[str, str]:
    """Fast string-only basename + extension extraction avoiding Path allocation."""
    if not path_str:
        return "", ""
    s = path_str.replace("/", "\\").rstrip("\\")
    base = s.rsplit("\\", 1)[-1]
    dot = base.rfind(".")
    ext = base[dot:].lower() if dot > 0 else ""
    return base.lower(), ext


def classify_file_sensitivity(
    file_path: str,
    watch_paths: Iterable[str] = (),
    *,
    process_name: str = "",
) -> Tuple[str, str]:
    """
    Classifies a file path without reading file contents.
    Returns (sensitivity_level, category):
      sensitivity_level in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'IGNORE').
    """
    raw = str(file_path or "").strip()
    if not raw:
        return "IGNORE", ""

    norm = raw.replace("/", "\\").lower()
    base, ext = _fast_basename_ext(norm)

    # Check user-defined Confidential Watchlist FIRST (overrides noise suppression!)
    for wp_entry in watch_paths or ():
        if isinstance(wp_entry, (tuple, list)) and len(wp_entry) >= 2:
            wp, wp_sev = wp_entry[0], str(wp_entry[1] or "HIGH").upper()
        else:
            wp, wp_sev = wp_entry, "HIGH"
        if wp_sev not in ("CRITICAL", "HIGH", "MEDIUM"):
            wp_sev = "HIGH"
        wp_norm = str(wp or "").strip().replace("/", "\\").lower().rstrip("\\")
        if wp_norm and (norm == wp_norm or norm.startswith(wp_norm + "\\")):
            return wp_sev, "User Confidential Watchlist"

    # Suppress noisy system DLLs & caches (except critical hive / browser credential targets)
    for seg in _NOISY_PATH_SEGMENTS:
        if seg in norm:
            return "IGNORE", ""

    # Detect multi-profile Chromium credential stores (Profile 1, Profile 2, Guest Profile, etc.)
    proc_base = ""
    if "\\user data\\" in norm:
        for cred_suffix, cred_cat in (
            ("\\login data", "Browser Saved Passwords DB"),
            ("\\network\\cookies", "Browser Session Cookies DB"),
            ("\\cookies", "Browser Session Cookies DB"),
            ("\\local state", "Browser DPAPI Master Key State"),
            ("\\web data", "Browser Autofill & Card DB"),
        ):
            if norm.endswith(cred_suffix):
                if not proc_base and process_name:
                    proc_base, _ = _fast_basename_ext(process_name)
                if proc_base in _LEGIT_BROWSER_EXES:
                    return "LOW", f"{cred_cat} (Browser Native)"
                return "CRITICAL", f"{cred_cat} (Cross-App Access!)"

    # Exception: wallet.dat / Login Data / Cookies etc. even with .dat/.db
    for pat, cat in _CRITICAL_PATH_PATTERNS:
        if pat in norm or (pat.startswith(".") and norm.endswith(pat)):
            # Legitimate browser reading its own User Data is still logged only as MEDIUM telemetry/context;
            # a NON-browser process reading browser credentials is CRITICAL exfiltration signal!
            if "browser" in cat.lower() or "firefox" in cat.lower():
                if not proc_base and process_name:
                    proc_base, _ = _fast_basename_ext(process_name)
                if proc_base in _LEGIT_BROWSER_EXES:
                    return "LOW", f"{cat} (Browser Native)"
                return "CRITICAL", f"{cat} (Cross-App Access!)"
            return "CRITICAL", cat

    # Skip generic .dll/.tmp/.ttf/.log after critical check
    if ext in _NOISY_EXTENSIONS and base not in ("wallet.dat", "cookies", "login data"):
        return "IGNORE", ""

    # High sensitivity keywords / extensions
    for kw, cat in _HIGH_NAME_KEYWORDS:
        if (
            base == kw
            or base.endswith(kw)
            or (kw.startswith(".") and (ext == kw or base.startswith(kw + ".")))
            or (not kw.startswith(".") and kw in base)
        ):
            return "HIGH", cat

    # Standard documents / databases in user folders
    in_user_space = ("\\users\\" in norm or "\\documents\\" in norm or "\\desktop\\" in norm or "\\appdata\\" in norm)
    for m_ext, m_cat in _MEDIUM_EXTENSIONS:
        if ext == m_ext and in_user_space:
            return "MEDIUM", m_cat

    return "LOW", "Standard Open Handle"


class EnterpriseAuditEngine:
    """
    Persistent Enterprise Audit Store & Exfil-DNA Correlation Engine.
    Thread-safe, WAL-backed SQLite database with low-overhead batch ingestion
    and non-blocking background file-handle sampling.
    """

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        fw_core: Any = None,
        profiles: Any = None,
        fw_logger: Any = None,
        telemetry_shield: Optional[TelemetryShieldEngine] = None,
    ):
        if data_dir is None:
            try:
                from backend.paths import get_runtime_data_dir
                data_dir = get_runtime_data_dir()
            except Exception:
                data_dir = Path.home() / ".vitorius_firewall_win"
        self.data_dir = Path(data_dir)
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass

        self.db_path = self.data_dir / "audit_enterprise.db"
        self.fw_core = fw_core
        self.profiles = profiles
        self.fw_logger = fw_logger
        self.telemetry_shield = telemetry_shield or get_telemetry_shield(
            fw_core=fw_core, profiles=profiles, fw_logger=fw_logger
        )

        self._lock = threading.RLock()
        self._running = False
        self._sampler_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()

        # Rate-limit SQLite writes for hot repeating sockets/handles
        self._ip_write_cache: Dict[str, float] = {}
        self._ip_state_cache: Dict[str, Tuple[int, str]] = {}
        self._link_write_cache: Dict[Tuple[str, str, str, int, int, str], float] = {}
        self._file_write_cache: Dict[Tuple[int, str, str], float] = {}
        self._pid_sample_ts: Dict[int, float] = {}
        self._active_pid_ips: Dict[int, Set[str]] = {}
        self._active_pid_meta: Dict[int, Tuple[str, str]] = {}  # pid -> (program, exe_path)
        self._watch_paths_cache: List[Tuple[str, str]] = []
        self._wal_configured: bool = False
        self._db_write_gen: int = 0
        self._summary_cache: Optional[Tuple[int, bool, str, int, Dict[str, Any]]] = None

        self._init_db()
        self._reload_watchlist_cache()

        # Subscribe to TelemetryShield events so all browser/wire telemetry lands in DB automatically
        try:
            self.telemetry_shield.attach_audit_sink(self.record_telemetry_event)
        except Exception:
            pass

    def reset_to_defaults(self) -> bool:
        """Wipes all recorded IPs, process bindings, file accesses, incidents, baselines, and watchlists."""
        with self._lock:
            self._ip_write_cache.clear()
            self._ip_state_cache.clear()
            self._link_write_cache.clear()
            self._file_write_cache.clear()
            self._pid_sample_ts.clear()
            self._active_pid_ips.clear()
            self._active_pid_meta.clear()
            self._watch_paths_cache.clear()
            self._db_write_gen += 1
            self._summary_cache = None
            try:
                with closing(self._connect()) as conn:
                    with conn:
                        cur = conn.cursor()
                        for tbl in (
                            "audit_ips",
                            "audit_proc_ips",
                            "audit_file_accesses",
                            "audit_incidents",
                            "audit_telemetry_events",
                            "audit_baselines",
                            "audit_watchlist",
                        ):
                            cur.execute(f"DELETE FROM {tbl}")
            except Exception as exc:
                logger.error(f"Failed resetting Enterprise Audit database: {exc}")
                return False
        self._reload_watchlist_cache()
        return True

    # ── SQLite Connection & Schema ────────────────────────────────────

    def _connect(self, timeout: float = 15.0) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=timeout, check_same_thread=False)
        try:
            if not self._wal_configured:
                conn.execute("PRAGMA journal_mode=WAL")
                self._wal_configured = True
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=10000")
        except Exception:
            pass
        return conn

    def _init_db(self) -> None:
        with self._lock:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with closing(self._connect()) as conn:
                with conn:
                    cur = conn.cursor()
                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS audit_ips (
                            ip TEXT PRIMARY KEY,
                            scope TEXT DEFAULT 'WAN',
                            first_seen REAL NOT NULL,
                            last_seen REAL NOT NULL,
                            hit_count INTEGER DEFAULT 1,
                            outbound_hits INTEGER DEFAULT 0,
                            inbound_hits INTEGER DEFAULT 0,
                            internal_hits INTEGER DEFAULT 0,
                            last_port INTEGER DEFAULT 0,
                            last_local_port INTEGER DEFAULT 0,
                            last_protocol TEXT DEFAULT 'TCP',
                            last_service TEXT DEFAULT '',
                            hostname TEXT DEFAULT '',
                            telemetry_flag INTEGER DEFAULT 0,
                            telemetry_vendor TEXT DEFAULT '',
                            telemetry_category TEXT DEFAULT '',
                            telemetry_action TEXT DEFAULT '',
                            block_state TEXT DEFAULT 'PERMITTED',
                            blocked_at REAL DEFAULT 0,
                            block_reason TEXT DEFAULT '',
                            sensitive_hits INTEGER DEFAULT 0,
                            risk_score INTEGER DEFAULT 0
                        )
                    """)
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_ips_last ON audit_ips(last_seen DESC)")
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_audit_ips_tel ON audit_ips(telemetry_flag)")

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS audit_proc_ips (
                            ip TEXT NOT NULL,
                            exe_key TEXT NOT NULL,
                            process_name TEXT NOT NULL,
                            direction TEXT NOT NULL,
                            local_port INTEGER DEFAULT 0,
                            remote_port INTEGER DEFAULT 0,
                            protocol TEXT DEFAULT 'TCP',
                            pid_last INTEGER DEFAULT 0,
                            exe_path TEXT DEFAULT '',
                            parent_name TEXT DEFAULT '',
                            service TEXT DEFAULT '',
                            first_seen REAL NOT NULL,
                            last_seen REAL NOT NULL,
                            hit_count INTEGER DEFAULT 1,
                            telemetry_tag TEXT DEFAULT '',
                            trust_status TEXT DEFAULT 'Unknown',
                            sensitive_flag INTEGER DEFAULT 0,
                            PRIMARY KEY (ip, exe_key, process_name, direction, local_port, remote_port, protocol)
                        )
                    """)
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_proc_ips_ip ON audit_proc_ips(ip)")
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_proc_ips_proc ON audit_proc_ips(process_name)")

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS audit_file_accesses (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            pid INTEGER DEFAULT 0,
                            process_name TEXT NOT NULL,
                            exe_path TEXT DEFAULT '',
                            file_path TEXT NOT NULL,
                            file_category TEXT NOT NULL,
                            sensitivity_level TEXT NOT NULL,
                            access_source TEXT DEFAULT 'open_handle',
                            remote_ips_json TEXT DEFAULT '[]',
                            first_seen REAL NOT NULL,
                            last_seen REAL NOT NULL,
                            hit_count INTEGER DEFAULT 1,
                            details TEXT DEFAULT ''
                        )
                    """)
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_files_last ON audit_file_accesses(last_seen DESC)")
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_files_sev ON audit_file_accesses(sensitivity_level)")
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_files_proc ON audit_file_accesses(process_name)")
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_files_pid_proc_path ON audit_file_accesses(pid, process_name, file_path)")

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS audit_incidents (
                            incident_key TEXT PRIMARY KEY,
                            first_seen REAL NOT NULL,
                            last_seen REAL NOT NULL,
                            incident_type TEXT NOT NULL,
                            severity TEXT NOT NULL,
                            risk_score INTEGER DEFAULT 50,
                            pid INTEGER DEFAULT 0,
                            process_name TEXT DEFAULT '',
                            exe_path TEXT DEFAULT '',
                            remote_ip TEXT DEFAULT '',
                            file_path TEXT DEFAULT '',
                            telemetry_vendor TEXT DEFAULT '',
                            summary TEXT NOT NULL,
                            status TEXT DEFAULT 'OPEN',
                            details_json TEXT DEFAULT '{}'
                        )
                    """)
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_inc_last ON audit_incidents(last_seen DESC)")

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS audit_telemetry_events (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp REAL NOT NULL,
                            ip TEXT DEFAULT '',
                            hostname TEXT DEFAULT '',
                            process_name TEXT DEFAULT '',
                            pid INTEGER DEFAULT 0,
                            port INTEGER DEFAULT 0,
                            category TEXT NOT NULL,
                            vendor TEXT NOT NULL,
                            action TEXT NOT NULL,
                            matched_by TEXT DEFAULT '',
                            details TEXT DEFAULT '',
                            severity TEXT DEFAULT 'medium'
                        )
                    """)
                    cur.execute("CREATE INDEX IF NOT EXISTS idx_tel_ev_ts ON audit_telemetry_events(timestamp DESC)")

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS audit_baselines (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT NOT NULL,
                            created_at REAL NOT NULL,
                            created_at_str TEXT NOT NULL,
                            snapshot_hash TEXT NOT NULL,
                            payload_json TEXT NOT NULL
                        )
                    """)

                    cur.execute("""
                        CREATE TABLE IF NOT EXISTS audit_watchlist (
                            path TEXT PRIMARY KEY,
                            label TEXT DEFAULT '',
                            sensitivity TEXT DEFAULT 'HIGH',
                            added_at REAL NOT NULL
                        )
                    """)

    # ── Watchlist Management ──────────────────────────────────────────

    def _reload_watchlist_cache(self) -> None:
        with self._lock:
            paths: List[Tuple[str, str]] = []
            seen: Set[str] = set()
            try:
                with closing(self._connect()) as conn:
                    rows = conn.execute(
                        "SELECT path, sensitivity FROM audit_watchlist ORDER BY added_at DESC"
                    ).fetchall()
                    for r in rows:
                        p = str(r[0] or "").strip()
                        if p and p.lower() not in seen:
                            sev = str(r[1] or "HIGH").upper()
                            if sev not in ("CRITICAL", "HIGH", "MEDIUM"):
                                sev = "HIGH"
                            paths.append((p, sev))
                            seen.add(p.lower())
            except Exception:
                pass
            if self.profiles and hasattr(self.profiles, "get_setting"):
                for wp in (self.profiles.get_setting("audit_sensitive_watch_paths", []) or []):
                    s = str(wp or "").strip()
                    if s and s.lower() not in seen:
                        paths.append((s, "HIGH"))
                        seen.add(s.lower())
            self._watch_paths_cache = paths

    def add_watch_path(self, path: str, label: str = "", sensitivity: str = "HIGH") -> bool:
        clean = str(path or "").strip()
        if not clean:
            return False
        sev = str(sensitivity or "HIGH").upper()
        if sev not in ("CRITICAL", "HIGH", "MEDIUM"):
            sev = "HIGH"
        with self._lock:
            with closing(self._connect()) as conn:
                with conn:
                    conn.execute(
                        "INSERT OR REPLACE INTO audit_watchlist (path, label, sensitivity, added_at) VALUES (?, ?, ?, ?)",
                        (clean, label or Path(clean).name or clean, sev, time.time()),
                    )
            self._reload_watchlist_cache()
        return True

    def remove_watch_path(self, path: str) -> bool:
        clean = str(path or "").strip()
        with self._lock:
            with closing(self._connect()) as conn:
                with conn:
                    cur = conn.execute("DELETE FROM audit_watchlist WHERE path = ?", (clean,))
            self._reload_watchlist_cache()
            return cur.rowcount > 0

    def get_watch_paths(self) -> List[Dict[str, Any]]:
        with self._lock:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    "SELECT path, label, sensitivity, added_at FROM audit_watchlist ORDER BY added_at DESC"
                ).fetchall()
        return [
            {"path": r[0], "label": r[1], "sensitivity": r[2], "added_at": r[3]}
            for r in rows
        ]

    # ── Ingestion: Connections & Firewall Actions ─────────────────────

    def record_connection_batch(self, connections: Iterable[Any], *, now: Optional[float] = None) -> int:
        """
        Records a batch of live connection dicts or ConnectionInfo objects into Audit Enterprise DB.
        Uses smart per-entity cadence throttling while updating live active PID maps immediately.
        """
        if self.profiles and hasattr(self.profiles, "get_setting"):
            if not self.profiles.get_setting("audit_enterprise_enabled", True):
                return 0

        ts = float(now if now is not None else time.time())
        new_pid_ips: Dict[int, Set[str]] = {}
        new_pid_meta: Dict[int, Tuple[str, str]] = {}

        ip_rows: List[tuple] = []
        link_rows: List[tuple] = []

        for conn in connections:
            if isinstance(conn, dict):
                r_ip = conn.get("remote_addr") or conn.get("remote_ip") or ""
                r_port = int(conn.get("remote_port") or 0)
                l_port = int(conn.get("local_port") or 0)
                proto = str(conn.get("protocol") or "TCP").upper()
                prog = str(conn.get("program") or "System").strip() or "System"
                exe = str(conn.get("exe_path") or "").strip()
                pid = int(conn.get("pid") or 0)
                direction = str(conn.get("direction") or "OUTBOUND").upper()
                state = str(conn.get("status") or conn.get("state") or "")
                hostname = str(conn.get("hostname") or "")
                is_blk_hint = bool(conn.get("is_blocked", False))
            else:
                r_ip = getattr(conn, "remote_addr", "") or getattr(conn, "remote_ip", "") or ""
                r_port = int(getattr(conn, "remote_port", 0) or 0)
                l_port = int(getattr(conn, "local_port", 0) or 0)
                proto = str(getattr(conn, "protocol", "TCP") or "TCP").upper()
                prog = str(getattr(conn, "program", "System") or "System").strip() or "System"
                exe = str(getattr(conn, "exe_path", "") or "").strip()
                pid = int(getattr(conn, "pid", 0) or 0)
                direction = str(getattr(conn, "direction", "OUTBOUND") or "OUTBOUND").upper()
                state = str(getattr(conn, "status", "") or getattr(conn, "state", "") or "")
                hostname = str(getattr(conn, "hostname", "") or "")
                is_blk_hint = bool(getattr(conn, "is_blocked", False))

            norm_ip = normalize_history_ip(r_ip)
            if not norm_ip:
                continue

            scope = classify_ip_scope(norm_ip)
            svc = resolve_service_name(protocol=proto, local_port=l_port, remote_port=r_port, direction=direction)
            eff_host = hostname or self.telemetry_shield.get_observed_hostname(norm_ip)

            if pid > 4:
                new_pid_ips.setdefault(pid, set()).add(norm_ip)
                if prog or exe:
                    new_pid_meta[pid] = (prog, exe)

            is_blk = is_blk_hint or bool(
                self.fw_core and hasattr(self.fw_core, "is_ip_blocked") and self.fw_core.is_ip_blocked(norm_ip)
            )
            verdict = self.telemetry_shield.classify_connection(
                ip=norm_ip,
                port=r_port or l_port,
                protocol=proto,
                program=prog,
                exe_path=exe,
                hostname=eff_host,
                is_blocked=is_blk,
            )
            if verdict.is_telemetry:
                self.telemetry_shield.record_telemetry_event(
                    ip=norm_ip,
                    hostname=eff_host or verdict.matched_indicator,
                    process_name=prog,
                    pid=pid,
                    port=r_port or l_port,
                    verdict=verdict,
                )

            out_inc = 1 if direction == "OUTBOUND" else 0
            in_inc = 1 if direction == "INBOUND" else 0
            int_inc = 1 if direction == "INTERNAL" else 0

            tel_flag = 1 if verdict.is_telemetry else 0
            block_state = (
                "BLOCKED_TELEMETRY" if (is_blk and tel_flag)
                else ("BLOCKED_FW" if is_blk else "PERMITTED")
            )
            risk = max(verdict.risk_score if tel_flag else 0, 20 if scope == "WAN" and in_inc else 5)

            last_ip_w = self._ip_write_cache.get(norm_ip, 0.0)
            state_key = (tel_flag, block_state)
            state_changed = self._ip_state_cache.get(norm_ip) != state_key
            ip_interval = 4.0 if (tel_flag or is_blk) else 10.0
            if (ts - last_ip_w) >= ip_interval or state_changed:
                self._ip_write_cache[norm_ip] = ts
                self._ip_state_cache[norm_ip] = state_key
                ip_rows.append((
                    norm_ip, scope, ts, ts, 1, out_inc, in_inc, int_inc,
                    r_port, l_port, proto, svc, eff_host,
                    tel_flag, verdict.vendor, verdict.category, verdict.action,
                    block_state, risk,
                ))

            exe_key = exe.lower() if exe else prog.lower()
            link_key = (norm_ip, exe_key, direction, l_port, r_port, proto)
            last_lk_w = self._link_write_cache.get(link_key, 0.0)
            if (ts - last_lk_w) >= 12.0:
                self._link_write_cache[link_key] = ts
                tel_tag = f"{verdict.vendor} ({verdict.action})" if tel_flag else ""
                trust_st = self._quick_trust_status(exe)
                link_rows.append((
                    norm_ip, exe_key, prog, direction, l_port, r_port, proto,
                    pid, exe, "", svc, ts, ts, 1, tel_tag, trust_st,
                ))

        if len(self._ip_write_cache) > 4096:
            cutoff = ts - 300.0
            self._ip_write_cache = {k: v for k, v in self._ip_write_cache.items() if v >= cutoff}
            self._ip_state_cache = {k: v for k, v in self._ip_state_cache.items() if k in self._ip_write_cache}
        if len(self._link_write_cache) > 8192:
            cutoff = ts - 300.0
            self._link_write_cache = {k: v for k, v in self._link_write_cache.items() if v >= cutoff}
        if len(self._file_write_cache) > 4096:
            cutoff = ts - 300.0
            self._file_write_cache = {k: v for k, v in self._file_write_cache.items() if v >= cutoff}

        with self._lock:
            self._active_pid_ips = new_pid_ips
            self._active_pid_meta = new_pid_meta
            if not ip_rows and not link_rows:
                return 0
            self._db_write_gen += 1
            self._summary_cache = None
            with closing(self._connect()) as conn:
                with conn:
                    cur = conn.cursor()
                    if ip_rows:
                        cur.executemany("""
                            INSERT INTO audit_ips (
                                ip, scope, first_seen, last_seen, hit_count,
                                outbound_hits, inbound_hits, internal_hits,
                                last_port, last_local_port, last_protocol, last_service, hostname,
                                telemetry_flag, telemetry_vendor, telemetry_category, telemetry_action,
                                block_state, risk_score
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(ip) DO UPDATE SET
                                last_seen = MAX(audit_ips.last_seen, excluded.last_seen),
                                hit_count = audit_ips.hit_count + 1,
                                outbound_hits = audit_ips.outbound_hits + excluded.outbound_hits,
                                inbound_hits = audit_ips.inbound_hits + excluded.inbound_hits,
                                internal_hits = audit_ips.internal_hits + excluded.internal_hits,
                                last_port = CASE WHEN excluded.last_port > 0 THEN excluded.last_port ELSE audit_ips.last_port END,
                                last_local_port = CASE WHEN excluded.last_local_port > 0 THEN excluded.last_local_port ELSE audit_ips.last_local_port END,
                                last_protocol = excluded.last_protocol,
                                last_service = CASE WHEN excluded.last_service != '' THEN excluded.last_service ELSE audit_ips.last_service END,
                                hostname = CASE WHEN excluded.hostname != '' THEN excluded.hostname ELSE audit_ips.hostname END,
                                telemetry_flag = MAX(audit_ips.telemetry_flag, excluded.telemetry_flag),
                                telemetry_vendor = CASE WHEN excluded.telemetry_vendor != '' THEN excluded.telemetry_vendor ELSE audit_ips.telemetry_vendor END,
                                telemetry_category = CASE WHEN excluded.telemetry_category != '' THEN excluded.telemetry_category ELSE audit_ips.telemetry_category END,
                                telemetry_action = CASE WHEN excluded.telemetry_action != '' THEN excluded.telemetry_action ELSE audit_ips.telemetry_action END,
                                block_state = CASE WHEN excluded.block_state != 'PERMITTED' THEN excluded.block_state ELSE audit_ips.block_state END,
                                risk_score = MAX(audit_ips.risk_score, excluded.risk_score)
                        """, ip_rows)
                    if link_rows:
                        cur.executemany("""
                            INSERT INTO audit_proc_ips (
                                ip, exe_key, process_name, direction, local_port, remote_port, protocol,
                                pid_last, exe_path, parent_name, service,
                                first_seen, last_seen, hit_count, telemetry_tag, trust_status
                            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            ON CONFLICT(ip, exe_key, process_name, direction, local_port, remote_port, protocol) DO UPDATE SET
                                pid_last = CASE WHEN excluded.pid_last > 0 THEN excluded.pid_last ELSE audit_proc_ips.pid_last END,
                                exe_path = CASE WHEN excluded.exe_path != '' THEN excluded.exe_path ELSE audit_proc_ips.exe_path END,
                                service = CASE WHEN excluded.service != '' THEN excluded.service ELSE audit_proc_ips.service END,
                                last_seen = MAX(audit_proc_ips.last_seen, excluded.last_seen),
                                hit_count = audit_proc_ips.hit_count + 1,
                                telemetry_tag = CASE WHEN excluded.telemetry_tag != '' THEN excluded.telemetry_tag ELSE audit_proc_ips.telemetry_tag END
                        """, link_rows)
        return len(ip_rows)

    def mark_ip_blocked(self, raw_ip: str, blocked: bool, reason: str = "") -> None:
        norm_ip = normalize_history_ip(raw_ip)
        if not norm_ip:
            return
        now = time.time()
        tel_block = bool(reason and "telemetry" in reason.lower())
        state = ("BLOCKED_TELEMETRY" if tel_block else "BLOCKED_FW") if blocked else "UNBLOCKED"
        with self._lock:
            self._ip_write_cache.pop(norm_ip, None)
            self._ip_state_cache.pop(norm_ip, None)
            self._db_write_gen += 1
            self._summary_cache = None
            with closing(self._connect()) as conn:
                with conn:
                    conn.execute("""
                        INSERT INTO audit_ips (
                            ip, scope, first_seen, last_seen, hit_count, block_state, blocked_at, block_reason,
                            telemetry_flag, telemetry_vendor, telemetry_action
                        ) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(ip) DO UPDATE SET
                            block_state = excluded.block_state,
                            blocked_at = CASE WHEN ? THEN ? ELSE audit_ips.blocked_at END,
                            block_reason = CASE WHEN excluded.block_reason != '' THEN excluded.block_reason ELSE audit_ips.block_reason END,
                            telemetry_flag = MAX(audit_ips.telemetry_flag, excluded.telemetry_flag),
                            telemetry_action = CASE WHEN excluded.telemetry_action != '' THEN excluded.telemetry_action ELSE audit_ips.telemetry_action END
                    """, (
                        norm_ip, classify_ip_scope(norm_ip), now, now, state,
                        now if blocked else 0.0, reason,
                        1 if tel_block else 0,
                        reason if tel_block else "",
                        "BLOCKED" if (blocked and tel_block) else ("EXPOSED" if (not blocked and tel_block) else ""),
                        1 if blocked else 0, now,
                    ))

    def record_telemetry_event(self, ev: Any) -> None:
        """Persists a TelemetryEventRecord into SQLite telemetry ledger & raises EXPOSED incident if needed."""
        ts = float(getattr(ev, "timestamp", time.time()) or time.time())
        ip = str(getattr(ev, "ip", "") or "")
        hostname = str(getattr(ev, "hostname", "") or "")
        proc = str(getattr(ev, "process_name", "System") or "System")
        pid = int(getattr(ev, "pid", 0) or 0)
        port = int(getattr(ev, "port", 0) or 0)
        category = str(getattr(ev, "category", "telemetry") or "telemetry")
        vendor = str(getattr(ev, "vendor", "Telemetry") or "Telemetry")
        action = str(getattr(ev, "action", "EXPOSED") or "EXPOSED")
        matched_by = str(getattr(ev, "matched_by", "") or "")
        details = str(getattr(ev, "details", "") or "")
        severity = str(getattr(ev, "severity", "medium") or "medium")

        with self._lock:
            self._db_write_gen += 1
            self._summary_cache = None
            with closing(self._connect()) as conn:
                with conn:
                    conn.execute("""
                        INSERT INTO audit_telemetry_events
                        (timestamp, ip, hostname, process_name, pid, port, category, vendor, action, matched_by, details, severity)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (ts, ip, hostname, proc, pid, port, category, vendor, action, matched_by, details, severity))

                    if action == "EXPOSED" and (ip or hostname):
                        inc_key = f"tel_exposed:{ip or hostname}:{proc.lower()}"
                        conn.execute("""
                            INSERT INTO audit_incidents (
                                incident_key, first_seen, last_seen, incident_type, severity, risk_score,
                                pid, process_name, remote_ip, telemetry_vendor, summary, status, details_json
                            ) VALUES (?, ?, ?, 'TELEMETRY_EXPOSED', ?, 62, ?, ?, ?, ?, ?, 'OPEN', ?)
                            ON CONFLICT(incident_key) DO UPDATE SET
                                last_seen = excluded.last_seen,
                                status = CASE WHEN audit_incidents.status IN ('ACKNOWLEDGED', 'CONTAINED', 'RESOLVED') THEN audit_incidents.status ELSE 'OPEN' END,
                                summary = excluded.summary
                        """, (
                            inc_key, ts, ts, severity, pid, proc, ip, vendor,
                            f"Telemetry leak exposed ({vendor}) via {proc}: {hostname or ip}",
                            json.dumps({"hostname": hostname, "category": category, "port": port}),
                        ))

    def record_external_incident(
        self,
        *,
        incident_key: str,
        incident_type: str,
        severity: str = "high",
        risk_score: int = 80,
        pid: int = 0,
        process_name: str = "",
        exe_path: str = "",
        remote_ip: str = "",
        file_path: str = "",
        telemetry_vendor: str = "",
        summary: str = "",
        details: Optional[Dict[str, Any]] = None,
        now: Optional[float] = None,
    ) -> None:
        """Records a correlated security incident from EmailShield, BrowserShield, or peer engines."""
        if not incident_key or not incident_type or not summary:
            return
        ts = float(now if now is not None else time.time())
        sev_clean = str(severity or "high").lower()
        score_clean = max(0, min(100, int(risk_score or 80)))
        with self._lock:
            self._db_write_gen += 1
            self._summary_cache = None
            with closing(self._connect()) as conn:
                with conn:
                    conn.execute("""
                        INSERT INTO audit_incidents (
                            incident_key, first_seen, last_seen, incident_type, severity, risk_score,
                            pid, process_name, exe_path, remote_ip, file_path, telemetry_vendor,
                            summary, status, details_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
                        ON CONFLICT(incident_key) DO UPDATE SET
                            last_seen = excluded.last_seen,
                            severity = excluded.severity,
                            risk_score = MAX(audit_incidents.risk_score, excluded.risk_score),
                            summary = excluded.summary,
                            details_json = excluded.details_json,
                            status = CASE
                                WHEN audit_incidents.status IN ('ACKNOWLEDGED', 'CONTAINED', 'RESOLVED')
                                THEN audit_incidents.status ELSE 'OPEN'
                            END
                    """, (
                        str(incident_key)[:240], ts, ts, str(incident_type)[:64], sev_clean, score_clean,
                        int(pid or 0), str(process_name or "")[:120], str(exe_path or "")[:260],
                        str(remote_ip or "")[:80], str(file_path or "")[:360],
                        str(telemetry_vendor or "")[:80], str(summary)[:500],
                        json.dumps(details or {}, default=str)[:4000],
                    ))

    # ── Sensitive File Access Tracking & Exfil-DNA Correlation ────────

    def record_file_access(
        self,
        *,
        pid: int,
        process_name: str,
        file_path: str,
        exe_path: str = "",
        access_source: str = "open_handle",
        remote_ips: Optional[List[str]] = None,
        details: str = "",
        force_sensitivity: Optional[str] = None,
        force_category: Optional[str] = None,
        now: Optional[float] = None,
        conn: Optional[sqlite3.Connection] = None,
    ) -> Optional[Dict[str, Any]]:
        """
        Records a process accessing a file, classifies its sensitivity, links active IPs,
        and runs the Exfil-DNA Toxic-Combo Causality detector.
        """
        ts = float(now if now is not None else time.time())
        with self._lock:
            watch_paths = list(self._watch_paths_cache)
            known_ips = set(remote_ips or []) | set(self._active_pid_ips.get(int(pid or 0), set()))

        if force_sensitivity and force_category:
            sev, cat = force_sensitivity.upper(), force_category
        else:
            sev, cat = classify_file_sensitivity(file_path, watch_paths, process_name=process_name)
        if sev == "IGNORE":
            return None

        # Dedup rapid re-logging of identical open file handles within 30s
        # (never suppress CRITICAL hits, forced classifications, or security trigger sources)
        dedup_k = (int(pid or 0), str(process_name or "").lower(), str(file_path))
        high_priority_source = access_source in ("honeytoken", "chronovault", "aegismind") or bool(force_sensitivity)
        with self._lock:
            last_fw = self._file_write_cache.get(dedup_k, 0.0)
            is_repeat = (ts - last_fw) < 30.0 and sev != "CRITICAL" and not high_priority_source
            if is_repeat:
                return None
            self._file_write_cache[dedup_k] = ts

            ips_list = sorted(ip for ip in known_ips if ip)
            ips_json = json.dumps(ips_list)

            def _write_ops(c: sqlite3.Connection) -> None:
                row = c.execute(
                    "SELECT id FROM audit_file_accesses WHERE pid = ? AND process_name = ? AND file_path = ? ORDER BY id DESC LIMIT 1",
                    (int(pid or 0), process_name, file_path),
                ).fetchone()
                if row:
                    c.execute("""
                        UPDATE audit_file_accesses
                        SET last_seen = ?, hit_count = hit_count + 1, remote_ips_json = ?, details = ?,
                            sensitivity_level = ?, file_category = ?
                        WHERE id = ?
                    """, (ts, ips_json, details, sev, cat, row[0]))
                else:
                    c.execute("""
                        INSERT INTO audit_file_accesses (
                            pid, process_name, exe_path, file_path, file_category,
                            sensitivity_level, access_source, remote_ips_json, first_seen, last_seen, hit_count, details
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
                    """, (
                        int(pid or 0), process_name, exe_path, file_path, cat,
                        sev, access_source, ips_json, ts, ts, details,
                    ))

                if sev in ("CRITICAL", "HIGH") and ips_list:
                    for rip in ips_list:
                        c.execute(
                            "UPDATE audit_ips SET sensitive_hits = sensitive_hits + 1, risk_score = MAX(risk_score, ?) WHERE ip = ?",
                            (92 if sev == "CRITICAL" else 76, rip),
                        )
                        c.execute(
                            "UPDATE audit_proc_ips SET sensitive_flag = 1 WHERE ip = ? AND (pid_last = ? OR lower(process_name) = lower(?))",
                            (rip, int(pid or 0), process_name),
                        )

                # Exfil-DNA Toxic-Combo Evaluation: Sensitive File + Non-Loopback Network Socket
                net_ips = [ip for ip in ips_list if classify_ip_scope(ip) not in ("LOOPBACK", "UNKNOWN", "TIMEOUT")]
                if sev in ("CRITICAL", "HIGH") and (net_ips or access_source in ("honeytoken", "chronovault", "aegismind")):
                    self._upsert_toxic_combo_locked(
                        conn=c,
                        ts=ts,
                        pid=int(pid or 0),
                        process_name=process_name,
                        exe_path=exe_path,
                        file_path=file_path,
                        file_category=cat,
                        sensitivity=sev,
                        wan_ips=net_ips,
                        access_source=access_source,
                    )

            if conn is not None:
                _write_ops(conn)
            else:
                with closing(self._connect()) as local_conn:
                    with local_conn:
                        _write_ops(local_conn)
            self._db_write_gen += 1
            self._summary_cache = None

        return {
            "pid": int(pid or 0),
            "process_name": process_name,
            "file_path": file_path,
            "file_category": cat,
            "sensitivity_level": sev,
            "remote_ips": ips_list,
        }

    def _upsert_toxic_combo_locked(
        self,
        *,
        conn: sqlite3.Connection,
        ts: float,
        pid: int,
        process_name: str,
        exe_path: str,
        file_path: str,
        file_category: str,
        sensitivity: str,
        wan_ips: List[str],
        access_source: str,
    ) -> None:
        trust = self._quick_trust_status(exe_path)
        primary_ip = wan_ips[0] if wan_ips else ""
        base_score = 88 if sensitivity == "CRITICAL" else 74
        if trust in ("Unsigned", "StagingPath"):
            base_score = min(100, base_score + 10)
        if access_source in ("honeytoken", "chronovault", "aegismind"):
            base_score = 98
        sev = "critical" if base_score >= 85 else "high"
        inc_type = (
            "AEGISMIND_INTRUSION" if access_source == "aegismind" else (
                "CANARY_TRIP" if access_source == "honeytoken" else (
                    "CHRONOVAULT_ROLLBACK" if access_source == "chronovault" else "EXFIL_TOXIC_COMBO"
                )
            )
        )
        inc_key = f"{inc_type}:{process_name.lower()}:{Path(file_path).name.lower()}:{primary_ip}"
        ip_desc = f" -> WAN {','.join(wan_ips[:3])}" if wan_ips else ""
        summary = (
            f"Exfil-DNA Alert: {process_name} (PID {pid}, {trust}) touched "
            f"[{sensitivity} {file_category}] '{Path(file_path).name}'{ip_desc}"
        )
        conn.execute("""
            INSERT INTO audit_incidents (
                incident_key, first_seen, last_seen, incident_type, severity, risk_score,
                pid, process_name, exe_path, remote_ip, file_path, summary, status, details_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'OPEN', ?)
            ON CONFLICT(incident_key) DO UPDATE SET
                last_seen = excluded.last_seen,
                risk_score = MAX(audit_incidents.risk_score, excluded.risk_score),
                remote_ip = CASE WHEN excluded.remote_ip != '' THEN excluded.remote_ip ELSE audit_incidents.remote_ip END,
                summary = excluded.summary
        """, (
            inc_key, ts, ts, inc_type, sev, base_score,
            pid, process_name, exe_path, primary_ip, file_path, summary,
            json.dumps({"wan_ips": wan_ips, "file_category": file_category, "trust": trust, "source": access_source}),
        ))

    def sample_active_process_files(self, max_pids: int = 8) -> int:
        """
        Safely samples open file handles on currently network-active PIDs.
        Throttled per-PID so it never degrades system performance or locks UI.
        """
        if not HAS_PSUTIL:
            return 0
        if self.profiles and hasattr(self.profiles, "get_setting"):
            if not self.profiles.get_setting("audit_enterprise_enabled", True):
                return 0
            if not self.profiles.get_setting("audit_sample_open_files", True):
                return 0

        from backend.network_safeguards import (
            is_gaming_or_anticheat_process,
            is_gaming_profile_active,
        )

        if is_gaming_profile_active(getattr(self, "profiles", None)):
            return 0

        now = time.time()
        self_pid = os.getpid()
        with self._lock:
            if len(self._pid_sample_ts) > 512:
                active_keys = set(self._active_pid_ips.keys())
                self._pid_sample_ts = {
                    p: ts for p, ts in self._pid_sample_ts.items()
                    if p in active_keys or (now - ts) < 60.0
                }
            candidates = [
                (pid, self._active_pid_meta.get(pid, ("", "")), list(ips))
                for pid, ips in self._active_pid_ips.items()
                if pid > 4 and pid != self_pid and (now - self._pid_sample_ts.get(pid, 0.0)) >= 15.0
            ]

        candidates = [
            (pid, (prog, exe), ips)
            for pid, (prog, exe), ips in candidates
            if not is_gaming_or_anticheat_process(prog, exe)
        ]
        candidates.sort(key=lambda item: -len(item[2]))
        pending_writes: List[Tuple[int, str, str, str, List[str]]] = []
        for pid, (prog, exe), ips in candidates[:max_pids]:
            with self._lock:
                self._pid_sample_ts[pid] = now
            try:
                proc = psutil.Process(pid)
                pname = prog or proc.name()
                p_exe = exe
                if not p_exe:
                    try:
                        p_exe = proc.exe() or ""
                    except Exception:
                        p_exe = ""
                open_files = proc.open_files()
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue
            except Exception:
                continue

            for f_obj in open_files[:80]:
                fpath = getattr(f_obj, "path", "") or ""
                if fpath:
                    pending_writes.append((pid, pname, p_exe, fpath, ips))

        sampled_events = 0
        if pending_writes:
            with self._lock:
                with closing(self._connect()) as conn:
                    with conn:
                        for pid, pname, p_exe, fpath, ips in pending_writes:
                            res = self.record_file_access(
                                pid=pid,
                                process_name=pname,
                                exe_path=p_exe,
                                file_path=fpath,
                                access_source="open_handle",
                                remote_ips=ips,
                                now=now,
                                conn=conn,
                            )
                            if res and res["sensitivity_level"] in ("CRITICAL", "HIGH", "MEDIUM"):
                                sampled_events += 1
        return sampled_events

    def inspect_pid_open_files(self, pid: int) -> List[Dict[str, Any]]:
        """On-demand inspection of all currently open files of a specific PID with sensitivity tags."""
        if not HAS_PSUTIL or int(pid or 0) <= 4:
            return []
        out: List[Dict[str, Any]] = []
        with self._lock:
            watch_paths = list(self._watch_paths_cache)
            ips = sorted(self._active_pid_ips.get(int(pid), set()))
        try:
            proc = psutil.Process(int(pid))
            pname = proc.name()
            p_exe = ""
            try:
                p_exe = proc.exe() or ""
            except Exception:
                pass
            for f_obj in proc.open_files():
                fpath = getattr(f_obj, "path", "") or ""
                sev, cat = classify_file_sensitivity(fpath, watch_paths, process_name=pname)
                if sev == "IGNORE":
                    sev, cat = "LOW", "System / Library File"
                out.append({
                    "pid": int(pid),
                    "process_name": pname,
                    "exe_path": p_exe,
                    "file_path": fpath,
                    "sensitivity_level": sev,
                    "file_category": cat,
                    "remote_ips": ips,
                })
        except Exception:
            pass
        sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        out.sort(key=lambda r: (sev_order.get(r["sensitivity_level"], 9), r["file_path"]))
        return out

    def start_background_sampler(self, interval_sec: float = 4.0) -> None:
        with self._lock:
            if self._running:
                return
            self._running = True
            self._stop_event.clear()

        def _loop():
            while not self._stop_event.wait(max(2.0, float(interval_sec))):
                try:
                    self.sample_active_process_files(max_pids=8)
                except Exception as exc:
                    logger.debug(f"Audit background sampler notice: {exc}")

        self._sampler_thread = threading.Thread(target=_loop, daemon=True, name="audit-enterprise-sampler")
        self._sampler_thread.start()

    def stop(self) -> None:
        with self._lock:
            self._running = False
            t = self._sampler_thread
            self._sampler_thread = None
        self._stop_event.set()
        if t:
            try:
                t.join(timeout=2.0)
            except Exception:
                pass

    # ── Novel Feature: Enterprise Baseline & Drift Diff ───────────────

    def _collect_current_baseline_sets_locked(self, conn: sqlite3.Connection) -> Dict[str, Any]:
        ips = sorted({r[0] for r in conn.execute("SELECT ip FROM audit_ips").fetchall() if r[0]})
        procs = sorted({
            f"{r[0]}|{r[1]}"
            for r in conn.execute("SELECT DISTINCT lower(process_name), lower(exe_path) FROM audit_proc_ips").fetchall()
            if r[0]
        })
        proc_ips = sorted({
            f"{r[0]}->{r[1]}"
            for r in conn.execute("SELECT DISTINCT lower(process_name), ip FROM audit_proc_ips").fetchall()
            if r[0] and r[1]
        })
        sens_files = sorted({
            f"{r[0]}|{r[1]}"
            for r in conn.execute(
                "SELECT DISTINCT lower(process_name), lower(file_path) FROM audit_file_accesses WHERE sensitivity_level IN ('CRITICAL','HIGH')"
            ).fetchall()
            if r[0] and r[1]
        })
        tel_vendors = sorted({
            r[0]
            for r in conn.execute("SELECT DISTINCT vendor FROM audit_telemetry_events").fetchall()
            if r[0]
        })
        return {
            "ips": ips,
            "processes": procs,
            "proc_ips": proc_ips,
            "sensitive_files": sens_files,
            "telemetry_vendors": tel_vendors,
        }

    def capture_baseline(self, name: str = "Known-Good Enterprise Snapshot") -> Dict[str, Any]:
        ts = time.time()
        ts_str = local_now_iso(timespec="seconds")
        with self._lock:
            with closing(self._connect()) as conn:
                sets = self._collect_current_baseline_sets_locked(conn)
                payload_str = json.dumps(sets, sort_keys=True)
                snap_hash = hashlib.sha256(payload_str.encode("utf-8")).hexdigest()
                with conn:
                    cur = conn.execute(
                        "INSERT INTO audit_baselines (name, created_at, created_at_str, snapshot_hash, payload_json) VALUES (?, ?, ?, ?, ?)",
                        (name or "Snapshot", ts, ts_str, snap_hash, payload_str),
                    )
                    bid = int(cur.lastrowid or 0)
        return {
            "id": bid,
            "name": name,
            "created_at": ts,
            "created_at_str": ts_str,
            "snapshot_hash": snap_hash,
            "counts": {k: len(v) for k, v in sets.items()},
        }

    def list_baselines(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._lock:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    "SELECT id, name, created_at, created_at_str, snapshot_hash, payload_json FROM audit_baselines ORDER BY id DESC LIMIT ?",
                    (int(limit),),
                ).fetchall()
        out: List[Dict[str, Any]] = []
        for r in rows:
            try:
                p = json.loads(r[5] or "{}")
            except Exception:
                p = {}
            out.append({
                "id": r[0],
                "name": r[1],
                "created_at": r[2],
                "created_at_str": r[3],
                "snapshot_hash": r[4],
                "counts": {k: len(v) for k, v in p.items() if isinstance(v, list)},
            })
        return out

    def compute_baseline_drift(self, baseline_id: Optional[int] = None) -> Dict[str, Any]:
        with self._lock:
            with closing(self._connect()) as conn:
                if baseline_id:
                    row = conn.execute(
                        "SELECT id, name, created_at_str, snapshot_hash, payload_json FROM audit_baselines WHERE id = ?",
                        (int(baseline_id),),
                    ).fetchone()
                else:
                    row = conn.execute(
                        "SELECT id, name, created_at_str, snapshot_hash, payload_json FROM audit_baselines ORDER BY id DESC LIMIT 1"
                    ).fetchone()
                if not row:
                    return {
                        "has_baseline": False,
                        "new_ips": [],
                        "new_processes": [],
                        "new_proc_ips": [],
                        "new_sensitive_files": [],
                        "new_telemetry_vendors": [],
                        "drift_score": 0,
                    }
                base_sets = json.loads(row[4] or "{}")
                cur_sets = self._collect_current_baseline_sets_locked(conn)

        def _diff(key: str) -> List[str]:
            return sorted(set(cur_sets.get(key, [])) - set(base_sets.get(key, [])))

        new_ips = _diff("ips")
        new_procs = _diff("processes")
        new_links = _diff("proc_ips")
        new_sens = _diff("sensitive_files")
        new_tel = _diff("telemetry_vendors")

        score = min(100, len(new_ips) * 5 + len(new_procs) * 10 + len(new_links) * 4 + len(new_sens) * 20 + len(new_tel) * 12)
        return {
            "has_baseline": True,
            "baseline_id": row[0],
            "baseline_name": row[1],
            "baseline_created_at": row[2],
            "baseline_hash": row[3],
            "new_ips": new_ips,
            "new_processes": new_procs,
            "new_proc_ips": new_links,
            "new_sensitive_files": new_sens,
            "new_telemetry_vendors": new_tel,
            "drift_score": score,
        }

    # ── Query APIs for Audit Enterprise UI & Reporting ────────────────

    def query_ips(
        self,
        *,
        search: str = "",
        scope_filter: str = "ALL",
        telemetry_only: bool = False,
        sensitive_only: bool = False,
        blocked_only: bool = False,
        limit: int = 500,
    ) -> List[Dict[str, Any]]:
        clauses = ["1=1"]
        params: List[Any] = []
        if scope_filter and scope_filter != "ALL":
            clauses.append("i.scope = ?")
            params.append(scope_filter)
        if telemetry_only:
            clauses.append("i.telemetry_flag = 1")
        if sensitive_only:
            clauses.append("i.sensitive_hits > 0")
        if blocked_only:
            clauses.append("i.block_state LIKE 'BLOCKED%'")
        if search:
            q = f"%{search.strip().lower()}%"
            clauses.append(
                "(lower(i.ip) LIKE ? OR lower(i.hostname) LIKE ? OR lower(i.last_service) LIKE ? OR lower(i.telemetry_vendor) LIKE ? OR "
                "EXISTS (SELECT 1 FROM audit_proc_ips p WHERE p.ip = i.ip AND lower(p.process_name) LIKE ?))"
            )
            params.extend([q, q, q, q, q])

        sql = f"""
            SELECT i.*
            FROM audit_ips i
            WHERE {' AND '.join(clauses)}
            ORDER BY i.risk_score DESC, i.last_seen DESC
            LIMIT ?
        """
        params.append(int(limit))
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
            if rows:
                ips = [r["ip"] for r in rows if r.get("ip")]
                proc_map: Dict[str, Tuple[str, int]] = {}
                for i in range(0, len(ips), 400):
                    chunk = ips[i:i + 400]
                    ph = ",".join("?" for _ in chunk)
                    p_rows = conn.execute(
                        f"SELECT ip, COALESCE(GROUP_CONCAT(DISTINCT process_name), ''), COUNT(DISTINCT process_name) FROM audit_proc_ips WHERE ip IN ({ph}) GROUP BY ip",
                        chunk,
                    ).fetchall()
                    for pr in p_rows:
                        proc_map[pr[0]] = (pr[1] or "", int(pr[2] or 0))
                for r in rows:
                    pl, pc = proc_map.get(r["ip"], ("", 0))
                    r["proc_list"] = pl
                    r["proc_count"] = pc
        return rows

    def get_ip_dossier(self, raw_ip: str) -> Dict[str, Any]:
        norm_ip = normalize_history_ip(raw_ip)
        if not norm_ip:
            return {}
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            ip_row = conn.execute("SELECT * FROM audit_ips WHERE ip = ?", (norm_ip,)).fetchone()
            links = conn.execute(
                "SELECT * FROM audit_proc_ips WHERE ip = ? ORDER BY last_seen DESC LIMIT 100",
                (norm_ip,),
            ).fetchall()
            proc_names = sorted({r["process_name"] for r in links if r["process_name"]})
            files: List[Dict[str, Any]] = []
            if proc_names:
                ph = ",".join("?" for _ in proc_names)
                f_rows = conn.execute(
                    f"SELECT * FROM audit_file_accesses WHERE process_name IN ({ph}) ORDER BY last_seen DESC LIMIT 100",
                    proc_names,
                ).fetchall()
                files = [dict(fr) for fr in f_rows]
            tel_evs = conn.execute(
                "SELECT * FROM audit_telemetry_events WHERE ip = ? ORDER BY timestamp DESC LIMIT 50",
                (norm_ip,),
            ).fetchall()
        return {
            "ip": norm_ip,
            "summary": dict(ip_row) if ip_row else {},
            "processes": [dict(r) for r in links],
            "file_accesses": files,
            "telemetry_events": [dict(r) for r in tel_evs],
        }

    def query_process_activity(self, search: str = "", limit: int = 400) -> List[Dict[str, Any]]:
        clauses = ["1=1"]
        params: List[Any] = []
        if search:
            q = f"%{search.strip().lower()}%"
            clauses.append("(lower(process_name) LIKE ? OR lower(ip) LIKE ? OR lower(exe_path) LIKE ? OR lower(telemetry_tag) LIKE ?)")
            params.extend([q, q, q, q])
        sql = f"""
            SELECT * FROM audit_proc_ips
            WHERE {' AND '.join(clauses)}
            ORDER BY sensitive_flag DESC, last_seen DESC
            LIMIT ?
        """
        params.append(int(limit))
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def query_file_accesses(
        self,
        *,
        search: str = "",
        sensitive_only: bool = True,
        limit: int = 400,
    ) -> List[Dict[str, Any]]:
        clauses = ["1=1"]
        params: List[Any] = []
        if sensitive_only:
            clauses.append("sensitivity_level IN ('CRITICAL', 'HIGH', 'MEDIUM')")
        if search:
            q = f"%{search.strip().lower()}%"
            clauses.append("(lower(file_path) LIKE ? OR lower(process_name) LIKE ? OR lower(file_category) LIKE ? OR lower(remote_ips_json) LIKE ?)")
            params.extend([q, q, q, q])
        sql = f"""
            SELECT *,
                   CASE sensitivity_level WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END AS sev_ord
            FROM audit_file_accesses
            WHERE {' AND '.join(clauses)}
            ORDER BY sev_ord ASC, last_seen DESC
            LIMIT ?
        """
        params.append(int(limit))
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(sql, params).fetchall()
        return [dict(r) for r in rows]

    def query_incidents(self, include_contained: bool = True, limit: int = 200) -> List[Dict[str, Any]]:
        clause = "1=1" if include_contained else "status = 'OPEN'"
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                f"SELECT * FROM audit_incidents WHERE {clause} ORDER BY risk_score DESC, last_seen DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]

    def query_telemetry_events(self, limit: int = 250) -> List[Dict[str, Any]]:
        with closing(self._connect()) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM audit_telemetry_events ORDER BY timestamp DESC LIMIT ?",
                (int(limit),),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_enterprise_summary(self) -> Dict[str, Any]:
        posture = self.telemetry_shield.get_privacy_posture(include_os_audit=False)
        tel_enabled = bool(posture["enabled"])
        tel_mode = str(posture["mode"])
        privacy_pct = int(posture["privacy_score_pct"])
        with self._lock:
            gen = self._db_write_gen
            cached = self._summary_cache
            if cached is not None and cached[:4] == (gen, tel_enabled, tel_mode, privacy_pct):
                return dict(cached[4])

        with closing(self._connect()) as conn:
            ip_row = conn.execute("""
                SELECT COUNT(*),
                       SUM(CASE WHEN scope = 'WAN' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN block_state LIKE 'BLOCKED%' THEN 1 ELSE 0 END),
                       SUM(CASE WHEN telemetry_flag = 1 THEN 1 ELSE 0 END),
                       SUM(CASE WHEN telemetry_flag = 1 AND block_state LIKE 'BLOCKED%' THEN 1 ELSE 0 END)
                FROM audit_ips
            """).fetchone()
            total_ips = int(ip_row[0] or 0) if ip_row else 0
            wan_ips = int(ip_row[1] or 0) if ip_row else 0
            blocked_ips = int(ip_row[2] or 0) if ip_row else 0
            tel_ips = int(ip_row[3] or 0) if ip_row else 0
            tel_blocked_ips = int(ip_row[4] or 0) if ip_row else 0
            total_procs = conn.execute("SELECT COUNT(DISTINCT lower(process_name)) FROM audit_proc_ips").fetchone()[0]
            sens_accesses = conn.execute("SELECT COUNT(*) FROM audit_file_accesses WHERE sensitivity_level IN ('CRITICAL','HIGH')").fetchone()[0]
            inc_row = conn.execute("""
                SELECT COUNT(*),
                       SUM(CASE WHEN incident_type = 'EXFIL_TOXIC_COMBO' THEN 1 ELSE 0 END)
                FROM audit_incidents
                WHERE status = 'OPEN'
            """).fetchone()
            open_incidents = int(inc_row[0] or 0) if inc_row else 0
            toxic_combos = int(inc_row[1] or 0) if inc_row else 0

        summary = {
            "total_ips": total_ips,
            "wan_ips": wan_ips,
            "blocked_ips": blocked_ips,
            "telemetry_ips": tel_ips,
            "telemetry_blocked_ips": tel_blocked_ips,
            "total_processes": total_procs,
            "sensitive_file_accesses": sens_accesses,
            "open_incidents": open_incidents,
            "toxic_combos": toxic_combos,
            "privacy_score_pct": privacy_pct,
            "telemetry_mode": tel_mode,
            "telemetry_enabled": tel_enabled,
        }
        with self._lock:
            if self._db_write_gen == gen:
                self._summary_cache = (gen, tel_enabled, tel_mode, privacy_pct, summary)
        return dict(summary)

    def get_telemetry_ips(self) -> Set[str]:
        """Returns all normalized IPs flagged as telemetry in the Audit Enterprise ledger."""
        try:
            with self._lock, closing(self._connect()) as conn:
                rows = conn.execute("SELECT ip FROM audit_ips WHERE telemetry_flag = 1").fetchall()
                return {str(r[0]).strip() for r in rows if r and r[0]}
        except Exception:
            return set()

    # ── 1-Click Containment Seal & Dossier Export ─────────────────────

    def contain_incident(
        self,
        incident_key: str,
        *,
        block_ip: bool = True,
        block_app: bool = False,
        kill_pid: bool = False,
    ) -> Tuple[bool, str]:
        with self._lock:
            with closing(self._connect()) as conn:
                conn.row_factory = sqlite3.Row
                row = conn.execute("SELECT * FROM audit_incidents WHERE incident_key = ?", (incident_key,)).fetchone()
        if not row:
            return False, "Incident not found."

        actions_done: List[str] = []
        actions_failed: List[str] = []
        rip = str(row["remote_ip"] or "").strip()
        pid = int(row["pid"] or 0)
        pname = str(row["process_name"] or "")
        exe = str(row["exe_path"] or "")

        if block_ip and rip and self.fw_core and hasattr(self.fw_core, "block_ip"):
            if self.fw_core.block_ip(rip, reason=f"Audit Enterprise Seal: {row['incident_type']}"):
                self.mark_ip_blocked(rip, True, reason=f"Audit Enterprise Seal: {row['incident_type']}")
                actions_done.append(f"Blocked IP {rip}")
            else:
                actions_failed.append(f"Failed to block IP {rip}")
        if block_app and exe and self.fw_core and hasattr(self.fw_core, "block_app"):
            if self.fw_core.block_app(pname or Path(exe).name, exe):
                actions_done.append(f"Blocked App {pname}")
            else:
                actions_failed.append(f"Failed to block App {pname}")
        if kill_pid and pid > 4 and pid != os.getpid():
            try:
                from backend.core_win import terminate_process_pid
                ok_k, msg_k = terminate_process_pid(pid, allow_ipc=True, allow_uac=False)
                if ok_k:
                    actions_done.append(msg_k)
                else:
                    actions_failed.append(f"Failed to terminate PID {pid}: {msg_k}")
            except Exception as exc:
                actions_failed.append(f"Failed to terminate PID {pid}: {exc}")

        if actions_failed and not actions_done:
            return False, "; ".join(actions_failed)

        with self._lock:
            self._db_write_gen += 1
            self._summary_cache = None
            with closing(self._connect()) as conn:
                with conn:
                    conn.execute("UPDATE audit_incidents SET status = 'CONTAINED' WHERE incident_key = ?", (incident_key,))

        summary_parts = list(actions_done)
        if actions_failed:
            summary_parts.extend(actions_failed)
        summary_msg = ", ".join(summary_parts) if summary_parts else "Incident marked Contained."

        if self.fw_logger and hasattr(self.fw_logger, "log_event"):
            self.fw_logger.log_event(
                "audit_enterprise_seal",
                "warning",
                f"Audit Enterprise contained {row['incident_type']}: {summary_msg}",
            )
        return True, summary_msg

    def acknowledge_incident(self, incident_key: str) -> bool:
        with self._lock:
            self._db_write_gen += 1
            self._summary_cache = None
            with closing(self._connect()) as conn:
                with conn:
                    cur = conn.execute(
                        "UPDATE audit_incidents SET status = 'ACKNOWLEDGED' WHERE incident_key = ?",
                        (incident_key,),
                    )
                    return cur.rowcount > 0

    def export_dossier(self, target_path: str | Path, fmt: str = "json") -> Tuple[bool, str]:
        p = Path(target_path)
        p.parent.mkdir(parents=True, exist_ok=True)
        summary = self.get_enterprise_summary()
        ips = self.query_ips(limit=2000)
        procs = self.query_process_activity(limit=2000)
        files = self.query_file_accesses(sensitive_only=False, limit=2000)
        incidents = self.query_incidents(limit=500)
        tel_events = self.query_telemetry_events(limit=500)
        drift = self.compute_baseline_drift()

        dossier = {
            "generated_at": local_now_iso(timespec="seconds"),
            "app": "Crazy Alchemy 27 Audit Enterprise v1.0.1 (Brain Damage GEOS)",
            "codename": "Brain Damage GEOS",
            "summary": summary,
            "telemetry_posture": self.telemetry_shield.get_privacy_posture(include_os_audit=False),
            "baseline_drift": drift,
            "incidents": incidents,
            "ips": ips,
            "process_ip_links": procs,
            "file_accesses": files,
            "telemetry_events": tel_events,
        }
        canonical = json.dumps(dossier, sort_keys=True, default=str).encode("utf-8")
        dossier["integrity_sha256"] = hashlib.sha256(canonical).hexdigest()

        if str(fmt or "").lower() == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow([
                "section", "ip", "scope", "process_name", "pid", "exe_path", "ports_or_category",
                "file_path_or_hostname", "sensitivity_or_block_state", "telemetry_vendor", "hits", "last_seen",
            ])
            def _csv_cell(val: Any) -> str:
                s = str(val if val is not None else "")
                if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
                    return "'" + s
                return s
            for row in ips:
                w.writerow([_csv_cell(x) for x in [
                    "IP_HISTORY", row["ip"], row["scope"], row.get("proc_list", ""), "", "",
                    f"{row['last_protocol']}:{row['last_port']}", row.get("hostname", ""),
                    row.get("block_state", ""), row.get("telemetry_vendor", ""), row["hit_count"], row["last_seen"],
                ]])
            for row in files:
                w.writerow([_csv_cell(x) for x in [
                    "FILE_ACCESS", row.get("remote_ips_json", ""), "", row["process_name"], row["pid"],
                    row.get("exe_path", ""), row["file_category"], row["file_path"],
                    row["sensitivity_level"], "", row["hit_count"], row["last_seen"],
                ]])
            for row in incidents:
                w.writerow([_csv_cell(x) for x in [
                    "INCIDENT", row.get("remote_ip", ""), "", row.get("process_name", ""), row.get("pid", 0),
                    row.get("exe_path", ""), row["incident_type"], row.get("file_path", ""),
                    f"{row['severity']}/{row['status']}", row.get("telemetry_vendor", ""), row["risk_score"], row["last_seen"],
                ]])
            p.write_text(buf.getvalue(), encoding="utf-8", newline="")
        else:
            p.write_text(json.dumps(dossier, indent=2, default=str), encoding="utf-8")

        return True, dossier["integrity_sha256"]

    @staticmethod
    def _quick_trust_status(exe_path: str) -> str:
        if not exe_path:
            return "Unknown"
        try:
            from backend.network_safeguards import is_path_in_untrusted_staging_dir, is_trusted_signed_binary_cached
            if is_path_in_untrusted_staging_dir(exe_path):
                return "StagingPath"
            if is_trusted_signed_binary_cached(exe_path):
                return "Signed"
            return "Unsigned"
        except Exception:
            return "Unknown"


_AUDIT_LOCK = threading.Lock()
_DEFAULT_AUDIT_ENGINE: Optional[EnterpriseAuditEngine] = None


def get_enterprise_audit(
    fw_core: Any = None,
    profiles: Any = None,
    fw_logger: Any = None,
    telemetry_shield: Optional[TelemetryShieldEngine] = None,
) -> EnterpriseAuditEngine:
    global _DEFAULT_AUDIT_ENGINE
    with _AUDIT_LOCK:
        if _DEFAULT_AUDIT_ENGINE is None:
            _DEFAULT_AUDIT_ENGINE = EnterpriseAuditEngine(
                fw_core=fw_core,
                profiles=profiles,
                fw_logger=fw_logger,
                telemetry_shield=telemetry_shield,
            )
        else:
            if fw_core is not None and _DEFAULT_AUDIT_ENGINE.fw_core is None:
                _DEFAULT_AUDIT_ENGINE.fw_core = fw_core
            if profiles is not None and _DEFAULT_AUDIT_ENGINE.profiles is None:
                _DEFAULT_AUDIT_ENGINE.profiles = profiles
                _DEFAULT_AUDIT_ENGINE._reload_watchlist_cache()
            if fw_logger is not None and _DEFAULT_AUDIT_ENGINE.fw_logger is None:
                _DEFAULT_AUDIT_ENGINE.fw_logger = fw_logger
        return _DEFAULT_AUDIT_ENGINE
