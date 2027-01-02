"""
Vitorius Firewall Win - ChainGuard Process Ancestry Validator
Analyzes the hierarchical process lineage of all network-active applications on Windows 11.
Detects advanced evasion techniques, Living-off-the-Land Binaries (LOLBins),
macro weaponization, and malicious parent-child execution chains.
"""

import os
import sys
import time
import hashlib
import sqlite3
import logging
import threading
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Callable, Set, Tuple

from backend.network_safeguards import (
    get_shared_inet_connections,
    is_non_routable_or_critical_ip,
    is_path_in_untrusted_staging_dir,
    is_trusted_signed_binary_cached,
)

logger = logging.getLogger('vitorius.win.chainguard')

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
    logger.warning("psutil not available: ChainGuard ancestry validation will run in simulated mode.")


@dataclass
class ProcessChain:
    pid: int
    process_name: str
    exe_path: str
    parent_pid: int
    parent_name: str
    grandparent_name: str
    full_chain: List[str]
    chain_hash: str
    is_suspicious: bool
    suspicion_reasons: List[str] = field(default_factory=list)
    remote_endpoints: List[str] = field(default_factory=list)
    timestamp: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return asdict(self)


# Signature patterns for suspicious parent -> child execution
OFFICE_PROCESSES = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "onenote.exe", "msaccess.exe", "acrobat.exe", "acrord32.exe"
}

SCRIPT_SHELLS = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe",
    "cscript.exe", "mshta.exe", "bash.exe", "sh.exe"
}

LOLBINS_NETWORK = {
    "certutil.exe", "bitsadmin.exe", "regsvr32.exe", "rundll32.exe",
    "msbuild.exe", "installutil.exe", "msxsl.exe", "hh.exe"
}

WHITELISTED_CHAINS = {
    ("explorer.exe", "chrome.exe"),
    ("explorer.exe", "firefox.exe"),
    ("explorer.exe", "msedge.exe"),
    ("explorer.exe", "brave.exe"),
    ("services.exe", "svchost.exe"),
    ("services.exe", "spoolsv.exe")
}


def _is_suite_process(proc) -> bool:
    try:
        from backend.antivirus import is_antivirus_process
        return bool(is_antivirus_process(proc))
    except Exception:
        return False


class ChainGuardEngine:
    """
    Monitors all network-communicating processes and validates their parentage trees.
    """

    def __init__(self,
                 alert_callback: Optional[Callable[[ProcessChain], None]] = None,
                 db_path: Optional[Path] = None,
                 scan_interval: float = 3.5):
        self.alert_callback = alert_callback
        self.scan_interval = scan_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._suspicious_active: Dict[int, ProcessChain] = {}
        self._seen_chain_alerts: Set[str] = set()
        self._whitelisted_hashes: Set[str] = set()
        self._lock = threading.RLock()
        self._total_scans = 0
        self._db_gen = 0
        self._stats_cache: Optional[Tuple[int, int, int, int, bool, int, Dict]] = None

        # Database initialization
        if db_path is None:
            from backend.paths import get_runtime_data_dir
            base = get_runtime_data_dir()
            self.db_path = base / "chainguard_events.db"
        else:
            self.db_path = db_path
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._init_db()
        self._load_whitelist()

    def _open_db(self, timeout: float = 10.0) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=timeout)
        try:
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=5000")
        except Exception:
            pass
        return conn

    def _init_db(self):
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute("PRAGMA busy_timeout=5000")
            except Exception:
                pass
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS ancestry_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    pid INTEGER NOT NULL,
                    process_name TEXT NOT NULL,
                    exe_path TEXT,
                    parent_name TEXT,
                    grandparent_name TEXT,
                    full_chain TEXT NOT NULL,
                    chain_hash TEXT NOT NULL,
                    reasons TEXT NOT NULL,
                    remote_endpoints TEXT,
                    timestamp REAL NOT NULL
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS whitelisted_chains (
                    chain_hash TEXT PRIMARY KEY,
                    description TEXT,
                    added_at REAL NOT NULL
                )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_chain_hash ON ancestry_events(chain_hash)")
            cur.execute("CREATE INDEX IF NOT EXISTS idx_chain_ts ON ancestry_events(timestamp)")
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"Failed to initialize ChainGuard database: {e}")

    def _load_whitelist(self):
        try:
            conn = sqlite3.connect(str(self.db_path))
            cur = conn.cursor()
            rows = cur.execute("SELECT chain_hash FROM whitelisted_chains").fetchall()
            self._whitelisted_hashes = {r[0] for r in rows}
            conn.close()
        except Exception:
            pass

    def whitelist_chain(self, chain_hash: str, description: str = "User Approved") -> bool:
        """Whitelists an approved process lineage, suppressing future alerts."""
        with self._lock:
            self._whitelisted_hashes.add(chain_hash)
            # Remove from currently active suspicious list if present
            to_remove = [pid for pid, c in self._suspicious_active.items() if c.chain_hash == chain_hash]
            for pid in to_remove:
                self._suspicious_active.pop(pid, None)

        try:
            conn = sqlite3.connect(str(self.db_path))
            cur = conn.cursor()
            cur.execute(
                "INSERT OR REPLACE INTO whitelisted_chains (chain_hash, description, added_at) VALUES (?, ?, ?)",
                (chain_hash, description, time.time())
            )
            conn.commit()
            conn.close()
            logger.info(f"ChainGuard lineage {chain_hash} whitelisted.")
            return True
        except Exception as e:
            logger.error(f"Failed to whitelist chain {chain_hash}: {e}")
            return False

    def is_whitelisted(self, chain_hash: str) -> bool:
        """Returns True if the chain hash is in the active whitelist."""
        with self._lock:
            return chain_hash in self._whitelisted_hashes

    def remove_whitelist(self, chain_hash: str) -> bool:
        """Removes a chain from the whitelist."""
        with self._lock:
            self._whitelisted_hashes.discard(chain_hash)
        try:
            conn = sqlite3.connect(str(self.db_path))
            cur = conn.cursor()
            cur.execute("DELETE FROM whitelisted_chains WHERE chain_hash = ?", (chain_hash,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Failed to un-whitelist chain {chain_hash}: {e}")
            return False

    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def start(self):
        with self._lock:
            if self._running:
                return
            self._running = True
            self._thread = threading.Thread(target=self._monitor_loop, daemon=True, name="chainguard-loop")
            self._thread.start()
        logger.info("ChainGuard Process Ancestry Validator activated.")

    def stop(self):
        with self._lock:
            self._running = False
        if self._thread:
            self._thread.join(timeout=3)
            self._thread = None
        logger.info("ChainGuard Process Ancestry Validator stopped.")

    def _monitor_loop(self):
        while self._running:
            try:
                self._inspect_active_network_processes()
            except Exception as e:
                logger.debug(f"ChainGuard cycle error: {e}")
            time.sleep(self.scan_interval)

    def _inspect_active_network_processes(self):
        if not HAS_PSUTIL:
            return

        with self._lock:
            self._total_scans += 1
        active_pids: Dict[int, List[str]] = {}

        try:
            conns = get_shared_inet_connections(psutil, max_age_sec=1.2)
            for c in conns:
                if c.pid and c.raddr and not is_non_routable_or_critical_ip(c.raddr.ip, include_private=False):
                    endpoint = f"[{c.raddr.ip}]:{c.raddr.port}" if ":" in c.raddr.ip else f"{c.raddr.ip}:{c.raddr.port}"
                    active_pids.setdefault(c.pid, []).append(endpoint)
        except Exception as e:
            logger.debug(f"Failed to fetch net_connections: {e}")
            return

        current_suspicious = {}
        with self._lock:
            lineage_cache: Dict[int, tuple] = getattr(self, "_lineage_cache", None)
            if lineage_cache is None:
                lineage_cache = {}
                self._lineage_cache = lineage_cache
            now_ts = time.time()
            if len(lineage_cache) > 2048:
                lineage_cache.clear()
        ancestor_sweep_cache: Dict[int, Tuple[str, int]] = {}

        new_alerts: List[ProcessChain] = []
        for pid, endpoints in active_pids.items():
            chain = self._get_chain_for_pid_cached(pid, endpoints, now_ts, lineage_cache, ancestor_sweep_cache)
            if chain and chain.is_suspicious:
                current_suspicious[pid] = chain
                alert_key = f"{pid}:{chain.chain_hash}"
                with self._lock:
                    if alert_key not in self._seen_chain_alerts:
                        self._seen_chain_alerts.add(alert_key)
                        if len(self._seen_chain_alerts) > 2048:
                            self._seen_chain_alerts = set(list(self._seen_chain_alerts)[-1024:])
                        new_alerts.append(chain)

        with self._lock:
            self._suspicious_active = current_suspicious

        for chain in new_alerts:
            self._record_event(chain)
            if self.alert_callback:
                try:
                    self.alert_callback(chain)
                except Exception as cb_err:
                    logger.debug(f"ChainGuard alert callback error: {cb_err}")

    def _get_chain_for_pid_cached(
        self,
        pid: int,
        endpoints: List[str],
        now_ts: float,
        lineage_cache: Dict[int, tuple],
        ancestor_sweep_cache: Dict[int, Tuple[str, int]],
    ) -> Optional[ProcessChain]:
        """Sweep helper reusing short-lived PID/ancestor metadata across network checks."""
        if pid == os.getpid():
            return None
        try:
            proc = psutil.Process(pid)
            p_name = proc.name().lower()
            if _is_suite_process(proc):
                return None

            try:
                cur_ppid = proc.ppid()
            except Exception:
                cur_ppid = 0
            with self._lock:
                cached = lineage_cache.get(pid)
            if cached and (now_ts - cached[0]) < 12.0 and cached[1] == p_name and cached[3] == cur_ppid:
                _, _, exe_path, ppid_val, full_chain, chain_hash, reasons = cached
            else:
                chain = self._build_chain_for_proc(proc, p_name, endpoints, ancestor_sweep_cache)
                if chain is None:
                    return None
                with self._lock:
                    lineage_cache[pid] = (
                        now_ts,
                        p_name,
                        chain.exe_path,
                        chain.parent_pid,
                        tuple(chain.full_chain),
                        chain.chain_hash,
                        tuple(chain.suspicion_reasons),
                    )
                return chain

            parent_name = full_chain[-2] if len(full_chain) >= 2 else "None"
            grandparent_name = full_chain[-3] if len(full_chain) >= 3 else "None"
            with self._lock:
                is_whitelisted = chain_hash in self._whitelisted_hashes
            return ProcessChain(
                pid=pid,
                process_name=p_name,
                exe_path=exe_path,
                parent_pid=ppid_val,
                parent_name=parent_name,
                grandparent_name=grandparent_name,
                full_chain=list(full_chain),
                chain_hash=chain_hash,
                is_suspicious=bool(reasons) and not is_whitelisted,
                suspicion_reasons=list(reasons),
                remote_endpoints=endpoints or []
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            lineage_cache.pop(pid, None)
            return None
        except Exception as e:
            logger.debug(f"Error building cached chain for PID {pid}: {e}")
            return None

    def get_chain_for_pid(self, pid: int, endpoints: Optional[List[str]] = None) -> Optional[ProcessChain]:
        """Resolves the complete ancestor tree for a target PID and applies heuristics."""
        if not HAS_PSUTIL or pid == os.getpid():
            return None

        try:
            proc = psutil.Process(pid)
            p_name = proc.name().lower()
            if _is_suite_process(proc):
                return None
            return self._build_chain_for_proc(proc, p_name, endpoints or [], None)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None
        except Exception as e:
            logger.debug(f"Error building chain for PID {pid}: {e}")
            return None

    def _build_chain_for_proc(
        self,
        proc,
        p_name: str,
        endpoints: List[str],
        ancestor_sweep_cache: Optional[Dict[int, Tuple[str, int]]] = None,
    ) -> Optional[ProcessChain]:
        """Core ancestry resolution and heuristic inspection for a psutil.Process handle."""
        pid = proc.pid
        try:
            exe_path = proc.exe()
        except Exception:
            exe_path = ""

        chain_names: List[str] = [p_name]
        pids_in_chain: List[int] = [pid]
        current_pid = pid
        current = proc

        try:
            for _ in range(8):  # Max 8 ancestor levels
                parent_info = ancestor_sweep_cache.get(current_pid) if ancestor_sweep_cache is not None else None
                if parent_info is not None:
                    parent_pid, parent_name = parent_info
                    if not parent_pid or parent_pid in pids_in_chain or parent_pid == 0:
                        break
                    chain_names.append(parent_name)
                    pids_in_chain.append(parent_pid)
                    current_pid = parent_pid
                    current = None
                    continue

                if current is None:
                    current = psutil.Process(current_pid)
                parent = current.parent()
                if not parent or parent.pid in pids_in_chain or parent.pid == 0:
                    break
                parent_name_l = parent.name().lower()
                if ancestor_sweep_cache is not None:
                    ancestor_sweep_cache[current_pid] = (parent.pid, parent_name_l)
                chain_names.append(parent_name_l)
                pids_in_chain.append(parent.pid)
                current_pid = parent.pid
                current = parent
        except Exception:
            pass

        # Full chain ordered: Root -> Grandparent -> Parent -> Target Process
        full_chain = list(reversed(chain_names))
        parent_name = full_chain[-2] if len(full_chain) >= 2 else "None"
        grandparent_name = full_chain[-3] if len(full_chain) >= 3 else "None"

        # Compute stable hash of execution lineage
        chain_str = "->".join(full_chain)
        chain_hash = hashlib.sha256(chain_str.encode()).hexdigest()[:16]

        # Run suspicion heuristics
        reasons = []
        is_whitelisted_pair = (parent_name, p_name) in WHITELISTED_CHAINS
        has_office_ancestor = any(anc in OFFICE_PROCESSES for anc in full_chain[:-1])
        is_signed_non_staging = bool(
            exe_path
            and not is_path_in_untrusted_staging_dir(exe_path)
            and is_trusted_signed_binary_cached(exe_path)
        )
        ide_or_dev_hosts = {
            "devenv.exe", "code.exe", "cursor.exe", "windsurf.exe",
            "rider64.exe", "idea64.exe", "pycharm64.exe", "dotnet.exe",
            "wt.exe", "windowsterminal.exe",
        }
        has_dev_ancestor = any(anc in ide_or_dev_hosts for anc in full_chain[:-1])

        if not is_whitelisted_pair:
            # 1. Office or PDF app spawning shell or script engine
            if has_office_ancestor:
                office_src = next((anc for anc in full_chain[:-1] if anc in OFFICE_PROCESSES), "document")
                if p_name in SCRIPT_SHELLS:
                    reasons.append(f"Document application ({office_src}) spawned script shell ({p_name}) with network access")
                if p_name in LOLBINS_NETWORK:
                    reasons.append(f"Document application ({office_src}) spawned LOLBin proxy ({p_name})")

            # 2. LOLBins making direct network connections (allow signed IDE/build/service invocations)
            if p_name in LOLBINS_NETWORK:
                if parent_name not in (ide_or_dev_hosts | {"cmd.exe", "powershell.exe", "pwsh.exe"}) or not is_signed_non_staging:
                    if not (is_signed_non_staging and has_dev_ancestor and not has_office_ancestor):
                        reasons.append(f"Living-off-the-Land binary ({p_name}) active with socket connections")

            # 3. Script host running as network client (skip legitimate non-Office signed Windows logon/admin scripts)
            if p_name in {"wscript.exe", "cscript.exe", "mshta.exe"}:
                if has_office_ancestor or not is_signed_non_staging or p_name == "mshta.exe":
                    reasons.append(f"Windows Script Host engine ({p_name}) making direct outbound connections")

            # 4. svchost.exe parent & System32 path verification
            if p_name == "svchost.exe":
                exe_low = (exe_path or "").lower().replace("/", "\\")
                win_root = os.environ.get("SystemRoot", r"C:\Windows").lower().replace("/", "\\").rstrip("\\")
                bad_path = bool(
                    exe_low
                    and exe_low != f"{win_root}\\system32\\svchost.exe"
                    and exe_low != f"{win_root}\\syswow64\\svchost.exe"
                )
                if bad_path or (parent_name not in ("services.exe", "None")):
                    reasons.append(f"svchost.exe anomalous path/parent: {parent_name}")

            # 5. Deep execution tree anomalies (avoid flagging normal terminal/IDE build shells)
            if len(full_chain) >= 6 and p_name in (SCRIPT_SHELLS | LOLBINS_NETWORK) and not has_dev_ancestor:
                reasons.append(f"Unusually deep execution tree depth ({len(full_chain)} levels)")

        with self._lock:
            is_whitelisted = chain_hash in self._whitelisted_hashes
        is_suspicious = len(reasons) > 0 and not is_whitelisted

        try:
            parent_pid_val = proc.ppid() if hasattr(proc, 'ppid') else 0
        except Exception:
            parent_pid_val = 0

        return ProcessChain(
            pid=pid,
            process_name=p_name,
            exe_path=exe_path,
            parent_pid=parent_pid_val,
            parent_name=parent_name,
            grandparent_name=grandparent_name,
            full_chain=full_chain,
            chain_hash=chain_hash,
            is_suspicious=is_suspicious,
            suspicion_reasons=reasons,
            remote_endpoints=endpoints or []
        )

    def _record_event(self, chain: ProcessChain):
        try:
            conn = self._open_db()
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO ancestry_events
                (pid, process_name, exe_path, parent_name, grandparent_name, full_chain, chain_hash, reasons, remote_endpoints, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                chain.pid,
                chain.process_name,
                chain.exe_path,
                chain.parent_name,
                chain.grandparent_name,
                " -> ".join(chain.full_chain),
                chain.chain_hash,
                " | ".join(chain.suspicion_reasons),
                ", ".join(chain.remote_endpoints),
                chain.timestamp
            ))
            conn.commit()
            conn.close()
            with self._lock:
                self._db_gen += 1
        except Exception as e:
            logger.error(f"Failed to store ChainGuard event in DB: {e}")

    def get_suspicious_chains(self) -> List[ProcessChain]:
        """Returns currently active suspicious processes."""
        with self._lock:
            return list(self._suspicious_active.values())

    def get_stats(self) -> Dict:
        """Returns statistical telemetry for dashboard and monitor."""
        now_bucket = int(time.monotonic() // 10)
        with self._lock:
            active_suspicious_count = len(self._suspicious_active)
            total_scans = self._total_scans
            whitelisted_count = len(self._whitelisted_hashes)
            is_running = self._running
            db_gen = self._db_gen
            cached = self._stats_cache
            if cached is not None and cached[:6] == (db_gen, active_suspicious_count, total_scans, whitelisted_count, is_running, now_bucket):
                return dict(cached[6])

        try:
            conn = self._open_db()
            cur = conn.cursor()
            day_ago = time.time() - 86400
            row = cur.execute(
                "SELECT COUNT(*), COUNT(DISTINCT chain_hash), SUM(CASE WHEN timestamp >= ? THEN 1 ELSE 0 END) FROM ancestry_events",
                (day_ago,),
            ).fetchone()
            total_events = int(row[0] or 0) if row else 0
            unique_chains = int(row[1] or 0) if row else 0
            events_24h = int(row[2] or 0) if row else 0
            top_culprits = cur.execute("""
                SELECT process_name, COUNT(*) as cnt FROM ancestry_events GROUP BY process_name ORDER BY cnt DESC LIMIT 5
            """).fetchall()
            conn.close()

            out = {
                "is_running": is_running,
                "active_suspicious_count": active_suspicious_count,
                "anomalies_detected": active_suspicious_count,
                "alerts_triggered": total_events,
                "total_historical_events": total_events,
                "unique_suspicious_chains": unique_chains,
                "events_24h": events_24h,
                "total_scans": total_scans,
                "whitelisted_count": whitelisted_count,
                "top_culprits": [{"process": r[0], "count": r[1]} for r in top_culprits]
            }
            with self._lock:
                self._stats_cache = (db_gen, active_suspicious_count, total_scans, whitelisted_count, is_running, now_bucket, out)
            return dict(out)
        except Exception as e:
            logger.error(f"Error querying ChainGuard stats: {e}")
            return {
                "is_running": is_running,
                "active_suspicious_count": active_suspicious_count,
                "anomalies_detected": active_suspicious_count,
                "alerts_triggered": 0,
                "total_historical_events": 0,
                "unique_suspicious_chains": 0,
                "events_24h": 0,
                "total_scans": total_scans,
                "whitelisted_count": whitelisted_count,
                "top_culprits": []
            }

    def clear_events(self) -> bool:
        """Clears historical suspicious process lineage logs."""
        with self._lock:
            self._seen_chain_alerts.clear()
        try:
            conn = self._open_db()
            cur = conn.cursor()
            cur.execute("DELETE FROM ancestry_events")
            conn.commit()
            conn.close()
            with self._lock:
                self._db_gen += 1
                self._stats_cache = None
            return True
        except Exception as e:
            logger.error(f"Failed to clear ChainGuard events: {e}")
            return False

    def get_recent_events(self, limit: int = 50) -> List[Dict]:
        """Fetches historical anomaly logs."""
        try:
            conn = self._open_db()
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            rows = cur.execute("SELECT * FROM ancestry_events ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            events = [dict(r) for r in rows]
            conn.close()
            return events
        except Exception as e:
            logger.error(f"Failed to fetch recent ChainGuard events: {e}")
            return []
