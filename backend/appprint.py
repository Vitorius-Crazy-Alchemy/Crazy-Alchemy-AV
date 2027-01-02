"""
Vitorius Firewall Win - AppPrint Network DNA Fingerprinting Engine
Learns the baseline behavioral network "DNA" of each desktop application over time.
Detects zero-day anomalies, supply chain compromises, trojanized updates,
crypto-mining communication, and C2 beacons by spotting behavioral deviations.
"""

import os
import sys
import time
import json
import sqlite3
import logging
import ipaddress
import threading
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Dict, List, Optional, Callable, Set, Tuple, Any

from backend.network_safeguards import (
    get_shared_inet_connections,
    is_gaming_or_anticheat_process,
    is_jit_or_dynamic_runtime_process,
    is_non_routable_or_critical_ip,
    is_trusted_signed_binary_cached,
)

logger = logging.getLogger('vitorius.win.appprint')

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
    logger.warning("psutil not available: AppPrint will run in mock mode.")


# Genuine C2/backdoor/Tor/stratum indicators (excludes normal dev/proxy/game ports like 8888, 5555, 7777, 3333, 9001)
SUSPICIOUS_OUTBOUND_PORTS: Set[int] = {
    1337, 31337, 4444, 9050, 9051, 14444
}

# Well-known benign ports exempted from "new_port" alerts after baseline stabilizes
_BENIGN_COMMON_PORTS: Set[int] = {53, 80, 123, 443, 3478, 8080, 8443}


@dataclass
class AppFingerprint:
    app_name: str
    exe_path: str
    typical_remote_ports: Set[int] = field(default_factory=set)
    typical_protocols: Set[str] = field(default_factory=set)
    typical_subnets: Set[str] = field(default_factory=set) # /16 or /24 prefixes
    avg_conns: float = 1.0
    first_seen: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    samples_count: int = 1
    confidence_score: float = 0.1 # 0.0 to 1.0 based on observation samples

    def to_dict(self) -> dict:
        return {
            "app_name": self.app_name,
            "exe_path": self.exe_path,
            "typical_remote_ports": sorted(list(self.typical_remote_ports)),
            "typical_protocols": sorted(list(self.typical_protocols)),
            "typical_subnets": sorted(list(self.typical_subnets)),
            "avg_conns": round(self.avg_conns, 2),
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
            "samples_count": self.samples_count,
            "confidence_score": round(self.confidence_score, 2)
        }


@dataclass
class AnomalyAlert:
    app_name: str
    anomaly_type: str  # "new_port", "new_subnet", "new_protocol", "suspicious_port", "connection_spike"
    severity: str      # "low", "medium", "high", "critical"
    details: str
    detected_at: float
    remote_ip: str
    remote_port: int
    protocol: str

    def to_dict(self) -> dict:
        return asdict(self)


class AppPrintEngine:
    """
    Learns per-application network signatures and detects drift or active attacks.
    """

    def __init__(self,
                 alert_callback: Optional[Callable[[AnomalyAlert], None]] = None,
                 db_path: Optional[Path] = None,
                 sample_interval: float = 5.0):
        self.alert_callback = alert_callback
        self.sample_interval = sample_interval
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._fingerprints: Dict[str, AppFingerprint] = {}
        self._lock = threading.RLock()
        self._recent_anomalies: List[AnomalyAlert] = []
        self._last_fp_save_ts: Dict[str, float] = {}
        self._anom_db_gen: int = 0
        self._stats_cache: Optional[Tuple[int, int, int, int, Dict]] = None

        if db_path is None:
            from backend.paths import get_runtime_data_dir
            base = get_runtime_data_dir()
            self.db_path = base / "appprint.db"
        else:
            self.db_path = db_path
            self.db_path.parent.mkdir(parents=True, exist_ok=True)

        self._init_db()
        self._load_fingerprints()

    def _open_db(self, timeout: float = 15.0) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=timeout)
        try:
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=5000")
        except Exception:
            pass
        return conn

    def _init_db(self):
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            try:
                conn.execute("PRAGMA journal_mode=WAL")
                conn.execute("PRAGMA synchronous=NORMAL")
                conn.execute("PRAGMA busy_timeout=5000")
            except Exception:
                pass
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS fingerprints (
                    app_name TEXT PRIMARY KEY,
                    exe_path TEXT,
                    typical_ports TEXT,
                    typical_protocols TEXT,
                    typical_subnets TEXT,
                    avg_conns REAL,
                    first_seen REAL,
                    last_seen REAL,
                    samples_count INTEGER,
                    confidence_score REAL
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS anomalies (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    app_name TEXT NOT NULL,
                    anomaly_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    details TEXT NOT NULL,
                    remote_ip TEXT,
                    remote_port INTEGER,
                    protocol TEXT,
                    detected_at REAL NOT NULL
                )
            """)
            cur.execute("CREATE INDEX IF NOT EXISTS idx_anom_ts ON anomalies(detected_at)")
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"Failed to initialize AppPrint DB: {e}")

    def _load_fingerprints(self):
        try:
            conn = sqlite3.connect(str(self.db_path))
            cur = conn.cursor()
            rows = cur.execute("SELECT * FROM fingerprints").fetchall()
            for r in rows:
                app_name = r[0]
                ports = set(json.loads(r[2])) if r[2] else set()
                protos = set(json.loads(r[3])) if r[3] else set()
                subnets = set(json.loads(r[4])) if r[4] else set()
                self._fingerprints[app_name] = AppFingerprint(
                    app_name=app_name,
                    exe_path=r[1] or "",
                    typical_remote_ports=ports,
                    typical_protocols=protos,
                    typical_subnets=subnets,
                    avg_conns=r[5],
                    first_seen=r[6],
                    last_seen=r[7],
                    samples_count=r[8],
                    confidence_score=r[9]
                )
            conn.close()
            logger.info(f"Loaded {len(self._fingerprints)} learned AppPrint fingerprints.")
        except Exception as e:
            logger.error(f"Failed to load fingerprints: {e}")

    def _save_fingerprint(self, fp: AppFingerprint, force: bool = False):
        now = time.monotonic()
        with self._lock:
            self._fingerprints[fp.app_name] = fp
            last_save = self._last_fp_save_ts.get(fp.app_name, 0.0)
            if not force and fp.samples_count > 3 and (now - last_save) < 20.0:
                return
            self._last_fp_save_ts[fp.app_name] = now
            snap = (
                fp.app_name,
                fp.exe_path,
                json.dumps(sorted(fp.typical_remote_ports)),
                json.dumps(sorted(fp.typical_protocols)),
                json.dumps(sorted(fp.typical_subnets)),
                fp.avg_conns,
                fp.first_seen,
                fp.last_seen,
                fp.samples_count,
                fp.confidence_score,
            )
        try:
            conn = self._open_db()
            cur = conn.cursor()
            cur.execute("""
                INSERT OR REPLACE INTO fingerprints
                (app_name, exe_path, typical_ports, typical_protocols, typical_subnets, avg_conns, first_seen, last_seen, samples_count, confidence_score)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, snap)
            conn.commit()
            conn.close()
        except Exception as e:
            logger.error(f"Error saving fingerprint for {fp.app_name}: {e}")

    def start(self):
        with self._lock:
            if self._running:
                return
            self._running = True
            self._thread = threading.Thread(target=self._learning_loop, daemon=True, name="appprint-loop")
            self._thread.start()
        logger.info("AppPrint Network DNA Engine active.")

    def stop(self):
        with self._lock:
            self._running = False
            thread = self._thread
            self._thread = None
            fps_snapshot = list(self._fingerprints.values())
        if thread:
            thread.join(timeout=3)
        # Flush all learned fingerprints (including < 10 samples) to disk on shutdown
        for fp in fps_snapshot:
            try:
                self._save_fingerprint(fp, force=True)
            except Exception:
                pass
        logger.info("AppPrint Network DNA Engine stopped.")

    def _get_subnet_prefix(self, ip: str) -> str:
        clean = (ip or "").strip()
        if ":" in clean:
            try:
                net = ipaddress.ip_network(f"{clean}/48", strict=False)
                return str(net.network_address) + "/48"
            except ValueError:
                return clean
        parts = clean.split(".")
        if len(parts) >= 2:
            return f"{parts[0]}.{parts[1]}"
        return clean

    def _learning_loop(self):
        while self._running:
            try:
                self._collect_and_evaluate_cycle()
            except Exception as e:
                logger.debug(f"AppPrint cycle exception: {e}")
            time.sleep(self.sample_interval)

    def _collect_and_evaluate_cycle(self):
        if not HAS_PSUTIL:
            return

        pid_cache = getattr(self, "_pid_meta_cache", None)
        if pid_cache is None:
            pid_cache = {}
            self._pid_meta_cache = pid_cache
        now_meta = time.time()
        if len(pid_cache) > 1024:
            self._pid_meta_cache = {
                k: v for k, v in pid_cache.items() if (now_meta - v[0]) < 15.0
            }
            pid_cache = self._pid_meta_cache

        try:
            conns = get_shared_inet_connections(psutil, max_age_sec=1.2)
        except Exception:
            return

        # Identify listening server sockets across all PIDs (and well-known server ports)
        # so inbound client connections (including cross-PID System/svchost handoffs) are excluded.
        listen_ports: Set[Tuple[int, int, int]] = set()
        all_listen_tcp_ports: Set[int] = set()
        for c in conns:
            if c.laddr and (getattr(c, "status", "") == "LISTEN" or (c.type != 1 and not c.raddr)):
                if c.type == 1:
                    all_listen_tcp_ports.add(c.laddr.port)
                if c.pid:
                    listen_ports.add((c.pid, c.type, c.laddr.port))

        # Group by application
        app_activity: Dict[str, Dict[str, Any]] = {}

        for c in conns:
            if not c.pid or not c.raddr:
                continue
            if getattr(c, "status", "") == "SYN_RECV":
                continue
            if c.laddr and ((c.pid, c.type, c.laddr.port) in listen_ports or (c.type == 1 and c.laddr.port in all_listen_tcp_ports and c.raddr.port >= 1024)):
                continue

            r_ip = c.raddr.ip
            r_port = c.raddr.port
            proto = "TCP" if c.type == 1 else "UDP"

            if is_non_routable_or_critical_ip(r_ip, include_private=True):
                continue

            if c.pid == os.getpid():
                continue

            cached_meta = pid_cache.get(c.pid)
            if cached_meta and (now_meta - cached_meta[0]) < 15.0:
                app_name, exe_path, is_suite = cached_meta[1], cached_meta[2], cached_meta[3]
            else:
                try:
                    p = psutil.Process(c.pid)
                    app_name, exe_path = p.name().lower(), (p.exe() or "")
                    try:
                        from backend.antivirus import is_antivirus_process
                        is_suite = bool(is_antivirus_process(p))
                    except Exception:
                        is_suite = False
                except Exception:
                    app_name, exe_path, is_suite = "unknown", "", False
                pid_cache[c.pid] = (now_meta, app_name, exe_path, is_suite)

            if is_suite or app_name in ("unknown", "system"):
                continue

            if app_name not in app_activity:
                app_activity[app_name] = {
                    "exe_path": exe_path,
                    "conns": []
                }
            app_activity[app_name]["conns"].append((r_ip, r_port, proto))

        now = time.time()

        for app_name, data in app_activity.items():
            connections = data["conns"]
            exe_path = data["exe_path"]
            conn_count = len(connections)
            try:
                from backend.vpn_intel import is_recognized_vpn_process
                is_vpn_app, _vpn_name = is_recognized_vpn_process(process_name=app_name, exe_path=exe_path)
            except Exception:
                is_vpn_app = False
            is_trusted_app = (
                is_vpn_app
                or is_gaming_or_anticheat_process(app_name, exe_path)
                or is_jit_or_dynamic_runtime_process(app_name, exe_path)
                or (bool(exe_path) and is_trusted_signed_binary_cached(exe_path))
            )

            with self._lock:
                fp = self._fingerprints.get(app_name)
                if not fp:
                    fp = AppFingerprint(
                        app_name=app_name,
                        exe_path=exe_path,
                        first_seen=now,
                        last_seen=now
                    )
                    self._fingerprints[app_name] = fp
                known_ports = set(fp.typical_remote_ports)
                known_protos = set(fp.typical_protocols)
                confidence = fp.confidence_score

            # Anomaly Evaluation (noise suppressed on signed/trusted apps, standard ports, and ephemeral ports)
            anomalous_conns: Set[Tuple[str, int, str]] = set()
            for r_ip, r_port, proto in connections:
                # Check 1: Known C2 / Trojan / Tor / Stratum Ports on non-trusted binaries
                if r_port in SUSPICIOUS_OUTBOUND_PORTS and r_port not in known_ports and not is_trusted_app:
                    anomalous_conns.add((r_ip, r_port, proto))
                    self._raise_anomaly(
                        app_name=app_name,
                        anomaly_type="suspicious_port",
                        severity="critical",
                        details=f"Connected to known high-risk/mining port {r_port}",
                        r_ip=r_ip, r_port=r_port, proto=proto
                    )

                # Check 2: Deviating non-ephemeral port after learning phase (skip trusted multi-port browsers/games)
                if not is_trusted_app and confidence >= 0.65 and r_port not in known_ports:
                    if len(known_ports) > 0 and r_port not in _BENIGN_COMMON_PORTS and r_port < 49152:
                        anomalous_conns.add((r_ip, r_port, proto))
                        self._raise_anomaly(
                            app_name=app_name,
                            anomaly_type="new_port",
                            severity="medium",
                            details=f"Unusual destination port {r_port} (Baseline: {sorted(list(known_ports))[:4]})",
                            r_ip=r_ip, r_port=r_port, proto=proto
                        )

                # Check 3: Unusual protocol (skip trusted dual-stack HTTP/3 browsers & QUIC clients)
                if not is_trusted_app and confidence >= 0.7 and proto not in known_protos:
                    anomalous_conns.add((r_ip, r_port, proto))
                    self._raise_anomaly(
                        app_name=app_name,
                        anomaly_type="new_protocol",
                        severity="low",
                        details=f"App switched protocol to {proto}",
                        r_ip=r_ip, r_port=r_port, proto=proto
                    )

            with self._lock:
                if app_name not in self._fingerprints:
                    # Baseline was reset concurrently via reset_fingerprint(); don't re-insert stale object
                    continue
                for r_ip, r_port, proto in connections:
                    # Never poison trusted baselines with suspicious/anomalous connections
                    if (r_ip, r_port, proto) in anomalous_conns or r_port in SUSPICIOUS_OUTBOUND_PORTS:
                        continue
                    fp.typical_remote_ports.add(r_port)
                    fp.typical_protocols.add(proto)
                    fp.typical_subnets.add(self._get_subnet_prefix(r_ip))

                # Update moving averages and confidence
                fp.samples_count += 1
                fp.last_seen = now
                fp.avg_conns = (fp.avg_conns * 0.9) + (conn_count * 0.1)

                # Confidence score grows with samples (capped at 1.0)
                fp.confidence_score = min(1.0, fp.samples_count / 120.0)
                should_persist = (fp.samples_count % 10 == 0)

            # Periodically persist
            if should_persist:
                self._save_fingerprint(fp)

    def _raise_anomaly(self, app_name: str, anomaly_type: str, severity: str,
                       details: str, r_ip: str, r_port: int, proto: str):
        alert = AnomalyAlert(
            app_name=app_name,
            anomaly_type=anomaly_type,
            severity=severity,
            details=details,
            detected_at=time.time(),
            remote_ip=r_ip,
            remote_port=r_port,
            protocol=proto
        )

        with self._lock:
            self._recent_anomalies.append(alert)
            if len(self._recent_anomalies) > 200:
                self._recent_anomalies.pop(0)

        # Log to DB
        try:
            conn = self._open_db()
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO anomalies
                (app_name, anomaly_type, severity, details, remote_ip, remote_port, protocol, detected_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert.app_name, alert.anomaly_type, alert.severity, alert.details,
                alert.remote_ip, alert.remote_port, alert.protocol, alert.detected_at
            ))
            conn.commit()
            conn.close()
            with self._lock:
                self._anom_db_gen += 1
        except Exception as e:
            logger.error(f"Error persisting anomaly: {e}")

        logger.warning(f"APPPRINT ANOMALY: [{severity.upper()}] {app_name} -> {details} ({r_ip}:{r_port} {proto})")

        if self.alert_callback:
            try:
                self.alert_callback(alert)
            except Exception as e:
                logger.error(f"AppPrint alert callback error: {e}")

    def get_fingerprints(self) -> List[Dict]:
        with self._lock:
            return [fp.to_dict() for fp in self._fingerprints.values()]

    def reset_fingerprint(self, app_name: str) -> bool:
        """Resets baseline fingerprint for an application so it relearns."""
        with self._lock:
            self._fingerprints.pop(app_name, None)
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            cur = conn.cursor()
            cur.execute("DELETE FROM fingerprints WHERE app_name = ?", (app_name,))
            conn.commit()
            conn.close()
            return True
        except Exception as e:
            logger.error(f"Error resetting fingerprint for {app_name}: {e}")
            return False

    def clear_anomalies(self) -> bool:
        """Clears all historical anomaly alerts."""
        with self._lock:
            self._recent_anomalies.clear()
        try:
            conn = self._open_db()
            cur = conn.cursor()
            cur.execute("DELETE FROM anomalies")
            conn.commit()
            conn.close()
            with self._lock:
                self._anom_db_gen += 1
                self._stats_cache = None
            return True
        except Exception as e:
            logger.error(f"Error clearing anomalies: {e}")
            return False

    def reset_all_fingerprints(self) -> bool:
        """Clears all learned AppPrint behavioral fingerprints from memory and SQLite."""
        with self._lock:
            self._fingerprints.clear()
        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            conn.execute("DELETE FROM fingerprints")
            conn.commit()
            return True
        except Exception as e:
            logger.error(f"Error resetting AppPrint fingerprints: {e}")
            return False
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def get_anomalies(self, limit: int = 50) -> List[Dict]:
        try:
            conn = self._open_db()
            conn.row_factory = sqlite3.Row
            cur = conn.cursor()
            rows = cur.execute("SELECT * FROM anomalies ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
            res = [dict(r) for r in rows]
            conn.close()
            return res
        except Exception as e:
            logger.error(f"Failed to fetch anomalies from DB: {e}")
            with self._lock:
                return [a.to_dict() for a in reversed(self._recent_anomalies[-limit:])]

    def get_stats(self) -> Dict:
        now_bucket = int(time.monotonic() // 10)
        with self._lock:
            total_apps = len(self._fingerprints)
            trained_apps = sum(1 for fp in self._fingerprints.values() if fp.confidence_score >= 0.5)
            anom_gen = self._anom_db_gen
            cached = self._stats_cache
            if cached is not None and cached[:4] == (anom_gen, total_apps, trained_apps, now_bucket):
                return dict(cached[4])

        try:
            conn = self._open_db()
            cur = conn.cursor()
            row = cur.execute(
                "SELECT COUNT(*), SUM(CASE WHEN severity = 'critical' AND detected_at >= ? THEN 1 ELSE 0 END) FROM anomalies",
                (time.time() - 86400,),
            ).fetchone()
            total_anomalies = int(row[0] or 0) if row else 0
            critical_24h = int(row[1] or 0) if row else 0
            conn.close()
        except Exception:
            with self._lock:
                cutoff_24h = time.time() - 86400
                total_anomalies = len(self._recent_anomalies)
                critical_24h = sum(
                    1 for a in self._recent_anomalies
                    if a.severity == 'critical' and a.detected_at >= cutoff_24h
                )

        out = {
            "total_apps_profiled": total_apps,
            "trained_apps_count": trained_apps,
            "training_in_progress": total_apps - trained_apps,
            "total_anomalies_detected": total_anomalies,
            "critical_anomalies_24h": critical_24h
        }
        with self._lock:
            self._stats_cache = (anom_gen, total_apps, trained_apps, now_bucket, out)
        return dict(out)
