"""
Vitorius Antivirus - Email Dark Web & Data Breach Monitoring Engine
Monitors up to 999 user email addresses against continuously updated dark web threat feeds,
compromised credential dumps, and breach intelligence sources (XposedOrNot, DeHashed/HIBP datasets).
"""

import os
import sys
import re
import json
import time
import logging
import sqlite3
import threading
import urllib.request
import urllib.error
import urllib.parse
from pathlib import Path
from typing import Dict, Any, List, Optional, Tuple
from backend.time_utils import local_now_iso

logger = logging.getLogger('vitorius.win.darkweb')

from backend.profiles_win import DATA_DIR, FirewallLogger
from backend.paths import ensure_seeded_data

MAX_MONITORED_EMAILS = 999

# Primary live threat intelligence endpoints for dark web credential exposures
XPOSEDORNOT_CHECK_API = "https://api.xposedornot.com/v1/check-email/{email}"
XPOSEDORNOT_BREACHES_API = "https://api.xposedornot.com/v1/breaches"


class DarkWebMonitor:
    """
    Manages dark web exposure monitoring for up to 999 email accounts,
    pulling updates from live breach feeds and logging compromised credentials.
    """

    EMAIL_REGEX = re.compile(r"^[a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+$")

    def __init__(
        self,
        data_dir: Optional[Path] = None,
        fw_logger: Optional[FirewallLogger] = None,
        check_interval_hours: int = 6,
        alert_callback=None
    ):
        self.data_dir = Path(data_dir) if data_dir is not None else ensure_seeded_data()
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.db_path = self.data_dir / "darkweb_monitor.db"
        if data_dir is None and not self.db_path.exists():
            legacy_db = DATA_DIR / "darkweb_monitor.db"
            if legacy_db.exists():
                try:
                    import shutil
                    shutil.copy2(legacy_db, self.db_path)
                except Exception as e:
                    logger.debug(f"Legacy DarkWeb DB migration notice: {e}")
        self.fw_logger = fw_logger or FirewallLogger()
        self.check_interval_sec = max(3600, check_interval_hours * 3600)
        self.alert_callback = alert_callback

        self._lock = threading.RLock()
        self._sync_lock = threading.Lock()
        self._sync_in_progress = False
        self._last_check_status: Dict[str, Any] = {}
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._breach_catalog_cache: Dict[str, Dict[str, Any]] = {}
        self._db_gen: int = 0
        self._emails_cache: Optional[Tuple[int, List[Dict[str, Any]]]] = None
        self._stats_cache: Optional[Tuple[int, Dict[str, Any]]] = None

        self._init_db()

    def is_syncing(self) -> bool:
        with self._lock:
            return self._sync_in_progress

    def get_last_check_status(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._last_check_status)

    def _open_db(self, timeout: float = 10.0) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=timeout)
        try:
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA busy_timeout=5000")
        except Exception:
            pass
        return conn

    def _invalidate_read_cache(self) -> None:
        self._db_gen += 1
        self._emails_cache = None
        self._stats_cache = None

    def _init_db(self):
        """Initializes SQLite database schemas for dark web monitoring."""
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
                CREATE TABLE IF NOT EXISTS monitored_emails (
                    email TEXT PRIMARY KEY,
                    added_at TEXT NOT NULL,
                    last_checked TEXT,
                    breach_count INTEGER DEFAULT 0,
                    is_compromised INTEGER DEFAULT 0
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS breach_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    email TEXT NOT NULL,
                    breach_name TEXT NOT NULL,
                    breach_date TEXT,
                    domain TEXT,
                    leaked_data TEXT,
                    description TEXT,
                    detected_at TEXT NOT NULL,
                    UNIQUE(email, breach_name)
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS breach_catalog (
                    breach_name TEXT PRIMARY KEY,
                    domain TEXT,
                    breach_date TEXT,
                    leaked_data TEXT,
                    description TEXT,
                    updated_at TEXT NOT NULL
                )
            """)
            conn.commit()
            conn.close()
            with self._lock:
                self._invalidate_read_cache()
        except Exception as e:
            logger.error(f"Failed to initialize dark web database: {e}")

    def add_email(self, email: str) -> Tuple[bool, str]:
        """
        Adds an email to dark web monitoring. Enforces maximum of MAX_MONITORED_EMAILS (999) emails.
        """
        clean_email = email.strip().lower()
        if not clean_email or not self.EMAIL_REGEX.match(clean_email):
            return False, "Invalid email address format."

        with self._lock:
            current_emails = self.get_monitored_emails()
            if any(e["email"] == clean_email for e in current_emails):
                return False, f"Email '{clean_email}' is already being monitored."

            if len(current_emails) >= MAX_MONITORED_EMAILS:
                return False, f"Maximum limit of {MAX_MONITORED_EMAILS} monitored emails reached. Please remove an email first."

            try:
                conn = self._open_db()
                cur = conn.cursor()
                now_iso = local_now_iso()
                cur.execute(
                    "INSERT INTO monitored_emails (email, added_at, last_checked, breach_count, is_compromised) VALUES (?, ?, ?, 0, 0)",
                    (clean_email, now_iso, "Never")
                )
                conn.commit()
                conn.close()
                self._invalidate_read_cache()

                self.fw_logger.log_event(
                    "darkweb_email_added", "info",
                    f"Added email to DarkWeb monitoring: {clean_email} ({len(current_emails) + 1}/{MAX_MONITORED_EMAILS})"
                )
                logger.info(f"Added email for DarkWeb monitoring: {clean_email}")
                return True, f"Email '{clean_email}' successfully added to DarkWeb monitoring ({len(current_emails) + 1}/{MAX_MONITORED_EMAILS})."
            except Exception as e:
                logger.error(f"Failed to add email {clean_email}: {e}")
                return False, f"Database error: {e}"

    def remove_email(self, email: str) -> Tuple[bool, str]:
        """Removes an email and its breach records from dark web monitoring."""
        clean_email = email.strip().lower()
        with self._lock:
            try:
                conn = self._open_db()
                cur = conn.cursor()
                cur.execute("DELETE FROM monitored_emails WHERE email = ?", (clean_email,))
                cur.execute("DELETE FROM breach_records WHERE email = ?", (clean_email,))
                conn.commit()
                conn.close()
                self._invalidate_read_cache()

                self.fw_logger.log_event("darkweb_email_removed", "info", f"Removed email from DarkWeb monitoring: {clean_email}")
                return True, f"Removed '{clean_email}' from DarkWeb monitoring."
            except Exception as e:
                logger.error(f"Failed to remove email {clean_email}: {e}")
                return False, f"Database error: {e}"

    def get_monitored_emails(self) -> List[Dict[str, Any]]:
        """Returns all monitored emails (at most MAX_MONITORED_EMAILS)."""
        with self._lock:
            gen = self._db_gen
            cached = self._emails_cache
            if cached is not None and cached[0] == gen:
                return [dict(r) for r in cached[1]]
        try:
            conn = self._open_db()
            cur = conn.cursor()
            cur.execute("SELECT email, added_at, last_checked, breach_count, is_compromised FROM monitored_emails ORDER BY added_at DESC")
            rows = cur.fetchall()
            conn.close()

            results = []
            for r in rows:
                results.append({
                    "email": r[0],
                    "added_at": r[1],
                    "last_checked": r[2] or "Never",
                    "breach_count": r[3] or 0,
                    "is_compromised": bool(r[4])
                })
            with self._lock:
                if self._db_gen == gen:
                    self._emails_cache = (gen, [dict(r) for r in results])
            return results
        except Exception as e:
            logger.error(f"Failed to query monitored emails: {e}")
            return []

    def get_breaches_for_email(self, email: str) -> List[Dict[str, Any]]:
        """Returns all recorded breach instances for a specific email."""
        clean_email = email.strip().lower()
        try:
            conn = self._open_db()
            cur = conn.cursor()
            cur.execute("""
                SELECT breach_name, breach_date, domain, leaked_data, description, detected_at
                FROM breach_records
                WHERE email = ?
                ORDER BY breach_date DESC
            """, (clean_email,))
            rows = cur.fetchall()
            conn.close()

            results = []
            for r in rows:
                results.append({
                    "breach_name": r[0],
                    "breach_date": r[1] or "Unknown",
                    "domain": r[2] or "Unknown",
                    "leaked_data": r[3] or "Credentials, Passwords",
                    "description": r[4] or "Compromised in verified dark web paste/breach.",
                    "detected_at": r[5]
                })
            return results
        except Exception as e:
            logger.error(f"Failed to query breach records for {clean_email}: {e}")
            return []

    def get_all_breaches(self) -> List[Dict[str, Any]]:
        """Returns all recorded breach instances across all monitored accounts."""
        try:
            conn = self._open_db()
            cur = conn.cursor()
            cur.execute("""
                SELECT email, breach_name, breach_date, domain, leaked_data, description, detected_at
                FROM breach_records
                ORDER BY detected_at DESC
            """)
            rows = cur.fetchall()
            conn.close()

            results = []
            for r in rows:
                results.append({
                    "email": r[0],
                    "breach_name": r[1],
                    "breach_date": r[2] or "Unknown",
                    "domain": r[3] or "Unknown",
                    "leaked_data": r[4] or "Credentials",
                    "description": r[5] or "Compromised in dark web dump.",
                    "detected_at": r[6]
                })
            return results
        except Exception as e:
            logger.error(f"Failed to query all breaches: {e}")
            return []

    def get_stats(self) -> Dict[str, Any]:
        """Returns overview statistics for the dark web monitoring page."""
        with self._lock:
            gen = self._db_gen
            cached = self._stats_cache
            if cached is not None and cached[0] == gen:
                return dict(cached[1])
        emails = self.get_monitored_emails()
        compromised = sum(1 for e in emails if e["is_compromised"])
        total_breaches = sum(e["breach_count"] for e in emails)

        last_sync = "Never"
        checked_dates = [e["last_checked"] for e in emails if e["last_checked"] != "Never"]
        if checked_dates:
            last_sync = max(checked_dates)

        stats = {
            "total_monitored": len(emails),
            "max_allowed": MAX_MONITORED_EMAILS,
            "compromised_accounts": compromised,
            "total_breaches_found": total_breaches,
            "last_sync": last_sync
        }
        with self._lock:
            if self._db_gen == gen:
                self._stats_cache = (gen, stats)
        return dict(stats)

    def _sync_breach_catalog(self, timeout: int = 10):
        """Fetches and caches updated breach definitions and leaked data classes."""
        try:
            req = urllib.request.Request(
                XPOSEDORNOT_BREACHES_API,
                headers={"User-Agent": "CrazyAlchemy27/1.0"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    raw = resp.read().decode('utf-8')
                    data = json.loads(raw)
                    breach_list = data.get("exposedBreaches", [])
                    now_iso = local_now_iso()

                    conn = self._open_db()
                    try:
                        cur = conn.cursor()
                        for b in breach_list:
                            name = b.get("breachID", "")
                            if not name:
                                continue
                            domain = b.get("domain", "")
                            b_date = b.get("breachDate", "")
                            raw_xd = b.get("xposedData")
                            if isinstance(raw_xd, list):
                                exposed = ", ".join(str(x) for x in raw_xd if x) or "Passwords, Emails"
                            elif isinstance(raw_xd, str) and raw_xd.strip():
                                exposed = raw_xd.strip()
                            else:
                                exposed = "Passwords, Emails"
                            desc = b.get("xposureDetails", "")

                            with self._lock:
                                self._breach_catalog_cache[name.lower()] = {
                                    "domain": domain,
                                    "breach_date": b_date,
                                    "leaked_data": exposed,
                                    "description": desc
                                }

                            cur.execute("""
                                INSERT OR REPLACE INTO breach_catalog
                                (breach_name, domain, breach_date, leaked_data, description, updated_at)
                                VALUES (?, ?, ?, ?, ?, ?)
                            """, (name, domain, b_date, exposed, desc, now_iso))
                        conn.commit()
                    finally:
                        conn.close()

                    logger.info(f"Synchronized {len(breach_list)} updated dark web breach definitions.")
        except Exception as e:
            logger.debug(f"Breach catalog synchronization notice: {e}")

    def check_email_live(self, email: str, timeout: int = 12) -> List[Dict[str, Any]]:
        """
        Queries updated live breach intelligence sources for a specific email address.
        Records discovered breaches and updates compromised status.
        """
        clean_email = email.strip().lower()
        logger.info(f"Checking live dark web feeds for: {clean_email}")

        # Ensure breach definitions are populated
        if not self._breach_catalog_cache:
            self._sync_breach_catalog(timeout=5)

        discovered_breaches = []
        lookup_ok = False
        last_error = ""
        encoded_email = urllib.parse.quote(clean_email, safe="")
        url = XPOSEDORNOT_CHECK_API.format(email=encoded_email)
        req = urllib.request.Request(
            url,
            headers={
                "User-Agent": "CrazyAlchemy27/1.0",
                "Accept": "application/json"
            }
        )

        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    raw = resp.read().decode('utf-8')
                    result = json.loads(raw)
                    if isinstance(result, dict) and "breaches" in result:
                        lookup_ok = True
                        breaches_raw = result.get("breaches", [])
                        if isinstance(breaches_raw, list):
                            # Some endpoints return [["Breach1", "Breach2"]] or ["Breach1", "Breach2"]
                            if breaches_raw and isinstance(breaches_raw[0], list):
                                names = breaches_raw[0]
                            else:
                                names = breaches_raw

                            with self._lock:
                                catalog_snap = dict(self._breach_catalog_cache)
                            for b_name in names:
                                if isinstance(b_name, str) and b_name.strip():
                                    b_clean = b_name.strip()
                                    meta = catalog_snap.get(b_clean.lower(), {})
                                    discovered_breaches.append({
                                        "breach_name": b_clean,
                                        "domain": meta.get("domain", "Unknown"),
                                        "breach_date": meta.get("breach_date", "Recent"),
                                        "leaked_data": meta.get("leaked_data", "Credentials, Passwords, PII"),
                                        "description": meta.get("description", "Exposed in verified dark web paste/database leak.")
                                    })
                    else:
                        last_error = str(result.get("Error") or result.get("error") or "Unexpected response format")
                        logger.warning(f"Live breach check returned unexpected payload for {clean_email}: {last_error}")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                # 404 means email is clean in database!
                lookup_ok = True
                logger.info(f"Email {clean_email} is clean (no exposures found in live feeds).")
            else:
                last_error = f"HTTP {e.code}"
                logger.warning(f"Live breach check HTTP {e.code} for {clean_email}")
        except Exception as e:
            last_error = str(e)
            logger.warning(f"Live breach check network error for {clean_email}: {e}")

        with self._lock:
            self._last_check_status = {
                "email": clean_email,
                "ok": lookup_ok,
                "error": last_error,
                "breaches_found": len(discovered_breaches) if lookup_ok else None,
            }

        # Preserve prior compromised/breach state when remote API lookup failed
        if not lookup_ok:
            return []

        # Update database with confirmed findings
        now_iso = local_now_iso()
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=15.0)
            cur = conn.cursor()

            # Guard against concurrent email removal while live HTTP query ran
            still_monitored = cur.execute(
                "SELECT 1 FROM monitored_emails WHERE email = ?", (clean_email,)
            ).fetchone()
            if not still_monitored:
                conn.close()
                logger.debug(f"Skipping DarkWeb persistence for {clean_email}: removed during lookup")
                return discovered_breaches

            new_breaches_count = 0
            for b in discovered_breaches:
                try:
                    cur.execute("""
                        INSERT INTO breach_records
                        (email, breach_name, breach_date, domain, leaked_data, description, detected_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (clean_email, b["breach_name"], b["breach_date"], b["domain"], b["leaked_data"], b["description"], now_iso))
                    new_breaches_count += 1
                except sqlite3.IntegrityError:
                    # Already recorded breach
                    pass

            actual_breach_count = cur.execute(
                "SELECT COUNT(*) FROM breach_records WHERE email = ?", (clean_email,)
            ).fetchone()[0]
            is_comp = 1 if actual_breach_count > 0 else 0
            cur.execute("""
                UPDATE monitored_emails
                SET last_checked = ?, breach_count = ?, is_compromised = ?
                WHERE email = ?
            """, (now_iso, actual_breach_count, is_comp, clean_email))

            conn.commit()
            conn.close()
            with self._lock:
                self._invalidate_read_cache()

            if new_breaches_count > 0:
                self.fw_logger.log_event(
                    "darkweb_breach_detected", "critical",
                    f"DarkWeb Alert: {clean_email} found in {new_breaches_count} new breach(es)!",
                    details={"email": clean_email, "breaches": [b["breach_name"] for b in discovered_breaches]}
                )
                if self.alert_callback:
                    try:
                        self.alert_callback(clean_email, discovered_breaches)
                    except Exception as cb_err:
                        logger.debug(f"DarkWeb alert callback failed: {cb_err}")

        except Exception as e:
            logger.error(f"Error persisting breach results for {clean_email}: {e}")

        return discovered_breaches

    def check_all_monitored_live(self) -> Dict[str, Any]:
        """
        Synchronizes all monitored emails (up to 999) against live updated sources.
        Serialized to avoid overlapping API scans.
        """
        with self._sync_lock:
            with self._lock:
                self._sync_in_progress = True
            try:
                emails = self.get_monitored_emails()
                if not emails:
                    logger.debug("DarkWeb live sync skipped: no monitored email accounts configured.")
                    return {
                        "emails_checked": 0,
                        "total_breaches": 0,
                        "failed_lookups": 0,
                        "synced_at": local_now_iso(),
                    }
                logger.info(f"Performing DarkWeb live sync across {len(emails)} monitored accounts...")

                # Update breach catalog first
                self._sync_breach_catalog(timeout=10)

                total_checked = 0
                total_breaches = 0
                failed_lookups = 0

                for e in emails:
                    target = e["email"]
                    found = self.check_email_live(target)
                    status = self.get_last_check_status()
                    if status.get("email") == target.lower() and not status.get("ok"):
                        failed_lookups += 1
                    total_checked += 1
                    total_breaches += len(found)
                    # Polite rate-limiting between API calls
                    time.sleep(0.4)

                return {
                    "emails_checked": total_checked,
                    "total_breaches": total_breaches,
                    "failed_lookups": failed_lookups,
                    "synced_at": local_now_iso()
                }
            finally:
                with self._lock:
                    self._sync_in_progress = False

    def start(self):
        """Starts background periodic dark web synchronization thread."""
        with self._lock:
            if self._running:
                return
            self._running = True
            if not hasattr(self, "_stop_event"):
                self._stop_event = threading.Event()
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._monitor_loop, daemon=True, name="darkweb-monitor-loop")
            self._thread.start()
        logger.info("DarkWeb Identity Shield & Breach Monitor activated.")

    def stop(self):
        """Stops background dark web synchronization thread."""
        with self._lock:
            self._running = False
            ev = getattr(self, "_stop_event", None)
            if ev is not None:
                ev.set()
        if self._thread:
            self._thread.join(timeout=3)
        logger.info("DarkWeb Identity Shield stopped.")

    def _monitor_loop(self):
        """Continuous background thread periodically querying updated threat feeds."""
        ev = getattr(self, "_stop_event", None) or threading.Event()
        # Stagger initial remote sync slightly so app startup & UI painting finish smoothly first.
        if ev.wait(10.0):
            return
        while True:
            with self._lock:
                if not self._running:
                    break

            try:
                self.check_all_monitored_live()
            except Exception as e:
                logger.error(f"Error during scheduled DarkWeb feed sync: {e}")

            if ev.wait(max(5.0, float(self.check_interval_sec))):
                return
