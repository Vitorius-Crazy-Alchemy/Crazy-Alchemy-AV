"""
Crazy Alchemy Antivirus - Online Incremental Signature Updater
Fetches malware hash signatures from Abuse.ch threat repositories (MalwareBazaar, ThreatFox, URLhaus)
and high-speed community mirrors to keep local threat signatures continuously updated.
Supports scheduled auto-updating every 2, 5, 12, or 24 hours.
"""

import os
import sys
import csv
import io
import gzip
import ssl
import subprocess
import sqlite3
import tempfile
import zipfile
import json
import logging
import time
import threading
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, Tuple, Optional, List, Set, Iterator

logger = logging.getLogger('vitorius.win.updater')

# Free API endpoints, bulk exports and community threat intelligence mirrors
MALWAREBAZAAR_RECENT_API = "https://mb-api.abuse.ch/api/v1/"
MALWAREBAZAAR_EXPORT_RECENT_URL = "https://mb-api.abuse.ch/v2/files/exports/{api_key}/recent.csv"
MALWAREBAZAAR_EXPORT_FULL_URL = "https://mb-api.abuse.ch/v2/files/exports/{api_key}/full.csv.zip"
THREATFOX_EXPORT_RECENT_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{api_key}/recent.csv"
THREATFOX_EXPORT_FULL_URL = "https://threatfox-api.abuse.ch/v2/files/exports/{api_key}/full.csv.zip"
THREATFOX_IOCS_API = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS_PAYLOADS_API = "https://urlhaus-api.abuse.ch/v1/payloads/recent/"
URLHAUS_MIRROR_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/sources/urlhaus.abuse.ch.sha256.txt"
MALWAREBAZAAR_MIRROR_RECENT_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/sources/bazaar.abuse.ch.sha256.txt"
COMMUNITY_SHA256_FEED_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt"
COMMUNITY_SHA256_FEED_PART2_URL = "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt"

_USER_AGENT = "CrazyAlchemy-AV/3.1.6 (Windows 11 x64)"
_HEX_CHARS = frozenset("0123456789abcdef")


def build_windows_ssl_context() -> ssl.SSLContext:
    """Creates a strict TLS verification context enriched with Windows ROOT and CA intermediate stores."""
    ctx = ssl.create_default_context()
    if sys.platform == "win32" and hasattr(ssl, "enum_certificates"):
        for store_name in ("ROOT", "CA"):
            try:
                for cert_bytes, enc, _ in ssl.enum_certificates(store_name):
                    if enc == "x509_asn":
                        try:
                            ctx.load_verify_locations(cadata=cert_bytes)
                        except Exception:
                            pass
            except Exception:
                pass
    return ctx


def _warm_windows_aia_origin(url: str) -> None:
    """
    On Windows, prompts Schannel/CryptoAPI AIA caching for the bare HTTPS origin (without any path or headers)
    when Python hits a missing intermediate CA error, keeping full TLS verification enabled.
    """
    if sys.platform != "win32":
        return
    try:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme != "https" or not parsed.netloc:
            return
        origin = f"https://{parsed.netloc}/"
        subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                f"try {{ Invoke-WebRequest -Uri '{origin}' -Method Head -UseBasicParsing -TimeoutSec 8 | Out-Null }} catch {{}}"
            ],
            capture_output=True,
            creationflags=0x08000000,
            timeout=12,
        )
    except Exception:
        pass


def urlopen_with_windows_ca(req: urllib.request.Request, timeout: int = 20):
    """
    Executes urllib.request.urlopen using Windows' trusted ROOT and CA stores, automatically
    warming missing AIA intermediate certs once if CERTIFICATE_VERIFY_FAILED occurs on Windows.
    """
    ctx = build_windows_ssl_context()
    try:
        return urllib.request.urlopen(req, timeout=timeout, context=ctx)
    except TypeError:
        return urllib.request.urlopen(req, timeout=timeout)
    except urllib.error.URLError as err:
        if sys.platform == "win32" and "CERTIFICATE_VERIFY_FAILED" in str(err):
            full_url = req.full_url if hasattr(req, "full_url") else str(req)
            _warm_windows_aia_origin(full_url)
            ctx2 = build_windows_ssl_context()
            return urllib.request.urlopen(req, timeout=timeout, context=ctx2)
        raise

# Supported periodic auto-update intervals (in hours)
ALLOWED_UPDATE_INTERVALS: List[int] = [2, 5, 12, 24]
DEFAULT_UPDATE_INTERVAL_HOURS: int = 12


class SignatureUpdater:
    """
    Manages online synchronization of malware hash signatures across Abuse.ch repositories
    (MalwareBazaar bulk export & API, ThreatFox IOCs, and URLhaus payloads) as well as
    verified high-speed community mirrors.
    """

    def __init__(
        self,
        db_path: Path,
        interval_hours: int = DEFAULT_UPDATE_INTERVAL_HOURS,
        fw_logger=None,
        on_update_callback=None,
        api_key: Optional[str] = None
    ):
        self.db_path = db_path
        self.fw_logger = fw_logger
        self.on_update_callback = on_update_callback
        self.api_key = (api_key or os.environ.get("MALWAREBAZAAR_API_KEY") or os.environ.get("ABUSE_CH_API_KEY") or "").strip() or None

        self.interval_hours = interval_hours if interval_hours in ALLOWED_UPDATE_INTERVALS else DEFAULT_UPDATE_INTERVAL_HOURS

        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._last_attempt: Optional[str] = None
        self._last_status: Optional[str] = None

    def set_api_key(self, api_key: Optional[str]):
        """Sets or clears the Abuse.ch / MalwareBazaar Auth-Key."""
        with self._lock:
            self.api_key = (api_key or "").strip() or None
        logger.info("Threat intelligence Auth-Key configured.")

    def get_api_key(self) -> Optional[str]:
        """Returns the configured Abuse.ch / MalwareBazaar Auth-Key, if any."""
        with self._lock:
            return self.api_key

    def set_interval(self, hours: int) -> bool:
        """
        Sets the auto-update interval. Must be one of 2, 5, 12, or 24 hours.
        Returns True if updated successfully, False if interval is invalid.
        """
        if hours not in ALLOWED_UPDATE_INTERVALS:
            logger.warning(f"Invalid auto-update interval: {hours}. Allowed intervals: {ALLOWED_UPDATE_INTERVALS}")
            return False

        with self._lock:
            self.interval_hours = hours

        logger.info(f"Virus scanner auto-update interval set to every {hours} hours.")
        if self.fw_logger:
            self.fw_logger.log_event(
                "updater_interval_changed", "info",
                f"Virus scanner auto-update frequency configured to every {hours} hours"
            )
        return True

    def get_interval(self) -> int:
        """Returns the current auto-update interval in hours."""
        with self._lock:
            return self.interval_hours

    def start_auto_update(self, interval_hours: Optional[int] = None, on_update_callback=None):
        """Starts periodic background signature synchronization thread."""
        with self._lock:
            if interval_hours is not None:
                if interval_hours in ALLOWED_UPDATE_INTERVALS:
                    self.interval_hours = interval_hours
                else:
                    logger.warning(f"Ignored invalid interval {interval_hours}; using {self.interval_hours}h")

            if on_update_callback is not None:
                self.on_update_callback = on_update_callback

            if self._running:
                return

            self._running = True
            self._thread = threading.Thread(target=self._auto_update_loop, daemon=True, name="signature-auto-updater")
            self._thread.start()

        logger.info(f"Malware signature auto-updater started (every {self.interval_hours} hours).")

    def stop_auto_update(self):
        """Stops periodic background signature synchronization thread."""
        with self._lock:
            if not self._running:
                return
            self._running = False

        if self._thread:
            self._thread.join(timeout=3)
        logger.info("Malware signature auto-updater stopped.")

    def is_auto_update_running(self) -> bool:
        """Returns True if the background auto-update thread is active."""
        with self._lock:
            return self._running

    def _auto_update_loop(self):
        """Continuous background loop executing periodic signature updates."""
        logger.info(f"Signature auto-update loop active (interval: every {self.interval_hours} hours).")
        while True:
            with self._lock:
                if not self._running:
                    break
                current_interval = self.interval_hours

            # Execute online signature update
            try:
                now_str = datetime.now(timezone.utc).isoformat()
                self._last_attempt = now_str
                ok, msg, count = self.update_signatures()
                self._last_status = msg

                if self.fw_logger:
                    self.fw_logger.log_event(
                        "signature_auto_update",
                        "info" if ok else "warning",
                        f"Signature auto-update ({current_interval}h schedule): {msg} (+{count} signatures)"
                    )

                if self.on_update_callback:
                    try:
                        self.on_update_callback(ok, msg, count)
                    except Exception as cb_err:
                        logger.debug(f"Error in auto-update callback: {cb_err}")

            except Exception as e:
                logger.error(f"Error during scheduled signature update: {e}")
                self._last_status = str(e)

            # Sleep in 5-second slices up to current_interval * 3600 seconds,
            # allowing immediate termination or prompt response to interval changes
            total_seconds = max(60, current_interval * 3600)
            elapsed = 0
            while elapsed < total_seconds:
                with self._lock:
                    if not self._running:
                        return
                    if self.interval_hours != current_interval:
                        break
                time.sleep(5)
                elapsed += 5

    def get_stats(self) -> Dict[str, Any]:
        """Returns database statistics (total signatures, last sync date, auto-update status)."""
        stats: Dict[str, Any] = {
            "total_signatures": 0,
            "last_sync": "Never",
            "version": "3.1.6",
            "auto_update_enabled": self._running,
            "interval_hours": self.interval_hours,
            "allowed_intervals": list(ALLOWED_UPDATE_INTERVALS),
            "last_attempt": self._last_attempt,
            "last_status": self._last_status
        }

        if not self.db_path.exists():
            return stats

        conn = None
        try:
            conn = sqlite3.connect(str(self.db_path), timeout=10.0)
            cur = conn.cursor()
            try:
                cur.execute("SELECT COUNT(*) FROM signatures")
                row = cur.fetchone()
                if row:
                    stats["total_signatures"] = row[0]
            except sqlite3.OperationalError:
                pass

            try:
                cur.execute("SELECT value FROM sync_meta WHERE key = 'last_sync'")
                meta_row = cur.fetchone()
                if meta_row:
                    stats["last_sync"] = meta_row[0]
            except sqlite3.OperationalError:
                pass

            return stats
        except Exception as e:
            logger.error(f"Error querying signature stats: {e}")
            stats["last_sync"] = "Error"
            return stats
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    def _ensure_tables_and_get_cols(self, cur) -> List[str]:
        cur.execute("""
            CREATE TABLE IF NOT EXISTS signatures (
                hash_sha256 TEXT PRIMARY KEY,
                hash_md5 TEXT,
                malware_family TEXT NOT NULL,
                threat_category TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'critical',
                source TEXT NOT NULL,
                date_added TEXT NOT NULL
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_md5 ON signatures(hash_md5)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_sig_family ON signatures(malware_family)")
        cur.execute("""
            CREATE TABLE IF NOT EXISTS sync_meta (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at TEXT
            )
        """)
        cur.execute("PRAGMA table_info(signatures)")
        return [r[1] for r in cur.fetchall()]

    def _insert_signature(self, cur, cols: List[str], sha256: str, md5: str, family: str, category: str, severity: str, source: str, date_str: str) -> int:
        """Single-row insertion helper kept for compatibility."""
        if not sha256 and not md5:
            return 0
        sha_clean = (sha256 or '').lower().strip()
        md5_clean = (md5 or '').lower().strip()
        fam_clean = family or 'Trojan.Generic'
        cat_clean = category or 'Malware'
        sev_clean = severity or 'critical'
        src_clean = source or 'MalwareBazaar'

        if 'hash_sha256' in cols:
            cur.execute(
                "INSERT OR IGNORE INTO signatures (hash_sha256, hash_md5, malware_family, threat_category, severity, source, date_added) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sha_clean, md5_clean, fam_clean, cat_clean, sev_clean, src_clean, date_str)
            )
        else:
            cur.execute(
                "INSERT OR IGNORE INTO signatures (sha256, md5, signature, category, severity, source, added_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (sha_clean, md5_clean, fam_clean, cat_clean, sev_clean, src_clean, date_str)
            )
        return 1 if cur.rowcount > 0 else 0

    def _batch_insert_signatures(
        self,
        cur,
        cols: List[str],
        entries: List[Tuple[str, str, str, str, str, str]],
        date_str: str
    ) -> int:
        """
        High-performance deduplicating batch signature inserter.
        Each entry is (sha256, md5, family, category, severity, source).
        Uses executemany inside transaction for sub-second ingestion of tens of thousands of records.
        Returns count of new signatures actually inserted into SQLite.
        """
        if not entries:
            return 0

        unique_map: Dict[str, Tuple[str, str, str, str, str, str, str]] = {}
        for entry in entries:
            sha, md5, fam, cat, sev, src = entry
            sha_clean = (sha or "").strip().lower()
            md5_clean = (md5 or "").strip().lower()

            if len(sha_clean) != 64 and len(md5_clean) != 32:
                continue

            dedup_key = sha_clean if len(sha_clean) == 64 else f"md5:{md5_clean}"
            if dedup_key in unique_map:
                continue

            # Preserve unique PRIMARY KEY in hash_sha256 for MD5-only IOCs instead of colliding on ""
            pk_val = sha_clean if len(sha_clean) == 64 else dedup_key
            fam_clean = fam or "Trojan.Generic"
            cat_clean = cat or "Malware"
            sev_clean = sev or "critical"
            src_clean = src or "MalwareBazaar"

            unique_map[dedup_key] = (
                pk_val, md5_clean, fam_clean, cat_clean, sev_clean, src_clean, date_str
            )

        batch_list = list(unique_map.values())
        if not batch_list:
            return 0

        cur.execute("SELECT COUNT(*) FROM signatures")
        count_before = cur.fetchone()[0]

        chunk_size = 5000
        for i in range(0, len(batch_list), chunk_size):
            chunk = batch_list[i:i + chunk_size]
            if 'hash_sha256' in cols:
                cur.executemany(
                    "INSERT OR IGNORE INTO signatures "
                    "(hash_sha256, hash_md5, malware_family, threat_category, severity, source, date_added) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    chunk
                )
            else:
                cur.executemany(
                    "INSERT OR IGNORE INTO signatures "
                    "(sha256, md5, signature, category, severity, source, added_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    chunk
                )

        cur.execute("SELECT COUNT(*) FROM signatures")
        count_after = cur.fetchone()[0]
        return max(0, count_after - count_before)

    @staticmethod
    def _clean_cell(val: str) -> str:
        return (val or "").strip().strip('"\' \t\r\n')

    @staticmethod
    def _is_hex_hash(val: str, expected_len: int) -> bool:
        return len(val) == expected_len and all(c in _HEX_CHARS for c in val)

    def _iter_remote_csv_rows(
        self,
        url: str,
        timeout: int = 30,
        headers: Optional[Dict[str, str]] = None,
        label: str = "Abuse.ch Export"
    ) -> Iterator[List[str]]:
        """
        Streams a remote Abuse.ch CSV, .gz, or .zip export and yields decoded CSV rows.
        Uses skipinitialspace=True because Abuse.ch formats exports with ', ' before quotes.
        """
        req_headers = {"User-Agent": _USER_AGENT, "Accept-Encoding": "gzip, deflate"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(url, headers=req_headers)

        tmp_file = None
        try:
            with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                if resp.status != 200:
                    return
                content_enc = (resp.headers.get("Content-Encoding") or "").lower()
                first_chunk = resp.read(65536)
                if not first_chunk:
                    return

                is_zip = url.lower().endswith(".zip") or first_chunk.startswith(b"PK")
                is_gzip = content_enc == "gzip" or first_chunk.startswith(b"\x1f\x8b")

                tmp_file = tempfile.TemporaryFile()
                tmp_file.write(first_chunk)
                while True:
                    chunk = resp.read(262144)
                    if not chunk:
                        break
                    tmp_file.write(chunk)
                tmp_file.seek(0)

                if is_zip:
                    with zipfile.ZipFile(tmp_file) as zf:
                        csv_members = [n for n in zf.namelist() if n.lower().endswith(".csv")] or zf.namelist()
                        if not csv_members:
                            return
                        with zf.open(csv_members[0]) as member:
                            text_stream = io.TextIOWrapper(member, encoding="utf-8", errors="ignore", newline="")
                            for row in csv.reader(text_stream, skipinitialspace=True):
                                yield row
                elif is_gzip:
                    with gzip.GzipFile(fileobj=tmp_file) as gz:
                        text_stream = io.TextIOWrapper(gz, encoding="utf-8", errors="ignore", newline="")
                        for row in csv.reader(text_stream, skipinitialspace=True):
                            yield row
                else:
                    text_stream = io.TextIOWrapper(tmp_file, encoding="utf-8", errors="ignore", newline="")
                    for row in csv.reader(text_stream, skipinitialspace=True):
                        yield row
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                logger.warning(f"{label} HTTP {e.code}: Invalid or unauthorized Auth-Key.")
            else:
                logger.warning(f"{label} HTTP {e.code}: {e.reason}")
        except Exception as e:
            logger.warning(f"{label} fetch notice: {e}")
        finally:
            if tmp_file is not None:
                try:
                    tmp_file.close()
                except Exception:
                    pass

    def _parse_malwarebazaar_rows(
        self, rows: Iterator[List[str]], source_label: str = "MalwareBazaar.Export"
    ) -> Iterator[Tuple[str, str, str, str, str, str]]:
        """Extracts normalized signature tuples from MalwareBazaar CSV export rows."""
        sha_idx, md5_idx, sig_idx, type_idx = 1, 2, 8, 6
        for row in rows:
            if not row:
                continue
            if row[0].lstrip().startswith("#"):
                header_line = ",".join(row).lower()
                if "sha256_hash" in header_line:
                    cols = [c.strip().strip('#"\' ').lower() for c in row]
                    if "sha256_hash" in cols:
                        sha_idx = cols.index("sha256_hash")
                    if "md5_hash" in cols:
                        md5_idx = cols.index("md5_hash")
                    if "signature" in cols:
                        sig_idx = cols.index("signature")
                    if "file_type_guess" in cols:
                        type_idx = cols.index("file_type_guess")
                continue

            if len(row) <= sha_idx:
                continue

            sha = self._clean_cell(row[sha_idx]).lower()
            md5 = self._clean_cell(row[md5_idx]).lower() if len(row) > md5_idx else ""
            if not self._is_hex_hash(sha, 64) and not self._is_hex_hash(md5, 32):
                continue

            sig = self._clean_cell(row[sig_idx]) if len(row) > sig_idx else ""
            if sig in ("n/a", "None", "null"):
                sig = ""
            ftype = self._clean_cell(row[type_idx]) if len(row) > type_idx else ""
            family = sig or ftype or "Trojan.Generic"
            yield (sha if self._is_hex_hash(sha, 64) else "", md5 if self._is_hex_hash(md5, 32) else "", family, "Malware", "critical", source_label)

    def _parse_threatfox_rows(
        self, rows: Iterator[List[str]], source_label: str = "Abuse.ch.ThreatFox"
    ) -> Iterator[Tuple[str, str, str, str, str, str]]:
        """Extracts SHA-256 and MD5 file hash IOCs from ThreatFox CSV export rows."""
        ioc_idx, type_idx, fam_idx, threat_idx = 2, 3, 7, 4
        for row in rows:
            if not row:
                continue
            if row[0].lstrip().startswith("#"):
                cols = [c.strip().strip('#"\' ').lower() for c in row]
                if "ioc_value" in cols:
                    ioc_idx = cols.index("ioc_value")
                elif "ioc" in cols:
                    ioc_idx = cols.index("ioc")
                if "ioc_type" in cols:
                    type_idx = cols.index("ioc_type")
                if "malware_printable" in cols:
                    fam_idx = cols.index("malware_printable")
                if "threat_type" in cols:
                    threat_idx = cols.index("threat_type")
                continue

            if len(row) <= max(ioc_idx, type_idx):
                continue

            ioc_val = self._clean_cell(row[ioc_idx]).lower()
            ioc_type = self._clean_cell(row[type_idx]).lower()
            fam = (self._clean_cell(row[fam_idx]) if len(row) > fam_idx else "") or "Malware"
            ttype = (self._clean_cell(row[threat_idx]) if len(row) > threat_idx else "") or "Malware"

            if ioc_type in ("sha256_hash", "sha256") and self._is_hex_hash(ioc_val, 64):
                yield (ioc_val, "", fam, ttype, "critical", source_label)
            elif ioc_type in ("md5_hash", "md5") and self._is_hex_hash(ioc_val, 32):
                yield ("", ioc_val, fam, ttype, "critical", source_label)

    def _ingest_entry_stream_to_db(
        self,
        cur,
        cols: List[str],
        entries_iter: Iterator[Tuple[str, str, str, str, str, str]],
        date_str: str,
        batch_size: int = 25000
    ) -> Tuple[int, int]:
        """Streams potentially very large entry iterators into SQLite in bounded chunks. Returns (fetched_count, added_count)."""
        fetched = 0
        added = 0
        buf: List[Tuple[str, str, str, str, str, str]] = []
        for entry in entries_iter:
            buf.append(entry)
            fetched += 1
            if len(buf) >= batch_size:
                added += self._batch_insert_signatures(cur, cols, buf, date_str)
                buf.clear()
        if buf:
            added += self._batch_insert_signatures(cur, cols, buf, date_str)
        return fetched, added

    def _fetch_malwarebazaar_export(self, api_key: str, timeout: int = 25, full: bool = False) -> List[Tuple[str, str, str, str, str, str]]:
        """
        Fetches Abuse.ch MalwareBazaar recent additions (last 48 hours) bulk CSV export.
        Requires an authenticated Auth-Key. Returns list of (sha256, md5, family, category, severity, source).
        """
        if not api_key:
            return []
        url = (MALWAREBAZAAR_EXPORT_FULL_URL if full else MALWAREBAZAAR_EXPORT_RECENT_URL).format(api_key=api_key)
        rows = self._iter_remote_csv_rows(url, timeout=timeout, label="MalwareBazaar Export")
        entries = list(self._parse_malwarebazaar_rows(rows))
        logger.info(f"Retrieved {len(entries):,} threat hashes from MalwareBazaar {'full' if full else 'recent'} bulk export.")
        return entries

    def _fetch_malwarebazaar_api(self, api_key: Optional[str], selector: str = "100", timeout: int = 15) -> List[Tuple[str, str, str, str, str, str]]:
        """
        Queries official Abuse.ch MalwareBazaar JSON API for recent malware samples.
        """
        data_payload = f"query=get_recent&selector={selector}".encode('utf-8')
        headers = {
            "User-Agent": _USER_AGENT,
            "Content-Type": "application/x-www-form-urlencoded"
        }
        if api_key:
            headers["Auth-Key"] = api_key

        req = urllib.request.Request(MALWAREBAZAAR_RECENT_API, data=data_payload, headers=headers)
        entries: List[Tuple[str, str, str, str, str, str]] = []
        try:
            with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                if resp.status == 200:
                    res_json = json.loads(resp.read().decode('utf-8'))
                    if res_json.get('query_status') == 'ok':
                        for item in res_json.get('data', []):
                            sha = (item.get('sha256_hash') or '').strip().lower()
                            md5 = (item.get('md5_hash') or '').strip().lower()
                            family = item.get('signature') or item.get('file_type') or 'Trojan.Generic'
                            category = item.get('delivery_method') or 'Malware'
                            if self._is_hex_hash(sha, 64) or self._is_hex_hash(md5, 32):
                                entries.append((sha if self._is_hex_hash(sha, 64) else "", md5 if self._is_hex_hash(md5, 32) else "", family, category, 'critical', 'MalwareBazaar.API'))
            logger.info(f"Retrieved {len(entries):,} hashes from MalwareBazaar API (selector={selector}).")
        except Exception as e:
            logger.debug(f"MalwareBazaar API (selector={selector}) notice: {e}")
        return entries

    def _fetch_threatfox_hashes(self, api_key: Optional[str], timeout: int = 25, prefer_full: bool = True) -> List[Tuple[str, str, str, str, str, str]]:
        """
        Fetches malware file hashes from Abuse.ch ThreatFox (full export -> recent export -> live IOCs API).
        """
        entries: List[Tuple[str, str, str, str, str, str]] = []

        if api_key:
            export_candidates = (
                [(THREATFOX_EXPORT_FULL_URL, "full"), (THREATFOX_EXPORT_RECENT_URL, "recent")]
                if prefer_full else
                [(THREATFOX_EXPORT_RECENT_URL, "recent")]
            )
            for tpl, kind in export_candidates:
                url = tpl.format(api_key=api_key)
                parsed = list(self._parse_threatfox_rows(
                    self._iter_remote_csv_rows(url, timeout=timeout, label=f"ThreatFox {kind} Export")
                ))
                if parsed:
                    logger.info(f"Retrieved {len(parsed):,} file hashes from ThreatFox {kind} bulk export.")
                    return parsed

        # Live ThreatFox IOCs API fallback
        try:
            req_data = json.dumps({"query": "get_iocs", "days": 7}).encode("utf-8")
            headers = {
                "User-Agent": _USER_AGENT,
                "Content-Type": "application/json"
            }
            if api_key:
                headers["Auth-Key"] = api_key
            req = urllib.request.Request(THREATFOX_IOCS_API, data=req_data, headers=headers)
            with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                if resp.status == 200:
                    res_json = json.loads(resp.read().decode("utf-8"))
                    if res_json.get("query_status") == "ok":
                        for item in res_json.get("data", []):
                            ioc = (item.get("ioc") or "").strip().lower()
                            ioc_type = (item.get("ioc_type") or "").strip().lower()
                            fam = item.get("malware_printable") or "Malware"
                            threat = item.get("threat_type_desc") or item.get("threat_type") or "Malware"
                            if ioc_type in ("sha256_hash", "sha256") and self._is_hex_hash(ioc, 64):
                                entries.append((ioc, "", fam, threat, "critical", "ThreatFox.API"))
                            elif ioc_type in ("md5_hash", "md5") and self._is_hex_hash(ioc, 32):
                                entries.append(("", ioc, fam, threat, "critical", "ThreatFox.API"))
            if entries:
                logger.info(f"Retrieved {len(entries):,} file hashes from ThreatFox IOCs API.")
        except Exception as e:
            logger.debug(f"ThreatFox IOCs API query notice: {e}")

        return entries

    def _fetch_urlhaus_payloads(self, api_key: Optional[str], timeout: int = 20) -> List[Tuple[str, str, str, str, str, str]]:
        """
        Fetches malware payload hashes from Abuse.ch URLhaus API (and URLhaus community hash mirror fallback).
        """
        entries: List[Tuple[str, str, str, str, str, str]] = []

        if api_key:
            try:
                headers = {"User-Agent": _USER_AGENT, "Auth-Key": api_key}
                req = urllib.request.Request(URLHAUS_PAYLOADS_API, headers=headers)
                with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                    if resp.status == 200:
                        res_json = json.loads(resp.read().decode("utf-8"))
                        if res_json.get("query_status") == "ok":
                            for p in res_json.get("payloads", []):
                                sha = (p.get("sha256_hash") or "").strip().lower()
                                md5 = (p.get("md5_hash") or "").strip().lower()
                                sig = p.get("signature") or "Malware.Payload"
                                ftype = p.get("file_type") or "Payload"
                                if self._is_hex_hash(sha, 64) or self._is_hex_hash(md5, 32):
                                    entries.append((
                                        sha if self._is_hex_hash(sha, 64) else "",
                                        md5 if self._is_hex_hash(md5, 32) else "",
                                        sig, ftype, "critical", "URLhaus.Payload"
                                    ))
                if entries:
                    logger.info(f"Retrieved {len(entries):,} payload hashes from URLhaus API.")
                    return entries
            except Exception as e:
                logger.debug(f"URLhaus payloads API query notice: {e}")

        # Fallback to public URLhaus SHA-256 hash mirror
        try:
            req = urllib.request.Request(
                URLHAUS_MIRROR_URL,
                headers={"User-Agent": _USER_AGENT, "Range": "bytes=0-2097152"}
            )
            with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                if resp.status in (200, 206):
                    text = resp.read().decode("utf-8", errors="ignore")
                    for line in text.splitlines():
                        h = line.strip().lower()
                        if self._is_hex_hash(h, 64):
                            entries.append((h, "", "Malware.Payload", "Payload Delivery", "high", "URLhaus.Mirror"))
            if entries:
                logger.info(f"Retrieved {len(entries):,} payload hashes from URLhaus mirror feed.")
        except Exception as e:
            logger.debug(f"URLhaus mirror fallback notice: {e}")

        return entries

    def _fetch_community_mirrors(
        self,
        max_bytes: int = 2 * 1024 * 1024,
        timeout: int = 20,
        include_extended: bool = False
    ) -> List[Tuple[str, str, str, str, str, str]]:
        """
        Fetches high-speed verified community malware hash feeds (MalwareBazaar mirror, URLhaus mirror, and community feeds).
        """
        feeds = [
            (MALWAREBAZAAR_MIRROR_RECENT_URL, "MalwareBazaar.Mirror"),
            (URLHAUS_MIRROR_URL, "URLhaus.Mirror"),
            (COMMUNITY_SHA256_FEED_URL, "Community.ClamAV"),
        ]
        if include_extended:
            feeds.append((COMMUNITY_SHA256_FEED_PART2_URL, "Community.ClamAV.Ext"))

        entries: List[Tuple[str, str, str, str, str, str]] = []
        for url, src_name in feeds:
            try:
                req = urllib.request.Request(
                    url,
                    headers={
                        "User-Agent": _USER_AGENT,
                        "Range": f"bytes=0-{max_bytes}"
                    }
                )
                with urlopen_with_windows_ca(req, timeout=timeout) as resp:
                    if resp.status in (200, 206):
                        raw = resp.read().decode("utf-8", errors="ignore")
                        for line in raw.splitlines():
                            h = line.strip().lower()
                            if self._is_hex_hash(h, 64):
                                entries.append((h, "", "Trojan.Generic", "Malware", "high", src_name))
            except Exception as e:
                logger.debug(f"Community mirror fetch notice ({url}): {e}")

        if entries:
            logger.info(f"Retrieved {len(entries):,} hashes from community mirrors.")
        return entries

    def update_signatures(self, timeout: int = 20) -> Tuple[bool, str, int]:
        """
        Fetches latest malware deltas from MalwareBazaar, Abuse.ch, and community repositories.
        When an Abuse.ch Auth-Key is configured:
        - Ingests authenticated MalwareBazaar 48h export (recent.csv) and live API additions (time + 100).
        - Ingests authenticated ThreatFox IOC bulk export (or API fallback).
        - Ingests authenticated URLhaus payload hashes.
        - Also merges verified community mirrors so authenticated sync strictly expands total coverage.
        Returns (success_bool, message, new_signatures_count).
        """
        api_key = self.get_api_key()
        all_entries: List[Tuple[str, str, str, str, str, str]] = []
        sources_used: List[str] = []
        network_error = None

        if api_key:
            # 1. MalwareBazaar Recent Authenticated Export + Live API
            mb_export = self._fetch_malwarebazaar_export(api_key, timeout=max(timeout, 25), full=False)
            if mb_export:
                all_entries.extend(mb_export)
                sources_used.append("MalwareBazaar Export")

            mb_api_seen: Set[str] = set()
            mb_api_entries: List[Tuple[str, str, str, str, str, str]] = []
            for sel in ("time", "100"):
                for item in self._fetch_malwarebazaar_api(api_key, selector=sel, timeout=timeout):
                    k = item[0] or item[1]
                    if k and k not in mb_api_seen:
                        mb_api_seen.add(k)
                        mb_api_entries.append(item)
            if mb_api_entries:
                all_entries.extend(mb_api_entries)
                sources_used.append("MalwareBazaar API")

            # 2. ThreatFox IOC Hashes (bulk full export -> recent export -> API)
            tf_hashes = self._fetch_threatfox_hashes(api_key, timeout=max(timeout, 25), prefer_full=True)
            if tf_hashes:
                all_entries.extend(tf_hashes)
                sources_used.append("ThreatFox")

            # 3. URLhaus Payload Hashes
            uh_hashes = self._fetch_urlhaus_payloads(api_key, timeout=timeout)
            if uh_hashes:
                all_entries.extend(uh_hashes)
                sources_used.append("URLhaus")

        # 4. Community Threat Mirrors (baseline mirrors + extended coverage; never skipped when key is present)
        mirror_hashes = self._fetch_community_mirrors(max_bytes=2 * 1024 * 1024, timeout=timeout, include_extended=bool(api_key))
        if mirror_hashes:
            all_entries.extend(mirror_hashes)
            sources_used.append("Community Mirrors")

        if not all_entries:
            network_error = "Threat repositories unreachable" if not api_key else "Threat repositories unreachable or key unauthorized"

        if network_error and not all_entries:
            try:
                self.db_path.parent.mkdir(parents=True, exist_ok=True)
                conn = sqlite3.connect(str(self.db_path), timeout=30.0)
                try:
                    self._ensure_tables_and_get_cols(conn.cursor())
                    conn.commit()
                finally:
                    conn.close()
            except Exception:
                pass
            return False, f"Update server unavailable: {network_error}. Existing threat definitions remain active.", 0

        now_iso = datetime.now(timezone.utc).isoformat()
        added_count = 0
        total_count = 0

        try:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=30.0)
            try:
                cur = conn.cursor()
                cols = self._ensure_tables_and_get_cols(cur)

                added_count = self._batch_insert_signatures(cur, cols, all_entries, now_iso)

                cur.execute(
                    "INSERT OR REPLACE INTO sync_meta VALUES ('last_sync', ?, ?)",
                    (now_iso, now_iso)
                )

                cur.execute("SELECT COUNT(*) FROM signatures")
                row = cur.fetchone()
                total_count = row[0] if row else 0

                conn.commit()
            finally:
                conn.close()

            src_str = " + ".join(sources_used) if sources_used else "Threat Intelligence Feeds"
            if added_count > 0:
                msg = f"Successfully synchronized ({src_str}). Added {added_count:,} new signatures ({total_count:,} total active)."
            else:
                msg = f"Signatures are up to date ({total_count:,} active threat signatures verified against {src_str})."

            # Synchronize Abuse.ch live malware domains with the same Auth-Key if present
            if api_key:
                try:
                    from backend.browser_shield import AbuseCHDomainManager
                    d_mgr = AbuseCHDomainManager(fw_logger=self.fw_logger)
                    d_mgr.set_api_key(api_key)
                    d_mgr.sync_feeds(force=False)
                except Exception as d_err:
                    logger.debug(f"Antivirus updater domain sync notice: {d_err}")

            logger.info(msg)
            return True, msg, added_count
        except Exception as e:
            logger.error(f"Database write error during update: {e}")
            return False, f"Database write error: {e}", 0

    def full_update_signatures(self, timeout: int = 30, progress_callback=None) -> Tuple[bool, str, int]:
        """
        Executes a comprehensive Full Database Update across all threat repositories:
        1. Ingests all curated enterprise malware definitions (CORE_BASELINE_THREATS).
        2. When Auth-Key is configured:
           - Streams MalwareBazaar complete dataset export (full.csv.zip) + recent.csv + live API.
           - Ingests ThreatFox complete IOC dataset (full.csv.zip).
           - Ingests URLhaus payload hashes.
        3. Ingests expanded high-capacity community feeds (MalwareBazaar mirror, URLhaus mirror, ClamAV community parts).
        4. Synchronizes Abuse.ch live malware domains and updates metadata.
        """
        def _notify(pct: int, text: str):
            if progress_callback:
                try:
                    progress_callback(pct, text)
                except TypeError:
                    progress_callback(text)

        now_iso = datetime.now(timezone.utc).isoformat()
        all_entries: List[Tuple[str, str, str, str, str, str]] = []
        sources_used: List[str] = []

        # 1. Ingest Core Baseline Threats Catalog
        _notify(10, "Loading Core Baseline Threat definitions...")
        try:
            from data.signatures.seed_hashes import CORE_BASELINE_THREATS
            for sha, md5, fam, cat, sev, src in CORE_BASELINE_THREATS:
                all_entries.append((sha, md5, fam, cat, sev, src))
            sources_used.append("Baseline Seeds")
        except Exception as e:
            logger.debug(f"Baseline catalog load notice: {e}")

        # 2. Ingest ThreatFox, URLhaus, and MalwareBazaar Recent/API if Auth-Key present
        api_key = self.get_api_key()
        if api_key:
            _notify(25, "Fetching MalwareBazaar live & recent IOCs...")
            mb_recent = self._fetch_malwarebazaar_export(api_key, timeout=timeout, full=False)
            if mb_recent:
                all_entries.extend(mb_recent)
                sources_used.append("MalwareBazaar Recent")

            mb_api = self._fetch_malwarebazaar_api(api_key, selector="100", timeout=timeout)
            if mb_api:
                all_entries.extend(mb_api)
                sources_used.append("MalwareBazaar API")

            _notify(40, "Fetching ThreatFox full IOC dataset & URLhaus payloads...")
            tf_hashes = self._fetch_threatfox_hashes(api_key, timeout=max(timeout, 45), prefer_full=True)
            if tf_hashes:
                all_entries.extend(tf_hashes)
                sources_used.append("ThreatFox Full")

            uh_hashes = self._fetch_urlhaus_payloads(api_key, timeout=timeout)
            if uh_hashes:
                all_entries.extend(uh_hashes)
                sources_used.append("URLhaus")

        # 3. Ingest High-Speed Verified Community Feeds
        _notify(55, "Fetching community threat intelligence mirrors...")
        mirror_hashes = self._fetch_community_mirrors(
            max_bytes=10 * 1024 * 1024,
            timeout=timeout,
            include_extended=True
        )
        if mirror_hashes:
            all_entries.extend(mirror_hashes)
            sources_used.append("Community Feeds")

        added_count = 0
        total_count = 0

        try:
            _notify(70, "Indexing signatures into SQLite threat database...")
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(str(self.db_path), timeout=60.0)
            try:
                cur = conn.cursor()
                cols = self._ensure_tables_and_get_cols(cur)

                added_count += self._batch_insert_signatures(cur, cols, all_entries, now_iso)
                all_entries.clear()

                # 4. Stream MalwareBazaar Full Archive (full.csv.zip) when Auth-Key is configured
                if api_key:
                    _notify(82, "Streaming MalwareBazaar full dataset archive...")
                    full_url = MALWAREBAZAAR_EXPORT_FULL_URL.format(api_key=api_key)
                    mb_rows = self._iter_remote_csv_rows(full_url, timeout=max(timeout, 90), label="MalwareBazaar Full Export")
                    mb_fetched, mb_added = self._ingest_entry_stream_to_db(
                        cur, cols, self._parse_malwarebazaar_rows(mb_rows, source_label="MalwareBazaar.Full"),
                        now_iso, batch_size=25000
                    )
                    if mb_fetched > 0:
                        added_count += mb_added
                        sources_used.append(f"MalwareBazaar Full ({mb_fetched:,})")

                cur.execute("SELECT COUNT(*) FROM signatures")
                row = cur.fetchone()
                total_count = row[0] if row else 0

                cur.execute("INSERT OR REPLACE INTO sync_meta VALUES ('last_sync', ?, ?)", (now_iso, now_iso))
                cur.execute("INSERT OR REPLACE INTO sync_meta VALUES ('full_sync', ?, ?)", (now_iso, now_iso))
                conn.commit()
            finally:
                conn.close()

            # Synchronize Abuse.ch live malware domains with the same Auth-Key if present
            if api_key:
                _notify(95, "Synchronizing live malicious web domains...")
                try:
                    from backend.browser_shield import AbuseCHDomainManager
                    d_mgr = AbuseCHDomainManager(fw_logger=self.fw_logger)
                    d_mgr.set_api_key(api_key)
                    d_mgr.sync_feeds(force=True)
                except Exception as d_err:
                    logger.debug(f"Antivirus updater domain sync notice: {d_err}")

            _notify(100, "Full signature synchronization complete.")
            src_str = " + ".join(sources_used)
            msg = f"Full Database Update Complete: Ingested {added_count:,} definitions ({total_count:,} total active threat signatures from {src_str})."
            logger.info(msg)
            return True, msg, added_count
        except Exception as e:
            logger.error(f"Full update signatures failure: {e}")
            return False, f"Full database update error: {e}", 0
