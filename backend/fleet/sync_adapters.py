"""
Crazy Alchemy - Sync Adapters for Antivirus Hashes, Domains, YARA, Exclusions & Config

Bridges AlchemyMesh™ Merkle-Lane bundles directly into Crazy Alchemy's existing
SQLite databases (`malware_hashes.db`, `malware_domains.db`, `quarantine_index.db`),
YARA rules folder, `WindowsProfileManager`, and `WindowsFirewallCore`.
"""

from __future__ import annotations

import base64
import gzip
import hashlib
import json
import logging
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.fleet.protocol import (
    TRIVIAL_BENIGN_DIGESTS,
    is_valid_domain,
    is_valid_md5,
    is_valid_sha256,
    is_valid_yara_filename,
    redact_settings,
    validate_yara_content,
)
from backend.time_utils import local_now_iso
from backend.updater import merge_sqlite_database

logger = logging.getLogger("crazyalchemy.fleet.sync_adapters")


def _hash_db_path(data_dir: Path) -> Path:
    return Path(data_dir) / "signatures" / "malware_hashes.db"


def _domain_db_path(data_dir: Path) -> Path:
    return Path(data_dir) / "signatures" / "malware_domains.db"


def _rules_dir(data_dir: Path) -> Path:
    return Path(data_dir) / "signatures" / "rules"


def _quarantine_db_path(data_dir: Path) -> Path:
    return Path(data_dir) / "quarantine" / "quarantine_index.db"


_SIG_COUNTS_CACHE: Dict[str, Tuple[tuple, Dict[str, Any]]] = {}


def get_signature_counts(data_dir: Path) -> Dict[str, Any]:
    """Reads hash count, domain count, and YARA bundle digest safely with stat-keyed caching."""
    data_dir = Path(data_dir)
    h_db = _hash_db_path(data_dir)
    d_db = _domain_db_path(data_dir)
    r_dir = _rules_dir(data_dir)

    def _fstat(p: Path) -> Tuple[int, int]:
        try:
            st = p.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return (0, 0)

    yar_files = (
        sorted(list(r_dir.glob("*.yar")) + list(r_dir.glob("*.yara")), key=lambda p: p.name.lower())
        if r_dir.is_dir() else []
    )
    yar_sig = tuple((yf.name, _fstat(yf)) for yf in yar_files)
    stat_key = (_fstat(h_db), _fstat(Path(str(h_db) + "-wal")), _fstat(d_db), _fstat(Path(str(d_db) + "-wal")), yar_sig)
    cache_k = str(data_dir)
    cached = _SIG_COUNTS_CACHE.get(cache_k)
    if cached is not None and cached[0] == stat_key:
        return dict(cached[1])

    h_cnt = 0
    d_cnt = 0
    if h_db.is_file():
        try:
            with closing(sqlite3.connect(str(h_db), timeout=5.0)) as conn:
                row = conn.execute("SELECT value FROM sync_meta WHERE key = 'total_signatures_cached'").fetchone()
                if row and str(row[0]).isdigit():
                    h_cnt = int(row[0])
                else:
                    h_cnt = int(conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0])
        except Exception:
            pass
    if d_db.is_file():
        try:
            with closing(sqlite3.connect(str(d_db), timeout=5.0)) as conn:
                d_cnt = int(conn.execute("SELECT COUNT(*) FROM malware_domains").fetchone()[0])
        except Exception:
            pass
    y_hash = hashlib.sha256()
    y_count = 0
    for yar in yar_files:
        try:
            y_hash.update(yar.name.encode("utf-8"))
            y_hash.update(b"\x00")
            y_hash.update(yar.read_bytes())
            y_count += 1
        except OSError:
            continue
    res = {
        "hash_count": h_cnt,
        "domain_count": d_cnt,
        "yara_count": y_count,
        "yara_digest": y_hash.hexdigest()[:32] if y_count else "",
    }
    _SIG_COUNTS_CACHE[cache_k] = (stat_key, res)
    return dict(res)


def upsert_hash_records(data_dir: Path, records: List[Dict[str, Any]]) -> Tuple[int, int]:
    """Validates and merges malware hash records into malware_hashes.db. Returns (inserted, rejected)."""
    db = _hash_db_path(data_dir)
    db.parent.mkdir(parents=True, exist_ok=True)
    inserted = 0
    rejected = 0
    now_iso = local_now_iso(timespec="seconds")

    with closing(sqlite3.connect(str(db), timeout=15.0)) as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS signatures (
                hash_sha256 TEXT PRIMARY KEY,
                hash_md5 TEXT,
                malware_family TEXT NOT NULL,
                threat_category TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'critical',
                source TEXT NOT NULL,
                date_added TEXT NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_sig_md5 ON signatures(hash_md5);
            CREATE INDEX IF NOT EXISTS idx_sig_family ON signatures(malware_family);
            CREATE INDEX IF NOT EXISTS idx_sig_category ON signatures(threat_category);
            CREATE TABLE IF NOT EXISTS sync_meta (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at TEXT
            );
        """)
        for rec in records or []:
            sha = str(rec.get("hash_sha256") or rec.get("sha256") or "").strip().lower()
            md5 = str(rec.get("hash_md5") or rec.get("md5") or "").strip().lower()
            sha_ok = is_valid_sha256(sha)
            md5_ok = is_valid_md5(md5)
            if not sha_ok and not md5_ok:
                rejected += 1
                continue
            pk_sha = sha if sha_ok else f"md5:{md5}"
            if pk_sha in TRIVIAL_BENIGN_DIGESTS:
                rejected += 1
                continue
            fam = str(rec.get("malware_family") or rec.get("family") or "Fleet.CustomIOC")[:128]
            cat = str(rec.get("threat_category") or rec.get("category") or "Malware")[:64]
            sev = str(rec.get("severity") or "critical").lower()
            if sev not in ("low", "medium", "high", "critical"):
                sev = "high"
            src = str(rec.get("source") or "AlchemyMesh")[:64]
            dt = str(rec.get("date_added") or now_iso)
            cur = conn.execute(
                "INSERT OR IGNORE INTO signatures (hash_sha256, hash_md5, malware_family, threat_category, severity, source, date_added) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (pk_sha, md5 if md5_ok else "", fam, cat, sev, src, dt),
            )
            if cur.rowcount > 0:
                inserted += 1
        try:
            total_cnt = int(conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0])
            conn.execute(
                "INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('total_signatures_cached', ?, ?)",
                (str(total_cnt), now_iso),
            )
        except Exception:
            pass
        conn.execute(
            "INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('last_fleet_sync', ?, ?)",
            (now_iso, now_iso),
        )
        conn.commit()
    return inserted, rejected


def export_hashes_bundle(data_dir: Path, extra_custom: Optional[List[Dict[str, Any]]] = None) -> bytes:
    """Exports malware_hashes.db consistently via SQLite backup API, gzip-compressed."""
    db = _hash_db_path(data_dir)
    with tempfile.TemporaryDirectory() as td:
        snap = Path(td) / "malware_hashes.db"
        if db.is_file():
            with closing(sqlite3.connect(str(db), timeout=15.0)) as src, closing(sqlite3.connect(str(snap))) as dst:
                src.backup(dst)
        else:
            upsert_hash_records(Path(td), extra_custom or [])
            snap = Path(td) / "signatures" / "malware_hashes.db"
        if extra_custom:
            with closing(sqlite3.connect(str(snap), timeout=15.0)) as conn:
                conn.execute("""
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
                for rec in extra_custom:
                    sha = str(rec.get("hash_sha256") or "").lower().strip()
                    md5 = str(rec.get("hash_md5") or "").lower().strip()
                    if is_valid_sha256(sha) or is_valid_md5(md5):
                        pk = sha if is_valid_sha256(sha) else f"md5:{md5}"
                        conn.execute(
                            "INSERT OR IGNORE INTO signatures VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (
                                pk, md5 if is_valid_md5(md5) else "",
                                str(rec.get("malware_family") or "Fleet.CustomIOC"),
                                str(rec.get("threat_category") or "Malware"),
                                str(rec.get("severity") or "critical"),
                                str(rec.get("source") or "FleetAdmin"),
                                str(rec.get("date_added") or local_now_iso(timespec="seconds")),
                            ),
                        )
                conn.commit()
        return gzip.compress(snap.read_bytes(), compresslevel=6)


def _safe_gunzip(gz_bytes: bytes, max_bytes: int = 64 * 1024 * 1024) -> bytes:
    """Decompresses gzip payload with a strict output size cap to block zip-bomb DoS."""
    import zlib as _zlib
    dec = _zlib.decompressobj(16 + _zlib.MAX_WBITS)
    out = dec.decompress(gz_bytes, max_bytes + 1)
    if len(out) > max_bytes or not dec.eof:
        raise ValueError("Compressed bundle exceeds maximum allowed size")
    return out


def apply_hashes_bundle(data_dir: Path, gz_bytes: bytes, av_engine=None) -> int:
    """Safely merges a verified gzip SQLite hash snapshot into local malware_hashes.db."""
    raw = _safe_gunzip(gz_bytes, max_bytes=128 * 1024 * 1024)
    dst = _hash_db_path(data_dir)
    dst.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        tmp_db = Path(td) / "incoming_hashes.db"
        tmp_db.write_bytes(raw)
        # Validate integrity before merging
        with closing(sqlite3.connect(str(tmp_db))) as conn:
            res = conn.execute("PRAGMA quick_check").fetchone()
            if not res or str(res[0]).lower() != "ok":
                raise ValueError("Incoming hashes SQLite failed integrity check")
        merged = merge_sqlite_database(tmp_db, dst)
    now_iso = local_now_iso(timespec="seconds")
    try:
        with closing(sqlite3.connect(str(dst), timeout=15.0)) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS sync_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT,
                    updated_at TEXT
                )
            """)
            total_cnt = int(conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0])
            conn.execute(
                "INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('total_signatures_cached', ?, ?)",
                (str(total_cnt), now_iso),
            )
            conn.execute(
                "INSERT OR REPLACE INTO sync_meta (key, value, updated_at) VALUES ('last_fleet_sync', ?, ?)",
                (now_iso, now_iso),
            )
            conn.commit()
    except Exception:
        pass
    if av_engine is not None and hasattr(av_engine, "invalidate_hash_db_cache"):
        try:
            av_engine.invalidate_hash_db_cache()
        except Exception:
            pass
    return merged


def export_domains_bundle(data_dir: Path) -> bytes:
    db = _domain_db_path(data_dir)
    rows: List[Dict[str, Any]] = []
    if db.is_file():
        with closing(sqlite3.connect(str(db), timeout=10.0)) as conn:
            for r in conn.execute(
                "SELECT domain, threat_type, malware_family, source, confidence, first_seen, last_updated FROM malware_domains"
            ).fetchall():
                rows.append({
                    "domain": r[0], "threat_type": r[1], "malware_family": r[2],
                    "source": r[3], "confidence": r[4], "first_seen": r[5], "last_updated": r[6],
                })
    return gzip.compress(json.dumps({"domains": rows}, separators=(",", ":")).encode("utf-8"), compresslevel=6)


def apply_domains_bundle(data_dir: Path, gz_bytes: bytes) -> Tuple[int, int]:
    obj = json.loads(_safe_gunzip(gz_bytes, max_bytes=64 * 1024 * 1024).decode("utf-8"))
    db = _domain_db_path(data_dir)
    db.parent.mkdir(parents=True, exist_ok=True)
    inserted = 0
    rejected = 0
    now_iso = local_now_iso(timespec="seconds")
    with closing(sqlite3.connect(str(db), timeout=15.0)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS malware_domains (
                domain TEXT PRIMARY KEY,
                threat_type TEXT,
                malware_family TEXT,
                source TEXT,
                confidence INTEGER DEFAULT 100,
                first_seen TEXT,
                last_updated TEXT
            )
        """)
        for item in obj.get("domains") or []:
            dom = str(item.get("domain") or "").strip().lower().rstrip(".")
            if not is_valid_domain(dom):
                rejected += 1
                continue
            cur = conn.execute(
                """INSERT OR IGNORE INTO malware_domains
                   (domain, threat_type, malware_family, source, confidence, first_seen, last_updated)
                   VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    dom,
                    str(item.get("threat_type") or "malware_domain")[:64],
                    str(item.get("malware_family") or "Generic")[:128],
                    str(item.get("source") or "AlchemyMesh")[:64],
                    int(item.get("confidence") or 90),
                    str(item.get("first_seen") or now_iso),
                    str(item.get("last_updated") or now_iso),
                ),
            )
            if cur.rowcount > 0:
                inserted += 1
        conn.commit()
    return inserted, rejected


def export_yara_bundle(data_dir: Path) -> bytes:
    r_dir = _rules_dir(data_dir)
    files: Dict[str, str] = {}
    if r_dir.is_dir():
        for yar in sorted(list(r_dir.glob("*.yar")) + list(r_dir.glob("*.yara")), key=lambda p: p.name.lower()):
            if is_valid_yara_filename(yar.name):
                try:
                    raw = yar.read_bytes()
                    ok, _ = validate_yara_content(yar.name, raw)
                    if ok:
                        files[yar.name] = base64.b64encode(raw).decode("ascii")
                except OSError:
                    continue
    return gzip.compress(json.dumps({"files": files}, sort_keys=True).encode("utf-8"), compresslevel=6)


def apply_yara_bundle(data_dir: Path, gz_bytes: bytes, av_engine: Any = None) -> Tuple[int, List[str]]:
    obj = json.loads(_safe_gunzip(gz_bytes, max_bytes=32 * 1024 * 1024).decode("utf-8"))
    r_dir = _rules_dir(data_dir)
    r_dir.mkdir(parents=True, exist_ok=True)
    applied = 0
    errors: List[str] = []
    for fname, b64 in (obj.get("files") or {}).items():
        try:
            raw = base64.b64decode(b64)
        except Exception as exc:
            errors.append(f"{fname}: invalid base64 ({exc})")
            continue
        ok, err = validate_yara_content(fname, raw)
        if not ok:
            errors.append(f"{fname}: {err}")
            continue
        dest = r_dir / fname
        tmp = dest.with_name(f"{dest.name}.{os.getpid()}.tmp")
        tmp.write_bytes(raw)
        os.replace(tmp, dest)
        applied += 1
    if av_engine is not None and applied > 0:
        if hasattr(av_engine, "reload_yara_rules"):
            av_engine.reload_yara_rules()
        elif hasattr(av_engine, "_load_yara_rules"):
            av_engine._load_yara_rules()
    return applied, errors


def export_exclusions_bundle(data_dir: Path, extra_exclusions: Optional[List[Dict[str, Any]]] = None) -> bytes:
    q_db = _quarantine_db_path(data_dir)
    rows: List[Dict[str, Any]] = []
    if q_db.is_file():
        try:
            with closing(sqlite3.connect(str(q_db), timeout=5.0)) as conn:
                for r in conn.execute("SELECT original_path, sha256, threat_name, restored_at FROM restored_exclusions").fetchall():
                    rows.append({
                        "original_path": r[0], "sha256": r[1], "threat_name": r[2], "restored_at": r[3],
                    })
        except Exception:
            pass
    if extra_exclusions:
        rows.extend(extra_exclusions)
    return gzip.compress(json.dumps({"exclusions": rows}, sort_keys=True).encode("utf-8"), compresslevel=6)


def apply_exclusions_bundle(data_dir: Path, gz_bytes: bytes, av_engine: Any = None) -> int:
    import zlib as _zlib
    _dec = _zlib.decompressobj(16 + _zlib.MAX_WBITS)
    _raw = _dec.decompress(gz_bytes, 32 * 1024 * 1024 + 1)
    if len(_raw) > 32 * 1024 * 1024 or not _dec.eof:
        raise ValueError("Exclusions bundle exceeds 32 MB uncompressed safety limit.")
    obj = json.loads(_raw.decode("utf-8"))
    items = obj.get("exclusions") or []
    added = 0
    if av_engine is not None and hasattr(av_engine, "quarantine"):
        qm = av_engine.quarantine
        for ex in items:
            p = str(ex.get("original_path") or "").strip()
            sha = str(ex.get("sha256") or "").strip()
            if p and sha and hasattr(qm, "add_exclusion"):
                qm.add_exclusion(p, sha, str(ex.get("threat_name") or "FleetExclusion"))
                added += 1
        return added
    q_db = _quarantine_db_path(data_dir)
    q_db.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(str(q_db), timeout=10.0)) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS restored_exclusions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                original_path TEXT NOT NULL UNIQUE,
                sha256 TEXT NOT NULL,
                threat_name TEXT,
                restored_at TEXT NOT NULL
            )
        """)
        for ex in items:
            p = str(ex.get("original_path") or "").strip()
            if not p:
                continue
            cur = conn.execute(
                "INSERT OR IGNORE INTO restored_exclusions (original_path, sha256, threat_name, restored_at) VALUES (?, ?, ?, ?)",
                (p, str(ex.get("sha256") or ""), str(ex.get("threat_name") or "FleetExclusion"), str(ex.get("restored_at") or local_now_iso())),
            )
            if cur.rowcount > 0:
                added += 1
        conn.commit()
    return added


def list_quarantine_metadata(data_dir: Path) -> List[Dict[str, Any]]:
    """Returns quarantined item metadata ONLY — never raw malware file bytes."""
    q_db = _quarantine_db_path(data_dir)
    if not q_db.is_file():
        return []
    try:
        with closing(sqlite3.connect(str(q_db), timeout=5.0)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT id, original_path, threat_name, severity, sha256, quarantined_at FROM quarantined_items ORDER BY id DESC LIMIT 500"
            ).fetchall()
            return [dict(r) for r in rows]
    except Exception:
        return []


def build_redacted_config_snapshot(profiles: Any, config_rev: int = 0) -> Dict[str, Any]:
    raw_cfg = getattr(profiles, "_config", {}) if profiles is not None else {}
    raw_settings = raw_cfg.get("settings", {}) if isinstance(raw_cfg, dict) else {}
    return {
        "config_rev": int(config_rev),
        "active_profile": profiles.get_active_profile() if profiles is not None and hasattr(profiles, "get_active_profile") else "",
        "settings": redact_settings(raw_settings),
        "profile_names": sorted((raw_cfg.get("profiles") or {}).keys()) if isinstance(raw_cfg, dict) else [],
        "captured_at": local_now_iso(),
    }
