"""
Crazy Alchemy - Safe In-Place Application Updater (Zero Data Loss Engine)

Updates an existing Crazy Alchemy / Vitorius Firewall Win installation to a newly
downloaded release while guaranteeing zero loss of user configuration, security
profiles, firewall history, quarantine vault & keys, updated threat signatures,
TrapNet honeytokens, audit/telemetry databases, and Windows integration settings.
"""

import argparse
import ctypes
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

_THIS_DIR = Path(__file__).resolve().parent
_PROJECT_ROOT = _THIS_DIR.parent
if not getattr(sys, "frozen", False):
    for _cand in (_THIS_DIR, _PROJECT_ROOT):
        if (_cand / "backend").is_dir() and str(_cand) not in sys.path:
            sys.path.insert(0, str(_cand))

try:
    import winreg
except ImportError:
    winreg = None

logger = logging.getLogger("crazyalchemy.updater")
if not logger.handlers:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")

APP_NAME = "Crazy Alchemy"
LEGACY_APP_NAME = "Vitorius Firewall Win"
EXE_NAME = "CrazyAlchemy.exe"
LEGACY_EXE_NAME = "VitoriusFirewallWin.exe"
SERVICE_NAMES = ("VitoriusFirewallService", "CrazyAlchemyService", "VitoriusFirewallCoreSvc")
CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0

# Files/directories inside an installed directory that hold user or mutable runtime data
# and must NEVER be deleted or overwritten blindly during an update.
PRESERVED_ROOT_FILES: Set[str] = {
    "portable.txt",
    ".portable",
    "config.json",
    "install_policy.json",
}
PRESERVED_DATA_SUBDIRS: Set[str] = {
    "config",
    "quarantine",
    "logs",
    "backups",
    "honeytokens",
    "plugins",
    "fleet",
}
PRESERVED_DATA_FILES: Set[str] = {
    "appprint.db",
    "aegismind_baselines.db",
    "chainguard_events.db",
    "darkweb_monitor.db",
    "honeypot_events.db",
    "audit_enterprise.db",
    "telemetry_shield_state.json",
    "blocked_ip_history.json",
    "offline_scan_pending.json",
    "offline_scan_results.json",
    "asr_baseline.json",
    "install_policy.json",
}
SQLITE_SIDECAR_SUFFIXES: Tuple[str, ...] = ("-wal", "-shm", "-journal")
PERSISTENT_DATA_FILENAMES: Tuple[str, ...] = (
    "config.json",
    "install_policy.json",
    "asr_baseline.json",
    "telemetry_shield_state.json",
    "blocked_ip_history.json",
    "appprint.db",
    "aegismind_baselines.db",
    "chainguard_events.db",
    "darkweb_monitor.db",
    "honeypot_events.db",
    "audit_enterprise.db",
    "offline_scan_pending.json",
    "offline_scan_results.json",
)
PERSISTENT_DATA_SUBDIRS: Tuple[str, ...] = (
    "config",
    "quarantine",
    "logs",
    "backups",
    "HoneyTokens",
    "signatures",
    "browser_extension",
    "plugins",
    "fleet",
)
CODE_COPY_ITEMS: Tuple[str, ...] = (
    "backend",
    "ui",
    "service",
    "plugins",
    "prerequisites",
    "main_win.py",
    "requirements.txt",
    "crazy_alchemy.jpg",
    "CrazyAlchemy.exe",
    "setup.bat",
    "uninstall.bat",
    "update.bat",
    "CrazyAlchemy.bat",
)


@dataclass
class UpdatePlan:
    source_dir: Path
    target_dir: Path
    old_version: str
    new_version: str
    is_portable: bool
    all_users_guest_lock: bool
    existing_services: Dict[str, bool] = field(default_factory=dict)
    has_autostart_task: bool = False
    external_data_roots: List[Path] = field(default_factory=list)
    backup_dir: Optional[Path] = None


@dataclass
class UpdateResult:
    success: bool
    target_dir: Optional[Path]
    old_version: str
    new_version: str
    backup_dir: Optional[Path] = None
    migrated_items: List[str] = field(default_factory=list)
    merged_signatures: Dict[str, int] = field(default_factory=dict)
    restarted_services: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    rolled_back: bool = False
    error: str = ""


def _same_path(a: Optional[Path], b: Optional[Path]) -> bool:
    if a is None or b is None:
        return False
    try:
        return os.path.normcase(os.path.normpath(str(a.resolve()))) == os.path.normcase(os.path.normpath(str(b.resolve())))
    except Exception:
        return os.path.normcase(os.path.normpath(str(a))) == os.path.normcase(os.path.normpath(str(b)))


def _is_dev_workspace(path: Path) -> bool:
    return any((
        (path / ".git").exists(),
        (path / ".gemini").exists(),
        (path / "build" / "installer.iss").exists(),
        (path / "build_setup_exe.bat").exists(),
    ))


def _is_valid_app_dir(path: Optional[Path]) -> bool:
    if not path or not path.is_dir():
        return False
    return any((
        (path / EXE_NAME).is_file(),
        (path / LEGACY_EXE_NAME).is_file(),
        (path / "main_win.py").is_file(),
        (path / "CrazyAlchemy.bat").is_file(),
    ))


def _is_preserved_data_relpath(rel_path: Path) -> bool:
    """Returns True if a path relative to target_dir holds user or mutable runtime data."""
    parts_low = [p.lower() for p in rel_path.parts]
    if not parts_low:
        return False
    if len(parts_low) == 1 and parts_low[0] in PRESERVED_ROOT_FILES:
        return True
    if parts_low[0] == "data" and len(parts_low) >= 2:
        sub = parts_low[1]
        if sub in PRESERVED_DATA_SUBDIRS:
            return True
        if sub in PRESERVED_DATA_FILES or any(sub == f"{fn}{sfx}" for fn in PRESERVED_DATA_FILES for sfx in SQLITE_SIDECAR_SUFFIXES):
            return True
        if sub == "signatures" and len(parts_low) >= 3:
            fname = parts_low[2]
            if fname.endswith((".db", ".db-wal", ".db-shm", ".db-journal")):
                return True
    return False


def read_version_metadata(app_dir: Path) -> Tuple[str, str]:
    """Reads (__version__, __full_title__) cleanly without importing UI dependencies."""
    main_py = app_dir / "main_win.py"
    if main_py.is_file():
        try:
            text = main_py.read_text(encoding="utf-8", errors="replace")
            m_ver = re.search(r"""__version__\s*=\s*['"]([^'"]+)['"]""", text)
            m_title = re.search(r"""__full_title__\s*=\s*['"]([^'"]+)['"]""", text)
            ver = m_ver.group(1).strip() if m_ver else "unknown"
            title = m_title.group(1).strip() if m_title else f"{APP_NAME} v{ver}"
            return ver, title
        except OSError:
            pass
    if winreg and sys.platform == "win32":
        for hkey in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            for key_name in ("CrazyAlchemy", "VitoriusFirewallWin"):
                for access in (winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100), winreg.KEY_READ):
                    try:
                        with winreg.OpenKey(hkey, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}", 0, access) as k:
                            loc, _ = winreg.QueryValueEx(k, "InstallLocation")
                            if loc and _same_path(Path(str(loc)), app_dir):
                                dv, _ = winreg.QueryValueEx(k, "DisplayVersion")
                                return str(dv), f"{APP_NAME} v{dv}"
                    except OSError:
                        continue
    return "unknown", APP_NAME


def _discover_registry_install_dirs() -> List[Path]:
    found: List[Path] = []
    if not winreg or sys.platform != "win32":
        return found

    reg_queries = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\CrazyAlchemy", "InstallLocation"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy", "InstallLocation"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\CrazyAlchemy", "InstallLocation"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VitoriusFirewallWin", "InstallLocation"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\VitoriusFirewallWin", "InstallLocation"),
    ]
    for hkey, subkey, val_name in reg_queries:
        for access in (winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100), winreg.KEY_READ):
            try:
                with winreg.OpenKey(hkey, subkey, 0, access) as k:
                    val, _ = winreg.QueryValueEx(k, val_name)
                    if val:
                        cand = Path(str(val).strip().strip('"'))
                        if _is_valid_app_dir(cand):
                            found.append(cand)
            except OSError:
                continue

    for svc in SERVICE_NAMES:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{svc}", 0, winreg.KEY_READ) as k:
                raw_img, _ = winreg.QueryValueEx(k, "ImagePath")
                for token in re.findall(r'"([^"]+)"|(\S+)', str(raw_img)):
                    exe_str = token[0] or token[1]
                    if exe_str.lower().endswith((".exe", ".py")):
                        p = Path(exe_str).parent
                        if p.name.lower() == "service":
                            p = p.parent
                        if _is_valid_app_dir(p):
                            found.append(p)
        except OSError:
            continue
    return found


def discover_existing_installation(
    source_dir: Path,
    explicit_target: Optional[Path] = None,
) -> Optional[Path]:
    """Locates the existing installed Crazy Alchemy / Vitorius Firewall Win folder."""
    if explicit_target is not None:
        cand = Path(explicit_target).expanduser().resolve()
        if _same_path(cand, source_dir):
            raise ValueError(f"Target installation directory cannot match update source directory: {cand}")
        if not _is_valid_app_dir(cand):
            raise FileNotFoundError(f"No existing installation found at specified target: {cand}")
        return cand

    candidates: List[Path] = []
    candidates.extend(_discover_registry_install_dirs())

    prog_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    prog_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_app = os.environ.get("LOCALAPPDATA", "")

    for base_name in (APP_NAME, LEGACY_APP_NAME, "CrazyAlchemy", "VitoriusFirewallWin"):
        candidates.append(Path(prog_files) / base_name)
        candidates.append(Path(prog_files_x86) / base_name)
        if local_app:
            candidates.append(Path(local_app) / "Programs" / base_name)

    seen: Set[str] = set()
    for cand in candidates:
        try:
            key = os.path.normcase(os.path.normpath(str(cand.resolve())))
        except Exception:
            key = os.path.normcase(os.path.normpath(str(cand)))
        if key in seen:
            continue
        seen.add(key)
        if _same_path(cand, source_dir):
            continue
        if _is_dev_workspace(cand):
            continue
        if _is_valid_app_dir(cand):
            return cand
    return None


def collect_external_data_roots() -> List[Path]:
    """Collects all existing machine/user config & runtime data directories without duplicates."""
    roots: List[Path] = []
    env_candidates: List[Path] = []

    prog_data = os.environ.get("PROGRAMDATA", "").strip()
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    app_data = os.environ.get("APPDATA", "").strip()
    if prog_data:
        env_candidates.extend([Path(prog_data) / "CrazyAlchemy", Path(prog_data) / "VitoriusFirewallWin"])
    if local_app:
        env_candidates.extend([Path(local_app) / "CrazyAlchemy", Path(local_app) / "VitoriusFirewallWin"])
    if app_data:
        env_candidates.extend([Path(app_data) / "CrazyAlchemy", Path(app_data) / "VitoriusFirewallWin"])
    env_candidates.extend([Path.home() / ".crazyalchemy", Path.home() / ".vitorius_firewall_win"])

    seen: Set[str] = set()
    for p in env_candidates:
        try:
            key = os.path.normcase(os.path.normpath(str(p.resolve())))
        except Exception:
            key = os.path.normcase(os.path.normpath(str(p)))
        if key in seen:
            continue
        seen.add(key)
        if p.exists() and p.is_dir():
            roots.append(p)
    return roots


def _detect_portable_mode(target_dir: Path) -> bool:
    return any((
        (target_dir / "portable.txt").is_file(),
        (target_dir / ".portable").is_file(),
        (target_dir / "config.json").is_file(),
        (target_dir / "data" / "config" / "config.json").is_file(),
    ))


def _detect_guest_lock_setting() -> bool:
    try:
        from backend.admin_auth import is_all_users_guest_lock_enabled
        return bool(is_all_users_guest_lock_enabled())
    except Exception:
        pass
    if winreg and sys.platform == "win32":
        for access in (winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100), winreg.KEY_READ):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\CrazyAlchemy", 0, access) as k:
                    val, _ = winreg.QueryValueEx(k, "AllUsersGuestLock")
                    return bool(int(val))
            except OSError:
                continue
    return True


def _inspect_windows_services() -> Dict[str, bool]:
    """Returns {service_name: was_running} for installed services."""
    services: Dict[str, bool] = {}
    if sys.platform != "win32":
        return services
    for svc in SERVICE_NAMES:
        try:
            res = subprocess.run(
                ["sc.exe", "query", svc],
                capture_output=True, text=True, timeout=5, creationflags=CREATE_NO_WINDOW,
            )
            if res.returncode == 0:
                was_running = ("RUNNING" in (res.stdout or "").upper())
                services[svc] = was_running
        except Exception:
            continue
    return services


def _has_autostart_task() -> bool:
    if sys.platform != "win32":
        return False
    try:
        res = subprocess.run(
            ["schtasks.exe", "/Query", "/TN", "CrazyAlchemyAutostart"],
            capture_output=True, text=True, timeout=5, creationflags=CREATE_NO_WINDOW,
        )
        return res.returncode == 0
    except Exception:
        return False


def build_update_plan(
    source_dir: Path,
    target_dir: Optional[Path] = None,
    backup_dir: Optional[Path] = None,
) -> UpdatePlan:
    resolved_src = Path(source_dir).resolve()
    resolved_target = discover_existing_installation(resolved_src, explicit_target=target_dir)
    if resolved_target is None:
        raise FileNotFoundError(
            "No existing Crazy Alchemy / Vitorius Firewall Win installation was found. "
            "Use --target <path> to specify a custom folder, or run setup.bat for a fresh install."
        )

    old_ver, _ = read_version_metadata(resolved_target)
    new_ver, _ = read_version_metadata(resolved_src)
    ext_roots = collect_external_data_roots()

    chosen_backup = backup_dir
    if chosen_backup is None:
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_old = re.sub(r"[^0-9A-Za-z._-]", "_", old_ver)
        safe_new = re.sub(r"[^0-9A-Za-z._-]", "_", new_ver)
        if _detect_portable_mode(resolved_target):
            chosen_backup = resolved_target / "data" / "backups" / f"pre_update_{safe_old}_to_{safe_new}_{ts}"
        elif ext_roots:
            chosen_backup = ext_roots[0] / "data" / "backups" / f"pre_update_{safe_old}_to_{safe_new}_{ts}"
        else:
            chosen_backup = resolved_target / "data" / "backups" / f"pre_update_{safe_old}_to_{safe_new}_{ts}"

    return UpdatePlan(
        source_dir=resolved_src,
        target_dir=resolved_target,
        old_version=old_ver,
        new_version=new_ver,
        is_portable=_detect_portable_mode(resolved_target),
        all_users_guest_lock=_detect_guest_lock_setting(),
        existing_services=_inspect_windows_services(),
        has_autostart_task=_has_autostart_task(),
        external_data_roots=ext_roots,
        backup_dir=chosen_backup,
    )


def _stop_running_app_and_services(plan: UpdatePlan) -> None:
    """Stops services without deleting them, then cleanly terminates app processes."""
    if sys.platform != "win32":
        return

    for svc, was_running in plan.existing_services.items():
        if not was_running:
            continue
        logger.info(f"Stopping Windows Service '{svc}' before update...")
        try:
            subprocess.run(["net.exe", "stop", svc], capture_output=True, timeout=15, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass
        try:
            subprocess.run(["sc.exe", "stop", svc], capture_output=True, timeout=10, creationflags=CREATE_NO_WINDOW)
        except Exception:
            pass

    my_pid = os.getpid()
    target_norm = os.path.normcase(os.path.normpath(str(plan.target_dir)))
    try:
        import psutil
        matched_procs = []
        for p in psutil.process_iter(["pid", "name", "exe", "cmdline"]):
            try:
                if p.pid == my_pid:
                    continue
                pname = (p.info.get("name") or "").lower()
                pexe = (p.info.get("exe") or "").lower()
                argv = [str(a).lower() for a in (p.info.get("cmdline") or [])]
                pexe_norm = os.path.normcase(os.path.normpath(pexe)) if pexe else ""
                target_prefix = target_norm.rstrip("\\/") + os.sep
                in_target = bool(pexe_norm and (pexe_norm == target_norm or pexe_norm.startswith(target_prefix)))
                is_app_exe = pname in ("crazyalchemy.exe", "vitoriusfirewallwin.exe", "vitorius_service.exe")
                is_app_py = (
                    "python" in pname
                    and any(Path(a).name in ("main_win.py", "vitorius_service.py") for a in argv)
                )
                if in_target or is_app_exe or is_app_py:
                    matched_procs.append(p)
            except Exception:
                continue

        for p in matched_procs:
            try:
                p.terminate()
            except Exception:
                pass
        gone, alive = psutil.wait_procs(matched_procs, timeout=5.0)
        for p in alive:
            try:
                p.kill()
            except Exception:
                pass
    except ImportError:
        my_pid = os.getpid()
        for img in ("CrazyAlchemy.exe", "VitoriusFirewallWin.exe", "vitorius_service.exe"):
            try:
                subprocess.run(["taskkill.exe", "/FI", f"PID ne {my_pid}", "/IM", img, "/T"], capture_output=True, timeout=5, creationflags=CREATE_NO_WINDOW)
            except Exception:
                pass
        time.sleep(1.5)
        for img in ("CrazyAlchemy.exe", "VitoriusFirewallWin.exe", "vitorius_service.exe"):
            try:
                subprocess.run(["taskkill.exe", "/F", "/FI", f"PID ne {my_pid}", "/IM", img, "/T"], capture_output=True, timeout=5, creationflags=CREATE_NO_WINDOW)
            except Exception:
                pass
    time.sleep(0.4)


def _sqlite_safe_copy(src_db: Path, dst_db: Path) -> None:
    """Copies a SQLite database consistently via SQLite backup API when valid, else shutil.copy2."""
    dst_db.parent.mkdir(parents=True, exist_ok=True)
    if src_db.suffix.lower() in (".db", ".sqlite", ".sqlite3"):
        try:
            src_uri = f"{src_db.resolve().as_uri()}?mode=ro"
            src_conn = sqlite3.connect(src_uri, uri=True, timeout=10.0)
            try:
                dst_conn = sqlite3.connect(str(dst_db), timeout=10.0)
                try:
                    src_conn.backup(dst_conn)
                    return
                finally:
                    dst_conn.close()
            finally:
                src_conn.close()
        except (sqlite3.DatabaseError, ValueError):
            pass
    shutil.copy2(src_db, dst_db)


def _copy_tree_safely(src_dir: Path, dst_dir: Path, skip_subdirs: Optional[Set[str]] = None) -> List[str]:
    copied: List[str] = []
    if not src_dir.is_dir():
        return copied
    skip_low = {s.lower() for s in (skip_subdirs or set())}
    for root, dirs, files in os.walk(src_dir):
        root_p = Path(root)
        rel_root = root_p.relative_to(src_dir)
        # Never recurse into pre_update_* backup snapshots (prevents recursive self-copy)
        dirs[:] = [
            d for d in dirs
            if d.lower() not in skip_low and not d.lower().startswith("pre_update_") and d != "__pycache__"
        ]
        for fname in files:
            if fname.endswith(SQLITE_SIDECAR_SUFFIXES):
                continue
            src_f = root_p / fname
            dst_f = dst_dir / rel_root / fname
            try:
                _sqlite_safe_copy(src_f, dst_f)
                copied.append(str(rel_root / fname))
            except Exception as exc:
                logger.warning(f"Backup copy notice for {src_f}: {exc}")
    return copied


def create_pre_update_backup(plan: UpdatePlan) -> Path:
    """Creates a timestamped full backup of configs, vaults, DBs, and firewall state before updating."""
    backup_root = plan.backup_dir or (plan.target_dir / "data" / "backups" / f"pre_update_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
    backup_root.mkdir(parents=True, exist_ok=True)

    backed_up_roots: Dict[str, int] = {}
    ext_backup_dir = backup_root / "external_data"
    for idx, root in enumerate(plan.external_data_roots):
        label = f"{idx:02d}_{root.parent.name}_{root.name}".replace(" ", "_")
        dest = ext_backup_dir / label
        copied = _copy_tree_safely(root, dest)
        backed_up_roots[str(root)] = len(copied)

    # Backup any user/runtime data inside target_dir itself
    in_dir_backup = backup_root / "in_install_data"
    in_dir_count = 0
    for root, dirs, files in os.walk(plan.target_dir):
        root_p = Path(root)
        rel_root = root_p.relative_to(plan.target_dir)
        dirs[:] = [
            d for d in dirs
            if d != "__pycache__" and not d.lower().startswith("pre_update_")
        ]
        for fname in files:
            rel_file = rel_root / fname
            if _is_preserved_data_relpath(rel_file):
                if fname.endswith(SQLITE_SIDECAR_SUFFIXES):
                    continue
                _sqlite_safe_copy(root_p / fname, in_dir_backup / rel_file)
                in_dir_count += 1
    if in_dir_count:
        backed_up_roots[str(plan.target_dir)] = in_dir_count

    # Snapshot Windows Firewall rules cleanly when on Windows
    fw_export = backup_root / "windows_firewall_backup.wfw"
    if sys.platform == "win32":
        try:
            subprocess.run(
                ["netsh.exe", "advfirewall", "export", str(fw_export)],
                capture_output=True, timeout=10, creationflags=CREATE_NO_WINDOW,
            )
        except Exception:
            pass

    manifest = {
        "created_at": datetime.now().isoformat(timespec="seconds"),
        "source_dir": str(plan.source_dir),
        "target_dir": str(plan.target_dir),
        "old_version": plan.old_version,
        "new_version": plan.new_version,
        "is_portable": plan.is_portable,
        "all_users_guest_lock": plan.all_users_guest_lock,
        "services": plan.existing_services,
        "backed_up_roots": backed_up_roots,
    }
    (backup_root / "backup_manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return backup_root


def merge_sqlite_database(src_db: Path, dst_db: Path) -> int:
    """
    Merges new rows from src_db into dst_db using INSERT OR IGNORE so user-updated
    threat signatures/domains are preserved 100% while adding new bundled entries.
    Returns number of new rows inserted across tables.
    """
    if not src_db.is_file():
        return 0
    if not dst_db.exists():
        _sqlite_safe_copy(src_db, dst_db)
        try:
            conn = sqlite3.connect(str(dst_db), timeout=10.0)
            try:
                tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()]
                return sum(conn.execute(f'SELECT COUNT(*) FROM "{t}"').fetchone()[0] for t in tables)
            finally:
                conn.close()
        except Exception:
            return 0

    inserted_total = 0
    src_conn = None
    dst_conn = None
    try:
        src_uri = f"{src_db.resolve().as_uri()}?mode=ro"
        src_conn = sqlite3.connect(src_uri, uri=True, timeout=10.0)
        dst_conn = sqlite3.connect(str(dst_db), timeout=15.0)
        try:
            src_tables = src_conn.execute(
                "SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
            dst_tables = {
                r[0] for r in dst_conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }

            for tbl_name, create_sql in src_tables:
                if tbl_name not in dst_tables:
                    if create_sql:
                        dst_conn.execute(create_sql)
                        dst_tables.add(tbl_name)
                    else:
                        continue
                src_cols = [r[1] for r in src_conn.execute(f'PRAGMA table_info("{tbl_name}")').fetchall()]
                dst_cols = [r[1] for r in dst_conn.execute(f'PRAGMA table_info("{tbl_name}")').fetchall()]
                common_cols = [c for c in src_cols if c in set(dst_cols)]
                if not common_cols:
                    continue

                # Avoid overwriting sync_meta keys that track user online updates
                if tbl_name == "sync_meta":
                    continue

                cols_sql = ", ".join(f'"{c}"' for c in common_cols)
                placeholders = ", ".join("?" for _ in common_cols)
                before_cnt = dst_conn.execute(f'SELECT COUNT(*) FROM "{tbl_name}"').fetchone()[0]

                cur_src = src_conn.execute(f'SELECT {cols_sql} FROM "{tbl_name}"')
                insert_sql = f'INSERT OR IGNORE INTO "{tbl_name}" ({cols_sql}) VALUES ({placeholders})'
                while True:
                    batch = cur_src.fetchmany(2000)
                    if not batch:
                        break
                    dst_conn.executemany(insert_sql, batch)
                dst_conn.commit()
                after_cnt = dst_conn.execute(f'SELECT COUNT(*) FROM "{tbl_name}"').fetchone()[0]
                inserted_total += max(0, after_cnt - before_cnt)
        finally:
            src_conn.close()
            dst_conn.close()
    except sqlite3.DatabaseError as exc:
        logger.warning(f"SQLite merge fallback for {dst_db.name}: {exc}")
    return inserted_total


def merge_config_json(existing_cfg_path: Path, default_cfg_path: Optional[Path]) -> bool:
    """
    Non-destructively updates config.json with any new schema defaults or newly added
    profiles/services without overwriting any user settings, profiles, or passwords.
    """
    if not existing_cfg_path.is_file() or not default_cfg_path or not default_cfg_path.is_file():
        return False
    try:
        user_cfg = json.loads(existing_cfg_path.read_text(encoding="utf-8"))
        default_cfg = json.loads(default_cfg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        logger.warning(f"Skipping config schema merge for {existing_cfg_path}: {exc}")
        return False

    if not isinstance(user_cfg, dict) or not isinstance(default_cfg, dict):
        return False

    changed = False

    # 1. Backfill newly introduced built-in profiles if missing
    user_profs = user_cfg.setdefault("profiles", {})
    default_profs = default_cfg.get("profiles", {})
    if isinstance(user_profs, dict) and isinstance(default_profs, dict):
        for pname, pdef in default_profs.items():
            if pname not in user_profs:
                user_profs[pname] = json.loads(json.dumps(pdef))
                changed = True
            elif isinstance(user_profs[pname], dict) and isinstance(pdef, dict):
                # Fill missing keys only; keep user's existing values untouched
                for pk, pv in pdef.items():
                    if pk not in user_profs[pname]:
                        user_profs[pname][pk] = json.loads(json.dumps(pv))
                        changed = True

    # Ensure Gaming profile retains required core gaming services and All-profile binding
    gaming_prof = user_profs.get("Gaming") if isinstance(user_profs, dict) else None
    if isinstance(gaming_prof, dict):
        wp = str(gaming_prof.get("windows_profile", "")).strip().lower()
        if wp in ("private", "private,public"):
            gaming_prof["windows_profile"] = "All"
            changed = True
        svcs = list(gaming_prof.get("allowed_services") or [])
        for req in ("CoreNetworking", "mDNS", "SteamClient", "GamingPlatforms", "DiscordVoice", "UPnP"):
            if req not in svcs:
                svcs.append(req)
                changed = True
        if svcs != gaming_prof.get("allowed_services"):
            gaming_prof["allowed_services"] = svcs

    # 2. Backfill missing settings keys only; never overwrite user values
    user_settings = user_cfg.setdefault("settings", {})
    default_settings = default_cfg.get("settings", {})
    if isinstance(user_settings, dict) and isinstance(default_settings, dict):
        for sk, sv in default_settings.items():
            if sk not in user_settings:
                user_settings[sk] = json.loads(json.dumps(sv))
                changed = True

    if changed:
        bak_path = existing_cfg_path.with_name("config.json.pre_update.bak")
        if not bak_path.exists():
            shutil.copy2(existing_cfg_path, bak_path)
        existing_cfg_path.write_text(json.dumps(user_cfg, indent=2), encoding="utf-8")
    return changed


def _resolve_active_data_roots(plan: UpdatePlan) -> Tuple[Path, Path]:
    """Determines (active_config_dir, active_runtime_data_dir) for the updated installation."""
    if plan.is_portable:
        cfg_dir = plan.target_dir if (plan.target_dir / "config.json").is_file() else (plan.target_dir / "data" / "config")
        data_dir = plan.target_dir / "data"
        return cfg_dir, data_dir

    prog_data = os.environ.get("PROGRAMDATA", "").strip()
    appdata = os.environ.get("APPDATA", "").strip()
    local_app = os.environ.get("LOCALAPPDATA", "").strip()

    is_admin = False
    if sys.platform == "win32":
        try:
            is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_admin = False

    if (plan.all_users_guest_lock or is_admin) and prog_data:
        return Path(prog_data) / "CrazyAlchemy" / "config", Path(prog_data) / "CrazyAlchemy" / "data"

    if prog_data and (Path(prog_data) / "CrazyAlchemy" / "config" / "config.json").is_file():
        return Path(prog_data) / "CrazyAlchemy" / "config", Path(prog_data) / "CrazyAlchemy" / "data"

    if appdata and local_app:
        return Path(appdata) / "VitoriusFirewallWin", Path(local_app) / "CrazyAlchemy" / "data"

    fallback = Path.home() / ".vitorius_firewall_win"
    return fallback, fallback / "data"


def migrate_and_preserve_data(plan: UpdatePlan) -> Tuple[List[str], Dict[str, int]]:
    """
    Adopts missing data from legacy paths (VitoriusFirewallWin / APPDATA / LOCALAPPDATA / old target data),
    merges new bundled signatures without overwriting user updates, and migrates config schemas.
    """
    migrated: List[str] = []
    merged_sigs: Dict[str, int] = {}

    cfg_dir, runtime_data_dir = _resolve_active_data_roots(plan)
    cfg_dir.mkdir(parents=True, exist_ok=True)
    runtime_data_dir.mkdir(parents=True, exist_ok=True)

    # Candidate legacy roots ordered from highest to lowest trust/recency
    legacy_cfg_candidates: List[Path] = []
    legacy_data_candidates: List[Path] = []

    prog_data = os.environ.get("PROGRAMDATA", "").strip()
    appdata = os.environ.get("APPDATA", "").strip()
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if prog_data:
        legacy_cfg_candidates.extend([
            Path(prog_data) / "CrazyAlchemy" / "config",
            Path(prog_data) / "VitoriusFirewallWin" / "config",
            Path(prog_data) / "VitoriusFirewallWin",
        ])
        legacy_data_candidates.extend([
            Path(prog_data) / "CrazyAlchemy" / "data",
            Path(prog_data) / "VitoriusFirewallWin" / "data",
            Path(prog_data) / "VitoriusFirewallWin",
        ])
    if appdata:
        legacy_cfg_candidates.extend([
            Path(appdata) / "CrazyAlchemy",
            Path(appdata) / "VitoriusFirewallWin",
        ])
        legacy_data_candidates.extend([
            Path(appdata) / "CrazyAlchemy" / "data",
            Path(appdata) / "VitoriusFirewallWin" / "data",
        ])
    if local_app:
        legacy_data_candidates.extend([
            Path(local_app) / "CrazyAlchemy" / "data",
            Path(local_app) / "VitoriusFirewallWin" / "data",
            Path(local_app) / "VitoriusFirewallWin",
        ])
    legacy_cfg_candidates.extend([
        plan.target_dir / "data" / "config",
        plan.target_dir,
        Path.home() / ".crazyalchemy",
        Path.home() / ".vitorius_firewall_win",
    ])
    legacy_data_candidates.extend([
        plan.target_dir / "data",
        Path.home() / ".crazyalchemy" / "data",
        Path.home() / ".vitorius_firewall_win" / "data",
        Path.home() / ".vitorius_firewall_win",
    ])

    # 1. Adopt config.json if active destination does not yet have one
    dst_cfg = cfg_dir / "config.json"
    if not dst_cfg.is_file():
        for cand_dir in legacy_cfg_candidates:
            cand_cfg = cand_dir / "config.json"
            if cand_cfg.is_file() and not _same_path(cand_cfg, dst_cfg):
                shutil.copy2(cand_cfg, dst_cfg)
                migrated.append(f"config.json <- {cand_cfg}")
                break

    # 2. Adopt missing runtime state files & quarantine/vault/DB artifacts (never overwrite existing)
    for src_root in legacy_data_candidates:
        if not src_root.is_dir() or _same_path(src_root, runtime_data_dir):
            continue
        for fname in PERSISTENT_DATA_FILENAMES:
            if fname == "config.json":
                continue
            src_f = src_root / fname
            dst_f = runtime_data_dir / fname
            if src_f.is_file() and not dst_f.exists():
                _sqlite_safe_copy(src_f, dst_f)
                migrated.append(f"{fname} <- {src_f}")
        for sub in ("quarantine", "HoneyTokens", "logs", "backups", "plugins", "fleet", "browser_extension"):
            src_sub = src_root / sub
            dst_sub = runtime_data_dir / sub
            if src_sub.is_dir() and not _same_path(src_sub, dst_sub):
                for root_w, dirs_w, files_w in os.walk(src_sub):
                    dirs_w[:] = [d for d in dirs_w if not d.startswith("pre_update_")]
                    rp = Path(root_w)
                    rel = rp.relative_to(src_sub)
                    for wf in files_w:
                        if wf.endswith(SQLITE_SIDECAR_SUFFIXES):
                            continue
                        src_wf = rp / wf
                        dst_wf = dst_sub / rel / wf
                        if sub == "plugins" and rel == Path(".") and wf == "plugins_state.json" and dst_wf.exists():
                            try:
                                src_st = json.loads(src_wf.read_text(encoding="utf-8"))
                                dst_st = json.loads(dst_wf.read_text(encoding="utf-8"))
                                if isinstance(src_st, dict) and isinstance(dst_st, dict):
                                    added_entries = 0
                                    for pid, pmeta in src_st.items():
                                        if pid not in dst_st and isinstance(pmeta, dict):
                                            dst_st[pid] = pmeta
                                            added_entries += 1
                                    if added_entries:
                                        dst_wf.write_text(json.dumps(dst_st, indent=2), encoding="utf-8")
                                        migrated.append(f"plugins/plugins_state.json (+{added_entries}) <- {src_wf}")
                            except Exception:
                                pass
                            continue
                        if not dst_wf.exists():
                            _sqlite_safe_copy(src_wf, dst_wf)
                            migrated.append(f"{sub}/{rel / wf} <- {src_wf}")

    # 3. Merge new signature DB entries into active runtime & target signature stores without data loss
    src_sig_dir = plan.source_dir / "data" / "signatures"
    if not src_sig_dir.is_dir() and (plan.source_dir / "_internal" / "data" / "signatures").is_dir():
        src_sig_dir = plan.source_dir / "_internal" / "data" / "signatures"

    for db_name in ("malware_hashes.db", "malware_domains.db"):
        src_db = src_sig_dir / db_name
        if not src_db.is_file():
            continue
        dest_dbs = [runtime_data_dir / "signatures" / db_name]
        in_dir_db = plan.target_dir / "data" / "signatures" / db_name
        if in_dir_db not in dest_dbs:
            dest_dbs.append(in_dir_db)
        for dst_db in dest_dbs:
            added = merge_sqlite_database(src_db, dst_db)
            merged_sigs[str(dst_db)] = added

    # 4. Sync bundled YARA rules without deleting custom user .yar rules
    src_rules = src_sig_dir / "rules"
    if src_rules.is_dir():
        for dst_rules in (runtime_data_dir / "signatures" / "rules", plan.target_dir / "data" / "signatures" / "rules"):
            dst_rules.mkdir(parents=True, exist_ok=True)
            for yar in src_rules.glob("*.yar"):
                shutil.copy2(yar, dst_rules / yar.name)

    # 5. Non-destructive schema migration across all discovered config.json files
    default_cfg = plan.source_dir / "data" / "default_config_win.json"
    if not default_cfg.is_file() and (plan.source_dir / "_internal" / "data" / "default_config_win.json").is_file():
        default_cfg = plan.source_dir / "_internal" / "data" / "default_config_win.json"

    cfg_targets: Set[Path] = {dst_cfg}
    for er in plan.external_data_roots:
        for cand in (er / "config.json", er / "config" / "config.json"):
            if cand.is_file():
                cfg_targets.add(cand)
    for cand in (plan.target_dir / "config.json", plan.target_dir / "data" / "config" / "config.json"):
        if cand.is_file():
            cfg_targets.add(cand)

    for cfg_path in cfg_targets:
        if merge_config_json(cfg_path, default_cfg):
            migrated.append(f"schema-migrated: {cfg_path}")

    return migrated, merged_sigs


def _stage_rollback_copy(plan: UpdatePlan, rollback_dir: Path) -> None:
    """Snapshots existing code/executable files from target_dir so failures can roll back cleanly."""
    rollback_dir.mkdir(parents=True, exist_ok=True)
    rb_resolved = rollback_dir.resolve()
    for root, dirs, files in os.walk(plan.target_dir):
        root_p = Path(root)
        rel_root = root_p.relative_to(plan.target_dir)
        dirs[:] = [
            d for d in dirs
            if d != "__pycache__"
            and not d.lower().startswith("pre_update_")
            and not _is_preserved_data_relpath(rel_root / d)
            and (root_p / d).resolve() != rb_resolved
        ]
        for fname in files:
            rel_f = rel_root / fname
            if _is_preserved_data_relpath(rel_f):
                continue
            dst_f = rollback_dir / rel_f
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root_p / fname, dst_f)


def _restore_rollback_copy(plan: UpdatePlan, rollback_dir: Path) -> None:
    if not rollback_dir.is_dir():
        return
    rb_resolved = rollback_dir.resolve()
    # Remove any newly introduced non-preserved program files that did not exist before update
    for root, dirs, files in os.walk(plan.target_dir):
        root_p = Path(root)
        rel_root = root_p.relative_to(plan.target_dir)
        dirs[:] = [
            d for d in dirs
            if not d.lower().startswith("pre_update_")
            and not _is_preserved_data_relpath(rel_root / d)
            and (root_p / d).resolve() != rb_resolved
        ]
        for fname in files:
            rel_f = rel_root / fname
            if _is_preserved_data_relpath(rel_f):
                continue
            if not (rollback_dir / rel_f).exists():
                try:
                    (root_p / fname).unlink()
                except Exception:
                    pass

    for root, _, files in os.walk(rollback_dir):
        root_p = Path(root)
        rel_root = root_p.relative_to(rollback_dir)
        for fname in files:
            rel_f = rel_root / fname
            if _is_preserved_data_relpath(rel_f):
                continue
            dst_f = plan.target_dir / rel_f
            dst_f.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(root_p / fname, dst_f)


def _sha256_file(path: Path) -> str:
    import hashlib
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _extract_required_local_modules(script_path: Path) -> List[str]:
    """Extracts unconditional top-level backend/ui/service module paths imported by a script."""
    import ast
    if not script_path.is_file():
        return []
    try:
        tree = ast.parse(script_path.read_text(encoding="utf-8", errors="replace"), filename=str(script_path))
    except (OSError, SyntaxError):
        return []
    refs: Set[str] = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts = alias.name.split(".")
                if parts and parts[0] in ("backend", "ui", "service") and len(parts) >= 2:
                    refs.add("/".join(parts))
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            parts = node.module.split(".")
            if parts and parts[0] in ("backend", "ui", "service") and len(parts) >= 2:
                refs.add("/".join(parts))
    return sorted(refs)


def verify_deployed_code_modules(source_dir: Path, target_dir: Path) -> List[str]:
    """
    Verifies all Python runtime modules (including backend/aegismind.py, backend/antivirus.py,
    and all modules imported by runtime code) are present in source_dir and match byte-for-byte
    in target_dir after deployment, repairing once from source_dir if needed.
    Returns a list of relative paths still missing or mismatched.
    """
    has_source_code = (source_dir / "backend").is_dir() or (source_dir / "main_win.py").is_file()
    if not has_source_code:
        missing_frozen: List[str] = []
        if (source_dir / "_internal").is_dir() and not (target_dir / "_internal").is_dir():
            missing_frozen.append("_internal")
        if (source_dir / EXE_NAME).is_file() and not (target_dir / EXE_NAME).is_file():
            missing_frozen.append(EXE_NAME)
        return missing_frozen

    required_relpaths: Set[str] = set()
    source_py_files: List[Path] = []
    if (source_dir / "main_win.py").is_file():
        required_relpaths.add("main_win.py")
        source_py_files.append(source_dir / "main_win.py")

    for folder in ("backend", "ui", "service"):
        src_folder = source_dir / folder
        if not src_folder.is_dir():
            continue
        for py_file in src_folder.rglob("*.py"):
            if "__pycache__" in py_file.parts:
                continue
            required_relpaths.add(py_file.relative_to(source_dir).as_posix())
            source_py_files.append(py_file)

    # Check unconditional local imports against source_dir so quarantined/deleted source files
    # cannot silently leave stale older versions behind in target_dir.
    missing_from_source: List[str] = []
    seen_mods: Set[str] = set()
    for py_file in source_py_files:
        for mod_prefix in _extract_required_local_modules(py_file):
            if mod_prefix in seen_mods:
                continue
            seen_mods.add(mod_prefix)
            mod_file = f"{mod_prefix}.py"
            mod_pkg = f"{mod_prefix}/__init__.py"
            src_has_file = (source_dir / mod_file).is_file()
            src_has_pkg = (source_dir / mod_pkg).is_file()
            if src_has_file:
                required_relpaths.add(mod_file)
            elif src_has_pkg:
                required_relpaths.add(mod_pkg)
            else:
                missing_from_source.append(f"{mod_file} (missing in source package)")

    still_missing: List[str] = list(sorted(missing_from_source))
    for rel in sorted(required_relpaths):
        dst_file = target_dir / rel
        src_file = source_dir / rel
        needs_copy = not dst_file.is_file()
        if not needs_copy and src_file.is_file() and not _same_path(src_file, dst_file):
            try:
                if dst_file.stat().st_size != src_file.stat().st_size or _sha256_file(dst_file) != _sha256_file(src_file):
                    needs_copy = True
            except OSError:
                needs_copy = True
        if needs_copy and src_file.is_file() and not _same_path(src_file, dst_file):
            try:
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dst_file)
            except Exception as exc:
                logger.warning(f"Repair copy failed for {rel}: {exc}")
        if not dst_file.is_file():
            still_missing.append(rel)
        elif src_file.is_file() and not _same_path(src_file, dst_file):
            try:
                if dst_file.stat().st_size != src_file.stat().st_size or _sha256_file(dst_file) != _sha256_file(src_file):
                    still_missing.append(f"{rel} (hash mismatch)")
            except OSError:
                still_missing.append(f"{rel} (unreadable)")

    return still_missing


def deploy_updated_program_files(plan: UpdatePlan, rollback_dir: Optional[Path] = None) -> None:
    """Copies new program code/assets into target_dir while strictly preserving runtime/user data."""
    if rollback_dir is not None:
        _stage_rollback_copy(plan, rollback_dir)

    ignore_code = shutil.ignore_patterns("*.pyc", "__pycache__", ".git*", "dist_installer", "*.spec")

    # Purge stale bytecode directories so renamed/removed modules cannot conflict
    for stale_root in ("backend", "ui", "service"):
        base = plan.target_dir / stale_root
        if base.is_dir():
            for pyc_dir in base.rglob("__pycache__"):
                if pyc_dir.is_dir():
                    shutil.rmtree(pyc_dir, ignore_errors=True)

    # 1. Copy Python source/launcher files if present in source_dir
    for name in CODE_COPY_ITEMS:
        src_item = plan.source_dir / name
        dst_item = plan.target_dir / name
        if not src_item.exists():
            continue
        if _same_path(src_item, dst_item):
            continue
        if src_item.is_dir():
            shutil.copytree(src_item, dst_item, dirs_exist_ok=True, ignore=ignore_code)
        else:
            if Path(name).name.lower() in PRESERVED_ROOT_FILES:
                continue
            dst_item.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_item, dst_item)

    # Keep setup_win.py updated inside target_dir too
    src_setup_win = plan.source_dir / "build" / "setup_win.py"
    if src_setup_win.is_file():
        shutil.copy2(src_setup_win, plan.target_dir / "setup_win.py")

    # 2. Deploy non-preserved data assets cleanly (icons, extension templates, default_config, seed script)
    src_data = plan.source_dir / "data"
    if src_data.is_dir():
        for root, dirs, files in os.walk(src_data):
            root_p = Path(root)
            rel_from_data = root_p.relative_to(src_data)
            dirs[:] = [
                d for d in dirs
                if d != "__pycache__" and not _is_preserved_data_relpath(Path("data") / rel_from_data / d)
            ]
            for fname in files:
                rel_from_target = Path("data") / rel_from_data / fname
                if _is_preserved_data_relpath(rel_from_target):
                    continue
                if fname.lower() in ("malware_hashes.db", "malware_domains.db"):
                    # Handled safely via merge_sqlite_database
                    continue
                src_f = root_p / fname
                dst_f = plan.target_dir / rel_from_target
                dst_f.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_f, dst_f)

    # 3. Handle PyInstaller frozen payload (_internal + CrazyAlchemy.exe) either directly or in dist/CrazyAlchemy
    frozen_src = None
    if (plan.source_dir / "_internal").is_dir() and (plan.source_dir / EXE_NAME).is_file():
        frozen_src = plan.source_dir
    else:
        for cand in (plan.source_dir / "dist" / "CrazyAlchemy", plan.source_dir / "dist" / "VitoriusFirewallWin"):
            if cand.is_dir() and (cand / EXE_NAME).is_file():
                frozen_src = cand
                break

    if frozen_src is not None:
        for item in frozen_src.iterdir():
            if item.name.lower() in PRESERVED_ROOT_FILES or item.name.lower() == "data":
                continue
            dst = plan.target_dir / item.name
            if item.is_dir():
                shutil.copytree(item, dst, dirs_exist_ok=True)
            else:
                shutil.copy2(item, dst)

    # Strip Mark-of-the-Web Zone.Identifier streams from newly downloaded/copied files
    try:
        from backend.elevation_win import unblock_directory_files
        unblock_directory_files(plan.target_dir)
    except Exception:
        pass

    # Verify all required Python runtime modules (including backend/aegismind.py) are intact
    missing_mods = verify_deployed_code_modules(plan.source_dir, plan.target_dir)
    if missing_mods:
        raise FileNotFoundError(
            "Deployment verification failed; missing required module(s): " + ", ".join(missing_mods)
        )


def _refresh_windows_integration(plan: UpdatePlan, warnings: List[str], launch_after: bool = True) -> List[str]:
    """Updates OS registrations, Defender exclusions, service state, and relaunches the app."""
    restarted: List[str] = []
    target_exe = str(plan.target_dir / EXE_NAME)
    if not (plan.target_dir / EXE_NAME).is_file():
        bat_cand = plan.target_dir / "CrazyAlchemy.bat"
        if bat_cand.is_file():
            target_exe = str(bat_cand)

    try:
        # Ensure we invoke setup helpers using updated modules from target_dir/source_dir
        if str(plan.source_dir / "build") not in sys.path and (plan.source_dir / "build" / "setup_win.py").is_file():
            sys.path.insert(0, str(plan.source_dir / "build"))
        elif str(plan.target_dir) not in sys.path:
            sys.path.insert(0, str(plan.target_dir))
        import setup_win as setup_mod

        if plan.all_users_guest_lock and hasattr(setup_mod, "_grant_all_users_read_execute"):
            setup_mod._grant_all_users_read_execute(plan.target_dir)

        if hasattr(setup_mod, "register_windows_uninstall"):
            setup_mod.register_windows_uninstall(plan.target_dir, target_exe)

        if hasattr(setup_mod, "configure_tray_and_startup") and (plan.has_autostart_task or plan.all_users_guest_lock):
            icon_file = str(plan.target_dir / "data" / "icons" / "crazyalchemy.ico")
            if not Path(icon_file).is_file():
                icon_file = target_exe
            setup_mod.configure_tray_and_startup(
                plan.target_dir,
                target_exe,
                icon_file,
                all_users_guest_lock=plan.all_users_guest_lock,
            )
    except Exception as exc:
        warnings.append(f"Registry/startup refresh notice: {exc}")

    if sys.platform == "win32":
        try:
            from backend.defender_manager import ensure_defender_app_exclusions
            ensure_defender_app_exclusions(extra_paths=[str(plan.target_dir), target_exe])
        except Exception as exc:
            warnings.append(f"Defender exclusion refresh notice: {exc}")

        for svc, was_running in plan.existing_services.items():
            if was_running:
                try:
                    res = subprocess.run(
                        ["net.exe", "start", svc],
                        capture_output=True, text=True, timeout=20, creationflags=CREATE_NO_WINDOW,
                    )
                    if res.returncode == 0:
                        restarted.append(svc)
                    else:
                        warnings.append(f"Could not restart service '{svc}': {(res.stderr or res.stdout or '').strip()}")
                except Exception as exc:
                    warnings.append(f"Service restart notice for '{svc}': {exc}")

        if launch_after:
            try:
                from backend.elevation_win import dispatch_elevated_bypass_task
                if not dispatch_elevated_bypass_task("CrazyAlchemy", expected_dir=str(plan.target_dir)):
                    if target_exe.lower().endswith(".bat"):
                        comspec = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
                        subprocess.Popen([comspec, "/c", target_exe], creationflags=CREATE_NO_WINDOW)
                    else:
                        subprocess.Popen([target_exe])
            except Exception as exc:
                warnings.append(f"Post-update launch notice: {exc}")

    return restarted


def run_update(
    source_dir: Optional[Path] = None,
    target_dir: Optional[Path] = None,
    backup_dir: Optional[Path] = None,
    *,
    silent: bool = False,
    launch_after: bool = True,
    dry_run: bool = False,
    rollback_on_fail: bool = True,
    progress_cb: Optional[Callable[[str], None]] = None,
) -> UpdateResult:
    """
    Executes a safe, data-preserving upgrade from an existing installed version
    using files in source_dir.
    """
    def _log(msg: str) -> None:
        logger.info(msg)
        if progress_cb:
            try:
                progress_cb(msg)
            except Exception:
                pass

    resolved_src = Path(source_dir).resolve() if source_dir else (
        Path(sys.executable).resolve().parent if getattr(sys, "frozen", False) else _PROJECT_ROOT
    )

    try:
        plan = build_update_plan(resolved_src, target_dir=target_dir, backup_dir=backup_dir)
    except Exception as exc:
        return UpdateResult(
            success=False,
            target_dir=target_dir,
            old_version="unknown",
            new_version="unknown",
            error=str(exc),
        )

    _log(f"Found installation at '{plan.target_dir}' (v{plan.old_version} -> v{plan.new_version})")
    if dry_run:
        _log(f"[DRY-RUN] Would back up data to: {plan.backup_dir}")
        _log(f"[DRY-RUN] Portable mode: {plan.is_portable}, Guest lock: {plan.all_users_guest_lock}")
        return UpdateResult(
            success=True,
            target_dir=plan.target_dir,
            old_version=plan.old_version,
            new_version=plan.new_version,
            backup_dir=plan.backup_dir,
        )

    warnings: List[str] = []
    _log("[1/5] Stopping running Crazy Alchemy processes and services...")
    _stop_running_app_and_services(plan)

    _log(f"[2/5] Creating pre-update backup snapshot at '{plan.backup_dir}'...")
    actual_backup = create_pre_update_backup(plan)

    rollback_stage = actual_backup / "_program_rollback"
    try:
        _log("[3/5] Deploying updated application binaries and modules (preserving user data)...")
        deploy_updated_program_files(plan, rollback_dir=rollback_stage if rollback_on_fail else None)

        _log("[4/5] Migrating legacy data, merging signature DBs, and updating config schema...")
        migrated, merged_sigs = migrate_and_preserve_data(plan)
    except Exception as exc:
        rolled_back = False
        if rollback_on_fail and rollback_stage.is_dir():
            _log(f"[!] Update failed ({exc}); rolling back previous program files...")
            try:
                _restore_rollback_copy(plan, rollback_stage)
                rolled_back = True
            except Exception as rb_exc:
                warnings.append(f"Rollback notice: {rb_exc}")
        return UpdateResult(
            success=False,
            target_dir=plan.target_dir,
            old_version=plan.old_version,
            new_version=plan.new_version,
            backup_dir=actual_backup,
            warnings=warnings,
            rolled_back=rolled_back,
            error=str(exc),
        )
    finally:
        if rollback_stage.is_dir():
            shutil.rmtree(rollback_stage, ignore_errors=True)

    _log("[5/5] Refreshing Windows registrations, exclusions, and restarting services...")
    restarted = _refresh_windows_integration(plan, warnings, launch_after=launch_after)
    _log(f"Update complete: v{plan.old_version} -> v{plan.new_version} (zero data loss; backup: {actual_backup})")

    return UpdateResult(
        success=True,
        target_dir=plan.target_dir,
        old_version=plan.old_version,
        new_version=plan.new_version,
        backup_dir=actual_backup,
        migrated_items=migrated,
        merged_signatures=merged_sigs,
        restarted_services=restarted,
        warnings=warnings,
    )


def main(argv: Optional[Sequence[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    quiet_slash = any(str(a).strip().lower() == "/quiet" for a in raw_argv)
    clean_argv = [str(a) for a in raw_argv if str(a).strip().lower() != "/quiet"]

    parser = argparse.ArgumentParser(
        prog="crazyalchemy-updater",
        description="Safely update an existing Crazy Alchemy installation without data loss.",
    )
    parser.add_argument("--source", "-S", type=Path, default=None, help="Directory of the newly downloaded version.")
    parser.add_argument("--target", "-t", type=Path, default=None, help="Existing installation directory to update.")
    parser.add_argument("--backup-dir", "-b", type=Path, default=None, help="Custom directory for pre-update backup.")
    parser.add_argument("--silent", "-s", "--yes", "-y", action="store_true", help="Run non-interactively.")
    parser.add_argument("--no-launch", action="store_true", help="Do not launch Crazy Alchemy after updating.")
    parser.add_argument("--dry-run", action="store_true", help="Preview update actions without modifying files.")
    parser.add_argument("--no-rollback", action="store_true", help="Skip automatic rollback on copy failure.")
    args = parser.parse_args(clean_argv)

    is_silent = bool(args.silent or quiet_slash)
    res = run_update(
        source_dir=args.source,
        target_dir=args.target,
        backup_dir=args.backup_dir,
        silent=is_silent,
        launch_after=not args.no_launch,
        dry_run=args.dry_run,
        rollback_on_fail=not args.no_rollback,
    )

    if res.success:
        print("=" * 65)
        print(f"  [SUCCESS] Updated Crazy Alchemy: v{res.old_version} -> v{res.new_version}")
        print(f"  Target: {res.target_dir}")
        if res.backup_dir:
            print(f"  Backup: {res.backup_dir}")
        if res.merged_signatures:
            total_new_sigs = sum(res.merged_signatures.values())
            print(f"  Merged new signature records: {total_new_sigs}")
        if res.restarted_services:
            print(f"  Restarted services: {', '.join(res.restarted_services)}")
        for w in res.warnings:
            print(f"  [!] {w}")
        print("=" * 65)
        return 0

    print("=" * 65)
    print(f"  [ERROR] Update failed: {res.error}")
    if res.rolled_back:
        print("  [✓] Previous program files were restored automatically.")
    if res.backup_dir:
        print(f"  Backup snapshot preserved at: {res.backup_dir}")
    print("=" * 65)
    return 1


if __name__ == "__main__":
    sys.exit(main())
