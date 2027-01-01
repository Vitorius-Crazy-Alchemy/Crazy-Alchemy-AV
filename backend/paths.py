"""
Crazy Alchemy - Centralized Resource & Runtime Data Path Resolution
Separates read-only bundled assets (supporting PyInstaller _MEIPASS and Program Files)
from writable per-user / service runtime state (quarantine, signature updates, logs, DBs).
"""

import os
import sys
import shutil
import hashlib
import tempfile
import logging
from pathlib import Path
from typing import Optional

logger = logging.getLogger('vitorius.win.paths')


def get_resource_dir() -> Path:
    """
    Returns the base directory containing read-only bundled resources (data/, icons/, etc.).
    Correctly resolves sys._MEIPASS when running inside a PyInstaller frozen bundle.
    """
    if getattr(sys, "frozen", False):
        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            return Path(meipass)
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _is_dir_writable(path: Path) -> bool:
    """Checks if a directory can be created and written to by the current process."""
    try:
        path.mkdir(parents=True, exist_ok=True)
        probe = path / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
        return True
    except (OSError, PermissionError):
        return False


def _is_privileged_process() -> bool:
    """Returns True when running as LocalSystem or elevated Windows Administrator."""
    if os.environ.get("USERNAME", "").strip().upper() == "SYSTEM":
        return True
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return False


def _is_development_workspace(path: Path) -> bool:
    """Returns True if path is a source development workspace rather than an installed or portable app copy."""
    try:
        p = Path(path).resolve()
    except Exception:
        p = Path(path)
    return any((
        (p / ".git").exists(),
        (p / ".gemini").exists(),
        (p / "build" / "installer.iss").exists(),
        (p / "build_setup_exe.bat").exists(),
    ))


def _is_installed_location(app_dir: Path) -> bool:
    """Checks if app_dir matches a standard or registered system installation folder."""
    try:
        norm_app = os.path.normcase(os.path.normpath(str(app_dir.resolve())))
    except Exception:
        norm_app = os.path.normcase(os.path.normpath(str(app_dir)))

    for base in (
        os.environ.get("ProgramFiles", r"C:\Program Files"),
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs") if os.environ.get("LOCALAPPDATA") else "",
    ):
        if base:
            for sub in ("Crazy Alchemy", "CrazyAlchemy", "Vitorius Firewall Win", "VitoriusFirewallWin"):
                cand = os.path.normcase(os.path.normpath(os.path.join(base, sub)))
                if norm_app == cand or norm_app.startswith(cand + os.sep):
                    return True

    if sys.platform == "win32":
        try:
            import winreg
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                for key_name in ("CrazyAlchemy", "VitoriusFirewallWin"):
                    for access in (winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100), winreg.KEY_READ):
                        try:
                            with winreg.OpenKey(hive, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{key_name}", 0, access) as k:
                                loc, _ = winreg.QueryValueEx(k, "InstallLocation")
                                if loc:
                                    norm_loc = os.path.normcase(os.path.normpath(str(loc)))
                                    if norm_app == norm_loc:
                                        return True
                        except OSError:
                            pass
        except Exception:
            pass
    return False


def get_app_root_dir() -> Path:
    """Returns the executable directory (for frozen builds or CrazyAlchemy.exe portable) or project root."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def is_portable_mode(app_dir: Optional[Path] = None) -> bool:
    """
    Detects portable execution:
    - Explicit env CRAZYALCHEMY_PORTABLE=1 or marker files (portable.txt / .portable / portable config.json)
    - Or non-workspace, non-installed copy launched via CrazyAlchemy.exe / frozen exe in a writable folder
    """
    env_flag = (os.environ.get("CRAZYALCHEMY_PORTABLE") or "").strip().lower()
    if env_flag in ("1", "true", "yes"):
        return True
    if env_flag in ("0", "false", "no"):
        return False

    base = Path(app_dir) if app_dir else get_app_root_dir()
    if (base / "portable.txt").exists() or (base / ".portable").exists():
        return _is_dir_writable(base / "data")

    if _is_development_workspace(base) or _is_installed_location(base):
        return False

    if (base / "config.json").exists() or (base / "data" / "config" / "config.json").exists():
        return _is_dir_writable(base / "data")

    has_launcher = (base / "CrazyAlchemy.exe").exists() or getattr(sys, "frozen", False)
    return has_launcher and _is_dir_writable(base / "data")


def get_runtime_data_dir() -> Path:
    """
    Returns a guaranteed-writable directory for mutable runtime state:
    quarantine vault, updated signature DBs, darkweb monitor DB, and offline scan state.
    Respects CRAZYALCHEMY_DATA_DIR overrides and self-contained portable mode.
    """
    override = (os.environ.get("CRAZYALCHEMY_DATA_DIR") or "").strip()
    if override and not _is_privileged_process():
        p = Path(override)
        temp_norm = os.path.abspath(tempfile.gettempdir()).lower().rstrip("\\")
        cand_norm = os.path.abspath(str(p)).lower().rstrip("\\")
        if cand_norm != temp_norm and not cand_norm.startswith(temp_norm + "\\") and _is_dir_writable(p):
            return p

    app_base = get_app_root_dir()
    if is_portable_mode(app_base):
        portable_data = app_base / "data"
        if _is_dir_writable(portable_data):
            return portable_data

    candidates = []
    is_system = (os.environ.get("USERNAME", "").strip().upper() == "SYSTEM")
    is_priv = _is_privileged_process()
    program_data = os.environ.get("PROGRAMDATA")
    local_app = os.environ.get("LOCALAPPDATA")
    app_data = os.environ.get("APPDATA")

    if (is_system or is_priv) and program_data:
        candidates.append(Path(program_data) / "CrazyAlchemy" / "data")
    if local_app:
        candidates.append(Path(local_app) / "CrazyAlchemy" / "data")
    if program_data and not (is_system or is_priv):
        candidates.append(Path(program_data) / "CrazyAlchemy" / "data")
    if app_data:
        candidates.append(Path(app_data) / "CrazyAlchemy" / "data")

    candidates.append(Path.home() / ".crazyalchemy" / "data")

    for cand in candidates:
        if _is_dir_writable(cand):
            return cand

    return get_resource_dir() / "data"


def ensure_seeded_data(runtime_dir: Optional[Path] = None) -> Path:
    """
    Ensures mutable runtime directories exist and seeds baseline signature DBs,
    YARA rules, and quarantine index from the bundled read-only resource directory
    if not already present in the writable runtime location.
    """
    target = Path(runtime_dir) if runtime_dir is not None else get_runtime_data_dir()
    src_data = get_resource_dir() / "data"
    is_isolated_override = runtime_dir is not None or bool((os.environ.get("CRAZYALCHEMY_DATA_DIR") or "").strip())

    for sub in ("signatures", "signatures/rules", "quarantine", "logs", "backups", "plugins", "fleet", "fleet/pki", "fleet/cas"):
        try:
            (target / sub).mkdir(parents=True, exist_ok=True)
        except Exception as e:
            logger.debug(f"Could not create runtime subdir {sub}: {e}")

    if src_data.exists() and src_data.resolve() != target.resolve():
        seed_files = [
            "default_config_win.json",
            "signatures/malware_hashes.db",
            "signatures/malware_domains.db",
            "quarantine/quarantine_index.db",
        ]
        for rel in seed_files:
            src_f = src_data / rel
            dst_f = target / rel
            if src_f.exists() and not dst_f.exists():
                try:
                    dst_f.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src_f, dst_f)
                except Exception as e:
                    logger.debug(f"Seed copy notice for {rel}: {e}")

        # Adopt a larger pre-synced signature DB from sibling runtime stores when target is seed-only or stale
        if not is_isolated_override and not is_portable_mode():
            dst_sig_db = target / "signatures" / "malware_hashes.db"
            try:
                dst_size = dst_sig_db.stat().st_size if dst_sig_db.exists() else 0
            except OSError:
                dst_size = 0
            import sqlite3
            # Do not adopt user-writable %LOCALAPPDATA%/%APPDATA% DBs into privileged %PROGRAMDATA%
            target_is_progdata = False
            prog_data_env = os.environ.get("PROGRAMDATA")
            if prog_data_env:
                try:
                    target_is_progdata = str(target.resolve()).lower().startswith(
                        str(Path(prog_data_env).resolve()).lower() + "\\"
                    )
                except OSError:
                    pass
            env_bases = (prog_data_env,) if target_is_progdata else (
                prog_data_env,
                os.environ.get("ALLUSERSPROFILE"),
                os.environ.get("LOCALAPPDATA"),
                os.environ.get("APPDATA"),
            )
            best_db: Optional[Path] = None
            best_size = max(dst_size, 512 * 1024)
            seen_bases: set[str] = set()
            for env_base in env_bases:
                if not env_base:
                    continue
                base_norm = env_base.strip().lower()
                if base_norm in seen_bases:
                    continue
                seen_bases.add(base_norm)
                cand_db = Path(env_base) / "CrazyAlchemy" / "data" / "signatures" / "malware_hashes.db"
                try:
                    if cand_db.exists() and cand_db.resolve() != dst_sig_db.resolve():
                        c_size = cand_db.stat().st_size
                        qualifies = (
                            c_size > best_size
                            and (
                                dst_size <= 512 * 1024
                                or (c_size >= dst_size * 4 and (c_size - dst_size) >= 2 * 1024 * 1024)
                            )
                        )
                        if qualifies:
                            # Verify integrity & schema before adopting
                            uri = f"{cand_db.resolve().as_uri()}?mode=ro"
                            c_conn = sqlite3.connect(uri, uri=True, timeout=5.0)
                            try:
                                qc = c_conn.execute("PRAGMA quick_check").fetchone()
                                if not qc or str(qc[0]).lower() != "ok":
                                    continue
                                tbls = {r[0] for r in c_conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                                if "signatures" not in tbls:
                                    continue
                            finally:
                                c_conn.close()
                            best_size = c_size
                            best_db = cand_db
                except Exception:
                    continue
            if best_db is not None:
                try:
                    dst_sig_db.parent.mkdir(parents=True, exist_ok=True)
                    tmp_db = dst_sig_db.with_name(f".{dst_sig_db.name}.{os.getpid()}.tmp")
                    src_conn = sqlite3.connect(f"{best_db.resolve().as_uri()}?mode=ro", uri=True, timeout=10.0)
                    try:
                        dst_conn = sqlite3.connect(str(tmp_db), timeout=10.0)
                        try:
                            src_conn.backup(dst_conn)
                        finally:
                            dst_conn.close()
                    finally:
                        src_conn.close()
                    for sidecar in (Path(str(dst_sig_db) + "-wal"), Path(str(dst_sig_db) + "-shm")):
                        try:
                            sidecar.unlink(missing_ok=True)
                        except OSError:
                            pass
                    os.replace(tmp_db, dst_sig_db)
                    src_dom = best_db.parent / "malware_domains.db"
                    dst_dom = dst_sig_db.parent / "malware_domains.db"
                    if src_dom.is_file() and (
                        not dst_dom.exists() or dst_dom.stat().st_size < src_dom.stat().st_size
                    ):
                        tmp_dom = dst_dom.with_name(f".{dst_dom.name}.{os.getpid()}.tmp")
                        s_dom = sqlite3.connect(f"{src_dom.resolve().as_uri()}?mode=ro", uri=True, timeout=10.0)
                        try:
                            d_dom = sqlite3.connect(str(tmp_dom), timeout=10.0)
                            try:
                                s_dom.backup(d_dom)
                            finally:
                                d_dom.close()
                        finally:
                            s_dom.close()
                        for sidecar in (Path(str(dst_dom) + "-wal"), Path(str(dst_dom) + "-shm")):
                            try:
                                sidecar.unlink(missing_ok=True)
                            except OSError:
                                pass
                        os.replace(tmp_dom, dst_dom)
                    logger.info(f"Adopted existing synced signature database ({best_size:,} B) from {best_db}")
                except Exception as e:
                    logger.debug(f"Signature DB adoption notice: {e}")

        # Always keep bundled YARA rules synced into runtime rules dir when missing or updated
        src_rules = src_data / "signatures" / "rules"
        dst_rules = target / "signatures" / "rules"
        if src_rules.exists():
            for yar in src_rules.glob("*.yar"):
                dst_yar = dst_rules / yar.name
                needs_sync = not dst_yar.exists()
                if not needs_sync:
                    try:
                        if yar.stat().st_size != dst_yar.stat().st_size:
                            needs_sync = True
                        else:
                            src_h = hashlib.sha256(yar.read_bytes()).digest()
                            dst_h = hashlib.sha256(dst_yar.read_bytes()).digest()
                            needs_sync = (src_h != dst_h)
                    except OSError:
                        needs_sync = True
                if needs_sync:
                    try:
                        dst_rules.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(yar, dst_yar)
                    except Exception as e:
                        logger.debug(f"YARA rule seed notice for {yar.name}: {e}")

    return target
