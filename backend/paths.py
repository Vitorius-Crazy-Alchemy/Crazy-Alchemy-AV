"""
Crazy Alchemy - Centralized Resource & Runtime Data Path Resolution
Separates read-only bundled assets (supporting PyInstaller _MEIPASS and Program Files)
from writable per-user / service runtime state (quarantine, signature updates, logs, DBs).
"""

import os
import sys
import shutil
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


def get_runtime_data_dir() -> Path:
    """
    Returns a guaranteed-writable directory for mutable runtime state:
    quarantine vault, updated signature DBs, darkweb monitor DB, and offline scan state.
    """
    override = (os.environ.get("CRAZYALCHEMY_DATA_DIR") or "").strip()
    if override and not _is_privileged_process():
        p = Path(override)
        temp_norm = os.path.abspath(tempfile.gettempdir()).lower().rstrip("\\")
        cand_norm = os.path.abspath(str(p)).lower().rstrip("\\")
        if cand_norm != temp_norm and not cand_norm.startswith(temp_norm + "\\") and _is_dir_writable(p):
            return p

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
    target = runtime_dir or get_runtime_data_dir()
    src_data = get_resource_dir() / "data"

    for sub in ("signatures", "signatures/rules", "quarantine", "logs", "backups"):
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

        # Always keep bundled YARA rules synced into runtime rules dir
        src_rules = src_data / "signatures" / "rules"
        dst_rules = target / "signatures" / "rules"
        if src_rules.exists():
            for yar in src_rules.glob("*.yar"):
                dst_yar = dst_rules / yar.name
                if not dst_yar.exists():
                    try:
                        shutil.copy2(yar, dst_yar)
                    except Exception as e:
                        logger.debug(f"YARA rule seed notice for {yar.name}: {e}")

    return target
