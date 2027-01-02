"""
Crazy Alchemy - Versioned Plugin Manager & Future Extension SDK Architecture.

Designed to keep user-installed plugins working across future Crazy Alchemy versions while
enforcing strict package validation, zip-slip protection, SemVer/API compatibility gates,
SHA-256 integrity verification, isolated per-plugin data storage, and crash-resilient hooks.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import logging
import ntpath
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("crazyalchemy.plugins")

PLUGIN_API_VERSION = 1
DEFAULT_APP_VERSION = "1.0.1"

PLUGIN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}$")
SEMVER_RE = re.compile(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?")
WINDOWS_RESERVED_NAMES = {
    "con", "prn", "aux", "nul",
    *(f"com{i}" for i in range(1, 10)),
    *(f"lpt{i}" for i in range(1, 10)),
}

SUPPORTED_PACKAGE_EXTENSIONS: Tuple[str, ...] = (".caplugin", ".zip")
MAX_PACKAGE_UNCOMPRESSED_BYTES = 25 * 1024 * 1024
MAX_PACKAGE_FILES = 250

KNOWN_HOOKS: Tuple[str, ...] = (
    "on_startup",
    "on_shutdown",
    "on_aegismind_event",
    "on_profile_changed",
    "on_threat_detected",
    "on_config_changed",
    "on_symbiosis_mission",
)

IGNORED_SUBDIRS = {"_data", "_staging", "__pycache__"}
IGNORED_HASH_FILENAMES = {".ds_store", "thumbs.db"}
IGNORED_HASH_SUFFIXES = (".pyc", ".pyo")


def _parse_semver(ver_str: str) -> Tuple[int, int, int]:
    """Extracts (major, minor, patch) integers from version strings like '1.0.0' or '1.0'."""
    m = SEMVER_RE.search(str(ver_str or "").strip())
    if not m:
        return (0, 0, 0)
    return (
        int(m.group(1) or 0),
        int(m.group(2) or 0),
        int(m.group(3) or 0),
    )


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _compute_dir_hashes(plugin_dir: Path) -> Dict[str, str]:
    """Computes deterministic SHA-256 hashes of all plugin files inside a plugin folder."""
    hashes: Dict[str, str] = {}
    base_res = plugin_dir.resolve()
    for root, dirs, files in os.walk(base_res):
        dirs[:] = [d for d in sorted(dirs) if d not in ("__pycache__", "_data", "_staging", ".git")]
        for fname in sorted(files):
            low_name = fname.lower()
            if low_name in IGNORED_HASH_FILENAMES or low_name.endswith(IGNORED_HASH_SUFFIXES):
                continue
            fp = Path(root) / fname
            if not fp.is_file():
                continue
            try:
                rel = fp.resolve().relative_to(base_res).as_posix()
                hashes[rel] = _sha256_file(fp)
            except Exception:
                continue
    return hashes


def _verify_entry_point_safe(plugin_dir: Path, entry_point: str) -> Tuple[bool, str, Optional[Path]]:
    clean_ep = str(entry_point or "plugin.py").strip().replace("\\", "/")
    if (
        not clean_ep
        or clean_ep.startswith("/")
        or ":" in clean_ep
        or ntpath.splitdrive(clean_ep)[0]
        or Path(clean_ep).is_absolute()
        or ".." in Path(clean_ep).parts
    ):
        return False, f"Unsafe entry_point path: {entry_point!r}", None
    if not clean_ep.lower().endswith(".py"):
        return False, "Plugin entry_point must be a .py Python module.", None
    base_res = plugin_dir.resolve()
    cand = (base_res / clean_ep).resolve()
    if not cand.is_relative_to(base_res):
        return False, "Plugin entry_point escapes plugin directory.", None
    if not cand.is_file():
        return False, f"Entry file '{clean_ep}' not found.", None
    return True, "OK", cand


@dataclass
class PluginManifest:
    plugin_id: str
    name: str
    version: str = "1.0.0"
    author: str = "Community"
    description: str = ""
    category: str = "Extension"
    min_app_version: str = "1.0.0"
    max_app_version: str = ""
    plugin_api_version: int = PLUGIN_API_VERSION
    entry_point: str = "plugin.py"
    permissions: List[str] = field(default_factory=list)
    homepage: str = ""
    expected_sha256: str = ""

    @classmethod
    def from_dict(cls, raw: Dict[str, Any]) -> Tuple[Optional["PluginManifest"], str]:
        if not isinstance(raw, dict):
            return None, "manifest.json must be a JSON object."
        pid = str(raw.get("id") or raw.get("plugin_id") or "").strip().lower()
        if (
            not PLUGIN_ID_RE.match(pid)
            or ".." in pid
            or pid.split(".")[0] in WINDOWS_RESERVED_NAMES
        ):
            return None, (
                "Invalid plugin 'id': use 2-63 lowercase letters, digits, dots, underscores, or hyphens "
                "(e.g. 'com.example.scanner')."
            )
        name = str(raw.get("name") or pid).strip()[:80]
        version = str(raw.get("version") or "1.0.0").strip()[:32]
        if _parse_semver(version) == (0, 0, 0) and not any(c.isdigit() for c in version):
            return None, f"Invalid plugin version '{version}'."
        raw_api_ver = raw.get("plugin_api_version", PLUGIN_API_VERSION)
        if isinstance(raw_api_ver, bool):
            return None, "Invalid 'plugin_api_version' integer in manifest.json."
        try:
            api_ver = int(raw_api_ver)
        except (TypeError, ValueError):
            return None, "Invalid 'plugin_api_version' integer in manifest.json."
        perms = raw.get("permissions") or []
        if not isinstance(perms, list):
            perms = [str(perms)]
        perms_clean = [str(p).strip() for p in perms if str(p).strip()][:24]
        return cls(
            plugin_id=pid,
            name=name,
            version=version,
            author=str(raw.get("author") or "Unknown").strip()[:80],
            description=str(raw.get("description") or "").strip()[:400],
            category=str(raw.get("category") or "Extension").strip()[:40],
            min_app_version=str(raw.get("min_app_version") or "1.0.0").strip()[:32],
            max_app_version=str(raw.get("max_app_version") or "").strip()[:32],
            plugin_api_version=api_ver,
            entry_point=str(raw.get("entry_point") or "plugin.py").strip(),
            permissions=perms_clean,
            homepage=str(raw.get("homepage") or "").strip()[:200],
            expected_sha256=str(raw.get("sha256") or "").strip().lower(),
        ), "OK"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.plugin_id,
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "category": self.category,
            "min_app_version": self.min_app_version,
            "max_app_version": self.max_app_version,
            "plugin_api_version": self.plugin_api_version,
            "entry_point": self.entry_point,
            "permissions": list(self.permissions),
            "homepage": self.homepage,
            "sha256": self.expected_sha256,
        }


def check_compatibility(
    manifest: PluginManifest,
    app_version: str = DEFAULT_APP_VERSION,
    api_version: int = PLUGIN_API_VERSION,
) -> Tuple[bool, str]:
    """Checks whether a plugin manifest is compatible with the running Crazy Alchemy build."""
    if manifest.plugin_api_version < 1 or manifest.plugin_api_version > api_version:
        return False, (
            f"Requires Plugin API v{manifest.plugin_api_version} "
            f"(this build supports up to API v{api_version})."
        )
    cur_v = _parse_semver(app_version)
    min_v = _parse_semver(manifest.min_app_version) if manifest.min_app_version else (0, 0, 0)
    if cur_v < min_v:
        return False, f"Requires Crazy Alchemy >= {manifest.min_app_version} (running {app_version})."
    if manifest.max_app_version:
        max_v = _parse_semver(manifest.max_app_version)
        if max_v != (0, 0, 0) and cur_v > max_v:
            return False, f"Supports up to Crazy Alchemy {manifest.max_app_version} (running {app_version})."
    return True, f"Compatible (API v{manifest.plugin_api_version})"


class PluginContext:
    """
    Stable runtime context passed into every loaded Crazy Alchemy plugin.
    New subsystems added in future Crazy Alchemy versions are exposed through attributes/helpers
    without breaking existing plugins built against API v1.
    """

    def __init__(
        self,
        manager: "PluginManager",
        plugin_id: str,
        plugin_dir: Path,
        data_dir: Path,
        config: Dict[str, Any],
        manifest: Optional[PluginManifest] = None,
    ):
        self._manager = manager
        self.plugin_id = plugin_id
        self.plugin_dir = plugin_dir
        self.data_dir = data_dir
        self.config = dict(config or {})
        self.manifest = manifest
        self.permissions: List[str] = list(manifest.permissions) if manifest else []
        self.app_version = manager.app_version
        self.plugin_api_version = PLUGIN_API_VERSION

    def get_subsystem(self, name: str) -> Optional[Any]:
        return self._manager.get_subsystem(name)

    @property
    def fw_core(self):
        return self._manager.get_subsystem("fw_core")

    @property
    def av_engine(self):
        return self._manager.get_subsystem("av_engine")

    @property
    def monitor(self):
        return self._manager.get_subsystem("monitor")

    @property
    def profiles(self):
        return self._manager.get_subsystem("profiles")

    @property
    def fw_logger(self):
        return self._manager.get_subsystem("fw_logger")

    @property
    def honeypot_mgr(self):
        return self._manager.get_subsystem("honeypot_mgr")

    @property
    def aegismind_engine(self):
        return self._manager.get_subsystem("aegismind_engine")

    @property
    def enterprise_audit(self):
        return self._manager.get_subsystem("enterprise_audit")

    @property
    def telemetry_shield(self):
        return self._manager.get_subsystem("telemetry_shield")

    @property
    def symbiosis_hub(self):
        return self._manager.get_subsystem("symbiosis_hub")

    def register_hook(self, hook_name: str, callback: Callable[..., Any]) -> None:
        self._manager._register_plugin_hook(self.plugin_id, hook_name, callback)

    def set_widget_factory(self, factory: Callable[[Any], Any]) -> None:
        self._manager._set_plugin_widget_factory(self.plugin_id, factory)

    def log(self, severity: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        sev = severity if severity in ("info", "warning", "critical") else "info"
        fw_logger = self.fw_logger
        if fw_logger and hasattr(fw_logger, "log_event"):
            try:
                fw_logger.log_event(
                    f"plugin_{self.plugin_id}",
                    sev,
                    f"[Plugin:{self.plugin_id}] {message}",
                    details=details or {},
                )
            except Exception:
                pass
        logger.log(
            logging.CRITICAL if sev == "critical" else (logging.WARNING if sev == "warning" else logging.INFO),
            f"[Plugin:{self.plugin_id}] {message}",
        )

    def save_config(self, updates: Dict[str, Any]) -> None:
        if isinstance(updates, dict):
            with self._manager._lock:
                self.config.update(updates)
                cfg_copy = dict(self.config)
            self._manager._save_plugin_config(self.plugin_id, cfg_copy)


class CrazyAlchemyPlugin:
    """Optional base class for structured Crazy Alchemy API v1 plugins."""

    def on_load(self, context: PluginContext) -> None:
        """Called when the plugin is enabled/loaded."""

    def on_unload(self) -> None:
        """Called when the plugin is disabled, uninstalled, or application exits."""

    def create_widget(self, parent: Any = None) -> Any:
        """Optional PyQt widget returned for interactive plugin settings/view inside the Plugins UI."""
        return None


@dataclass
class InstalledPlugin:
    manifest: PluginManifest
    install_dir: Path
    installed_at: float = 0.0
    source: str = "folder"
    enabled: bool = False
    loaded: bool = False
    compatible: bool = True
    compatibility_reason: str = "Compatible"
    integrity_ok: bool = True
    integrity_reason: str = "Verified"
    file_hashes: Dict[str, str] = field(default_factory=dict)
    last_error: str = ""
    hooks: List[str] = field(default_factory=list)
    config: Dict[str, Any] = field(default_factory=dict)
    has_ui_panel: bool = False
    instance: Optional[Any] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "plugin_id": self.manifest.plugin_id,
            "name": self.manifest.name,
            "version": self.manifest.version,
            "author": self.manifest.author,
            "description": self.manifest.description,
            "category": self.manifest.category,
            "min_app_version": self.manifest.min_app_version,
            "max_app_version": self.manifest.max_app_version,
            "plugin_api_version": self.manifest.plugin_api_version,
            "entry_point": self.manifest.entry_point,
            "permissions": list(self.manifest.permissions),
            "homepage": self.manifest.homepage,
            "install_dir": str(self.install_dir),
            "installed_at": self.installed_at,
            "installed_at_str": (
                time.strftime("%Y-%m-%d %H:%M", time.localtime(self.installed_at))
                if self.installed_at
                else "—"
            ),
            "source": self.source,
            "enabled": self.enabled,
            "loaded": self.loaded,
            "compatible": self.compatible,
            "compatibility_reason": self.compatibility_reason,
            "integrity_ok": self.integrity_ok,
            "integrity_reason": self.integrity_reason,
            "last_error": self.last_error,
            "hooks": list(self.hooks),
            "has_ui_panel": self.has_ui_panel,
            "config": dict(self.config),
        }


class PluginManager:
    """Manages installation, compatibility checks, SHA-256 integrity, lifecycle, and hooks for plugins."""

    def __init__(
        self,
        plugins_dir: Optional[Path] = None,
        app_version: str = DEFAULT_APP_VERSION,
        subsystems: Optional[Dict[str, Any]] = None,
    ):
        if plugins_dir is None:
            from backend.paths import get_runtime_data_dir
            plugins_dir = get_runtime_data_dir() / "plugins"
        self.plugins_dir = Path(plugins_dir)
        self.data_root = self.plugins_dir / "_data"
        self.state_file = self.plugins_dir / "plugins_state.json"
        self.app_version = str(app_version or DEFAULT_APP_VERSION)
        self._subsystems: Dict[str, Any] = dict(subsystems or {})
        self._lock = threading.RLock()

        self._plugins: Dict[str, InstalledPlugin] = {}
        self._state: Dict[str, Dict[str, Any]] = {}
        self._hooks: Dict[str, List[Tuple[str, Callable[..., Any]]]] = {}
        self._widget_factories: Dict[str, Callable[[Any], Any]] = {}
        self._loaded_modules: Dict[str, Any] = {}

        self._ensure_dirs()
        self._load_state()

    def _ensure_dirs(self) -> None:
        try:
            self.plugins_dir.mkdir(parents=True, exist_ok=True)
            self.data_root.mkdir(parents=True, exist_ok=True)
        except Exception as exc:
            logger.debug(f"Could not create plugins directory: {exc}")

    def attach_subsystems(self, **subsystems: Any) -> None:
        with self._lock:
            for k, v in subsystems.items():
                if v is not None:
                    self._subsystems[k] = v

    def get_subsystem(self, name: str) -> Optional[Any]:
        with self._lock:
            return self._subsystems.get(name)

    def _load_state(self) -> None:
        if not self.state_file.exists():
            self._state = {}
            return
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._state = {str(k): v for k, v in raw.items() if isinstance(v, dict)}
        except Exception as exc:
            logger.debug(f"Plugin state read notice: {exc}")
            self._state = {}

    def _save_state(self) -> None:
        try:
            self._ensure_dirs()
            tmp = self.state_file.with_suffix(".tmp")
            tmp.write_text(json.dumps(self._state, indent=2), encoding="utf-8")
            tmp.replace(self.state_file)
        except Exception as exc:
            logger.debug(f"Plugin state save notice: {exc}")

    def _log_security_event(self, event_type: str, severity: str, message: str, details: Optional[Dict[str, Any]] = None) -> None:
        fw_logger = self.get_subsystem("fw_logger")
        if fw_logger and hasattr(fw_logger, "log_event"):
            try:
                fw_logger.log_event(event_type, severity, message, details=details or {})
            except Exception:
                pass

    def _register_plugin_hook(self, plugin_id: str, hook_name: str, callback: Callable[..., Any]) -> None:
        if not callable(callback):
            return
        hk = str(hook_name or "").strip()
        if not hk:
            return
        with self._lock:
            lst = self._hooks.setdefault(hk, [])
            if not any(pid == plugin_id and cb == callback for pid, cb in lst):
                lst.append((plugin_id, callback))
            pl = self._plugins.get(plugin_id)
            if pl and hk not in pl.hooks:
                pl.hooks.append(hk)

    def _set_plugin_widget_factory(self, plugin_id: str, factory: Callable[[Any], Any]) -> None:
        if not callable(factory):
            return
        with self._lock:
            self._widget_factories[plugin_id] = factory
            pl = self._plugins.get(plugin_id)
            if pl:
                pl.has_ui_panel = True

    def _save_plugin_config(self, plugin_id: str, cfg: Dict[str, Any]) -> None:
        with self._lock:
            entry = self._state.setdefault(plugin_id, {})
            entry["config"] = dict(cfg)
            if plugin_id in self._plugins:
                self._plugins[plugin_id].config = dict(cfg)
            self._save_state()

    # ── Discovery, Verification & Loading ────────────────────────────

    def discover_plugins(self, auto_load_enabled: bool = True) -> List[InstalledPlugin]:
        """Scans plugins_dir for manifests, checks integrity & compatibility, and loads enabled plugins."""
        self._ensure_dirs()
        discovered: Dict[str, InstalledPlugin] = {}

        try:
            candidates = sorted(self.plugins_dir.iterdir(), key=lambda p: p.name.lower())
        except OSError:
            candidates = []

        for entry in candidates:
            if not entry.is_dir():
                continue
            if entry.name.startswith((".", "_")) or entry.name in IGNORED_SUBDIRS:
                continue
            manifest_path = entry / "manifest.json"
            if not manifest_path.is_file():
                continue
            try:
                raw_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except Exception as exc:
                logger.warning(f"Ignoring unreadable manifest in {entry}: {exc}")
                continue

            manifest, msg = PluginManifest.from_dict(raw_manifest)
            if manifest is None:
                logger.warning(f"Invalid manifest in {entry}: {msg}")
                continue

            if manifest.plugin_id in discovered and entry.name != manifest.plugin_id:
                logger.warning(f"Ignoring duplicate plugin '{manifest.plugin_id}' in {entry}")
                continue

            compat_ok, compat_msg = check_compatibility(manifest, self.app_version, PLUGIN_API_VERSION)
            ep_ok, ep_msg, ep_file = _verify_entry_point_safe(entry, manifest.entry_point)
            if not ep_ok and compat_ok:
                compat_ok = False
                compat_msg = ep_msg

            # Compute directory hashes outside self._lock and reuse entry-point hash (avoids double read)
            cur_hashes = _compute_dir_hashes(entry)
            ep_rel = ""
            if ep_file is not None:
                try:
                    ep_rel = str(ep_file.relative_to(entry)).replace("\\", "/")
                except Exception:
                    ep_rel = ""
            ep_hash = cur_hashes.get(ep_rel) if ep_rel else None

            with self._lock:
                st = self._state.get(manifest.plugin_id)

                if st is None:
                    # Dropped manually on disk without GUI authorization: do not auto-execute
                    integrity_ok = False
                    integrity_msg = "Unregistered on-disk plugin (authorize or enable explicitly to trust)"
                    enabled = False
                    installed_at = 0.0
                    source = "manual_drop"
                    config = {}
                else:
                    saved_hashes = st.get("file_hashes") or {}
                    if not saved_hashes:
                        integrity_ok = False
                        integrity_msg = "Missing integrity baseline"
                    elif saved_hashes != cur_hashes:
                        integrity_ok = False
                        integrity_msg = "SHA-256 mismatch (files modified externally since install)"
                    elif manifest.expected_sha256 and ep_file is not None and (
                        (ep_hash or _sha256_file(ep_file)).lower() != manifest.expected_sha256
                    ):
                        integrity_ok = False
                        integrity_msg = "Entry-point SHA-256 does not match manifest 'sha256'"
                    else:
                        integrity_ok = True
                        integrity_msg = "Verified (SHA-256 match)"
                    enabled = bool(st.get("enabled", False))
                    installed_at = float(st.get("installed_at") or 0.0)
                    source = str(st.get("source") or "package")
                    config = dict(st.get("config") or {})

                existing = self._plugins.get(manifest.plugin_id)
                pl = InstalledPlugin(
                    manifest=manifest,
                    install_dir=entry,
                    installed_at=installed_at,
                    source=source,
                    enabled=enabled,
                    loaded=bool(existing.loaded if existing else False),
                    compatible=compat_ok,
                    compatibility_reason=compat_msg,
                    integrity_ok=integrity_ok,
                    integrity_reason=integrity_msg,
                    file_hashes=cur_hashes,
                    last_error=existing.last_error if existing else "",
                    hooks=list(existing.hooks) if existing else [],
                    config=config,
                    has_ui_panel=bool(existing.has_ui_panel if existing else False),
                    instance=existing.instance if existing else None,
                )
                discovered[manifest.plugin_id] = pl

        with self._lock:
            prev_plugins = dict(self._plugins)
            self._plugins = discovered

        # Unload any previously loaded plugin that vanished, became disabled/incompatible, or failed integrity
        for pid, prev_pl in prev_plugins.items():
            if not prev_pl.loaded:
                continue
            cur_pl = discovered.get(pid)
            if cur_pl is None:
                with self._lock:
                    self._plugins[pid] = prev_pl
                self._unload_plugin(pid)
                with self._lock:
                    self._plugins.pop(pid, None)
            elif not cur_pl.integrity_ok or not cur_pl.compatible or not cur_pl.enabled:
                self._unload_plugin(pid)
                if cur_pl.enabled and not cur_pl.integrity_ok:
                    cur_pl.last_error = cur_pl.integrity_reason
                    self._log_security_event(
                        "plugin_integrity_blocked",
                        "critical",
                        f"Unloaded plugin '{cur_pl.manifest.name}' ({pid}): {cur_pl.integrity_reason}",
                    )
                elif cur_pl.enabled and not cur_pl.compatible:
                    cur_pl.last_error = cur_pl.compatibility_reason

        if auto_load_enabled:
            for pid, pl in list(discovered.items()):
                if pl.enabled and not pl.loaded:
                    if not pl.integrity_ok:
                        pl.last_error = pl.integrity_reason
                        self._log_security_event(
                            "plugin_integrity_blocked",
                            "critical",
                            f"Blocked loading plugin '{pl.manifest.name}' ({pid}): {pl.integrity_reason}",
                        )
                        continue
                    if pl.compatible:
                        self._load_plugin(pid)
        return self.list_plugins()

    def list_plugins(self) -> List[InstalledPlugin]:
        with self._lock:
            return sorted(self._plugins.values(), key=lambda p: p.manifest.name.lower())

    def get_plugin(self, plugin_id: str) -> Optional[InstalledPlugin]:
        with self._lock:
            return self._plugins.get(plugin_id)

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            total = len(self._plugins)
            enabled = sum(1 for p in self._plugins.values() if p.enabled)
            loaded = sum(1 for p in self._plugins.values() if p.loaded)
            incompatible = sum(1 for p in self._plugins.values() if not p.compatible)
            integrity_issues = sum(1 for p in self._plugins.values() if not p.integrity_ok)
            return {
                "app_version": self.app_version,
                "plugin_api_version": PLUGIN_API_VERSION,
                "plugins_dir": str(self.plugins_dir),
                "total": total,
                "enabled": enabled,
                "loaded": loaded,
                "incompatible": incompatible,
                "integrity_issues": integrity_issues,
            }

    def sync_bundled_first_party_plugins(self, bundled_dir: Path) -> List[str]:
        """
        Upgrades already-installed first-party (`com.crazyalchemy.*`) plugins whenever
        a strictly newer `.caplugin` package ships in the app's bundled `plugins/` folder.
        Preserves enabled state, saved config, and all `_data/<plugin_id>/` secrets/PKI.
        Never installs new plugins unprompted and never touches third-party plugins.
        """
        bdir = Path(bundled_dir)
        if not bdir.is_dir():
            return []
        upgraded: List[str] = []
        for pkg in sorted(bdir.glob("*.caplugin"), key=lambda p: p.name.lower()):
            try:
                with zipfile.ZipFile(pkg, "r") as zf:
                    manifest_member = next(
                        (
                            n for n in zf.namelist()
                            if n.replace("\\", "/").strip("/") == "manifest.json"
                            or (n.replace("\\", "/").count("/") == 1 and n.replace("\\", "/").endswith("/manifest.json"))
                        ),
                        None,
                    )
                    if not manifest_member:
                        continue
                    info = zf.getinfo(manifest_member)
                    if info.file_size > 65536:
                        continue
                    with zf.open(info) as zmf:
                        raw_bytes = zmf.read(65537)
                    if len(raw_bytes) > 65536:
                        continue
                    pkg_raw = json.loads(raw_bytes.decode("utf-8"))
            except Exception as exc:
                logger.debug(f"Skipping unreadable bundled plugin {pkg.name}: {exc}")
                continue
            pkg_manifest, _ = PluginManifest.from_dict(pkg_raw)
            if pkg_manifest is None or not pkg_manifest.plugin_id.startswith("com.crazyalchemy."):
                continue

            inst_dir = self.plugins_dir / pkg_manifest.plugin_id
            inst_manifest_path = inst_dir / "manifest.json"
            if not inst_manifest_path.is_file():
                continue
            try:
                inst_raw = json.loads(inst_manifest_path.read_text(encoding="utf-8"))
                inst_ver = str(inst_raw.get("version") or "0.0.0")
            except Exception:
                inst_ver = "0.0.0"

            if _parse_semver(pkg_manifest.version) <= _parse_semver(inst_ver):
                continue

            with self._lock:
                was_enabled = bool((self._state.get(pkg_manifest.plugin_id) or {}).get("enabled", False))
            ok, msg, _ = self.install_from_package(pkg, enable=False)
            if ok:
                with self._lock:
                    st_entry = self._state.setdefault(pkg_manifest.plugin_id, {})
                    st_entry["enabled"] = was_enabled
                    self._save_state()
                if pkg_manifest.plugin_id in self._plugins:
                    self._plugins[pkg_manifest.plugin_id].enabled = was_enabled
                upgraded.append(f"{pkg_manifest.plugin_id}: {inst_ver} -> {pkg_manifest.version}")
                logger.info(f"Auto-upgraded bundled first-party plugin {pkg_manifest.plugin_id} ({inst_ver} -> {pkg_manifest.version})")
                self._log_security_event(
                    "plugin_upgraded",
                    "info",
                    f"Upgraded bundled plugin '{pkg_manifest.name}' {inst_ver} -> {pkg_manifest.version}",
                    details={"plugin_id": pkg_manifest.plugin_id, "old_version": inst_ver, "new_version": pkg_manifest.version},
                )
            else:
                logger.warning(f"Bundled plugin upgrade failed for {pkg_manifest.plugin_id}: {msg}")
        return upgraded

    # ── Installation (Package .zip/.caplugin or Folder) ──────────────

    @staticmethod
    def _locate_manifest_root(extracted_dir: Path) -> Tuple[Optional[Path], str]:
        if (extracted_dir / "manifest.json").is_file():
            return extracted_dir, "OK"
        subdirs = [d for d in extracted_dir.iterdir() if d.is_dir() and not d.name.startswith("__MACOSX")]
        if len(subdirs) == 1 and (subdirs[0] / "manifest.json").is_file():
            return subdirs[0], "OK"
        return None, "Package does not contain a valid top-level manifest.json."

    @staticmethod
    def _safe_extract_zip(package_path: Path, staging_dir: Path) -> Tuple[bool, str]:
        try:
            with zipfile.ZipFile(package_path, "r") as zf:
                infos = zf.infolist()
                if len(infos) > MAX_PACKAGE_FILES:
                    return False, f"Package contains too many files ({len(infos)} > {MAX_PACKAGE_FILES})."
                declared_total = 0
                actual_total = 0
                base_res = staging_dir.resolve()
                for info in infos:
                    # Reject Unix symlinks packed inside zip metadata
                    if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                        return False, f"Rejected symlink inside plugin package: {info.filename}"
                    declared_total += max(0, int(info.file_size or 0))
                    if declared_total > MAX_PACKAGE_UNCOMPRESSED_BYTES:
                        return False, "Plugin archive exceeds 25 MB uncompressed safety limit."
                    member_name = info.filename.replace("\\", "/")
                    if not member_name or member_name.startswith("/") or ":" in member_name:
                        return False, f"Unsafe archive path: {info.filename}"
                    dest = (base_res / member_name).resolve()
                    if not dest.is_relative_to(base_res):
                        return False, f"Zip-slip traversal blocked: {info.filename}"
                    if dest == base_res and not info.is_dir():
                        return False, f"Unsafe archive path: {info.filename}"
                    if info.is_dir():
                        dest.mkdir(parents=True, exist_ok=True)
                    else:
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        with zf.open(info, "r") as src, open(dest, "wb") as out:
                            while True:
                                chunk = src.read(65536)
                                if not chunk:
                                    break
                                actual_total += len(chunk)
                                if actual_total > MAX_PACKAGE_UNCOMPRESSED_BYTES:
                                    return False, "Plugin archive exceeds 25 MB uncompressed safety limit."
                                out.write(chunk)
            return True, "OK"
        except zipfile.BadZipFile:
            return False, "Invalid or corrupted ZIP/.caplugin archive."
        except Exception as exc:
            return False, f"Failed to inspect plugin package: {exc}"

    def install_from_package(self, package_path: Path, enable: bool = False) -> Tuple[bool, str, Optional[InstalledPlugin]]:
        pkg = Path(package_path)
        if not pkg.is_file():
            return False, f"Package file not found: {pkg}", None
        if pkg.suffix.lower() not in SUPPORTED_PACKAGE_EXTENSIONS:
            return False, f"Unsupported package format '{pkg.suffix}'. Use .caplugin or .zip.", None

        staging_root = self.plugins_dir / "_staging"
        staging_root.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix="_stage_", dir=str(staging_root)) as tmp_stage:
            stage = Path(tmp_stage)
            ok, err = self._safe_extract_zip(pkg, stage)
            if not ok:
                return False, err, None
            root_dir, loc_err = self._locate_manifest_root(stage)
            if root_dir is None:
                return False, loc_err, None
            return self.install_from_folder(root_dir, enable=enable, source_label=f"package:{pkg.name}")

    def install_from_folder(
        self,
        folder_path: Path,
        enable: bool = False,
        source_label: Optional[str] = None,
    ) -> Tuple[bool, str, Optional[InstalledPlugin]]:
        src = Path(folder_path)
        manifest_path = src / "manifest.json"
        if not src.is_dir() or not manifest_path.is_file():
            return False, "Selected folder does not contain manifest.json.", None

        try:
            raw = json.loads(manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            return False, f"Invalid JSON in manifest.json: {exc}", None

        manifest, err = PluginManifest.from_dict(raw)
        if manifest is None:
            return False, err, None

        ep_ok, ep_err, ep_file = _verify_entry_point_safe(src, manifest.entry_point)
        if not ep_ok or ep_file is None:
            return False, ep_err, None

        if manifest.expected_sha256:
            actual_ep_sha = _sha256_file(ep_file).lower()
            if actual_ep_sha != manifest.expected_sha256:
                return False, f"Entry-point SHA-256 mismatch (expected {manifest.expected_sha256[:12]}, got {actual_ep_sha[:12]}).", None

        compat_ok, compat_msg = check_compatibility(manifest, self.app_version, PLUGIN_API_VERSION)
        target_dir = self.plugins_dir / manifest.plugin_id
        src_res = src.resolve()
        tgt_res = target_dir.resolve()
        if tgt_res != src_res and tgt_res.is_relative_to(src_res):
            return False, "Selected folder contains the target plugin install directory.", None

        # Unload existing version before upgrading in place
        with self._lock:
            existing_pl = self._plugins.get(manifest.plugin_id)
        if existing_pl is not None:
            self._unload_plugin(manifest.plugin_id)
            with self._lock:
                cur_existing = self._plugins.get(manifest.plugin_id)
                if cur_existing is not None:
                    cur_existing.last_error = ""

        if src_res != tgt_res:
            staging_root = self.plugins_dir / "_staging"
            staging_root.mkdir(parents=True, exist_ok=True)
            try:
                with tempfile.TemporaryDirectory(prefix="_copy_", dir=str(staging_root)) as copy_stage:
                    staged_copy = Path(copy_stage) / manifest.plugin_id
                    shutil.copytree(
                        src,
                        staged_copy,
                        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo", ".git"),
                    )
                    backup_dir: Optional[Path] = None
                    try:
                        if target_dir.exists():
                            backup_dir = staging_root / f"_bak_{manifest.plugin_id}_{int(time.time() * 1000)}"
                            shutil.move(str(target_dir), str(backup_dir))
                        shutil.move(str(staged_copy), str(target_dir))
                    except Exception:
                        if backup_dir is not None and backup_dir.exists() and not target_dir.exists():
                            try:
                                shutil.move(str(backup_dir), str(target_dir))
                            except Exception:
                                pass
                        raise
                    if backup_dir is not None and backup_dir.exists():
                        shutil.rmtree(backup_dir, ignore_errors=True)
            except Exception as exc:
                return False, f"Failed copying plugin files: {exc}", None

        hashes = _compute_dir_hashes(target_dir)
        should_enable = bool(enable and compat_ok)
        with self._lock:
            prev_cfg = dict((self._state.get(manifest.plugin_id) or {}).get("config") or {})
            self._state[manifest.plugin_id] = {
                "enabled": should_enable,
                "installed_at": time.time(),
                "source": source_label or f"folder:{src.name}",
                "file_hashes": hashes,
                "config": prev_cfg,
            }
            self._save_state()

        self.discover_plugins(auto_load_enabled=False)
        if should_enable:
            ok_load, load_msg = self._load_plugin(manifest.plugin_id)
            if not ok_load:
                with self._lock:
                    if manifest.plugin_id in self._state:
                        self._state[manifest.plugin_id]["enabled"] = False
                        self._save_state()
                return True, f"Installed '{manifest.name}' v{manifest.version}, but load failed: {load_msg}", self.get_plugin(manifest.plugin_id)

        self._log_security_event(
            "plugin_installed",
            "info",
            f"Installed plugin '{manifest.name}' v{manifest.version} ({manifest.plugin_id})",
            details={"plugin_id": manifest.plugin_id, "compatible": compat_ok, "enabled": should_enable},
        )
        pl = self.get_plugin(manifest.plugin_id)
        if not compat_ok:
            return True, f"Installed '{manifest.name}' v{manifest.version} (disabled: {compat_msg})", pl
        return True, f"Installed '{manifest.name}' v{manifest.version} successfully.", pl

    # ── Load / Unload / Enable / Uninstall ───────────────────────────

    def _load_plugin(self, plugin_id: str) -> Tuple[bool, str]:
        with self._lock:
            pl = self._plugins.get(plugin_id)
            if not pl:
                return False, "Plugin not found."
            if pl.loaded:
                return True, "Already loaded."
            if not pl.compatible:
                return False, pl.compatibility_reason
            if not pl.integrity_ok:
                return False, pl.integrity_reason

            ep_ok, ep_msg, ep_file = _verify_entry_point_safe(pl.install_dir, pl.manifest.entry_point)
            if not ep_ok or ep_file is None:
                pl.last_error = ep_msg
                return False, ep_msg

            plugin_data_dir = self.data_root / plugin_id
            plugin_data_dir.mkdir(parents=True, exist_ok=True)
            ctx = PluginContext(
                self,
                plugin_id,
                pl.install_dir,
                plugin_data_dir,
                pl.config,
                manifest=pl.manifest,
            )

        mod_name = f"crazyalchemy_ext_{re.sub(r'[^a-zA-Z0-9_]', '_', plugin_id)}"
        try:
            spec = importlib.util.spec_from_file_location(
                mod_name,
                str(ep_file),
                submodule_search_locations=[str(ep_file.parent)],
            )
            if spec is None or spec.loader is None:
                raise ImportError(f"Could not load module spec for {ep_file}")
            mod = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = mod
            spec.loader.exec_module(mod)

            instance = None
            has_ui = False
            plugin_cls = getattr(mod, "Plugin", None)
            register_fn = getattr(mod, "register", None)

            if isinstance(plugin_cls, type):
                instance = plugin_cls()
                if hasattr(instance, "on_load"):
                    instance.on_load(ctx)
                # Detect if subclass overrode create_widget or returned custom panel factory
                base_cw = CrazyAlchemyPlugin.create_widget
                cls_cw = getattr(type(instance), "create_widget", None)
                if callable(cls_cw) and cls_cw is not base_cw:
                    has_ui = True
            elif callable(register_fn):
                instance = register_fn(ctx)
                if instance is not None and callable(getattr(instance, "create_widget", None)):
                    has_ui = True
            else:
                raise AttributeError("Entry module must define class 'Plugin' or callable 'register(context)'.")

            with self._lock:
                pl.instance = instance
                pl.loaded = True
                pl.last_error = ""
                if has_ui or plugin_id in self._widget_factories:
                    pl.has_ui_panel = True
                self._loaded_modules[plugin_id] = mod_name

            self._dispatch_single_plugin_startup(plugin_id)
            return True, f"Plugin '{pl.manifest.name}' loaded."
        except Exception as exc:
            err_str = f"{type(exc).__name__}: {exc}"
            logger.error(f"Plugin load failed ({plugin_id}): {err_str}")
            for mkey in [k for k in list(sys.modules.keys()) if k == mod_name or k.startswith(f"{mod_name}.")]:
                sys.modules.pop(mkey, None)
            self._clear_plugin_registrations(plugin_id)
            with self._lock:
                pl.loaded = False
                pl.instance = None
                pl.last_error = err_str
            return False, err_str

    def _dispatch_single_plugin_startup(self, plugin_id: str) -> None:
        with self._lock:
            callbacks = [cb for pid, cb in self._hooks.get("on_startup", ()) if pid == plugin_id]
        for cb in callbacks:
            try:
                cb()
            except Exception as exc:
                with self._lock:
                    pl = self._plugins.get(plugin_id)
                    if pl:
                        pl.last_error = f"on_startup error: {exc}"

    def _clear_plugin_registrations(self, plugin_id: str) -> None:
        with self._lock:
            for hk in list(self._hooks.keys()):
                self._hooks[hk] = [(pid, cb) for pid, cb in self._hooks[hk] if pid != plugin_id]
                if not self._hooks[hk]:
                    del self._hooks[hk]
            self._widget_factories.pop(plugin_id, None)
            pl = self._plugins.get(plugin_id)
            if pl:
                pl.hooks.clear()
                pl.has_ui_panel = False

    def _unload_plugin(self, plugin_id: str) -> None:
        with self._lock:
            pl = self._plugins.get(plugin_id)
            inst = pl.instance if pl else None
            shutdown_cbs = [cb for pid, cb in self._hooks.get("on_shutdown", ()) if pid == plugin_id]
            mod_name = self._loaded_modules.pop(plugin_id, None)

        for cb in shutdown_cbs:
            try:
                cb()
            except Exception:
                pass
        if inst is not None and hasattr(inst, "on_unload"):
            try:
                inst.on_unload()
            except Exception as exc:
                logger.debug(f"Plugin unload notice ({plugin_id}): {exc}")

        self._clear_plugin_registrations(plugin_id)
        if mod_name:
            for mkey in [k for k in list(sys.modules.keys()) if k == mod_name or k.startswith(f"{mod_name}.")]:
                sys.modules.pop(mkey, None)
        with self._lock:
            if pl:
                pl.loaded = False
                pl.instance = None

    def set_plugin_enabled(self, plugin_id: str, enabled: bool, authorize_integrity_refresh: bool = False) -> Tuple[bool, str]:
        with self._lock:
            pl = self._plugins.get(plugin_id)
            if not pl:
                return False, "Plugin not found."
            if enabled and not pl.compatible:
                return False, f"Cannot enable incompatible plugin: {pl.compatibility_reason}"

            cur_hashes = _compute_dir_hashes(pl.install_dir)
            if enabled and not pl.integrity_ok:
                if not authorize_integrity_refresh:
                    return False, f"Blocked by integrity guard: {pl.integrity_reason}"
                if pl.manifest.expected_sha256:
                    ep_ok, ep_msg, ep_file = _verify_entry_point_safe(pl.install_dir, pl.manifest.entry_point)
                    if not ep_ok or ep_file is None:
                        return False, ep_msg
                    actual_sha = _sha256_file(ep_file).lower()
                    if actual_sha != pl.manifest.expected_sha256:
                        return False, f"Entry-point SHA-256 mismatch against manifest (expected {pl.manifest.expected_sha256[:12]}, got {actual_sha[:12]})."
                pl.file_hashes = cur_hashes
                pl.integrity_ok = True
                pl.integrity_reason = "Verified (Operator Authorized)"
                pl.last_error = ""

            st = self._state.setdefault(plugin_id, {
                "installed_at": pl.installed_at or time.time(),
                "source": pl.source,
                "config": dict(pl.config),
            })
            st["enabled"] = bool(enabled)
            if authorize_integrity_refresh or not st.get("file_hashes"):
                st["file_hashes"] = cur_hashes
            pl.enabled = bool(enabled)
            if not enabled:
                pl.last_error = ""
            self._save_state()

        if enabled:
            ok, msg = self._load_plugin(plugin_id)
            if not ok:
                with self._lock:
                    pl.enabled = False
                    if plugin_id in self._state:
                        self._state[plugin_id]["enabled"] = False
                        self._save_state()
                return False, msg
            self._log_security_event("plugin_enabled", "info", f"Enabled plugin '{pl.manifest.name}' ({plugin_id})")
            return True, msg

        self._unload_plugin(plugin_id)
        self._log_security_event("plugin_disabled", "info", f"Disabled plugin '{pl.manifest.name}' ({plugin_id})")
        return True, f"Plugin '{pl.manifest.name}' disabled."

    @staticmethod
    def _rmtree_force(path: Path) -> None:
        def _clear_readonly(func: Any, target: str, _exc: Any) -> None:
            try:
                os.chmod(target, stat.S_IWRITE | stat.S_IREAD)
            except OSError:
                pass
            func(target)

        if sys.version_info >= (3, 12):
            shutil.rmtree(path, onexc=_clear_readonly)
        else:
            shutil.rmtree(path, onerror=_clear_readonly)

    def uninstall_plugin(self, plugin_id: str, purge_data: bool = False) -> Tuple[bool, str]:
        with self._lock:
            pl = self._plugins.get(plugin_id)
            if not pl:
                return False, "Plugin not found."
            name = pl.manifest.name
            install_dir = pl.install_dir

        self._unload_plugin(plugin_id)
        try:
            plugins_base = self.plugins_dir.resolve()
            if install_dir.exists():
                if not install_dir.resolve().is_relative_to(plugins_base) or install_dir.resolve() == plugins_base:
                    return False, f"Refused to remove path outside plugins store: {install_dir}"
                self._rmtree_force(install_dir)
            if purge_data:
                data_base = self.data_root.resolve()
                data_dir = (data_base / plugin_id).resolve()
                if data_dir.exists() and data_dir.is_relative_to(data_base) and data_dir != data_base:
                    try:
                        self._rmtree_force(data_dir)
                    except OSError as exc:
                        logger.warning(f"Could not purge plugin data for {plugin_id}: {exc}")
        except Exception as exc:
            return False, f"Could not remove plugin directory: {exc}"

        with self._lock:
            self._plugins.pop(plugin_id, None)
            self._state.pop(plugin_id, None)
            self._save_state()
        msg_suffix = " (including saved data)" if purge_data else ""
        self._log_security_event("plugin_uninstalled", "info", f"Removed plugin '{name}' ({plugin_id}){msg_suffix}")
        return True, f"Removed '{name}'{msg_suffix}."

    def shutdown_all(self) -> None:
        with self._lock:
            pids = list(self._plugins.keys())
        for pid in pids:
            try:
                self._unload_plugin(pid)
            except Exception:
                pass

    # ── Hook Dispatch & Custom UI Widget Access ──────────────────────

    def dispatch_hook(self, hook_name: str, *args: Any, **kwargs: Any) -> int:
        with self._lock:
            targets = list(self._hooks.get(hook_name, ()))
        invoked = 0
        for pid, cb in targets:
            try:
                cb(*args, **kwargs)
                invoked += 1
            except Exception as exc:
                logger.warning(f"Plugin hook '{hook_name}' error in {pid}: {exc}")
                with self._lock:
                    pl = self._plugins.get(pid)
                    if pl:
                        pl.last_error = f"{hook_name}: {exc}"
        return invoked

    def create_plugin_widget(self, plugin_id: str, parent: Any = None) -> Optional[Any]:
        with self._lock:
            factory = self._widget_factories.get(plugin_id)
            pl = self._plugins.get(plugin_id)
            inst = pl.instance if pl else None
        if callable(factory):
            return factory(parent)
        if inst is not None and hasattr(inst, "create_widget"):
            return inst.create_widget(parent)
        return None

    # ── Future-Ready Developer Starter Template ──────────────────────

    def export_starter_template(self, dest_dir: Path, as_package: bool = False) -> Tuple[bool, str, Path]:
        """Exports a complete, valid API v1 plugin template (.caplugin or folder) for future extensions."""
        dest = Path(dest_dir)
        manifest = {
            "id": "com.crazyalchemy.sample-observer",
            "name": "Sample Telemetry Observer",
            "version": "1.0.0",
            "author": "Crazy Alchemy SDK",
            "description": "Reference API v1 plugin observing AegisMind™ & profile events cleanly.",
            "category": "Intelligence",
            "min_app_version": "1.0.0",
            "max_app_version": "5.99.99",
            "plugin_api_version": PLUGIN_API_VERSION,
            "entry_point": "plugin.py",
            "permissions": ["read_telemetry", "aegismind_events"],
            "homepage": "",
        }
        plugin_py = '''"""Sample Crazy Alchemy Plugin (Plugin API v1)."""

from backend.plugins import CrazyAlchemyPlugin, PluginContext


class Plugin(CrazyAlchemyPlugin):
    def on_load(self, context: PluginContext) -> None:
        self.ctx = context
        self.events_seen = 0
        context.register_hook("on_aegismind_event", self.handle_aegismind)
        context.log("info", f"Sample Observer loaded on Crazy Alchemy 27 v{context.app_version}")

    def handle_aegismind(self, evt) -> None:
        self.events_seen += 1
        self.ctx.log("info", f"Observed AegisMind signal #{self.events_seen}: {getattr(evt, 'signal_type', '')}")

    def on_unload(self) -> None:
        if getattr(self, "ctx", None):
            self.ctx.log("info", "Sample Observer unloaded cleanly.")
'''
        try:
            dest.mkdir(parents=True, exist_ok=True)
            if as_package:
                pkg_path = dest / "sample_observer_v1.caplugin"
                with zipfile.ZipFile(pkg_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                    zf.writestr("manifest.json", json.dumps(manifest, indent=2))
                    zf.writestr("plugin.py", plugin_py)
                return True, f"Exported starter plugin package to {pkg_path}", pkg_path

            out_folder = dest / "sample_observer_plugin"
            out_folder.mkdir(parents=True, exist_ok=True)
            (out_folder / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
            (out_folder / "plugin.py").write_text(plugin_py, encoding="utf-8")
            return True, f"Exported starter plugin folder to {out_folder}", out_folder
        except Exception as exc:
            return False, f"Failed to export starter plugin: {exc}", dest
