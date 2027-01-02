"""
Vitorius Antivirus - Real-Time File System Shield
Monitors critical entry points (Downloads, Temp, Startup, Desktop)
using Windows filesystem events to intercept and isolate threats instantly.
"""

import os
import sys
import logging
import threading
import concurrent.futures
import time
from pathlib import Path
from typing import Optional, List, Callable, Set
from backend.antivirus import (
    AntivirusEngine,
    ThreatDetection,
    get_windows_downloads_dir,
    is_signature_or_rule_file,
    is_antivirus_program_file,
)

_DOWNLOAD_STAGING_EXTS: Set[str] = {".crdownload", ".part", ".opdownload", ".partial", ".download"}

logger = logging.getLogger('vitorius.win.shield')

try:
    from watchdog.observers import Observer
    from watchdog.events import FileSystemEventHandler
    HAS_WATCHDOG = True
except ImportError:
    HAS_WATCHDOG = False
    logger.warning("watchdog library not available, real-time shield will use periodic polling.")


class ShieldEventHandler:
    """Handles filesystem creation and modification events asynchronously via bounded worker pool."""

    def __init__(self, av_engine: AntivirusEngine, on_threat_cb: Optional[Callable[[ThreatDetection], None]] = None):
        self.av_engine = av_engine
        self.on_threat_cb = on_threat_cb
        self._recently_scanned = {}
        self._lock = threading.Lock()
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=6, thread_name_prefix="rt-shield")

    def shutdown(self):
        with self._lock:
            self._shutdown_called = True
            ex = self._executor
            self._executor = None
        if ex is not None:
            ex.shutdown(wait=False, cancel_futures=True)

    def process_path(self, file_path: str):
        if not file_path:
            return
        # Defer transient browser download staging files until download completes and renames to target file
        try:
            if Path(file_path).suffix.lower() in _DOWNLOAD_STAGING_EXTS:
                return
        except Exception:
            pass
        # Fast-path exclusion filters before hitting filesystem stat() or submitting worker tasks
        if is_antivirus_program_file(file_path) or is_signature_or_rule_file(file_path):
            return
        if hasattr(self.av_engine, "is_excluded") and self.av_engine.is_excluded(file_path):
            return

        # Deduplicate rapid events ONLY when neither mtime nor size has changed (prevents create->write TOCTOU)
        try:
            st = os.stat(file_path)
            sig = (st.st_mtime_ns, st.st_size)
            mtime_age = time.time() - st.st_mtime
        except OSError:
            sig = None
            mtime_age = 0.0

        now = time.time()
        with self._lock:
            prev = self._recently_scanned.get(file_path)
            if prev is not None:
                last_ts, last_sig = prev
                if (now - last_ts) < 2.0 and sig is not None and sig == last_sig:
                    return
            self._recently_scanned[file_path] = (now, sig)
            if len(self._recently_scanned) > 2048:
                cutoff = now - 30.0
                self._recently_scanned = {
                    p: v for p, v in self._recently_scanned.items() if v[0] >= cutoff
                }
            ex = self._executor
            if ex is None:
                if getattr(self, "_shutdown_called", False):
                    return
                ex = concurrent.futures.ThreadPoolExecutor(max_workers=6, thread_name_prefix="rt-shield")
                self._executor = ex

        try:
            ex.submit(self._scan_worker, file_path, mtime_age)
        except RuntimeError:
            pass

    def _scan_worker(self, file_path: str, mtime_age: float = 0.0):
        if not os.path.isfile(file_path):
            return

        # Brief delay only when the file was modified in the last 250ms so finished files scan immediately
        if mtime_age < 0.25:
            time.sleep(max(0.05, 0.25 - max(0.0, mtime_age)))

        has_pool = hasattr(self.av_engine, "_begin_hash_pool_session") and hasattr(self.av_engine, "_end_hash_pool_session")
        _pool_sess = None
        if has_pool:
            _pool_sess = self.av_engine._begin_hash_pool_session()
            if hasattr(self.av_engine, "_scan_tls"):
                self.av_engine._scan_tls.pool = _pool_sess
        try:
            # Retry once if file was temporarily locked by Windows (ERROR_SHARING_VIOLATION)
            for attempt in range(2):
                try:
                    # ChronoVault™ in-RAM anti-ransomware entropy evaluation
                    if hasattr(self.av_engine, "chronovault") and self.av_engine.chronovault.is_enabled():
                        is_ransomware, alert = self.av_engine.chronovault.evaluate_post_write_state(
                            pid=0, process_name="ActiveWriter", file_path=file_path
                        )
                        if is_ransomware and alert:
                            logger.critical(f"CHRONOVAULT RANSOMWARE INTERCEPTED & ROLLED BACK: {file_path}")
                            if self.on_threat_cb:
                                t = ThreatDetection(
                                    file_path=file_path,
                                    file_name=Path(file_path).name,
                                    threat_name="ChronoVault.Ransomware.EntropyBurst",
                                    threat_category="Ransomware.ActiveBurst",
                                    severity="critical",
                                    detection_engine="chronovault_ram_mirage",
                                    hash_sha256="",
                                    hash_md5="",
                                    detected_at=time.time()
                                )
                                self.on_threat_cb(t)
                            break

                    threat = self.av_engine.scan_file(file_path, _prechecked_path_excl=True)
                    if threat:
                        # Entropy-only heuristic hits on unpacked/installer helpers must not delete live files or kill processes
                        if getattr(threat, "detection_engine", "") == "heuristic_entropy":
                            logger.warning(f"REAL-TIME SHIELD advisory (no auto-quarantine): {threat.threat_name} in {file_path}")
                            break
                        logger.critical(f"REAL-TIME SHIELD TRIGGERED: {threat.threat_name} in {file_path}")
                        # Auto quarantine
                        q_ok = self.av_engine.quarantine.quarantine_file(file_path, threat)
                        if not q_ok:
                            q_err = getattr(self.av_engine.quarantine, "last_error", "")
                            logger.warning(f"REAL-TIME SHIELD could not quarantine {file_path}: {q_err}")
                        elif self.on_threat_cb:
                            self.on_threat_cb(threat)
                    elif hasattr(self.av_engine, "chronovault") and self.av_engine.chronovault.is_enabled():
                        # Refresh clean pre-write snapshot so subsequent in-place encryption can be detected and rolled back
                        self.av_engine.chronovault.record_pre_write_snapshot(0, file_path)
                    break
                except (PermissionError, OSError):
                    if attempt == 0:
                        time.sleep(0.5)
                    else:
                        logger.debug(f"File locked or inaccessible: {file_path}")
                except Exception as e:
                    logger.debug(f"Shield scan error on {file_path}: {e}")
                    break
        finally:
            if has_pool:
                if hasattr(self.av_engine, "_scan_tls"):
                    self.av_engine._scan_tls.pool = None
                self.av_engine._end_hash_pool_session(_pool_sess)


if HAS_WATCHDOG:
    class WatchdogBridge(FileSystemEventHandler):
        def __init__(self, handler: ShieldEventHandler):
            super().__init__()
            self.handler = handler

        def on_created(self, event):
            if not event.is_directory:
                self.handler.process_path(event.src_path)

        def on_modified(self, event):
            if not event.is_directory:
                self.handler.process_path(event.src_path)

        def on_moved(self, event):
            if not event.is_directory and getattr(event, "dest_path", None):
                self.handler.process_path(event.dest_path)


class RealtimeShield:
    """Real-time protection manager."""

    def __init__(self, av_engine: AntivirusEngine, on_threat_cb: Optional[Callable[[ThreatDetection], None]] = None):
        self.av_engine = av_engine
        self.on_threat_cb = on_threat_cb
        self.handler = ShieldEventHandler(av_engine, on_threat_cb)
        self.is_running = False
        self._observer = None
        self._observers: List = []
        self._poll_thread: Optional[threading.Thread] = None
        self._poll_stop_event = threading.Event()

    @staticmethod
    def _can_watch_directory(dir_path: str) -> bool:
        """Fast Win32 FILE_LIST_DIRECTORY probe so denied ACLs do not trigger watchdog's 2s Empty crash."""
        if sys.platform != "win32":
            return os.path.isdir(dir_path)
        try:
            import ctypes
            from ctypes import wintypes

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.CreateFileW.argtypes = [
                wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD,
                ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
            ]
            k32.CreateFileW.restype = wintypes.HANDLE
            k32.CloseHandle.argtypes = [wintypes.HANDLE]
            k32.CloseHandle.restype = wintypes.BOOL
            FILE_LIST_DIRECTORY = 0x0001
            FILE_SHARE_ALL = 0x0001 | 0x0002 | 0x0004
            OPEN_EXISTING = 3
            FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
            invalid_handle = (1 << (8 * ctypes.sizeof(ctypes.c_void_p))) - 1
            h = k32.CreateFileW(
                str(dir_path),
                FILE_LIST_DIRECTORY,
                FILE_SHARE_ALL,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
            if h in (None, 0, -1, invalid_handle):
                return False
            k32.CloseHandle(h)
            return True
        except Exception:
            return os.path.isdir(dir_path)

    def _get_watch_directories(self) -> List[str]:
        dirs: List[str] = []
        seen: Set[str] = set()
        user_home = Path.home()
        candidates: List[Path] = []
        win_dl = get_windows_downloads_dir()
        if win_dl is not None:
            candidates.append(win_dl)
        candidates.extend([
            user_home / "Downloads",
            user_home / "Desktop",
            Path(os.environ.get("TEMP", "C:\\Windows\\Temp")),
        ])
        appdata = os.environ.get("APPDATA")
        if appdata:
            candidates.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")

        for cand in candidates:
            try:
                if cand.exists():
                    s = str(cand)
                    norm = s.lower().rstrip("\\")
                    if norm not in seen:
                        seen.add(norm)
                        dirs.append(s)
            except OSError:
                continue

        return dirs

    def _poll_loop(self, watch_dirs: List[str]):
        """Polling fallback when watchdog is unavailable: detects new or updated files recursively via os.scandir."""
        seen_mtimes: dict = {}

        def _iter_scandir_files(root_dir: str):
            stack = [root_dir]
            while stack and not self._poll_stop_event.is_set():
                cur = stack.pop()
                try:
                    with os.scandir(cur) as it:
                        for entry in it:
                            if self._poll_stop_event.is_set():
                                return
                            try:
                                if entry.is_symlink():
                                    continue
                                if entry.is_dir(follow_symlinks=False):
                                    stack.append(entry.path)
                                else:
                                    yield entry.path, entry.stat(follow_symlinks=False).st_mtime_ns
                            except OSError:
                                continue
                except OSError:
                    continue

        for d in watch_dirs:
            if self._poll_stop_event.is_set():
                return
            for fp, mtime in _iter_scandir_files(d):
                seen_mtimes[fp] = mtime

        while not self._poll_stop_event.wait(3.5):
            current_paths = set()
            for d in watch_dirs:
                if self._poll_stop_event.is_set():
                    return
                for p, mtime in _iter_scandir_files(d):
                    current_paths.add(p)
                    if seen_mtimes.get(p) != mtime:
                        seen_mtimes[p] = mtime
                        self.handler.process_path(p)
            # Prune removed files so map stays bounded
            for gone in [p for p in seen_mtimes if p not in current_paths]:
                seen_mtimes.pop(gone, None)

    def start(self):
        if self.is_running:
            return

        watch_dirs = self._get_watch_directories()
        if not watch_dirs:
            logger.warning("No directories found to watch for real-time shield.")
            return

        # Pre-seed ChronoVault baseline snapshots asynchronously for existing protected docs
        if hasattr(self.av_engine, "chronovault") and self.av_engine.chronovault.is_enabled():
            def _seed_snapshots():
                seeded = 0
                for d in watch_dirs:
                    if seeded >= 120:
                        break
                    try:
                        with os.scandir(d) as it:
                            for entry in it:
                                if seeded >= 120:
                                    break
                                if entry.is_file(follow_symlinks=False):
                                    if self.av_engine.chronovault.record_pre_write_snapshot(0, entry.path):
                                        seeded += 1
                    except OSError:
                        continue
            threading.Thread(target=_seed_snapshots, daemon=True, name="chronovault-seed").start()

        poll_dirs: List[str] = []
        if HAS_WATCHDOG:
            watchable_dirs = []
            for d in watch_dirs:
                if self._can_watch_directory(d):
                    watchable_dirs.append(d)
                else:
                    logger.warning(f"Watchdog directory handle denied for {d}; skipping kernel watch.")

            if watchable_dirs:
                self._observer = Observer()
                bridge = WatchdogBridge(self.handler)
                scheduled_count = 0
                for d in watchable_dirs:
                    try:
                        self._observer.schedule(bridge, d, recursive=True)
                        scheduled_count += 1
                        logger.info(f"Real-time shield monitoring directory (recursive): {d}")
                    except Exception as e:
                        logger.debug(f"Could not watch directory {d}: {e}")
                if scheduled_count > 0:
                    try:
                        self._observer.start()
                        self._observers = [self._observer]
                        self.is_running = True
                        logger.info("Real-time Antivirus File Shield ACTIVE.")
                        return
                    except Exception as e:
                        logger.warning(f"Watchdog observer start failed ({e}); switching to polling fallback.")
                        try:
                            self._observer.stop()
                            self._observer.join(timeout=1)
                        except Exception:
                            pass
                        self._observer = None
                        self._observers = []
                        poll_dirs = list(watchable_dirs)
                else:
                    self._observer = None
                    poll_dirs = list(watchable_dirs)
        else:
            poll_dirs = list(watch_dirs)

        if not poll_dirs:
            self.is_running = True
            logger.warning("Real-time Antivirus File Shield running in passive mode (no watchable directories).")
            return

        self._poll_stop_event.clear()
        self._poll_thread = threading.Thread(
            target=self._poll_loop, args=(poll_dirs,), daemon=True, name="realtime-shield-poll"
        )
        self._poll_thread.start()
        self.is_running = True
        logger.info("Real-time shield active (polling mode).")

    def stop(self):
        if not self.is_running:
            return
        for obs in getattr(self, "_observers", []):
            try:
                obs.stop()
                obs.join(timeout=2)
            except Exception:
                pass
        had_obs = bool(getattr(self, "_observers", []))
        self._observers = []
        if self._observer and not had_obs:
            try:
                self._observer.stop()
                self._observer.join(timeout=2)
            except Exception:
                pass
        self._observer = None
        if self._poll_thread:
            self._poll_stop_event.set()
            self._poll_thread.join(timeout=3)
            self._poll_thread = None
        self.handler.shutdown()
        self.is_running = False
        logger.info("Real-time Antivirus File Shield STOPPED.")
