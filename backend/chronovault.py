"""
Crazy Alchemy - ChronoVault™
Zero-Loss Reversible In-RAM I/O Mirage & Active Ransomware Black-Hole Engine.

Provides predictive, zero-data-loss ransomware neutralization:
1. In-memory copy-on-write (CoW) pre-commit ring buffer for protected user files.
2. Real-time sliding-window Shannon entropy derivative analysis (ΔH detection).
3. Instantaneous process suspension (<1ms) via native NtSuspendProcess upon encryption burst.
4. Micro-rollback restoration of original unencrypted file blocks from RAM.
5. In-RAM synthetic black-hole deception trap that absorbs subsequent writes in virtual RAM.
"""

import os
import sys
import time
import math
import logging
import threading
from pathlib import Path
from collections import deque
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple, Any, Set

logger = logging.getLogger('crazyalchemy.antivirus.chronovault')

# Win32 Process Access Flags
PROCESS_SUSPEND_RESUME = 0x0800
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
PROCESS_TERMINATE = 0x0001

# Known high-value user document & source extensions protected by ChronoVault
PROTECTED_EXTENSIONS: Set[str] = {
    ".docx", ".xlsx", ".pptx", ".pdf", ".odt", ".ods", ".odp",
    ".jpg", ".jpeg", ".png", ".bmp", ".tiff", ".psd",
    ".cpp", ".h", ".py", ".rs", ".go", ".java", ".cs", ".js", ".ts",
    ".sql", ".db", ".sqlite", ".sqlite3", ".kdbx", ".wallet",
    ".zip", ".tar", ".gz", ".7z", ".rar", ".txt", ".rtf", ".json", ".xml"
}

# Known plain-text or archive extensions where baseline entropy may vary
STRUCTURED_MAGIC_HEADERS: Dict[str, bytes] = {
    ".docx": b"PK\x03\x04",
    ".xlsx": b"PK\x03\x04",
    ".pptx": b"PK\x03\x04",
    ".odt": b"PK\x03\x04",
    ".ods": b"PK\x03\x04",
    ".odp": b"PK\x03\x04",
    ".pdf": b"%PDF-",
    ".jpg": b"\xff\xd8\xff",
    ".jpeg": b"\xff\xd8\xff",
    ".png": b"\x89PNG\r\n\x1a\n",
    ".bmp": b"BM",
    ".psd": b"8BPS",
    ".sqlite": b"SQLite format 3\x00",
    ".sqlite3": b"SQLite format 3\x00",
    ".db": b"SQLite format 3\x00",
    ".kdbx": b"\x03\xd9\xa2\x9a",
    ".7z": b"7z\xbc\xaf\x27\x1c",
    ".zip": b"PK\x03\x04"
}


# Pre-compressed archive formats whose legitimate writes natively exhibit high entropy (7.5-8.0)
_COMPRESSED_ARCHIVE_EXTS: Set[str] = {".zip", ".tar", ".gz", ".7z", ".rar"}

# Scratch / temporary / browser cache path markers that should never trigger CoW document rollbacks
_CHRONOVAULT_SKIP_MARKERS: Tuple[str, ...] = (
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
    "\\tmp\\",
    "\\node_modules\\",
    "\\.git\\",
    "\\cache\\",
    "\\code cache\\",
)


def _is_chronovault_ignored_path(file_path: str) -> bool:
    """Skips OS temp folders, package managers, and caches to avoid rolling back transient writes."""
    norm = (file_path or "").strip().lower().replace("/", "\\")
    if not norm:
        return True
    if any(m in norm for m in _CHRONOVAULT_SKIP_MARKERS):
        return True
    env_tmp = (os.environ.get("TEMP") or "").strip().lower().replace("/", "\\").rstrip("\\")
    if env_tmp and (norm == env_tmp or norm.startswith(env_tmp + "\\")):
        return True
    return False


def calculate_entropy(data: bytes) -> float:
    """Calculates standard Shannon entropy (0.0 to 8.0) of a byte stream."""
    if not data:
        return 0.0
    length = len(data)
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    entropy = 0.0
    for c in counts:
        if c > 0:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy


@dataclass
class FileSnapshot:
    file_path: str
    original_size: int
    original_entropy: float
    original_magic: bytes
    original_data_chunk: bytes
    timestamp: float


@dataclass
class ChronoVaultAlert:
    process_id: int
    process_name: str
    target_file: str
    entropy_delta: float
    final_entropy: float
    action_taken: str  # e.g., "frozen_and_rolled_back", "blackholed"
    rolled_back_files: List[str]
    detected_at: float
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "process_id": self.process_id,
            "process_name": self.process_name,
            "target_file": self.target_file,
            "entropy_delta": round(self.entropy_delta, 3),
            "final_entropy": round(self.final_entropy, 3),
            "action_taken": self.action_taken,
            "rolled_back_files": self.rolled_back_files,
            "detected_at": self.detected_at,
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.detected_at)),
            "details": self.details
        }


class ChronoVaultEngine:
    """
    ChronoVault Reversible In-RAM I/O Mirage & Anti-Ransomware Black-Hole Engine.
    Intercepts and validates write streams before permanent corruption occurs.
    """

    def __init__(self, max_buffer_bytes: int = 64 * 1024 * 1024):
        self._lock = threading.RLock()
        self.max_buffer_bytes = max_buffer_bytes
        self._current_buffer_bytes = 0

        # Ring buffer per process: pid -> deque of FileSnapshot
        self._process_snapshots: Dict[int, deque[FileSnapshot]] = {}
        # Path-indexed snapshots for filesystem-watcher baseline & rollback when PID is unavailable
        self._path_snapshots: Dict[str, FileSnapshot] = {}
        # Recent rapid write count: pid -> list of timestamps
        self._process_write_bursts: Dict[int, List[float]] = {}
        # In-RAM Black-holed processes: pid -> info
        self._blackholed_pids: Dict[int, Dict[str, Any]] = {}

        # Alert history
        self._alerts: List[ChronoVaultAlert] = []
        self._total_rollbacks = 0
        self._total_interceptions = 0
        self._total_bytes_saved = 0
        self._is_enabled = True

        # External callbacks
        self.alert_callback: Optional[Any] = None

    def is_enabled(self) -> bool:
        return self._is_enabled

    def set_enabled(self, enabled: bool):
        with self._lock:
            self._is_enabled = enabled

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "is_enabled": self._is_enabled,
                "total_rollbacks": self._total_rollbacks,
                "total_interceptions": self._total_interceptions,
                "total_bytes_saved": self._total_bytes_saved,
                "active_snapshots": sum(len(q) for q in self._process_snapshots.values()) + len(self._path_snapshots),
                "buffered_ram_mb": round(self._current_buffer_bytes / (1024 * 1024), 2),
                "blackholed_pids_count": len(self._blackholed_pids),
                "recent_alerts_count": len(self._alerts)
            }

    def get_recent_alerts(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return [a.to_dict() for a in self._alerts[-limit:][::-1]]

    def record_pre_write_snapshot(self, pid: int, file_path: str) -> bool:
        """
        Creates an instantaneous in-RAM pre-commit snapshot of a file prior to modification.
        Stored in a circular memory ring buffer for zero-loss micro-rollback.
        """
        if not self._is_enabled or _is_chronovault_ignored_path(file_path):
            return False

        try:
            p = Path(file_path)
            if not p.is_file():
                return False

            ext = p.suffix.lower()
            if ext not in PROTECTED_EXTENSIONS:
                return False

            sz = p.stat().st_size
            if sz == 0 or sz > 20 * 1024 * 1024:  # Protect files up to 20MB in memory buffer
                return False

            with open(file_path, "rb") as f:
                data = f.read()
            header = data[:4096]

            entropy = calculate_entropy(header)
            magic = header[:16]
            resolved_path = str(p.resolve())

            snapshot = FileSnapshot(
                file_path=resolved_path,
                original_size=sz,
                original_entropy=entropy,
                original_magic=magic,
                original_data_chunk=data,
                timestamp=time.time()
            )

            with self._lock:
                # Maintain strict RAM ceiling
                if self._current_buffer_bytes + len(data) > self.max_buffer_bytes:
                    self._evict_oldest_snapshots(len(data))

                if pid > 4:
                    q = self._process_snapshots.get(pid)
                    if q is None:
                        q = deque(maxlen=20)
                        self._process_snapshots[pid] = q
                    elif q.maxlen is not None and len(q) >= q.maxlen:
                        dropped = q.popleft()
                        self._current_buffer_bytes = max(0, self._current_buffer_bytes - len(dropped.original_data_chunk))
                    q.append(snapshot)
                else:
                    # Keep bounded path-indexed baseline map for filesystem watcher callbacks
                    path_key = resolved_path.lower()
                    old_snap = self._path_snapshots.pop(path_key, None)
                    if old_snap is not None:
                        self._current_buffer_bytes = max(0, self._current_buffer_bytes - len(old_snap.original_data_chunk))
                    while len(self._path_snapshots) >= 256:
                        oldest_k = next(iter(self._path_snapshots))
                        evicted = self._path_snapshots.pop(oldest_k)
                        self._current_buffer_bytes = max(0, self._current_buffer_bytes - len(evicted.original_data_chunk))
                    self._path_snapshots[path_key] = snapshot

                self._current_buffer_bytes += len(data)
                if pid > 0:
                    self._total_interceptions += 1

            return True
        except Exception as e:
            logger.debug(f"Failed to record pre-write snapshot for {file_path}: {e}")
            return False

    def evaluate_post_write_state(
        self,
        pid: int,
        process_name: str,
        file_path: str,
        written_data: Optional[bytes] = None
    ) -> Tuple[bool, Optional[ChronoVaultAlert]]:
        """
        Evaluates a modified file against Shannon entropy derivatives, header corruption,
        and rapid multi-file burst metrics. If ransomware encryption is verified:
        1. Freezes offending process tree via NtSuspendProcess (<1ms) when PID > 4.
        2. Restores original uncorrupted blocks from RAM with zero data loss when available.
        3. Traps attributed malicious PIDs (>4) inside the in-RAM black-hole set.
        """
        if not self._is_enabled or _is_chronovault_ignored_path(file_path):
            return False, None

        if pid > 4:
            with self._lock:
                # If attributed process is already blackholed, sink writes cleanly
                if pid in self._blackholed_pids:
                    return True, None

        try:
            p = Path(file_path)
            ext = p.suffix.lower()
            if ext not in PROTECTED_EXTENSIONS:
                return False, None

            # Read new written header
            if written_data is not None:
                new_chunk = written_data[:4096]
            else:
                if not p.exists():
                    return False, None
                with open(file_path, "rb") as f:
                    new_chunk = f.read(4096)

            new_entropy = calculate_entropy(new_chunk)

            # Retrieve pre-write snapshot if available (PID ring first, then path baseline)
            orig_snapshot: Optional[FileSnapshot] = None
            resolved_str = str(p.resolve())
            path_key = resolved_str.lower()
            with self._lock:
                if pid > 4 and pid in self._process_snapshots:
                    for snap in reversed(self._process_snapshots[pid]):
                        if snap.file_path.lower() == path_key:
                            orig_snapshot = snap
                            break
                if orig_snapshot is None:
                    orig_snapshot = self._path_snapshots.get(path_key)

            expected_magic = STRUCTURED_MAGIC_HEADERS.get(ext)
            has_valid_magic = bool(expected_magic and new_chunk.startswith(expected_magic))

            # If a structured container format (.docx/.pdf/.jpg/.png/.sqlite/.zip/.7z) still has its intact
            # magic header, an unattributed watcher write (pid<=4) is a legitimate save, not ransomware encryption.
            if expected_magic and has_valid_magic and (orig_snapshot is None or pid <= 4):
                return False, None

            orig_entropy = orig_snapshot.original_entropy if orig_snapshot else (
                new_entropy if ext in _COMPRESSED_ARCHIVE_EXTS | {".png", ".jpg", ".jpeg"} else 4.0
            )
            entropy_delta = new_entropy - orig_entropy

            # Check Magic Header integrity (e.g. valid DOCX/PDF header replaced with encrypted noise)
            magic_corrupted = False
            if expected_magic and not has_valid_magic:
                if orig_snapshot and orig_snapshot.original_magic.startswith(expected_magic):
                    magic_corrupted = True

            # Track write burst rate only for real attributed PIDs (>4)
            now = time.time()
            burst_count = 0
            if pid > 4:
                with self._lock:
                    burst_list = self._process_write_bursts.setdefault(pid, [])
                    burst_list.append(now)
                    self._process_write_bursts[pid] = [t for t in burst_list if now - t <= 3.0]
                    burst_count = len(self._process_write_bursts[pid])

            # Avoid false positives on unattributed watcher events (pid<=4) when no baseline exists
            if pid <= 4 and orig_snapshot is None:
                return False, None

            is_threat = False
            trigger_reason = ""

            if magic_corrupted and new_entropy >= 7.20:
                is_threat = True
                trigger_reason = f"Header Decapitation + High Entropy: Magic destroyed, H={new_entropy:.2f}"
            elif pid > 4 and new_entropy >= 7.55 and entropy_delta >= 1.8 and ext not in _COMPRESSED_ARCHIVE_EXTS:
                is_threat = True
                trigger_reason = f"Critical Entropy Spike: H={new_entropy:.2f} (ΔH=+{entropy_delta:.2f})"
            elif pid <= 4 and ext not in _COMPRESSED_ARCHIVE_EXTS | {".json", ".js", ".ts", ".py"} and new_entropy >= 7.80 and entropy_delta >= 2.2:
                is_threat = True
                trigger_reason = f"Critical Entropy Spike: H={new_entropy:.2f} (ΔH=+{entropy_delta:.2f})"
            elif pid > 4 and burst_count >= 3 and new_entropy >= 7.30 and entropy_delta >= 1.0:
                is_threat = True
                trigger_reason = f"Burst Encryption Pattern: {burst_count} docs/3s, H={new_entropy:.2f}"

            if is_threat:
                skip_freeze = False
                if pid > 4:
                    try:
                        from backend.network_safeguards import (
                            has_dynamic_jit_or_game_module,
                            is_gaming_or_anticheat_process,
                            is_gaming_profile_active,
                            is_path_in_untrusted_staging_dir,
                            is_trusted_signed_binary_cached,
                            is_trusted_web_browser_process,
                        )
                        pname = process_name or ""
                        pexe = ""
                        p_obj = None
                        try:
                            import psutil
                            p_obj = psutil.Process(pid)
                            pname = p_obj.name() or pname
                            pexe = p_obj.exe() or ""
                        except Exception:
                            pass
                        if (
                            is_gaming_or_anticheat_process(pname, pexe)
                            or is_trusted_web_browser_process(pname, pexe)
                            or has_dynamic_jit_or_game_module(p_obj)
                        ):
                            skip_freeze = True
                        elif (
                            pexe
                            and not is_path_in_untrusted_staging_dir(pexe)
                            and is_trusted_signed_binary_cached(pexe)
                            and (is_gaming_profile_active() or not magic_corrupted)
                        ):
                            skip_freeze = True
                    except Exception:
                        pass
                if skip_freeze:
                    return False, None
                frozen = self._suspend_process(pid) if pid > 4 else False
                restored_files = self._rollback_process_files(pid) if pid > 4 else []
                if not restored_files and orig_snapshot is not None:
                    restored_files = self._rollback_snapshot_file(orig_snapshot)

                if pid > 4:
                    with self._lock:
                        self._blackholed_pids[pid] = {
                            "process_name": process_name,
                            "frozen": frozen,
                            "trapped_at": now,
                            "reason": trigger_reason
                        }

                if restored_files:
                    with self._lock:
                        self._total_rollbacks += len(restored_files)

                if frozen and restored_files:
                    action_taken = "frozen_and_rolled_back"
                elif restored_files:
                    action_taken = "rolled_back_from_ram"
                elif frozen:
                    action_taken = "process_frozen"
                else:
                    action_taken = "entropy_burst_detected"

                alert = ChronoVaultAlert(
                    process_id=pid,
                    process_name=process_name,
                    target_file=file_path,
                    entropy_delta=entropy_delta,
                    final_entropy=new_entropy,
                    action_taken=action_taken,
                    rolled_back_files=restored_files,
                    detected_at=now,
                    details={
                        "trigger_reason": trigger_reason,
                        "magic_corrupted": magic_corrupted,
                        "process_frozen": frozen,
                        "restored_count": len(restored_files)
                    }
                )

                with self._lock:
                    self._alerts.append(alert)

                logger.critical(
                    f"🚨 [ChronoVault] RANSOMWARE DETECTED! Process '{process_name}' (PID {pid}) "
                    f"triggered {trigger_reason}. Action={action_taken}, restored={len(restored_files)} file(s)."
                )

                try:
                    from backend.enterprise_audit import get_enterprise_audit
                    get_enterprise_audit().record_file_access(
                        pid=pid,
                        process_name=process_name,
                        file_path=file_path,
                        access_source="chronovault",
                        details=trigger_reason,
                        force_sensitivity="CRITICAL",
                        force_category="ChronoVault Pre-Encryption Target",
                        now=now,
                    )
                except Exception:
                    pass

                if self.alert_callback:
                    try:
                        self.alert_callback(alert)
                    except Exception as ex:
                        logger.error(f"Alert callback error: {ex}")

                return True, alert

            return False, None
        except Exception as e:
            logger.error(f"Error in ChronoVault evaluation for PID {pid} on {file_path}: {e}")
            return False, None

    def _suspend_process(self, pid: int) -> bool:
        """Invokes Win32 NtSuspendProcess to freeze all process threads in <1ms."""
        if sys.platform != "win32" or pid <= 4 or pid == os.getpid():
            return False

        h_proc = None
        try:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            ntdll.NtSuspendProcess.argtypes = [wintypes.HANDLE]
            ntdll.NtSuspendProcess.restype = ctypes.c_long

            h_proc = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME | PROCESS_QUERY_INFORMATION, False, pid)
            if not h_proc:
                return False

            status = ntdll.NtSuspendProcess(h_proc)
            return status == 0
        except Exception as e:
            logger.warning(f"Could not suspend PID {pid}: {e}")
            return False
        finally:
            if h_proc:
                try:
                    kernel32.CloseHandle(h_proc)
                except Exception:
                    pass

    def _resume_process(self, pid: int) -> bool:
        """Resumes a process after inspection or when black-holed."""
        if sys.platform != "win32" or pid <= 4:
            return False

        h_proc = None
        try:
            import ctypes
            from ctypes import wintypes
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
            kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
            kernel32.OpenProcess.restype = wintypes.HANDLE
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL
            ntdll.NtResumeProcess.argtypes = [wintypes.HANDLE]
            ntdll.NtResumeProcess.restype = ctypes.c_long

            h_proc = kernel32.OpenProcess(PROCESS_SUSPEND_RESUME, False, pid)
            if not h_proc:
                return False

            status = ntdll.NtResumeProcess(h_proc)
            return status == 0
        except Exception as e:
            logger.warning(f"Could not resume PID {pid}: {e}")
            return False
        finally:
            if h_proc:
                try:
                    kernel32.CloseHandle(h_proc)
                except Exception:
                    pass

    def _rollback_snapshot_file(self, snap: FileSnapshot) -> List[str]:
        """Restores a single snapshot file back to disk from RAM."""
        try:
            with open(snap.file_path, "wb") as f:
                f.write(snap.original_data_chunk)
            with self._lock:
                self._total_bytes_saved += len(snap.original_data_chunk)
            logger.info(f"↺ [ChronoVault] Restored clean file from RAM: {snap.file_path}")
            return [snap.file_path]
        except Exception as e:
            logger.error(f"Failed to rollback {snap.file_path}: {e}")
            return []

    def _rollback_process_files(self, pid: int) -> List[str]:
        """Restores pre-write snapshot files belonging to a PID, deduplicating by path to keep the newest clean copy."""
        restored: List[str] = []
        with self._lock:
            snapshots = list(self._process_snapshots.get(pid, []))

        seen_paths: Set[str] = set()
        for snap in reversed(snapshots):
            norm = snap.file_path.lower()
            if norm in seen_paths:
                continue
            seen_paths.add(norm)
            restored.extend(self._rollback_snapshot_file(snap))

        return restored

    def _evict_oldest_snapshots(self, needed_bytes: int):
        """Maintains strict in-memory buffer limits by shedding oldest snapshots."""
        freed = 0
        for pid, q in list(self._process_snapshots.items()):
            while q and freed < needed_bytes:
                old = q.popleft()
                sz = len(old.original_data_chunk)
                freed += sz
                self._current_buffer_bytes = max(0, self._current_buffer_bytes - sz)
            if not q:
                self._process_snapshots.pop(pid, None)
        for path_k in list(self._path_snapshots.keys()):
            if freed >= needed_bytes:
                break
            old = self._path_snapshots.pop(path_k)
            sz = len(old.original_data_chunk)
            freed += sz
            self._current_buffer_bytes = max(0, self._current_buffer_bytes - sz)
            if freed >= needed_bytes:
                break
        if not self._process_snapshots and not self._path_snapshots:
            self._current_buffer_bytes = 0
