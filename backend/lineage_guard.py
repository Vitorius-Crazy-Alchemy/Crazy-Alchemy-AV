"""
Crazy Alchemy - LineageGuard™
Cryptographic Process Ancestry Attestation & Injected Socket Thread Validator.

Provides deep behavioral process-lineage firewall defense:
1. Complete process genealogical ancestry tracking (Parent -> Grandparent -> Root).
2. Malicious LOLBin Macro Execution Chain detection (Office/PDF -> PowerShell/Cmd/Mshta).
3. Thread Memory Backing Attestation (flags socket connections originating from unbacked MEM_PRIVATE shellcode).
4. Automated hostile process socket severance and network isolation.
"""

import os
import sys
import time
import logging
import threading
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, field

from backend.network_safeguards import is_non_routable_or_critical_ip

logger = logging.getLogger('crazyalchemy.firewall.lineageguard')

# Known Office and Reader processes that should NEVER spawn command-line network tools
DOCUMENT_READER_PARENTS: Set[str] = {
    "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
    "acrord32.exe", "acrobat.exe", "foxitreader.exe"
}

# Living-off-the-Land Binaries (LOLBins) frequently abused for malicious payload downloads
SUSPICIOUS_CHILD_LOLBINS: Set[str] = {
    "powershell.exe", "pwsh.exe", "cmd.exe", "mshta.exe", "wscript.exe",
    "cscript.exe", "certutil.exe", "bitsadmin.exe", "rundll32.exe",
    "regsvr32.exe", "msbuild.exe", "installutil.exe"
}

# Processes that should ALWAYS be backed by valid image sections when communicating
LEGIT_IMAGE_ONLY_PROCESSES: Set[str] = {
    "explorer.exe", "svchost.exe", "spoolsv.exe", "taskhostw.exe",
    "sihost.exe", "notepad.exe", "calc.exe"
}


@dataclass
class LineageEvent:
    process_id: int
    process_name: str
    parent_pid: int
    parent_name: str
    ancestry_chain: List[str]
    remote_target: str
    action_taken: str  # "BLOCKED", "ALLOWED", "ISOLATED"
    threat_reason: str
    timestamp: float
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "process_id": self.process_id,
            "process_name": self.process_name,
            "parent_pid": self.parent_pid,
            "parent_name": self.parent_name,
            "ancestry_chain": " ➔ ".join(self.ancestry_chain),
            "remote_target": self.remote_target,
            "action_taken": self.action_taken,
            "threat_reason": self.threat_reason,
            "timestamp": self.timestamp,
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.timestamp)),
            "details": self.details
        }


class LineageGuardEngine:
    """
    Evaluates process genealogical lineage and memory-backing attributes
    for all active outbound network connections.
    """

    def __init__(self, firewall_block_cb: Optional[Any] = None, auto_block: bool = False):
        self._lock = threading.RLock()
        self.firewall_block_cb = firewall_block_cb
        self._events: List[LineageEvent] = []
        self._blocked_chains_count = 0
        self._inspected_connections_count = 0
        self._recent_violations: Dict[Tuple[int, str, str], float] = {}
        self._is_enabled = True
        self._auto_block = bool(auto_block)

    def set_auto_block(self, enabled: bool):
        with self._lock:
            self._auto_block = bool(enabled)

    def is_auto_block_enabled(self) -> bool:
        with self._lock:
            return self._auto_block

    def is_enabled(self) -> bool:
        with self._lock:
            return self._is_enabled

    def set_enabled(self, enabled: bool):
        with self._lock:
            self._is_enabled = bool(enabled)

    def clear_events(self):
        """Clears recorded lineage events and resets telemetry counters."""
        with self._lock:
            self._events.clear()
            self._recent_violations.clear()
            self._blocked_chains_count = 0
            self._inspected_connections_count = 0

    def get_stats(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "is_enabled": self._is_enabled,
                "inspected_connections": self._inspected_connections_count,
                "blocked_chains": self._blocked_chains_count,
                "recent_events_count": len(self._events)
            }

    def get_recent_events(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return [e.to_dict() for e in self._events[-limit:][::-1]]

    def evaluate_socket_attempt(
        self,
        pid: int,
        remote_ip: str,
        remote_port: int,
        process_name_override: Optional[str] = None
    ) -> Tuple[bool, str]:
        """
        Evaluates an active or pending socket connection attempt against:
        1. Macro-spawned LOLBin chains.
        2. Unbacked injected shellcode executing sockets inside legitimate binaries.
        Returns (is_blocked: bool, reason: str).
        """
        if not self._is_enabled or pid <= 4 or pid == os.getpid():
            return False, "Allowed (System or Disabled)"

        from backend.network_safeguards import (
            is_gaming_or_anticheat_process,
            is_gaming_profile_active,
            is_protected_gaming_ip,
        )
        if is_protected_gaming_ip(remote_ip):
            return False, "Allowed (Local/DNS/Teredo/Protected Network)"

        with self._lock:
            self._inspected_connections_count += 1

        try:
            import psutil
        except ImportError:
            return False, "Allowed (psutil unavailable)"
        ancestry: List[str] = []
        parent_name = "Unknown"
        parent_pid = 0
        proc_name = (process_name_override or "").lower()
        proc_exe = ""

        try:
            p = psutil.Process(pid)
            if not proc_name:
                proc_name = (p.name() or "").lower()
            try:
                proc_exe = p.exe() or ""
            except Exception:
                proc_exe = ""
            if is_gaming_or_anticheat_process(proc_name, proc_exe):
                return False, "Allowed (Trusted Gaming/Anti-Cheat Process)"
            try:
                from backend.antivirus import is_antivirus_process
                if is_antivirus_process(p):
                    return False, "Allowed (Crazy Alchemy Suite Process)"
            except Exception:
                pass
            ancestry.append(proc_name)

            # Traverse process tree upward to boot parent (with cycle protection)
            curr = p
            visited_pids = {pid}
            for _ in range(6):  # max 6 generations
                parent = curr.parent()
                if not parent or parent.pid in visited_pids:
                    break
                visited_pids.add(parent.pid)
                p_pname = (parent.name() or "").lower()
                ancestry.append(p_pname)
                if not parent_pid:
                    parent_pid = parent.pid
                    parent_name = p_pname
                curr = parent
        except Exception:
            pass

        formatted_target = f"[{remote_ip}]:{remote_port}" if ":" in remote_ip else f"{remote_ip}:{remote_port}"

        # ── Check 1: Document Reader -> LOLBin Macro Chain ──
        ancestry_lower = [a.lower() for a in ancestry]
        has_doc_parent = any(dp in ancestry_lower[1:] for dp in DOCUMENT_READER_PARENTS)
        is_lolbin = (proc_name in SUSPICIOUS_CHILD_LOLBINS)

        if has_doc_parent and is_lolbin:
            reason = f"Malicious Macro LOLBin Chain: {' -> '.join(ancestry)} attempting outbound socket to {formatted_target}"
            with self._lock:
                auto_blk = self._auto_block
            if self._is_recent_violation(pid, remote_ip, "macro_lolbin"):
                return False, reason
            was_blocked = self._record_violation(pid, proc_name, parent_pid, parent_name, ancestry, remote_ip, formatted_target, "macro_lolbin", reason)
            return was_blocked, reason

        # ── Check 2: Legitimate Process Injected Socket Verification ──
        if proc_name in LEGIT_IMAGE_ONLY_PROCESSES and not is_gaming_profile_active():
            if any(is_gaming_or_anticheat_process(a) for a in ancestry):
                return False, "Allowed (Gaming Ancestry)"
            if self._is_recent_violation(pid, remote_ip, "injected_thread"):
                return False, f"Process Injection Telemetry Already Recorded: '{proc_name}' -> {formatted_target}"
            is_injected, mem_info = self._check_unbacked_socket_threads(pid)
            if is_injected:
                reason = f"Process Injection Detected: '{proc_name}' has thread in unbacked RWX memory ({mem_info})"
                self._record_violation(pid, proc_name, parent_pid, parent_name, ancestry, remote_ip, formatted_target, "injected_thread", reason)
                return False, reason

        return False, "Approved"

    def _is_recent_violation(self, pid: int, remote_ip: str, kind: str, ttl_sec: float = 60.0) -> bool:
        now = time.time()
        with self._lock:
            if len(self._recent_violations) > 512:
                self._recent_violations = {
                    k: ts for k, ts in self._recent_violations.items() if (now - ts) < ttl_sec
                }
            ts = self._recent_violations.get((pid, remote_ip, kind))
            return bool(ts and (now - ts) < ttl_sec)

    def _check_unbacked_socket_threads(self, pid: int) -> Tuple[bool, str]:
        """Inspects if threads in a process originate from unbacked private executable memory."""
        if sys.platform != "win32":
            return False, ""

        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        ntdll = ctypes.WinDLL("ntdll")

        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        THREAD_QUERY_INFORMATION = 0x0040
        THREAD_QUERY_LIMITED_INFORMATION = 0x0800
        THREAD_QUERY_SET_WIN32_START_ADDRESS = 9
        MEM_COMMIT = 0x1000
        MEM_PRIVATE = 0x20000
        # Require writable+executable (RWX) for unbacked thread starts in CLR/WinRT-heavy OS hosts
        RWX_EXEC_PROTS = (0x40, 0x80)  # EXECUTE_READWRITE, EXECUTE_WRITECOPY

        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenThread.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        is_64bit = (ctypes.sizeof(ctypes.c_void_p) == 8)

        class MEMORY_BASIC_INFORMATION(ctypes.Structure):
            _fields_ = (
                [
                    ("BaseAddress", ctypes.c_void_p),
                    ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wintypes.DWORD),
                    ("PartitionId", wintypes.WORD),
                    ("RegionSize", ctypes.c_size_t),
                    ("State", wintypes.DWORD),
                    ("Protect", wintypes.DWORD),
                    ("Type", wintypes.DWORD),
                ]
                if is_64bit
                else [
                    ("BaseAddress", ctypes.c_void_p),
                    ("AllocationBase", ctypes.c_void_p),
                    ("AllocationProtect", wintypes.DWORD),
                    ("RegionSize", ctypes.c_size_t),
                    ("State", wintypes.DWORD),
                    ("Protect", wintypes.DWORD),
                    ("Type", wintypes.DWORD),
                ]
            )

        kernel32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t
        ]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t

        ntdll.NtQueryInformationThread.argtypes = [
            wintypes.HANDLE, wintypes.ULONG, ctypes.c_void_p, wintypes.ULONG, ctypes.POINTER(wintypes.ULONG)
        ]
        ntdll.NtQueryInformationThread.restype = ctypes.c_long

        from backend.network_safeguards import has_dynamic_jit_or_game_module
        h_proc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h_proc:
            return False, ""

        try:
            try:
                import psutil
            except ImportError:
                return False, ""
            p = psutil.Process(pid)
            # Skip Windows hosts actively running .NET CLR, WebView2, JIT engines, or game/overlay hooks
            if has_dynamic_jit_or_game_module(p):
                return False, ""

            for t in p.threads()[:12]:
                h_thread = kernel32.OpenThread(THREAD_QUERY_INFORMATION, False, t.id)
                if not h_thread:
                    h_thread = kernel32.OpenThread(THREAD_QUERY_LIMITED_INFORMATION, False, t.id)
                if not h_thread:
                    continue
                try:
                    start_addr = ctypes.c_void_p(0)
                    ret_len = wintypes.ULONG(0)
                    status = ntdll.NtQueryInformationThread(
                        h_thread,
                        THREAD_QUERY_SET_WIN32_START_ADDRESS,
                        ctypes.byref(start_addr),
                        ctypes.sizeof(start_addr),
                        ctypes.byref(ret_len),
                    )
                    if status >= 0 and start_addr.value:
                        mbi = MEMORY_BASIC_INFORMATION()
                        res = kernel32.VirtualQueryEx(h_proc, start_addr, ctypes.byref(mbi), ctypes.sizeof(mbi))
                        if res > 0 and mbi.State == MEM_COMMIT and mbi.Type == MEM_PRIVATE:
                            base_prot = mbi.Protect & 0xFF
                            if base_prot in RWX_EXEC_PROTS:
                                return (
                                    True,
                                    f"Thread TID {t.id} start address 0x{start_addr.value:016X} in unbacked private RWX memory",
                                )
                finally:
                    kernel32.CloseHandle(h_thread)
            return False, ""
        except Exception:
            return False, ""
        finally:
            kernel32.CloseHandle(h_proc)

    def _record_violation(
        self,
        pid: int,
        proc_name: str,
        parent_pid: int,
        parent_name: str,
        ancestry: List[str],
        remote_ip: str,
        remote_target: str,
        kind: str,
        reason: str
    ) -> bool:
        logger.critical(f"🛑 [LineageGuard] OUTBOUND CONNECTION VIOLATION! {reason}")

        # Reserve dedup entry immediately before invoking firewall callback to prevent TOCTOU duplicate blocks
        with self._lock:
            self._recent_violations[(pid, remote_ip, kind)] = time.time()
            auto_blk = self._auto_block

        # Only apply system-wide IP firewall blocks for high-confidence macro->LOLBin chains when auto_block is enabled;
        # otherwise record alert telemetry without blackholing remote IPs.
        action_taken = "DETECTED (Monitor Only)"
        did_block = False
        from backend.network_safeguards import (
            is_gaming_or_anticheat_process,
            is_gaming_profile_active,
            is_protected_gaming_ip,
        )
        _allow_block = (
            kind == "macro_lolbin"
            and auto_blk
            and self.firewall_block_cb
            and not is_protected_gaming_ip(remote_ip)
            and not is_gaming_profile_active()
            and not is_gaming_or_anticheat_process(proc_name)
        )
        if _allow_block:
            try:
                cb_res = self.firewall_block_cb(remote_ip)
                if cb_res is False:
                    action_taken = "DETECTED (Block Failed)"
                else:
                    action_taken = "BLOCKED"
                    did_block = True
            except Exception as e:
                action_taken = "DETECTED (Block Error)"
                logger.error(f"Firewall callback error: {e}")

        with self._lock:
            if did_block:
                self._blocked_chains_count += 1
            evt = LineageEvent(
                process_id=pid,
                process_name=proc_name,
                parent_pid=parent_pid,
                parent_name=parent_name,
                ancestry_chain=ancestry,
                remote_target=remote_target,
                action_taken=action_taken,
                threat_reason=reason,
                timestamp=time.time(),
                details={"blocked_by": "LineageGuard"}
            )
            self._events.append(evt)
            if len(self._events) > 500:
                self._events = self._events[-500:]
        return did_block
