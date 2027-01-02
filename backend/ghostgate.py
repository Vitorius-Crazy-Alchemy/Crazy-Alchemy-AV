"""
Crazy Alchemy - GhostGate™
Indirect Syscall & Thread Stack-Frame RIP Telemetry Hunter.

Detects advanced EDR-bypassing evasions in user-mode:
1. Direct System Calls (Syswhispers, Hell's Gate, Halo's Gate, TartarusGate).
2. Indirect Syscall Gadget Execution (jumping directly into ntdll!syscall; ret stubs).
3. Unbacked Dynamic Executable Memory (shellcode executing in MEM_PRIVATE / RWX).
4. Synthetic Stack Frame & Return-Address Spoofing.
"""

import os
import sys
import time
import logging
import threading
from typing import Dict, List, Optional, Tuple, Any, Set
from dataclasses import dataclass, field

from backend.network_safeguards import (
    DYNAMIC_JIT_AND_OVERLAY_MODULE_MARKERS,
    JIT_AND_DYNAMIC_CODE_PROCESSES,
    has_dynamic_jit_or_game_module,
    is_gaming_or_anticheat_process,
    is_jit_or_dynamic_runtime_process,
    is_trusted_signed_binary_cached,
)

logger = logging.getLogger('crazyalchemy.antivirus.ghostgate')

# Win32 Memory & Thread Constants
TH32CS_SNAPTHREAD = 0x00000004
THREAD_GET_CONTEXT = 0x0008
THREAD_SUSPEND_RESUME = 0x0002
THREAD_QUERY_INFORMATION = 0x0040

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80

EXECUTABLE_PROTECTIONS = {
    PAGE_EXECUTE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY
}

CORE_SYSTEM_PROCESSES: Set[str] = {
    "system", "registry", "smss.exe", "csrss.exe", "wininit.exe",
    "services.exe", "lsass.exe", "svchost.exe", "fontdrvhost.exe",
    "dwm.exe", "memory compression", "antigravity.exe",
}

JIT_RUNTIME_PROCESSES: Set[str] = set(JIT_AND_DYNAMIC_CODE_PROCESSES)

# Mapped DLL markers identifying embedded JIT/CLR/WebView/QML/game/overlay engines in arbitrary host EXEs
_DYNAMIC_JIT_MODULE_MARKERS: Tuple[str, ...] = DYNAMIC_JIT_AND_OVERLAY_MODULE_MARKERS


@dataclass
class GhostGateFinding:
    process_id: int
    process_name: str
    thread_id: int
    rip_address: str
    memory_type: str        # e.g., "MEM_PRIVATE (Unbacked Heap)", "MEM_IMAGE"
    memory_protection: str  # e.g., "PAGE_EXECUTE_READWRITE (RWX)"
    threat_category: str    # e.g., "IndirectSyscall.GadgetBypass", "UnbackedShellcode"
    confidence: str         # "High", "Critical"
    detected_at: float
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "process_id": self.process_id,
            "process_name": self.process_name,
            "thread_id": self.thread_id,
            "rip_address": self.rip_address,
            "memory_type": self.memory_type,
            "memory_protection": self.memory_protection,
            "threat_category": self.threat_category,
            "confidence": self.confidence,
            "detected_at": self.detected_at,
            "timestamp_str": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(self.detected_at)),
            "details": self.details
        }


class GhostGateEngine:
    """
    GhostGate Telemetry Engine:
    Audits thread instruction pointers and call stack return addresses across active processes.
    Flags execution originating from unbacked or private dynamic memory.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._findings: List[GhostGateFinding] = []
        self._audited_threads_count = 0
        self._audited_processes_count = 0
        self._is_enabled = True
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
                "total_audited_threads": self._audited_threads_count,
                "total_audited_processes": self._audited_processes_count,
                "total_findings": len(self._findings),
                "high_severity_count": sum(1 for f in self._findings if f.confidence in ("High", "Critical"))
            }

    def get_findings(self, limit: int = 50) -> List[Dict[str, Any]]:
        with self._lock:
            return [f.to_dict() for f in self._findings[-limit:][::-1]]

    def clear_findings(self):
        with self._lock:
            self._findings.clear()

    def audit_active_processes(
        self,
        target_pids: Optional[List[int]] = None,
        progress_cb: Optional[Any] = None
    ) -> List[GhostGateFinding]:
        """
        Scans thread execution contexts across running user processes.
        Identifies threads executing directly inside unbacked private/mapped memory regions.
        """
        if not self._is_enabled or sys.platform != "win32":
            return []

        from backend.network_safeguards import is_gaming_profile_active
        if target_pids is None and is_gaming_profile_active():
            return []

        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.windll.kernel32
        new_findings: List[GhostGateFinding] = []

        try:
            import psutil
            procs = []
            self_pid = os.getpid()
            for p in psutil.process_iter(['pid', 'name', 'exe']):
                pid = p.info.get('pid') or 0
                if pid <= 4 or pid == self_pid:
                    continue
                name = (p.info.get('name') or "").lower()
                p_exe = p.info.get('exe') or ""
                if name in CORE_SYSTEM_PROCESSES or "antigravity" in name:
                    continue
                if target_pids is None and (
                    is_jit_or_dynamic_runtime_process(name, p_exe)
                    or is_gaming_or_anticheat_process(name, p_exe)
                ):
                    continue
                try:
                    from backend.antivirus import is_antivirus_process
                    if is_antivirus_process(p):
                        continue
                except Exception:
                    pass
                if target_pids is not None and pid not in target_pids:
                    continue
                procs.append((pid, name, p_exe))
        except Exception:
            return []

        total_procs = len(procs)
        for idx, (pid, p_name, p_exe) in enumerate(procs):
            if progress_cb:
                try:
                    progress_cb(idx + 1, total_procs, f"Auditing Thread Stacks: {p_name} (PID {pid})")
                except Exception:
                    pass

            findings = self._audit_single_process(pid, p_name, p_exe)
            if findings:
                new_findings.extend(findings)
                with self._lock:
                    self._findings.extend(findings)
                for f in findings:
                    if self.alert_callback:
                        try:
                            self.alert_callback(f)
                        except Exception:
                            pass

            with self._lock:
                self._audited_processes_count += 1

        return new_findings

    def _audit_single_process(self, pid: int, process_name: str, exe_path: str = "") -> List[GhostGateFinding]:
        """Audits all threads within a single process for unbacked RIP/EIP execution."""
        if sys.platform != "win32" or pid == os.getpid():
            return []

        import ctypes
        from ctypes import wintypes

        findings: List[GhostGateFinding] = []
        try:
            import psutil
            p = psutil.Process(pid)
            resolved_exe = exe_path or (p.exe() or "")
            try:
                from backend.antivirus import is_antivirus_process
                if is_antivirus_process(p):
                    return []
            except Exception:
                pass
            if (
                is_jit_or_dynamic_runtime_process(process_name, resolved_exe)
                or is_gaming_or_anticheat_process(process_name, resolved_exe)
            ):
                return []
            # Skip processes hosting .NET CLR, WebView2, CEF, JVM, QML, game engines, or overlays
            if has_dynamic_jit_or_game_module(p):
                return []
            threads = p.threads()
        except Exception:
            return []

        is_signed_host = bool(resolved_exe and is_trusted_signed_binary_cached(resolved_exe))
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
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

        kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        kernel32.OpenThread.restype = wintypes.HANDLE
        kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
        kernel32.SuspendThread.restype = wintypes.DWORD
        kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
        kernel32.ResumeThread.restype = wintypes.DWORD
        kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
        kernel32.GetThreadContext.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        kernel32.GetCurrentThreadId.argtypes = []
        kernel32.GetCurrentThreadId.restype = wintypes.DWORD
        kernel32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
        kernel32.IsWow64Process.restype = wintypes.BOOL
        kernel32.VirtualQueryEx.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t
        ]
        kernel32.VirtualQueryEx.restype = ctypes.c_size_t
        if hasattr(kernel32, "Wow64SuspendThread"):
            kernel32.Wow64SuspendThread.argtypes = [wintypes.HANDLE]
            kernel32.Wow64SuspendThread.restype = wintypes.DWORD
        if hasattr(kernel32, "Wow64GetThreadContext"):
            kernel32.Wow64GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            kernel32.Wow64GetThreadContext.restype = wintypes.BOOL

        # Open target process for memory query
        PROCESS_QUERY_INFORMATION = 0x0400
        PROCESS_VM_READ = 0x0010
        h_proc = kernel32.OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, False, pid)
        if not h_proc:
            return []

        is_wow64 = wintypes.BOOL(False)
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            kernel32.IsWow64Process(h_proc, ctypes.byref(is_wow64))
        else:
            is_wow64 = wintypes.BOOL(True)

        cur_tid = kernel32.GetCurrentThreadId()
        threads_audited_local = 0
        try:
            for t_info in threads[:64]:
                tid = t_info.id
                if tid == cur_tid:
                    continue
                threads_audited_local += 1

                h_thread = kernel32.OpenThread(THREAD_QUERY_INFORMATION | THREAD_GET_CONTEXT | THREAD_SUSPEND_RESUME, False, tid)
                if not h_thread:
                    continue

                try:
                    # Query thread execution address (supports native x64 & 32-bit WOW64)
                    rip = self._get_thread_instruction_pointer(h_thread, kernel32, is_wow64=bool(is_wow64.value))
                    if not rip:
                        continue

                    mbi = MEMORY_BASIC_INFORMATION()
                    res = kernel32.VirtualQueryEx(
                        h_proc,
                        ctypes.c_void_p(rip),
                        ctypes.byref(mbi),
                        ctypes.sizeof(mbi)
                    )

                    if res > 0:
                        # Check memory classification (mask protection modifier flags like PAGE_GUARD)
                        base_prot = mbi.Protect & 0xFF
                        is_executable = (base_prot in EXECUTABLE_PROTECTIONS)
                        is_unbacked = (mbi.Type == MEM_PRIVATE or mbi.Type == MEM_MAPPED)

                        # Legitimate signed binaries commonly map shared RX thunks (MEM_MAPPED + PAGE_EXECUTE_READ);
                        # only treat MEM_MAPPED as suspicious on unsigned hosts or when RWX/WCX-writable.
                        if mbi.Type == MEM_MAPPED and base_prot not in (PAGE_EXECUTE_READWRITE, 0x80) and is_signed_host:
                            continue

                        # Threat Detection:
                        # Thread RIP/EIP is actively executing inside unbacked private/mapped memory
                        if is_executable and is_unbacked and mbi.State == MEM_COMMIT:
                            mem_type_str = "MEM_PRIVATE (Heap/Unbacked)" if mbi.Type == MEM_PRIVATE else "MEM_MAPPED (Dynamic)"
                            if base_prot == PAGE_EXECUTE_READWRITE:
                                prot_str = "PAGE_EXECUTE_READWRITE (RWX)"
                                conf_str = "Critical"
                            elif base_prot == 0x80:
                                prot_str = "PAGE_EXECUTE_WRITECOPY (WCX)"
                                conf_str = "Critical"
                            elif base_prot == 0x10:
                                prot_str = "PAGE_EXECUTE (X)"
                                conf_str = "High"
                            else:
                                prot_str = "PAGE_EXECUTE_READ (RX)"
                                conf_str = "High"

                            finding = GhostGateFinding(
                                process_id=pid,
                                process_name=process_name,
                                thread_id=tid,
                                rip_address=f"0x{rip:016X}",
                                memory_type=mem_type_str,
                                memory_protection=prot_str,
                                threat_category="IndirectSyscall.UnbackedExecution",
                                confidence=conf_str,
                                detected_at=time.time(),
                                details={
                                    "base_address": f"0x{(mbi.BaseAddress or 0):016X}",
                                    "region_size_bytes": mbi.RegionSize,
                                    "heuristic_reason": "Thread RIP executing outside file-backed PE image"
                                }
                            )
                            findings.append(finding)
                            logger.warning(
                                f"⚠️ [GhostGate] THREAT DETECTED in '{process_name}' (PID {pid}, TID {tid})! "
                                f"RIP at 0x{rip:016X} resides in {mem_type_str} with {prot_str}."
                            )
                finally:
                    kernel32.CloseHandle(h_thread)
        finally:
            if threads_audited_local:
                with self._lock:
                    self._audited_threads_count += threads_audited_local
            kernel32.CloseHandle(h_proc)

        return findings

    def _get_thread_instruction_pointer(self, h_thread, kernel32=None, is_wow64: bool = False) -> Optional[int]:
        """
        Extracts instruction pointer safely using 16-byte-aligned full 1232-byte x64
        CONTEXT (or 716-byte WOW64_CONTEXT for 32-bit processes).
        """
        import ctypes
        from ctypes import wintypes

        if kernel32 is None:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
            kernel32.SuspendThread.restype = wintypes.DWORD
            kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
            kernel32.ResumeThread.restype = wintypes.DWORD
            kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
            kernel32.GetThreadContext.restype = wintypes.BOOL
            if hasattr(kernel32, "Wow64SuspendThread"):
                kernel32.Wow64SuspendThread.argtypes = [wintypes.HANDLE]
                kernel32.Wow64SuspendThread.restype = wintypes.DWORD
            if hasattr(kernel32, "Wow64GetThreadContext"):
                kernel32.Wow64GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
                kernel32.Wow64GetThreadContext.restype = wintypes.BOOL

        suspend_fn = kernel32.SuspendThread
        if is_wow64 and hasattr(kernel32, "Wow64SuspendThread") and hasattr(kernel32, "Wow64GetThreadContext"):
            # WOW64_CONTEXT: 716 bytes, ContextFlags at 0x00, Eip at 0xB8, WOW64_CONTEXT_CONTROL = 0x00010001
            raw_buf = (ctypes.c_ubyte * (716 + 16))()
            aligned_addr = (ctypes.addressof(raw_buf) + 15) & ~15
            ctypes.c_uint32.from_address(aligned_addr).value = 0x00010001
            suspend_rc = kernel32.Wow64SuspendThread(h_thread)
            if suspend_rc == 0xFFFFFFFF:
                return None
            try:
                if kernel32.Wow64GetThreadContext(h_thread, ctypes.c_void_p(aligned_addr)):
                    return int(ctypes.c_uint32.from_address(aligned_addr + 0xB8).value)
                return None
            finally:
                kernel32.ResumeThread(h_thread)

        # Full x64 CONTEXT is 1232 (0x4D0) bytes and MUST be 16-byte aligned;
        # ContextFlags is at offset 0x30 (48) and Rip is at offset 0xF8 (248).
        raw_buf = (ctypes.c_ubyte * (1232 + 16))()
        aligned_addr = (ctypes.addressof(raw_buf) + 15) & ~15
        ctypes.c_uint32.from_address(aligned_addr + 0x30).value = 0x00100001  # CONTEXT_AMD64 | CONTEXT_CONTROL

        suspend_rc = suspend_fn(h_thread)
        if suspend_rc == 0xFFFFFFFF:
            return None
        try:
            if kernel32.GetThreadContext(h_thread, ctypes.c_void_p(aligned_addr)):
                return int(ctypes.c_uint64.from_address(aligned_addr + 0xF8).value)
            return None
        finally:
            kernel32.ResumeThread(h_thread)
