"""
Vitorius Firewall Win - Core Backend for Windows 11
Manages Windows Advanced Firewall rules, profiles, per-app permissions,
IP blocking, and the Panic Lockdown protocol via netsh advfirewall and COM.
"""

import bisect
from concurrent.futures import ThreadPoolExecutor
import functools
import socket
import subprocess
import os
import re
import ipaddress
import hashlib
import logging
import time
import base64
import threading
from typing import Optional, List, Dict, Any, Tuple, Set, Callable, Iterable

import sys

try:
    import psutil
except ImportError:
    psutil = None

from backend.lineage_guard import LineageGuardEngine
from backend.beacon_shaper import BeaconEntropyShaper
from backend.ip_history import get_ip_history_store
from backend.network_safeguards import (
    is_gaming_or_anticheat_process,
    is_non_routable_or_critical_ip,
    is_path_in_untrusted_staging_dir,
    is_trusted_signed_binary_cached,
)

logger = logging.getLogger('vitorius.win.core')

RULE_PREFIX = "VitoriusFW_"
LEGACY_RULE_PREFIX = "VFW_"
PANIC_RULE_NAMES: Tuple[str, ...] = (
    f"{RULE_PREFIX}PANIC_IN",
    f"{RULE_PREFIX}PANIC_OUT",
    "VFW_PANIC_IN",
    "VFW_PANIC_OUT",
)
RULE_NAME_KEYS = {
    "rule_name", "regelname", "nombre_de_regla", "nom_de_la_règle",
    "nome_regola", "reglename", "имя_правила"
}
_NETSH_ENABLED_KEYS = {
    "enabled", "aktiviert", "habilitado", "habilitada", "activé",
    "activado", "omogućeno", "włączone", "ativado", "включено",
    "abilitato", "ingeschakeld"
}
_NETSH_DISABLED_VALS = {
    "no", "nein", "non", "ne", "nie", "não", "nao",
    "false", "0", "off", "aus", "нет", "disabilitato"
}


def _is_process_elevated() -> bool:
    """Returns True when the current process holds Administrator / LocalSystem privileges."""
    if sys.platform == "win32":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0 if hasattr(os, "geteuid") else False


def _is_netsh_rule_output_active(stdout: str, rule_name: str) -> bool:
    """Returns True when netsh 'show rule' output reports at least one enabled matching rule."""
    if not stdout or rule_name not in stdout:
        return False
    enabled_flags: List[bool] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        k_norm = key.strip().lower().replace(" ", "_")
        if k_norm in _NETSH_ENABLED_KEYS:
            enabled_flags.append(val.strip().lower() not in _NETSH_DISABLED_VALS)
    if enabled_flags:
        return any(enabled_flags)
    return True


def _run_cmd(cmd: List[str], timeout: int = 15) -> subprocess.CompletedProcess:
    """Run shell command safely with timeout, hidden window flags on Windows, and error capturing."""
    kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
        "check": False,
    }
    if sys.platform == "win32":
        # Suppress flashing console windows in GUI executables
        kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW
    try:
        return subprocess.run(cmd, **kwargs)
    except subprocess.TimeoutExpired:
        logger.error(f"Command timed out: {' '.join(cmd)}")
        raise


def _safe_run_cmd(cmd: List[str], timeout: int = 15) -> subprocess.CompletedProcess:
    """Runs a shell command and converts timeouts/OS errors into a failed CompletedProcess."""
    try:
        return _run_cmd(cmd, timeout=timeout)
    except Exception as e:
        logger.warning(f"Command execution notice ({' '.join(cmd)}): {e}")
        return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr=str(e))


def _send_service_ipc(payload: dict) -> Optional[dict]:
    """Sends JSON command to the Vitorius Background Service named pipe if active."""
    if sys.platform != "win32":
        return None
    try:
        from backend.admin_auth import get_ipc_auth_token, send_service_ipc_request
        token = get_ipc_auth_token()
        if token and "auth_token" not in payload:
            payload = dict(payload)
            payload["auth_token"] = token
        return send_service_ipc_request(payload)
    except Exception as e:
        logger.debug(f"Service IPC unavailable: {e}")
        return None


def _normalize_exec_path(exec_path: str) -> str:
    """Normalizes a Windows executable path for consistent netsh/WFP matching."""
    cleaned = (exec_path or "").strip().strip('"')
    if not cleaned:
        return ""
    return os.path.normpath(os.path.expandvars(cleaned))


def _safe_app_rule_id(app_name: str, norm_exec_path: str = "") -> str:
    """Builds a readable, collision-safe rule identifier for an application name."""
    safe = re.sub(r'[^a-zA-Z0-9_]', '_', (app_name or "").strip())
    if safe and any(ch.isalnum() for ch in safe):
        return safe
    seed = (norm_exec_path or app_name or "unknown").lower().encode("utf-8", errors="ignore")
    return f"app_{hashlib.sha1(seed).hexdigest()[:12]}"


def _is_same_program(rule_program: str, target_exec_path: str) -> bool:
    """Returns True when a firewall rule program path matches the target executable."""
    if not target_exec_path:
        return False
    rp = (rule_program or "").strip().strip('"')
    if not rp or rp.lower() in ("any", "*"):
        return False
    return os.path.normcase(_normalize_exec_path(rp)) == os.path.normcase(_normalize_exec_path(target_exec_path))


def _app_rule_candidate_names(app_name: str, norm_exec_path: str = "") -> Tuple[List[str], List[str]]:
    """Returns (block_rule_names, allow_rule_names) across UI and scanner naming conventions."""
    ids: List[str] = [_safe_app_rule_id(app_name, norm_exec_path)]
    if norm_exec_path:
        base_name = os.path.basename(norm_exec_path)
        stem = os.path.splitext(base_name)[0]
        for cand in (stem, base_name):
            cid = _safe_app_rule_id(cand, norm_exec_path)
            if cid not in ids:
                ids.append(cid)
        hash_cid = f"app_{hashlib.sha1(norm_exec_path.lower().encode('utf-8', errors='ignore')).hexdigest()[:12]}"
        if hash_cid not in ids:
            ids.append(hash_cid)

    block_names: List[str] = []
    allow_names: List[str] = []
    for cid in ids:
        for direction in ("IN", "OUT"):
            block_names.append(f"{RULE_PREFIX}App_{cid}_{direction}")
            allow_names.append(f"{RULE_PREFIX}App_Allow_{cid}_{direction}")
    return block_names, allow_names


def _run_cmd_elevated(cmd_str: str, timeout: int = 30) -> bool:
    """Executes commands with elevated Administrator token via Windows UAC safely."""
    if sys.platform != "win32":
        return False
    try:
        escaped_cmd = cmd_str.replace("'", "''")
        ps_script = (
            "$ErrorActionPreference = 'Stop'; "
            f"$p = Start-Process cmd.exe -ArgumentList '/c {escaped_cmd}' -Verb RunAs -WindowStyle Hidden -Wait -PassThru; "
            "if ($null -eq $p) { exit 1 }; exit $p.ExitCode"
        )
        encoded = base64.b64encode(ps_script.encode("utf-16le")).decode("ascii")
        res = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-EncodedCommand", encoded],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            creationflags=0x08000000
        )
        return res.returncode == 0
    except Exception as e:
        logger.error(f"Elevated execution failed: {e}")
        return False


@functools.lru_cache(maxsize=4096)
def _normalize_ip_or_cidr(raw: str) -> str:
    """
    Normalizes an IPv4/IPv6 address or CIDR string (stripping brackets, port, %zone,
    unwrapping ::ffff:x.x.x.x, and collapsing /32 or /128 host masks). Returns '' if invalid.
    """
    if not raw or not isinstance(raw, str):
        return ""
    cand = raw.strip()
    if not cand or any(ch.isspace() for ch in cand):
        return ""

    if cand.startswith("["):
        end_idx = cand.find("]")
        if end_idx <= 1:
            return ""
        cand = cand[1:end_idx]
    elif cand.count(":") == 1 and "/" not in cand:
        host_part, port_part = cand.rsplit(":", 1)
        if port_part.isdigit():
            cand = host_part

    if "%" in cand:
        cand = cand.split("%", 1)[0].strip()

    try:
        if "/" in cand:
            net = ipaddress.ip_network(cand, strict=False)
            if isinstance(net, ipaddress.IPv6Network) and net.network_address.ipv4_mapped is not None and net.prefixlen >= 96:
                v4_prefix = net.prefixlen - 96
                v4_net = ipaddress.ip_network(f"{net.network_address.ipv4_mapped}/{v4_prefix}", strict=False)
                return str(v4_net.network_address) if v4_net.prefixlen == 32 else str(v4_net)
            if (isinstance(net, ipaddress.IPv4Network) and net.prefixlen == 32) or (
                isinstance(net, ipaddress.IPv6Network) and net.prefixlen == 128
            ):
                return str(net.network_address)
            return str(net)
        addr = ipaddress.ip_address(cand)
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return str(addr)
    except ValueError:
        return ""


def _safe_netsh_rule_token(val: str) -> bool:
    """Returns True when a rule name or IP token contains only safe shell-literal characters."""
    return bool(val and re.fullmatch(r"[A-Za-z0-9_.:/\- ]+", val))


_IPV4_MASK_TO_PREFIX: Dict[str, int] = {
    (
        "0.0.0.0"
        if _p == 0
        else ".".join(str(((0xFFFFFFFF << (32 - _p)) >> _sh) & 0xFF) for _sh in (24, 16, 8, 0))
    ): _p
    for _p in range(33)
}


def _fast_parse_ipv4_int(ip_str: str) -> Optional[int]:
    """Parses a dotted IPv4 address string to a 32-bit unsigned int in C."""
    try:
        return int.from_bytes(socket.inet_aton(ip_str), "big")
    except OSError:
        return None


def _ipv4_int_to_str(val: int) -> str:
    return socket.inet_ntoa(int(val).to_bytes(4, "big"))


def _fast_normalize_com_token(tok: str) -> str:
    """Fast-path normalizer for common COM RemoteAddresses tokens (IPv4, IPv4/netmask, and ranges)."""
    if "." in tok and ":" not in tok and "-" not in tok and not any(ch.isspace() for ch in tok):
        slash_idx = tok.find("/")
        if slash_idx == -1:
            v = _fast_parse_ipv4_int(tok)
            if v is not None:
                return _ipv4_int_to_str(v)
        else:
            ip_part = tok[:slash_idx]
            mask_part = tok[slash_idx + 1 :]
            v = _fast_parse_ipv4_int(ip_part)
            if v is not None:
                pref = _IPV4_MASK_TO_PREFIX.get(mask_part)
                if pref is None and mask_part.isdigit():
                    p_cand = int(mask_part)
                    if 0 <= p_cand <= 32:
                        pref = p_cand
                if pref is not None:
                    if pref == 32:
                        return _ipv4_int_to_str(v)
                    mask = (0xFFFFFFFF << (32 - pref)) & 0xFFFFFFFF if pref > 0 else 0
                    return f"{_ipv4_int_to_str(v & mask)}/{pref}"
    if "-" in tok and "/" not in tok:
        parsed = _parse_ip_range_spec(tok)
        if parsed is not None:
            ver, start, end = parsed
            cls_addr = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
            a_addr = cls_addr(start)
            if start == end:
                return str(a_addr)
            b_addr = cls_addr(end)
            try:
                nets = list(ipaddress.summarize_address_range(a_addr, b_addr))
                if len(nets) == 1:
                    return str(nets[0])
            except Exception:
                pass
            return f"{a_addr}-{b_addr}"
    return _normalize_ip_or_cidr(tok)


@functools.lru_cache(maxsize=4096)
def _format_com_remote_addresses_cached(s: str) -> str:
    if not s or s == "*":
        return "any"
    out: List[str] = []
    for part in s.split(","):
        tok = part.strip()
        if not tok or tok == "*":
            continue
        norm = _fast_normalize_com_token(tok)
        out.append(norm or tok)
    return ",".join(out) if out else "any"


def _format_com_remote_addresses(raw: Any) -> str:
    """Formats COM HNetCfg.FwPolicy2 RemoteAddresses into readable IP/CIDR or 'any'."""
    s = str(raw or "").strip()
    if not s or s == "*":
        return "any"
    return _format_com_remote_addresses_cached(s)


def _parse_ip_range_spec(spec: str) -> Optional[Tuple[int, int, int]]:
    """
    Parses an IP, CIDR, or 'start-end' token into (version, start_int, end_int).
    Normalizes IPv4-mapped IPv6 addresses down to version 4.
    """
    tok = (spec or "").strip().strip("[]")
    if not tok or tok.lower() in ("any", "*"):
        return None
    if "%" in tok and "/" not in tok:
        tok = tok.split("%", 1)[0].strip()

    # Ultra-fast IPv4 / IPv4-CIDR path (handles 99% of firewall & geo rules without ipaddress overhead)
    if "." in tok and ":" not in tok and "-" not in tok:
        slash_idx = tok.find("/")
        if slash_idx == -1:
            v = _fast_parse_ipv4_int(tok)
            if v is not None:
                return (4, v, v)
        else:
            ip_part = tok[:slash_idx]
            mask_part = tok[slash_idx + 1 :]
            v = _fast_parse_ipv4_int(ip_part)
            if v is not None:
                pref = _IPV4_MASK_TO_PREFIX.get(mask_part)
                if pref is None and mask_part.isdigit():
                    p_cand = int(mask_part)
                    if 0 <= p_cand <= 32:
                        pref = p_cand
                if pref is not None:
                    mask = (0xFFFFFFFF << (32 - pref)) & 0xFFFFFFFF if pref > 0 else 0
                    start = v & mask
                    end = start | (~mask & 0xFFFFFFFF)
                    return (4, start, end)

    if "-" in tok and "/" not in tok:
        a_s, b_s = [p.strip() for p in tok.split("-", 1)]
        norm_a = _normalize_ip_or_cidr(a_s)
        norm_b = _normalize_ip_or_cidr(b_s)
        if norm_a and norm_b and "/" not in norm_a and "/" not in norm_b:
            try:
                aa = ipaddress.ip_address(norm_a)
                bb = ipaddress.ip_address(norm_b)
                if aa.version == bb.version and int(aa) <= int(bb):
                    return (aa.version, int(aa), int(bb))
            except ValueError:
                pass

    norm = _normalize_ip_or_cidr(tok)
    if not norm:
        return None
    try:
        net = ipaddress.ip_network(norm, strict=False)
        return (net.version, int(net.network_address), int(net.broadcast_address))
    except ValueError:
        return None


def _network_to_rule_token(net: Any) -> str:
    """Formats an IPv4/IPv6 network cleanly as a bare IP for /32 or /128, or CIDR otherwise."""
    if (net.version == 4 and net.prefixlen == 32) or (net.version == 6 and net.prefixlen == 128):
        return str(net.network_address)
    return str(net)


def _token_to_networks(tok: str) -> List[Any]:
    """Converts a rule remote_ip token (IP, CIDR, mask, or start-end range) to normalized ip_network objects."""
    parsed = _parse_ip_range_spec(tok)
    if parsed is None:
        return []
    ver, start, end = parsed
    addr_cls = ipaddress.IPv4Address if ver == 4 else ipaddress.IPv6Address
    a_addr = addr_cls(start)
    b_addr = addr_cls(end)
    if start == end:
        prefix = 32 if ver == 4 else 128
        return [ipaddress.ip_network(f"{a_addr}/{prefix}", strict=False)]
    try:
        return list(ipaddress.summarize_address_range(a_addr, b_addr))
    except Exception:
        return []


def _subtract_target_from_remote_ip(rip_spec: str, target_spec: str) -> Tuple[bool, str]:
    """
    Removes or carves out `target_spec` (single IP or CIDR) from a rule's comma-separated
    `remote_ip` spec. Returns `(overlapped, updated_remote_ip_spec)`.
    """
    norm_target = _normalize_ip_or_cidr(target_spec)
    if not norm_target:
        return False, rip_spec
    try:
        target_net = ipaddress.ip_network(norm_target, strict=False)
    except ValueError:
        return False, rip_spec

    raw_s = str(rip_spec or "").strip()
    if not raw_s or raw_s.lower() in ("any", "*", "localsubnet", "dns", "dhcp", "wins", "defaultgateway"):
        return False, raw_s

    overlapped = False
    remaining_tokens: List[str] = []
    seen_tokens: Set[str] = set()

    def _emit(tok_str: str):
        if tok_str and tok_str not in seen_tokens:
            seen_tokens.add(tok_str)
            remaining_tokens.append(tok_str)

    for raw_tok in raw_s.split(","):
        tok = raw_tok.strip()
        if not tok or tok == "*":
            continue
        nets = _token_to_networks(tok)
        if not nets:
            _emit(_fast_normalize_com_token(tok) or tok)
            continue
        for net in nets:
            if net.version != target_net.version or not net.overlaps(target_net):
                _emit(_network_to_rule_token(net))
                continue
            overlapped = True
            if net.subnet_of(target_net):
                continue
            for sub in net.address_exclude(target_net):
                _emit(_network_to_rule_token(sub))

    return overlapped, ",".join(remaining_tokens)


def _merge_intervals(intervals: List[Tuple[int, int]]) -> Tuple[List[int], List[int]]:
    """Merges overlapping or adjacent [start, end] integer intervals into parallel sorted lists."""
    if not intervals:
        return [], []
    sorted_ivs = sorted(intervals)
    starts: List[int] = []
    ends: List[int] = []
    cur_s, cur_e = sorted_ivs[0]
    for s, e in sorted_ivs[1:]:
        if s <= cur_e + 1:
            if e > cur_e:
                cur_e = e
        else:
            starts.append(cur_s)
            ends.append(cur_e)
            cur_s, cur_e = s, e
    starts.append(cur_s)
    ends.append(cur_e)
    return starts, ends


def _range_covered_by_intervals(start: int, end: int, starts: List[int], ends: List[int]) -> bool:
    """Returns True when [start, end] lies completely within one merged interval in O(log N)."""
    if not starts:
        return False
    idx = bisect.bisect_right(starts, start) - 1
    return idx >= 0 and end <= ends[idx]


def _enable_se_debug_privilege() -> bool:
    """Best-effort enable SeDebugPrivilege on the current Windows process token."""
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        SE_PRIVILEGE_ENABLED = 0x00000002
        TOKEN_ADJUST_PRIVILEGES = 0x0020
        TOKEN_QUERY = 0x0008

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [("PrivilegeCount", wintypes.DWORD), ("Privileges", LUID_AND_ATTRIBUTES * 1)]

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentProcess.restype = wintypes.HANDLE
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL
        advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        advapi32.OpenProcessToken.restype = wintypes.BOOL
        advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.POINTER(LUID)]
        advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
        advapi32.AdjustTokenPrivileges.argtypes = [
            wintypes.HANDLE, wintypes.BOOL, ctypes.POINTER(TOKEN_PRIVILEGES),
            wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p,
        ]
        advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL

        h_token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, ctypes.byref(h_token)):
            return False
        try:
            luid = LUID()
            if not advapi32.LookupPrivilegeValueW(None, "SeDebugPrivilege", ctypes.byref(luid)):
                return False
            tp = TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
            advapi32.AdjustTokenPrivileges(h_token, False, ctypes.byref(tp), 0, None, None)
            return ctypes.get_last_error() == 0
        finally:
            kernel32.CloseHandle(h_token)
    except Exception:
        return False


_CRITICAL_UNTERMINABLE_NAMES = frozenset({
    "system", "registry", "idle", "system idle process", "memory compression",
    "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe",
    "winlogon.exe", "dwm.exe", "fontdrvhost.exe",
    "crazyalchemyservice.exe", "vitorius_service.exe",
})


def terminate_process_pid(
    pid: int,
    allow_ipc: bool = True,
    allow_uac: bool = True,
) -> Tuple[bool, str]:
    """
    Reliably terminates a target PID on Windows with verification:
      1. Validates PID > 4 and != current PID, and protects critical OS/service processes.
      2. Enables SeDebugPrivilege (best-effort) and calls psutil terminate/kill + wait.
      3. Escalates to taskkill /F, Background Service IPC (KILL_PID), and UAC taskkill if needed.
      4. Verifies the process no longer exists before returning True.
    """
    try:
        pid_int = int(pid)
    except (TypeError, ValueError):
        return False, "Invalid process ID."
    if pid_int <= 4 or pid_int == os.getpid():
        return False, f"Refused to terminate protected/current PID {pid_int}."

    if psutil is None:
        return False, "psutil is not available."

    _enable_se_debug_privilege()

    try:
        target_name = (psutil.Process(pid_int).name() or "").strip().lower()
        if target_name in _CRITICAL_UNTERMINABLE_NAMES:
            return False, f"Refused to terminate critical OS/service process '{target_name}' (PID {pid_int})."
    except psutil.NoSuchProcess:
        return False, f"Process PID {pid_int} is not running."
    except psutil.AccessDenied:
        return False, f"Refused to terminate protected process PID {pid_int} (identity unverifiable)."

    def _is_dead() -> bool:
        try:
            if not psutil.pid_exists(pid_int):
                return True
            p_chk = psutil.Process(pid_int)
            return p_chk.status() == getattr(psutil, "STATUS_ZOMBIE", "zombie")
        except psutil.NoSuchProcess:
            return True
        except psutil.AccessDenied:
            return False
        except Exception:
            return not psutil.pid_exists(pid_int)

    if _is_dead():
        return False, f"Process PID {pid_int} is not running."

    last_err = ""
    try:
        proc = psutil.Process(pid_int)
        proc.terminate()
        try:
            proc.wait(timeout=1.5)
        except psutil.TimeoutExpired:
            proc.kill()
            try:
                proc.wait(timeout=1.0)
            except psutil.TimeoutExpired:
                pass
        if _is_dead():
            return True, f"Terminated process PID {pid_int}."
    except psutil.NoSuchProcess:
        return True, f"Terminated process PID {pid_int}."
    except psutil.AccessDenied as exc:
        last_err = str(exc) or "Access denied"
    except Exception as exc:
        last_err = str(exc)

    if sys.platform == "win32":
        res = _safe_run_cmd(["taskkill", "/F", "/PID", str(pid_int)], timeout=10)
        if res.returncode == 0 or _is_dead():
            return True, f"Force-terminated process PID {pid_int}."

        if allow_ipc:
            ipc_resp = _send_service_ipc({"action": "KILL_PID", "pid": pid_int})
            if ipc_resp and ipc_resp.get("status") == "ok" and _is_dead():
                return True, f"Terminated process PID {pid_int} via Background Service."
            if ipc_resp and ipc_resp.get("status") == "unauthorized":
                last_err = ipc_resp.get("message", "Administrator authorization required.")

        if allow_uac and not _is_process_elevated():
            if _run_cmd_elevated(f"taskkill /F /PID {pid_int}", timeout=20) and _is_dead():
                return True, f"Terminated process PID {pid_int} with Administrator privileges."

    return False, f"Could not terminate PID {pid_int}: {last_err or 'process is protected or access denied.'}"


def is_valid_ip_or_cidr(ip_str: str) -> bool:
    """Validates that the provided string is a legitimate IPv4/IPv6 address or CIDR range."""
    return bool(_normalize_ip_or_cidr(ip_str))


PROTECTED_IPS: Set[str] = {
    "127.0.0.1", "::1", "localhost", "0.0.0.0", "255.255.255.255"
}

PROTECTED_DEV_PROCESSES: Set[str] = {
    "antigravity.exe", "code.exe", "cursor.exe", "python.exe", "pythonw.exe",
    "node.exe", "git.exe", "devenv.exe", "idea64.exe", "pycharm64.exe",
    "clion64.exe", "webstorm64.exe", "rider64.exe", "rust-analyzer.exe"
}


_PROTECTED_V6_NETS: Tuple[ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)
_PROTECTED_V4_NETS: Tuple[ipaddress.IPv4Network, ...] = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
)


def is_protected_ip(ip_str: str) -> bool:
    """Checks if an IP or CIDR is protected (loopback, link-local, multicast, unspecified, or supernet) and must never be blocked."""
    if not ip_str:
        return True
    raw_low = ip_str.strip().lower()
    if raw_low in PROTECTED_IPS:
        return True
    clean = _normalize_ip_or_cidr(ip_str)
    if not clean:
        return raw_low.startswith("127.") or raw_low in PROTECTED_IPS
    if clean.lower() in PROTECTED_IPS:
        return True
    try:
        ip_obj = ipaddress.ip_network(clean, strict=False)
        if ip_obj.prefixlen == 0:
            return True
        if isinstance(ip_obj, ipaddress.IPv6Network):
            addr = ip_obj.network_address
            if getattr(addr, "ipv4_mapped", None) is not None and ip_obj.prefixlen >= 96:
                v4_prefix = ip_obj.prefixlen - 96
                v4_net = ipaddress.ip_network(f"{addr.ipv4_mapped}/{v4_prefix}", strict=False)
                return is_protected_ip(str(v4_net))
            protected_nets = _PROTECTED_V6_NETS
        else:
            protected_nets = _PROTECTED_V4_NETS
        return (
            ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_unspecified
            or any(ip_obj.overlaps(pn) for pn in protected_nets)
        )
    except Exception:
        return clean.startswith("127.") or clean in ("localhost", "::1")


KNOWN_SECURITY_SERVICES: Dict[str, List[Dict[str, str]]] = {
    "CoreNetworking": [
        {"port": "67-68", "protocol": "UDP", "dir": "in", "desc": "DHCP_In"},
        {"port": "67-68", "protocol": "UDP", "dir": "out", "desc": "DHCP_Out"},
        {"port": "53", "protocol": "UDP", "dir": "out", "desc": "DNS_UDP_Out"},
        {"port": "53", "protocol": "TCP", "dir": "out", "desc": "DNS_TCP_Out"},
    ],
    "DNS": [
        {"port": "53", "protocol": "UDP", "dir": "out", "desc": "DNS_UDP_Out"},
        {"port": "53", "protocol": "TCP", "dir": "out", "desc": "DNS_TCP_Out"},
    ],
    "HTTPS": [
        {"port": "443", "protocol": "TCP", "dir": "out", "desc": "HTTPS_Out"},
    ],
    "HTTP": [
        {"port": "80", "protocol": "TCP", "dir": "out", "desc": "HTTP_Out"},
    ],
    "SSH": [
        {"port": "22", "protocol": "TCP", "dir": "out", "desc": "SSH_Out"},
    ],
    "CorporateWork": [
        {"port": "443", "protocol": "TCP", "dir": "out", "desc": "HTTPS_Work_Out"},
        {"port": "80", "protocol": "TCP", "dir": "out", "desc": "HTTP_Work_Out"},
        {"port": "22", "protocol": "TCP", "dir": "out", "desc": "SSH_Git_Out"},
        {"port": "9418", "protocol": "TCP", "dir": "out", "desc": "Git_Protocol_Out"},
        {"port": "8443", "protocol": "TCP", "dir": "out", "desc": "Alt_HTTPS_Out"},
        {"port": "8080", "protocol": "TCP", "dir": "out", "desc": "Dev_Proxy_Out"},
        {"port": "500", "protocol": "UDP", "dir": "out", "desc": "IPSec_IKE_Out"},
        {"port": "4500", "protocol": "UDP", "dir": "out", "desc": "IPSec_NAT_Out"},
    ],
    "FileAndPrinterSharing": [
        {"port": "445", "protocol": "TCP", "dir": "in", "desc": "SMB_In"},
        {"port": "137", "protocol": "UDP", "dir": "in", "desc": "NetBIOS_Name_In"},
        {"port": "138", "protocol": "UDP", "dir": "in", "desc": "NetBIOS_Dgm_In"},
        {"port": "139", "protocol": "TCP", "dir": "in", "desc": "NetBIOS_Ssn_In"},
        {"port": "3702", "protocol": "UDP", "dir": "in", "desc": "WSD_In"},
        {"port": "5357", "protocol": "TCP", "dir": "in", "desc": "WSD_HTTP_In"},
    ],
    "mDNS": [
        {"port": "5353", "protocol": "UDP", "dir": "in", "desc": "mDNS_In"},
        {"port": "5353", "protocol": "UDP", "dir": "out", "desc": "mDNS_Out"},
    ],
    "RemoteDesktopLocal": [
        {"port": "3389", "protocol": "TCP", "dir": "in", "desc": "RDP_TCP_In"},
        {"port": "3389", "protocol": "UDP", "dir": "in", "desc": "RDP_UDP_In"},
    ],
    "SteamClient": [
        {"port": "27014-27050", "protocol": "TCP", "dir": "in", "desc": "Steam_Game_TCP_In"},
        {"port": "27014-27050", "protocol": "TCP", "dir": "out", "desc": "Steam_Game_TCP_Out"},
        {"port": "27031-27036", "protocol": "UDP", "dir": "in", "desc": "Steam_RemotePlay_UDP_In"},
        {"port": "27031-27036", "protocol": "UDP", "dir": "out", "desc": "Steam_RemotePlay_UDP_Out"},
        {"port": "27036", "protocol": "TCP", "dir": "in", "desc": "Steam_RemotePlay_TCP_In"},
        {"port": "27015-27030", "protocol": "UDP", "dir": "in", "desc": "Steam_Game_UDP_In"},
        {"port": "27015-27030", "protocol": "UDP", "dir": "out", "desc": "Steam_Game_UDP_Out"},
        {"port": "3478-3480", "protocol": "UDP", "dir": "in", "desc": "Steam_Voice_UDP_In"},
        {"port": "3478-3480", "protocol": "UDP", "dir": "out", "desc": "Steam_Voice_UDP_Out"},
        {"port": "27000-27100", "protocol": "UDP", "dir": "in", "desc": "Steam_Download_UDP_In"},
        {"port": "27000-27100", "protocol": "UDP", "dir": "out", "desc": "Steam_Download_UDP_Out"},
        {"port": "4380", "protocol": "UDP", "dir": "in", "desc": "Steam_Query_UDP_In"},
        {"port": "4380", "protocol": "UDP", "dir": "out", "desc": "Steam_Query_UDP_Out"},
        {"port": "3074", "protocol": "UDP", "dir": "in", "desc": "Steam_XboxLive_UDP_In"},
        {"port": "3074", "protocol": "UDP", "dir": "out", "desc": "Steam_XboxLive_UDP_Out"},
    ],
    "GamingPlatforms": [
        {"port": "50000-65535", "protocol": "UDP", "dir": "out", "desc": "Discord_Voice_Out"},
        {"port": "50000-65535", "protocol": "UDP", "dir": "in", "desc": "Discord_Voice_In"},
        {"port": "5222", "protocol": "TCP", "dir": "out", "desc": "EpicGames_XMPP_Out"},
        {"port": "3478-3481", "protocol": "UDP", "dir": "out", "desc": "EpicGames_STUN_Out"},
        {"port": "3478-3481", "protocol": "UDP", "dir": "in", "desc": "Gaming_STUN_NAT_In"},
        {"port": "1119", "protocol": "TCP", "dir": "out", "desc": "BattleNet_TCP_Out"},
        {"port": "3724", "protocol": "TCP", "dir": "out", "desc": "BattleNet_Auth_Out"},
        {"port": "5000-5500", "protocol": "UDP", "dir": "in", "desc": "Riot_Game_UDP_In"},
        {"port": "5000-5500", "protocol": "UDP", "dir": "out", "desc": "Riot_Game_UDP_Out"},
        {"port": "8393-8400", "protocol": "TCP", "dir": "out", "desc": "Riot_PVP_TCP_Out"},
        {"port": "2099", "protocol": "TCP", "dir": "out", "desc": "Riot_Chat_TCP_Out"},
        {"port": "25565", "protocol": "TCP", "dir": "in", "desc": "Minecraft_Server_In"},
        {"port": "25565", "protocol": "TCP", "dir": "out", "desc": "Minecraft_Client_Out"},
        {"port": "19132-19133", "protocol": "UDP", "dir": "in", "desc": "Minecraft_Bedrock_In"},
        {"port": "19132-19133", "protocol": "UDP", "dir": "out", "desc": "Minecraft_Bedrock_Out"},
        {"port": "3074-3076", "protocol": "UDP", "dir": "in", "desc": "XboxLive_CoD_UDP_In"},
        {"port": "3074-3076", "protocol": "UDP", "dir": "out", "desc": "XboxLive_CoD_UDP_Out"},
        {"port": "3544", "protocol": "UDP", "dir": "in", "desc": "XboxLive_Teredo_UDP_In"},
        {"port": "3544", "protocol": "UDP", "dir": "out", "desc": "XboxLive_Teredo_UDP_Out"},
        {"port": "500", "protocol": "UDP", "dir": "out", "desc": "XboxLive_IPsec_Out"},
        {"port": "4500", "protocol": "UDP", "dir": "out", "desc": "XboxLive_NAT_T_Out"},
        {"port": "9305-9308", "protocol": "UDP", "dir": "in", "desc": "Crossplay_PSN_UDP_In"},
        {"port": "9305-9308", "protocol": "UDP", "dir": "out", "desc": "Crossplay_PSN_UDP_Out"},
        {"port": "7000-8000", "protocol": "UDP", "dir": "in", "desc": "Riot_Valorant_UDP_In"},
        {"port": "7000-8000", "protocol": "UDP", "dir": "out", "desc": "Riot_Valorant_UDP_Out"},
        {"port": "6112-6119", "protocol": "TCP", "dir": "out", "desc": "BattleNet_Game_Out"},
        {"port": "6112-6119", "protocol": "UDP", "dir": "in", "desc": "BattleNet_Game_UDP_In"},
        {"port": "6112-6119", "protocol": "UDP", "dir": "out", "desc": "BattleNet_Game_UDP_Out"},
        {"port": "88", "protocol": "UDP", "dir": "out", "desc": "XboxLive_Kerberos_Out"},
        {"port": "7777-7784", "protocol": "UDP", "dir": "in", "desc": "Unreal_Game_UDP_In"},
        {"port": "7777-7784", "protocol": "UDP", "dir": "out", "desc": "Unreal_Game_UDP_Out"},
        {"port": "3658-3659", "protocol": "UDP", "dir": "in", "desc": "EA_PSN_P2P_UDP_In"},
        {"port": "3658-3659", "protocol": "UDP", "dir": "out", "desc": "EA_PSN_P2P_UDP_Out"},
        {"port": "6672", "protocol": "UDP", "dir": "in", "desc": "Rockstar_P2P_UDP_In"},
        {"port": "6672", "protocol": "UDP", "dir": "out", "desc": "Rockstar_P2P_UDP_Out"},
        {"port": "61455-61458", "protocol": "UDP", "dir": "in", "desc": "Rockstar_Social_UDP_In"},
        {"port": "14000-14016", "protocol": "UDP", "dir": "in", "desc": "Ubisoft_Game_UDP_In"},
        {"port": "9000-9010", "protocol": "UDP", "dir": "in", "desc": "Gaming_P2P_UDP_In"},
    ],
    "DiscordVoice": [
        {"port": "50000-65535", "protocol": "UDP", "dir": "out", "desc": "Discord_Media_Out"},
        {"port": "50000-65535", "protocol": "UDP", "dir": "in", "desc": "Discord_Media_In"},
        {"port": "443", "protocol": "TCP", "dir": "out", "desc": "Discord_Gateway_Out"},
    ],
    "Loopback": [
        {"port": "any", "protocol": "ANY", "dir": "in", "desc": "Loopback_Local_In", "remote_ip": "127.0.0.1,::1"},
        {"port": "any", "protocol": "ANY", "dir": "out", "desc": "Loopback_Local_Out", "remote_ip": "127.0.0.1,::1"},
    ],
    "NTP": [
        {"port": "123", "protocol": "UDP", "dir": "out", "desc": "NTP_Time_Out"},
    ],
    "UPnP": [
        {"port": "1900", "protocol": "UDP", "dir": "in", "desc": "UPnP_In"},
        {"port": "1900", "protocol": "UDP", "dir": "out", "desc": "UPnP_Out"},
        {"port": "2869", "protocol": "TCP", "dir": "in", "desc": "UPnP_HTTP_In"},
        {"port": "2869", "protocol": "TCP", "dir": "out", "desc": "UPnP_HTTP_Out"},
    ]
}


def _parse_port_spec(p: Any, default_dir: str = "in") -> Optional[Tuple[str, str, str]]:
    """Returns (port_str, protocol, direction) or None from dict, str, or int port spec."""
    if isinstance(p, dict):
        port_num = str(p.get("port", "")).strip()
        proto = str(p.get("protocol", "TCP")).strip().upper()
        dir_val = str(p.get("direction", p.get("dir", default_dir))).strip().lower()
        if dir_val not in ("in", "out"):
            dir_val = default_dir
    elif isinstance(p, (str, int)):
        p_str = str(p).strip()
        if "/" in p_str:
            parts = [seg.strip() for seg in p_str.split("/")]
            port_num = parts[0]
            proto = parts[1].upper() if len(parts) >= 2 and parts[1] else "TCP"
            if len(parts) >= 3 and parts[2].lower() in ("in", "out"):
                dir_val = parts[2].lower()
            else:
                dir_val = default_dir
        else:
            port_num = p_str
            proto = "TCP"
            dir_val = default_dir
    else:
        return None

    if not port_num:
        return None
    return port_num, proto, dir_val


class _FirewallComExecutor:
    """
    Serializes Windows Firewall COM (HNetCfg.FwPolicy2) and OS rule mutations onto a
    single dedicated COM worker thread so caller threads (including Qt's GUI STA thread
    and raw-socket packet probe threads) never thrash CoInitialize/CoUninitialize or
    stampede svchost.exe_mpssvc over RPCRT4.dll concurrently.
    """

    RPC_E_CHANGED_MODE = -2147417850  # 0x80010106

    def __init__(self):
        import queue
        self._queue: "queue.Queue[Optional[Tuple[Callable[[], Any], Any]]]" = queue.Queue()
        self._start_lock = threading.Lock()
        self._worker: Optional[threading.Thread] = None
        self._worker_ident: Optional[int] = None

    def is_worker_thread(self) -> bool:
        wid = self._worker_ident
        return wid is not None and threading.get_ident() == wid

    def _ensure_worker(self) -> None:
        with self._start_lock:
            if self._worker is not None and self._worker.is_alive():
                return
            t = threading.Thread(target=self._worker_loop, daemon=True, name="vitorius-fw-com")
            self._worker = t
            t.start()

    def _worker_loop(self) -> None:
        self._worker_ident = threading.get_ident()
        com_initialized = False
        try:
            try:
                import pythoncom
                co_init_ex = getattr(pythoncom, "CoInitializeEx", None)
                if callable(co_init_ex):
                    co_init_ex(getattr(pythoncom, "COINIT_MULTITHREADED", 0))
                else:
                    pythoncom.CoInitialize()
                com_initialized = True
            except Exception as exc:
                hr = getattr(exc, "hresult", None)
                if hr is None and getattr(exc, "args", None):
                    hr = exc.args[0]
                if hr == self.RPC_E_CHANGED_MODE:
                    com_initialized = False
                else:
                    logger.debug(f"FW COM worker init notice: {exc}")

            while True:
                item = self._queue.get()
                if item is None:
                    break
                fn, fut = item
                try:
                    res = fn()
                    if not fut.done():
                        fut.set_result(res)
                except BaseException as exc:
                    if not fut.done():
                        fut.set_exception(exc)
        finally:
            self._worker_ident = None
            if com_initialized:
                try:
                    import pythoncom
                    pythoncom.CoUninitialize()
                except Exception:
                    pass

    def run(self, fn: Callable[[], Any], timeout: Optional[float] = 45.0) -> Any:
        if self.is_worker_thread():
            return fn()
        from concurrent.futures import Future
        self._ensure_worker()
        fut: Future = Future()
        self._queue.put((fn, fut))
        return fut.result(timeout=timeout)


_FW_COM_EXECUTOR = _FirewallComExecutor()


class WindowsFirewallCore:
    """Core firewall interface wrapping Windows Advanced Firewall."""

    def __init__(self, disabled_rules: Optional[Set[str]] = None, defer_os_sync: bool = False):
        self._lock = threading.RLock()
        self._rules_refresh_cv = threading.Condition(self._lock)
        self._rules_refresh_inflight: Dict[bool, bool] = {False: False, True: False}
        self._panic_op_lock = threading.RLock()
        self._profile_apply_lock = threading.RLock()
        self._cache: Dict[str, Any] = {}
        self._cache_time: Dict[str, float] = {}
        self._cache_epoch: int = 0
        self._com_backoff_until: float = 0.0
        self._fast_blocked_ips: Set[str] = set()
        self._fast_unblocked_ips: Set[str] = set()
        self._fast_blocked_loaded: bool = False
        self._stale_fast_blocked_ips: Set[str] = set()
        self._stale_fast_unblocked_ips: Set[str] = set()
        self._stale_rule_index: Optional[Dict[str, Any]] = None
        self._stale_rules: Dict[bool, List[Dict[str, Any]]] = {}
        self._panic_active: bool = False
        self._running_in_service: bool = False
        self._active_profile: str = "Private"
        self._active_profile_rules: List[str] = []
        self._last_logging_level: Optional[str] = None

        # Novel Pillar 2 Engines: LineageGuard™ & BeaconEntropyShaper™
        self.lineage_guard = LineageGuardEngine(firewall_block_cb=self.block_ip)
        self.beacon_shaper = BeaconEntropyShaper(tarpit_callback=self._tarpit_c2_endpoint)
        self.honeypot_mgr: Optional[Any] = None
        self.connection_monitor: Optional[Any] = None
        self.ip_history = get_ip_history_store()

        if not defer_os_sync:
            self.ensure_loopback_and_dev_rules(disabled_rules=disabled_rules)
            self._check_firewall_status()

    def _run_fw_serialized(self, fn: Callable[[], Any], timeout: Optional[float] = 45.0) -> Any:
        """Runs a firewall OS/COM transaction strictly serialized on the dedicated COM worker."""
        return _FW_COM_EXECUTOR.run(fn, timeout=timeout)

    def _with_fw_policy(self, callback):
        """Runs callback(policy, rules_col) on the serialized COM worker thread, returning None on error."""
        if self._is_com_temporarily_blocked():
            return None

        def _exec_on_com_thread():
            if self._is_com_temporarily_blocked():
                return None
            policy = None
            rules_col = None
            try:
                import win32com.client
                policy = win32com.client.Dispatch("HNetCfg.FwPolicy2")
                rules_col = policy.Rules
                return callback(policy, rules_col)
            except Exception as exc:
                self._handle_com_error(exc)
                logger.debug(f"COM HNetCfg.FwPolicy2 operation notice: {exc}")
                return None
            finally:
                rules_col = None
                policy = None

        try:
            return self._run_fw_serialized(_exec_on_com_thread, timeout=45.0)
        except Exception as exc:
            self._handle_com_error(exc)
            logger.debug(f"COM serialized execution notice: {exc}")
            return None

    def _com_delete_rules_batch(self, rule_names: Iterable[str]) -> int:
        """Deletes all Windows Firewall rules matching any name in rule_names in a SINGLE COM enumeration."""
        targets = {str(n) for n in rule_names if n}
        if not targets:
            return 0

        def _op(_policy, rules_col):
            counts: Dict[str, int] = {}
            for r in rules_col:
                try:
                    nm = str(getattr(r, "Name", "") or "")
                    if nm in targets:
                        counts[nm] = counts.get(nm, 0) + 1
                except Exception:
                    continue
            removed_cnt = 0
            for nm, cnt in counts.items():
                removed_ok = False
                for _ in range(cnt):
                    try:
                        rules_col.Remove(nm)
                        removed_ok = True
                    except Exception:
                        break
                if removed_ok:
                    removed_cnt += 1
            return removed_cnt

        res = self._with_fw_policy(_op)
        return int(res) if isinstance(res, int) else 0

    def _com_delete_rule(self, rule_name: str) -> bool:
        """Deletes all Windows Firewall rules matching rule_name via COM. Returns True if at least one was removed."""
        return self._com_delete_rules_batch((rule_name,)) > 0

    def _com_update_rule_remote_ip(self, rule_name: str, remote_spec: str) -> bool:
        """Updates RemoteAddresses on existing firewall rule(s) via COM."""
        def _op(_policy, rules_col):
            updated = False
            for r in rules_col:
                try:
                    if str(getattr(r, "Name", "") or "") == rule_name:
                        r.RemoteAddresses = remote_spec
                        updated = True
                except Exception:
                    continue
            return updated

        return bool(self._with_fw_policy(_op))

    def _capture_monitor_history_for_ip(self, clean_target: str) -> List[Dict[str, Any]]:
        """Captures matching live connections & recent inbound events from connection_monitor before blocking drops sockets."""
        mon = getattr(self, "connection_monitor", None)
        if mon is None or not clean_target:
            return []
        try:
            target_net = ipaddress.ip_network(clean_target, strict=False)
        except ValueError:
            return []

        def _matches(raw_ip: str) -> bool:
            norm = _normalize_ip_or_cidr(str(raw_ip or ""))
            if not norm or "/" in norm:
                return norm == clean_target
            try:
                addr = ipaddress.ip_address(norm)
                return addr.version == target_net.version and addr in target_net
            except ValueError:
                return False

        captured: List[Dict[str, Any]] = []
        try:
            if hasattr(mon, "get_connections"):
                for conn in mon.get_connections() or []:
                    r_ip = getattr(conn, "remote_ip", "")
                    if not r_ip or not _matches(r_ip):
                        continue
                    captured.append({
                        "ip": r_ip,
                        "direction": getattr(conn, "direction", "OUTBOUND"),
                        "protocol": getattr(conn, "protocol", "TCP"),
                        "local_port": getattr(conn, "local_port", 0),
                        "remote_port": getattr(conn, "remote_port", 0),
                        "program": getattr(conn, "program", "System"),
                        "pid": getattr(conn, "pid", 0),
                        "state": getattr(conn, "state", ""),
                        "source": "socket",
                    })
        except Exception:
            pass
        try:
            if hasattr(mon, "get_recent_inbound"):
                for rev in mon.get_recent_inbound(max_age_sec=600.0) or []:
                    s_ip = rev.get("source_ip", "")
                    if not s_ip or not _matches(s_ip):
                        continue
                    captured.append({
                        "ip": s_ip,
                        "direction": "INBOUND",
                        "protocol": rev.get("protocol", "TCP"),
                        "local_port": rev.get("local_port", 0),
                        "remote_port": rev.get("source_port", 0),
                        "program": rev.get("program", "System"),
                        "pid": rev.get("pid", 0),
                        "state": rev.get("state", "INBOUND"),
                        "source": rev.get("source", "inbound"),
                    })
        except Exception:
            pass
        return captured

    def _sync_ip_unblocked_state(self, clean_ip: str) -> None:
        """Clears tarpit flags, monitor drop alerts, and updates persistent history after an IP unblock."""
        if not clean_ip:
            return
        try:
            shaper = getattr(self, "beacon_shaper", None)
            if shaper is not None:
                try:
                    target_net = ipaddress.ip_network(clean_ip, strict=False)
                except ValueError:
                    target_net = None
                lock = getattr(shaper, "_lock", None)
                targets_map = getattr(shaper, "_targets", None)
                if targets_map is not None:
                    def _clear_targets():
                        for ep in list(targets_map.values()):
                            rh = str(getattr(ep, "remote_host", "") or "").rsplit(":", 1)[0].strip("[]")
                            norm_rh = _normalize_ip_or_cidr(rh)
                            matched = norm_rh == clean_ip
                            if not matched and target_net is not None and norm_rh and "/" not in norm_rh:
                                try:
                                    addr = ipaddress.ip_address(norm_rh)
                                    matched = addr.version == target_net.version and addr in target_net
                                except ValueError:
                                    matched = False
                            if matched:
                                ep.is_tarpitted = False
                                ep.is_beacon_confirmed = False
                    if lock is not None:
                        with lock:
                            _clear_targets()
                    else:
                        _clear_targets()
        except Exception:
            pass

        try:
            self.ip_history.mark_ip_unblocked(clean_ip)
        except Exception:
            pass
        try:
            from backend.enterprise_audit import get_enterprise_audit
            get_enterprise_audit(fw_core=self).mark_ip_blocked(clean_ip, False)
        except Exception:
            pass

        try:
            mon = getattr(self, "connection_monitor", None)
            if mon is not None and hasattr(mon, "clear_ip_drop_state"):
                mon.clear_ip_drop_state(clean_ip)
        except Exception:
            pass

    def _extract_rule_ip_targets(self, rule_name: str) -> List[str]:
        """Extracts normalized IP/CIDR tokens referenced by a rule name before it is deleted or disabled."""
        targets: List[str] = []
        seen: Set[str] = set()
        for r in self.list_vitorius_rules():
            if str(r.get("name", "") or "") != rule_name:
                continue
            if str(r.get("action", "") or "").lower() != "block":
                continue
            rip_spec = str(r.get("remote_ip", "") or "")
            for tok in rip_spec.split(","):
                norm = _fast_normalize_com_token(tok.strip())
                if norm and norm.lower() not in ("any", "*") and norm not in seen:
                    seen.add(norm)
                    targets.append(norm)
        for pfx in (f"{RULE_PREFIX}Block_IP_", "VFW_Block_IP_"):
            if rule_name.startswith(pfx):
                raw_mid = rule_name[len(pfx):]
                for sfx in ("_IN", "_OUT"):
                    if raw_mid.endswith(sfx):
                        raw_mid = raw_mid[:-len(sfx)]
                        break
                cand = raw_mid
                if "_" in cand:
                    parts = cand.rsplit("_", 1)
                    if parts[1].isdigit() and 0 <= int(parts[1]) <= 128:
                        cand = f"{parts[0]}/{parts[1]}"
                norm = _normalize_ip_or_cidr(cand)
                if not norm and ":" not in raw_mid:
                    norm = _normalize_ip_or_cidr(cand.replace("_", ":"))
                    if not norm:
                        norm = _normalize_ip_or_cidr(raw_mid.replace("_", ":"))
                if norm and norm not in seen:
                    seen.add(norm)
                    targets.append(norm)
        return targets

    def _rule_exists(self, rule_name: str) -> bool:
        """Checks whether a Windows Firewall rule with the given exact name already exists."""
        try:
            res = _run_cmd(['netsh', 'advfirewall', 'firewall', 'show', 'rule', f'name={rule_name}'])
            return res.returncode == 0 and rule_name in (res.stdout or "")
        except Exception:
            return False

    def ensure_loopback_and_dev_rules(self, disabled_rules: Optional[Set[str]] = None):
        """
        Ensures loopback (127.0.0.1 / ::1) is explicitly whitelisted in both inbound
        and outbound directions without duplicating rules or overriding user-disabled rules.
        """
        disabled_set = set(disabled_rules or ())
        try:
            existing_rules: Dict[str, Dict[str, Any]] = {}
            try:
                for r in self.list_all_rules(vitorius_only=True):
                    r_n = str(r.get("name", "") or "")
                    if r_n in (f"{RULE_PREFIX}Loopback_In", f"{RULE_PREFIX}Loopback_Out"):
                        existing_rules[r_n] = r
            except Exception:
                existing_rules = {}

            for r_name, direction in (
                (f"{RULE_PREFIX}Loopback_In", "in"),
                (f"{RULE_PREFIX}Loopback_Out", "out"),
            ):
                want_enabled = r_name not in disabled_set
                cached_r = existing_rules.get(r_name)
                if cached_r is not None:
                    if bool(cached_r.get("enabled", True)) != want_enabled:
                        self.toggle_rule_enabled(r_name, want_enabled)
                    continue

                def _ensure_single(rn=r_name, dir_s=direction, en_want=want_enabled):
                    if self._rule_exists(rn):
                        if not en_want:
                            self.toggle_rule_enabled(rn, False)
                        return
                    enable_val = "yes" if en_want else "no"
                    _run_cmd([
                        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                        f'name={rn}', f'dir={dir_s}', 'action=allow',
                        'remoteip=127.0.0.1,::1', 'profile=any', f'enable={enable_val}'
                    ])

                self._run_fw_serialized(_ensure_single)
            logger.info("Loopback communication rules verified (127.0.0.1 / ::1).")
        except Exception as e:
            logger.debug(f"Loopback rules verification notice: {e}")

    def set_active_profile_context(self, profile_name: str):
        """Updates the active security profile hint used by autonomous safeguards."""
        with self._lock:
            if profile_name:
                self._active_profile = str(profile_name)
                from backend.network_safeguards import set_global_active_profile
                set_global_active_profile(self._active_profile)

    def _tarpit_c2_endpoint(
        self,
        remote_ip: str,
        remote_port: int,
        process_name: str = "",
        exe_path: str = "",
        pid: int = 0,
    ) -> bool:
        """Tarpits suspected C2 endpoints with safety safeguards for gaming, DNS, signed binaries, and tools."""
        try:
            if hasattr(self, "beacon_shaper") and not self.beacon_shaper.is_auto_block_enabled():
                logger.info(
                    f"[Phantom Tarpit] Alert-only mode active for {remote_ip}:{remote_port} ({process_name}); skipping auto-ban."
                )
                return False

            from backend.network_safeguards import is_gaming_profile_active, is_protected_gaming_ip
            if is_protected_ip(remote_ip) or is_protected_gaming_ip(remote_ip):
                logger.debug(f"Skipping tarpit on protected/critical IP {remote_ip}")
                return False

            p_lower = (process_name or "").lower()
            is_untrusted_loc = bool(exe_path and is_path_in_untrusted_staging_dir(exe_path))
            if (not is_untrusted_loc and p_lower in PROTECTED_DEV_PROCESSES and exe_path) or is_gaming_or_anticheat_process(p_lower, exe_path):
                logger.info(f"Skipping tarpit for protected/gaming process: {p_lower}")
                return False

            if exe_path and is_trusted_signed_binary_cached(exe_path):
                logger.info(f"Skipping tarpit for signed trusted binary: {exe_path}")
                return False

            with self._lock:
                active_prof = str(self._active_profile or "")
            if is_gaming_profile_active(active_profile_name=active_prof):
                logger.info(
                    f"[Phantom Tarpit] Alert-only in Gaming posture for {remote_ip}:{remote_port} ({process_name}); skipping auto-ban."
                )
                return False

            # Prefer blocking an untrusted staging binary cleanly by app rather than blackholing shared cloud/CDN IPs
            if exe_path and is_path_in_untrusted_staging_dir(exe_path) and os.path.isfile(exe_path):
                logger.critical(
                    f"🛑 [Phantom Tarpit] Quarantining untrusted C2 beacon executable {exe_path} ({remote_ip}:{remote_port})"
                )
                if self.block_app(process_name or os.path.basename(exe_path), exe_path):
                    return True

            logger.critical(f"🛑 [Phantom Tarpit] Quarantining C2 Beacon destination {remote_ip}:{remote_port} ({process_name})")
            return bool(self.block_ip(remote_ip))
        except Exception as e:
            logger.error(f"Failed to apply tarpit block on {remote_ip}: {e}")
            return False

    def invalidate_cache(self):
        """Invalidate all cached firewall responses."""
        with self._lock:
            self._cache_epoch += 1
            self._cache.clear()
            self._cache_time.clear()
            self._fast_blocked_ips.clear()
            self._fast_unblocked_ips.clear()
            self._fast_blocked_loaded = False
            self._com_backoff_until = 0.0

    def _set_cached_panic_state(self, state: bool):
        """Invalidates derived caches and records the verified panic state atomically."""
        with self._lock:
            self._cache_epoch += 1
            self._cache.clear()
            self._cache_time.clear()
            self._fast_blocked_ips.clear()
            self._fast_unblocked_ips.clear()
            self._fast_blocked_loaded = False
            self._com_backoff_until = 0.0
            self._panic_active = bool(state)
            self._cache['panic_mode'] = bool(state)
            self._cache_time['panic_mode'] = time.time()

    def _is_com_temporarily_blocked(self) -> bool:
        """Returns True if recent COM access-denied errors warrant temporary backoff to netsh."""
        if sys.platform != "win32":
            return True
        with self._lock:
            return time.monotonic() < self._com_backoff_until

    def _handle_com_error(self, exc: Exception) -> None:
        """Records temporary COM backoff on access-denied / unavailable policy errors."""
        msg = str(exc)
        if "-2147024891" in msg or "access is denied" in msg.lower() or "0x80070005" in msg.lower():
            with self._lock:
                self._com_backoff_until = time.monotonic() + 15.0

    @staticmethod
    def _read_com_panic_and_outbound(policy, rules_col) -> Optional[Tuple[bool, bool, bool]]:
        """Reads (rule_exists, panic_policy_blocked, raw_outbound_blocked) on an open FwPolicy2 object."""
        rule_exists = False
        for r_name in PANIC_RULE_NAMES:
            try:
                r_obj = rules_col.Item(r_name)
                if r_obj is not None and bool(r_obj.Enabled):
                    rule_exists = True
                    break
            except Exception:
                continue

        has_essential_out = False
        if not rule_exists:
            try:
                ess_obj = rules_col.Item(f"{RULE_PREFIX}Prof_Essential_DNS_UDP")
                has_essential_out = bool(ess_obj is not None and ess_obj.Enabled)
            except Exception:
                has_essential_out = False

        com_blocked = WindowsFirewallCore._get_com_outbound_blocked(policy)
        if com_blocked is None:
            return None
        pol_blocked = bool(com_blocked) if (not rule_exists and not has_essential_out) else False
        return rule_exists, pol_blocked, bool(com_blocked)

    def _probe_com_fw_state(self, epoch: Optional[int] = None) -> Optional[Tuple[bool, bool, bool]]:
        """
        Queries firewall enabled state, panic state, and outbound default block policy in a
        single HNetCfg.FwPolicy2 COM session and populates the corresponding caches atomically.
        Returns (is_running, is_panic, outbound_blocked) or None if COM is unavailable.
        """
        def _op(policy, rules_col):
            try:
                cur_mask = int(policy.CurrentProfileTypes) or 7
            except Exception:
                cur_mask = 7
            bits = [b for b in (1, 2, 4) if (cur_mask & b)] or [1, 2, 4]

            is_run = any(bool(self._read_com_fw_profile_prop(policy, "FirewallEnabled", b)) for b in bits)
            panic_out = self._read_com_panic_and_outbound(policy, rules_col)
            if panic_out is None:
                return None
            rule_exists, pol_blocked, com_blocked = panic_out

            is_panic = bool(rule_exists or pol_blocked)
            out_blocked = bool(is_panic or com_blocked)
            now = time.time()
            with self._lock:
                if epoch is None or self._cache_epoch == epoch:
                    self._panic_active = is_panic
                    self._cache['is_running'] = bool(is_run)
                    self._cache_time['is_running'] = now
                    self._cache['panic_mode'] = is_panic
                    self._cache_time['panic_mode'] = now
                    self._cache['outbound_blocked'] = out_blocked
                    self._cache_time['outbound_blocked'] = now
            return bool(is_run), is_panic, out_blocked

        return self._with_fw_policy(_op)

    def _is_elevated_or_service(self) -> bool:
        """Returns True if running inside the LocalSystem service or an elevated process."""
        return bool(self._running_in_service or _is_process_elevated())

    @staticmethod
    def _read_com_fw_profile_prop(policy, prop_name: str, profile_bit: int) -> Any:
        """Reads an indexed COM property on HNetCfg.FwPolicy2 via DISPATCH_PROPERTYGET (with callable fallback)."""
        try:
            import pythoncom
            ole = getattr(policy, "_oleobj_", None)
            if ole is not None:
                disp_id = ole.GetIDsOfNames(prop_name)
                return ole.Invoke(disp_id, 0, pythoncom.DISPATCH_PROPERTYGET, True, profile_bit)
        except Exception:
            pass
        return getattr(policy, prop_name)(profile_bit)

    def _check_firewall_status(self) -> bool:
        """Check if Windows Firewall service is running across COM and localized Windows editions."""
        with self._lock:
            epoch = self._cache_epoch
        try:
            com_state = self._probe_com_fw_state(epoch=epoch)
            if com_state is not None:
                return com_state[0]

            res = _run_cmd(['netsh', 'advfirewall', 'show', 'allprofiles', 'state'])
            if res.returncode == 0 and res.stdout:
                # Match "State ON" or localized equivalents (EIN, ACTIVÉ, UKLJUČENO, etc.)
                has_active = bool(re.search(r'\b(ON|EIN|ACTIF|ACTIVADO|ACTIVÉ|UKLJUČENO|UKLJUCENO|1)\b', res.stdout, re.IGNORECASE))
                is_running = has_active or ("State" in res.stdout and "OFF" not in res.stdout)
            else:
                is_running = False
            with self._lock:
                if self._cache_epoch == epoch:
                    self._cache['is_running'] = bool(is_running)
                    self._cache_time['is_running'] = time.time()
            return bool(is_running)
        except Exception as e:
            logger.warning(f"Could not query firewall status: {e}")
            return False

    def is_running(self, force_refresh: bool = False) -> bool:
        now = time.time()
        with self._lock:
            if not force_refresh and 'is_running' in self._cache and (now - self._cache_time.get('is_running', 0)) < 10.0:
                return self._cache['is_running']
        return self._check_firewall_status()

    # ── Panic Mode ──────────────────────────────────────────────────

    @staticmethod
    def _get_com_outbound_blocked(policy) -> Optional[bool]:
        """Reads DefaultOutboundAction for active COM firewall profiles; returns None if unreadable."""
        try:
            cur_mask = int(policy.CurrentProfileTypes)
        except Exception:
            cur_mask = 0
        profile_bits = [b for b in (1, 2, 4) if (cur_mask & b)] if cur_mask else [1, 2, 4]
        if not profile_bits:
            profile_bits = [1, 2, 4]
        blocked_flags: List[bool] = []
        for bit in profile_bits:
            try:
                # NET_FW_ACTION_BLOCK = 0, NET_FW_ACTION_ALLOW = 1
                act = WindowsFirewallCore._read_com_fw_profile_prop(policy, "DefaultOutboundAction", bit)
                blocked_flags.append(int(act) == 0)
            except Exception:
                continue
        if not blocked_flags:
            return None
        return all(blocked_flags)

    def _check_panic_state_com(self) -> Optional[Tuple[bool, bool]]:
        """
        Inspects panic rules and active-profile outbound default policy via HNetCfg.FwPolicy2 COM.
        Returns (rule_exists, policy_blocked) or None if COM is unavailable.
        """
        def _op(policy, rules_col):
            panic_out = self._read_com_panic_and_outbound(policy, rules_col)
            if panic_out is None:
                return None
            return panic_out[0], panic_out[1]

        return self._with_fw_policy(_op)

    def _query_netsh_outbound_policy(self) -> Tuple[Optional[bool], bool]:
        """
        Queries active/all Windows Firewall profiles via netsh once.
        Returns (policy_blocked_or_None, all_Succeeded).
        """
        used_allprofiles = False
        res_pol = _safe_run_cmd(['netsh', 'advfirewall', 'show', 'currentprofile', 'firewallpolicy'])
        if res_pol.returncode != 0:
            used_allprofiles = True
            res_pol = _safe_run_cmd(['netsh', 'advfirewall', 'show', 'allprofiles', 'firewallpolicy'])

        if res_pol.returncode != 0 or not res_pol.stdout:
            return None, False

        out_low = res_pol.stdout.lower()
        if used_allprofiles:
            blocked = ("blockoutbound" in out_low and "allowoutbound" not in out_low)
        else:
            blocked = ("blockoutbound" in out_low)
        return blocked, True

    def _check_panic_state_netsh(self) -> Optional[Tuple[bool, bool]]:
        """
        Inspects all panic rules and current firewall policy via netsh (reusing fresh rule cache).
        Returns (rule_exists, policy_blocked) or None if netsh queries fail entirely.
        """
        rule_exists = False
        essential_out_from_cache: Optional[bool] = None
        now = time.time()
        cached_rules: Optional[List[Dict[str, Any]]] = None
        with self._lock:
            for c_key in ("rules_False", "rules_True"):
                if c_key in self._cache and (now - self._cache_time.get(c_key, 0.0)) < 20.0:
                    cached_rules = self._cache[c_key]
                    break
            epoch = self._cache_epoch

        if cached_rules is not None:
            panic_set = set(PANIC_RULE_NAMES)
            ess_name = f"{RULE_PREFIX}Prof_Essential_DNS_UDP"
            essential_out_from_cache = False
            for r in cached_rules:
                rname = r.get("name", "")
                if rname in panic_set and r.get("enabled", True):
                    rule_exists = True
                    break
                if rname == ess_name and r.get("enabled", True):
                    essential_out_from_cache = True
            raw_pol_blocked, pol_ok = self._query_netsh_outbound_policy()
        else:
            def _chk_rule(rn: str) -> bool:
                res = _safe_run_cmd(['netsh', 'advfirewall', 'firewall', 'show', 'rule', f'name={rn}'])
                return bool(res.returncode == 0 and _is_netsh_rule_output_active(res.stdout or "", rn))

            with ThreadPoolExecutor(max_workers=len(PANIC_RULE_NAMES) + 1) as pool:
                rule_futs = [pool.submit(_chk_rule, r_name) for r_name in PANIC_RULE_NAMES]
                pol_fut = pool.submit(self._query_netsh_outbound_policy)
                rule_exists = any(f.result() for f in rule_futs)
                raw_pol_blocked, pol_ok = pol_fut.result()

        if not pol_ok and not rule_exists:
            return None

        policy_blocked = bool(raw_pol_blocked) if pol_ok else False
        raw_out_blocked = bool(rule_exists or policy_blocked)

        if policy_blocked and not rule_exists:
            if essential_out_from_cache is not None:
                has_essential = essential_out_from_cache
            else:
                has_essential = self._rule_exists(f"{RULE_PREFIX}Prof_Essential_DNS_UDP")
            if has_essential:
                policy_blocked = False

        if pol_ok or rule_exists:
            with self._lock:
                if self._cache_epoch == epoch:
                    self._cache['outbound_blocked'] = bool(rule_exists or raw_out_blocked)
                    self._cache_time['outbound_blocked'] = time.time()

        return rule_exists, policy_blocked

    def _remove_panic_rules_com(self) -> bool:
        """Removes all panic block rules (including duplicates) via HNetCfg.FwPolicy2 COM."""
        if sys.platform != "win32":
            return False
        panic_names = set(PANIC_RULE_NAMES)

        def _op(_policy, rules_col):
            to_remove: List[str] = []
            for r in rules_col:
                try:
                    name = str(r.Name or "")
                    if name in panic_names:
                        to_remove.append(name)
                except Exception:
                    continue
            for name in to_remove:
                rules_col.Remove(name)
            for r in rules_col:
                try:
                    if str(r.Name or "") in panic_names:
                        return False
                except Exception:
                    continue
            return True

        res = self._with_fw_policy(_op)
        return bool(res)

    def _restore_default_firewall_policy_netsh(self) -> bool:
        """Restores BlockInbound,AllowOutbound across profiles, falling back per-profile if needed."""
        res_all = _safe_run_cmd([
            'netsh', 'advfirewall', 'set', 'allprofiles', 'firewallpolicy', 'blockinbound,allowoutbound'
        ])
        if res_all.returncode == 0:
            return True
        ok_any = False
        for prof in ("privateprofile", "publicprofile", "domainprofile"):
            res_p = _safe_run_cmd([
                'netsh', 'advfirewall', 'set', prof, 'firewallpolicy', 'blockinbound,allowoutbound'
            ])
            if res_p.returncode == 0:
                ok_any = True
        return ok_any

    def _attempt_enable_panic_direct(self):
        """Applies panic block policy and rules directly in the current process context."""
        res_pol = _safe_run_cmd([
            'netsh', 'advfirewall', 'set', 'allprofiles', 'firewallpolicy', 'blockinbound,blockoutbound'
        ])
        if res_pol.returncode != 0:
            for prof in ("privateprofile", "publicprofile", "domainprofile"):
                _safe_run_cmd([
                    'netsh', 'advfirewall', 'set', prof, 'firewallpolicy', 'blockinbound,blockoutbound'
                ])
        for r_name in (f"{RULE_PREFIX}PANIC_IN", f"{RULE_PREFIX}PANIC_OUT"):
            _safe_run_cmd([
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={r_name}'
            ])
        _safe_run_cmd([
            'netsh', 'advfirewall', 'firewall', 'add', 'rule',
            f'name={RULE_PREFIX}PANIC_IN', 'dir=in', 'action=block', 'profile=any'
        ])
        _safe_run_cmd([
            'netsh', 'advfirewall', 'firewall', 'add', 'rule',
            f'name={RULE_PREFIX}PANIC_OUT', 'dir=out', 'action=block', 'profile=any'
        ])

    def _attempt_lift_panic_direct(self, force_netsh: bool = False):
        """Removes all panic rules and restores outbound traffic directly in the current process context."""
        com_removed = False if force_netsh else self._remove_panic_rules_com()
        if not com_removed or force_netsh:
            for r_name in PANIC_RULE_NAMES:
                _safe_run_cmd([
                    'netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={r_name}'
                ])
        self._restore_default_firewall_policy_netsh()

    def get_panic_mode(self, force_refresh: bool = False) -> bool:
        now = time.time()
        with self._lock:
            if not force_refresh and 'panic_mode' in self._cache and (now - self._cache_time.get('panic_mode', 0)) < 6.0:
                return self._cache['panic_mode']
            epoch = self._cache_epoch

        try:
            state_pair = self._check_panic_state_com()
            if state_pair is None:
                state_pair = self._check_panic_state_netsh()
            if state_pair is None:
                with self._lock:
                    if self._cache_epoch == epoch:
                        self._cache['panic_mode'] = self._panic_active
                        self._cache_time['panic_mode'] = time.time()
                        self._cache.setdefault('outbound_blocked', self._panic_active)
                        self._cache_time.setdefault('outbound_blocked', time.time())
                return self._panic_active

            rule_exists, policy_blocked = state_pair
            is_panic = bool(rule_exists or policy_blocked)
            with self._lock:
                self._panic_active = is_panic
                if self._cache_epoch == epoch:
                    self._cache['panic_mode'] = is_panic
                    self._cache_time['panic_mode'] = time.time()
            return is_panic
        except Exception:
            return self._panic_active

    def set_panic_mode(self, enabled: bool) -> bool:
        """Enable or disable emergency Panic Lockdown mode on Windows 11."""
        enabled = bool(enabled)
        with self._panic_op_lock:
            try:
                if enabled:
                    self._attempt_enable_panic_direct()
                    current_state = self.get_panic_mode(force_refresh=True)

                    if not current_state:
                        if not self._is_elevated_or_service():
                            ipc_resp = _send_service_ipc({"action": "SET_PANIC", "enable": True})
                            if ipc_resp and ipc_resp.get("status") == "ok":
                                current_state = self.get_panic_mode(force_refresh=True)
                            if not current_state:
                                elev_cmd = (
                                    f'netsh advfirewall firewall delete rule name={RULE_PREFIX}PANIC_IN & '
                                    f'netsh advfirewall firewall delete rule name={RULE_PREFIX}PANIC_OUT & '
                                    f'netsh advfirewall firewall add rule name={RULE_PREFIX}PANIC_IN dir=in action=block profile=any & '
                                    f'netsh advfirewall firewall add rule name={RULE_PREFIX}PANIC_OUT dir=out action=block profile=any & '
                                    f'netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound'
                                )
                                _run_cmd_elevated(elev_cmd)
                                current_state = self.get_panic_mode(force_refresh=True)
                        else:
                            time.sleep(0.15)
                            self._attempt_enable_panic_direct()
                            current_state = self.get_panic_mode(force_refresh=True)

                    self._set_cached_panic_state(current_state)
                    if not current_state:
                        logger.error("Failed to enable Windows Panic Lockdown: Administrator privileges required.")
                        return False

                    logger.critical("PANIC LOCKDOWN ACTIVATED on Windows 11 — ALL NETWORK TRAFFIC SEVERED.")
                    return True
                else:
                    self._attempt_lift_panic_direct()
                    current_state = self.get_panic_mode(force_refresh=True)

                    if current_state:
                        if not self._is_elevated_or_service():
                            ipc_resp = _send_service_ipc({"action": "SET_PANIC", "enable": False})
                            if ipc_resp and ipc_resp.get("status") == "ok":
                                current_state = self.get_panic_mode(force_refresh=True)
                            if current_state:
                                elev_cmd = (
                                    f'netsh advfirewall firewall delete rule name={RULE_PREFIX}PANIC_IN & '
                                    f'netsh advfirewall firewall delete rule name={RULE_PREFIX}PANIC_OUT & '
                                    f'netsh advfirewall firewall delete rule name=VFW_PANIC_IN & '
                                    f'netsh advfirewall firewall delete rule name=VFW_PANIC_OUT & '
                                    f'netsh advfirewall set allprofiles firewallpolicy blockinbound,allowoutbound & '
                                    f'netsh advfirewall set domainprofile firewallpolicy blockinbound,allowoutbound & '
                                    f'netsh advfirewall set privateprofile firewallpolicy blockinbound,allowoutbound & '
                                    f'netsh advfirewall set publicprofile firewallpolicy blockinbound,allowoutbound'
                                )
                                _run_cmd_elevated(elev_cmd)
                                current_state = self.get_panic_mode(force_refresh=True)
                        else:
                            time.sleep(0.15)
                            self._attempt_lift_panic_direct(force_netsh=True)
                            current_state = self.get_panic_mode(force_refresh=True)

                    self._set_cached_panic_state(current_state)
                    if current_state:
                        logger.error(
                            "Failed to lift Windows Panic Lockdown: panic rules or outbound block remain active."
                        )
                        return False

                    logger.info("Panic lockdown lifted on Windows 11 — Network traffic restored.")
                    return True
            except Exception as e:
                logger.error(f"Failed to set panic mode ({enabled}): {e}")
                return False

    def enable_panic_mode(self) -> bool:
        return self.set_panic_mode(True)

    def disable_panic_mode(self) -> bool:
        return self.set_panic_mode(False)

    # ── Rules Management ────────────────────────────────────────────

    def _exec_fw_ipc(self, payload: dict) -> bool:
        """Executes a fallback command via the elevated background service named pipe."""
        ipc_resp = _send_service_ipc(payload)
        if ipc_resp and ipc_resp.get("status") == "ok":
            self.invalidate_cache()
            return True
        return False

    @staticmethod
    def _validate_port_rule_args(
        port: str,
        protocol: str,
        action: str,
        direction: str,
        rule_name: str,
    ) -> Optional[Tuple[str, str, str, str, str]]:
        p_str = str(port or "").strip()
        if p_str.lower() != "any" and not re.fullmatch(r"\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*", p_str):
            return None
        proto_u = str(protocol or "TCP").strip().upper()
        if proto_u not in {"TCP", "UDP", "ANY", "ICMPV4", "ICMPV6"}:
            return None
        act_l = str(action or "allow").strip().lower()
        if act_l not in {"allow", "block"}:
            return None
        dir_l = str(direction or "in").strip().lower()
        if dir_l not in {"in", "out"}:
            return None
        rn = str(rule_name or "").strip()
        if not _safe_netsh_rule_token(rn):
            return None
        return p_str, proto_u, act_l, dir_l, rn

    def add_port_rule(
        self,
        port: str,
        protocol: str = "TCP",
        action: str = "allow",
        direction: str = "in",
        rule_name: Optional[str] = None,
    ) -> bool:
        """Add port rule (e.g. 80, 443, 27015-27030) with optional explicit rule name."""
        raw_name = rule_name or f"{RULE_PREFIX}Port_{port}_{protocol.upper()}_{direction.upper()}"
        validated = self._validate_port_rule_args(port, protocol, action, direction, raw_name)
        if validated is None:
            logger.warning(f"Rejected invalid port rule parameters: port={port!r} proto={protocol!r} action={action!r} dir={direction!r}")
            return False
        p_str, proto_u, act_l, dir_l, rule_name = validated
        try:
            def _apply_port_rule():
                _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}'])
                cmd = [
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={rule_name}',
                    f'dir={dir_l}',
                    f'action={act_l}',
                    f'protocol={proto_u}',
                    'profile=any'
                ]
                if p_str.lower() != "any" and proto_u in ("TCP", "UDP"):
                    port_key = "localport" if dir_l == "in" else "remoteport"
                    cmd.insert(-1, f'{port_key}={p_str}')
                return _run_cmd(cmd)

            res = self._run_fw_serialized(_apply_port_rule)
            self.invalidate_cache()
            if res.returncode == 0:
                return True
            return self._exec_fw_ipc({
                "action": "ADD_PORT_RULE",
                "port": p_str,
                "protocol": proto_u,
                "fw_action": act_l,
                "direction": dir_l,
                "rule_name": rule_name,
            })
        except Exception as e:
            logger.error(f"Failed to add port rule: {e}")
            return False

    def remove_port_rule(
        self,
        port: str,
        protocol: str = "TCP",
        direction: str = "in",
        rule_name: Optional[str] = None,
    ) -> bool:
        rule_name = rule_name or f"{RULE_PREFIX}Port_{port}_{protocol.upper()}_{direction.upper()}"
        try:
            res = _run_cmd([
                'netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}'
            ])
            self.invalidate_cache()
            if res.returncode == 0:
                return True
            if self._rule_exists(rule_name):
                return self._exec_fw_ipc({
                    "action": "REMOVE_PORT_RULE",
                    "port": str(port),
                    "protocol": protocol.upper(),
                    "direction": direction.lower(),
                    "rule_name": rule_name,
                }) and not self._rule_exists(rule_name)
            return True
        except Exception as e:
            logger.error(f"Failed to remove port rule: {e}")
            return False

    def block_port(self, port: str, protocol: str = "TCP", direction: str = "in") -> bool:
        """Adds a high-priority block rule for a port or port range."""
        return self.add_port_rule(port, protocol=protocol, action="block", direction=direction)

    def toggle_rule_enabled(self, rule_name: str, enabled: bool) -> bool:
        """Enables or disables an existing Windows Firewall rule by name, skipping redundant OS writes."""
        affected_ips = [] if enabled else self._extract_rule_ip_targets(rule_name)
        target_state = bool(enabled)
        try:
            # 1. Try serialized locale-independent COM API first
            if sys.platform == "win32":
                def _op(_policy, rules_col):
                    matches = []
                    for r in rules_col:
                        try:
                            if str(r.Name or "") == rule_name:
                                matches.append(r)
                        except Exception:
                            continue
                    if not matches:
                        return None
                    changed = False
                    failed = False
                    for r in matches:
                        try:
                            if bool(getattr(r, "Enabled", not target_state)) != target_state:
                                r.Enabled = target_state
                                changed = True
                        except Exception:
                            failed = True
                            continue
                    if failed and not changed:
                        return None
                    return changed

                com_res = self._with_fw_policy(_op)
                if com_res is not None:
                    if com_res:
                        self.invalidate_cache()
                        for ip_t in affected_ips:
                            if not self.is_ip_blocked(ip_t):
                                self._sync_ip_unblocked_state(ip_t)
                    return True

            # 2. Try serialized netsh CLI
            val = "yes" if enabled else "no"
            def _netsh_toggle():
                return _run_cmd([
                    'netsh', 'advfirewall', 'firewall', 'set', 'rule',
                    f'name={rule_name}', 'new', f'enable={val}'
                ])

            res = self._run_fw_serialized(_netsh_toggle)
            if res.returncode == 0:
                self.invalidate_cache()
                for ip_t in affected_ips:
                    if not self.is_ip_blocked(ip_t):
                        self._sync_ip_unblocked_state(ip_t)
                return True

            # 3. Fallback to LocalSystem Background Service IPC if running unelevated
            if self._exec_fw_ipc({
                "action": "TOGGLE_RULE",
                "rule_name": rule_name,
                "enabled": bool(enabled)
            }):
                for ip_t in affected_ips:
                    if not self.is_ip_blocked(ip_t):
                        self._sync_ip_unblocked_state(ip_t)
                return True

            # 4. Fallback to elevated UAC netsh if service isn't running
            if not self._is_elevated_or_service() and _safe_netsh_rule_token(rule_name):
                if _run_cmd_elevated(f'netsh advfirewall firewall set rule name="{rule_name}" new enable={val}'):
                    self.invalidate_cache()
                    for ip_t in affected_ips:
                        if not self.is_ip_blocked(ip_t):
                            self._sync_ip_unblocked_state(ip_t)
                    return True
            return False
        except Exception as e:
            logger.error(f"Failed to toggle rule {rule_name}: {e}")
            return False

    def _get_rule_index(self) -> Dict[str, Any]:
        """
        Builds and caches an epoch-versioned lookup index over active Vitorius rules:
        O(1)/O(log N) IP/CIDR block matching, blocked geo summary, blocked apps, and port rules.
        """
        with self._lock:
            cached = self._cache.get("rule_index")
            if cached is not None:
                return cached
            epoch = self._cache_epoch

        rules = self.list_vitorius_rules()
        geo_prefix = f"{RULE_PREFIX}Block_Geo_"
        ip_prefix = f"{RULE_PREFIX}Block_IP_"
        tel_prefix = f"{RULE_PREFIX}Block_Tel_"
        app_prefix = f"{RULE_PREFIX}App_"
        icmp_prefix = f"{RULE_PREFIX}Block_ICMP"
        port_prefixes = (
            f"{RULE_PREFIX}Port_",
            f"{RULE_PREFIX}Prof_Port_",
            f"{RULE_PREFIX}Prof_BlockPort_",
            f"{RULE_PREFIX}Svc_",
        )

        block_ip_names: Set[str] = set()
        explicit_single_ips: List[str] = []
        explicit_cidr_ips: List[str] = []
        explicit_blocked_seen: Set[str] = set()
        seen_remote_specs: Set[str] = set()
        v4_exact: Set[int] = set()
        v4_raw_ivs: List[Tuple[int, int]] = []
        v6_exact: Set[int] = set()
        v6_raw_ivs: List[Tuple[int, int]] = []
        blocked_geos: Dict[str, Dict[str, Any]] = {}
        blocked_app_paths: Set[str] = set()
        blocked_app_names: Set[str] = set()
        icmp_blocked = False
        port_rules: List[Dict[str, Any]] = []

        for r in rules:
            if not r.get("enabled", True):
                continue
            rname = str(r.get("name", "") or "")
            action = r.get("action")

            if rname.startswith(icmp_prefix):
                if action == "block":
                    icmp_blocked = True
                continue

            if action == "block" and rname.startswith(geo_prefix):
                rest = rname[len(geo_prefix):]
                cc = rest.split("_", 1)[0].strip().upper()
                rip_spec = str(r.get("remote_ip", "") or "").strip()
                has_remote = bool(rip_spec and rip_spec.lower() not in ("any", "*"))
                toks = [p.strip() for p in rip_spec.split(",") if p.strip()] if has_remote else []
                if len(cc) == 2 and cc.isalpha():
                    entry = blocked_geos.setdefault(cc, {"blocked": True, "rule_count": 0, "cidr_count": 0})
                    entry["rule_count"] += 1
                    entry["cidr_count"] += len(toks)
                if not has_remote or rip_spec in seen_remote_specs:
                    continue
                seen_remote_specs.add(rip_spec)
                for tok in toks:
                    parsed = _parse_ip_range_spec(tok)
                    if parsed is not None:
                        ver, start, end = parsed
                        if ver == 4:
                            if start == end:
                                v4_exact.add(start)
                                if len(explicit_single_ips) < 192:
                                    s_ip = _ipv4_int_to_str(start)
                                    if s_ip not in explicit_blocked_seen:
                                        explicit_blocked_seen.add(s_ip)
                                        explicit_single_ips.append(s_ip)
                            else:
                                v4_raw_ivs.append((start, end))
                        else:
                            if start == end:
                                v6_exact.add(start)
                                if len(explicit_single_ips) < 192:
                                    s_ip = str(ipaddress.IPv6Address(start))
                                    if s_ip not in explicit_blocked_seen:
                                        explicit_blocked_seen.add(s_ip)
                                        explicit_single_ips.append(s_ip)
                            else:
                                v6_raw_ivs.append((start, end))
                continue

            if action == "block" and (rname.startswith(ip_prefix) or rname.startswith(tel_prefix) or rname.startswith("VFW_Block_IP_") or (
                str(r.get("remote_ip", "any") or "any").strip().lower() not in ("any", "*", "")
                and str(r.get("program", "any") or "any").strip().lower() in ("any", "*", "")
                and str(r.get("port", "any") or "any").strip().lower() in ("any", "*", "")
            )):
                if rname.startswith(ip_prefix) or rname.startswith(tel_prefix) or rname.startswith("VFW_Block_IP_"):
                    block_ip_names.add(rname)
                rip_spec = str(r.get("remote_ip", "") or "").strip()
                if rip_spec and rip_spec.lower() not in ("any", "*", "localsubnet", "dns", "dhcp", "wins", "defaultgateway"):
                    toks = [t.strip() for t in rip_spec.split(",") if t.strip() and t.strip() != "*"]
                    for tok in toks:
                        norm_tok = _fast_normalize_com_token(tok) or tok
                        if norm_tok and norm_tok not in explicit_blocked_seen:
                            explicit_blocked_seen.add(norm_tok)
                            if "/" not in norm_tok and "-" not in norm_tok:
                                if len(explicit_single_ips) < 256:
                                    explicit_single_ips.append(norm_tok)
                            elif len(explicit_cidr_ips) < 128:
                                explicit_cidr_ips.append(norm_tok)
                    if rip_spec in seen_remote_specs:
                        continue
                    seen_remote_specs.add(rip_spec)
                    for tok in toks:
                        parsed = _parse_ip_range_spec(tok)
                        if parsed is not None:
                            ver, start, end = parsed
                            if ver == 4:
                                if start == end:
                                    v4_exact.add(start)
                                else:
                                    v4_raw_ivs.append((start, end))
                            else:
                                if start == end:
                                    v6_exact.add(start)
                                else:
                                    v6_raw_ivs.append((start, end))
                continue

            if action == "block" and (rname.startswith(app_prefix) or str(r.get("program", "any") or "any").strip().lower() not in ("any", "*", "")):
                prog_p = str(r.get("program", "") or "").strip()
                if prog_p and prog_p.lower() not in ("any", "*"):
                    blocked_app_paths.add(os.path.normcase(os.path.normpath(prog_p)))
                    blocked_app_names.add(os.path.basename(prog_p).lower())
                else:
                    blocked_app_names.add(rname.lower())
                continue

            if rname.startswith(port_prefixes):
                port_rules.append(r)

        v4_starts, v4_ends = _merge_intervals(v4_raw_ivs)
        v6_starts, v6_ends = _merge_intervals(v6_raw_ivs)
        explicit_blocked_ips = (explicit_single_ips + explicit_cidr_ips)[:256]

        index: Dict[str, Any] = {
            "block_ip_names": block_ip_names,
            "explicit_blocked_ips": explicit_blocked_ips,
            "v4_exact": v4_exact,
            "v4_starts": v4_starts,
            "v4_ends": v4_ends,
            "v6_exact": v6_exact,
            "v6_starts": v6_starts,
            "v6_ends": v6_ends,
            "blocked_geos": blocked_geos,
            "blocked_app_paths": blocked_app_paths,
            "blocked_app_names": blocked_app_names,
            "icmp_blocked": icmp_blocked,
            "port_rules": port_rules,
            "vitorius_rules_count": len(rules),
        }
        with self._lock:
            cached_all = self._cache.get("rules_False")
            index["total_rules_count"] = len(cached_all) if cached_all is not None else len(rules)
            self._stale_rule_index = index
            if self._cache_epoch == epoch:
                self._cache["rule_index"] = index
                self._cache_time["rule_index"] = time.time()
        return index

    @staticmethod
    def is_ip_in_rule_index(ip_or_cidr: str, index: Dict[str, Any]) -> bool:
        """Checks whether ip_or_cidr is covered by the pre-built Vitorius rule index in O(1)/O(log N)."""
        clean_ip = _normalize_ip_or_cidr(ip_or_cidr)
        if not clean_ip:
            return False
        safe_name = clean_ip.replace('/', '_').replace(':', '_')
        block_ip_names = index.get("block_ip_names", ())
        if (
            f"{RULE_PREFIX}Block_IP_{safe_name}_IN" in block_ip_names
            or f"{RULE_PREFIX}Block_IP_{safe_name}_OUT" in block_ip_names
        ):
            return True
        parsed = _parse_ip_range_spec(clean_ip)
        if parsed is None:
            return False
        ver, start, end = parsed
        if ver == 4:
            if start == end and start in index["v4_exact"]:
                return True
            return _range_covered_by_intervals(start, end, index["v4_starts"], index["v4_ends"])
        if start == end and start in index["v6_exact"]:
            return True
        return _range_covered_by_intervals(start, end, index["v6_starts"], index["v6_ends"])

    def is_ip_blocked(self, ip_or_cidr: str, allow_stale: bool = False) -> bool:
        """Returns True if an active Vitorius IP/CIDR block rule currently covers ip_or_cidr."""
        clean_ip = _normalize_ip_or_cidr(ip_or_cidr)
        if not clean_ip:
            return False
        with self._lock:
            if clean_ip in self._fast_blocked_ips:
                return True
            if clean_ip in self._fast_unblocked_ips:
                return False
            cached_idx = self._cache.get("rule_index")
            if cached_idx is not None:
                return self.is_ip_in_rule_index(clean_ip, cached_idx)
            if allow_stale:
                if clean_ip in self._stale_fast_blocked_ips:
                    return True
                if clean_ip in self._stale_fast_unblocked_ips:
                    return False
                if self._stale_rule_index is not None:
                    return self.is_ip_in_rule_index(clean_ip, self._stale_rule_index)
                if self._fast_blocked_loaded and not getattr(self, "_stale_has_cidr_or_geo", False):
                    return False
        return self.is_ip_in_rule_index(clean_ip, self._get_rule_index())

    def _find_matching_ip_block_rules(self, clean_ip: str) -> List[Dict[str, str]]:
        """
        Finds all Vitorius IP/Geo/multi-IP firewall block rules covering or overlapping clean_ip.
        Returns a list of {"name": rule_name, "remaining": updated_remote_ip_spec}, where an empty
        remaining string means the whole rule should be removed.
        """
        safe_name = clean_ip.replace('/', '_').replace(':', '_')
        canonical_names = (
            f"{RULE_PREFIX}Block_IP_{safe_name}_IN",
            f"{RULE_PREFIX}Block_IP_{safe_name}_OUT",
            f"VFW_Block_IP_{safe_name}_IN",
            f"VFW_Block_IP_{safe_name}_OUT",
        )
        canonical_set = set(canonical_names)

        by_name: Dict[str, Dict[str, str]] = {}
        seen_in_list: Set[str] = set()

        for r in self.list_vitorius_rules():
            rn = str(r.get("name", "") or "")
            if not rn:
                continue
            seen_in_list.add(rn)
            action = str(r.get("action", "") or "").lower()
            if action != "block":
                continue

            if rn in canonical_set:
                by_name[rn] = {"name": rn, "remaining": ""}
                continue

            if not r.get("enabled", True):
                continue

            prog = str(r.get("program", "any") or "any").strip().lower()
            port = str(r.get("port", "any") or "any").strip().lower()
            is_ip_rule_prefix = rn.startswith(f"{RULE_PREFIX}Block_IP_") or rn.startswith("VFW_Block_IP_")
            if not is_ip_rule_prefix and (prog not in ("any", "*", "") or port not in ("any", "*", "")):
                continue

            rip_spec = str(r.get("remote_ip", "") or "")
            overlapped, remaining = _subtract_target_from_remote_ip(rip_spec, clean_ip)
            if overlapped:
                by_name[rn] = {"name": rn, "remaining": remaining}

        for rn in canonical_names[:2]:
            if rn not in seen_in_list and self._rule_exists(rn):
                by_name[rn] = {"name": rn, "remaining": ""}

        return list(by_name.values())

    def _find_block_ip_rules(self, clean_ip: str) -> List[str]:
        """Finds canonical and normalized-alias block rule names affecting clean_ip."""
        return [entry["name"] for entry in self._find_matching_ip_block_rules(clean_ip)]

    def _apply_ip_rule_removal_or_carve(self, rn: str, remaining: str) -> bool:
        """Deletes rule rn when remaining is empty, or updates remoteip to remaining via serialized netsh/COM."""
        if not remaining:
            res = self._run_fw_serialized(
                lambda: _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rn}'])
            )
            if res.returncode == 0:
                return True
            if self._com_delete_rule(rn):
                return True
            return False

        if len(remaining) <= 1800:
            res = self._run_fw_serialized(
                lambda: _run_cmd([
                    'netsh', 'advfirewall', 'firewall', 'set', 'rule',
                    f'name={rn}', 'new', f'remoteip={remaining}'
                ])
            )
            if res.returncode == 0:
                return True
        if self._com_update_rule_remote_ip(rn, remaining):
            return True
        return False

    def block_ip(self, ip_or_cidr: str, reason: str = "Firewall Block") -> bool:
        """Block an IPv4/IPv6 address or CIDR range in both inbound and outbound directions."""
        clean_ip = _normalize_ip_or_cidr(ip_or_cidr)
        if not clean_ip:
            logger.warning(f"Rejected invalid IP/CIDR for block_ip: {ip_or_cidr!r}")
            return False
        if is_protected_ip(clean_ip):
            logger.warning(f"Prevented block on protected/loopback IP: {clean_ip}")
            return False

        pre_obs = self._capture_monitor_history_for_ip(clean_ip)
        safe_name = clean_ip.replace('/', '_').replace(':', '_')
        in_rule = f"{RULE_PREFIX}Block_IP_{safe_name}_IN"
        out_rule = f"{RULE_PREFIX}Block_IP_{safe_name}_OUT"

        def _record_blocked():
            try:
                self.ip_history.mark_ip_blocked(clean_ip, reason=reason, extra_observations=pre_obs)
            except Exception:
                pass
            try:
                from backend.enterprise_audit import get_enterprise_audit
                get_enterprise_audit(fw_core=self).mark_ip_blocked(clean_ip, True, reason=reason)
            except Exception:
                pass

        def _mark_fast_blocked():
            with self._lock:
                self._fast_blocked_ips.add(clean_ip)
                self._fast_unblocked_ips.discard(clean_ip)
                self._stale_fast_blocked_ips.add(clean_ip)
                self._stale_fast_unblocked_ips.discard(clean_ip)

        try:
            # Prefer serialized COM HNetCfg.FwPolicy2 so we don't spawn 4 netsh processes or produce missing-delete warnings
            com_ok = False
            if sys.platform == "win32" and not self._is_com_temporarily_blocked():
                def _op_block(_policy, rules_col):
                    import win32com.client
                    existing_map: Dict[str, List[Any]] = {}
                    for r in rules_col:
                        try:
                            rn = str(getattr(r, "Name", "") or "")
                            if rn in (in_rule, out_rule):
                                existing_map.setdefault(rn, []).append(r)
                        except Exception:
                            continue
                    for rn, d_val in ((in_rule, 1), (out_rule, 2)):
                        matches = existing_map.get(rn, [])
                        if len(matches) == 1:
                            r_existing = matches[0]
                            try:
                                if int(getattr(r_existing, "Action", -1)) == 0 and int(getattr(r_existing, "Direction", -1)) == d_val:
                                    cur_ra = _format_com_remote_addresses(getattr(r_existing, "RemoteAddresses", ""))
                                    if cur_ra == clean_ip or _normalize_ip_or_cidr(cur_ra.split(",")[0].strip()) == clean_ip:
                                        if not bool(getattr(r_existing, "Enabled", True)):
                                            r_existing.Enabled = True
                                        continue
                            except Exception:
                                pass
                        for _ in matches:
                            try:
                                rules_col.Remove(rn)
                            except Exception:
                                break
                        rule_obj = win32com.client.Dispatch("HNetCfg.FWRule")
                        rule_obj.Name = rn
                        rule_obj.Description = reason
                        rule_obj.Direction = d_val
                        rule_obj.Action = 0
                        rule_obj.Protocol = 256
                        rule_obj.RemoteAddresses = clean_ip
                        rule_obj.Profiles = 0x7FFFFFFF
                        rule_obj.Enabled = True
                        rules_col.Add(rule_obj)
                        rule_obj = None
                    return True

                com_ok = bool(self._with_fw_policy(_op_block))

            if com_ok:
                self.invalidate_cache()
                _mark_fast_blocked()
                _record_blocked()
                logger.info(f"Blocked IP/Subnet on Windows 11: {clean_ip}")
                return True

            def _netsh_block_pair():
                if self._rule_exists(in_rule):
                    _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={in_rule}'])
                if self._rule_exists(out_rule):
                    _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={out_rule}'])
                r_in = _run_cmd([
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={in_rule}', 'dir=in', 'action=block', f'remoteip={clean_ip}', 'profile=any'
                ])
                r_out = _run_cmd([
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={out_rule}', 'dir=out', 'action=block', f'remoteip={clean_ip}', 'profile=any'
                ])
                if r_in.returncode == 0 and r_out.returncode == 0:
                    return True, r_in.returncode, r_out.returncode
                if r_in.returncode == 0:
                    _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={in_rule}'])
                if r_out.returncode == 0:
                    _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={out_rule}'])
                return False, r_in.returncode, r_out.returncode

            ns_ok, rc_in, rc_out = self._run_fw_serialized(_netsh_block_pair)
            self.invalidate_cache()
            if ns_ok:
                _mark_fast_blocked()
                _record_blocked()
                logger.info(f"Blocked IP/Subnet on Windows 11: {clean_ip}")
                return True
            if self._exec_fw_ipc({"action": "BLOCK_IP", "ip": clean_ip}):
                _mark_fast_blocked()
                _record_blocked()
                logger.info(f"Blocked IP/Subnet via Service IPC: {clean_ip}")
                return True
            if not self._is_elevated_or_service() and _safe_netsh_rule_token(clean_ip):
                elev_cmd = (
                    f'(netsh advfirewall firewall delete rule name="{in_rule}" >nul 2>&1 || ver>nul) & '
                    f'(netsh advfirewall firewall delete rule name="{out_rule}" >nul 2>&1 || ver>nul) & '
                    f'netsh advfirewall firewall add rule name="{in_rule}" dir=in action=block remoteip={clean_ip} profile=any & '
                    f'netsh advfirewall firewall add rule name="{out_rule}" dir=out action=block remoteip={clean_ip} profile=any'
                )
                if _run_cmd_elevated(elev_cmd):
                    self.invalidate_cache()
                    if self._rule_exists(in_rule) and self._rule_exists(out_rule):
                        _mark_fast_blocked()
                        _record_blocked()
                        logger.info(f"Blocked IP/Subnet via UAC elevation: {clean_ip}")
                        return True
            logger.error(f"Failed to block IP {clean_ip}: rc_in={rc_in}, rc_out={rc_out}")
            return False
        except Exception as e:
            logger.error(f"Failed to block IP {clean_ip}: {e}")
            return False

    def unblock_ip(self, ip_or_cidr: str) -> bool:
        """Removes or carves out Vitorius firewall block rules matching ip_or_cidr and verifies removal."""
        clean_ip = _normalize_ip_or_cidr(ip_or_cidr)
        if not clean_ip:
            logger.warning(f"Rejected invalid IP/CIDR for unblock_ip: {ip_or_cidr!r}")
            return False
        safe_name = clean_ip.replace('/', '_').replace(':', '_')
        in_rule = f"{RULE_PREFIX}Block_IP_{safe_name}_IN"
        out_rule = f"{RULE_PREFIX}Block_IP_{safe_name}_OUT"

        try:
            targets = self._find_matching_ip_block_rules(clean_ip)
            work_items: Dict[str, str] = {in_rule: "", out_rule: ""}
            for entry in targets:
                work_items[entry["name"]] = entry["remaining"]

            if not targets and not self.is_ip_blocked(clean_ip):
                self._sync_ip_unblocked_state(clean_ip)
                return True

            for rn, remaining in work_items.items():
                self._apply_ip_rule_removal_or_carve(rn, remaining)
            self.invalidate_cache()

            remaining_rules = self._find_matching_ip_block_rules(clean_ip)
            if not remaining_rules and not self.is_ip_blocked(clean_ip):
                with self._lock:
                    self._fast_blocked_ips.discard(clean_ip)
                    self._fast_unblocked_ips.add(clean_ip)
                    self._stale_fast_blocked_ips.discard(clean_ip)
                    self._stale_fast_unblocked_ips.add(clean_ip)
                self._sync_ip_unblocked_state(clean_ip)
                logger.info(f"Unblocked IP/Subnet on Windows 11: {clean_ip}")
                return True

            # Escalate remaining rule removals / carve-outs via Background Service IPC or UAC
            if remaining_rules:
                self._exec_fw_ipc({"action": "UNBLOCK_IP", "ip": clean_ip})
                for entry in list(remaining_rules):
                    rn = entry["name"]
                    if not entry["remaining"] and rn not in (in_rule, out_rule):
                        self._exec_fw_ipc({"action": "DELETE_RULE", "rule_name": rn})
                self.invalidate_cache()
                remaining_rules = self._find_matching_ip_block_rules(clean_ip)
                if not remaining_rules and not self.is_ip_blocked(clean_ip):
                    with self._lock:
                        self._fast_blocked_ips.discard(clean_ip)
                        self._fast_unblocked_ips.add(clean_ip)
                        self._stale_fast_blocked_ips.discard(clean_ip)
                        self._stale_fast_unblocked_ips.add(clean_ip)
                    self._sync_ip_unblocked_state(clean_ip)
                    logger.info(f"Unblocked IP/Subnet via Service IPC: {clean_ip}")
                    return True

                if not self._is_elevated_or_service():
                    uac_cmds: List[str] = []
                    for entry in remaining_rules:
                        rn = entry["name"]
                        rem = entry["remaining"]
                        if not _safe_netsh_rule_token(rn):
                            continue
                        if not rem:
                            uac_cmds.append(f'(netsh advfirewall firewall delete rule name="{rn}" >nul 2>&1 || ver>nul)')
                        elif len(rem) <= 1800 and _safe_netsh_rule_token(rem.replace(",", "")):
                            uac_cmds.append(
                                f'(netsh advfirewall firewall set rule name="{rn}" new remoteip={rem} >nul 2>&1 || ver>nul)'
                            )
                    if uac_cmds:
                        # Keep each elevated cmd.exe batch well under Windows' 8,191-char limit
                        batch: List[str] = []
                        batch_len = 0
                        for cmd_item in uac_cmds:
                            if batch and batch_len + len(cmd_item) + 3 > 6000:
                                _run_cmd_elevated(" & ".join(batch), timeout=45)
                                batch = []
                                batch_len = 0
                            batch.append(cmd_item)
                            batch_len += len(cmd_item) + 3
                        if batch:
                            _run_cmd_elevated(" & ".join(batch), timeout=45)
                        self.invalidate_cache()
                        remaining_rules = self._find_matching_ip_block_rules(clean_ip)
                        if not remaining_rules and not self.is_ip_blocked(clean_ip):
                            with self._lock:
                                self._fast_blocked_ips.discard(clean_ip)
                                self._fast_unblocked_ips.add(clean_ip)
                                self._stale_fast_blocked_ips.discard(clean_ip)
                                self._stale_fast_unblocked_ips.add(clean_ip)
                            self._sync_ip_unblocked_state(clean_ip)
                            logger.info(f"Unblocked IP/Subnet via UAC elevation: {clean_ip}")
                            return True

            logger.error(f"Failed to unblock IP {clean_ip}; remaining rules={[e['name'] for e in remaining_rules]}")
            return False
        except Exception as e:
            logger.error(f"Failed to unblock IP {clean_ip}: {e}")
            return False

    def clear_blocked_ips(self) -> int:
        """Removes all VitoriusFW_Block_IP_* and VFW_Block_IP_* firewall rules and clears blocked IP history."""
        removed = 0
        try:
            idx = self._get_rule_index()
            rule_names = sorted(
                rn for rn in idx.get("block_ip_names", set())
                if not rn.startswith(f"{RULE_PREFIX}Block_Tel_")
            )
            if rule_names:
                removed = self._com_delete_rules_batch(rule_names)
                if removed == 0:
                    for rn in rule_names:
                        if self.delete_rule_by_name(rn):
                            removed += 1
            tracked_ips = list(self.ip_history.get_tracked_blocked_ips(active_only=True))
            if tracked_ips:
                for tracked_ip in tracked_ips:
                    try:
                        self.ip_history.mark_ip_unblocked(tracked_ip, save=False)
                    except TypeError:
                        self._sync_ip_unblocked_state(tracked_ip)
                    except Exception:
                        pass
                if hasattr(self.ip_history, "flush"):
                    self.ip_history.flush(force=True)
            self.invalidate_cache()
        except Exception as e:
            logger.error(f"Failed to clear blocked IPs: {e}")
        return removed

    def block_ips_bulk(
        self,
        ips: Iterable[str],
        rule_prefix: str = f"{RULE_PREFIX}Block_Tel",
        description: str = "Crazy Alchemy Telemetry Shield Block",
        replace_existing: bool = True,
        consolidate_single_ip_rules: bool = True,
    ) -> Tuple[bool, int]:
        """
        Blocks many IP addresses/CIDRs using chunked multi-IP Windows Firewall rules
        (<= 80 targets / <= 1650 chars per rule pair) instead of 2 rules per IP.
        Optionally consolidates legacy per-IP VitoriusFW_Block_IP_* rules covered by the set.
        Returns (success, number_of_unique_ips_configured).
        """
        prefix_clean = str(rule_prefix or f"{RULE_PREFIX}Block_Tel").rstrip("_")
        seen_ips: Set[str] = set()
        clean_ips: List[str] = []
        for raw_ip in ips or ():
            norm_ip = _normalize_ip_or_cidr(str(raw_ip or ""))
            if not norm_ip or is_protected_ip(norm_ip):
                continue
            if norm_ip not in seen_ips:
                seen_ips.add(norm_ip)
                clean_ips.append(norm_ip)

        if not clean_ips and not replace_existing:
            return True, 0

        com_res: Optional[Tuple[bool, int]] = None
        if sys.platform == "win32" and not self._is_com_temporarily_blocked():
            def _op_bulk(_policy, rules_col):
                import win32com.client
                chunk_prefix = f"{prefix_clean}_"
                existing_chunk_objs: Dict[str, List[Any]] = {}
                existing_chunk_ips: Set[str] = set()
                stale_single_rules: List[Tuple[str, int]] = []
                legacy_single_candidates: Dict[str, str] = {}
                for target_ip in seen_ips:
                    safe_n = target_ip.replace("/", "_").replace(":", "_")
                    legacy_single_candidates[f"{RULE_PREFIX}Block_IP_{safe_n}_IN"] = target_ip
                    legacy_single_candidates[f"{RULE_PREFIX}Block_IP_{safe_n}_OUT"] = target_ip
                    legacy_single_candidates[f"VFW_Block_IP_{safe_n}_IN"] = target_ip
                    legacy_single_candidates[f"VFW_Block_IP_{safe_n}_OUT"] = target_ip

                legacy_counts: Dict[str, int] = {}
                for r in rules_col:
                    try:
                        rn = str(getattr(r, "Name", "") or "")
                        if rn.startswith(chunk_prefix):
                            existing_chunk_objs.setdefault(rn, []).append(r)
                            if not replace_existing:
                                rip_fmt = _format_com_remote_addresses(getattr(r, "RemoteAddresses", ""))
                                for tok in rip_fmt.split(","):
                                    nt = _normalize_ip_or_cidr(tok.strip())
                                    if nt and not is_protected_ip(nt):
                                        existing_chunk_ips.add(nt)
                        elif consolidate_single_ip_rules and rn in legacy_single_candidates:
                            legacy_counts[rn] = legacy_counts.get(rn, 0) + 1
                    except Exception:
                        continue

                merged_ips = list(clean_ips)
                if not replace_existing and existing_chunk_ips:
                    merged_set = set(clean_ips)
                    for old_ip in existing_chunk_ips:
                        if old_ip not in merged_set:
                            merged_set.add(old_ip)
                            merged_ips.append(old_ip)
                merged_ips.sort()
                chunks = self._chunk_cidrs_for_rules(merged_ips, max_per_chunk=80, max_chars=1650)
                desired_names: Set[str] = set()

                rule_obj = None
                try:
                    for idx, chunk in enumerate(chunks):
                        addr_spec = ",".join(chunk)
                        for direction_code, suffix in ((1, "IN"), (2, "OUT")):
                            rname = f"{prefix_clean}_{idx:03d}_{suffix}"
                            desired_names.add(rname)
                            cur_objs = existing_chunk_objs.get(rname, [])
                            if len(cur_objs) == 1:
                                cur_r = cur_objs[0]
                                try:
                                    cur_ra = _format_com_remote_addresses(getattr(cur_r, "RemoteAddresses", ""))
                                    cur_dir = int(getattr(cur_r, "Direction", -1))
                                    cur_act = int(getattr(cur_r, "Action", -1))
                                    if cur_dir == direction_code and cur_act == 0:
                                        if cur_ra != addr_spec:
                                            cur_r.RemoteAddresses = addr_spec
                                        if not bool(getattr(cur_r, "Enabled", True)):
                                            cur_r.Enabled = True
                                        continue
                                except Exception:
                                    pass
                            for _ in cur_objs:
                                try:
                                    rules_col.Remove(rname)
                                except Exception:
                                    break
                            rule_obj = win32com.client.Dispatch("HNetCfg.FWRule")
                            rule_obj.Name = rname
                            rule_obj.Description = description
                            rule_obj.Direction = direction_code
                            rule_obj.Action = 0
                            rule_obj.Protocol = 256
                            rule_obj.RemoteAddresses = addr_spec
                            rule_obj.Profiles = 0x7FFFFFFF
                            rule_obj.Enabled = True
                            rules_col.Add(rule_obj)
                            rule_obj = None
                finally:
                    rule_obj = None

                # Remove leftover obsolete chunk rules exact 'len' times
                for old_rn, old_list in existing_chunk_objs.items():
                    if old_rn not in desired_names:
                        for _ in range(len(old_list)):
                            try:
                                rules_col.Remove(old_rn)
                            except Exception:
                                break

                # Consolidate matching legacy per-IP Block_IP_* rules exact 'count' times
                for leg_rn, leg_cnt in legacy_counts.items():
                    for _ in range(leg_cnt):
                        try:
                            rules_col.Remove(leg_rn)
                        except Exception:
                            break

                return True, len(clean_ips)

            com_res = self._with_fw_policy(_op_bulk)

        if isinstance(com_res, tuple) and com_res[0]:
            self.invalidate_cache()
            with self._lock:
                self._fast_blocked_ips.update(seen_ips)
                self._fast_unblocked_ips.difference_update(seen_ips)
                self._stale_fast_blocked_ips.update(seen_ips)
                self._stale_fast_unblocked_ips.difference_update(seen_ips)
            logger.info(
                f"Bulk-blocked {len(clean_ips)} IP(s) into "
                f"{len(self._chunk_cidrs_for_rules(sorted(clean_ips), max_per_chunk=80, max_chars=1650)) * 2} chunked firewall rules ({prefix_clean}_*)."
            )
            return True, len(clean_ips)

        # Fallback: serialized netsh chunked rules when COM is unavailable
        def _netsh_bulk():
            existing_rules = [
                r for r in self.list_vitorius_rules()
                if str(r.get("name", "")).startswith(f"{prefix_clean}_")
            ]
            merged_ns_ips = set(clean_ips)
            if not replace_existing:
                for r in existing_rules:
                    rip_fmt = _format_com_remote_addresses(str(r.get("remote_ip", "")))
                    for tok in rip_fmt.split(","):
                        nt = _normalize_ip_or_cidr(tok.strip())
                        if nt and not is_protected_ip(nt):
                            merged_ns_ips.add(nt)
            chunks = self._chunk_cidrs_for_rules(sorted(merged_ns_ips), max_per_chunk=80, max_chars=1650)
            for r in existing_rules:
                rn = str(r.get("name", ""))
                if rn:
                    _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rn}'])
            ok_all = True
            for idx, chunk in enumerate(chunks):
                addr_spec = ",".join(chunk)
                for suffix, dir_val in (("IN", "in"), ("OUT", "out")):
                    rname = f"{prefix_clean}_{idx:03d}_{suffix}"
                    r = _run_cmd([
                        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                        f'name={rname}', f'dir={dir_val}', 'action=block',
                        f'remoteip={addr_spec}', 'profile=any'
                    ])
                    if r.returncode != 0:
                        ok_all = False
            return ok_all

        ns_ok = bool(self._run_fw_serialized(_netsh_bulk))
        self.invalidate_cache()
        if ns_ok:
            with self._lock:
                self._fast_blocked_ips.update(seen_ips)
                self._fast_unblocked_ips.difference_update(seen_ips)
                self._stale_fast_blocked_ips.update(seen_ips)
                self._stale_fast_unblocked_ips.difference_update(seen_ips)
            return True, len(clean_ips)
        return False, 0

    def block_telemetry_ips(
        self,
        ips: Iterable[str],
        *,
        replace_existing: bool = True,
        consolidate_legacy: bool = True,
    ) -> Tuple[bool, int]:
        """Blocks Telemetry Shield IP sets via chunked firewall rules (eliminates thousands of individual rules)."""
        return self.block_ips_bulk(
            ips,
            rule_prefix=f"{RULE_PREFIX}Block_Tel",
            description="Crazy Alchemy Telemetry Shield Block",
            replace_existing=replace_existing,
            consolidate_single_ip_rules=consolidate_legacy,
        )

    # ── Geolocation IP/CIDR Blocking (VitoriusFW_Block_Geo_<CC>_*) ────

    def get_blocked_geos(self) -> Dict[str, Dict[str, Any]]:
        """Returns active geolocation block status keyed by 2-letter ISO country code."""
        raw_geos = self._get_rule_index().get("blocked_geos", {})
        return {cc: dict(info) for cc, info in raw_geos.items()}

    def get_cyber_map_rule_index(self) -> Dict[str, Any]:
        """Returns the cached epoch-indexed Vitorius rule structure for telemetry correlation."""
        return self._get_rule_index()

    def _find_block_geo_rules(self, country_code: str) -> List[str]:
        cc = str(country_code or "").strip().upper()
        if len(cc) != 2 or not cc.isalpha():
            return []
        prefix = f"{RULE_PREFIX}Block_Geo_{cc}_"
        return [
            str(r.get("name", ""))
            for r in self.list_vitorius_rules()
            if str(r.get("name", "")).startswith(prefix)
        ]

    @staticmethod
    def _chunk_cidrs_for_rules(cidrs: List[str], max_per_chunk: int = 80, max_chars: int = 1650) -> List[List[str]]:
        chunks: List[List[str]] = []
        cur: List[str] = []
        cur_len = 0
        for item in cidrs:
            item_len = len(item) + (1 if cur else 0)
            if cur and (len(cur) >= max_per_chunk or cur_len + item_len > max_chars):
                chunks.append(cur)
                cur = []
                cur_len = 0
            cur.append(item)
            cur_len += len(item) + (1 if len(cur) > 1 else 0)
        if cur:
            chunks.append(cur)
        return chunks

    def _apply_geo_rules_com(self, cc: str, chunks: List[List[str]], start_idx: int = 0) -> bool:
        """Creates chunked Geo-block IN/OUT firewall rules quickly via serialized HNetCfg.FwPolicy2 COM."""
        if sys.platform != "win32":
            return False

        def _op(_policy, rules_col):
            import win32com.client
            target_names = {
                f"{RULE_PREFIX}Block_Geo_{cc}_{start_idx + offset:03d}_{suffix}"
                for offset in range(len(chunks))
                for suffix in ("IN", "OUT")
            }
            existing_counts: Dict[str, int] = {}
            for r in rules_col:
                try:
                    rn = str(getattr(r, "Name", "") or "")
                    if rn in target_names:
                        existing_counts[rn] = existing_counts.get(rn, 0) + 1
                except Exception:
                    continue

            rule_obj = None
            try:
                for offset, chunk in enumerate(chunks):
                    idx = start_idx + offset
                    addr_spec = ",".join(chunk)
                    for direction_code, suffix in ((1, "IN"), (2, "OUT")):
                        rname = f"{RULE_PREFIX}Block_Geo_{cc}_{idx:03d}_{suffix}"
                        for _ in range(existing_counts.get(rname, 0)):
                            try:
                                rules_col.Remove(rname)
                            except Exception:
                                break
                        rule_obj = win32com.client.Dispatch("HNetCfg.FWRule")
                        rule_obj.Name = rname
                        rule_obj.Description = f"Crazy Alchemy Geo-IP Block ({cc})"
                        rule_obj.Direction = direction_code
                        rule_obj.Action = 0  # NET_FW_ACTION_BLOCK
                        rule_obj.Protocol = 256  # NET_FW_IP_PROTOCOL_ANY
                        rule_obj.RemoteAddresses = addr_spec
                        rule_obj.Profiles = 0x7FFFFFFF  # NET_FW_PROFILE2_ALL
                        rule_obj.Enabled = True
                        rules_col.Add(rule_obj)
                        rule_obj = None
                return True
            finally:
                rule_obj = None

        return bool(self._with_fw_policy(_op))

    def _remove_geo_rules_com(self, cc: str) -> Optional[int]:
        """Removes all VitoriusFW_Block_Geo_<CC>_* rules via serialized HNetCfg.FwPolicy2 COM."""
        if sys.platform != "win32":
            return None
        prefix = f"{RULE_PREFIX}Block_Geo_{cc}_"

        def _op(_policy, rules_col):
            to_remove = []
            r = None
            try:
                for r in rules_col:
                    rn = str(getattr(r, "Name", "") or "")
                    if rn.startswith(prefix):
                        to_remove.append(rn)
                r = None
                for rn in to_remove:
                    rules_col.Remove(rn)
                return len(to_remove)
            finally:
                r = None

        return self._with_fw_policy(_op)

    def block_geo_cidrs(
        self,
        country_code: str,
        cidrs: List[str],
        replace_existing: bool = True,
    ) -> Tuple[bool, int]:
        """
        Blocks a list of IPv4/IPv6 addresses or CIDRs under a geolocation rule group
        (`VitoriusFW_Block_Geo_<CC>_*`). Returns (success, rule_pairs_created).
        """
        cc = str(country_code or "").strip().upper()
        if cc == "UK":
            cc = "GB"
        if len(cc) != 2 or not cc.isalpha():
            logger.warning(f"Rejected invalid country code for block_geo_cidrs: {country_code!r}")
            return False, 0

        cleaned: List[str] = []
        seen: Set[str] = set()
        for raw in cidrs or []:
            norm = _normalize_ip_or_cidr(str(raw))
            if not norm or norm in seen or is_protected_ip(norm):
                continue
            seen.add(norm)
            cleaned.append(norm)

        if not cleaned:
            return False, 0

        if replace_existing:
            self.unblock_geo(cc)

        existing = self._find_block_geo_rules(cc)
        start_idx = 0
        if not replace_existing and existing:
            max_idx = -1
            for rn in existing:
                m_idx = re.search(rf"^{re.escape(RULE_PREFIX)}Block_Geo_{cc}_(\d+)_", rn)
                if m_idx:
                    max_idx = max(max_idx, int(m_idx.group(1)))
            start_idx = max_idx + 1

        chunks = self._chunk_cidrs_for_rules(cleaned)
        if not chunks:
            return False, 0

        single_geo_ips = [t for t in cleaned if "/" not in t] if len(cleaned) <= 256 else []
        pre_geo_obs: Dict[str, List[Dict[str, Any]]] = {
            ip_s: self._capture_monitor_history_for_ip(ip_s) for ip_s in single_geo_ips
        }

        def _record_geo_blocked():
            if not single_geo_ips:
                return
            for ip_s in single_geo_ips:
                try:
                    try:
                        self.ip_history.mark_ip_blocked(
                            ip_s,
                            reason=f"Geo/Threat Block ({cc})",
                            extra_observations=pre_geo_obs.get(ip_s),
                            save=False,
                        )
                    except TypeError:
                        self.ip_history.mark_ip_blocked(
                            ip_s,
                            reason=f"Geo/Threat Block ({cc})",
                            extra_observations=pre_geo_obs.get(ip_s),
                        )
                except Exception:
                    pass
            if hasattr(self.ip_history, "flush"):
                try:
                    self.ip_history.flush(force=True)
                except Exception:
                    pass

        if self._apply_geo_rules_com(cc, chunks, start_idx=start_idx):
            self.invalidate_cache()
            _record_geo_blocked()
            logger.info(f"Geo-blocked {cc}: {len(cleaned)} CIDR/IP targets across {len(chunks)} rule pairs via COM.")
            return True, len(chunks)

        # Direct netsh fallback (e.g. when COM unavailable)
        ok_netsh = True
        created = 0
        for offset, chunk in enumerate(chunks):
            idx = start_idx + offset
            addr_spec = ",".join(chunk)
            in_rule = f"{RULE_PREFIX}Block_Geo_{cc}_{idx:03d}_IN"
            out_rule = f"{RULE_PREFIX}Block_Geo_{cc}_{idx:03d}_OUT"
            r_in = _safe_run_cmd([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={in_rule}', 'dir=in', 'action=block', f'remoteip={addr_spec}', 'profile=any'
            ])
            r_out = _safe_run_cmd([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={out_rule}', 'dir=out', 'action=block', f'remoteip={addr_spec}', 'profile=any'
            ])
            if r_in.returncode == 0 and r_out.returncode == 0:
                created += 1
            else:
                ok_netsh = False
                break
        if ok_netsh and created == len(chunks):
            self.invalidate_cache()
            _record_geo_blocked()
            return True, created

        # Non-elevated Service IPC fallback (send bounded batches under 32 KB pipe limit)
        if not self._is_elevated_or_service():
            ipc_ok = True
            cur_idx = start_idx
            for batch_pos in range(0, len(chunks), 4):
                batch_cidrs = [c for ch in chunks[batch_pos : batch_pos + 4] for c in ch]
                if not self._exec_fw_ipc({
                    "action": "BLOCK_GEO",
                    "country_code": cc,
                    "cidrs": batch_cidrs,
                    "replace": (replace_existing and batch_pos == 0),
                    "start_idx": cur_idx,
                }):
                    ipc_ok = False
                    break
                cur_idx += len(chunks[batch_pos : batch_pos + 4])
            if ipc_ok:
                self.invalidate_cache()
                _record_geo_blocked()
                return True, len(chunks)

            # UAC fallback for reasonably sized rule sets
            if len(chunks) <= 8:
                cmds: List[str] = []
                for offset, chunk in enumerate(chunks):
                    idx = start_idx + offset
                    addr_spec = ",".join(chunk)
                    if not _safe_netsh_rule_token(addr_spec.replace(",", "")):
                        continue
                    in_rule = f"{RULE_PREFIX}Block_Geo_{cc}_{idx:03d}_IN"
                    out_rule = f"{RULE_PREFIX}Block_Geo_{cc}_{idx:03d}_OUT"
                    cmds.append(f'netsh advfirewall firewall add rule name="{in_rule}" dir=in action=block remoteip={addr_spec} profile=any')
                    cmds.append(f'netsh advfirewall firewall add rule name="{out_rule}" dir=out action=block remoteip={addr_spec} profile=any')
                if cmds and _run_cmd_elevated(" & ".join(cmds), timeout=45):
                    self.invalidate_cache()
                    _record_geo_blocked()
                    return True, len(chunks)

        return False, 0

    def _sync_tracked_after_geo_unblock(self) -> None:
        try:
            idx = self._get_rule_index()
            unblocked_any = False
            for tracked_ip in self.ip_history.get_tracked_blocked_ips(active_only=True):
                if not self.is_ip_in_rule_index(tracked_ip, idx):
                    try:
                        self.ip_history.mark_ip_unblocked(tracked_ip, save=False)
                        unblocked_any = True
                    except TypeError:
                        self._sync_ip_unblocked_state(tracked_ip)
            if unblocked_any and hasattr(self.ip_history, "flush"):
                self.ip_history.flush(force=True)
        except Exception:
            pass

    def unblock_geo(self, country_code: str) -> Tuple[bool, int]:
        """Removes all VitoriusFW_Block_Geo_<CC>_* firewall rules for `country_code`."""
        cc = str(country_code or "").strip().upper()
        if cc == "UK":
            cc = "GB"
        if len(cc) != 2 or not cc.isalpha():
            return False, 0

        existing = self._find_block_geo_rules(cc)
        if not existing:
            return True, 0

        com_removed = self._remove_geo_rules_com(cc)
        if com_removed is not None:
            self.invalidate_cache()
            if not self._find_block_geo_rules(cc):
                self._sync_tracked_after_geo_unblock()
                logger.info(f"Geo-unblocked {cc}: removed {com_removed} firewall rules via COM.")
                return True, com_removed

        removed = 0
        for rn in existing:
            res = _safe_run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rn}'])
            if res.returncode == 0:
                removed += 1
        self.invalidate_cache()
        remaining = self._find_block_geo_rules(cc)
        if not remaining:
            self._sync_tracked_after_geo_unblock()
            return True, removed or len(existing)

        if not self._is_elevated_or_service():
            if self._exec_fw_ipc({"action": "UNBLOCK_GEO", "country_code": cc}):
                self.invalidate_cache()
                if not self._find_block_geo_rules(cc):
                    self._sync_tracked_after_geo_unblock()
                    return True, len(existing)
            safe_rns = [rn for rn in remaining if _safe_netsh_rule_token(rn)]
            if safe_rns:
                elev_cmd = " & ".join(
                    f'(netsh advfirewall firewall delete rule name="{rn}" >nul 2>&1 || ver>nul)' for rn in safe_rns[:32]
                )
                if _run_cmd_elevated(elev_cmd, timeout=45):
                    self.invalidate_cache()
                    if not self._find_block_geo_rules(cc):
                        self._sync_tracked_after_geo_unblock()
                        return True, len(existing)

        return False, 0

    def _find_matching_app_rules(
        self,
        app_name: str,
        exec_path: str = "",
        action: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Finds VitoriusFW application rules matching app_name variants or executable path."""
        norm_path = _normalize_exec_path(exec_path)
        block_cands, allow_cands = _app_rule_candidate_names(app_name, norm_path)
        cand_set = set(block_cands if action == "block" else (allow_cands if action == "allow" else block_cands + allow_cands))

        matches: List[Dict[str, Any]] = []
        for r in self.list_vitorius_rules():
            r_action = (r.get("action") or "").lower()
            if action and r_action != action.lower():
                continue
            r_name = r.get("name", "")
            r_prog = r.get("program", "")
            if r_name in cand_set or (norm_path and _is_same_program(r_prog, norm_path)):
                matches.append(r)
        return matches

    def _add_app_rule_pair(self, rule_prefix: str, app_name: str, norm_path: str, action: str) -> bool:
        """Creates bidirectional (IN + OUT) Windows Firewall rules for a normalized executable."""
        in_rule = f"{rule_prefix}_IN"
        out_rule = f"{rule_prefix}_OUT"
        for rn in (in_rule, out_rule):
            _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rn}'])

        res_in = _run_cmd([
            'netsh', 'advfirewall', 'firewall', 'add', 'rule',
            f'name={in_rule}', 'dir=in', f'action={action}', f'program={norm_path}', 'profile=any'
        ])
        res_out = _run_cmd([
            'netsh', 'advfirewall', 'firewall', 'add', 'rule',
            f'name={out_rule}', 'dir=out', f'action={action}', f'program={norm_path}', 'profile=any'
        ])
        self.invalidate_cache()
        if res_in.returncode == 0 and res_out.returncode == 0:
            return True

        # Avoid leaving one direction half-configured on partial failure
        if res_in.returncode == 0:
            _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={in_rule}'])
        if res_out.returncode == 0:
            _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={out_rule}'])
        self.invalidate_cache()
        return False

    def is_app_blocked(self, app_name: str, exec_path: str = "") -> bool:
        """Returns True if any active Vitorius block rule currently matches app_name or exec_path."""
        return any(
            r.get("enabled", True)
            for r in self._find_matching_app_rules(app_name, exec_path, action="block")
        )

    def is_outbound_blocked(self) -> bool:
        """Returns True if Windows Firewall or Panic Mode is currently blocking default outbound traffic."""
        now = time.time()
        with self._lock:
            if 'outbound_blocked' in self._cache and (now - self._cache_time.get('outbound_blocked', 0)) < 6.0:
                return bool(self._cache['outbound_blocked'])
            epoch = self._cache_epoch

        if self.get_panic_mode():
            return True

        with self._lock:
            if 'outbound_blocked' in self._cache and (time.time() - self._cache_time.get('outbound_blocked', 0)) < 6.0:
                return bool(self._cache['outbound_blocked'])

        blocked = False
        try:
            com_state = self._probe_com_fw_state(epoch=epoch)
            if com_state is not None:
                return com_state[2]
            raw_blocked, pol_ok = self._query_netsh_outbound_policy()
            blocked = bool(raw_blocked) if pol_ok else False
        except Exception:
            blocked = False
        with self._lock:
            if self._cache_epoch == epoch:
                self._cache['outbound_blocked'] = blocked
                self._cache_time['outbound_blocked'] = time.time()
        return blocked

    def block_app(self, app_name: str, exec_path: str) -> bool:
        """Block application network access by its executable path on Windows."""
        norm_path = _normalize_exec_path(exec_path)
        if not norm_path or not os.path.isfile(norm_path):
            logger.warning(f"Executable file path not found: {exec_path}")
            return False

        rule_id = _safe_app_rule_id(app_name, norm_path)
        rule_base = f"{RULE_PREFIX}App_{rule_id}"
        try:
            # Clear matching Allow rules first so policy state stays unambiguous
            for r in self._find_matching_app_rules(app_name, norm_path, action="allow"):
                _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f"name={r['name']}"])

            if self._add_app_rule_pair(rule_base, app_name, norm_path, "block"):
                logger.info(f"Blocked app: {app_name} ({norm_path})")
                return True

            if self._exec_fw_ipc({"action": "BLOCK_APP", "app_name": app_name, "exec_path": norm_path}):
                logger.info(f"Blocked app via Service IPC: {app_name} ({norm_path})")
                return True

            logger.error(f"Failed to block app {app_name} ({norm_path})")
            return False
        except Exception as e:
            logger.error(f"Failed to block app {app_name}: {e}")
            return False

    def unblock_app(self, app_name: str, exec_path: str = "") -> bool:
        """Removes all Vitorius block rules matching the application name or executable path."""
        norm_path = _normalize_exec_path(exec_path)
        try:
            cand_block, _ = _app_rule_candidate_names(app_name, norm_path)
            matching_block = self._find_matching_app_rules(app_name, norm_path, action="block")

            names_to_delete: List[str] = []
            for r in matching_block:
                rn = r.get("name", "")
                if rn and rn not in names_to_delete:
                    names_to_delete.append(rn)
            for rn in cand_block:
                if rn not in names_to_delete:
                    names_to_delete.append(rn)

            for rn in names_to_delete:
                _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rn}'])
            self.invalidate_cache()

            remaining = [
                r for r in self._find_matching_app_rules(app_name, norm_path, action="block")
                if r.get("enabled", True)
            ]
            if remaining:
                self._exec_fw_ipc({
                    "action": "UNBLOCK_APP",
                    "app_name": app_name,
                    "exec_path": norm_path,
                })
                remaining = [
                    r for r in self._find_matching_app_rules(app_name, norm_path, action="block")
                    if r.get("enabled", True)
                ]

            if not remaining:
                logger.info(f"Unblocked app: {app_name} ({norm_path or 'name match'})")
                return True
            logger.error(
                f"Failed to unblock app {app_name}; active block rules remain: "
                f"{[r.get('name') for r in remaining]}"
            )
            return False
        except Exception as e:
            logger.error(f"Failed to unblock app {app_name}: {e}")
            return False

    def allow_app(self, app_name: str, exec_path: str) -> bool:
        """Removes conflicting block rules and creates explicit whitelist allow rules for a binary."""
        norm_path = _normalize_exec_path(exec_path)
        if not norm_path or not os.path.isfile(norm_path):
            logger.warning(f"Executable file path not found: {exec_path}")
            return False

        rule_id = _safe_app_rule_id(app_name, norm_path)
        rule_base = f"{RULE_PREFIX}App_Allow_{rule_id}"
        try:
            # Windows Firewall prioritizes Block over Allow, so all block rules must be removed first
            if not self.unblock_app(app_name, norm_path):
                logger.error(f"Cannot allow app {app_name}: conflicting block rule could not be removed.")
                return False

            if self._add_app_rule_pair(rule_base, app_name, norm_path, "allow"):
                logger.info(f"Allowed app: {app_name} ({norm_path})")
                return True

            if self._exec_fw_ipc({"action": "ALLOW_APP", "app_name": app_name, "exec_path": norm_path}):
                logger.info(f"Allowed app via Service IPC: {app_name} ({norm_path})")
                return True

            logger.error(f"Failed to allow app {app_name} ({norm_path})")
            return False
        except Exception as e:
            logger.error(f"Failed to allow app {app_name}: {e}")
            return False

    def empty_caches(self):
        """Flushes Windows DNS resolver cache and ARP cache."""
        try:
            _run_cmd(['ipconfig', '/flushdns'])
            _run_cmd(['arp', '-d', '*'])
            self.invalidate_cache()
            logger.info("Windows DNS & ARP resolver caches flushed successfully.")
        except Exception as e:
            logger.debug(f"Cache flush error: {e}")

    def reload(self) -> bool:
        """Reload and re-verify Windows Firewall state."""
        self.invalidate_cache()
        return self.is_running()

    # ── Summary & Metrics ───────────────────────────────────────────

    def get_summary(self) -> Dict[str, Any]:
        """Return firewall overview metrics matching Linux UI schema."""
        now = time.time()
        with self._lock:
            if 'summary' in self._cache and (now - self._cache_time.get('summary', 0)) < 6.0:
                return self._cache['summary']
            epoch = self._cache_epoch

        # Reuse cached/fast rule list first so netsh panic probe can inspect cached rules without extra spawns
        rules = self.list_all_rules()
        com_state = self._probe_com_fw_state(epoch=epoch)
        if com_state is not None:
            is_run, is_panic, _ = com_state
        else:
            is_run = self.is_running()
            is_panic = self.get_panic_mode()
        blocked_ips = sum(1 for r in rules if r.get("name", "").startswith(f"{RULE_PREFIX}Block_IP_"))
        total_ports = sum(1 for r in rules if r.get("name", "").startswith(f"{RULE_PREFIX}Port_"))

        summary = {
            'running': is_run,
            'active_profile': self._active_profile or 'Private (Windows 11)',
            'profiles': ['Private', 'Public', 'Domain'],
            'total_interfaces': 1,
            'total_services': 12,
            'total_ports': total_ports,
            'total_rules': len(rules),
            'panic_mode': is_panic,
            'blocked_ips': blocked_ips // 2 if blocked_ips > 0 else 0,
            # Backward compatibility aliases
            'default_zone': self._active_profile or 'Private (Windows 11)',
            'active_zones': ['Private', 'Public'],
            'total_rich_rules': blocked_ips,
            'masquerade': False,
        }

        with self._lock:
            if self._cache_epoch == epoch:
                self._cache['summary'] = summary
                self._cache_time['summary'] = time.time()
        return summary

    # ── Rule Enumeration & Management ────────────────────────────────

    def _list_rules_com(self, vitorius_only: bool = False) -> Optional[List[Dict[str, Any]]]:
        """Fast, locale-independent firewall rule enumeration via HNetCfg.FwPolicy2 COM."""
        def _op(_policy, rules_col):
            proto_map = {6: "TCP", 17: "UDP", 1: "ICMPv4", 58: "ICMPv6", 256: "ANY"}
            rules: List[Dict[str, Any]] = []
            for r in rules_col:
                try:
                    name = str(r.Name or "")
                    is_vit = name.startswith((RULE_PREFIX, LEGACY_RULE_PREFIX))
                    if vitorius_only and not is_vit:
                        continue
                    direction = "out" if int(r.Direction) == 2 else "in"
                    action = "block" if int(r.Action) == 0 else "allow"
                    proto = proto_map.get(int(r.Protocol), str(r.Protocol))
                    rules.append({
                        "name": name,
                        "direction": direction,
                        "action": action,
                        "protocol": proto,
                        "port": str(r.LocalPorts or "any"),
                        "program": str(r.ApplicationName or "any"),
                        "remote_ip": _format_com_remote_addresses(getattr(r, "RemoteAddresses", "*")),
                        "enabled": bool(r.Enabled),
                        "is_vitorius": is_vit,
                    })
                except Exception:
                    continue
            if not rules and not vitorius_only:
                return None
            return rules

        return self._with_fw_policy(_op)

    def _update_fast_blocked_cache_locked(self, rules: List[Dict[str, Any]], vitorius_only: bool) -> None:
        """Updates lightweight IP block cache in-memory from parsed rule list (caller holds self._lock)."""
        if vitorius_only:
            pass
        fast_ips: Set[str] = set()
        has_cidr_or_geo = False
        for r in rules:
            if not r.get("enabled", True):
                continue
            if str(r.get("action", "")).lower() != "block":
                continue
            prog = str(r.get("program", "any") or "any").strip().lower()
            port = str(r.get("port", "any") or "any").strip().lower()
            if prog not in ("any", "*", "") or port not in ("any", "*", ""):
                continue
            rname = str(r.get("name", "") or "")
            if rname.startswith(f"{RULE_PREFIX}Block_Geo_"):
                has_cidr_or_geo = True
                continue
            rip_raw = str(r.get("remote_ip", "any") or "any").strip()
            if rip_raw.lower() in ("any", "*", ""):
                continue
            for tok in rip_raw.split(","):
                t = tok.strip()
                if not t:
                    continue
                if "/" in t or "-" in t:
                    has_cidr_or_geo = True
                    continue
                try:
                    norm_t = _normalize_ip_or_cidr(t)
                    if norm_t:
                        fast_ips.add(norm_t)
                except Exception:
                    pass
        self._fast_blocked_ips = fast_ips
        self._fast_unblocked_ips.clear()
        self._fast_blocked_loaded = True
        self._stale_fast_blocked_ips = set(fast_ips)
        self._stale_fast_unblocked_ips.clear()
        self._stale_has_cidr_or_geo = has_cidr_or_geo

    def _store_rules_cache(self, vitorius_only: bool, epoch: int, rules: List[Dict[str, Any]]) -> None:
        ts = time.time()
        with self._lock:
            self._stale_rules[bool(vitorius_only)] = list(rules)
            if not vitorius_only:
                self._stale_rules[True] = [r for r in rules if r.get("is_vitorius")]
            if self._cache_epoch != epoch:
                return
            self._cache[f"rules_{vitorius_only}"] = rules
            self._cache_time[f"rules_{vitorius_only}"] = ts
            if not vitorius_only:
                derived_vit = [r for r in rules if r.get("is_vitorius")]
                self._cache["rules_True"] = derived_vit
                self._cache_time["rules_True"] = ts
                self._update_fast_blocked_cache_locked(rules, vitorius_only=False)
            elif not self._fast_blocked_loaded:
                self._update_fast_blocked_cache_locked(rules, vitorius_only=True)

    def list_all_rules(self, vitorius_only: bool = False) -> List[Dict[str, Any]]:
        """
        Parses and returns rules from Windows Advanced Firewall.
        Uses locale-independent COM HNetCfg.FwPolicy2 when available (with single-flight
        coalescing so concurrent callers share one RPC enumeration), with locale-tolerant
        netsh output parsing as fallback.
        """
        cache_key = f"rules_{vitorius_only}"
        cache_ttl = 20.0
        v_flag = bool(vitorius_only)
        acquired_inflight = False
        epoch = 0

        with self._rules_refresh_cv:
            while True:
                now = time.time()
                if cache_key in self._cache and (now - self._cache_time.get(cache_key, 0)) < cache_ttl:
                    return list(self._cache[cache_key])
                if v_flag and "rules_False" in self._cache and (now - self._cache_time.get("rules_False", 0)) < cache_ttl:
                    derived = [r for r in self._cache["rules_False"] if r.get("is_vitorius")]
                    self._cache["rules_True"] = derived
                    self._cache_time["rules_True"] = self._cache_time["rules_False"]
                    return list(derived)

                if (self._rules_refresh_inflight.get(v_flag) or (v_flag and self._rules_refresh_inflight.get(False))) and not _FW_COM_EXECUTOR.is_worker_thread():
                    self._rules_refresh_cv.wait(timeout=10.0)
                    now2 = time.time()
                    if cache_key in self._cache and (now2 - self._cache_time.get(cache_key, 0)) < cache_ttl:
                        return list(self._cache[cache_key])
                    if v_flag and "rules_False" in self._cache and (now2 - self._cache_time.get("rules_False", 0)) < cache_ttl:
                        derived = [r for r in self._cache["rules_False"] if r.get("is_vitorius")]
                        return list(derived)
                    stale = self._stale_rules.get(v_flag)
                    if stale is not None:
                        return list(stale)
                    break

                self._rules_refresh_inflight[v_flag] = True
                acquired_inflight = True
                epoch = self._cache_epoch
                break

        try:
            com_rules = self._list_rules_com(vitorius_only=v_flag)
            if com_rules is not None:
                self._store_rules_cache(v_flag, epoch, com_rules)
                return list(com_rules)

            rules: List[Dict[str, Any]] = []
            try:
                res = self._run_fw_serialized(
                    lambda: _run_cmd(['netsh', 'advfirewall', 'firewall', 'show', 'rule', 'name=all'])
                )
                if res.returncode != 0 or not res.stdout:
                    return []

                current_rule: Dict[str, Any] = {}
                expect_rule_name = True
                for line in res.stdout.splitlines():
                    line = line.strip()
                    if not line or line.startswith("Ok."):
                        continue
                    if line.startswith("---"):
                        expect_rule_name = True
                        continue

                    if ":" in line:
                        key, val = line.split(":", 1)
                        key = key.strip().lower().replace(" ", "_")
                        val = val.strip()

                        is_name_key = (key in RULE_NAME_KEYS or "rule_name" in key or "naziv_pravila" in key or "regelnaam" in key)
                        if is_name_key or expect_rule_name:
                            if current_rule and "name" in current_rule:
                                is_vit = current_rule["name"].startswith((RULE_PREFIX, LEGACY_RULE_PREFIX))
                                if not v_flag or is_vit:
                                    rules.append(current_rule)
                            current_rule = {
                                "name": val,
                                "direction": "in",
                                "action": "allow",
                                "protocol": "any",
                                "port": "any",
                                "program": "any",
                                "remote_ip": "any",
                                "enabled": True,
                                "is_vitorius": val.startswith((RULE_PREFIX, LEGACY_RULE_PREFIX))
                            }
                            expect_rule_name = False
                        elif current_rule:
                            if key in ("enabled", "aktiviert", "habilitado", "habilitada", "activé", "activado", "omogućeno", "włączone", "ativado", "включено", "abilitato", "ingeschakeld"):
                                v_low = val.lower()
                                if v_low in ("no", "nein", "non", "ne", "nie", "não", "nao", "false", "0", "off", "aus", "нет", "disabilitato"):
                                    current_rule["enabled"] = False
                                else:
                                    current_rule["enabled"] = (v_low in ("yes", "ja", "sí", "si", "oui", "da", "tak", "sim", "true", "1", "on", "да", "sì"))
                            elif key in ("direction", "richtung", "dirección", "smjer"):
                                current_rule["direction"] = "out" if val.lower() in ("out", "aus", "saliente", "sortant", "odlazno") else "in"
                            elif key in ("action", "aktion", "acción", "akcija"):
                                current_rule["action"] = "block" if val.lower() in ("block", "blockieren", "bloquear", "bloquer", "blokiraj") else "allow"
                            elif key in ("protocol", "protokoll", "protocolo", "protocole"):
                                current_rule["protocol"] = val.upper()
                            elif key in ("localport", "local_port", "lokaler_port", "puerto_local", "lokalni_priključak"):
                                current_rule["port"] = val
                            elif key in ("program", "service", "programm", "programa", "programme", "programma"):
                                current_rule["program"] = val
                            elif key in ("remoteip", "remote_ip", "remote_addresses", "remotenetzwerkadresse", "ip_remota", "adresse_ip_distante"):
                                current_rule["remote_ip"] = _format_com_remote_addresses(val)

                if current_rule and "name" in current_rule:
                    is_vit = current_rule["name"].startswith((RULE_PREFIX, LEGACY_RULE_PREFIX))
                    if not v_flag or is_vit:
                        rules.append(current_rule)

                self._store_rules_cache(v_flag, epoch, rules)
                return list(rules)
            except Exception as e:
                logger.error(f"Failed to enumerate Windows firewall rules: {e}")
                return []
        finally:
            if acquired_inflight:
                with self._rules_refresh_cv:
                    self._rules_refresh_inflight[v_flag] = False
                    self._rules_refresh_cv.notify_all()

    def list_vitorius_rules(self) -> List[Dict[str, Any]]:
        """Returns only rules created and managed by Vitorius Firewall."""
        return self.list_all_rules(vitorius_only=True)

    def delete_rule_by_name(self, rule_name: str) -> bool:
        """Deletes any Windows Firewall rule by its exact name."""
        affected_ips = self._extract_rule_ip_targets(rule_name)

        def _sync_deleted():
            for ip_t in affected_ips:
                if not self.is_ip_blocked(ip_t):
                    self._sync_ip_unblocked_state(ip_t)

        try:
            res = _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_name}'])
            self.invalidate_cache()
            if res.returncode == 0 or self._com_delete_rule(rule_name):
                self.invalidate_cache()
                _sync_deleted()
                return True
            if self._rule_exists(rule_name):
                if self._exec_fw_ipc({"action": "DELETE_RULE", "rule_name": rule_name}):
                    _sync_deleted()
                    return True
                if not self._is_elevated_or_service() and _safe_netsh_rule_token(rule_name):
                    if _run_cmd_elevated(f'netsh advfirewall firewall delete rule name="{rule_name}"'):
                        self.invalidate_cache()
                        if not self._rule_exists(rule_name):
                            _sync_deleted()
                            return True
            return False
        except Exception as e:
            logger.error(f"Failed to delete rule {rule_name}: {e}")
            return False

    def add_service_rule(self, service_name: str, port: str, protocol: str = "TCP", action: str = "allow") -> bool:
        """Adds or modifies a rule for a named system service."""
        rule_name = f"{RULE_PREFIX}Svc_{service_name}_{port}_{protocol.upper()}"
        validated = self._validate_port_rule_args(port, protocol, action, "in", rule_name)
        if validated is None:
            logger.warning(f"Rejected invalid service rule parameters for {service_name!r}")
            return False
        p_str, proto_u, act_l, _, rule_name = validated
        try:
            res = _run_cmd([
                'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                f'name={rule_name}',
                'dir=in',
                f'action={act_l}',
                f'protocol={proto_u}',
                f'localport={p_str}',
                'profile=any'
            ])
            self.invalidate_cache()
            return res.returncode == 0
        except Exception as e:
            logger.error(f"Failed to add service rule {service_name}: {e}")
            return False

    def block_icmp(self, block: bool = True) -> bool:
        """Blocks or unblocks ICMP echo requests (ping) on Windows without redundant COM/netsh writes."""
        rule_v4 = f"{RULE_PREFIX}Block_ICMPv4_Echo"
        rule_v6 = f"{RULE_PREFIX}Block_ICMPv6_Echo"
        try:
            cached_icmp = {
                str(r.get("name", "")): r
                for r in self.list_vitorius_rules()
                if str(r.get("name", "")) in (rule_v4, rule_v6)
            }
            if block:
                v4_r = cached_icmp.get(rule_v4)
                v6_r = cached_icmp.get(rule_v6)
                if (
                    v4_r is not None and bool(v4_r.get("enabled", True))
                    and v6_r is not None and bool(v6_r.get("enabled", True))
                ):
                    return True

                ok_v4 = True
                ok_v6 = True
                mutated = False

                if v4_r is not None or self._rule_exists(rule_v4):
                    if v4_r is None or not bool(v4_r.get("enabled", True)):
                        ok_v4 = self.toggle_rule_enabled(rule_v4, True)
                        mutated = True
                else:
                    r1 = self._run_fw_serialized(lambda: _run_cmd([
                        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                        f'name={rule_v4}', 'dir=in', 'action=block', 'protocol=icmpv4:8,any'
                    ]))
                    ok_v4 = (r1.returncode == 0)
                    mutated = True

                if v6_r is not None or self._rule_exists(rule_v6):
                    if v6_r is None or not bool(v6_r.get("enabled", True)):
                        ok_v6 = self.toggle_rule_enabled(rule_v6, True)
                        mutated = True
                else:
                    r2 = self._run_fw_serialized(lambda: _run_cmd([
                        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                        f'name={rule_v6}', 'dir=in', 'action=block', 'protocol=icmpv6:128,any'
                    ]))
                    ok_v6 = (r2.returncode == 0)
                    mutated = True

                if mutated:
                    self.invalidate_cache()
                ok = ok_v4 and ok_v6
                if not ok:
                    if self._exec_fw_ipc({"action": "SET_ICMP", "block": True}):
                        self.invalidate_cache()
                        logger.info("ICMP Echo Requests (Ping) blocked via Service IPC.")
                        return True
                    if not self._is_elevated_or_service():
                        elev_cmd = (
                            f'(netsh advfirewall firewall delete rule name="{rule_v4}" >nul 2>&1 || ver>nul) & '
                            f'(netsh advfirewall firewall delete rule name="{rule_v6}" >nul 2>&1 || ver>nul) & '
                            f'netsh advfirewall firewall add rule name="{rule_v4}" dir=in action=block protocol=icmpv4:8,any & '
                            f'netsh advfirewall firewall add rule name="{rule_v6}" dir=in action=block protocol=icmpv6:128,any'
                        )
                        if _run_cmd_elevated(elev_cmd):
                            self.invalidate_cache()
                            ok = self._rule_exists(rule_v4) and self._rule_exists(rule_v6)
                if ok and mutated:
                    logger.info("ICMP Echo Requests (Ping) blocked on Windows 11.")
                return ok
            else:
                v4_exists = (rule_v4 in cached_icmp) or self._rule_exists(rule_v4)
                v6_exists = (rule_v6 in cached_icmp) or self._rule_exists(rule_v6)
                if not v4_exists and not v6_exists:
                    return True
                r1_ok = (not v4_exists) or (self._run_fw_serialized(lambda: _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_v4}'])).returncode == 0)
                r2_ok = (not v6_exists) or (self._run_fw_serialized(lambda: _run_cmd(['netsh', 'advfirewall', 'firewall', 'delete', 'rule', f'name={rule_v6}'])).returncode == 0)
                self.invalidate_cache()
                ok = (r1_ok and r2_ok) or (
                    not self._rule_exists(rule_v4) and not self._rule_exists(rule_v6)
                )
                if not ok:
                    if self._exec_fw_ipc({"action": "SET_ICMP", "block": False}):
                        self.invalidate_cache()
                        logger.info("ICMP Echo Requests unblocked via Service IPC.")
                        return True
                    if not self._is_elevated_or_service():
                        elev_cmd = (
                            f'(netsh advfirewall firewall delete rule name="{rule_v4}" >nul 2>&1 || ver>nul) & '
                            f'(netsh advfirewall firewall delete rule name="{rule_v6}" >nul 2>&1 || ver>nul)'
                        )
                        if _run_cmd_elevated(elev_cmd):
                            self.invalidate_cache()
                            ok = (not self._rule_exists(rule_v4) and not self._rule_exists(rule_v6))
                if ok:
                    logger.info("ICMP Echo Requests unblocked.")
                return ok
        except Exception as e:
            logger.error(f"Failed to toggle ICMP: {e}")
            return False

    @staticmethod
    def _profile_spec_to_mask(win_profile: str) -> int:
        low = (win_profile or "any").strip().lower()
        if not low or low in ("any", "all"):
            return 7
        mask = 0
        for part in low.split(","):
            p = part.strip()
            if p == "domain":
                mask |= 1
            elif p == "private":
                mask |= 2
            elif p == "public":
                mask |= 4
        return mask or 7

    @staticmethod
    def _norm_port_spec(port_val: Any) -> str:
        s = str(port_val or "").strip().lower()
        return "any" if s in ("", "*", "any") else s

    @staticmethod
    def _norm_remote_ip_spec(remote_val: Any) -> str:
        raw = str(remote_val or "").strip()
        if not raw or raw.lower() in ("*", "any"):
            return "any"
        tokens: Set[str] = set()
        for part in raw.split(","):
            tok = part.strip()
            if not tok:
                continue
            if tok.lower() in ("*", "any"):
                return "any"
            norm = _fast_normalize_com_token(tok) or _normalize_ip_or_cidr(tok) or tok.lower()
            tokens.add(norm)
        return ",".join(sorted(tokens)) if tokens else "any"

    def _inspect_com_profile_state(self, desired_in_block: bool, desired_out_allow: bool) -> Optional[Tuple[Dict[str, Dict[str, Any]], bool]]:
        """
        Inspects existing VitoriusFW_Prof_* rules and default inbound/outbound policy via serialized COM.
        Returns (prof_rules_by_name, policy_already_matches) or None if COM is unavailable.
        """
        if sys.platform != "win32":
            return None

        def _op(policy, rules_col):
            proto_map = {6: "TCP", 17: "UDP", 1: "ICMPv4", 58: "ICMPv6", 256: "ANY"}
            existing: Dict[str, Dict[str, Any]] = {}
            prof_prefix = f"{RULE_PREFIX}Prof_"
            for r in rules_col:
                try:
                    name = str(r.Name or "")
                    if not name.startswith(prof_prefix):
                        continue
                    direction = "out" if int(r.Direction) == 2 else "in"
                    action = "block" if int(r.Action) == 0 else "allow"
                    proto = proto_map.get(int(r.Protocol), str(r.Protocol)).upper()
                    port_raw = r.LocalPorts if direction == "in" else r.RemotePorts
                    remote_raw = getattr(r, "RemoteAddresses", "*")
                    prev_count = int((existing.get(name) or {}).get("count", 0) or 0)
                    existing[name] = {
                        "direction": direction,
                        "action": action,
                        "protocol": proto,
                        "port": self._norm_port_spec(port_raw),
                        "remote_ip": self._norm_remote_ip_spec(remote_raw),
                        "profile_mask": int(r.Profiles) & 7,
                        "enabled": bool(r.Enabled),
                        "count": prev_count + 1,
                        "duplicate": prev_count >= 1,
                    }
                except Exception:
                    continue

            exp_in = 0 if desired_in_block else 1
            exp_out = 1 if desired_out_allow else 0
            policy_matches = True
            for bit in (1, 2, 4):
                try:
                    in_act = int(self._read_com_fw_profile_prop(policy, "DefaultInboundAction", bit))
                    out_act = int(self._read_com_fw_profile_prop(policy, "DefaultOutboundAction", bit))
                    if in_act != exp_in or out_act != exp_out:
                        policy_matches = False
                        break
                except Exception:
                    policy_matches = False
                    break

            return existing, policy_matches

        return self._with_fw_policy(_op)

    @staticmethod
    def _build_desired_profile_rules(
        profile_name: str,
        profile_data: Dict[str, Any],
        win_profile: str,
        disabled_set: Set[str],
        allow_outbound: bool,
    ) -> Dict[str, Dict[str, Any]]:
        """Builds deterministic desired VitoriusFW_Prof_* rule specs for diffing."""
        desired: Dict[str, Dict[str, Any]] = {}
        target_mask = WindowsFirewallCore._profile_spec_to_mask(win_profile)

        for svc in profile_data.get("allowed_services", []):
            if svc in KNOWN_SECURITY_SERVICES:
                for spec in KNOWN_SECURITY_SERVICES[svc]:
                    port_spec = str(spec.get("port", "any")).strip()
                    proto = str(spec.get("protocol", "TCP")).strip().upper()
                    direction = spec.get("dir", "in").lower()
                    desc = spec.get("desc", svc)
                    remote_ip = spec.get("remote_ip")
                    norm_remote = WindowsFirewallCore._norm_remote_ip_spec(remote_ip)
                    rule_name = f"{RULE_PREFIX}Prof_Svc_{svc}_{desc}_{proto}"
                    enable_val = "no" if rule_name in disabled_set else "yes"
                    cmd = [
                        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                        f'name={rule_name}', f'dir={direction}', 'action=allow'
                    ]
                    if proto != "ANY":
                        cmd.append(f'protocol={proto}')
                    if port_spec.lower() != "any" and proto in ("TCP", "UDP"):
                        port_arg = f"localport={port_spec}" if direction == "in" else f"remoteport={port_spec}"
                        cmd.append(port_arg)
                    if remote_ip:
                        cmd.append(f'remoteip={remote_ip}')
                    cmd.extend([f'profile={win_profile}', f'enable={enable_val}'])
                    desired[rule_name] = {
                        "sig": (direction, "allow", proto, WindowsFirewallCore._norm_port_spec(port_spec), target_mask, norm_remote),
                        "direction": direction,
                        "action": "allow",
                        "protocol": proto,
                        "port": port_spec,
                        "profile_mask": target_mask,
                        "remote_ip": remote_ip,
                        "enabled": (enable_val == "yes"),
                        "cmd": cmd,
                    }

        for list_key, action in (("allowed_ports", "allow"), ("blocked_ports", "block")):
            prefix_tag = "Port" if action == "allow" else "BlockPort"
            for p in profile_data.get(list_key, []):
                parsed = _parse_port_spec(p, default_dir="in")
                if not parsed:
                    continue
                port_num, proto, direction = parsed
                clean_port_id = port_num.replace('-', '_')
                # Windows Firewall forbids pairing a port filter with protocol=ANY; expand to TCP + UDP
                expand_protos = ("TCP", "UDP") if (proto == "ANY" and port_num.lower() != "any") else (proto,)
                for ep in expand_protos:
                    rule_name = f"{RULE_PREFIX}Prof_{prefix_tag}_{clean_port_id}_{ep}_{direction}"
                    enable_val = "no" if rule_name in disabled_set else "yes"
                    port_arg = f"localport={port_num}" if direction == "in" else f"remoteport={port_num}"
                    cmd = [
                        'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                        f'name={rule_name}', f'dir={direction}', f'action={action}',
                        f'protocol={ep}',
                    ]
                    if port_num.lower() != "any":
                        cmd.append(port_arg)
                    cmd.extend([f'profile={win_profile}', f'enable={enable_val}'])
                    desired[rule_name] = {
                        "sig": (direction, action, ep, WindowsFirewallCore._norm_port_spec(port_num), target_mask, "any"),
                        "direction": direction,
                        "action": action,
                        "protocol": ep,
                        "port": port_num,
                        "profile_mask": target_mask,
                        "remote_ip": None,
                        "enabled": (enable_val == "yes"),
                        "cmd": cmd,
                    }

        if not allow_outbound:
            essentials = [
                (f"{RULE_PREFIX}Prof_Essential_DNS_UDP", "UDP", "53", None),
                (f"{RULE_PREFIX}Prof_Essential_DNS_TCP", "TCP", "53", None),
                (f"{RULE_PREFIX}Prof_Essential_HTTPS", "TCP", "443", None),
                (f"{RULE_PREFIX}Prof_Essential_HTTP", "TCP", "80", None),
                (f"{RULE_PREFIX}Prof_Essential_Loopback", "ANY", "any", "127.0.0.1,::1"),
            ]
            for r_name, proto, port_val, remote_ip in essentials:
                norm_remote = WindowsFirewallCore._norm_remote_ip_spec(remote_ip)
                cmd = [
                    'netsh', 'advfirewall', 'firewall', 'add', 'rule',
                    f'name={r_name}', 'dir=out', 'action=allow'
                ]
                if proto != "ANY":
                    cmd.append(f'protocol={proto}')
                if port_val != "any":
                    cmd.append(f'remoteport={port_val}')
                if remote_ip:
                    cmd.append(f'remoteip={remote_ip}')
                desired[r_name] = {
                    "sig": ("out", "allow", proto, port_val, 7, norm_remote),
                    "direction": "out",
                    "action": "allow",
                    "protocol": proto,
                    "port": port_val,
                    "profile_mask": 7,
                    "remote_ip": remote_ip,
                    "enabled": True,
                    "cmd": cmd,
                }

        return desired

    def _apply_profile_rules_com(
        self,
        existing_prof_rules: Dict[str, Dict[str, Any]],
        desired_rules: Dict[str, Dict[str, Any]],
    ) -> Optional[Set[str]]:
        """
        Applies VitoriusFW_Prof_* rule additions, updates, toggles, and removals inside
        a single serialized HNetCfg.FwPolicy2 COM session (without spurious extra Remove calls).
        Returns set of handled rule names, or None if COM fails.
        """
        if sys.platform != "win32":
            return None
        proto_to_num = {"TCP": 6, "UDP": 17, "ICMPV4": 1, "ICMPV6": 58, "ANY": 256}

        def _op(_policy, rules_col):
            import win32com.client
            handled: Set[str] = set()
            to_toggle: Dict[str, bool] = {}
            to_delete: List[str] = []

            for r_name, meta in existing_prof_rules.items():
                spec = desired_rules.get(r_name)
                existing_sig = (
                    meta["direction"], meta["action"], meta["protocol"],
                    meta["port"], meta["profile_mask"], meta.get("remote_ip", "any")
                )
                if spec is None:
                    to_delete.append(r_name)
                elif meta.get("duplicate") or existing_sig != spec["sig"]:
                    to_delete.append(r_name)
                else:
                    if bool(meta.get("enabled", True)) != bool(spec["enabled"]):
                        to_toggle[r_name] = bool(spec["enabled"])
                    else:
                        handled.add(r_name)

            # Toggle existing kept rules cleanly only when state actually differs
            if to_toggle:
                toggle_objs: List[Tuple[Any, bool]] = []
                for r in rules_col:
                    try:
                        rn = str(r.Name or "")
                        if rn in to_toggle:
                            toggle_objs.append((r, bool(to_toggle[rn])))
                    except Exception:
                        continue
                for r_obj, want_en in toggle_objs:
                    try:
                        rn = str(r_obj.Name or "")
                        if bool(getattr(r_obj, "Enabled", not want_en)) != want_en:
                            r_obj.Enabled = want_en
                        handled.add(rn)
                    except Exception:
                        continue

            # Delete mismatched/duplicate rules exact 'count' times (never extra spurious Remove calls!)
            replace_names = {rn for rn in to_delete if rn in desired_rules}
            obsolete_names = [rn for rn in to_delete if rn not in desired_rules]
            for rn in replace_names:
                cnt = max(1, int((existing_prof_rules.get(rn) or {}).get("count", 1) or 1))
                for _ in range(cnt):
                    try:
                        rules_col.Remove(rn)
                    except Exception:
                        break

            # Add missing or replaced rules via COM
            rule_obj = None
            try:
                for r_name, spec in desired_rules.items():
                    if r_name in handled:
                        continue
                    rule_obj = win32com.client.Dispatch("HNetCfg.FWRule")
                    rule_obj.Name = r_name
                    rule_obj.Description = "Crazy Alchemy Security Profile Rule"
                    rule_obj.Direction = 2 if spec["direction"] == "out" else 1
                    rule_obj.Action = 0 if spec["action"] == "block" else 1
                    proto_str = str(spec["protocol"] or "ANY").upper()
                    rule_obj.Protocol = proto_to_num.get(proto_str, 256)
                    port_val = str(spec["port"] or "any").strip()
                    if port_val.lower() != "any" and proto_str in ("TCP", "UDP"):
                        if spec["direction"] == "in":
                            rule_obj.LocalPorts = port_val
                        else:
                            rule_obj.RemotePorts = port_val
                    if spec.get("remote_ip"):
                        rule_obj.RemoteAddresses = str(spec["remote_ip"])
                    pmask = int(spec["profile_mask"]) & 7
                    rule_obj.Profiles = 0x7FFFFFFF if pmask == 7 else (pmask or 0x7FFFFFFF)
                    rule_obj.Enabled = bool(spec["enabled"])
                    rules_col.Add(rule_obj)
                    rule_obj = None
                    handled.add(r_name)
            finally:
                rule_obj = None

            # Finally remove obsolete rules exact 'count' times
            for rn in obsolete_names:
                cnt = max(1, int((existing_prof_rules.get(rn) or {}).get("count", 1) or 1))
                for _ in range(cnt):
                    try:
                        rules_col.Remove(rn)
                    except Exception:
                        break

            return handled

        res = self._with_fw_policy(_op)
        if res is None:
            logger.debug("COM profile rule batch apply fallback to netsh")
        return res

    def _get_mismatched_policy_profiles(self, desired_in_block: bool, desired_out_allow: bool) -> List[str]:
        """Returns list of netsh profile names ('domainprofile','privateprofile','publicprofile') whose policy differs."""
        if sys.platform != "win32":
            return []
        exp_in = 0 if desired_in_block else 1
        exp_out = 1 if desired_out_allow else 0
        bit_to_name = ((1, "domainprofile"), (2, "privateprofile"), (4, "publicprofile"))

        def _op(policy, _rules_col):
            mismatched: List[str] = []
            for bit, pname in bit_to_name:
                try:
                    in_act = int(self._read_com_fw_profile_prop(policy, "DefaultInboundAction", bit))
                    out_act = int(self._read_com_fw_profile_prop(policy, "DefaultOutboundAction", bit))
                    if in_act != exp_in or out_act != exp_out:
                        mismatched.append(pname)
                except Exception:
                    mismatched.append(pname)
            return mismatched

        res = self._with_fw_policy(_op)
        return list(res) if res is not None else ["allprofiles"]

    def apply_profile_rules(self, profile_name: str, profile_data: Dict[str, Any], disabled_rules: Optional[List[str]] = None) -> bool:
        """
        Applies a security profile's configuration to the Windows Firewall:
        1. Preserves user-disabled rule states and diffs existing VitoriusFW_Prof_* rules in a single COM batch to avoid WFP churn/disconnects.
        2. Ensures loopback (127.0.0.1 / ::1) is configured while respecting disabled rules.
        3. Applies allowed_services, allowed_ports, blocked_ports, blocked_ips, and ICMP posture.
        4. Sets inbound / outbound posture per-profile only on profiles that actually differ.
        """
        with self._profile_apply_lock:
            try:
                logger.info(f"Applying profile rules for: {profile_name}")
                self.set_active_profile_context(profile_name)

                disabled_set: Set[str] = set(disabled_rules or ())

                raw_win_prof = str(profile_data.get("windows_profile", "any")).strip()
                win_profile = "any" if not raw_win_prof or raw_win_prof.lower() == "all" else raw_win_prof.lower()
                # Ensure Gaming rules remain active across Private, Public, and Domain/VPN adapters
                if profile_name == "Gaming" and win_profile in ("private", "private,public"):
                    win_profile = "any"

                block_inbound = bool(profile_data.get("block_inbound", True))
                allow_outbound = bool(profile_data.get("allow_outbound", True))

                # Inspect existing dynamic profile rules via COM before mutating anything
                com_state = self._inspect_com_profile_state(block_inbound, allow_outbound)
                existing_prof_rules: Dict[str, Dict[str, Any]] = {}
                policy_already_matches = False

                if com_state is not None:
                    existing_prof_rules, policy_already_matches = com_state
                    for r_name, meta in existing_prof_rules.items():
                        if not meta.get("enabled", True):
                            disabled_set.add(r_name)

                # 2. Ensure loopback rules while honoring disabled state
                self.ensure_loopback_and_dev_rules(disabled_rules=disabled_set)

                # 3-5 (+ Essential Outbound): Compute desired rule specs and apply diffs
                desired_rules = self._build_desired_profile_rules(
                    profile_name, profile_data, win_profile, disabled_set, allow_outbound
                )

                kept_rules: Optional[Set[str]] = None
                if com_state is not None:
                    kept_rules = self._apply_profile_rules_com(existing_prof_rules, desired_rules)

                if kept_rules is None:
                    # Fallback to netsh only if COM is unavailable; add desired rules before removing obsolete ones
                    if com_state is None:
                        existing_names = {
                            r.get("name", "") for r in self.list_vitorius_rules()
                            if r.get("name", "").startswith(f"{RULE_PREFIX}Prof_")
                        }
                    else:
                        existing_names = set(existing_prof_rules.keys())
                        for r_name, meta in existing_prof_rules.items():
                            spec = desired_rules.get(r_name)
                            existing_sig = (
                                meta["direction"], meta["action"], meta["protocol"],
                                meta["port"], meta["profile_mask"], meta.get("remote_ip", "any")
                            )
                            if spec is None or meta.get("duplicate") or existing_sig != spec["sig"]:
                                self.delete_rule_by_name(r_name)
                    def _netsh_profile_fallback():
                        for r_name, spec in desired_rules.items():
                            if com_state is None and r_name in existing_names:
                                self.delete_rule_by_name(r_name)
                            _run_cmd(spec["cmd"])
                        for old_name in existing_names:
                            if old_name not in desired_rules:
                                self.delete_rule_by_name(old_name)
                    self._run_fw_serialized(_netsh_profile_fallback)

                # 6. Apply blocked IPs (skip already-blocked IPs to avoid redundant netsh churn)
                for ip in profile_data.get("blocked_ips", []):
                    if not self.is_ip_blocked(ip):
                        self.block_ip(ip)

                # 7. Apply ICMP ping echo stealth posture
                self.block_icmp(bool(profile_data.get("icmp_block", False)))

                # 7b. Ensure Windows Firewall dropped/allowed logging matches profile posture
                self._apply_firewall_logging(str(profile_data.get("logging", "minimal") or "minimal"))

                # 8. Set profile policy only on profiles that actually differ (never reset matching profiles)
                if not policy_already_matches and not self.get_panic_mode(force_refresh=True):
                    in_action = "blockinbound" if block_inbound else "allowinbound"
                    out_action = "allowoutbound" if allow_outbound else "blockoutbound"
                    mismatched_profs = self._get_mismatched_policy_profiles(block_inbound, allow_outbound)
                    if mismatched_profs:
                        def _set_pols():
                            for prof_target in mismatched_profs:
                                _run_cmd(['netsh', 'advfirewall', 'set', prof_target, 'firewallpolicy', f'{in_action},{out_action}'])
                        self._run_fw_serialized(_set_pols)

                self.invalidate_cache()
                return True
            except Exception as e:
                logger.error(f"Failed to apply profile rules: {e}")
                return False

    def _apply_firewall_logging(self, logging_level: str = "minimal") -> None:
        """Enables Windows Firewall dropped-packet logging (and allowed logging in 'full' mode)."""
        if sys.platform != "win32" or not self._is_elevated_or_service():
            return
        lvl = str(logging_level or "minimal").strip().lower()
        if self._last_logging_level == lvl:
            return
        allow_val = "enable" if lvl == "full" else "disable"
        cmds = [
            ['netsh', 'advfirewall', 'set', 'allprofiles', 'logging', 'droppedconnections', 'enable'],
            ['netsh', 'advfirewall', 'set', 'allprofiles', 'logging', 'allowedconnections', allow_val],
            ['netsh', 'advfirewall', 'set', 'allprofiles', 'logging', 'maxfilesize', '4096'],
        ]
        def _apply_logging_netsh():
            for cmd in cmds:
                try:
                    _run_cmd(cmd, timeout=5)
                except Exception:
                    pass
        self._run_fw_serialized(_apply_logging_netsh)
        self._last_logging_level = lvl

    def get_rule_count(self) -> int:
        rules = self.list_all_rules()
        return len(rules)
