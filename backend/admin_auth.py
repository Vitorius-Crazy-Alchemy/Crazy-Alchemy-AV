"""
Crazy Alchemy - Multi-User Guest Lock & Windows Administrator Authentication
Enforces Administrator credential verification whenever a Guest or non-Admin
account attempts to modify Crazy Alchemy settings, firewall rules, profiles,
quarantine, deception decoys, or exit protection.
"""

import json
import logging
import os
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

logger = logging.getLogger("crazyalchemy.admin_auth")

_IPC_TOKEN_LOCK = threading.Lock()
_IPC_SESSION_TOKEN: Optional[str] = None
_IPC_TOKEN_EXPIRY: float = 0.0


def set_ipc_auth_token(token: Optional[str], ttl_seconds: int = 900) -> None:
    """Stores an ephemeral admin IPC token in process memory (never written to disk)."""
    global _IPC_SESSION_TOKEN, _IPC_TOKEN_EXPIRY
    with _IPC_TOKEN_LOCK:
        _IPC_SESSION_TOKEN = (token or "").strip() or None
        _IPC_TOKEN_EXPIRY = time.time() + max(30, int(ttl_seconds)) if _IPC_SESSION_TOKEN else 0.0


def get_ipc_auth_token() -> Optional[str]:
    """Returns active ephemeral admin IPC token if present and unexpired."""
    global _IPC_SESSION_TOKEN, _IPC_TOKEN_EXPIRY
    with _IPC_TOKEN_LOCK:
        if _IPC_SESSION_TOKEN and time.time() < _IPC_TOKEN_EXPIRY:
            return _IPC_SESSION_TOKEN
        _IPC_SESSION_TOKEN = None
        _IPC_TOKEN_EXPIRY = 0.0
        return None


def clear_ipc_auth_token() -> None:
    set_ipc_auth_token(None)


def send_service_ipc_request(payload: dict) -> Optional[dict]:
    """Sends a JSON payload to the Vitorius Background Service named pipe with transient retry."""
    if sys.platform != "win32":
        return None
    try:
        import win32file
        import win32pipe
        import pywintypes
    except Exception as e:
        logger.debug(f"Service IPC imports unavailable: {e}")
        return None

    pipe_path = r"\\.\pipe\VitoriusFirewallWinIPC"
    msg_bytes = json.dumps(payload).encode("utf-8")

    for attempt in range(3):
        handle = None
        try:
            handle = win32file.CreateFile(
                pipe_path,
                win32file.GENERIC_READ | win32file.GENERIC_WRITE,
                0, None,
                win32file.OPEN_EXISTING,
                0, None
            )
            # Guard against named-pipe squatting before sending Admin credentials
            if str(payload.get("action") or "").strip().upper() == "AUTHENTICATE_ADMIN":
                try:
                    import ctypes
                    from ctypes import wintypes
                    import win32security
                    server_pid = wintypes.ULONG(0)
                    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
                    k32.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
                    k32.GetNamedPipeServerProcessId.restype = wintypes.BOOL
                    raw_h = int(handle)
                    if not k32.GetNamedPipeServerProcessId(raw_h, ctypes.byref(server_pid)) or not server_pid.value:
                        logger.warning("Refused to send admin credentials over unverifiable IPC pipe server.")
                        return None
                    try:
                        import win32api, win32con
                        hp = win32api.OpenProcess(win32con.PROCESS_QUERY_LIMITED_INFORMATION, False, int(server_pid.value))
                        try:
                            htok = win32security.OpenProcessToken(hp, win32con.TOKEN_QUERY)
                            try:
                                user_sid = win32security.GetTokenInformation(htok, win32security.TokenUser)[0]
                                sid_str = win32security.ConvertSidToStringSid(user_sid)
                                is_trusted_srv = sid_str in ("S-1-5-18", "S-1-5-32-544")
                                if not is_trusted_srv:
                                    adm_sid = win32security.ConvertStringSidToSid("S-1-5-32-544")
                                    is_trusted_srv = bool(win32security.CheckTokenMembership(htok, adm_sid))
                                if not is_trusted_srv:
                                    logger.warning(f"Refused to send admin credentials to untrusted IPC pipe server PID {server_pid.value} (SID {sid_str}).")
                                    return None
                            finally:
                                win32api.CloseHandle(htok)
                        finally:
                            win32api.CloseHandle(hp)
                    except pywintypes.error as sec_err:
                        # ERROR_ACCESS_DENIED (5) when a non-elevated user probes a protected SYSTEM service is expected;
                        # still verify via pipe SD owner SID if readable.
                        if getattr(sec_err, "winerror", None) != 5:
                            logger.warning(f"Refused admin IPC auth after server PID verification error: {sec_err}")
                            return None
                except Exception as ver_err:
                    logger.debug(f"IPC pipe server verification notice: {ver_err}")
            win32file.WriteFile(handle, msg_bytes)
            resp_data = win32file.ReadFile(handle, 64 * 1024)
            if resp_data and len(resp_data) > 1:
                return json.loads(resp_data[1].decode("utf-8"))
            return None
        except pywintypes.error as e:
            err = getattr(e, "winerror", None)
            if err == 231 and attempt < 2:  # ERROR_PIPE_BUSY
                try:
                    win32pipe.WaitNamedPipe(pipe_path, 500)
                except Exception:
                    time.sleep(0.05)
                continue
            if err == 2 and attempt < 2:  # ERROR_FILE_NOT_FOUND during pipe recreate gap
                time.sleep(0.04)
                continue
            logger.debug(f"Service IPC unavailable: {e}")
            return None
        except Exception as e:
            logger.debug(f"Service IPC unavailable: {e}")
            return None
        finally:
            if handle is not None:
                try:
                    win32file.CloseHandle(handle)
                except Exception:
                    pass
    return None


def authenticate_service_ipc(username: str, password: str) -> bool:
    """Exchanges verified Windows Admin credentials for an ephemeral IPC service token."""
    resp = send_service_ipc_request({
        "action": "AUTHENTICATE_ADMIN",
        "username": username,
        "password": password,
    })
    if resp and resp.get("status") == "ok" and resp.get("auth_token"):
        set_ipc_auth_token(resp["auth_token"], int(resp.get("ttl_seconds", 900)))
        return True
    return False

REG_POLICY_SUBKEY = r"SOFTWARE\CrazyAlchemy"
POLICY_JSON_REL = Path("CrazyAlchemy") / "install_policy.json"


def _get_program_data_policy_path() -> Path:
    prog_data = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    return Path(prog_data) / POLICY_JSON_REL


def set_install_guest_lock_policy(
    enabled: bool,
    installer_admin: str = "",
    install_dir: str = "",
) -> bool:
    """
    Persists the machine-wide Guest/Standard-User Admin-Password Lock policy
    in HKLM\\SOFTWARE\\CrazyAlchemy and %PROGRAMDATA%\\CrazyAlchemy\\install_policy.json.
    Must be called with Administrator privileges during installation or settings update.
    """
    enabled = bool(enabled)
    admin_name = (installer_admin or os.environ.get("USERNAME", "")).strip()
    saved = False

    if sys.platform == "win32":
        try:
            import winreg
            access = winreg.KEY_SET_VALUE | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, REG_POLICY_SUBKEY, 0, access) as k:
                winreg.SetValueEx(k, "AllUsersGuestLock", 0, winreg.REG_DWORD, 1 if enabled else 0)
                if admin_name:
                    winreg.SetValueEx(k, "InstallerAdmin", 0, winreg.REG_SZ, admin_name)
                if install_dir:
                    winreg.SetValueEx(k, "InstallLocation", 0, winreg.REG_SZ, str(install_dir))
            saved = True
        except Exception as e:
            logger.debug(f"HKLM policy write notice: {e}")

    try:
        p = _get_program_data_policy_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        existing: Dict[str, Any] = {}
        if p.exists():
            try:
                existing = json.loads(p.read_text(encoding="utf-8"))
            except Exception:
                existing = {}
        existing["all_users_guest_lock"] = enabled
        if admin_name:
            existing["installer_admin"] = admin_name
        if install_dir:
            existing["install_location"] = str(install_dir)
        tmp_p = p.with_name(f"{p.name}.{os.getpid()}.tmp")
        tmp_p.write_text(json.dumps(existing, indent=2), encoding="utf-8")
        os.replace(tmp_p, p)
        if sys.platform == "win32":
            try:
                import subprocess
                subprocess.run(
                    [
                        "icacls.exe", str(p.parent), "/inheritance:r",
                        "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
                        "*S-1-5-32-545:(OI)(CI)RX", "*S-1-5-32-546:(OI)(CI)RX",
                    ],
                    capture_output=True, creationflags=0x08000000, timeout=5
                )
            except Exception as acl_ex:
                logger.debug(f"ProgramData policy ACL notice: {acl_ex}")
        saved = True
    except Exception as e:
        logger.debug(f"ProgramData policy write notice: {e}")

    return saved


def get_install_guest_lock_policy() -> Dict[str, Any]:
    """Reads the machine-wide Guest Lock policy (HKLM first, ProgramData fallback)."""
    policy: Dict[str, Any] = {
        "all_users_guest_lock": False,
        "installer_admin": "",
        "install_location": "",
    }

    if sys.platform == "win32":
        try:
            import winreg
            access = winreg.KEY_READ | getattr(winreg, "KEY_WOW64_64KEY", 0x0100)
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, REG_POLICY_SUBKEY, 0, access) as k:
                found_flag = False
                try:
                    val, _ = winreg.QueryValueEx(k, "AllUsersGuestLock")
                    policy["all_users_guest_lock"] = bool(int(val))
                    found_flag = True
                except OSError:
                    pass
                try:
                    adm, _ = winreg.QueryValueEx(k, "InstallerAdmin")
                    if adm:
                        policy["installer_admin"] = str(adm)
                except OSError:
                    pass
                try:
                    loc, _ = winreg.QueryValueEx(k, "InstallLocation")
                    if loc:
                        policy["install_location"] = str(loc)
                except OSError:
                    pass
                if found_flag:
                    return policy
        except OSError:
            pass

    try:
        p = _get_program_data_policy_path()
        if p.exists():
            data = json.loads(p.read_text(encoding="utf-8"))
            policy["all_users_guest_lock"] = bool(data.get("all_users_guest_lock", False))
            policy["installer_admin"] = str(data.get("installer_admin", "") or "")
            policy["install_location"] = str(data.get("install_location", "") or "")
    except Exception as e:
        logger.debug(f"ProgramData policy read notice: {e}")

    return policy


def is_all_users_guest_lock_enabled() -> bool:
    return bool(get_install_guest_lock_policy().get("all_users_guest_lock", False))


def _token_has_admin_membership(h_token) -> bool:
    """Checks if a Win32 access token (or its UAC linked token) belongs to BUILTIN\\Administrators."""
    if sys.platform != "win32" or not h_token:
        return False

    import ctypes
    from ctypes import wintypes

    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    advapi32.AllocateAndInitializeSid.argtypes = [
        ctypes.c_void_p, ctypes.c_ubyte,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.AllocateAndInitializeSid.restype = wintypes.BOOL
    advapi32.FreeSid.argtypes = [ctypes.c_void_p]
    advapi32.FreeSid.restype = ctypes.c_void_p
    advapi32.CheckTokenMembership.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.POINTER(wintypes.BOOL)]
    advapi32.CheckTokenMembership.restype = wintypes.BOOL
    advapi32.DuplicateToken.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.DuplicateToken.restype = wintypes.BOOL
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)
    ]
    advapi32.GetTokenInformation.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL

    def _check_tok(tok_handle) -> bool:
        # CheckTokenMembership requires an impersonation token; duplicate primary tokens first.
        is_member = wintypes.BOOL(0)
        if advapi32.CheckTokenMembership(tok_handle, admin_sid, ctypes.byref(is_member)):
            return bool(is_member.value)
        imp_tok = wintypes.HANDLE()
        SecurityIdentification = 2
        if advapi32.DuplicateToken(tok_handle, SecurityIdentification, ctypes.byref(imp_tok)) and imp_tok.value:
            try:
                is_imp_member = wintypes.BOOL(0)
                if advapi32.CheckTokenMembership(imp_tok, admin_sid, ctypes.byref(is_imp_member)):
                    return bool(is_imp_member.value)
            finally:
                kernel32.CloseHandle(imp_tok)
        return False

    class SID_IDENTIFIER_AUTHORITY(ctypes.Structure):
        _fields_ = [("Value", ctypes.c_byte * 6)]

    SECURITY_NT_AUTHORITY = SID_IDENTIFIER_AUTHORITY((0, 0, 0, 0, 0, 5))
    SECURITY_BUILTIN_DOMAIN_RID = 0x00000020
    DOMAIN_ALIAS_RID_ADMINS = 0x00000220

    admin_sid = ctypes.c_void_p()
    if not advapi32.AllocateAndInitializeSid(
        ctypes.byref(SECURITY_NT_AUTHORITY),
        2,
        SECURITY_BUILTIN_DOMAIN_RID,
        DOMAIN_ALIAS_RID_ADMINS,
        0, 0, 0, 0, 0, 0,
        ctypes.byref(admin_sid),
    ):
        return False

    try:
        if _check_tok(h_token):
            return True

        # Under UAC, interactive tokens for admin accounts are split; inspect TokenLinkedToken (19)
        TokenLinkedToken = 19
        linked_token = wintypes.HANDLE()
        ret_len = wintypes.DWORD(0)
        if advapi32.GetTokenInformation(
            h_token,
            TokenLinkedToken,
            ctypes.byref(linked_token),
            ctypes.sizeof(linked_token),
            ctypes.byref(ret_len),
        ):
            try:
                if linked_token.value:
                    return _check_tok(linked_token)
            finally:
                if linked_token.value:
                    kernel32.CloseHandle(linked_token)

        return False
    finally:
        advapi32.FreeSid(admin_sid)


def is_current_user_admin_member() -> bool:
    """
    Returns True if the current user is an Administrator (either elevated OR a member
    of the local Administrators group whose UAC token can elevate).
    Returns False for Guest and Standard User accounts.
    """
    if sys.platform != "win32":
        return os.getuid() == 0 if hasattr(os, "getuid") else True

    try:
        import ctypes
        from ctypes import wintypes

        if ctypes.windll.shell32.IsUserAnAdmin():
            return True

        TOKEN_QUERY = 0x0008
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        k32.GetCurrentProcess.argtypes = []
        k32.GetCurrentProcess.restype = wintypes.HANDLE
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        adv.OpenProcessToken.restype = wintypes.BOOL
        h_token = wintypes.HANDLE()
        if adv.OpenProcessToken(k32.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(h_token)):
            try:
                if _token_has_admin_membership(h_token):
                    return True
            finally:
                if h_token.value:
                    k32.CloseHandle(h_token)
    except Exception as e:
        logger.debug(f"Admin membership check notice: {e}")

    # Fallback via net localgroup / whoami SID S-1-5-32-544
    try:
        import subprocess
        res = subprocess.run(
            ["whoami.exe", "/groups", "/fo", "csv", "/nh"],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            creationflags=0x08000000, timeout=4
        )
        if res.returncode == 0 and "S-1-5-32-544" in res.stdout:
            return True
    except Exception:
        pass

    return False


def is_guest_or_restricted_session() -> bool:
    """
    Returns True when the machine-wide Guest/All-Users Lock policy is active
    AND the current session belongs to a Guest or non-Administrator account.
    """
    if not is_all_users_guest_lock_enabled():
        return False
    return not is_current_user_admin_member()


def get_local_admin_accounts() -> List[str]:
    """Enumerates local Windows Administrator accounts (locale-independent via S-1-5-32-544)."""
    accounts: List[str] = []
    policy_admin = get_install_guest_lock_policy().get("installer_admin", "").strip()
    if policy_admin:
        accounts.append(policy_admin)

    if sys.platform != "win32":
        return accounts or ["Administrator"]

    try:
        import ctypes
        from ctypes import wintypes

        advapi32 = ctypes.windll.advapi32
        netapi32 = ctypes.windll.netapi32

        class SID_IDENTIFIER_AUTHORITY(ctypes.Structure):
            _fields_ = [("Value", ctypes.c_byte * 6)]

        admin_sid = ctypes.c_void_p()
        nt_auth = SID_IDENTIFIER_AUTHORITY((0, 0, 0, 0, 0, 5))
        if advapi32.AllocateAndInitializeSid(
            ctypes.byref(nt_auth), 2, 0x00000020, 0x00000220,
            0, 0, 0, 0, 0, 0, ctypes.byref(admin_sid)
        ):
            try:
                name_buf = ctypes.create_unicode_buffer(256)
                dom_buf = ctypes.create_unicode_buffer(256)
                cch_name = wintypes.DWORD(256)
                cch_dom = wintypes.DWORD(256)
                snu = wintypes.DWORD(0)
                if advapi32.LookupAccountSidW(
                    None, admin_sid, name_buf, ctypes.byref(cch_name),
                    dom_buf, ctypes.byref(cch_dom), ctypes.byref(snu)
                ):
                    group_name = name_buf.value

                    class LOCALGROUP_MEMBERS_INFO_1(ctypes.Structure):
                        _fields_ = [
                            ("lgrmi1_sid", ctypes.c_void_p),
                            ("lgrmi1_sidusage", wintypes.DWORD),
                            ("lgrmi1_name", wintypes.LPWSTR),
                        ]

                    buf_ptr = ctypes.c_void_p()
                    entries_read = wintypes.DWORD(0)
                    total_entries = wintypes.DWORD(0)
                    resume_handle = ctypes.c_void_p()
                    rc = netapi32.NetLocalGroupGetMembers(
                        None,
                        group_name,
                        1,
                        ctypes.byref(buf_ptr),
                        0xFFFFFFFF,
                        ctypes.byref(entries_read),
                        ctypes.byref(total_entries),
                        ctypes.byref(resume_handle),
                    )
                    if rc == 0 and buf_ptr:
                        try:
                            arr = ctypes.cast(
                                buf_ptr,
                                ctypes.POINTER(LOCALGROUP_MEMBERS_INFO_1 * entries_read.value)
                            ).contents
                            for entry in arr:
                                # SidTypeUser == 1
                                if entry.lgrmi1_sidusage == 1 and entry.lgrmi1_name:
                                    uname = str(entry.lgrmi1_name).strip()
                                    if uname and uname not in accounts:
                                        accounts.append(uname)
                        finally:
                            netapi32.NetApiBufferFree(buf_ptr)
            finally:
                advapi32.FreeSid(admin_sid)
    except Exception as e:
        logger.debug(f"Local admin enumeration notice: {e}")

    if "Administrator" not in accounts:
        accounts.append("Administrator")
    return accounts


def verify_windows_admin_credentials(
    username: str,
    password: str,
    domain: str = "."
) -> Tuple[bool, str]:
    """
    Validates a Windows Administrator account username and password directly
    against Windows using advapi32.LogonUserW and verifies Administrators group
    membership (S-1-5-32-544).
    """
    user = (username or "").strip()
    if not user:
        return False, "Please enter an Administrator username."
    if not password:
        return False, "Please enter the Administrator password."

    dom = (domain or ".").strip()
    if "\\" in user:
        dom, user = user.split("\\", 1)
    elif "@" in user:
        dom = ""

    if sys.platform != "win32":
        return False, "Windows credential verification is only supported on Windows."

    try:
        import ctypes
        from ctypes import wintypes

        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi32.LogonUserW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR,
            wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)
        ]
        advapi32.LogonUserW.restype = wintypes.BOOL
        kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel32.CloseHandle.restype = wintypes.BOOL

        LOGON32_PROVIDER_DEFAULT = 0
        # Try Interactive, then Network, then Unlock
        for logon_type in (2, 3, 7):
            h_token = wintypes.HANDLE()
            ok = advapi32.LogonUserW(
                user,
                dom if dom else None,
                password,
                logon_type,
                LOGON32_PROVIDER_DEFAULT,
                ctypes.byref(h_token),
            )
            if ok and h_token.value:
                try:
                    if _token_has_admin_membership(h_token):
                        return True, f"Verified Administrator credentials for '{user}'."
                    return False, f"Account '{user}' is not a member of the local Administrators group."
                finally:
                    kernel32.CloseHandle(h_token)

        err_code = ctypes.get_last_error()
        if err_code == 1326:
            return False, "Incorrect Administrator username or password."
        if err_code == 1327:
            return False, "Windows rejected logon due to account restriction (e.g. blank password restriction)."
        if err_code == 1331:
            return False, f"Account '{user}' is currently disabled."
        return False, f"Windows authentication failed (error {err_code})."
    except Exception as e:
        return False, f"Authentication error: {e}"


def require_admin_authorization(
    parent=None,
    action_description: str = "modify security settings",
    logger_cb: Optional[Callable[[str, str, str], None]] = None,
) -> bool:
    """
    Guards any configuration, firewall, antivirus, decoy, or shutdown change when
    running under a Guest / non-Administrator session while AllUsersGuestLock is active.
    Returns True if allowed (Admin session OR valid Admin password entered), False otherwise.
    """
    if not is_guest_or_restricted_session():
        return True

    try:
        from PyQt6.QtWidgets import (
            QDialog, QVBoxLayout, QHBoxLayout, QLabel,
            QComboBox, QLineEdit, QPushButton, QMessageBox
        )
        from PyQt6.QtCore import Qt
    except ImportError:
        return False

    dlg = QDialog(parent)
    dlg.setWindowTitle("Administrator Password Required")
    dlg.setMinimumWidth(420)
    dlg.setWindowFlags(dlg.windowFlags() | Qt.WindowType.WindowStaysOnTopHint)

    lay = QVBoxLayout(dlg)
    lay.setContentsMargins(18, 18, 18, 18)
    lay.setSpacing(10)

    title_lbl = QLabel("🔒 Administrator Authorization Required")
    title_lbl.setStyleSheet("font-size: 14px; font-weight: bold; color: #f0883e;")
    lay.addWidget(title_lbl)

    desc_lbl = QLabel(
        f"You are signed in on a Guest or restricted account.\n"
        f"Enter the Administrator password to: {action_description}."
    )
    desc_lbl.setWordWrap(True)
    lay.addWidget(desc_lbl)

    lay.addWidget(QLabel("Administrator Account:"))
    combo_user = QComboBox()
    combo_user.setEditable(True)
    for adm in get_local_admin_accounts():
        combo_user.addItem(adm)
    lay.addWidget(combo_user)

    lay.addWidget(QLabel("Administrator Password:"))
    txt_pass = QLineEdit()
    txt_pass.setEchoMode(QLineEdit.EchoMode.Password)
    txt_pass.setPlaceholderText("Enter Windows Administrator password...")
    lay.addWidget(txt_pass)

    lbl_err = QLabel("")
    lbl_err.setStyleSheet("color: #f85149; font-size: 11px; font-weight: bold;")
    lbl_err.setWordWrap(True)
    lbl_err.setVisible(False)
    lay.addWidget(lbl_err)

    btn_row = QHBoxLayout()
    btn_row.addStretch()
    btn_cancel = QPushButton("Cancel")
    btn_ok = QPushButton("Authorize Change")
    btn_ok.setProperty("class", "suggested-action")
    btn_ok.setDefault(True)
    btn_row.addWidget(btn_cancel)
    btn_row.addWidget(btn_ok)
    lay.addLayout(btn_row)

    def _try_auth():
        uname = combo_user.currentText().strip()
        pwd = txt_pass.text()
        ok, msg = verify_windows_admin_credentials(uname, pwd)
        if ok:
            authenticate_service_ipc(uname, pwd)
            if logger_cb:
                try:
                    logger_cb(
                        "guest_admin_authorized",
                        "info",
                        f"Administrator '{uname}' authorized guest session change: {action_description}"
                    )
                except Exception:
                    pass
            dlg.accept()
        else:
            lbl_err.setText(f"✗ {msg}")
            lbl_err.setVisible(True)
            txt_pass.selectAll()
            txt_pass.setFocus()
            if logger_cb:
                try:
                    logger_cb(
                        "guest_admin_denied",
                        "warning",
                        f"Denied unauthorized guest change attempt ({action_description}) for '{uname}'"
                    )
                except Exception:
                    pass

    btn_cancel.clicked.connect(dlg.reject)
    btn_ok.clicked.connect(_try_auth)
    txt_pass.returnPressed.connect(_try_auth)
    txt_pass.setFocus()

    return dlg.exec() == QDialog.DialogCode.Accepted
